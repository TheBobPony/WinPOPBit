"""
Device-tree `.profile` v1 loader and validator for WinPOPBit.

Replaces the legacy `badblobs*.xml` files with composable, TOML-based profiles
that support single or multiple inheritance via `extends`, declarative offline
registry edits (`[[registry]]`), BCD commands (`[bcd]`), file replacements
(`[[replace]]`), and multi-target `.popf` patch applications (`[[apply]]`).
"""

from __future__ import annotations

import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pefile

from ..patchers import PATCHER_REGISTRY

SUPPORTED_PROFILE_VERSION = 1

_MACHINE_TO_ARCH = {
    0x014C: "x86",
    0x8664: "x64",
}

_VERSION_RE = re.compile(r"(\d+)\.(\d+)\.(\d+)(?:\.(\d+))?")

DEFAULT_BCD_COMMANDS = [
    "/set {bootloadersettings} nointegritychecks Yes",
    "/set {default} bootmenupolicy legacy",
]


def read_pe_blob_info(path: str | Path) -> tuple[int | None, str | None, str | None]:
    """
    Reads `(build_number, version_str, arch)` from a Windows PE binary's version
    resource (`VS_FIXEDFILEINFO`, falling back to `StringFileInfo`) and COFF
    machine header.

    Returns `(None, None, None)` if the file cannot be parsed as a PE image.
    """
    try:
        pe = pefile.PE(str(path), fast_load=True)
    except (pefile.PEFormatError, OSError):
        return (None, None, None)

    try:
        machine = int(pe.FILE_HEADER.Machine)
        arch = _MACHINE_TO_ARCH.get(machine, f"0x{machine:04x}")

        try:
            pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_RESOURCE"]]
            )
        except Exception:
            pass

        fixed_list = getattr(pe, "VS_FIXEDFILEINFO", None)
        if fixed_list:
            fi = fixed_list[0]
            fv = (
                (fi.FileVersionMS >> 16) & 0xFFFF,
                fi.FileVersionMS & 0xFFFF,
                (fi.FileVersionLS >> 16) & 0xFFFF,
                fi.FileVersionLS & 0xFFFF,
            )
            if any(fv):
                return (fv[2], f"{fv[0]}.{fv[1]}.{fv[2]}.{fv[3]}", arch)
            pv = (
                (fi.ProductVersionMS >> 16) & 0xFFFF,
                fi.ProductVersionMS & 0xFFFF,
                (fi.ProductVersionLS >> 16) & 0xFFFF,
                fi.ProductVersionLS & 0xFFFF,
            )
            if any(pv):
                return (pv[2], f"{pv[0]}.{pv[1]}.{pv[2]}.{pv[3]}", arch)

        for fi_group in getattr(pe, "FileInfo", []) or []:
            entries = fi_group if isinstance(fi_group, list) else [fi_group]
            for entry in entries:
                if getattr(entry, "Key", None) == b"StringFileInfo":
                    for st in getattr(entry, "StringTable", []) or []:
                        for key in (b"FileVersion", b"ProductVersion"):
                            raw_val = st.entries.get(key)
                            if not raw_val:
                                continue
                            text = (
                                raw_val.decode("utf-8", errors="replace")
                                if isinstance(raw_val, bytes)
                                else str(raw_val)
                            )
                            m = _VERSION_RE.search(text)
                            if m:
                                maj, mn, bld, rev = (
                                    int(m.group(1)),
                                    int(m.group(2)),
                                    int(m.group(3)),
                                    int(m.group(4) or 0),
                                )
                                return (bld, f"{maj}.{mn}.{bld}.{rev}", arch)

        return (None, None, arch)
    finally:
        pe.close()


def format_build_range(min_build: int | None, max_build: int | None) -> str:
    if min_build is not None and max_build is not None:
        return f"{min_build}..{max_build}"
    if min_build is not None:
        return f">={min_build}"
    if max_build is not None:
        return f"<={max_build}"
    return "any"


class ProfileValidationError(ValueError):
    """Raised when a `.profile` file is malformed or has circular inheritance."""


@dataclass
class ApplyEntry:
    id: str
    patch: str
    targets: tuple[str, ...]
    scope: str = "wim"
    enabled: bool = True
    options: dict[str, Any] = field(default_factory=dict)
    description: str = ""


@dataclass
class ReplaceEntry:
    id: str
    file: str
    targets: tuple[str, ...]
    scope: str = "wim"
    enabled: bool = True
    description: str = ""
    min_build: int | None = None
    max_build: int | None = None
    arch: str | None = None


@dataclass
class RegistryEntry:
    id: str
    hive: str = "SYSTEM"
    controlsets: tuple[str, ...] = ("ControlSet001", "ControlSet002")
    keys: tuple[str, ...] = ()
    set_dword: dict[str, int] = field(default_factory=dict)
    set_string: dict[str, str] = field(default_factory=dict)
    delete: tuple[str, ...] = ()
    enabled: bool = True
    description: str = ""


@dataclass
class Profile:
    path: Path
    id: str
    title: str
    summary: str = ""
    notes: str = ""
    abstract: bool = False
    order: int = 100
    applies: list[ApplyEntry] = field(default_factory=list)
    replaces: list[ReplaceEntry] = field(default_factory=list)
    registry: list[RegistryEntry] = field(default_factory=list)
    bcd_commands: list[str] = field(default_factory=lambda: list(DEFAULT_BCD_COMMANDS))

    def check_blobs(
        self, blobs_dir: str | Path
    ) -> tuple[list[ReplaceEntry], list[str]]:
        """
        Inspects all enabled `[[replace]]` entries against `blobs_dir`.
        Returns `(missing_entries, invalid_errors)`:
          - `missing_entries`: enabled replacements whose source file is absent.
          - `invalid_errors`: fatal errors on present files (wrong PE build range,
            wrong architecture, unreadable PE/version metadata, or malformed entry).
        """
        blobs_root = Path(blobs_dir)
        missing: list[ReplaceEntry] = []
        invalid: list[str] = []

        for entry in self.replaces:
            if not entry.enabled:
                continue
            if not entry.file:
                invalid.append(
                    f"Replace '{entry.id}' is missing required 'file' attribute."
                )
                continue
            src = blobs_root / entry.file
            if not src.is_file():
                missing.append(entry)
                continue

            if (
                entry.min_build is not None
                or entry.max_build is not None
                or entry.arch is not None
            ):
                build, ver_str, actual_arch = read_pe_blob_info(src)
                if actual_arch is None:
                    invalid.append(
                        f"Replacement file '{entry.file}' for '{entry.id}' is not a valid Windows PE binary."
                    )
                    continue
                if entry.arch and actual_arch != entry.arch:
                    invalid.append(
                        f"Replacement file '{entry.file}' for '{entry.id}' is {actual_arch}, expected {entry.arch}."
                    )
                if entry.min_build is not None or entry.max_build is not None:
                    rng = format_build_range(entry.min_build, entry.max_build)
                    if build is None:
                        invalid.append(
                            f"Replacement file '{entry.file}' for '{entry.id}' has no readable PE file version "
                            f"(required build: {rng})."
                        )
                    elif (entry.min_build is not None and build < entry.min_build) or (
                        entry.max_build is not None and build > entry.max_build
                    ):
                        invalid.append(
                            f"Replacement file '{entry.file}' for '{entry.id}' has build {build} "
                            f"(version {ver_str}), outside the required build range {rng}. "
                            f"Please supply a Windows 11 22H2/23H2 binary (builds {rng})."
                        )

        return (missing, invalid)

    def validate(
        self,
        blobs_dir: str | Path,
        allow_missing: bool = False,
        *,
        quiet_missing: bool = False,
    ) -> bool:
        """
        Fail-fast validation before touching any ISO or WIM:
          - Every enabled `[[apply]]` patch ID must exist in `PATCHER_REGISTRY`.
          - Every enabled `[[replace]]` file must exist in `blobs_dir` (unless
            `allow_missing=True`) and satisfy any `min_build` / `max_build` / `arch`
            constraints (wrong-version or wrong-arch files ALWAYS fail validation).
          - Scopes and BCD commands must be well-formed.
        """
        fatal_errors: list[str] = []
        blobs_root = Path(blobs_dir)

        for entry in self.applies:
            if not entry.enabled:
                continue
            if entry.scope not in ("wim", "iso", "both"):
                fatal_errors.append(
                    f"Apply '{entry.id}' has invalid scope '{entry.scope}' (expected wim, iso, or both)."
                )
            if not entry.targets:
                fatal_errors.append(f"Apply '{entry.id}' specifies no targets.")
            if entry.patch not in PATCHER_REGISTRY:
                fatal_errors.append(
                    f"Apply '{entry.id}' references unknown patch '{entry.patch}'."
                )

        for entry in self.replaces:
            if not entry.enabled:
                continue
            if entry.scope not in ("wim", "iso", "both"):
                fatal_errors.append(
                    f"Replace '{entry.id}' has invalid scope '{entry.scope}' (expected wim, iso, or both)."
                )

        missing_blobs, blob_errors = self.check_blobs(blobs_root)
        fatal_errors.extend(blob_errors)

        for reg in self.registry:
            if not reg.enabled:
                continue
            if reg.hive.upper() not in ("SYSTEM", "SOFTWARE"):
                fatal_errors.append(
                    f"Registry '{reg.id}' has unsupported hive '{reg.hive}' (expected SYSTEM or SOFTWARE)."
                )

        for cmd in self.bcd_commands:
            if not isinstance(cmd, str) or not cmd.strip():
                fatal_errors.append("Invalid or empty BCD command in profile.")

        if fatal_errors:
            print(f"\n[!] PROFILE VALIDATION FAILED ({self.path.name}):")
            for err in fatal_errors:
                print(f"  [-] {err}")
            return False

        if missing_blobs:
            if not quiet_missing:
                print_missing_blobs_warning(self, blobs_root, missing_blobs)
            if allow_missing:
                print(
                    "[!] Continuing without missing replacement DLL(s) (--allow-missing-blobs).\n"
                )
                return True
            return False
        return True


def print_missing_blobs_warning(
    profile: Profile, blobs_dir: str | Path, missing_entries: list[ReplaceEntry]
) -> None:
    """Prints a clear diagnostic when replacement blobs are missing for a profile."""
    blobs_root = Path(blobs_dir)
    if not blobs_root.is_dir():
        print(
            f"\n[!] Replacement blobs folder not found: '{blobs_root}' (profile: {profile.id})"
        )
    else:
        print(
            f"\n[!] Missing replacement DLL(s) in '{blobs_root}' (profile: {profile.id}):"
        )
    for entry in missing_entries:
        details: list[str] = []
        if entry.arch:
            details.append(entry.arch)
        if entry.min_build is not None or entry.max_build is not None:
            details.append(f"build {format_build_range(entry.min_build, entry.max_build)}")
        detail_str = f" ({', '.join(details)})" if details else ""
        target_str = ", ".join(entry.targets)
        print(f"  [-] {entry.file}{detail_str} -> {target_str}")
    print(
        "\n[!] WARNING: You can skip these replacements, but performance will be VERY"
    )
    print(
        "    impacted on CPUs lacking SSE4.1 without them (original 24H2+ WindowsCodecs"
    )
    print(
        "    and msxml6 binaries will fall back to kernel #UD instruction emulation)."
    )


def _norm_targets(raw: Any, ctx: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw.strip().replace("\\", "/"),)
    if isinstance(raw, list) and all(isinstance(x, str) and x.strip() for x in raw):
        return tuple(x.strip().replace("\\", "/") for x in raw)
    raise ProfileValidationError(
        f"{ctx}: 'target'/'targets' must be a string or list of strings"
    )


def _load_profile_recursive(path: Path, stack: list[Path]) -> Profile:
    resolved = path.resolve()
    if resolved in stack:
        chain = " -> ".join(p.name for p in stack + [resolved])
        raise ProfileValidationError(f"Circular profile inheritance detected: {chain}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Profile not found: {resolved}")

    try:
        with open(resolved, "rb") as f:
            raw = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ProfileValidationError(f"{resolved.name}: TOML syntax error: {e}") from e

    ver = raw.get("profile_version", 1)
    if ver != SUPPORTED_PROFILE_VERSION:
        raise ProfileValidationError(
            f"{resolved.name}: unsupported profile_version {ver!r} (expected {SUPPORTED_PROFILE_VERSION})"
        )

    applies_by_id: dict[str, ApplyEntry] = {}
    replaces_by_id: dict[str, ReplaceEntry] = {}
    registry_by_id: dict[str, RegistryEntry] = {}
    bcd_commands: list[str] = list(DEFAULT_BCD_COMMANDS)
    has_parent_bcd = False

    # Merge parent profiles in declared order (device-tree inheritance)
    extends_raw = raw.get("extends")
    parents: list[str] = []
    if isinstance(extends_raw, str):
        parents = [extends_raw]
    elif isinstance(extends_raw, list) and all(isinstance(x, str) for x in extends_raw):
        parents = list(extends_raw)
    elif extends_raw is not None:
        raise ProfileValidationError(
            f"{resolved.name}: 'extends' must be a string or list of strings"
        )

    for parent_rel in parents:
        parent_path = (resolved.parent / parent_rel).resolve()
        parent = _load_profile_recursive(parent_path, stack + [resolved])
        for a in parent.applies:
            applies_by_id[a.id] = ApplyEntry(
                id=a.id,
                patch=a.patch,
                targets=a.targets,
                scope=a.scope,
                enabled=a.enabled,
                options=dict(a.options),
                description=a.description,
            )
        for r in parent.replaces:
            replaces_by_id[r.id] = ReplaceEntry(
                id=r.id,
                file=r.file,
                targets=r.targets,
                scope=r.scope,
                enabled=r.enabled,
                description=r.description,
                min_build=r.min_build,
                max_build=r.max_build,
                arch=r.arch,
            )
        for reg in parent.registry:
            registry_by_id[reg.id] = RegistryEntry(
                id=reg.id,
                hive=reg.hive,
                controlsets=reg.controlsets,
                keys=reg.keys,
                set_dword=dict(reg.set_dword),
                set_string=dict(reg.set_string),
                delete=reg.delete,
                enabled=reg.enabled,
                description=reg.description,
            )
        bcd_commands = list(parent.bcd_commands)
        has_parent_bcd = True

    # Apply / override [[apply]] entries
    for idx, item in enumerate(raw.get("apply", [])):
        ctx = f"{resolved.name}:apply[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = applies_by_id.get(entry_id)
        if existing is not None:
            patch = str(item.get("patch", existing.patch)).strip()
            t_raw = item.get("targets", item.get("target"))
            targets = (
                _norm_targets(t_raw, ctx) if t_raw is not None else existing.targets
            )
            scope = str(item.get("scope", existing.scope)).lower()
            enabled = bool(item.get("enabled", existing.enabled))
            opts = dict(existing.options)
            opts.update(item.get("options", {}))
            desc = str(item.get("description", existing.description)).strip()
        else:
            patch = str(item.get("patch", "")).strip()
            if not patch:
                raise ProfileValidationError(f"{ctx}: missing required 'patch'")
            targets = _norm_targets(item.get("targets", item.get("target")), ctx)
            scope = str(item.get("scope", "wim")).lower()
            enabled = bool(item.get("enabled", True))
            opts = dict(item.get("options", {}))
            desc = str(item.get("description", "")).strip()

        applies_by_id[entry_id] = ApplyEntry(
            id=entry_id,
            patch=patch,
            targets=targets,
            scope=scope,
            enabled=enabled,
            options=opts,
            description=desc,
        )

    # Apply / override [[replace]] entries
    for idx, item in enumerate(raw.get("replace", [])):
        ctx = f"{resolved.name}:replace[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = replaces_by_id.get(entry_id)
        if existing is not None:
            fname = str(item.get("file", existing.file)).strip()
            t_raw = item.get("targets", item.get("target"))
            targets = (
                _norm_targets(t_raw, ctx) if t_raw is not None else existing.targets
            )
            scope = str(item.get("scope", existing.scope)).lower()
            enabled = bool(item.get("enabled", existing.enabled))
            desc = str(item.get("description", existing.description)).strip()
            min_build = (
                int(item["min_build"]) if "min_build" in item else existing.min_build
            )
            max_build = (
                int(item["max_build"]) if "max_build" in item else existing.max_build
            )
            arch = (
                str(item["arch"]).strip().lower()
                if "arch" in item
                else existing.arch
            )
        else:
            fname = str(item.get("file", "")).strip()
            targets = _norm_targets(item.get("targets", item.get("target")), ctx)
            scope = str(item.get("scope", "wim")).lower()
            enabled = bool(item.get("enabled", True))
            desc = str(item.get("description", "")).strip()
            min_build = int(item["min_build"]) if "min_build" in item else None
            max_build = int(item["max_build"]) if "max_build" in item else None
            arch = str(item["arch"]).strip().lower() if "arch" in item else None

        if min_build is not None and max_build is not None and min_build > max_build:
            raise ProfileValidationError(
                f"{ctx}: min_build ({min_build}) cannot be greater than max_build ({max_build})"
            )
        if arch is not None and arch not in ("x86", "x64"):
            raise ProfileValidationError(
                f"{ctx}: unsupported arch {arch!r} (expected 'x86' or 'x64')"
            )

        replaces_by_id[entry_id] = ReplaceEntry(
            id=entry_id,
            file=fname,
            targets=targets,
            scope=scope,
            enabled=enabled,
            description=desc,
            min_build=min_build,
            max_build=max_build,
            arch=arch,
        )

    # Apply / override [[registry]] entries
    for idx, item in enumerate(raw.get("registry", [])):
        ctx = f"{resolved.name}:registry[{idx}]"
        entry_id = str(item.get("id", "")).strip()
        if not entry_id:
            raise ProfileValidationError(f"{ctx}: missing required 'id'")

        existing = registry_by_id.get(entry_id)
        if existing is not None:
            hive = str(item.get("hive", existing.hive)).strip()
            cs = tuple(item.get("controlsets", existing.controlsets))
            keys = tuple(item.get("keys", existing.keys))
            set_dword = dict(existing.set_dword)
            set_dword.update({k: int(v) for k, v in item.get("set_dword", {}).items()})
            set_string = dict(existing.set_string)
            set_string.update(
                {k: str(v) for k, v in item.get("set_string", {}).items()}
            )
            delete = tuple(item.get("delete", existing.delete))
            enabled = bool(item.get("enabled", existing.enabled))
            desc = str(item.get("description", existing.description)).strip()
        else:
            hive = str(item.get("hive", "SYSTEM")).strip()
            cs = tuple(item.get("controlsets", ("ControlSet001", "ControlSet002")))
            keys = tuple(item.get("keys", ()))
            set_dword = {k: int(v) for k, v in item.get("set_dword", {}).items()}
            set_string = {k: str(v) for k, v in item.get("set_string", {}).items()}
            delete = tuple(item.get("delete", ()))
            enabled = bool(item.get("enabled", True))
            desc = str(item.get("description", "")).strip()

        registry_by_id[entry_id] = RegistryEntry(
            id=entry_id,
            hive=hive,
            controlsets=cs,
            keys=keys,
            set_dword=set_dword,
            set_string=set_string,
            delete=delete,
            enabled=enabled,
            description=desc,
        )

    # BCD commands
    bcd_table = raw.get("bcd", {})
    if isinstance(bcd_table, dict):
        if "commands" in bcd_table:
            bcd_commands = [str(c).strip() for c in bcd_table["commands"]]
        elif not has_parent_bcd:
            bcd_commands = list(DEFAULT_BCD_COMMANDS)
        if "extra_commands" in bcd_table:
            bcd_commands.extend(str(c).strip() for c in bcd_table["extra_commands"])

    prof_id = str(raw.get("id", resolved.stem)).strip()
    title = str(raw.get("title", prof_id)).strip()

    return Profile(
        path=resolved,
        id=prof_id,
        title=title,
        summary=str(raw.get("summary", "")).strip(),
        notes=str(raw.get("notes", "")).strip(),
        abstract=bool(raw.get("abstract", False)),
        order=int(raw.get("order", 100)),
        applies=list(applies_by_id.values()),
        replaces=list(replaces_by_id.values()),
        registry=list(registry_by_id.values()),
        bcd_commands=bcd_commands,
    )


def load_profile(path: str | Path) -> Profile:
    """Loads and resolves a `.profile` file (including all `extends` ancestors)."""
    return _load_profile_recursive(Path(path), [])


def discover_profiles(
    profiles_dir: str | Path, *, include_abstract: bool = False
) -> list[Profile]:
    """Discovers all `.profile` files in `profiles_dir`, sorted by `(order, id)`."""
    root = Path(profiles_dir)
    if not root.is_dir():
        return []
    found: list[Profile] = []
    for p in sorted(root.glob("*.profile")):
        prof = load_profile(p)
        if prof.abstract and not include_abstract:
            continue
        found.append(prof)
    found.sort(key=lambda pr: (pr.order, pr.id))
    return found


def resolve_profile_path(name_or_path: str, profiles_dir: str | Path) -> Path:
    """Resolves either an explicit `.profile` file path or a short profile ID/stem."""
    cand = Path(name_or_path)
    if cand.is_file():
        return cand.resolve()
    pdir = Path(profiles_dir)
    for trial in (pdir / name_or_path, pdir / f"{name_or_path}.profile"):
        if trial.is_file():
            return trial.resolve()
    raise FileNotFoundError(
        f"Profile '{name_or_path}' not found (checked path and '{pdir}')."
    )
