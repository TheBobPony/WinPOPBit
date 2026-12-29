"""
WinPOPBit Post-Update Repair & Dedicated Recovery Environment (`repair.wim`).

Allows non-technical users to recover a WinPOPBit-patched Windows installation
after Windows Update replaces `ntoskrnl.exe`, `winload.*`, `provtool.exe`, or
SSE4.1-affected DLLs (`WindowsCodecs.dll`, `msxml6.dll`):

  1. During `winpopbit build`, a dedicated, self-contained patched recovery WIM
     is placed in a hidden/system folder at `C:\\Windows\\WinPOPBit\\repair.wim`
     (separate from `Winre.wim`, so cumulative / SafeOS updates will not
     overwrite it, and kept off the `C:\\` root so users cannot accidentally
     delete it). The saved `config.json`, cached 22H2/23H2 `blobs\\`, patches,
     profiles, and WinPOPBit runtime are sealed directly *inside* `repair.wim`
     at `X:\\WinPOPBit\\`.
  2. `Windows\\Setup\\Scripts\\SetupComplete.cmd` registers a
     `"WinPOPBit Update Repair"` entry on the Windows boot menu.
  3. When Windows Update breaks boot (or degrades performance by replacing
     22H2/23H2 DLLs), the user picks `"WinPOPBit Update Repair"` from the boot
     menu and presses Enter — no USB drive, no Command Prompt, and no flags.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import shutil
import string
import subprocess
import sys
import urllib.request
import zipfile
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .core.engine import apply_popf_batch_to_file
from .core.profile import (
    Profile,
    RegistryEntry,
    load_profile,
    read_pe_blob_info,
    resolve_profile_path,
)
from .patchers import PATCHER_REGISTRY
from .utils import (
    clear_readonly,
    force_remove_tree,
    get_app_dir,
    take_ownership_and_grant,
    urlopen_verified,
)
from .wimlib import run_wimlib

REPAIR_DIR_NAME = "WinPOPBit"
# Protected hidden+system directory on the OS drive (keeps C:\ root clean)
REPAIR_OS_REL_DIR = Path("Windows") / REPAIR_DIR_NAME
REPAIR_OS_WIN_PATH = f"\\Windows\\{REPAIR_DIR_NAME}"
REPAIR_CONFIG_FILENAME = "config.json"
REPAIR_SCHEMA_VERSION = 1

# Well-known BCD ramdisk options identifier; the OS loader GUID is generated
# dynamically by `bcdedit /create /application osloader` and persisted in
# `C:\Windows\WinPOPBit\bcd_guid.txt` for idempotent re-registration.
REPAIR_RAMDISK_ID = "{ramdiskoptions}"
REPAIR_GUID_FILENAME = "bcd_guid.txt"
REPAIR_ENTRY_TITLE = "WinPOPBit Update Repair"

PYTHON_EMBED_VERSION = "3.11.9"
PYTHON_EMBED_URL = (
    f"https://www.python.org/ftp/python/{PYTHON_EMBED_VERSION}/"
    f"python-{PYTHON_EMBED_VERSION}-embed-amd64.zip"
)


@dataclass
class DiscoveredWindows:
    root: Path  # e.g. Path("D:/")
    windows_dir: Path  # e.g. Path("D:/Windows")
    ntoskrnl_path: Path
    build_number: int | None
    version_str: str | None
    arch: str | None
    config_path: Path | None
    config: dict[str, Any] | None

    @property
    def has_config(self) -> bool:
        return self.config is not None

    @property
    def profile_id(self) -> str | None:
        if self.config:
            return self.config.get("profile_id")
        return None


@dataclass
class RepairResult:
    target_root: Path
    profile_id: str
    backup_dir: Path | None = None
    patched_files: list[str] = field(default_factory=list)
    already_patched_files: list[str] = field(default_factory=list)
    restored_blobs: list[str] = field(default_factory=list)
    unchanged_blobs: list[str] = field(default_factory=list)
    skipped_blobs: list[str] = field(default_factory=list)
    registry_applied: bool = False
    bcd_updated: bool = False
    errors: list[str] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return len(self.errors) == 0


def is_winpe() -> bool:
    """Returns True when running inside Windows PE / WinRE (typically X:\\)."""
    sys_drive = os.environ.get("SystemDrive", "").upper()
    if sys_drive == "X:":
        return True
    if os.path.isfile(r"X:\Windows\System32\wpeinit.exe"):
        return True
    return False


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def extract_profile_options(profile: Profile) -> dict[str, Any]:
    """Extracts the effective build override options from a resolved Profile."""
    opts: dict[str, Any] = {}
    for entry in profile.applies:
        if entry.patch in ("ntoskrnl.legacy_24h2", "ntoskrnl.legacy_timer"):
            if "timer" in entry.options:
                opts["timer"] = entry.options["timer"]
        if entry.patch in ("ntoskrnl.legacy_24h2", "ntoskrnl.cx16", "winload.prefetchw"):
            if "prefetchw" in entry.options and "prefetchw" not in opts:
                opts["prefetchw"] = entry.options["prefetchw"]
        if entry.patch == "shared.early_bugcheck":
            opts["early_bugcheck"] = bool(entry.enabled)
    return opts


def build_repair_config(
    profile: Profile,
    *,
    allow_missing_blobs: bool = False,
    cached_blobs: list[str] | None = None,
) -> dict[str, Any]:
    """Builds the JSON-serializable manifest saved to `WinPOPBit\\config.json`."""
    return {
        "schema_version": REPAIR_SCHEMA_VERSION,
        "profile_id": profile.id,
        "profile_file": profile.path.name,
        "options": extract_profile_options(profile),
        "allow_missing_blobs": bool(allow_missing_blobs),
        "blobs": list(cached_blobs or []),
        "created_utc": datetime.datetime.now(datetime.timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ),
    }


def write_repair_config(dest_path: str | Path, config: dict[str, Any]) -> Path:
    out = Path(dest_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
    return out


def load_repair_config(config_path: str | Path) -> dict[str, Any] | None:
    p = Path(config_path)
    if not p.is_file():
        return None
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(data, dict) and data.get("profile_id"):
            return data
    except Exception:
        pass
    return None


def _resolve_target_and_embedded_config(
    target_root: Path, app_dir: str | Path | None = None
) -> tuple[Path | None, dict[str, Any] | None]:
    """
    Finds `config.json` for a target Windows installation:
      1. Sealed inside the running recovery WIM (`X:\\WinPOPBit\\config.json`) when in WinPE
      2. Protected OS folder (`<target>\\Windows\\WinPOPBit\\config.json`)
      3. Legacy root folder (`<target>\\WinPOPBit\\config.json`)
      4. Running app dir (`<app_dir>\\config.json`)
    """
    app_root = Path(app_dir) if app_dir is not None else Path(get_app_dir())
    candidates: list[Path] = []
    if is_winpe():
        candidates.append(app_root / REPAIR_CONFIG_FILENAME)
    candidates.extend(
        [
            target_root / REPAIR_OS_REL_DIR / REPAIR_CONFIG_FILENAME,
            target_root / REPAIR_DIR_NAME / REPAIR_CONFIG_FILENAME,
            app_root / REPAIR_CONFIG_FILENAME,
        ]
    )
    seen: set[Path] = set()
    for cand in candidates:
        if cand in seen:
            continue
        seen.add(cand)
        cfg = load_repair_config(cand)
        if cfg is not None:
            return (cand, cfg)
    return (None, None)


def discover_windows_installations(
    extra_roots: list[str | Path] | None = None,
    *,
    app_dir: str | Path | None = None,
) -> list[DiscoveredWindows]:
    """
    Scans mounted Windows drive letters (C:..Z:, excluding WinPE's X: RAM disk)
    for Windows installations (`<drive>:\\Windows\\System32\\ntoskrnl.exe`).
    Installations with WinPOPBit recovery files or `config.json` are listed first.
    """
    candidates: list[Path] = []
    if extra_roots:
        for r in extra_roots:
            candidates.append(Path(r))
    else:
        for letter in string.ascii_uppercase:
            if letter in ("A", "B", "X"):
                continue
            root = Path(f"{letter}:\\")
            try:
                if root.exists():
                    candidates.append(root)
            except OSError:
                continue

    found: list[DiscoveredWindows] = []
    for root in candidates:
        win_dir = root / "Windows"
        ntoskrnl = win_dir / "System32" / "ntoskrnl.exe"
        try:
            if not ntoskrnl.is_file():
                continue
        except OSError:
            continue

        build_num, ver_str, arch = read_pe_blob_info(ntoskrnl)
        has_wim = (root / REPAIR_OS_REL_DIR / "repair.wim").is_file() or (
            root / REPAIR_DIR_NAME / "recovery" / "repair.wim"
        ).is_file()
        cfg_path, cfg = _resolve_target_and_embedded_config(root, app_dir=app_dir)
        # Only attach embedded WinPE config automatically if this volume has repair.wim
        # (or if no volume-specific config exists and we're in WinPE).
        if cfg is not None and not has_wim and cfg_path is not None:
            try:
                cfg_on_target = cfg_path.resolve().is_relative_to(root.resolve())
            except Exception:
                cfg_on_target = False
            if not cfg_on_target and not is_winpe():
                cfg_path, cfg = (None, None)

        found.append(
            DiscoveredWindows(
                root=root,
                windows_dir=win_dir,
                ntoskrnl_path=ntoskrnl,
                build_number=build_num,
                version_str=ver_str,
                arch=arch,
                config_path=cfg_path,
                config=cfg,
            )
        )

    def _sort_key(item: DiscoveredWindows) -> tuple[int, int, str]:
        has_local = (
            (item.root / REPAIR_OS_REL_DIR / "repair.wim").is_file()
            or (item.root / REPAIR_OS_REL_DIR / REPAIR_CONFIG_FILENAME).is_file()
            or (item.root / REPAIR_DIR_NAME / REPAIR_CONFIG_FILENAME).is_file()
        )
        return (0 if has_local else 1, 0 if item.has_config else 1, str(item.root).upper())

    found.sort(key=_sort_key)
    return found


def _normalize_target_root(target: str | Path) -> Path:
    """Accepts either a drive/root (`D:\\`) or a Windows dir (`D:\\Windows`)."""
    p = Path(target).resolve()
    if p.name.lower() == "windows" and (p / "System32" / "ntoskrnl.exe").is_file():
        return p.parent
    return p


def _backup_file(src: Path, target_root: Path, backup_dir: Path) -> None:
    try:
        rel = src.resolve().relative_to(target_root.resolve())
    except ValueError:
        rel = Path(src.name)
    dst = backup_dir / rel
    if dst.exists():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)


def _atomic_replace_system_file(src_tmp: Path, dest: Path) -> None:
    """
    Replaces a Windows system file atomically (breaking WinSxS hardlinks so
    future CBS servicing doesn't see corrupted hardlinked store entries).
    """
    clear_readonly(str(dest))
    take_ownership_and_grant(str(dest))
    os.replace(str(src_tmp), str(dest))


def _is_live_windows_target(target_root: Path) -> bool:
    sys_root = os.environ.get("SystemRoot", "")
    if not sys_root:
        return False
    try:
        return (target_root / "Windows").resolve() == Path(sys_root).resolve()
    except OSError:
        return False


def _apply_offline_registry_to_target(
    target_root: Path, registry_entries: list[RegistryEntry]
) -> bool:
    enabled = [r for r in registry_entries if r.enabled]
    if not enabled:
        return False

    by_hive: dict[str, list[RegistryEntry]] = defaultdict(list)
    for reg in enabled:
        by_hive[reg.hive.upper()].append(reg)

    applied_any = False
    for hive_name, entries in by_hive.items():
        hive_path = target_root / "Windows" / "System32" / "config" / hive_name
        if not hive_path.is_file():
            continue

        mount_key = f"HKLM\\WinPOPBit_Repair_{hive_name}"
        subprocess.run(
            ["reg.exe", "unload", mount_key],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        res = subprocess.run(
            ["reg.exe", "load", mount_key, str(hive_path)],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if res.returncode != 0:
            err_msg = ((res.stderr or "") + (res.stdout or "")).strip()
            print(
                f"  [-] Warning: Could not load offline {hive_name} hive ({err_msg})."
            )
            continue

        try:
            for entry in entries:
                label = entry.description or entry.id
                print(f"  [+] Applying offline registry tweak ({hive_name}): {label}...")
                prefixes = entry.controlsets if entry.controlsets else ("",)
                for prefix in prefixes:
                    for subkey in entry.keys:
                        rel_key = f"{prefix}\\{subkey}" if prefix else subkey
                        full_key = f"{mount_key}\\{rel_key}"
                        for val_name, val_int in entry.set_dword.items():
                            subprocess.run(
                                [
                                    "reg.exe",
                                    "add",
                                    full_key,
                                    "/v",
                                    val_name,
                                    "/t",
                                    "REG_DWORD",
                                    "/d",
                                    str(val_int),
                                    "/f",
                                ],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                        for val_name, val_str in entry.set_string.items():
                            subprocess.run(
                                [
                                    "reg.exe",
                                    "add",
                                    full_key,
                                    "/v",
                                    val_name,
                                    "/t",
                                    "REG_SZ",
                                    "/d",
                                    val_str,
                                    "/f",
                                ],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                        for val_name in entry.delete:
                            subprocess.run(
                                [
                                    "reg.exe",
                                    "delete",
                                    full_key,
                                    "/v",
                                    val_name,
                                    "/f",
                                ],
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL,
                            )
                applied_any = True
        finally:
            subprocess.run(
                ["reg.exe", "unload", mount_key],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
    return applied_any


def _find_bcd_store_args(bcdedit: str, target_root: Path) -> list[str]:
    """
    Returns `[]` when the default system BCD store is accessible via `bcdedit`,
    or `["/store", "<path>"]` when running offline from WinPE/USB where the
    default BCD store is absent.
    """
    try:
        probe = subprocess.run(
            [bcdedit, "/enum", "{bootmgr}"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0:
            return []
    except OSError:
        return []

    roots: list[Path] = [target_root]
    for letter in string.ascii_uppercase:
        if letter in ("A", "B", "X"):
            continue
        cand = Path(f"{letter}:\\")
        if cand != target_root:
            roots.append(cand)

    for root in roots:
        for rel in (r"Boot\BCD", r"EFI\Microsoft\Boot\BCD"):
            bcd_file = root / rel
            try:
                if bcd_file.is_file():
                    return ["/store", str(bcd_file)]
            except OSError:
                continue
    return []


def restore_system_bcd(
    profile: Profile,
    target_root: Path,
    *,
    register_recovery_entry: bool = True,
) -> bool:
    """
    Restores required BCD settings (`nointegritychecks Yes`, `bootmenupolicy legacy`,
    profile BCD commands) on the active system BCD store (or offline `\\Boot\\BCD`
    when booted from USB) and re-ensures the `WinPOPBit Update Repair` recovery
    entry is present.
    """
    bcdedit = shutil.which("bcdedit.exe") or "bcdedit.exe"
    store_args = _find_bcd_store_args(bcdedit, target_root)

    cmds: list[list[str]] = [
        [bcdedit, *store_args, "/set", "{bootloadersettings}", "nointegritychecks", "Yes"],
        [bcdedit, *store_args, "/set", "{default}", "nointegritychecks", "Yes"],
        [bcdedit, *store_args, "/set", "{default}", "bootmenupolicy", "legacy"],
    ]
    for raw_cmd in profile.bcd_commands:
        parts = raw_cmd.split()
        if parts:
            cmds.append([bcdedit, *store_args] + parts)

    any_ok = False
    for cmd in cmds:
        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, errors="replace"
            )
            if res.returncode == 0:
                any_ok = True
        except OSError:
            return False

    # Re-register the dedicated recovery entry if repair.wim + boot.sdi exist on target
    if register_recovery_entry:
        drive_str = os.path.splitdrive(str(target_root))[0]
        rec_dir = target_root / REPAIR_OS_REL_DIR
        wim_file = rec_dir / "repair.wim"
        sdi_file = rec_dir / "boot.sdi"
        if drive_str and wim_file.is_file() and sdi_file.is_file():
            _ensure_recovery_bcd_entry(bcdedit, drive_str, target_root, store_args)

    return any_ok


def _find_existing_recovery_guid(
    bcdedit: str, s_args: list[str], guid_file: Path
) -> str | None:
    """Finds an existing `WinPOPBit Update Repair` loader GUID in BCD."""
    if guid_file.is_file():
        saved = guid_file.read_text(encoding="utf-8", errors="replace").strip()
        if saved.startswith("{") and saved.endswith("}"):
            chk = subprocess.run(
                [bcdedit, *s_args, "/enum", saved],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            if chk.returncode == 0:
                return saved

    # Fallback: scan `bcdedit /enum /v` for description == REPAIR_ENTRY_TITLE
    try:
        res = subprocess.run(
            [bcdedit, *s_args, "/enum", "/v"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        cur_id: str | None = None
        for line in (res.stdout or "").splitlines():
            s = line.strip()
            low = s.lower()
            if low.startswith("identifier") and "{" in s and "}" in s:
                cur_id = s[s.index("{") : s.index("}") + 1]
            elif low.startswith("description") and REPAIR_ENTRY_TITLE.lower() in low:
                if cur_id:
                    return cur_id
    except OSError:
        pass
    return None


def _ensure_recovery_bcd_entry(
    bcdedit: str,
    drive_str: str,
    target_root: Path,
    store_args: list[str] | None = None,
) -> None:
    """Idempotently creates/updates the WinPOPBit Update Repair BCD boot entry."""
    s_args = list(store_args or [])
    guid_file = target_root / REPAIR_OS_REL_DIR / REPAIR_GUID_FILENAME

    # Detect UEFI vs Legacy BIOS from {default} loader path
    winload_path = r"\Windows\System32\boot\winload.exe"
    try:
        enum_def = subprocess.run(
            [bcdedit, *s_args, "/enum", "{default}"],
            capture_output=True,
            text=True,
            errors="replace",
        )
        if "winload.efi" in (enum_def.stdout or "").lower():
            winload_path = r"\Windows\System32\boot\winload.efi"
    except OSError:
        pass

    check_sdi = subprocess.run(
        [bcdedit, *s_args, "/enum", REPAIR_RAMDISK_ID],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    if check_sdi.returncode != 0:
        subprocess.run(
            [bcdedit, *s_args, "/create", REPAIR_RAMDISK_ID],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

    ldr_guid = _find_existing_recovery_guid(bcdedit, s_args, guid_file)
    if not ldr_guid:
        create_res = subprocess.run(
            [
                bcdedit,
                *s_args,
                "/create",
                "/d",
                REPAIR_ENTRY_TITLE,
                "/application",
                "osloader",
            ],
            capture_output=True,
            text=True,
            errors="replace",
        )
        out = create_res.stdout or ""
        if "{" in out and "}" in out:
            ldr_guid = out[out.index("{") : out.index("}") + 1]

    if not ldr_guid:
        return

    try:
        guid_file.parent.mkdir(parents=True, exist_ok=True)
        guid_file.write_text(ldr_guid + "\n", encoding="ascii")
    except OSError:
        pass

    ramdisk_spec = (
        f"ramdisk=[{drive_str}]{REPAIR_OS_WIN_PATH}\\repair.wim,"
        f"{REPAIR_RAMDISK_ID}"
    )
    sdi_path = f"{REPAIR_OS_WIN_PATH}\\boot.sdi"
    for cmd in (
        [bcdedit, *s_args, "/set", REPAIR_RAMDISK_ID, "ramdisksdidevice", f"partition={drive_str}"],
        [bcdedit, *s_args, "/set", REPAIR_RAMDISK_ID, "ramdisksdipath", sdi_path],
        [bcdedit, *s_args, "/set", ldr_guid, "device", ramdisk_spec],
        [bcdedit, *s_args, "/set", ldr_guid, "osdevice", ramdisk_spec],
        [bcdedit, *s_args, "/set", ldr_guid, "path", winload_path],
        [bcdedit, *s_args, "/set", ldr_guid, "systemroot", r"\Windows"],
        [bcdedit, *s_args, "/set", ldr_guid, "detecthal", "Yes"],
        [bcdedit, *s_args, "/set", ldr_guid, "winpe", "Yes"],
        [bcdedit, *s_args, "/set", ldr_guid, "nointegritychecks", "Yes"],
        [bcdedit, *s_args, "/set", ldr_guid, "nx", "OptIn"],
        [bcdedit, *s_args, "/set", "{bootmgr}", "displaybootmenu", "Yes"],
        [bcdedit, *s_args, "/displayorder", ldr_guid, "/addlast"],
        [bcdedit, *s_args, "/timeout", "5"],
    ):
        subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def repair_installation(
    target: str | Path,
    *,
    profiles_dir: str | Path,
    profile_override: str | None = None,
    blobs_dir_override: str | Path | None = None,
    timer_override: str | None = None,
    prefetchw_override: str | None = None,
    early_bugcheck_override: bool | None = None,
    apply_overrides_fn=None,
    skip_bcd: bool = False,
    skip_registry: bool = False,
    offline_symbols: bool | None = None,
    backup: bool = True,
) -> RepairResult:
    """
    Repatches an existing Windows installation (offline in WinRE/WinPE or on a
    mounted drive) after Windows Update replaces system files.
    """
    target_root = _normalize_target_root(target)
    ntoskrnl = target_root / "Windows" / "System32" / "ntoskrnl.exe"
    if not ntoskrnl.is_file():
        res = RepairResult(target_root=target_root, profile_id="unknown")
        res.errors.append(f"No Windows installation found at '{target_root}'.")
        return res

    app_root = Path(get_app_dir())
    _cfg_path, saved_cfg = _resolve_target_and_embedded_config(
        target_root, app_dir=app_root
    )
    saved_opts = (saved_cfg or {}).get("options", {}) if saved_cfg else {}

    profile_name = (
        profile_override
        or (saved_cfg.get("profile_id") if saved_cfg else None)
        or "win11_sse42"
    )
    profile_path = resolve_profile_path(profile_name, profiles_dir)
    profile = load_profile(profile_path)

    eff_timer = timer_override if timer_override is not None else saved_opts.get("timer")
    eff_prefetchw = (
        prefetchw_override
        if prefetchw_override is not None
        else saved_opts.get("prefetchw")
    )
    eff_eb = (
        early_bugcheck_override
        if early_bugcheck_override is not None
        else saved_opts.get("early_bugcheck")
    )
    if apply_overrides_fn is not None:
        apply_overrides_fn(
            profile,
            timer=eff_timer,
            prefetchw=eff_prefetchw,
            early_bugcheck=eff_eb,
        )

    # Resolve cached blobs directory:
    #   1. Explicit --blobs-dir override
    #   2. Sealed inside repair.wim (X:\WinPOPBit\blobs) when running in WinPE
    #   3. Protected OS folder (<target>\Windows\WinPOPBit\blobs)
    #   4. Legacy root folder (<target>\WinPOPBit\blobs)
    #   5. App directory (<app_dir>\blobs)
    if blobs_dir_override:
        blobs_root = Path(blobs_dir_override)
    elif is_winpe() and (app_root / "blobs").is_dir():
        blobs_root = app_root / "blobs"
    elif (target_root / REPAIR_OS_REL_DIR / "blobs").is_dir():
        blobs_root = target_root / REPAIR_OS_REL_DIR / "blobs"
    elif (target_root / REPAIR_DIR_NAME / "blobs").is_dir():
        blobs_root = target_root / REPAIR_DIR_NAME / "blobs"
    else:
        blobs_root = app_root / "blobs"

    result = RepairResult(target_root=target_root, profile_id=profile.id)

    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    backup_dir = target_root / REPAIR_OS_REL_DIR / "backups" / ts if backup else None
    result.backup_dir = backup_dir

    use_offline_no_syms = is_winpe() if offline_symbols is None else offline_symbols

    print("\n" + "=" * 70)
    print(f"WinPOPBit Repair  ->  {target_root}  (profile: {profile.id})")
    print(f"  Cached blobs: {blobs_root}")
    if backup_dir:
        print(f"  Backups dir:  {backup_dir}")
    print("=" * 70)

    # 1. Batch & re-apply WIM-scoped [[apply]] patches
    wim_applies = [
        a for a in profile.applies if a.enabled and a.scope in ("wim", "both")
    ]
    file_batches: dict[Path, list[tuple[str, str, dict]]] = defaultdict(list)
    target_order: list[Path] = []
    seen_inodes: set[tuple] = set()

    for entry in wim_applies:
        handler = PATCHER_REGISTRY.get(entry.patch)
        if handler is None:
            result.errors.append(
                f"Unregistered patch '{entry.patch}' for '{entry.id}'."
            )
            continue
        for rel_t in entry.targets:
            full_path = target_root / Path(rel_t.replace("/", os.sep).lstrip("\\/"))
            if not full_path.is_file():
                continue
            st = full_path.stat()
            spec = getattr(handler, "__popf_spec__", None)
            dedup_id = spec.id if spec is not None else entry.patch
            inode_key = (st.st_dev, st.st_ino, dedup_id) if st.st_ino else None
            if inode_key and inode_key in seen_inodes:
                continue
            if inode_key:
                seen_inodes.add(inode_key)
            if full_path not in file_batches:
                target_order.append(full_path)
            opts = dict(entry.options)
            if use_offline_no_syms and entry.patch in (
                "ntoskrnl.legacy_24h2",
                "ntoskrnl.cx16",
                "ntoskrnl.legacy_timer",
            ):
                opts["use_symbols"] = False
            file_batches[full_path].append((entry.id, entry.patch, opts))

    for full_path in target_order:
        items = file_batches[full_path]
        rel_disp = str(full_path.relative_to(target_root)).replace("\\", "/")
        orig_hash = _sha256_file(full_path)
        tmp_out = full_path.with_name(full_path.name + ".wpop.tmp")

        try:
            popf_batch = []
            custom_items = []
            for entry_id, patch_name, opts in items:
                handler = PATCHER_REGISTRY[patch_name]
                spec = getattr(handler, "__popf_spec__", None)
                if spec is not None:
                    popf_batch.append((spec, opts))
                else:
                    custom_items.append((entry_id, patch_name, handler, opts))

            shutil.copy2(full_path, tmp_out)

            if popf_batch:
                names = ", ".join(s.id for s, _ in popf_batch)
                print(f"\n[*] Checking / patching [{names}] on {rel_disp}...")
                if not apply_popf_batch_to_file(str(tmp_out), str(tmp_out), popf_batch):
                    result.errors.append(
                        f"Patch batch [{names}] failed on '{rel_disp}'."
                    )
                    continue

            custom_failed = False
            for entry_id, patch_name, handler, opts in custom_items:
                print(f"\n[*] Running '{patch_name}' on {rel_disp}...")
                if not handler(str(tmp_out), str(tmp_out), **opts):
                    result.errors.append(
                        f"Patch handler '{patch_name}' failed on '{rel_disp}'."
                    )
                    custom_failed = True
                    break
            if custom_failed:
                continue

            new_hash = _sha256_file(tmp_out)
            if new_hash == orig_hash:
                print(f"  [=] Already patched (no changes needed): {rel_disp}")
                result.already_patched_files.append(rel_disp)
            else:
                if backup_dir is not None:
                    _backup_file(full_path, target_root, backup_dir)
                _atomic_replace_system_file(tmp_out, full_path)
                print(f"  [+] Repatched: {rel_disp}")
                result.patched_files.append(rel_disp)
        except Exception as e:
            result.errors.append(f"Error patching '{rel_disp}': {e}")
        finally:
            if tmp_out.exists():
                try:
                    tmp_out.unlink()
                except OSError:
                    pass

    # 2. Restore validated [[replace]] DLL blobs (if present and valid 22621..25398)
    wim_replaces = [
        r for r in profile.replaces if r.enabled and r.scope in ("wim", "both")
    ]
    if wim_replaces:
        print("\n[*] Checking replacement DLLs...")
        missing_blobs, blob_errors = profile.check_blobs(blobs_root)
        missing_ids = {m.id for m in missing_blobs}
        if blob_errors:
            for err in blob_errors:
                print(f"  [-] Invalid cached blob (skipping): {err}")
                result.errors.append(err)

        for entry in wim_replaces:
            if entry.id in missing_ids:
                print(
                    f"  [-] Cached blob '{entry.file}' not found in '{blobs_root}'; skipping."
                )
                result.skipped_blobs.append(entry.file)
                continue
            blob_src = blobs_root / entry.file
            if not blob_src.is_file():
                result.skipped_blobs.append(entry.file)
                continue
            # Double-check build/arch constraint before touching the system DLL
            if entry.min_build is not None or entry.max_build is not None or entry.arch:
                bld, _ver, arch = read_pe_blob_info(blob_src)
                if arch is None or (entry.arch and arch != entry.arch):
                    continue
                if bld is None:
                    continue
                if entry.min_build is not None and bld < entry.min_build:
                    continue
                if entry.max_build is not None and bld > entry.max_build:
                    continue

            blob_hash = _sha256_file(blob_src)
            for rel_t in entry.targets:
                dest = target_root / Path(rel_t.replace("/", os.sep).lstrip("\\/"))
                if not dest.is_file():
                    continue
                rel_disp = str(dest.relative_to(target_root)).replace("\\", "/")
                if _sha256_file(dest) == blob_hash:
                    print(f"  [=] Already using replacement blob: {rel_disp}")
                    result.unchanged_blobs.append(rel_disp)
                    continue
                tmp_dll = dest.with_name(dest.name + ".wpop.tmp")
                try:
                    if backup_dir is not None:
                        _backup_file(dest, target_root, backup_dir)
                    shutil.copy2(blob_src, tmp_dll)
                    _atomic_replace_system_file(tmp_dll, dest)
                    print(f"  [+] Restored {entry.file} -> {rel_disp}")
                    result.restored_blobs.append(rel_disp)
                except Exception as e:
                    result.errors.append(f"Failed restoring '{rel_disp}': {e}")
                finally:
                    if tmp_dll.exists():
                        try:
                            tmp_dll.unlink()
                        except OSError:
                            pass

    # 3. Offline registry tweaks (only when target is NOT the live running OS)
    if not skip_registry and not _is_live_windows_target(target_root):
        result.registry_applied = _apply_offline_registry_to_target(
            target_root, profile.registry
        )

    # 4. Restore BCD settings (nointegritychecks + legacy boot menu + recovery entry)
    if not skip_bcd:
        print("\n[*] Verifying boot configuration (BCD)...")
        result.bcd_updated = restore_system_bcd(profile, target_root)
        if result.bcd_updated:
            print("  [+] BCD settings verified (nointegritychecks + legacy boot menu).")
        else:
            print("  [-] Notice: Could not update system BCD (may require WinRE/Admin).")

    return result


# =============================================================================
# Dedicated Recovery Image Builder (called during `winpopbit build`)
# =============================================================================


def ensure_python_embed(tools_dir: str | Path) -> Path | None:
    """
    Ensures the official Windows x64 Python embeddable package (~10 MB) is
    cached under `tools/python-embed/` so source-mode ISO builds can embed a
    self-contained `winpopbit repair` runtime inside `repair.wim`.
    """
    embed_dir = Path(tools_dir) / "python-embed"
    python_exe = embed_dir / "python.exe"
    if python_exe.is_file():
        return embed_dir

    embed_dir.mkdir(parents=True, exist_ok=True)
    zip_path = embed_dir / f"python-{PYTHON_EMBED_VERSION}-embed-amd64.zip"
    print(
        f"[*] Downloading portable Python {PYTHON_EMBED_VERSION} embeddable runtime (~10 MB) for WinPOPBit Recovery..."
    )
    req = urllib.request.Request(
        PYTHON_EMBED_URL, headers={"User-Agent": "WinPOPBit"}
    )
    try:
        with urlopen_verified(req, timeout=60) as resp, open(zip_path, "wb") as f:
            f.write(resp.read())
        with zipfile.ZipFile(zip_path, "r") as zf:
            zf.extractall(embed_dir)
        zip_path.unlink(missing_ok=True)
        if python_exe.is_file():
            print(f"[+] Cached portable Python runtime in: {embed_dir}")
            return embed_dir
    except Exception as e:
        print(f"[-] Warning: Could not download Python embeddable runtime: {e}")
        zip_path.unlink(missing_ok=True)
    return None


def _find_frozen_winpopbit_exe(app_dir: Path) -> Path | None:
    """Returns path to standalone winpopbit.exe if running frozen or prebuilt."""
    if getattr(sys, "frozen", False) or "__compiled__" in globals():
        try:
            orig = getattr(__compiled__, "original_argv0", None)
            if orig and os.path.isfile(orig):
                return Path(orig).resolve()
        except NameError:
            pass
        exe = Path(sys.executable).resolve()
        if exe.is_file() and exe.name.lower().startswith("winpopbit"):
            return exe
    for cand in (app_dir / "winpopbit.exe", app_dir / "dist" / "winpopbit.exe"):
        if cand.is_file():
            return cand.resolve()
    return None


def stage_winpe_runtime(dest_dir: str | Path, app_dir: str | Path) -> str:
    """
    Stages a self-contained WinPOPBit runtime into `dest_dir` (which becomes
    `X:\\WinPOPBit` inside `repair.wim`).

    Returns the command line fragment used inside `run_repair.cmd` to invoke
    WinPOPBit (either `"%~dp0winpopbit.exe"` or `"%~dp0python\\python.exe" "%~dp0winpopbit.py"`).
    """
    dst = Path(dest_dir)
    app = Path(app_dir)
    if dst.exists():
        force_remove_tree(str(dst))
    dst.mkdir(parents=True, exist_ok=True)

    # Always copy declarative patches & profiles
    for folder in ("patches", "profiles"):
        src_folder = app / folder
        if src_folder.is_dir():
            shutil.copytree(
                src_folder,
                dst / folder,
                ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
            )

    frozen_exe = _find_frozen_winpopbit_exe(app)
    if frozen_exe is not None:
        shutil.copy2(frozen_exe, dst / "winpopbit.exe")
        return '"%~dp0winpopbit.exe"'

    # Source-mode fallback: embed Python 3.11 embeddable + pefile + capstone + src/
    embed_dir = ensure_python_embed(app / "tools")
    if embed_dir is None:
        raise RuntimeError(
            "Unable to prepare WinPOPBit recovery runtime (neither winpopbit.exe "
            "nor downloadable python-embed is available). Pass --no-recovery to skip."
        )

    py_dst = dst / "python"
    shutil.copytree(embed_dir, py_dst)

    # Configure python311._pth so `..` (X:\WinPOPBit) and Lib\site-packages are importable
    pth_files = list(py_dst.glob("python*._pth"))
    pth_path = pth_files[0] if pth_files else (py_dst / "python311._pth")
    zip_name = next((p.name for p in py_dst.glob("python*.zip")), "python311.zip")
    pth_path.write_text(
        f"{zip_name}\n.\n..\nLib\\site-packages\nimport site\n",
        encoding="utf-8",
    )

    site_dst = py_dst / "Lib" / "site-packages"
    site_dst.mkdir(parents=True, exist_ok=True)

    import capstone
    import pefile

    pefile_src = Path(pefile.__file__).resolve()
    shutil.copy2(pefile_src, site_dst / "pefile.py")

    # pefile depends on its sibling `ordlookup` package (and optional peutils.py)
    pefile_site = pefile_src.parent
    ordlookup_src = pefile_site / "ordlookup"
    if ordlookup_src.is_dir():
        shutil.copytree(
            ordlookup_src,
            site_dst / "ordlookup",
            ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
        )
    peutils_src = pefile_site / "peutils.py"
    if peutils_src.is_file():
        shutil.copy2(peutils_src, site_dst / "peutils.py")

    capstone_src = Path(capstone.__file__).resolve().parent
    shutil.copytree(
        capstone_src,
        site_dst / "capstone",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )

    shutil.copy2(app / "winpopbit.py", dst / "winpopbit.py")
    shutil.copytree(
        app / "src",
        dst / "src",
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo"),
    )
    return '"%~dp0python\\python.exe" "%~dp0winpopbit.py"'


def render_run_repair_cmd(invoke_cmd: str) -> str:
    """Generates `X:\\WinPOPBit\\run_repair.cmd` launched automatically in WinRE."""
    return (
        "@echo off\r\n"
        "title WinPOPBit Update Repair\r\n"
        "color 1F\r\n"
        "cls\r\n"
        "echo ======================================================================\r\n"
        "echo   WinPOPBit Update Repair  -  Initializing recovery environment...\r\n"
        "echo ======================================================================\r\n"
        "echo.\r\n"
        "if exist %SYSTEMROOT%\\System32\\wpeinit.exe (\r\n"
        "    %SYSTEMROOT%\\System32\\wpeinit.exe >nul 2>&1\r\n"
        ")\r\n"
        f"{invoke_cmd} repair --winre\r\n"
        "set EXITCODE=%ERRORLEVEL%\r\n"
        "echo.\r\n"
        "if \"%EXITCODE%\"==\"0\" (\r\n"
        "    echo Press ENTER to restart into Windows, or type C for Command Prompt.\r\n"
        ") else (\r\n"
        "    echo [!] Repair did not complete cleanly - exit code %EXITCODE%.\r\n"
        "    echo Press ENTER to restart, or type C to open a Command Prompt.\r\n"
        ")\r\n"
        "set \"ACTION=\"\r\n"
        "set /p ACTION=\"[ENTER = Restart / C = Command Prompt]: \"\r\n"
        "if /I \"%ACTION%\"==\"C\" (\r\n"
        "    cmd.exe\r\n"
        ")\r\n"
        "wpeutil reboot\r\n"
    )


def render_register_recovery_cmd() -> str:
    """Generates `C:\\Windows\\WinPOPBit\\register_recovery.cmd` (idempotent UEFI + BIOS BCD setup)."""
    return (
        "@echo off\r\n"
        "setlocal EnableExtensions\r\n"
        "set \"SYSDRV=%~1\"\r\n"
        "set \"OS_ENTRY={default}\"\r\n"
        "if \"%SYSDRV%\"==\"\" (\r\n"
        "    set \"SYSDRV=%SystemDrive%\"\r\n"
        "    set \"OS_ENTRY={current}\"\r\n"
        ")\r\n"
        "if \"%SYSDRV%\"==\"\" set \"SYSDRV=C:\"\r\n"
        f"set \"REC_DIR=%SYSDRV%{REPAIR_OS_WIN_PATH}\"\r\n"
        "set \"WIM=%REC_DIR%\\repair.wim\"\r\n"
        "set \"SDI=%REC_DIR%\\boot.sdi\"\r\n"
        f"set \"GUID_FILE=%REC_DIR%\\{REPAIR_GUID_FILENAME}\"\r\n"
        f"set \"SDI_ID={REPAIR_RAMDISK_ID}\"\r\n"
        "\r\n"
        "if not exist \"%WIM%\" exit /b 1\r\n"
        "if not exist \"%SDI%\" exit /b 1\r\n"
        "\r\n"
        "attrib +h +s \"%REC_DIR%\" >nul 2>&1\r\n"
        "\r\n"
        "set \"STORE_OPT=\"\r\n"
        "bcdedit /enum {bootmgr} >nul 2>&1\r\n"
        "if errorlevel 1 (\r\n"
        "    if exist \"%SYSDRV%\\Boot\\BCD\" set \"STORE_OPT=/store \"%SYSDRV%\\Boot\\BCD\"\"\r\n"
        ")\r\n"
        "\r\n"
        "set \"WINLOAD=\\Windows\\System32\\boot\\winload.exe\"\r\n"
        "bcdedit %STORE_OPT% /enum %OS_ENTRY% 2>nul | find /I \"winload.efi\" >nul\r\n"
        "if %errorlevel%==0 set \"WINLOAD=\\Windows\\System32\\boot\\winload.efi\"\r\n"
        "\r\n"
        "bcdedit %STORE_OPT% /enum %SDI_ID% >nul 2>&1\r\n"
        "if errorlevel 1 (\r\n"
        "    bcdedit %STORE_OPT% /create %SDI_ID% >nul 2>&1\r\n"
        ")\r\n"
        f"bcdedit %STORE_OPT% /set %SDI_ID% ramdisksdidevice partition=%SYSDRV% >nul 2>&1\r\n"
        f"bcdedit %STORE_OPT% /set %SDI_ID% ramdisksdipath {REPAIR_OS_WIN_PATH}\\boot.sdi >nul 2>&1\r\n"
        "\r\n"
        "set \"LDR_GUID=\"\r\n"
        "if exist \"%GUID_FILE%\" (\r\n"
        "    set /p LDR_GUID=<\"%GUID_FILE%\"\r\n"
        ")\r\n"
        "if defined LDR_GUID (\r\n"
        "    bcdedit %STORE_OPT% /enum %LDR_GUID% >nul 2>&1\r\n"
        "    if errorlevel 1 set \"LDR_GUID=\"\r\n"
        ")\r\n"
        "if not defined LDR_GUID (\r\n"
        f"    for /f \"tokens=2 delims={{}}\" %%G in ('bcdedit %STORE_OPT% /create /d \"{REPAIR_ENTRY_TITLE}\" /application osloader 2^>nul') do set \"LDR_GUID={{%%G}}\"\r\n"
        ")\r\n"
        "if not defined LDR_GUID exit /b 1\r\n"
        "echo %LDR_GUID%>\"%GUID_FILE%\"\r\n"
        "\r\n"
        f"bcdedit %STORE_OPT% /set %LDR_GUID% device \"ramdisk=[%SYSDRV%]{REPAIR_OS_WIN_PATH}\\repair.wim,%SDI_ID%\" >nul 2>&1\r\n"
        f"bcdedit %STORE_OPT% /set %LDR_GUID% osdevice \"ramdisk=[%SYSDRV%]{REPAIR_OS_WIN_PATH}\\repair.wim,%SDI_ID%\" >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% path %WINLOAD% >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% systemroot \\Windows >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% detecthal Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% winpe Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% nointegritychecks Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %LDR_GUID% nx OptIn >nul 2>&1\r\n"
        "\r\n"
        "bcdedit %STORE_OPT% /set {bootloadersettings} nointegritychecks Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %OS_ENTRY% nointegritychecks Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set %OS_ENTRY% bootmenupolicy legacy >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /set {bootmgr} displaybootmenu Yes >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /displayorder %LDR_GUID% /addlast >nul 2>&1\r\n"
        "bcdedit %STORE_OPT% /timeout 5 >nul 2>&1\r\n"
        "exit /b 0\r\n"
    )


def render_start_menu_launcher_cmd() -> str:
    """
    Generates a one-click Start Menu helper that re-registers the boot menu
    entry and optionally reboots directly into `WinPOPBit Update Repair`.
    """
    return (
        "@echo off\r\n"
        "title WinPOPBit Update Repair Launcher\r\n"
        "net session >nul 2>&1\r\n"
        "if errorlevel 1 (\r\n"
        "    powershell -NoProfile -Command \"Start-Process -FilePath '%~f0' -Verb RunAs\"\r\n"
        "    exit /b\r\n"
        ")\r\n"
        "echo ======================================================================\r\n"
        "echo   WinPOPBit Update Repair\r\n"
        "echo ======================================================================\r\n"
        "echo.\r\n"
        f"call \"%SystemDrive%{REPAIR_OS_WIN_PATH}\\register_recovery.cmd\"\r\n"
        "set \"LDR_GUID=\"\r\n"
        f"if exist \"%SystemDrive%{REPAIR_OS_WIN_PATH}\\{REPAIR_GUID_FILENAME}\" (\r\n"
        f"    set /p LDR_GUID=<\"%SystemDrive%{REPAIR_OS_WIN_PATH}\\{REPAIR_GUID_FILENAME}\"\r\n"
        ")\r\n"
        "echo [+] Verified 'WinPOPBit Update Repair' boot menu entry.\r\n"
        "echo.\r\n"
        "echo This will restart your PC directly into WinPOPBit Update Repair\r\n"
        "echo to repatch Windows files replaced by Windows Update.\r\n"
        "echo.\r\n"
        "set \"GO=\"\r\n"
        "set /p GO=\"Restart into WinPOPBit Update Repair now? (Y/N): \"\r\n"
        "if /I \"%GO%\"==\"Y\" (\r\n"
        "    if defined LDR_GUID bcdedit /bootsequence %LDR_GUID% >nul 2>&1\r\n"
        "    shutdown /r /t 0\r\n"
        ")\r\n"
    )


def build_dedicated_repair_wim(
    patched_winre_wim: str | Path,
    out_repair_wim: str | Path,
    work_dir: str | Path,
    app_dir: str | Path,
    *,
    profile: Profile | None = None,
    blobs_dir: str | Path | None = None,
    allow_missing_blobs: bool = False,
) -> Path:
    """
    Creates a self-contained `repair.wim` cloned from the already-patched `winre.wim`
    with `X:\\WinPOPBit\\` (runtime, patches, profiles, saved `config.json`, and
    cached 22H2/23H2 `blobs\\`) and `Windows\\System32\\winpeshl.ini` sealed
    inside the WIM so users cannot accidentally delete them from `C:\\`.
    """
    src_wim = Path(patched_winre_wim)
    dst_wim = Path(out_repair_wim)
    dst_wim.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src_wim, dst_wim)
    clear_readonly(str(dst_wim))

    stage_root = Path(work_dir) / "winpopbit_re_stage"
    if stage_root.exists():
        force_remove_tree(str(stage_root))
    stage_root.mkdir(parents=True, exist_ok=True)

    try:
        runtime_dir = stage_root / REPAIR_DIR_NAME
        invoke_cmd = stage_winpe_runtime(runtime_dir, app_dir)

        # Seal config.json and cached 22H2/23H2 blobs directly inside repair.wim
        if profile is not None:
            cached_blobs: list[str] = []
            enabled_replaces = [r for r in profile.replaces if r.enabled and r.file]
            if enabled_replaces and blobs_dir is not None:
                blobs_src_root = Path(blobs_dir)
                blobs_dst = runtime_dir / "blobs"
                blobs_dst.mkdir(parents=True, exist_ok=True)
                for rep in enabled_replaces:
                    src_blob = blobs_src_root / rep.file
                    if src_blob.is_file():
                        shutil.copy2(src_blob, blobs_dst / rep.file)
                        cached_blobs.append(rep.file)
            cfg = build_repair_config(
                profile,
                allow_missing_blobs=allow_missing_blobs,
                cached_blobs=cached_blobs,
            )
            write_repair_config(runtime_dir / REPAIR_CONFIG_FILENAME, cfg)

        (runtime_dir / "run_repair.cmd").write_text(
            render_run_repair_cmd(invoke_cmd), encoding="ascii"
        )

        winpeshl_dir = stage_root / "Windows" / "System32"
        winpeshl_dir.mkdir(parents=True, exist_ok=True)
        (winpeshl_dir / "winpeshl.ini").write_text(
            "[LaunchApps]\r\n"
            f'%SYSTEMROOT%\\System32\\cmd.exe, "/c %SYSTEMDRIVE%\\{REPAIR_DIR_NAME}\\run_repair.cmd"\r\n',
            encoding="ascii",
        )

        cmds = [
            f'add "{runtime_dir}" "\\{REPAIR_DIR_NAME}"',
            f'add "{winpeshl_dir / "winpeshl.ini"}" "\\Windows\\System32\\winpeshl.ini"',
        ]
        res = run_wimlib(
            ["update", str(dst_wim), "1"],
            input="\n".join(cmds) + "\n",
            text=True,
            encoding="utf-8",
        )
        if res.returncode != 0:
            raise RuntimeError("Failed to inject WinPOPBit runtime into repair.wim.")

        run_wimlib(["optimize", str(dst_wim)], check=True)
        return dst_wim
    finally:
        force_remove_tree(str(stage_root))


def stage_recovery_files_for_os_image(
    os_mount_dir: str | Path,
    *,
    repair_wim_path: str | Path,
    boot_sdi_path: str | Path,
    profile: Profile | None = None,
    blobs_dir: str | Path | None = None,
    allow_missing_blobs: bool = False,
) -> None:
    """
    Places the dedicated self-contained `repair.wim`, `boot.sdi`, and
    `register_recovery.cmd` into the protected `Windows\\WinPOPBit\\` folder
    (keeping `C:\\` root completely clean), hooks `SetupComplete.cmd`, and adds
    the one-click Start Menu launcher.
    """
    mount = Path(os_mount_dir)
    rec_dir = mount / REPAIR_OS_REL_DIR
    rec_dir.mkdir(parents=True, exist_ok=True)

    shutil.copy2(repair_wim_path, rec_dir / "repair.wim")
    shutil.copy2(boot_sdi_path, rec_dir / "boot.sdi")
    (rec_dir / "register_recovery.cmd").write_text(
        render_register_recovery_cmd(), encoding="ascii"
    )

    # Hook SetupComplete.cmd (preserving any existing script contents)
    scripts_dir = mount / "Windows" / "Setup" / "Scripts"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    setup_complete = scripts_dir / "SetupComplete.cmd"
    hook_line = f'call "%SystemDrive%{REPAIR_OS_WIN_PATH}\\register_recovery.cmd"\r\n'
    if setup_complete.is_file():
        existing = setup_complete.read_text(encoding="utf-8", errors="replace")
        if "register_recovery.cmd" not in existing.lower():
            setup_complete.write_text(
                existing.rstrip("\r\n") + "\r\n" + hook_line, encoding="ascii"
            )
    else:
        setup_complete.write_text("@echo off\r\n" + hook_line, encoding="ascii")

    # One-click Start Menu launcher
    start_menu_dir = (
        mount
        / "ProgramData"
        / "Microsoft"
        / "Windows"
        / "Start Menu"
        / "Programs"
    )
    start_menu_dir.mkdir(parents=True, exist_ok=True)
    (start_menu_dir / f"{REPAIR_ENTRY_TITLE}.cmd").write_text(
        render_start_menu_launcher_cmd(), encoding="ascii"
    )
