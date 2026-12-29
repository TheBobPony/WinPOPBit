"""Tests for WinPOPBit post-update repair engine and recovery image staging."""

from __future__ import annotations

import io
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

from src.core.profile import load_profile
from src.iso import prompt_skip_missing_winre
from src.repair import (
    REPAIR_ENTRY_TITLE,
    REPAIR_GUID_FILENAME,
    REPAIR_RAMDISK_ID,
    build_repair_config,
    discover_windows_installations,
    load_repair_config,
    render_register_recovery_cmd,
    render_run_repair_cmd,
    render_start_menu_launcher_cmd,
    repair_installation,
    stage_recovery_files_for_os_image,
    write_repair_config,
)
from winpopbit import apply_profile_build_overrides

ROOT = Path(__file__).resolve().parents[1]


class TestRepairAndRecovery(unittest.TestCase):
    def test_config_roundtrip_captures_overrides(self):
        prof = load_profile(ROOT / "profiles" / "win11_sse42.profile")
        apply_profile_build_overrides(
            prof, timer="8254", prefetchw="none", early_bugcheck=False
        )
        cfg = build_repair_config(
            prof,
            allow_missing_blobs=False,
            cached_blobs=["WindowsCodecs.dll", "WindowsCodecs_wow64.dll"],
        )
        with tempfile.TemporaryDirectory() as td:
            p = write_repair_config(Path(td) / "WinPOPBit" / "config.json", cfg)
            loaded = load_repair_config(p)
            self.assertIsNotNone(loaded)
            self.assertEqual(loaded["profile_id"], "win11_sse42")
            self.assertEqual(loaded["options"]["timer"], "8254")
            self.assertEqual(loaded["options"]["prefetchw"], "none")
            self.assertIs(loaded["options"]["early_bugcheck"], False)
            self.assertEqual(
                loaded["blobs"], ["WindowsCodecs.dll", "WindowsCodecs_wow64.dll"]
            )

    def test_discover_prioritizes_installs_with_config(self):
        with tempfile.TemporaryDirectory() as td:
            d1 = Path(td) / "vol_plain"
            d2 = Path(td) / "vol_winpopbit"
            for d in (d1, d2):
                (d / "Windows" / "System32").mkdir(parents=True)
                (d / "Windows" / "System32" / "ntoskrnl.exe").write_bytes(b"MZ")
            prof = load_profile(ROOT / "profiles" / "win11_sse42.profile")
            write_repair_config(
                d2 / "WinPOPBit" / "config.json", build_repair_config(prof)
            )
            found = discover_windows_installations(extra_roots=[d1, d2])
            self.assertEqual(len(found), 2)
            self.assertTrue(found[0].has_config)
            self.assertEqual(found[0].root, d2)
            self.assertEqual(found[0].profile_id, "win11_sse42")
            self.assertFalse(found[1].has_config)

    def test_stage_recovery_files_and_setupcomplete_append(self):
        prof = load_profile(ROOT / "profiles" / "win11_sse42.profile")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            mount = base / "os_mount"
            blobs = base / "blobs"
            blobs.mkdir()
            (blobs / "WindowsCodecs.dll").write_bytes(b"fake23h2")
            fake_wim = base / "repair.wim"
            fake_sdi = base / "boot.sdi"
            fake_wim.write_bytes(b"MSWIM")
            fake_sdi.write_bytes(b"$SDI")

            # Pre-existing SetupComplete.cmd must be preserved and appended
            existing_sc = mount / "Windows" / "Setup" / "Scripts" / "SetupComplete.cmd"
            existing_sc.parent.mkdir(parents=True)
            existing_sc.write_text("@echo off\r\necho custom\r\n", encoding="ascii")

            stage_recovery_files_for_os_image(
                mount,
                repair_wim_path=fake_wim,
                boot_sdi_path=fake_sdi,
            )

            # Nothing should be placed at C:\WinPOPBit root (user can't accidentally delete it)
            self.assertFalse((mount / "WinPOPBit").exists())
            self.assertTrue((mount / "Windows" / "WinPOPBit" / "repair.wim").is_file())
            self.assertTrue((mount / "Windows" / "WinPOPBit" / "boot.sdi").is_file())
            self.assertTrue(
                (mount / "Windows" / "WinPOPBit" / "register_recovery.cmd").is_file()
            )
            self.assertTrue(
                (
                    mount
                    / "ProgramData"
                    / "Microsoft"
                    / "Windows"
                    / "Start Menu"
                    / "Programs"
                    / f"{REPAIR_ENTRY_TITLE}.cmd"
                ).is_file()
            )
            sc_text = existing_sc.read_text(encoding="ascii")
            self.assertIn("echo custom", sc_text)
            self.assertIn(r"\Windows\WinPOPBit\register_recovery.cmd", sc_text)

    def test_rendered_scripts_have_dynamic_guids_and_winre_hooks(self):
        reg_cmd = render_register_recovery_cmd()
        self.assertIn(REPAIR_RAMDISK_ID, reg_cmd)
        self.assertIn(REPAIR_GUID_FILENAME, reg_cmd)
        self.assertIn(REPAIR_ENTRY_TITLE, reg_cmd)
        self.assertIn(r"\Windows\WinPOPBit", reg_cmd)
        self.assertIn("attrib +h +s", reg_cmd)
        self.assertIn("/application osloader", reg_cmd)
        self.assertIn("winload.efi", reg_cmd)
        self.assertIn("winload.exe", reg_cmd)
        self.assertIn("nointegritychecks Yes", reg_cmd)
        self.assertIn("displaybootmenu Yes", reg_cmd)

        run_cmd = render_run_repair_cmd('"%~dp0winpopbit.exe"')
        self.assertIn("wpeinit.exe", run_cmd)
        self.assertIn("repair --winre", run_cmd)
        self.assertIn("wpeutil reboot", run_cmd)
        # Guard against regression: unescaped ')' inside batch else (...) breaks cmd.exe
        self.assertNotIn("(exit code", run_cmd)

        start_cmd = render_start_menu_launcher_cmd()
        self.assertIn(r"\Windows\WinPOPBit", start_cmd)
        self.assertIn(REPAIR_GUID_FILENAME, start_cmd)
        self.assertIn("/bootsequence", start_cmd)

    def test_repair_reads_config_and_blobs_sealed_inside_repair_wim(self):
        """When booted from repair.wim (WinPE), config.json + blobs live in X:\\WinPOPBit, not on C:\\."""
        prof = load_profile(ROOT / "profiles" / "win11_sse42.profile")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            target_root = base / "os_drive"
            winpe_app = base / "x_winpopbit"
            sys32 = target_root / "Windows" / "System32"
            wow64 = target_root / "Windows" / "SysWOW64"
            sys32.mkdir(parents=True)
            wow64.mkdir(parents=True)
            (winpe_app / "blobs").mkdir(parents=True)

            # Target drive has NO config.json and NO blobs/ folder at all!
            (sys32 / "ntoskrnl.exe").write_bytes(b"UNPATCHED_KERNEL")
            (sys32 / "WindowsCodecs.dll").write_bytes(b"UPDATED_26H2_WIC64")
            (wow64 / "WindowsCodecs.dll").write_bytes(b"UPDATED_26H2_WIC32")

            # Config and blobs are sealed inside X:\WinPOPBit (repair.wim)
            write_repair_config(winpe_app / "config.json", build_repair_config(prof))
            (winpe_app / "blobs" / "WindowsCodecs.dll").write_bytes(b"SEALED_23H2_WIC64")
            (winpe_app / "blobs" / "WindowsCodecs_wow64.dll").write_bytes(b"SEALED_23H2_WIC32")

            def _fake_batch(in_path, out_path, batch):
                if Path(in_path).read_bytes() == b"UNPATCHED_KERNEL":
                    Path(out_path).write_bytes(b"PATCHED_KERNEL")
                return True

            def _fake_blob_info(path):
                return (25398, "10.0.25398.1", "x86" if "wow64" in Path(path).name.lower() else "x64")

            with (
                mock.patch("src.repair.is_winpe", return_value=True),
                mock.patch("src.repair.get_app_dir", return_value=str(winpe_app)),
                mock.patch("src.repair.apply_popf_batch_to_file", side_effect=_fake_batch),
                mock.patch("src.repair.take_ownership_and_grant"),
                mock.patch("src.repair.read_pe_blob_info", side_effect=_fake_blob_info),
                mock.patch("src.core.profile.read_pe_blob_info", side_effect=_fake_blob_info),
            ):
                found = discover_windows_installations(
                    extra_roots=[target_root], app_dir=winpe_app
                )
                self.assertEqual(len(found), 1)
                self.assertEqual(found[0].profile_id, "win11_sse42")

                res = repair_installation(
                    target_root,
                    profiles_dir=ROOT / "profiles",
                    apply_overrides_fn=apply_profile_build_overrides,
                    skip_bcd=True,
                    skip_registry=True,
                    offline_symbols=True,
                )
                self.assertTrue(res.ok, res.errors)
                self.assertEqual((sys32 / "ntoskrnl.exe").read_bytes(), b"PATCHED_KERNEL")
                self.assertEqual((sys32 / "WindowsCodecs.dll").read_bytes(), b"SEALED_23H2_WIC64")
                self.assertEqual((wow64 / "WindowsCodecs.dll").read_bytes(), b"SEALED_23H2_WIC32")
                # Backups live under Windows\WinPOPBit\backups, never C:\WinPOPBit
                self.assertFalse((target_root / "WinPOPBit").exists())
                self.assertTrue(
                    (res.backup_dir / "Windows" / "System32" / "ntoskrnl.exe").is_file()
                )

    def test_prompt_skip_missing_winre_handles_yes_no_and_noninteractive(self):
        # Interactive TTY -> user enters 'y' -> skips recovery cleanly
        with (
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("builtins.input", return_value="y"),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertTrue(prompt_skip_missing_winre(6))
            out = buf.getvalue()
            self.assertIn("winre.wim", out)
            self.assertIn("Index 6", out)

        # Interactive TTY -> user presses Enter / 'n' -> aborts (returns False)
        with (
            mock.patch("sys.stdin.isatty", return_value=True),
            mock.patch("builtins.input", return_value=""),
        ):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertFalse(prompt_skip_missing_winre(1))

        # Non-interactive -> returns False and prints --no-recovery hint
        with mock.patch("sys.stdin.isatty", return_value=False):
            buf = io.StringIO()
            with redirect_stdout(buf):
                self.assertFalse(prompt_skip_missing_winre(1))
            self.assertIn("--no-recovery", buf.getvalue())

    def test_repair_installation_repatches_restores_blobs_and_is_idempotent(self):
        prof = load_profile(ROOT / "profiles" / "win11_sse42.profile")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sys32 = root / "Windows" / "System32"
            wow64 = root / "Windows" / "SysWOW64"
            blobs_dir = root / "WinPOPBit" / "blobs"
            sys32.mkdir(parents=True)
            wow64.mkdir(parents=True)
            blobs_dir.mkdir(parents=True)

            # Simulate an updated Windows volume where Windows Update replaced files
            (sys32 / "ntoskrnl.exe").write_bytes(b"UNPATCHED_KERNEL")
            (sys32 / "WindowsCodecs.dll").write_bytes(b"UPDATED_26H2_WIC64")
            (wow64 / "WindowsCodecs.dll").write_bytes(b"UPDATED_26H2_WIC32")
            (blobs_dir / "WindowsCodecs.dll").write_bytes(b"GOOD_23H2_WIC64")
            (blobs_dir / "WindowsCodecs_wow64.dll").write_bytes(b"GOOD_23H2_WIC32")

            write_repair_config(
                root / "WinPOPBit" / "config.json", build_repair_config(prof)
            )

            def _fake_batch(in_path, out_path, batch):
                data = Path(in_path).read_bytes()
                if data == b"UNPATCHED_KERNEL":
                    Path(out_path).write_bytes(b"PATCHED_KERNEL")
                return True

            def _fake_blob_info(path):
                name = Path(path).name
                if "wow64" in name.lower():
                    return (25398, "10.0.25398.1", "x86")
                return (25398, "10.0.25398.1", "x64")

            with (
                mock.patch("src.repair.apply_popf_batch_to_file", side_effect=_fake_batch),
                mock.patch("src.repair.take_ownership_and_grant"),
                mock.patch("src.repair.read_pe_blob_info", side_effect=_fake_blob_info),
                mock.patch("src.core.profile.read_pe_blob_info", side_effect=_fake_blob_info),
            ):
                # Pass 1: repatches kernel + restores both WindowsCodecs DLLs + creates backups
                res1 = repair_installation(
                    root,
                    profiles_dir=ROOT / "profiles",
                    apply_overrides_fn=apply_profile_build_overrides,
                    skip_bcd=True,
                    skip_registry=True,
                    offline_symbols=True,
                )
                self.assertTrue(res1.ok, res1.errors)
                self.assertEqual(res1.patched_files, ["Windows/System32/ntoskrnl.exe"])
                self.assertEqual(
                    sorted(res1.restored_blobs),
                    [
                        "Windows/SysWOW64/WindowsCodecs.dll",
                        "Windows/System32/WindowsCodecs.dll",
                    ],
                )
                self.assertEqual((sys32 / "ntoskrnl.exe").read_bytes(), b"PATCHED_KERNEL")
                self.assertEqual((sys32 / "WindowsCodecs.dll").read_bytes(), b"GOOD_23H2_WIC64")
                self.assertEqual((wow64 / "WindowsCodecs.dll").read_bytes(), b"GOOD_23H2_WIC32")
                self.assertIsNotNone(res1.backup_dir)
                self.assertTrue((res1.backup_dir / "Windows" / "System32" / "ntoskrnl.exe").is_file())

                # Pass 2: completely idempotent (0 changes, all marked unchanged/already patched)
                res2 = repair_installation(
                    root,
                    profiles_dir=ROOT / "profiles",
                    apply_overrides_fn=apply_profile_build_overrides,
                    skip_bcd=True,
                    skip_registry=True,
                    offline_symbols=True,
                )
                self.assertTrue(res2.ok, res2.errors)
                self.assertEqual(res2.patched_files, [])
                self.assertEqual(res2.already_patched_files, ["Windows/System32/ntoskrnl.exe"])
                self.assertEqual(res2.restored_blobs, [])
                self.assertEqual(len(res2.unchanged_blobs), 2)


if __name__ == "__main__":
    unittest.main()
