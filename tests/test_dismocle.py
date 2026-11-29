import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from dismocle_mcp.apps import (
    _prepare_uninstall_command,
    _split_windows_cmdline,
    list_installed_apps,
    uninstall_app,
)
from dismocle_mcp.caches import (
    CACHE_SPEC_MAP,
    CacheSpec,
    find_dev_artifacts,
    resolve_spec_paths,
    scan_caches,
)
from dismocle_mcp.cleaner import clean_caches, delete_paths, empty_recycle_bin
from dismocle_mcp.scanner import (
    analyze_directory,
    find_large_files,
    get_drives_overview,
)
from dismocle_mcp.system_info import get_system_storage_insights
from dismocle_mcp.utils import format_bytes, is_protected_path


class DismocleTests(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024**3), "1.00 GB")

    def test_protected_paths_system_and_bypasses(self) -> None:
        must_block = [
            "",
            "C:\\",
            "D:\\",
            "C:\\Windows",
            "C:\\Windows\\System32",
            "C:\\Windows\\SysWOW64\\ntdll.dll",
            "C:\\Windows\\explorer.exe",
            "C:\\Windows\\WinSxS",
            "C:\\Recovery",
            "C:\\$Recycle.Bin",
            "D:\\System Volume Information",
            "C:\\pagefile.sys",
            "C:\\hiberfil.sys",
            "C:\\PROGRA~1",
            "\\\\?\\C:\\Windows\\System32",
            "\\\\localhost\\C$\\Windows\\System32",
            "\\\\.\\C:",
            "C:\\Windows\\CON",
            "C:\\tmp\\*.txt",
            "C:\\Users",
            "C:\\Users\\Default",
            "C:\\Users\\Public",
            "C:\\Users\\SomeOtherUser\\secret.txt",
            os.environ.get("USERPROFILE", ""),
        ]
        user_profile = os.environ.get("USERPROFILE", "")
        if user_profile:
            must_block.extend(
                [
                    os.path.join(user_profile, "Desktop"),
                    os.path.join(user_profile, "Documents"),
                    os.path.join(user_profile, "AppData"),
                    os.path.join(user_profile, "NTUSER.DAT"),
                    os.path.join(user_profile, ".ssh", "id_rsa"),
                    os.path.join(user_profile, ".gnupg", "secring.gpg"),
                    os.path.join(user_profile, ".aws", "credentials"),
                    os.path.join(user_profile, ".kube", "config"),
                ]
            )
        local_app = os.environ.get("LOCALAPPDATA", "")
        if local_app:
            must_block.append(os.path.join(local_app, "Google", "Chrome", "User Data"))

        for p in must_block:
            if p or p == "":
                blocked, reason = is_protected_path(p)
                self.assertTrue(blocked, f"Expected '{p}' to be protected")
                self.assertIsNotNone(reason)

        with tempfile.TemporaryDirectory() as tmp:
            safe_file = Path(tmp) / "test.tmp"
            safe_file.write_text("hello", encoding="utf-8")
            blocked, _ = is_protected_path(str(safe_file))
            self.assertFalse(blocked)

            # Simulate Windows 8.3 short username in %TEMP% (e.g. RUNNER~1 -> runneradmin)
            fake_users = Path(tmp) / "Users"
            real_prof = fake_users / "runneradmin"
            temp_file = real_prof / "AppData" / "Local" / "Temp" / "ok.tmp"
            temp_file.parent.mkdir(parents=True)
            temp_file.write_text("ok", encoding="utf-8")
            short_temp_file = fake_users / "RUNNER~1" / "AppData" / "Local" / "Temp" / "ok.tmp"

            orig_realpath = os.path.realpath

            def _fake_realpath(p: str) -> str:
                s = str(p).replace("RUNNER~1", "runneradmin").replace("runner~1", "runneradmin")
                return orig_realpath(s)

            with (
                mock.patch.dict(os.environ, {"USERPROFILE": str(real_prof)}),
                mock.patch("dismocle_mcp.utils.os.path.realpath", side_effect=_fake_realpath),
            ):
                blocked_short, reason_short = is_protected_path(str(short_temp_file))
                self.assertFalse(blocked_short, f"8.3 current-user temp path should be allowed: {reason_short}")
                blocked_other, _ = is_protected_path(str(fake_users / "OtherUser" / "ok.tmp"))
                self.assertTrue(blocked_other)

    def test_junction_traversal_and_cache_safety(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            # 1. Junction pointing to a protected Windows directory must be blocked
            junc_win = root / "win_link"
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_win), "C:\\Windows\\System32"],
                check=True,
                capture_output=True,
            )
            res = delete_paths([str(junc_win), str(junc_win / "cmd.exe")], dry_run=False, move_to_trash=False)
            self.assertEqual(res["items"][0]["status"], "blocked_protected")
            self.assertEqual(res["items"][1]["status"], "blocked_protected")

            # 2. Junction inside temp dir pointing to a user directory must block traversing through it
            victim_dir = root / "victim"
            victim_dir.mkdir()
            victim_file = victim_dir / "keep.txt"
            victim_file.write_text("important", encoding="utf-8")

            junc_victim = root / "junc_victim"
            subprocess.run(
                ["cmd", "/c", "mklink", "/J", str(junc_victim), str(victim_dir)],
                check=True,
                capture_output=True,
            )
            trav = delete_paths([str(junc_victim / "keep.txt")], dry_run=False, move_to_trash=False)
            self.assertEqual(trav["items"][0]["status"], "blocked_protected")
            self.assertTrue(victim_file.exists())

            # 3. resolve_spec_paths must reject junctions and protected env var targets
            fake_spec = CacheSpec(
                id="test_spec",
                name="Test",
                category="windows_temp",
                safety="safe",
                description="Test",
                patterns=(str(junc_victim), "%USERPROFILE%"),
            )
            self.assertEqual(resolve_spec_paths(fake_spec), [])

    def test_drives_and_system_insights(self) -> None:
        drives = get_drives_overview()
        self.assertGreater(drives["drive_count"], 0)
        self.assertIn("drives", drives)

        insights = get_system_storage_insights()
        self.assertIn("items", insights)

    def test_scanner_and_dev_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            proj = root / "my_app"
            nm = proj / "node_modules"
            nm.mkdir(parents=True)
            big = nm / "bundle.bin"
            big.write_bytes(b"x" * (2 * 1024 * 1024))

            other = root / "archive.iso"
            other.write_bytes(b"y" * (3 * 1024 * 1024))

            analysis = analyze_directory(str(root), min_size_mb=0.5)
            self.assertGreaterEqual(analysis["total_bytes"], 5 * 1024 * 1024)
            self.assertEqual(analysis["subdirectories"][0]["name"], "my_app")

            large = find_large_files(str(root), min_size_mb=2.5, extensions=[".iso"])
            self.assertEqual(large["matches_returned"], 1)
            self.assertEqual(large["files"][0]["name"], "archive.iso")

            artifacts = find_dev_artifacts(str(root), min_size_mb=1.0)
            self.assertEqual(artifacts["artifacts_above_threshold"], 1)
            self.assertEqual(artifacts["artifacts"][0]["artifact_type"], "node_modules")

    def test_delete_paths_dry_run_and_permanent(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "removable_dir"
            target.mkdir()
            (target / "a.txt").write_bytes(b"a" * 1024)

            preview = delete_paths([str(target)], dry_run=True, move_to_trash=False)
            self.assertTrue(preview["dry_run"])
            self.assertTrue(target.exists())

            blocked = delete_paths(["C:\\Windows\\System32"], dry_run=False, move_to_trash=False)
            self.assertEqual(blocked["items"][0]["status"], "blocked_protected")

            deleted = delete_paths([str(target)], dry_run=False, move_to_trash=False)
            self.assertEqual(deleted["items"][0]["status"], "deleted")
            self.assertFalse(target.exists())

    def test_caches_and_apps_security(self) -> None:
        caches = scan_caches(safety_levels=["safe"])
        self.assertGreater(caches["targets_scanned"], 0)
        self.assertIn("user_temp", CACHE_SPEC_MAP)

        caution_blocked = clean_caches(["ml_model_cache"], dry_run=True, allow_caution=False)
        self.assertEqual(caution_blocked["results"][0]["status"], "blocked_caution")

        rb_preview = empty_recycle_bin(dry_run=True)
        self.assertTrue(rb_preview["dry_run"])

        rb_bad_drive = empty_recycle_bin(drive="C:\\Windows", dry_run=True)
        self.assertIn("error", rb_bad_drive)

        apps = list_installed_apps(limit=10)
        self.assertIn("apps", apps)

        missing = uninstall_app("definitely_nonexistent_app_xyz_12345", dry_run=True)
        self.assertIn("error", missing)

        # MS Store injection rejection
        injected = _prepare_uninstall_command({"source": "msstore", "id": "pkg'; calc.exe; '"}, silent=True)
        self.assertIsNone(injected)

        valid_store = _prepare_uninstall_command({"source": "msstore", "id": "Contoso.App_1.0.0_x64__abc"}, silent=True)
        self.assertIsInstance(valid_store, list)
        self.assertIn("$env:DISMOCLE_APPX_PKG", " ".join(valid_store))

        # Windows cmdline parsing strips surrounding quotes properly
        argv = _split_windows_cmdline('"C:\\Program Files\\Example App\\uninstall.exe" /SILENT')
        self.assertEqual(argv, ["C:\\Program Files\\Example App\\uninstall.exe", "/SILENT"])

        # Misconfigured %TEMP% pointing to USERPROFILE must not be cleaned
        with mock.patch.dict(os.environ, {"TEMP": os.environ["USERPROFILE"], "LOCALAPPDATA": ""}):
            self.assertEqual(resolve_spec_paths(CACHE_SPEC_MAP["user_temp"]), [])

    def test_cli_help_and_version(self) -> None:
        from dismocle_mcp import main

        with mock.patch("dismocle_mcp.run_server") as run_srv:
            with self.assertRaises(SystemExit) as ctx_ver:
                main(["--version"])
            self.assertEqual(ctx_ver.exception.code, 0)

            with self.assertRaises(SystemExit) as ctx_help:
                main(["--help"])
            self.assertEqual(ctx_help.exception.code, 0)

            run_srv.assert_not_called()


if __name__ == "__main__":
    unittest.main()
