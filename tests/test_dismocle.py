import os
import tempfile
import unittest
from pathlib import Path

from dismocle_mcp.apps import list_installed_apps, uninstall_app
from dismocle_mcp.caches import CACHE_SPEC_MAP, find_dev_artifacts, scan_caches
from dismocle_mcp.cleaner import clean_caches, delete_paths, empty_recycle_bin
from dismocle_mcp.scanner import analyze_directory, find_large_files, get_drives_overview
from dismocle_mcp.system_info import get_system_storage_insights
from dismocle_mcp.utils import format_bytes, is_protected_path


class DismocleTests(unittest.TestCase):
    def test_format_bytes(self) -> None:
        self.assertEqual(format_bytes(512), "512 B")
        self.assertEqual(format_bytes(1024), "1.00 KB")
        self.assertEqual(format_bytes(1024**3), "1.00 GB")

    def test_protected_paths(self) -> None:
        for p in ("C:\\", "C:\\Windows", "C:\\Windows\\System32", os.environ.get("USERPROFILE", "")):
            if p:
                blocked, reason = is_protected_path(p)
                self.assertTrue(blocked, f"Expected {p} to be protected")
                self.assertIsNotNone(reason)

        with tempfile.TemporaryDirectory() as tmp:
            safe_file = Path(tmp) / "test.tmp"
            safe_file.write_text("hello", encoding="utf-8")
            blocked, _ = is_protected_path(str(safe_file))
            self.assertFalse(blocked)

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

    def test_caches_and_apps_readonly(self) -> None:
        caches = scan_caches(safety_levels=["safe"])
        self.assertGreater(caches["targets_scanned"], 0)
        self.assertIn("user_temp", CACHE_SPEC_MAP)

        caution_blocked = clean_caches(["ml_model_cache"], dry_run=True, allow_caution=False)
        self.assertEqual(caution_blocked["results"][0]["status"], "blocked_caution")

        rb_preview = empty_recycle_bin(dry_run=True)
        self.assertTrue(rb_preview["dry_run"])

        apps = list_installed_apps(limit=10)
        self.assertIn("apps", apps)

        missing = uninstall_app("definitely_nonexistent_app_xyz_12345", dry_run=True)
        self.assertIn("error", missing)


if __name__ == "__main__":
    unittest.main()
