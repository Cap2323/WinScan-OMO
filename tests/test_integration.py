"""Opt-in real scanner/worker integration: WINSCAN_INTEGRATION=1."""

import os
from pathlib import Path
import shutil
import sys
import tempfile
import threading
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.runner import ROOT, run_scan


@unittest.skipUnless(
    os.environ.get("WINSCAN_INTEGRATION") == "1",
    "set WINSCAN_INTEGRATION=1 for real worker tests",
)
class Integration(unittest.TestCase):
    def test_all_engines_and_limits(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            files = root / "files"
            files.mkdir()
            (files / "normal.txt").write_text("ordinary text")
            (files / "test.txt").write_text("WINSCAN_DEMO_RULE_2026_test")
            (files / "bad.bin").write_bytes(b"MZ" + b"\0" * 100)
            shutil.copyfile(ROOT / "winscan.exe", files / "benign.exe")
            shutil.copyfile(ROOT / "winscan.exe", files / "large.exe")
            with (files / "large.exe").open("r+b") as f:
                f.truncate(65 * 1024 * 1024)
            r = run_scan(files, selection="baseline", output_dir=root / "reports")
            records = {Path(x["path"]).name: x for x in r["data"]["results"]}
            self.assertEqual(records["normal.txt"]["verdict"]["status"], "no_detection")
            self.assertEqual(records["test.txt"]["verdict"]["status"], "test_file")
            self.assertTrue(records["bad.bin"]["verdict"]["incomplete"])
            self.assertEqual(records["large.exe"]["ml"]["error"], "ml_size_limit")
            self.assertEqual(records["large.exe"]["yara"]["error"], "yara_size_limit")
            self.assertTrue(records["large.exe"]["verdict"]["incomplete"])
            self.assertIsInstance(records["benign.exe"]["ml"]["score"], float)
            self.assertTrue(r["html"].is_file())
            self.assertTrue(r["csv"].is_file())

    def test_cancel_after_prediction(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            files = root / "files"
            files.mkdir()
            for i in range(20):
                p = files / f"{i}.exe"
                try:
                    os.link(ROOT / "winscan.exe", p)
                except OSError:
                    shutil.copyfile(ROOT / "winscan.exe", p)
            cancel = threading.Event()

            def on_line(line):
                if line.startswith("[ML "):
                    cancel.set()

            r = run_scan(
                files,
                selection="baseline",
                cancel=cancel,
                on_line=on_line,
                output_dir=root / "reports",
            )
            self.assertTrue(r["data"]["summary"]["interrupted"])
            self.assertEqual(r["performance"]["exit_code"], 130)
            self.assertLess(r["data"]["summary"]["entries"], 20)
            self.assertGreater(r["data"]["summary"]["entries"], 0)
            self.assertTrue(r["html"].exists())


if __name__ == "__main__":
    unittest.main()
