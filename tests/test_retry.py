"""提权重试：清单落盘/读取、提权参数拼装、重跑真的把文件搬进隔离区。"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app  # noqa: E402
from core import paths, scanner, winutil  # noqa: E402
from core.cleaner import Quarantine  # noqa: E402


class RetryStorageTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pcclean-retry-"))
        self.old_home = os.environ.get("PCCLEAN_HOME")
        os.environ["PCCLEAN_HOME"] = str(self.tmp / "PCClean")
        paths.data_dir.cache_clear()
        app.clear_retry_file()

    def tearDown(self):
        app.clear_retry_file()
        if self.old_home is None:
            os.environ.pop("PCCLEAN_HOME", None)
        else:
            os.environ["PCCLEAN_HOME"] = self.old_home
        paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def _item(self, name: str, size: int = 128) -> scanner.Item:
        target = self.tmp / name
        target.write_bytes(b"x" * size)
        return scanner.Item(str(target), size, False, target.stat().st_mtime, "sandbox", str(self.tmp))

    def test_save_and_load_roundtrip(self):
        item = self._item("a.log")
        app.save_retry_items([item])
        loaded = app.load_retry_items()
        self.assertEqual(len(loaded), 1)
        self.assertEqual(loaded[0].path, item.path)
        self.assertEqual(loaded[0].size, 128)
        self.assertEqual(loaded[0].base, str(self.tmp))

    def test_load_drops_files_that_disappeared(self):
        item = self._item("b.log")
        app.save_retry_items([item])
        Path(item.path).unlink()
        self.assertEqual(app.load_retry_items(), [])

    def test_run_retry_failed_moves_files_and_clears_list(self):
        item = self._item("c.log", 256)
        app.save_retry_items([item])
        report = app.run_retry_failed()
        self.assertIn("移入隔离区 1 项", report)
        self.assertFalse(Path(item.path).exists(), "重试后文件应已搬走")
        self.assertEqual(app.load_retry_items(), [], "清单应已删除，避免下次重启重复跑")
        self.assertEqual(Quarantine().total_size(), 256)

    def test_run_retry_without_list_is_harmless(self):
        report = app.run_retry_failed()
        self.assertIn("没有可重试的项", report)


class RelaunchArgsTests(unittest.TestCase):
    """提权参数拼错会拉起一个报乱的进程，这里钉住两种打包形态。"""

    def setUp(self):
        self.captured = {}

        def fake_shell(hwnd, verb, exe, params, cwd, show):
            self.captured.update(exe=exe, params=params)
            return 33

        self.patch = mock.patch.object(winutil.shell32, "ShellExecuteW", side_effect=fake_shell)
        self.patch.start()

    def tearDown(self):
        self.patch.stop()

    def test_source_run_keeps_script_once_and_appends_retry_flag(self):
        with mock.patch.object(sys, "argv", ["app.py", "--scan"]):
            self.assertTrue(winutil.relaunch_as_admin(["--retry-failed"]))
        params = self.captured["params"]
        self.assertIn("--retry-failed", params)
        self.assertEqual(params.count("app.py"), 1)

    def test_frozen_run_does_not_pass_exe_as_script_arg(self):
        with mock.patch.object(sys, "argv", [r"D:\dist\PCClean.exe"]), mock.patch.object(
            sys, "frozen", True, create=True
        ):
            self.assertTrue(winutil.relaunch_as_admin(["--retry-failed"]))
        params = self.captured["params"]
        self.assertEqual(params.strip(), '"--retry-failed"')

    def test_cancelled_uac_reports_failure(self):
        with mock.patch.object(winutil.shell32, "ShellExecuteW", return_value=5):
            self.assertFalse(winutil.relaunch_as_admin(["--retry-failed"]))


if __name__ == "__main__":
    unittest.main(verbosity=2)
