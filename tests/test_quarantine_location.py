#!/usr/bin/env python3
"""隔离区位置：设置读写、自动挑盘、CLI 入口。

运行：py tests\\test_quarantine_location.py
"""
from __future__ import annotations

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import paths  # noqa: E402
from core.cleaner import Quarantine  # noqa: E402


class QuarantineLocationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean_ql_")
        self.old_home = os.environ.get("PCCLEAN_HOME")
        os.environ["PCCLEAN_HOME"] = os.path.join(self.tmp, "home")
        paths.data_dir.cache_clear()

    def tearDown(self):
        if self.old_home is None:
            os.environ.pop("PCCLEAN_HOME", None)
        else:
            os.environ["PCCLEAN_HOME"] = self.old_home
        paths.data_dir.cache_clear()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_settings_round_trip(self):
        paths.set_quarantine_dir(os.path.join(self.tmp, "q1"))
        self.assertEqual(paths.configured_quarantine(), os.path.join(self.tmp, "q1"))
        paths.set_quarantine_dir(None)
        self.assertIsNone(paths.configured_quarantine())

    def test_configured_dir_wins(self):
        target = os.path.join(self.tmp, "custom_q")
        paths.set_quarantine_dir(target)
        self.assertEqual(paths.quarantine_dir(), target)

    def test_pcclean_home_falls_back_to_data_dir(self):
        """PCCLEAN_HOME 存在时不乱挑盘（测试与工控要可预测）。"""
        self.assertEqual(
            paths.quarantine_dir(), os.path.join(paths.data_dir(), "quarantine")
        )

    def test_auto_picks_drive_with_most_free_space(self):
        paths.set_quarantine_dir(None)
        with mock.patch.dict(os.environ, {"PCCLEAN_HOME": ""}, clear=False), mock.patch.object(
            paths, "fixed_drives", return_value=[("X", 500 * 1024**3), ("Y", 100 * 1024**3)]
        ), mock.patch.object(paths, "_writable", return_value=True):
            os.environ.pop("PCCLEAN_HOME", None)
            paths.data_dir.cache_clear()
            self.assertEqual(paths.best_drive(), "X")
            self.assertTrue(paths.quarantine_dir().startswith("X:"))

    def test_quarantine_class_uses_paths(self):
        target = os.path.join(self.tmp, "cls_q")
        paths.set_quarantine_dir(target)
        self.assertEqual(Quarantine().root, target)

    def test_unwritable_custom_dir_is_ignored(self):
        target = os.path.join(self.tmp, "nope")
        paths.set_quarantine_dir(target)
        with mock.patch.object(paths, "_writable", return_value=False):
            self.assertNotEqual(paths.quarantine_dir(), target)

    def test_cli_set_rejects_path_under_a_file(self):
        import app as app_mod

        blocker = os.path.join(self.tmp, "blocker")
        with open(blocker, "w", encoding="utf-8") as fh:
            fh.write("x")
        self.assertEqual(app_mod.cli_quarantine_set(os.path.join(blocker, "sub")), 1)

    def test_cli_set_auto_and_show(self):
        import app as app_mod

        paths.set_quarantine_dir(os.path.join(self.tmp, "somewhere"))
        self.assertEqual(app_mod.cli_quarantine_set("auto"), 0)
        self.assertIsNone(paths.configured_quarantine())
        self.assertEqual(app_mod.cli_quarantine_show(), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
