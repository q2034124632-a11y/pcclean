#!/usr/bin/env python3
"""跨盘搬移的空间保护：宁可报错，也不要把隔离区所在盘写爆。

运行：py tests\\test_crossdrive.py
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import cleaner, scanner  # noqa: E402
from core.cleaner import Quarantine  # noqa: E402


class CrossDriveSpaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="pcclean_xd_")
        self.src_dir = os.path.join(self.tmp, "src")
        os.makedirs(self.src_dir)
        self.file = os.path.join(self.src_dir, "movie.bin")
        with open(self.file, "wb") as fh:
            fh.write(b"x" * 4096)

    def tearDown(self):
        import shutil

        shutil.rmtree(self.tmp, ignore_errors=True)

    def _item(self):
        st = os.stat(self.file)
        return scanner.Item(
            path=self.file,
            size=st.st_size,
            is_dir=False,
            mtime=st.st_mtime,
            rule_id="largefiles",
            base=self.src_dir,
        )

    def test_cross_drive_without_space_fails_instead_of_filling_disk(self):
        """跨盘 + 隔离区盘几乎没空间时：不搬，返回清楚的失败原因。"""
        q = Quarantine(root=os.path.join(self.tmp, "q"))
        with mock.patch.object(cleaner, "_cross_drive", return_value=True), mock.patch.object(
            cleaner, "_free_space", return_value=1024
        ):
            outcome = q.quarantine([self._item()])
        self.assertEqual(outcome.moved, 0)
        self.assertEqual(outcome.failed, 1)
        self.assertEqual(os.path.exists(self.file), True)
        path, reason = outcome.errors[0]
        self.assertEqual(path, self.file)
        self.assertIn("空间不足", reason)

    def test_cross_drive_with_space_moves_normally(self):
        """空间够的时候跨盘照常搬（move 退化成复制+删除）。"""
        q = Quarantine(root=os.path.join(self.tmp, "q"))
        with mock.patch.object(cleaner, "_cross_drive", return_value=True), mock.patch.object(
            cleaner, "_free_space", return_value=10 * 1024 * 1024
        ):
            outcome = q.quarantine([self._item()])
        self.assertEqual(outcome.moved, 1)
        self.assertEqual(outcome.failed, 0)
        self.assertFalse(os.path.exists(self.file))
        self.assertEqual(q.total_size(), 4096)

    def test_same_drive_never_checks_free_space(self):
        """同盘搬移不需要空间检查（rename，不复制）。"""
        q = Quarantine(root=os.path.join(self.tmp, "q"))
        with mock.patch.object(cleaner, "_cross_drive", return_value=False), mock.patch.object(
            cleaner, "_free_space", side_effect=AssertionError("不该被调用")
        ):
            outcome = q.quarantine([self._item()])
        self.assertEqual(outcome.moved, 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
