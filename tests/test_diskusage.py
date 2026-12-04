"""磁盘空间分析测试：用临时目录，不碰真盘。"""
from __future__ import annotations

import os
import shutil
import tempfile
import threading
import unittest

from core import diskusage


def make_tree(root: str) -> None:
    os.makedirs(os.path.join(root, "a", "c"), exist_ok=True)
    with open(os.path.join(root, "a", "b.bin"), "wb") as fh:
        fh.write(b"x" * 300)
    with open(os.path.join(root, "a", "c", "d.bin"), "wb") as fh:
        fh.write(b"y" * 100)
    with open(os.path.join(root, "t.txt"), "wb") as fh:
        fh.write(b"z" * 50)


class ChildEntriesTests(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="pcclean-du-")
        make_tree(self.root)

    def tearDown(self):
        shutil.rmtree(self.root, ignore_errors=True)

    def test_sorted_by_size_desc(self):
        entries = diskusage.child_entries(self.root)
        self.assertEqual([e.name for e in entries], ["a", "t.txt"])
        self.assertEqual(entries[0].size, 400)
        self.assertEqual(entries[0].files, 2)
        self.assertTrue(entries[0].is_dir)
        self.assertEqual(entries[1].size, 50)
        self.assertEqual(entries[1].kind, "文件")

    def test_total_and_percent(self):
        entries = diskusage.child_entries(self.root)
        total = diskusage.total_of(entries)
        self.assertEqual(total, 450)
        self.assertAlmostEqual(diskusage.percent(entries[0].size, total), 88.9, places=1)
        self.assertEqual(diskusage.percent_text(0, 0), "-")
        self.assertEqual(diskusage.percent_text(1, 100000), "<0.1%")

    def test_skips_recycle_and_system_dirs(self):
        os.makedirs(os.path.join(self.root, "$RECYCLE.BIN", "x"), exist_ok=True)
        with open(os.path.join(self.root, "$RECYCLE.BIN", "x", "big.bin"), "wb") as fh:
            fh.write(b"q" * 4096)
        names = [e.name for e in diskusage.child_entries(self.root)]
        self.assertNotIn("$RECYCLE.BIN", names)
        self.assertTrue(diskusage.skip_dir_name("System Volume Information"))

    def test_cancel_returns_partial_or_empty(self):
        event = threading.Event()
        event.set()
        self.assertEqual(diskusage.child_entries(self.root, cancel=event), [])
        self.assertEqual(diskusage.folder_size(self.root, cancel=event), (0, 0))

    def test_missing_folder_is_empty_not_crash(self):
        self.assertEqual(diskusage.child_entries(os.path.join(self.root, "nope")), [])

    def test_folder_size_matches(self):
        size, files = diskusage.folder_size(os.path.join(self.root, "a"))
        self.assertEqual((size, files), (400, 2))

    def test_drive_summary_missing(self):
        info = diskusage.drive_summary(os.path.join(self.root, "nope"))
        self.assertIsNone(info["free"])


if __name__ == "__main__":
    unittest.main()
