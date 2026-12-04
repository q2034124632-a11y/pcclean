"""大文件扫描的单元测试。"""

import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import largefiles  # noqa: E402

MB = 1024 * 1024


def _write(path: str, size: int) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(b"x" * size)


class ScanTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean-large-")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_filters_by_min_size_and_sorts(self) -> None:
        _write(os.path.join(self.root, "small.bin"), MB)
        _write(os.path.join(self.root, "mid.bin"), 3 * MB)
        _write(os.path.join(self.root, "big.bin"), 6 * MB)
        found = largefiles.scan_large_files([self.root], min_size=2 * MB)
        self.assertEqual([f.name for f in found], ["big.bin", "mid.bin"])
        self.assertEqual(found[0].size, 6 * MB)

    def test_limit_keeps_only_largest(self) -> None:
        for size in (2, 4, 8):
            _write(os.path.join(self.root, f"f{size}.bin"), size * MB)
        found = largefiles.scan_large_files([self.root], min_size=MB, limit=2)
        self.assertEqual([f.name for f in found], ["f8.bin", "f4.bin"])

    def test_skips_appdata_and_system_names(self) -> None:
        _write(os.path.join(self.root, "keep.bin"), 2 * MB)
        _write(os.path.join(self.root, "AppData", "Local", "hidden.bin"), 9 * MB)
        _write(os.path.join(self.root, "node_modules", "blob.bin"), 9 * MB)
        found = largefiles.scan_large_files([self.root], min_size=MB)
        self.assertEqual([f.name for f in found], ["keep.bin"])

    def test_cancel_returns_partial(self) -> None:
        for i in range(5):
            _write(os.path.join(self.root, f"c{i}.bin"), 2 * MB)
        # 用一个马上置位的 Event 模拟"用户点了停止"
        import threading

        event = threading.Event()
        event.set()
        found = largefiles.scan_large_files([self.root], min_size=MB, cancel=event)
        self.assertEqual(found, [])

    def test_folder_property(self) -> None:
        path = os.path.join(self.root, "a", "b.bin")
        _write(path, 2 * MB)
        found = largefiles.scan_large_files([self.root], min_size=MB)
        self.assertEqual(found[0].folder, os.path.dirname(path))

    def test_largest_and_top_paths_agree(self) -> None:
        items = [
            largefiles.BigFile(path="a", size=10, mtime=0),
            largefiles.BigFile(path="b", size=30, mtime=0),
            largefiles.BigFile(path="c", size=20, mtime=0),
        ]
        self.assertEqual(
            [f.path for f in largefiles.largest(items, 2)],
            [f.path for f in largefiles.top_paths(items, 2)],
        )

    def test_skip_dir_name_is_case_insensitive(self) -> None:
        self.assertTrue(largefiles.skip_dir_name("APPDATA"))
        self.assertTrue(largefiles.skip_dir_name(" Windows "))
        self.assertFalse(largefiles.skip_dir_name("Downloads"))

    def test_missing_root_is_ignored(self) -> None:
        found = largefiles.scan_large_files([os.path.join(self.root, "nope")], min_size=MB)
        self.assertEqual(found, [])


if __name__ == "__main__":
    unittest.main()
