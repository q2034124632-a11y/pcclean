"""重复文件查找的单元测试。

重点验证三件事：同大小不同内容不会被误判成重复、3 份相同只算 2 份可省、
"保留哪一个"的规则挑得对。
"""

import os
import shutil
import sys
import tempfile
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core import dupes  # noqa: E402

MB = 1024 * 1024


def _write(path: str, content: bytes, mtime: float | None = None) -> None:
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(content)
    if mtime is not None:
        os.utime(path, (mtime, mtime))


class FindTests(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="pcclean-dupe-")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_identical_files_grouped(self) -> None:
        blob = b"D" * (2 * MB)
        _write(os.path.join(self.root, "a.bin"), blob)
        _write(os.path.join(self.root, "sub", "b.bin"), blob)
        groups = dupes.find_duplicates([self.root], min_size=MB)
        self.assertEqual(len(groups), 1)
        self.assertEqual(groups[0].count, 2)
        self.assertEqual(groups[0].wasted, 2 * MB)

    def test_same_size_different_content_not_grouped(self) -> None:
        _write(os.path.join(self.root, "a.bin"), b"A" * MB)
        _write(os.path.join(self.root, "b.bin"), b"B" * MB)
        self.assertEqual(dupes.find_duplicates([self.root], min_size=MB), [])

    def test_three_copies_waste_two(self) -> None:
        blob = b"Z" * MB
        for name in ("1.bin", "2.bin", "3.bin"):
            _write(os.path.join(self.root, name), blob)
        groups = dupes.find_duplicates([self.root], min_size=MB)
        self.assertEqual(groups[0].count, 3)
        self.assertEqual(groups[0].wasted, 2 * MB)

    def test_below_min_size_ignored(self) -> None:
        _write(os.path.join(self.root, "a.bin"), b"S" * 1000)
        _write(os.path.join(self.root, "b.bin"), b"S" * 1000)
        self.assertEqual(dupes.find_duplicates([self.root], min_size=MB), [])

    def test_unique_files_ignored(self) -> None:
        _write(os.path.join(self.root, "only.bin"), b"U" * (2 * MB))
        self.assertEqual(dupes.find_duplicates([self.root], min_size=MB), [])

    def test_sorted_by_wasted_desc(self) -> None:
        small = b"s" * MB
        big = b"b" * (4 * MB)
        for name in ("s1.bin", "s2.bin"):
            _write(os.path.join(self.root, "small", name), small)
        _write(os.path.join(self.root, "big", "b1.bin"), big)
        _write(os.path.join(self.root, "big", "b2.bin"), big)
        groups = dupes.find_duplicates([self.root], min_size=MB)
        self.assertEqual(groups[0].size, 4 * MB)

    def test_quick_hash_reads_only_head(self) -> None:
        a = os.path.join(self.root, "a.bin")
        b = os.path.join(self.root, "b.bin")
        prefix = b"HEAD" + b"0" * (64 * 1024)      # 前 64KB 完全一致
        _write(a, prefix + b"1" * 100)
        _write(b, prefix + b"2" * 100)
        self.assertEqual(dupes.quick_hash(a), dupes.quick_hash(b))
        self.assertNotEqual(dupes.full_hash(a), dupes.full_hash(b))


class SelectTests(unittest.TestCase):
    def test_keep_oldest(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            old = os.path.join(tmp, "old.bin")
            mid = os.path.join(tmp, "mid.bin")
            new = os.path.join(tmp, "new.bin")
            _write(old, b"a", now - 300)
            _write(mid, b"a", now - 200)
            _write(new, b"a", now - 100)
            remove = dupes.select_to_remove([old, mid, new], keep="oldest")
            self.assertEqual(sorted(remove), sorted([mid, new]))

    def test_keep_newest(self) -> None:
        now = time.time()
        with tempfile.TemporaryDirectory() as tmp:
            old = os.path.join(tmp, "old.bin")
            new = os.path.join(tmp, "new.bin")
            _write(old, b"a", now - 300)
            _write(new, b"a", now - 100)
            self.assertEqual(dupes.select_to_remove([old, new], keep="newest"), [old])

    def test_keep_explicit_path(self) -> None:
        self.assertEqual(
            dupes.select_to_remove(["/a", "/b", "/c"], keep="/b"), ["/a", "/c"]
        )

    def test_single_file(self) -> None:
        self.assertEqual(dupes.select_to_remove(["/only"]), [])

    def test_summarize(self) -> None:
        groups = [
            dupes.DupGroup(size=MB, digest="x", files=["a", "b"]),
            dupes.DupGroup(size=MB, digest="y", files=["c", "d", "e"]),
        ]
        self.assertEqual(dupes.summarize(groups), (2, 3 * MB))


if __name__ == "__main__":
    unittest.main()
