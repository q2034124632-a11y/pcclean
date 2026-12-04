"""space 模块：只读解释「空间被谁占了」。"""
import os
import tempfile
import unittest
from unittest import mock

from core import space


class RowTests(unittest.TestCase):
    def test_dataclass_fields(self):
        row = space.Row("a", "1 MB", "说明", "能清")
        self.assertEqual(row.movable, "能清")


class SystemFileTests(unittest.TestCase):
    def test_system_files_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name, size in (("pagefile.sys", 1024), ("hiberfil.sys", 2048)):
                with open(os.path.join(tmp, name), "wb") as fh:
                    fh.write(b"x" * size)
            rows = space._system_file_rows(tmp.rstrip("\\"))
        names = [r.name for r in rows]
        self.assertTrue(any("pagefile" in n for n in names))
        self.assertTrue(any("hiberfil" in n for n in names))
        by_name = {r.name: r for r in rows}
        page = [r for n, r in by_name.items() if "pagefile" in n][0]
        hiber = [r for n, r in by_name.items() if "hiberfil" in n][0]
        self.assertEqual(page.movable, "不建议动")
        self.assertEqual(hiber.movable, "需管理员")

    def test_missing_files_are_skipped(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(space._system_file_rows(tmp.rstrip("\\")), [])


class TopDirTests(unittest.TestCase):
    def _entry(self, name, size, is_dir):
        return type("E", (), {"name": name, "size": size, "is_dir": is_dir, "files": 1})()

    def test_known_folders_get_explanations(self):
        fake = [self._entry("Users", 10 * 1024**3, True), self._entry("pagefile.sys", 1024, False)]
        with mock.patch.object(space.diskusage, "child_entries", return_value=fake):
            rows = space._top_dirs("C:")
        self.assertEqual(rows[0].name, "Users\\")
        self.assertIn("资料", rows[0].note)
        self.assertEqual(rows[0].movable, "不能删")
        self.assertEqual(rows[1].movable, "不能删")

    def test_limit(self):
        fake = [self._entry("d%d" % i, 1024, True) for i in range(20)]
        with mock.patch.object(space.diskusage, "child_entries", return_value=fake):
            self.assertEqual(len(space._top_dirs("C:", limit=5)), 5)


class CollectTests(unittest.TestCase):
    def test_four_sections_with_titles(self):
        with mock.patch.object(space, "_top_dirs", return_value=[space.Row("Users\\", "1 GB", "", "不能删")]), \
             mock.patch.object(space, "_quarantine_section", return_value=space.Section("隔离区", [], "空")), \
             mock.patch.object(space, "_system_file_rows", return_value=[]):
            sections = space.collect("C")
        titles = [s.title for s in sections]
        self.assertEqual(len(sections), 5)
        self.assertIn("我们能清的", titles[0])
        self.assertIn("系统文件", titles[1])
        self.assertIn("谁占得最多", titles[2])
        self.assertIn("隔离区", titles[3])
        self.assertIn("为什么清得少", titles[4])

    def test_drive_letter_normalised(self):
        # 只传 "C" 也必须能拼成 "C:\"，否则系统文件与目录统计会全空
        with mock.patch.object(space, "_top_dirs", return_value=[]) as top:
            space.collect("C")
        self.assertEqual(top.call_args[0][0], "C:")

    def test_advice_mentions_recycle_and_quarantine(self):
        with mock.patch.object(space, "_top_dirs", return_value=[]), \
             mock.patch.object(space, "_quarantine_section", return_value=space.Section("隔离区", [], "")), \
             mock.patch.object(space, "_system_file_rows", return_value=[]):
            text = space.format_text("C:")
        self.assertIn("回收站", text)
        self.assertIn("清空隔离区", text)


if __name__ == "__main__":
    unittest.main()
