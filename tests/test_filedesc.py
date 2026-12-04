"""「这是做什么的」说明的测试：分类、兜底、按大小补充。"""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest

from core import filedesc


class DescribeFileTests(unittest.TestCase):
    def test_video(self) -> None:
        text = filedesc.describe(r"D:\Movies\a.mp4", False, 1024 * 1024)
        self.assertIn("视频文件", text)
        self.assertIn("重新下载", text)

    def test_disc_image(self) -> None:
        text = filedesc.describe(r"D:\iso\win11.iso", False, 5 * 1024 ** 3)
        self.assertIn("镜像", text)
        self.assertIn("GB", text, "超过 1GB 应该补一句体积")

    def test_installer(self) -> None:
        self.assertIn("安装包", filedesc.describe(r"D:\dl\setup.exe"))

    def test_unknown_extension_is_honest(self) -> None:
        text = filedesc.describe(r"D:\data\weird.zzz")
        self.assertIn("认不出", text)
        self.assertIn("双击打开看看", text)

    def test_no_extension(self) -> None:
        self.assertIn("认不出", filedesc.describe(r"D:\data\README"))

    def test_small_file_gets_no_size_note(self) -> None:
        self.assertNotIn("GB", filedesc.describe(r"D:\a.mp4", False, 100))

    def test_every_registered_type_has_text(self) -> None:
        for ext, (kind, short, what, advice) in filedesc._KINDS.items():
            self.assertTrue(kind and short and what and advice, ext)


class DescribeFolderTests(unittest.TestCase):
    def test_windows(self) -> None:
        text = filedesc.describe_folder(r"C:\Windows")
        self.assertIn("系统", text)
        self.assertIn("删坏", text)

    def test_users(self) -> None:
        self.assertIn("个人文件", filedesc.describe_folder(r"C:\Users"))

    def test_appdata(self) -> None:
        self.assertIn("AppData", filedesc.describe_folder(r"C:\Users\a\AppData"))

    def test_unknown_folder_falls_back_honestly(self) -> None:
        text = filedesc.describe_folder(r"D:\Movies\2024")
        self.assertIn("点进去看看", text)

    def test_trailing_slash(self) -> None:
        self.assertIn("临时目录", filedesc.describe_folder("D:\\Temp\\"))

    def test_name_hint_for_unknown_folder(self) -> None:
        text = filedesc.describe_folder(r"D:\Driver")
        self.assertIn("驱动", text)
        self.assertIn("确认", text)

    def test_hint_text_is_not_a_promise(self) -> None:
        self.assertIn("不确定就留着", filedesc.describe_folder(r"E:\Movie"))

    def test_is_dir_flag_wins(self) -> None:
        self.assertIn("文件夹", filedesc.describe(r"D:\Downloads", is_dir=True))


class ShortNameTests(unittest.TestCase):
    def test_short_labels_are_short(self) -> None:
        for path in (r"a.mp4", r"a.iso", r"a.exe", r"a.log", r"a.zzz"):
            self.assertLessEqual(len(filedesc.short(path)), 8, path)

    def test_duplicate_text(self) -> None:
        text = filedesc.describe_duplicate_group(3, 2 * 1024 ** 2)
        self.assertIn("3 个副本", text)
        self.assertIn("留一份", text)

    def test_duplicate_file_text(self) -> None:
        self.assertIn("副本", filedesc.describe_duplicate_file(r"D:\a\b.mp4"))


class SniffTests(unittest.TestCase):
    def setUp(self) -> None:
        self.dir = tempfile.mkdtemp(prefix="pcclean_desc_")
        self.addCleanup(shutil.rmtree, self.dir, True)

    def _write(self, name: str, head: bytes) -> str:
        path = os.path.join(self.dir, name)
        with open(path, "wb") as fh:
            fh.write(head)
        return path

    def test_exe_by_magic_even_with_odd_extension(self) -> None:
        path = self._write("weird.zzz", b"MZ" + b"\x00" * 200)
        text = filedesc.describe(path)
        self.assertIn("程序文件", text)
        self.assertIn("按文件内容判断", text)

    def test_zip_by_magic(self) -> None:
        path = self._write("a.qqq", b"PK\x03\x04" + b"\x00" * 100)
        self.assertIn("压缩包", filedesc.describe(path))

    def test_plain_text_by_content(self) -> None:
        path = self._write("notes", "这是一段中文笔记".encode("utf-8"))
        text = filedesc.describe(path)
        self.assertIn("纯文本", text)

    def test_unknown_binary_still_honest(self) -> None:
        path = self._write("blob.zzz", bytes(range(1, 40)) * 4)
        text = filedesc.describe(path)
        self.assertIn("认不出", text)
        self.assertIn("双击打开看看", text)

    def test_missing_file_does_not_crash(self) -> None:
        self.assertIn("认不出", filedesc.describe(os.path.join(self.dir, "nope.qqq")))

    def test_short_unknown_is_file(self) -> None:
        self.assertEqual(filedesc.short("a.zzz"), "文件")


class NewKindsTests(unittest.TestCase):
    def test_source_and_config_are_known(self) -> None:
        for ext in (".py", ".xml", ".json", ".js", ".pyd", ".pak", ".svg", ".msg"):
            self.assertIn(ext, filedesc._KINDS, ext)

    def test_config_explains_risk(self) -> None:
        text = filedesc.describe(r"D:\app\settings.json")
        self.assertIn("默认设置", text)


class GameTests(unittest.TestCase):
    def test_private_game_formats_are_recognized(self) -> None:
        for ext in (".bik", ".sack", ".msh", ".vdf", ".keystream", ".usm"):
            text = filedesc.describe("D:\\game\\x" + ext)
            self.assertIn("游戏", text, ext)

    def test_game_advice_says_use_platform_verify(self) -> None:
        self.assertIn("验证文件完整性", filedesc.describe(r"D:\game\a.pak"))

    def test_subtitle(self) -> None:
        self.assertIn("字幕", filedesc.describe(r"D:\movie\a.srt"))

    def test_game_folder(self) -> None:
        text = filedesc.describe(r"D:\Games", is_dir=True)
        self.assertIn("游戏目录", text)


if __name__ == "__main__":
    unittest.main()
