"""图标：PNG 编码、BGRA 转换、来源挑选、缓存。"""
import os
import struct
import tempfile
import unittest
import zlib
from unittest import mock

from core import icons
from core.softmgr import AppInfo


class PngTests(unittest.TestCase):
    def test_encode_png_header_and_pixels(self):
        rgba = bytes([255, 0, 0, 255, 0, 255, 0, 128])
        data = icons.encode_png(2, 1, rgba)
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))
        width, height = struct.unpack(">II", data[16:24])
        self.assertEqual((width, height), (2, 1))
        # 取出 IDAT 解压，第一字节应是 filter=0，其余是原始像素
        idat_at = data.find(b"IDAT")
        length = struct.unpack(">I", data[idat_at - 4:idat_at])[0]
        raw = zlib.decompress(data[idat_at + 4:idat_at + 4 + length])
        self.assertEqual(raw[0], 0)
        self.assertEqual(raw[1:], rgba)

    def test_encode_png_rejects_bad_length(self):
        with self.assertRaises(ValueError):
            icons.encode_png(2, 2, b"\x00" * 4)

    def test_bgra_to_rgba_swaps_and_clears_transparent(self):
        buf = bytes([10, 20, 30, 255, 1, 2, 3, 0])
        out = icons.bgra_to_rgba(buf)
        self.assertEqual(out[:4], bytes([30, 20, 10, 255]))
        self.assertEqual(out[4:], bytes([0, 0, 0, 0]))


class CandidateTests(unittest.TestCase):
    def test_display_icon_index_suffix_stripped(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "app.exe")
            open(exe, "wb").close()
            app = AppInfo(name="x", display_icon=exe + ",0")
            self.assertEqual(icons.icon_candidates(app)[0], exe)

    def test_order_display_icon_first(self):
        with tempfile.TemporaryDirectory() as tmp:
            icon = os.path.join(tmp, "logo.ico")
            other = os.path.join(tmp, "uninst.exe")
            for path in (icon, other):
                open(path, "wb").close()
            app = AppInfo(name="x", display_icon=icon, uninstall_string=other)
            self.assertEqual(icons.icon_candidates(app)[0], icon)

    def test_missing_sources_yield_empty(self):
        app = AppInfo(name="x", display_icon="", uninstall_string="", install_location="")
        self.assertEqual(icons.icon_candidates(app), [])


class CacheTests(unittest.TestCase):
    def test_cached_png_is_stable_and_reused(self):
        """缓存逻辑不该依赖“这台机器能不能真的抽图标”（CI 的无桌面会话抽不出来）。"""
        fake_png = icons.encode_png(16, 16, bytes([255, 0, 0, 255]) * 256)
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "app.exe")
            with open(src, "wb") as fh:
                fh.write(b"MZ")
            with mock.patch.object(icons, "icon_from_file", return_value=fake_png) as extractor:
                first = icons.cached_png(src)
                second = icons.cached_png(src)
                self.assertTrue(first and os.path.isfile(first))
                self.assertEqual(first, second)
                self.assertEqual(extractor.call_count, 1, "第二次应该直接读缓存，不该再抽一次")
                with open(first, "rb") as fh:
                    self.assertTrue(fh.read(8).startswith(b"\x89PNG"))

    def test_cache_is_rewritten_when_source_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "app.exe")
            with open(src, "wb") as fh:
                fh.write(b"MZ")
            first_png = icons.encode_png(16, 16, bytes([1, 2, 3, 255]) * 256)
            second_png = icons.encode_png(16, 16, bytes([9, 8, 7, 255]) * 256)
            with mock.patch.object(icons, "icon_from_file", return_value=first_png):
                path_a = icons.cached_png(src)
            os.utime(src, (1, 1))  # 改修改时间 → 缓存键变化
            with mock.patch.object(icons, "icon_from_file", return_value=second_png):
                path_b = icons.cached_png(src)
            self.assertNotEqual(path_a, path_b)

    def test_real_icon_extraction_when_available(self):
        """真机验证：能抽就得是合法 PNG；CI 的无桌面会话抽不出来时跳过，不假装失败。"""
        source = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "notepad.exe")
        if not os.path.isfile(source):
            self.skipTest("这台机器没有 notepad.exe")
        data = icons.icon_from_file(source)
        if data is None:
            self.skipTest("这台机器（通常是没有桌面会话的 CI）提取不到图标")
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_missing_file_returns_none(self):
        self.assertIsNone(icons.cached_png(os.path.join(tempfile.gettempdir(), "no-such.exe")))

    def test_appx_has_no_icon(self):
        self.assertIsNone(icons.icon_for_app(AppInfo(name="x", kind="appx")))


if __name__ == "__main__":
    unittest.main()
