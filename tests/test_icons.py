"""图标：PNG 编码、BGRA 转换、来源挑选、缓存。"""
import os
import struct
import tempfile
import unittest
import zlib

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
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "notepad.exe")
            with open(os.path.join(os.environ["WINDIR"], "System32", "notepad.exe"), "rb") as fh:
                with open(src, "wb") as out:
                    out.write(fh.read())
            first = icons.cached_png(src)
            second = icons.cached_png(src)
            self.assertTrue(first and os.path.isfile(first))
            self.assertEqual(first, second)
            with open(first, "rb") as fh:
                self.assertTrue(fh.read(8).startswith(b"\x89PNG"))

    def test_missing_file_returns_none(self):
        self.assertIsNone(icons.cached_png(os.path.join(tempfile.gettempdir(), "no-such.exe")))

    def test_appx_has_no_icon(self):
        self.assertIsNone(icons.icon_for_app(AppInfo(name="x", kind="appx")))


if __name__ == "__main__":
    unittest.main()
