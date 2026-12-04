"""软件图标：把 exe/ico 里的图标取出来，转成 PNG 给界面用。

为什么不用第三方库：整个项目一直是「零第三方依赖」跑在 PyInstaller 上，
为了一个 16 像素的图标引入 Pillow 会把交付包撑大十几 MB。
这里用 Win32 的 ExtractIconEx + DrawIconEx 画到 DIB 上，再自己写一个
最小的 PNG 编码器（zlib 是标准库）。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import hashlib
import os
import struct
import zlib
from typing import List, Optional, Tuple

from . import paths

ICON_SIZE = 16
"""界面上 Treeview 的行高能放下的大小。"""


# ---------- PNG 编码 ----------

def encode_png(width: int, height: int, rgba: bytes) -> bytes:
    """把 RGBA（逐行、每像素 4 字节）编码成 PNG。纯函数，方便测试。"""
    stride = width * 4
    if len(rgba) != stride * height:
        raise ValueError("RGBA 数据长度不对")
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter: None
        raw += rgba[y * stride:(y + 1) * stride]
    compressed = zlib.compress(bytes(raw), 9)

    def chunk(kind: bytes, data: bytes) -> bytes:
        body = struct.pack(">I", len(data)) + kind + data
        return body + struct.pack(">I", zlib.crc32(kind + data) & 0xFFFFFFFF)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", compressed)
        + chunk(b"IEND", b"")
    )


def bgra_to_rgba(buf: bytes) -> bytes:
    """DIB 是 BGRA，PNG 要 RGBA；同时把全透明像素的杂色清掉。"""
    out = bytearray(len(buf))
    for i in range(0, len(buf), 4):
        b, g, r, a = buf[i], buf[i + 1], buf[i + 2], buf[i + 3]
        if a == 0:
            r = g = b = 0
        out[i] = r
        out[i + 1] = g
        out[i + 2] = b
        out[i + 3] = a
    return bytes(out)


# ---------- Win32 ----------

class _BITMAPINFOHEADER(ctypes.Structure):
    _fields_ = [
        ("biSize", wt.DWORD),
        ("biWidth", wt.LONG),
        ("biHeight", wt.LONG),
        ("biPlanes", wt.WORD),
        ("biBitCount", wt.WORD),
        ("biCompression", wt.DWORD),
        ("biSizeImage", wt.DWORD),
        ("biXPelsPerMeter", wt.LONG),
        ("biYPelsPerMeter", wt.LONG),
        ("biClrUsed", wt.DWORD),
        ("biClrImportant", wt.DWORD),
    ]


class _BITMAPINFO(ctypes.Structure):
    _fields_ = [("bmiHeader", _BITMAPINFOHEADER), ("bmiColors", wt.DWORD * 3)]


DI_NORMAL = 0x0003
DIB_RGB_COLORS = 0
LR_LOADFROMFILE = 0x0010
IMAGE_ICON = 1


def _win_api():
    return (
        ctypes.windll.shell32,
        ctypes.windll.user32,
        ctypes.windll.gdi32,
    )


def icon_from_file(path: str, size: int = ICON_SIZE) -> Optional[bytes]:
    """从 exe/dll/ico 里取第 0 个图标，返回 PNG 字节。失败返回 None。"""
    if not path or not os.path.isfile(path):
        return None
    try:
        shell32, user32, gdi32 = _win_api()
    except (AttributeError, OSError):
        return None

    big = wt.HICON()
    small = wt.HICON()
    try:
        count = shell32.ExtractIconExW(str(path), 0, ctypes.byref(big), ctypes.byref(small), 1)
    except OSError:
        return None
    hicon = big.value or small.value
    if not count or not hicon:
        # 有些 Windows 对未签名 exe 返回 0；退回 LoadImage
        try:
            user32.LoadImageW.restype = wt.HANDLE
            loaded = user32.LoadImageW(None, str(path), IMAGE_ICON, size, size, LR_LOADFROMFILE)
        except OSError:
            loaded = None
        if not loaded:
            return None
        hicon = loaded

    try:
        return _hicon_to_png(hicon, size)
    finally:
        try:
            user32.DestroyIcon(hicon)
        except OSError:
            pass


def _hicon_to_png(hicon, size: int) -> Optional[bytes]:
    _shell32, user32, gdi32 = _win_api()
    screen = user32.GetDC(None)
    if not screen:
        return None
    hdc = gdi32.CreateCompatibleDC(screen)
    if not hdc:
        user32.ReleaseDC(None, screen)
        return None

    bmi = _BITMAPINFO()
    header = bmi.bmiHeader
    header.biSize = ctypes.sizeof(_BITMAPINFOHEADER)
    header.biWidth = size
    header.biHeight = -size  # 负数 = 自上而下，省一次翻转
    header.biPlanes = 1
    header.biBitCount = 32
    header.biCompression = 0  # BI_RGB

    bits = ctypes.c_void_p()
    hbm = gdi32.CreateDIBSection(
        hdc, ctypes.byref(bmi), DIB_RGB_COLORS, ctypes.byref(bits), None, 0
    )
    try:
        if not hbm or not bits:
            return None
        old = gdi32.SelectObject(hdc, hbm)
        try:
            ok = user32.DrawIconEx(hdc, 0, 0, hicon, size, size, 0, None, DI_NORMAL)
        finally:
            gdi32.SelectObject(hdc, old)
        if not ok:
            return None
        buf = ctypes.string_at(bits, size * size * 4)
        return encode_png(size, size, bgra_to_rgba(buf))
    finally:
        if hbm:
            gdi32.DeleteObject(hbm)
        gdi32.DeleteDC(hdc)
        user32.ReleaseDC(None, screen)


# ---------- 缓存 ----------

def cache_dir() -> str:
    return paths.data_dir("icons")


def _key(source: str) -> str:
    try:
        stamp = int(os.path.getmtime(source))
    except OSError:
        stamp = 0
    digest = hashlib.sha1(("%s|%s" % (source.lower(), stamp)).encode("utf-8", "replace"))
    return digest.hexdigest()[:16]


def cached_png(source: str, size: int = ICON_SIZE) -> Optional[str]:
    """返回缓存好的 PNG 路径；没有就现场生成。失败返回 None。"""
    if not source:
        return None
    folder = cache_dir()
    target = os.path.join(folder, "%s-%d.png" % (_key(source), size))
    if os.path.isfile(target):
        return target
    data = icon_from_file(source, size)
    if not data:
        return None
    try:
        os.makedirs(folder, exist_ok=True)
        tmp = target + ".tmp"
        with open(tmp, "wb") as fh:
            fh.write(data)
        os.replace(tmp, target)
    except OSError:
        return None
    return target


# ---------- 选哪个文件当图标源 ----------

def icon_candidates(app) -> List[str]:
    """按可信度排序的图标来源：注册表 DisplayIcon > 卸载程序 > 安装目录里的 exe。"""
    out: List[str] = []
    display_icon = getattr(app, "display_icon", "") or ""
    if display_icon:
        raw = display_icon.strip().strip('"')
        # DisplayIcon 常见形式：C:\x\a.exe,0  /  C:\x\a.ico
        if "," in raw and not raw.lower().endswith(".ico"):
            raw = raw.rsplit(",", 1)[0].strip().strip('"')
        if raw and os.path.isfile(raw):
            out.append(raw)

    from . import softmgr

    uninstall = getattr(app, "uninstall_string", "") or ""
    if uninstall:
        try:
            command = softmgr.split_command_line(uninstall)
            program = softmgr.resolve_program(command[0]) if command else ""
        except Exception:  # noqa: BLE001
            program = ""
        if program and os.path.isfile(program) and program.lower().endswith((".exe", ".dll")):
            out.append(program)

    location = getattr(app, "install_location", "") or ""
    if location and os.path.isdir(location):
        try:
            names = sorted(
                n for n in os.listdir(location) if n.lower().endswith((".exe", ".ico"))
            )
        except OSError:
            names = []
        for name in names[:3]:
            out.append(os.path.join(location, name))

    seen = set()
    unique: List[str] = []
    for path in out:
        key = path.lower()
        if key not in seen:
            seen.add(key)
            unique.append(path)
    return unique


def icon_for_app(app) -> Optional[str]:
    """给一款软件找到能用的图标（PNG 缓存路径）。商店应用暂不处理。"""
    if getattr(app, "is_appx", False):
        return None
    for source in icon_candidates(app):
        png = cached_png(source)
        if png:
            return png
    return None


def clear_cache() -> int:
    """删掉所有缓存图标，返回删除个数（界面上的「刷新清单」用不上，留给排查）。"""
    folder = cache_dir()
    if not os.path.isdir(folder):
        return 0
    count = 0
    for name in os.listdir(folder):
        if not name.lower().endswith(".png"):
            continue
        try:
            os.remove(os.path.join(folder, name))
            count += 1
        except OSError:
            pass
    return count
