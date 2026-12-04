"""盘符探测：这台机器上有哪些盘、各有多少空间。

只做只读查询，不碰任何文件。用于"跨盘清理"：大文件 / 重复文件 / 磁盘空间分析
都要先知道能选哪些盘。
"""
from __future__ import annotations

import ctypes
import os
import string
from dataclasses import dataclass
from typing import List

DRIVE_UNKNOWN = 0
DRIVE_NO_ROOT_DIR = 1
DRIVE_REMOVABLE = 2
DRIVE_FIXED = 3
DRIVE_REMOTE = 4
DRIVE_CDROM = 5
DRIVE_RAMDISK = 6

_TYPE_LABEL = {
    DRIVE_FIXED: "本地磁盘",
    DRIVE_REMOVABLE: "可移动磁盘",
    DRIVE_REMOTE: "网络盘",
    DRIVE_CDROM: "光驱",
    DRIVE_RAMDISK: "内存盘",
}


@dataclass(frozen=True)
class Drive:
    """一个盘符的基本信息（只读快照）。"""

    letter: str  # 大写，带冒号，如 "C:"
    total: int  # 总字节，未知时 0
    free: int  # 可用字节，未知时 0
    drive_type: int

    @property
    def root(self) -> str:
        return self.letter + "\\"

    @property
    def type_label(self) -> str:
        return _TYPE_LABEL.get(self.drive_type, "未知")

    @property
    def is_fixed(self) -> bool:
        return self.drive_type == DRIVE_FIXED

    @property
    def total_gb(self) -> float:
        return self.total / (1024 ** 3) if self.total else 0.0

    @property
    def free_gb(self) -> float:
        return self.free / (1024 ** 3) if self.free else 0.0

    @property
    def used_gb(self) -> float:
        return max(0.0, self.total_gb - self.free_gb)

    @property
    def label(self) -> str:
        if self.total:
            return f"{self.letter} 盘（{self.free_gb:.1f} GB 可用 / {self.total_gb:.1f} GB）"
        return f"{self.letter} 盘（{self.type_label}）"


def _kernel32():
    return ctypes.windll.kernel32


def _drive_type(root: str) -> int:
    try:
        return int(_kernel32().GetDriveTypeW(root))
    except Exception:  # noqa: BLE001 - 读不到就当未知，不阻塞列表
        return DRIVE_UNKNOWN


def _free_space(root: str) -> tuple[int, int]:
    """返回 (可用字节, 总字节)；失败返回 (0, 0)。"""
    free = ctypes.c_ulonglong(0)
    total = ctypes.c_ulonglong(0)
    try:
        ok = _kernel32().GetDiskFreeSpaceExW(
            ctypes.c_wchar_p(root),
            ctypes.byref(free),
            ctypes.byref(total),
            None,
        )
        if not ok:
            return 0, 0
        return int(free.value), int(total.value)
    except Exception:  # noqa: BLE001
        return 0, 0


def list_drives(fixed_only: bool = True) -> List[Drive]:
    """列出所有盘。默认只返回本地固定磁盘（可移动盘和网络盘要显式要求）。"""
    drives: List[Drive] = []
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\"
        if not os.path.exists(root):
            continue
        dtype = _drive_type(root)
        if dtype in (DRIVE_NO_ROOT_DIR, DRIVE_UNKNOWN):
            continue
        if fixed_only and dtype != DRIVE_FIXED:
            continue
        free, total = _free_space(root)
        drives.append(Drive(letter=f"{letter}:", total=total, free=free, drive_type=dtype))
    return drives


def drive_root(letter: str) -> str:
    """把 "d" / "d:" / "D:\\" 统一成 "D:\\\\"；带子路径的输入直接拒绝。"""
    text = (letter or "").strip().upper()
    if not text or text[0] not in string.ascii_uppercase:
        raise ValueError(f"不是有效的盘符：{letter!r}")
    rest = text[1:]
    if rest not in ("", ":", ":\\"):
        raise ValueError(f"不是有效的盘符：{letter!r}")
    return text[0] + ":\\"


def is_valid_drive(letter: str) -> bool:
    try:
        root = drive_root(letter)
    except ValueError:
        return False
    return os.path.isdir(root)


def scan_roots(letter: str) -> List[str]:
    """跨盘扫描范围：系统盘用用户目录（避免把整个 C 盘走一遍），其他盘用根目录。"""
    root = drive_root(letter)
    if root[:2].lower() == (os.environ.get("SystemDrive", "C:") or "C:").strip().rstrip("\\").lower()[:2]:
        home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
        if home and os.path.isdir(home):
            return [home]
    return [root]
