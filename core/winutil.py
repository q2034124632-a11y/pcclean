"""Windows 平台能力封装：管理员检测、提权、重启删除、回收站、磁盘空间。

只依赖标准库 ctypes，不引入第三方包，保证绿色免安装。
"""
from __future__ import annotations

import ctypes
import os
import shutil
import sys
from ctypes import wintypes

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
shell32 = ctypes.WinDLL("shell32", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

MOVEFILE_REPLACE_EXISTING = 0x1
MOVEFILE_DELAY_UNTIL_REBOOT = 0x4

SHERB_NOCONFIRMATION = 0x1
SHERB_NOPROGRESSUI = 0x2
SHERB_NOSOUND = 0x4

FILE_ATTRIBUTE_REPARSE_POINT = 0x400

kernel32.MoveFileExW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
kernel32.MoveFileExW.restype = wintypes.BOOL


def is_windows() -> bool:
    return os.name == "nt"


def is_admin() -> bool:
    """当前进程是否具有管理员权限。"""
    if not is_windows():
        return False
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    """以管理员身份重新拉起自身，成功返回 True（调用方应立即退出）。

    `extra_args` 追加在原有参数后面：打包成 exe 后 sys.executable 就是程序本身，
    不能把 exe 路径再当脚本参数传一遍（否则新进程的第一个参数是个陌生路径）。
    """
    if not is_windows():
        return False
    try:
        extra = list(extra_args or [])
        if getattr(sys, "frozen", False):
            args = list(sys.argv[1:]) + extra
        else:
            args = [os.path.abspath(sys.argv[0])] + list(sys.argv[1:]) + extra
        params = " ".join(f'"{a}"' for a in args)
        rc = shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
        return rc > 32
    except Exception:
        return False


def delete_on_reboot(path: str) -> bool:
    """登记为重启后删除（用于被占用的文件）。需要管理员权限。"""
    if not is_windows():
        return False
    try:
        return bool(kernel32.MoveFileExW(path, None, MOVEFILE_DELAY_UNTIL_REBOOT))
    except Exception:
        return False


def empty_recycle_bin() -> bool:
    """清空回收站。不可恢复，调用前必须由用户显式确认。"""
    if not is_windows():
        return False
    try:
        flags = SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND
        shell32.SHEmptyRecycleBinW(None, None, flags)
        return True
    except Exception:
        return False


def is_reparse_point(path: str) -> bool:
    """判断是否为符号链接 / 目录联接（junction），清理时一律不跟随。"""
    try:
        st = os.lstat(path)
        return bool(getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)
    except OSError:
        return False


def disk_free(path: str) -> tuple[int, int]:
    """返回 (可用字节, 总字节)。"""
    try:
        usage = shutil.disk_usage(path)
        return usage.free, usage.total
    except OSError:
        return 0, 0


def human_size(num: int) -> str:
    """字节数转人类可读。"""
    if num is None:
        return "-"
    value = float(num)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if value < 1024 or unit == "TB":
            if unit == "B":
                return f"{int(value)} {unit}"
            return f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} TB"
