"""应用数据目录定位。

默认放用户本地应用目录（%LOCALAPPDATA%\\PCClean）。但如果那个位置写不进去
（受限账号、安全软件锁目录、程序放在只读盘、从 U 盘运行等），就逐级回退，
而不是直接崩在 PermissionError 上。

可用环境变量 PCCLEAN_HOME 强制指定（客服排查时很方便）。
"""
from __future__ import annotations

import functools
import os
import sys

APP_DIR_NAME = "PCClean"


def _candidates() -> list[str]:
    out: list[str] = []
    forced = os.environ.get("PCCLEAN_HOME")
    if forced:
        out.append(forced)

    for var in ("LOCALAPPDATA", "APPDATA", "PROGRAMDATA"):
        base = os.environ.get(var)
        if base:
            out.append(os.path.join(base, APP_DIR_NAME))

    # 程序自己所在目录（onedir 形态下常见）
    try:
        if getattr(sys, "frozen", False):
            here = os.path.dirname(os.path.abspath(sys.executable))
        else:
            here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    except Exception:
        here = os.getcwd()
    out.append(os.path.join(here, APP_DIR_NAME + "Data"))
    out.append(os.path.join(os.getcwd(), APP_DIR_NAME + "Data"))
    return out


def _writable(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".write_test")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


@functools.lru_cache(maxsize=8)
def data_dir(sub: str = "") -> str:
    """返回一个确实可写的应用数据目录；全部失败时抛 OSError。"""
    tried: list[str] = []
    for cand in _candidates():
        target = os.path.join(cand, sub) if sub else cand
        tried.append(target)
        if _writable(target):
            return target
    raise OSError("找不到可写的数据目录，已尝试：" + "；".join(tried))


# ---------------------------------------------------------------- 设置文件

SETTINGS_NAME = "settings.json"


def settings_path() -> str:
    return os.path.join(data_dir(), SETTINGS_NAME)


def load_settings() -> dict:
    import json

    try:
        with open(settings_path(), "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_settings(data: dict) -> None:
    import json

    target = settings_path()
    tmp = target + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, target)


# ---------------------------------------------------------------- 隔离区位置


def fixed_drives() -> list[tuple[str, int]]:
    """返回 [(盘符, 剩余字节)]，只含固定盘，按剩余空间从大到小。"""
    out: list[tuple[str, int]] = []
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        mask = kernel32.GetLogicalDrives()
        for index in range(26):
            if not (mask >> index) & 1:
                continue
            letter = chr(ord("A") + index)
            root = letter + ":\\"
            if kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) != 3:  # 3 = 固定盘
                continue
            free = drive_free(root)
            if free is None:
                continue
            out.append((letter, free))
    except (AttributeError, OSError):
        return []
    out.sort(key=lambda item: item[1], reverse=True)
    return out


def drive_free(root: str) -> int | None:
    try:
        usage = shutil_disk_usage(root)
        return usage.free
    except OSError:
        return None


def shutil_disk_usage(path: str):
    import shutil

    return shutil.disk_usage(path)


def configured_quarantine() -> str | None:
    value = load_settings().get("quarantine_dir")
    return value if isinstance(value, str) and value.strip() else None


def set_quarantine_dir(path: str | None) -> None:
    """写进设置；传 None 表示回到"自动挑空间最多的盘"。"""
    data = load_settings()
    if path:
        data["quarantine_dir"] = path
    else:
        data.pop("quarantine_dir", None)
    save_settings(data)


def best_drive() -> str | None:
    drives = fixed_drives()
    return drives[0][0] if drives else None


def quarantine_dir() -> str:
    """隔离区位置，优先级：手动设置 > PCCLEAN_HOME（测试/工控）> 空间最多的盘 > 数据目录。"""
    configured = configured_quarantine()
    if configured and _writable(configured):
        return configured

    if os.environ.get("PCCLEAN_HOME"):
        return os.path.join(data_dir(), "quarantine")

    for letter, _space in fixed_drives():
        cand = os.path.join(letter + ":\\", "PCCleanData", "quarantine")
        if _writable(cand):
            return cand

    return os.path.join(data_dir(), "quarantine")


def legacy_quarantine_dirs() -> list[str]:
    """历史上可能存过批次的隔离区目录（换位置后旧批次仍留在那里）。"""
    out: list[str] = []
    for var in ("LOCALAPPDATA", "APPDATA"):
        base = os.environ.get(var)
        if base:
            out.append(os.path.join(base, APP_DIR_NAME, "quarantine"))
    try:
        out.append(os.path.join(data_dir(), "quarantine"))
    except OSError:
        pass
    seen: list[str] = []
    for path in out:
        if path not in seen:
            seen.append(path)
    return seen
