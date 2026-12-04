"""磁盘空间分析：这个盘到底被谁占满了。

只读：不删任何东西。用户看着大小逐层点进去，选中后才交给隔离区。
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

MB = 1024 * 1024

# 这些目录不参与统计：要么是系统卷信息，要么会顺着链接跑到别的盘
SKIP_DIR_NAMES = {
    "$recycle.bin",
    "system volume information",
    "recovery",
    "perflogs",
    "$windows.~bt",
    "$windows.~ws",
    "windows.old",
}


@dataclass(frozen=True)
class UsageEntry:
    path: str
    name: str
    is_dir: bool
    size: int
    files: int = 0
    skipped: bool = False

    @property
    def kind(self) -> str:
        return "文件夹" if self.is_dir else "文件"


def skip_dir_name(name: str) -> bool:
    return (name or "").lower() in SKIP_DIR_NAMES


def folder_size(path: str, cancel=None) -> tuple[int, int]:
    """递归统计目录体积，返回 (字节, 文件数)。不跟随符号链接。"""
    total = 0
    files = 0
    try:
        with os.scandir(path) as it:
            for entry in it:
                if cancel is not None and cancel.is_set():
                    break
                try:
                    if entry.is_dir(follow_symlinks=False):
                        if skip_dir_name(entry.name):
                            continue
                        sub, sub_files = folder_size(entry.path, cancel)
                        total += sub
                        files += sub_files
                    elif entry.is_file(follow_symlinks=False):
                        size = entry.stat(follow_symlinks=False).st_size
                        total += size
                        files += 1
                except OSError:
                    continue
    except OSError:
        pass
    return total, files


def child_entries(
    folder: str,
    cancel=None,
    progress: Optional[Callable[[str], None]] = None,
) -> List[UsageEntry]:
    """列出一个目录下每一项的大小，按体积从大到小排序。"""
    entries: List[UsageEntry] = []
    try:
        with os.scandir(folder) as it:
            raw = list(it)
    except OSError:
        return entries

    for entry in raw:
        if cancel is not None and cancel.is_set():
            break
        try:
            is_dir = entry.is_dir(follow_symlinks=False)
        except OSError:
            continue
        if is_dir and skip_dir_name(entry.name):
            continue
        if progress is not None:
            progress(entry.name)
        if is_dir:
            size, files = folder_size(entry.path, cancel)
        else:
            try:
                size = entry.stat(follow_symlinks=False).st_size
            except OSError:
                size = 0
            files = 1
        entries.append(
            UsageEntry(path=entry.path, name=entry.name, is_dir=is_dir, size=size, files=files)
        )
    entries.sort(key=lambda e: (-e.size, e.name.lower()))
    return entries


def total_of(entries: Iterable[UsageEntry]) -> int:
    return sum(e.size for e in entries)


def percent(size: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return size * 100.0 / total


def percent_text(size: int, total: int) -> str:
    if total <= 0:
        return "-"
    value = percent(size, total)
    if value and value < 0.1:
        return "<0.1%"
    return f"{value:.1f}%"


def drive_summary(root: str) -> dict:
    """盘的使用情况（只读）。可用空间读不到时 free 为 None。"""
    import shutil

    try:
        usage = shutil.disk_usage(root)
        return {"root": root, "total": usage.total, "free": usage.free}
    except OSError:
        return {"root": root, "total": 0, "free": None}
