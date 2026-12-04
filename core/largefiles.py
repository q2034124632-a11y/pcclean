"""按体积找大文件。

只看用户自己的目录（桌面/下载/文档/视频/图片/音乐/用户根目录），跳过 AppData、
系统目录、程序目录和回收站——那些地方要么有专门规则管，要么根本不该让用户手动删。

扫描是只读的：这里只负责"列出哪些文件占地方"，删除统一走隔离区。
"""

from __future__ import annotations

import heapq
import os
from dataclasses import dataclass
from typing import Callable, Iterable, List, Optional

MB = 1024 * 1024
DEFAULT_MIN_MB = 100
DEFAULT_LIMIT = 100

# 名字命中就整棵子树跳过（全小写比较）
SKIP_DIR_NAMES = {
    "appdata",
    "node_modules",
    ".git",
    ".cache",
    ".gradle",
    ".m2",
    "windows",
    "program files",
    "program files (x86)",
    "programdata",
    "system volume information",
    "$recycle.bin",
    "recovery",
    "perflogs",
}

Progress = Optional[Callable[[int, int], None]]


@dataclass(frozen=True)
class BigFile:
    path: str
    size: int
    mtime: float

    @property
    def folder(self) -> str:
        return os.path.dirname(self.path)

    @property
    def name(self) -> str:
        return os.path.basename(self.path)


def skip_dir_name(name: str) -> bool:
    return name.strip().lower() in SKIP_DIR_NAMES


def scan_large_files(
    roots: Iterable[str],
    min_size: int = DEFAULT_MIN_MB * MB,
    limit: int = DEFAULT_LIMIT,
    cancel=None,
    progress: Progress = None,
) -> List[BigFile]:
    """返回体积最大的前 limit 个文件，按体积从大到小。

    cancel 是一个 threading.Event；置位后尽快返回已经找到的部分，供界面"停止"用。
    """
    if min_size <= 0:
        min_size = 1
    if limit <= 0:
        limit = DEFAULT_LIMIT

    found: List[BigFile] = []
    visited = 0
    cancelled = False

    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root, onerror=lambda _e: None):
            if cancel is not None and cancel.is_set():
                cancelled = True
                break
            dirs[:] = [
                name
                for name in dirs
                if not skip_dir_name(name)
                and not os.path.islink(os.path.join(current, name))
            ]
            for name in files:
                path = os.path.join(current, name)
                try:
                    if os.path.islink(path):
                        continue
                    stat = os.stat(path)
                except OSError:
                    continue
                visited += 1
                if progress is not None and visited % 200 == 0:
                    progress(visited, len(found))
                if stat.st_size >= min_size:
                    found.append(BigFile(path=path, size=stat.st_size, mtime=stat.st_mtime))
        if cancelled:
            break

    return largest(found, limit)


def largest(files: Iterable[BigFile], limit: int = DEFAULT_LIMIT) -> List[BigFile]:
    """体积前 limit 名，稳定按 (体积降序, 路径)。"""
    items = sorted(files, key=lambda f: (-f.size, f.path))
    return items[: max(0, limit)]


def top_paths(files: Iterable[BigFile], k: int) -> List[BigFile]:
    """内存友好版本：不把全部文件排序，用堆取前 k 个（大目录时更快）。"""
    heap: list = []
    for item in files:
        if len(heap) < k:
            heapq.heappush(heap, (item.size, item.path, item))
        elif item.size > heap[0][0]:
            heapq.heapreplace(heap, (item.size, item.path, item))
    return [entry[2] for entry in sorted(heap, key=lambda e: -e[0])]


def user_roots() -> List[str]:
    """默认扫描范围：用户根目录（AppData 由 skip_dir_name 排除）。

    用户根目录本身就包含桌面/下载/文档/视频等，没必要再逐个加，否则同一个文件会走两遍。
    只有在用户目录不存在时才退回逐个子目录。
    """
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    if home and os.path.isdir(home):
        return [home]
    roots: List[str] = []
    for name in ("Downloads", "Desktop", "Documents", "Videos", "Pictures", "Music"):
        path = os.path.join(home, name)
        if os.path.isdir(path):
            roots.append(path)
    return roots
