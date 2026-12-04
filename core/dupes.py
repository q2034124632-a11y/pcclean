"""找重复文件：先按大小分组，再比指纹，最后全文件哈希确认。

三步是有意为之——直接全量哈希一个用户目录要几分钟，先按大小筛掉绝大多数，
再用前 64KB 指纹筛一轮，最后才读整文件。默认只处理 >= 1MB 的文件。

只读模块：找到之后默认全部不勾选，删哪些由用户决定，删除统一走隔离区。
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Tuple

MB = 1024 * 1024
DEFAULT_MIN_MB = 1
DEFAULT_LIMIT_FILES = 20000
QUICK_BYTES = 64 * 1024
FULL_CHUNK = 1024 * 1024


@dataclass
class DupGroup:
    size: int
    digest: str
    files: List[str] = field(default_factory=list)

    @property
    def wasted(self) -> int:
        """删掉多余副本能省回的字节数（保留一个）。"""
        return self.size * max(0, len(self.files) - 1)

    @property
    def count(self) -> int:
        return len(self.files)


def _size_of(path: str) -> int:
    try:
        return os.stat(path).st_size
    except OSError:
        return -1


def _mtime_of(path: str) -> float:
    try:
        return os.stat(path).st_mtime
    except OSError:
        return 0.0


def quick_hash(path: str, length: int = QUICK_BYTES) -> str:
    """文件头指纹：便宜、足以区分大部分"大小相同但内容不同"的文件。"""
    digest = hashlib.blake2b(digest_size=16)
    try:
        with open(path, "rb") as handle:
            digest.update(handle.read(length))
    except OSError:
        return ""
    return digest.hexdigest()


def full_hash(path: str) -> str:
    digest = hashlib.sha256()
    try:
        with open(path, "rb") as handle:
            while True:
                chunk = handle.read(FULL_CHUNK)
                if not chunk:
                    break
                digest.update(chunk)
    except OSError:
        return ""
    return digest.hexdigest()


def collect_candidates(
    roots: Iterable[str],
    min_size: int = DEFAULT_MIN_MB * MB,
    limit_files: int = DEFAULT_LIMIT_FILES,
    cancel=None,
    skip_dir=None,
) -> List[Tuple[int, str]]:
    """收集 (大小, 路径)，只保留可能有重复的大小。"""
    sizes: Dict[int, List[str]] = {}
    total = 0
    for root in roots:
        if not root or not os.path.isdir(root):
            continue
        for current, dirs, files in os.walk(root, onerror=lambda _e: None):
            if cancel is not None and cancel.is_set():
                break
            dirs[:] = [
                name
                for name in dirs
                if not os.path.islink(os.path.join(current, name))
                and (skip_dir is None or not skip_dir(name))
            ]
            for name in files:
                path = os.path.join(current, name)
                try:
                    if os.path.islink(path):
                        continue
                    stat = os.stat(path)
                except OSError:
                    continue
                if stat.st_size < min_size:
                    continue
                sizes.setdefault(stat.st_size, []).append(path)
                total += 1
                if total >= limit_files:
                    break
            if total >= limit_files:
                break
        if total >= limit_files:
            break

    pairs: List[Tuple[int, str]] = []
    for size, paths in sizes.items():
        if len(paths) > 1:
            pairs.extend((size, path) for path in paths)
    return pairs


def find_duplicates(
    roots: Iterable[str],
    min_size: int = DEFAULT_MIN_MB * MB,
    limit_files: int = DEFAULT_LIMIT_FILES,
    cancel=None,
    skip_dir=None,
) -> List[DupGroup]:
    """返回重复组，按"能省回多少"从多到少。"""
    pairs = collect_candidates(
        roots, min_size=min_size, limit_files=limit_files, cancel=cancel, skip_dir=skip_dir
    )
    if not pairs:
        return []

    # 第二轮：同大小里按文件头指纹分组
    by_quick: Dict[Tuple[int, str], List[str]] = {}
    for size, path in pairs:
        if cancel is not None and cancel.is_set():
            return []
        mark = quick_hash(path)
        if not mark:
            continue
        by_quick.setdefault((size, mark), []).append(path)

    # 第三轮：指纹相同的才读整文件
    groups: List[DupGroup] = []
    for (size, _mark), paths in by_quick.items():
        if len(paths) < 2:
            continue
        by_full: Dict[str, List[str]] = {}
        for path in paths:
            if cancel is not None and cancel.is_set():
                return _sorted(groups)
            digest = full_hash(path)
            if digest:
                by_full.setdefault(digest, []).append(path)
        for digest, same in by_full.items():
            if len(same) > 1:
                groups.append(DupGroup(size=size, digest=digest, files=sorted(same)))
    return _sorted(groups)


def _sorted(groups: List[DupGroup]) -> List[DupGroup]:
    return sorted(groups, key=lambda g: (-g.wasted, g.size, g.files[0]))


def select_to_remove(files: List[str], keep: str = "oldest") -> List[str]:
    """在"保留哪一个"的规则下，返回应该删掉的路径。

    keep: "oldest" 保留最早修改的（通常是原件），"newest" 保留最新的，
    也可以传一个确切路径表示保留它自己。
    """
    if len(files) <= 1:
        return []
    if keep in {"oldest", "newest"}:
        ordered = sorted(files, key=_mtime_of, reverse=(keep == "newest"))
        keeper = ordered[0]
    else:
        keeper = keep if keep in files else files[0]
    return [path for path in files if path != keeper]


def summarize(groups: Iterable[DupGroup]) -> Tuple[int, int]:
    """(组数, 可省字节)，给界面显示汇总用。"""
    total = 0
    count = 0
    for group in groups:
        count += 1
        total += group.wasted
    return count, total
