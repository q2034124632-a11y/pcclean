"""扫描引擎：按规则枚举可清理项，只读，不做任何删除。"""
from __future__ import annotations

import glob
import os
import string
import time
from dataclasses import dataclass, field
from typing import Callable, Iterable, List, Sequence

from . import guard
from .rules import DEFAULT_RULES, Rule


@dataclass
class Item:
    path: str
    size: int
    is_dir: bool
    mtime: float
    rule_id: str
    base: str = ""  # 该条目所属的规则根目录，清理前据此二次校验


@dataclass
class RuleScan:
    rule: Rule
    items: List[Item] = field(default_factory=list)
    skipped: List[tuple[str, str]] = field(default_factory=list)
    error: str = ""

    @property
    def total_size(self) -> int:
        return sum(i.size for i in self.items)

    @property
    def skipped_size(self) -> int:
        return 0


@dataclass
class ScanResult:
    rules: List[RuleScan] = field(default_factory=list)
    elapsed: float = 0.0

    @property
    def total_size(self) -> int:
        return sum(r.total_size for r in self.rules)

    @property
    def total_items(self) -> int:
        return sum(len(r.items) for r in self.rules)


def _dir_size(path: str, cancel=None) -> int:
    total = 0
    stack = [path]
    seen = 0
    while stack:
        if cancel is not None and cancel.is_set():
            break
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    # 每 64 个条目检查一次停止信号：大目录里也能及时响应 Esc
                    if (seen & 0x3F) == 0 and cancel is not None and cancel.is_set():
                        return total
                    seen += 1
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        else:
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def expand_bases(rule: Rule) -> List[str]:
    """把规则里的路径展开成真实存在的目录列表。"""
    found: List[str] = []
    seen = set()
    for raw in rule.paths:
        expanded = os.path.expandvars(raw)
        if any(ch in expanded for ch in "*?["):
            matches = sorted(glob.glob(expanded))
        else:
            matches = [expanded]
        for match in matches:
            path = os.path.normpath(match)
            key = os.path.normcase(path)
            if key in seen:
                continue
            if not os.path.isdir(path):
                continue
            ok, _reason = guard.validate_base_dir(path)
            if not ok:
                continue
            seen.add(key)
            found.append(path)
    return found


def _recycle_bin_size(cancel=None) -> int:
    """所有盘的回收站加起来（每个盘一个 $Recycle.Bin，清空时是全盘一起清）。"""
    total = 0
    for letter in string.ascii_uppercase:
        root = f"{letter}:\\$Recycle.Bin"
        if not os.path.isdir(root):
            continue
        if cancel is not None and cancel.is_set():
            break
        total += _dir_size(root, cancel)
    return total


def _too_recent(path: str, min_age_days: int) -> bool:
    if min_age_days <= 0:
        return False
    try:
        age = time.time() - os.path.getmtime(path)
    except OSError:
        return False
    return age < min_age_days * 86400


def scan_rule(rule: Rule, cancel=None) -> RuleScan:
    result = RuleScan(rule=rule)

    if rule.mode == "recyclebin":
        size = _recycle_bin_size(cancel)
        if size > 0:
            result.items.append(
                Item(path="回收站", size=size, is_dir=True, mtime=time.time(), rule_id=rule.id)
            )
        return result

    bases = expand_bases(rule)
    if not bases:
        return result

    for base in bases:
        if cancel is not None and cancel.is_set():
            break
        if rule.mode == "contents":
            try:
                with os.scandir(base) as it:
                    entries = [(entry.path, entry.is_dir(follow_symlinks=False)) for entry in it]
            except OSError as exc:
                result.skipped.append((base, f"无法读取：{exc.strerror or exc}"))
                continue
            for path, is_dir in entries:
                _collect(rule, base, path, is_dir, result, cancel)
        else:  # files
            for pattern in rule.patterns:
                for path in glob.glob(os.path.join(base, pattern)):
                    if os.path.isfile(path):
                        _collect(rule, base, path, False, result, cancel)

    return result


def _collect(rule: Rule, base: str, path: str, is_dir: bool, result: RuleScan, cancel) -> None:
    if cancel is not None and cancel.is_set():
        return
    ok, reason = guard.validate_target(path, base)
    if not ok:
        result.skipped.append((path, reason))
        return
    if _too_recent(path, rule.min_age_days):
        result.skipped.append((path, "文件较新，跳过"))
        return
    try:
        size = _dir_size(path, cancel) if is_dir else os.path.getsize(path)
        mtime = os.path.getmtime(path)
    except OSError as exc:
        result.skipped.append((path, f"无法访问：{exc.strerror or exc}"))
        return
    result.items.append(Item(path=path, size=size, is_dir=is_dir, mtime=mtime, rule_id=rule.id, base=base))


def scan_all(
    rules: Sequence[Rule] = DEFAULT_RULES,
    cancel=None,
    progress: Callable[[int, int, str], None] | None = None,
) -> ScanResult:
    started = time.time()
    out = ScanResult()
    total = len(rules)
    for index, rule in enumerate(rules, start=1):
        if cancel is not None and cancel.is_set():
            break
        if progress:
            progress(index, total, rule.name)
        out.rules.append(scan_rule(rule, cancel))
    out.elapsed = time.time() - started
    return out


def format_table(result: ScanResult, limit: int = 5) -> str:
    """命令行用的文本表格。limit<=0 表示列出每一条。"""
    from .winutil import human_size

    lines = []
    for rs in result.rules:
        if not rs.items:
            continue
        lines.append(f"[{rs.rule.category}] {rs.rule.name}  ({len(rs.items)} 项, {human_size(rs.total_size)})")
        shown = sorted(rs.items, key=lambda i: -i.size) if limit <= 0 else sorted(rs.items, key=lambda i: -i.size)[:limit]
        for item in shown:
            lines.append(f"    {human_size(item.size):>10}  {item.path}")
        if limit > 0 and len(rs.items) > limit:
            lines.append(f"    ... 另有 {len(rs.items) - limit} 项（加 --all 全部列出）")
    lines.append("")
    lines.append(f"合计可清理：{human_size(result.total_size)}，共 {result.total_items} 项，耗时 {result.elapsed:.1f}s")
    return "\n".join(lines)
