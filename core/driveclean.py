"""其他盘（非系统盘）的垃圾：升级残留、临时目录、散落的临时文件、回收站。

为什么单独一个模块：C 盘的规则是按「系统约定路径」（%TEMP%、浏览器缓存）写的，
D/E 盘没有这种约定，能清的只有几类**确定是垃圾**的东西——
升级残留（$WINDOWS.~BT / $WINDOWS.~WS / Windows.old / ESD\Download）、
盘根下的 Temp/tmp 目录、散落的临时文件扩展名。用户的电影、备份、项目目录一律不碰。
"""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from typing import Iterable, List, Optional, Sequence, Tuple

from . import drives, guard, paths, scanner, winutil

MB = 1024 * 1024

TMP_EXTS = (".tmp", ".temp", ".crdownload", ".part", ".partial", ".!ut")
"""下载中断/临时文件。不触碰 .bak/.old（用户可能故意留）。"""

UPGRADE_DIRS = ("$WINDOWS.~BT", "$WINDOWS.~WS", "Windows.old", os.path.join("ESD", "Download"))
"""Windows 升级过程中的残留目录，升级装完就可以删。"""

TEMP_DIR_NAMES = ("temp", "tmp", "temp files", "临时文件")
"""盘根下叫这些名字的目录。只认这几个名字，别的都不动。"""

RISK_LABEL = {"low": "安全", "medium": "注意", "high": "高风险"}

MAX_STRAY = 4000
STRAY_DEPTH = 3


@dataclass(frozen=True)
class JunkItem:
    kind: str
    name: str
    path: str
    size: int
    files: int
    risk: str = "low"
    default_on: bool = True
    note: str = ""
    paths: Tuple[str, ...] = ()
    movable: bool = True

    @property
    def size_text(self) -> str:
        return winutil.human_size(self.size)

    @property
    def risk_text(self) -> str:
        return RISK_LABEL.get(self.risk, self.risk)


def data_drives(include_system: bool = False) -> List[Tuple[str, str]]:
    """[(盘符, 根路径)]，默认只要非系统盘。"""
    sys_letter = guard.system_drive().rstrip(":\\").lower()
    out: List[Tuple[str, str]] = []
    for drive in drives.list_drives():
        letter = drive.letter.rstrip(":").upper()
        if not include_system and letter.lower() == sys_letter:
            continue
        out.append((letter, drive.root))
    return out


# ---------- 统计 ----------

def _stats(path: str, cancel=None) -> Tuple[int, int]:
    """目录体积与文件数（不跟随符号链接）。"""
    total = 0
    files = 0
    if os.path.isfile(path):
        try:
            return os.path.getsize(path), 1
        except OSError:
            return 0, 0
    for current, dirnames, filenames in os.walk(path, followlinks=False):
        if cancel is not None and cancel.is_set():
            return total, files
        dirnames[:] = [d for d in dirnames if not _is_link(os.path.join(current, d))]
        for filename in filenames:
            try:
                total += os.path.getsize(os.path.join(current, filename))
                files += 1
            except OSError:
                continue
    return total, files


def _is_link(path: str) -> bool:
    try:
        return os.path.islink(path)
    except OSError:
        return False


# ---------- 各类垃圾 ----------

def _recycle_item(letter: str, root: str) -> Optional[JunkItem]:
    path = os.path.join(root, "$Recycle.Bin")
    if letter.lower().rstrip(":\\") == guard.system_drive().lower().rstrip(":\\"):
        return None
    size, files = _stats(path)
    if size <= 0:
        return None
    return JunkItem(
        kind="recycle",
        name="回收站（%s 盘）" % letter,
        path=path,
        size=size,
        files=files,
        risk="medium",
        default_on=False,
        note="这里不能按文件搬：请用主界面的「清理」里勾「清空回收站」，会整盘永久清除",
        movable=False,
    )


def _upgrade_items(letter: str, root: str) -> List[JunkItem]:
    out: List[JunkItem] = []
    for rel in UPGRADE_DIRS:
        path = os.path.join(root, rel)
        if not os.path.isdir(path):
            continue
        size, files = _stats(path)
        if size <= 0:
            continue
        out.append(
            JunkItem(
                kind="upgrade",
                name="系统升级残留（%s）" % rel,
                path=path,
                size=size,
                files=files,
                risk="low",
                default_on=True,
                note="Windows 大版本升级留下的旧系统文件，升级完成且系统稳定后可以清；删前建议先确认能正常开机。",
            )
        )
    return out


def _temp_dir_items(letter: str, root: str) -> List[JunkItem]:
    out: List[JunkItem] = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return out
    for entry in entries:
        if not entry.is_dir(follow_symlinks=False):
            continue
        if entry.name.lower() not in TEMP_DIR_NAMES:
            continue
        size, files = _stats(entry.path)
        if size <= 0:
            continue
        out.append(
            JunkItem(
                kind="tempdir",
                name="临时目录（%s）" % entry.name,
                path=entry.path,
                size=size,
                files=files,
                risk="medium",
                default_on=False,
                note="盘根下叫 Temp/tmp 的目录，一般是浏览器或安装程序留下的；先确认里面没有你正在用的东西。",
            )
        )
    return out


def _stray_tempfiles(letter: str, root: str, min_age_days: int = 7, cancel=None) -> List[JunkItem]:
    cutoff = time.time() - max(1, min_age_days) * 86400
    found: List[str] = []
    total = 0
    base_depth = _depth(root)
    for current, dirnames, filenames in os.walk(root, followlinks=False):
        if cancel is not None and cancel.is_set():
            break
        if _depth(current) - base_depth >= STRAY_DEPTH:
            dirnames[:] = []
        dirnames[:] = [
            d for d in dirnames
            if d.lower() not in {n.lower() for n in ("$recycle.bin", "system volume information", "windows", "program files", "program files (x86)", "recovery")}
            and not _is_link(os.path.join(current, d))
        ]
        for filename in filenames:
            if not filename.lower().endswith(TMP_EXTS):
                continue
            full = os.path.join(current, filename)
            try:
                stat = os.stat(full)
            except OSError:
                continue
            if stat.st_mtime > cutoff:
                continue
            found.append(full)
            total += stat.st_size
            if len(found) >= MAX_STRAY:
                break
        if len(found) >= MAX_STRAY:
            break
    if not found:
        return []
    return [
        JunkItem(
            kind="tmpfile",
            name="散落的临时文件（%d 个）" % len(found),
            path=os.path.dirname(found[0]) + " 等",
            size=total,
            files=len(found),
            risk="low",
            default_on=True,
            note="超过 %d 天的 .tmp/.crdownload/.part 等下载中断文件；已跳过隐藏目录和符号链接。" % min_age_days,
            paths=tuple(found),
        )
    ]


def _depth(path: str) -> int:
    parts = [p for p in path.replace("/", "\\").split("\\") if p and not p.endswith(":")]
    return len(parts)


def scan_drive(letter: str, root: str, min_age_days: int = 7, cancel=None) -> List[JunkItem]:
    items: List[JunkItem] = []
    recycle = _recycle_item(letter, root)
    if recycle:
        items.append(recycle)
    items.extend(_upgrade_items(letter, root))
    items.extend(_temp_dir_items(letter, root))
    items.extend(_stray_tempfiles(letter, root, min_age_days, cancel))
    return items


def scan(include_system: bool = False, min_age_days: int = 7, cancel=None) -> List[JunkItem]:
    """扫所有数据盘（默认不含系统盘）。只读，不删任何东西。"""
    items: List[JunkItem] = []
    for letter, root in data_drives(include_system=include_system):
        if cancel is not None and cancel.is_set():
            break
        items.extend(scan_drive(letter, root, min_age_days, cancel))
    items.sort(key=lambda it: it.size, reverse=True)
    return items


def total_of(items: Iterable[JunkItem]) -> int:
    return sum(it.size for it in items if it.movable)


# ---------- 清理 ----------

def clean(items: Sequence[JunkItem], progress=None) -> Tuple[int, int, List[str]]:
    """把选中项搬进隔离区。返回 (成功条目数, 失败条目数, 错误列表)。"""
    from .cleaner import Quarantine

    quarantine = Quarantine()
    batch = quarantine.create_batch()
    targets: List[scanner.Item] = []
    for item in items:
        if not item.movable:
            continue
        if item.paths:
            for path in item.paths:
                targets.append(_target(path))
        else:
            targets.append(_target(item.path, is_dir=True))
    if not targets:
        return 0, 0, []
    outcome = quarantine.quarantine(targets, batch_id=batch, progress=progress, record={"rule": "drivejunk"})
    quarantine.purge_old(7)
    errors = ["%s：%s" % (path, reason) for path, reason in outcome.errors]
    return outcome.moved, outcome.failed, errors


def _target(path: str, is_dir: bool = False) -> scanner.Item:
    try:
        stat = os.stat(path)
        size = 0 if is_dir else stat.st_size
        mtime = stat.st_mtime
    except OSError:
        size, mtime = 0, 0.0
    real_dir = is_dir or os.path.isdir(path)
    # 目录本身就以自己为基准（guard 只对白名单里的垃圾目录放行这种情况），
    # 文件则以所在目录为基准。
    base = path if real_dir else os.path.dirname(path.rstrip("\\"))
    return scanner.Item(
        path=path,
        size=size,
        is_dir=real_dir,
        mtime=mtime,
        rule_id="drivejunk",
        base=base,
    )
