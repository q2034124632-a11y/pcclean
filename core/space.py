"""空间去哪了：只读解释「为什么清出来的不多」。

这个模块只回答一个问题，而且只读：C 盘的字节到底被谁占着，其中哪些我们能碰、
哪些碰不了（或者不该碰）。写它的原因是用户最常问的一句话——
「怎么才清出这么点？」
"""
from __future__ import annotations

import os
import shutil
from dataclasses import dataclass, field
from typing import List

from . import diskusage, paths, winutil

SYSTEM_FILES = [
    ("pagefile.sys", "虚拟内存文件", "系统在用，删不掉；可以在「系统属性 → 高级 → 性能」里改大小或挪到别的盘"),
    ("hiberfil.sys", "休眠文件", "等于内存大小。不用休眠可以关掉（需管理员），能省几个 GB"),
    ("swapfile.sys", "UWP 交换文件", "系统在用，不能删"),
]


@dataclass
class Row:
    name: str
    size: str
    note: str
    movable: str  # 能清 / 不能删 / 需管理员 / 不建议动


@dataclass
class Section:
    title: str
    rows: List[Row] = field(default_factory=list)
    summary: str = ""


def _system_file_rows(drive: str) -> List[Row]:
    rows: List[Row] = []
    for name, label, note in SYSTEM_FILES:
        path = os.path.join(drive + "\\", name)
        if not os.path.exists(path):
            continue
        try:
            size = os.path.getsize(path)
        except OSError:
            continue
        movable = "不建议动" if name != "hiberfil.sys" else "需管理员"
        rows.append(Row("%s（%s）" % (label, name), winutil.human_size(size), note, movable))
    return rows


def _top_dirs(drive: str, limit: int = 8) -> List[Row]:
    rows: List[Row] = []
    try:
        entries = diskusage.child_entries(drive + "\\", cancel=None)
    except OSError:
        return rows
    for entry in entries[:limit]:
        if entry.is_dir:
            note = {
                "Users": "你的资料（文档/桌面/下载/微信文件）。只有缓存算垃圾，资料我们不动",
                "Windows": "系统本体。大头是组件存储 WinSxS（硬链接），直接删会坏系统",
                "Program Files": "装好的软件。要清就在「软件管理」里正常卸载",
                "Program Files (x86)": "装好的软件（32 位）。同上",
                "ProgramData": "软件共用的数据，混着缓存和配置，只按规则清已知缓存",
            }.get(entry.name, "软件或系统在用，按规则只清已知缓存")
            rows.append(Row(entry.name + "\\", winutil.human_size(entry.size), note, "不能删"))
        else:
            rows.append(Row(entry.name, winutil.human_size(entry.size), "系统文件", "不能删"))
    return rows


def _quarantine_section() -> Section:
    from .cleaner import Quarantine

    try:
        q = Quarantine()
        total = q.total_size()
        count = len(q.list_batches())
    except OSError as exc:
        return Section("隔离区", [Row("读取失败", "-", str(exc), "-")])
    rows = [
        Row(
            "隔离区里的文件",
            winutil.human_size(total),
            "已经搬离原位，但还没删：%d 个批次，在 %s" % (count, q.root),
            "能清",
        )
    ]
    if total:
        rows.append(
            Row(
                "怎么真正释放",
                winutil.human_size(total),
                "点「清空隔离区」才会从磁盘删除；这一步不可还原",
                "能清",
            )
        )
    return Section("隔离区", rows, "隔离区还占着 %s" % winutil.human_size(total))


def collect(drive: str = "") -> List[Section]:
    """返回报告分节（只读，不删任何东西）。"""
    raw = (drive or os.environ.get("SystemDrive") or "C:").strip()
    drive = raw[:2] if len(raw) >= 2 else raw + ":"
    sections: List[Section] = []

    from . import scanner
    from .rules import DEFAULT_RULES

    result = scanner.scan_all(DEFAULT_RULES)
    rule_rows: List[Row] = []
    total = 0
    for rs in sorted(result.rules, key=lambda r: r.total_size, reverse=True):
        if rs.total_size <= 0:
            continue
        total += rs.total_size
        if rs.rule.default_on:
            movable = "能清"
        else:
            movable = "默认没勾（风险偏高，自己决定）"
        rule_rows.append(
            Row(
                rs.rule.name,
                winutil.human_size(rs.total_size),
                "%d 项命中；%s" % (len(rs.items), rs.rule.note or "缓存/临时文件"),
                movable,
            )
        )
    sections.append(
        Section(
            "① 我们能清的（规则覆盖的缓存和临时文件）",
            rule_rows,
            "合计 %s" % winutil.human_size(total),
        )
    )

    sections.append(Section("② 系统文件（不是垃圾，但占地方）", _system_file_rows(drive)))

    sections.append(Section("③ 谁占得最多（%s 一层目录）" % drive, _top_dirs(drive)))

    sections.append(_quarantine_section())

    advice = [
        "这台机器清出来的不多，通常不是软件坏了：真正占地方的是系统文件和你的资料，不是缓存。",
        "回收站在规则里默认没勾——它清空后不可还原，所以交给你决定；勾上通常能多出几百 MB 到几 GB。",
        "Windows 更新缓存要管理员才删得动：以管理员身份重试一遍，才能清到 SoftwareDistribution。",
        "休眠文件 hibernate（等于内存大小）可以关掉省空间，但笔记本会失去休眠；这一步我们不做，需要你自己在命令行执行 powercfg /h off。",
        "页面文件 pagefile 几十 GB 是正常的，挪到别的盘能腾 C 盘，但属于系统配置，工具不碰。",
        "隔离区里的东西还在磁盘上：想真正看到 C 盘变大，点「清空隔离区」。",
    ]
    sections.append(
        Section(
            "④ 为什么清得少（按顺序看）",
            [Row("提示 %d" % (i + 1), "", text, "") for i, text in enumerate(advice)],
        )
    )
    return sections


def format_text(drive: str = "") -> str:
    lines: List[str] = []
    for section in collect(drive):
        lines.append(section.title)
        if section.summary:
            lines.append("  " + section.summary)
        for row in section.rows:
            if row.size:
                lines.append("  %-34s %10s  %s" % (row.name, row.size, row.movable))
            else:
                lines.append("  " + row.note)
            if row.size and row.note:
                lines.append("       " + row.note)
        lines.append("")
    return "\n".join(lines)
