#!/usr/bin/env python3
"""PCClean —— C 盘 / 垃圾清理工具（隔离区可还原版）。

默认打开图形界面，也支持命令行，方便批量测试和远程排查。

用法：
  py app.py                     打开界面
  py app.py --scan              扫描并输出文本报告
  py app.py --scan --json       输出 JSON
  py app.py --clean --yes       清理默认勾选项（进隔离区）
  py app.py --clean --rules user_temp,win_temp --yes
  py app.py --batches           查看隔离区批次
  py app.py --restore <批次ID>   还原
  py app.py --purge <批次ID>     彻底删除某批次
  py app.py --soft              列出已安装软件
  py app.py --soft-uninstall 名称 --yes   卸载指定软件
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import queue
import subprocess
import sys
import threading
import time
import tkinter as tk
import webbrowser
from tkinter import filedialog, messagebox, ttk

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core import (
    diskusage,
    driveclean,
    drives,
    adware,
    dupes,
    explain,
    filedesc,
    guard,
    icons,
    largefiles,
    notify,
    paths,
    popup,
    reinstall,
    scanner,
    softmgr,
    space,
    startup,
    updater,
    version,
    winutil,
)
from core import license as license_mod
from core.cleaner import Quarantine
from core.machine import machine_id_grouped
from core.rules import DEFAULT_RULES, RISK_HIGH, RISK_LABEL, RISK_LOW, RISK_MEDIUM, get_rule

APP_NAME = "PCClean"
BG = "#f7f8fa"
CARD = "#ffffff"
TEXT = "#1f2329"
MUTED = "#8a919f"
ACCENT = "#2b7fff"
DANGER = "#e5484d"
FONT = "Microsoft YaHei UI"

RETRY_FILE = "retry_failed.json"
# 提权重启后，新进程把重试结果记在这里，由主界面在日志里补一句
_last_retry_report: str | None = None


def retry_file_path() -> str:
    return os.path.join(paths.data_dir(), RETRY_FILE)


def save_retry_items(items) -> str:
    """把"上次删除失败"的项写盘，供提权重启后的新进程读取。"""
    payload = {
        "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "items": [
            {
                "path": i.path,
                "size": i.size,
                "is_dir": i.is_dir,
                "mtime": i.mtime,
                "rule_id": i.rule_id,
                "base": i.base,
            }
            for i in items
        ],
    }
    target = retry_file_path()
    os.makedirs(os.path.dirname(target), exist_ok=True)
    tmp = target + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, target)
    return target


def load_retry_items() -> list:
    """读回失败项；已经不存在的路径直接丢掉（重启期间被别的程序清了）。"""
    try:
        with open(retry_file_path(), "r", encoding="utf-8") as fh:
            payload = json.load(fh)
    except (OSError, ValueError):
        return []
    out = []
    for raw in payload.get("items", []):
        path = raw.get("path", "")
        if not path or not os.path.exists(path):
            continue
        out.append(
            scanner.Item(
                path=path,
                size=int(raw.get("size") or 0),
                is_dir=bool(raw.get("is_dir")),
                mtime=float(raw.get("mtime") or 0),
                rule_id=raw.get("rule_id", "retry"),
                base=raw.get("base", ""),
            )
        )
    return out


def clear_retry_file() -> None:
    try:
        os.remove(retry_file_path())
    except OSError:
        pass


def _quarantine_drive_root() -> str:
    """隔离区实际所在盘的根（"C:\\"）；隔离区可能在 D 盘，不能一律按 C 盘报。"""
    drive = os.path.splitdrive(Quarantine().root)[0]
    return (drive + "\\") if drive else "C:\\"


def run_retry_failed() -> str:
    """管理员进程启动时调用：只重试上次失败的项，返回一句结果摘要。"""
    items = load_retry_items()
    if not items:
        clear_retry_file()
        return "以管理员重试：没有可重试的项（文件可能已被清理或不存在）"
    q = Quarantine()
    q.purge_old(7)
    batch = q.create_batch()
    outcome = q.quarantine(items, batch)
    clear_retry_file()
    detail = f"以管理员重试：移入隔离区 {outcome.moved} 项（{winutil.human_size(outcome.freed)}）"
    if outcome.pending_reboot:
        detail += f"，{outcome.pending_reboot} 项排进重启删除"
    if outcome.failed:
        detail += f"，仍失败 {outcome.failed} 项（多为被正在运行的程序占用）"
    return detail


# --------------------------------------------------------------------------
# 命令行
# --------------------------------------------------------------------------
def cli_adscan(as_json: bool) -> int:
    findings = adware.scan_all()
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "id": f.id,
                        "kind": f.kind,
                        "severity": f.severity,
                        "title": f.title,
                        "location": f.location,
                        "detail": f.detail,
                        "suggestion": f.suggestion,
                        "fixable": f.fix_kind != "none",
                    }
                    for f in findings
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0

    print("广告与弹窗来源检查（只读）")
    print("=" * 60)
    if not findings:
        print("没有发现明确证据的可疑项。")
        return 0
    for f in findings:
        print(f"[{adware.SEVERITY_LABEL.get(f.severity, '?')}] {adware.KIND_LABEL.get(f.kind, f.kind)}  {f.title}")
        print(f"    位置：{f.location}")
        for line in f.detail.splitlines():
            print(f"    {line}")
        print(f"    建议：{f.suggestion}")
        print(f"    ID：{f.id}")
        print()
    fixable = sum(1 for f in findings if f.fix_kind != "none")
    print(f"共 {len(findings)} 项，其中 {fixable} 项可自动修复。")
    if fixable:
        print("修复：--adfix <ID> 或 --adfix all --yes")
    return 0


def cli_adfix(target: str, yes: bool) -> int:
    findings = [f for f in adware.scan_all() if f.fix_kind != "none"]
    if target.lower() != "all":
        findings = [f for f in findings if f.id == target]
        if not findings:
            print("没找到该 ID（先运行 --adscan 查看）。")
            return 1
    if not findings:
        print("没有可修复项。")
        return 0
    if not yes:
        print(f"将修复 {len(findings)} 项，需要加 --yes 确认：")
        for f in findings:
            print(" -", f.title)
        return 1

    fixer = adware.Fixer()
    ok_count = 0
    for f in findings:
        ok, msg = fixer.fix(f)
        print(("成功 " if ok else "失败 ") + f.title + " —— " + msg)
        ok_count += 1 if ok else 0
    print(f"\n完成 {ok_count}/{len(findings)}，备份在 {fixer.batch_dir}")
    return 0 if ok_count == len(findings) else 1


def cli_scan(as_json: bool, show_all: bool = False) -> int:
    result = scanner.scan_all(DEFAULT_RULES)
    if as_json:
        payload = {
            "total_size": result.total_size,
            "total_items": result.total_items,
            "rules": [
                {
                    "id": rs.rule.id,
                    "name": rs.rule.name,
                    "category": rs.rule.category,
                    "risk": rs.rule.risk,
                    "size": rs.total_size,
                    "count": len(rs.items),
                    "skipped": len(rs.skipped),
                    "items": [
                        {"path": i.path, "size": i.size, "is_dir": i.is_dir} for i in rs.items
                    ],
                }
                for rs in result.rules
            ],
        }
        print(json.dumps(payload, ensure_ascii=False, indent=2))
    else:
        print(scanner.format_table(result, limit=0 if show_all else 5))
    return 0


def _select_rules(spec: str):
    if not spec or spec == "all":
        return [r for r in DEFAULT_RULES if r.default_on and r.mode != "recyclebin"]
    ids = {x.strip() for x in spec.split(",") if x.strip()}
    unknown = sorted(ids - {r.id for r in DEFAULT_RULES})
    if unknown:
        # 打错一个字母就静默"清 0 项"，用户会以为程序坏了
        print(f"忽略未知规则：{', '.join(unknown)}")
        print(f"可用规则：{', '.join(r.id for r in DEFAULT_RULES)}")
    return [r for r in DEFAULT_RULES if r.id in ids]


def cli_clean(rule_spec: str, assume_yes: bool, dry_run: bool) -> int:
    rules = _select_rules(rule_spec)
    result = scanner.scan_all(rules)
    items = [i for rs in result.rules for i in rs.items]
    print(f"命中 {len(items)} 项，共 {winutil.human_size(result.total_size)}")
    if dry_run:
        print(scanner.format_table(result, limit=0))
        return 0
    if not items:
        return 0
    if not assume_yes:
        try:
            answer = input("确认移入隔离区？[y/N] ").strip().lower()
        except EOFError:
            # 双击运行、被别的程序调用、没有终端时 input() 直接抛异常
            print("没有可交互的终端，已取消；确认清理请加 --yes")
            return 1
        if answer not in ("y", "yes"):
            print("已取消")
            return 1
    q = Quarantine()
    q.purge_old(7)
    batch = q.create_batch()
    outcome = q.quarantine(items, batch)
    print(
        f"已移入隔离区 {outcome.moved} 项（{winutil.human_size(outcome.freed)}）；"
        f"失败 {outcome.failed} 项，待重启删除 {outcome.pending_reboot} 项"
    )
    print("注意：文件只是搬到了隔离区（同一块盘），磁盘可用空间要等 --purge 才真正增加。")
    print(f"批次号：{batch}（7 天内可用 --restore {batch} 还原）")
    for path, err in outcome.errors[:10]:
        print(f"  失败：{path} -> {err}")
    return 0


def cli_batches() -> int:
    q = Quarantine()
    print(f"隔离区位置：{q.root}")
    batches = q.list_batches()
    if not batches:
        print("隔离区为空")
        return 0
    for b in batches:
        print(
            f"{b['id']}  {b['created_at']}  {b['count']} 项  "
            f"{winutil.human_size(b['size'])}  可还原 {b['restorable']}"
        )
    pending = q.pending_reboot_entries()
    if pending:
        total = sum(p["size"] for p in pending)
        print(f"待重启删除：{len(pending)} 项，{winutil.human_size(total)}（用 --pending 看明细）")
    return 0


def cli_pending(as_json: bool = False) -> int:
    q = Quarantine()
    pending = q.pending_reboot_entries()
    if as_json:
        print(json.dumps(pending, ensure_ascii=False, indent=2))
        return 0
    if not pending:
        print("没有待重启删除的文件")
        return 0
    print(f"待重启删除 {len(pending)} 项，共 {winutil.human_size(sum(p['size'] for p in pending))}：")
    for p in pending:
        print(f"  {winutil.human_size(p['size']):>10}  {p['at'][:16]}  {p['path']}")
    print("重启后由 Windows 自动删除；不想重启就关掉占用这些文件的程序再清理一次。")
    return 0


def cli_restore(batch_id: str) -> int:
    q = Quarantine()
    if not q.batch_exists(batch_id):
        print(f"找不到批次 {batch_id}；用 --batches 看看现有的批次号")
        return 1
    try:
        ok, failed, errors = q.restore(batch_id)
    except (OSError, ValueError, KeyError) as exc:
        print(f"批次 {batch_id} 的记录读不出来：{exc}")
        print("这通常是隔离区被手动改过；可以用 --purge 删掉这个批次。")
        return 1
    print(f"已还原 {ok} 项，失败 {failed} 项")
    for path, err in errors[:10]:
        print(f"  {path}: {err}")
    return 0 if failed == 0 else 1


def cli_quarantine_show() -> int:
    """打印隔离区当前位置、各盘剩余空间、旧位置遗留批次。"""
    current = Quarantine().root
    drive = os.path.splitdrive(current)[0] or "C:"
    print(f"隔离区位置：{current}")
    free = paths.drive_free(drive + "\\")
    if free is not None:
        print(f"所在盘剩余：{winutil.human_size(free)}")
    print("各盘剩余空间：")
    for letter, space in paths.fixed_drives():
        mark = "  ← 隔离区在这里" if letter + ":" == drive else ""
        print(f"  {letter}:  {winutil.human_size(space)}{mark}")
    best = paths.best_drive()
    if best and best + ":" != drive:
        print(f"空间最多的是 {best}:（可用 {winutil.human_size(paths.fixed_drives()[0][1])}）")
    legacy = paths.legacy_quarantine_dirs()
    for old in legacy:
        if os.path.isdir(old) and not os.path.samefile(old, current):
            count = len([d for d in os.listdir(old) if os.path.isdir(os.path.join(old, d))])
            if count:
                print(f"旧位置还有 {count} 个批次（不会自动迁移）：{old}")
    return 0


def cli_quarantine_set(value: str) -> int:
    """设置隔离区目录；传 auto 表示回到"自动挑空间最多的盘"。"""
    if value.strip().lower() in ("auto", "default", "-"):
        paths.set_quarantine_dir(None)
        print("已设为自动：下次清理会放到剩余空间最多的固定盘。")
        return 0
    target = os.path.abspath(os.path.expanduser(value))
    try:
        os.makedirs(target, exist_ok=True)
        probe = os.path.join(target, ".write_test")
        with open(probe, "w", encoding="utf-8") as fh:
            fh.write("ok")
        os.remove(probe)
    except OSError as exc:
        print(f"这个位置写不进去：{exc}")
        return 1
    paths.set_quarantine_dir(target)
    print(f"隔离区已设为：{target}")
    print("注意：已经存在的旧批次不会搬家，仍在原位置。")
    return 0


def cli_purge(batch_id: str) -> int:
    q = Quarantine()
    if batch_id.lower() == "all":
        ok, fail = q.purge_all()
        print(f"已彻底删除 {ok} 个批次" + (f"，{fail} 个被占用没删掉" if fail else ""))
        return 0 if fail == 0 else 1
    if not q.batch_exists(batch_id):
        print(f"找不到批次 {batch_id}；用 --batches 查看，或 --purge all 全部清空")
        return 1
    ok = q.purge(batch_id)
    print("已彻底删除" if ok else "删除失败（文件可能正被占用），关掉相关程序再试")
    return 0 if ok else 1


def cli_check_update(as_json: bool = False) -> int:
    info = updater.check_for_update()
    if as_json:
        print(json.dumps(info, ensure_ascii=False, indent=2))
    else:
        print(info.get("message", ""))
        if info.get("status") == "newer" and info.get("url"):
            print(f"下载地址：{info['url']}")
        if info.get("status") == "newer" and info.get("notes"):
            print(f"更新说明：{info['notes']}")
    return 0 if info.get("status") in ("latest", "newer", "unconfigured") else 1


def _cli_roots(drive: str) -> list:
    if not drive:
        return largefiles.user_roots()
    try:
        return drives.scan_roots(drive)
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


def _cli_scope_text(drive: str) -> str:
    return f"{drive.strip().upper()[:2]} 盘" if drive else "用户目录"


def cli_drive_junk(as_json: bool = False) -> int:
    """只读：列出其他盘上能清的垃圾（不删任何文件）。"""
    items = driveclean.scan()
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "kind": it.kind,
                        "name": it.name,
                        "path": it.path,
                        "size": it.size,
                        "files": it.files,
                        "risk": it.risk,
                        "movable": it.movable,
                    }
                    for it in items
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if not items:
        print("其他盘没发现可清的垃圾。")
        return 0
    print("%-34s %10s %7s %8s" % ("名称", "大小", "文件数", "能不能清"))
    for item in items:
        print(
            "%-34s %10s %7d %8s"
            % (item.name[:32], item.size_text, item.files, "能清" if item.movable else "只提示")
        )
    print("")
    print("合计能清：%s" % winutil.human_size(driveclean.total_of(items)))
    print("提示：这里只读。要清请在界面「其他盘垃圾」里勾选，移入隔离区可还原。")
    return 0


def cli_space_report(drive: str) -> int:
    """只读：解释磁盘空间都被谁占了，以及为什么清不出更多。"""
    print(space.format_text(drive))
    return 0


def cli_notify(as_json: bool = False) -> int:
    """网页通知白名单：只读列出被允许发通知的网站。"""
    sites = notify.scan()
    allowed = [s for s in sites if s.allowed]
    if as_json:
        print(
            json.dumps(
                {
                    "summary": notify.summarize(sites),
                    "total": len(sites),
                    "browsers": [name for name, _path in notify.installed_browsers()],
                    "allowed": [
                        {
                            "browser": s.browser,
                            "profile": s.profile,
                            "site": s.site,
                            "when": s.when_text,
                            "pattern": s.pattern,
                        }
                        for s in allowed
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    print(notify.summarize(sites))
    if not allowed:
        print("没有网站被允许发通知；如果还在弹，去浏览器的通知设置页看一眼。")
        return 0
    width = max([len(s.site) for s in allowed] + [20])
    for site in allowed:
        print("  %-8s %-*s  %s" % (site.browser, width, site.site, site.when_text))
    print("")
    print("不认识的可以在界面里「广告弹窗检查 → 网页通知设置」移除（会先备份浏览器配置）。")
    return 0


def cli_disk(drive: str, as_json: bool = False) -> int:
    """只读：列出一个盘里最占地方的东西。不删任何文件。"""
    try:
        root = drives.drive_root(drive)
    except ValueError as exc:
        print(str(exc))
        return 1
    if not os.path.isdir(root):
        print(f"没有这个盘：{root}")
        return 1
    print(f"正在量 {root} 下每一项的体积（大目录要几十秒）…")
    entries = diskusage.child_entries(root)
    total = diskusage.total_of(entries)
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "path": e.path,
                        "name": e.name,
                        "size": e.size,
                        "size_text": winutil.human_size(e.size),
                        "percent": round(diskusage.percent(e.size, total), 2),
                        "is_dir": e.is_dir,
                        "desc": filedesc.describe(e.path, e.is_dir, e.size),
                    }
                    for e in entries
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    print(f"{root} 下一层共 {len(entries)} 项，合计 {winutil.human_size(total)}：")
    for e in entries[:40]:
        note = filedesc.describe(e.path, e.is_dir, e.size)
        print(
            f"  {winutil.human_size(e.size):>9}  {diskusage.percent_text(e.size, total):>6}  "
            f"{e.kind}  {e.name}  —— {note}"
        )
    print("提示：这里只读。要删请在界面「磁盘空间」里勾选，移入隔离区可还原。")
    return 0


def cli_large(
    as_json: bool = False,
    min_mb: int = largefiles.DEFAULT_MIN_MB,
    drive: str = "",
) -> int:
    """只列出来，不删——删除必须走界面里勾选 + 隔离区，避免命令行误操作。"""
    roots = _cli_roots(drive)
    found = largefiles.scan_large_files(
        roots, min_size=max(1, min_mb) * largefiles.MB, limit=100
    )
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "path": f.path,
                        "size": f.size,
                        "size_text": winutil.human_size(f.size),
                        "mtime": f.mtime,
                        "desc": filedesc.describe(f.path, False, f.size),
                    }
                    for f in found
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if not found:
        print(f"{_cli_scope_text(drive)}里没有超过 {min_mb} MB 的文件。")
        return 0
    total = sum(f.size for f in found)
    print(
        f"{_cli_scope_text(drive)}里超过 {min_mb} MB 的文件，共 {len(found)} 个，"
        f"合计 {winutil.human_size(total)}："
    )
    for f in found:
        stamp = time.strftime("%Y-%m-%d", time.localtime(f.mtime))
        print(f"  {winutil.human_size(f.size):>9}  {stamp}  {filedesc.short(f.path):<6}  {f.path}")
    print("提示：这里只列出，删除请在图形界面「大文件」里勾选（进隔离区，可还原）。")
    return 0


def cli_dupes(
    as_json: bool = False,
    min_mb: int = dupes.DEFAULT_MIN_MB,
    drive: str = "",
) -> int:
    """只列出来，不删——重复文件误删代价高，删除必须由用户在界面里确认。"""
    roots = _cli_roots(drive)
    groups = dupes.find_duplicates(
        roots,
        min_size=max(1, min_mb) * dupes.MB,
        skip_dir=largefiles.skip_dir_name,
    )
    count, wasted = dupes.summarize(groups)
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "size": g.size,
                        "size_text": winutil.human_size(g.size),
                        "files": g.files,
                        "wasted": g.wasted,
                        "desc": filedesc.describe_duplicate_group(g.count, g.size),
                    }
                    for g in groups
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    if not groups:
        print(f"没有发现大于 {min_mb} MB 的重复文件。")
        return 0
    print(f"重复文件：{count} 组，删掉多余副本可省 {winutil.human_size(wasted)}")
    for index, group in enumerate(groups, 1):
        print(f"\n第 {index} 组 · {group.count} 个 · 各 {winutil.human_size(group.size)}")
        for path in group.files:
            print(f"  {path}")
    print("\n提示：这里只列出，删除请在图形界面「重复文件」里确认（每组的原文件会保留）。")
    return 0


def cli_soft(as_json: bool, sort_key: str = "name", include_appx: bool = False) -> int:
    apps = softmgr.scan_installed(sort_key=sort_key, include_appx=include_appx)
    if as_json:
        print(
            json.dumps(
                [
                    {
                        "name": a.name,
                        "version": a.version,
                        "publisher": a.publisher,
                        "location": a.install_location,
                        "uninstall": a.uninstall_string,
                        "status": softmgr.uninstall_command_status(a),
                        "estimated_kb": a.estimated_kb,
                        "install_date": a.install_date_text,
                        "hive": a.hive,
                        "wow": a.wow,
                        "kind": a.kind,
                        "package_full_name": a.package_full_name,
                    }
                    for a in apps
                ],
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    registry = sum(1 for a in apps if not a.is_appx)
    appx = len(apps) - registry
    print(f"已安装软件 {len(apps)} 项（传统软件 {registry}，商店应用 {appx}）")
    print("-" * 96)
    print(f"{'名称':<34}{'版本':<14}{'体积':>10}  {'状态':<14}来源")
    print("-" * 96)
    for a in apps:
        size = softmgr.format_size(a.estimated_kb * 1024) if a.estimated_kb else "-"
        name = a.name if len(a.name) <= 32 else a.name[:31] + "…"
        ver = a.version if len(a.version) <= 12 else a.version[:11] + "…"
        source = "商店" if a.is_appx else f"{a.hive}{a.wow}"
        print(f"{name:<34}{ver:<14}{size:>10}  {softmgr.uninstall_command_status(a):<14}{source}")
    print("-" * 96)
    print("体积取自注册表 EstimatedSize，可能与实际有出入；界面里可实测安装目录。")
    if not include_appx:
        print("商店应用（Appx/MSIX）默认不列；加 --soft-appx 包含。")
    return 0


def cli_soft_uninstall(name: str, yes: bool, include_appx: bool = False) -> int:
    apps = softmgr.scan_installed(include_appx=include_appx)
    matched = [a for a in apps if a.name.strip().lower() == name.strip().lower()]
    if not matched:
        print(f"没有名称完全匹配「{name}」的软件。用 --soft 查准确名称。")
        return 1
    app = matched[0]
    cmd = softmgr.build_uninstall_command(app)
    if cmd is None:
        print(f"「{app.name}」没有可用的卸载命令。")
        return 1
    if not softmgr.resolve_program(cmd.program):
        print(f"「{app.name}」的卸载程序不存在：{cmd.program}")
        return 1
    print(f"软件：{app.name} {app.version}")
    print(f"命令：{cmd.display}")
    if not yes:
        print("未加 --yes，什么也没做。")
        return 1
    proc = softmgr.start_uninstall(app)
    if proc is None:
        print("卸载程序启动失败。")
        return 1
    print("已拉起卸载程序，等待它结束（可能需要你点几下，最长等 15 分钟）…")
    try:
        code = proc.wait(timeout=900)
    except Exception:
        print("等待超时，卸载程序可能还在运行。")
        return 1
    print(f"卸载程序退出码：{code}")
    if softmgr.is_still_installed(app):
        print("注册表里仍能看到它：可能没卸干净，或卸载器在等重启。")
        return 1
    print("已从注册表消失，卸载完成。")
    return 0


USAGE_STEPS = [
    "点「扫描」看看能清出多少（只读，不动任何文件）",
    "在列表里勾要清的，点分类行可以整类勾选",
    "点「清理选中」——先搬进隔离区，随时能还原",
    "想真腾空间，再点「清空隔离区」（这一步不可还原）",
]

BUTTON_HELP = [
    ("扫描", "只统计，不动任何文件"),
    ("清理选中", "把勾选的搬进隔离区，随时能还原"),
    ("以管理员身份重试", "上次有删不掉的文件，以管理员重来一次"),
    ("还原上次", "把上一批搬走的文件放回原来的位置"),
    ("清空隔离区", "彻底删除隔离区里的东西，不可还原"),
    ("打开隔离区", "用资源管理器打开隔离区文件夹"),
    ("隔离区位置", "隔离区放哪块盘，默认放在空间最多的盘"),
    ("广告弹窗检查", "找可疑启动项、计划任务、快捷方式，修前自动备份"),
    ("软件管理", "卸载软件、清残留，残留进隔离区"),
    ("检查更新", "看有没有新版本（只提示，不偷偷下载）"),
    ("导出诊断", "生成一份排查文件，客服要看就发这个"),
    ("大文件", "按体积找单个大文件，勾了才动"),
    ("重复文件", "找内容完全相同的文件，默认一个都不勾"),
    ("磁盘空间", "逐层看哪个文件夹占地方，可清任意盘"),
    ("其他盘垃圾", "清 D/E 盘的升级残留、Temp 和下载残片"),
    ("重装向导", "重装前体检、备份资料和驱动，只给官方下载地址"),
    ("启动项管理", "看所有开机自启，能关能开，关了可恢复"),
]


def sidebar_text() -> str:
    """左侧栏要显示的文字（纯文本，测试也直接用它）。"""
    lines = ["怎么用", ""]
    for index, step in enumerate(USAGE_STEPS, start=1):
        lines.append("%d. %s" % (index, step))
    lines += ["", "按钮是干什么的", ""]
    for name, desc in BUTTON_HELP:
        lines.append("%s\n    %s" % (name, desc))
    lines += [
        "",
        "安全底线",
        "",
        "· 系统目录、用户资料目录一律不碰",
        "· 删之前先搬进隔离区，能还原",
        "· 隔离区所在盘空间不够时会拒搬，不会写爆",
        "",
    ]
    return "\n".join(lines)


_RISK_ORDER = {RISK_HIGH: 3, RISK_MEDIUM: 2, RISK_LOW: 1}


def sort_rules(rules: list, key: str = "default", reverse: bool = False) -> list:
    """给扫描结果排序；default 保持规则表原本的分类顺序。"""
    items = list(rules)
    if key == "size":
        return sorted(items, key=lambda rs: getattr(rs, "total_size", 0), reverse=reverse)
    if key == "risk":
        return sorted(
            items,
            key=lambda rs: _RISK_ORDER.get(getattr(rs.rule, "risk", ""), 0),
            reverse=reverse,
        )
    return items


def _open_folder(path: str, parent=None, create: bool = True) -> bool:
    """在资源管理器里打开一个目录。

    隔离区在第一次清理之前**根本不存在**：`Quarantine()` 只算路径不建目录，
    直接 `os.startfile` 会抛 `[WinError 2] 系统找不到指定的文件。`，
    用户看到的就是"隔离区打不开"。所以先按需建目录，再判断失败原因分开说清楚。
    """
    if create:
        try:
            os.makedirs(path, exist_ok=True)
        except OSError as exc:
            messagebox.showerror(
                APP_NAME,
                "这个目录还不存在，而且现在建不出来：\n%s\n\n%s\n\n"
                "常见原因：目录在受限位置（只读盘、被杀软锁住、需要管理员）。" % (path, exc),
                parent=parent,
            )
            return False
    if not os.path.isdir(path):
        messagebox.showerror(
            APP_NAME,
            "找不到这个目录：\n%s\n\n可以在「隔离区位置」里看看当前设置。" % path,
            parent=parent,
        )
        return False
    try:
        os.startfile(path)  # noqa: S606
        return True
    except OSError as exc:
        # startfile 依赖 explorer 的文件关联，被安全软件改过就会报"拒绝访问"。
        # 直接叫 explorer 打开同一个目录，通常还能成功。
        try:
            subprocess.Popen(["explorer", path])
            return True
        except OSError:
            messagebox.showerror(
                APP_NAME,
                "打不开这个目录：\n%s\n\n%s\n\n可以把上面的路径复制到资源管理器地址栏。" % (path, exc),
                parent=parent,
            )
            return False


# --------------------------------------------------------------------------
# 图形界面
# --------------------------------------------------------------------------
class App(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.ui_scale = self._setup_dpi()
        self.title(f"{APP_NAME} · C盘清理")
        self.geometry(f"{int(880 * self.ui_scale)}x{int(620 * self.ui_scale)}")
        self.minsize(int(760 * self.ui_scale), int(520 * self.ui_scale))
        self.configure(bg=BG)

        self.result: scanner.ScanResult | None = None
        self.checked: set[str] = {r.id for r in DEFAULT_RULES if r.default_on}
        self.queue: queue.Queue = queue.Queue()
        self.busy = False
        self.cancel_event = threading.Event()
        self.last_failed: list = []
        self.last_clean_items: list = []
        self.sort_by = "default"
        self.sort_reverse = False

        license_mod.touch_trial()
        self.license = license_mod.current_state()

        self._init_style()
        self._build()
        self.bind("<Escape>", lambda _event: self.on_cancel_scan())
        if _last_retry_report:
            self._log(_last_retry_report)
            self.status.configure(text=_last_retry_report)
        self.after(80, self._pump)
        self.after(200, self._refresh_space)
        try:
            Quarantine().purge_old(7)
        except Exception:
            pass

    # ---------- 样式 ----------
    def _setup_dpi(self) -> float:
        """按显示器 DPI 校正字号与行高。

        Tk 的字号是"点"，把 tk scaling 设成 每英寸像素/72 之后，所有点值字号
        会自动按显示器比例放大；这里只额外返回比例给像素单位（行高、窗口尺寸）用。
        """
        try:
            pixels = float(self.winfo_fpixels("1i"))
        except tk.TclError:
            pixels = 96.0
        if pixels <= 0 or pixels > 480:          # 异常值兜底
            pixels = 96.0
        scale = max(1.0, min(2.5, pixels / 96.0))
        try:
            self.tk.call("tk", "scaling", pixels / 72.0)
        except tk.TclError:
            pass
        return scale

    def _init_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(".", font=(FONT, 10), background=BG, foreground=TEXT)
        style.configure("TFrame", background=BG)
        style.configure("Card.TFrame", background=CARD)
        style.configure("TLabel", background=BG, foreground=TEXT)
        style.configure("Muted.TLabel", background=BG, foreground=MUTED, font=(FONT, 9))
        style.configure("Title.TLabel", background=BG, foreground=TEXT, font=(FONT, 18, "bold"))
        style.configure("Accent.TButton", font=(FONT, 10), padding=(14, 7))
        style.configure("Danger.TButton", font=(FONT, 10), padding=(10, 6))
        style.configure(
            "Treeview",
            background=CARD,
            fieldbackground=CARD,
            rowheight=int(28 * self.ui_scale),
            borderwidth=0,
            font=(FONT, 10),
        )
        style.configure("Treeview.Heading", font=(FONT, 9), background="#eef0f4", relief="flat")
        style.map("Treeview", background=[("selected", "#e6efff")])
        style.configure("TProgressbar", thickness=6)

    def _build(self) -> None:
        # 顶部
        head = ttk.Frame(self, padding=(20, 16, 20, 8))
        head.pack(fill="x")
        ttk.Label(head, text="PCClean", style="Title.TLabel").pack(side="left")
        ttk.Label(head, text="清理前先进隔离区，随时可还原", style="Muted.TLabel").pack(
            side="left", padx=12, pady=(8, 0)
        )
        self.admin_label = ttk.Label(head, text="", style="Muted.TLabel")
        self.admin_label.pack(side="right", pady=(8, 0))
        self.license_btn = ttk.Button(head, text="激活", width=6, command=self.on_activate)
        self.license_btn.pack(side="right", padx=(8, 0), pady=(4, 0))
        self.license_label = ttk.Label(head, text="", style="Muted.TLabel")
        self.license_label.pack(side="right", padx=(0, 6), pady=(8, 0))
        self._refresh_license_label()

        # 磁盘条
        info = ttk.Frame(self, padding=(20, 0, 20, 10))
        info.pack(fill="x")
        self.space_label = ttk.Label(info, text="正在读取磁盘信息…", style="Muted.TLabel")
        self.space_label.pack(side="left")

        # 主体
        body = ttk.Frame(self, padding=(20, 0, 20, 0))
        body.pack(fill="both", expand=True)

        self.sidebar = self._build_sidebar(body)
        self.sidebar.pack(side="left", fill="y", padx=(0, 12))
        if not self._sidebar_default_visible():
            self.sidebar.pack_forget()

        columns = ("sel", "size", "risk")
        self.tree = ttk.Treeview(body, columns=columns, show="tree headings", selectmode="none")
        self.tree.heading("#0", text="清理项")
        self.tree.heading("sel", text="选择")
        self.tree.heading("size", text="大小", command=lambda: self._set_sort("size"))
        self.tree.heading("risk", text="风险", command=lambda: self._set_sort("risk"))
        self.tree.column("#0", width=430, anchor="w")
        self.tree.column("sel", width=60, anchor="center", stretch=False)
        self.tree.column("size", width=110, anchor="e", stretch=False)
        self.tree.column("risk", width=70, anchor="center", stretch=False)

        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_tree_click)
        self.tree.bind("<Double-Button-1>", self._on_tree_double)
        self.tree.tag_configure("danger", foreground=DANGER)
        self.tree.tag_configure("cat", font=(FONT, 10, "bold"))
        self.tree.tag_configure("pending", foreground="#a15c00")
        self.tree.tag_configure("muted", foreground=MUTED, font=(FONT, 9))
        self._show_empty_hint()

        # 按钮区
        bar = ttk.Frame(self, padding=(20, 12, 20, 6))
        bar.pack(fill="x")
        self.scan_btn = ttk.Button(bar, text="扫描", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left")
        self.clean_btn = ttk.Button(
            bar, text="清理选中", style="Accent.TButton", command=self.on_clean, state="disabled"
        )
        self.clean_btn.pack(side="left", padx=8)
        self.retry_btn = ttk.Button(
            bar, text="以管理员身份重试", command=self.on_retry_failed, state="disabled"
        )
        self.retry_btn.pack(side="left", padx=(0, 4))
        self.restore_btn = ttk.Button(bar, text="还原上次", command=self.on_restore)
        self.restore_btn.pack(side="left", padx=4)
        self.purge_btn = ttk.Button(bar, text="清空隔离区", command=self.on_purge_all)
        self.purge_btn.pack(side="left", padx=4)
        ttk.Button(bar, text="打开隔离区", command=self._open_quarantine).pack(side="left", padx=4)
        ttk.Button(bar, text="隔离区位置", command=self.on_quarantine_location).pack(
            side="left", padx=4
        )
        ttk.Button(bar, text="广告弹窗检查", command=self.on_adware).pack(side="left", padx=(12, 4))
        ttk.Button(bar, text="软件管理", command=self.on_softmgr).pack(side="left", padx=4)
        ttk.Button(bar, text="检查更新", command=self.on_check_update).pack(side="left", padx=(12, 4))
        ttk.Button(bar, text="导出诊断", command=self.on_export_diag).pack(
            side="right", padx=(0, 12), pady=6
        )
        self.total_label = ttk.Label(bar, text="", font=(FONT, 11, "bold"))
        self.total_label.pack(side="right", pady=6)

        # 第二行：找"占地方的"和"重复的"——和清理规则是两件事，单独一行不挤
        tools = ttk.Frame(self, padding=(20, 0, 20, 4))
        tools.pack(fill="x")
        self.large_btn = ttk.Button(tools, text="大文件", command=self.on_large_files)
        self.large_btn.pack(side="left")
        self.dupe_btn = ttk.Button(tools, text="重复文件", command=self.on_duplicates)
        self.dupe_btn.pack(side="left", padx=8)
        self.disk_btn = ttk.Button(tools, text="磁盘空间", command=self.on_disk_usage)
        self.disk_btn.pack(side="left", padx=8)
        self.drivejunk_btn = ttk.Button(tools, text="其他盘垃圾", command=self.on_drive_junk)
        self.drivejunk_btn.pack(side="left", padx=8)
        self.reinstall_btn = ttk.Button(tools, text="重装向导", command=self.on_reinstall)
        self.reinstall_btn.pack(side="left", padx=8)
        self.startup_btn = ttk.Button(tools, text="启动项管理", command=self.on_startup)
        self.startup_btn.pack(side="left", padx=8)
        self.help_btn = ttk.Button(tools, text="用法", width=5, command=self._toggle_sidebar)
        self.help_btn.pack(side="right", padx=(8, 0))
        self.about_btn = ttk.Button(tools, text="关于", width=5, command=self.on_about)
        self.about_btn.pack(side="right", padx=(8, 0))
        ttk.Label(
            tools,
            text="按体积找最占地方的文件；重复文件默认一个都不勾，删之前先看清",
            style="Muted.TLabel",
        ).pack(side="left", padx=8)

        # 进度与日志
        bottom = ttk.Frame(self, padding=(20, 0, 20, 14))
        bottom.pack(fill="both")
        self.progress = ttk.Progressbar(bottom, mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(0, 6))
        self.status = ttk.Label(bottom, text="点击「扫描」开始", style="Muted.TLabel")
        self.status.pack(anchor="w")

        self.log = tk.Text(
            bottom,
            height=5,
            bg=CARD,
            fg=MUTED,
            relief="flat",
            font=(FONT, 9),
            padx=10,
            pady=8,
            state="disabled",
        )
        self.log.pack(fill="x", pady=(6, 0))

        self.admin_label.configure(
            text="管理员模式" if winutil.is_admin() else "普通权限（部分项会跳过）"
        )

    # ---------- 左侧栏 ----------
    def _build_sidebar(self, parent) -> tk.Frame:
        frame = tk.Frame(parent, bg=CARD, width=int(268 * self.ui_scale))
        frame.pack_propagate(False)

        head = ttk.Frame(frame)
        head.pack(fill="x", padx=10, pady=(10, 2))
        ttk.Label(head, text="怎么用", style="Title.TLabel").pack(side="left")
        ttk.Button(head, text="收起", width=5, command=self._toggle_sidebar).pack(side="right")

        wrap = tk.Text(
            frame,
            bg=CARD,
            fg=TEXT,
            relief="flat",
            font=(FONT, 9),
            padx=10,
            pady=6,
            wrap="word",
            cursor="arrow",
            state="disabled",
        )
        wrap.pack(fill="both", expand=True)
        wrap.tag_configure("step", foreground=TEXT, spacing1=3, spacing3=3)
        wrap.tag_configure("btn", foreground=ACCENT, font=(FONT, 9, "bold"), spacing1=5)
        wrap.tag_configure("desc", foreground=MUTED)
        wrap.tag_configure("h", foreground=TEXT, font=(FONT, 10, "bold"), spacing1=6, spacing3=2)
        wrap.configure(state="normal")
        wrap.insert("end", "怎么用\n", "h")
        for index, step in enumerate(USAGE_STEPS, start=1):
            wrap.insert("end", "%d. %s\n" % (index, step), "step")
        wrap.insert("end", "\n按钮是干什么的\n", "h")
        for name, desc in BUTTON_HELP:
            wrap.insert("end", name + "\n", "btn")
            wrap.insert("end", "    " + desc + "\n", "desc")
        wrap.insert("end", "\n安全底线\n", "h")
        wrap.insert(
            "end",
            "· 系统目录、用户资料目录一律不碰\n· 删之前先搬进隔离区，能还原\n"
            "· 隔离区所在盘空间不够时拒搬，不会写爆\n",
            "step",
        )
        wrap.configure(state="disabled")
        self.sidebar_text_widget = wrap
        return frame

    def _toggle_sidebar(self) -> None:
        visible = bool(self.sidebar.winfo_manager())
        if visible:
            self.sidebar.pack_forget()
            self.help_btn.configure(text="用法")
            self._save_ui_pref(False)
            return
        self.sidebar.pack(side="left", fill="y", padx=(0, 12), before=self.tree)
        self.help_btn.configure(text="用法")
        self._save_ui_pref(True)

    def _save_ui_pref(self, visible: bool) -> None:
        try:
            data = paths.load_settings()
            data["sidebar"] = bool(visible)
            paths.save_settings(data)
        except OSError:
            pass

    @staticmethod
    def _sidebar_default_visible() -> bool:
        try:
            return bool(paths.load_settings().get("sidebar", True))
        except OSError:
            return True

    # ---------- 交互 ----------
    def _on_tree_click(self, event) -> None:
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid or iid.startswith("hint:") or iid.startswith("pending:"):
            return
        if iid.startswith("cat:"):
            self._toggle_category(iid)
            return
        if iid.startswith("note:"):          # 双击说明行也等同于勾那一项
            iid = iid.split(":", 1)[1]
        rule = get_rule(iid)
        if rule is None:
            return
        if iid in self.checked:
            self.checked.discard(iid)
        else:
            self.checked.add(iid)
        self._render_checks()

    def _toggle_category(self, cat_id: str) -> None:
        """点分类行的「选择」= 整类全选 / 全不选。"""
        ids = [iid for iid in self.tree.get_children(cat_id) if get_rule(iid) is not None]
        if not ids:
            return
        turn_on = any(iid not in self.checked for iid in ids)
        for iid in ids:
            if turn_on:
                self.checked.add(iid)
            else:
                self.checked.discard(iid)
        self._render_checks()

    def _iter_tree(self, parent: str = ""):
        """深度优先遍历所有行，包括分类下面的规则行和规则下面的说明行。"""
        for iid in self.tree.get_children(parent):
            yield iid
            yield from self._iter_tree(iid)

    def _render_checks(self) -> None:
        # 规则行是分类行的子节点，必须递归，否则勾选状态不会真的刷新到界面上
        for iid in self._iter_tree():
            if iid.startswith("hint:") or iid.startswith("pending:") or iid.startswith("note:"):
                continue
            if iid.startswith("cat:"):
                ids = [
                    child
                    for child in self.tree.get_children(iid)
                    if get_rule(child) is not None
                ]
                if not ids:
                    continue
                picked = sum(1 for child in ids if child in self.checked)
                if picked == len(ids):
                    mark = "☑"
                elif picked:
                    mark = "◩"
                else:
                    mark = "☐"
                self.tree.set(iid, "sel", mark)
                continue
            self.tree.set(iid, "sel", "☑" if iid in self.checked else "☐")

    def _show_empty_hint(self) -> None:
        """还没扫描时给个明确的下一步，别让用户对着空白表格发愣。"""
        if self.tree.get_children():
            return
        self.tree.insert(
            "",
            "end",
            iid="hint:scan",
            text="   还没有扫描。点上面的「扫描」开始，通常 1–3 秒。",
            values=("", "", ""),
            tags=("muted",),
        )
        self.tree.insert(
            "",
            "end",
            iid="hint:safe",
            text="   清理出去的东西会先进隔离区，双击任意一项可以看它的详细说明。",
            values=("", "", ""),
            tags=("muted",),
        )

    # ---------- 排序 ----------
    def _set_sort(self, key: str) -> None:
        """点表头切换排序：大小默认从大到小，风险默认高在前。"""
        if self.sort_by == key:
            self.sort_reverse = not self.sort_reverse
        else:
            self.sort_by = key
            self.sort_reverse = True      # 大小从大到小、风险高在前
        self._update_sort_arrows()
        if self.result:
            self._render_tree(self.result)
            self._render_checks()

    def _update_sort_arrows(self) -> None:
        size_text = "大小"
        risk_text = "风险"
        if self.sort_by == "size":
            size_text += " ▼" if self.sort_reverse else " ▲"
        elif self.sort_by == "risk":
            risk_text += " ▼" if self.sort_reverse else " ▲"
        self.tree.heading("size", text=size_text)
        self.tree.heading("risk", text=risk_text)

    # ---------- 授权 ----------
    def _refresh_license_label(self) -> None:
        self.license_label.configure(text=self.license.label)
        if self.license.is_pro:
            self.license_btn.configure(text="已激活")
        elif self.license.edition == license_mod.EDITION_TRIAL:
            self.license_btn.configure(text="购买")
        else:
            self.license_btn.configure(text="激活")

    def on_adware(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "广告弹窗检查"

            self._upsell([_P()])
            return
        AdwareWindow(self)

    def on_softmgr(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "软件管理"

            self._upsell([_P()])
            return
        SoftwareWindow(self)

    def on_large_files(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "大文件"

            self._upsell([_P()])
            return
        LargeFilesWindow(self)

    def on_duplicates(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "重复文件"

            self._upsell([_P()])
            return
        DuplicatesWindow(self)

    def on_disk_usage(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "磁盘空间分析"

            self._upsell([_P()])
            return
        DiskWindow(self)

    def on_drive_junk(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "其他盘垃圾"

            self._upsell([_P()])
            return
        OtherDrivesWindow(self)

    def on_reinstall(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "重装系统向导"

            self._upsell([_P()])
            return
        ReinstallWindow(self)

    def on_startup(self) -> None:
        if not self.license.allows_pro_features:
            class _P:
                name = "启动项管理"

            self._upsell([_P()])
            return
        StartupWindow(self)

    def on_about(self) -> None:
        AboutWindow(self).wait_window()

    def on_check_update(self) -> None:
        """只读检查版本，不下载、不自动安装。"""
        self.status.configure(text="正在检查更新…")
        self.update_idletasks()

        def worker() -> None:
            info = updater.check_for_update()
            self.queue.put(("update_done", info))

        threading.Thread(target=worker, daemon=True).start()

    def on_activate(self) -> None:
        ActivationDialog(self).wait_window()
        self.license = license_mod.current_state()
        self._refresh_license_label()
        if self.result:
            self._render_tree(self.result)
            self._log(f"授权状态：{self.license.label}")

    def _upsell(self, blocked_rules) -> None:
        names = "、".join(r.name for r in blocked_rules)
        answer = messagebox.askyesno(
            APP_NAME,
            f"「{names}」属于专业版功能。\n\n"
            "免费版可清理：系统临时文件、浏览器缓存、缩略图、崩溃转储等。\n"
            "专业版额外包含：微信缓存、回收站、旧系统备份、内存转储，"
            "以及后续的广告弹窗处理、重装系统向导。\n\n"
            "现在输入激活码？",
        )
        if answer:
            self.on_activate()

    # ---------- 扫描/清理 ----------
    def on_scan(self) -> None:
        if self.busy:
            return
        self.cancel_event.clear()
        self.result = None
        self._begin_busy("正在扫描…（按 Esc 停止）")
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)
        self._log("开始扫描")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self) -> None:
        try:
            result = scanner.scan_all(
                DEFAULT_RULES,
                cancel=self.cancel_event,
                progress=lambda i, total, name: self.queue.put(("progress", i, total, name)),
            )
            self.queue.put(("scan_done", result, self.cancel_event.is_set()))
        except Exception as exc:  # 保证线程异常不会静默
            self.queue.put(("error", str(exc)))

    def on_clean(self) -> None:
        if self.busy or not self.result:
            return
        items = [
            item
            for rs in self.result.rules
            if rs.rule.id in self.checked
            for item in rs.items
        ]
        recycle = any(rs.rule.id == "recycle_bin" and rs.rule.id in self.checked for rs in self.result.rules)
        if not self.license.allows_pro_features:
            blocked = [
                rs.rule for rs in self.result.rules if rs.rule.id in self.checked and rs.rule.pro_only
            ]
            if blocked:
                self._upsell(blocked)
                return
        if not items and not recycle:
            messagebox.showinfo(APP_NAME, "没有勾选可清理的内容")
            return
        total = sum(i.size for i in items)
        high = [rs.rule for rs in self.result.rules if rs.rule.id in self.checked and rs.rule.risk == RISK_HIGH and rs.rule.mode != "recyclebin"]
        msg = f"将 {len(items)} 项（{winutil.human_size(total)}）移入隔离区。\n7 天内可一键还原。"
        if recycle:
            msg += "\n\n注意：回收站会被永久清空，无法还原。"
        if high:
            msg += "\n\n含高风险项：" + "、".join(r.name for r in high)
        if not messagebox.askyesno(APP_NAME, msg + "\n\n继续？"):
            return

        self.last_clean_items = items
        self._begin_busy("正在清理…")
        threading.Thread(target=self._clean_worker, args=(items, recycle), daemon=True).start()

    def on_retry_failed(self) -> None:
        """把上次删除失败的项以管理员身份再跑一遍。"""
        if self.busy or not self.last_failed:
            return
        if winutil.is_admin():
            # 已经是管理员还失败，基本就是文件真被占用，重跑意义不大
            messagebox.showinfo(
                APP_NAME,
                f"当前已是管理员权限，仍有 {len(self.last_failed)} 项删不掉。\n"
                "多为文件正被程序占用：关掉相关程序后再清理一次即可。",
            )
            return
        preview = "\n".join(f"  {i.path}" for i in self.last_failed[:8])
        if len(self.last_failed) > 8:
            preview += f"\n  ……另有 {len(self.last_failed) - 8} 项"
        if not messagebox.askyesno(
            APP_NAME,
            f"将以管理员身份重启程序，只重试这 {len(self.last_failed)} 项：\n{preview}\n\n"
            "系统会弹 UAC 窗口，请点「是」。继续？",
        ):
            return
        try:
            save_retry_items(self.last_failed)
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"写入重试清单失败：{exc}")
            return
        if not winutil.relaunch_as_admin(["--retry-failed"]):
            clear_retry_file()
            messagebox.showerror(APP_NAME, "提权被取消或失败，没有重试。")
            return
        self.destroy()

    def _clean_worker(self, items, recycle: bool) -> None:
        try:
            q = Quarantine()
            batch = q.create_batch()
            outcome = q.quarantine(
                items,
                batch,
                progress=lambda i, total, path: self.queue.put(("progress", i, total, "清理")),
            )
            if recycle:
                winutil.empty_recycle_bin()
            self.queue.put(("clean_done", outcome))
        except Exception as exc:
            self.queue.put(("error", str(exc)))

    def on_restore(self) -> None:
        if self.busy:
            return
        batches = [b for b in Quarantine().list_batches() if b["restorable"] > 0]
        if not batches:
            messagebox.showinfo(APP_NAME, "隔离区里没有可还原的内容")
            return
        b = batches[0]
        if not messagebox.askyesno(
            APP_NAME,
            f"还原批次 {b['id']}\n{b['count']} 项，{winutil.human_size(b['size'])}\n\n继续？",
        ):
            return
        # 上千个文件搬回去要好几秒，放主线程会让窗口假死，这里交给后台线程
        self._begin_busy("正在还原…")
        threading.Thread(target=self._restore_worker, args=(b["id"],), daemon=True).start()

    def _restore_worker(self, batch_id: str) -> None:
        try:
            ok, failed, _errors = Quarantine().restore(batch_id)
            self.queue.put(("restore_done", batch_id, ok, failed))
        except Exception as exc:
            self.queue.put(("error", f"还原失败：{exc}"))

    def on_purge_all(self) -> None:
        """彻底删除隔离区：这是"清理完 C 盘却没变大"的唯一解法。"""
        if self.busy:
            return
        q = Quarantine()
        batches = q.list_batches()
        if not batches:
            messagebox.showinfo(APP_NAME, "隔离区是空的")
            return
        size = q.total_size()
        drive = _quarantine_drive_root()
        drive_label = drive.rstrip("\\")
        free_before, _ = winutil.disk_free(drive)
        if not messagebox.askyesno(
            APP_NAME,
            f"彻底删除隔离区里的 {len(batches)} 个批次，共 {winutil.human_size(size)}。\n\n"
            f"这些内容将从磁盘上真正删除，**之后无法还原**。\n"
            f"当前 {drive_label} 盘可用 {winutil.human_size(free_before)}。\n\n确定删除？",
        ):
            return
        self._begin_busy("正在删除隔离区…")
        threading.Thread(target=self._purge_worker, args=(drive,), daemon=True).start()

    def _purge_worker(self, drive: str) -> None:
        try:
            before, _ = winutil.disk_free(drive)
            ok, fail = Quarantine().purge_all()
            after, _ = winutil.disk_free(drive)
            self.queue.put(("purge_done", ok, fail, max(0, after - before), after))
        except Exception as exc:
            self.queue.put(("error", f"清空隔离区失败：{exc}"))

    def on_quarantine_location(self) -> None:
        """看 / 改隔离区放在哪块盘。"""
        QuarantineLocationDialog(self)

    def _open_quarantine(self) -> None:
        _open_folder(Quarantine().root, parent=self)

    # ---------- 队列泵 ----------
    def _pump(self) -> None:
        try:
            while True:
                msg = self.queue.get_nowait()
                kind = msg[0]
                if kind == "progress":
                    _, index, total, name = msg
                    pct = int(index * 100 / max(total, 1))
                    self.progress.configure(value=pct)
                    self.status.configure(text=f"{name}  {index}/{total}")
                elif kind == "scan_done":
                    self._on_scan_done(msg[1], msg[2] if len(msg) > 2 else False)
                elif kind == "clean_done":
                    self._on_clean_done(msg[1])
                elif kind == "restore_done":
                    self._on_restore_done(*msg[1:])
                elif kind == "purge_done":
                    self._on_purge_done(*msg[1:])
                elif kind == "update_done":
                    self._on_update_done(msg[1])
                elif kind == "error":
                    self._finish_busy()
                    messagebox.showerror(APP_NAME, f"出错了：{msg[1]}")
        except queue.Empty:
            pass
        self.after(80, self._pump)

    def _on_update_done(self, info: dict) -> None:
        status = info.get("status")
        self.status.configure(text=info.get("message", ""))
        if status == "newer":
            url = info.get("url") or ""
            notes = info.get("notes") or ""
            answer = messagebox.askyesno(
                APP_NAME,
                f"{info.get('message', '发现新版本')}\n\n{notes}\n\n要打开下载页吗？（不会自动安装）",
                parent=self,
            )
            if answer and url:
                webbrowser.open(url)
        elif status == "error":
            messagebox.showwarning(APP_NAME, info.get("message", "检查更新失败"), parent=self)

    def _on_scan_done(self, result: scanner.ScanResult, cancelled: bool = False) -> None:
        self.result = result
        self._render_tree(result)
        self._finish_busy()
        self.total_label.configure(text=f"可清理 {winutil.human_size(result.total_size)}")
        if cancelled:
            self.status.configure(text=f"扫描已停止（部分结果）：{result.total_items} 项")
            self._log(f"扫描被手动停止，已扫到 {result.total_items} 项")
        else:
            self.status.configure(text=f"扫描完成：{result.total_items} 项，耗时 {result.elapsed:.1f} 秒")
            self._log(f"扫描完成，可清理 {winutil.human_size(result.total_size)}")
        self.clean_btn.configure(state="normal" if result.total_items else "disabled")

    def _on_restore_done(self, batch_id: str, ok: int, failed: int) -> None:
        self._finish_busy()
        self._log(f"还原批次 {batch_id}：成功 {ok}，失败 {failed}")
        self.status.configure(text=f"还原完成：成功 {ok} 项，失败 {failed} 项")
        messagebox.showinfo(
            APP_NAME, f"已还原 {ok} 项" + (f"，失败 {failed} 项（目标位置被占用）" if failed else "")
        )

    def _on_purge_done(self, ok: int, fail: int, gained: int, free_after: int) -> None:
        self._finish_busy()
        self._log(f"清空隔离区：删除 {ok} 个批次，失败 {fail}，释放 {winutil.human_size(gained)}")
        self.total_label.configure(text="隔离区已清空")
        self.status.configure(text=f"隔离区已清空，磁盘可用 {winutil.human_size(free_after)}")
        messagebox.showinfo(
            APP_NAME,
            f"已删除 {ok} 个批次" + (f"，{fail} 个被占用未删掉" if fail else "") + "。\n"
            f"磁盘可用空间增加 {winutil.human_size(gained)}。",
        )

    def _render_tree(self, result: scanner.ScanResult) -> None:
        self.tree.delete(*self.tree.get_children())
        unlocked = self.license.allows_pro_features
        rendered = 0
        for rs in sort_rules(result.rules, self.sort_by, self.sort_reverse):
            if not rs.items:
                continue
            cat_id = f"cat:{rs.rule.category}"
            if not self.tree.exists(cat_id):
                self.tree.insert("", "end", iid=cat_id, text=rs.rule.category, values=("", "", ""), tags=("cat",))
            locked = rs.rule.pro_only and not unlocked
            risk_text = RISK_LABEL[rs.rule.risk] + ("  专业版" if locked else "")
            tag = ("danger",) if rs.rule.risk == RISK_HIGH else ()
            self.tree.insert(
                cat_id,
                "end",
                iid=rs.rule.id,
                text=f"   {rs.rule.name}",
                values=(
                    "☑" if rs.rule.id in self.checked else "☐",
                    winutil.human_size(rs.total_size),
                    risk_text,
                ),
                tags=tag,
            )
            rendered += 1
            if rs.rule.note:
                self.tree.insert(
                    rs.rule.id, "end", iid=f"note:{rs.rule.id}", text=f"       {rs.rule.note}",
                    values=("", "", ""), tags=("muted",),
                )
        self.tree.tag_configure("muted", foreground=MUTED, font=(FONT, 9))
        if not rendered:
            self.tree.insert(
                "",
                "end",
                iid="hint:clean",
                text="   没有发现可清理的内容——这台电脑已经挺干净了。",
                values=("", "", ""),
                tags=("muted",),
            )
        self._render_pending_reboot()

    def _on_tree_double(self, event) -> None:
        """双击：待重启汇总行看全部路径；规则行看"这到底是什么"。"""
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if iid.startswith("pending:"):
            self._show_pending_detail()
            return
        if iid.startswith("note:"):
            iid = iid.split(":", 1)[1]
        rule = get_rule(iid)
        if rule is not None:
            self._show_rule_detail(rule)

    def _show_rule_detail(self, rule) -> None:
        """把一条规则讲清楚：这是什么、为什么要清、清完会怎样、清错了怎么救。"""
        rs = None
        if self.result:
            for candidate in self.result.rules:
                if candidate.rule.id == rule.id:
                    rs = candidate
                    break
        dialog = tk.Toplevel(self)
        dialog.title(f"说明 · {rule.name}")
        dialog.configure(bg=BG)
        dialog.geometry("780x600")
        dialog.transient(self)
        wrap = ttk.Frame(dialog, padding=20)
        wrap.pack(fill="both", expand=True)
        title = rule.name
        if rs is not None and rs.items:
            title += f"　{winutil.human_size(rs.total_size)}　{len(rs.items)} 项"
        ttk.Label(wrap, text=title, font=(FONT, 13, "bold")).pack(anchor="w")
        ttk.Label(
            wrap,
            text="查找位置：" + "、".join(rule.paths),
            style="Muted.TLabel",
            wraplength=720,
            justify="left",
        ).pack(anchor="w", pady=(4, 10))

        body = tk.Text(
            wrap, wrap="word", relief="flat", bg=CARD, fg=TEXT, font=(FONT, 10),
            padx=12, pady=10, height=10,
        )
        body.insert("1.0", explain.explain_text(rule))
        body.configure(state="disabled")
        body.pack(fill="both", expand=True)
        if rs is not None and rs.items:
            ttk.Label(wrap, text=f"这次扫到的条目（最多列 200 个，共 {len(rs.items)} 个）：",
                      style="Muted.TLabel").pack(anchor="w", pady=(10, 4))
            listing = tk.Text(
                wrap, relief="flat", bg=CARD, fg=MUTED, font=(FONT, 9),
                padx=10, pady=8, height=8,
            )
            lines = [
                f"{winutil.human_size(item.size):>9}  {time.strftime('%Y-%m-%d', time.localtime(item.mtime)) if item.mtime else '          '}  {item.path}"
                for item in rs.items[:200]
            ]
            if len(rs.items) > 200:
                lines.append(f"……另有 {len(rs.items) - 200} 项")
            listing.insert("1.0", "\n".join(lines))
            listing.configure(state="disabled")
            listing.pack(fill="both", expand=True)
        ttk.Button(wrap, text="知道了", command=dialog.destroy).pack(anchor="e", pady=(12, 0))
        dialog.bind("<Escape>", lambda _event: dialog.destroy())

    def _copy_text(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)
        self.update()

    def _show_failures(self, errors) -> None:
        """清理失败清单：用户有权利知道到底哪几项没清掉、为什么。"""
        dialog = tk.Toplevel(self)
        dialog.title("没清掉的项")
        dialog.configure(bg=BG)
        dialog.geometry("840x540")
        dialog.transient(self)
        wrap = ttk.Frame(dialog, padding=20)
        wrap.pack(fill="both", expand=True)
        ttk.Label(wrap, text=f"{len(errors)} 项没有清掉", font=(FONT, 13, "bold")).pack(anchor="w")
        ttk.Label(
            wrap,
            text="常见原因：文件正被程序占用、权限不足、被安全软件拦截。可以先关掉相关程序再清一次。",
            style="Muted.TLabel",
            wraplength=780,
            justify="left",
        ).pack(anchor="w", pady=(4, 10))
        body = tk.Text(
            wrap, relief="flat", bg=CARD, fg=TEXT, font=(FONT, 9), padx=10, pady=8, wrap="none"
        )
        lines = [f"{path}\n    原因：{err}" for path, err in errors]
        body.insert("1.0", "\n\n".join(lines))
        body.configure(state="disabled")
        body.pack(fill="both", expand=True)
        bar = ttk.Frame(wrap)
        bar.pack(fill="x", pady=(12, 0))
        copy_text = "\n".join(f"{path}\t{err}" for path, err in errors)
        ttk.Button(bar, text="复制清单", command=lambda: self._copy_text(copy_text)).pack(side="left")
        ttk.Button(bar, text="关闭", command=dialog.destroy).pack(side="right")
        dialog.bind("<Escape>", lambda _event: dialog.destroy())

    def on_export_diag(self) -> None:
        """把排障需要的信息一次性导出成文本，用户发给客服即可。"""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        desktop = os.path.join(os.path.expanduser("~"), "Desktop")
        target = filedialog.asksaveasfilename(
            parent=self,
            title="保存诊断信息",
            initialdir=desktop if os.path.isdir(desktop) else os.getcwd(),
            initialfile=f"PCClean-诊断-{stamp}.txt",
            defaultextension=".txt",
            filetypes=[("文本文件", "*.txt")],
        )
        if not target:
            return
        win = sys.getwindowsversion()
        lines = [
            "PCClean 诊断信息（发送给客服时请附上本文件）",
            f"导出时间：{time.strftime('%Y-%m-%d %H:%M:%S')}",
            f"程序版本：{updater.CURRENT_VERSION}",
            f"系统：Windows {win.major}.{win.minor} build {win.build} "
            f"{'64 位' if sys.maxsize > 2 ** 32 else '32 位'}",
            f"权限：{'管理员' if winutil.is_admin() else '普通用户'}",
            f"数据目录：{paths.data_dir()}",
            f"授权状态：{self.license.label}",
            f"机器码：{machine_id_grouped()}",
        ]
        free, total = winutil.disk_free("C:\\")
        if total:
            lines.append(f"C 盘：可用 {winutil.human_size(free)} / 共 {winutil.human_size(total)}")
        try:
            quarantine = Quarantine()
            lines.append(
                f"隔离区：{len(quarantine.list_batches())} 个批次，"
                f"占用 {winutil.human_size(quarantine.total_size())}，"
                f"待重启删除 {len(quarantine.pending_reboot_entries())} 项"
            )
        except Exception as exc:  # 读不到就写原因，不影响导出
            lines.append(f"隔离区：读取失败（{exc}）")
        if self.result:
            lines.append("")
            lines.append("最近一次扫描结果：")
            lines.append(f"  合计 {self.result.total_items} 项，{winutil.human_size(self.result.total_size)}，"
                         f"耗时 {self.result.elapsed:.1f} 秒")
            for rs in self.result.rules:
                if rs.items:
                    lines.append(f"  [{rs.rule.id}] {rs.rule.name}：{len(rs.items)} 项，"
                                 f"{winutil.human_size(rs.total_size)}")
        log_text = self.log.get("1.0", "end").strip()
        if log_text:
            lines.extend(("", "界面日志：", log_text))
        try:
            with open(target, "w", encoding="utf-8-sig") as handle:
                handle.write("\n".join(lines) + "\n")
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"写入失败：{exc}")
            return
        self._log(f"诊断信息已导出：{target}")
        messagebox.showinfo(APP_NAME, f"已导出到：\n{target}\n\n把它发给客服即可。")

    def _show_pending_detail(self) -> None:
        try:
            pending = Quarantine().pending_reboot_entries()
        except Exception as exc:  # pragma: no cover - 读不到就直说
            messagebox.showerror(APP_NAME, f"读取隔离区失败：{exc}")
            return
        if not pending:
            self.on_scan()
            return
        total = sum(p["size"] for p in pending)
        lines = [f"{winutil.human_size(p['size'])}\t{p['path']}" for p in pending[:40]]
        if len(pending) > 40:
            lines.append(f"……另有 {len(pending) - 40} 项，见隔离区 manifest.json")
        messagebox.showinfo(
            APP_NAME,
            f"共 {len(pending)} 项、{winutil.human_size(total)} 被占用，Windows 会在下次开机时删除。\n\n"
            + "\n".join(lines)
            + "\n\n不想重启也行：关掉占用这些文件的程序（浏览器、微信、更新服务等）后重新点「清理选中」，"
            "它们这时就能直接搬进隔离区。",
        )

    def _render_pending_reboot(self) -> None:
        """把"被占用、排进重启队列"的文件单独列一行——它们既没进隔离区，也还没删掉。"""
        try:
            pending = Quarantine().pending_reboot_entries()
        except Exception:
            pending = []
        if not pending:
            return
        total = sum(p["size"] for p in pending)
        self.tree.insert(
            "", "end", iid="cat:pending", text="待重启删除", values=("", "", ""), tags=("cat", "pending")
        )
        self.tree.insert(
            "cat:pending",
            "end",
            iid="pending:summary",
            text=f"   {len(pending)} 个文件正被占用，已排进重启队列（双击看说明）",
            values=("—", winutil.human_size(total), "重启后自动消失"),
            tags=("pending",),
        )
        for index, item in enumerate(pending[:50], start=1):
            path = item["path"]
            self.tree.insert(
                "cat:pending",
                "end",
                iid=f"pending:{index}",
                text=f"      {path}",
                values=("", winutil.human_size(item["size"]), item["at"][:16]),
                tags=("muted",),
            )
        if len(pending) > 50:
            self.tree.insert(
                "cat:pending",
                "end",
                iid="pending:more",
                text=f"      还有 {len(pending) - 50} 项，双击汇总行看全部",
                values=("", "", ""),
                tags=("muted",),
            )

    def _on_clean_done(self, outcome) -> None:
        self._finish_busy()
        self.clean_btn.configure(state="disabled")
        failed_paths = {path for path, _err in outcome.errors}
        self.last_failed = [i for i in self.last_clean_items if i.path in failed_paths]
        can_retry = bool(self.last_failed) and not winutil.is_admin()
        self.retry_btn.configure(state="normal" if can_retry else "disabled")
        self.total_label.configure(
            text=f"隔离区 {winutil.human_size(Quarantine().total_size())}（点「清空隔离区」真正释放）"
        )
        self.status.configure(text=f"清理完成：{outcome.moved} 项已进隔离区")
        self._log(
            f"批次 {outcome.batch_id}：移入 {outcome.moved}，失败 {outcome.failed}，"
            f"待重启删除 {outcome.pending_reboot}，移入 {winutil.human_size(outcome.freed)}"
        )
        messagebox.showinfo(
            APP_NAME,
            f"已移入隔离区 {outcome.moved} 项，{winutil.human_size(outcome.freed)}。\n"
            f"批次：{outcome.batch_id}\n\n"
            f"注意：文件在隔离区里，仍占着同一块盘的空间。\n"
            f"· 7 天内点「还原上次」可原样恢复\n"
            f"· 想立刻让 C 盘变大，点「清空隔离区」彻底删除"
            + (f"\n\n另有 {outcome.pending_reboot} 项被占用，已安排重启时删除" if outcome.pending_reboot else "")
            + (f"；{outcome.failed} 项删除失败（多为权限不足，可点「以管理员身份重试」）" if outcome.failed else ""),
        )
        if outcome.errors:
            if messagebox.askyesno(
                APP_NAME, f"有 {outcome.failed} 项没清掉。要看看是哪几项、为什么吗？"
            ):
                self._show_failures(outcome.errors)
        self.on_scan()

    def _finish_busy(self) -> None:
        self.busy = False
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.scan_btn.configure(state="normal")
        self.restore_btn.configure(state="normal")
        self.purge_btn.configure(state="normal")
        self.retry_btn.configure(
            state="normal" if self.last_failed and not winutil.is_admin() else "disabled"
        )

    def _begin_busy(self, text: str) -> None:
        self.busy = True
        for btn in (self.scan_btn, self.clean_btn, self.retry_btn, self.restore_btn, self.purge_btn):
            btn.configure(state="disabled")
        self.progress.configure(mode="determinate", value=0)
        self.status.configure(text=text)

    def on_cancel_scan(self) -> None:
        if self.busy and self.result is None:
            self.cancel_event.set()
            self.status.configure(text="正在停止扫描…")

    def _refresh_space(self) -> None:
        free, total = winutil.disk_free("C:\\")
        if total:
            used_pct = (total - free) / total * 100
            self.space_label.configure(
                text=f"C 盘：已用 {used_pct:.0f}%   可用 {winutil.human_size(free)} / {winutil.human_size(total)}"
            )
        # 同一个定时链只留一条，否则每次清空隔离区都会多出一条
        job = getattr(self, "_space_job", None)
        if job:
            try:
                self.after_cancel(job)
            except Exception:
                pass
        self._space_job = self.after(30000, self._refresh_space)

    def _log(self, text: str) -> None:
        self.log.configure(state="normal")
        self.log.insert("end", text + "\n")
        self.log.see("end")
        self.log.configure(state="disabled")


# --------------------------------------------------------------------------
class ActivationDialog(tk.Toplevel):
    """激活窗口：显示本机机器码、接收激活码。"""

    def __init__(self, master: "App") -> None:
        super().__init__(master)
        self.title("激活 PCClean")
        self.configure(bg=BG)
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()

        wrap = ttk.Frame(self, padding=24)
        wrap.pack(fill="both", expand=True)

        ttk.Label(wrap, text="激活专业版", font=(FONT, 14, "bold")).pack(anchor="w")
        state = master.license
        hint = state.message or "未激活，当前为免费版"
        ttk.Label(wrap, text=f"当前状态：{state.label}　{hint}", style="Muted.TLabel").pack(
            anchor="w", pady=(4, 16)
        )

        ttk.Label(wrap, text="① 把本机机器码发给客服").pack(anchor="w")
        row1 = ttk.Frame(wrap)
        row1.pack(fill="x", pady=(4, 14))
        self.machine_var = tk.StringVar(value=machine_id_grouped())
        entry_m = ttk.Entry(row1, textvariable=self.machine_var, state="readonly", width=34,
                            font=("Consolas", 12))
        entry_m.pack(side="left", ipady=4)
        self.copy_btn = ttk.Button(row1, text="复制", width=6, command=self._copy_machine)
        self.copy_btn.pack(side="left", padx=8)

        ttk.Label(wrap, text="② 粘贴收到的激活码").pack(anchor="w")
        self.key_var = tk.StringVar()
        entry_k = ttk.Entry(wrap, textvariable=self.key_var, width=46, font=("Consolas", 11))
        entry_k.pack(fill="x", pady=(4, 14), ipady=4)
        entry_k.focus_set()

        btns = ttk.Frame(wrap)
        btns.pack(fill="x")
        ttk.Button(btns, text="立即激活", style="Accent.TButton", command=self._do_activate).pack(
            side="left"
        )
        ttk.Button(btns, text="关闭", command=self.destroy).pack(side="left", padx=8)

        ttk.Label(
            wrap,
            text="离线激活，不联网；一码一机，换机通常免费一次。\n"
            "试用期内全部功能可用，到期后保留免费版功能。",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(16, 0))

        self.bind("<Return>", lambda _e: self._do_activate())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _copy_machine(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(self.machine_var.get().replace("-", ""))
        self.copy_btn.configure(text="已复制")
        self.after(1200, lambda: self.copy_btn.configure(text="复制"))

    def _do_activate(self) -> None:
        ok, msg = license_mod.activate(self.key_var.get())
        if ok:
            messagebox.showinfo("激活成功", msg, parent=self)
            self.destroy()
        else:
            messagebox.showerror("激活失败", msg, parent=self)


def _attach_console_if_cli() -> None:
    """windowed exe 没有控制台；带参数运行（--scan 等）时挂到父进程控制台，
    这样发布出去的单个 exe 也能当命令行工具用。"""
    if os.name != "nt":
        return
    try:
        import ctypes

        if not ctypes.windll.kernel32.AttachConsole(-1):
            return
    except Exception:
        return
    # 挂上了控制台也不一定拿得到 CONOUT$（被重定向 / 无交互会话），拿不到就保持原样
    for name in ("stdout", "stderr"):
        try:
            setattr(sys, name, open("CONOUT$", "w", encoding="utf-8", buffering=1))
        except Exception:
            pass



def _say(*args, **kwargs) -> None:
    """windowed 版没有 stdout（sys.stdout is None），打印不能把功能打断。"""
    if sys.stdout is None:
        return
    try:
        print(*args, **kwargs)
    except Exception:
        pass


class NotifySettingsDialog(tk.Toplevel):
    """一键打开浏览器通知设置，同时列出"哪个网站在发通知"。"""

    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master)
        self.title("网页通知：谁在发、去哪儿关 —— PCClean")
        self.configure(bg=BG)
        self.geometry("760x560")
        self.transient(master)
        self.sites: list[notify.NotifySite] = []
        self._rows: dict[str, notify.NotifySite] = {}

        head = ttk.Frame(self, padding=(18, 14, 18, 6))
        head.pack(fill="x")
        ttk.Label(head, text="网页通知是谁在发", font=(FONT, 14, "bold")).pack(anchor="w")
        ttk.Label(
            head,
            text="网页通知由浏览器授权、Windows 负责画出来，所以按窗口找不到它。\n"
            "下面列出被允许发通知的网站；不认识的可以在这里删掉，也可以直接打开设置页自己改。",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        bar = ttk.Frame(self, padding=(18, 6, 18, 4))
        bar.pack(fill="x")
        for label, key in notify.settings_available():
            ttk.Button(
                bar, text=label, command=lambda k=key: self._open_settings(k)
            ).pack(side="left", padx=(0, 6))
        self.remove_btn = ttk.Button(
            bar, text="移除选中的网站", command=self.on_remove, state="disabled"
        )
        self.remove_btn.pack(side="left", padx=(10, 0))
        ttk.Button(bar, text="刷新", command=self.reload).pack(side="left", padx=6)

        body = ttk.Frame(self, padding=(18, 4, 18, 8))
        body.pack(fill="both", expand=True)
        columns = ("browser", "site", "when", "state")
        self.tree = ttk.Treeview(
            body, columns=columns, show="headings", height=12, selectmode="extended"
        )
        for col, label, width in (
            ("browser", "浏览器", 90),
            ("site", "网站", 330),
            ("when", "最近", 110),
            ("state", "状态", 90),
        ):
            self.tree.heading(col, text=label)
            self.tree.column(col, width=width, anchor="w", stretch=(col == "site"))
        self.tree.pack(fill="both", expand=True)
        self.tree.bind("<<TreeviewSelect>>", lambda _e: self._sync_button())

        self.summary = ttk.Label(
            self, text="", style="Muted.TLabel", padding=(18, 0, 18, 4), wraplength=700, justify="left"
        )
        self.summary.pack(fill="x")
        self.hint = ttk.Label(
            self, text="", style="Muted.TLabel", padding=(18, 0, 18, 10), wraplength=700, justify="left"
        )
        self.hint.pack(fill="x")
        self.reload()

    def reload(self) -> None:
        for item in self.tree.get_children():
            self.tree.delete(item)
        all_sites = notify.scan()
        self.sites = [s for s in all_sites if s.allowed]
        self.sites.sort(key=lambda s: (-s.last_modified, s.site))
        self._rows = {}
        for index, site in enumerate(self.sites):
            iid = f"n{index}"
            self._rows[iid] = site
            self.tree.insert(
                "", "end", iid=iid, values=(site.browser, site.site, site.when_text, "允许")
            )
        self.summary.configure(text=notify.summarize(all_sites))
        self._sync_button()

    def _sync_button(self) -> None:
        has_rows = len(self.tree.get_children()) > 0
        self.remove_btn.configure(state="normal" if has_rows else "disabled")

    def _selected(self) -> list[notify.NotifySite]:
        out = []
        for iid in self.tree.selection():
            site = self._rows.get(iid)
            if site is not None:
                out.append(site)
        return out

    def on_remove(self) -> None:
        chosen = self._selected()
        if not chosen:
            self.hint.configure(text="先在上面的表里选中要移除的网站（可以按住 Ctrl 多选）。")
            return
        domains = ", ".join(sorted({s.site for s in chosen})[:6])
        if not messagebox.askyesno(
            "移除网页通知授权",
            f"要移除这 {len(chosen)} 条授权吗？\n\n{domains}\n\n"
            "改动前会备份浏览器配置文件；浏览器正在运行时会拒绝，需要先关掉浏览器。",
            parent=self,
        ):
            return
        removed, problems = notify.remove_sites(chosen)
        if removed:
            self.hint.configure(
                text=f"已移除 {removed} 条授权（原文件已备份到浏览器目录的 PCCleanBackup）。"
            )
        else:
            self.hint.configure(text="没有改动。")
        if problems:
            messagebox.showwarning("有些没改成", "\n".join(problems), parent=self)
        self.reload()

    def _open_settings(self, key: str) -> None:
        ok, message = notify.open_notification_settings(key)
        self.hint.configure(text=message)
        if not ok:
            messagebox.showwarning("打不开", message, parent=self)


class WindowPickerDialog(tk.Toplevel):
    """手动挑窗口：广告一闪就没、或者来不及切的时候用。"""

    def __init__(self, master, windows: list, on_pick) -> None:
        super().__init__(master)
        self.title("选一个窗口来诊断")
        self.configure(bg=BG)
        self.geometry("900x520")
        self.transient(master)
        self.windows = windows
        self._on_pick = on_pick

        ttk.Label(
            self,
            text="下面是当前屏幕上可见的窗口。找那个弹广告的，选中后点「诊断选中」。",
            font=(FONT, 12, "bold"),
            padding=(16, 14, 16, 2),
        ).pack(anchor="w")
        ttk.Label(
            self,
            text="提示：浏览器右下角的网页通知不在这个列表里（它由 ShellExperienceHost 画），"
                 "选中那一行也能看说明。",
            style="Muted.TLabel",
            padding=(16, 0, 16, 8),
        ).pack(anchor="w")

        body = ttk.Frame(self, padding=(16, 4, 16, 8))
        body.pack(fill="both", expand=True)
        columns = ("exe", "pid")
        self.tree = ttk.Treeview(body, columns=columns, show="tree headings", selectmode="browse")
        self.tree.heading("#0", text="窗口标题")
        self.tree.heading("exe", text="进程")
        self.tree.heading("pid", text="PID")
        self.tree.column("#0", width=520, anchor="w")
        self.tree.column("exe", width=200, anchor="w")
        self.tree.column("pid", width=70, anchor="center", stretch=False)
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        self.tree.bind("<Double-1>", lambda _e: self.on_confirm())

        bar = ttk.Frame(self, padding=(16, 0, 16, 14))
        bar.pack(fill="x")
        ttk.Button(bar, text="诊断选中", style="Accent.TButton", command=self.on_confirm).pack(side="left")
        ttk.Button(bar, text="刷新列表", command=self.refresh).pack(side="left", padx=8)
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="left")
        self.count_label = ttk.Label(bar, text="", style="Muted.TLabel")
        self.count_label.pack(side="right")

        self._load()

    def _load(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for i, win in enumerate(self.windows):
            self.tree.insert(
                "", "end", iid=str(i),
                text=win.title.strip() or f"（无标题，窗口类 {win.class_name or '未知'}）",
                values=(win.exe or "未知进程", win.pid),
            )
        self.count_label.configure(text=f"共 {len(self.windows)} 个窗口")

    def refresh(self) -> None:
        try:
            self.windows = popup.list_candidate_windows()
        except Exception:
            return
        self._load()

    def on_confirm(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("先选一个", "请在列表里选中要诊断的窗口。", parent=self)
            return
        try:
            win = self.windows[int(sel[0])]
        except (ValueError, IndexError):
            return
        self.destroy()
        self._on_pick(win)


class AdwareWindow(tk.Toplevel):
    """广告与弹窗来源排查：先看证据，再决定动不动手。"""

    def __init__(self, master: "App") -> None:
        super().__init__(master)
        self.title("广告弹窗检查 —— PCClean")
        self.configure(bg=BG)
        self.geometry("980x640")
        self.transient(master)

        self.findings: list[adware.Finding] = []
        self.fixer = adware.Fixer()
        self.last_popup = None

        head = ttk.Frame(self, padding=(20, 16, 20, 8))
        head.pack(fill="x")
        ttk.Label(head, text="广告与弹窗来源检查", font=(FONT, 15, "bold")).pack(anchor="w")
        ttk.Label(
            head,
            text="只列出有明确证据的项：启动命令指向临时目录、快捷方式被改成打开网址、计划任务用脚本拉起远程文件。\n"
            "默认不改动任何东西；勾选后点「修复选中」，改动前会自动备份。",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        bar = ttk.Frame(self, padding=(20, 8, 20, 6))
        bar.pack(fill="x")
        self.scan_btn = ttk.Button(bar, text="开始检查", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left")
        self.fix_btn = ttk.Button(bar, text="修复选中", command=self.on_fix, state="disabled")
        self.fix_btn.pack(side="left", padx=8)
        ttk.Button(bar, text="打开备份目录", command=self._open_backup).pack(side="left", padx=4)
        self.popup_btn = ttk.Button(
            bar, text="诊断弹窗（谁弹的）", command=self.on_popup_diag
        )
        self.popup_btn.pack(side="left", padx=4)
        self.picker_btn = ttk.Button(
            bar, text="手动选窗口", command=self.on_pick_window
        )
        self.picker_btn.pack(side="left", padx=4)
        self.notice_btn = ttk.Button(
            bar, text="网页通知设置", command=self.on_notify_settings
        )
        self.notice_btn.pack(side="left", padx=4)
        self.open_app_btn = ttk.Button(
            bar, text="打开它的设置", command=self.on_open_app_settings, state="disabled"
        )
        self.open_app_btn.pack(side="left", padx=4)
        self.open_dir_btn = ttk.Button(
            bar, text="打开安装目录", command=self.on_open_app_folder, state="disabled"
        )
        self.open_dir_btn.pack(side="left", padx=4)
        self.status = ttk.Label(bar, text="", style="Muted.TLabel")
        self.status.pack(side="right", pady=6)

        body = ttk.Frame(self, padding=(20, 4, 20, 8))
        body.pack(fill="both", expand=True)

        columns = ("check", "sev", "kind", "name")
        self.tree = ttk.Treeview(body, columns=columns, show="headings", height=12, selectmode="browse")
        self.tree.heading("check", text="选")
        self.tree.heading("sev", text="风险")
        self.tree.heading("kind", text="类型")
        self.tree.heading("name", text="名称")
        self.tree.column("check", width=40, anchor="center", stretch=False)
        self.tree.column("sev", width=60, anchor="center", stretch=False)
        self.tree.column("kind", width=110, anchor="w", stretch=False)
        self.tree.column("name", width=700, anchor="w")
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<<TreeviewSelect>>", self._on_select)

        self.detail = tk.Text(
            self, height=7, wrap="word", font=(FONT, 9), bg="#FFFFFF", relief="flat",
            padx=12, pady=8, fg=TEXT,
        )
        self.detail.pack(fill="x", padx=20, pady=(0, 16))
        self.detail.configure(state="disabled")

        self.after(150, self.on_scan)

    # ---------- 交互 ----------
    def _on_click(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        self._toggle(iid)

    def _toggle(self, iid: str) -> None:
        for f in self.findings:
            if f.id == iid:
                if f.fix_kind == "none":
                    return
                f.checked = not f.checked
                self.tree.set(iid, "check", "☑" if f.checked else "☐")
                break
        self.fix_btn.configure(state="normal" if any(f.checked for f in self.findings) else "disabled")

    def _on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        iid = sel[0]
        f = next((x for x in self.findings if x.id == iid), None)
        if f is None:
            return
        text = f"{f.title}\n位置：{f.location}\n\n{f.detail}\n\n建议：{f.suggestion}"
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")

    def on_scan(self) -> None:
        self.scan_btn.configure(state="disabled")
        self.status.configure(text="正在检查…")
        self.update_idletasks()
        self.findings = adware.scan_all()
        self.tree.delete(*self.tree.get_children())
        for f in self.findings:
            self.tree.insert(
                "", "end", iid=f.id,
                values=("☐" if f.fix_kind != "none" else "—", adware.SEVERITY_LABEL.get(f.severity, "?"),
                        adware.KIND_LABEL.get(f.kind, f.kind), f.title),
                tags=(f.severity,),
            )
        self.tree.tag_configure(adware.SEVERITY_HIGH, foreground="#B3261E")
        self.tree.tag_configure(adware.SEVERITY_LOW, foreground=MUTED)
        fixable = sum(1 for f in self.findings if f.fix_kind != "none")
        self.status.configure(text=f"共 {len(self.findings)} 项，其中 {fixable} 项可自动修复")
        self.scan_btn.configure(state="normal")
        self.fix_btn.configure(state="disabled")

    def on_fix(self) -> None:
        targets = [f for f in self.findings if f.checked and f.fix_kind != "none"]
        if not targets:
            return
        if not messagebox.askyesno(
            "确认修复",
            f"将处理 {len(targets)} 项（删除启动项/禁用计划任务/删除快捷方式/注释 hosts）。\n"
            f"所有改动会先备份到：\n{self.fixer.batch_dir}\n\n继续？",
            parent=self,
        ):
            return
        ok_count = 0
        problems: list[str] = []
        for f in targets:
            ok, msg = self.fixer.fix(f)
            if ok:
                ok_count += 1
            else:
                problems.append(f"{f.title}：{msg}")
        self.on_scan()
        text = f"成功 {ok_count} 项"
        if problems:
            text += f"，失败 {len(problems)} 项"
            messagebox.showwarning("部分未完成", "\n\n".join(problems[:6]), parent=self)
        self.status.configure(text=text)

    def _open_backup(self) -> None:
        _open_folder(self.fixer.root, parent=self)

    # ---------- 弹窗诊断 ----------
    def on_popup_diag(self, _count: int = 3, retried: bool = False) -> None:
        """3 秒倒计时后抓前台窗口，看是哪个进程在弹。"""
        if _count > 0:
            self.popup_btn.configure(text=f"请把弹窗切到最前… {_count}", state="disabled")
            self.after(1000, lambda: self.on_popup_diag(_count - 1, retried))
            return
        self.popup_btn.configure(text="诊断弹窗（谁弹的）", state="normal")
        try:
            win = popup.foreground_window()
        except Exception as exc:  # pragma: no cover - 系统调用异常
            win = None
            self.status.configure(text=f"诊断失败：{exc}")
        # 抓到自己 = 用户没在倒计时里切窗口；给一次自动重试，别让他白点
        if popup.is_self(win) and not retried:
            self.status.configure(text="抓到的是本工具自己——再给你 3 秒，请切到广告弹窗")
            self.after(400, lambda: self.on_popup_diag(3, True))
            return
        sources: list = list(self.findings)
        try:
            sources.extend(startup.scan_all())
        except Exception:
            pass
        self._render_diagnosis(win, sources)

    def _render_diagnosis(self, win, sources: list) -> None:
        """把一次诊断结果写进详情区，并决定两个按钮能不能点。"""
        text = popup.describe(win, sources, is_admin=winutil.is_admin())
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", text)
        self.detail.configure(state="disabled")
        self.last_popup = None if (win is None or popup.is_self(win)) else win
        can_open = bool(
            win is not None
            and not popup.is_self(win)
            and not popup.is_toast_host(win)
            and popup.launch_target(win)
            and not popup.looks_like_browser(win)
        )
        self.open_app_btn.configure(state="normal" if can_open else "disabled")
        self.open_dir_btn.configure(
            state="normal"
            if (win is not None and not popup.is_self(win) and not popup.is_toast_host(win)
                and win.folder and os.path.isdir(win.folder))
            else "disabled"
        )
        if win is None:
            return
        if popup.is_self(win):
            self.status.configure(text="抓到的是本工具自己：请重新点一次，并在倒计时里切到广告弹窗")
        elif popup.is_toast_host(win):
            self.status.configure(text="这是 Windows 通知（网页弹窗），不是浏览器进程——按下面的浏览器设置关")
        else:
            self.status.configure(text=f"弹窗来源：{win.exe or '未知进程'}（PID {win.pid}）")

    def on_pick_window(self) -> None:
        """弹窗一闪就没了、或者当时切不过去：从当前可见窗口里手动挑一个。"""
        try:
            windows = popup.list_candidate_windows()
        except Exception as exc:  # pragma: no cover
            messagebox.showerror("枚举窗口失败", str(exc), parent=self)
            return
        sources: list = list(self.findings)
        WindowPickerDialog(self, windows, lambda w: self._render_diagnosis(w, sources))

    def on_notify_settings(self) -> None:
        """网页通知：列出被允许发通知的网站，并提供一键打开 Browser 设置页。"""
        NotifySettingsDialog(self)

    def on_open_app_settings(self) -> None:
        """打开这个软件，让用户自己在它的设置里关。"""
        win = getattr(self, "last_popup", None)
        if win is None:
            return
        target = popup.launch_target(win)
        if not target:
            messagebox.showinfo(
                "打不开",
                "读不到这个程序的可执行文件路径（可能被保护或权限不足）。\n"
                "可以点「打开安装目录」，在那里双击主程序。",
                parent=self,
            )
            return
        name = popup.settings_hint(win)[0] or win.exe
        hint = popup.describe_settings(win)
        if not messagebox.askyesno(
            "打开软件去关广告",
            f"接下来会打开：{name}\n{target}\n\n"
            "打开后按下面这条路径把广告开关关掉（我们只负责打开，不替你改它的配置）：\n\n"
            f"{hint}\n\n继续吗？",
            parent=self,
        ):
            return
        try:
            subprocess.Popen([target], cwd=win.folder or None)
            self.status.configure(text=f"已打开 {name}，请在它的设置里关闭推荐/资讯")
        except OSError as exc:
            messagebox.showerror("打不开", f"启动失败：{exc}\n可以点「打开安装目录」手工打开。", parent=self)

    def on_open_app_folder(self) -> None:
        win = getattr(self, "last_popup", None)
        if win is None or not win.folder:
            return
        _open_folder(win.folder, parent=self)


class ResidueDialog(tk.Toplevel):
    """卸载之后的残渣清理：默认全不删，勾了才动，删除一律进隔离区。"""

    def __init__(self, master, app: softmgr.AppInfo, residues: list[softmgr.Residue]) -> None:
        super().__init__(master)
        self.title(f"卸载残留 —— {app.name}")
        self.configure(bg=BG)
        self.geometry("820x460")
        self.transient(master)
        self.residues = residues

        ttk.Label(self, text=f"{app.name} 卸载后还能找到的东西", font=(FONT, 13, "bold"),
                  padding=(18, 14, 18, 4)).pack(anchor="w")
        ttk.Label(
            self,
            text="目录和快捷方式会移进隔离区（可还原）；注册表项先导出 .reg 备份再删。\n"
            "确认这些确实属于该软件再勾选——装在同一目录的其他软件会被一起移走。",
            style="Muted.TLabel",
            justify="left",
            padding=(18, 0, 18, 8),
        ).pack(anchor="w")

        body = ttk.Frame(self, padding=(18, 0, 18, 6))
        body.pack(fill="both", expand=True)
        cols = ("check", "kind", "path", "detail")
        self.tree = ttk.Treeview(body, columns=cols, show="headings", height=12)
        self.tree.heading("check", text="选")
        self.tree.heading("kind", text="类型")
        self.tree.heading("path", text="位置")
        self.tree.heading("detail", text="说明")
        self.tree.column("check", width=40, anchor="center", stretch=False)
        self.tree.column("kind", width=90, anchor="w", stretch=False)
        self.tree.column("path", width=430, anchor="w")
        self.tree.column("detail", width=200, anchor="w", stretch=False)
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        self.tree.bind("<Button-1>", self._on_click)

        bar = ttk.Frame(self, padding=(18, 6, 18, 14))
        bar.pack(fill="x")
        ttk.Button(bar, text="删除选中（进隔离区）", style="Accent.TButton",
                   command=self.on_delete).pack(side="left")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="left", padx=8)
        self.status = ttk.Label(bar, text="", style="Muted.TLabel")
        self.status.pack(side="right")
        self._render()

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        for i, res in enumerate(self.residues):
            self.tree.insert("", "end", iid=f"r{i}", values=(
                "☑" if res.selected else "☐", res.label, res.path, res.detail))

    def _on_click(self, event) -> None:
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        idx = int(iid[1:])
        self.residues[idx].selected = not self.residues[idx].selected
        self._render()

    def on_delete(self) -> None:
        chosen = [r for r in self.residues if r.selected]
        if not chosen:
            messagebox.showinfo(APP_NAME, "没有勾选任何项。", parent=self)
            return
        if not messagebox.askyesno(
            APP_NAME,
            f"将移走 {len(chosen)} 项到隔离区（注册表项先导出备份）。\n\n"
            "移走的内容可以在「打开隔离区」里还原。继续？",
            parent=self,
        ):
            return
        ok, errors = softmgr.quarantine_residue(chosen)
        self.residues = [r for r in self.residues if r not in chosen]
        self._render()
        self.status.configure(text=f"已移走 {ok} 项" + (f"，失败 {len(errors)} 项" if errors else ""))
        if errors:
            messagebox.showwarning(
                "部分项没移走",
                "\n\n".join(f"{p}：{e}" for p, e in errors[:6]),
                parent=self,
            )


class SoftwareWindow(tk.Toplevel):
    """软件管理：清单、卸载、卸载后残留。"""

    def __init__(self, master: "App") -> None:
        super().__init__(master)
        self.title("软件管理 —— PCClean")
        self.configure(bg=BG)
        self.geometry("1040x660")
        self.transient(master)

        self.apps: list[softmgr.AppInfo] = []
        self.by_iid: dict[str, softmgr.AppInfo] = {}
        self.measuring = False
        self.uninstalling = False
        self.include_appx = tk.BooleanVar(value=False)

        head = ttk.Frame(self, padding=(20, 16, 20, 8))
        head.pack(fill="x")
        ttk.Label(head, text="软件管理", font=(FONT, 15, "bold")).pack(anchor="w")
        ttk.Label(
            head,
            text="这是做什么的：列出这台电脑装了哪些软件，卸载时调它自己的卸载程序（不静默、不代点确认）；"
            "卸完剩下的目录、快捷方式、注册表项可以扫出来放进隔离区，误删能还原。\n"
            "清单来自注册表；体积默认用注册表估值，「实测体积」会去数安装目录的文件（较慢）。",
            style="Muted.TLabel",
            justify="left",
        ).pack(anchor="w", pady=(4, 0))

        bar = ttk.Frame(self, padding=(20, 8, 20, 6))
        bar.pack(fill="x")
        ttk.Button(bar, text="刷新清单", style="Accent.TButton", command=self.on_scan).pack(side="left")
        self.size_btn = ttk.Button(bar, text="实测体积", command=self.on_measure)
        self.size_btn.pack(side="left", padx=8)
        self.uninstall_btn = ttk.Button(bar, text="卸载选中", command=self.on_uninstall, state="disabled")
        self.uninstall_btn.pack(side="left", padx=4)
        self.residue_btn = ttk.Button(bar, text="扫描残留", command=self.on_residue, state="disabled")
        self.residue_btn.pack(side="left", padx=4)
        ttk.Button(bar, text="打开安装目录", command=self.on_open_dir).pack(side="left", padx=4)
        ttk.Checkbutton(
            bar, text="包含商店应用", variable=self.include_appx, command=self.on_scan
        ).pack(side="left", padx=8)
        self.status = ttk.Label(bar, text="", style="Muted.TLabel")
        self.status.pack(side="right", pady=6)

        body = ttk.Frame(self, padding=(20, 4, 20, 6))
        body.pack(fill="both", expand=True)
        cols = ("ver", "pub", "size", "date", "status")
        self.tree = ttk.Treeview(body, columns=cols, show="tree headings", height=16, selectmode="browse")
        self.tree.heading("#0", text="名称")
        self.tree.column("#0", width=350, anchor="w", stretch=True)
        for cid, text, width, anchor in (
            ("ver", "版本", 130, "w"),
            ("pub", "发布者", 190, "w"),
            ("size", "体积", 110, "e"),
            ("date", "安装日期", 100, "center"),
            ("status", "状态", 110, "w"),
        ):
            self.tree.heading(cid, text=text)
            self.tree.column(cid, width=width, anchor=anchor, stretch=(cid == "pub"))
        self.icons = {}
        self.icon_loading = False
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="left", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.tag_configure("missing", foreground=MUTED)

        self.detail = tk.Text(self, height=5, wrap="word", font=(FONT, 9), bg="#FFFFFF",
                              relief="flat", padx=12, pady=8, fg=TEXT)
        self.detail.pack(fill="x", padx=20, pady=(0, 14))
        self.detail.configure(state="disabled")

        self.after(120, self.on_scan)

    # ---------- 清单 ----------
    def on_scan(self) -> None:
        want_appx = bool(self.include_appx.get())
        self.status.configure(text="正在读取商店应用…" if want_appx else "正在读取注册表…")
        self.update_idletasks()
        self.apps = softmgr.scan_installed(include_appx=want_appx)
        self._render()
        registry = sum(1 for a in self.apps if not a.is_appx)
        self.status.configure(text=f"共 {len(self.apps)} 项（传统 {registry} / 商店 {len(self.apps) - registry}）")

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.by_iid = {}
        self.icons = {}
        for i, app in enumerate(self.apps):
            iid = f"s{i}"
            self.by_iid[iid] = app
            status = softmgr.uninstall_command_status(app)
            self.tree.insert(
                "", "end", iid=iid,
                text=app.name,
                values=(
                    app.version or "-",
                    app.publisher or "-",
                    softmgr.format_size(app.size_bytes) + ("（估）" if app.size_estimated else "")
                    if app.size_scanned else "-",
                    app.install_date_text or "-",
                    status,
                ),
                tags=("missing",) if status != "可卸载" else (),
            )
        self._load_icons()

    def _load_icons(self) -> None:
        """后台线程算图标路径，主线程用队列取回再贴（Tk 只能在主线程碰）。"""
        if self.icon_loading:
            return
        targets = [(iid, app) for iid, app in self.by_iid.items() if not app.is_appx]
        if not targets:
            return
        self.icon_loading = True
        self.icon_queue = queue.Queue()

        def worker() -> None:
            for iid, app in targets:
                try:
                    png = icons.icon_for_app(app)
                except Exception:  # noqa: BLE001
                    png = None
                if png:
                    self.icon_queue.put((iid, png))
            self.icon_queue.put(None)

        threading.Thread(target=worker, daemon=True).start()
        self.after(80, self._pump_icons)

    def _pump_icons(self) -> None:
        try:
            if not self.winfo_exists():
                return
        except tk.TclError:
            return
        while True:
            try:
                item = self.icon_queue.get_nowait()
            except queue.Empty:
                break
            if item is None:
                self.icon_loading = False
                return
            self._set_icon(*item)
        self.after(80, self._pump_icons)

    def _set_icon(self, iid: str, png: str) -> None:
        if not self.tree.exists(iid):
            return
        try:
            photo = tk.PhotoImage(file=png)
        except tk.TclError:
            return
        self.icons[iid] = photo  # 必须留引用，否则会被回收成空白
        self.tree.item(iid, image=photo)

    def _refresh_row(self, iid: str) -> None:
        app = self.by_iid.get(iid)
        if app is None or not self.tree.exists(iid):
            return
        vals = list(self.tree.item(iid, "values"))
        vals[2] = softmgr.format_size(app.size_bytes) + ("（估）" if app.size_estimated else "")
        vals[4] = softmgr.uninstall_command_status(app)
        self.tree.item(iid, values=vals)

    def _on_select(self, _event=None) -> None:
        sel = self.tree.selection()
        if not sel:
            self.uninstall_btn.configure(state="disabled")
            self.residue_btn.configure(state="disabled")
            return
        app = self.by_iid.get(sel[0])
        if app is None:
            return
        cmd = softmgr.build_uninstall_command(app)
        lines = [
            f"{app.name}  {app.version}".strip(),
            f"发布者：{app.publisher or '未记录'}",
            f"安装位置：{app.location_text}",
            f"包标识：{app.package_full_name}" if app.is_appx else f"注册表：{app.key_path}",
            f"卸载命令：{cmd.display if cmd else '（没有）'}",
            "图标：商店应用暂不读取" if app.is_appx
            else ("图标：已显示" if sel[0] in self.icons else "图标：未找到（没有可用的 exe/ico）"),
        ]
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert("1.0", "\n".join(lines))
        self.detail.configure(state="disabled")
        can_uninstall = softmgr.uninstall_command_status(app) in ("可卸载", "可卸载（商店应用）")
        self.uninstall_btn.configure(state="normal" if can_uninstall else "disabled")
        self.residue_btn.configure(state="normal")

    # ---------- 体积 ----------
    def on_measure(self) -> None:
        if self.measuring:
            return
        targets = [iid for iid, a in self.by_iid.items() if a.install_location]
        if not targets:
            messagebox.showinfo(APP_NAME, "这些软件都没记录安装路径，只能看注册表估值。", parent=self)
            return
        self.measuring = True
        self.size_btn.configure(state="disabled")
        self.status.configure(text=f"正在实测 0/{len(targets)}")

        def worker() -> None:
            for n, iid in enumerate(targets, 1):
                app = self.by_iid.get(iid)
                if app is None:
                    continue
                softmgr.measure_size(app)
                self.after(0, self._on_measured, iid, n, len(targets))

        threading.Thread(target=worker, daemon=True).start()

    def _on_measured(self, iid: str, n: int, total: int) -> None:
        self._refresh_row(iid)
        self.status.configure(text=f"正在实测 {n}/{total}")
        if n >= total:
            self.measuring = False
            self.size_btn.configure(state="normal")
            self.status.configure(text=f"实测完成：{total} 项")

    # ---------- 卸载 ----------
    def on_uninstall(self) -> None:
        if self.uninstalling:
            return
        sel = self.tree.selection()
        if not sel:
            return
        app = self.by_iid.get(sel[0])
        if app is None:
            return
        cmd = softmgr.build_uninstall_command(app)
        if cmd is None or not softmgr.resolve_program(cmd.program):
            messagebox.showwarning(
                APP_NAME,
                f"「{app.name}」的卸载程序找不到：\n{cmd.program if cmd else '注册表里没有卸载命令'}\n\n"
                "可以试试「扫描残留」，或者用控制面板卸载。",
                parent=self,
            )
            return
        if not messagebox.askyesno(
            APP_NAME,
            f"要卸载「{app.name} {app.version}」吗？\n\n"
            f"将调用它自己的卸载程序：\n{cmd.display}\n\n"
            "PCClean 不会替你点「下一步」，窗口里的选择由你决定。",
            parent=self,
        ):
            return
        proc = softmgr.start_uninstall(app)
        if proc is None:
            messagebox.showerror(APP_NAME, "卸载程序启动失败。", parent=self)
            return
        self.uninstalling = True
        self.uninstall_btn.configure(state="disabled")
        self.status.configure(text="卸载程序运行中…（在它自己的窗口里完成）")
        self._wait_uninstall(proc, app, 0)

    def _wait_uninstall(self, proc, app: softmgr.AppInfo, tick: int) -> None:
        if proc.poll() is None:
            if tick % 5 == 0:
                self.status.configure(text=f"卸载程序运行中… 已等 {tick} 秒")
            self.after(1000, self._wait_uninstall, proc, app, tick + 1)
            return
        self.uninstalling = False
        self.uninstall_btn.configure(state="normal")
        self.on_scan()
        if softmgr.is_still_installed(app):
            messagebox.showinfo(
                APP_NAME,
                f"卸载程序已退出，但注册表里仍能看到「{app.name}」。\n\n"
                "可能没卸干净，也可能要重启后才移除。可以接着点「扫描残留」。",
                parent=self,
            )
        else:
            messagebox.showinfo(
                APP_NAME,
                f"「{app.name}」已从注册表消失，卸载完成。\n\n要不要顺手清一下残留？",
                parent=self,
            )
            self.on_residue_for(app)

    # ---------- 残留 ----------
    def on_residue(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        app = self.by_iid.get(sel[0])
        if app is not None:
            self.on_residue_for(app)

    def on_residue_for(self, app: softmgr.AppInfo) -> None:
        residues = softmgr.scan_residue(app)
        if not residues:
            messagebox.showinfo(APP_NAME, f"没找到「{app.name}」的残留。", parent=self)
            return
        for res in residues:
            res.selected = False
        ResidueDialog(self, app, residues)

    def on_open_dir(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        app = self.by_iid.get(sel[0])
        if app is None:
            return
        loc = app.install_location
        if not loc or not os.path.isdir(loc):
            messagebox.showinfo(APP_NAME, f"注册表里没有可用的安装路径：{app.location_text}", parent=self)
            return
        _open_folder(loc, parent=self, create=False)



def cli_selftest() -> int:
    """在打包后的环境里构建真实界面并跑一次扫描，用来验证 exe 本身没问题。

    没有桌面会话的环境（比如 CI 的托管 runner）可以设 PCCLEAN_SELFTEST_SKIP_GUI=1，
    只跑不依赖窗口的部分：扫描、授权、重装引导、启动项、通知白名单。
    """
    steps: list[str] = []
    root = None
    skip_gui = os.environ.get("PCCLEAN_SELFTEST_SKIP_GUI") == "1"
    try:
        if skip_gui:
            steps.append("跳过界面构建（PCCLEAN_SELFTEST_SKIP_GUI=1）")
        else:
            root = App()
            root.withdraw()
            root.update()
            steps.append("主界面构建成功")

            win = AdwareWindow(root)
            win.withdraw()
            win.update()
            steps.append("广告窗口构建成功")

            soft = SoftwareWindow(root)
            soft.withdraw()
            soft.update()
            steps.append("软件管理窗口构建成功")
            soft.destroy()

        result = scanner.scan_all(DEFAULT_RULES)
        steps.append(
            f"扫描成功：{result.total_items} 项 / {winutil.human_size(result.total_size)}"
        )

        from core import license as license_mod

        state = license_mod.current_state()
        steps.append(f"授权读取成功：{state.label}")
        guide = reinstall.media_guide(reinstall.SystemReport())
        steps.append(f"重装向导引导生成成功：{len(guide)} 行")
        items = startup.scan_all()
        steps.append(f"启动项读取成功：{len(items)} 项")
        sites = notify.scan()
        steps.append(f"通知白名单读取成功：{len(notify.allowed_sites(sites))} 个网站")

        if not skip_gui:
            about = AboutWindow(root)
            about.withdraw()
            about.update()
            steps.append("关于窗口构建成功")
            about.destroy()
            win.destroy()
            root.destroy()

        for line in steps:
            _say("OK  " + line)
        _say("自检通过")
        return 0
    except Exception as exc:  # 自检要打印原因，不能只抛异常
        for line in steps:
            _say("OK  " + line)
        _say(f"自检失败：{type(exc).__name__}: {exc}")
        try:
            if root is not None:
                root.destroy()
        except Exception:
            pass
        return 1


def _short_note(text: str, limit: int = 30) -> str:
    """把一段说明压成一行表格能放下的长度（按中文标点断开）。"""
    clean = " ".join(text.split())
    for mark in ("；", "。", "，", "|"):
        head = clean.split(mark)[0]
        if 0 < len(head) <= limit:
            return head
    return clean if len(clean) <= limit else clean[: limit - 1] + "…"


class OtherDrivesWindow(tk.Toplevel):
    """其他盘（D/E…）的垃圾：升级残留、Temp 目录、中断的下载临时文件。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("其他盘垃圾 · D/E 盘里的升级残留和临时文件")
        self.geometry("1000x640")
        self.minsize(800, 480)
        self.configure(bg=BG)
        self.items: list = []
        self.by_iid: dict = {}
        self.checked: set = set()
        self.running = False
        self.queue = queue.Queue()

        ttk.Label(
            self,
            text="这是做什么的：系统盘以外的盘没有「系统约定路径」，所以这里只找四类确定是垃圾的东西——"
            "Windows 升级残留（Windows.old / $WINDOWS.~BT）、盘根下的 Temp/tmp 目录、"
            "超过 7 天的下载残留（.tmp/.crdownload/.part）和回收站。你的电影、备份、项目目录一个都不碰。",
            style="Muted.TLabel",
            justify="left",
            wraplength=940,
        ).pack(anchor="w", padx=16, pady=(12, 6))

        bar = ttk.Frame(self, padding=(16, 4, 16, 6))
        bar.pack(fill="x")
        self.scan_btn = ttk.Button(bar, text="扫描其他盘", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left")
        self.remove_btn = ttk.Button(bar, text="移入隔离区", command=self.on_remove, state="disabled")
        self.remove_btn.pack(side="left", padx=8)
        ttk.Button(bar, text="全选可清的", command=self.on_check_all).pack(side="left", padx=4)
        ttk.Button(bar, text="打开所在文件夹", command=self.on_reveal).pack(side="left", padx=4)
        self.status = ttk.Label(bar, text="点「扫描其他盘」，大硬盘要一会儿", style="Muted.TLabel")
        self.status.pack(side="left", padx=10)

        body = ttk.Frame(self, padding=(16, 0, 16, 0))
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            body, columns=("check", "size", "risk", "desc", "where"), show="tree headings", height=14
        )
        self.tree.heading("#0", text="名称（双击看说明）")
        self.tree.column("#0", width=250, anchor="w", stretch=True)
        for cid, text, width, anchor in (
            ("check", "选择", 44, "center"),
            ("size", "大小", 100, "e"),
            ("risk", "风险", 70, "center"),
            ("desc", "这是做什么的", 330, "w"),
            ("where", "位置", 300, "w"),
        ):
            self.tree.heading(cid, text=text)
            self.tree.column(cid, width=width, anchor=anchor, stretch=(cid == "where"))
        self.tree.pack(side="left", fill="both", expand=True)
        vsb = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=vsb.set)
        vsb.pack(side="left", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Double-Button-1>", self._on_double)
        self.tree.tag_configure("readonly", foreground=MUTED)

        self.detail = tk.Text(
            self, height=5, wrap="word", font=(FONT, 9), bg="#FFFFFF", relief="flat", padx=12, pady=8, fg=TEXT
        )
        self.detail.pack(fill="x", padx=16, pady=(0, 14))
        self.detail.configure(state="disabled")

    # ---------- 扫描 ----------
    def on_scan(self) -> None:
        if self.running:
            return
        self.running = True
        self.scan_btn.configure(state="disabled")
        self.status.configure(text="正在扫描其他盘（大硬盘可能要几分钟）…")
        self.tree.delete(*self.tree.get_children())
        self.items, self.by_iid, self.checked = [], {}, set()

        def worker() -> None:
            try:
                found = driveclean.scan()
            except Exception as exc:  # noqa: BLE001
                self.queue.put(("error", "%s: %s" % (type(exc).__name__, exc)))
                return
            self.queue.put(("done", found))

        threading.Thread(target=worker, daemon=True).start()
        self.after(120, self._poll)

    def _poll(self) -> None:
        try:
            kind, payload = self.queue.get_nowait()
        except queue.Empty:
            self.after(120, self._poll)
            return
        self.running = False
        self.scan_btn.configure(state="normal")
        if kind == "error":
            self.status.configure(text="扫描失败：%s" % payload)
            messagebox.showerror(APP_NAME, "扫描其他盘失败：\n%s" % payload, parent=self)
            return
        self.items = payload
        self._render()

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.by_iid, self.checked = {}, set()
        for index, item in enumerate(self.items):
            iid = "j%d" % index
            self.by_iid[iid] = item
            mark = "☑" if (item.movable and item.default_on) else ("—" if not item.movable else "☐")
            if item.movable and item.default_on:
                self.checked.add(iid)
            self.tree.insert(
                "", "end", iid=iid, text=item.name,
                values=(mark, item.size_text, item.risk_text, _short_note(item.note), item.path),
                tags=() if item.movable else ("readonly",),
            )
        self._update_summary()
        self.remove_btn.configure(state="normal" if self.checked else "disabled")

    def _update_summary(self) -> None:
        movable = driveclean.total_of(self.items)
        if self.items:
            self.status.configure(
                text="共 %d 项，其中能清 %s（回收站不在这里清）" % (len(self.items), winutil.human_size(movable))
            )
        else:
            self.status.configure(text="没发现可清的东西——这几个盘挺干净")

    # ---------- 交互 ----------
    def _on_click(self, event) -> None:
        row = self.tree.identify_row(event.y)
        column = self.tree.identify_column(event.x)
        if not row:
            return
        item = self.by_iid.get(row)
        if item is None:
            return
        if column == "#1" and item.movable:
            if row in self.checked:
                self.checked.discard(row)
                self.tree.set(row, "check", "☐")
            else:
                self.checked.add(row)
                self.tree.set(row, "check", "☑")
            self.remove_btn.configure(state="normal" if self.checked else "disabled")

    def _on_double(self, event) -> None:
        row = self.tree.identify_row(event.y)
        item = self.by_iid.get(row or "")
        if item is None:
            return
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        self.detail.insert(
            "1.0",
            "%s\n位置：%s\n大小：%s（%d 个文件）\n风险：%s\n\n%s"
            % (item.name, item.path, item.size_text, item.files, item.risk_text, item.note or "无"),
        )
        self.detail.configure(state="disabled")

    def on_check_all(self) -> None:
        for iid, item in self.by_iid.items():
            if item.movable:
                self.checked.add(iid)
                self.tree.set(iid, "check", "☑")
            else:
                self.checked.discard(iid)
        self.remove_btn.configure(state="normal" if self.checked else "disabled")

    def on_reveal(self) -> None:
        sel = self.tree.selection()
        if not sel:
            return
        item = self.by_iid.get(sel[0])
        if item is None:
            return
        target = item.path.split(" 等")[0]
        if item.paths:
            target = os.path.dirname(item.paths[0])
        subprocess.Popen(["explorer", "/select,", target])

    def on_remove(self) -> None:
        chosen = [self.by_iid[iid] for iid in self.checked if iid in self.by_iid]
        if not chosen:
            return
        size = sum(item.size for item in chosen)
        if not messagebox.askyesno(
            APP_NAME,
            "把选中的 %d 项（%s）移入隔离区？\n\n文件会先搬进隔离区，确认没问题后再点「清空隔离区」才真正删除。"
            % (len(chosen), winutil.human_size(size)),
            parent=self,
        ):
            return
        self.status.configure(text="正在搬进隔离区…")
        self.remove_btn.configure(state="disabled")

        def worker() -> None:
            moved, failed, errors = driveclean.clean(chosen)
            self.queue.put(("cleaned", (moved, failed, errors)))

        threading.Thread(target=worker, daemon=True).start()
        self.after(120, self._poll_clean)

    def _poll_clean(self) -> None:
        try:
            kind, payload = self.queue.get_nowait()
        except queue.Empty:
            self.after(120, self._poll_clean)
            return
        if kind != "cleaned":
            return
        moved, failed, errors = payload
        self.status.configure(text="已移入隔离区 %d 项，失败 %d 项" % (moved, failed))
        lines = ["已移入隔离区：%d 项" % moved]
        if failed:
            lines.append("失败：%d 项" % failed)
            lines.extend("  " + e for e in errors[:10])
        lines.append("")
        lines.append("想真正腾出空间，去主界面点「清空隔离区」。")
        messagebox.showinfo(APP_NAME, "\n".join(lines), parent=self)
        self.on_scan()


class SpaceReportDialog(tk.Toplevel):
    """只读报告：磁盘空间去哪了、为什么清不出更多。"""

    def __init__(self, master, drive: str = "") -> None:
        super().__init__(master)
        self.title("空间去哪了（只读）")
        self.geometry("900x660")
        self.minsize(720, 480)
        self.configure(bg=BG)
        self.drive = drive or (os.environ.get("SystemDrive") or "C:")

        ttk.Label(
            self,
            text="这张表只回答一个问题：盘里的字节到底被谁占着。它不删任何东西。",
            style="Muted.TLabel",
        ).pack(anchor="w", padx=16, pady=(12, 6))

        body = ttk.Frame(self, padding=(16, 0, 16, 0))
        body.pack(fill="both", expand=True)
        self.text = tk.Text(
            body, bg=CARD, fg=TEXT, relief="flat", font=(FONT, 10), padx=12, pady=10, wrap="word"
        )
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.text.yview)
        self.text.configure(yscrollcommand=scroll.set)
        self.text.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=16, pady=10)
        self.status = ttk.Label(bar, text="正在统计（大目录要十几秒）…", style="Muted.TLabel")
        self.status.pack(side="left")
        ttk.Button(bar, text="复制", command=self.on_copy).pack(side="right")
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right", padx=6)

        self.queue = queue.Queue()
        threading.Thread(target=self._worker, daemon=True).start()
        self.after(120, self._poll)

    def _worker(self) -> None:
        try:
            self.queue.put(("done", space.format_text(self.drive)))
        except Exception as exc:  # noqa: BLE001
            self.queue.put(("error", "%s: %s" % (type(exc).__name__, exc)))

    def _poll(self) -> None:
        try:
            kind, payload = self.queue.get_nowait()
        except queue.Empty:
            if self.winfo_exists():
                self.after(120, self._poll)
            return
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        if kind == "done":
            self.text.insert("1.0", payload)
            self.status.configure(text="只读报告，没有改动任何文件")
        else:
            self.text.insert("1.0", "统计失败：%s" % payload)
            self.status.configure(text="统计失败")
        self.text.configure(state="disabled")

    def on_copy(self) -> None:
        content = self.text.get("1.0", "end")
        self.clipboard_clear()
        self.clipboard_append(content)
        self.status.configure(text="已复制（%d 字）" % len(content))


class DiskWindow(tk.Toplevel):
    """看一个盘里谁最占地方：只读浏览，勾选后才进隔离区。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("磁盘空间 · 谁把盘占满了")
        self.geometry("1000x640")
        self.minsize(820, 470)
        self.configure(bg=BG)
        self.path = ""
        self.stack: list = []
        self.entries: list = []
        self.checked: set = set()
        self.running = False
        self.job_done = False
        self.job_result = None
        self.job_error = ""

        ttk.Label(
            self,
            text="这是做什么的：选一个盘，逐层看是哪个文件夹、哪个文件占了空间。这里只读，不会自己删；"
            "勾选后点「移入隔离区」才动文件，删错可以还原。",
            style="Muted.TLabel",
            justify="left",
            wraplength=960,
        ).pack(anchor="w", padx=16, pady=(12, 0))

        top = ttk.Frame(self, padding=(16, 10, 16, 4))
        top.pack(fill="x")
        ttk.Label(top, text="看").pack(side="left")
        self._drive_options = _drive_choices()
        self._drive_labels = {label: letter for label, letter in self._drive_options}
        first = self._drive_options[0][0] if self._drive_options else ""
        self.drive_var = tk.StringVar(value=first)
        ttk.Combobox(
            top,
            textvariable=self.drive_var,
            values=[label for label, _letter in self._drive_options],
            width=26,
            state="readonly",
        ).pack(side="left", padx=6)
        self.scan_btn = ttk.Button(top, text="开始分析", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left", padx=(8, 4))
        ttk.Button(top, text="上一级", command=self.on_up).pack(side="left", padx=4)
        ttk.Button(top, text="打开所在文件夹", command=self.on_reveal).pack(side="left", padx=4)
        ttk.Button(top, text="空间去哪了", command=self.on_space_report).pack(side="left", padx=(12, 4))
        self.status = ttk.Label(top, text="点「开始分析」，大目录要几十秒", style="Muted.TLabel")
        self.status.pack(side="left", padx=10)

        self.crumb = ttk.Label(self, text="", font=(FONT, 10, "bold"))
        self.crumb.pack(anchor="w", padx=16, pady=(6, 2))

        body = ttk.Frame(self, padding=(16, 0, 16, 0))
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            body, columns=("check", "size", "percent", "kind", "desc"), show="tree headings"
        )
        self.tree.heading("#0", text="名称（双击文件夹进入）")
        self.tree.heading("check", text="选择")
        self.tree.heading("size", text="大小")
        self.tree.heading("percent", text="占本层")
        self.tree.heading("kind", text="类型")
        self.tree.heading("desc", text="这是做什么的")
        self.tree.column("#0", width=380, anchor="w")
        self.tree.column("check", width=44, anchor="center", stretch=False)
        self.tree.column("size", width=90, anchor="e", stretch=False)
        self.tree.column("percent", width=70, anchor="e", stretch=False)
        self.tree.column("kind", width=56, anchor="center", stretch=False)
        self.tree.column("desc", width=400, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Double-Button-1>", self.on_enter)
        self.tree.tag_configure("muted", foreground=MUTED, font=(FONT, 9))

        bottom = ttk.Frame(self, padding=(16, 8, 16, 14))
        bottom.pack(fill="x")
        self.summary = ttk.Label(bottom, text="还没分析", font=(FONT, 10, "bold"))
        self.summary.pack(side="left")
        ttk.Button(bottom, text="移入隔离区（勾选）", command=self.on_remove).pack(
            side="right", padx=4
        )

    # ---- 浏览 ----
    def on_space_report(self) -> None:
        """打开「空间去哪了」只读报告。"""
        letter = self._drive_labels.get(self.drive_var.get(), "") if hasattr(self, "_drive_labels") else ""
        SpaceReportDialog(self, letter)

    def on_scan(self) -> None:
        letter = self._drive_labels.get(self.drive_var.get(), "")
        try:
            root = drives.drive_root(letter) if letter else drives.drive_root(guard.system_drive())
        except ValueError as exc:
            messagebox.showerror(APP_NAME, str(exc), parent=self)
            return
        self.stack = []
        self._load(root)

    def _load(self, path: str) -> None:
        if self.running:
            return
        self.path = path
        self.running = True
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        self.scan_btn.state(["disabled"])
        self.status.configure(text="正在逐层量体积…")
        threading.Thread(target=self._worker, args=(path,), daemon=True).start()
        self._poll()

    def _worker(self, path: str) -> None:
        try:
            self.job_result = diskusage.child_entries(path)
        except Exception as exc:  # 界面不能因为一个目录读不了就崩
            self.job_error = f"{type(exc).__name__}: {exc}"
            self.job_result = []
        self.job_done = True

    def _poll(self) -> None:
        if not self.job_done:
            self.after(120, self._poll)
            return
        self.running = False
        self.scan_btn.state(["!disabled"])
        if self.job_error:
            self.status.configure(text=f"读取失败：{self.job_error}")
            return
        self.entries = list(self.job_result or [])
        self.checked.clear()
        self._render()

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        total = diskusage.total_of(self.entries)
        self.crumb.configure(text=f"{self.path}　合计 {winutil.human_size(total)}")
        for index, entry in enumerate(self.entries):
            self.tree.insert(
                "",
                "end",
                iid=f"e{index}",
                text=entry.name,
                values=(
                    "☐",
                    winutil.human_size(entry.size),
                    diskusage.percent_text(entry.size, total),
                    entry.kind,
                    filedesc.describe(entry.path, entry.is_dir, entry.size),
                ),
            )
        self.status.configure(text=f"{len(self.entries)} 项；双击文件夹进入下一层")
        self.summary.configure(text=f"本层合计 {winutil.human_size(total)}")

    def on_up(self) -> None:
        parent = os.path.dirname(self.path.rstrip("\\"))
        if not parent or parent == self.path:
            return
        self._load(parent if parent.endswith("\\") else parent + "\\")

    def on_enter(self) -> None:
        index = self._focused_index()
        if index is None:
            return
        entry = self.entries[index]
        if entry.is_dir:
            self._load(entry.path)
        else:
            self.on_reveal()

    def _focused_index(self):
        selection = self.tree.focus()
        if not selection.startswith("e"):
            return None
        try:
            return int(selection[1:])
        except ValueError:
            return None

    def _on_click(self, event) -> None:
        if self.tree.identify_column(event.x) != "#1":
            return
        row = self.tree.identify_row(event.y)
        if not row.startswith("e"):
            return
        if row in self.checked:
            self.checked.discard(row)
            self.tree.set(row, "check", "☐")
        else:
            self.checked.add(row)
            self.tree.set(row, "check", "☑")

    def on_reveal(self) -> None:
        index = self._focused_index()
        if index is None:
            return
        entry = self.entries[index]
        try:
            if entry.is_dir:
                subprocess.Popen(["explorer", entry.path])
            else:
                subprocess.Popen(["explorer", "/select,", entry.path])
        except OSError as exc:
            messagebox.showerror(APP_NAME, f"打不开：{exc}", parent=self)

    # ---- 移入隔离区 ----
    def on_remove(self) -> None:
        picked = [self.entries[int(row[1:])] for row in self.checked if row.startswith("e")]
        if not picked:
            messagebox.showinfo("没选东西", "先勾几行要移走的东西。", parent=self)
            return
        total = sum(entry.size for entry in picked)
        if not messagebox.askyesno(
            "移入隔离区",
            f"把 {len(picked)} 项（{winutil.human_size(total)}）移入隔离区？\n\n"
            "随时能还原；想真腾出空间，回主界面点「清空隔离区」。",
            parent=self,
        ):
            return
        self.running = True
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        self.status.configure(text="正在移入隔离区…")
        threading.Thread(target=self._remove_worker, args=(picked,), daemon=True).start()
        self._poll_remove()

    def _remove_worker(self, picked: list) -> None:
        try:
            items = [
                scanner.Item(
                    path=entry.path,
                    size=entry.size,
                    is_dir=entry.is_dir,
                    mtime=time.time(),
                    rule_id="diskusage",
                    base=os.path.dirname(entry.path.rstrip("\\")),
                )
                for entry in picked
            ]
            self.job_result = Quarantine().quarantine(items)
        except Exception as exc:
            self.job_error = f"{type(exc).__name__}: {exc}"
        self.job_done = True

    def _poll_remove(self) -> None:
        if not self.job_done:
            self.after(150, self._poll_remove)
            return
        self.running = False
        outcome = self.job_result
        if self.job_error:
            messagebox.showerror(APP_NAME, f"移入失败：{self.job_error}", parent=self)
        elif outcome is not None:
            messagebox.showinfo(
                "完成",
                f"移入隔离区 {outcome.moved} 项（{winutil.human_size(outcome.freed)}）"
                + (f"，失败 {outcome.failed} 项" if outcome.failed else ""),
                parent=self,
            )
        self._load(self.path)


def _drive_choices(with_all: bool = False) -> list:
    """给"扫描范围"下拉框用：系统盘只扫用户目录，其他盘扫整盘。

    with_all=True 时在第一位加一个"所有数据盘"，给大文件/重复文件找跨盘目标用。
    """
    sys_drive = guard.system_drive()
    out = []
    for d in drives.list_drives():
        name = "系统盘（只扫你的用户目录）" if d.letter.lower() == sys_drive else d.type_label
        out.append((f"{d.letter} {name}", d.letter))
    if not out:
        letter = sys_drive.upper()
        out.append((f"{letter} 系统盘", letter))
    if with_all and len(out) > 1:
        out.insert(0, ("所有数据盘（系统盘以外）", "*"))
    return out


class LargeFilesWindow(tk.Toplevel):
    """按体积找最占地方的文件；选中后移入隔离区，随时可还原。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("大文件 · 按体积找占地方的东西")
        self.geometry("980x620")
        self.minsize(780, 460)
        self.configure(bg=BG)
        self.files: list = []
        self.checked: set = set()
        self.running = False
        self.cancel_event = threading.Event()
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        self.job_kind = "scan"
        self._setup_drive_picker()

        top = ttk.Frame(self, padding=(16, 14, 16, 6))
        top.pack(fill="x")
        ttk.Label(top, text="只看大于").pack(side="left")
        ttk.Label(
            self,
            text="这是做什么的：找出用户目录里最占地方的大文件（默认 100MB 以上）。移入隔离区后可还原；"
            "要真正腾出 C 盘空间，回主界面点「清空隔离区」。",
            style="Muted.TLabel",
            justify="left",
            wraplength=940,
        ).pack(anchor="w", padx=16, pady=(10, 0))
        self.min_var = tk.StringVar(value="100 MB")
        ttk.Combobox(
            top,
            textvariable=self.min_var,
            values=("50 MB", "100 MB", "300 MB", "500 MB", "1 GB"),
            width=8,
            state="readonly",
        ).pack(side="left", padx=6)
        ttk.Label(top, text="的文件；扫描").pack(side="left")
        ttk.Combobox(
            top,
            textvariable=self.drive_var,
            values=[label for label, _letter in self._drive_options],
            width=26,
            state="readonly",
        ).pack(side="left", padx=6)
        self.scan_btn = ttk.Button(top, text="开始扫描", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left", padx=(12, 4))
        self.stop_btn = ttk.Button(top, text="停止", command=self.on_stop, state="disabled")
        self.stop_btn.pack(side="left")
        self.status = ttk.Label(
            top, text="选哪个盘只扫那个盘：系统盘只扫用户目录，不动系统目录和 AppData", style="Muted.TLabel"
        )
        self.status.pack(side="left", padx=12)

        body = ttk.Frame(self, padding=(16, 0, 16, 0))
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            body, columns=("check", "size", "date", "desc"), show="tree headings", selectmode="browse"
        )
        self.tree.heading("#0", text="文件（双击打开所在文件夹）")
        self.tree.heading("check", text="选择")
        self.tree.heading("size", text="大小")
        self.tree.heading("date", text="修改日期")
        self.tree.heading("desc", text="这是做什么的")
        self.tree.column("#0", width=430, anchor="w")
        self.tree.column("check", width=44, anchor="center", stretch=False)
        self.tree.column("size", width=90, anchor="e", stretch=False)
        self.tree.column("date", width=96, anchor="center", stretch=False)
        self.tree.column("desc", width=380, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Double-Button-1>", lambda _e: self.on_reveal())
        self.tree.tag_configure("muted", foreground=MUTED, font=(FONT, 9))

        bottom = ttk.Frame(self, padding=(16, 8, 16, 14))
        bottom.pack(fill="x")
        self.summary = ttk.Label(bottom, text="点「开始扫描」看看谁最占地方", font=(FONT, 10, "bold"))
        self.summary.pack(side="left")
        ttk.Button(bottom, text="全选", command=self.on_check_all).pack(side="right", padx=4)
        ttk.Button(bottom, text="移入隔离区（选中）", command=self.on_remove).pack(side="right", padx=4)
        ttk.Button(bottom, text="打开所在文件夹", command=self.on_reveal).pack(side="right", padx=4)

    # ---- 扫描 ----
    def _setup_drive_picker(self) -> None:
        self._drive_options = _drive_choices(with_all=True)
        self._drive_labels = {label: letter for label, letter in self._drive_options}
        first = self._drive_options[0][0] if self._drive_options else ""
        self.drive_var = tk.StringVar(value=first)

    def _roots(self) -> list:
        letter = self._drive_labels.get(self.drive_var.get(), "")
        if letter == "*":
            roots = [root for _l, root in driveclean.data_drives()]
            return roots or largefiles.user_roots()
        return drives.scan_roots(letter) if letter else largefiles.user_roots()

    def on_scan(self) -> None:
        if self.running:
            return
        try:
            min_mb = int(self.min_var.get().split()[0])
        except (ValueError, IndexError):
            min_mb = largefiles.DEFAULT_MIN_MB
        self.running = True
        self.cancel_event.clear()
        self.scan_btn.state(["disabled"])
        self.stop_btn.state(["!disabled"])
        self.status.configure(text="正在扫描…（大目录要几秒，可以点停止）")
        self.job_kind = "scan"
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        threading.Thread(target=self._scan_worker, args=(min_mb,), daemon=True).start()
        self._poll()

    def _scan_worker(self, min_mb: int) -> None:
        try:
            found = largefiles.scan_large_files(
                self._roots(),
                min_size=min_mb * largefiles.MB,
                limit=300,
                cancel=self.cancel_event,
            )
        except Exception as exc:  # 界面不能因为一个目录读不了就崩
            self.job_error = f"{type(exc).__name__}: {exc}"
            found = []
        self.job_result = found
        self.job_done = True

    def _poll(self) -> None:
        if not self.job_done:
            self.after(120, self._poll)
            return
        if self.job_kind == "scan":
            self._finish_scan()
        else:
            self._finish_remove()

    def _finish_scan(self) -> None:
        self.running = False
        self.scan_btn.state(["!disabled"])
        self.stop_btn.state(["disabled"])
        if self.job_error:
            self.status.configure(text=f"扫描出错：{self.job_error}")
            return
        self.files = self.job_result or []
        self.checked.clear()
        self._render()
        if self.cancel_event.is_set():
            self.status.configure(text=f"已停止，先列出已找到的 {len(self.files)} 个")
        else:
            self.status.configure(text=f"扫描完成：{len(self.files)} 个文件超过阈值")

    def on_stop(self) -> None:
        self.cancel_event.set()
        self.status.configure(text="正在停止…")

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        total = 0
        for index, item in enumerate(self.files):
            iid = f"f{index}"
            total += item.size
            stamp = time.strftime("%Y-%m-%d", time.localtime(item.mtime))
            self.tree.insert(
                "",
                "end",
                iid=iid,
                text=f"{item.name}    {item.folder}",
                values=(
                    "☐",
                    winutil.human_size(item.size),
                    stamp,
                    filedesc.describe(item.path, False, item.size),
                ),
            )
        self.summary.configure(
            text=f"共 {len(self.files)} 个，合计 {winutil.human_size(total)}" if self.files else "没有找到超过阈值的大文件"
        )

    # ---- 选择 ----
    def _on_click(self, event) -> None:
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        if iid in self.checked:
            self.checked.discard(iid)
            self.tree.set(iid, "check", "☐")
        else:
            self.checked.add(iid)
            self.tree.set(iid, "check", "☑")

    def on_check_all(self) -> None:
        for iid in self.tree.get_children():
            self.checked.add(iid)
            self.tree.set(iid, "check", "☑")

    def _selected(self) -> list:
        picked = []
        for iid in self.tree.get_children():
            if iid not in self.checked:
                continue
            try:
                picked.append(self.files[int(iid[1:])])
            except (ValueError, IndexError):
                continue
        return picked

    def on_reveal(self) -> None:
        picked = self._selected()
        target = picked[0] if picked else (self.files[0] if self.files else None)
        if target is None:
            return
        try:
            subprocess.Popen(["explorer", "/select,", target.path])
        except OSError as exc:
            messagebox.showerror("打不开", str(exc), parent=self)

    # ---- 移入隔离区 ----
    def on_remove(self) -> None:
        picked = self._selected()
        if not picked:
            messagebox.showinfo("没选东西", "先勾选要清理的文件（第 1 列）。", parent=self)
            return
        total = sum(item.size for item in picked)
        if not messagebox.askyesno(
            "移入隔离区",
            f"把 {len(picked)} 个文件（{winutil.human_size(total)}）移进隔离区？\n\n"
            "隔离区随时能还原，不会立刻删掉。",
            parent=self,
        ):
            return
        self.running = True
        self.job_kind = "remove"
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        self.scan_btn.state(["disabled"])
        self.status.configure(text="正在移入隔离区…")
        threading.Thread(target=self._remove_worker, args=(picked,), daemon=True).start()
        self._poll()

    def _remove_worker(self, picked: list) -> None:
        try:
            items = [
                scanner.Item(
                    path=item.path,
                    size=item.size,
                    is_dir=False,
                    mtime=item.mtime,
                    rule_id="largefiles",
                    base=os.path.dirname(item.path),
                )
                for item in picked
            ]
            outcome = Quarantine().quarantine(items)
            self.job_result = outcome
        except Exception as exc:
            self.job_error = f"{type(exc).__name__}: {exc}"
        self.job_done = True

    def _finish_remove(self) -> None:
        self.running = False
        self.scan_btn.state(["!disabled"])
        if self.job_error:
            self.status.configure(text=f"出错了：{self.job_error}")
            messagebox.showerror("移入隔离区失败", self.job_error, parent=self)
            return
        outcome = self.job_result
        moved = outcome.moved if outcome else 0
        failed = outcome.failed if outcome else 0
        freed = winutil.human_size(outcome.freed) if outcome else "0 B"
        self.status.configure(text=f"已移入隔离区 {moved} 个（{freed}）" + (f"，失败 {failed} 个" if failed else ""))
        messagebox.showinfo(
            "完成",
            f"已移入隔离区 {moved} 个文件（{freed}）。\n"
            + (f"有 {failed} 个没搬动（可能被占用），可以稍后重试。\n" if failed else "")
            + "\n想真正腾出空间，去主界面点「清空隔离区」。",
            parent=self,
        )
        self.on_scan()


class DuplicatesWindow(tk.Toplevel):
    """找重复文件：默认一个都不勾，让用户自己决定保留哪份。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("重复文件 · 默认一个都不选")
        self.geometry("1000x640")
        self.minsize(820, 480)
        self.configure(bg=BG)
        self.groups: list = []
        self.checked: set = set()
        self.running = False
        self.cancel_event = threading.Event()
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        self.job_kind = "scan"
        self.paths: dict = {}
        self._setup_drive_picker()

        top = ttk.Frame(self, padding=(16, 14, 16, 6))
        top.pack(fill="x")
        ttk.Label(top, text="只看大于").pack(side="left")
        ttk.Label(
            self,
            text="这是做什么的：按「大小 → 头部 64KB → 整文件 SHA256」三层比对，找出内容完全相同的文件。"
            "默认一个都不勾；「自动挑副本」会每组留下一个（最旧或最新），其余移入隔离区、可还原。",
            style="Muted.TLabel",
            justify="left",
            wraplength=960,
        ).pack(anchor="w", padx=16, pady=(10, 0))
        self.min_var = tk.StringVar(value="1 MB")
        ttk.Combobox(
            top,
            textvariable=self.min_var,
            values=("1 MB", "10 MB", "100 MB"),
            width=8,
            state="readonly",
        ).pack(side="left", padx=6)
        ttk.Label(top, text="的文件；扫描").pack(side="left")
        ttk.Combobox(
            top,
            textvariable=self.drive_var,
            values=[label for label, _letter in self._drive_options],
            width=26,
            state="readonly",
        ).pack(side="left", padx=6)
        self.scan_btn = ttk.Button(top, text="开始查重", style="Accent.TButton", command=self.on_scan)
        self.scan_btn.pack(side="left", padx=(12, 4))
        self.stop_btn = ttk.Button(top, text="停止", command=self.on_stop, state="disabled")
        self.stop_btn.pack(side="left")
        self.status = ttk.Label(top, text="先比大小再比内容；选哪个盘只扫那个盘", style="Muted.TLabel")
        self.status.pack(side="left", padx=12)

        body = ttk.Frame(self, padding=(16, 0, 16, 0))
        body.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(
            body,
            columns=("check", "size", "date", "desc"),
            show="tree headings",
            selectmode="browse",
        )
        self.tree.heading("#0", text="重复组 / 文件（双击打开所在文件夹）")
        self.tree.heading("check", text="选择")
        self.tree.heading("size", text="大小")
        self.tree.heading("date", text="修改日期")
        self.tree.heading("desc", text="这是做什么的")
        self.tree.column("#0", width=430, anchor="w")
        self.tree.column("check", width=44, anchor="center", stretch=False)
        self.tree.column("size", width=90, anchor="e", stretch=False)
        self.tree.column("date", width=96, anchor="center", stretch=False)
        self.tree.column("desc", width=360, anchor="w", stretch=True)
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        self.tree.bind("<Button-1>", self._on_click)
        self.tree.bind("<Double-Button-1>", lambda _e: self.on_reveal())
        self.tree.tag_configure("group", font=(FONT, 10, "bold"))
        self.tree.tag_configure("muted", foreground=MUTED, font=(FONT, 9))

        bottom = ttk.Frame(self, padding=(16, 8, 16, 14))
        bottom.pack(fill="x")
        self.summary = ttk.Label(bottom, text="点「开始查重」，先看清再动手", font=(FONT, 10, "bold"))
        self.summary.pack(side="left")
        ttk.Button(bottom, text="全部取消", command=self.on_clear).pack(side="right", padx=4)
        ttk.Button(bottom, text="每组保留最早的", command=lambda: self.on_auto("oldest")).pack(side="right", padx=4)
        ttk.Button(bottom, text="移入隔离区（勾选）", command=self.on_remove).pack(side="right", padx=4)
        ttk.Button(bottom, text="打开所在文件夹", command=self.on_reveal).pack(side="right", padx=4)

    # ---- 扫描 ----
    def _setup_drive_picker(self) -> None:
        self._drive_options = _drive_choices(with_all=True)
        self._drive_labels = {label: letter for label, letter in self._drive_options}
        first = self._drive_options[0][0] if self._drive_options else ""
        self.drive_var = tk.StringVar(value=first)

    def _roots(self) -> list:
        letter = self._drive_labels.get(self.drive_var.get(), "")
        if letter == "*":
            roots = [root for _l, root in driveclean.data_drives()]
            return roots or largefiles.user_roots()
        return drives.scan_roots(letter) if letter else largefiles.user_roots()

    def on_scan(self) -> None:
        if self.running:
            return
        try:
            min_mb = int(self.min_var.get().split()[0])
        except (ValueError, IndexError):
            min_mb = dupes.DEFAULT_MIN_MB
        self.running = True
        self.cancel_event.clear()
        self.scan_btn.state(["disabled"])
        self.stop_btn.state(["!disabled"])
        self.status.configure(text="正在查重…（先按大小分组，再比内容，可能要十几秒）")
        self.job_kind = "scan"
        self.job_done = False
        self.job_result = None
        self.job_error = ""
        threading.Thread(target=self._scan_worker, args=(min_mb,), daemon=True).start()
        self._poll()

    def _scan_worker(self, min_mb: int) -> None:
        try:
                found = dupes.find_duplicates(
                self._roots(),
                min_size=min_mb * dupes.MB,
                cancel=self.cancel_event,
                skip_dir=largefiles.skip_dir_name,
            )
        except Exception as exc:
            self.job_error = f"{type(exc).__name__}: {exc}"
            found = []
        self.job_result = found
        self.job_done = True

    def _poll(self) -> None:
        if not self.job_done:
            self.after(120, self._poll)
            return
        if self.job_kind == "scan":
            self._finish_scan()
        else:
            self._finish_remove()

    def _finish_scan(self) -> None:
        self.running = False
        self.scan_btn.state(["!disabled"])
        self.stop_btn.state(["disabled"])
        if self.job_error:
            self.status.configure(text=f"查重出错：{self.job_error}")
            return
        self.groups = self.job_result or []
        self.checked.clear()
        self._render()
        groups, wasted = dupes.summarize(self.groups)
        self.status.configure(text=f"查到 {groups} 组重复" + ("（已停止，结果可能不全）" if self.cancel_event.is_set() else ""))

    def on_stop(self) -> None:
        self.cancel_event.set()
        self.status.configure(text="正在停止…")

    def _render(self) -> None:
        self.tree.delete(*self.tree.get_children())
        self.paths.clear()
        groups, wasted = dupes.summarize(self.groups)
        for index, group in enumerate(self.groups):
            gid = f"g{index}"
            self.tree.insert(
                "",
                "end",
                iid=gid,
                text=f"第 {index + 1} 组 · {group.count} 个相同文件（各 {winutil.human_size(group.size)}）",
                values=(
                    "",
                    winutil.human_size(group.size),
                    f"可省 {winutil.human_size(group.wasted)}",
                    filedesc.describe_duplicate_group(group.count, group.size),
                ),
                tags=("group",),
            )
            for file_index, path in enumerate(group.files):
                iid = f"d{index}-{file_index}"
                self.paths[iid] = path
                try:
                    stamp = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.stat(path).st_mtime))
                except OSError:
                    stamp = "-"
                self.tree.insert(
                    gid,
                    "end",
                    iid=iid,
                    text=os.path.basename(path) + "    " + os.path.dirname(path),
                    values=(
                        "☐",
                        winutil.human_size(group.size),
                        stamp,
                        filedesc.describe_duplicate_file(path),
                    ),
                )
        self.summary.configure(
            text=f"{groups} 组重复，删掉多余副本可省 {winutil.human_size(wasted)}" if groups else "没查到重复文件"
        )

    # ---- 选择 ----
    def _on_click(self, event) -> None:
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid or not iid.startswith("d"):
            return
        if iid in self.checked:
            self.checked.discard(iid)
            self.tree.set(iid, "check", "☐")
        else:
            self.checked.add(iid)
            self.tree.set(iid, "check", "☑")
        self._update_group_marks()

    def _update_group_marks(self) -> None:
        for index, group in enumerate(self.groups):
            kids = [f"d{index}-{i}" for i in range(group.count)]
            picked = sum(1 for kid in kids if kid in self.checked)
            mark = "" if not picked else ("☑" if picked == len(kids) else "◩")
            gid = f"g{index}"
            if self.tree.exists(gid):
                self.tree.set(gid, "check", mark)

    def on_clear(self) -> None:
        for iid in list(self.checked):
            if self.tree.exists(iid):
                self.tree.set(iid, "check", "☐")
        self.checked.clear()
        self._update_group_marks()

    def on_auto(self, keep: str) -> None:
        if not self.groups:
            messagebox.showinfo("还没查重", "先点「开始查重」。", parent=self)
            return
        self.on_clear()
        for index, group in enumerate(self.groups):
            for path in dupes.select_to_remove(group.files, keep=keep):
                try:
                    position = group.files.index(path)
                except ValueError:
                    continue
                iid = f"d{index}-{position}"
                self.checked.add(iid)
                self.tree.set(iid, "check", "☑")
        self._update_group_marks()
        self.status.configure(text=f"已按「保留{'最早修改' if keep == 'oldest' else '最新修改'}的」勾选，共 {len(self.checked)} 个")

    def _selected(self) -> list:
        picked = []
        for iid in self.checked:
            path = self.paths.get(iid)
            if path:
                picked.append(path)
        return picked

    def on_reveal(self) -> None:
        picked = self._selected()
        if not picked and self.paths:
            picked = list(self.paths.values())[:1]
        if not picked:
            return
        try:
            subprocess.Popen(["explorer", "/select,", picked[0]])
        except OSError as exc:
            messagebox.showerror("打不开", str(exc), parent=self)

    # ---- 移入隔离区 ----
    def on_remove(self) -> None:
        picked = self._selected()
        if not picked:
            messagebox.showinfo("没选东西", "勾选要删掉的副本（第 1 列）。建议先用「每组保留最早的」。", parent=self)
            return
        total = 0
        items = []
        for path in picked:
            try:
                stat = os.stat(path)
            except OSError:
                continue
            total += stat.st_size
            items.append(
                scanner.Item(
                    path=path,
                    size=stat.st_size,
                    is_dir=False,
                    mtime=stat.st_mtime,
                    rule_id="dupes",
                    base=os.path.dirname(path),
                )
            )
        if not items:
            messagebox.showinfo("文件不在了", "这些文件已经被移动或删除了，重新查一次。", parent=self)
            return
        if not messagebox.askyesno(
            "移入隔离区",
            f"把 {len(items)} 个副本（{winutil.human_size(total)}）移进隔离区？\n\n"
            "每组的原文件会保留，隔离区随时能还原。",
            parent=self,
        ):
            return
        self.running = True
        self.job_kind = "remove"
        self.job_done = False
        self.job_error = ""
        self.scan_btn.state(["disabled"])
        self.status.configure(text="正在移入隔离区…")
        threading.Thread(target=self._remove_worker, args=(items,), daemon=True).start()
        self._poll()

    def _remove_worker(self, items: list) -> None:
        try:
            self.job_result = Quarantine().quarantine(items)
        except Exception as exc:
            self.job_error = f"{type(exc).__name__}: {exc}"
        self.job_done = True

    def _finish_remove(self) -> None:
        self.running = False
        self.scan_btn.state(["!disabled"])
        if self.job_error:
            self.status.configure(text=f"出错了：{self.job_error}")
            messagebox.showerror("移入隔离区失败", self.job_error, parent=self)
            return
        outcome = self.job_result
        moved = outcome.moved if outcome else 0
        freed = winutil.human_size(outcome.freed) if outcome else "0 B"
        self.status.configure(text=f"已移入隔离区 {moved} 个副本（{freed}）")
        messagebox.showinfo(
            "完成",
            f"已移入隔离区 {moved} 个副本（{freed}）。\n每组都保留了原文件。\n\n"
            "想真正腾出空间，去主界面点「清空隔离区」。",
            parent=self,
        )
        self.on_scan()


def cli_reinstall(as_json: bool = False) -> int:
    """重装前体检：只读，不改任何设置。"""
    report = reinstall.collect_report()
    if as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    else:
        print(reinstall.build_text_report(report))
    return 0


def cli_driver_backup(dest: str) -> int:
    info = reinstall.backup_drivers(dest)
    print(info["message"])
    return 0 if info["ok"] else 1


def cli_backup_data(dest: str, folders: str) -> int:
    names = [name.strip() for name in (folders or "").split(",") if name.strip()] or None
    plan = reinstall.plan_data_backup(names, dest)
    total = sum(item["size"] for item in plan)
    print(f"将备份 {len(plan)} 个目录，共 {winutil.human_size(total)} → {dest}")
    for item in plan:
        print(f"  {item['name']:<10} {item['size_text']}")
    result = reinstall.copy_user_data(dest, names)
    print(
        f"完成：{result['copied_files']} 个文件，{winutil.human_size(result['copied_bytes'])}，"
        f"失败 {len(result['errors'])} 项"
    )
    for path, reason in result["errors"][:10]:
        print(f"  失败：{path} —— {reason}")
    return 0 if not result["errors"] else 1


def cli_export_apps(target: str) -> int:
    count = len(softmgr.scan_installed())
    reinstall.export_app_list(target)
    print(f"已导出 {count} 款软件到 {target}")
    return 0


class ReinstallWindow(tk.Toplevel):
    """重装系统向导：体检 → 备份 → 官方引导。不下载镜像、不碰激活。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("重装系统向导 —— 先体检、先备份，再去官方做启动盘")
        self.geometry("960x680")
        self.minsize(820, 560)
        self.configure(bg=BG)
        self.report = None
        self.folders: list = []
        self.checked: set = set()
        self.target_dir = ""
        self.running = False
        self.job_kind = ""
        self.job_done = False
        self.job_result = None
        self.job_error = ""

        top = ttk.Frame(self, padding=(16, 12, 16, 4))
        top.pack(fill="x")
        ttk.Label(top, text="重装系统向导", font=(FONT, 13, "bold")).pack(side="left")
        ttk.Label(
            top,
            text="只做体检、备份和官方引导；不提供镜像，不提供激活工具",
            style="Muted.TLabel",
        ).pack(side="left", padx=10)
        self.check_btn = ttk.Button(top, text="开始体检", style="Accent.TButton", command=self.on_check)
        self.check_btn.pack(side="right")

        nb = ttk.Notebook(self)
        nb.pack(fill="both", expand=True, padx=16, pady=(6, 6))

        # ---------------- 第一页：现状与风险
        page1 = ttk.Frame(nb, padding=10)
        nb.add(page1, text="  1. 现状与风险  ")
        self.info_text = tk.Text(
            page1, wrap="word", bg=CARD, fg=TEXT, relief="flat", font=(FONT, 10), padx=12, pady=10
        )
        self.info_text.pack(fill="both", expand=True)
        self.info_text.insert(
            "1.0",
            "这是做什么的：重装系统前先体检、先备份，再拿着官方地址自己做启动盘。\n"
            "本工具不下载、不分发 Windows 镜像，也不碰激活。\n\n"
            "点右上角「开始体检」，我先看看这台机器现在是什么状态：\n\n"
            "· 系统版本、固件（UEFI 还是传统 BIOS）、安全启动、TPM\n"
            "· BitLocker 有没有开（开了必须先抄恢复密钥，不然重装后资料取不回）\n"
            "· 磁盘和可用空间、主板里的 OEM 密钥有没有读到\n\n"
            "这一页只读，不改任何设置。",
        )
        self.info_text.configure(state="disabled")

        # ---------------- 第二页：备份
        page2 = ttk.Frame(nb, padding=10)
        nb.add(page2, text="  2. 备份资料和驱动  ")
        bar2 = ttk.Frame(page2)
        bar2.pack(fill="x", pady=(0, 6))
        ttk.Button(bar2, text="选备份目标目录", command=self.on_choose_target).pack(side="left")
        self.target_label = ttk.Label(bar2, text="还没选目标目录（建议选 D 盘或移动硬盘）", style="Muted.TLabel")
        self.target_label.pack(side="left", padx=8)
        ttk.Button(bar2, text="开始复制", command=self.on_copy).pack(side="right")
        ttk.Button(bar2, text="导出驱动", command=self.on_drivers).pack(side="right", padx=6)
        ttk.Button(bar2, text="导出装机清单", command=self.on_export_apps).pack(side="right", padx=6)

        self.folder_tree = ttk.Treeview(
            page2, columns=("check", "size"), show="tree headings", height=8, selectmode="browse"
        )
        self.folder_tree.heading("#0", text="资料目录")
        self.folder_tree.heading("check", text="备份")
        self.folder_tree.heading("size", text="体积")
        self.folder_tree.column("#0", width=520, anchor="w")
        self.folder_tree.column("check", width=60, anchor="center", stretch=False)
        self.folder_tree.column("size", width=110, anchor="e", stretch=False)
        self.folder_tree.pack(fill="x")
        self.folder_tree.bind("<Button-1>", self._on_folder_click)

        self.backup_status = ttk.Label(page2, text="", style="Muted.TLabel")
        self.backup_status.pack(anchor="w", pady=(6, 2))
        self.backup_progress = ttk.Progressbar(page2, mode="determinate", maximum=100)
        self.backup_progress.pack(fill="x", pady=(0, 4))
        self.backup_log = tk.Text(
            page2, height=7, bg=CARD, fg=MUTED, relief="flat", font=(FONT, 9), padx=10, pady=6
        )
        self.backup_log.pack(fill="both", expand=True)

        # ---------------- 第三页：引导
        page3 = ttk.Frame(nb, padding=10)
        nb.add(page3, text="  3. 做启动盘 / 重装后  ")
        self.guide_text = tk.Text(
            page3, wrap="word", bg=CARD, fg=TEXT, relief="flat", font=(FONT, 10), padx=12, pady=10
        )
        self.guide_text.pack(fill="both", expand=True)
        bar3 = ttk.Frame(page3)
        bar3.pack(fill="x", pady=(6, 0))
        ttk.Button(bar3, text="打开微软官方下载页", command=self.on_open_media).pack(side="left")
        ttk.Label(
            bar3,
            text="只从微软官网下载；第三方镜像站有捆绑和改包风险",
            style="Muted.TLabel",
        ).pack(side="left", padx=8)

        self._render_guide()
        self._load_folders()

    # ---------------------------------------------------------------- 工具
    def _append(self, widget, text: str) -> None:
        widget.configure(state="normal")
        widget.insert("end", text)
        widget.see("end")
        widget.configure(state="disabled")

    def _render_guide(self) -> None:
        report = self.report or reinstall.SystemReport()
        lines = ["【做启动盘】"] + reinstall.media_guide(report)
        lines += ["", "【重装之后照着做】"] + reinstall.post_install_steps(report)
        self.guide_text.configure(state="normal")
        self.guide_text.delete("1.0", "end")
        self.guide_text.insert("1.0", "\n".join(lines))
        self.guide_text.configure(state="disabled")

    def _poll(self) -> None:
        if not self.job_done:
            self.after(200, self._poll)
            return
        self.job_done = False
        kind, result, error = self.job_kind, self.job_result, self.job_error
        self.job_kind = ""
        self.job_result = None
        self.job_error = ""
        self.running = False
        if kind == "check":
            self.check_btn.state(["!disabled"])
            if error:
                self._append(self.info_text, f"\n体检失败：{error}\n")
                return
            self.report = result
            self._render_report(result)
            self._render_guide()
        elif kind == "folders":
            self.folders = result or []
            self.checked = {name for name, _size, _path in self.folders}
            self._render_folders()
        elif kind == "copy":
            self._render_copy_done(result, error)
        elif kind == "drivers":
            self._render_drivers(result, error)

    def _start(self, kind: str, func, *args) -> None:
        self.running = True
        self.job_kind = kind
        self.job_done = False
        self.job_result = None
        self.job_error = ""

        def worker() -> None:
            try:
                self.job_result = func(*args)
            except Exception as exc:  # noqa: BLE001 - 界面不能因为一条命令失败就崩
                self.job_error = f"{type(exc).__name__}: {exc}"
            self.job_done = True

        threading.Thread(target=worker, daemon=True).start()
        self.after(200, self._poll)

    # ---------------------------------------------------------------- 体检
    def on_check(self) -> None:
        if self.running:
            return
        self.check_btn.state(["disabled"])
        self.info_text.configure(state="normal")
        self.info_text.delete("1.0", "end")
        self.info_text.insert("1.0", "正在体检……（要读磁盘和 BitLocker 状态，几秒钟）")
        self.info_text.configure(state="disabled")
        self._start("check", reinstall.collect_report)

    def _render_report(self, report) -> None:
        data = report.to_dict()
        lines = [
            "=== 现状 ===",
            f"系统：{data['windows']} {data['version']}（{data['edition']} / {data['arch']}）",
            f"版本号：{data['build']}",
            f"机器：{data['manufacturer']} {data['model']}".strip(),
            f"固件：{data['firmware']}　安全启动：{_tri(data['secure_boot'])}　TPM：{data['tpm'] or '未检测到'}",
            f"CPU：{data['cpu'] or '未知'}　内存：{data['ram_gb']} GB",
            f"BitLocker：{data['bitlocker']}　OEM 密钥：{'有' if data['oem_key_present'] else '没读到'}",
            "磁盘：" + ("；".join(f"{d['drive']} 共 {d['total_gb']} GB，可用 {d['free_gb']} GB" for d in data['disks']) or "未读到"),
            "",
            "=== 要先处理的事 ===",
        ]
        items = reinstall.warnings(report)
        lines.extend(f"· {item}" for item in items) if items else lines.append("· 没有发现明显风险")
        self.info_text.configure(state="normal")
        self.info_text.delete("1.0", "end")
        self.info_text.insert("1.0", "\n".join(lines))
        self.info_text.configure(state="disabled")

    # ---------------------------------------------------------------- 备份
    def _load_folders(self) -> None:
        self._start("folders", reinstall.list_user_folders)

    def _render_folders(self) -> None:
        self.folder_tree.delete(*self.folder_tree.get_children())
        for name, size, path in self.folders:
            mark = "☑" if name in self.checked else "☐"
            self.folder_tree.insert(
                "", "end", iid=name, text=f"{name}　{path}", values=(mark, winutil.human_size(size))
            )

    def _on_folder_click(self, event) -> None:
        iid = self.folder_tree.identify_row(event.y)
        column = self.folder_tree.identify_column(event.x)
        if not iid or column != "#1":
            return
        if iid in self.checked:
            self.checked.discard(iid)
        else:
            self.checked.add(iid)
        self._render_folders()

    def on_choose_target(self) -> None:
        chosen = filedialog.askdirectory(parent=self, title="选备份目标目录（建议 D 盘或移动硬盘）")
        if not chosen:
            return
        self.target_dir = chosen
        free = winutil.disk_free(chosen)
        self.target_label.configure(
            text=f"备份到：{chosen}（该盘可用 {winutil.human_size(free)}）"
        )
        if not self.checked:
            self.checked = {name for name, _size, _path in self.folders}
            self._render_folders()

    def on_copy(self) -> None:
        if self.running:
            return
        if not self.target_dir:
            messagebox.showinfo("先选目录", "先点「选备份目标目录」，选一个别的盘或移动硬盘。", parent=self)
            return
        names = [name for name, _size, _path in self.folders if name in self.checked]
        if not names:
            messagebox.showinfo("没选中", "至少勾一个要备份的目录。", parent=self)
            return
        planned = sum(size for name, size, _path in self.folders if name in self.checked)
        if not messagebox.askyesno(
            "开始复制",
            f"要复制 {len(names)} 个目录，约 {winutil.human_size(planned)} 到：\n{self.target_dir}\n\n"
            "复制期间别拔盘。原有同名文件会被覆盖，确认继续？",
            parent=self,
        ):
            return
        self.backup_log.configure(state="normal")
        self.backup_log.delete("1.0", "end")
        self.backup_log.configure(state="disabled")
        self.backup_status.configure(text=f"正在复制到 {self.target_dir} ……")
        self.backup_progress.configure(value=0)
        self._start("copy", reinstall.copy_user_data, self.target_dir, names)

    def _render_copy_done(self, result, error) -> None:
        if error:
            self.backup_status.configure(text=f"复制失败：{error}")
            return
        result = result or {}
        copied = result.get("copied_files", 0)
        size = winutil.human_size(result.get("copied_bytes", 0))
        errors = result.get("errors") or []
        self.backup_progress.configure(value=100)
        self.backup_status.configure(text=f"复制完成：{copied} 个文件，{size}；失败 {len(errors)} 项")
        self._append(self.backup_log, f"完成：{copied} 个文件，{size}\n")
        for path, reason in errors[:20]:
            self._append(self.backup_log, f"失败：{path} —— {reason}\n")
        if not errors:
            self._append(self.backup_log, "没有失败项。\n")

    def on_drivers(self) -> None:
        if self.running:
            return
        chosen = filedialog.askdirectory(parent=self, title="选驱动备份目录（会在这个目录里建 DriverBackup）")
        if not chosen:
            return
        dest = os.path.join(chosen, "PCClean-驱动备份")
        if not winutil.is_admin():
            answer = messagebox.askyesno(
                "需要管理员",
                "导出驱动要用管理员权限。\n\n"
                "要我现在用管理员权限重新打开程序、自动接着做这一步吗？",
                parent=self,
            )
            if answer and winutil.relaunch_as_admin(["--backup-drivers", dest]):
                self.destroy()
            return
        self.backup_status.configure(text=f"正在导出驱动到 {dest} ……（要一两分钟）")
        self._start("drivers", reinstall.backup_drivers, dest)

    def _render_drivers(self, result, error) -> None:
        if error:
            self.backup_status.configure(text=f"导出驱动失败：{error}")
            return
        info = result or {}
        self.backup_status.configure(text=info.get("message", ""))
        self._append(self.backup_log, info.get("message", "") + "\n")

    def on_export_apps(self) -> None:
        target = filedialog.asksaveasfilename(
            parent=self,
            title="导出装机软件清单",
            defaultextension=".csv",
            initialfile="装机软件清单.csv",
            filetypes=[("CSV 表格", "*.csv")],
        )
        if not target:
            return
        try:
            count = len(softmgr.scan_installed())
            reinstall.export_app_list(target)
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror("导出失败", f"{type(exc).__name__}: {exc}", parent=self)
            return
        self._append(self.backup_log, f"已导出 {count} 款软件到 {target}\n")

    # ---------------------------------------------------------------- 引导
    def on_open_media(self) -> None:
        name = (self.report.windows_name if self.report else "") or ""
        url = reinstall.MEDIA_URL_WIN10 if "Windows 10" in name else reinstall.MEDIA_URL_WIN11
        webbrowser.open(url)


def _tri(value) -> str:
    if value is True:
        return "开"
    if value is False:
        return "关"
    return "没读到"

class StartupWindow(tk.Toplevel):
    """启动项管理：全部列出来，能关掉，也能关回来。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("启动项管理 - PCClean")
        self.transient(master)
        self.geometry("1040x680")
        self.minsize(900, 560)
        self.items: list = []
        self._build()
        self.on_scan()

    # -------------------------------------------------------------- 界面
    def _build(self) -> None:
        header = ttk.Frame(self, padding=(16, 12, 16, 4))
        header.pack(fill="x")
        ttk.Label(header, text="启动项管理", font=("Segoe UI", 14, "bold")).pack(side="left")
        self.summary = ttk.Label(header, text="", style="Muted.TLabel")
        self.summary.pack(side="left", padx=12)
        ttk.Button(header, text="刷新", command=self.on_scan).pack(side="right")

        bar = ttk.Frame(self, padding=(16, 0, 16, 6))
        bar.pack(fill="x")
        self.disable_btn = ttk.Button(bar, text="关闭选中", command=self.on_disable)
        self.disable_btn.pack(side="left")
        self.enable_btn = ttk.Button(bar, text="恢复选中", command=self.on_enable)
        self.enable_btn.pack(side="left", padx=8)
        ttk.Button(bar, text="全开", command=lambda: self._check_all(True)).pack(side="left", padx=(16, 4))
        ttk.Button(bar, text="全关", command=lambda: self._check_all(False)).pack(side="left")
        ttk.Label(bar, text="分类：").pack(side="left", padx=(16, 4))
        self.filter_var = tk.StringVar(value="全部")
        self.filter_box = ttk.Combobox(
            bar,
            textvariable=self.filter_var,
            width=14,
            state="readonly",
            values=["全部"] + list(startup.SOURCE_LABEL.values()),
        )
        self.filter_box.pack(side="left")
        self.filter_box.bind("<<ComboboxSelected>>", lambda _event: self._render_rows())
        ttk.Label(
            bar,
            text="关闭不是删除：注册表项和启动文件夹里的文件会先备份，随时能恢复",
            style="Muted.TLabel",
        ).pack(side="right")

        body = ttk.Frame(self, padding=(16, 0, 16, 6))
        body.pack(fill="both", expand=True)
        columns = ("check", "name", "purpose", "source", "status")
        self.tree = ttk.Treeview(body, columns=columns, show="headings", selectmode="browse")
        for key, label, width, anchor_col in (
            ("check", "", 44, "center"),
            ("name", "名称", 220, "w"),
            ("purpose", "这个是干什么的", 330, "w"),
            ("source", "分类", 120, "w"),
            ("status", "状态", 90, "center"),
        ):
            self.tree.heading(key, text=label)
            self.tree.column(key, width=width, anchor=anchor_col, stretch=(key in ("name", "purpose")))
        scroll = ttk.Scrollbar(body, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="left", fill="y")
        self.tree.tag_configure("off", foreground="#888888")
        self.tree.tag_configure("risky", foreground="#C0392B")
        self.tree.bind("<<TreeviewSelect>>", self._on_select)
        self.tree.bind("<Button-1>", self._on_click, add="+")

        detail_box = ttk.LabelFrame(self, text="详情", padding=8)
        detail_box.pack(fill="x", padx=16, pady=(0, 12))
        self.detail = tk.Text(detail_box, height=6, wrap="word", relief="flat", background="#FAFAFA")
        self.detail.pack(fill="both", expand=True)
        self.detail.configure(state="disabled")

    # -------------------------------------------------------------- 扫描
    def on_scan(self) -> None:
        self.items = startup.scan_all()
        info = startup.totals(self.items)
        hidden = int(info.get("hidden_system_services") or 0)
        self.summary.configure(
            text="共 %d 项：开启 %d、需管理员 %d、可疑 %d（注册表 %d / 文件夹 %d / 任务 %d / 服务 %d / 深层 %d）%s"
            % (
                info["total"],
                info["enabled"],
                info["readonly"],
                info["suspicious"],
                info["by_source"]["注册表启动项"],
                info["by_source"]["启动文件夹"],
                info["by_source"]["登录/开机任务"],
                info["by_source"]["自动服务"],
                info["by_source"]["深层启动点"],
                "；另有 %d 个 Windows 系统服务未列出" % hidden if hidden else "",
            )
        )
        self._render_rows()
        self.disable_btn.configure(state="disabled")
        self.enable_btn.configure(state="disabled")
        self._show_detail(None)

    def _render_rows(self) -> None:
        """按分类筛选后重画表格。"""
        chose = self.filter_var.get() if hasattr(self, "filter_var") else "全部"
        self.tree.delete(*self.tree.get_children())
        for item in self.items:
            if chose != "全部" and item.source_label != chose:
                continue
            tags = []
            if item.suspicious:
                tags.append("risky")
            if not item.can_toggle:
                tags.append("off")
            elif not item.enabled:
                tags.append("off")
            label = item.name + ("  ⚠" if item.suspicious else "")
            mark = "☑" if item.enabled else "☐"
            if not item.can_toggle:
                mark = "—"  # 只读项给不了开关，就别画成可勾选的样子
            self.tree.insert(
                "",
                "end",
                iid=item.id,
                values=(mark, label, startup.purpose_of(item), item.source_label, item.status_text),
                tags=tuple(tags),
            )

    # -------------------------------------------------------------- 交互
    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            return None
        for item in self.items:
            if item.id == sel[0]:
                return item
        return None

    def _on_select(self, _event=None) -> None:
        item = self._selected()
        self._show_detail(item)
        if item is None or not item.can_toggle:
            self.disable_btn.configure(state="disabled")
            self.enable_btn.configure(state="disabled")
            return
        self.disable_btn.configure(state="normal" if item.enabled else "disabled")
        self.enable_btn.configure(state="disabled" if item.enabled else "normal")

    def _on_click(self, event) -> None:
        if self.tree.identify_region(event.x, event.y) != "cell":
            return
        if self.tree.identify_column(event.x) != "#1":
            return
        iid = self.tree.identify_row(event.y)
        if not iid:
            return
        for item in self.items:
            if item.id == iid:
                if not item.can_toggle:
                    return
                item.enabled = not item.enabled
                self.tree.set(iid, "check", "☑" if item.enabled else "☐")
                self.tree.set(iid, "status", item.status_text)
                self.tree.item(iid, tags=() if item.enabled else ("off",))
                self._on_select()
                return

    def _check_all(self, value: bool) -> None:
        for item in self.items:
            if not item.can_toggle:
                continue
            item.enabled = value
            self.tree.set(item.id, "check", "☑" if value else "☐")
            self.tree.set(item.id, "status", item.status_text)
            self.tree.item(item.id, tags=() if value else ("off",))
        self._on_select()

    def _show_detail(self, item) -> None:
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        if item is not None:
            text = [
                "名称：%s" % item.name,
                "分类：%s" % item.source_label,
                "位置：%s" % item.location,
            ]
            text.append("作用：%s" % startup.purpose_of(item))
            text.append("命令：%s" % (item.command or "（空）"))
            if item.suspicious:
                text.append("")
                text.append("这条看着可疑：指向临时目录、脚本宿主，或程序已经不存在。")
            if item.can_toggle:
                text.append("")
                text.append("怎么恢复：关闭之后随时点「恢复选中」；注册表项和启动文件夹的文件都会先备份到数据目录的 startup 下。")
            self.detail.insert("1.0", "\n".join(text))
        self.detail.configure(state="disabled")

    # -------------------------------------------------------------- 动作
    def _checked(self, want_enabled: bool):
        return [it for it in self.items if it.can_toggle and it.enabled == want_enabled]

    def on_disable(self) -> None:
        targets = self._checked(True)
        if not targets:
            messagebox.showinfo(APP_NAME, "没有勾选要关闭的启动项。")
            return
        preview = "\n".join("%s（%s）" % (it.name, it.source_label) for it in targets[:8])
        more = "" if len(targets) <= 8 else "\n…… 还有 %d 项" % (len(targets) - 8)
        if not messagebox.askyesno(
            APP_NAME,
            "要关闭这 %d 个启动项吗？\n\n%s%s\n\n关闭后随时能「恢复选中」；已经打开的程序不受影响，下次开机不再自动运行。"
            % (len(targets), preview, more),
        ):
            return
        errors = []
        for item in targets:
            reason = startup.disable(item)
            if reason:
                errors.append("%s：%s" % (item.name, reason))
        self.on_scan()
        if errors:
            messagebox.showwarning(
                APP_NAME,
                "关闭完成 %d 项，失败 %d 项：\n\n%s"
                % (len(targets) - len(errors), len(errors), "\n".join(errors[:10])),
            )
        else:
            messagebox.showinfo(APP_NAME, "已关闭 %d 个启动项。" % len(targets))

    def on_enable(self) -> None:
        targets = self._checked(False)
        if not targets:
            messagebox.showinfo(APP_NAME, "没有勾选要恢复的启动项。")
            return
        if not messagebox.askyesno(APP_NAME, "要恢复这 %d 个启动项吗？" % len(targets)):
            return
        errors = []
        for item in targets:
            reason = startup.enable(item)
            if reason:
                errors.append("%s：%s" % (item.name, reason))
        self.on_scan()
        if errors:
            messagebox.showwarning(
                APP_NAME,
                "恢复完成 %d 项，失败 %d 项：\n\n%s"
                % (len(targets) - len(errors), len(errors), "\n".join(errors[:10])),
            )
        else:
            messagebox.showinfo(APP_NAME, "已恢复 %d 个启动项。" % len(targets))


def cli_startup(as_json: bool = False) -> int:
    """启动项清单：只读，不关任何东西。"""
    items = startup.scan_all()
    info = startup.totals(items)
    if as_json:
        print(
            json.dumps(
                {
                    "totals": info,
                    "items": [
                        {
                            "id": it.id,
                            "name": it.name,
                            "source": it.source,
                            "enabled": it.enabled,
                            "suspicious": it.suspicious,
                            "location": it.location,
                            "command": it.command,
                            "purpose": startup.purpose_of(it),
                        }
                        for it in items
                    ],
                },
                ensure_ascii=False,
                indent=2,
            )
        )
        return 0
    hidden = int(info.get("hidden_system_services") or 0)
    print(
        "启动项共 %d 项：开启 %d、需管理员/只读 %d、可疑 %d。"
        % (info["total"], info["enabled"], info["readonly"], info["suspicious"])
    )
    print(
        "分类：注册表 %d、启动文件夹 %d、登录/开机任务 %d、自动服务 %d、深层启动点 %d%s"
        % (
            info["by_source"]["注册表启动项"],
            info["by_source"]["启动文件夹"],
            info["by_source"]["登录/开机任务"],
            info["by_source"]["自动服务"],
            info["by_source"]["深层启动点"],
            "（另有 %d 个 Windows 系统服务未列出）" % hidden if hidden else "",
        )
    )
    print("")
    for item in items:
        mark = "!" if item.suspicious else " "
        state = "开" if item.enabled else "关"
        print(
            "%s [%s] %-30s %-10s %s"
            % (mark, state, item.name[:30], item.source_label, item.command[:60])
        )
    print("")
    print("这只是清单：关闭/恢复请用图形界面（--startup 不会动任何东西）。")
    return 0


class QuarantineLocationDialog(tk.Toplevel):
    """隔离区位置：默认放在剩余空间最多的盘。"""

    def __init__(self, master) -> None:
        super().__init__(master)
        self.title("隔离区位置")
        self.geometry("640x420")
        self.transient(master)
        self.grab_set()
        self.current = Quarantine().root

        ttk.Label(
            self,
            text="隔离区里放的是「还没彻底删」的文件，它真的占空间。"
            "默认放剩余空间最多的盘；清理别的盘时会先复制到这里、再删原件（同一块盘则是瞬间改名）。",
            style="Muted.TLabel",
            wraplength=600,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(12, 6))

        box = ttk.Frame(self)
        box.pack(fill="both", expand=True, padx=14)
        self.tree = ttk.Treeview(box, columns=("free", "tag"), show="headings", height=6)
        for col, text, width in (("free", "剩余空间", 200), ("tag", "说明", 360)):
            self.tree.heading(col, text=text)
            self.tree.column(col, width=width, anchor="w")
        self.tree.pack(fill="both", expand=True)

        current_drive = os.path.splitdrive(self.current)[0].upper()
        for letter, space in paths.fixed_drives():
            is_here = (letter + ":") == current_drive
            self.tree.insert(
                "",
                "end",
                iid=letter,
                values=(
                    winutil.human_size(space),
                    ("当前隔离区所在盘" if is_here else "") + ("（空间最多）" if not is_here and letter == paths.best_drive() else ""),
                ),
            )
        legacy = [
            d
            for d in paths.legacy_quarantine_dirs()
            if os.path.isdir(d) and not _same_path(d, self.current)
        ]
        if legacy:
            ttk.Label(
                self,
                text="旧位置还有批次：" + "；".join(legacy) + "（不会自动迁移）",
                style="Muted.TLabel",
                wraplength=600,
                justify="left",
            ).pack(anchor="w", padx=14, pady=(6, 0))

        self.status = ttk.Label(self, text="当前：" + self.current, style="Muted.TLabel")
        self.status.pack(anchor="w", padx=14, pady=(8, 0))

        bar = ttk.Frame(self)
        bar.pack(fill="x", padx=14, pady=10)
        ttk.Button(bar, text="放到选中的盘", command=self.on_use_drive).pack(side="left")
        ttk.Button(bar, text="放到空间最多的盘", command=self.on_best).pack(side="left", padx=6)
        ttk.Button(bar, text="选其他文件夹…", command=self.on_custom).pack(side="left", padx=6)
        ttk.Button(bar, text="恢复自动", command=self.on_auto).pack(side="left", padx=6)
        ttk.Button(bar, text="关闭", command=self.destroy).pack(side="right")

    def _apply(self, target) -> None:
        if target is None:
            paths.set_quarantine_dir(None)
            messagebox.showinfo(
                APP_NAME, "已设为自动：下次清理放到剩余空间最多的固定盘。", parent=self
            )
        else:
            try:
                os.makedirs(target, exist_ok=True)
            except OSError as exc:
                messagebox.showerror(APP_NAME, f"这个位置写不进去：{exc}", parent=self)
                return
            paths.set_quarantine_dir(target)
            messagebox.showinfo(
                APP_NAME,
                "隔离区已设为：\n%s\n\n已经存在的旧批次不会搬家，仍在原位置。" % target,
                parent=self,
            )
        self.current = Quarantine().root
        self.status.configure(text="当前：" + self.current)

    def on_use_drive(self) -> None:
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo(APP_NAME, "先在列表里选一块盘。", parent=self)
            return
        letter = sel[0]
        self._apply(os.path.join(letter + ":\\", "PCCleanData", "quarantine"))

    def on_best(self) -> None:
        best = paths.best_drive()
        if not best:
            messagebox.showinfo(APP_NAME, "没找到可用的固定盘。", parent=self)
            return
        self.tree.selection_set(best)
        self._apply(os.path.join(best + ":\\", "PCCleanData", "quarantine"))

    def on_custom(self) -> None:
        target = filedialog.askdirectory(parent=self, title="选一个存放隔离区的文件夹")
        if target:
            self._apply(os.path.join(target, "PCClean-quarantine"))

    def on_auto(self) -> None:
        self._apply(None)


def _same_path(a: str, b: str) -> bool:
    try:
        return os.path.normcase(os.path.abspath(a)) == os.path.normcase(os.path.abspath(b))
    except (OSError, ValueError):
        return False


def _feedback_text(app: "App | None" = None) -> str:
    """生成一段能直接粘给客服的文字；不含聊天记录、不含文件内容。"""
    lines = [
        "%s 反馈信息（复制整段发给客服即可）" % version.APP_NAME,
        "版本：%s（%s 构建）" % (version.version_text(), version.build_date()),
        "系统：%s · %s" % (version.platform_text(), platform.machine() or "未知架构"),
        "管理员：%s" % ("是" if winutil.is_admin() else "否"),
        "数据目录：%s" % paths.data_dir(),
    ]
    try:
        state = license_mod.current_state()
        lines.append("授权：%s；机器码 %s" % (state.label, machine_id_grouped()))
    except Exception as exc:  # 授权读不出来也不能让反馈生成失败
        lines.append("授权：读取失败（%s）" % exc)
    try:
        q = Quarantine()
        batches = q.list_batches()
        lines.append(
            "隔离区：%s，%d 个批次，占 %s"
            % (q.root, len(batches), winutil.human_size(q.total_size()))
        )
        pending = q.pending_reboot_entries()
        lines.append("待重启删除：%d 个文件" % len(pending))
    except Exception as exc:
        lines.append("隔离区：读取失败（%s）" % exc)
    if app is not None:
        if app.result is not None:
            lines.append(
                "最近一次扫描：%d 项 / %s"
                % (app.result.total_items, winutil.human_size(app.result.total_size))
            )
        else:
            lines.append("最近一次扫描：还没扫描")
        if getattr(app, "last_failed", None):
            lines.append("上次没清掉：%d 个" % len(app.last_failed))
        tail = app.log.get("1.0", "end").strip().splitlines()[-12:]
        if tail:
            lines.append("--- 界面日志（最后 %d 行）---" % len(tail))
            lines.extend(tail)
    return "\n".join(lines)


def cli_feedback() -> int:
    print(_feedback_text())
    return 0


def cli_about() -> int:
    print("%s %s（%s 构建）" % (version.APP_NAME, version.version_text(), version.build_date()))
    print("系统：%s · %s" % (version.platform_text(), platform.machine() or "未知架构"))
    print("数据目录：%s" % paths.data_dir())
    print("隔离区：%s" % Quarantine().root)
    try:
        print("授权：%s" % license_mod.current_state().label)
    except Exception as exc:
        print("授权：读取失败（%s）" % exc)
    print("更新地址：%s" % (updater.UPDATE_URL or "未配置"))
    return 0


def cli_download_update(url: str, dest_dir: str = "") -> int:
    """下载更新包：URL 是 latest.json 就按里面的地址和 SHA256 下，否则直接下。"""
    target_url = url
    expected = ""
    if url.lower().endswith(".json"):
        info = updater.check_for_update(url)
        if info.get("status") != "newer":
            print(info.get("message", "没有可下载的新版本"))
            return 0 if info.get("status") in ("latest", "unconfigured") else 1
        target_url = info.get("url") or ""
        expected = info.get("sha256") or ""
        if not target_url:
            print("更新信息里没有下载地址")
            return 1
    dest = ""
    if dest_dir:
        name = os.path.basename(target_url.split("?")[0]) or "PCClean-update.zip"
        dest = os.path.join(dest_dir, name)

    def show(fraction: float) -> None:
        if fraction:
            print("  %.0f%%" % (fraction * 100), end="\r", flush=True)

    result = updater.download_update(target_url, dest or None, expected, progress=show)
    print()
    print(result.get("message", ""))
    return 0 if result.get("ok") else 1


class AboutWindow(tk.Toplevel):
    """关于：版本、授权、数据在哪、检查更新、复制反馈。"""

    def __init__(self, master: tk.Misc) -> None:
        super().__init__(master)
        self.title("关于 %s" % version.APP_NAME)
        self.geometry("760x560")
        self.transient(master)
        self.info: dict = {}
        self._build()

    def _parent_app(self):
        return self.master if hasattr(self.master, "result") else None

    def _build(self) -> None:
        head = ttk.Frame(self, padding=(20, 16, 20, 8))
        head.pack(fill="x")
        ttk.Label(
            head,
            text="%s %s" % (version.APP_NAME, version.version_text()),
            font=(FONT, 18, "bold"),
        ).pack(anchor="w")
        ttk.Label(
            head,
            text="%s 构建 · %s · %s"
            % (version.build_date(), version.platform_text(), platform.machine()),
            style="Muted.TLabel",
        ).pack(anchor="w", pady=(2, 0))

        body = ttk.Frame(self, padding=(20, 8))
        body.pack(fill="both", expand=True)
        self.text = tk.Text(body, wrap="word", font=(FONT, 10), relief="flat", height=12)
        self.text.pack(fill="both", expand=True)
        self.text.configure(state="disabled")
        self._render()

        self.progress = ttk.Progressbar(self, mode="determinate", maximum=100)
        self.progress.pack(fill="x", padx=20, pady=(0, 6))
        actions = ttk.Frame(self, padding=(20, 0, 20, 16))
        actions.pack(fill="x")
        ttk.Button(actions, text="检查更新", command=self.on_check).pack(side="left")
        self.install_btn = ttk.Button(
            actions, text="下载并安装更新", command=self.on_install, state="disabled"
        )
        self.install_btn.pack(side="left", padx=8)
        ttk.Button(actions, text="复制反馈信息", command=self.on_copy).pack(side="left", padx=8)
        ttk.Button(actions, text="打开数据目录", command=self.on_open_data).pack(side="left", padx=8)
        ttk.Button(actions, text="关闭", command=self.destroy).pack(side="right")

    def _render(self) -> None:
        self.text.configure(state="normal")
        self.text.delete("1.0", "end")
        self.text.insert("1.0", _feedback_text(self._parent_app()))
        self.text.configure(state="disabled")

    def on_copy(self) -> None:
        self.clipboard_clear()
        self.clipboard_append(_feedback_text(self._parent_app()))
        messagebox.showinfo(version.APP_NAME, "已复制到剪贴板，粘给客服就行。", parent=self)

    def on_open_data(self) -> None:
        folder = paths.data_dir()
        os.makedirs(folder, exist_ok=True)
        subprocess.Popen(["explorer", folder])

    def on_check(self) -> None:
        self.progress.configure(mode="indeterminate")
        self.progress.start(12)

        def worker() -> None:
            info = updater.check_for_update()
            self.after(0, lambda: self._on_checked(info))

        threading.Thread(target=worker, daemon=True).start()

    def _on_checked(self, info: dict) -> None:
        self.progress.stop()
        self.progress.configure(mode="determinate", value=0)
        self.info = info
        messagebox.showinfo(version.APP_NAME, info.get("message", ""), parent=self)
        self.install_btn.configure(state="normal" if info.get("status") == "newer" else "disabled")
        if info.get("notes"):
            self.text.configure(state="normal")
            self.text.insert("end", "\n\n更新说明：%s" % info["notes"])
            self.text.configure(state="disabled")

    def on_install(self) -> None:
        info = self.info or {}
        url = info.get("url") or ""
        if not url:
            messagebox.showinfo(version.APP_NAME, "更新信息里没有下载地址。", parent=self)
            return
        if not messagebox.askyesno(
            version.APP_NAME,
            "要下载新版本并安装吗？\n\n下载会做校验；安装时程序会关闭，旧目录会先备份。",
            parent=self,
        ):
            return
        self.progress.configure(mode="determinate", value=0)

        def show(fraction: float) -> None:
            self.after(0, lambda: self.progress.configure(value=max(0, min(100, fraction * 100))))

        def worker() -> None:
            result = updater.download_update(
                url, expected_sha256=info.get("sha256") or "", progress=show
            )
            self.after(0, lambda: self._on_downloaded(result))

        threading.Thread(target=worker, daemon=True).start()

    def _on_downloaded(self, result: dict) -> None:
        if not result.get("ok"):
            messagebox.showerror(version.APP_NAME, result.get("message", "下载失败"), parent=self)
            return
        if not messagebox.askyesno(
            version.APP_NAME,
            "%s\n\n现在安装？程序会关闭，安装脚本会自动替换文件并重新打开。"
            % result.get("message", ""),
            parent=self,
        ):
            return
        applied = updater.apply_update_zip(result.get("path", ""))
        if applied.get("ok"):
            messagebox.showinfo(version.APP_NAME, applied.get("message", ""), parent=self)
            self.master.destroy()
        else:
            messagebox.showwarning(version.APP_NAME, applied.get("message", "安装失败"), parent=self)


def main(argv: list[str] | None = None) -> int:
    if len(sys.argv) > 1:
        _attach_console_if_cli()

    # 控制台默认是 GBK，中文报告会乱码；统一成 UTF-8。
    # windowed 版 sys.stdout 可能是 None，这里不能假设它存在。
    for _stream in (sys.stdout, sys.stderr):
        if _stream is None:
            continue
        try:
            _stream.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    try:
        if winutil.is_windows():
            import ctypes

            ctypes.windll.kernel32.SetConsoleOutputCP(65001)
    except Exception:
        pass

    parser = argparse.ArgumentParser(description="PCClean C盘清理工具")
    parser.add_argument("--selftest", action="store_true", help="自检：构建界面、跑一次扫描后退出（验证打包结果用）")
    parser.add_argument("--json", action="store_true", help="与 --scan 搭配输出 JSON")
    parser.add_argument("--all", action="store_true", help="--scan 时列出每一条（默认每类只显示体积最大的 5 项）")
    parser.add_argument("--scan", action="store_true", help="扫描并打印报告（只读，不清理）")
    parser.add_argument("--clean", action="store_true", help="清理（进入隔离区）")
    parser.add_argument("--rules", default="all", help="规则 ID，逗号分隔；all 为默认勾选项")
    parser.add_argument("--yes", action="store_true", help="跳过确认")
    parser.add_argument("--dry-run", action="store_true", help="只扫描不删除")
    parser.add_argument("--batches", action="store_true", help="列出隔离区批次")
    parser.add_argument("--pending", action="store_true", help="列出待重启删除的文件")
    parser.add_argument("--restore", metavar="ID", help="还原指定批次")
    parser.add_argument("--purge", metavar="ID", help="彻底删除指定批次（ID 写 all 删除全部批次）")
    parser.add_argument(
        "--quarantine-show", dest="quarantine_show", action="store_true",
        help="显示隔离区位置和各盘剩余空间",
    )
    parser.add_argument(
        "--quarantine-set", dest="quarantine_set", metavar="DIR",
        help="把隔离区放到指定目录（写 auto 表示自动挑空间最多的盘）",
    )
    parser.add_argument("--elevate", action="store_true", help="以管理员身份重启自身")
    parser.add_argument(
        "--retry-failed",
        dest="retry_failed",
        action="store_true",
        help="提权重启后重试上次失败的项（内部参数，别手动传）",
    )
    parser.add_argument("--adscan", action="store_true", help="检查广告弹窗来源（只读）")
    parser.add_argument("--adfix", metavar="ID|all", help="修复广告项（all 修复全部可修复项，需 --yes）")
    parser.add_argument("--soft", action="store_true", help="列出已安装软件（只读）")
    parser.add_argument("--soft-sort", choices=("name", "size"), default="name", help="--soft 的排序方式")
    parser.add_argument("--soft-uninstall", metavar="名称", help="卸载指定软件（名称需完全一致，需 --yes）")
    parser.add_argument("--soft-appx", action="store_true", help="--soft/--soft-uninstall 时包含商店应用（Appx/MSIX）")
    parser.add_argument("--check-update", action="store_true", help="检查是否有新版本（只读，需配置 PCCLEAN_UPDATE_URL）")
    parser.add_argument("--about", action="store_true", help="打印版本、构建日期、数据目录")
    parser.add_argument("--feedback", action="store_true", help="生成一段可粘贴给客服的反馈信息")
    parser.add_argument(
        "--download-update", default=None, metavar="URL",
        help="下载更新包（URL 可以是 latest.json，也可以是 zip 直链），会校验 SHA256",
    )
    parser.add_argument(
        "--download-dest", default="", metavar="DIR", help="配合 --download-update 指定保存目录"
    )
    parser.add_argument(
        "--large", action="store_true", help="列出指定盘/用户目录里的大文件（只读，不删除）"
    )
    parser.add_argument("--large-min", type=int, default=largefiles.DEFAULT_MIN_MB, metavar="MB", help="--large 的最小体积（MB，默认 100）")
    parser.add_argument(
        "--dupes", action="store_true", help="查找指定盘/用户目录里的重复文件（只读，不删除）"
    )
    parser.add_argument("--reinstall-info", dest="reinstall_info", action="store_true", help="重装前体检（只读）")
    parser.add_argument("--backup-drivers", dest="backup_drivers", metavar="DIR", help="导出第三方驱动到 DIR（需管理员）")
    parser.add_argument("--backup-data", dest="backup_data", metavar="DIR", help="把用户目录复制到 DIR")
    parser.add_argument("--backup-folders", dest="backup_folders", default="", metavar="NAMES", help="配合 --backup-data，指定 Documents,Downloads 等")
    parser.add_argument("--export-apps", dest="export_apps", metavar="FILE", help="导出装机软件清单 CSV")
    parser.add_argument("--dupes-min", type=int, default=dupes.DEFAULT_MIN_MB, metavar="MB", help="--dupes 的最小体积（MB，默认 1）")
    parser.add_argument(
        "--drive", default="", metavar="X", help="扫描哪个盘（D 或 D:），省略=系统盘上的用户目录"
    )
    parser.add_argument(
        "--disk", default="", metavar="X", help="只读：看某个盘里谁最占地方"
    )
    parser.add_argument(
        "--notify", action="store_true", help="只读：列出被允许发网页通知的网站"
    )
    parser.add_argument(
        "--space-report",
        dest="space_report",
        nargs="?",
        const="",
        default=None,
        metavar="X",
        help="只读：解释空间被谁占了、为什么清不出更多（省略=系统盘）",
    )
    parser.add_argument(
        "--drive-junk", dest="drive_junk", action="store_true", help="只读：列出其他盘上能清的垃圾"
    )
    parser.add_argument("--startup", action="store_true", help="列出开机启动项（只读，不关任何东西）")
    parser.add_argument("--machine", action="store_true", help="显示本机机器码")
    parser.add_argument("--license", dest="show_license", action="store_true", help="显示授权状态")
    parser.add_argument("--activate", metavar="KEY", help="用激活码激活")
    parser.add_argument("--deactivate", action="store_true", help="解除本机授权")
    args = parser.parse_args(argv)

    if args.retry_failed:
        # 提权重启后的新进程：先只重试上次失败的项，再照常打开界面
        global _last_retry_report
        try:
            _last_retry_report = run_retry_failed()
        except Exception as exc:  # 不让重试失败挡住界面
            _last_retry_report = f"以管理员重试失败：{exc}"
        _say(_last_retry_report)

    if args.elevate:
        if winutil.is_admin():
            print("已经是管理员权限")
            return 0
        ok = winutil.relaunch_as_admin()
        print("已请求提权" if ok else "提权失败或被取消")
        return 0 if ok else 1

    if args.machine:
        print(f"机器码：{machine_id_grouped()}")
        print(f"（纯数字字母：{machine_id_grouped().replace('-', '')}）")
        return 0
    if args.show_license:
        state = license_mod.current_state()
        print(f"状态：{state.label}　{state.message}")
        if state.key_info:
            info = state.key_info
            print(f"类型：{info.edition_label}　到期：{info.expiry or '永久'}")
        if state.trial_left is not None:
            print(f"试用剩余：{state.trial_left} 天")
        return 0
    if args.activate:
        ok, msg = license_mod.activate(args.activate)
        print(msg)
        return 0 if ok else 1
    if args.deactivate:
        print("已解除本机授权" if license_mod.deactivate() else "没有找到授权文件")
        return 0

    if args.batches:
        return cli_batches()
    if args.pending:
        return cli_pending(args.json)
    if args.restore:
        return cli_restore(args.restore)
    if args.quarantine_show:
        return cli_quarantine_show()
    if args.quarantine_set:
        return cli_quarantine_set(args.quarantine_set)
    if args.purge:
        return cli_purge(args.purge)
    if args.startup:
        return cli_startup(args.json)
    if args.adscan:
        return cli_adscan(args.json)
    if args.adfix:
        return cli_adfix(args.adfix, args.yes)
    if args.soft:
        return cli_soft(args.json, args.soft_sort, args.soft_appx)
    if args.soft_appx:
        return cli_soft(args.json, args.soft_sort, True)
    if args.soft_uninstall:
        return cli_soft_uninstall(args.soft_uninstall, args.yes, args.soft_appx)
    if args.check_update:
        return cli_check_update(args.json)
    if args.large:
        return cli_large(args.json, args.large_min, args.drive)
    if args.dupes:
        return cli_dupes(args.json, args.dupes_min, args.drive)
    if args.space_report is not None:
        return cli_space_report(args.space_report)
    if args.drive_junk:
        return cli_drive_junk(args.json)
    if args.notify:
        return cli_notify(args.json)
    if args.disk:
        return cli_disk(args.disk, args.json)
    if args.reinstall_info:
        return cli_reinstall(args.json)
    if args.backup_drivers:
        return cli_driver_backup(args.backup_drivers)
    if args.backup_data:
        return cli_backup_data(args.backup_data, args.backup_folders)
    if args.export_apps:
        return cli_export_apps(args.export_apps)
    if args.feedback:
        return cli_feedback()
    if args.about:
        return cli_about()
    if args.download_update is not None:
        return cli_download_update(args.download_update, args.download_dest)
    if args.clean:
        return cli_clean(args.rules, args.yes, args.dry_run)
    if args.selftest:
        return cli_selftest()
    if args.scan:
        return cli_scan(args.json, args.all)

    if not winutil.is_windows():
        print("本工具仅支持 Windows")
        return 1

    try:
        import ctypes

        ctypes.windll.shcore.SetProcessDpiAwareness(1)
    except Exception:
        pass

    App().mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
