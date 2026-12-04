# -*- coding: utf-8 -*-
"""浏览器通知白名单：把"哪个网站在给你发通知"摆出来，能删就删。

网页通知广告的根子在浏览器里——某个网站被允许发通知，之后它就能随时弹。
本模块只做两件事：
1. 读 Edge/Chrome 的 Preferences，列出"被允许发通知"的域名（只读，不改浏览器其它设置）；
2. 在浏览器关闭的前提下，把选中的条目从白名单里删掉（先备份整个 Preferences）。

不做的事：不碰浏览历史、不碰密码、不碰扩展；浏览器正在运行时不改文件（会被回写覆盖）。
"""
from __future__ import annotations

import base64
import json
import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from typing import Iterable, List, Optional

BROWSERS = (
    ("Edge", os.path.join("Microsoft", "Edge", "User Data")),
    ("Chrome", os.path.join("Google", "Chrome", "User Data")),
    ("Brave", os.path.join("BraveSoftware", "Brave-Browser", "User Data")),
)
SETTING_ALLOW = 1
SETTING_BLOCK = 2
SETTING_LABEL = {1: "允许", 2: "阻止", 3: "询问"}
CHROME_EPOCH = 11644473600  # 1601-01-01 → 1970-01-01 的秒数


@dataclass(frozen=True)
class NotifySite:
    browser: str
    profile: str
    prefs_path: str
    pattern: str          # 原始 key，例如 https://a.com:443,*
    site: str             # 给人看的域名
    setting: int
    last_modified: float  # unix 秒，0 表示未知

    @property
    def allowed(self) -> bool:
        return self.setting == SETTING_ALLOW

    @property
    def when_text(self) -> str:
        if not self.last_modified:
            return "时间未知"
        return time.strftime("%Y-%m-%d", time.localtime(self.last_modified))


def _local_app_data() -> str:
    return os.environ.get("LOCALAPPDATA", os.path.join(os.path.expanduser("~"), "AppData", "Local"))


def profile_dirs() -> list[tuple[str, str, str]]:
    """返回 [(浏览器名, profile 名, Preferences 路径)]，只收真实存在的。"""
    out: list[tuple[str, str, str]] = []
    root = _local_app_data()
    for name, rel in BROWSERS:
        base = os.path.join(root, rel)
        if not os.path.isdir(base):
            continue
        try:
            entries = sorted(os.listdir(base))
        except OSError:
            continue
        for entry in entries:
            if entry != "Default" and not entry.startswith("Profile "):
                continue
            prefs = os.path.join(base, entry, "Preferences")
            if os.path.isfile(prefs):
                out.append((name, entry, prefs))
    return out


def _site_from_pattern(pattern: str) -> str:
    text = pattern
    if text.endswith(",*"):
        text = text[:-2]
    text = text.split(",")[0]
    if "://" in text:
        text = text.split("://", 1)[1]
    return text.split("/")[0].split(":")[0].strip().lower()


def _when(value) -> float:
    # Chrome 的 last_modified 是 1601 起的微秒字符串
    try:
        micros = int(str(value))
    except (TypeError, ValueError):
        return 0.0
    seconds = micros / 1_000_000.0 - CHROME_EPOCH
    if seconds <= 0 or seconds > 4102444800:  # 2100 年以后视为异常
        return 0.0
    return seconds


def parse_prefs(raw: str, browser: str = "Edge", profile: str = "Default",
                prefs_path: str = "") -> list[NotifySite]:
    """从 Preferences 文本里抽出通知例外。坏 JSON 返回空列表，不抛。"""
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        return []
    if not isinstance(data, dict):
        return []
    exceptions = (
        data.get("profile", {})
        .get("content_settings", {})
        .get("exceptions", {})
        .get("notifications", {})
    )
    if not isinstance(exceptions, dict):
        return []
    sites: list[NotifySite] = []
    for pattern, payload in exceptions.items():
        if not isinstance(payload, dict):
            continue
        try:
            setting = int(payload.get("setting", 0))
        except (TypeError, ValueError):
            continue
        if setting not in SETTING_LABEL:
            continue
        sites.append(
            NotifySite(
                browser=browser,
                profile=profile,
                prefs_path=prefs_path,
                pattern=pattern,
                site=_site_from_pattern(pattern),
                setting=setting,
                last_modified=_when(payload.get("last_modified")),
            )
        )
    sites.sort(key=lambda s: (not s.allowed, -s.last_modified, s.site))
    return sites


def read_prefs(path: str) -> Optional[dict]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = json.load(fh)
        return data
    except (OSError, ValueError):
        return None


def scan() -> list[NotifySite]:
    """所有浏览器、所有 profile 的通知白名单。"""
    sites: list[NotifySite] = []
    for browser, profile, prefs in profile_dirs():
        data = read_prefs(prefs)
        if data is None:
            continue
        raw = json.dumps(data, ensure_ascii=False)
        sites.extend(parse_prefs(raw, browser, profile, prefs))
    return sites


def allowed_sites(sites: Iterable[NotifySite]) -> list[NotifySite]:
    return [s for s in sites if s.allowed]


def summarize(sites: list[NotifySite]) -> str:
    allowed = [s for s in sites if s.allowed]
    blocked = len(sites) - len(allowed)
    if not sites:
        return "没读到任何通知白名单（可能没装 Edge/Chrome，或还没用过通知）。"
    domains = len({s.site for s in allowed})
    return f"允许发通知：{domains} 个域名（{len(allowed)} 条规则）；已阻止：{blocked} 条。"


def browser_running(browser: str) -> bool:
    exe = {"Edge": "msedge.exe", "Chrome": "chrome.exe", "Brave": "brave.exe"}.get(browser, "")
    if not exe:
        return False
    try:
        out = subprocess.run(
            ["tasklist", "/FI", f"IMAGENAME eq {exe}", "/NH"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=15,
            creationflags=0x08000000,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return exe.lower() in (out.stdout or "").lower()


def backup_path(prefs_path: str) -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    folder = os.path.join(os.path.dirname(prefs_path), "PCCleanBackup")
    os.makedirs(folder, exist_ok=True)
    return os.path.join(folder, f"Preferences-{stamp}.json")


def remove_sites(sites: list[NotifySite]) -> tuple[int, list[str]]:
    """把选中条目从白名单删掉。返回 (删除条数, 问题列表)。

    按 prefs_path 分组；浏览器在跑就直接拒绝（写进去也会被覆盖）。
    """
    groups: dict[str, list[NotifySite]] = {}
    for site in sites:
        groups.setdefault(site.prefs_path, []).append(site)
    removed = 0
    problems: list[str] = []
    for path, group in groups.items():
        browser = group[0].browser
        if not path or not os.path.isfile(path):
            problems.append(f"{browser}：找不到 Preferences 文件")
            continue
        if browser_running(browser):
            problems.append(f"{browser} 正在运行，先关掉它再改（不然会被它写回去）")
            continue
        data = read_prefs(path)
        if data is None:
            problems.append(f"{browser}：Preferences 读不出来（可能损坏）")
            continue
        try:
            exceptions = (
                data["profile"]["content_settings"]["exceptions"]["notifications"]
            )
        except (KeyError, TypeError):
            problems.append(f"{browser}：没有通知例外配置，跳过")
            continue
        hit = 0
        for site in group:
            if site.pattern in exceptions:
                del exceptions[site.pattern]
                hit += 1
        if not hit:
            continue
        try:
            backup = backup_path(path)
            shutil.copy2(path, backup)
            tmp = path + ".pcclean.tmp"
            with open(tmp, "w", encoding="utf-8", newline="") as fh:
                json.dump(data, fh, ensure_ascii=False)
            os.replace(tmp, path)
            removed += hit
        except OSError as exc:
            problems.append(f"{browser}：写入失败（{exc}）")
    return removed, problems


# ---------------------------------------------------------------------------
# 打开设置页：直接调浏览器自己的 exe，别指望默认浏览器认得 edge:// 这种地址
# ---------------------------------------------------------------------------
OPEN_PAGES = {
    "Edge": "edge://settings/content/notifications",
    "Chrome": "chrome://settings/content/notifications",
    "Brave": "brave://settings/content/notifications",
}
SYSTEM_PAGE = "ms-settings:notifications"
SYSTEM_LABEL = "Windows 系统通知设置"

_EXE_CANDIDATES = {
    "Edge": (
        r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
        r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
    ),
    "Chrome": (
        r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
        r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
    ),
    "Brave": (
        r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application\brave.exe",
        r"%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application\brave.exe",
    ),
}


def installed_browsers() -> list[tuple[str, str]]:
    """[(浏览器名, exe 路径)]，只收真实存在的。"""
    found: list[tuple[str, str]] = []
    for name, paths in _EXE_CANDIDATES.items():
        for path in paths:
            real = os.path.expandvars(path)
            if os.path.isfile(real):
                found.append((name, real))
                break
    return found


def open_notification_settings(name: str) -> tuple[bool, str]:
    """打开某个浏览器的通知设置页；name 传 "system" 打开 Windows 通知设置。"""
    if name == "system":
        return open_system_notifications()
    url = OPEN_PAGES.get(name)
    if not url:
        return False, f"不认识这个浏览器：{name}"
    exe = ""
    for browser, path in installed_browsers():
        if browser == name:
            exe = path
            break
    if not exe:
        return False, f"没找到 {name} 的安装位置（可能没装，或装在非默认目录）"
    try:
        subprocess.Popen([exe, url], creationflags=0x08000000, close_fds=True)
        return True, f"已用 {name} 打开通知设置：{url}"
    except OSError as exc:
        return False, f"打不开 {name}：{exc}"


def open_system_notifications() -> tuple[bool, str]:
    try:
        os.startfile(SYSTEM_PAGE)  # type: ignore[attr-defined]
        return True, "已打开 Windows 的「通知」设置页"
    except (OSError, AttributeError) as exc:
        return False, f"打不开系统设置：{exc}"


def settings_available() -> list[tuple[str, str]]:
    """给人看的选项：[(按钮文字, 传给 open_notification_settings 的名字)]。"""
    items = [(f"打开 {name} 的通知设置", name) for name, _path in installed_browsers()]
    items.append((SYSTEM_LABEL, "system"))
    return items
