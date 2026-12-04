# -*- coding: utf-8 -*-
"""弹窗诊断：这个弹窗是谁弹的？

广告弹窗有一大半根本不在"启动项"里——是某个常驻程序自己弹的（托盘、更新器、
网盘、输入法的"资讯"）。静态扫描找不出"谁在弹"，只能当场抓住它：
把那个窗口拿到前台，我们顺着窗口句柄问出进程路径，再回头比对启动项/任务/服务，
告诉用户"这是哪个程序、属于哪一类、我们能不能处理、不能处理该去关哪个开关"。

只读：枚举窗口、读进程路径，不注入、不挂钩子、不结束任何进程。
"""
from __future__ import annotations

import ctypes
import ctypes.wintypes as wt
import os
import sys

user32 = ctypes.WinDLL("user32", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
GW_OWNER = 4


class Window:
    __slots__ = ("handle", "title", "class_name", "pid", "exe", "path")

    def __init__(self, handle: int, title: str, class_name: str, pid: int,
                 exe: str, path: str) -> None:
        self.handle = handle
        self.title = title
        self.class_name = class_name
        self.pid = pid
        self.exe = exe
        self.path = path

    def __repr__(self) -> str:  # pragma: no cover - 调试用
        return f"<Window {self.exe}({self.pid}) {self.title!r}>"

    @property
    def folder(self) -> str:
        return os.path.dirname(self.path) if self.path else ""


def _window_text(hwnd: int) -> str:
    length = user32.GetWindowTextLengthW(hwnd)
    if length <= 0:
        return ""
    buf = ctypes.create_unicode_buffer(length + 1)
    user32.GetWindowTextW(hwnd, buf, length + 1)
    return buf.value


def _class_name(hwnd: int) -> str:
    buf = ctypes.create_unicode_buffer(256)
    user32.GetClassNameW(hwnd, buf, 256)
    return buf.value


def process_path(pid: int) -> str:
    """按 PID 拿可执行文件完整路径；拿不到返回空串（不抛异常）。"""
    if not pid:
        return ""
    handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
    if not handle:
        return ""
    try:
        size = wt.DWORD(4096)
        buf = ctypes.create_unicode_buffer(size.value)
        if kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return buf.value
        return ""
    finally:
        kernel32.CloseHandle(handle)


def exe_name(path: str) -> str:
    return os.path.basename(path) if path else ""


def _pid_of(hwnd: int) -> int:
    pid = wt.DWORD(0)
    user32.GetWindowThreadProcessId(hwnd, ctypes.byref(pid))
    return int(pid.value)


def _make(hwnd: int) -> Window:
    pid = _pid_of(hwnd)
    path = process_path(pid)
    return Window(hwnd, _window_text(hwnd), _class_name(hwnd), pid, exe_name(path), path)


def list_windows(visible_only: bool = True, with_title_only: bool = True) -> list[Window]:
    """枚举顶层窗口。有标题的才算候选，避免几百个不可见的工具窗口。"""
    found: list[Window] = []

    @ctypes.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def _callback(hwnd, _lparam):  # noqa: ANN001 - ctypes 回调签名
        if visible_only and not user32.IsWindowVisible(hwnd):
            return True
        if user32.GetWindow(hwnd, GW_OWNER):
            return True  # 子对话框/拥有者窗口跳过
        if with_title_only and not _window_text(hwnd).strip():
            return True
        found.append(_make(hwnd))
        return True

    user32.EnumWindows(_callback, 0)
    return found


def foreground_window() -> Window | None:
    hwnd = user32.GetForegroundWindow()
    if not hwnd:
        return None
    return _make(hwnd)


def find_by_pid(windows: list[Window], pid: int) -> list[Window]:
    return [w for w in windows if w.pid == pid]


# Windows 的通知（toast）不是浏览器画的窗口，是外壳进程画的——所以"抓到浏览器"
# 根本抓不到，抓到的是下面这些宿主进程。
TOAST_HOST_EXES = ("shellexperiencehost.exe", "shellhost.exe", "systemsettings.exe", "notificationui.exe")
TOAST_HOST_CLASSES = (
    "windows.ui.core.corewindow",
    "toastchildwindow",
    "windows.ui.composition.desktopwindowcontentbridge",
)


def is_toast_host(win: Window | None) -> bool:
    if win is None:
        return False
    exe = (getattr(win, "exe", "") or "").lower()
    klass = (getattr(win, "class_name", "") or "").lower()
    if exe in TOAST_HOST_EXES:
        return True
    return any(token in klass for token in TOAST_HOST_CLASSES)


def list_candidate_windows(limit: int = 80) -> list[Window]:
    """给"手动选窗口"用的候选：有标题的，以及通知外壳画的窗口。"""
    out: list[Window] = []
    for win in list_windows(visible_only=True, with_title_only=False):
        if not win.title.strip() and not is_toast_host(win):
            continue
        out.append(win)
        if len(out) >= limit:
            break
    return out


def describe_window_for_picker(win: Window) -> str:
    """选择框里的一行：标题 + 进程 + PID。"""
    title = win.title.strip() or f"（无标题，窗口类 {win.class_name or '未知'}）"
    return f"{title}  —  {win.exe or '未知进程'}({win.pid})"


def own_exe_names() -> tuple[str, ...]:
    """本工具自己的 exe 名（打包后是 PCClean.exe，源码运行是 python.exe）。"""
    names = []
    for path in (sys.executable, sys.argv[0] if sys.argv else ""):
        name = os.path.basename(path or "").lower()
        if name:
            names.append(name)
    return tuple(dict.fromkeys(names))


def is_self(win: Window | None) -> bool:
    """诊断抓到的是不是本工具自己的窗口。

    用户点完按钮后如果没把弹窗切到最前，3 秒后前台就是我们自己——
    这时候说"这是 PCClean 自己"，绝不能再"打开它的设置"把本工具又拉起来一个。
    """
    if win is None:
        return False
    if win.pid == os.getpid():
        return True
    return bool(win.exe and win.exe.lower() in own_exe_names())


def _haystacks(entries) -> list[tuple[str, str]]:
    """把启动项/任务/服务整理成 (标签, 可搜索文本)。entries 是任意带命令文本的对象。"""
    out: list[tuple[str, str]] = []
    for entry in entries:
        label = getattr(entry, "name", "") or getattr(entry, "title", "")
        text = getattr(entry, "command", "") or getattr(entry, "detail", "")
        location = getattr(entry, "location", "")
        out.append((f"{label}（{location}）" if location else label, f"{label} {text} {location}"))
    return out


def match_sources(win: Window, entries) -> list[str]:
    """看这个进程是不是出自我们扫到的某个启动点/任务/服务。

    只做"包含匹配"，认不出就老实返回空——宁可不猜，也不要指错人。
    """
    if not win.exe:
        return []
    needle = win.exe.lower()
    hits = []
    for label, text in _haystacks(entries):
        if needle in text.lower():
            hits.append(label)
    return hits


BROWSERS = ("msedge.exe", "chrome.exe", "firefox.exe", "360se.exe", "360chrome.exe", "qqbrowser.exe", "sogouexplorer.exe")

# 常见"自己弹广告"的软件：认出名字就给一条具体的关闭路径，认不出就不编。
KNOWN_SETTINGS: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("thunder.exe", "迅雷"), "迅雷",
     "主界面右上角「设置」→ 基本设置 → 取消「显示迅雷资讯」「下载完成后弹出提示」；"
     "会员中心里的推送也一并关掉。"),
    (("qq.exe", "qqnt.exe"), "QQ",
     "设置 → 基本设置 → 权限设置/消息通知 → 关闭「腾讯网迷你版」「今日看点」的开启。"),
    (("weixin.exe", "wechat.exe"), "微信",
     "设置 → 通用 → 关闭「订阅号消息提醒」；广告主要在聊天列表里的「服务号/公众号」推送。"),
    (("wps.exe", "wpscloudsvr.exe"), "WPS Office",
     "左上角「WPS Office」→ 设置 → 订阅与推送，关闭「推送通知」；"
     "再到「配置工具」→ 高级 → 关闭「WPS 热点/广告」。"),
    (("baidunetdisk.exe",), "百度网盘",
     "设置 → 基本设置 → 关闭「资讯推荐」「桌面右下角弹窗」；"
     "「传输」页里的完成提示也关掉。"),
    (("efanapp.exe", "efanhelper.exe"), "饿饭加速器",
     "设置 → 通用/消息通知 → 关闭「活动推荐」「开屏广告」；"
     "这类加速器的弹窗常由后台服务拉起，关了设置仍可能回来，最省事是卸载。"),
    (("sogou", "sgtool.exe", "sogouinput"), "搜狗输入法",
     "右键输入法状态栏 → 属性设置 → 高级 → 关闭「资讯」「皮肤推荐」「热点」。"),
    (("360se.exe", "360safe.exe", "360tray.exe"), "360 系列",
     "设置 → 弹窗设置 → 全部关闭；「安全防护中心」→ 弹窗拦截里也能看到是谁弹的。"),
    (("kingsoft", "kxescore.exe", "kxetray.exe"), "金山毒霸/金山安全",
     "设置 → 常规 → 关闭「推荐」「资讯」；界面右上角菜单里有「弹窗设置」。"),
    (("doubao.exe",), "豆包",
     "设置 → 通知与提醒 → 关闭「活动推送」「桌面助手推荐」。"),
)

# 认不出具体软件时，给通用路径，不假装知道
GENERIC_HINT = (
    "先按上面的路径找到这个软件的文件夹，双击主程序打开它，在「设置 / 偏好设置 / 选项」里找"
    "「消息通知」「推荐」「资讯」「热点」「桌面助手」这类开关，全部关掉。\n"
    "如果软件设置里根本没有这个开关，说明它是靠服务或驱动弹的——那就用「软件管理」卸载它，"
    "别为了一个弹窗去改系统文件。"
)


def looks_like_browser(win: Window) -> bool:
    name = (win.exe or "").lower()
    return any(name == b or name.startswith(b.split(".")[0]) for b in BROWSERS)


def settings_hint(win: Window) -> tuple[str, str]:
    """返回 (软件名, 具体关闭路径)；认不出返回 ("", "")。"""
    hay = f"{win.exe} {win.title} {win.path}".lower()
    for tokens, name, hint in KNOWN_SETTINGS:
        if any(token in hay for token in tokens):
            return name, hint
    return "", ""


def is_service_entry(entry) -> bool:
    return getattr(entry, "source", "") == "service" or "services" in str(getattr(entry, "location", "")).lower()


def why_cannot_disable(win: Window | None, sources: list, is_admin: bool = False) -> list[str]:
    """如实说明"为什么我们不能替你把弹窗关掉"。返回若干条原因，可能为空。"""
    if win is None:
        return ["没抓到窗口，无法判断。"]
    reasons: list[str] = []
    hits = [e for e in sources if win.exe and win.exe.lower() in _haystack(e).lower()]
    if looks_like_browser(win):
        reasons.append(
            "这是浏览器弹的网页通知，不是本机程序的窗口——删启动项、卸软件都不影响它，"
            "只能在浏览器里禁止网站通知。"
        )
    if any(is_service_entry(e) for e in hits):
        reasons.append(
            "它由系统服务拉起（服务不算启动项），我们改的是注册表和任务，动不了服务；"
            "而且很多软件的设置开关会被它自己的服务又改回来。"
        )
    if not hits and not looks_like_browser(win):
        reasons.append(
            "它不在启动项/计划任务/启动文件夹里，是软件主程序运行时自己创建的窗口——"
            "工具能删的是“开机让它起来的东西”，删不掉“程序自己决定弹什么”。"
        )
    if not is_admin and win.path and ("\\program files" in win.path.lower() or "\\windows\\" in win.path.lower()):
        reasons.append("它装在受保护目录，当前不是管理员，连它的配置文件都改不了，更别说改它的行为。")
    if not reasons:
        reasons.append(
            "即使我们知道它从哪起来，弹窗也是这个程序自己画的——"
            "能替你做的是“不让它开机自启”，不是“替它点掉广告开关”。"
        )
    return reasons


def launch_target(win: Window) -> str:
    """能用来打开这个软件界面的路径；读不到或就是本工具自己，返回空串。"""
    if win is None or is_self(win):
        return ""
    if win.path and os.path.isfile(win.path):
        return win.path
    return ""


def describe_settings(win: Window | None) -> str:
    """“去哪儿关”的说明（给按钮旁边显示）。"""
    if win is None:
        return "先诊断出是哪个窗口，再谈去哪儿关。"
    if looks_like_browser(win):
        return (
            "浏览器里关：地址栏输入 edge://settings/content/notifications（Chrome 是 chrome://settings/content/notifications），"
            "把「允许发送通知」的网站全部删掉/改成阻止。"
        )
    name, hint = settings_hint(win)
    if hint:
        return f"{name}：{hint}"
    return GENERIC_HINT


def _haystack(entry) -> str:
    label = getattr(entry, "name", "") or getattr(entry, "title", "")
    text = getattr(entry, "command", "") or getattr(entry, "detail", "")
    location = getattr(entry, "location", "")
    return f"{label} {text} {location}"


def describe(win: Window | None, sources: list, is_admin: bool = False) -> str:
    """给用户看的一段话：是谁、能不能处理、为什么关不了、去哪儿自己关。"""
    if win is None:
        return "没抓到窗口。弹窗可能已经关了，或者它不在前台——点「开始诊断」后 3 秒内把弹窗切到最前面。"
    if is_toast_host(win):
        return (
            f"抓到的是 Windows 通知（toast）的宿主进程 {win.exe}，不是浏览器本身。\n\n"
            "原因：浏览器弹的“网页通知”不是浏览器画的窗口，而是把内容交给 Windows 外壳\n"
            "（ShellExperienceHost）画在屏幕右下角。所以按窗口找进程，永远只能找到外壳，找不到 Edge/Chrome。\n\n"
            "这类广告的正确关法（在浏览器里，不在本工具里）：\n"
            "  · Edge：地址栏输入 edge://settings/content/notifications → 把允许的网站全删/改成阻止；\n"
            "  · Chrome：chrome://settings/content/notifications 同样处理；\n"
            "  · 想留着部分网站通知：只删不认识的域名，常见可疑域名带 .top/.xyz/.cc 或一长串随机字符。\n\n"
            "另外系统设置里也能整体关掉：设置 → 系统 → 通知 → 关闭「获取来自应用和其他发送者的通知」。\n"
            "（本工具只做诊断：告诉你“这是网页通知”，不替你去点浏览器的开关。）"
        )
    if is_self(win):
        return (
            "抓到的是**本工具自己的窗口**，不是广告弹窗。\n\n"
            "原因：点「诊断弹窗」之后，要在 3 秒倒计时里把目标弹窗切到最前面；\n"
            "如果没切，3 秒后前台还是 PCClean，抓到的自然就是它自己。\n\n"
            "正确做法：\n"
            "  1. 先让广告弹窗出现在屏幕上（别关）；\n"
            "  2. 回到 PCClean 点「诊断弹窗」，然后**立刻点一下那个广告弹窗**；\n"
            "  3. 3 秒后结果就是广告的进程。\n\n"
            "如果广告已经关了，就等它下次弹出来再点——这款工具不常驻、不拦截，只能当场抓。"
        )
    lines = [
        f"进程：{win.exe or '（读不到名字）'}（PID {win.pid}）",
        f"窗口标题：{win.title or '（无标题）'}",
        f"路径：{win.path or '（读不到路径，通常是被保护的系统进程或权限不足）'}",
    ]
    hits = match_sources(win, sources)
    if hits:
        lines.append("")
        lines.append("它是这些启动点/任务/服务里的东西：")
        lines.extend("  · " + h for h in hits[:8])
        lines.append("")
        lines.append("处理办法：到「启动项管理」里关掉对应那一项，重启后再看还弹不弹。")
    lines.append("")
    lines.append("为什么我们不能替你关掉：")
    lines.extend("  · " + r for r in why_cannot_disable(win, sources, is_admin))
    lines.append("")
    lines.append("你自己去哪儿关：")
    lines.append(describe_settings(win))
    if win.folder:
        lines.append("")
        lines.append(f"所在文件夹：{win.folder}")
    return "\n".join(lines)
