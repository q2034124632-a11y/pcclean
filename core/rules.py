"""清理规则表。

每条规则明确声明：清理哪个目录、清什么、风险多高、是否需要管理员。
扫描器只认规则，不做任何"自由发挥"，这样任何一次误删都可以回溯到具体规则。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Tuple

RISK_LOW = "low"
RISK_MEDIUM = "medium"
RISK_HIGH = "high"

RISK_LABEL = {RISK_LOW: "低", RISK_MEDIUM: "中", RISK_HIGH: "高"}

CAT_SYSTEM = "系统垃圾"
CAT_BROWSER = "浏览器缓存"
CAT_SOCIAL = "社交软件"
CAT_RISKY = "高风险项"


@dataclass(frozen=True)
class Rule:
    id: str
    name: str
    category: str
    risk: str
    mode: str  # contents=清空目录内容 / files=删除匹配文件 / recyclebin=清空回收站
    paths: Tuple[str, ...]
    patterns: Tuple[str, ...] = ("*",)
    min_age_days: int = 0
    default_on: bool = True
    requires_admin: bool = False
    note: str = ""
    # 运行时补充：该规则命中的目录里，允许被清空的最大字节数不做限制，
    # 但单个条目超过 8GB 时会强制二次确认（见 cleaner）。
    big_item_warn_bytes: int = 8 * 1024 ** 3
    # True 表示免费版/试用期外不可用，需要激活专业版。
    pro_only: bool = False


DEFAULT_RULES: Tuple[Rule, ...] = (
    # ---------------- 系统垃圾 ----------------
    Rule(
        id="user_temp",
        name="用户临时文件",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=("%TEMP%",),
        note="安装包、程序运行时的临时文件，可安全清理；正在使用的文件会自动跳过。",
    ),
    Rule(
        id="win_temp",
        name="系统临时文件",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=(r"%WINDIR%\Temp",),
        requires_admin=True,
        note="Windows 自身产生的临时文件。",
    ),
    Rule(
        id="update_download",
        name="Windows 更新缓存",
        category=CAT_SYSTEM,
        risk=RISK_MEDIUM,
        mode="contents",
        paths=(r"%WINDIR%\SoftwareDistribution\Download",),
        requires_admin=True,
        note="更新安装包缓存，清理后不影响已安装的更新；建议先暂停 Windows Update。",
    ),
    Rule(
        id="delivery_opt",
        name="传递优化缓存",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=(
            r"%WINDIR%\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization",
        ),
        requires_admin=True,
        note="Windows 更新分发用的 P2P 缓存。",
    ),
    Rule(
        id="inet_cache",
        name="系统网络缓存",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=(r"%LOCALAPPDATA%\Microsoft\Windows\INetCache",),
        note="IE/系统组件下载缓存。",
    ),
    Rule(
        id="crash_dumps",
        name="崩溃转储",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=(r"%LOCALAPPDATA%\CrashDumps",),
        note="程序崩溃时生成的 dump 文件，动辄几百 MB。",
    ),
    Rule(
        id="minidump",
        name="系统小型转储",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="contents",
        paths=(r"%WINDIR%\Minidump",),
        requires_admin=True,
        note="蓝屏时生成的 dmp 文件。",
    ),
    Rule(
        id="memory_dmp",
        name="完整内存转储",
        category=CAT_SYSTEM,
        risk=RISK_MEDIUM,
        mode="files",
        paths=(r"%WINDIR%",),
        patterns=("MEMORY.DMP",),
        requires_admin=True,
        default_on=False,
        pro_only=True,
        note="蓝屏完整转储，可能和内存一样大，仅在确认不排查问题时清理。",
    ),
    Rule(
        id="system_logs",
        name="系统日志文件",
        category=CAT_SYSTEM,
        risk=RISK_MEDIUM,
        mode="contents",
        paths=(r"%WINDIR%\Logs",),
        requires_admin=True,
        note="CBS、DISM 等日志，排障时会用到。",
    ),
    Rule(
        id="thumb_cache",
        name="缩略图/图标缓存",
        category=CAT_SYSTEM,
        risk=RISK_LOW,
        mode="files",
        paths=(r"%LOCALAPPDATA%\Microsoft\Windows\Explorer",),
        patterns=("thumbcache_*.db", "iconcache_*.db"),
        note="清理后首次打开文件夹会重新生成缩略图，稍慢。",
    ),
    Rule(
        id="prefetch",
        name="预读取文件",
        category=CAT_SYSTEM,
        risk=RISK_MEDIUM,
        mode="files",
        paths=(r"%WINDIR%\Prefetch",),
        patterns=("*.pf",),
        requires_admin=True,
        default_on=False,
        note="清理后前几次启动会略慢，一般不建议普通用户清。",
    ),
    # ---------------- 浏览器 ----------------
    Rule(
        id="chrome_cache",
        name="Chrome 缓存",
        category=CAT_BROWSER,
        risk=RISK_LOW,
        mode="contents",
        paths=(
            r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Cache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Code Cache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\*\GPUCache",
            r"%LOCALAPPDATA%\Google\Chrome\User Data\*\Service Worker\CacheStorage",
        ),
        note="只清缓存，不动书签、密码、历史记录。",
    ),
    Rule(
        id="edge_cache",
        name="Edge 缓存",
        category=CAT_BROWSER,
        risk=RISK_LOW,
        mode="contents",
        paths=(
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Cache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Code Cache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\GPUCache",
            r"%LOCALAPPDATA%\Microsoft\Edge\User Data\*\Service Worker\CacheStorage",
        ),
        note="只清缓存，不动收藏夹和登录状态。",
    ),
    Rule(
        id="firefox_cache",
        name="Firefox 缓存",
        category=CAT_BROWSER,
        risk=RISK_LOW,
        mode="contents",
        paths=(r"%LOCALAPPDATA%\Mozilla\Firefox\Profiles\*\cache2",),
        note="只清 cache2 目录。",
    ),
    # ---------------- 社交软件（默认关闭，避免误删聊天记录） ----------------
    Rule(
        id="wechat_cache",
        name="微信缓存（不含聊天记录）",
        category=CAT_SOCIAL,
        risk=RISK_MEDIUM,
        mode="contents",
        paths=(r"%USERPROFILE%\Documents\WeChat Files\*\FileStorage\Cache",),
        default_on=False,
        pro_only=True,
        note="仅 FileStorage\\Cache，不动 File/Video/Image 里的聊天文件；微信 4.x 用下面的「微信 4.x 缓存」。",
    ),
    Rule(
        id="wechat4_cache",
        name="微信 4.x 缓存（不含聊天记录）",
        category=CAT_SOCIAL,
        risk=RISK_MEDIUM,
        mode="contents",
        paths=(
            r"%USERPROFILE%\Documents\xwechat_files\*\cache",
            r"%USERPROFILE%\Documents\xwechat_files\*\temp",
        ),
        default_on=False,
        pro_only=True,
        note="只清 4.x 的 cache/temp 两个缓存目录（实测在 文档\\xwechat_files\\<账号>\\ 下）；"
        "msg\\attach、msg\\video、msg\\file 里的聊天文件一律不动。",
    ),
    # ---------------- 高风险 ----------------
    Rule(
        id="recycle_bin",
        name="清空回收站",
        category=CAT_RISKY,
        risk=RISK_HIGH,
        mode="recyclebin",
        paths=(),
        default_on=False,
        pro_only=True,
        note="回收站里的文件会被永久删除，不进入隔离区，无法还原。",
    ),
    Rule(
        id="windows_old",
        name="旧系统备份 Windows.old",
        category=CAT_RISKY,
        risk=RISK_HIGH,
        mode="contents",
        paths=(r"%SystemDrive%\Windows.old",),
        requires_admin=True,
        default_on=False,
        pro_only=True,
        note="升级前的旧系统，通常 10~30GB。删除后无法回退到旧版本，且需要先取得目录所有权。",
    ),
)

RULES_BY_ID = {r.id: r for r in DEFAULT_RULES}


def get_rule(rule_id: str) -> Rule | None:
    return RULES_BY_ID.get(rule_id)

