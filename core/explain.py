"""把一条清理规则翻译成普通人看得懂的四句话。

界面上的"风险：中"对普通用户没有意义，他们真正想知道的是：
这是什么？为什么能清？清完会怎样？万一清错了怎么救回来？

这里不改规则表（rules.py 只管"清哪里"），只做一层解释，避免两处文案打架。
"""
from __future__ import annotations

from typing import Dict

from .rules import RISK_HIGH, RISK_LOW, RISK_MEDIUM, Rule

# 少数规则的默认模板讲不清楚，单独写。键是 rule.id。
_OVERRIDES: Dict[str, Dict[str, str]] = {
    "update_download": {
        "what": "Windows 更新安装包的下载缓存，更新装好后这些包就没用了。",
        "why": "系统自己也会定期清理，清掉不影响已经装好的更新。",
        "after": "不会影响已安装的更新。如果正在下载或安装更新，清理会打断它，建议先暂停更新。",
    },
    "delivery_opt": {
        "what": "Windows 更新用的 P2P 分发缓存（你帮别人存了一份更新包）。",
        "why": "这是分发加速用的副本，清掉不影响已装好的更新。",
        "after": "只影响 P2P 分发，之后系统需要时会重新下载。",
    },
    "inet_cache": {
        "what": "IE 和系统组件共用的网页/安装包下载缓存。",
        "why": "纯缓存，系统组件需要时会重新下载。",
        "after": "首次用到对应组件时会稍慢一点，之后恢复正常。",
    },
    "crash_dumps": {
        "what": "程序崩溃时自动生成的转储文件，单个常有几百 MB。",
        "why": "只有开发者在排查崩溃时才需要，普通用户留着没用。",
        "after": "清掉后就无法再分析这次崩溃的原因。已经崩溃过的程序不受影响。",
    },
    "minidump": {
        "what": "蓝屏时生成的小型转储文件。",
        "why": "用于事后分析蓝屏原因，普通用户基本不会用到。",
        "after": "清掉后无法再分析这次蓝屏。系统已恢复正常的话没有影响。",
    },
    "memory_dmp": {
        "what": "蓝屏时生成的完整内存转储，大小可能接近你的物理内存。",
        "why": "只有专业排障才会用，占地方非常大。",
        "after": "清掉后无法再分析这次蓝屏；如果机器还在频繁蓝屏，建议先别清。",
    },
    "system_logs": {
        "what": "Windows 组件（CBS、DISM 等）的运行日志。",
        "why": "系统排障和修复时才会看，平时只占空间。",
        "after": "不影响系统运行；如果之后要找技术人员排障，日志可能不在了。",
    },
    "thumb_cache": {
        "what": "资源管理器为图片/视频生成的缩略图缓存。",
        "why": "纯缓存，删掉后系统会按需重新生成。",
        "after": "第一次打开图片多的文件夹会稍慢，缩略图会重新生成。",
    },
    "prefetch": {
        "what": "Windows 记录的程序启动信息，用来加快常用程序的启动。",
        "why": "系统会重新学习，删掉不会损坏任何程序。",
        "after": "清完后的前几次开机和启动程序会稍慢，之后自动恢复。",
    },
    "chrome_cache": {
        "what": "Chrome 的网页缓存、图片缓存和代码缓存。",
        "why": "缓存只是让网页打开更快，删掉不影响账号和收藏。",
        "after": "只清缓存，不动书签、密码、历史记录和登录状态；常用网站第一次打开会稍慢。",
    },
    "edge_cache": {
        "what": "Edge 的网页缓存、图片缓存和代码缓存。",
        "why": "缓存只是让网页打开更快，删掉不影响账号和收藏。",
        "after": "只清缓存，不动收藏夹、密码和登录状态；常用网站第一次打开会稍慢。",
    },
    "firefox_cache": {
        "what": "Firefox 的 cache2 缓存目录。",
        "why": "纯缓存，删掉不影响书签、密码和登录状态。",
        "after": "只清 cache2 目录，常用网站第一次打开会稍慢。",
    },
    "wechat_cache": {
        "what": "旧版微信（3.x）的图片/视频缩略图缓存。",
        "why": "只是聊天里图片视频的预览副本，原件在 FileStorage 里。",
        "after": "聊天记录、文件、图片原件都不动；下次翻聊天记录时会重新下载缩略图。",
    },
    "wechat4_cache": {
        "what": "微信 4.x 的 cache / temp 目录（缩略图和临时文件）。",
        "why": "只是预览缓存和临时文件，聊天记录和收到的文件不在里面。",
        "after": "聊天记录、msg 目录里的图片视频原件都不动；下次翻聊天时会重新生成缩略图。",
    },
    "recycle_bin": {
        "what": "回收站里的所有内容。",
        "why": "回收站本来就是「待删除」区，清空才能真正释放空间。",
        "after": "回收站里的东西会被永久删除，清完无法还原——这一步不走隔离区。",
        "restore": "无法还原。清之前请先打开回收站看一眼，确认没有还要的东西。",
    },
    "windows_old": {
        "what": "系统升级时留下的旧版本目录，能让你回退到上一个 Windows 版本。",
        "why": "升级满 10 天后 Windows 自己也会删掉它，占的空间通常有好几 GB。",
        "after": "清掉后就不能再回退到旧系统了；需要管理员权限并取得目录所有权。",
        "restore": "不可还原（文件被系统锁定，进不了隔离区）。",
    },
}

_WHY_BY_RISK = {
    RISK_LOW: "这类文件是程序自己产生的缓存/临时文件，删掉不会影响程序和你的个人文件。",
    RISK_MEDIUM: "这类文件删掉一般没事，但排障时可能会用到，建议确认后再清。",
    RISK_HIGH: "这类文件删掉可能影响系统功能（如回退、排障），请确认后再清。",
}

_AFTER_DEFAULT = "下次用到时会自动重新生成，不影响程序正常使用。"
_RESTORE_DEFAULT = (
    "清理时文件会先移进隔离区，点「还原上次」可以原样恢复；"
    "只有在「清空隔离区」之后才真正不可恢复。"
)


def explain(rule: Rule) -> Dict[str, str]:
    """返回四个字段：what / why / after / restore。"""
    text = {
        "what": rule.note or rule.name,
        "why": _WHY_BY_RISK.get(rule.risk, _WHY_BY_RISK[RISK_MEDIUM]),
        "after": _AFTER_DEFAULT,
        "restore": _RESTORE_DEFAULT,
    }
    text.update(_OVERRIDES.get(rule.id, {}))
    # 任何一条都不允许出现空字段，界面会把空白当成"没写清楚"
    for key in ("what", "why", "after", "restore"):
        if not text[key].strip():
            text[key] = _RESTORE_DEFAULT if key == "restore" else rule.name
    return text


def explain_text(rule: Rule) -> str:
    """纯文本版本，给命令行和测试用。"""
    e = explain(rule)
    return "\n".join(
        (
            f"这是什么：{e['what']}",
            f"为什么能清：{e['why']}",
            f"清完会怎样：{e['after']}",
            f"清错了怎么办：{e['restore']}",
        )
    )


def all_explained() -> Dict[str, Dict[str, str]]:
    """调试用：一次性拿到全部规则的解释。"""
    from .rules import DEFAULT_RULES

    return {rule.id: explain(rule) for rule in DEFAULT_RULES}
