"""版本号只有这一个来源：界面、更新检查、安装包都从这里读，避免各写各的。"""

from __future__ import annotations

import os
import sys
import time

# 语义化版本：主.次.修订；升「次」= 加了功能，升「修订」= 只修 bug
__version__ = "1.1.0"

APP_NAME = "PCClean"
APP_TITLE = "PCClean · 电脑清理"
CHANGELOG = "docs/CHANGELOG.md"


def version_text() -> str:
    return __version__


def build_date() -> str:
    """打包时冻结的文件取修改时间；源码运行时取 app.py 的修改时间。"""
    base = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidates = [os.path.join(base, "app.py"), sys.executable]
    for path in candidates:
        try:
            stamp = os.path.getmtime(path)
        except OSError:
            continue
        return time.strftime("%Y-%m-%d", time.localtime(stamp))
    return "未知"


def platform_text() -> str:
    """Win11 的 major 仍然是 10，按 build 号判断才准。"""
    try:
        info = sys.getwindowsversion()
    except AttributeError:
        return sys.platform
    name = "Windows 11" if info.build >= 22000 else "Windows 10"
    return f"{name}.{info.build}"
