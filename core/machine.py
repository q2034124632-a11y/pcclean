"""机器码：把激活码绑定到一台电脑上。

取两个相对稳定的硬件/系统标识：
1. HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid —— 系统安装时生成，重装系统才变；
2. C 盘卷序列号 —— 格式化才变。

两者拼接后取 SHA-256 前 12 位十六进制，作为给用户抄写的"机器码"。
不用网卡 MAC：现在笔记本 MAC 会随机化，用户换个 WLAN 就变，售后会被骂。
"""
from __future__ import annotations

import ctypes
import hashlib
import os
import sys

_MACHINE_CACHE: str | None = None


def _volume_serial(drive: str = "C:\\") -> str:
    if not sys.platform.startswith("win"):
        return ""
    try:
        serial = ctypes.c_ulong(0)
        ok = ctypes.windll.kernel32.GetVolumeInformationW(
            ctypes.c_wchar_p(drive),
            None,
            0,
            ctypes.byref(serial),
            None,
            None,
            None,
            0,
        )
        if not ok:
            return ""
        return f"{serial.value:08X}"
    except Exception:
        return ""


def _machine_guid() -> str:
    if not sys.platform.startswith("win"):
        return ""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Cryptography",
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            value, _ = winreg.QueryValueEx(key, "MachineGuid")
            return str(value)
    except Exception:
        return ""


def machine_id() -> str:
    """12 位大写十六进制机器码，例如 3F7A9C2B1D4E。"""
    global _MACHINE_CACHE
    if _MACHINE_CACHE:
        return _MACHINE_CACHE

    guid = _machine_guid()
    serial = _volume_serial()
    if not guid and not serial:
        # 极端兜底：用主机名 + 用户名，至少不会崩，但会随改名而变。
        raw = f"{os.environ.get('COMPUTERNAME', '?')}|{os.environ.get('USERNAME', '?')}"
    else:
        raw = f"{guid}|{serial}"
    _MACHINE_CACHE = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12].upper()
    return _MACHINE_CACHE


def machine_id_grouped() -> str:
    """每 4 位一组，方便用户读给客服：3F7A-9C2B-1D4E。"""
    m = machine_id()
    return "-".join(m[i : i + 4] for i in range(0, len(m), 4))
