"""启动项管理：全部列出来，能关掉，也能关回来。

和「广告弹窗排查」的分工：
- `core/adware.py` 只回答"这条像不像流氓"，修的时候也是删。
- 这里回答"我开机到底跑了哪些东西"，并且**一律先备份再禁用**，随时能恢复。

覆盖三个来源：
1. 注册表 Run / RunOnce（HKCU、HKLM 的 64 位与 32 位视图）
2. 启动文件夹（当前用户 + 所有用户）
3. 计划任务里带"登录时"或"开机时"触发器的任务

禁用方式：
- 注册表项：把"名字/数据/类型"记进备份清单，再删掉这个值。
- 启动文件夹：把快捷方式挪进备份目录。
- 计划任务：用 `schtasks /Change /DISABLE` 停用（任务本身保留，可原地恢复）。

所有备份都写在数据目录的 `startup/disabled.json` 与 `startup/backup/<时间戳>/` 下。
"""

from __future__ import annotations

import json
import os
import re
import re
import shutil
import subprocess
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from . import adware, paths, winutil

try:  # pragma: no cover - 非 Windows 上只影响导入
    import winreg
except ImportError:  # pragma: no cover
    winreg = None


SOURCE_RUN = "run"
SOURCE_FOLDER = "startup_folder"
SOURCE_TASK = "task"
SOURCE_SERVICE = "service"
SOURCE_DEEP = "deep"

SOURCE_LABEL = {
    SOURCE_RUN: "注册表启动项",
    SOURCE_FOLDER: "启动文件夹",
    SOURCE_TASK: "登录/开机任务",
    SOURCE_SERVICE: "自动服务",
    SOURCE_DEEP: "深层启动点",
}

SOURCE_ORDER = {name: index for index, name in enumerate(SOURCE_LABEL)}

_RUN_SUBKEYS = (
    r"Software\Microsoft\Windows\CurrentVersion\Run",
    r"Software\Microsoft\Windows\CurrentVersion\RunOnce",
)

_LOGON_TRIGGERS = ("LogonTrigger", "BootTrigger")


@dataclass
class StartupItem:
    id: str
    name: str
    command: str
    source: str
    location: str
    enabled: bool = True
    detail: str = ""
    suspicious: bool = False
    can_toggle: bool = True
    delayed: bool = False
    system: bool = False

    @property
    def source_label(self) -> str:
        return SOURCE_LABEL.get(self.source, self.source)

    @property
    def status_text(self) -> str:
        if not self.can_toggle:
            if self.source == SOURCE_DEEP:
                return "只读"
            if self.source == SOURCE_SERVICE:
                return "系统组件" if self.system else "需管理员"
            return "只读"
        if self.source == SOURCE_SERVICE:
            if not self.enabled:
                return "已改手动"
            return "自动(延迟)" if self.delayed else "自动"
        return "已启用" if self.enabled else "已关闭"


# ---------------------------------------------------------------------------
# 「这一项是干什么的」：按名字和命令猜，猜不到就老实说不知道
# ---------------------------------------------------------------------------

_PURPOSE_RULES = (
    # 顺序有讲究：先判"清理命令"，否则带 OneDrive/CloudDrive 路径的清理项会被当成网盘
    (r"del /q|rmdir /s /q|cached update|安装包缓存", "软件自己的清理命令：装完或升级后删安装包缓存，跑一次就失效"),
    (r"cleanup|clean ?up|清理", "清理 / 维护组件：开机时清掉旧版本残留，跑完即失效"),
    (r"onedrive|dropbox|google ?drive|坚果云|nutstore", "云盘同步：开机自动同步文件、检查更新"),
    (r"baidu.*netdisk|baiduyundetect|yun_?detect|aliyundrive|阿里云盘|quark|clouddrive|夸克|thunder|迅雷", "网盘 / 下载工具：开机驻留，接收下载链接和同步任务"),
    (r"weixin|wechat|\\\\qq\\\\|qq\\.exe|tim\\.exe|dingtalk|钉钉|feishu|lark|飞书", "聊天工具：开机自动登录，接收消息"),
    (r"sogou|baidu.*pinyin|qqpinyin|输入法|\\bime\\b", "输入法：开机加载词库和皮肤，关掉可能打不出字，不建议关"),
    (r"360|kingsoft|kxetray|kxescore|huorong|火绒|qqpcmgr|avast|avg|kaspersky|eset|mcafee|norton|bitdefender", "安全软件：开机加载实时防护，关掉会降低防护，建议留着"),
    (r"edgeupdate|officepush|updater|update ?service|update ?binary|upgrade|自动更新", "自动更新：定时检查新版本；关掉不会坏，只是不自动更新"),
    (r"nvcontainer|nvidia|amd|radeon|igfx|intel.*graphics|显卡", "显卡驱动组件：提供显示和游戏相关能力，一般别关"),
    (r"realtek|audio|dolby|waves|声卡", "声卡 / 音频驱动：管声音输出，一般别关"),
    (r"defender|securityhealth|mpssvc|firewall|防火墙", "系统安全：Windows 自带的防护或安全中心"),
    (r"steam|epic|wegame|battle\\.net|origin|uplay|游戏", "游戏平台：开机启动客户端，接收更新和好友消息"),
    (r"officeplus|\\\\office|wps|wpscloud", "办公软件组件：插件或托盘，关掉一般不影响打开文档"),
    (r"control ?center|电竞控制台|unwill|oem|机械革命", "厂商控制台：风扇、性能模式相关的后台服务"),
    (r"vpn|letsvpn|clash|v2ray|shadowsocks", "代理 / VPN 客户端：开机驻留或自动连接"),
    (r"doubao|豆包|chatgpt|copilot", "AI 助手客户端：托盘驻留，接收消息和更新"),
    (r"msedge|chrome|firefox|browser|浏览器", "浏览器：登录后自动打开并恢复上次会话"),
)

_PURPOSE_FALLBACK = {
    SOURCE_RUN: "随登录启动的程序：作者没写说明，看下面的命令和路径判断是不是你装的",
    SOURCE_FOLDER: "启动文件夹里的快捷方式：它指向的程序会在登录后自动打开",
    SOURCE_TASK: "登录或开机时触发的计划任务：一般由安装程序创建，用来做更新或初始化",
    SOURCE_SERVICE: "后台服务：开机常驻，给某个软件提供后台能力（不是窗口程序）",
    SOURCE_DEEP: "系统登录入口：这一项被改动通常意味着劫持，正常值见详情",
}


def purpose_of(item: "StartupItem") -> str:
    """返回「这一项是干什么的」一句话说明；认不出来就按来源给保守描述。"""
    haystack = ("%s %s" % (item.name, item.command)).lower()
    for pattern, text in _PURPOSE_RULES:
        if re.search(pattern, haystack):
            return text
    return _PURPOSE_FALLBACK.get(item.source, "这一项的作用未知")


# ---------------------------------------------------------------------------
# 备份清单
# ---------------------------------------------------------------------------


def _data_dir() -> str:
    return paths.data_dir("startup")


def backup_file() -> str:
    return os.path.join(_data_dir(), "disabled.json")


def load_backup() -> List[dict]:
    path = backup_file()
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return []
    items = data.get("items") if isinstance(data, dict) else None
    return [row for row in (items or []) if isinstance(row, dict) and row.get("id")]


def save_backup(items: List[dict]) -> None:
    path = backup_file()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    payload = {"version": 1, "saved_at": time.strftime("%Y-%m-%d %H:%M:%S"), "items": items}
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


def _record(item: StartupItem, **extra) -> dict:
    row = {
        "id": item.id,
        "name": item.name,
        "command": item.command,
        "source": item.source,
        "location": item.location,
        "disabled_at": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    row.update(extra)
    return row


def disabled_ids() -> set:
    return {row["id"] for row in load_backup()}


# ---------------------------------------------------------------------------
# 注册表
# ---------------------------------------------------------------------------


def _open_run_key(hive_name: str, subkey: str, view: int, writable: bool):
    if winreg is None:
        return None, None
    hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
    access = (winreg.KEY_READ | winreg.KEY_WRITE) if writable else winreg.KEY_READ
    try:
        return winreg.OpenKey(hive, subkey, 0, access | (view or 0)), hive
    except OSError:
        return None, None


def _run_locations() -> List[Tuple[str, str, int, str]]:
    """返回 (hive 名, 子键, 视图标志, 人话位置)。"""
    if winreg is None:
        return []
    out: List[Tuple[str, str, int, str]] = []
    for sub in _RUN_SUBKEYS:
        out.append(("HKCU", sub, 0, "当前用户 · " + sub.rsplit("\\", 1)[-1]))
    views = []
    for attr in ("KEY_WOW64_64KEY", "KEY_WOW64_32KEY"):
        value = getattr(winreg, attr, 0)
        if value:
            views.append((value, "64 位" if attr.endswith("64KEY") else "32 位"))
    if not views:
        views = [(0, "")]
    for sub in _RUN_SUBKEYS:
        for view, view_label in views:
            label = "所有用户" + (f" · {view_label}" if view_label else "")
            out.append(("HKLM", sub, view, label + " · " + sub.rsplit("\\", 1)[-1]))
    return out


def _iter_run_values() -> List[dict]:
    rows: List[dict] = []
    for hive_name, subkey, view, where in _run_locations():
        key, _hive = _open_run_key(hive_name, subkey, view, writable=False)
        if key is None:
            continue
        try:
            index = 0
            while True:
                try:
                    name, data, kind = winreg.EnumValue(key, index)
                except OSError:
                    break
                index += 1
                if not isinstance(data, str) or not data.strip() or not name:
                    continue
                rows.append(
                    {
                        "hive": hive_name,
                        "subkey": subkey,
                        "view": view,
                        "where": where,
                        "name": name,
                        "data": data,
                        "kind": kind,
                    }
                )
        finally:
            try:
                winreg.CloseKey(key)
            except OSError:
                pass
    return rows


def _delete_run_value(hive_name: str, subkey: str, view: int, name: str) -> None:
    key, _hive = _open_run_key(hive_name, subkey, view, writable=True)
    if key is None:
        raise OSError("打不开注册表项（可能需要管理员权限）")
    try:
        winreg.DeleteValue(key, name)
    finally:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass


def _set_run_value(hive_name: str, subkey: str, view: int, name: str, data: str, kind: int) -> None:
    key, _hive = _open_run_key(hive_name, subkey, view, writable=True)
    if key is None:
        raise OSError("打不开注册表项（可能需要管理员权限）")
    try:
        winreg.SetValueEx(key, name, 0, kind, data)
    finally:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass


def scan_registry() -> List[StartupItem]:
    known = disabled_ids()
    items: List[StartupItem] = []
    seen = set()
    for row in _iter_run_values():
        item_id = "run:%s:%s:%s" % (row["hive"], row["subkey"], row["name"])
        seen.add(item_id)
        enabled = item_id not in known
        items.append(
            StartupItem(
                id=item_id,
                name=row["name"],
                command=row["data"],
                source=SOURCE_RUN,
                location="%s · %s" % (row["hive"], row["where"]),
                enabled=enabled,
                detail="取值名：%s\n位置：%s\\%s" % (row["name"], row["hive"], row["subkey"]),
                suspicious=_is_suspicious(row["data"], row["name"]),
            )
        )
    # 关掉的项已经从注册表里删了，得从备份清单里补回来，否则用户没法再打开
    for record in load_backup():
        if record.get("kind") != "registry" or record.get("id") in seen:
            continue
        name = record.get("value_name") or record.get("name") or ""
        items.append(
            StartupItem(
                id=record["id"],
                name=name,
                command=record.get("value_data", ""),
                source=SOURCE_RUN,
                location="%s · 已被本工具关闭" % record.get("hive", ""),
                enabled=False,
                detail="取值名：%s\n位置：%s\\%s\n（由本工具关闭，数据保存在备份清单里）"
                % (name, record.get("hive", ""), record.get("subkey", "")),
                suspicious=_is_suspicious(record.get("value_data", ""), name),
            )
        )
    return items


# ---------------------------------------------------------------------------
# 启动文件夹
# ---------------------------------------------------------------------------


def startup_folders() -> List[str]:
    folders = []
    appdata = os.environ.get("APPDATA")
    programdata = os.environ.get("PROGRAMDATA")
    if appdata:
        folders.append(os.path.join(appdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    if programdata:
        folders.append(os.path.join(programdata, r"Microsoft\Windows\Start Menu\Programs\Startup"))
    return folders


def _folder_backup_dir() -> str:
    stamp = time.strftime("%Y%m%d-%H%M%S")
    return os.path.join(_data_dir(), "backup", stamp)


_FOLDER_SKIP_NAMES = {"desktop.ini", "thumbs.db", ".ds_store"}


def scan_folders() -> List[StartupItem]:
    known = disabled_ids()
    items: List[StartupItem] = []
    seen = set()
    for folder in startup_folders():
        if not os.path.isdir(folder):
            continue
        try:
            names = sorted(os.listdir(folder))
        except OSError:
            continue
        for name in names:
            if name.lower() in _FOLDER_SKIP_NAMES:
                continue
            path = os.path.join(folder, name)
            if not os.path.isfile(path):
                continue
            item_id = "folder:%s" % path
            seen.add(item_id)
            items.append(
                StartupItem(
                    id=item_id,
                    name=name,
                    command=path,
                    source=SOURCE_FOLDER,
                    location=folder,
                    enabled=item_id not in known,
                    detail="启动文件夹里的文件：\n%s" % path,
                    suspicious=_is_suspicious(path, name),
                )
            )
    for record in load_backup():
        if record.get("kind") != "folder" or record.get("id") in seen:
            continue
        folder = record.get("location") or ""
        name = record.get("name") or ""
        items.append(
            StartupItem(
                id=record["id"],
                name=name,
                command=os.path.join(folder, name),
                source=SOURCE_FOLDER,
                location=folder,
                enabled=False,
                detail="已由本工具挪到备份目录：\n%s" % record.get("backup_path", ""),
                suspicious=_is_suspicious(record.get("backup_path", ""), name),
            )
        )
    return items


# ---------------------------------------------------------------------------
# 计划任务
# ---------------------------------------------------------------------------


def tasks_dir() -> str:
    windir = os.environ.get("WINDIR") or r"C:\Windows"
    return os.path.join(windir, "System32", "Tasks")


def _strip_ns(tree: ET.Element) -> None:
    for elem in tree.iter():
        if isinstance(elem.tag, str) and "}" in elem.tag:
            elem.tag = elem.tag.split("}", 1)[1]


def parse_task_xml(text: str) -> Optional[dict]:
    """解析任务 XML，只关心：有没有登录/开机触发器、是否已停用、要跑什么。"""
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    _strip_ns(root)
    triggers = [elem.tag for elem in root.iter("Triggers")]
    names: List[str] = []
    for holder in root.iter("Triggers"):
        for child in holder:
            names.append(child.tag)
    is_logon = any(name in _LOGON_TRIGGERS for name in names)
    enabled = True
    settings = root.find("Settings")
    if settings is not None:
        flag = settings.find("Enabled")
        if flag is not None and (flag.text or "").strip().lower() == "false":
            enabled = False
    command = ""
    arguments = ""
    for exe in root.iter("Exec"):
        cmd = exe.find("Command")
        if cmd is not None and cmd.text:
            command = cmd.text.strip()
        arg = exe.find("Arguments")
        if arg is not None and arg.text:
            arguments = arg.text.strip()
        break
    description = ""
    registration = root.find("RegistrationInfo")
    if registration is not None:
        desc = registration.find("Description")
        if desc is not None and desc.text:
            description = desc.text.strip()
    return {
        "is_logon": is_logon,
        "enabled": enabled,
        "command": (command + " " + arguments).strip(),
        "description": description,
        "triggers": names,
    }


def scan_tasks() -> List[StartupItem]:
    root_dir = tasks_dir()
    if not os.path.isdir(root_dir):
        return []
    items: List[StartupItem] = []
    for current, dirs, files in os.walk(root_dir):
        dirs.sort()
        for name in sorted(files):
            path = os.path.join(current, name)
            try:
                with open(path, "r", encoding="utf-16", errors="replace") as fh:
                    text = fh.read()
            except OSError:
                continue
            if not text.strip().startswith("<"):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as fh:
                        text = fh.read()
                except OSError:
                    continue
            info = parse_task_xml(text)
            if not info or not info["is_logon"]:
                continue
            rel = os.path.relpath(path, root_dir)
            rel = os.path.splitext(rel)[0]  # 任务路径不带 .xml 后缀
            task_path = "\\" + rel.replace(os.sep, "\\")
            item_id = "task:%s" % task_path
            stem = os.path.splitext(os.path.basename(rel))[0]
            items.append(
                StartupItem(
                    id=item_id,
                    name=stem,
                    command=info["command"] or "（该任务没有可执行命令，可能是 COM 处理程序）",
                    source=SOURCE_TASK,
                    location=task_path,
                    enabled=info["enabled"],
                    detail="任务路径：%s\n触发器：%s\n说明：%s"
                    % (task_path, "、".join(info["triggers"]), info["description"] or "（无）"),
                    suspicious=_is_suspicious(info["command"], stem),
                )
            )
    return items


def _task_cmd(path: str, action: str) -> bool:
    try:
        proc = subprocess.run(
            ["schtasks", "/Change", "/TN", path, "/" + action],
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return proc.returncode == 0




# ---------------------------------------------------------------------------
# 自动服务（很多软件用服务自启，Run 键里看不到）
# ---------------------------------------------------------------------------

_SERVICES_KEY = r"SYSTEM\CurrentControlSet\Services"
_SERVICE_TYPE_WIN32 = (0x10, 0x20)
_SERVICE_AUTO = 2
_SERVICE_DEMAND = 3
_SERVICE_DISABLED = 4


def _read_value(key, name: str, default=None):
    try:
        return winreg.QueryValueEx(key, name)[0]
    except OSError:
        return default


# 这几个是 Windows 自己的服务，名字不体现在路径上（走 svchost 或受保护目录）
_SYSTEM_SERVICE_NAMES = {
    "gpsvc", "mpssvc", "wscsvc", "windefend", "securityhealthservice", "mdcoresvc",
    "wdnissvc", "sppsvc", "wuauserv", "bits", "trustedinstaller", "msiserver",
    "appinfo", "appidsvc", "cryptsvc", "dcomlaunch", "diagtrack", "eventlog",
    "shellexperiencehost", "stateRepository".lower(),
}

_SYSTEM_PATH_TOKENS = (
    "%windir%",
    "%systemroot%",
    "\\windows\\system32",
    "\\windows\\syswow64",
    "\\windows\\systemapps",
    "\\program files\\windows defender",
    "\\program files\\windowsapps",
    "\\program files\\common files\\microsoft shared",
    "svchost.exe",
    "\\windows\\",
)


def _service_is_system(image: str, name: str = "") -> bool:
    low = (image or "").strip().strip('"').lower().replace("/", "\\")
    if not low:
        return True
    if (name or "").lower() in _SYSTEM_SERVICE_NAMES:
        return True
    if any(token in low for token in _SYSTEM_PATH_TOKENS):
        return True
    for prefix in ("\\systemroot\\", "system32\\", "\\??\\c:\\windows\\"):
        if low.startswith(prefix):
            return True
    windir = (os.environ.get("WINDIR") or r"C:\Windows").lower()
    return low.startswith(windir + "\\")


def scan_services(include_system: bool = False) -> List[StartupItem]:
    """列出第三方"开机自动启动"的服务。

    Windows 自己的服务（svchost、系统目录里的 exe）默认不列——它们有几百个，
    列出来只会把用户淹掉，关掉还容易出事。include_system=True 时才全列。
    """
    if winreg is None:
        return []
    items: List[StartupItem] = []
    admin = winutil.is_admin()
    known = disabled_ids()
    hidden = 0
    try:
        root = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _SERVICES_KEY)
    except OSError:
        return []
    try:
        index = 0
        while True:
            try:
                name = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            try:
                key = winreg.OpenKey(root, name)
            except OSError:
                continue
            try:
                start = _read_value(key, "Start", None)
                stype = _read_value(key, "Type", None)
                image = _read_value(key, "ImagePath", "") or ""
                display = _read_value(key, "DisplayName", "") or name
                if str(display).startswith("@"):
                    display = name  # 资源引用（@...dll,-100）没法直接显示，用服务名代替
                desc = _read_value(key, "Description", "") or ""
                delayed = bool(_read_value(key, "DelayedAutostart", 0))
            finally:
                try:
                    winreg.CloseKey(key)
                except OSError:
                    pass
            if not isinstance(start, int) or start not in (_SERVICE_AUTO, _SERVICE_DEMAND, _SERVICE_DISABLED):
                continue
            if not isinstance(stype, int) or not (stype & 0x30):
                continue  # 驱动、内核服务不列（0x10/0x20 才是 Win32 服务）
            item_id = "service:%s" % name
            enabled = start == _SERVICE_AUTO
            if not enabled and item_id not in known:
                continue  # 手动/已停用且不是我们改的，不列
            system = _service_is_system(image, name)
            if system and not include_system:
                hidden += 1
                continue
            can_toggle = (not system) and admin
            note = "系统组件，不建议关闭" if system else ("" if admin else "改它需要管理员权限")
            items.append(
                StartupItem(
                    id=item_id,
                    name=str(display),
                    command=str(image),
                    source=SOURCE_SERVICE,
                    location="服务名：%s" % name,
                    enabled=enabled,
                    delayed=bool(delayed),
                    can_toggle=can_toggle,
                    system=system,
                    detail="服务名：%s\n显示名：%s\n启动方式：%s\n可执行文件：%s\n%s"
                    % (
                        name,
                        display,
                        "自动" if enabled else "手动/已停用",
                        image or "（空）",
                        ("说明：%s\n" % desc if desc else "") + (("注意：" + note) if note else ""),
                    ),
                    suspicious=_is_suspicious(str(image), str(display)),
                )
            )
        scan_services.hidden_system = hidden  # type: ignore[attr-defined]
    finally:
        try:
            winreg.CloseKey(root)
        except OSError:
            pass
    return items


def _sc(command_args: List[str]) -> Tuple[bool, str]:
    try:
        proc = subprocess.run(
            ["sc"] + command_args,
            capture_output=True,
            text=True,
            encoding="gbk",
            errors="replace",
            timeout=30,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError) as exc:
        return False, str(exc)
    output = (proc.stdout or "") + (proc.stderr or "")
    return proc.returncode == 0, output.strip()


def _service_name(item: StartupItem) -> str:
    return item.id.split(":", 1)[1]


def disable_service(item: StartupItem) -> str:
    name = _service_name(item)
    rows = load_backup()
    ok, output = _sc(["config", name, "start=", "demand"])
    if not ok:
        return "改为手动失败：%s（需要管理员权限）" % (output or "sc 命令返回失败")
    rows.append(_record(item, kind="service", service_name=name, start_type=_SERVICE_AUTO))
    save_backup(rows)
    return ""


def enable_service(item: StartupItem) -> str:
    name = _service_name(item)
    rows = load_backup()
    record = None
    for row in rows:
        if row.get("id") == item.id:
            record = row
            break
    if record is None:
        return "没有找到这一项的备份，无法恢复"
    ok, output = _sc(["config", name, "start=", "auto"])
    if not ok:
        return "改回自动失败：%s（需要管理员权限）" % (output or "sc 命令返回失败")
    if record.get("delayed"):
        _sc(["config", name, "start=", "delayed-auto"])
    rows = [row for row in rows if row.get("id") != item.id]
    save_backup(rows)
    return ""


# ---------------------------------------------------------------------------
# 深层启动点（Winlogon / AppInit）：只读，改了会开不了机
# ---------------------------------------------------------------------------

_WINLOGON = r"Software\Microsoft\Windows NT\CurrentVersion\Winlogon"
_APPINIT = r"Software\Microsoft\Windows NT\CurrentVersion\Windows"


def _winreg_string(subkey: str, value: str, view: int = 0) -> Optional[str]:
    if winreg is None:
        return None
    try:
        key = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, subkey, 0, winreg.KEY_READ | view)
    except OSError:
        return None
    try:
        data = _read_value(key, value, None)
    finally:
        try:
            winreg.CloseKey(key)
        except OSError:
            pass
    return data if isinstance(data, str) else None


def scan_deep() -> List[StartupItem]:
    """Winlogon 的 Shell/Userinit 和 AppInit_DLLs：被改过就是很重的信号，但绝不由我们改。"""
    if winreg is None:
        return []
    items: List[StartupItem] = []
    views = [(0, "64 位")]
    wow32 = getattr(winreg, "KEY_WOW64_32KEY", 0)
    if wow32:
        views.append((wow32, "32 位"))

    shell = _winreg_string(_WINLOGON, "Shell")
    userinit = _winreg_string(_WINLOGON, "Userinit")
    shell_low = (shell or "").strip().strip('"').lower()
    suspicious_shell = bool(shell_low) and not shell_low.endswith("explorer.exe")
    items.append(
        StartupItem(
            id="deep:winlogon:shell",
            name="登录外壳（Winlogon Shell）",
            command=shell or "（未设置，默认 explorer.exe）",
            source=SOURCE_DEEP,
            location="HKLM\\%s" % _WINLOGON,
            enabled=bool(shell_low),
            can_toggle=False,
            suspicious=suspicious_shell,
            detail=(
                "这里决定登录后启动什么。默认是 explorer.exe，被改成别的程序基本就是劫持。\n"
                "本工具只读：改错这一项会导致登录后黑屏、连桌面都进不去。\n"
                "真怀疑被改过，请先用系统还原点或安全模式处理。"
            ),
        )
    )
    userinit_low = (userinit or "").strip().strip('"').rstrip(",").lower()
    suspicious_userinit = bool(userinit_low) and not userinit_low.endswith("userinit.exe")
    items.append(
        StartupItem(
            id="deep:winlogon:userinit",
            name="登录初始化（Userinit）",
            command=userinit or "（未设置，默认 userinit.exe）",
            source=SOURCE_DEEP,
            location="HKLM\\%s" % _WINLOGON,
            enabled=bool(userinit_low),
            can_toggle=False,
            suspicious=suspicious_userinit,
            detail="正常值是 C:\\Windows\\system32\\userinit.exe，后面跟别的程序就要警惕。本工具只读。",
        )
    )
    for view, view_label in views:
        dlls = _winreg_string(_APPINIT, "AppInit_DLLs", view)
        load = _winreg_string(_APPINIT, "LoadAppInit_DLLs", view)
        has_dll = bool((dlls or "").strip())
        items.append(
            StartupItem(
                id="deep:appinit:%d" % view,
                name="AppInit_DLLs（%s）" % view_label,
                command=(dlls or "").strip() or "（空）",
                source=SOURCE_DEEP,
                location="HKLM\\%s（%s）" % (_APPINIT, view_label),
                enabled=has_dll,
                can_toggle=False,
                suspicious=has_dll,
                detail=(
                    "这里列出的 DLL 会被注入到几乎所有程序里，正规软件基本不用。\n"
                    "LoadAppInit_DLLs = %s\n本工具只读：动它可能让所有程序都起不来。"
                    % (str(load) if load is not None else "（未设置）")
                ),
            )
        )
    return items


# ---------------------------------------------------------------------------
# 汇总 / 判定
# ---------------------------------------------------------------------------


def _is_suspicious(command: str, name: str) -> bool:
    try:
        verdict = adware._looks_suspicious(command, name)
    except Exception:  # noqa: BLE001 - 判定失败不应该影响列表
        return False
    if isinstance(verdict, tuple):
        return bool(verdict[0])
    return bool(verdict)


def scan_all() -> List[StartupItem]:
    items: List[StartupItem] = []
    for scanner in (scan_registry, scan_folders, scan_tasks, scan_services, scan_deep):
        try:
            items.extend(scanner())
        except Exception:  # noqa: BLE001 - 单个来源失败不影响其他来源
            continue
    items.sort(
        key=lambda it: (
            0 if it.suspicious else 1,
            SOURCE_ORDER.get(it.source, 99),
            not it.enabled,
            it.name.lower(),
        )
    )
    return items


def totals(items: List[StartupItem]) -> dict:
    return {
        "total": len(items),
        "enabled": sum(1 for it in items if it.enabled and it.can_toggle),
        "disabled": sum(1 for it in items if not it.enabled and it.can_toggle),
        "suspicious": sum(1 for it in items if it.suspicious),
        "readonly": sum(1 for it in items if not it.can_toggle),
        "hidden_system_services": int(getattr(scan_services, "hidden_system", 0) or 0),
        "by_source": {
            label: sum(1 for it in items if it.source == key)
            for key, label in SOURCE_LABEL.items()
        },
    }


# ---------------------------------------------------------------------------
# 禁用 / 恢复
# ---------------------------------------------------------------------------


def disable(item: StartupItem) -> str:
    """禁用一项，成功返回空串，失败返回原因。"""
    if not item.can_toggle:
        return "这一项不支持关闭"
    if not item.enabled:
        return "这一项已经关闭了"

    if item.source == SOURCE_TASK:
        if not _task_cmd(item.location, "DISABLE"):
            return "停用计划任务失败（可能需要管理员权限）"
        return ""

    rows = load_backup()
    if item.source == SOURCE_RUN:
        hive_name = subkey = ""
        view = 0
        found = None
        for row in _iter_run_values():
            candidate = "run:%s:%s:%s" % (row["hive"], row["subkey"], row["name"])
            if candidate == item.id:
                found = row
                break
        if not found:
            return "这条启动项已经不存在了"
        hive_name, subkey, view = found["hive"], found["subkey"], found["view"]
        try:
            _delete_run_value(hive_name, subkey, view, item.name)
        except OSError as exc:
            return "删除启动项失败：%s（可能需要管理员权限）" % exc
        rows.append(
            _record(
                item,
                kind="registry",
                hive=hive_name,
                subkey=subkey,
                view=view,
                value_name=item.name,
                value_data=found["data"],
                value_type=found["kind"],
            )
        )
        save_backup(rows)
        return ""

    if item.source == SOURCE_FOLDER:
        target = _folder_backup_dir()
        try:
            os.makedirs(target, exist_ok=True)
            dest = os.path.join(target, item.name)
            base, ext = os.path.splitext(item.name)
            counter = 1
            while os.path.exists(dest):
                dest = os.path.join(target, "%s-%d%s" % (base, counter, ext))
                counter += 1
            shutil.move(item.command, dest)
        except OSError as exc:
            return "挪走启动文件夹里的文件失败：%s" % exc
        rows.append(_record(item, kind="folder", backup_path=dest))
        save_backup(rows)
        return ""

    return "未知的启动项来源"


def enable(item: StartupItem) -> str:
    """恢复一项，成功返回空串，失败返回原因。"""
    if item.source == SOURCE_TASK:
        if not _task_cmd(item.location, "ENABLE"):
            return "启用计划任务失败（可能需要管理员权限）"
        return ""

    rows = load_backup()
    record = None
    for row in rows:
        if row.get("id") == item.id:
            record = row
            break
    if record is None:
        return "没有找到这一项的备份，无法恢复"

    if record.get("kind") == "registry":
        try:
            _set_run_value(
                record["hive"],
                record["subkey"],
                int(record.get("view") or 0),
                record["value_name"],
                record["value_data"],
                int(record.get("value_type") or 1),
            )
        except OSError as exc:
            return "写回启动项失败：%s（可能需要管理员权限）" % exc
    elif record.get("kind") == "folder":
        backup_path = record.get("backup_path") or ""
        if not os.path.isfile(backup_path):
            return "备份文件不见了：%s" % backup_path
        target = os.path.join(item.location, item.name)
        try:
            if os.path.exists(target):
                raise OSError("原位已经有同名文件了")
            os.makedirs(item.location, exist_ok=True)
            shutil.move(backup_path, target)
        except OSError as exc:
            return "放回启动文件夹失败：%s" % exc
    else:
        return "备份记录不认识：%s" % record.get("kind")

    rows = [row for row in rows if row.get("id") != item.id]
    save_backup(rows)
    return ""


def apply_disabled_state(items: List[StartupItem], backup_rows: Optional[List[dict]] = None) -> List[StartupItem]:
    """按备份清单刷新"已关闭"状态（测试与界面共用）。"""
    rows = load_backup() if backup_rows is None else backup_rows
    known = {row.get("id") for row in rows if row.get("id")}
    for item in items:
        if item.source != SOURCE_TASK:
            item.enabled = item.id not in known
    return items


def purge_backup() -> int:
    """把备份目录里已经恢复不了的东西彻底删掉，返回删除的条目数。"""
    root = os.path.join(_data_dir(), "backup")
    removed = 0
    if os.path.isdir(root):
        for name in os.listdir(root):
            path = os.path.join(root, name)
            try:
                shutil.rmtree(path)
                removed += 1
            except OSError:
                pass
    save_backup([])
    return removed
