"""软件管理：已安装软件清单、卸载、卸载后残留清理。

设计原则（与清理模块保持一致，宁可少做也不做瞒着用户的事）：

- 只读枚举，不写注册表。
- 卸载一律调用软件**自带的**卸载程序，不静默、不代点确认；MSI 的 `/I{GUID}`
  只把 `/I` 换成 `/X`，其余参数原样保留。
- 体积优先按安装目录实测；注册表 EstimatedSize 只作兜底，并标注为“估”。
- 残留清理先进隔离区（可还原）；注册表残留先用 `reg export` 备份再删。
- 不提供静默安装、软件下载、破解激活——那些不属于“软件管理”，属于流氓行为。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Iterable, List, Optional

try:  # 测试在非 Windows 上也能 import
    import winreg  # type: ignore
except ImportError:  # pragma: no cover
    winreg = None  # type: ignore

from . import paths
from .cleaner import Quarantine
from .scanner import Item

UNINSTALL_SUBKEY = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"

# (显示名, hive 常量, 32/64 视图, reg.exe 的 /reg: 参数, 是否机器级)
_ROOTS = (
    ("HKLM64", "HKLM", 64, True),
    ("HKLM32", "HKLM", 32, True),
    ("HKCU64", "HKCU", 64, False),
    ("HKCU32", "HKCU", 32, False),
)

_SKIP_RELEASE_TYPES = {"update", "hotfix", "security update", "servicepack"}
_KB_NAME = re.compile(r"^(kb\d{6,}|security update for|update for )", re.IGNORECASE)
_MAX_FILES = 200_000

START_MENU_DIRS = (
    os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
    os.path.join(os.environ.get("PROGRAMDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
)


@dataclass
class AppInfo:
    name: str
    version: str = ""
    publisher: str = ""
    install_location: str = ""
    uninstall_string: str = ""
    estimated_kb: int = 0
    install_date: str = ""  # 原始 YYYYMMDD
    hive: str = "HKLM"
    key_path: str = ""  # 完整注册表路径，用于卸载后核对残留
    wow: int = 64
    size_bytes: int = 0
    size_estimated: bool = False
    size_scanned: bool = False
    kind: str = "registry"  # registry / appx
    package_full_name: str = ""
    package_family: str = ""
    display_icon: str = ""  # 注册表 DisplayIcon，可能是 exe/ico，也可能带 ,0 后缀

    @property
    def is_appx(self) -> bool:
        return self.kind == "appx"

    @property
    def install_date_text(self) -> str:
        d = self.install_date.strip()
        if len(d) == 8 and d.isdigit():
            return f"{d[:4]}-{d[4:6]}-{d[6:]}"
        return d

    @property
    def location_text(self) -> str:
        return self.install_location or "（注册表未记录安装路径）"


@dataclass(frozen=True)
class Command:
    program: str
    args: List[str] = field(default_factory=list)

    @property
    def display(self) -> str:
        if not self.args:
            return f'"{self.program}"'
        return f'"{self.program}" ' + " ".join(self.args)


# ------------------------------------------------------------------ 读取
def _read_values(key) -> dict:
    out = {}
    count = winreg.QueryInfoKey(key)[1]
    for i in range(count):
        try:
            name, value, _typ = winreg.EnumValue(key, i)
        except OSError:
            break
        out[name] = value
    return out


def _is_real_software(values: dict) -> bool:
    """过滤系统组件、补丁、子条目，只留用户能认出来的软件。"""
    name = str(values.get("DisplayName") or "").strip()
    if not name:
        return False
    try:
        if int(values.get("SystemComponent") or 0) == 1:
            return False
    except (TypeError, ValueError):
        pass
    if values.get("ParentKeyName"):
        return False
    release = str(values.get("ReleaseType") or "").strip().lower()
    if release in _SKIP_RELEASE_TYPES:
        return False
    return not _KB_NAME.match(name)


def _hive_handle(name: str):
    return winreg.HKEY_LOCAL_MACHINE if name.startswith("HKLM") else winreg.HKEY_CURRENT_USER


def iter_registry_apps() -> Iterable[AppInfo]:
    """遍历四套注册表视图，产出软件条目（未去重）。"""
    if winreg is None:
        return
    for _label, hive_name, wow, machine in _ROOTS:
        flag = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if wow == 64 else winreg.KEY_WOW64_32KEY)
        try:
            root = winreg.OpenKey(_hive_handle(hive_name), UNINSTALL_SUBKEY, 0, flag)
        except OSError:
            continue
        try:
            for i in range(winreg.QueryInfoKey(root)[0]):
                try:
                    sub_name = winreg.EnumKey(root, i)
                except OSError:
                    break
                try:
                    key = winreg.OpenKey(root, sub_name, 0, flag)
                except OSError:
                    continue
                try:
                    values = _read_values(key)
                finally:
                    key.Close()
                if not _is_real_software(values):
                    continue
                try:
                    estimated = int(values.get("EstimatedSize") or 0)
                except (TypeError, ValueError):
                    estimated = 0
                yield AppInfo(
                    name=str(values["DisplayName"]).strip(),
                    version=str(values.get("DisplayVersion") or "").strip(),
                    publisher=str(values.get("Publisher") or "").strip(),
                    install_location=str(values.get("InstallLocation") or "").strip().strip('"'),
                    uninstall_string=str(values.get("UninstallString") or "").strip(),
                    estimated_kb=estimated,
                    install_date=str(values.get("InstallDate") or "").strip(),
                    hive=hive_name,
                    key_path=f"{hive_name}\\{UNINSTALL_SUBKEY}\\{sub_name}",
                    wow=wow,
                    display_icon=str(values.get("DisplayIcon") or "").strip(),
                )
        finally:
            root.Close()


def _score(app: AppInfo) -> int:
    """同一款软件在多个视图里出现时，挑信息最全的一条。"""
    score = 0
    if app.uninstall_string and resolve_program(split_command_line(app.uninstall_string)[0] if app.uninstall_string else ""):
        score += 4
    if app.install_location:
        score += 2
    if app.hive == "HKLM":
        score += 1
    if app.wow == 64:
        score += 1
    return score


_APPX_SKIP_TOKENS = (
    "vclibs",
    ".net.native",
    ".net.framework",
    "ui.xaml",
    "windowscompatibility",
    "d3dcompiler",
    "winjs",
    "advertising",
    "diagnostics",
    "runtime",
    "pinningconfirmation",
    "cbpreview",
    "immersivecontrolpanel",
    "officepush",
    "netdiskservice",
)


def _debug(msg: str) -> None:
    """PCCLEAN_DEBUG=1 时把诊断信息写到数据目录，用户机上排查用。"""
    if not os.environ.get("PCCLEAN_DEBUG"):
        return
    try:
        path = os.path.join(paths.data_dir(), "debug.log")
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {msg}\n")
    except OSError:
        pass


def _run_powershell(script: str, timeout: float = 25.0) -> str:
    """跑一段只读 PowerShell，返回 UTF-8 文本；失败返回空串。

    输出走临时文件而不是管道：PowerShell 会拉起 conhost 等子进程，
    一旦超时只 kill 掉 powershell.exe，管道仍被子进程占着，
    communicate() 会永远等不到 EOF（实测会卡死整个程序）。
    """
    exe = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
    if not os.path.isfile(exe):
        return ""
    # 输出被重定向（不是控制台）时 [Console]::OutputEncoding 的 setter 会抛错，
    # 整个脚本随即中止、只吐一段错误文本。用 try/catch 包住，保证后面的命令照跑。
    cmd = f"try {{ [Console]::OutputEncoding=[Text.Encoding]::UTF8 }} catch {{}};{script}"
    out_dir = paths.data_dir("tmp")
    try:
        os.makedirs(out_dir, exist_ok=True)
    except OSError:
        out_dir = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".txt", dir=out_dir, delete=False) as fh:
            out_path = fh.name
    except OSError:
        return ""
    try:
        with open(out_path, "wb") as sink:
            proc = subprocess.Popen(
                [exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", cmd],
                stdin=subprocess.DEVNULL,
                stdout=sink,
                stderr=subprocess.STDOUT,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            try:
                proc.wait(timeout=timeout)
            except subprocess.TimeoutExpired:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                return ""
        with open(out_path, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        _debug(f"powershell popen/read failed: {exc!r}")
        return ""
    finally:
        try:
            os.remove(out_path)
        except OSError:
            pass
    text = raw.decode("utf-8", "replace")
    if not text.strip():
        _debug("powershell returned empty output")
    return text


_APPX_REPO_KEY = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"
)


def _enum_values(key) -> list[tuple[str, object, int]]:
    """枚举某个键的值，返回 (名字, 数据, 类型)；失败的键返回空列表。"""
    out: list[tuple[str, object, int]] = []
    index = 0
    while True:
        try:
            name, data, kind = winreg.EnumValue(key, index)
        except OSError:
            break
        out.append((name, data, kind))
        index += 1
    return out


_APPX_SYSTEM_PREFIXES = (
    "microsoft.aad.",
    "microsoft.accountscontrol",
    "microsoft.aifabric.",
    "microsoft.asynctextservice",
    "microsoft.bioenrollment",
    "microsoft.creddialoghost",
    "microsoft.ecapp",
    "microsoft.lockapp",
    "microsoft.microsoftedgedevtoolsclient",
    "microsoft.office.actionsserver",
    "microsoft.services.store.engagement",
    "microsoft.win32webviewhost",
    "microsoft.windows.apprep",
    "microsoft.windows.augloop",
    "microsoft.windows.capturepicker",
    "microsoft.windows.cloudexperiencehost",
    "microsoft.windows.contentdelivery",
    "microsoft.windows.devhome",
    "microsoft.windows.oobe",
    "microsoft.windows.parentalcontrols",
    "microsoft.windows.peopleexperiencehost",
    "microsoft.windows.printqueue",
    "microsoft.windows.shellexperiencehost",
    "microsoft.windows.startmenuexperiencehost",
    "microsoft.windows.xgpu",
    "microsoft.xboxgamecallableui",
    "microsoftwindows.",
    "pinningconfirmation",
    "windows.cbspreview",
    "windows.printdialog",
)


def _appx_display_name(raw: str, package_name: str) -> str:
    """资源型 DisplayName（ms-resource:… 或 @{…}）没法直接显示，退回包名。"""
    text = (raw or "").strip()
    if not text or text.startswith("@") or text.lower().startswith("ms-resource"):
        return package_name
    return text


def _split_full_name(full: str) -> tuple[str, str, str]:
    """Microsoft.WindowsCalculator_11.1.0.0_x64__8wekyb3d8bbwe → (名字, 版本, 家族名)。"""
    parts = full.split("_")
    name = parts[0] if parts else full
    version = parts[1] if len(parts) > 1 else ""
    family = f"{name}_{parts[-1]}" if len(parts) >= 5 else name
    return name, version, family


def scan_appx_registry() -> List[AppInfo]:
    """从注册表读商店应用清单：不需要 PowerShell，低权限/无控制台环境也能用。

    数据源：HKCU\\...\\AppModel\\Repository\\Packages 下的每个子键就是一条
    PackageFullName。拿不到 DisplayName 的用包名，够用户认出是哪个 App。
    """
    if winreg is None:
        return []
    try:
        root = winreg.OpenKey(winreg.HKEY_CURRENT_USER, _APPX_REPO_KEY, 0, winreg.KEY_READ)
    except OSError:
        return []
    apps: List[AppInfo] = []
    seen: set[str] = set()
    try:
        index = 0
        while True:
            try:
                full = winreg.EnumKey(root, index)
            except OSError:
                break
            index += 1
            package_name, version, family = _split_full_name(full)
            low = package_name.lower()
            if any(tok in low for tok in _APPX_SKIP_TOKENS):
                continue
            if any(low.startswith(prefix) for prefix in _APPX_SYSTEM_PREFIXES):
                continue
            if "." not in low or family in seen or low.endswith("service"):
                continue
            display = package_name
            location = ""
            try:
                sub = winreg.OpenKey(root, full, 0, winreg.KEY_READ)
            except OSError:
                continue
            try:
                for value_name, attr, _kind in _enum_values(sub):
                    if value_name == "DisplayName" and attr:
                        display = _appx_display_name(str(attr), package_name)
                    elif value_name == "PackageRootFolder" and attr:
                        location = str(attr)
            except OSError:
                pass
            finally:
                sub.Close()
            seen.add(family)
            apps.append(
                AppInfo(
                    name=display,
                    version=version,
                    publisher="",
                    install_location=location,
                    package_full_name=full,
                    package_family=family,
                    kind="appx",
                    hive="APPX",
                )
            )
    finally:
        root.Close()
    apps.sort(key=lambda a: a.name.lower())
    return apps


def scan_appx(timeout: float = 25.0) -> List[AppInfo]:
    """商店应用（Appx/MSIX）。优先 PowerShell（信息全），失败退回注册表。"""
    script = (
        "Get-AppxPackage | Select-Object Name,PackageFullName,PackageFamilyName,Version,"
        "Publisher,InstallLocation,IsFramework,IsResourcePackage,NonRemovable | ConvertTo-Json -Compress"
    )
    raw = _run_powershell(script, timeout).strip()
    apps = _parse_appx_json(raw)
    if apps:
        return apps
    return scan_appx_registry()


def _parse_appx_json(raw: str) -> List[AppInfo]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
    except ValueError:
        _debug(f"appx json parse failed, head={raw[:200]!r}")
        return []
    if isinstance(data, dict):
        data = [data]
    apps: List[AppInfo] = []
    for row in data:
        if not isinstance(row, dict):
            continue
        if row.get("IsFramework") or row.get("IsResourcePackage") or row.get("NonRemovable"):
            continue
        name = str(row.get("Name") or "").strip()
        if not name:
            continue
        low = name.lower()
        if any(tok in low for tok in _APPX_SKIP_TOKENS):
            continue
        apps.append(
            AppInfo(
                name=name,
                version=str(row.get("Version") or ""),
                publisher=str(row.get("Publisher") or ""),
                install_location=str(row.get("InstallLocation") or ""),
                package_full_name=str(row.get("PackageFullName") or ""),
                package_family=str(row.get("PackageFamilyName") or ""),
                kind="appx",
                hive="APPX",
            )
        )
    apps.sort(key=lambda a: a.name.lower())
    return apps


def scan_installed(sort_key: str = "name", include_appx: bool = False) -> List[AppInfo]:
    """已安装软件清单，按名字去重。include_appx=True 时并入商店应用。"""
    best: dict[str, AppInfo] = {}
    for app in iter_registry_apps():
        key = app.name.strip().lower()
        if key not in best or _score(app) > _score(best[key]):
            best[key] = app
    if include_appx:
        for app in scan_appx():
            key = app.name.strip().lower()
            best.setdefault(key, app)
    apps = list(best.values())
    if sort_key == "size":
        apps.sort(key=lambda a: (-(a.estimated_kb or 0), a.name.lower()))
    else:
        apps.sort(key=lambda a: a.name.lower())
    return apps


# ------------------------------------------------------------------ 命令解析
def split_command_line(text: str) -> List[str]:
    """按 Windows 习惯拆命令行：引号内的空格不切分，引号本身保留。"""
    text = (text or "").strip()
    if not text:
        return []
    out: List[str] = []
    buf: List[str] = []
    in_quotes = False
    for ch in text:
        if ch == '"':
            in_quotes = not in_quotes
            buf.append(ch)
        elif ch.isspace() and not in_quotes:
            if buf:
                out.append("".join(buf))
                buf = []
        else:
            buf.append(ch)
    if buf:
        out.append("".join(buf))
    return out


def _strip_quotes(token: str) -> str:
    token = token.strip()
    if len(token) >= 2 and token[0] == token[-1] == '"':
        return token[1:-1]
    return token


def _find_msi_guid(args: List[str]) -> Optional[int]:
    for i, arg in enumerate(args):
        if re.match(r"^[/-][ixIX]\{?[0-9A-Fa-f-]{36}\}?$", arg):
            return i
    return None


def _appx_command(app: AppInfo) -> Optional[Command]:
    if not app.package_full_name:
        return None
    ps = os.path.join(
        os.environ.get("SystemRoot", r"C:\Windows"), "System32", "WindowsPowerShell", "v1.0", "powershell.exe"
    )
    name = app.package_full_name.replace("'", "''")
    return Command(
        program=ps,
        args=["-NoProfile", "-NonInteractive", "-Command", f"Get-AppxPackage -Package '{name}' | Remove-AppxPackage"],
    )


def build_uninstall_command(app: AppInfo) -> Optional[Command]:
    """把 UninstallString 变成可直接执行的命令；无法识别时返回 None。"""
    if app.is_appx:
        return _appx_command(app)
    parts = split_command_line(app.uninstall_string)
    if not parts:
        return None
    program = _strip_quotes(parts[0])
    args = [_strip_quotes(p) for p in parts[1:]]
    base = os.path.basename(program).lower()
    if base.startswith("msiexec"):
        idx = _find_msi_guid(args)
        if idx is not None:
            # /I 是安装，/X 才是卸载；GUID 原样保留，其余参数（如 /qb）不动
            args[idx] = re.sub(r"^([/-])[iI]", r"\1X", args[idx])
        return Command(program=program, args=args)
    return Command(program=program, args=args)


def resolve_program(program: str) -> str:
    """返回可执行文件的真实路径；找不到返回空字符串。"""
    if not program:
        return ""
    if os.path.isabs(program):
        return program if os.path.isfile(program) else ""
    if os.path.sep in program or "/" in program:
        cand = os.path.abspath(program)
        return cand if os.path.isfile(cand) else ""
    found = shutil.which(program)
    if found:
        return found
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", program)
    return sys32 if os.path.isfile(sys32) else ""


def uninstall_command_status(app: AppInfo) -> str:
    """给界面看的一句话状态。"""
    cmd = build_uninstall_command(app)
    if cmd is None:
        return "无卸载命令"
    if not resolve_program(cmd.program):
        return "卸载程序缺失"
    if app.is_appx:
        return "可卸载（商店应用）"
    return "可卸载"


# ------------------------------------------------------------------ 体积
def dir_size(path: str, max_files: int = _MAX_FILES) -> tuple[int, int, bool]:
    """统计目录占用；返回 (字节, 文件数, 是否被上限截断)。不跟随 reparse point。"""
    total = 0
    files = 0
    truncated = False
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_dir(follow_symlinks=False):
                            if entry.is_symlink():
                                continue
                            stack.append(entry.path)
                        else:
                            files += 1
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
                    if files >= max_files:
                        truncated = True
                        stack.clear()
                        break
        except OSError:
            continue
    return total, files, truncated


def measure_size(app: AppInfo) -> AppInfo:
    """实测安装目录；没有路径就用注册表估值并标记为“估”。"""
    loc = app.install_location
    if loc and os.path.isdir(loc):
        size, _files, _cut = dir_size(loc)
        if size > 0:
            app.size_bytes = size
            app.size_estimated = False
            app.size_scanned = True
            return app
    if app.estimated_kb:
        app.size_bytes = app.estimated_kb * 1024
        app.size_estimated = True
        app.size_scanned = True
    return app


def format_size(num: int) -> str:
    num = float(num or 0)
    if num < 1024:
        return f"{int(num)} B"
    for unit in ("KB", "MB", "GB", "TB"):
        num /= 1024
        if num < 1024 or unit == "TB":
            return f"{num:.1f} {unit}"
    return f"{num:.1f} TB"


# ------------------------------------------------------------------ 卸载
def is_still_installed(app: AppInfo) -> bool:
    """卸载程序退出后再核对一次，判断是否真的卸掉了。"""
    if app.is_appx:
        name = app.package_full_name.replace("'", "''")
        out = _run_powershell(
            f"if (Get-AppxPackage -Package '{name}' -ErrorAction SilentlyContinue) {{ 'YES' }} else {{ 'NO' }}",
            timeout=20,
        )
        return "YES" in out
    if winreg is None:
        return True
    sub = app.key_path.split("\\", 1)[1] if "\\" in app.key_path else ""
    hive = winreg.HKEY_LOCAL_MACHINE if app.hive == "HKLM" else winreg.HKEY_CURRENT_USER
    flag = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if app.wow == 64 else winreg.KEY_WOW64_32KEY)
    try:
        key = winreg.OpenKey(hive, sub, 0, flag)
    except OSError:
        return False
    key.Close()
    return True


def start_uninstall(app: AppInfo) -> Optional[subprocess.Popen]:
    """拉起软件自带卸载程序（不隐藏窗口、不等它结束）。"""
    cmd = build_uninstall_command(app)
    if cmd is None:
        return None
    program = resolve_program(cmd.program)
    if not program:
        return None
    try:
        return subprocess.Popen([program, *cmd.args], cwd=os.path.dirname(program) or None)
    except OSError:
        return None


# ------------------------------------------------------------------ 残留
@dataclass
class Residue:
    kind: str  # dir / shortcut / regkey
    path: str
    detail: str = ""
    selected: bool = True

    @property
    def label(self) -> str:
        return {"dir": "安装目录", "shortcut": "快捷方式", "regkey": "注册表项"}.get(self.kind, self.kind)


def _name_tokens(name: str) -> List[str]:
    parts = re.split(r"[\s\-_·（）()【】\[\]|/\\]+", name.lower())
    return [p for p in parts if len(p) >= 3]


def _shortcut_matches(stem: str, app: AppInfo) -> bool:
    low = stem.lower()
    if app.name.lower() in low or low in app.name.lower():
        return True
    tokens = _name_tokens(app.name)
    return bool(tokens) and all(t in low for t in tokens)


def scan_residue(app: AppInfo) -> List[Residue]:
    """卸载之后还能找到的残渣。只扫描不删除。"""
    out: List[Residue] = []
    loc = app.install_location
    if loc and os.path.isdir(loc):
        try:
            size, files, _cut = dir_size(loc)
            out.append(Residue("dir", loc, f"{format_size(size)}，{files} 个文件"))
        except OSError:
            out.append(Residue("dir", loc, "目录仍存在"))
    for base in START_MENU_DIRS:
        if not base or not os.path.isdir(base):
            continue
        for root, dirs, files in os.walk(base):
            for fn in files:
                if not fn.lower().endswith(".lnk"):
                    continue
                stem = os.path.splitext(fn)[0]
                if _shortcut_matches(stem, app):
                    out.append(Residue("shortcut", os.path.join(root, fn), stem))
            if root.count(os.sep) - base.count(os.sep) > 2:
                dirs[:] = []
    if app.key_path and _key_exists(app):
        out.append(Residue("regkey", app.key_path, "卸载信息仍在注册表里"))
    return out


def _key_exists(app: AppInfo) -> bool:
    if winreg is None:
        return False
    sub = app.key_path.split("\\", 1)[1] if "\\" in app.key_path else ""
    hive = winreg.HKEY_LOCAL_MACHINE if app.hive == "HKLM" else winreg.HKEY_CURRENT_USER
    flag = winreg.KEY_READ | (winreg.KEY_WOW64_64KEY if app.wow == 64 else winreg.KEY_WOW64_32KEY)
    try:
        key = winreg.OpenKey(hive, sub, 0, flag)
    except OSError:
        return False
    key.Close()
    return True


def _reg_path(app: AppInfo) -> str:
    return app.key_path


def quarantine_residue(residues: Iterable[Residue], q: Optional[Quarantine] = None,
                       batch_id: Optional[str] = None) -> tuple[int, List[tuple[str, str]]]:
    """目录/快捷方式进隔离区，注册表项先 reg export 备份再删。"""
    q = q or Quarantine(root=paths.data_dir("quarantine"))
    batch_id = batch_id or q.create_batch()
    ok = 0
    errors: List[tuple[str, str]] = []
    for res in residues:
        if res.kind in ("dir", "shortcut"):
            try:
                st = os.stat(res.path)
                item = Item(
                    path=res.path,
                    size=0 if res.kind == "dir" else st.st_size,
                    is_dir=res.kind == "dir",
                    mtime=st.st_mtime,
                    rule_id="softmgr",
                    base=os.path.dirname(res.path),
                )
                outcome = q.quarantine([item], batch_id=batch_id, record={"rule": "softmgr"})
                if outcome.moved:
                    ok += 1
                else:
                    errors.extend(outcome.errors or [(res.path, "未能移动")])
            except OSError as exc:
                errors.append((res.path, str(exc)))
        elif res.kind == "regkey":
            done, err = _delete_reg_key(res.path, batch_id)
            if done:
                ok += 1
            else:
                errors.append((res.path, err))
    return ok, errors


def _delete_reg_key(full_path: str, batch_id: str) -> tuple[bool, str]:
    """先导出 .reg 备份，再删除；HKLM 需要管理员。"""
    backup_dir = os.path.join(paths.data_dir("quarantine"), batch_id, "regbackup")
    try:
        os.makedirs(backup_dir, exist_ok=True)
    except OSError as exc:
        return False, f"无法创建备份目录：{exc}"
    safe = re.sub(r"[^0-9A-Za-z_.-]+", "_", full_path)[-80:]
    backup = os.path.join(backup_dir, f"{safe}.reg")
    try:
        if os.path.isfile(backup):
            os.remove(backup)
    except OSError:
        pass
    try:
        subprocess.run(["reg", "export", full_path, backup, "/y"], capture_output=True, timeout=30)
        if not os.path.isfile(backup):
            return False, "注册表导出失败（可能权限不足）"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"注册表导出失败：{exc}"
    try:
        proc = subprocess.run(["reg", "delete", full_path, "/f"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, f"注册表删除失败：{exc}"
    if proc.returncode != 0:
        return False, "注册表删除失败（HKLM 需要管理员权限）"
    return True, ""

