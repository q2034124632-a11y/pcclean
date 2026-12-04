"""广告与弹窗来源排查：启动项、计划任务、快捷方式劫持、hosts 篡改。

设计原则（和清理模块一致，但更保守）：
1. 全部只读扫描，默认**不动手**；每一条都要用户看清证据后勾选；
2. 任何修改前先备份到 %LOCALAPPDATA%\\PCClean\\adbackup\\<时间戳>\\，
   备份里保留原始注册表值 / 任务 XML / 快捷方式文件本身；
3. 只处理"有明确证据"的项：命令指向临时目录、命令里带脚本宿主、
   快捷方式被改成打开网址、hosts 把常见域名指到 127.0.0.1。
   不做"看名字像广告就删"的猜测——那才是真正的误删来源。
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from datetime import datetime

from . import paths

try:  # 注册表只在 Windows 上可用；测试时可以把本模块的 winreg 换成假实现
    import winreg  # type: ignore[import-not-found]
except ImportError:  # pragma: no cover - 非 Windows
    winreg = None  # type: ignore[assignment]

# ---------------------------------------------------------------- 证据规则
TEMP_TOKENS = (
    "\\temp\\",
    "\\tmp\\",
    "\\appdata\\local\\temp",
    "\\windows\\temp",
    "\\downloads\\",
    "$recycle.bin",
)
SCRIPT_HOSTS = ("wscript.exe", "cscript.exe", "mshta.exe", "rundll32.exe")
SHELL_WRAPPERS = ("cmd.exe", "powershell.exe", "pwsh.exe")
SUSPICIOUS_URL = re.compile(r"https?://", re.I)
RANDOM_NAME = re.compile(r"^[a-z0-9]{6,12}$", re.I)
# hosts 里这些映射基本是本地服务，不算劫持
HOSTS_BENIGN = (
    "localhost",
    "localhost.localdomain",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "wpad",
)
HOSTS_WHITELIST_HOSTS = (
    "127.0.0.1",
    "::1",
    "0.0.0.0",
)

SEVERITY_HIGH = "high"
SEVERITY_MEDIUM = "medium"
SEVERITY_LOW = "low"
SEVERITY_LABEL = {SEVERITY_HIGH: "高", SEVERITY_MEDIUM: "中", SEVERITY_LOW: "低"}

KIND_LABEL = {
    "startup": "开机启动项",
    "startup_folder": "启动文件夹",
    "task": "计划任务",
    "shortcut": "快捷方式",
    "hosts": "hosts 劫持",
}


@dataclass
class Finding:
    kind: str
    severity: str
    title: str
    location: str
    detail: str
    suggestion: str
    fix_kind: str  # delete_run_value / disable_task / delete_file / none
    payload: dict = field(default_factory=dict)
    checked: bool = False

    @property
    def id(self) -> str:
        name = str(self.payload.get("name", "") or "")
        return f"{self.kind}:{self.location}:{name}" if name else f"{self.kind}:{self.location}"


# ---------------------------------------------------------------- 工具
def _expand(cmd: str) -> str:
    return os.path.expandvars(cmd or "")


def _exe_path(cmd: str) -> str:
    """从命令行里取可执行文件路径。"""
    cmd = (cmd or "").strip()
    if not cmd:
        return ""
    if cmd.startswith('"'):
        end = cmd.find('"', 1)
        if end > 0:
            return cmd[1:end]
    # 取第一个 .exe/.com/.bat/.cmd/.vbs 结尾的片段
    m = re.match(r"^(.+?\.(?:exe|com|bat|cmd|vbs|js))(\s|$)", cmd, re.I)
    if m:
        return m.group(1)
    return cmd.split(" ")[0]


def _exe_exists(exe: str) -> bool:
    """命令里的程序是否真的存在。

    裸文件名（如计划任务里常见的 "BthUdTask.exe"）不是"文件不存在"，
    要按 System32 / PATH 去查；$(Arg0) 这类任务宏先去掉再判断。
    """
    path = _expand(exe).strip().strip('"')
    path = re.sub(r"\$\([^)]*\)", "", path).strip().strip('"')
    if not path:
        return False
    if os.path.isabs(path) or "\\" in path or "/" in path:
        return os.path.exists(path)
    return shutil.which(path) is not None


def _looks_suspicious(cmd: str, name: str = "") -> tuple[bool, str]:
    """返回 (是否可疑, 理由)。只认明确证据，不做名字联想。"""
    low = _expand(cmd).lower()
    raw_low = (cmd or "").lower()
    exe = _exe_path(cmd)
    exe_low = exe.lower()

    # 命令里可能原样写着 %TEMP%，也可能已经被展开成真实路径，两种都要认
    for token in TEMP_TOKENS:
        if token in low or token in raw_low.replace("%temp%", "\\temp\\").replace("%tmp%", "\\tmp\\"):
            return True, "命令指向临时/下载目录，正规软件不会这样常驻"
    if any(host in exe_low for host in SCRIPT_HOSTS):
        if SUSPICIOUS_URL.search(low) or ".vbs" in low or ".js" in low or ".hta" in low:
            return True, "通过脚本宿主执行脚本，是弹窗广告最常见的落地方式"
    for host in SHELL_WRAPPERS:
        if host in exe_low and (SUSPICIOUS_URL.search(low) or "\\temp\\" in low):
            return True, "用命令行/ PowerShell 拉起远程或临时文件"
    if not exe:
        return False, ""
    if not _exe_exists(exe):
        base = os.path.splitext(os.path.basename(_expand(exe).strip().strip('"')))[0]
        # 只有"随机名字 + 带数字"才敢判高；普通名字的缺失只当卸载残留提示
        if RANDOM_NAME.match(base) and re.search(r"\d", base):
            return True, "程序已不存在，但启动项还在（典型广告卸载残留）"
        return False, "程序已不存在（可能是卸载残留，可安全删除该项）"
    return False, ""


# ---------------------------------------------------------------- 启动项
RUN_KEYS = (
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKCU"),
    (r"Software\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
    (r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "HKLM"),
    (r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run", "HKLM"),
)


def scan_startup() -> list[Finding]:
    if winreg is None:  # pragma: no cover - 非 Windows
        return []

    out: list[Finding] = []
    for sub, hive_name in RUN_KEYS:
        hive = winreg.HKEY_CURRENT_USER if hive_name == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            key = winreg.OpenKey(hive, sub, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY)
        except OSError:
            continue
        with key:
            i = 0
            while True:
                try:
                    name, value, _type = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if not isinstance(value, str) or not value.strip():
                    continue
                sus, why = _looks_suspicious(value, name)
                exe = _exe_path(value)
                exists = _exe_exists(exe)
                severity = SEVERITY_HIGH if sus else SEVERITY_LOW
                if not sus and exists:
                    continue  # 正常启动项不打扰用户
                out.append(
                    Finding(
                        kind="startup",
                        severity=severity,
                        title=name,
                        location=f"{hive_name}\\{sub}",
                        detail=f"命令：{value}\n程序是否存在：{'是' if exists else '否'}"
                        + (f"\n风险理由：{why}" if why else ""),
                        suggestion="删除该启动项（会先备份原值，可在备份目录恢复）",
                        fix_kind="delete_run_value",
                        payload={"hive": hive_name, "key": sub, "name": name, "value": value},
                    )
                )
    return out


# ---------------------------------------------------------------- 计划任务
TASKS_DIR = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "Tasks")


def _parse_task_xml(text: str) -> dict | None:
    if "<Task" not in text:
        return None
    # Windows 自带任务文件是 UTF-16，声明里写着 encoding="UTF-16"；
    # 直接交给 fromstring 会因声明与实际编码不符而解析失败，先去掉声明。
    text = re.sub(r"^\s*<\?xml[^>]*\?>", "", text, count=1)
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        return None
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    actions = root.findall(".//t:Actions/t:Exec", ns)
    if not actions:
        return None
    cmd = actions[0].findtext("t:Command", default="", namespaces=ns)
    args = actions[0].findtext("t:Arguments", default="", namespaces=ns)
    desc = root.findtext(".//t:Description", default="", namespaces=ns) or ""
    enabled = (root.findtext(".//t:Settings/t:Enabled", default="true", namespaces=ns) or "true").lower()
    return {
        "command": cmd,
        "arguments": args,
        "description": desc,
        "enabled": enabled != "false",
    }


def _parse_task_file(path: str) -> dict | None:
    try:
        with open(path, "r", encoding="utf-16") as fh:
            text = fh.read()
    except (OSError, UnicodeError):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                text = fh.read()
        except OSError:
            return None
    return _parse_task_xml(text)


def _iter_com_tasks() -> list | None:
    """用任务计划服务（COM）读任务：标准用户也能读到自己的任务，
    而直接读 C:\\Windows\\System32\\Tasks 目录普通权限会被拒绝。
    返回 None 表示 COM 不可用，交给文件遍历兜底。"""
    try:
        import win32com.client  # type: ignore[import-not-found]
    except Exception:  # pragma: no cover - 没装 pywin32
        return None

    try:
        service = win32com.client.Dispatch("Schedule.Service")
        service.Connect()
    except Exception:  # pragma: no cover - 服务异常
        return None

    tasks: list = []

    def walk(folder) -> None:
        try:
            items = folder.GetTasks(1)  # 1 = 含隐藏任务
        except Exception:
            items = None
        if items is not None:
            for i in range(1, items.Count + 1):
                try:
                    tasks.append(items.Item(i))
                except Exception:
                    continue
        try:
            subs = folder.GetFolders(0)
        except Exception:
            return
        for i in range(1, subs.Count + 1):
            try:
                walk(subs.Item(i))
            except Exception:
                continue

    try:
        walk(service.GetFolder("\\"))
    except Exception:
        return None
    return tasks


def _task_finding(info: dict, name: str, location: str) -> Finding | None:
    cmd = f'"{info["command"]}" {info["arguments"]}'.strip()
    sus, why = _looks_suspicious(cmd)
    if not sus:
        return None
    return Finding(
        kind="task",
        severity=SEVERITY_HIGH,
        title=name,
        location=location,
        detail=f"命令：{cmd}\n说明：{info['description'] or '（无）'}\n风险理由：{why}",
        suggestion="禁用该计划任务（保留文件，随时可恢复；需要管理员）",
        fix_kind="disable_task",
        payload={"name": name, "file": location, "enabled": info["enabled"]},
    )


def scan_tasks() -> list[Finding]:
    out: list[Finding] = []

    com_tasks = _iter_com_tasks()
    if com_tasks is not None:
        for task in com_tasks:
            try:
                xml = task.Xml
                name = task.Path or f"\\{task.Name}"
            except Exception:
                continue
            info = _parse_task_xml(xml)
            if not info:
                continue
            finding = _task_finding(info, name, name)
            if finding:
                out.append(finding)
        return out

    if not os.path.isdir(TASKS_DIR):
        return out
    try:
        readable = bool(os.listdir(TASKS_DIR))
    except OSError:
        readable = False
    if not readable:
        # 读不到就要说读不到，不能让用户以为"没查出问题 = 没问题"
        return [
            Finding(
                kind="task",
                severity=SEVERITY_LOW,
                title="计划任务未能检查（权限不足）",
                location="（系统任务目录）",
                detail="以普通权限运行时读不到任务目录，这一项没有检查。\n"
                "以管理员身份重新运行，或用「以管理员身份运行」启动本工具，可以得到完整结果。",
                suggestion="以管理员身份重新运行后再检查",
                fix_kind="none",
                payload={"checked": False},
            )
        ]
    for rel_root, _dirs, files in os.walk(TASKS_DIR):
        for fn in files:
            full = os.path.join(rel_root, fn)
            info = _parse_task_file(full)
            if not info:
                continue
            task_name = "\\" + os.path.relpath(full, TASKS_DIR).replace(os.sep, "\\")
            finding = _task_finding(info, task_name, full)
            if finding:
                out.append(finding)
    return out


# ---------------------------------------------------------------- 快捷方式
def _lnk_strings(path: str) -> list[str]:
    """从 .lnk 里抽出 UTF-16LE 可见字符串，用于发现被改写的目标。"""
    try:
        with open(path, "rb") as fh:
            data = fh.read()
    except OSError:
        return []
    chunks = re.findall(rb"(?:[\x20-\x7e]\x00){4,}", data)
    return [c.decode("utf-16le", "ignore") for c in chunks]


def _shortcut_dirs() -> list[str]:
    dirs = []
    for base in (
        os.path.join(os.environ.get("USERPROFILE", ""), "Desktop"),
        os.path.join(os.environ.get("PUBLIC", r"C:\Users\Public"), "Desktop"),
        os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs"),
        os.path.join(os.environ.get("PROGRAMDATA", r"C:\ProgramData"), r"Microsoft\Windows\Start Menu\Programs"),
    ):
        if base and os.path.isdir(base):
            dirs.append(base)
    return dirs


def _classify_lnk(strings: list[str]) -> tuple[str | None, str]:
    """给快捷方式定性。返回 (severity 或 None, 证据)。

    只看"目标是什么"，不做关键字联想——之前按关键字匹配时，
    Windows 自带的 PowerShell ISE 快捷方式（描述里含 powershell.exe）会被误报。
    """
    joined = " ".join(strings)
    targets = [s.strip() for s in strings if re.search(r"\.(exe|com|bat|cmd|vbs|js|hta)\s*$", s.strip(), re.I)]
    script_targets = [t for t in targets if re.search(r"\.(vbs|js|hta|bat|cmd)\s*$", t, re.I)]
    if script_targets:
        return SEVERITY_HIGH, f"目标指向脚本文件：{script_targets[0][:200]}"

    urls = [s for s in strings if SUSPICIOUS_URL.search(s)]
    if urls:
        if not targets:
            return SEVERITY_HIGH, f"快捷方式没有本地程序目标，只有网址：{urls[0][:200]}"
        exe_hosts = [t for t in targets if any(h in t.lower() for h in SHELL_WRAPPERS + SCRIPT_HOSTS + ("explorer.exe",))]
        if exe_hosts:
            return SEVERITY_HIGH, f"通过 {exe_hosts[0][:80]} 打开网址：{urls[0][:160]}"
        # 有正常 exe 目标、网址只是描述信息 → 不报
    return None, ""


def scan_shortcuts() -> list[Finding]:
    out: list[Finding] = []
    for base in _shortcut_dirs():
        for rel_root, _dirs, files in os.walk(base):
            for fn in files:
                if not fn.lower().endswith(".lnk"):
                    continue
                full = os.path.join(rel_root, fn)
                try:
                    size = os.path.getsize(full)
                except OSError:
                    continue
                if size > 256 * 1024:
                    continue
                severity, evidence = _classify_lnk(_lnk_strings(full))
                if severity is None:
                    continue
                out.append(
                    Finding(
                        kind="shortcut",
                        severity=severity,
                        title=fn,
                        location=full,
                        detail=f"证据：{evidence}\n"
                        "正常快捷方式只指向本地 exe；指向脚本或网址通常是「打开浏览器进导航站」的篡改。",
                        suggestion="删除该快捷方式（先备份原文件；需要的话从开始菜单重新发送一个）",
                        fix_kind="delete_file",
                        payload={"file": full},
                    )
                )
    return out


# ---------------------------------------------------------------- hosts
def hosts_path() -> str:
    return os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "System32", "drivers", "etc", "hosts")


def parse_hosts_suspicious(text: str) -> list[tuple[int, str, str, str]]:
    """返回 [(行号, 原始行, 域名, 指向)]，只挑"把域名指到本机/黑洞"的条目。"""
    bad: list[tuple[int, str, str, str]] = []
    for idx, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("#")[0].split()
        if len(parts) < 2:
            continue
        ip, host = parts[0], parts[1].lower()
        if host in HOSTS_BENIGN:
            continue
        if ip in HOSTS_WHITELIST_HOSTS:
            bad.append((idx, raw, host, ip))
    return bad


def scan_hosts() -> list[Finding]:
    """hosts 只给一条汇总提示：它既可能是安全软件的拦截规则，也可能是劫持，
    逐行刷屏没有意义，也不该让用户去逐条"修复"。"""
    path = hosts_path()
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return []
    bad = parse_hosts_suspicious(text)
    if not bad:
        return []
    lines = [f"第 {idx} 行：{raw.strip()}" for idx, raw, _host, _ip in bad[:15]]
    if len(bad) > 15:
        lines.append(f"…… 其余 {len(bad) - 15} 条略")
    return [
        Finding(
            kind="hosts",
            severity=SEVERITY_LOW,
            title=f"hosts 里有 {len(bad)} 条域名被指向黑洞地址",
            location=path,
            detail="\n".join(lines)
            + "\n\n这有两种可能：\n"
            "  · 某款安全软件 / 广告拦截工具加进去的屏蔽规则（正常，别动）；\n"
            "  · 恶意软件劫持（少见，通常还伴随浏览器主页被改、装了来路不明的扩展）。\n"
            "分不清就保持原样 —— 这些记录本身不会让电脑变慢或偷数据。",
            suggestion="只当提示看；确认是自己装的拦截规则就别动。需要编辑请手动改 hosts",
            fix_kind="none",
            payload={"count": len(bad), "lines": [b[0] for b in bad]},
        )
    ]


def scan_all() -> list[Finding]:
    findings: list[Finding] = []
    for fn in (scan_startup, scan_tasks, scan_shortcuts, scan_hosts):
        try:
            findings.extend(fn())
        except Exception as exc:  # 单个检测器崩了不能影响其它
            findings.append(
                Finding(
                    kind="error",
                    severity=SEVERITY_LOW,
                    title=f"检测器异常：{fn.__name__}",
                    location="",
                    detail=str(exc),
                    suggestion="这一项没查成，可把此信息发给客服",
                    fix_kind="none",
                )
            )
    order = {SEVERITY_HIGH: 0, SEVERITY_MEDIUM: 1, SEVERITY_LOW: 2}
    findings.sort(key=lambda f: (order.get(f.severity, 3), f.kind))
    return findings


# ---------------------------------------------------------------- 修复
class Fixer:
    """所有修复都先备份。备份结构：
    <root>/<时间戳>/manifest.json + 各类原始文件
    """

    def __init__(self, root: str | None = None) -> None:
        try:
            fallback = os.path.join(paths.data_dir(), "adbackup")
        except OSError:
            fallback = os.path.join(os.getcwd(), "PCCleanData", "adbackup")
        self.root = root or fallback
        self.batch = datetime.now().strftime("%Y%m%d-%H%M%S")
        self.batch_dir = os.path.join(self.root, self.batch)
        self.entries: list[dict] = []
        self._manifest_written = False

    def _ensure(self) -> bool:
        try:
            os.makedirs(self.batch_dir, exist_ok=True)
            return True
        except OSError:
            return False

    def _write_manifest(self) -> None:
        try:
            with open(os.path.join(self.batch_dir, "manifest.json"), "w", encoding="utf-8") as fh:
                json.dump({"batch": self.batch, "entries": self.entries}, fh, ensure_ascii=False, indent=2)
            self._manifest_written = True
        except OSError:
            pass

    def fix(self, finding: Finding) -> tuple[bool, str]:
        if finding.fix_kind == "none":
            return False, "这一项只报告，不自动处理"
        if not self._ensure():
            return False, "无法创建备份目录，检查磁盘空间或安全软件拦截"
        handler = {
            "delete_run_value": self._fix_run_value,
            "disable_task": self._fix_task,
            "delete_file": self._fix_file,
        }.get(finding.fix_kind)
        if handler is None:
            return False, f"不支持的修复类型：{finding.fix_kind}"
        ok, msg = handler(finding)
        self._write_manifest()
        return ok, msg

    def _fix_run_value(self, f: Finding) -> tuple[bool, str]:
        if winreg is None:  # pragma: no cover - 非 Windows
            return False, "当前系统不支持注册表操作"

        p = f.payload
        hive = winreg.HKEY_CURRENT_USER if p["hive"] == "HKCU" else winreg.HKEY_LOCAL_MACHINE
        try:
            key = winreg.OpenKey(hive, p["key"], 0, winreg.KEY_READ | winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY)
        except PermissionError:
            return False, "没有权限修改该启动项（HKLM 需要以管理员身份运行）"
        except OSError as exc:
            return False, f"打不开注册表项：{exc}"
        with key:
            self.entries.append({"type": "run_value", "hive": p["hive"], "key": p["key"], "name": p["name"], "value": p["value"]})
            try:
                winreg.DeleteValue(key, p["name"])
            except OSError as exc:
                return False, f"删除失败：{exc}"
            # 确认真的删掉了，避免"报成功其实还在"
            try:
                left = winreg.QueryValueEx(key, p["name"])
            except OSError:
                left = None
            if left is not None:
                return False, "删除后该启动项仍存在，可能被系统立即恢复"
        return True, f"已删除启动项「{p['name']}」，原值已备份"

    def _fix_task(self, f: Finding) -> tuple[bool, str]:
        p = f.payload
        try:
            shutil.copy2(p["file"], os.path.join(self.batch_dir, os.path.basename(p["file"])))
            self.entries.append({"type": "task", "name": p["name"], "file": p["file"]})
        except OSError as exc:
            return False, f"备份任务文件失败：{exc}"
        try:
            proc = subprocess.run(
                ["schtasks", "/Change", "/TN", p["name"], "/DISABLE"],
                capture_output=True,
                text=True,
                timeout=30,
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return False, f"调用 schtasks 失败：{exc}"
        if proc.returncode != 0:
            return False, f"禁用任务失败（可能需要管理员）：{(proc.stderr or proc.stdout or '').strip()[:200]}"
        return True, f"已禁用计划任务「{p['name']}」，任务文件已备份，可在「任务计划程序」里重新启用"

    def _fix_file(self, f: Finding) -> tuple[bool, str]:
        src = f.payload["file"]
        try:
            dest = os.path.join(self.batch_dir, os.path.basename(src))
            if os.path.exists(dest):
                dest = dest + ".bak"
            shutil.copy2(src, dest)
            self.entries.append({"type": "file", "file": src, "backup": dest})
        except OSError as exc:
            return False, f"备份失败：{exc}"
        try:
            os.remove(src)
        except OSError as exc:
            return False, f"删除失败：{exc}"
        return True, "已删除，原文件已备份"

    def list_batches(self) -> list[str]:
        try:
            return sorted(
                (d for d in os.listdir(self.root) if os.path.isdir(os.path.join(self.root, d))),
                reverse=True,
            )
        except OSError:
            return []
