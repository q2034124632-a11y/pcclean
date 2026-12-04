"""重装系统向导：只读体检 + 本地备份 + 官方引导。

这个模块刻意**不**下载镜像、**不**碰激活、**不**格式化磁盘。
它只做三件合规且有用的事：

1. 体检：把"你这台机器现在是什么状态"说清楚（固件、BitLocker、TPM、磁盘、空间、OEM 密钥）；
2. 备份：导出第三方驱动、列用户资料体积并复制到别的盘、导出一份装机软件清单；
3. 引导：把用户送到微软官方页面做启动盘，并给出重装后的步骤清单。

任何"需要管理员"的动作在普通权限下都返回清楚的原因，不静默失败。
"""

from __future__ import annotations

import ctypes
import json
import os
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from . import paths, softmgr, winutil

MB = 1024 * 1024
GB = 1024 * MB

# 官方入口，只有这两个，不给第三方镜像站
MEDIA_URL_WIN11 = "https://www.microsoft.com/zh-cn/software-download/windows11"
MEDIA_URL_WIN10 = "https://www.microsoft.com/zh-cn/software-download/windows10"

FIRMWARE_BIOS = 1
FIRMWARE_UEFI = 2

USER_FOLDERS = ("Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music")

_VENDOR_KEYS = (
    (("asus", "ami"), "F2 / Del"),
    (("lenovo", "thinkpad"), "F1 / F2（部分机型机身上的小孔）"),
    (("hewlett", "hp"), "F10 / Esc"),
    (("dell",), "F2 / F12"),
    (("acer",), "F2"),
    (("micro-star", "msi"), "Del"),
    (("gigabyte",), "Del / F12"),
    (("huawei", "honor"), "F2"),
    (("xiaomi", "redmi"), "F2"),
    (("samsung",), "F2"),
)


# ---------------------------------------------------------------- 固件 / 厂商
def firmware_type() -> int:
    """1=传统 BIOS，2=UEFI，0=没问出来（老系统没有这个 API）。"""
    try:
        fn = ctypes.windll.kernel32.GetFirmwareType
    except (AttributeError, OSError):
        return 0
    value = ctypes.c_int(0)
    try:
        if not fn(ctypes.byref(value)):
            return 0
    except OSError:
        return 0
    return int(value.value)


def describe_firmware(code: int) -> str:
    if code == FIRMWARE_UEFI:
        return "UEFI（新式）"
    if code == FIRMWARE_BIOS:
        return "传统 BIOS（Legacy）"
    return "没识别出来"


def bios_key_hint(manufacturer: Optional[str]) -> str:
    text = (manufacturer or "").lower()
    for tokens, key in _VENDOR_KEYS:
        if any(token in text for token in tokens):
            return key
    return "开机时连按 F2 / Del（不同品牌不一样，屏幕第一屏通常有提示）"


# ---------------------------------------------------------------- 命令行采集
def run_capture(args: List[str], timeout: int = 20) -> str:
    """跑一个命令，输出写临时文件再读——避免管道被孙进程占住导致卡死。"""
    fd, name = tempfile.mkstemp(prefix="pcclean-cmd-", suffix=".txt", dir=_safe_tmp_dir())
    os.close(fd)
    sink = None
    try:
        sink = open(name, "wb")
        proc = subprocess.Popen(
            args,
            stdin=subprocess.DEVNULL,
            stdout=sink,
            stderr=subprocess.STDOUT,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
        try:
            proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                    capture_output=True,
                    timeout=10,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            except (OSError, subprocess.SubprocessError):
                pass
            return ""
        sink.flush()
        sink.close()
        sink = None
        with open(name, "rb") as fh:
            return fh.read().decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        if sink is not None:
            try:
                sink.close()
            except OSError:
                pass
        try:
            os.remove(name)
        except OSError:
            pass


def _safe_tmp_dir() -> str:
    try:
        return paths.data_dir("tmp")
    except Exception:  # noqa: BLE001 - 没有可写目录就用系统临时目录
        return tempfile.gettempdir()


def _powershell(script: str, timeout: int = 25) -> str:
    prefix = "try { [Console]::OutputEncoding=[Text.Encoding]::UTF8 } catch {};\n"
    return run_capture(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            prefix + script,
        ],
        timeout=timeout,
    )


def _ps_json(script: str) -> Optional[dict]:
    raw = _powershell(script).strip()
    if not raw or not raw.startswith(("{", "[")):
        return None
    try:
        return json.loads(raw)
    except ValueError:
        return None


# ---------------------------------------------------------------- 解析纯函数
def parse_secure_boot(text: str) -> Optional[bool]:
    low = (text or "").strip().lower()
    if not low or "not recognized" in low or "不受支持" in low:
        return None
    if low.startswith("true") or low.startswith("真"):
        return True
    if low.startswith("false") or low.startswith("假"):
        return False
    return None


def parse_tpm(text: str) -> Optional[str]:
    match = re.search(r"\b(\d+\.\d+)\b", text or "")
    return match.group(1) if match else None


def parse_manage_bde(text: str) -> str:
    low = (text or "").lower()
    if not low.strip():
        return "未知"
    if "完全加密" in text or "fully encrypted" in low:
        return "已加密"
    if "加密进行中" in text or "encryption in progress" in low:
        return "正在加密"
    if "已解密" in text or "fully decrypted" in low:
        return "未加密"
    if "已暂停" in text or "suspended" in low:
        return "已暂停保护"
    if "未启用" in text or "not enabled" in low or "protection off" in low:
        return "未加密"
    return "未知"


def _gb(value) -> float:
    try:
        return round(float(value) / GB, 1)
    except (TypeError, ValueError):
        return 0.0


# ---------------------------------------------------------------- 体检
@dataclass
class Disk:
    drive: str
    total_gb: float
    free_gb: float

    @property
    def text(self) -> str:
        return f"{self.drive} 共 {self.total_gb} GB，可用 {self.free_gb} GB"


@dataclass
class SystemReport:
    windows_name: str = ""
    version: str = ""
    build: str = ""
    edition: str = ""
    arch: str = ""
    manufacturer: str = ""
    model: str = ""
    firmware_code: int = 0
    secure_boot: Optional[bool] = None
    tpm_version: Optional[str] = None
    cpu: str = ""
    ram_gb: float = 0.0
    disks: List[Disk] = field(default_factory=list)
    system_drive: str = "C"
    bitlocker: str = "未知"
    oem_key_present: bool = False
    is_admin: bool = False

    @property
    def firmware_text(self) -> str:
        return describe_firmware(self.firmware_code)

    @property
    def free_gb(self) -> float:
        for disk in self.disks:
            if disk.drive.upper() == self.system_drive.upper():
                return disk.free_gb
        return 0.0

    def to_dict(self) -> dict:
        data = {
            "windows": self.windows_name,
            "version": self.version,
            "build": self.build,
            "edition": self.edition,
            "arch": self.arch,
            "manufacturer": self.manufacturer,
            "model": self.model,
            "firmware": self.firmware_text,
            "secure_boot": self.secure_boot,
            "tpm": self.tpm_version,
            "cpu": self.cpu,
            "ram_gb": self.ram_gb,
            "disks": [{"drive": d.drive, "total_gb": d.total_gb, "free_gb": d.free_gb} for d in self.disks],
            "system_drive": self.system_drive,
            "bitlocker": self.bitlocker,
            "oem_key_present": self.oem_key_present,
            "is_admin": self.is_admin,
        }
        return data


def windows_label(product: str, build: str) -> str:
    """Win11 的注册表里 ProductName 仍写 'Windows 10'，只能靠 build 号区分。"""
    text = (product or "Windows").strip()
    try:
        number = int((build or "0").split(".")[0])
    except ValueError:
        number = 0
    if number >= 22000 and "Windows 10" in text:
        return text.replace("Windows 10", "Windows 11", 1)
    return text


def _windows_info() -> Dict[str, str]:
    info = {
        "windows": "Windows",
        "version": "",
        "build": "",
        "edition": "",
        "arch": "",
    }
    try:
        import platform

        info["arch"] = platform.machine() or "未知"
        info["windows"] = f"Windows {platform.release()}"
    except Exception:  # noqa: BLE001
        pass
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
        ) as key:
            def get(name: str) -> str:
                try:
                    return str(winreg.QueryValueEx(key, name)[0])
                except OSError:
                    return ""

            product = get("ProductName")
            edition = get("EditionID")
            info["windows"] = product or info["windows"]
            info["edition"] = edition or product
            info["version"] = get("DisplayVersion") or get("ReleaseId")
            build = get("CurrentBuildNumber")
            ubr = get("UBR")
            info["build"] = f"{build}.{ubr}" if build and ubr else build
            info["windows"] = windows_label(product or info["windows"], build)
    except (OSError, ImportError):
        pass
    return info


def secure_boot_registry() -> Optional[bool]:
    """非管理员也能读的安全启动状态（Confirm-SecureBootUEFI 往往要提权）。"""
    try:
        import winreg

        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\SecureBoot\State"
        ) as key:
            value, _typ = winreg.QueryValueEx(key, "UEFISecureBootEnabled")
            return bool(int(value))
    except (OSError, ValueError, ImportError):
        return None


def _system_facts() -> Dict[str, object]:
    """一次 PowerShell 拿齐厂商/型号/CPU/内存/磁盘/安全启动/TPM。"""
    script = r"""
$cs = $null
try { $cs = Get-CimInstance Win32_ComputerSystem -ErrorAction Stop } catch {}
$os = @{}
if ($cs) {
  $os.manufacturer = [string]$cs.Manufacturer
  $os.model = [string]$cs.Model
  $os.ram = [double]$cs.TotalPhysicalMemory
}
try { $os.cpu = [string](Get-CimInstance Win32_Processor -ErrorAction Stop | Select-Object -First 1).Name } catch {}
try {
  $os.disks = @(Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" -ErrorAction Stop |
    ForEach-Object { @{ drive = [string]$_.DeviceID; total = [double]$_.Size; free = [double]$_.FreeSpace } })
} catch {}
try { $os.secure_boot = [bool](Confirm-SecureBootUEFI -ErrorAction Stop) } catch { $os.secure_boot = $null }
try {
  $tpm = Get-CimInstance -Namespace root/cimv2/security/microsofttpm -Class Win32_Tpm -ErrorAction Stop
  $os.tpm = [string]$tpm.SpecVersion
} catch { $os.tpm = $null }
try { $os.oem_key = [string]([string](Get-CimInstance SoftwareLicensingService -ErrorAction Stop).OA3xOriginalProductKey) } catch {}
$os | ConvertTo-Json -Compress -Depth 4
"""
    return _ps_json(script) or {}


def _bitlocker_state(drive: str = "C:") -> str:
    text = run_capture(["manage-bde", "-status", drive], timeout=20)
    return parse_manage_bde(text)


def collect_report() -> SystemReport:
    windows = _windows_info()
    facts = _system_facts()
    report = SystemReport(
        windows_name=str(windows.get("windows") or "Windows"),
        version=str(windows.get("version") or ""),
        build=str(windows.get("build") or ""),
        edition=str(windows.get("edition") or ""),
        arch=str(windows.get("arch") or ""),
        manufacturer=str(facts.get("manufacturer") or ""),
        model=str(facts.get("model") or ""),
        firmware_code=firmware_type(),
        secure_boot=parse_secure_boot("true" if facts.get("secure_boot") is True else ""),
        tpm_version=parse_tpm(str(facts.get("tpm") or "")),
        cpu=str(facts.get("cpu") or "").strip(),
        ram_gb=_gb(facts.get("ram")),
        is_admin=winutil.is_admin(),
        oem_key_present=bool(str(facts.get("oem_key") or "").strip()),
    )
    if "secure_boot" in facts and facts["secure_boot"] is not None:
        report.secure_boot = bool(facts["secure_boot"])
    if report.secure_boot is None:
        report.secure_boot = secure_boot_registry()
    for item in facts.get("disks") or []:
        try:
            report.disks.append(
                Disk(
                    drive=str(item.get("drive") or ""),
                    total_gb=_gb(item.get("total")),
                    free_gb=_gb(item.get("free")),
                )
            )
        except (AttributeError, TypeError):
            continue
    report.disks.sort(key=lambda d: d.drive)
    report.bitlocker = _bitlocker_state(f"{report.system_drive}:")
    return report


# ---------------------------------------------------------------- 风险提示
def warnings(report: SystemReport) -> List[str]:
    out: List[str] = []
    if report.bitlocker == "已加密":
        out.append(
            "这台机器的 C 盘开着 BitLocker：重装会要求恢复密钥，"
            "先到「设置 → 隐私和安全性 → 设备加密」或微软账户里把恢复密钥抄下来/打印出来，"
            "否则资料可能取不回。"
        )
    elif report.bitlocker == "正在加密":
        out.append("BitLocker 正在加密，等它加密完再动，中途断电有风险。")
    elif report.bitlocker == "未知":
        out.append(
            "BitLocker 状态没读到（读它通常要管理员）：重装前自己看一眼"
            "「设置 → 隐私和安全性 → 设备加密」，开着就先抄恢复密钥。"
        )
    if report.firmware_code == FIRMWARE_UEFI and report.secure_boot is False:
        out.append(
            "UEFI 机器但安全启动是关的：如果启动盘进不去，先到 BIOS 里把 Secure Boot 打开"
            "（或在启动菜单里选带 UEFI 前缀的 U 盘）。"
        )
    if report.firmware_code == FIRMWARE_UEFI and report.tpm_version is None:
        out.append(
            "没读到 TPM（虚拟机或需要管理员权限的机器常见）：装 Windows 11 前先确认主板有 TPM 2.0。"
        )
    if report.ram_gb and report.ram_gb < 4:
        out.append(f"内存只有 {report.ram_gb} GB，装 Win11 会明显吃力，建议先加内存或装 Win10。")
    if report.free_gb and report.free_gb < 20:
        out.append(f"系统盘只剩 {report.free_gb} GB，做启动盘和备份前先腾出至少 20 GB。")
    if not report.oem_key_present:
        out.append("没读到主板里的 OEM 密钥：重装后可能需要手动输入密钥，先把现在的密钥记下来（设置 → 系统 → 激活）。")
    if not report.is_admin:
        out.append("当前不是管理员：导出驱动、禁用 BitLocker 这些步骤会失败，需要「以管理员身份」再开一次。")
    return out


# ---------------------------------------------------------------- 资料备份
def list_user_folders() -> List[Tuple[str, int, str]]:
    """返回 [(名称, 字节数, 路径)]，只列真实存在的。"""
    home = os.environ.get("USERPROFILE") or os.path.expanduser("~")
    out: List[Tuple[str, int, str]] = []
    for name in USER_FOLDERS:
        path = os.path.join(home, name)
        if not os.path.isdir(path):
            continue
        size, _files, _truncated = softmgr.dir_size(path, max_files=50_000)
        out.append((name, size, path))
    return out


def plan_data_backup(names: Optional[List[str]] = None, dest: str = "") -> List[dict]:
    """只算计划，不动文件。"""
    plan: List[dict] = []
    for name, size, path in list_user_folders():
        if names and name not in names:
            continue
        plan.append(
            {
                "name": name,
                "source": path,
                "dest": os.path.join(dest, name) if dest else "",
                "size": size,
                "size_text": winutil.human_size(size),
            }
        )
    return plan


def copy_user_data(
    dest: str,
    names: Optional[List[str]] = None,
    progress: Optional[Callable[[str, int], None]] = None,
    cancel=None,
) -> dict:
    """把选中的用户目录复制到 dest。跨盘时是真拷贝，同盘也会走拷贝（不移动）。"""
    result = {"copied_files": 0, "copied_bytes": 0, "errors": []}
    if not dest:
        result["errors"].append(("", "没有指定备份目标目录"))
        return result
    plan = plan_data_backup(names, dest)
    if not plan:
        result["errors"].append(("", "没有可备份的用户目录"))
        return result
    dest_abs = os.path.abspath(dest)
    for entry in plan:
        source = entry["source"]
        if dest_abs == os.path.abspath(source) or dest_abs.startswith(os.path.abspath(source) + os.sep):
            result["errors"].append((source, "目标目录在被备份的目录里，会无限复制，已跳过"))
            continue
        target = entry["dest"]
        try:
            os.makedirs(target, exist_ok=True)
        except OSError as exc:
            result["errors"].append((target, f"{type(exc).__name__}: {exc}"))
            continue
        for root, dirs, files in os.walk(source):
            if cancel is not None and cancel.is_set():
                return result
            for name in files:
                src = os.path.join(root, name)
                rel = os.path.relpath(src, source)
                dst = os.path.join(target, rel)
                try:
                    os.makedirs(os.path.dirname(dst), exist_ok=True)
                    size = os.path.getsize(src)
                    shutil.copy2(src, dst)
                    result["copied_files"] += 1
                    result["copied_bytes"] += size
                    if progress is not None:
                        progress(rel, size)
                except (OSError, shutil.Error) as exc:
                    result["errors"].append((src, f"{type(exc).__name__}: {exc}"))
    return result


# ---------------------------------------------------------------- 驱动导出
def backup_drivers(dest: str) -> dict:
    """用系统自带 pnputil 导出第三方驱动，不需要第三方工具。"""
    info = {"ok": False, "message": "", "exported": 0, "dir": dest}
    if not winutil.is_admin():
        info["message"] = (
            "导出驱动需要管理员权限：先点主界面的「以管理员身份重试」，或在管理员命令窗口里运行。"
        )
        return info
    if not dest:
        info["message"] = "没有指定驱动备份目录。"
        return info
    try:
        os.makedirs(dest, exist_ok=True)
    except OSError as exc:
        info["message"] = f"建目录失败：{type(exc).__name__}: {exc}"
        return info
    text = run_capture(["pnputil", "/export-driver", "*", dest], timeout=180)
    infs = 0
    for root, _dirs, files in os.walk(dest):
        infs += sum(1 for name in files if name.lower().endswith(".inf"))
    info["exported"] = infs
    if infs > 0:
        info["ok"] = True
        info["message"] = f"已导出 {infs} 个驱动包到 {dest}"
    else:
        info["message"] = (
            "没有导出任何驱动。"
            + (f"系统返回：{text.strip()[:200]}" if text.strip() else "")
        )
    return info


# ---------------------------------------------------------------- 装机清单
def export_app_list(target: str) -> str:
    """把当前装的软件导成 CSV，重装后照着装。"""
    apps = softmgr.scan_installed(sort_key="name")
    lines = ["名称,版本,发布者,体积(字节),安装日期,类型"]
    for app in apps:
        row = [
            app.name,
            app.version,
            app.publisher,
            str(app.size_bytes),
            app.install_date_text,
            "商店应用" if getattr(app, "is_appx", False) else "传统软件",
        ]
        lines.append(",".join(_csv_cell(cell) for cell in row))
    folder = os.path.dirname(os.path.abspath(target))
    if folder:
        os.makedirs(folder, exist_ok=True)
    with open(target, "w", encoding="utf-8-sig", newline="") as fh:
        fh.write("\r\n".join(lines) + "\r\n")
    return target


def _csv_cell(value: str) -> str:
    text = str(value or "").replace('"', '""')
    if any(ch in text for ch in (",", '"', "\n", "\r")):
        return f'"{text}"'
    return text


# ---------------------------------------------------------------- 文案
def media_guide(report: SystemReport) -> List[str]:
    key = bios_key_hint(report.manufacturer)
    return [
        "1. 找一个 8GB 以上的空 U 盘（会被清空，里面别放东西）。",
        "2. 打开微软官方页面，下载「媒体创建工具」（只从官方下载，别用第三方镜像站）：",
        f"   Windows 11：{MEDIA_URL_WIN11}",
        f"   Windows 10：{MEDIA_URL_WIN10}",
        "3. 运行工具 → 接受协议 → 选择「为另一台电脑创建安装介质」→ 选 U 盘 → 等待写完。",
        f"4. 重启，开机时按 {key} 进启动菜单，选带「UEFI」字样的 U 盘（你这台是{report.firmware_text}）。",
        "5. 安装界面里选「自定义：仅安装 Windows」，把系统分区格式化后装到该分区。",
        "",
        "注意：本工具不提供 Windows 镜像、不提供激活工具，镜像和密钥请走官方渠道。",
    ]


def post_install_steps(report: SystemReport) -> List[str]:
    steps = [
        "1. 连上网，先把 Windows Update 跑完（设置 → Windows 更新 → 检查更新）。",
        "2. 装回驱动：把之前导出的驱动目录拷回来，管理员命令行执行：",
        "   pnputil /add-driver <驱动目录>\\*.inf /subdirs /install",
        "3. 恢复资料：把备份盘里的 Desktop/Documents/Downloads/Pictures/Videos/Music 拷回对应用户目录。",
        "4. 确认激活：设置 → 系统 → 激活；OEM 机器一般联网自动激活。",
        "5. 照着「装机软件清单.csv」把常用软件装回来（清单里带体积，能看出哪些是大头）。",
        "6. 装完再跑一次本工具的清理和软件管理，把更新缓存、旧驱动包清掉。",
    ]
    if not report.oem_key_present:
        steps.append("7. 这台机器没读到 OEM 密钥，激活时可能需要手动输入购买时拿到的密钥。")
    return steps


def build_text_report(report: SystemReport) -> str:
    lines = [
        "=== 现状 ===",
        f"系统：{report.windows_name} {report.version}（{report.edition} / {report.arch}）",
        f"版本号：{report.build}",
        f"机器：{report.manufacturer} {report.model}".strip(),
        f"固件：{report.firmware_text}　安全启动：{_tri(report.secure_boot)}　TPM：{report.tpm_version or '未检测到'}",
        f"CPU：{report.cpu or '未知'}　内存：{report.ram_gb} GB",
        f"BitLocker：{report.bitlocker}　OEM 密钥：{'有' if report.oem_key_present else '没读到'}",
        "磁盘：" + ("；".join(d.text for d in report.disks) or "未读到"),
        "",
        "=== 要先处理的事 ===",
    ]
    items = warnings(report)
    lines.extend(f"- {item}" for item in items) if items else lines.append("- 没有发现明显风险")
    lines.extend(["", "=== 资料备份计划 ==="])
    plan = plan_data_backup()
    if not plan:
        lines.append("- 没找到标准用户目录")
    for entry in plan:
        lines.append(f"- {entry['name']}：{entry['size_text']}（{entry['source']}）")
    lines.extend(["", "=== 做启动盘 ==="])
    lines.extend(media_guide(report))
    lines.extend(["", "=== 重装之后 ==="])
    lines.extend(post_install_steps(report))
    return "\n".join(lines)


def _tri(value: Optional[bool]) -> str:
    if value is True:
        return "开"
    if value is False:
        return "关"
    return "没读到"
