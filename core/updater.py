"""版本与更新：检查 JSON、下载新包、校验 SHA256、（可选）关掉程序后自动替换。

默认没有更新服务器，`PCCLEAN_UPDATE_URL` 为空时直接说"未配置"。

`latest.json` 内容：

    {"version": "1.1.1",
     "url": "https://example.com/pcclean/PCClean-1.1.1.zip",
     "sha256": "下载包的 SHA256（强烈建议填，填了就一定会校验）",
     "notes": "修了几个小问题"}

设计原则：只做用户点过的事。检查要手点，下载要手点，安装要再点且会先备份旧目录。
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tempfile
import urllib.request

from . import paths, version

CURRENT_VERSION = version.__version__
UPDATE_URL = os.environ.get("PCCLEAN_UPDATE_URL", "").strip()
TIMEOUT = 6.0
CHUNK = 256 * 1024


def version_tuple(text: str) -> tuple[int, ...]:
    parts: list[int] = []
    for chunk in str(text).replace("-", ".").split("."):
        digits = "".join(ch for ch in chunk if ch.isdigit())
        parts.append(int(digits) if digits else 0)
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:4])


def is_newer(remote: str, current: str = CURRENT_VERSION) -> bool:
    return version_tuple(remote) > version_tuple(current)


def parse_manifest(raw: str, current: str = CURRENT_VERSION) -> dict:
    """把 latest.json 解析成统一结构；坏数据返回 error，不抛异常。"""
    try:
        data = json.loads(raw)
    except ValueError as exc:
        return {"status": "error", "message": f"更新信息不是合法 JSON：{exc}"}
    remote = str(data.get("version") or "").strip()
    if not remote:
        return {"status": "error", "message": "更新信息里没有版本号。"}
    newer = is_newer(remote, current)
    return {
        "status": "newer" if newer else "latest",
        "version": remote,
        "url": str(data.get("url") or ""),
        "sha256": str(data.get("sha256") or "").lower(),
        "notes": str(data.get("notes") or ""),
        "message": f"发现新版本 {remote}" if newer else f"已是最新版本（{current}）。",
    }


def check_for_update(url: str | None = None) -> dict:
    """返回 {status, version, url, sha256, notes, message}；永不抛异常。"""
    target = (url or UPDATE_URL).strip()
    if not target:
        return {
            "status": "unconfigured",
            "message": "未配置更新地址（设置环境变量 PCCLEAN_UPDATE_URL 后可用）。",
        }
    try:
        req = urllib.request.Request(target, headers={"User-Agent": f"PCClean/{CURRENT_VERSION}"})
        with urllib.request.urlopen(req, timeout=TIMEOUT) as resp:
            raw = resp.read(64 * 1024).decode("utf-8", "replace")
    except (OSError, ValueError) as exc:
        return {"status": "error", "message": f"检查更新失败：{exc}"}
    return parse_manifest(raw, CURRENT_VERSION)


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(CHUNK), b""):
            digest.update(block)
    return digest.hexdigest()


def download_update(
    url: str,
    dest: str | None = None,
    expected_sha256: str = "",
    progress=None,
    timeout: float = 60.0,
) -> dict:
    """下载更新包到 dest（默认放到数据目录的 updates\\ 下），边下边算 SHA256。

    progress(fraction: float) 会被调用，fraction 在 0–1 之间（总长度未知时只报 0）。
    返回 {ok, path, sha256, message}；失败时删掉半截文件。
    """
    target = (url or "").strip()
    if not target:
        return {"ok": False, "message": "没有下载地址。"}
    folder = os.path.dirname(dest) if dest else paths.data_dir("updates")
    try:
        os.makedirs(folder, exist_ok=True)
    except OSError as exc:
        return {"ok": False, "message": f"建不了下载目录：{exc}"}
    name = os.path.basename(target.split("?")[0]) or "PCClean-update.zip"
    path = dest or os.path.join(folder, name)
    digest = hashlib.sha256()
    got = 0
    try:
        req = urllib.request.Request(target, headers={"User-Agent": f"PCClean/{CURRENT_VERSION}"})
        with urllib.request.urlopen(req, timeout=timeout) as resp, open(path, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            while True:
                block = resp.read(CHUNK)
                if not block:
                    break
                out.write(block)
                digest.update(block)
                got += len(block)
                if progress is not None:
                    progress((got / total) if total else 0.0)
    except (OSError, ValueError) as exc:
        _quiet_remove(path)
        return {"ok": False, "message": f"下载失败：{exc}"}
    actual = digest.hexdigest()
    if expected_sha256 and actual != expected_sha256.lower():
        _quiet_remove(path)
        return {
            "ok": False,
            "message": f"下载已完成但校验不一致（可能被中间人改过），已删除。\n期望 {expected_sha256}\n实得 {actual}",
        }
    return {
        "ok": True,
        "path": path,
        "sha256": actual,
        "size": got,
        "message": f"已下载到 {path}（{got} 字节，SHA256 {actual[:16]}…）",
    }


def apply_update_zip(zip_path: str, install_dir: str | None = None, restart: bool = True) -> dict:
    """关掉当前程序，解压新包覆盖并重启。

    只对「目录版」有效：单文件版没有可覆盖的目录，返回失败并让人手动换文件。

    更新的真实难点有三个，这里逐个处理：
      1. 正在运行的 exe/_internal 下的 dll 被占用 → 先 Stop-Process 再等 1 秒；
      2. 客户包有顶层目录（PCClean-1.1.0\）→ 解压到临时目录，自动往里钻一层；
      3. 覆盖失败不能悄悄失败 → 写 apply_update.log，无论成败都尝试把程序拉起来。
    """
    source = os.path.abspath(zip_path)
    if not os.path.isfile(source):
        return {"ok": False, "message": "下载的更新包不见了。"}
    target = install_dir or _frozen_dir()
    if not target:
        return {
            "ok": False,
            "message": "这是单文件版，不能自动覆盖。请手动用新的 exe 替换旧文件。",
        }
    target = os.path.abspath(target)
    exe = os.path.join(target, "PCClean.exe")
    updates_dir = paths.data_dir("updates")
    script = os.path.join(updates_dir, "apply_update.ps1")
    log_path = os.path.join(updates_dir, "apply_update.log")

    body = _UPDATE_SCRIPT
    body = body.replace("@@ZIP@@", source)
    body = body.replace("@@DST@@", target)
    body = body.replace("@@EXE@@", exe)
    body = body.replace("@@LOG@@", log_path)
    body = body.replace("@@RESTART@@", _RESTART_BLOCK if restart else "")

    try:
        os.makedirs(updates_dir, exist_ok=True)
        with open(script, "w", encoding="utf-8-sig", newline="") as handle:
            handle.write(body)
        subprocess.Popen(
            [_POWERSHELL, "-NoProfile", "-ExecutionPolicy", "Bypass", "-WindowStyle", "Hidden",
             "-File", script],
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            close_fds=True,
        )
    except OSError as exc:
        return {"ok": False, "message": f"启动更新脚本失败：{exc}"}
    return {
        "ok": True,
        "message": "更新脚本已启动：窗口关闭后会替换文件并重新打开；过程写在数据目录的 apply_update.log。",
    }


_POWERSHELL = os.environ.get("PCCLEAN_POWERSHELL") or "powershell"

_UPDATE_SCRIPT = r"""$ErrorActionPreference = 'Stop'
Start-Sleep -Seconds 2
$zip = '@@ZIP@@'
$dst = '@@DST@@'
$exe = '@@EXE@@'
$log = '@@LOG@@'
function Log($m) { try { Add-Content -LiteralPath $log -Value ((Get-Date -Format 'HH:mm:ss') + ' ' + $m) -Encoding UTF8 } catch { } }
function Find-PackageRoot($dir) {
    if (Test-Path -LiteralPath (Join-Path $dir 'PCClean\PCClean.exe')) { return $dir }
    $subs = @(Get-ChildItem -LiteralPath $dir -Directory -ErrorAction SilentlyContinue)
    if ($subs.Count -eq 1) {
        $cand = Join-Path $subs[0].FullName 'PCClean\PCClean.exe'
        if (Test-Path -LiteralPath $cand) { return $subs[0].FullName }
    }
    return $dir
}
Log ('开始更新：' + $zip)
try {
    Get-Process -Name 'PCClean*' -ErrorAction SilentlyContinue | ForEach-Object { try { Stop-Process -Id $_.Id -Force } catch { } }
    Start-Sleep -Seconds 1
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ('pcclean-update-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    # 不用 PowerShell 自带的解压命令：5.1 里它按默认代码页读条目名，
    # 包里带中文文件名（安装.bat）或临时目录路径带中文时会直接报“不是有效的路径”。
    [System.IO.Compression.ZipFile]::ExtractToDirectory($zip, $tmp, [System.Text.Encoding]::UTF8)
    $root = Find-PackageRoot $tmp
    Log ('解压根：' + $root)
    # 客户包是 PCClean-1.1.0\PCClean\... 结构：$dst 指向 PCClean\（exe 所在），安装根是它的上一级。
    if (Test-Path -LiteralPath (Join-Path $root 'PCClean\PCClean.exe')) {
        $installRoot = Split-Path $dst
        $newExe = Join-Path (Join-Path $installRoot 'PCClean') 'PCClean.exe'
    } else {
        $installRoot = $dst
        $newExe = Join-Path $dst 'PCClean.exe'
    }
    $bak = Join-Path (Split-Path $installRoot) ('backup-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Copy-Item -Path $installRoot -Destination $bak -Recurse -Force -ErrorAction SilentlyContinue
    Log ('旧版本备份到：' + $bak)
    Get-ChildItem -LiteralPath $root | ForEach-Object {
        $target = Join-Path $installRoot $_.Name
        if ($_.PSIsContainer -and (Test-Path -LiteralPath $target)) {
            # 目标目录已存在：必须合并内容，直接 copy 目录会变成 PCClean\PCClean 嵌套
            Copy-Item -Path (Join-Path $_.FullName '*') -Destination $target -Recurse -Force
        } else {
            Copy-Item -LiteralPath $_.FullName -Destination $target -Recurse -Force
        }
    }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $newExe) { $exe = $newExe }
    Log '覆盖完成'
}
catch {
    Log ('失败：' + $_.Exception.Message)
}
finally {
@@RESTART@@
}

"""

_RESTART_BLOCK = """    if (Test-Path -LiteralPath $exe) { Start-Process -FilePath $exe } else { Log '覆盖后找不到主程序，需要手动安装' }"""


def _frozen_dir() -> str:
    import sys

    if not getattr(sys, "frozen", False):
        return ""
    folder = os.path.dirname(os.path.abspath(sys.executable))
    return folder if os.path.isfile(os.path.join(folder, "PCClean.exe")) else ""


def _quiet_remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass


def cleanup_downloads(keep_days: int = 7) -> int:
    """清掉数据目录 updates\\ 下超过 keep_days 的旧包，返回删了几个。"""
    import time

    folder = paths.data_dir("updates")
    if not os.path.isdir(folder):
        return 0
    cutoff = time.time() - keep_days * 86400
    removed = 0
    try:
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            try:
                if os.path.isfile(path) and os.path.getmtime(path) < cutoff:
                    os.remove(path)
                    removed += 1
            except OSError:
                continue
    except OSError:
        return removed
    return removed
