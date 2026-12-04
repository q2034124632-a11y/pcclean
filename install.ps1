<#
.SYNOPSIS
    交付包安装/自检脚本：校验文件完整性 → （可选）拷到固定目录 → 建桌面快捷方式。

.DESCRIPTION
    解决两个真实问题：
      1. 客户只把 PCClean.exe 拖出来用 —— 少了 _internal 一定起不来，这里直接拦住并说明原因；
      2. 客户不知道点哪个 —— 这里建一个桌面快捷方式。

    校验依据是同目录的 MANIFEST.sha256（由 tools\make_manifest.ps1 在打包时生成）。
    清单缺失时只做"关键文件存在性"检查，并明确提示"没有完整性清单"。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File install.ps1 -Target "D:\PCClean" -NoShortcut
#>
param(
    [string]$Source = $PSScriptRoot,
    [string]$Target = "",
    [switch]$NoShortcut,
    [switch]$SkipHash
)

$ErrorActionPreference = "Stop"
$fail = 0

function Ok([string]$t) { Write-Host ("PASS  " + $t) -ForegroundColor Green }
function Bad([string]$t) { Write-Host ("FAIL  " + $t) -ForegroundColor Red; $script:fail++ }
function Info([string]$t) { Write-Host ("      " + $t) }

Write-Host "================ PCClean 安装自检 ================"
Write-Host ("包目录：" + $Source)

# ---- 1. 关键文件存在性
$gui = Join-Path $Source "PCClean\PCClean.exe"
$cli = Join-Path $Source "PCClean-cli\PCClean-cli.exe"
$internal = Join-Path $Source "PCClean\_internal"
if (Test-Path $gui) { Ok "图形版主程序存在" } else { Bad "缺少 PCClean\PCClean.exe" }
if (Test-Path $cli) { Ok "命令行版主程序存在" } else { Bad "缺少 PCClean-cli\PCClean-cli.exe" }
if (Test-Path $internal) {
    $n = (Get-ChildItem $internal -Recurse -File -ErrorAction SilentlyContinue).Count
    Ok ("运行时目录存在（_internal 下 " + $n + " 个文件）")
} else {
    Bad "缺少 PCClean\_internal —— 只拷 exe 是起不来的"
    Info "目录版必须整个文件夹一起拷：PCClean 文件夹里除了 exe 还有 _internal。"
}

# ---- 2. 完整性（按清单）
$manifest = Join-Path $Source "MANIFEST.sha256"
if ($SkipHash) {
    Info "已跳过哈希校验（-SkipHash）"
} elseif (-not (Test-Path $manifest)) {
    Info "没有 MANIFEST.sha256，跳过哈希校验（老包或手工拷过来的包）"
} else {
    $entries = Get-Content -LiteralPath $manifest -Encoding ASCII | Where-Object { $_ -match "\s{2}" }
    $checked = 0
    $mismatch = New-Object System.Collections.Generic.List[string]
    $missing = New-Object System.Collections.Generic.List[string]
    foreach ($line in $entries) {
        $idx = $line.IndexOf("  ")
        $want = $line.Substring(0, $idx).Trim().ToLower()
        $rel = $line.Substring($idx + 2).Trim()
        $path = Join-Path $Source $rel
        if (-not (Test-Path -LiteralPath $path)) { $missing.Add($rel); continue }
        $got = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLower()
        if ($got -ne $want) { $mismatch.Add($rel) }
        $checked++
    }
    if ($missing.Count -eq 0 -and $mismatch.Count -eq 0) {
        Ok ("完整性校验通过（" + $checked + " 个文件哈希一致）")
    } else {
        if ($missing.Count -gt 0) {
            Bad ("缺 " + $missing.Count + " 个文件，例如：" + (($missing | Select-Object -First 3) -join "、"))
        }
        if ($mismatch.Count -gt 0) {
            Bad ("有 " + $mismatch.Count + " 个文件内容对不上，例如：" + (($mismatch | Select-Object -First 3) -join "、"))
            Info "常见原因：解压被中断、被杀毒软件改过、或不是从这个 zip 解出来的。"
        }
    }
}

if ($fail -gt 0) {
    Write-Host ""
    Write-Host "自检未通过，先别启动。请重新解压完整的 zip 再运行本脚本。" -ForegroundColor Red
    exit 1
}

# ---- 3. 可选：拷到固定目录
if ($Target) {
    Write-Host ""
    Write-Host ("复制到：" + $Target)
    if (-not (Test-Path $Target)) { New-Item -ItemType Directory -Path $Target -Force | Out-Null }
    robocopy (Join-Path $Source "PCClean") (Join-Path $Target "PCClean") /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    robocopy (Join-Path $Source "PCClean-cli") (Join-Path $Target "PCClean-cli") /MIR /NFL /NDL /NJH /NJS /NP | Out-Null
    Copy-Item -LiteralPath $manifest -Destination $Target -Force -ErrorAction SilentlyContinue
    Ok ("已复制到 " + $Target)
    $gui = Join-Path $Target "PCClean\PCClean.exe"
}

# ---- 4. 桌面快捷方式
if (-not $NoShortcut) {
    $desktop = [Environment]::GetFolderPath("Desktop")
    $lnk = Join-Path $desktop "PCClean.lnk"
    $shell = New-Object -ComObject WScript.Shell
    $sc = $shell.CreateShortcut($lnk)
    $sc.TargetPath = $gui
    $sc.WorkingDirectory = Split-Path -Parent $gui
    $sc.IconLocation = $gui + ",0"
    $sc.Description = "PCClean 磁盘清理"
    $sc.Save()
    Ok ("桌面快捷方式已创建：" + $lnk)
} else {
    Info "已跳过创建桌面快捷方式（-NoShortcut）"
}

Write-Host ""
Write-Host ("完成。启动命令：" + $gui) -ForegroundColor Green
