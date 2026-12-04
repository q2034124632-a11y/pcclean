<#
PCClean 卸载脚本（不需要管理员）

用法：
    powershell -ExecutionPolicy Bypass -File uninstall.ps1
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -KeepData
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Silent
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Target "D:\PCClean"

做的事：
  1. 关掉正在运行的 PCClean
  2. 删除开始菜单和桌面快捷方式
  3. 删除「应用和功能」里的登记项
  4. 删除程序文件
  5. 询问是否连数据一起删（隔离区、设置、授权）——-KeepData 保留，-Silent 不提问

卸载默认保留数据：隔离区里的文件可能还能还原，删之前想清楚。
#>
param(
    [switch]$KeepData,
    [switch]$Silent,
    [string]$Target = ""
)

$ErrorActionPreference = 'Stop'

function Say($text) { Write-Host $text }

# ---------- 1. 确定卸载目录 ----------
# 顺序：显式 -Target → 注册表登记的 InstallLocation → %LOCALAPPDATA%\PCClean
# 不能用 $PSScriptRoot：从解压出来的包里双击 卸载.bat 时它指向那个解压目录，
# 会把客户自己的文件夹删掉。
$installDir = ""

if ($Target -and $Target.Trim() -ne "") {
    if (Test-Path -LiteralPath $Target) {
        $installDir = (Resolve-Path -LiteralPath $Target).Path
    }
}

if (-not $installDir) {
    $loc = $null
    try {
        $loc = (Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCClean' -Name InstallLocation -ErrorAction Stop).InstallLocation
    } catch { }
    if ($loc -and $loc.Trim() -ne "" -and (Test-Path -LiteralPath $loc)) {
        $installDir = $loc.TrimEnd('\')
    }
}

if (-not $installDir) {
    $installDir = Join-Path $env:LOCALAPPDATA 'PCClean'
}

# ---------- 2. 安全闸 ----------
# 只认“真安装目录”：里面有 PCClean\PCClean.exe 或 PCClean-cli。
# 安装包目录（有 MANIFEST.sha256 或 PCClean-*.zip）一律拒绝，避免把客户解压出来的包删掉。
$looksLikePackage = (Test-Path -LiteralPath (Join-Path $installDir 'MANIFEST.sha256')) -or
                    [bool](Get-ChildItem -LiteralPath $installDir -Filter 'PCClean-*.zip' -ErrorAction SilentlyContinue)
$looksLikeInstall = (Test-Path -LiteralPath (Join-Path $installDir 'PCClean\PCClean.exe')) -or
                    (Test-Path -LiteralPath (Join-Path $installDir 'PCClean-cli'))

if ($looksLikePackage -or -not $looksLikeInstall) {
    Write-Host "这里看起来不是 PCClean 的安装目录：$installDir" -ForegroundColor Yellow
    Write-Host "（里面没有 PCClean\PCClean.exe，或者它是解压出来的安装包）" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "正确的卸载方式（任选一种）：" -ForegroundColor Cyan
    Write-Host "  1) 开始菜单搜 PCClean → 右键卸载；"
    Write-Host "  2) 设置 → 应用 → 应用和功能 → 搜 PCClean → 卸载；"
    Write-Host "  3) 装在自定义目录时，指定目录："
    Write-Host "     powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Target `"D:\你的安装目录`""
    exit 1
}

$dataDir = Join-Path $env:LOCALAPPDATA 'PCClean'

Say 'PCClean 卸载程序'
Say "程序目录：$installDir"

# ---------- 3. 关掉正在运行的 PCClean ----------
Get-Process -Name 'PCClean*' -ErrorAction SilentlyContinue | ForEach-Object {
    Say "关闭 $($_.ProcessName)（PID $($_.Id)）"
    try { Stop-Process -Id $_.Id -Force -ErrorAction Stop } catch { }
}
Start-Sleep -Milliseconds 300

# ---------- 4. 快捷方式 ----------
$lnks = @(
    (Join-Path ([Environment]::GetFolderPath('Programs')) 'PCClean.lnk'),
    (Join-Path ([Environment]::GetFolderPath('Desktop')) 'PCClean.lnk')
)
foreach ($lnk in $lnks) {
    if (Test-Path -LiteralPath $lnk) {
        Remove-Item -LiteralPath $lnk -Force
        Say "已删除快捷方式：$lnk"
    }
}

# ---------- 5. 注册表登记项 ----------
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCClean'
if (Test-Path $key) {
    Remove-Item -Path $key -Recurse -Force
    Say '已删除「应用和功能」登记项'
}

# ---------- 6. 是否连数据一起删 ----------
if ($KeepData) {
    $keep = $true
}
elseif ($Silent) {
    $keep = $true
}
else {
    $answer = Read-Host '要连本地数据和隔离区一起删吗？删了隔离区里的文件就还原不回来了 [y/N]'
    $keep = -not ($answer -match '^[yY]')
}

# ---------- 7. 删程序文件 ----------
$exeDir = Join-Path $installDir 'PCClean'
if (Test-Path -LiteralPath $exeDir) {
    Remove-Item -LiteralPath $exeDir -Recurse -Force
    Say "已删除程序文件：$exeDir"
}
$cliDir = Join-Path $installDir 'PCClean-cli'
if (Test-Path -LiteralPath $cliDir) {
    Remove-Item -LiteralPath $cliDir -Recurse -Force
    Say "已删除命令行版：$cliDir"
}
foreach ($file in @('README.md', 'docs', 'setup.ps1', 'uninstall.ps1', 'install.ps1', 'MANIFEST.sha256', '安装.bat', '卸载.bat', '首次运行说明.txt')) {
    $path = Join-Path $installDir $file
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
# 装到独立目录时把空壳目录也清掉，别在硬盘上留空文件夹。
try {
    if ((Test-Path -LiteralPath $installDir) -and
        -not (Get-ChildItem -LiteralPath $installDir -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $installDir -Force
    }
}
catch { }

# ---------- 8. 数据目录 ----------
if ($keep) {
    Say "本地数据保留在：$dataDir（隔离区、设置、授权都还在；要彻底删就手动删这个目录）"
}
else {
    if (Test-Path -LiteralPath $dataDir) {
        Remove-Item -LiteralPath $dataDir -Recurse -Force
        Say "已删除本地数据：$dataDir"
    }
    elseif (Test-Path -LiteralPath (Join-Path $env:ProgramData 'PCCleanData')) {
        Remove-Item -LiteralPath (Join-Path $env:ProgramData 'PCCleanData') -Recurse -Force
        Say "已删除本地数据：$env:ProgramData\PCCleanData"
    }
}

Say ''
Say '卸载完成。'

# 只删“安装目录里的那份自己”。从源码目录或解压包里跑时，$PSCommandPath 不在 $installDir 下，
# 绝不能自删——否则站在仓库根目录跑一次就把 uninstall.ps1 删了。
if ($PSCommandPath -and $PSCommandPath.StartsWith($installDir, [System.StringComparison]::OrdinalIgnoreCase)) {
    try { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue } catch { }
}
exit 0
