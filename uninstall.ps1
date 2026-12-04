<#
PCClean 卸载脚本（不需要管理员）

用法：
    powershell -ExecutionPolicy Bypass -File uninstall.ps1
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -KeepData
    powershell -ExecutionPolicy Bypass -File uninstall.ps1 -Silent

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
    [switch]$Silent
)

$ErrorActionPreference = 'Stop'
$target = $PSScriptRoot
$dataDir = Join-Path $env:LOCALAPPDATA 'PCClean'

function Say($text) { Write-Host $text }

Say 'PCClean 卸载程序'
Say "程序目录：$target"

Get-Process -Name 'PCClean*' -ErrorAction SilentlyContinue | ForEach-Object {
    Say "关闭 $($_.ProcessName)（PID $($_.Id)）"
    try { Stop-Process -Id $_.Id -Force -ErrorAction Stop } catch { }
}
Start-Sleep -Milliseconds 300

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

$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCClean'
if (Test-Path $key) {
    Remove-Item -Path $key -Recurse -Force
    Say '已删除「应用和功能」登记项'
}

if (-not $Silent -and -not $KeepData) {
    $answer = Read-Host '要连本地数据和隔离区一起删吗？删了隔离区里的文件就还原不回来了 [y/N]'
    if ($answer -match '^[yY]') { $keep = $false } else { $keep = $true }
}
elseif ($KeepData) {
    $keep = $true
}
else {
    $keep = $true
}

$exeDir = Join-Path $target 'PCClean'
if (Test-Path -LiteralPath $exeDir) {
    Remove-Item -LiteralPath $exeDir -Recurse -Force
    Say "已删除程序文件：$exeDir"
}
$cliDir = Join-Path $target 'PCClean-cli'
if (Test-Path -LiteralPath $cliDir) {
    Remove-Item -LiteralPath $cliDir -Recurse -Force
    Say "已删除命令行版：$cliDir"
}
foreach ($file in @('README.md', 'docs', 'setup.ps1', 'uninstall.ps1', 'install.ps1', 'MANIFEST.sha256')) {
    $path = Join-Path $target $file
    if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path -Recurse -Force }
}
# 装到独立目录时（-Target），把空壳目录也一并清掉，别在硬盘上留一堆空文件夹。
try {
    if ((Test-Path -LiteralPath $target) -and
        -not (Get-ChildItem -LiteralPath $target -Force -ErrorAction SilentlyContinue)) {
        Remove-Item -LiteralPath $target -Force
    }
}
catch { }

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
try { Remove-Item -LiteralPath $PSCommandPath -Force -ErrorAction SilentlyContinue } catch { }
exit 0
