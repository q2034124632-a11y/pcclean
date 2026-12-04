param(
    [string]$App = "",
    [string]$Out = "",
    [switch]$SkipSlow
)

$ErrorActionPreference = "Stop"
$stamp = Get-Date -Format "yyyyMMdd-HHmmss"
if (-not $Out) { $Out = Join-Path (Get-Location) "vm-report-$stamp.txt" }

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here

# 找 exe：优先参数，其次 dist 目录（源码目录或已安装目录都能用）
$candidates = @()
if ($App) { $candidates += $App }
$candidates += @(
    (Join-Path $root "dist\PCClean-cli\PCClean-cli.exe"),
    (Join-Path $env:LOCALAPPDATA "PCClean\PCClean-cli\PCClean-cli.exe"),
    (Join-Path $root "PCClean-cli\PCClean-cli.exe")
)
$exe = $candidates | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $exe) {
    Write-Host "找不到 PCClean-cli.exe，请用 -App 指定路径。" -ForegroundColor Red
    exit 2
}

$lines = New-Object System.Collections.Generic.List[string]
$fails = 0
function Add-Line([string]$text) {
    $lines.Add($text) | Out-Null
    Write-Host $text
}

function Invoke-Check([string]$name, [string[]]$cmdArgs, [int]$expect = 0) {
    Add-Line ""
    Add-Line "### $name"
    Add-Line ("命令: PCClean-cli.exe " + ($cmdArgs -join " "))
    $saved = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    $output = & $exe @cmdArgs 2>&1 | Out-String
    $code = $LASTEXITCODE
    $ErrorActionPreference = $saved
    $trimmed = ($output -split "`r?`n" | Where-Object { $_ -ne "" } | Select-Object -First 12) -join "`n"
    Add-Line $trimmed
    if ($code -eq $expect) {
        Add-Line ("结果: 通过 (退出码 $code)")
    } else {
        $script:fails++
        Add-Line ("结果: 失败 (退出码 $code，期望 $expect)")
    }
}

Add-Line "PCClean 虚拟机/真机检查报告"
Add-Line ("生成时间: " + (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Add-Line ("电脑: " + $env:COMPUTERNAME + "  用户: " + $env:USERNAME)
Add-Line ("exe: " + $exe)

Add-Line ""
Add-Line "### 环境"
$os = Get-CimInstance Win32_OperatingSystem
$cs = Get-CimInstance Win32_ComputerSystem
Add-Line ("系统: " + $os.Caption + " " + $os.Version + " build " + $os.BuildNumber)
Add-Line ("机型: " + $cs.Manufacturer + " " + $cs.Model + "  内存: " + [math]::Round($cs.TotalPhysicalMemory / 1GB, 1) + " GB")
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Add-Line ("当前是否管理员: " + $admin)
$dpi = (Get-ItemProperty "HKCU:\Control Panel\Desktop\WindowMetrics" -ErrorAction SilentlyContinue).AppliedDPI
if ($dpi) { Add-Line ("DPI: " + $dpi) }
Add-Line ("数据目录: " + (Join-Path $env:LOCALAPPDATA "PCClean"))

Invoke-Check "自检（界面构建 + 扫描 + 授权）" @("--selftest")
Invoke-Check "版本" @("--about") 
Invoke-Check "扫描" @("--scan")
Invoke-Check "广告弹窗检查" @("--adscan")
Invoke-Check "启动项" @("--startup")
Invoke-Check "软件清单" @("--soft")
Invoke-Check "通知白名单" @("--notify")
Invoke-Check "磁盘空间" @("--disk", "C")
if (-not $SkipSlow) {
    Invoke-Check "大文件（>800MB）" @("--large", "--large-min", "800")
    Invoke-Check "重复文件" @("--dupes", "--dupes-min", "200")
    Invoke-Check "其他盘垃圾" @("--drive-junk")
}
Invoke-Check "反馈信息（发给客服的那段）" @("--feedback")

Add-Line ""
Add-Line "### 结论"
Add-Line ("失败项: " + $fails)
$verdict = "有失败项，见上面「结果: 失败」"
if ($fails -eq 0) { $verdict = "全部通过" }
Add-Line ("结论: " + $verdict)

$lines -join "`r`n" | Set-Content -Path $Out -Encoding UTF8
Write-Host ""
Write-Host ("报告已写入: " + $Out) -ForegroundColor Cyan
if ($fails -gt 0) { exit 1 } else { exit 0 }
