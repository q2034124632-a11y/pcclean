# 一键发布：跑测试 → 打包 → 签名（可选）→ 重算清单 → 压 zip → 算 SHA256
#
# 用法（pcclean 根目录）：
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Pfx tools\certs\pcclean-test.pfx -PfxPassword "密码"
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Thumbprint 57E83AEA6CC530954FAC5C2FFEB0F3C70004CA0E
#   powershell -ExecutionPolicy Bypass -File tools\release.ps1 -NoSign      # 还没买证书时先出未签名包
#
# 顺序很重要：先签名、再重算 MANIFEST、最后压包。顺序反了客户机自检会全红。

[CmdletBinding()]
param(
    [string]$Pfx = "",
    [string]$PfxPassword = "",
    [string]$Thumbprint = "",
    [switch]$NoSign,
    [switch]$SkipTests
)

$ErrorActionPreference = "Continue"
# 让 Python 子进程按 UTF-8 输出，避免中文在日志里变乱码
$env:PYTHONIOENCODING = "utf-8"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }$root = Split-Path -Parent $PSScriptRoot
Set-Location $root

function Step([string]$text) { Write-Host ""; Write-Host "== $text ==" -ForegroundColor Cyan }
function Fail([string]$text) { Write-Host "失败：$text" -ForegroundColor Red; exit 1 }

$versionFile = Join-Path $root "core\version.py"
$version = "unknown"
if (Test-Path $versionFile) {
    $m = Select-String -Path $versionFile -Pattern '__version__\s*=\s*"([^"]+)"'
    if ($m) { $version = $m.Matches[0].Groups[1].Value }
}
Write-Host "PCClean 发布流程 - 版本 $version" -ForegroundColor Green

if (-not $SkipTests) {
    Step "1/6 单元测试"
    py -m unittest discover -s tests -q
    if ($LASTEXITCODE -ne 0) { Fail "单元测试没通过，先修好再发布" }
    Write-Host "测试通过"
}

Step "2/6 打包（PyInstaller）"
$oldEnc = [Console]::OutputEncoding
try { [Console]::OutputEncoding = [System.Text.Encoding]::GetEncoding(936) } catch { }
cmd /c build.bat
[Console]::OutputEncoding = $oldEnc
if ($LASTEXITCODE -ne 0) { Fail "build.bat 失败" }

if ($NoSign) {
    Step "3/6 签名：已跳过（-NoSign）"
    Write-Host "警告：未签名版本在客户机首次运行会被 SmartScreen 拦一次。" -ForegroundColor Yellow
} else {
    Step "3/6 代码签名"
    $signArgs = @("-ExecutionPolicy", "Bypass", "-File", (Join-Path $root "tools\sign.ps1"))
    if ($Pfx) { $signArgs += @("-Pfx", $Pfx) }
    if ($Pfx -and $PfxPassword) { $signArgs += @("-Password", $PfxPassword) }
    if ($Thumbprint) { $signArgs += @("-Thumbprint", $Thumbprint) }
    & powershell @signArgs
    if ($LASTEXITCODE -ne 0) { Fail "签名失败（证书没装、还是没找到 signtool？）" }
}

Step "4/6 重算 MANIFEST.sha256"
& powershell -ExecutionPolicy Bypass -File (Join-Path $root "tools\make_manifest.ps1")
if ($LASTEXITCODE -ne 0) { Fail "清单生成失败" }

Step "5/6 打 zip"
py tools\make_package.py
if ($LASTEXITCODE -ne 0) { Fail "打包失败" }

Step "6/6 校验产物"
$zip = Join-Path $root ("dist\PCClean-" + $version + "-win64.zip")
if (-not (Test-Path $zip)) { Fail "没找到 $zip" }
$hash = (Get-FileHash -Path $zip -Algorithm SHA256).Hash
$size = (Get-Item $zip).Length
Write-Host ""
Write-Host "产物：$zip" -ForegroundColor Green
Write-Host ("大小：{0:N0} 字节（{1:N1} MB）" -f $size, ($size / 1MB))
Write-Host "SHA256：$hash"

$sigOk = 0
$sigBad = 0
foreach ($exe in @("dist\PCClean\PCClean.exe", "dist\PCClean-cli\PCClean-cli.exe")) {
    $path = Join-Path $root $exe
    if (-not (Test-Path $path)) { continue }
    $sig = Get-AuthenticodeSignature -FilePath $path
    if ($sig.Status -eq "Valid") { $sigOk++ } else { $sigBad++ }
    Write-Host ("{0}：{1}" -f $exe, $sig.Status)
}
if ($sigBad -gt 0) {
    Write-Host "提示：自签名证书显示 UnknownError 是正常的；正式 OV/EV 证书应显示 Valid。" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "接下来：" -ForegroundColor Cyan
Write-Host "  1) 把 $zip 传到下载页/网盘，把 SHA256 一起公布（客户可自行核对）"
Write-Host "  2) 用 tools\issue_key.py 给买家发码并记账"
Write-Host "  3) 在干净虚拟机上按 docs\测试清单.md 过一遍安装/清理/卸载"
exit 0
