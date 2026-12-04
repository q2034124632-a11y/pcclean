<#
.SYNOPSIS
    给 exe 做代码签名并验证签名状态（不依赖 Windows SDK 的 signtool）。

.DESCRIPTION
    用 PowerShell 自带的 Set-AuthenticodeSignature，所以机器上不用装 Windows SDK。
    证书来源三选一（优先级从上到下）：
      1. -Pfx <路径> -Password <密码>     —— 买来的证书通常是一个 .pfx
      2. -Thumbprint <指纹>               —— 证书已装在 Cert:\CurrentUser\My
      3. 不传                             —— 自动用 tools\make_test_cert.ps1 造的自签名证书

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\sign.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\sign.ps1 -Pfx D:\cert\my.pfx -Password "xxx"
#>
param(
    [string]$DistDir = "",
    [string]$Pfx = "",
    [string]$Password = "",
    [string]$Thumbprint = "",
    [string]$Timestamp = "http://timestamp.digicert.com",
    [switch]$SkipTimestamp
)

$ErrorActionPreference = "Stop"

if (-not $DistDir) { $DistDir = Join-Path (Split-Path -Parent $PSScriptRoot) "dist" }
if (-not (Test-Path $DistDir)) { throw "找不到 dist 目录：$DistDir（先跑 build.bat）" }

$targets = @()
foreach ($rel in @("PCClean\PCClean.exe", "PCClean-cli\PCClean-cli.exe")) {
    $p = Join-Path $DistDir $rel
    if (Test-Path $p) { $targets += $p }
}
$targets += @(Get-ChildItem -Path $DistDir -Filter "*onefile.exe" -ErrorAction SilentlyContinue |
    ForEach-Object { $_.FullName })
if ($targets.Count -eq 0) { throw "dist 下没有可签名的 exe" }

# ---- 拿证书
$cert = $null
if ($Pfx) {
    if (-not (Test-Path $Pfx)) { throw "找不到 PFX：$Pfx" }
    $secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
    $cert = Get-PfxCertificate -FilePath $Pfx -Password $secure
} elseif ($Thumbprint) {
    $cert = Get-ChildItem "Cert:\CurrentUser\My\$Thumbprint" -ErrorAction SilentlyContinue
    if (-not $cert) { $cert = Get-ChildItem "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction SilentlyContinue }
} else {
    $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
        Where-Object { $_.Subject -like "*PCClean*" } |
        Sort-Object NotAfter -Descending |
        Select-Object -First 1
}

if (-not $cert) {
    throw "没有可用证书。先跑 tools\make_test_cert.ps1（测试），或传 -Pfx / -Thumbprint（正式）"
}
if (-not $cert.HasPrivateKey) { throw "证书没有私钥，签不了：$($cert.Thumbprint)" }

Write-Host ("使用证书：" + $cert.Subject)
Write-Host ("  指纹：" + $cert.Thumbprint)
Write-Host ("  有效期至：" + $cert.NotAfter.ToString("yyyy-MM-dd"))
if ($cert.Subject -like "*Test*") {
    Write-Host "  注意：这是自签名测试证书，只能验证流程，客户那边仍会提示未知发布者。" -ForegroundColor Yellow
}
Write-Host ""

# ---- 签名
$results = @()
foreach ($file in $targets) {
    $name = Split-Path -Leaf $file
    try {
        $params = @{
            FilePath  = $file
            Certificate = $cert
            HashAlgorithm = "SHA256"
        }
        if (-not $SkipTimestamp) { $params.TimestampServer = $Timestamp }
        Set-AuthenticodeSignature @params | Out-Null
        $sig = Get-AuthenticodeSignature -FilePath $file
        $results += [pscustomobject]@{
            File   = $name
            Status = $sig.Status
            Signer = $(if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { "-" })
            Time   = $(if ($sig.TimeStamperCertificate) { $sig.TimeStamperCertificate.NotBefore.ToString("yyyy-MM-dd") } else { "无时间戳" })
        }
        Write-Host ("已签名：" + $name + "  ->  " + $sig.Status)
    } catch {
        $results += [pscustomobject]@{ File = $name; Status = "失败"; Signer = $_.Exception.Message; Time = "-" }
        Write-Host ("签名失败：" + $name + "  " + $_.Exception.Message) -ForegroundColor Red
    }
}

Write-Host ""
$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host

$bad = @($results | Where-Object { $_.Status -ne "Valid" -and $_.Status -ne "UnknownError" })
if ($bad.Count -gt 0) {
    Write-Host ("有 " + $bad.Count + " 个文件签名异常（Status 不是 Valid/UnknownError）") -ForegroundColor Red
    exit 1
}
Write-Host "签名完成。UnknownError 通常表示「已签名但证书链不受信任」，自签名证书就是这样；换正式证书后会变成 Valid。"
