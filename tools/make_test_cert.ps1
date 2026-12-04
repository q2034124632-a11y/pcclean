<#
.SYNOPSIS
    生成本机自签名代码签名证书（只用于内部测试，不能消除客户的 SmartScreen 警告）。

.DESCRIPTION
    正式卖之前要买 OV/EV 代码签名证书（见 docs\签名与交付.md）。
    自签名证书的价值：把 sign.ps1 → 签名 → 验证状态 这条流程先跑通，
    拿到真证书后只需要换 -Thumbprint 或 -Pfx。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\make_test_cert.ps1
#>
param(
    [string]$Subject = "CN=PCClean Test Signing, O=PCClean",
    [string]$PfxDir = (Join-Path $PSScriptRoot "certs"),
    [string]$Password = "",
    [int]$Years = 2
)

$ErrorActionPreference = "Stop"

if (-not $Password) {
    $bytes = New-Object byte[] 18
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($bytes)
    $Password = [Convert]::ToBase64String($bytes).TrimEnd("=").Substring(0, 20)
}

New-Item -ItemType Directory -Path $PfxDir -Force | Out-Null

$cert = New-SelfSignedCertificate `
    -Type CodeSigningCert `
    -Subject $Subject `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyExportPolicy Exportable `
    -KeyUsage DigitalSignature `
    -NotAfter (Get-Date).AddYears($Years) `
    -CertStoreLocation "Cert:\CurrentUser\My"

$pfxPath = Join-Path $PfxDir "pcclean-test.pfx"
$cerPath = Join-Path $PfxDir "pcclean-test.cer"
$secure = ConvertTo-SecureString -String $Password -AsPlainText -Force

Export-PfxCertificate -Cert $cert -FilePath $pfxPath -Password $secure | Out-Null
Export-Certificate -Cert $cert -FilePath $cerPath -Type CERT | Out-Null

Write-Host "证书已生成（仅内部测试用）"
Write-Host ("  主题      : " + $cert.Subject)
Write-Host ("  指纹      : " + $cert.Thumbprint)
Write-Host ("  有效期至  : " + $cert.NotAfter.ToString("yyyy-MM-dd"))
Write-Host ("  PFX       : " + $pfxPath)
Write-Host ("  CER       : " + $cerPath)
Write-Host ("  PFX 密码  : " + $Password)
Write-Host ""
Write-Host "下一步：powershell -ExecutionPolicy Bypass -File tools\sign.ps1"
Write-Host "注意：自签名证书在别人电脑上仍是「未知发布者」，要消除警告必须买正式证书。"
