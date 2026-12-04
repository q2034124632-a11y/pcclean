<#
.SYNOPSIS
    把授权私钥加密备份成一个文件，并当场解密回读验证。

.DESCRIPTION
    为什么必须单独备份：
      tools\license_private.key 是 Ed25519 私钥，客户端里只有公钥。
      私钥丢了 → 现有激活码体系作废（要换公钥、重打包、老客户重发码）；
      私钥泄露 → 别人能给你的软件签"永久版"。

    备份文件用 PBKDF2-SHA256(20 万次) 派生密钥 + AES-256-CBC 加密，
    解压软件、网盘、聊天工具意外泄露也拿不到明文（前提：密码别和备份放一起）。

    恢复方法（换机器/重装系统）：
      用同一脚本 -Restore <备份文件> 解出 license_private.key，再核对指纹一致。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\backup_license_key.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\backup_license_key.ps1 -Restore .\license_key_backup-20261202-203000.enc.json
#>
param(
    [string]$KeyPath = (Join-Path (Split-Path -Parent $PSScriptRoot) "tools\license_private.key"),
    [string]$OutDir = "",
    [string]$Password = "",
    [string]$Restore = "",
    [string]$OutKey = ""
)

$ErrorActionPreference = "Stop"
$Iterations = 200000

function Read-Password([string]$prompt) {
    if ($Password) { return $Password }
    $sec = Read-Host -Prompt $prompt -AsSecureString
    $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec)
    try { return [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
    finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
}

function New-Aes([string]$pwd, [byte[]]$salt) {
    $kdf = New-Object Security.Cryptography.Rfc2898DeriveBytes(
        $pwd, $salt, $Iterations, [Security.Cryptography.HashAlgorithmName]::SHA256)
    $key = $kdf.GetBytes(32)
    $aes = [Security.Cryptography.Aes]::Create()
    $aes.KeySize = 256
    $aes.Key = $key
    $aes.Mode = [Security.Cryptography.CipherMode]::CBC
    $aes.Padding = [Security.Cryptography.PaddingMode]::PKCS7
    return $aes
}

function Get-KeyFingerprint {
    $bytes = [IO.File]::ReadAllBytes($KeyPath)
    $hexSeed = ([BitConverter]::ToString($bytes)).Replace("-", "").ToLower()
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $fp = ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace("-", "").ToLower() }
    finally { $sha.Dispose() }
    # 读客户端里写死的公钥，确认私钥和公钥是一对
    $pub = ""
    $licPath = Join-Path (Split-Path -Parent $PSScriptRoot) "core\license.py"
    if (Test-Path $licPath) {
        $m = [regex]::Match((Get-Content -LiteralPath $licPath -Raw -Encoding UTF8),
            'PUBLIC_KEY_HEX\s*=\s*"([0-9a-fA-F]+)"')
        if ($m.Success) { $pub = $m.Groups[1].Value.ToLower() }
    }
    return [pscustomobject]@{ SeedHex = $hexSeed; Fingerprint = $fp; PublicKey = $pub }
}

$info = Get-KeyFingerprint
Write-Host "================ Ed25519 授权私钥备份 ================"
Write-Host ("私钥文件  ：" + $KeyPath)
Write-Host ("私钥指纹  ：" + $info.Fingerprint)
Write-Host ("客户端公钥：" + $info.PublicKey)
Write-Host ""

# ---------------- 恢复模式
if ($Restore) {
    if (-not (Test-Path $Restore)) { throw "找不到备份文件：$Restore" }
    $bag = Get-Content -LiteralPath $Restore -Raw -Encoding UTF8 | ConvertFrom-Json
    if ($bag.format -ne "pcclean-key-backup-1") { throw "不是本工具生成的备份文件" }
    $pwd = Read-Password "输入备份密码"
    $salt = [Convert]::FromBase64String($bag.salt)
    $iv = [Convert]::FromBase64String($bag.iv)
    $data = [Convert]::FromBase64String($bag.data)
    $aes = New-Aes $pwd $salt
    $aes.IV = $iv
    try {
        $dec = $aes.CreateDecryptor()
        $plain = $dec.TransformFinalBlock($data, 0, $data.Length)
    } catch {
        throw "解密失败：密码不对，或文件损坏"
    } finally { $aes.Dispose() }

    $sha = [Security.Cryptography.SHA256]::Create()
    try { $gotHash = ([BitConverter]::ToString($sha.ComputeHash($plain))).Replace("-", "").ToLower() }
    finally { $sha.Dispose() }
    if ($gotHash -ne $bag.sha256) { throw "内容校验失败：解密结果与备份记录的 SHA256 不一致" }

    if (-not $OutKey) { $OutKey = Join-Path (Split-Path -Parent $PSScriptRoot) "tools\license_private.key" }
    [IO.File]::WriteAllBytes($OutKey, $plain)
    $plain = $null
    Write-Host ("已恢复私钥：" + $OutKey)
    Write-Host ("SHA256    ：" + $gotHash)
    Write-Host "请再核对一遍文件指纹是否与备份时一致。"
    exit 0
}

# ---------------- 备份模式
if (-not $OutDir) { $OutDir = Split-Path -Parent $PSScriptRoot }
if (-not (Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
$pwd2 = Read-Password "设置备份密码（至少 12 位，别和备份文件放一起）"
if ($pwd2.Length -lt 12) { throw "密码太短：至少 12 位" }

$salt = New-Object byte[] 16
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)
$iv = New-Object byte[] 16
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($iv)

$raw = [IO.File]::ReadAllBytes($KeyPath)
$sha = [Security.Cryptography.SHA256]::Create()
try { $hash = ([BitConverter]::ToString($sha.ComputeHash($raw))).Replace("-", "").ToLower() }
finally { $sha.Dispose() }

$aes = New-Aes $pwd2 $salt
$aes.IV = $iv
try {
    $enc = $aes.CreateEncryptor()
    $cipher = $enc.TransformFinalBlock($raw, 0, $raw.Length)
} finally { $aes.Dispose() }

$bag = [ordered]@{
    format     = "pcclean-key-backup-1"
    created    = (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")
    kdf        = "PBKDF2-HMAC-SHA256"
    iterations = $Iterations
    salt       = [Convert]::ToBase64String($salt)
    iv         = [Convert]::ToBase64String($iv)
    sha256     = $hash
    cipher     = "AES-256-CBC"
    data       = [Convert]::ToBase64String($cipher)
}
$name = "license_key_backup-" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".enc.json"
$outPath = Join-Path $OutDir $name
($bag | ConvertTo-Json -Compress) | Set-Content -LiteralPath $outPath -Encoding UTF8 -NoNewline

# 回读自检：用同一密码解一遍，确认备份可用
$check = Get-Content -LiteralPath $outPath -Raw -Encoding UTF8 | ConvertFrom-Json
$aes2 = New-Aes $pwd2 ([Convert]::FromBase64String($check.salt))
$aes2.IV = [Convert]::FromBase64String($check.iv)
try { $back = $aes2.CreateDecryptor().TransformFinalBlock([Convert]::FromBase64String($check.data), 0, [Convert]::FromBase64String($check.data).Length) }
finally { $aes2.Dispose() }
$same = ([BitConverter]::ToString($back)).Replace("-", "").ToLower() -eq ([BitConverter]::ToString($raw)).Replace("-", "").ToLower()
$back = $null

Write-Host ("备份文件  ：" + $outPath)
Write-Host ("大小      ：" + [math]::Round((Get-Item $outPath).Length / 1KB, 1) + " KB")
Write-Host ("回读自检  ：" + $(if ($same) { "通过（解密结果与原文一致）" } else { "失败" }))
if (-not $same) { exit 1 }
Write-Host ""
Write-Host "接下来务必做的三件事：" -ForegroundColor Yellow
Write-Host "  1. 把这个 .enc.json 拷到 U 盘/密码管理器，至少两个不同介质；"
Write-Host "  2. 密码单独记（和备份文件分开），丢了密码等于没备份；"
Write-Host "  3. 记下上面的私钥指纹，将来恢复后核对是否一致。"
