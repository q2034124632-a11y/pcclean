# 导入代码签名证书（PFX），并打印后续要用的指纹
#
# 用法（pcclean 根目录）：
#   powershell -ExecutionPolicy Bypass -File tools\import_cert.ps1 -Pfx D:\证书\pcclean.pfx -Password "密码"
#   powershell -ExecutionPolicy Bypass -File tools\import_cert.ps1 -Pfx ... -Password "..." -LocalMachine   # 给整台机器装（需管理员）
#   powershell -ExecutionPolicy Bypass -File tools\import_cert.ps1 -List                                   # 只看当前装了哪些代码签名证书
#
# 导入完把打印出来的指纹传给 sign.ps1（或 release.ps1 -Thumbprint）。

[CmdletBinding()]
param(
    [string]$Pfx = "",
    [string]$Password = "",
    [switch]$LocalMachine,
    [switch]$List
)

$ErrorActionPreference = "Stop"

function Show-CodeSigningCerts {
    $stores = @("Cert:\CurrentUser\My")
    if ($LocalMachine) { $stores += "Cert:\LocalMachine\My" }
    $found = 0
    foreach ($store in $stores) {
        Get-ChildItem $store |
            Where-Object { $_.HasPrivateKey -and $_.EnhancedKeyUsageList.ObjectId -contains "1.3.6.1.5.5.7.3.3" } |
            ForEach-Object {
                $found++
                Write-Host ("指纹 {0}" -f $_.Thumbprint) -ForegroundColor Green
                Write-Host ("  主体 {0}" -f $_.Subject)
                Write-Host ("  颁发 {0}" -f $_.Issuer)
                Write-Host ("  到期 {0}" -f $_.NotAfter.ToString("yyyy-MM-dd"))
                Write-Host ("  存储 {0}" -f $store)
            }
    }
    if ($found -eq 0) {
        Write-Host "没有找到可用的代码签名证书（需要带私钥、用途含代码签名 1.3.6.1.5.5.7.3.3）。" -ForegroundColor Yellow
        Write-Host "还没买证书时：先跑 tools\make_test_cert.ps1 生成自签名证书做流程演练。"
    }
    return $found
}

if ($List -or -not $Pfx) {
    if (-not $List -and -not $Pfx) {
        Write-Host "提示：没给 -Pfx，只是列出已有证书。要导入请加 -Pfx <文件> -Password <密码>" -ForegroundColor Yellow
    }
    Show-CodeSigningCerts | Out-Null
    exit 0
}

if (-not (Test-Path $Pfx)) { Write-Host "找不到文件：$Pfx" -ForegroundColor Red; exit 1 }

$secure = ConvertTo-SecureString -String $Password -AsPlainText -Force
$storeName = "CurrentUser"
if ($LocalMachine) { $storeName = "LocalMachine" }
$store = "Cert:\$storeName\My"

Write-Host "正在导入 $Pfx 到 $store ..."
$imported = Import-PfxCertificate -FilePath $Pfx -CertStoreLocation $store -Password $secure -Exportable:$false
if (-not $imported) { Write-Host "导入失败。" -ForegroundColor Red; exit 1 }

Write-Host ""
Write-Host "导入成功。" -ForegroundColor Green
Write-Host ("主体：{0}" -f $imported.Subject)
Write-Host ("指纹：{0}" -f $imported.Thumbprint)
Write-Host ("到期：{0}" -f $imported.NotAfter.ToString("yyyy-MM-dd"))
Write-Host ""
Write-Host "下一步（在 pcclean 根目录）：" -ForegroundColor Cyan
Write-Host ("  powershell -ExecutionPolicy Bypass -File tools\sign.ps1 -Thumbprint " + $imported.Thumbprint)
Write-Host "  或者直接一键发布："
Write-Host ("  powershell -ExecutionPolicy Bypass -File tools\release.ps1 -Thumbprint " + $imported.Thumbprint)
Write-Host ""
Write-Host "注意：如果买的是云签名（SimplySign/DigiCert KeyLocker/EV 令牌），证书不在本机证书库里，" -ForegroundColor Yellow
Write-Host "      sign.ps1 找不到会失败；那种情况要在 CA 的签名工具里对 dist 下的 exe 逐个签，签完再跑 make_manifest."
exit 0
