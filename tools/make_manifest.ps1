<#
.SYNOPSIS
    给交付包生成完整性清单 MANIFEST.sha256（文件名 + SHA256），用于校验"文件有没有被拆走/改坏"。

.DESCRIPTION
    目录版的程序必须和 _internal 一起工作，少一个文件就起不来。
    有了清单，客户机上的 install.ps1 可以在建快捷方式前先验一遍；
    客服也能用同一份清单判断"是不是解压不完整"。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\make_manifest.ps1
#>
param(
    [string]$DistDir = "",
    [string[]]$Folders = @("PCClean", "PCClean-cli"),
    [string]$OutFile = ""
)

$ErrorActionPreference = "Stop"
if (-not $DistDir) { $DistDir = Join-Path (Split-Path -Parent $PSScriptRoot) "dist" }
if (-not $OutFile) { $OutFile = Join-Path $DistDir "MANIFEST.sha256" }

$lines = New-Object System.Collections.Generic.List[string]
$total = 0
foreach ($folder in $Folders) {
    $root = Join-Path $DistDir $folder
    if (-not (Test-Path $root)) { continue }
    $files = Get-ChildItem -Path $root -Recurse -File | Sort-Object FullName
    foreach ($f in $files) {
        $rel = $f.FullName.Substring($DistDir.Length).TrimStart("\", "/")
        $hash = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLower()
        $lines.Add(($hash + "  " + $rel))
        $total++
    }
}

$lines | Set-Content -LiteralPath $OutFile -Encoding ASCII
Write-Host ("清单已生成：" + $OutFile)
Write-Host ("  覆盖文件数：" + $total)
Write-Host ("  清单大小  ：" + [math]::Round((Get-Item $OutFile).Length / 1KB, 1) + " KB")
