<#
.SYNOPSIS
    PCClean 验收脚本：自动跑能自动验证的部分，再把必须人工确认的部分列成清单。

.DESCRIPTION
    自动项（直接判定 PASS/FAIL）：
      1. 自检          --selftest
      2. 扫描          --scan
      3. 广告排查      --adscan
      4. 软件清单      --soft
      5. 待重启队列    --pending
    人工项（需要真人点鼠标/看 UAC/装真软件，脚本只能提示）：
      6. 界面五步：扫描→清理→还原→清空隔离区
      7. UAC 提权重试
      8. 待重启删除入队（管理员）
      9. 真卸载一个软件 + 卸载残留
     10. hosts 提示项确认

    结果同时写入当前目录的 验收报告-<时间>.txt。

.EXAMPLE
    powershell -ExecutionPolicy Bypass -File tools\acceptance.ps1
.EXAMPLE
    powershell -ExecutionPolicy Bypass -File acceptance.ps1 -Exe "D:\PCClean\PCClean-cli.exe"
#>
param(
    [string]$Exe = ""
)

$ErrorActionPreference = "Continue"
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}
try { $OutputEncoding = [System.Text.Encoding]::UTF8 } catch {}

$script:lines = New-Object System.Collections.Generic.List[string]
$script:failCount = 0
$script:passCount = 0

function Say([string]$t) {
    Write-Host $t
    $script:lines.Add($t) | Out-Null
}
function Pass([string]$name, [string]$detail) {
    $script:passCount++
    Say ("PASS  {0}  [{1}]" -f $name, $detail)
}
function Fail([string]$name, [string]$detail) {
    $script:failCount++
    Say ("FAIL  {0}  [{1}]" -f $name, $detail)
}
function Skip([string]$name, [string]$reason) {
    Say ("SKIP  {0}  [{1}]" -f $name, $reason)
}

function Get-CleanExe {
    $candidates = @()
    if ($Exe -ne "") { $candidates += $Exe }
    $candidates += @(
        (Join-Path $PSScriptRoot "PCClean-cli.exe"),
        (Join-Path $PSScriptRoot "..\dist\PCClean-cli\PCClean-cli.exe"),
        (Join-Path $PSScriptRoot "..\PCClean-cli\PCClean-cli.exe"),
        (Join-Path $PWD "PCClean-cli.exe"),
        (Join-Path $PWD "PCClean-cli\PCClean-cli.exe")
    )
    foreach ($c in $candidates) {
        if ($c -and (Test-Path -LiteralPath $c)) {
            return (Resolve-Path -LiteralPath $c).Path
        }
    }
    return $null
}

function Invoke-Cli([string[]]$cliArgs) {
    $out = & $script:exePath @cliArgs 2>&1 | Out-String
    return @{ Text = $out; Code = $LASTEXITCODE }
}

# ---------------------------------------------------------------- 准备
Say "================ PCClean 验收 ================"
Say ("时间：{0}" -f (Get-Date -Format "yyyy-MM-dd HH:mm:ss"))
Say ("系统：{0}" -f $env:COMPUTERNAME)

$isAdmin = $false
try {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
} catch {}
Say ("身份：{0}" -f $(if ($isAdmin) { "管理员" } else { "普通用户（第 7、8 项需要管理员）" }))
Say ""

$exePath = Get-CleanExe
if (-not $exePath) {
    Say "FAIL  找不到 PCClean-cli.exe"
    Say "      把本脚本放到解压后的 PCClean 文件夹旁边，或用 -Exe 指定完整路径。"
    exit 2
}
$script:exePath = $exePath
Say ("被测程序：{0}" -f $exePath)
Say ""

# ---------------------------------------------------------------- 自动项
Say "---------- 自动项 ----------"

$r = Invoke-Cli @("--selftest")
if ($r.Code -eq 0 -and $r.Text -match "自检通过") {
    $okCount = ($r.Text -split "`n" | Where-Object { $_ -match "OK " }).Count
    Pass "1 自检" ("rc=0，" + $okCount + " 个组件构建成功")
} else {
    Fail "1 自检" ("rc=" + $r.Code + " " + $r.Text.Trim())
}

$r = Invoke-Cli @("--scan")
if ($r.Code -eq 0 -and $r.Text -match "合计可清理") {
    Pass "2 扫描" ([regex]::Match($r.Text, "合计可清理：[^\r\n]+").Value)
} else {
    Fail "2 扫描" ("rc=" + $r.Code + " " + $r.Text.Trim())
}

$r = Invoke-Cli @("--adscan")
if ($r.Code -eq 0 -and $r.Text -match "共\s*\d+\s*项") {
    Pass "3 广告排查" ([regex]::Match($r.Text, "共\s*\d+\s*项[^\r\n]*").Value)
} else {
    Fail "3 广告排查" ("rc=" + $r.Code + " " + $r.Text.Trim())
}

$r = Invoke-Cli @("--soft")
if ($r.Code -eq 0 -and $r.Text -match "已安装软件") {
    Pass "4 软件清单" ([regex]::Match($r.Text, "已安装软件[^\r\n]*").Value)
} else {
    Fail "4 软件清单" ("rc=" + $r.Code + " " + $r.Text.Trim())
}

$r = Invoke-Cli @("--pending")
if ($r.Code -eq 0 -and ($r.Text -match "待重启" -or $r.Text -match "没有待重启")) {
    Pass "5 待重启队列" $r.Text.Trim()
} else {
    Fail "5 待重启队列" ("rc=" + $r.Code + " " + $r.Text.Trim())
}

# ---------------------------------------------------------------- 人工项
Say ""
Say "---------- 需要人工确认（脚本无法替你点鼠标）----------"

Skip "6 界面五步" "双击 PCClean.exe：扫描→清理选中→还原上次→清空隔离区→再扫描一次"
Skip "7 UAC 提权重试" "用记事本占住一个 Temp 文件→清理→点「以管理员身份重试」→UAC 点「是」后应自动重跑并报告结果"
if ($isAdmin) {
    Skip "8 待重启入队" "当前已是管理员：清理一个被占用的文件后，--pending 应出现该文件，且重启前仍在盘上"
} else {
    Skip "8 待重启入队" "需管理员：右键 PowerShell「以管理员身份运行」后重跑"
}
Skip "9 真卸载" "在软件管理里卸一个不用的软件，确认它从列表消失、残留项可勾选删除并还原"
Skip "10 hosts" "若广告排查报了 hosts 项，打开 C:\Windows\System32\drivers\etc\hosts 对照确认是不是自己装的拦截规则"

Say ""
Say "---------- 可直接复制执行的补充命令 ----------"
Say ("  " + $exePath + " --scan --all")
Say ("  " + $exePath + " --soft --soft-appx")
Say ("  " + $exePath + " --check-update")
Say ("  " + $exePath + " --batches")

# ---------------------------------------------------------------- 汇总
Say ""
Say "================ 汇总 ================"
Say ("自动项：通过 {0}，失败 {1}；人工项 5 条待确认" -f $script:passCount, $script:failCount)
if ($script:failCount -gt 0) {
    Say "结论：有自动项失败，请把上面的 FAIL 行和报告文件发给开发。"
} else {
    Say "结论：能自动验证的都通过了；剩下 5 条人工项请按清单走一遍。"
}

$reportPath = Join-Path $PWD ("验收报告-{0}.txt" -f (Get-Date -Format "yyyyMMdd-HHmmss"))
try {
    $script:lines | Set-Content -LiteralPath $reportPath -Encoding UTF8
    Say ("报告已写入：{0}" -f $reportPath)
} catch {
    Say ("报告写入失败：{0}" -f $_.Exception.Message)
}

if ($script:failCount -gt 0) { exit 1 } else { exit 0 }
