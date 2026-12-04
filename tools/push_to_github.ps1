param(
    [Parameter(Mandatory = $true)][string]$RepoUrl,
    [string]$Message = "",
    [string]$Branch = "main",
    [switch]$AllowPrivate,
    [switch]$DryRun,
    [switch]$SkipProbe
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $root

function Find-Git {
    $cmd = Get-Command git -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidates = @(
        "$env:ProgramFiles\Git\cmd\git.exe",
        "${env:ProgramFiles(x86)}\Git\cmd\git.exe",
        "$env:LOCALAPPDATA\Programs\Git\cmd\git.exe",
        "$env:ProgramFiles\Git\bin\git.exe"
    )
    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p)) { return $p }
    }
    return $null
}

Write-Host "== PCClean 推送到 GitHub ==" -ForegroundColor Cyan
Write-Host ("目录: " + $root)

$gitPath = Find-Git
if (-not $gitPath) {
    Write-Host ""
    Write-Host "找不到 git。" -ForegroundColor Yellow
    Write-Host "装一条命令（不需要管理员）：" -ForegroundColor Yellow
    Write-Host "    winget install --id Git.Git -e --source winget" -ForegroundColor White
    Write-Host "装完重开一个终端窗口再跑本脚本（旧窗口读不到新 PATH）。" -ForegroundColor Yellow
    exit 2
}
$gitDir = Split-Path -Parent $gitPath
if ($env:Path -notlike "*$gitDir*") {
    $env:Path = "$gitDir;$env:Path"
    Write-Host ("已把 git 加进本次 PATH：" + $gitPath) -ForegroundColor DarkGray
}
Write-Host ("git: " + (& $gitPath --version))

if ($RepoUrl -notmatch "^https://github\.com/[^/]+/[^/]+(\.git)?$") {
    Write-Host ""
    Write-Host "仓库地址看起来不对：$RepoUrl" -ForegroundColor Yellow
    Write-Host "应该是 https://github.com/<你的账号>/pcclean.git" -ForegroundColor Yellow
    Write-Host "（把 <你的账号> 换成你的 GitHub 用户名，注意别把尖括号也带上）" -ForegroundColor Yellow
    exit 2
}

if (-not $AllowPrivate) {
    Write-Host ""
    Write-Host "提醒：CI 里的 windows-11-arm 目前只对“公开仓库”免费。" -ForegroundColor Yellow
    Write-Host "      私有仓库请先删掉 .github/workflows/test.yml 里的 windows-11-arm。" -ForegroundColor Yellow
}

Write-Host ""
Write-Host "== 提交前安全检查 ==" -ForegroundColor Cyan
$safety = & py tools\repo_safety.py 2>&1
$safety | ForEach-Object { Write-Host $_ }
if ($LASTEXITCODE -ne 0) {
    Write-Host "安全检查没通过，已停止。" -ForegroundColor Red
    exit 1
}

if (-not (Test-Path .git)) {
    Write-Host ""
    Write-Host "初始化 git 仓库…" -ForegroundColor Cyan
    & $gitPath init | Out-Null
    & $gitPath branch -M $Branch
} else {
    Write-Host "已有 .git，沿用现有仓库。"
}

# 凭据：确保推的时候会弹登录窗（GCM），而不是直接报“could not read Username”
$helper = & $gitPath config --local credential.helper
if (-not $helper) {
    $sysHelper = & $gitPath config --system credential.helper
    if ($sysHelper) { $helper = $sysHelper }
}
if (-not $helper) {
    & $gitPath config --local credential.helper manager
    Write-Host "已设置 credential.helper=manager（推送时会弹出 GitHub 登录窗）" -ForegroundColor DarkGray
} else {
    Write-Host ("凭据助手: " + $helper) -ForegroundColor DarkGray
}

if (-not $Message) {
    $Message = "PCClean " + (& py -c "from core import version; print(version.__version__)" 2>&1)
}

& $gitPath add -A
$staged = (& $gitPath diff --cached --name-only | Measure-Object).Count
if ($staged -eq 0) {
    Write-Host "没有新的改动需要提交。"
} else {
    Write-Host ("提交 " + $staged + " 个文件…")
    & $gitPath -c user.name="PCClean Builder" -c user.email="builder@localhost" commit -q -m $Message
}

$remotes = & $gitPath remote
if ($remotes -contains "origin") {
    & $gitPath remote set-url origin $RepoUrl
} else {
    & $gitPath remote add origin $RepoUrl
}
Write-Host ("远端: " + (& $gitPath remote get-url origin))

if ($DryRun) {
    Write-Host ""
    Write-Host "DryRun：本地提交和远端配置都好了，没有真的推送。" -ForegroundColor Green
    Write-Host "确认无误后去掉 -DryRun 再跑一次。"
    exit 0
}

Write-Host ""
Write-Host "== 先看仓库页面在不在 ==" -ForegroundColor Cyan
if (-not $SkipProbe) {
    $page = $RepoUrl -replace "\.git$", ""
    $status = 0
    try {
        $resp = Invoke-WebRequest -Uri $page -Method Head -UseBasicParsing -TimeoutSec 12
        $status = [int]$resp.StatusCode
    } catch {
        if ($_.Exception.Response) { $status = [int]$_.Exception.Response.StatusCode }
    }
    if ($status -eq 404) {
        Write-Host ""
        Write-Host "GitHub 上说这个仓库不存在：$page" -ForegroundColor Red
        Write-Host "这是"没弹登录窗"最常见的原因：地址本身不通，git 根本没走到要你登录那一步。" -ForegroundColor Yellow
        Write-Host ""
        Write-Host "两件事确认一下：" -ForegroundColor Yellow
        Write-Host "  1. 浏览器打开 $page —— 如果是 404，先去 https://github.com/new 建空仓库（别勾 README）"
        Write-Host "  2. 地址里的账号名/仓库名要和 GitHub 上完全一致（大小写无所谓，拼写不能错）"
        Write-Host ""
        Write-Host "如果这确实是私有仓库（页面 404 是正常的），加 -SkipProbe 再跑一次。" -ForegroundColor Yellow
        exit 3
    } elseif ($status -eq 200) {
        Write-Host "仓库页面可以访问。" -ForegroundColor DarkGray
    } elseif ($status -eq 0) {
        Write-Host "网络探测没成功（可能没网或被拦），继续尝试推送。" -ForegroundColor Yellow
    } elseif ($status -eq 403 -or $status -eq 429) {
        Write-Host "GitHub 限流了（$status），继续尝试推送。" -ForegroundColor Yellow
    } else {
        Write-Host "仓库页面返回 $status，继续尝试推送。" -ForegroundColor DarkGray
    }
}

Write-Host ""
Write-Host ("推送到 " + $RepoUrl + " (" + $Branch + ")…") -ForegroundColor Cyan
Write-Host "如果弹出 GitHub 登录窗，点授权；窗口没弹就等它报错，下面会解释原因。" -ForegroundColor DarkGray

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$pushOut = & $gitPath push -u origin $Branch 2>&1
$pushCode = $LASTEXITCODE
$ErrorActionPreference = $prevEap
$pushOut | ForEach-Object { Write-Host $_ }

if ($pushCode -ne 0) {
    $text = ($pushOut | Out-String)
    Write-Host ""
    Write-Host "推送失败，对号入座：" -ForegroundColor Red
    if ($text -match "Repository not found|repository .* not found|404") {
        Write-Host "  · 仓库不存在或名字拼错：先在 GitHub 建空仓库，确认地址是 https://github.com/<账号>/<仓库>.git"
        Write-Host "  · 也可能是你的账号对该仓库没权限（比如写的是别人的仓库）"
    } elseif ($text -match "Authentication failed|could not read Username|terminal prompts disabled|403") {
        Write-Host "  · 身份验证没过：跑一次 git credential-manager configure"
        Write-Host "  · 或者手动推一次让弹窗出现：git push -u origin main"
        Write-Host "  · 公司网络拦截弹窗时，改用个人访问令牌（PAT）："
        Write-Host "    https://github.com/settings/tokens 建 classic token（勾 repo），推送时用户名填账号、密码填 token"
    } elseif ($text -match "Failed to connect|Connection refused|timed out|Could not resolve") {
        Write-Host "  · 连不上 github.com：检查网络/代理；本机之前出现过直连 GitHub 被断的情况"
        Write-Host "  · 有代理就设：git config --global http.proxy http://127.0.0.1:<端口>"
    } else {
        Write-Host "  · 看上面 git 的原始报错；常见是仓库没建、没登录、网络不通"
    }
    exit 1
}

Write-Host ""
Write-Host "推送完成。打开仓库的 Actions 页看四个 job：" -ForegroundColor Green
Write-Host "  单元测试 (windows-2019 / windows-2022 / windows-11-arm)"
Write-Host "  打包与冻结版自检 (windows-2022)"
Write-Host "每个 job 的 Artifacts 里有 vm-report-<系统>.txt。"
exit 0
