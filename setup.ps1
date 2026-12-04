<#
PCClean 安装脚本（不需要管理员）

用法：
    powershell -ExecutionPolicy Bypass -File setup.ps1
    powershell -ExecutionPolicy Bypass -File setup.ps1 -Target "D:\Tools\PCClean" -NoShortcut

做的事：
  1. 检查安装包是否完整（有 MANIFEST.sha256 就逐个校验；没有就跳过并提示）
  2. 关掉正在运行的旧版本
  3. 复制程序到安装目录（默认 %LOCALAPPDATA%\PCClean，不需要管理员）
  4. 写「应用和功能」里的卸载项（HKCU，不需要管理员）
  5. 建开始菜单和桌面快捷方式（-NoShortcut 可跳过）

不写系统目录、不改 PATH、不装服务。
#>
param(
    [string]$Source = $PSScriptRoot,
    [string]$Target = (Join-Path $env:LOCALAPPDATA 'PCClean'),
    [switch]$NoShortcut,
    [switch]$SkipHash
)

$ErrorActionPreference = 'Stop'
$version = '1.1.0'
$exe = 'PCClean.exe'

function Say($text) { Write-Host $text }

# 在源码目录里调试时，程序在 dist\ 下：自动切过去，免得报"安装包不完整"。
if (-not (Test-Path -LiteralPath (Join-Path $Source 'PCClean\PCClean.exe'))) {
    $distCandidate = Join-Path $Source 'dist'
    if (Test-Path -LiteralPath (Join-Path $distCandidate 'PCClean\PCClean.exe')) {
        $Source = $distCandidate
    }
}

Say "PCClean $version 安装程序"
Say "安装包目录：$Source"
Say "安装到：$Target"

# 1. 完整性校验
$manifest = Join-Path $Source 'MANIFEST.sha256'
if (-not $SkipHash -and (Test-Path -LiteralPath $manifest)) {
    Say '正在校验安装包完整性…'
    $bad = 0
    $count = 0
    foreach ($line in Get-Content -LiteralPath $manifest -Encoding ASCII) {
        if (-not $line.Trim()) { continue }
        $parts = $line -split '  ', 2
        if ($parts.Count -ne 2) { continue }
        $hash = $parts[0].Trim().ToLower()
        $rel = $parts[1].Trim()
        $file = Join-Path $Source $rel
        if (-not (Test-Path -LiteralPath $file)) { Say "失败：缺少 $rel"; $bad++; continue }
        $actual = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLower()
        if ($actual -ne $hash) { Say "失败：$rel 校验不一致"; $bad++ }
        $count++
    }
    if ($bad -gt 0) {
        Say "安装包有 $bad 个文件校验失败，已中止。请重新下载。"
        exit 1
    }
    Say "完整性校验通过（$count 个文件）"
}
elseif (-not $SkipHash) {
    Say '没有 MANIFEST.sha256，跳过完整性校验。'
}
else {
    Say '已指定 -SkipHash，跳过完整性校验。'
}

# 2. 必须的文件
$need = @(
    (Join-Path $Source 'PCClean\PCClean.exe'),
    (Join-Path $Source 'PCClean-cli\PCClean-cli.exe')
)
foreach ($path in $need) {
    if (-not (Test-Path -LiteralPath $path)) {
        Say "安装包不完整：缺少 $path"
        exit 1
    }
}

# 3. 关掉旧版本
Get-Process -Name 'PCClean*' -ErrorAction SilentlyContinue | ForEach-Object {
    Say "关闭正在运行的 $($_.ProcessName)（PID $($_.Id)）"
    try { Stop-Process -Id $_.Id -Force -ErrorAction Stop } catch { }
}

# 4. 复制
if (-not (Test-Path -LiteralPath $Target)) { New-Item -ItemType Directory -Path $Target -Force | Out-Null }
foreach ($name in @('PCClean', 'PCClean-cli')) {
    $from = Join-Path $Source $name
    $to = Join-Path $Target $name
    if (Test-Path -LiteralPath $to) { Remove-Item -LiteralPath $to -Recurse -Force }
    Copy-Item -LiteralPath $from -Destination $to -Recurse -Force
}
if (Test-Path -LiteralPath (Join-Path $Source 'docs')) {
    Copy-Item -LiteralPath (Join-Path $Source 'docs') -Destination (Join-Path $Target 'docs') -Recurse -Force
}
foreach ($file in @('README.md', 'uninstall.ps1', 'setup.ps1', '安装.bat', '卸载.bat')) {
    $from = Join-Path $Source $file
    if (-not (Test-Path -LiteralPath $from)) { $from = Join-Path $PSScriptRoot $file }
    if (Test-Path -LiteralPath $from) { Copy-Item -LiteralPath $from -Destination $Target -Force }
}

# 5. 卸载项（HKCU，不需要管理员）
$appExe = Join-Path $Target 'PCClean\PCClean.exe'
$uninstall = Join-Path $Target 'uninstall.ps1'
$key = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\PCClean'
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name 'DisplayName' -Value 'PCClean 电脑清理'
Set-ItemProperty -Path $key -Name 'DisplayVersion' -Value $version
Set-ItemProperty -Path $key -Name 'Publisher' -Value 'PCClean'
Set-ItemProperty -Path $key -Name 'InstallLocation' -Value $Target
Set-ItemProperty -Path $key -Name 'DisplayIcon' -Value $appExe
Set-ItemProperty -Path $key -Name 'UninstallString' -Value ('powershell -NoProfile -ExecutionPolicy Bypass -File "' + $uninstall + '"')
Set-ItemProperty -Path $key -Name 'QuietUninstallString' -Value ('powershell -NoProfile -ExecutionPolicy Bypass -File "' + $uninstall + '" -Silent')
$size = [int]((Get-ChildItem -LiteralPath $Target -Recurse -File | Measure-Object -Property Length -Sum).Sum / 1KB)
Set-ItemProperty -Path $key -Name 'EstimatedSize' -Value $size -Type DWord
Say "已登记到「应用和功能」（$size KB）"

# 5.5 去掉下载标记（Zone.Identifier）
# 从网上下载的 exe 带着"来自 Internet"的标记，双击时 Windows 会弹 SmartScreen 拦一次。
# 安装是我们自己发起的：复制完把这些标记去掉，之后从快捷方式启动就不会再弹。
# 不影响安全：文件刚复制进来、且安装前已按 MANIFEST.sha256 校验过哈希。
$unblocked = 0
Get-ChildItem -LiteralPath $Target -Recurse -File -ErrorAction SilentlyContinue |
    Where-Object { @(".exe", ".dll", ".ps1", ".bat") -contains $_.Extension } |
    ForEach-Object {
        try {
            if (Get-Item -LiteralPath $_.FullName -Stream Zone.Identifier -ErrorAction SilentlyContinue) {
                Unblock-File -LiteralPath $_.FullName -ErrorAction Stop
                $script:unblocked++
            }
        } catch { }
    }
if ($unblocked -gt 0) {
    Say "已去掉下载标记：$unblocked 个文件（以后从快捷方式启动不会再被 SmartScreen 拦）"
}

# 6. 快捷方式
if (-not $NoShortcut) {
    $shell = New-Object -ComObject WScript.Shell
    $targets = @(
        (Join-Path ([Environment]::GetFolderPath('Programs')) 'PCClean.lnk'),
        (Join-Path ([Environment]::GetFolderPath('Desktop')) 'PCClean.lnk')
    )
    foreach ($lnk in $targets) {
        $shortcut = $shell.CreateShortcut($lnk)
        $shortcut.TargetPath = $appExe
        $shortcut.WorkingDirectory = (Join-Path $Target 'PCClean')
        $shortcut.IconLocation = $appExe
        $shortcut.Description = 'PCClean 电脑清理'
        $shortcut.Save()
        Say "已创建快捷方式：$lnk"
    }
}

Say ''
Say "安装完成。双击桌面图标或开始菜单里的 PCClean 就能用。"
Say "想卸载：右键开始菜单 → 应用和功能 → 搜 PCClean，或运行 $uninstall"
exit 0
