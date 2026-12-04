@echo off
setlocal
cd /d "%~dp0"

echo ==========================================
echo  PCClean 打包：目录版（推荐）+ 单文件版
echo ==========================================

where py >nul 2>nul
if errorlevel 1 (
    echo [错误] 未找到 Python 3.10+。
    exit /b 1
)

set "LIBS=%~dp0.build\libs"
if not exist "%LIBS%\PyInstaller" (
    echo [1/8] 安装 PyInstaller 到 .build\libs ...
    set "PIP_CACHE_DIR=%~dp0.build\pipcache"
    py -m pip install --no-input --disable-pip-version-check --progress-bar off --no-compile --target "%LIBS%" pyinstaller
    if errorlevel 1 (
        echo [错误] PyInstaller 安装失败，检查网络。
        exit /b 1
    )
) else (
    echo [1/8] PyInstaller 已就绪
)

set "PYTHONPATH=%LIBS%"
set "ICON_ARG="
if exist "packaging\app.ico" set "ICON_ARG=--icon packaging\app.ico"
set "COMMON=--noconfirm --clean --manifest packaging\app.manifest --version-file packaging\version_info.txt"

echo [2/8] 清理旧产物 ...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist

echo [3/8] 目录版：dist\PCClean\PCClean.exe（启动不解压，最稳）...
py -m PyInstaller %COMMON% --onedir --windowed --name PCClean --distpath dist --workpath build\gui-dir %ICON_ARG% app.py
if errorlevel 1 exit /b 1

echo [4/8] 目录版：dist\PCClean-cli\PCClean-cli.exe（客服/自动化用）...
py -m PyInstaller %COMMON% --onedir --console --name PCClean-cli --distpath dist --workpath build\cli-dir %ICON_ARG% app.py
if errorlevel 1 exit /b 1

echo [5/8] 单文件版：dist\PCClean-onefile.exe（解压到程序所在目录）...
py -m PyInstaller %COMMON% --onefile --windowed --runtime-tmpdir . --name PCClean-onefile --distpath dist --workpath build\gui-one %ICON_ARG% app.py
if errorlevel 1 exit /b 1

echo [6/8] 单文件版：dist\PCClean-cli-onefile.exe ...
py -m PyInstaller %COMMON% --onefile --console --runtime-tmpdir . --name PCClean-cli-onefile --distpath dist --workpath build\cli-one %ICON_ARG% app.py
if errorlevel 1 exit /b 1

echo [7/8] 压缩目录版（发给客户用这个）...
py "%~dp0tools\make_package.py"
if errorlevel 1 (echo 打包失败：客户包没生成，请检查上面的提示。 & exit /b 1)
if errorlevel 1 echo [警告] 压缩失败，手动压缩 dist\PCClean 目录即可。

echo [8/8] 完成
echo.
echo 推荐分发：dist\PCClean-1.1.0-win64.zip（解压出 PCClean-1.1.0 文件夹，进去双击 安装.bat）
for %%F in ("dist\PCClean\PCClean.exe") do echo   目录版图形：%%~fF
for %%F in ("dist\PCClean-cli\PCClean-cli.exe") do echo   目录版命令行：%%~fF
for %%F in ("dist\PCClean-onefile.exe") do echo   单文件图形：%%~fF  (%%~zF 字节)
for %%F in ("dist\PCClean-cli-onefile.exe") do echo   单文件命令行：%%~fF  (%%~zF 字节)
for %%F in ("dist\PCClean-1.1.0-win64.zip") do echo   客户包：%%~fF  (%%~zF 字节)
echo.
echo 提示：未签名的 exe 会被 SmartScreen 拦截，发布前执行 sign.bat。
echo 提示：单文件版会解压到"启动时的当前目录"，请放在可写目录（桌面/文档/D 盘）。
endlocal
exit /b 0
