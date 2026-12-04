@echo off
chcp 936 >nul
title PCClean 安装
setlocal
cd /d "%~dp0"
echo.
echo   PCClean 安装程序
echo   ----------------------------------------
echo   这个脚本会：校验安装包 -> 关掉旧版本 -> 复制到本机目录
echo                -> 登记到「应用和功能」-> 建开始菜单和桌面快捷方式
echo.
if not exist "setup.ps1" (
  echo   找不到 setup.ps1，请确认是在解压出来的文件夹里运行。
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
set RC=%ERRORLEVEL%
echo.
if "%RC%"=="0" (
  echo   安装完成，可以关掉这个窗口了。
) else (
  echo   安装没成功，退出码 %RC%，把上面的提示发给客服。
)
pause
exit /b %RC%
