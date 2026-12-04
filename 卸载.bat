@echo off
chcp 936 >nul
title PCClean 卸载
setlocal
cd /d "%~dp0"
echo.
echo   PCClean 卸载程序
echo   ----------------------------------------
echo   会关闭 PCClean、删除程序文件、删掉「应用和功能」里的登记和快捷方式。
echo   隔离区里待还原的文件默认保留（提问时选保留即可，之后可手动删数据目录）。
echo.
if not exist "uninstall.ps1" (
  echo   找不到 uninstall.ps1，可能已经卸载过了。
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0uninstall.ps1" %*
echo.
echo   如果这个文件夹还在，里面只剩下两个 .bat，直接删掉这个文件夹就行。
echo.
pause
exit /b 0
