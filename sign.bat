@echo off
REM 兼容入口：真正的签名逻辑在 tools\sign.ps1（不依赖 Windows SDK 的 signtool）。
REM 建议直接用：powershell -ExecutionPolicy Bypass -File tools\sign.ps1
setlocal
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\sign.ps1" %*
exit /b %ERRORLEVEL%
