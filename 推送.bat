@echo off
chcp 936 >nul
setlocal
cd /d "%~dp0"
echo == 推送 PCClean 到 GitHub ==
echo.
set "GIT=C:\Program Files\Git\cmd\git.exe"
if not exist "%GIT%" set "GIT=git"
"%GIT%" remote get-url origin >nul 2>&1
if errorlevel 1 "%GIT%" remote add origin https://github.com/q2034124632-a11y/pcclean.git
echo 远端: 
"%GIT%" remote get-url origin
echo.
echo 如果弹出 GitHub 登录窗口，点授权。
echo.
"%GIT%" push -u origin main
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (echo 推送成功。去 GitHub 的 Actions 页看四个 job。) else (echo 推送失败，退出码 %RC%%，把上面的报错截图发我。)
echo.
pause
exit /b %RC%