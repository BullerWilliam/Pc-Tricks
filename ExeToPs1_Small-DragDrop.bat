@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ExeToPs1_Small.ps1" %*
set "_exeToPs1Exit=%errorlevel%"
pause
exit /b %_exeToPs1Exit%
