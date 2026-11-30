@echo off
setlocal
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\doctor.ps1" -Distribution %*
set "RESULT=%ERRORLEVEL%"
pause
exit /b %RESULT%
