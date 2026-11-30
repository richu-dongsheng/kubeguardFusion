@echo off
setlocal
cd /d "%~dp0"
if not exist "%~dp0scripts\start-demo.ps1" (
  echo Required script scripts\start-demo.ps1 is missing.
  pause
  exit /b 1
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\start-demo.ps1"
set "RESULT=%ERRORLEVEL%"
if not "%RESULT%"=="0" (
  echo Fusion did not start successfully. Review the message above.
  pause
)
exit /b %RESULT%
