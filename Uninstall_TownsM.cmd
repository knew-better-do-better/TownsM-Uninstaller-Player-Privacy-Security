@echo off
setlocal
cd /d "%~dp0"
set "PS_EXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PS_EXE%" (
    echo Windows PowerShell was not found. This tool requires Windows PowerShell 5.1.
    pause
    exit /b 2
)
"%PS_EXE%" -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0townsm_uninstaller.ps1" -Interactive
set "RESULT=%ERRORLEVEL%"
echo.
pause
exit /b %RESULT%
