@echo off
cd /d "%~dp0"
where py >nul 2>nul
if errorlevel 1 goto python
py -3 "%~dp0townsm_uninstaller.py" --interactive
goto end
:python
where python >nul 2>nul
if errorlevel 1 goto missing
python "%~dp0townsm_uninstaller.py" --interactive
goto end
:missing
echo Python 3.10 or later is required. Install Python from python.org or Microsoft Store.
:end
pause
