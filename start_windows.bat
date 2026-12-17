@echo off
setlocal
cd /d "%~dp0"
title SecureCodeAI 2
if exist ".venv\Scripts\python.exe" goto install
echo Creating a local Python environment...
py -3.12 -c "import sys" >nul 2>&1
if errorlevel 1 goto defaultpy
py -3.12 -m venv .venv
if errorlevel 1 goto failure
goto install
:defaultpy
py -3 -c "import sys" >nul 2>&1
if errorlevel 1 goto plainpython
py -3 -m venv .venv
if errorlevel 1 goto failure
goto install
:plainpython
python -m venv .venv
if errorlevel 1 goto failure
:install
if exist ".venv\securecodeai-v2.ready" goto launch
echo Installing SecureCodeAI. The first setup needs internet access...
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failure
echo Ready>"%~dp0.venv\securecodeai-v2.ready"
:launch
echo Leave this window open. The app will open in your browser.
".venv\Scripts\python.exe" start.py --open
if errorlevel 1 goto failure
exit /b 0
:failure
echo.
echo Could not start SecureCodeAI. Check Python 3.12 and your internet connection.
echo See START_HERE.txt for help. You can run this launcher again to retry setup.
pause
exit /b 1
