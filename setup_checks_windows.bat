@echo off
setlocal
cd /d "%~dp0"
title SecureCodeAI - Optional checks
echo This prepares the test environment once. Start Docker Desktop first.
docker info >nul 2>&1
if errorlevel 1 goto missing
docker build -t securecodeai-sandbox:2-js sandbox
if errorlevel 1 goto failure
echo.
echo Setup finished. Keep Docker Desktop running during checks.
echo Wait 15 seconds and select Check again in the app.
echo For an older .env file, see START_HERE.txt before restarting.
pause
exit /b 0
:missing
echo Docker is unavailable. Start Docker Desktop with Linux containers and try again.
echo You may still use start_windows.bat for scanning and partial checks.
pause
exit /b 1
:failure
echo The image build did not finish. See the error above and retry when ready.
pause
exit /b 1
