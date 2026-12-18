@echo off
rem Starts the complete stack for trying things out by hand. See dev\run.ps1 for the options.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0dev\run.ps1" %*
set result=%errorlevel%
rem Keep the window open when it was started with a double-click.
echo %cmdcmdline% | find /i "%~nx0" >nul && if "%~1"=="" pause
exit /b %result%
