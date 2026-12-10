@echo off
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File "%~dp0CA-Limiter.ps1" -ChooseBrowser %* -Undo
if errorlevel 1 echo If blocked, inspect the script and check Windows execution policy.
pause
