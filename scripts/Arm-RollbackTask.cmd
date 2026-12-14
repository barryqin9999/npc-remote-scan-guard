@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0rollback_common.ps1" -Action arm -Mode "%~1"
exit /b %errorlevel%