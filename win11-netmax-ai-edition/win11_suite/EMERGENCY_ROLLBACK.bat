@echo off
setlocal
title Win11 NetMax AI - Emergency Network Rollback
set "SCRIPT_PATH=%~dp0EMERGENCY_ROLLBACK.ps1"
if not exist "%SCRIPT_PATH%" (
    echo [ERROR] EMERGENCY_ROLLBACK.ps1 not found next to this script.
    pause
    exit /b 1
)
powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $env:SCRIPT_PATH)"
endlocal
