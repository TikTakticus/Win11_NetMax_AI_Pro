@echo off
setlocal
chcp 65001 >nul 2>&1
title Win11 NetMax Pro - GitHub Privacy Sanitizer (Safe Dry-Run)

echo ============================================================================
echo   Win11 NetMax Pro // GitHub Data Sanitizer & Secret Scanner
echo ============================================================================
echo.
echo   [1] Safe Dry-Run Audit (Default - changes NOTHING)
echo   [2] Export Clean GitHub Copy (recommended - leaves original untouched)
echo   [3] Apply Cleanup In-Place (creates automatic ZIP backup in %%TEMP%%)
echo   [Q] Quit
echo.
set /p "CHOICE=Select option [1/2/3/Q] (Enter = 1): "
if "%CHOICE%"=="" set "CHOICE=1"

if /i "%CHOICE%"=="Q" exit /b 0

if "%CHOICE%"=="1" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0clean_for_github.ps1"
) else if "%CHOICE%"=="2" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0clean_for_github.ps1" -ExportCleanCopy
) else if "%CHOICE%"=="3" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0clean_for_github.ps1" -Apply
) else (
    echo Invalid choice: %CHOICE%
)

set "RC=%ERRORLEVEL%"
echo.
echo Finished with exit code %RC%.
pause
exit /b %RC%
