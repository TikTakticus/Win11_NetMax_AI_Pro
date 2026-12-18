@echo off
REM SPDX-License-Identifier: MIT
REM Copyright (c) 2026 Tiktakticus
setlocal
chcp 65001 >nul 2>&1
title Win11 NetMax AI Edition - Universal 1-Click EXE + Setup Builder

echo ============================================================================
echo   Win11 NetMax AI Edition // Universal 1-Click EXE + Installer (v2.4.0)
echo ============================================================================
echo.
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0build_exe.ps1" %*
set "RC=%ERRORLEVEL%"

if not "%RC%"=="0" (
    echo.
    echo [ERROR] Build failed with exit code %RC%. See output above.
    pause
    exit /b %RC%
)

echo.
echo [OK] Build finished successfully! Artifacts are located in .\dist\
pause
exit /b 0
