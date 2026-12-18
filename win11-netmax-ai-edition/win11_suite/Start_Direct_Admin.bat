@echo off
REM SPDX-License-Identifier: MIT
REM Copyright (c) 2026 Tiktakticus
setlocal
chcp 65001 >nul 2>&1
title WIN11 NETMAX AI EDITION - DIRECT ADMIN START

cd /d "%~dp0"
if errorlevel 1 goto :ERR_WORKDIR

set "APP_DIR=%~dp0"
set "APP_SCRIPT=%~dp0netmax_wireguard_app.py"
set "REQ_FILE=%~dp0requirements.txt"

if not exist "%APP_SCRIPT%" if exist "%~dp0win11_suite\netmax_wireguard_app.py" set "APP_SCRIPT=%~dp0win11_suite\netmax_wireguard_app.py"
if not exist "%REQ_FILE%" if exist "%~dp0win11_suite\requirements.txt" set "REQ_FILE=%~dp0win11_suite\requirements.txt"

set "VENV_DIR=%~dp0.venv_build"
set "VENV_PY=%~dp0.venv_build\Scripts\python.exe"

net session >nul 2>&1
if errorlevel 1 goto :ELEVATE
goto :RUN_ADMIN

:ELEVATE
echo [INFO] Fordere Administratorrechte (UAC) an...
set "NETMAX_SCRIPT=%~f0"
set "NETMAX_DIR=%~dp0"
set "NETMAX_ARGS=%*"
if "%~1"=="" goto :ELEVATE_NOARGS
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:NETMAX_SCRIPT -ArgumentList $env:NETMAX_ARGS -WorkingDirectory $env:NETMAX_DIR -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
if errorlevel 1 goto :ERR_UAC
exit /b 0

:ELEVATE_NOARGS
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "try { Start-Process -FilePath $env:NETMAX_SCRIPT -WorkingDirectory $env:NETMAX_DIR -Verb RunAs -ErrorAction Stop } catch { exit 1 }"
if errorlevel 1 goto :ERR_UAC
exit /b 0

:RUN_ADMIN
echo ============================================================================
echo   WIN11 NETMAX AI EDITION (v2.4.0) - DIRECT ADMIN BOOTSTRAP
echo ============================================================================
echo.

if not exist "%APP_SCRIPT%" goto :ERR_NO_PY_FILE
if not exist "%REQ_FILE%" goto :ERR_NO_REQ_FILE

if exist "%VENV_PY%" goto :CHECK_DEPS

echo [1/3] Lokales venv (.venv_build) nicht gefunden - suche Python 3...
set "PY_EXE="
set "PY_ARGS="

for %%V in (3.12 3.13 3.11 3.10) do call :TRY_PY_LAUNCHER -%%V
if not defined PY_EXE call :TRY_PY_LAUNCHER -3
if not defined PY_EXE call :TRY_PY_DIRECT python

if not defined PY_EXE (
    for %%V in (312 313 311 310 314 315 39) do call :TRY_PY_PATH "%%V"
)

if not defined PY_EXE goto :ERR_NO_PYTHON

echo       Gefunden: "%PY_EXE%" %PY_ARGS%
"%PY_EXE%" %PY_ARGS% --version

"%PY_EXE%" %PY_ARGS% -c "import tkinter" >nul 2>&1
if errorlevel 1 goto :ERR_NO_TKINTER

echo [2/3] Erstelle lokales Python-venv in "%VENV_DIR%"...
"%PY_EXE%" %PY_ARGS% -m venv "%VENV_DIR%"
if errorlevel 1 goto :ERR_VENV_CREATE

if not exist "%VENV_PY%" goto :ERR_VENV_CREATE

echo [3/3] Installiere Laufzeitpakete aus requirements.txt...
"%VENV_PY%" -m pip install --upgrade pip
if errorlevel 1 echo [HINWEIS] pip-Upgrade fehlgeschlagen - fahre mit vorhandenem pip fort.
"%VENV_PY%" -m pip install -r "%REQ_FILE%"
if errorlevel 1 goto :ERR_PIP_INSTALL
echo       Laufzeitpakete erfolgreich installiert.
echo.

:CHECK_DEPS
"%VENV_PY%" -c "import customtkinter, pystray, PIL, psutil" >nul 2>&1
if errorlevel 1 call :INSTALL_MISSING_DEPS
if errorlevel 1 goto :ERR_PIP_INSTALL

echo [START] Starte WIN11 NETMAX AI EDITION (v2.4.0)...
"%VENV_PY%" "%APP_SCRIPT%" --no-elevate %*
set "APP_EXIT=%ERRORLEVEL%"
if not "%APP_EXIT%"=="0" goto :ERR_APP_EXIT
exit /b 0

:TRY_PY_LAUNCHER
if defined PY_EXE exit /b 0
py %1 -c "import sys; assert sys.version_info >= (3, 9)" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY_EXE=py"
set "PY_ARGS=%1"
exit /b 0

:TRY_PY_DIRECT
if defined PY_EXE exit /b 0
%1 -c "import sys; assert sys.version_info >= (3, 9)" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY_EXE=%1"
set "PY_ARGS="
exit /b 0

:TRY_PY_PATH
if defined PY_EXE exit /b 0
if exist "%LOCALAPPDATA%\Programs\Python\Python%~1\python.exe" (
    "%LOCALAPPDATA%\Programs\Python\Python%~1\python.exe" -c "import sys; assert sys.version_info >= (3, 9)" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=%LOCALAPPDATA%\Programs\Python\Python%~1\python.exe"
)
if defined PY_EXE exit /b 0
if exist "C:\Python%~1\python.exe" (
    "C:\Python%~1\python.exe" -c "import sys; assert sys.version_info >= (3, 9)" >nul 2>&1
    if not errorlevel 1 set "PY_EXE=C:\Python%~1\python.exe"
)
exit /b 0

:INSTALL_MISSING_DEPS
echo [INFO] Ergaenze fehlende Laufzeitpakete aus requirements.txt...
"%VENV_PY%" -m pip install -r "%REQ_FILE%"
exit /b %ERRORLEVEL%

:ERR_WORKDIR
echo [FEHLER] Konnte nicht in den Skript-Ordner wechseln: "%~dp0"
pause
exit /b 1

:ERR_UAC
echo [HINWEIS] Die UAC-Abfrage wurde abgelehnt oder konnte nicht gestartet werden.
pause
exit /b 1

:ERR_NO_PY_FILE
echo [FEHLER] netmax_wireguard_app.py wurde nicht gefunden: "%APP_SCRIPT%"
pause
exit /b 1

:ERR_NO_REQ_FILE
echo [FEHLER] requirements.txt wurde nicht gefunden: "%REQ_FILE%"
pause
exit /b 1

:ERR_APP_EXIT
echo [FEHLER] Anwendung wurde mit Fehlercode %APP_EXIT% beendet.
pause
exit /b %APP_EXIT%

:ERR_NO_PYTHON
echo [FEHLER] Kein funktionsfaehiges Python 3.9+ gefunden!
pause
exit /b 1

:ERR_NO_TKINTER
echo [FEHLER] Die gefundene Python-Installation enthaelt kein tkinter (tcl/tk)!
pause
exit /b 1

:ERR_VENV_CREATE
echo [FEHLER] Konnte das lokale venv (.venv_build) nicht anlegen: "%VENV_DIR%"
pause
exit /b 1

:ERR_PIP_INSTALL
echo [FEHLER] Installation der Pakete aus requirements.txt ist fehlgeschlagen!
pause
exit /b 1
