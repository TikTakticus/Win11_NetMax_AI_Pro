@echo off
REM SPDX-License-Identifier: MIT
REM Copyright (c) 2026 Tiktakticus
setlocal
chcp 65001 >nul 2>&1
title WIN11 NETMAX PRO - 1-KLICK-EXE-BUILDER

cd /d "%~dp0"
if errorlevel 1 goto :ERR_WORKDIR

set "BASE_DIR=%~dp0"
set "APP_SCRIPT=%~dp0netmax_wireguard_app.py"
set "REQ_FILE=%~dp0requirements.txt"

if not exist "%APP_SCRIPT%" if exist "%~dp0win11_suite\netmax_wireguard_app.py" set "APP_SCRIPT=%~dp0win11_suite\netmax_wireguard_app.py"
if not exist "%REQ_FILE%" if exist "%~dp0win11_suite\requirements.txt" set "REQ_FILE=%~dp0win11_suite\requirements.txt"

set "VENV_DIR=%~dp0.venv_build"
set "VENV_PY=%~dp0.venv_build\Scripts\python.exe"
set "BUILD_LOG=%~dp0build_log.txt"
set "PYI_TMP=%~dp0pyinstaller_ver.tmp"
set "BUILD_DIR=%~dp0build"
set "DIST_DIR=%~dp0dist"
set "SPEC_FILE=%~dp0Win11_NetMax_WireGuard_Pro.spec"
set "DIST_EXE=%~dp0dist\Win11_NetMax_WireGuard_Pro.exe"
set "FINAL_EXE=%~dp0Win11_NetMax_WireGuard_Pro.exe"

echo === WIN11 NETMAX PRO BUILD LOG (%DATE% %TIME%) === > "%BUILD_LOG%"

echo ============================================================================
echo   WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION - STANDALONE EXE BUILDER
echo ============================================================================
echo   Arbeitsordner: "%BASE_DIR%"
echo.

if not exist "%APP_SCRIPT%" goto :ERR_NO_PY_FILE
if not exist "%REQ_FILE%" goto :ERR_NO_REQ_FILE

REM ----------------------------------------------------------------------------
REM 1. Python-Installation finden (bevorzugt PyInstaller-kompatibles 3.12/3.13/3.11)
REM ----------------------------------------------------------------------------
set "PY_EXE="
set "PY_ARGS="

for %%V in (3.12 3.13 3.11 3.10) do call :TRY_PY_LAUNCHER -%%V
if not defined PY_EXE call :TRY_PY_LAUNCHER -3
if not defined PY_EXE call :TRY_PY_DIRECT python

if not defined PY_EXE (
    for %%V in (312 313 311 310 314 315 39) do call :TRY_PY_PATH "%%V"
)

if not defined PY_EXE goto :ERR_NO_PYTHON

echo [1/6] Verwende Python: "%PY_EXE%" %PY_ARGS%
"%PY_EXE%" %PY_ARGS% --version
"%PY_EXE%" %PY_ARGS% --version >> "%BUILD_LOG%" 2>&1

"%PY_EXE%" %PY_ARGS% -c "import sys; sys.exit(0 if sys.version_info < (3, 14) else 1)" >nul 2>&1
if errorlevel 1 call :WARN_PY_314_SYS

"%PY_EXE%" %PY_ARGS% -c "import tkinter" >nul 2>&1
if errorlevel 1 goto :ERR_NO_TKINTER
echo.

REM ----------------------------------------------------------------------------
REM 2. Isoliertes lokales Build-venv erstellen
REM ----------------------------------------------------------------------------
if exist "%VENV_PY%" goto :VENV_READY
echo [2/6] Erstelle lokales Build-venv ("%VENV_DIR%")...
"%PY_EXE%" %PY_ARGS% -m venv "%VENV_DIR%" >> "%BUILD_LOG%" 2>&1
if errorlevel 1 goto :ERR_VENV
goto :VENV_DONE

:VENV_READY
echo [2/6] Verwende bestehendes Build-venv ("%VENV_DIR%")...

:VENV_DONE
if not exist "%VENV_PY%" goto :ERR_VENV
"%VENV_PY%" --version >> "%BUILD_LOG%" 2>&1

"%VENV_PY%" -c "import sys; sys.exit(0 if sys.version_info < (3, 14) else 1)" >nul 2>&1
if errorlevel 1 call :WARN_PY_314_VENV

REM ----------------------------------------------------------------------------
REM 3. Laufzeitpakete aus requirements.txt installieren
REM ----------------------------------------------------------------------------
echo [3/6] Aktualisiere pip und installiere Laufzeitpakete aus requirements.txt...
"%VENV_PY%" -m pip install --upgrade pip >> "%BUILD_LOG%" 2>&1
"%VENV_PY%" -m pip install -r "%REQ_FILE%" >> "%BUILD_LOG%" 2>&1
if errorlevel 1 goto :ERR_PIP_REQ
echo       Laufzeitpakete erfolgreich installiert.
echo.

REM ----------------------------------------------------------------------------
REM 4. PyInstaller explizit in .venv_build installieren und verifizieren
REM ----------------------------------------------------------------------------
echo [4/6] Installiere und pruefe PyInstaller explizit in .venv_build...
"%VENV_PY%" -m pip install --upgrade pyinstaller >> "%BUILD_LOG%" 2>&1
if errorlevel 1 goto :ERR_PIP_PYINSTALLER

"%VENV_PY%" -m PyInstaller --version > "%PYI_TMP%" 2>> "%BUILD_LOG%"
if errorlevel 1 goto :ERR_PYINSTALLER_MISSING

set "PYI_VER=unbekannt"
set /p PYI_VER=<"%PYI_TMP%"
if exist "%PYI_TMP%" del /f /q "%PYI_TMP%" >nul 2>&1
echo       PyInstaller verifiziert: Version %PYI_VER%
echo PyInstaller Version: %PYI_VER% >> "%BUILD_LOG%"
echo.

REM ----------------------------------------------------------------------------
REM 5. Alte Build-Artefakte bereinigen
REM ----------------------------------------------------------------------------
echo [5/6] Bereinige alte Build-Ordner...
if exist "%BUILD_DIR%" rmdir /s /q "%BUILD_DIR%"
if exist "%DIST_DIR%" rmdir /s /q "%DIST_DIR%"
if exist "%SPEC_FILE%" del /f /q "%SPEC_FILE%"
echo.

REM ----------------------------------------------------------------------------
REM 6. Standalone-EXE per PyInstaller kompilieren (CustomTkinter komplett gebuendelt)
REM ----------------------------------------------------------------------------
echo [6/6] Kompiliere Win11_NetMax_WireGuard_Pro.exe (ca. 20-60 Sekunden)...
if exist "%BASE_DIR%version_info.txt" (
    "%VENV_PY%" -m PyInstaller --noconfirm --clean --onefile --noconsole --noupx --uac-admin --name "Win11_NetMax_WireGuard_Pro" --version-file "%BASE_DIR%version_info.txt" --distpath "%DIST_DIR%" --workpath "%BUILD_DIR%" --specpath "%BASE_DIR%." --paths "%BASE_DIR%." --collect-all "customtkinter" --collect-all "darkdetect" --collect-submodules "pystray" --hidden-import "event_horizon_dns" --hidden-import "pystray._win32" --hidden-import "PIL._tkinter_finder" --hidden-import "psutil" --hidden-import "ctypes.wintypes" "%APP_SCRIPT%" >> "%BUILD_LOG%" 2>&1
) else (
    "%VENV_PY%" -m PyInstaller --noconfirm --clean --onefile --noconsole --noupx --uac-admin --name "Win11_NetMax_WireGuard_Pro" --distpath "%DIST_DIR%" --workpath "%BUILD_DIR%" --specpath "%BASE_DIR%." --paths "%BASE_DIR%." --collect-all "customtkinter" --collect-all "darkdetect" --collect-submodules "pystray" --hidden-import "event_horizon_dns" --hidden-import "pystray._win32" --hidden-import "PIL._tkinter_finder" --hidden-import "psutil" --hidden-import "ctypes.wintypes" "%APP_SCRIPT%" >> "%BUILD_LOG%" 2>&1
)
if errorlevel 1 goto :ERR_PYINSTALLER_BUILD

if not exist "%DIST_EXE%" goto :ERR_DEFENDER

if exist "%FINAL_EXE%" del /f /q "%FINAL_EXE%" >nul 2>&1
move /Y "%DIST_EXE%" "%FINAL_EXE%" >nul 2>&1
if errorlevel 1 copy /Y "%DIST_EXE%" "%FINAL_EXE%" >nul 2>&1
if not exist "%FINAL_EXE%" goto :ERR_MOVE_EXE

if exist "%BASE_DIR%generate_release_artifacts.py" (
    echo       Erzeuge SHA256SUMS.txt sowie CycloneDX- und SPDX-SBOM...
    "%VENV_PY%" "%BASE_DIR%generate_release_artifacts.py" --suite-dir "%BASE_DIR%." --out-dir "%BASE_DIR%." "%FINAL_EXE%" "%BASE_DIR%netmax_wireguard_app.py" "%BASE_DIR%event_horizon_dns.py" >> "%BUILD_LOG%" 2>&1
)

echo.
echo ============================================================================
echo   BUILD ERFOLGREICH ABGESCHLOSSEN!
echo ============================================================================
echo   Fertige EXE im Hauptordner:
echo   "%FINAL_EXE%"
echo.
echo   Naechste Schritte:
echo   1. Starte Win11_NetMax_WireGuard_Pro.exe (UAC einmalig bestaetigen).
echo   2. Waehle dein WireGuard-Profil oder importiere deine Router-.conf.
echo   3. Aktiviere optional "Autostart mit Max Power & WireGuard".
echo ============================================================================
echo.
pause
exit /b 0

REM ============================================================================
REM HILFS-SUBROUTINEN (KEINE VERSCHACHTELTEN KLAMMERBLOECKE)
REM ============================================================================

:TRY_PY_LAUNCHER
if defined PY_EXE exit /b 0
py %1 -c "import sys, tkinter; assert sys.version_info >= (3, 9)" >nul 2>&1
if errorlevel 1 exit /b 0
set "PY_EXE=py"
set "PY_ARGS=%1"
exit /b 0

:TRY_PY_DIRECT
if defined PY_EXE exit /b 0
%1 -c "import sys, tkinter; assert sys.version_info >= (3, 9)" >nul 2>&1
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

:WARN_PY_314_SYS
echo.
echo [WARNUNG] Python 3.14 oder neuer erkannt (z. B. Python 3.15).
echo           PyInstaller stellt fuer brandneue Python-Versionen oft erst spaeter
echo           vorkompilierte Wheels bereit.
echo           - Sofort lauffaehiger Fallback ohne EXE-Build: Start_Direct_Admin.bat
echo           - Fuer Standalone-EXE empfohlen: Python 3.11 bis 3.13 (python.org).
echo [WARNUNG] System-Python ab 3.14 erkannt - PyInstaller-Wheels evtl. eingeschraenkt. >> "%BUILD_LOG%"
exit /b 0

:WARN_PY_314_VENV
echo [WARNUNG] .venv_build nutzt Python 3.14 oder neuer. Falls PyInstaller hier abbricht,
echo           nutze "Start_Direct_Admin.bat" als sofortigen Fallback oder loesche
echo           ".venv_build" und baue mit Python 3.11 bis 3.13 neu.
echo [WARNUNG] Venv-Python ab 3.14 erkannt. >> "%BUILD_LOG%"
exit /b 0

REM ============================================================================
REM FEHLERBEHANDLUNG (IMMER MIT PAUSE, FENSTER SCHLIESST NIEMALS SOFORT)
REM ============================================================================

:ERR_WORKDIR
echo [FEHLER] Konnte nicht in den Skript-Ordner wechseln: "%~dp0"
pause
exit /b 1

:ERR_NO_PY_FILE
echo [FEHLER] netmax_wireguard_app.py wurde nicht gefunden!
echo          Erwartet unter: "%APP_SCRIPT%"
pause
exit /b 1

:ERR_NO_REQ_FILE
echo [FEHLER] requirements.txt wurde nicht gefunden!
echo          Erwartet unter: "%REQ_FILE%"
pause
exit /b 1

:ERR_NO_PYTHON
echo [FEHLER] Kein funktionsfaehiges Python 3.9+ mit tkinter gefunden!
echo          Installiere empfohlen Python 3.11 bis 3.13 von:
echo          https://www.python.org/downloads/windows/
echo          und aktiviere "Add python.exe to PATH" sowie "tcl/tk and IDLE".
pause
exit /b 1

:ERR_NO_TKINTER
echo [FEHLER] Deine Python-Installation hat kein tkinter (tcl/tk)!
echo          Starte den Python-Installer erneut - Modify - "tcl/tk and IDLE" aktivieren.
pause
exit /b 1

:ERR_VENV
echo [FEHLER] Lokales venv (.venv_build) konnte nicht erstellt werden!
echo ----------------------------------------------------------------------------
if exist "%BUILD_LOG%" type "%BUILD_LOG%"
echo ----------------------------------------------------------------------------
pause
exit /b 1

:ERR_PIP_REQ
echo.
echo [FEHLER] Installation von requirements.txt fehlgeschlagen!
echo          Letzte Meldungen aus build_log.txt:
echo ----------------------------------------------------------------------------
"%VENV_PY%" -c "import pathlib, sys; print('\n'.join(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8', errors='replace').splitlines()[-35:]))" "%BUILD_LOG%"
echo ----------------------------------------------------------------------------
echo          Hinweis: Falls Pakete unter Python 3.14/3.15 noch keine Wheels haben,
echo          starte die App ueber "Start_Direct_Admin.bat" oder installiere
echo          Python 3.11 bis 3.13 (danach Ordner ".venv_build" loeschen).
pause
exit /b 1

:ERR_PIP_PYINSTALLER
echo.
echo [FEHLER] Explizite Installation von PyInstaller in .venv_build fehlgeschlagen!
echo          Exakte pip-Fehlermeldung aus build_log.txt:
echo ----------------------------------------------------------------------------
"%VENV_PY%" -c "import pathlib, sys; print('\n'.join(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8', errors='replace').splitlines()[-40:]))" "%BUILD_LOG%"
echo ----------------------------------------------------------------------------
echo.
echo [HINWEIS FUER PYTHON 3.14 / 3.15]
echo   PyInstaller unterstuetzt neue Python-Versionen oft erst spaeter oder benoetigt
echo   vorkompilierte Wheels.
echo   - Sofort-Start ohne EXE-Build: Starte jetzt "Start_Direct_Admin.bat"
echo   - Fuer Standalone-EXE: Installiere Python 3.11-3.13 (python.org), loesche den
echo     Ordner ".venv_build" und fuehre 1_KLICK_BUILD_EXE.bat erneut aus.
pause
exit /b 1

:ERR_PYINSTALLER_MISSING
if exist "%PYI_TMP%" del /f /q "%PYI_TMP%" >nul 2>&1
echo.
echo [FEHLER] Vorab-Pruefung fehlgeschlagen: "python -m PyInstaller --version"
echo          konnte PyInstaller in .venv_build nicht finden!
echo          Letzte Zeilen aus build_log.txt:
echo ----------------------------------------------------------------------------
"%VENV_PY%" -c "import pathlib, sys; print('\n'.join(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8', errors='replace').splitlines()[-30:]))" "%BUILD_LOG%"
echo ----------------------------------------------------------------------------
echo          Fallback: Starte die App direkt ueber "Start_Direct_Admin.bat".
pause
exit /b 1

:ERR_PYINSTALLER_BUILD
echo.
echo [FEHLER] PyInstaller-Kompilierung fehlgeschlagen! Letzte Zeilen aus build_log.txt:
echo ----------------------------------------------------------------------------
"%VENV_PY%" -c "import pathlib, sys; print('\n'.join(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8', errors='replace').splitlines()[-45:]))" "%BUILD_LOG%"
echo ----------------------------------------------------------------------------
echo          Fallback: Du kannst die App sofort ueber "Start_Direct_Admin.bat" nutzen.
pause
exit /b 1

:ERR_DEFENDER
echo.
echo [FEHLER] PyInstaller lief durch, aber "%DIST_EXE%" fehlt!
echo          Ursache: Windows Defender / Antivirus hat die neue EXE in Quarantaene verschoben.
echo          Loesung: Diesen Ordner unter Windows-Sicherheit - Ausschluesse eintragen
echo          oder die App direkt ueber "Start_Direct_Admin.bat" starten.
pause
exit /b 1

:ERR_MOVE_EXE
echo.
echo [FEHLER] Konnte "%DIST_EXE%" nicht nach "%FINAL_EXE%" verschieben!
echo          Pruefe, ob Win11_NetMax_WireGuard_Pro.exe noch im Hintergrund laeuft
echo          (Task-Manager / System-Tray) und versuche es erneut.
pause
exit /b 1
