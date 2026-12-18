# Win11 NetMax Pro // WireGuard Unified Edition — Vollständiger Programmcode

<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (c) 2026 Tiktakticus -->

Diese Datei enthält den vollständigen, unveränderten Quellcode aller Programm-, Test-, Konfigurations- und Build-Dateien der Windows-11-Suite (`win11_suite/` & `build-exe/`) inklusive aller v2.3-Konfliktbereinigungen (Event Horizon Port-53-Fail-Safe, Kill-Switch-Grace-Period, globaler Operations-Mutex, Drittanbieter-VPN-Isolation, Stufe-4-ARP/TCP-Fallback, PMTUD-Anti-Abwärtsspirale >= 1280 B und CLIXML-Filter).

## Inhaltsverzeichnis

1. [`win11_suite/netmax_wireguard_app.py`](#1-win11suitenetmaxwireguardapppy) (7578 Zeilen)
2. [`win11_suite/event_horizon_dns.py`](#2-win11suiteeventhorizondnspy) (2076 Zeilen)
3. [`win11_suite/generate_release_artifacts.py`](#3-win11suitegeneratereleaseartifactspy) (194 Zeilen)
4. [`win11_suite/tests/test_netmax_core.py`](#4-win11suiteteststestnetmaxcorepy) (1111 Zeilen)
5. [`win11_suite/tests/test_event_horizon_dns.py`](#5-win11suiteteststesteventhorizondnspy) (454 Zeilen)
6. [`win11_suite/1_KLICK_BUILD_EXE.bat`](#6-win11suite1klickbuildexebat) (321 Zeilen)
7. [`win11_suite/Start_Direct_Admin.bat`](#7-win11suitestartdirectadminbat) (221 Zeilen)
8. [`win11_suite/requirements.txt`](#8-win11suiterequirementstxt) (4 Zeilen)
9. [`win11_suite/version_info.txt`](#9-win11suiteversioninfotxt) (37 Zeilen)
10. [`win11_suite/setup.iss`](#10-win11suitesetupiss) (65 Zeilen)
11. [`win11_suite/config.example.json`](#11-win11suiteconfigexamplejson) (21 Zeilen)
12. [`win11_suite/wireguard.example.conf`](#12-win11suitewireguardexampleconf) (25 Zeilen)
13. [`build-exe/BUILD_EXE.bat`](#13-build-exebuildexebat) (23 Zeilen)
14. [`build-exe/build_exe.ps1`](#14-build-exebuildexeps1) (214 Zeilen)
15. [`build-exe/app.manifest`](#15-build-exeappmanifest) (35 Zeilen)
16. [`build-exe/setup.iss`](#16-build-exesetupiss) (73 Zeilen)

**Gesamtumfang:** 16 Dateien, 12452 Codezeilen.

---

## 1. `win11_suite/netmax_wireguard_app.py`

- **Pfad:** `win11_suite/netmax_wireguard_app.py` | **Zeilen:** 7578

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION
=============================================
Privates, inoffizielles, nicht-kommerzielles Open-Source-Hobby-Projekt (MIT License).
Copyright (c) 2026 Tiktakticus — https://github.com/Tiktakticus/<REPO>

Funktionen:
- Automatische, rein lesende Erststart-Erkennung (Windows/UAC, Netzwerkadapter
  inkl. Filter gegen virtuelle/VPN-Adapter & Metrik-Priorisierung, Systemwerkzeuge,
  WireGuard-Installation & Backup-Ordner) fehlerisoliert im Worker-Thread
- Deterministische 5-Stufen-Boot-Sequenz (ohne Race-Conditions):
  1) Max-Power-Systemprofil (Ultimative Leistung / Fallback Höchstleistung, USB & PCIe)
  2) Physische Netzwerkkarte sprachunabhängig auf Max Power (nur bei Änderung Reset) + RSS & TCP normal
  3) Firewall-Hardening mit WireGuard-Allow-Regel (UDP Out) & striktem Localhost-Schutz
  4) Echter ICMP-Gateway-Stabilitätstest (bis 30s)
  5) Integrierte WireGuard-Steuerung (MTU 1360, Dienst auf Manual, Handshake/Ping, 30s Watchdog)
- Vollautomatischer Windows-Start ohne UAC-Popup via Aufgabenplanung (RunLevel Highest)
- Safe Rollback / Standard wiederherstellen mit lokalem Backup-Ordner (%LOCALAPPDATA%)
- Integrierte Bedienungsanleitung & interaktives Schritt-für-Schritt-Tutorial in der GUI
- Info-/Rechtsdialog & System-Tray-Integration (pystray + Pillow)
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import datetime
import ipaddress
import json
import logging
import os
import platform
import queue
import re
import shutil
import statistics
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable, Dict, List, Optional, Tuple

import customtkinter as ctk
import psutil
import pystray
from PIL import Image, ImageDraw

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from event_horizon_dns import (  # noqa: E402
    BlackholeMode,
    DnsEventRecord,
    EventHorizonDnsService,
    MODE_LABELS as EH_MODE_LABELS,
    UPSTREAM_LABELS as EH_UPSTREAM_LABELS,
    UpstreamProvider,
)

# ==============================================================================
# KONSTANTEN & FESTE FARBWERTE (HIGH-CONTRAST DARK THEME)
# ==============================================================================

APP_TITLE = "WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION"
APP_VERSION = "2.2.0"
APP_AUTHOR = "Tiktakticus"
APP_REPO_URL = "https://github.com/Tiktakticus/<REPO>"
HTTP_USER_AGENT = f"Win11NetMaxPro/{APP_VERSION} (+https://github.com/Tiktakticus)"

TASK_NAME = "Win11_NetMax_WireGuard_Pro_Autostart"
FW_RULE_NAME = "Win11NetMaxPro_WireGuard_Out_UDP"
MUTEX_NAME = "Global\\Win11NetMaxProWireGuardUnifiedMutex"

GUID_ULTIMATE_PERF = "e9a42b02-d5df-448d-aa00-03f14749eb61"
GUID_HIGH_PERF = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
GUID_BALANCED = "381b4222-f694-41f0-9685-ff5bb260df2e"

GUID_SUB_USB = "2a737441-1930-4402-8d77-b2bebba308a3"
GUID_USB_SUSPEND = "48e6b7a6-50f5-4782-a5d4-53bb8f07e226"
GUID_SUB_PCIE = "501a4d13-42af-4429-9fd1-a8218c268e20"
GUID_PCIE_ASPM = "ee12f906-d277-404b-b6da-e5fa1a576df5"

NIC_POWER_KEYWORDS = [
    "*EEE",
    "EEE",
    "GreenEthernet",
    "PowerSavingMode",
    "AdvancedEEE",
    "GigaLite",
]

# Nur unter Windows setzen (verhindert flackernde Konsolenfenster bei Subprozessen)
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0) if sys.platform == "win32" else 0

# Fixe Dark-Theme-Palette (hoher Kontrast, keine OS-Theme-Kollisionen)
C_BG = "#0B111E"
C_PANEL = "#111827"
C_SURFACE = "#182235"
C_BORDER = "#26344D"
C_TEXT = "#E8EEF7"
C_MUTED = "#94A3B8"
C_ACCENT = "#2563EB"
C_ACCENT_HOVER = "#1D4ED8"
C_DANGER = "#DC2626"
C_DANGER_HOVER = "#B91C1C"
C_SUCCESS = "#16A34A"
C_SUCCESS_HOVER = "#15803D"
C_WARN = "#D97706"
C_NEUTRAL_BTN = "#1F2937"
C_NEUTRAL_BTN_HOVER = "#2B394F"

# Wissenschaftliche WireGuard-Protokoll-Konstanten (Bytes / Sekunden)
ICMP_IPV4_HEADER_BYTES = 28     # 20 B IPv4-Header + 8 B ICMP-Echo-Header
WG_OVERHEAD_IPV4 = 60           # 20 B IPv4 + 8 B UDP + 32 B WireGuard/Poly1305 AEAD
WG_OVERHEAD_IPV6 = 80           # 40 B IPv6 + 8 B UDP + 32 B WireGuard/Poly1305 AEAD (Dual-Stack-Reserve)
OPTIMAL_KEEPALIVE_SEC = 25      # Sicher unter 30-60s Router-/CGNAT-UDP-NAT-Timeouts
PMTUD_MIN_PAYLOAD = 1200
PMTUD_MAX_PAYLOAD = 1472        # 1472 + 28 = 1500 B Standard-Ethernet-MTU

# Regex zum sicheren Maskieren von Schlüsseln, Base64-WireGuard-Keys und Benutzerpfaden in Logs & Vorschauen
_SECRET_KV_REDACT_RE = re.compile(
    r"(?i)\b(PrivateKey|PresharedKey|PublicKey|Authorization|Bearer|Token|Password)\s*([:=])\s*([^\s,;]+)"
)
_WG_CONF_SECRET_LINE_RE = re.compile(
    r"(?im)^(\s*(?:PrivateKey|PresharedKey)\s*=\s*)(.+?)\s*$"
)
_WG_BASE64_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")
_WIN_USER_PATH_RE = re.compile(r"(?i)([A-Z]:[\\/]+Users[\\/]+)([^\\/\s\"'<>:;]+)")
_UNIX_USER_PATH_RE = re.compile(r"(/(?:Users|home)/)([^/\s\"'<>:;]+)")

# Filter-Muster für virtuelle und Tunnel-Adapter
_VIRTUAL_ADAPTER_RE = re.compile(
    r"(vEthernet|Hyper-V|\bWSL\b|Docker|VMware|VirtualBox|VBox|WireGuard|Wintun|"
    r"Tailscale|ZeroTier|\bTAP\b|TAP-Windows|\bTUN\b|Loopback|Bluetooth|"
    r"WAN Miniport|OpenVPN|Npcap|\bVirtual\b|\bveth|\bbr-|^lo$)",
    re.IGNORECASE,
)


# ==============================================================================
# DYNAMISCHE PFADE (KEINE HARDCODIERTEN BENUTZER- ODER REPO-PFADE)
# ==============================================================================

def is_windows() -> bool:
    return sys.platform == "win32" or os.name == "nt"


def get_app_dir() -> Path:
    """Liefert den dynamischen Programmordner (kompatibel mit PyInstaller --onefile)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def get_user_data_dir() -> Path:
    """
    Liefert den rein lokalen Benutzerdaten-Ordner außerhalb des Git-Repositories:
    %LOCALAPPDATA%\\Win11NetMaxPro (unter Nicht-Windows ~/.win11_netmax_pro).
    """
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        return Path(local_appdata) / "Win11NetMaxPro"
    return Path.home() / ".win11_netmax_pro"


def get_program_files_dirs() -> List[Path]:
    """Ermittelt Windows-Programmordner dynamisch über Umgebungsvariablen."""
    dirs: List[Path] = []
    for env_key in ("ProgramFiles", "ProgramW6432", "ProgramFiles(x86)"):
        raw = os.environ.get(env_key)
        if raw:
            p = Path(raw)
            if p not in dirs:
                dirs.append(p)
    return dirs


def get_system32_dir() -> Optional[Path]:
    sys_root = os.environ.get("SystemRoot") or os.environ.get("WINDIR")
    if sys_root:
        return Path(sys_root) / "System32"
    return None


APP_DIR = get_app_dir()
USER_DATA_DIR = get_user_data_dir()
CONFIG_PATH = USER_DATA_DIR / "user_config.json"
LEGACY_CONFIG_PATH = APP_DIR / "config.json"
LOG_PATH = USER_DATA_DIR / "netmax_wg.log"
DEFAULT_BACKUP_DIR = USER_DATA_DIR / "backups"
LOCAL_PROFILES_DIR = USER_DATA_DIR / "profiles"


# ==============================================================================
# ADMIN-CHECK & SINGLE-INSTANCE-MUTEX
# ==============================================================================

def is_admin() -> bool:
    if not is_windows():
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(argv: List[str]) -> bool:
    """Startet die Anwendung optional per UAC-Elevation mit Administratorrechten neu."""
    if not is_windows():
        return False
    try:
        filtered = [arg for arg in argv if arg != "--no-elevate"]
        filtered.append("--no-elevate")
        if getattr(sys, "frozen", False):
            executable = str(Path(sys.executable).resolve())
            params = subprocess.list2cmdline(filtered)
        else:
            executable = str(Path(sys.executable).resolve())
            script = str(Path(__file__).resolve())
            params = subprocess.list2cmdline([script] + filtered)
        rc = ctypes.windll.shell32.ShellExecuteW(
            None, "runas", executable, params, str(APP_DIR), 1
        )
        return rc > 32
    except Exception:
        return False


class SingleInstanceGuard:
    """Verhindert doppelte App-Instanzen bei gleichzeitigem Autostart & manuellem Klick."""

    def __init__(self, name: str) -> None:
        self.name = name
        self._handle: Optional[int] = None

    def acquire(self) -> bool:
        if not is_windows():
            return True
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.CreateMutexW(None, False, self.name)
            last_error = kernel32.GetLastError()
            if not handle:
                return True
            self._handle = handle
            if last_error == 183:  # ERROR_ALREADY_EXISTS
                return False
            return True
        except Exception:
            return True

    def release(self) -> None:
        if is_windows() and self._handle:
            try:
                ctypes.windll.kernel32.CloseHandle(self._handle)
            except Exception:
                pass
            self._handle = None


# ==============================================================================
# PERSISTENTE LOKALE KONFIGURATION (%LOCALAPPDATA%\Win11NetMaxPro\user_config.json)
# ==============================================================================

DEFAULT_CONFIG: Dict[str, Any] = {
    "first_run_completed": False,
    "show_tutorial_on_start": True,
    "selected_adapter": "",
    "wireguard_exe_path": "",
    "backup_dir": str(DEFAULT_BACKUP_DIR),
    "power_ultimate": True,
    "usb_pcie_max_power": True,
    "nic_power_saving_off": True,
    "rss_tcp_tuning": True,
    "telemetry_reduction": False,
    "firewall_wg_protection": True,
    "mtu_optimize_1360": True,
    "target_mtu": 1360,
    "scientific_ipv6_reserve": True,
    "watchdog_enabled": True,
    "watchdog_interval_sec": 30,
    "selected_tunnel": "",
    "managed_tunnels": [],
    "ignored_tunnels": [],
    "ping_target": "1.1.1.1",
    "gateway_timeout_sec": 30,
    "backup_power_guid": "",
}


class ConfigManager:
    """
    Thread-sichere Verwaltung der lokalen user_config.json außerhalb des Git-Repos.
    Überlebt beschädigte JSON-Dateien (sichert als .corrupt.bak) sowie fehlende Schreibrechte.
    """

    def __init__(self, path: Path, legacy_path: Optional[Path] = None) -> None:
        self.path = path
        self.legacy_path = legacy_path
        self._lock = threading.Lock()
        self.data: Dict[str, Any] = dict(DEFAULT_CONFIG)
        self.last_load_recovered_corrupt: bool = False
        self.last_save_ok: bool = True
        self.load()

    def _backup_corrupt_file_locked(self) -> None:
        try:
            corrupt_bak = self.path.with_name(self.path.name + ".corrupt.bak")
            shutil.copy2(self.path, corrupt_bak)
        except Exception:
            pass

    def load(self) -> Dict[str, Any]:
        with self._lock:
            merged = dict(DEFAULT_CONFIG)
            self.last_load_recovered_corrupt = False

            # Optional: Einmalige Migration aus älterer lokaler config.json
            if not self.path.exists() and self.legacy_path and self.legacy_path.exists():
                try:
                    legacy = json.loads(self.legacy_path.read_text(encoding="utf-8"))
                    if isinstance(legacy, dict):
                        for k in DEFAULT_CONFIG:
                            if k in legacy:
                                merged[k] = legacy[k]
                except Exception:
                    pass

            if self.path.exists():
                try:
                    raw = json.loads(self.path.read_text(encoding="utf-8"))
                    if isinstance(raw, dict):
                        merged.update(raw)
                    else:
                        self.last_load_recovered_corrupt = True
                        self._backup_corrupt_file_locked()
                except Exception:
                    self.last_load_recovered_corrupt = True
                    self._backup_corrupt_file_locked()

            if not merged.get("backup_dir"):
                merged["backup_dir"] = str(DEFAULT_BACKUP_DIR)
            self.data = merged
            self._save_locked()
            return dict(self.data)

    def _save_locked(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps(self.data, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            tmp.replace(self.path)
            self.last_save_ok = True
        except Exception:
            self.last_save_ok = False

    def get(self, key: str, default: Any = None) -> Any:
        with self._lock:
            return self.data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        with self._lock:
            self.data[key] = value
            self._save_locked()

    def update(self, values: Dict[str, Any]) -> None:
        with self._lock:
            self.data.update(values)
            self._save_locked()


# ==============================================================================
# THREAD-SICHERES LOGGING MIT GEHEIMNIS-FILTER (DATEI + LIVE-GUI-QUEUE)
# ==============================================================================

def sanitize_log_text(message: str) -> str:
    """
    Maskiert Schlüssel-Wert-Geheimnisse (PrivateKey, PresharedKey, PublicKey, Token etc.)
    mit [REDACTED], freistehende 44-Zeichen-Base64-WireGuard-Schlüssel mit [REDACTED_KEY]
    und anonymisiert lokale Windows-/Unix-Benutzerpfade (C:\\Users\\[USER]\\).
    """
    cleaned = _SECRET_KV_REDACT_RE.sub(r"\1\2[REDACTED]", message)
    cleaned = _WG_BASE64_KEY_RE.sub("[REDACTED_KEY]", cleaned)
    cleaned = _WIN_USER_PATH_RE.sub(r"\1[USER]", cleaned)
    cleaned = _UNIX_USER_PATH_RE.sub(r"\1[USER]", cleaned)
    return cleaned


def redact_wg_conf_text(conf_text: str) -> str:
    """
    Maskiert PrivateKey und PresharedKey in WireGuard-.conf-Vorschauen strikt mit [REDACTED],
    damit geheime Schlüssel niemals im Klartext in der UI, im Log oder in Exporten erscheinen.
    """
    if not conf_text:
        return ""
    masked = _WG_CONF_SECRET_LINE_RE.sub(r"\1[REDACTED]", conf_text)
    return masked


class AppLogger:
    """Schreibt strukturiert nach netmax_wg.log und speist eine GUI-Queue."""

    def __init__(self, log_path: Path) -> None:
        self.log_path = log_path
        self.ui_queue: "queue.Queue[str]" = queue.Queue(maxsize=2000)
        self._lock = threading.Lock()
        self._logger = logging.getLogger("Win11NetMaxPro")
        self._logger.setLevel(logging.INFO)
        for existing_handler in list(self._logger.handlers):
            try:
                existing_handler.close()
            except Exception:
                pass
            self._logger.removeHandler(existing_handler)
        try:
            self.log_path.parent.mkdir(parents=True, exist_ok=True)
            handler = logging.FileHandler(self.log_path, encoding="utf-8")
            formatter = logging.Formatter(
                "%(asctime)s [%(levelname)s] %(message)s",
                datefmt="%Y-%m-%d %H:%M:%S",
            )
            handler.setFormatter(formatter)
            self._logger.addHandler(handler)
        except Exception:
            pass

    def close(self) -> None:
        with self._lock:
            for existing_handler in list(self._logger.handlers):
                try:
                    existing_handler.close()
                except Exception:
                    pass
                self._logger.removeHandler(existing_handler)

    def log(self, level: str, message: str) -> None:
        raw_msg = str(message)
        if "#< CLIXML" in raw_msg:
            raw_msg = strip_powershell_clixml_progress(raw_msg)
            if not raw_msg:
                return
        safe_msg = sanitize_log_text(raw_msg)
        lvl = level.upper()
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts}] [{lvl}] {safe_msg}"
        with self._lock:
            if lvl == "ERROR":
                self._logger.error(safe_msg)
            elif lvl == "WARN":
                self._logger.warning(safe_msg)
            else:
                self._logger.info(safe_msg)
        try:
            self.ui_queue.put_nowait(line)
        except queue.Full:
            try:
                self.ui_queue.get_nowait()
                self.ui_queue.put_nowait(line)
            except Exception:
                pass

    def info(self, msg: str) -> None:
        self.log("INFO", msg)

    def ok(self, msg: str) -> None:
        self.log("OK", msg)

    def warn(self, msg: str) -> None:
        self.log("WARN", msg)

    def error(self, msg: str) -> None:
        self.log("ERROR", msg)


# ==============================================================================
# SUBPROZESS- & POWERSHELL-HILFSFUNKTIONEN (UTF-8 & OHNE KONSOLEN-FLACKERN)
# ==============================================================================

def find_system_tool(tool_name: str) -> Optional[Path]:
    """Sucht ein Windows-Systemwerkzeug über PATH (shutil.which) sowie %SystemRoot%\\System32."""
    located = shutil.which(tool_name)
    if located:
        return Path(located)
    sys32 = get_system32_dir()
    if sys32:
        direct = sys32 / tool_name
        if direct.exists():
            return direct
        ps_sub = sys32 / "WindowsPowerShell" / "v1.0" / tool_name
        if ps_sub.exists():
            return ps_sub
    return None


def run_cmd(
    args: List[str],
    timeout: int = 30,
) -> Tuple[int, str, str]:
    """Führt Systembefehle unter Windows mit CREATE_NO_WINDOW, UTF-8 und Timeout aus."""
    run_kwargs: Dict[str, Any] = {
        "capture_output": True,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "timeout": timeout,
        "shell": False,
    }
    if sys.platform == "win32":
        run_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        completed = subprocess.run(args, **run_kwargs)
        return completed.returncode, completed.stdout.strip(), completed.stderr.strip()
    except subprocess.TimeoutExpired:
        return 124, "", f"Timeout nach {timeout}s: {' '.join(args[:3])}"
    except FileNotFoundError:
        return 127, "", f"Programm nicht gefunden: {args[0]}"
    except Exception as exc:
        return 1, "", str(exc)


def strip_powershell_clixml_progress(stderr: str) -> str:
    """
    Entfernt reine PowerShell-CLIXML-Progress-Ausgaben (#< CLIXML ...), die beim
    Modul-Autoload (z. B. NetAdapter) auf stderr landen, ohne echte Fehlermeldungen zu verschlucken.
    """
    if not stderr or "#< CLIXML" not in stderr:
        return stderr.strip() if stderr else ""

    cleaned_lines: List[str] = []
    # Echte Error-Eintraege aus CLIXML (<S S="Error">...</S>) bei Bedarf extrahieren
    error_entries = re.findall(r'<S\s+S="Error">(.*?)</S>', stderr, flags=re.IGNORECASE | re.DOTALL)
    for entry in error_entries:
        txt = (
            entry.replace("_x000D__x000A_", " ")
            .replace("_x000A_", " ")
            .replace("_x000D_", " ")
            .strip()
        )
        if txt:
            cleaned_lines.append(txt)

    # Nicht-CLIXML-Textzeilen vor/nach dem XML-Block erhalten
    non_xml = re.sub(r"#<\s*CLIXML\s*<Objs\b.*?</Objs>", "", stderr, flags=re.IGNORECASE | re.DOTALL)
    non_xml = re.sub(r"#<\s*CLIXML\s*", "", non_xml, flags=re.IGNORECASE).strip()
    if non_xml:
        cleaned_lines.append(non_xml)

    return "\n".join(line for line in cleaned_lines if line).strip()


def run_powershell(script: str, timeout: int = 45) -> Tuple[int, str, str]:
    """
    Führt PowerShell mit -NoProfile -NonInteractive -ExecutionPolicy Bypass,
    unterdrücktem Progress-Stream ($ProgressPreference = 'SilentlyContinue') und
    expliziter UTF-8-Ausgabekodierung über -EncodedCommand (UTF-16LE Base64) aus.
    """
    ps_exe = find_system_tool("powershell.exe")
    ps_cmd = str(ps_exe) if ps_exe else "powershell.exe"
    wrapped = (
        "$ProgressPreference = 'SilentlyContinue';\n"
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8;\n"
        "$ErrorActionPreference = 'Stop'\n"
        + script
    )
    encoded = base64.b64encode(wrapped.encode("utf-16-le")).decode("ascii")
    rc, out, err = run_cmd(
        [
            ps_cmd,
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            encoded,
        ],
        timeout=timeout,
    )
    return rc, out, strip_powershell_clixml_progress(err)


def ps_quote(value: str) -> str:
    """Sicheres Single-Quote-Escaping für PowerShell-Literale."""
    return "'" + value.replace("'", "''") + "'"


def parse_ping_latency_ms(stdout: str) -> Optional[int]:
    """Extrahiert Latenz in ms sprachunabhängig aus Windows-Ping-Ausgaben."""
    if not stdout:
        return None
    if not re.search(r"\bTTL\s*=\s*\d+", stdout, re.IGNORECASE):
        return None
    match = re.search(r"(?:Zeit|time)\s*[=<]\s*(\d+)\s*ms", stdout, re.IGNORECASE)
    if match:
        return max(1, int(match.group(1)))
    return 1


def icmp_ping(host: str, timeout_ms: int = 1000) -> Tuple[bool, Optional[int]]:
    """Führt einen echten ICMP-Ping über ping.exe aus."""
    if not re.match(r"^[A-Za-z0-9.\-:]+$", host):
        return False, None
    ping_exe = find_system_tool("ping.exe")
    cmd = [str(ping_exe) if ping_exe else "ping.exe", "-n", "1", "-w", str(timeout_ms), host]
    rc, out, _ = run_cmd(cmd, timeout=max(3, (timeout_ms // 1000) + 3))
    latency = parse_ping_latency_ms(out)
    if rc == 0 and latency is not None:
        return True, latency
    return False, None


# ==============================================================================
# DATENMODELLE & REINE TESTBARE ADAPTER-AUSWAHLLOGIK
# ==============================================================================

@dataclass
class ScanCheckItem:
    key: str
    title: str
    status: str          # OK | HINWEIS | FEHLT
    detail: str
    hint: str = ""


@dataclass
class AdapterSummary:
    name: str
    description: str = ""
    conn_type: str = "LAN"
    link_speed: str = "—"
    gateway: str = ""
    dns_servers: str = "Auto"
    mtu: str = "—"
    ipv4_enabled: bool = False
    ipv6_enabled: bool = False
    is_up: bool = True
    route_metric: int = 9999
    is_virtual: bool = False
    is_primary: bool = False


def is_virtual_or_vpn_adapter(name: str, description: str = "") -> bool:
    """Erkennt virtuelle und Tunnel-Adapter zuverlässig anhand Name und Beschreibung."""
    combined = f"{name} {description}".strip()
    if not combined:
        return False
    return bool(_VIRTUAL_ADAPTER_RE.search(combined))


def has_valid_gateway(gateway: str) -> bool:
    """Prüft, ob ein echtes Standard-Gateway vorliegt (nicht leer, nicht 0.0.0.0, nicht ::)."""
    gw = (gateway or "").strip()
    if not gw or gw in ("0.0.0.0", "::", "—", "-", "None", "null"):
        return False
    return True


def select_primary_adapter(adapters: List[AdapterSummary]) -> Optional[AdapterSummary]:
    """
    Reine, deterministische Hauptadapter-Auswahl:
    1. Filtert aktive physische Adapter (is_up=True, kein virtueller/VPN-Adapter) mit echtem
       Standard-Gateway und wählt den Adapter mit der niedrigsten Metrik (RouteMetric/InterfaceMetric),
       bei gleicher Metrik LAN vor WLAN.
    2. Fallback ohne Gateway: Falls kein Adapter ein gültiges Gateway besitzt, wird der aktive
       physische Adapter mit der niedrigsten Metrik zurückgegeben (niemals ein Disconnected-
       oder virtueller Adapter wie vEthernet/Hyper-V/WireGuard).
    3. Gibt None zurück, wenn kein aktiver physischer Adapter vorhanden ist.
    """
    if not adapters:
        return None

    for adapter in adapters:
        adapter.is_primary = False
        if not adapter.is_virtual and is_virtual_or_vpn_adapter(adapter.name, adapter.description):
            adapter.is_virtual = True

    active_physical = [a for a in adapters if a.is_up and not a.is_virtual]
    if not active_physical:
        return None

    with_gateway = [a for a in active_physical if has_valid_gateway(a.gateway)]
    pool = with_gateway if with_gateway else active_physical

    pool.sort(
        key=lambda a: (
            int(a.route_metric) if a.route_metric is not None else 9999,
            0 if str(a.conn_type).upper() == "LAN" else 1,
            a.name.casefold(),
        )
    )
    chosen = pool[0]
    chosen.is_primary = True
    return chosen


@dataclass
class FirstRunScanResult:
    os_summary: str = ""
    windows_build: int = 0
    is_win11: bool = False
    is_admin: bool = False
    adapters: List[AdapterSummary] = field(default_factory=list)
    virtual_adapters: List[AdapterSummary] = field(default_factory=list)
    primary_adapter: Optional[AdapterSummary] = None
    tools_found: Dict[str, Optional[str]] = field(default_factory=dict)
    wireguard_exe: Optional[str] = None
    wg_cli: Optional[str] = None
    wireguard_status: str = "not_installed"  # installed | not_installed | restricted
    wireguard_tunnels_count: int = 0
    config_dirs_found: List[str] = field(default_factory=list)
    backup_dir: str = ""
    backup_dir_ok: bool = False
    checks: List[ScanCheckItem] = field(default_factory=list)


@dataclass
class TunnelInfo:
    name: str
    service_name: str
    service_exists: bool = False
    service_status: str = "Unknown"
    start_type: str = "Unknown"
    conf_path: Optional[Path] = None
    official_conf_path: Optional[Path] = None
    is_dpapi: bool = False
    is_official: bool = False
    wintun_up: bool = False
    live_mtu: Optional[int] = None
    mtu: Optional[int] = None
    dns: str = ""
    endpoint: str = ""


class OperationLock:
    """
    Zentraler reentranter Operations-Mutex (RLock) fuer 5-Stufen-Sequenz,
    Watchdog-Reconnect, Optimizer, Auto-Sync und Safe Rollback.
    Verhindert Race-Conditions zwischen Threads, erlaubt aber verschachtelte
    Aufrufe auf demselben Worker-Thread (z. B. 5-Stufen -> start_or_restart_tunnel).
    """

    def __init__(self) -> None:
        self._rlock = threading.RLock()
        self._meta_lock = threading.Lock()
        self._depth = 0
        self._owner: Optional[int] = None
        self._active_op: str = ""

    def acquire(self, blocking: bool = True, op_name: str = "") -> bool:
        acquired = self._rlock.acquire(blocking=blocking)
        if not acquired:
            return False
        with self._meta_lock:
            self._depth += 1
            self._owner = threading.get_ident()
            if self._depth == 1:
                self._active_op = op_name
        return True

    def release(self) -> None:
        with self._meta_lock:
            if self._depth > 0:
                self._depth -= 1
            if self._depth == 0:
                self._owner = None
                self._active_op = ""
        self._rlock.release()

    def locked(self) -> bool:
        with self._meta_lock:
            return self._depth > 0

    def is_locked_by_other_thread(self) -> bool:
        tid = threading.get_ident()
        with self._meta_lock:
            return self._depth > 0 and self._owner != tid

    @property
    def active_operation(self) -> str:
        with self._meta_lock:
            return self._active_op

    def __enter__(self) -> "OperationLock":
        self.acquire(blocking=True)
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


# Bekannte Fremd-VPN-Client-Praefixe (z. B. Malwarebytes Privacy 'mbvpn', Mullvad, NordLynx, etc.),
# die NetMax im Auto-Sync oder Konflikt-Schutz niemals automatisch uebernehmen oder beenden darf.
EXTERNAL_THIRD_PARTY_VPN_RE = re.compile(
    r"^(mbvpn|mullvad|nordlynx|proton|surfshark|ivpn|azire|tailscale|cloudflarewarp|warp|cyberghost|pia_)",
    re.IGNORECASE,
)


def is_external_third_party_vpn(
    tunnel_name: str,
    managed_tunnels: Optional[Sequence[str]] = None,
    ignored_tunnels: Optional[Sequence[str]] = None,
) -> bool:
    """
    Erkennt Fremd-VPN-Profile (z. B. 'mbvpn', 'mbvpn 1') sowie explizit ignorierte Profile.
    Explizit in managed_tunnels freigegebene Profile gelten als vom Nutzer verwaltet.
    """
    clean = (tunnel_name or "").strip()
    if not clean:
        return False
    low = clean.casefold()
    ignored_set = {str(x).strip().casefold() for x in (ignored_tunnels or []) if str(x).strip()}
    if low in ignored_set:
        return True
    managed_set = {str(x).strip().casefold() for x in (managed_tunnels or []) if str(x).strip()}
    if low in managed_set:
        return False
    return bool(EXTERNAL_THIRD_PARTY_VPN_RE.match(clean))


def is_tunnel_active(tunnel: Optional[TunnelInfo]) -> bool:
    """Prüft den echten Live-Zustand (laufender WireGuardTunnel$-Dienst oder aktiver Wintun-Adapter)."""
    if not tunnel:
        return False
    return (tunnel.service_exists and tunnel.service_status.lower() == "running") or bool(tunnel.wintun_up)


def select_active_or_preferred_tunnel(
    tunnels: List[TunnelInfo],
    saved_name: str = "",
    managed_tunnels: Optional[Sequence[str]] = None,
    ignored_tunnels: Optional[Sequence[str]] = None,
) -> Optional[TunnelInfo]:
    """
    Reine, testbare Tunnel-Auswahl mit Schutz vor Fremd-VPN-Hijacking:
    1. Fremd-VPN-Profile (z. B. mbvpn*) und ignored_tunnels werden im Auto-Sync NICHT automatisch uebernommen
       (ausser der Nutzer hat das Profil explizit als saved_name oder in managed_tunnels freigegeben).
    2. Aktiv laufender verwaltbarer Tunnel (zuerst saved_name, dann offizielles Profil).
    3. Gespeichertes Profil (saved_name), falls vorhanden.
    4. Offizielles WireGuard-Profil vor lokalen Kopien, sonst erster Eintrag.
    """
    if not tunnels:
        return None

    saved_clean = (saved_name or "").strip()
    effective_managed = list(managed_tunnels or [])
    if saved_clean:
        effective_managed.append(saved_clean)

    eligible = [
        t for t in tunnels
        if not is_external_third_party_vpn(
            t.name,
            managed_tunnels=effective_managed,
            ignored_tunnels=ignored_tunnels,
        )
    ]
    pool = eligible if eligible else tunnels

    active = [t for t in pool if is_tunnel_active(t)]
    if active:
        for t in active:
            if saved_clean and t.name == saved_clean:
                return t
        active.sort(key=lambda t: (0 if t.is_official else 1, t.name.casefold()))
        return active[0]

    if saved_clean:
        for t in pool:
            if t.name == saved_clean:
                return t

    ordered = sorted(pool, key=lambda t: (0 if t.is_official else 1, t.name.casefold()))
    return ordered[0]


@dataclass
class SystemState:
    power_status: str = "PRÜFE"
    power_label: str = "Unbekannt"
    nic_status: str = "PRÜFE"
    nic_name: str = "Kein Adapter"
    nic_speed: str = "—"
    nic_gateway: str = "—"
    wg_status: str = "PRÜFE"
    wg_label: str = "Nicht aktiv"
    autostart_status: str = "PRÜFE"
    autostart_enabled: bool = False
    external_ip: str = "—"
    ping_ms: Optional[int] = None
    handshake_age: str = "—"
    tunnels: List[TunnelInfo] = field(default_factory=list)


# ==============================================================================
# WISSENSCHAFTLICHER WIREGUARD-CONFIG-OPTIMIZER (PMTUD, OVERHEAD, AUDIT)
# ==============================================================================

@dataclass
class WgConfigModel:
    path: Optional[Path] = None
    address: str = ""
    mtu: Optional[int] = None
    dns_servers: List[str] = field(default_factory=list)
    endpoint: str = ""
    endpoint_host: str = ""
    endpoint_port: Optional[int] = None
    allowed_ips: List[str] = field(default_factory=list)
    persistent_keepalive: Optional[int] = None
    has_private_key: bool = False
    has_preshared_key: bool = False
    has_public_key: bool = False
    has_ipv6_inside: bool = False
    endpoint_is_ipv6: bool = False


@dataclass
class PmtudResult:
    target_host: str
    used_fallback: bool
    max_payload: int
    path_mtu: int
    link_classification: str
    overhead_bytes: int
    overhead_reason: str
    optimal_tunnel_mtu: int
    formula_text: str
    measured_live: bool = True
    probes_count: int = 0


@dataclass
class LatencyStats:
    host: str
    sent: int
    received: int
    loss_pct: float
    min_ms: Optional[float] = None
    avg_ms: Optional[float] = None
    max_ms: Optional[float] = None
    jitter_ms: Optional[float] = None


@dataclass
class DnsCheckItem:
    server: str
    is_ipv6: bool
    reachable: bool
    latency_ms: Optional[int]
    note: str


@dataclass
class OptimizationDiffItem:
    parameter: str
    before: str
    after: str
    status: str          # OPTIMIEREN | OK | HINWEIS | WARNUNG
    reason: str
    auto_applicable: bool = False


@dataclass
class ScientificAnalysisReport:
    source_label: str
    conf_path: Optional[Path]
    tunnel_name: str
    is_dpapi_only: bool
    config_model: Optional[WgConfigModel]
    pmtud: PmtudResult
    endpoint_latency: Optional[LatencyStats]
    dns_checks: List[DnsCheckItem]
    dns_leak_warning: str
    tunnel_mode: str
    diffs: List[OptimizationDiffItem]
    quality_score: int
    fragmentation_status: str
    recommended_mtu: int
    recommended_keepalive: int
    before_preview_redacted: str
    after_preview_redacted: str
    raw_optimized_conf: str = ""


def split_endpoint_host_port(endpoint: str) -> Tuple[str, Optional[int], bool]:
    """Trennt Endpoint (IPv4, Hostname oder [IPv6]:Port) sauber in (host, port, is_ipv6)."""
    ep = (endpoint or "").strip()
    if not ep:
        return "", None, False
    if ep.startswith("["):
        m = re.match(r"^\[([^\]]+)\](?::(\d+))?$", ep)
        if m:
            host = m.group(1).strip()
            port = int(m.group(2)) if m.group(2) else None
            return host, port, True
    if ep.count(":") == 1:
        host, p_str = ep.rsplit(":", 1)
        port = int(p_str) if p_str.isdigit() else None
        return host.strip(), port, False
    is_v6 = False
    try:
        ip_obj = ipaddress.ip_address(ep)
        is_v6 = isinstance(ip_obj, ipaddress.IPv6Address)
    except ValueError:
        is_v6 = ":" in ep
    return ep, None, is_v6


def is_ipv6_literal_or_cidr(value: str) -> bool:
    """Prüft, ob ein Adress- oder CIDR-Eintrag eine IPv6-Adresse darstellt."""
    raw = (value or "").strip()
    if not raw or ":" not in raw:
        return False
    try:
        if "/" in raw:
            net = ipaddress.ip_network(raw, strict=False)
            return isinstance(net, ipaddress.IPv6Network)
        addr = ipaddress.ip_address(raw)
        return isinstance(addr, ipaddress.IPv6Address)
    except ValueError:
        return ":" in raw


def classify_path_mtu(path_mtu: int) -> str:
    """Ordnet eine gemessene Pfad-MTU der typischen Anschlussart zu."""
    if path_mtu >= 1500:
        return "Ethernet / Glasfaser / Kabel"
    if path_mtu == 1492:
        return "PPPoE / DSL"
    if 1480 <= path_mtu < 1492:
        return "VLAN / 6in4 / PPPoE-Encapsulation"
    if 1450 <= path_mtu <= 1468:
        return "DS-Lite / Mobilfunk / CGNAT"
    if path_mtu < 1450:
        return "Reduzierter Uplink / Tunnel-Encapsulation"
    return "Standard-Pfad"


WG_MTU_MIN_FLOOR = 1280  # RFC-8200 IPv6-Minimum: MTU darf niemals darunter fallen
WG_MTU_CABLE_DEFAULT = 1360  # Sichere Standard-Empfehlung fuer Kabel / DS-Lite (1360-1380 B)


def calculate_optimal_wg_mtu(
    path_mtu: int,
    ipv6_outer: bool = False,
    dual_stack_inside: bool = True,
) -> Tuple[int, int, str, str]:
    """
    Berechnet die mathematisch exakte WireGuard-Tunnel-MTU aus der gemessenen Pfad-MTU:
    - IPv4-Außenheader (20 B) + UDP (8 B) + WireGuard/Poly1305 (32 B) = 60 B
    - IPv6-Außenheader (40 B) + UDP (8 B) + WireGuard/Poly1305 (32 B) = 80 B
      (wird auch bei Dual-Stack im Tunnel sicherheitshalber als 80-B-Reserve angesetzt)
    - Harte Sicherheits-Untergrenze: 1280 B (RFC-Minimum fuer IPv6 / Schutz vor Abwaertsspirale)
    """
    safe_path_mtu = max(WG_MTU_MIN_FLOOR, min(9000, int(path_mtu)))
    use_80 = bool(ipv6_outer or dual_stack_inside)
    overhead = WG_OVERHEAD_IPV6 if use_80 else WG_OVERHEAD_IPV4
    if ipv6_outer:
        overhead_reason = "WireGuard IPv6-Overhead (40 B IPv6 + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard/IPv6-Overhead"
    elif dual_stack_inside:
        overhead_reason = "WireGuard + Dual-Stack/IPv6-Reserve (40 B IPv6-Reserve + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard/IPv6-Reserve"
    else:
        overhead_reason = "WireGuard IPv4-Overhead (20 B IPv4 + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard-IPv4-Overhead"

    optimal_mtu = max(WG_MTU_MIN_FLOOR, min(1440, safe_path_mtu - overhead))
    link_type = classify_path_mtu(safe_path_mtu)
    formula = (
        f"Gemessene Pfad-MTU: {safe_path_mtu} B ({link_type}) − {overhead} B {short_oh} "
        f"= Optimale Tunnel-MTU: {optimal_mtu} B (0 % Fragmentierung, Floor >= {WG_MTU_MIN_FLOOR} B)"
    )
    return optimal_mtu, overhead, overhead_reason, formula


def parse_wg_conf_full(conf_text: str, conf_path: Optional[Path] = None) -> WgConfigModel:
    """
    Parst eine WireGuard-.conf-Datei strukturiert für das wissenschaftliche Audit.
    Speichert niemals rohe PrivateKey-/PresharedKey-Werte im Modell, sondern nur Booleans.
    """
    model = WgConfigModel(path=conf_path)
    section = ""
    for raw_line in (conf_text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            continue
        if "=" not in line:
            continue
        key, val = [p.strip() for p in line.split("=", 1)]
        k_low = key.lower()

        if section == "interface" or not section:
            if k_low == "address":
                model.address = val
                if any(is_ipv6_literal_or_cidr(item) for item in val.split(",")):
                    model.has_ipv6_inside = True
            elif k_low == "mtu":
                try:
                    parsed_mtu = int(val)
                    if 576 <= parsed_mtu <= 9000:
                        model.mtu = parsed_mtu
                except ValueError:
                    pass
            elif k_low == "dns":
                servers = [s.strip() for s in val.split(",") if s.strip()]
                model.dns_servers = servers
                if any(is_ipv6_literal_or_cidr(s) for s in servers):
                    model.has_ipv6_inside = True
            elif k_low == "privatekey" and val:
                model.has_private_key = True

        if section == "peer" or not section:
            if k_low == "publickey" and val:
                model.has_public_key = True
            elif k_low == "presharedkey" and val:
                model.has_preshared_key = True
            elif k_low == "endpoint":
                model.endpoint = val
                host, port, is_v6 = split_endpoint_host_port(val)
                model.endpoint_host = host
                model.endpoint_port = port
                model.endpoint_is_ipv6 = is_v6
            elif k_low == "allowedips":
                cidrs = [c.strip() for c in val.split(",") if c.strip()]
                model.allowed_ips = cidrs
                if any(is_ipv6_literal_or_cidr(c) for c in cidrs):
                    model.has_ipv6_inside = True
            elif k_low == "persistentkeepalive":
                try:
                    ka = int(val)
                    if 0 <= ka <= 65535:
                        model.persistent_keepalive = ka
                except ValueError:
                    pass

    return model


def build_optimized_wg_conf(
    original_text: str,
    target_mtu: int,
    target_keepalive: int = OPTIMAL_KEEPALIVE_SEC,
    drop_dns: Optional[List[str]] = None,
) -> str:
    """
    Erzeugt eine sauber optimierte WireGuard-.conf ohne bestehende Schlüssel,
    Kommentare oder sonstige Parameter zu beschädigen.
    """
    drop_set = {d.strip().lower() for d in (drop_dns or []) if d.strip()}
    lines = (original_text or "").splitlines()
    new_lines: List[str] = []
    section = ""
    mtu_written = False
    keepalive_written = False

    def flush_section_defaults(closing_section: str) -> None:
        nonlocal mtu_written, keepalive_written
        if closing_section == "interface" and not mtu_written:
            new_lines.append(f"MTU = {target_mtu}")
            mtu_written = True
        elif closing_section == "peer" and not keepalive_written and target_keepalive > 0:
            new_lines.append(f"PersistentKeepalive = {target_keepalive}")
            keepalive_written = True

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            flush_section_defaults(section)
            section = stripped.strip("[]").strip().lower()
            new_lines.append(line)
            continue

        if section == "interface" and re.match(r"^\s*MTU\s*=", line, re.IGNORECASE):
            new_lines.append(f"MTU = {target_mtu}")
            mtu_written = True
            continue

        if section == "interface" and drop_set and re.match(r"^\s*DNS\s*=", line, re.IGNORECASE):
            _, val = line.split("=", 1)
            existing_dns = [s.strip() for s in val.split(",") if s.strip()]
            kept = [s for s in existing_dns if s.lower() not in drop_set]
            if kept:
                new_lines.append(f"DNS = {', '.join(kept)}")
            else:
                new_lines.append(line)
            continue

        if section == "peer" and re.match(r"^\s*PersistentKeepalive\s*=", line, re.IGNORECASE):
            if target_keepalive > 0:
                new_lines.append(f"PersistentKeepalive = {target_keepalive}")
                keepalive_written = True
            else:
                new_lines.append(line)
            continue

        new_lines.append(line)

    flush_section_defaults(section)
    return "\n".join(new_lines).rstrip() + "\n"


def icmp_ping_df_probe(
    host: str,
    payload_size: int,
    timeout_ms: int = 1200,
    source_ip: str = "",
) -> bool:
    """
    Sendet ein einzelnes ICMP-Echo-Paket mit gesetztem Don't-Fragment-Flag (-f -l <payload>).
    Optional kann source_ip (physische Ethernet-IPv4) uebergeben werden, um ueber das physische Interface zu messen.
    """
    if not host or not re.match(r"^[A-Za-z0-9.\-:]+$", host):
        return False
    size = max(64, min(8972, int(payload_size)))
    if is_windows():
        ping_exe = find_system_tool("ping.exe")
        cmd = [str(ping_exe) if ping_exe else "ping.exe", "-n", "1", "-f", "-l", str(size), "-w", str(timeout_ms)]
        if source_ip and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", source_ip):
            cmd.extend(["-S", source_ip])
        cmd.append(host)
    else:
        cmd = ["ping", "-c", "1", "-M", "do", "-s", str(size), "-W", "1"]
        if source_ip and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", source_ip):
            cmd.extend(["-I", source_ip])
        cmd.append(host)

    rc, out, err = run_cmd(cmd, timeout=max(3, (timeout_ms // 1000) + 3))
    combined = f"{out}\n{err}"
    if re.search(
        r"fragmented|fragmentiert|DF set|DF-Flag|Message too long|emsgsize|100%\s*(loss|Verlust)",
        combined,
        re.IGNORECASE,
    ):
        return False
    if rc == 0 and re.search(r"\bTTL\s*=\s*\d+", combined, re.IGNORECASE):
        return True
    return False


def measure_path_mtu_binary_search(
    target_host: str,
    ipv6_outer: bool = False,
    dual_stack_inside: bool = True,
    probe_fn: Optional[Callable[[str, int], bool]] = None,
    fallback_hosts: Tuple[str, ...] = ("1.1.1.1", "9.9.9.9"),
    low_payload: int = PMTUD_MIN_PAYLOAD,
    high_payload: int = PMTUD_MAX_PAYLOAD,
    tunnel_active: bool = False,
    active_tunnel_mtu: Optional[int] = None,
    source_ip: str = "",
) -> PmtudResult:
    """
    Ermittelt per binärer Suche über ICMP Don't-Fragment die exakte maximale unfragmentierte
    Pfad-MTU zum WireGuard-Endpoint (oder Fallback-Ziel, falls der Endpoint ICMP blockiert).

    Anti-Abwaertsspirale:
    - Wenn ein WireGuard-Tunnel aktiv ist und die Messung durch den bereits gekapselten Tunnel
      laeuft (gemessene Pfad-MTU <= aktive Tunnel-MTU + 16 B bzw. <= 1420 B), wird der
      WireGuard-Overhead NICHT ein zweites Mal abgezogen.
    - Erzwingt strikt die RFC-Untergrenze >= 1280 B (Standard-Empfehlung Kabel/DS-Lite: 1360-1380 B).
    """
    probe = probe_fn or (lambda h, sz: icmp_ping_df_probe(h, sz, timeout_ms=1200, source_ip=source_ip))
    candidates: List[Tuple[str, bool]] = []
    clean_target = (target_host or "").strip()
    if clean_target and not is_ipv6_literal_or_cidr(clean_target):
        candidates.append((clean_target, False))
    for fb in fallback_hosts:
        if fb != clean_target:
            candidates.append((fb, True))

    chosen_host = clean_target or fallback_hosts[0]
    used_fallback = False
    probes_count = 0
    reachable = False

    for cand, is_fb in candidates:
        probes_count += 1
        if probe(cand, low_payload):
            chosen_host = cand
            used_fallback = is_fb
            reachable = True
            break

    if not reachable:
        fallback_path_mtu = 1440
        opt_mtu, oh, oh_reason, _ = calculate_optimal_wg_mtu(
            fallback_path_mtu,
            ipv6_outer=ipv6_outer,
            dual_stack_inside=dual_stack_inside,
        )
        formula = (
            f"ICMP-DF-Sonde blockiert (Firewall/Offline) -> Konservative Sicherheits-MTU: "
            f"{opt_mtu} B (Basis {fallback_path_mtu} B − {oh} B Overhead, Kabel/DS-Lite-Standard 1360–1380 B)"
        )
        return PmtudResult(
            target_host=chosen_host,
            used_fallback=True,
            max_payload=fallback_path_mtu - ICMP_IPV4_HEADER_BYTES,
            path_mtu=fallback_path_mtu,
            link_classification="Nicht direkt messbar (konservativer Fallback)",
            overhead_bytes=oh,
            overhead_reason=oh_reason,
            optimal_tunnel_mtu=opt_mtu,
            formula_text=formula,
            measured_live=False,
            probes_count=probes_count,
        )

    # Schnellpfad: Prüfe zuerst ob volle Ethernet-MTU (1472 Payload = 1500 B) direkt durchgeht
    probes_count += 1
    if probe(chosen_host, high_payload):
        best_payload = high_payload
    else:
        lo = low_payload
        hi = high_payload - 1
        best_payload = low_payload
        while lo <= hi:
            mid = (lo + hi) // 2
            probes_count += 1
            if probe(chosen_host, mid):
                best_payload = mid
                lo = mid + 1
            else:
                hi = mid - 1

    path_mtu = best_payload + ICMP_IPV4_HEADER_BYTES

    # Schutz gegen rekursive PMTUD-Abwaertsspirale bei aktivem WireGuard-Tunnel:
    # Wenn die Messung erkennbar durch den laufenden Tunnel gelaufen ist (<= aktive Tunnel-MTU + 16 B oder <= 1420 B),
    # darf der WireGuard-Overhead (60/80 B) NICHT erneut abgezogen werden!
    suspected_in_tunnel = False
    if tunnel_active:
        ref_ceiling = (int(active_tunnel_mtu) + 16) if (active_tunnel_mtu and active_tunnel_mtu > 0) else 1420
        if path_mtu <= max(1420, ref_ceiling):
            suspected_in_tunnel = True

    if suspected_in_tunnel:
        _, oh, oh_reason, _ = calculate_optimal_wg_mtu(
            1440,
            ipv6_outer=ipv6_outer,
            dual_stack_inside=dual_stack_inside,
        )
        # Keine doppelte Overhead-Reduktion: bestehende gesunde Tunnel-MTU bzw. Kabel/DS-Lite-Empfehlung halten
        base_keep = int(active_tunnel_mtu) if (active_tunnel_mtu and WG_MTU_MIN_FLOOR <= active_tunnel_mtu <= 1420) else max(path_mtu, WG_MTU_CABLE_DEFAULT)
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1380, base_keep))
        formula = (
            f"Aktiver VPN-Tunnel erkannt (gemessene Tunnel-Pfad-MTU: {path_mtu} B) – "
            f"kein doppelter {oh}-B-Abzug! Sichere Ziel-MTU: {safe_mtu} B "
            f"(RFC-Minimum >= {WG_MTU_MIN_FLOOR} B; fuer reine WAN-Messung Tunnel kurz pausieren)"
        )
        return PmtudResult(
            target_host=chosen_host,
            used_fallback=used_fallback,
            max_payload=best_payload,
            path_mtu=path_mtu,
            link_classification="Messung durch aktiven WireGuard-Tunnel (Anti-Abwaertsspirale aktiv)",
            overhead_bytes=oh,
            overhead_reason=oh_reason,
            optimal_tunnel_mtu=safe_mtu,
            formula_text=formula,
            measured_live=False,
            probes_count=probes_count,
        )

    opt_mtu, oh, oh_reason, formula = calculate_optimal_wg_mtu(
        path_mtu,
        ipv6_outer=ipv6_outer,
        dual_stack_inside=dual_stack_inside,
    )
    return PmtudResult(
        target_host=chosen_host,
        used_fallback=used_fallback,
        max_payload=best_payload,
        path_mtu=path_mtu,
        link_classification=classify_path_mtu(path_mtu),
        overhead_bytes=oh,
        overhead_reason=oh_reason,
        optimal_tunnel_mtu=opt_mtu,
        formula_text=formula,
        measured_live=True,
        probes_count=probes_count,
    )


def measure_latency_and_jitter(
    host: str,
    count: int = 4,
    ping_fn: Optional[Callable[[str], Tuple[bool, Optional[int]]]] = None,
) -> LatencyStats:
    """Misst Latenz (Min/Avg/Max), Paketverlust und Jitter (mittlere Delta-Abweichung)."""
    fn = ping_fn or (lambda h: icmp_ping(h, timeout_ms=1200))
    samples: List[float] = []
    sent = max(1, int(count))
    for _ in range(sent):
        ok, ms = fn(host)
        if ok and ms is not None:
            samples.append(float(ms))

    received = len(samples)
    loss_pct = round(((sent - received) / sent) * 100.0, 1)
    if not samples:
        return LatencyStats(host=host, sent=sent, received=0, loss_pct=loss_pct)

    if len(samples) >= 2:
        deltas = [abs(samples[i] - samples[i - 1]) for i in range(1, len(samples))]
        jitter = round(statistics.mean(deltas), 1)
    else:
        jitter = 0.0

    return LatencyStats(
        host=host,
        sent=sent,
        received=received,
        loss_pct=loss_pct,
        min_ms=round(min(samples), 1),
        avg_ms=round(statistics.mean(samples), 1),
        max_ms=round(max(samples), 1),
        jitter_ms=jitter,
    )


def evaluate_dns_and_leaks(
    dns_servers: List[str],
    tunnel_mode: str,
    ping_fn: Optional[Callable[[str], Tuple[bool, Optional[int]]]] = None,
) -> Tuple[List[DnsCheckItem], str]:
    """Prüft DNS-Server auf Erreichbarkeit/Latenz, IPv6-Timeout-Risiken und mögliche DNS-Leaks."""
    fn = ping_fn or (lambda h: icmp_ping(h, timeout_ms=1000))
    checks: List[DnsCheckItem] = []

    for srv in dns_servers:
        is_v6 = is_ipv6_literal_or_cidr(srv)
        ok, ms = fn(srv)
        if ok:
            note = f"Erreichbar ({ms} ms)"
        elif is_v6:
            note = "IPv6-DNS nicht erreichbar (kann DNS-Timeouts/Verzögerungen verursachen)"
        else:
            note = "ICMP-Ping blockiert oder nicht erreichbar"
        checks.append(
            DnsCheckItem(
                server=srv,
                is_ipv6=is_v6,
                reachable=ok,
                latency_ms=ms,
                note=note,
            )
        )

    if not dns_servers:
        if tunnel_mode == "Full-Tunnel":
            leak_warn = (
                "Kein DNS-Server in der .conf definiert: Bei Full-Tunnel besteht akutes DNS-Leak-Risiko "
                "über den lokalen ISP-/Router-DNS. Empfehlung: DNS-Server im [Interface]-Block setzen."
            )
        else:
            leak_warn = "Kein DNS-Server in der .conf gesetzt (im Split-Tunnel nutzt Windows den lokalen DNS)."
    else:
        unreachable_v6 = [c.server for c in checks if c.is_ipv6 and not c.reachable]
        if unreachable_v6:
            leak_warn = (
                f"IPv6-DNS {', '.join(unreachable_v6)} antwortet nicht: Kann Fallback-Timeouts oder "
                "DNS-Leaks auf den System-DNS auslösen."
            )
        else:
            leak_warn = "DNS sauber im Profil hinterlegt (geringes DNS-Leak-Risiko)."

    return checks, leak_warn


def build_scientific_report(
    source_label: str,
    conf_text: str,
    conf_path: Optional[Path],
    tunnel_name: str,
    is_dpapi_only: bool,
    live_mtu: Optional[int],
    pmtud: PmtudResult,
    endpoint_latency: Optional[LatencyStats],
    dns_checks: List[DnsCheckItem],
    dns_leak_warning: str,
) -> ScientificAnalysisReport:
    """Erstellt die vollständige wissenschaftliche Vorher/Nachher-Auswertung inkl. Score & Maskierung."""
    model = parse_wg_conf_full(conf_text, conf_path) if conf_text and not is_dpapi_only else None
    recommended_mtu = pmtud.optimal_tunnel_mtu
    recommended_ka = OPTIMAL_KEEPALIVE_SEC
    diffs: List[OptimizationDiffItem] = []
    score = 100

    # 1. Tunnel-Modus (Full-Tunnel vs. Split-Tunnel)
    tunnel_mode = "Unbekannt"
    if model and model.allowed_ips:
        full_v4 = any(c in ("0.0.0.0/0",) for c in model.allowed_ips)
        full_v6 = any(c in ("::/0",) for c in model.allowed_ips)
        if full_v4 and full_v6:
            tunnel_mode = "Full-Tunnel (IPv4 + IPv6)"
        elif full_v4:
            tunnel_mode = "Full-Tunnel (IPv4)"
        else:
            tunnel_mode = "Split-Tunnel"

    # 2. MTU-Bewertung & Fragmentierungs-Status
    current_mtu = model.mtu if (model and model.mtu is not None) else live_mtu
    if current_mtu is None:
        frag_status = f"Unoptimiert (Standard 1420 B – Empfohlen: {recommended_mtu} B)"
        score -= 18
        diffs.append(
            OptimizationDiffItem(
                parameter="MTU",
                before="Nicht gesetzt (Standard ~1420 B)",
                after=f"{recommended_mtu} B",
                status="OPTIMIEREN",
                reason=pmtud.formula_text,
                auto_applicable=True,
            )
        )
    elif current_mtu > recommended_mtu:
        excess = current_mtu - recommended_mtu
        frag_status = f"Fragmentierungsrisiko! (+{excess} B über Maximum {recommended_mtu} B)"
        score -= 28
        diffs.append(
            OptimizationDiffItem(
                parameter="MTU",
                before=f"{current_mtu} B",
                after=f"{recommended_mtu} B",
                status="WARNUNG",
                reason=f"Aktuelle MTU überschreitet gemessenes Maximum um {excess} B -> Paketfragmentierung / Drops. {pmtud.formula_text}",
                auto_applicable=True,
            )
        )
    elif current_mtu < recommended_mtu - 16:
        wasted = recommended_mtu - current_mtu
        frag_status = f"0 % Fragmentierung, aber {wasted} B Nutzdaten-Verschenkung pro Paket"
        score -= 10
        diffs.append(
            OptimizationDiffItem(
                parameter="MTU",
                before=f"{current_mtu} B",
                after=f"{recommended_mtu} B",
                status="OPTIMIEREN",
                reason=f"Leitung erlaubt {recommended_mtu} B ohne Fragmentierung (+{wasted} B mehr Nutzlast/Effizienz pro Paket). {pmtud.formula_text}",
                auto_applicable=True,
            )
        )
    else:
        frag_status = f"Optimal (0 % Fragmentierung bei {current_mtu} B)"
        diffs.append(
            OptimizationDiffItem(
                parameter="MTU",
                before=f"{current_mtu} B",
                after=f"{recommended_mtu} B",
                status="OK" if current_mtu == recommended_mtu else "OPTIMIEREN",
                reason=pmtud.formula_text,
                auto_applicable=(current_mtu != recommended_mtu),
            )
        )

    # 3. PersistentKeepalive (NAT-Traversal)
    if model is not None:
        cur_ka = model.persistent_keepalive
        if cur_ka is None or cur_ka == 0:
            score -= 15
            diffs.append(
                OptimizationDiffItem(
                    parameter="PersistentKeepalive",
                    before="Nicht gesetzt (0 s)",
                    after=f"{recommended_ka} s",
                    status="OPTIMIEREN",
                    reason="Hält UDP-NAT-Mappings (Router/CGNAT-Timeout typisch 30–60 s) zuverlässig offen ohne unnötigen Traffic.",
                    auto_applicable=True,
                )
            )
        elif cur_ka > 25 or cur_ka < 15:
            score -= 8
            diffs.append(
                OptimizationDiffItem(
                    parameter="PersistentKeepalive",
                    before=f"{cur_ka} s",
                    after=f"{recommended_ka} s",
                    status="OPTIMIEREN",
                    reason=(
                        "Wert > 25 s riskiert NAT-Abbruch bei CGNAT/Mobilfunk; < 15 s erzeugt unnötigen Keepalive-Overhead."
                    ),
                    auto_applicable=True,
                )
            )
        else:
            diffs.append(
                OptimizationDiffItem(
                    parameter="PersistentKeepalive",
                    before=f"{cur_ka} s",
                    after=f"{cur_ka} s",
                    status="OK",
                    reason="Optimaler NAT-Traversal-Bereich (15–25 s, stabil unter Router-/CGNAT-Timeouts).",
                    auto_applicable=False,
                )
            )

        # 4. DNS- & Leak-Check
        unreachable_v6 = [c.server for c in dns_checks if c.is_ipv6 and not c.reachable]
        reachable_v4 = [c.server for c in dns_checks if not c.is_ipv6]
        if not model.dns_servers:
            score -= 15 if "Full-Tunnel" in tunnel_mode else 5
            diffs.append(
                OptimizationDiffItem(
                    parameter="DNS / Leak-Schutz",
                    before="Nicht gesetzt",
                    after="Empfehlung: DNS eintragen",
                    status="WARNUNG" if "Full-Tunnel" in tunnel_mode else "HINWEIS",
                    reason=dns_leak_warning,
                    auto_applicable=False,
                )
            )
        elif unreachable_v6 and reachable_v4:
            score -= 10
            diffs.append(
                OptimizationDiffItem(
                    parameter="DNS / IPv6-Timeout",
                    before=", ".join(model.dns_servers),
                    after=", ".join(reachable_v4),
                    status="OPTIMIEREN",
                    reason=dns_leak_warning,
                    auto_applicable=True,
                )
            )
        else:
            avg_dns = [c.latency_ms for c in dns_checks if c.latency_ms is not None]
            lat_info = f" (Ø {round(statistics.mean(avg_dns))} ms)" if avg_dns else ""
            diffs.append(
                OptimizationDiffItem(
                    parameter="DNS / Leak-Schutz",
                    before=", ".join(model.dns_servers),
                    after=", ".join(model.dns_servers),
                    status="OK",
                    reason=f"DNS-Server geprüft{lat_info}. {dns_leak_warning}",
                    auto_applicable=False,
                )
            )

        # 5. PresharedKey (Post-Quantum-Schutz)
        if model.has_preshared_key:
            diffs.append(
                OptimizationDiffItem(
                    parameter="PresharedKey (PQ-Schutz)",
                    before="Gesetzt ([REDACTED])",
                    after="Gesetzt ([REDACTED])",
                    status="OK",
                    reason="Zusätzliche symmetrische 256-Bit-Schicht gegen zukünftige Quantencomputer-Angriffe aktiv.",
                    auto_applicable=False,
                )
            )
        else:
            score -= 10
            diffs.append(
                OptimizationDiffItem(
                    parameter="PresharedKey (PQ-Schutz)",
                    before="Nicht gesetzt",
                    after="Auf Server + Client ergänzen",
                    status="HINWEIS",
                    reason="Optionales Best-Practice: Ein PresharedKey ergänzt Post-Quantum-Resistenz (muss auf beiden Seiten identisch sein).",
                    auto_applicable=False,
                )
            )

        # 6. AllowedIPs (Full-Tunnel vs. Split-Tunnel)
        allowed_txt = ", ".join(model.allowed_ips) if model.allowed_ips else "Nicht gesetzt"
        if not model.allowed_ips:
            score -= 12
            diffs.append(
                OptimizationDiffItem(
                    parameter="AllowedIPs",
                    before="Fehlt",
                    after="0.0.0.0/0, ::/0 (oder Zielnetz)",
                    status="WARNUNG",
                    reason="Ohne AllowedIPs routet WireGuard keinen Datenverkehr durch den Tunnel.",
                    auto_applicable=False,
                )
            )
        else:
            diffs.append(
                OptimizationDiffItem(
                    parameter="AllowedIPs",
                    before=f"{allowed_txt} ({tunnel_mode})",
                    after=f"{allowed_txt} (unverändert)",
                    status="OK",
                    reason=(
                        "Full-Tunnel schützt gesamten Traffic inkl. öffentlichem WLAN."
                        if "Full-Tunnel" in tunnel_mode
                        else "Split-Tunnel leitet nur definierte Zielnetze durch VPN (reduziert VPN-Last)."
                    ),
                    auto_applicable=False,
                )
            )
    else:
        diffs.append(
            OptimizationDiffItem(
                parameter="Profil-Typ (.conf.dpapi)",
                before="Windows DPAPI-verschlüsselt",
                after=f"Live-MTU {recommended_mtu} B",
                status="HINWEIS",
                reason=(
                    "Offizielles verschlüsseltes WireGuard-Profil: Klartext-Felder (Keepalive/PSK) sind geschützt. "
                    "Die optimal berechnete MTU wird live direkt am aktiven Wintun-Interface angewendet und dauerhaft gemerkt."
                ),
                auto_applicable=True,
            )
        )

    # 7. Endpoint-Latenz / Jitter / Paketverlust
    if endpoint_latency is not None:
        if endpoint_latency.loss_pct >= 25.0:
            score -= 15
            ep_status = "WARNUNG"
        elif endpoint_latency.loss_pct > 0 or (endpoint_latency.jitter_ms or 0) > 25.0:
            score -= 6
            ep_status = "HINWEIS"
        else:
            ep_status = "OK"

        if endpoint_latency.received > 0:
            ep_summary = (
                f"Ø {endpoint_latency.avg_ms} ms | Jitter {endpoint_latency.jitter_ms} ms | "
                f"Verlust {endpoint_latency.loss_pct} %"
            )
        else:
            ep_summary = "ICMP blockiert / keine Antwort (UDP-WireGuard kann dennoch funktionieren)"
        diffs.append(
            OptimizationDiffItem(
                parameter="Endpoint-Qualität",
                before=f"{endpoint_latency.host}",
                after=ep_summary,
                status=ep_status,
                reason="Gemessen über 4 ICMP-Sonden zum Ziel-Host (Latenz, Jitter & Paketverlust).",
                auto_applicable=False,
            )
        )

    score = max(0, min(100, score))

    # Redacted Vorher/Nachher-Vorschau (PrivateKey & PresharedKey IMMER [REDACTED])
    before_redacted = redact_wg_conf_text(conf_text) if conf_text else (
        f"# Offizielles DPAPI-Profil: {source_label}\n"
        f"# Aktuelle Live-MTU: {live_mtu or 'Standard'}\n"
    )
    if conf_text and not is_dpapi_only:
        drop_v6_dns = (
            [c.server for c in dns_checks if c.is_ipv6 and not c.reachable]
            if any(not c.is_ipv6 for c in dns_checks)
            else []
        )
        raw_opt = build_optimized_wg_conf(
            conf_text,
            target_mtu=recommended_mtu,
            target_keepalive=recommended_ka,
            drop_dns=drop_v6_dns,
        )
        after_redacted = redact_wg_conf_text(raw_opt)
    else:
        raw_opt = ""
        after_redacted = (
            f"# Offizielles DPAPI-Profil: {source_label}\n"
            f"# Optimale Live-MTU (via netsh + Auto-Sync): {recommended_mtu} B\n"
            f"# Formel: {pmtud.formula_text}\n"
        )

    return ScientificAnalysisReport(
        source_label=source_label,
        conf_path=conf_path,
        tunnel_name=tunnel_name,
        is_dpapi_only=is_dpapi_only,
        config_model=model,
        pmtud=pmtud,
        endpoint_latency=endpoint_latency,
        dns_checks=dns_checks,
        dns_leak_warning=dns_leak_warning,
        tunnel_mode=tunnel_mode,
        diffs=diffs,
        quality_score=score,
        fragmentation_status=frag_status,
        recommended_mtu=recommended_mtu,
        recommended_keepalive=recommended_ka,
        before_preview_redacted=before_redacted,
        after_preview_redacted=after_redacted,
        raw_optimized_conf=raw_opt,
    )


# ==============================================================================
# WINDOWS-11-SYSTEM-, NETZWERK-, FIREWALL-, SCAN- & WIREGUARD-ENGINE
# ==============================================================================

class NetMaxEngine:
    """
    Kapselt rein lesenden Erststart-Scan, alle 5 Boot-Stufen, WireGuard-Kontrolle,
    Aufgabenplanung, Live-Telemetrie und Safe Rollback mit strikter Lock-Serialisierung.
    """

    def __init__(self, config: ConfigManager, logger: AppLogger) -> None:
        self.config = config
        self.logger = logger
        self.op_lock = OperationLock()
        self.state = SystemState()
        self.last_scan: Optional[FirstRunScanResult] = None
        self._last_watchdog_restart = 0.0
        self._watchdog_failures = 0
        self._last_synced_active_tunnel: str = ""
        self._handshake_hint_logged: bool = False
        self._warned_external_tunnels: Set[str] = set()
        self.event_horizon = EventHorizonDnsService(
            state_dir=self.config.path.parent,
            logger=self.logger,
            run_ps_fn=run_powershell,
            ps_quote_fn=ps_quote,
        )

    # ------------------------------------------------------------------
    # DYNAMISCHE WIREGUARD- & BACKUP-PFADAUFLÖSUNG
    # ------------------------------------------------------------------

    def get_backup_dir(self) -> Path:
        raw = str(self.config.get("backup_dir", "") or "").strip()
        return Path(raw) if raw else DEFAULT_BACKUP_DIR

    def ensure_backup_dir(self) -> Tuple[bool, Path]:
        bdir = self.get_backup_dir()
        try:
            bdir.mkdir(parents=True, exist_ok=True)
            return True, bdir
        except Exception:
            return False, bdir

    def find_wireguard_exe(self) -> Optional[Path]:
        custom = str(self.config.get("wireguard_exe_path", "") or "").strip()
        if custom:
            cp = Path(custom)
            if cp.exists():
                return cp
        found_which = shutil.which("wireguard")
        if found_which:
            return Path(found_which)
        for base in get_program_files_dirs():
            candidate = base / "WireGuard" / "wireguard.exe"
            if candidate.exists():
                return candidate
        return None

    def find_wg_cli(self) -> Optional[Path]:
        # 1. Benutzerdefinierter WireGuard-Pfad (falls gesetzt)
        custom = str(self.config.get("wireguard_exe_path", "") or "").strip()
        if custom:
            sibling = Path(custom).with_name("wg.exe")
            if sibling.exists():
                return sibling

        # 2. Expliziter Standardpfad C:\Program Files\WireGuard\wg.exe (und dynamische ProgramFiles)
        candidates: List[Path] = [Path(r"C:\Program Files\WireGuard\wg.exe")]
        for base in get_program_files_dirs():
            cand = base / "WireGuard" / "wg.exe"
            if cand not in candidates:
                candidates.append(cand)
        for cand in candidates:
            if cand.exists():
                return cand

        # 3. Fallback: wg.exe im System-PATH oder neben wireguard.exe
        found_which = shutil.which("wg.exe") or shutil.which("wg")
        if found_which:
            return Path(found_which)
        wg_exe = self.find_wireguard_exe()
        if wg_exe:
            sibling = wg_exe.with_name("wg.exe")
            if sibling.exists():
                return sibling
        return None

    def get_conf_search_dirs(self) -> List[Path]:
        dirs: List[Path] = []
        for base in get_program_files_dirs():
            dirs.append(base / "WireGuard" / "Data" / "Configurations")
        local_appdata = os.environ.get("LOCALAPPDATA")
        if local_appdata:
            dirs.append(Path(local_appdata) / "WireGuard" / "Configurations")
        dirs.append(LOCAL_PROFILES_DIR)
        unique: List[Path] = []
        for d in dirs:
            if d not in unique:
                unique.append(d)
        return unique

    # ------------------------------------------------------------------
    # REIN LESENDER ERSTSTART- & UMGEBUNGSSCAN (FEHLERISOLIERT PRO PRÜFUNG)
    # ------------------------------------------------------------------

    def run_readonly_system_scan(self) -> FirstRunScanResult:
        """
        Führt eine vollständig lesende, pro Prüfpunkt fehlerisolierte Umgebungsprüfung durch.
        Ein einzelner Teilfehler bricht niemals den gesamten Scan ab.
        """
        res = FirstRunScanResult()
        checks: List[ScanCheckItem] = []

        # 1. Windows-Version & Build
        try:
            sys_name = platform.system()
            sys_rel = platform.release()
            sys_ver = platform.version()
            build_num = 0
            if is_windows() and hasattr(sys, "getwindowsversion"):
                build_num = int(sys.getwindowsversion().build)
            res.windows_build = build_num
            res.is_win11 = is_windows() and build_num >= 22000
            res.os_summary = (
                f"{sys_name} {sys_rel} (Build {build_num})"
                if build_num
                else f"{sys_name} {sys_rel} ({sys_ver})"
            )
            if res.is_win11:
                checks.append(
                    ScanCheckItem(
                        key="os",
                        title="Betriebssystem (Windows 11)",
                        status="OK",
                        detail=res.os_summary,
                        hint="Unterstützte Windows-11-Umgebung erkannt.",
                    )
                )
            elif is_windows():
                checks.append(
                    ScanCheckItem(
                        key="os",
                        title="Betriebssystem",
                        status="HINWEIS",
                        detail=res.os_summary,
                        hint="Optimiert für Windows 11 (Build >= 22000); einzelne Energie-/NIC-Optionen können abweichen.",
                    )
                )
            else:
                checks.append(
                    ScanCheckItem(
                        key="os",
                        title="Betriebssystem",
                        status="HINWEIS",
                        detail=res.os_summary,
                        hint="Kein Windows-System erkannt — Windows-spezifische Optimierungen sind nur im Lesemodus verfügbar.",
                    )
                )
        except Exception as exc:
            checks.append(
                ScanCheckItem(
                    key="os",
                    title="Betriebssystem",
                    status="HINWEIS",
                    detail=f"Nicht ermittelbar ({exc})",
                    hint="Plattform-Prüfung übersprungen.",
                )
            )

        # 2. Administratorrechte (UAC)
        try:
            res.is_admin = is_admin()
            if res.is_admin:
                checks.append(
                    ScanCheckItem(
                        key="admin",
                        title="Administratorrechte (UAC)",
                        status="OK",
                        detail="Aktiv (volle Rechte)",
                        hint="Alle Diagnose-, Netzwerk-, Firewall-, WireGuard- und Aufgabenplanungs-Module verfügbar.",
                    )
                )
            else:
                checks.append(
                    ScanCheckItem(
                        key="admin",
                        title="Administratorrechte (UAC)",
                        status="HINWEIS",
                        detail="Nicht aktiv (Lesemodus)",
                        hint=(
                            "Lesend verfügbar: Adapter-Diagnose, Latenz-Check, Anleitung & Config-Prüfung. "
                            "Adminrechte erforderlich für: Energieplan, NIC-Tuning, Firewall, WireGuard-Dienste & Autostart. "
                            "Nutze den Button 'Als Administrator neu starten'."
                        ),
                    )
                )
        except Exception as exc:
            checks.append(
                ScanCheckItem(
                    key="admin",
                    title="Administratorrechte (UAC)",
                    status="HINWEIS",
                    detail=f"Prüfung fehlgeschlagen ({exc})",
                    hint="Starte die App im Zweifel über Start_Direct_Admin.bat.",
                )
            )

        # 3. Systemwerkzeuge (powershell.exe, netsh.exe, ping.exe)
        try:
            required_tools = ("powershell.exe", "netsh.exe", "ping.exe")
            missing_tools: List[str] = []
            for tool in required_tools:
                p = find_system_tool(tool)
                res.tools_found[tool] = str(p) if p else None
                if not p:
                    missing_tools.append(tool)

            if not missing_tools:
                checks.append(
                    ScanCheckItem(
                        key="tools",
                        title="Windows-Systemwerkzeuge",
                        status="OK",
                        detail="powershell.exe, netsh.exe, ping.exe gefunden",
                        hint="Alle benötigten Windows-Bordmittel sind einsatzbereit.",
                    )
                )
            else:
                checks.append(
                    ScanCheckItem(
                        key="tools",
                        title="Windows-Systemwerkzeuge",
                        status="FEHLT" if is_windows() else "HINWEIS",
                        detail=f"Fehlend: {', '.join(missing_tools)}",
                        hint="Prüfe die Windows-PATH-Variable (%SystemRoot%\\System32).",
                    )
                )
        except Exception as exc:
            checks.append(
                ScanCheckItem(
                    key="tools",
                    title="Windows-Systemwerkzeuge",
                    status="HINWEIS",
                    detail=f"Werkzeug-Prüfung übersprungen ({exc})",
                    hint="Prüfe %SystemRoot%\\System32.",
                )
            )

        # 4. Netzwerk-Umgebung (physische Hauptadapter + Info zu virtuellen/VPN-Adaptern)
        try:
            all_adapters = self._scan_adapters_readonly()
            physical_adapters = [a for a in all_adapters if not a.is_virtual]
            virtual_adapters = [a for a in all_adapters if a.is_virtual and a.is_up]
            res.adapters = physical_adapters
            res.virtual_adapters = virtual_adapters

            primary = select_primary_adapter(all_adapters)
            res.primary_adapter = primary

            if primary:
                if not self.config.get("selected_adapter"):
                    self.config.set("selected_adapter", primary.name)
                proto_flags = "/".join(
                    p for p, ok in (("IPv4", primary.ipv4_enabled), ("IPv6", primary.ipv6_enabled)) if ok
                ) or "—"
                gw_text = primary.gateway if has_valid_gateway(primary.gateway) else "kein Gateway"
                checks.append(
                    ScanCheckItem(
                        key="network",
                        title="Aktiver Haupt-Netzwerkadapter",
                        status="OK" if has_valid_gateway(primary.gateway) else "HINWEIS",
                        detail=(
                            f"{primary.name} ({primary.conn_type}, {primary.link_speed}) · "
                            f"MTU {primary.mtu} · DNS {primary.dns_servers} · {proto_flags}"
                        ),
                        hint=(
                            f"Standard-Gateway: {gw_text} · Metrik: {primary.route_metric} · "
                            f"Weitere physische Adapter: {max(0, len(physical_adapters) - 1)}"
                        ),
                    )
                )
            else:
                checks.append(
                    ScanCheckItem(
                        key="network",
                        title="Aktiver Haupt-Netzwerkadapter",
                        status="FEHLT",
                        detail="Kein aktiver physischer Adapter erkannt",
                        hint="Prüfe LAN-Kabel / WLAN-Verbindung und führe den System-Scan danach erneut aus.",
                    )
                )

            if virtual_adapters:
                virt_names = ", ".join(a.name for a in virtual_adapters[:5])
                if len(virtual_adapters) > 5:
                    virt_names += f" (+{len(virtual_adapters) - 5} weitere)"
                checks.append(
                    ScanCheckItem(
                        key="virtual_adapters",
                        title="Virtuelle / VPN-Adapter (Info)",
                        status="OK",
                        detail=f"{len(virtual_adapters)} aktiv: {virt_names}",
                        hint="Virtuelle und Tunnel-Adapter werden bei der Basis-NIC-Optimierung automatisch ausgenommen.",
                    )
                )
        except Exception as exc:
            checks.append(
                ScanCheckItem(
                    key="network",
                    title="Aktiver Haupt-Netzwerkadapter",
                    status="HINWEIS",
                    detail=f"Adapter-Scan fehlgeschlagen ({exc})",
                    hint="Nutze 'System-Scan neu ausführen', sobald die Netzwerkverbindung steht.",
                )
            )

        # 5. WireGuard-Erkennung (status: installed | not_installed | restricted)
        try:
            wg_exe = self.find_wireguard_exe()
            wg_cli = self.find_wg_cli()
            res.wireguard_exe = str(wg_exe) if wg_exe else None
            res.wg_cli = str(wg_cli) if wg_cli else None
            res.config_dirs_found = [str(d) for d in self.get_conf_search_dirs() if d.exists()]

            tunnels: List[TunnelInfo] = []
            restricted_services = False
            if is_windows():
                try:
                    tunnels, restricted_services = self.discover_tunnels_with_status()
                except PermissionError:
                    restricted_services = True
                except Exception:
                    tunnels = []

            res.wireguard_tunnels_count = len(tunnels)

            if wg_exe:
                if not self.config.get("wireguard_exe_path"):
                    self.config.set("wireguard_exe_path", str(wg_exe))
                if restricted_services and not res.is_admin:
                    res.wireguard_status = "restricted"
                    checks.append(
                        ScanCheckItem(
                            key="wireguard",
                            title="WireGuard-Installation & Tunnel",
                            status="HINWEIS",
                            detail=f"Installiert (Dienst-Abfrage eingeschränkt ohne Adminrechte)",
                            hint=f"Pfad: {wg_exe} · Für volle Tunnel-Steuerung als Administrator starten.",
                        )
                    )
                else:
                    res.wireguard_status = "installed"
                    checks.append(
                        ScanCheckItem(
                            key="wireguard",
                            title="WireGuard-Installation & Tunnel",
                            status="OK",
                            detail=f"Gefunden ({len(tunnels)} Tunnel/Profile erkannt)",
                            hint=f"Pfad: {wg_exe} (Private Keys werden niemals im Klartext angezeigt).",
                        )
                    )
            else:
                res.wireguard_status = "restricted" if restricted_services else "not_installed"
                checks.append(
                    ScanCheckItem(
                        key="wireguard",
                        title="WireGuard-Installation (optional)",
                        status="HINWEIS",
                        detail="WireGuard nicht gefunden (Status: not_installed)",
                        hint=(
                            "WireGuard nicht gefunden → optionalen Pfad zu wireguard.exe manuell wählen, "
                            "WireGuard installieren oder nur die Max-Power-/Netzwerk-Module nutzen."
                        ),
                    )
                )
        except Exception as exc:
            res.wireguard_status = "not_installed"
            checks.append(
                ScanCheckItem(
                    key="wireguard",
                    title="WireGuard-Installation (optional)",
                    status="HINWEIS",
                    detail=f"Prüfung übersprungen ({exc})",
                    hint="Du kannst alle Netzwerk-Module auch ohne WireGuard nutzen.",
                )
            )

        # 6. Backup-Ordner im Benutzerprofil
        try:
            b_ok, b_path = self.ensure_backup_dir()
            res.backup_dir = str(b_path)
            res.backup_dir_ok = b_ok
            if b_ok:
                checks.append(
                    ScanCheckItem(
                        key="backup",
                        title="Lokaler Backup- & Rollback-Ordner",
                        status="OK",
                        detail=str(b_path),
                        hint="Speichert Sicherungen lokal im Benutzerprofil (außerhalb des Repositories).",
                    )
                )
            else:
                checks.append(
                    ScanCheckItem(
                        key="backup",
                        title="Lokaler Backup- & Rollback-Ordner",
                        status="FEHLT",
                        detail=f"Kein Schreibzugriff auf {b_path}",
                        hint="Wähle im Scan-Dialog einen beschreibbaren Backup-Ordner aus.",
                    )
                )
        except Exception as exc:
            res.backup_dir_ok = False
            checks.append(
                ScanCheckItem(
                    key="backup",
                    title="Lokaler Backup- & Rollback-Ordner",
                    status="FEHLT",
                    detail=f"Backup-Prüfung fehlgeschlagen ({exc})",
                    hint="Wähle einen beschreibbaren Ordner im Benutzerprofil.",
                )
            )

        res.checks = checks
        self.last_scan = res
        return res

    def _scan_adapters_readonly(self) -> List[AdapterSummary]:
        """Ermittelt alle Adapter (physisch & virtuell) inkl. RouteMetric, Gateway, DNS & MTU."""
        adapters: List[AdapterSummary] = []

        if is_windows():
            ps_scan = r"""
$nics = Get-NetAdapter -ErrorAction SilentlyContinue
$result = @()
foreach ($n in $nics) {
    $isUp = ($n.Status -eq 'Up')
    $ipCfg = Get-NetIPConfiguration -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue
    $route = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue | Sort-Object RouteMetric | Select-Object -First 1
    $gw = ''
    if ($route -and $route.NextHop) {
        $gw = [string]$route.NextHop
    } elseif ($ipCfg -and $ipCfg.IPv4DefaultGateway) {
        $gw = [string]($ipCfg.IPv4DefaultGateway | Select-Object -First 1 -ExpandProperty NextHop)
    }
    $ipIf4 = Get-NetIPInterface -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $ifMetric = 9999
    if ($route -and $null -ne $route.RouteMetric) {
        $ifMetric = [int]$route.RouteMetric
        if ($ipIf4 -and $null -ne $ipIf4.InterfaceMetric) {
            $ifMetric = $ifMetric + [int]$ipIf4.InterfaceMetric
        }
    } elseif ($ipIf4 -and $null -ne $ipIf4.InterfaceMetric) {
        $ifMetric = [int]$ipIf4.InterfaceMetric
    }
    $dnsList = @()
    if ($ipCfg -and $ipCfg.DNSServer) {
        $dnsList = $ipCfg.DNSServer | ForEach-Object { $_.ServerAddresses } | Where-Object { $_ } | Select-Object -Unique -First 3
    }
    $mtuVal = if ($ipIf4 -and $ipIf4.NlMtu) { [string]$ipIf4.NlMtu } else { '—' }
    $connType = if ($n.PhysicalMediaType -match '802\.11|Wireless|Native 802\.11' -or $n.Name -match 'Wi-?Fi|WLAN|Drahtlos') { 'WLAN' } else { 'LAN' }
    $result += [PSCustomObject]@{
        Name        = [string]$n.Name
        Description = [string]$n.InterfaceDescription
        ConnType    = $connType
        LinkSpeed   = [string]$n.LinkSpeed
        Gateway     = $gw
        DnsServers  = if ($dnsList.Count -gt 0) { ($dnsList -join ', ') } else { 'Auto' }
        Mtu         = $mtuVal
        Ipv4        = [bool]($ipCfg -and $ipCfg.IPv4Address)
        Ipv6        = [bool]($ipCfg -and $ipCfg.IPv6Address)
        IsUp        = $isUp
        Metric      = $ifMetric
        IsHardware  = [bool]$n.HardwareInterface
    }
}
if ($result.Count -eq 0) { Write-Output '[]' } else { $result | ConvertTo-Json -Compress }
"""
            rc, out, _ = run_powershell(ps_scan, timeout=25)
            if rc == 0 and out:
                try:
                    parsed = json.loads(out)
                    if isinstance(parsed, dict):
                        parsed = [parsed]
                    for item in parsed:
                        name = str(item.get("Name", ""))
                        desc = str(item.get("Description", ""))
                        is_hw = bool(item.get("IsHardware", True))
                        is_virt = (not is_hw) or is_virtual_or_vpn_adapter(name, desc)
                        try:
                            metric = int(item.get("Metric", 9999))
                        except (TypeError, ValueError):
                            metric = 9999
                        adapters.append(
                            AdapterSummary(
                                name=name,
                                description=desc,
                                conn_type=str(item.get("ConnType", "LAN")),
                                link_speed=str(item.get("LinkSpeed", "—")),
                                gateway=str(item.get("Gateway", "")),
                                dns_servers=str(item.get("DnsServers", "Auto")),
                                mtu=str(item.get("Mtu", "—")),
                                ipv4_enabled=bool(item.get("Ipv4", False)),
                                ipv6_enabled=bool(item.get("Ipv6", False)),
                                is_up=bool(item.get("IsUp", False)),
                                route_metric=metric,
                                is_virtual=is_virt,
                            )
                        )
                except Exception:
                    pass

        # Plattformunabhängiger psutil-Fallback
        if not adapters:
            try:
                stats = psutil.net_if_stats()
                addrs = psutil.net_if_addrs()
                for if_name, st in stats.items():
                    if_addrs = addrs.get(if_name, [])
                    has_v4 = any(getattr(a.family, "name", "") == "AF_INET" for a in if_addrs)
                    has_v6 = any(getattr(a.family, "name", "") == "AF_INET6" for a in if_addrs)
                    conn_type = "WLAN" if re.search(r"wi-?fi|wlan|drahtlos|^wl", if_name, re.I) else "LAN"
                    speed_str = f"{st.speed} Mbps" if st.speed > 0 else "—"
                    mtu_str = str(st.mtu) if st.mtu > 0 else "—"
                    is_virt = is_virtual_or_vpn_adapter(if_name, if_name)
                    adapters.append(
                        AdapterSummary(
                            name=if_name,
                            description=if_name,
                            conn_type=conn_type,
                            link_speed=speed_str,
                            gateway="",
                            dns_servers="Auto",
                            mtu=mtu_str,
                            ipv4_enabled=has_v4,
                            ipv6_enabled=has_v6,
                            is_up=bool(st.isup),
                            route_metric=100 if conn_type == "LAN" else 200,
                            is_virtual=is_virt,
                        )
                    )
            except Exception:
                pass

        return adapters

    # ------------------------------------------------------------------
    # STUFE 1: MAX-POWER-SYSTEMPROFIL
    # ------------------------------------------------------------------

    def get_active_power_scheme(self) -> Tuple[str, str]:
        if not is_windows():
            return "", "Nur unter Windows"
        rc, out, _ = run_cmd(["powercfg.exe", "/getactivescheme"], timeout=10)
        if rc != 0 or not out:
            return "", "Unbekannt"
        guid_m = re.search(
            r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
            out,
        )
        name_m = re.search(r"\((.+?)\)\s*$", out)
        guid = guid_m.group(1).lower() if guid_m else ""
        name = name_m.group(1).strip() if name_m else guid
        return guid, name

    def create_state_backup_snapshot(self) -> Optional[Path]:
        """Sichert aktuelle Basis-Einstellungen als JSON-Snapshot im lokalen Backup-Ordner."""
        ok, bdir = self.ensure_backup_dir()
        if not ok:
            return None
        try:
            guid, p_name = self.get_active_power_scheme()
            nic = self.detect_physical_nic()
            snapshot = {
                "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
                "power_scheme_guid": guid,
                "power_scheme_name": p_name,
                "physical_nic": nic or {},
            }
            ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            out_path = bdir / f"netmax_snapshot_{ts_tag}.json"
            out_path.write_text(
                json.dumps(snapshot, indent=2, ensure_ascii=False),
                encoding="utf-8",
            )
            self.logger.ok(f"Sicherungspunkt lokal gespeichert: {out_path.name}")
            return out_path
        except Exception as exc:
            self.logger.warn(f"Backup-Snapshot Hinweis: {exc}")
            return None

    def run_stage1_max_power(self) -> bool:
        self.logger.info("=== STUFE 1: Max-Power-Systemprofil ===")
        if not self.config.get("power_ultimate", True):
            self.logger.info("Stufe 1 übersprungen (Option 'Ultimative Leistung' deaktiviert).")
            return True

        current_guid, current_name = self.get_active_power_scheme()
        if current_guid and not self.config.get("backup_power_guid"):
            self.config.set("backup_power_guid", current_guid)
            self.logger.info(
                f"Original-Energieplan für Safe Rollback gesichert: {current_name} ({current_guid})"
            )

        rc, list_out, _ = run_cmd(["powercfg.exe", "/list"], timeout=10)
        target_guid: Optional[str] = None
        if rc == 0:
            for line in list_out.splitlines():
                low = line.lower()
                if (
                    GUID_ULTIMATE_PERF in low
                    or "ultimative leistung" in low
                    or "ultimate performance" in low
                ):
                    m = re.search(
                        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                        line,
                    )
                    if m:
                        target_guid = m.group(1).lower()
                        break

        if not target_guid:
            self.logger.info("Dupliziere Schema 'Ultimative Leistung'...")
            rc_dup, out_dup, err_dup = run_cmd(
                ["powercfg.exe", "-duplicatescheme", GUID_ULTIMATE_PERF],
                timeout=10,
            )
            if rc_dup == 0:
                m = re.search(
                    r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                    out_dup,
                )
                if m:
                    target_guid = m.group(1).lower()
            else:
                self.logger.warn(
                    f"Ultimative Leistung konnte nicht dupliziert werden ({err_dup or out_dup}). Nutze Fallback Höchstleistung."
                )

        activated = False
        if target_guid:
            rc_act, _, err_act = run_cmd(["powercfg.exe", "/setactive", target_guid], timeout=10)
            if rc_act == 0:
                activated = True
                self.logger.ok(f"Energieplan 'Ultimative Leistung' aktiviert ({target_guid}).")
            else:
                self.logger.warn(f"Aktivierung von {target_guid} fehlgeschlagen: {err_act}")

        if not activated:
            rc_hi, _, _ = run_cmd(["powercfg.exe", "/setactive", GUID_HIGH_PERF], timeout=10)
            if rc_hi != 0:
                rc_dup_hi, out_dup_hi, _ = run_cmd(
                    ["powercfg.exe", "-duplicatescheme", GUID_HIGH_PERF], timeout=10
                )
                if rc_dup_hi == 0:
                    m = re.search(
                        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                        out_dup_hi,
                    )
                    if m:
                        rc_hi, _, _ = run_cmd(
                            ["powercfg.exe", "/setactive", m.group(1)], timeout=10
                        )
            if rc_hi == 0:
                activated = True
                self.logger.ok("Fallback-Energieplan 'Höchstleistung' erfolgreich aktiviert.")
            else:
                self.logger.warn(
                    "Konnte weder Ultimative Leistung noch Höchstleistung aktivieren (evtl. Modern Standby S0 aktiv)."
                )

        if self.config.get("usb_pcie_max_power", True):
            cmds = [
                ["powercfg.exe", "/setacvalueindex", "scheme_current", GUID_SUB_USB, GUID_USB_SUSPEND, "0"],
                ["powercfg.exe", "/setdcvalueindex", "scheme_current", GUID_SUB_USB, GUID_USB_SUSPEND, "0"],
                ["powercfg.exe", "/setacvalueindex", "scheme_current", GUID_SUB_PCIE, GUID_PCIE_ASPM, "0"],
                ["powercfg.exe", "/setdcvalueindex", "scheme_current", GUID_SUB_PCIE, GUID_PCIE_ASPM, "0"],
                ["powercfg.exe", "/setactive", "scheme_current"],
            ]
            usb_pcie_ok = True
            for cmd in cmds:
                c_rc, _, c_err = run_cmd(cmd, timeout=10)
                if c_rc != 0:
                    usb_pcie_ok = False
                    self.logger.warn(f"Power-Setting Hinweis ({' '.join(cmd[2:5])}): {c_err}")
            if usb_pcie_ok:
                self.logger.ok(
                    "USB-Selective-Suspend und PCIe-Link-State-Power-Management auf 0 (Max Stability) gesetzt."
                )

        _, active_name = self.get_active_power_scheme()
        self.state.power_label = active_name
        self.state.power_status = "OK" if activated else "WARN"
        return activated

    # ------------------------------------------------------------------
    # STUFE 2: PHYSISCHE NETZWERKKARTE & NETZWERK-TUNING
    # ------------------------------------------------------------------

    def detect_physical_nic(self) -> Optional[Dict[str, Any]]:
        """Erkennt die aktive physische Netzwerkkarte mittels select_primary_adapter."""
        if not is_windows():
            return None
        adapters = self._scan_adapters_readonly()
        preferred = str(self.config.get("selected_adapter", "") or "").strip()
        chosen: Optional[AdapterSummary] = None
        if preferred:
            chosen = next(
                (a for a in adapters if a.name == preferred and a.is_up and not a.is_virtual),
                None,
            )
        if chosen is None:
            chosen = select_primary_adapter(adapters)
        if chosen is None:
            return None
        return {
            "Name": chosen.name,
            "Description": chosen.description,
            "LinkSpeed": chosen.link_speed,
            "Gateway": chosen.gateway if has_valid_gateway(chosen.gateway) else "",
            "IsUp": bool(chosen.is_up),
            "Ipv4": bool(chosen.ipv4_enabled),
        }

    def run_stage2_nic_tuning(self) -> Optional[Dict[str, Any]]:
        self.logger.info("=== STUFE 2: Physische Netzwerkkarte auf Max Power ===")
        nic = self.detect_physical_nic()
        if not nic:
            self.logger.error("Keine aktive physische Netzwerkkarte gefunden.")
            self.state.nic_status = "ERR"
            self.state.nic_name = "Nicht gefunden"
            return None

        nic_name = str(nic["Name"])
        self.state.nic_name = f"{nic_name} ({nic.get('Description', '')})"
        self.state.nic_speed = str(nic.get("LinkSpeed", "—"))
        if nic.get("Gateway"):
            self.state.nic_gateway = str(nic["Gateway"])
        self.logger.info(
            f"Aktiver physischer Adapter erkannt: {nic_name} [{nic.get('Description')}] @ {nic.get('LinkSpeed')}"
        )

        if self.config.get("nic_power_saving_off", True):
            kw_array = ",".join(ps_quote(k) for k in NIC_POWER_KEYWORDS)
            ps_nic = f"""
$nicName = {ps_quote(nic_name)}
$keywords = @({kw_array})
$changed = @()
$alreadyOff = @()

$props = Get-NetAdapterAdvancedProperty -Name $nicName -ErrorAction SilentlyContinue
foreach ($p in $props) {{
    if ($keywords -contains $p.RegistryKeyword) {{
        $currVal = ($p.RegistryValue -join ',')
        if ($currVal -ne '0') {{
            try {{
                Set-NetAdapterAdvancedProperty -Name $nicName -RegistryKeyword $p.RegistryKeyword -RegistryValue '0' -NoRestart -ErrorAction Stop
                $changed += "$($p.RegistryKeyword):$currVal->0"
            }} catch {{}}
        }} else {{
            $alreadyOff += $p.RegistryKeyword
        }}
    }}
}}

$pmChanged = $false
try {{
    $pm = Get-NetAdapterPowerManagement -Name $nicName -ErrorAction SilentlyContinue
    if ($pm -and $pm.DeviceSleepOnDisconnect -eq 'Enabled') {{
        Set-NetAdapterPowerManagement -Name $nicName -DeviceSleepOnDisconnect Disabled -NoRestart -ErrorAction SilentlyContinue
        $pmChanged = $true
    }}
}} catch {{}}

$restarted = $false
if ($changed.Count -gt 0 -or $pmChanged) {{
    Restart-NetAdapter -Name $nicName -Confirm:$false -ErrorAction SilentlyContinue
    $restarted = $true
    Start-Sleep -Seconds 3
}}

[PSCustomObject]@{{
    Changed    = $changed
    AlreadyOff = $alreadyOff
    PmChanged  = $pmChanged
    Restarted  = $restarted
}} | ConvertTo-Json -Compress
"""
            rc, out, err = run_powershell(ps_nic, timeout=40)
            if rc == 0 and out:
                try:
                    res = json.loads(out)
                    changed = res.get("Changed") or []
                    if isinstance(changed, str):
                        changed = [changed]
                    already_off = res.get("AlreadyOff") or []
                    if isinstance(already_off, str):
                        already_off = [already_off]
                    restarted = bool(res.get("Restarted", False))
                    if changed or res.get("PmChanged"):
                        self.logger.ok(
                            f"NIC-Energiesparmodi deaktiviert ({', '.join(changed) or 'PowerManagement'}). "
                            f"Adapter einmalig neu gestartet: {restarted}."
                        )
                    else:
                        self.logger.ok(
                            f"Alle geprüften NIC-Stromsparwerte bereits auf 0 ({', '.join(already_off) or 'keine EEE-Keys'}). "
                            "Kein unnötiger Adapter-Reset erforderlich."
                        )
                except Exception as exc:
                    self.logger.warn(f"NIC-Ergebnis konnte nicht geparst werden: {exc}")
            else:
                self.logger.warn(f"NIC-Power-Tuning Warnung: {err}")
        else:
            self.logger.info("NIC-Energiesparmodi-Optimierung ist deaktiviert.")

        if self.config.get("rss_tcp_tuning", True):
            rc_rss, _, err_rss = run_powershell(
                f"Enable-NetAdapterRss -Name {ps_quote(nic_name)} -ErrorAction SilentlyContinue",
                timeout=15,
            )
            if rc_rss == 0:
                self.logger.ok(f"Receive-Side Scaling (RSS) für '{nic_name}' aktiv.")
            elif err_rss:
                self.logger.warn(f"RSS-Hinweis: {err_rss}")

            netsh_exe = find_system_tool("netsh.exe")
            rc_tcp, _, err_tcp = run_cmd(
                [str(netsh_exe) if netsh_exe else "netsh.exe", "int", "tcp", "set", "global", "autotuninglevel=normal"],
                timeout=10,
            )
            if rc_tcp == 0:
                self.logger.ok("TCP-Autotuning sauber auf 'normal' verifiziert.")
            else:
                self.logger.warn(f"TCP-Autotuning Hinweis: {err_tcp}")

        if self.config.get("telemetry_reduction", False):
            ps_tel = r"""
New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Force | Out-Null
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -Type DWord -Value 1 -Force
foreach ($svc in @('DiagTrack', 'dmwappushservice')) {
    $s = Get-Service -Name $svc -ErrorAction SilentlyContinue
    if ($s) {
        if ($s.Status -eq 'Running') { Stop-Service -Name $svc -Force -ErrorAction SilentlyContinue }
        Set-Service -Name $svc -StartupType Manual -ErrorAction SilentlyContinue
    }
}
"""
            rc_t, _, err_t = run_powershell(ps_tel, timeout=20)
            if rc_t == 0:
                self.logger.ok(
                    "Schonende Telemetrie-Reduktion angewendet (AllowTelemetry=1, DiagTrack=Manual; Windows Update & Defender unberührt)."
                )
            else:
                self.logger.warn(f"Telemetrie-Reduktion Hinweis: {err_t}")

        self.state.nic_status = "OK"
        return nic

    # ------------------------------------------------------------------
    # STUFE 3: FIREWALL-HARDENING MIT WIREGUARD- & LOCALHOST-SCHUTZ
    # ------------------------------------------------------------------

    def run_stage3_firewall(self) -> bool:
        self.logger.info("=== STUFE 3: Firewall-Hardening mit WireGuard- & Localhost-Schutz ===")
        if not self.config.get("firewall_wg_protection", True):
            self.logger.info("Stufe 3 übersprungen (WireGuard-Firewall-Schutz deaktiviert).")
            return True

        wg_exe = self.find_wireguard_exe()
        if not wg_exe:
            default_pf = get_program_files_dirs()
            fallback_base = default_pf[0] if default_pf else Path(os.environ.get("ProgramFiles", "Program Files"))
            wg_exe = fallback_base / "WireGuard" / "wireguard.exe"
            self.logger.warn(
                f"wireguard.exe nicht lokal gefunden – erstelle Firewall-Regel für Standardpfad ({wg_exe})."
            )

        wg_exe_str = str(wg_exe)
        ps_fw = f"""
$ruleName = {ps_quote(FW_RULE_NAME)}
$program  = {ps_quote(wg_exe_str)}

$existing = Get-NetFirewallRule -Name $ruleName -ErrorAction SilentlyContinue
if ($existing) {{
    Set-NetFirewallRule -Name $ruleName -Direction Outbound -Action Allow -Protocol UDP -Program $program -Profile Any -Enabled True | Out-Null
    $actionTaken = 'updated'
}} else {{
    New-NetFirewallRule `
        -Name $ruleName `
        -DisplayName 'Win11 NetMax Pro - WireGuard Outbound UDP' `
        -Description 'Explizite Allow-Regel fuer WireGuard VPN (ausgehend UDP), schuetzt Tunnel vor Firewall-Hardening.' `
        -Direction Outbound `
        -Action Allow `
        -Protocol UDP `
        -Program $program `
        -Profile Any `
        -Enabled True | Out-Null
    $actionTaken = 'created'
}}

$loopbackBlocks = Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue | Where-Object {{
    $_.RemoteAddress -contains '127.0.0.1' -or $_.LocalAddress -contains '127.0.0.1'
}} | ForEach-Object {{
    Get-NetFirewallRule -AssociatedNetFirewallAddressFilter $_ -ErrorAction SilentlyContinue
}} | Where-Object {{ $_.Action -eq 'Block' -and $_.Enabled -eq 'True' }}

[PSCustomObject]@{{
    ActionTaken    = $actionTaken
    Program        = $program
    LoopbackBlocks = @($loopbackBlocks).Count
}} | ConvertTo-Json -Compress
"""
        rc, out, err = run_powershell(ps_fw, timeout=25)
        if rc == 0 and out:
            try:
                res = json.loads(out)
                self.logger.ok(
                    f"Firewall-Allow-Regel '{FW_RULE_NAME}' ({res.get('ActionTaken')}) für {res.get('Program')} (UDP Outbound) aktiv."
                )
                lb_blocks = int(res.get("LoopbackBlocks", 0))
                if lb_blocks == 0:
                    self.logger.ok(
                        "Localhost-/Loopback-Verkehr (127.0.0.1 / lokale Dienste) vollständig unangetastet."
                    )
                else:
                    self.logger.warn(
                        f"Hinweis: {lb_blocks} fremde Firewall-Block-Regel(n) mit Bezug zu 127.0.0.1 erkannt (nicht verändert)."
                    )
                return True
            except Exception:
                pass
        self.logger.error(f"Firewall-Konfiguration fehlgeschlagen: {err or out}")
        return False

    # ------------------------------------------------------------------
    # STUFE 4: ECHTER GATEWAY-STABILITÄTSTEST
    # ------------------------------------------------------------------

    def get_physical_gateway(self, nic: Optional[Dict[str, Any]] = None) -> Optional[str]:
        if nic and has_valid_gateway(str(nic.get("Gateway", ""))):
            return str(nic["Gateway"]).strip()
        refreshed = self.detect_physical_nic()
        if refreshed and has_valid_gateway(str(refreshed.get("Gateway", ""))):
            return str(refreshed["Gateway"]).strip()
        if not is_windows():
            return None
        ps_gw = r"""
$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Sort-Object RouteMetric
foreach ($r in $routes) {
    $if = Get-NetAdapter -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue
    if ($if -and $if.InterfaceDescription -notmatch 'WireGuard|Wintun|Hyper-V|WSL|vEthernet' -and $r.NextHop -ne '0.0.0.0') {
        Write-Output $r.NextHop
        break
    }
}
"""
        rc, out, _ = run_powershell(ps_gw, timeout=15)
        if rc == 0 and out:
            gw = out.splitlines()[0].strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gw) and has_valid_gateway(gw):
                return gw
        return None

    def _get_physical_ipv4_address(self, nic: Optional[Dict[str, Any]] = None) -> str:
        """Ermittelt die lokale IPv4-Adresse des aktiven physischen Adapters (fuer Fallback/PMTUD)."""
        if nic and nic.get("Ipv4Address"):
            cand = str(nic["Ipv4Address"]).strip()
            if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand) and not cand.startswith("169.254."):
                return cand
        nic_name = str((nic or {}).get("Name", "") or "").strip()
        if is_windows() and nic_name:
            ps_ip = f"""
$ip = Get-NetIPAddress -InterfaceAlias {ps_quote(nic_name)} -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {{ $_.IPAddress -notmatch '^169\\.254\\.' -and $_.IPAddress -ne '127.0.0.1' }} |
    Select-Object -First 1 -ExpandProperty IPAddress
if ($ip) {{ Write-Output $ip }}
"""
            rc, out, _ = run_powershell(ps_ip, timeout=10)
            if rc == 0 and out:
                cand = out.splitlines()[0].strip()
                if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", cand):
                    return cand
        return ""

    def _has_active_full_tunnel_or_killswitch(self) -> Tuple[bool, str]:
        """Prueft, ob ein aktiver Full-Tunnel (0.0.0.0/0) oder Event-Horizon-Kill-Switch lokale Pings filtern kann."""
        try:
            eh_stats = self.event_horizon.get_stats()
            if eh_stats.running and eh_stats.mode == BlackholeMode.KILL_SWITCH.value:
                return True, "Event Horizon Kill-Switch aktiv"
        except Exception:
            pass

        try:
            tunnels = self.state.tunnels or []
            for t in tunnels:
                if not is_tunnel_active(t):
                    continue
                if t.conf_path and t.conf_path.exists() and not t.is_dpapi:
                    txt = t.conf_path.read_text(encoding="utf-8", errors="ignore")
                    if re.search(r"AllowedIPs\s*=\s*.*0\.0\.0\.0/0", txt, re.IGNORECASE):
                        return True, f"Aktiver Full-Tunnel '{t.name}' (AllowedIPs = 0.0.0.0/0)"
                return True, f"Aktiver VPN-Tunnel '{t.name}'"
        except Exception:
            pass
        return False, ""

    def _check_gateway_arp_entry(self, gateway: str) -> bool:
        """Prueft, ob fuer das physische Gateway ein gueltiger ARP-/Neighbor-Eintrag existiert."""
        if not gateway or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", gateway):
            return False
        if is_windows():
            ps_arp = f"""
$n = Get-NetNeighbor -IPAddress {ps_quote(gateway)} -AddressFamily IPv4 -ErrorAction SilentlyContinue |
    Where-Object {{ $_.State -in @('Reachable','Stale','Delay','Probe','Permanent') -and $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^00(-00){{5}}$' }} |
    Select-Object -First 1
if ($n) {{ Write-Output ('ARP_OK:' + $n.LinkLayerAddress) }}
"""
            rc, out, _ = run_powershell(ps_arp, timeout=8)
            if rc == 0 and "ARP_OK:" in (out or ""):
                return True
            arp_exe = find_system_tool("arp.exe")
            rc_a, out_a, _ = run_cmd([str(arp_exe) if arp_exe else "arp.exe", "-a", gateway], timeout=6)
            if rc_a == 0 and out_a and re.search(r"([0-9a-f]{2}[-:]){5}[0-9a-f]{2}", out_a, re.IGNORECASE):
                if not re.search(r"00[-:]00[-:]00[-:]00[-:]00[-:]00", out_a):
                    return True
        return False

    @staticmethod
    def _tcp_connect_probe(host: str, port: int, timeout_sec: float = 1.5) -> bool:
        """Schneller TCP-Connect-Fallback (z. B. Router Port 80/443 oder 1.1.1.1:443)."""
        if not host or not re.match(r"^[A-Za-z0-9.\-:]+$", host):
            return False
        try:
            with socket.create_connection((host, int(port)), timeout=timeout_sec):
                return True
        except OSError:
            return False

    def _run_gateway_fallback_check(self, gateway: str, nic: Optional[Dict[str, Any]] = None) -> Tuple[bool, str]:
        """
        Intelligenter Fallback fuer Stufe 4, wenn ICMP blockiert ist (z. B. Full-Tunnel / Firewall):
        Prueft ARP-Nachbareintrag fuer das Gateway sowie TCP-Erreichbarkeit (Router :80/:443 oder Ping-Target :443).
        """
        if self._check_gateway_arp_entry(gateway):
            return True, f"ARP-Nachbareintrag fuer Gateway {gateway} gueltig"

        for port in (80, 443):
            if self._tcp_connect_probe(gateway, port, timeout_sec=1.5):
                return True, f"TCP-Connect auf Router {gateway}:{port} erfolgreich"

        ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1").strip()
        if ping_target and self._tcp_connect_probe(ping_target, 443, timeout_sec=1.8):
            return True, f"TCP-Connect auf {ping_target}:443 erfolgreich (Internet aktiv)"

        return False, "ARP- & TCP-Fallback ohne Antwort"

    def run_stage4_gateway_test(self, nic: Optional[Dict[str, Any]] = None) -> Tuple[bool, Optional[str]]:
        self.logger.info("=== STUFE 4: Intelligenter Gateway-Stabilitätstest (ICMP + ARP/TCP-Fallback) ===")
        timeout_sec = int(self.config.get("gateway_timeout_sec", 30))
        deadline = time.monotonic() + max(5, timeout_sec)
        active_nic = nic or self.detect_physical_nic()
        gateway: Optional[str] = None
        attempt = 0
        icmp_failures = 0

        vpn_or_ks_active, vpn_or_ks_reason = self._has_active_full_tunnel_or_killswitch()
        if vpn_or_ks_active:
            self.logger.info(
                f"[Stufe 4] Hinweis: {vpn_or_ks_reason} erkannt – schalte bei stummem ICMP nach max. 5 Versuchen auf ARP/TCP-Fallback um."
            )

        nic_is_up_ipv4 = bool(
            active_nic
            and active_nic.get("IsUp", True)
            and (active_nic.get("Ipv4", True) or bool(self._get_physical_ipv4_address(active_nic)))
        )

        while time.monotonic() < deadline:
            attempt += 1
            if not gateway:
                gateway = self.get_physical_gateway(active_nic)
                if not gateway:
                    self.logger.info(
                        f"Warte auf physisches Standard-Gateway (Versuch {attempt})..."
                    )
                    time.sleep(1.0)
                    continue

            self.state.nic_gateway = gateway
            ok, latency = icmp_ping(gateway, timeout_ms=1000)
            if ok:
                self.logger.ok(
                    f"Physisches Standard-Gateway {gateway} stabil erreichbar ({latency} ms nach Versuch {attempt})."
                )
                return True, gateway

            icmp_failures += 1
            if nic_is_up_ipv4 and icmp_failures >= 5:
                self.logger.info(
                    f"Gateway {gateway}: ICMP nach {icmp_failures} Versuchen stumm (NIC Up + IPv4 vorhanden) – pruefe ARP/TCP-Fallback..."
                )
                fb_ok, fb_reason = self._run_gateway_fallback_check(gateway, active_nic)
                if fb_ok:
                    self.logger.ok(
                        f"Physisches Standard-Gateway {gateway} via Fallback verifiziert ({fb_reason})."
                    )
                    return True, gateway
                self.logger.warn(f"Gateway-Fallback ({gateway}): {fb_reason}.")
                break

            self.logger.info(
                f"Gateway {gateway} antwortet noch nicht (Versuch {icmp_failures}/5) – warte 1s..."
            )
            time.sleep(1.0)

        self.logger.error(
            f"Gateway-Stabilitätstest fehlgeschlagen (Gateway: {gateway or 'nicht ermittelt'})."
        )
        return False, gateway

    # ------------------------------------------------------------------
    # STUFE 5: INTEGRIERTE WIREGUARD-STEUERUNG
    # ------------------------------------------------------------------

    @staticmethod
    def parse_wg_conf(conf_path: Path) -> Tuple[Optional[int], str, str]:
        """Liest ausschließlich MTU, DNS und Endpoint aus einer Klartext-.conf (niemals Schlüssel!)."""
        mtu: Optional[int] = None
        dns = ""
        endpoint = ""
        try:
            if not conf_path or not conf_path.exists() or not conf_path.is_file():
                return mtu, dns, endpoint
            text = conf_path.read_text(encoding="utf-8", errors="replace")
            for raw_line in text.splitlines():
                line = raw_line.split("#", 1)[0].strip()
                if not line or "=" not in line:
                    continue
                key, val = [part.strip() for part in line.split("=", 1)]
                k_low = key.lower()
                if k_low == "mtu":
                    try:
                        parsed_mtu = int(val)
                        if 576 <= parsed_mtu <= 9000:
                            mtu = parsed_mtu
                    except ValueError:
                        pass
                elif k_low == "dns":
                    dns = val
                elif k_low == "endpoint":
                    endpoint = val
        except Exception:
            pass
        return mtu, dns, endpoint

    def get_official_conf_dirs(self) -> List[Path]:
        """Liefert die offiziellen Konfigurationsordner von WireGuard für Windows."""
        return [base / "WireGuard" / "Data" / "Configurations" for base in get_program_files_dirs()]

    def discover_tunnels_with_status(self) -> Tuple[List[TunnelInfo], bool]:
        """
        Erkennt installierte WireGuardTunnel$*-Dienste, live aktive Wintun-Adapter (inkl. Live-MTU)
        sowie offizielle (.conf.dpapi/.conf) und lokale Profile.
        Gibt (tunnels, restricted) zurück und stürzt bei fehlenden Adminrechten niemals ab.
        """
        found: Dict[str, TunnelInfo] = {}
        restricted = False
        official_dirs = {str(d).casefold() for d in self.get_official_conf_dirs()}

        if is_windows():
            ps_svc = r"""
$svcs = Get-CimInstance Win32_Service -Filter "Name LIKE 'WireGuardTunnel$%'" -ErrorAction SilentlyContinue
$svcList = @()
if ($svcs) {
    foreach ($s in $svcs) {
        $svcList += [PSCustomObject]@{
            Name      = [string]$s.Name
            State     = [string]$s.State
            StartMode = [string]$s.StartMode
            PathName  = [string]$s.PathName
        }
    }
}
$wintunList = @()
$nics = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object {
    $_.InterfaceDescription -match 'WireGuard|Wintun'
}
foreach ($n in $nics) {
    $ipIf = Get-NetIPInterface -InterfaceIndex $n.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $wintunList += [PSCustomObject]@{
        Name    = [string]$n.Name
        IsUp    = ($n.Status -eq 'Up')
        LiveMtu = if ($ipIf -and $ipIf.NlMtu) { [int]$ipIf.NlMtu } else { $null }
    }
}
[PSCustomObject]@{
    Services = $svcList
    Wintun   = $wintunList
} | ConvertTo-Json -Depth 4 -Compress
"""
            rc, out, err = run_powershell(ps_svc, timeout=15)
            if rc != 0 and re.search(r"Access is denied|Zugriff verweigert|Unauthorized", err or "", re.I):
                restricted = True
            elif rc == 0 and out:
                try:
                    parsed = json.loads(out)
                    # Abwärtskompatibel: falls Mock/ältere Antwort direkt eine Liste liefert
                    if isinstance(parsed, list):
                        svc_items = parsed
                        wintun_items: List[Dict[str, Any]] = []
                    elif isinstance(parsed, dict):
                        raw_svcs = parsed.get("Services", [])
                        svc_items = [raw_svcs] if isinstance(raw_svcs, dict) else (raw_svcs or [])
                        raw_wt = parsed.get("Wintun", [])
                        wintun_items = [raw_wt] if isinstance(raw_wt, dict) else (raw_wt or [])
                    else:
                        svc_items = []
                        wintun_items = []

                    for item in svc_items:
                        svc_name = str(item.get("Name", ""))
                        if svc_name.startswith("WireGuardTunnel$"):
                            t_name = svc_name.split("$", 1)[1]
                            path_name = str(item.get("PathName", "") or "")
                            is_off = "wireguard\\data\\configurations" in path_name.casefold()
                            found[t_name] = TunnelInfo(
                                name=t_name,
                                service_name=svc_name,
                                service_exists=True,
                                service_status=str(item.get("State", "Unknown")),
                                start_type=str(item.get("StartMode", "Unknown")),
                                is_official=is_off,
                            )

                    for wt in wintun_items:
                        t_name = str(wt.get("Name", "")).strip()
                        if not t_name:
                            continue
                        info = found.setdefault(
                            t_name,
                            TunnelInfo(name=t_name, service_name=f"WireGuardTunnel${t_name}"),
                        )
                        info.wintun_up = bool(wt.get("IsUp", False))
                        raw_mtu = wt.get("LiveMtu")
                        if isinstance(raw_mtu, int) and 576 <= raw_mtu <= 9000:
                            info.live_mtu = raw_mtu
                except Exception:
                    pass

        for directory in self.get_conf_search_dirs():
            if not directory.exists():
                continue
            dir_is_official = str(directory).casefold() in official_dirs
            try:
                for entry in directory.iterdir():
                    if not entry.is_file():
                        continue
                    fname = entry.name
                    if fname.endswith(".example.conf"):
                        continue
                    if fname.endswith(".conf.dpapi"):
                        t_name = fname[: -len(".conf.dpapi")]
                        info = found.setdefault(
                            t_name,
                            TunnelInfo(name=t_name, service_name=f"WireGuardTunnel${t_name}"),
                        )
                        if dir_is_official:
                            info.is_official = True
                            info.official_conf_path = entry
                        if info.conf_path is None:
                            info.conf_path = entry
                            info.is_dpapi = True
                    elif fname.endswith(".conf"):
                        t_name = fname[: -len(".conf")]
                        info = found.setdefault(
                            t_name,
                            TunnelInfo(name=t_name, service_name=f"WireGuardTunnel${t_name}"),
                        )
                        if dir_is_official:
                            info.is_official = True
                            if info.official_conf_path is None:
                                info.official_conf_path = entry
                        if info.conf_path is None or info.is_dpapi:
                            info.conf_path = entry
                            info.is_dpapi = False
                            mtu, dns, endpoint = self.parse_wg_conf(entry)
                            info.mtu = mtu
                            info.dns = dns
                            info.endpoint = endpoint
            except PermissionError:
                restricted = True
            except Exception:
                pass

        tunnels = sorted(found.values(), key=lambda x: x.name.lower())
        self.state.tunnels = tunnels
        return tunnels, restricted

    def discover_tunnels(self) -> List[TunnelInfo]:
        tunnels, _ = self.discover_tunnels_with_status()
        return tunnels

    def get_managed_tunnels(self) -> List[str]:
        raw = self.config.get("managed_tunnels", [])
        return [str(x).strip() for x in raw if str(x).strip()] if isinstance(raw, list) else []

    def get_ignored_tunnels(self) -> List[str]:
        raw = self.config.get("ignored_tunnels", [])
        return [str(x).strip() for x in raw if str(x).strip()] if isinstance(raw, list) else []

    def mark_tunnel_managed(self, tunnel_name: str) -> None:
        clean = (tunnel_name or "").strip()
        if not clean:
            return
        managed = self.get_managed_tunnels()
        if all(m.casefold() != clean.casefold() for m in managed):
            managed.append(clean)
            self.config.set("managed_tunnels", managed)

    def is_tunnel_external_unmanaged(self, tunnel_name: str) -> bool:
        return is_external_third_party_vpn(
            tunnel_name,
            managed_tunnels=self.get_managed_tunnels(),
            ignored_tunnels=self.get_ignored_tunnels(),
        )

    def _warn_external_tunnel_once(self, tunnel_name: str, context: str) -> None:
        key = f"{context}:{tunnel_name.casefold()}"
        if key not in self._warned_external_tunnels:
            self._warned_external_tunnels.add(key)
            self.logger.warn(
                f"[{context}] Fremd-VPN-Dienst '{tunnel_name}' erkannt – wird von NetMax Pro NICHT automatisch beendet "
                "oder umgeschrieben (zum manuellen Verwalten bitte explizit im Dropdown auswaehlen)."
            )

    def get_selected_tunnel(self) -> Optional[TunnelInfo]:
        tunnels = self.discover_tunnels()
        if not tunnels:
            return None
        saved = str(self.config.get("selected_tunnel", "")).strip()
        chosen = select_active_or_preferred_tunnel(
            tunnels,
            saved_name=saved,
            managed_tunnels=self.get_managed_tunnels(),
            ignored_tunnels=self.get_ignored_tunnels(),
        )
        if chosen and chosen.name != saved:
            self.config.set("selected_tunnel", chosen.name)
            if is_tunnel_active(chosen) and saved:
                self.logger.info(
                    f"Aktiver WireGuard-Tunnel '{chosen.name}' live erkannt – Steuerung automatisch synchronisiert."
                )
        return chosen

    def get_interface_mtu(self, tunnel_name: str) -> Optional[int]:
        """Liest die aktuelle Live-IPv4-MTU des aktiven WireGuard-/Wintun-Interfaces."""
        if not is_windows():
            return None
        ps = f"""
$if = Get-NetIPInterface -InterfaceAlias {ps_quote(tunnel_name)} -AddressFamily IPv4 -ErrorAction SilentlyContinue
if ($if -and $if.NlMtu) {{ Write-Output ([int]$if.NlMtu) }}
"""
        rc, out, _ = run_powershell(ps, timeout=10)
        if rc == 0 and out.strip().isdigit():
            val = int(out.strip())
            if 576 <= val <= 9000:
                return val
        return None

    def get_target_mtu(self) -> int:
        """Liefert die konfigurierte Ziel-MTU (Standard 1360, strikt >= RFC-Minimum 1280 B)."""
        try:
            val = int(self.config.get("target_mtu", WG_MTU_CABLE_DEFAULT))
            if val < WG_MTU_MIN_FLOOR:
                return WG_MTU_MIN_FLOOR
            if val <= 1440:
                return val
        except (TypeError, ValueError):
            pass
        return WG_MTU_CABLE_DEFAULT

    def apply_live_interface_mtu(self, tunnel_name: str, target_mtu: Optional[int] = None) -> Tuple[bool, str]:
        """
        Setzt MTU live am aktiven Wintun-Interface via netsh (funktioniert sowohl für
        Klartext-.conf als auch für offizielle DPAPI-verschlüsselte WireGuard-Profile).
        """
        mtu_val = self.get_target_mtu() if target_mtu is None else int(target_mtu)
        if not is_windows():
            return False, "Live-Interface-MTU nur unter Windows verfügbar."
        current = self.get_interface_mtu(tunnel_name)
        if current == mtu_val:
            return True, f"Live-Interface-MTU für '{tunnel_name}' ist bereits optimal ({mtu_val})."

        netsh_exe = find_system_tool("netsh.exe")
        cmd = [
            str(netsh_exe) if netsh_exe else "netsh.exe",
            "interface",
            "ipv4",
            "set",
            "subinterface",
            tunnel_name,
            f"mtu={mtu_val}",
            "store=active",
        ]
        rc, out, err = run_cmd(cmd, timeout=12)
        if rc == 0:
            return True, f"Live-Interface-MTU für '{tunnel_name}' auf {mtu_val} gesetzt (vorher: {current or 'Standard'})."
        return False, f"Live-MTU-Anpassung für '{tunnel_name}' fehlgeschlagen: {err or out}"

    def optimize_mtu_1360(self, tunnel: TunnelInfo, target_mtu: Optional[int] = None) -> Tuple[bool, str]:
        """
        Prüft und setzt die Ziel-MTU (Standard 1360 oder wissenschaftlich gemessene MTU).
        Bei Klartext-.conf wird die Datei (mit Backup) angepasst; bei offiziellen .conf.dpapi-Profilen
        wird die MTU live direkt am aktiven Wintun-Interface angewendet.
        """
        mtu_val = self.get_target_mtu() if target_mtu is None else int(target_mtu)
        if not tunnel.conf_path or not tunnel.conf_path.exists() or tunnel.is_dpapi or tunnel.conf_path.name.endswith(".dpapi"):
            if is_tunnel_active(tunnel):
                ok_live, msg_live = self.apply_live_interface_mtu(tunnel.name, mtu_val)
                if ok_live:
                    tunnel.live_mtu = mtu_val
                return ok_live, msg_live
            return (
                False,
                f"Offizielles DPAPI-Profil (.conf.dpapi): MTU {mtu_val} wird automatisch live angewendet, sobald der Tunnel aktiv ist.",
            )

        try:
            original = tunnel.conf_path.read_text(encoding="utf-8", errors="replace")
            lines = original.splitlines()
            new_lines: List[str] = []
            in_interface = False
            mtu_found = False
            changed = False

            for line in lines:
                stripped = line.strip()
                if stripped.startswith("[") and stripped.endswith("]"):
                    if in_interface and not mtu_found:
                        new_lines.append(f"MTU = {mtu_val}")
                        mtu_found = True
                        changed = True
                    in_interface = stripped.lower() == "[interface]"
                    new_lines.append(line)
                    continue

                if in_interface and re.match(r"^\s*MTU\s*=", line, re.IGNORECASE):
                    mtu_found = True
                    m = re.search(r"=\s*(\d+)", line)
                    if m and int(m.group(1)) == mtu_val:
                        new_lines.append(line)
                    else:
                        new_lines.append(f"MTU = {mtu_val}")
                        changed = True
                else:
                    new_lines.append(line)

            if in_interface and not mtu_found:
                new_lines.append(f"MTU = {mtu_val}")
                changed = True

            if not changed:
                tunnel.mtu = mtu_val
                if is_tunnel_active(tunnel):
                    self.apply_live_interface_mtu(tunnel.name, mtu_val)
                    tunnel.live_mtu = mtu_val
                return True, f"MTU ist bereits optimal auf {mtu_val} gesetzt."

            b_ok, bdir = self.ensure_backup_dir()
            backup_path = (
                bdir / f"{tunnel.name}.conf.bak"
                if b_ok
                else tunnel.conf_path.with_suffix(".conf.bak")
            )
            if not backup_path.exists():
                shutil.copy2(tunnel.conf_path, backup_path)
            tunnel.conf_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            tunnel.mtu = mtu_val
            if is_tunnel_active(tunnel):
                self.apply_live_interface_mtu(tunnel.name, mtu_val)
                tunnel.live_mtu = mtu_val
            return True, f"MTU erfolgreich auf {mtu_val} optimiert (Backup: {backup_path.name})."
        except Exception as exc:
            return False, f"MTU-Optimierung fehlgeschlagen: {exc}"

    def analyze_wireguard_config(
        self,
        conf_path: Optional[Path] = None,
        tunnel: Optional[TunnelInfo] = None,
        force_ipv6_reserve: bool = True,
    ) -> ScientificAnalysisReport:
        """
        Führt eine vollständige wissenschaftliche Analyse (PMTUD, Protokoll-Overhead,
        Endpoint-Latenz/Jitter, DNS-/Leak-Check & Sicherheits-Audit) durch.
        """
        selected_tunnel = tunnel or self.get_selected_tunnel()
        active_conf_path = conf_path
        is_dpapi_only = False
        tunnel_name = selected_tunnel.name if selected_tunnel else ""
        live_mtu = selected_tunnel.live_mtu if selected_tunnel else None

        if active_conf_path is None and selected_tunnel is not None:
            if selected_tunnel.conf_path and selected_tunnel.conf_path.exists() and not selected_tunnel.is_dpapi:
                active_conf_path = selected_tunnel.conf_path
            else:
                is_dpapi_only = True

        conf_text = ""
        if active_conf_path and active_conf_path.exists() and not active_conf_path.name.endswith(".dpapi"):
            try:
                conf_text = active_conf_path.read_text(encoding="utf-8", errors="replace")
                if not tunnel_name:
                    tunnel_name = active_conf_path.stem
            except Exception as exc:
                self.logger.warn(f"[Optimizer] Konnte .conf nicht lesen: {exc}")
                is_dpapi_only = True
        else:
            is_dpapi_only = True

        model = parse_wg_conf_full(conf_text, active_conf_path) if conf_text else None
        source_label = (
            active_conf_path.name
            if active_conf_path
            else (f"{tunnel_name} (offizielles .conf.dpapi)" if tunnel_name else "Aktiver Anschluss (ohne .conf)")
        )

        self.logger.info(f"=== WISSENSCHAFTLICHE WIREGUARD-ANALYSE: {source_label} ===")

        target_host = ""
        if model and model.endpoint_host:
            target_host = model.endpoint_host
        elif selected_tunnel and selected_tunnel.endpoint:
            target_host, _, _ = split_endpoint_host_port(selected_tunnel.endpoint)
        if not target_host:
            target_host = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")

        ipv6_outer = bool(model and model.endpoint_is_ipv6)
        dual_stack_inside = bool(force_ipv6_reserve or (model and model.has_ipv6_inside))

        # Pruefen, ob aktuell ein WireGuard-Tunnel aktiv ist (Anti-Abwaertsspirale)
        active_tunnels = [t for t in (self.state.tunnels or []) if is_tunnel_active(t)]
        if not active_tunnels and selected_tunnel and is_tunnel_active(selected_tunnel):
            active_tunnels = [selected_tunnel]
        tunnel_currently_active = bool(active_tunnels)
        active_tun_mtu = live_mtu
        if active_tun_mtu is None and active_tunnels:
            active_tun_mtu = active_tunnels[0].live_mtu or active_tunnels[0].mtu

        phys_source_ip = ""
        if tunnel_currently_active and is_windows():
            phys_nic = self.detect_physical_nic()
            phys_source_ip = self._get_physical_ipv4_address(phys_nic)
            self.logger.info(
                f"[PMTUD] Aktiver VPN-Tunnel erkannt (Live-MTU: {active_tun_mtu or 'Standard'}) – "
                "Anti-Abwaertsspirale aktiv (kein doppelter 80-B-Abzug, RFC-Minimum >= 1280 B)."
            )

        self.logger.info(
            f"[PMTUD] Starte binäre Don't-Fragment-Suche zu '{target_host}' "
            f"({PMTUD_MIN_PAYLOAD}–{PMTUD_MAX_PAYLOAD} B Payload)..."
        )
        pmtud = measure_path_mtu_binary_search(
            target_host=target_host,
            ipv6_outer=ipv6_outer,
            dual_stack_inside=dual_stack_inside,
            tunnel_active=tunnel_currently_active,
            active_tunnel_mtu=active_tun_mtu,
            source_ip=phys_source_ip,
        )
        if pmtud.used_fallback and pmtud.target_host != target_host:
            self.logger.info(
                f"[PMTUD] Endpoint '{target_host}' blockiert ICMP-DF – Messung sauber über Fallback '{pmtud.target_host}' durchgeführt."
            )
        self.logger.ok(f"[PMTUD] {pmtud.formula_text} ({pmtud.probes_count} Sonden)")

        lat_target = pmtud.target_host or target_host
        self.logger.info(f"[Latenz] Messe RTT, Jitter & Paketverlust zu '{lat_target}' (4 Sonden)...")
        ep_latency = measure_latency_and_jitter(lat_target, count=4)
        if ep_latency.received > 0:
            self.logger.ok(
                f"[Latenz] {lat_target}: Min {ep_latency.min_ms} ms | Ø {ep_latency.avg_ms} ms | "
                f"Max {ep_latency.max_ms} ms | Jitter {ep_latency.jitter_ms} ms | Verlust {ep_latency.loss_pct} %"
            )
        else:
            self.logger.warn(f"[Latenz] Keine ICMP-Antwort von '{lat_target}' (Verlust 100 %).")

        tunnel_mode = "Unbekannt"
        if model and model.allowed_ips:
            if "0.0.0.0/0" in model.allowed_ips and "::/0" in model.allowed_ips:
                tunnel_mode = "Full-Tunnel (IPv4 + IPv6)"
            elif "0.0.0.0/0" in model.allowed_ips:
                tunnel_mode = "Full-Tunnel (IPv4)"
            else:
                tunnel_mode = "Split-Tunnel"

        dns_servers = model.dns_servers if model else []
        dns_checks, dns_leak_warning = evaluate_dns_and_leaks(dns_servers, tunnel_mode)
        if dns_servers:
            self.logger.info(f"[DNS] Geprüft: {', '.join(dns_servers)} -> {dns_leak_warning}")

        report = build_scientific_report(
            source_label=source_label,
            conf_text=conf_text,
            conf_path=active_conf_path,
            tunnel_name=tunnel_name,
            is_dpapi_only=is_dpapi_only,
            live_mtu=live_mtu,
            pmtud=pmtud,
            endpoint_latency=ep_latency,
            dns_checks=dns_checks,
            dns_leak_warning=dns_leak_warning,
        )
        self.logger.ok(
            f"[Audit] Qualitäts-Score: {report.quality_score}/100 | "
            f"Empfohlene MTU: {report.recommended_mtu} B | {report.fragmentation_status}"
        )
        return report

    def apply_scientific_optimization(self, report: ScientificAnalysisReport) -> Tuple[bool, str]:
        """
        Erstellt automatisch ein Backup (<name>.conf.bak), wendet die wissenschaftlich ermittelte
        Konfiguration (MTU >= 1280 B, PersistentKeepalive, ggf. DNS-Bereinigung) an, speichert die neue
        Ziel-MTU für den Auto-Sync und synchronisiert den Tunnel kontrolliert neu.
        """
        if not self.op_lock.acquire(blocking=False, op_name="optimizer"):
            return False, "Ein anderer Vorgang läuft bereits – bitte kurz warten."
        try:
            with self.event_horizon.maintenance_lock("Wissenschaftlicher Optimizer"):
                safe_rec_mtu = max(WG_MTU_MIN_FLOOR, min(1440, int(report.recommended_mtu)))
                self.config.set("target_mtu", safe_rec_mtu)
                self.config.set("mtu_optimize_1360", True)

                backup_created_msg = ""
                if report.conf_path and report.conf_path.exists() and not report.is_dpapi_only and report.raw_optimized_conf:
                    bak_sibling = report.conf_path.with_name(f"{report.conf_path.name}.bak")
                    shutil.copy2(report.conf_path, bak_sibling)
                    b_ok, bdir = self.ensure_backup_dir()
                    if b_ok:
                        ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                        try:
                            shutil.copy2(report.conf_path, bdir / f"{report.conf_path.stem}_{ts_tag}.conf.bak")
                        except Exception:
                            pass
                    tmp_path = report.conf_path.with_suffix(".conf.tmp")
                    tmp_path.write_text(report.raw_optimized_conf, encoding="utf-8")
                    tmp_path.replace(report.conf_path)
                    backup_created_msg = f"Backup: {bak_sibling.name}"
                    self.logger.ok(
                        f"[Optimizer] Optimierte Konfiguration geschrieben ({report.conf_path.name}, "
                        f"MTU={safe_rec_mtu}, Keepalive={report.recommended_keepalive}s, {backup_created_msg})."
                    )

                target_tunnel = report.tunnel_name or str(self.config.get("selected_tunnel") or "").strip()
                tunnels = self.discover_tunnels()
                matched = next((t for t in tunnels if t.name == target_tunnel), None)

                if matched and is_windows() and is_admin():
                    if report.is_dpapi_only:
                        if is_tunnel_active(matched):
                            ok_live, msg_live = self.apply_live_interface_mtu(matched.name, safe_rec_mtu)
                            if ok_live:
                                matched.live_mtu = safe_rec_mtu
                                self.logger.ok(f"[Optimizer] {msg_live}")
                                return True, f"Wissenschaftliche Live-MTU {safe_rec_mtu} B auf '{matched.name}' angewendet."
                            return False, msg_live
                        self.logger.info(
                            f"[Optimizer] Ziel-MTU {safe_rec_mtu} B gespeichert – wird beim nächsten Tunnel-Start live angewendet."
                        )
                        return True, f"Ziel-MTU {safe_rec_mtu} B für '{matched.name}' gespeichert."

                    self.logger.info(f"[Optimizer] Synchronisiere WireGuard-Tunnel '{matched.name}' mit neuer Konfiguration...")
                    restarted = self.start_or_restart_tunnel(matched.name, force_restart=True)
                    if restarted:
                        return (
                            True,
                            f"Optimierung angewendet ({backup_created_msg}, MTU {safe_rec_mtu} B) und Tunnel '{matched.name}' neu synchronisiert.",
                        )
                    return (
                        True,
                        f"Konfiguration optimiert ({backup_created_msg}, MTU {safe_rec_mtu} B). Tunnel-Ping bitte im Log prüfen.",
                    )

                if backup_created_msg:
                    return (
                        True,
                        f"Datei erfolgreich optimiert ({backup_created_msg}, MTU {safe_rec_mtu} B, Keepalive {report.recommended_keepalive}s).",
                    )
                return True, f"Ziel-MTU {safe_rec_mtu} B im Auto-Sync gespeichert."
        except Exception as exc:
            self.logger.error(f"[Optimizer] Fehler beim Anwenden: {exc}")
            return False, f"Anwenden fehlgeschlagen: {exc}"
        finally:
            self.op_lock.release()

    def import_wireguard_profile(self, source_conf: Path) -> Tuple[bool, str]:
        """Importiert eine .conf lokal im Benutzerprofil, optimiert optional MTU=1360 und registriert den Dienst."""
        if not source_conf.exists() or source_conf.suffix.lower() != ".conf":
            return False, "Bitte eine gültige WireGuard .conf-Datei auswählen."

        try:
            LOCAL_PROFILES_DIR.mkdir(parents=True, exist_ok=True)
            safe_stem = re.sub(r"[^A-Za-z0-9_\-]", "_", source_conf.stem)[:32] or "wg_tunnel"
            dest_conf = LOCAL_PROFILES_DIR / f"{safe_stem}.conf"
            shutil.copy2(source_conf, dest_conf)

            info = TunnelInfo(
                name=safe_stem,
                service_name=f"WireGuardTunnel${safe_stem}",
                conf_path=dest_conf,
                is_dpapi=False,
            )
            if self.config.get("mtu_optimize_1360", True):
                _, msg_mtu = self.optimize_mtu_1360(info)
                self.logger.info(f"Profil-Import MTU-Check: {msg_mtu}")

            wg_exe = self.find_wireguard_exe()
            if not wg_exe or not wg_exe.exists():
                self.config.set("selected_tunnel", safe_stem)
                return (
                    False,
                    "Profil lokal gespeichert, aber wireguard.exe wurde nicht gefunden. Bitte WireGuard installieren oder Pfad im System-Scan wählen.",
                )

            self.stop_conflicting_tunnels(keep_tunnel_name=safe_stem)
            run_cmd([str(wg_exe), "/uninstalltunnelservice", safe_stem], timeout=20)
            time.sleep(0.8)
            rc, out, err = run_cmd([str(wg_exe), "/installtunnelservice", str(dest_conf)], timeout=25)
            if rc != 0:
                return False, f"Tunnel-Dienst-Installation fehlgeschlagen: {err or out}"

            self.ensure_tunnel_manual_startup(safe_stem)
            self.mark_tunnel_managed(safe_stem)
            self.config.set("selected_tunnel", safe_stem)
            self.discover_tunnels()
            return True, f"Profil '{safe_stem}' erfolgreich importiert (Dienst auf Manual)."
        except Exception as exc:
            return False, f"Import-Fehler: {exc}"

    def ensure_tunnel_manual_startup(self, tunnel_name: str) -> bool:
        svc = f"WireGuardTunnel${tunnel_name}"
        rc, _, err = run_cmd(["sc.exe", "config", svc, "start=", "demand"], timeout=15)
        if rc == 0:
            self.logger.ok(f"Dienst '{svc}' auf Starttyp 'Manual' (demand) gesichert.")
            return True
        self.logger.warn(f"Konnte Starttyp für '{svc}' nicht auf Manual setzen: {err}")
        return False

    def stop_conflicting_tunnels(self, keep_tunnel_name: str) -> List[str]:
        """
        Beendet konkurrierende laufende WireGuardTunnel$*-Dienste sauber, bevor ein anderer
        Tunnel gestartet wird.
        WICHTIG (Profil-Isolation): Fremd-VPN-Dienste (z. B. mbvpn*, ignored_tunnels) werden
        NIEMALS automatisch getoetet oder deinstalliert – stattdessen erfolgt eine klare Warnung.
        """
        stopped: List[str] = []
        tunnels = self.discover_tunnels()
        wg_exe = self.find_wireguard_exe()

        for t in tunnels:
            if t.name == keep_tunnel_name:
                continue
            if not is_tunnel_active(t):
                continue
            if self.is_tunnel_external_unmanaged(t.name):
                self._warn_external_tunnel_once(t.name, "Konflikt-Schutz")
                continue
            self.logger.info(
                f"Konflikt-Schutz: Beende anderen laufenden WireGuard-Tunnel '{t.name}' automatisch..."
            )
            ok = False
            if wg_exe and wg_exe.exists():
                rc_u, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", t.name], timeout=20)
                if rc_u == 0:
                    ok = True
            if not ok:
                ps_stop = f"""
$s = Get-Service -Name {ps_quote(t.service_name)} -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Stopped') {{
    Stop-Service -Name {ps_quote(t.service_name)} -Force -ErrorAction SilentlyContinue
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(10))
}}
"""
                run_powershell(ps_stop, timeout=20)
            stopped.append(t.name)

        if stopped:
            time.sleep(0.8)
        return stopped

    def stop_tunnel(self, tunnel_name: str) -> bool:
        if not self.op_lock.acquire(blocking=False, op_name=f"stop_tunnel:{tunnel_name}"):
            self.logger.warn("Ein Vorgang läuft bereits – Stop-Anfrage übersprungen.")
            return False
        try:
            with self.event_horizon.maintenance_lock(f"Tunnel-Stop ({tunnel_name})"):
                svc = f"WireGuardTunnel${tunnel_name}"
                tunnels = self.discover_tunnels()
                target = next((t for t in tunnels if t.name == tunnel_name), None)
                wg_exe = self.find_wireguard_exe()

                self.logger.info(f"Stoppe WireGuard-Tunnel '{tunnel_name}' (Official Service Sync)...")

                if target and (target.is_official or target.official_conf_path or target.is_dpapi) and wg_exe and wg_exe.exists():
                    rc_u, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=20)
                    if rc_u == 0:
                        self._last_synced_active_tunnel = ""
                        self.event_horizon.sync_wireguard_state(tunnel_active=False, tunnel_name=tunnel_name)
                        self.logger.ok(f"Offizieller WireGuard-Tunnel '{tunnel_name}' synchron gestoppt.")
                        self.state.wg_status = "WARN"
                        self.state.wg_label = f"Gestoppt ({tunnel_name})"
                        return True

                ps = f"""
$s = Get-Service -Name {ps_quote(svc)} -ErrorAction SilentlyContinue
if (-not $s) {{
    Write-Output 'SERVICE_NOT_FOUND'
    exit 0
}}
if ($s.Status -ne 'Stopped') {{
    Stop-Service -Name {ps_quote(svc)} -Force -ErrorAction Stop
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
}}
"""
                rc, out, err = run_powershell(ps, timeout=25)
                if rc == 0:
                    self._last_synced_active_tunnel = ""
                    self.event_horizon.sync_wireguard_state(tunnel_active=False, tunnel_name=tunnel_name)
                    if "SERVICE_NOT_FOUND" in (out or ""):
                        self.logger.info(f"WireGuard-Dienst '{svc}' existiert nicht mehr (bereits inaktiv).")
                    else:
                        self.logger.ok(f"WireGuard-Tunnel '{tunnel_name}' sauber gestoppt.")
                    self.state.wg_status = "WARN"
                    self.state.wg_label = f"Gestoppt ({tunnel_name})"
                    return True
                self.logger.error(f"Stoppen von '{tunnel_name}' fehlgeschlagen: {err}")
                return False
        finally:
            self.op_lock.release()

    def start_or_restart_tunnel(self, tunnel_name: str, force_restart: bool = False) -> bool:
        """
        Startet, übernimmt oder startet einen WireGuard-Tunnel konfliktfrei neu:
        - Zentral durch op_lock (RLock) & Event-Horizon maintenance_lock abgesichert.
        - Prueft Dienst- und Konfigurations-Existenz VOR jedem Get-Service/Start-Service (kein ObjectNotFound/CLIXML).
        - Beendet konkurrierende verwaltete Dienste, laesst Fremd-VPNs (z. B. mbvpn*) unberuehrt.
        - Wendet Ziel-MTU (>= 1280 B) anschließend live auf das aktive Wintun-Interface an.
        """
        if not self.op_lock.acquire(blocking=False, op_name=f"start_tunnel:{tunnel_name}"):
            self.logger.warn("Ein Vorgang läuft bereits – Tunnel-Start übersprungen (Race-Condition-Schutz).")
            return False
        try:
            with self.event_horizon.maintenance_lock(f"WireGuard Start ({tunnel_name})"):
                svc = f"WireGuardTunnel${tunnel_name}"
                self.stop_conflicting_tunnels(keep_tunnel_name=tunnel_name)

                tunnels = self.discover_tunnels()
                target = next((t for t in tunnels if t.name == tunnel_name), None)
                wg_exe = self.find_wireguard_exe()

                # 1. Nahtlose Übernahme eines bereits laufenden Tunnels (kein unnötiger Disconnect)
                target_mtu = self.get_target_mtu()
                if target and is_tunnel_active(target) and not force_restart:
                    self.logger.ok(
                        f"Laufender WireGuard-Tunnel '{tunnel_name}' automatisch übernommen (Official Service Sync)."
                    )
                    if self.config.get("mtu_optimize_1360", True):
                        ok_mtu, msg_mtu = self.apply_live_interface_mtu(tunnel_name, target_mtu)
                        if ok_mtu:
                            self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
                        else:
                            self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
                    if target.service_exists:
                        self.ensure_tunnel_manual_startup(tunnel_name)
                    self._last_synced_active_tunnel = tunnel_name
                    return self.verify_tunnel_connectivity(tunnel_name)

                # 2. Klartext-.conf vor Start auf Ziel-MTU prüfen (bei DPAPI erfolgt Live-Apply nach Start)
                if target and self.config.get("mtu_optimize_1360", True) and not target.is_dpapi and target.conf_path:
                    ok_mtu, msg_mtu = self.optimize_mtu_1360(target, target_mtu=target_mtu)
                    if ok_mtu:
                        self.logger.info(f"MTU-Check ({tunnel_name}): {msg_mtu}")
                    else:
                        self.logger.warn(f"MTU-Check ({tunnel_name}): {msg_mtu}")

                # 3. Offiziellen Pfad (Program Files\WireGuard\Data\Configurations\...) bevorzugen
                install_conf: Optional[Path] = None
                if target:
                    if target.official_conf_path and target.official_conf_path.exists():
                        install_conf = target.official_conf_path
                    elif target.conf_path and target.conf_path.exists():
                        install_conf = target.conf_path

                # Pflicht-Pruefung VOR Start-Service / Get-Service:
                # Existiert weder Windows-Dienst noch .conf/.conf.dpapi -> sauberer Abbruch ohne ObjectNotFound/CLIXML!
                service_exists_now = bool(target and target.service_exists)
                if not service_exists_now and install_conf is None:
                    self.logger.warn(
                        f"Dienst '{svc}' existiert nicht und fuer '{tunnel_name}' liegt keine .conf/.conf.dpapi vor – "
                        "Start sauber abgebrochen (bitte Profil pruefen oder in WireGuard neu importieren)."
                    )
                    self.state.wg_status = "WARN"
                    self.state.wg_label = f"Dienst fehlt ({tunnel_name})"
                    return False

                started_via_official_cli = False
                if wg_exe and wg_exe.exists() and install_conf:
                    use_official_reinstall = (
                        (target is not None and (target.is_official or target.official_conf_path is not None))
                        or (target is not None and not target.service_exists)
                    )
                    if use_official_reinstall:
                        if target and (target.service_exists or is_tunnel_active(target)):
                            self.logger.info(
                                f"Synchroner Neustart des offiziellen WireGuard-Dienstes '{tunnel_name}'..."
                            )
                            run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=20)
                            time.sleep(0.8)
                        else:
                            self.logger.info(
                                f"Aktiviere offiziellen WireGuard-Tunnel '{tunnel_name}' (Tray-Sync)..."
                            )
                        rc_inst, out_inst, err_inst = run_cmd(
                            [str(wg_exe), "/installtunnelservice", str(install_conf)],
                            timeout=25,
                        )
                        if rc_inst == 0:
                            started_via_official_cli = True
                            time.sleep(1.2)
                        else:
                            self.logger.warn(
                                f"wireguard.exe /installtunnelservice meldete Fehler ({err_inst or out_inst}) – nutze Dienst-Fallback."
                            )

                if not started_via_official_cli:
                    ps_start = f"""
$svcName = {ps_quote(svc)}
$s = Get-Service -Name $svcName -ErrorAction SilentlyContinue
if (-not $s) {{
    Write-Output 'SERVICE_NOT_FOUND'
    exit 0
}}
if ($s.Status -eq 'Running' -and {'$true' if force_restart else '$false'}) {{
    Stop-Service -Name $svcName -Force -ErrorAction Stop
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
    Start-Sleep -Milliseconds 700
}}
$s.Refresh()
if ($s.Status -ne 'Running') {{
    Start-Service -Name $svcName -ErrorAction Stop
    $s.WaitForStatus('Running', [TimeSpan]::FromSeconds(15))
}}
Write-Output 'SERVICE_STARTED'
"""
                    rc, out, err = run_powershell(ps_start, timeout=30)
                    if "SERVICE_NOT_FOUND" in (out or ""):
                        self.logger.warn(
                            f"Windows-Dienst '{svc}' nicht gefunden – Start sauber abgebrochen (kein ObjectNotFound-Fehler)."
                        )
                        self.state.wg_status = "WARN"
                        self.state.wg_label = f"Dienst fehlt ({tunnel_name})"
                        return False
                    if rc != 0:
                        self.logger.error(f"Start/Neustart von '{svc}' fehlgeschlagen: {err}")
                        self.state.wg_status = "ERR"
                        self.state.wg_label = f"Fehler ({tunnel_name})"
                        return False

                self.ensure_tunnel_manual_startup(tunnel_name)
                self.logger.ok(f"Dienst '{svc}' läuft – synchronisiere Interface-Tweaks & Konnektivität...")
                time.sleep(1.5)

                if self.config.get("mtu_optimize_1360", True):
                    ok_live, msg_live = self.apply_live_interface_mtu(tunnel_name, target_mtu)
                    if ok_live:
                        self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")
                    else:
                        self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")

                self._last_synced_active_tunnel = tunnel_name
                return self.verify_tunnel_connectivity(tunnel_name)
        finally:
            self.op_lock.release()

    def sync_external_tunnel_tweaks(self, tunnel: TunnelInfo) -> bool:
        """
        Erkennt, wenn ein verwalteter Tunnel extern über die originale WireGuard-App gestartet oder
        neu gestartet wurde, und wendet gewünschte NetMax-Interface-Optimierungen (Ziel-MTU) an.
        Fremd-VPNs (z. B. mbvpn*) und parallele laufende Operationen werden strikt respektiert.
        """
        if not is_tunnel_active(tunnel):
            return False
        if self.op_lock.is_locked_by_other_thread():
            return False
        if self.is_tunnel_external_unmanaged(tunnel.name):
            self._warn_external_tunnel_once(tunnel.name, "Auto-Sync")
            return False
        if not self.op_lock.acquire(blocking=False, op_name=f"auto_sync:{tunnel.name}"):
            return False
        try:
            reapplied = False
            externally_changed = self._last_synced_active_tunnel != tunnel.name
            target_mtu = self.get_target_mtu()

            if self.config.get("mtu_optimize_1360", True) and is_windows() and is_admin():
                live_mtu = tunnel.live_mtu if tunnel.live_mtu is not None else self.get_interface_mtu(tunnel.name)
                if live_mtu is not None and live_mtu != target_mtu:
                    ok_mtu, msg_mtu = self.apply_live_interface_mtu(tunnel.name, target_mtu)
                    if ok_mtu:
                        tunnel.live_mtu = target_mtu
                        reapplied = True
                        self.logger.ok(
                            f"[Auto-Sync] Externer WireGuard-Start erkannt ({tunnel.name}, MTU war {live_mtu}) -> {msg_mtu}"
                        )
                    else:
                        self.logger.warn(f"[Auto-Sync] Konnte Live-MTU nicht nachziehen: {msg_mtu}")
                elif live_mtu == target_mtu:
                    tunnel.live_mtu = target_mtu

            if externally_changed:
                self._last_synced_active_tunnel = tunnel.name
                self.logger.info(
                    f"[Auto-Sync] NetMax Pro greift aktiv auf laufenden WireGuard-Tunnel '{tunnel.name}' "
                    f"(MTU: {tunnel.live_mtu or tunnel.mtu or 'Standard'})."
                )

            return reapplied
        finally:
            self.op_lock.release()

    @staticmethod
    def _parse_latest_handshake_timestamp(stdout: str, tunnel_filter: Optional[str] = None) -> int:
        """Parst den neuesten Unix-Timestamp aus 'wg.exe show <tunnel|all> latest-handshakes'."""
        latest_ts = 0
        for line in (stdout or "").splitlines():
            parts = line.strip().split()
            if tunnel_filter is not None:
                # Format bei 'wg show all latest-handshakes': <interface> <pubkey> <timestamp>
                if len(parts) < 3 or parts[0].lower() != tunnel_filter.lower():
                    continue
                ts_raw = parts[-1]
            else:
                # Format bei 'wg show <tunnel> latest-handshakes': <pubkey> <timestamp>
                if len(parts) < 2:
                    continue
                ts_raw = parts[-1]
            try:
                ts = int(ts_raw)
                if ts > latest_ts:
                    latest_ts = ts
            except ValueError:
                pass
        return latest_ts

    def get_handshake_age(self, tunnel_name: str) -> str:
        wg_cli = self.find_wg_cli()
        if not wg_cli:
            return "wg.exe n/v"

        latest_ts = 0
        rc, out, _ = run_cmd([str(wg_cli), "show", tunnel_name, "latest-handshakes"], timeout=8)
        if rc == 0 and out:
            latest_ts = self._parse_latest_handshake_timestamp(out)
        else:
            # Fallback bei abweichender Groß-/Kleinschreibung des Tunnel-Interface-Namens
            rc_all, out_all, _ = run_cmd([str(wg_cli), "show", "all", "latest-handshakes"], timeout=8)
            if rc_all == 0 and out_all:
                latest_ts = self._parse_latest_handshake_timestamp(out_all, tunnel_filter=tunnel_name)

        if latest_ts <= 0:
            return "Kein Handshake"

        delta = max(0, int(time.time()) - latest_ts)
        if delta < 60:
            return f"vor {delta} s"
        if delta < 3600:
            return f"vor {delta // 60} m {delta % 60} s"
        return f"vor {delta // 3600} h {(delta % 3600) // 60} m"

    def _maybe_log_handshake_hint(self, ping_ok: bool, handshake_age: str) -> None:
        """Loggt einmalig einen beruhigenden Hinweis, wenn Tunnel & Ping laufen, aber 'Kein Handshake' anliegt."""
        if ping_ok and handshake_age == "Kein Handshake" and not self._handshake_hint_logged:
            self._handshake_hint_logged = True
            self.logger.info(
                "Hinweis: 'Kein Handshake' ist im eigenen Heimnetz (NAT-Loopback, z. B. direkt an der eigenen FRITZ!Box) "
                "völlig normal – für einen echten VPN-Test am besten kurz über ein fremdes Netz oder einen Handy-Hotspot testen."
            )

    def verify_tunnel_connectivity(self, tunnel_name: str) -> bool:
        ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
        ok = False
        latency: Optional[int] = None
        for _ in range(1, 5):
            ok, latency = icmp_ping(ping_target, timeout_ms=1500)
            if ok:
                break
            time.sleep(1.0)

        hs = self.get_handshake_age(tunnel_name)
        self.state.handshake_age = hs
        self.state.ping_ms = latency

        if ok:
            self.state.wg_status = "OK"
            self.state.wg_label = f"Verbunden ({tunnel_name} · {latency} ms)"
            self.logger.ok(
                f"WireGuard-Tunnel '{tunnel_name}' verifiziert: Ping {ping_target} = {latency} ms | Handshake: {hs}"
            )
            self._maybe_log_handshake_hint(True, hs)
            return True

        self.state.wg_status = "WARN"
        self.state.wg_label = f"Aktiv / Kein Ping ({tunnel_name})"
        self.logger.warn(
            f"Tunnel '{tunnel_name}' läuft, aber Ping zu {ping_target} fehlgeschlagen (Handshake: {hs})."
        )
        return False

    # ------------------------------------------------------------------
    # GEBÜNDELTE 5-STUFEN-BOOT-SEQUENZ (SERIALISIERT)
    # ------------------------------------------------------------------

    def run_full_boot_sequence(self, force_restart_vpn: bool = True) -> bool:
        if not self.op_lock.acquire(blocking=False, op_name="5_stage_boot"):
            self.logger.warn("Ein Vorgang läuft bereits – Anfrage übersprungen (Race-Condition-Schutz).")
            return False
        try:
            with self.event_horizon.maintenance_lock("5-Stufen-Sequenz"):
                self.logger.info("============================================================")
                self.logger.info("STARTE DETERMINISTISCHE 5-STUFEN-SEQUENZ (MAX POWER + VPN)")
                self.logger.info("============================================================")

                self.create_state_backup_snapshot()
                self.run_stage1_max_power()
                nic = self.run_stage2_nic_tuning()
                self.run_stage3_firewall()

                gw_ok, _ = self.run_stage4_gateway_test(nic)
                if not gw_ok:
                    self.logger.error(
                        "Stufe 5 (WireGuard) wird abgebrochen, da physisches Gateway nicht stabil antwortet."
                    )
                    self.state.wg_status = "ERR"
                    self.state.wg_label = "Gateway nicht bereit"
                    return False

                self.logger.info("=== STUFE 5: Integrierte WireGuard-Steuerung ===")
                tunnel = self.get_selected_tunnel()
                if not tunnel:
                    self.logger.warn(
                        "Kein WireGuard-Tunnel gefunden. Bitte .conf-Profil im Kontrollzentrum importieren."
                    )
                    self.state.wg_status = "WARN"
                    self.state.wg_label = "Kein Tunnel konfiguriert"
                    return False

                if tunnel.dns:
                    self.logger.info(f"Profil-DNS erkannt: {tunnel.dns}")
                wg_ok = self.start_or_restart_tunnel(tunnel.name, force_restart=force_restart_vpn)
                self.refresh_external_ip()
                self.logger.info("============================================================")
                self.logger.ok("5-STUFEN-SEQUENZ ABGESCHLOSSEN.")
                self.logger.info("============================================================")
                return wg_ok
        finally:
            self.op_lock.release()

    # ------------------------------------------------------------------
    # SAFE ROLLBACK / STANDARD WIEDERHERSTELLEN
    # ------------------------------------------------------------------

    def run_safe_rollback(self) -> bool:
        if not self.op_lock.acquire(blocking=False, op_name="safe_rollback"):
            self.logger.warn("Ein Vorgang läuft bereits – bitte kurz warten.")
            return False
        try:
            with self.event_horizon.maintenance_lock("Safe Rollback"):
                self.logger.info("=== SAFE ROLLBACK: Windows-Standardwerte wiederherstellen ===")

                restore_guid = str(self.config.get("backup_power_guid") or GUID_BALANCED)
                rc, _, _ = run_cmd(["powercfg.exe", "/setactive", restore_guid], timeout=10)
                if rc != 0:
                    run_cmd(["powercfg.exe", "/setactive", GUID_BALANCED], timeout=10)
                    restore_guid = GUID_BALANCED
                run_cmd(["powercfg.exe", "/setacvalueindex", "scheme_current", GUID_SUB_USB, GUID_USB_SUSPEND, "1"], timeout=10)
                run_cmd(["powercfg.exe", "/setdcvalueindex", "scheme_current", GUID_SUB_USB, GUID_USB_SUSPEND, "1"], timeout=10)
                run_cmd(["powercfg.exe", "/setacvalueindex", "scheme_current", GUID_SUB_PCIE, GUID_PCIE_ASPM, "2"], timeout=10)
                run_cmd(["powercfg.exe", "/setdcvalueindex", "scheme_current", GUID_SUB_PCIE, GUID_PCIE_ASPM, "2"], timeout=10)
                run_cmd(["powercfg.exe", "/setactive", "scheme_current"], timeout=10)
                _, restored_name = self.get_active_power_scheme()
                self.state.power_label = restored_name
                self.state.power_status = "WARN"
                self.logger.ok(f"Energieplan auf Standard zurückgesetzt: {restored_name} ({restore_guid}).")

                nic = self.detect_physical_nic()
                if nic:
                    nic_name = str(nic["Name"])
                    kw_array = ",".join(ps_quote(k) for k in NIC_POWER_KEYWORDS)
                    ps_restore_nic = f"""
$nicName = {ps_quote(nic_name)}
$keywords = @({kw_array})
$changed = 0
$props = Get-NetAdapterAdvancedProperty -Name $nicName -ErrorAction SilentlyContinue
foreach ($p in $props) {{
    if ($keywords -contains $p.RegistryKeyword) {{
        if (($p.RegistryValue -join ',') -eq '0') {{
            try {{
                Set-NetAdapterAdvancedProperty -Name $nicName -RegistryKeyword $p.RegistryKeyword -RegistryValue '1' -NoRestart -ErrorAction Stop
                $changed++
            }} catch {{}}
        }}
    }}
}}
if ($changed -gt 0) {{
    Restart-NetAdapter -Name $nicName -Confirm:$false -ErrorAction SilentlyContinue
}}
Write-Output $changed
"""
                    rc_n, out_n, _ = run_powershell(ps_restore_nic, timeout=35)
                    if rc_n == 0:
                        self.logger.ok(
                            f"NIC '{nic_name}' Standard-Stromsparwerte wiederhergestellt ({out_n or '0'} geändert)."
                        )

                netsh_exe = find_system_tool("netsh.exe")
                run_cmd(
                    [str(netsh_exe) if netsh_exe else "netsh.exe", "int", "tcp", "set", "global", "autotuninglevel=normal"],
                    timeout=10,
                )

                run_powershell(
                    f"Remove-NetFirewallRule -Name {ps_quote(FW_RULE_NAME)} -ErrorAction SilentlyContinue",
                    timeout=15,
                )
                self.logger.ok(f"Benutzerdefinierte Firewall-Regel '{FW_RULE_NAME}' entfernt (Localhost unberührt).")

                ps_restore_tel = r"""
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -Name 'AllowTelemetry' -ErrorAction SilentlyContinue
$s = Get-Service -Name 'DiagTrack' -ErrorAction SilentlyContinue
if ($s) {
    Set-Service -Name 'DiagTrack' -StartupType Automatic -ErrorAction SilentlyContinue
}
"""
                run_powershell(ps_restore_tel, timeout=15)
                self.logger.ok("Telemetrie-Richtlinie auf Windows-Standard zurückgesetzt.")

                try:
                    self.event_horizon.stop(restore_dns=True)
                    if self.event_horizon.recovery.has_active_backup():
                        _, dns_msg = self.event_horizon.recovery.restore_dns_from_backup()
                        self.logger.ok(f"Event Horizon DNS-Rollback: {dns_msg}")
                except Exception as eh_exc:
                    self.logger.warn(f"Event Horizon Rollback-Hinweis: {eh_exc}")

                self.logger.ok("Safe Rollback erfolgreich abgeschlossen. WireGuard-Profile blieben vollständig erhalten.")
                return True
        finally:
            self.op_lock.release()

    # ------------------------------------------------------------------
    # AUFGABENPLANUNG (AUTOSTART OHNE UAC-POPUP)
    # ------------------------------------------------------------------

    def is_autostart_enabled(self) -> bool:
        if not is_windows():
            self.state.autostart_enabled = False
            self.state.autostart_status = "WARN"
            return False
        ps = f"""
$t = Get-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -ErrorAction SilentlyContinue
if ($t) {{ Write-Output 'EXISTS' }} else {{ Write-Output 'NONE' }}
"""
        rc, out, _ = run_powershell(ps, timeout=15)
        enabled = rc == 0 and "EXISTS" in out
        self.state.autostart_enabled = enabled
        self.state.autostart_status = "OK" if enabled else "WARN"
        return enabled

    def set_autostart(self, enable: bool) -> Tuple[bool, str]:
        if not enable:
            ps_rm = f"Unregister-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Confirm:$false -ErrorAction SilentlyContinue"
            rc, _, err = run_powershell(ps_rm, timeout=15)
            if rc != 0:
                run_cmd(["schtasks.exe", "/Delete", "/TN", TASK_NAME, "/F"], timeout=15)
            self.is_autostart_enabled()
            if not self.state.autostart_enabled:
                self.logger.ok("Autostart-Aufgabe aus der Windows-Aufgabenplanung entfernt.")
                return True, "Autostart deaktiviert."
            return False, f"Entfernen fehlgeschlagen: {err}"

        if getattr(sys, "frozen", False):
            exe_path = str(Path(sys.executable).resolve())
            arguments = "--autostart --minimized"
        else:
            py_exe = Path(sys.executable).resolve()
            pyw_exe = py_exe.with_name("pythonw.exe")
            exe_path = str(pyw_exe if pyw_exe.exists() else py_exe)
            script_path = str(Path(__file__).resolve())
            arguments = f'"{script_path}" --autostart --minimized'

        ps_reg = f"""
$taskName = {ps_quote(TASK_NAME)}
$exePath  = {ps_quote(exe_path)}
$argsStr  = {ps_quote(arguments)}
$workDir  = {ps_quote(str(APP_DIR))}

$action    = New-ScheduledTaskAction -Execute $exePath -Argument $argsStr -WorkingDirectory $workDir
$trigger   = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
$principal = New-ScheduledTaskPrincipal -UserId $env:USERNAME -LogonType Interactive -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -MultipleInstances IgnoreNew `
    -RestartCount 2 `
    -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask `
    -TaskName $taskName `
    -Action $action `
    -Trigger $trigger `
    -Principal $principal `
    -Settings $settings `
    -Description 'Win11 NetMax Pro // WireGuard Unified Edition - Vollautomatischer Max-Power & VPN Start ohne UAC-Popup.' `
    -Force | Out-Null
"""
        rc, _, err = run_powershell(ps_reg, timeout=20)
        if rc == 0:
            self.is_autostart_enabled()
            self.logger.ok(
                f"Autostart-Aufgabe '{TASK_NAME}' (AtLogOn, RunLevel Highest, --autostart --minimized) registriert."
            )
            return True, "Autostart ohne UAC aktiviert."

        self.logger.error(f"Autostart-Registrierung fehlgeschlagen: {err}")
        return False, f"Fehler bei Aufgabenplanung: {err}"

    # ------------------------------------------------------------------
    # LIVE-TELEMETRIE & WATCHDOG
    # ------------------------------------------------------------------

    def refresh_external_ip(self) -> str:
        """Aktive, transparente externe IP-Prüfung mit neutralem User-Agent und 4s-Timeout."""
        for url in ("https://api.ipify.org", "https://icanhazip.com"):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": HTTP_USER_AGENT})
                with urllib.request.urlopen(req, timeout=4) as resp:
                    ip = resp.read().decode("utf-8", errors="ignore").strip()
                    if re.match(r"^[0-9a-fA-F.:]+$", ip):
                        self.state.external_ip = ip
                        return ip
            except Exception:
                continue
        return self.state.external_ip

    def refresh_telemetry(self) -> SystemState:
        """Aktualisiert Live-Status für Dashboard & System-Tray."""
        guid, p_name = self.get_active_power_scheme()
        self.state.power_label = p_name
        low_p = p_name.lower()
        if (
            guid == GUID_ULTIMATE_PERF
            or "ultimativ" in low_p
            or "ultimate" in low_p
            or "höchstleistung" in low_p
            or "high performance" in low_p
        ):
            self.state.power_status = "OK"
        else:
            self.state.power_status = "WARN"

        nic = self.detect_physical_nic()
        if nic:
            self.state.nic_status = "OK"
            self.state.nic_name = str(nic.get("Name", "LAN"))
            self.state.nic_speed = str(nic.get("LinkSpeed", "—"))
            if nic.get("Gateway"):
                self.state.nic_gateway = str(nic["Gateway"])
        else:
            self.state.nic_status = "ERR" if is_windows() else "WARN"
            self.state.nic_name = "Kein aktiver Adapter"
            self.state.nic_speed = "—"

        self.is_autostart_enabled()

        tunnel = self.get_selected_tunnel()
        if tunnel and is_tunnel_active(tunnel):
            if not self.op_lock.locked():
                self.sync_external_tunnel_tweaks(tunnel)
            ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
            ok, latency = icmp_ping(ping_target, timeout_ms=1200)
            self.state.ping_ms = latency
            self.state.handshake_age = self.get_handshake_age(tunnel.name)
            mtu_tag = f" · MTU {tunnel.live_mtu}" if tunnel.live_mtu else ""
            if ok:
                self.state.wg_status = "OK"
                self.state.wg_label = f"Sync aktiv ({tunnel.name} · {latency} ms{mtu_tag})"
                self._maybe_log_handshake_hint(True, self.state.handshake_age)
            else:
                self.state.wg_status = "WARN"
                self.state.wg_label = f"Aktiv / Kein Ping ({tunnel.name})"
            self.event_horizon.sync_wireguard_state(
                tunnel_active=True,
                tunnel_name=tunnel.name,
                tunnel_dns=tunnel.dns or "",
            )
        elif tunnel:
            self._last_synced_active_tunnel = ""
            self.state.wg_status = "WARN"
            self.state.wg_label = f"Gestoppt ({tunnel.name})"
            self.state.ping_ms = None
            self.state.handshake_age = "—"
            self.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name=tunnel.name,
                tunnel_dns=tunnel.dns or "",
            )
        else:
            self._last_synced_active_tunnel = ""
            self.state.wg_status = "WARN"
            self.state.wg_label = "Kein Tunnel"
            self.state.ping_ms = None
            self.state.handshake_age = "—"
            self.event_horizon.sync_wireguard_state(tunnel_active=False, tunnel_name="", tunnel_dns="")

        return self.state

    def watchdog_tick(self) -> None:
        """
        Prüft alle 30 Sekunden den aktiven verwalteten Tunnel, zieht externe Neustarts nach
        und führt bei Abbruch einen konfliktfreien Reconnect aus (strikter op_lock + maintenance_lock).
        """
        if not self.config.get("watchdog_enabled", True):
            return
        if self.op_lock.locked():
            return
        if not self.op_lock.acquire(blocking=False, op_name="watchdog"):
            return
        try:
            tunnel = self.get_selected_tunnel()
            if not tunnel or (not tunnel.service_exists and not tunnel.wintun_up and not tunnel.official_conf_path and not tunnel.conf_path):
                return
            if self.is_tunnel_external_unmanaged(tunnel.name):
                self._warn_external_tunnel_once(tunnel.name, "Watchdog")
                return

            ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
            service_running = is_tunnel_active(tunnel)
            if service_running:
                self.sync_external_tunnel_tweaks(tunnel)
            ping_ok, latency = icmp_ping(ping_target, timeout_ms=1500) if service_running else (False, None)
            self.state.ping_ms = latency

            if service_running and ping_ok:
                self._watchdog_failures = 0
                mtu_tag = f" · MTU {tunnel.live_mtu}" if tunnel.live_mtu else ""
                self.state.wg_status = "OK"
                self.state.wg_label = f"Sync aktiv ({tunnel.name} · {latency} ms{mtu_tag})"
                self.event_horizon.sync_wireguard_state(
                    tunnel_active=True,
                    tunnel_name=tunnel.name,
                    tunnel_dns=tunnel.dns or "",
                )
                return

            self.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name=tunnel.name,
                tunnel_dns=tunnel.dns or "",
            )
            self._watchdog_failures += 1
            self.logger.warn(
                f"[Watchdog] Verbindungsprüfung fehlgeschlagen ({self._watchdog_failures}/2) für '{tunnel.name}'."
            )
            if self._watchdog_failures < 2:
                return

            now = time.monotonic()
            if now - self._last_watchdog_restart < 45.0:
                self.logger.info("[Watchdog] Cooldown aktiv (45s) – warte vor nächstem Reconnect.")
                return

            self._last_watchdog_restart = now
            self._watchdog_failures = 0
            with self.event_horizon.maintenance_lock(f"Watchdog-Reconnect ({tunnel.name})"):
                self.logger.warn(f"[Watchdog] Starte Auto-Reconnect für WireGuard-Tunnel '{tunnel.name}'...")
                gw_ok, _ = self.run_stage4_gateway_test()
                if gw_ok:
                    self.start_or_restart_tunnel(tunnel.name, force_restart=True)
                else:
                    self.logger.warn("[Watchdog] Physisches Gateway offline – warte auf nächsten Zyklus.")
        finally:
            self.op_lock.release()


# ==============================================================================
# SYSTEM-TRAY-ICON (PYSTRAY + PILLOW)
# ==============================================================================

def create_tray_icon_image(status: str = "OK") -> Image.Image:
    """Erzeugt ein hochauflösendes 64x64 Status-Icon (Schild + Blitz) per Pillow."""
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    if status == "OK":
        ring_color = (22, 163, 74, 255)
        inner_fill = (11, 27, 22, 255)
        bolt_color = (74, 222, 128, 255)
    elif status == "ERR":
        ring_color = (220, 38, 38, 255)
        inner_fill = (35, 13, 17, 255)
        bolt_color = (248, 113, 113, 255)
    else:
        ring_color = (217, 119, 6, 255)
        inner_fill = (32, 23, 10, 255)
        bolt_color = (251, 191, 36, 255)

    shield = [(32, 4), (56, 14), (54, 38), (32, 60), (10, 38), (8, 14)]
    draw.polygon(shield, fill=inner_fill, outline=ring_color)
    draw.line(shield + [shield[0]], fill=ring_color, width=4, joint="curve")
    bolt = [(35, 16), (22, 34), (31, 34), (27, 49), (42, 29), (33, 29)]
    draw.polygon(bolt, fill=bolt_color)
    return img


# ==============================================================================
# DIALOG 1: ERSTSTART-SYSTEM-SCAN & AMPEL-CHECKLISTE (REIN LESEND)
# ==============================================================================

class FirstRunScanDialog(ctk.CTkToplevel):
    """Zeigt das Ergebnis des rein lesenden System-Scans als Ampel-Checkliste mit Nachjustierung."""

    def __init__(
        self,
        parent: "NetMaxDashboardApp",
        scan_result: FirstRunScanResult,
        on_completed: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent)
        self.parent_app = parent
        self.scan_result = scan_result
        self.on_completed = on_completed

        self.title("System-Check & Erststart-Erkennung (rein lesend)")
        self.geometry("820x690")
        self.minsize(740, 580)
        self.configure(fg_color=C_BG)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._close_only)

        self.var_adapter = ctk.StringVar(
            value=str(
                parent.config.get("selected_adapter")
                or (scan_result.primary_adapter.name if scan_result.primary_adapter else "")
            )
        )
        self.var_wg_path = ctk.StringVar(
            value=str(parent.config.get("wireguard_exe_path") or scan_result.wireguard_exe or "")
        )
        self.var_backup_dir = ctk.StringVar(
            value=str(parent.config.get("backup_dir") or scan_result.backup_dir or str(DEFAULT_BACKUP_DIR))
        )

        self._build()
        self.after(15, self._bring_to_front)

    def _bring_to_front(self) -> None:
        try:
            if self.winfo_exists():
                self.lift()
                self.focus_force()
                self.grab_set()
        except Exception:
            pass

    def _close_only(self) -> None:
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()

    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)

        head = ctk.CTkFrame(self, fg_color=C_PANEL, border_color=C_BORDER, border_width=1, corner_radius=10)
        head.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 10))
        ctk.CTkLabel(
            head,
            text="Automatische System- & Umgebungserkennung (rein lesend)",
            font=ctk.CTkFont(family="Segoe UI", size=16, weight="bold"),
            text_color=C_TEXT,
        ).pack(anchor="w", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            head,
            text=(
                "Es wurden keine Systemänderungen vorgenommen. Prüfe die Ampel-Checkliste und "
                "passe Adapter-, WireGuard- oder Backup-Pfade bei Bedarf lokal an."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_MUTED,
            wraplength=760,
            justify="left",
        ).pack(anchor="w", padx=14, pady=(0, 12))

        scroll = ctk.CTkScrollableFrame(self, fg_color=C_PANEL, border_color=C_BORDER, border_width=1, corner_radius=10)
        scroll.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 10))
        scroll.grid_columnconfigure(0, weight=1)

        for idx, item in enumerate(self.scan_result.checks):
            row = ctk.CTkFrame(scroll, fg_color=C_SURFACE, corner_radius=8)
            row.grid(row=idx, column=0, sticky="ew", padx=8, pady=5)
            row.grid_columnconfigure(0, weight=1)

            top = ctk.CTkFrame(row, fg_color="transparent")
            top.grid(row=0, column=0, sticky="ew", padx=12, pady=(8, 2))
            ctk.CTkLabel(
                top,
                text=item.title,
                font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
                text_color=C_TEXT,
            ).pack(side="left")

            color = C_SUCCESS if item.status == "OK" else (C_DANGER if item.status == "FEHLT" else C_WARN)
            ctk.CTkLabel(
                top,
                text=item.status,
                font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
                text_color=color,
            ).pack(side="right")

            ctk.CTkLabel(
                row,
                text=item.detail,
                font=ctk.CTkFont(family="Consolas", size=11),
                text_color=C_TEXT,
                anchor="w",
                wraplength=720,
                justify="left",
            ).grid(row=1, column=0, sticky="w", padx=12, pady=(0, 2))

            if item.hint:
                ctk.CTkLabel(
                    row,
                    text=item.hint,
                    font=ctk.CTkFont(family="Segoe UI", size=11),
                    text_color=C_MUTED,
                    anchor="w",
                    wraplength=720,
                    justify="left",
                ).grid(row=2, column=0, sticky="w", padx=12, pady=(0, 8))

        cfg_box = ctk.CTkFrame(self, fg_color=C_PANEL, border_color=C_BORDER, border_width=1, corner_radius=10)
        cfg_box.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 10))
        cfg_box.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            cfg_box, text="Standard-Adapter:", font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"), text_color=C_MUTED
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 6))
        adapter_names = [a.name for a in self.scan_result.adapters if a.is_up] or ["Automatisch erkennen"]
        if self.var_adapter.get() not in adapter_names:
            self.var_adapter.set(adapter_names[0])
        ctk.CTkOptionMenu(
            cfg_box,
            variable=self.var_adapter,
            values=adapter_names,
            fg_color=C_SURFACE,
            button_color=C_ACCENT,
            dropdown_fg_color=C_SURFACE,
            dropdown_hover_color=C_ACCENT,
            dropdown_text_color=C_TEXT,
            text_color=C_TEXT,
            height=32,
        ).grid(row=0, column=1, columnspan=2, sticky="ew", padx=(0, 12), pady=(10, 6))

        ctk.CTkLabel(
            cfg_box, text="WireGuard-EXE (optional):", font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"), text_color=C_MUTED
        ).grid(row=1, column=0, sticky="w", padx=12, pady=6)
        ctk.CTkEntry(
            cfg_box, textvariable=self.var_wg_path, fg_color=C_SURFACE, border_color=C_BORDER, text_color=C_TEXT, height=32
        ).grid(row=1, column=1, sticky="ew", padx=(0, 8), pady=6)
        ctk.CTkButton(
            cfg_box, text="Wählen...", fg_color=C_NEUTRAL_BTN, hover_color=C_NEUTRAL_BTN_HOVER, text_color=C_TEXT, width=90, height=32, command=self._pick_wg_exe
        ).grid(row=1, column=2, sticky="e", padx=(0, 12), pady=6)

        ctk.CTkLabel(
            cfg_box, text="Backup-Ordner:", font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"), text_color=C_MUTED
        ).grid(row=2, column=0, sticky="w", padx=12, pady=(6, 10))
        ctk.CTkEntry(
            cfg_box, textvariable=self.var_backup_dir, fg_color=C_SURFACE, border_color=C_BORDER, text_color=C_TEXT, height=32
        ).grid(row=2, column=1, sticky="ew", padx=(0, 8), pady=(6, 10))
        ctk.CTkButton(
            cfg_box, text="Ordner...", fg_color=C_NEUTRAL_BTN, hover_color=C_NEUTRAL_BTN_HOVER, text_color=C_TEXT, width=90, height=32, command=self._pick_backup_dir
        ).grid(row=2, column=2, sticky="e", padx=(0, 12), pady=(6, 10))

        btn_bar = ctk.CTkFrame(self, fg_color="transparent")
        btn_bar.grid(row=3, column=0, sticky="ew", padx=16, pady=(0, 14))

        if not self.scan_result.is_admin and is_windows():
            ctk.CTkButton(
                btn_bar,
                text="Als Administrator neu starten",
                fg_color=C_WARN,
                hover_color="#B45309",
                text_color="#FFFFFF",
                font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
                height=38,
                command=self._relaunch_admin,
            ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            btn_bar,
            text="System-Scan neu ausführen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=38,
            command=self._rescan,
        ).pack(side="left")

        ctk.CTkButton(
            btn_bar,
            text="Einstellungen lokal speichern & schließen",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=38,
            command=self._save_and_close,
        ).pack(side="right")

    def _pick_wg_exe(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="wireguard.exe manuell auswählen",
            filetypes=[("WireGuard Executable", "wireguard.exe"), ("Programme", "*.exe")],
        )
        if path:
            self.var_wg_path.set(path)

    def _pick_backup_dir(self) -> None:
        path = filedialog.askdirectory(parent=self, title="Lokalen Backup-Ordner wählen")
        if path:
            self.var_backup_dir.set(path)

    def _relaunch_admin(self) -> None:
        if relaunch_as_admin(sys.argv[1:]):
            self.parent_app._shutdown_completely()

    def _rescan(self) -> None:
        self._close_only()
        self.parent_app._on_run_system_scan(open_dialog=True)

    def _save_and_close(self) -> None:
        chosen_adapter = self.var_adapter.get()
        if chosen_adapter == "Automatisch erkennen":
            chosen_adapter = ""
        self.parent_app.config.update(
            {
                "first_run_completed": True,
                "selected_adapter": chosen_adapter,
                "wireguard_exe_path": self.var_wg_path.get().strip(),
                "backup_dir": self.var_backup_dir.get().strip() or str(DEFAULT_BACKUP_DIR),
            }
        )
        self.parent_app.engine.ensure_backup_dir()
        self.parent_app.logger.ok(
            f"Erststart-Einstellungen lokal in {CONFIG_PATH.name} gespeichert (Adapter: {chosen_adapter or 'Auto'})."
        )
        self._close_only()
        if self.on_completed:
            self.on_completed()


# ==============================================================================
# DIALOG 2: INTEGRIERTE BEDIENUNGSANLEITUNG & INTERAKTIVES TUTORIAL
# ==============================================================================

TUTORIAL_WORKFLOW_STEPS: List[Tuple[str, str]] = [
    (
        "Schritt 1 von 5: System-Check prüfen",
        "Öffne oben oder in der Fußzeile 'System-Scan neu ausführen'. Prüfe dort die Ampel-Checkliste:\n\n"
        "• Betriebssystem & Adminrechte: Reine Diagnose- und Lese-Funktionen laufen ohne Adminrechte. "
        "Für Energieplan, Netzwerkkarten-Tuning, Firewall und WireGuard-Dienste sind Administratorrechte nötig.\n"
        "• Haupt-Adapter: Prüfe, ob deine aktive LAN- oder WLAN-Karte korrekt erkannt wurde.\n"
        "• WireGuard-Status: Falls du kein WireGuard nutzt, kannst du die Netzwerk-Module trotzdem vollständig verwenden.",
    ),
    (
        "Schritt 2 von 5: Sicherung anlegen (Backup & Rollback)",
        "Bevor du Windows- oder Netzwerk-Einstellungen änderst, solltest du eine Absicherung haben:\n\n"
        "• Automatisches App-Backup: Vor jedem Lauf sichert Win11 NetMax Pro deinen bisherigen Windows-Energieplan "
        "sowie einen JSON-Snapshot lokal unter %LOCALAPPDATA%\\Win11NetMaxPro\\backups.\n"
        "• Empfehlung: Erstelle zusätzlich einmalig einen Windows-Wiederherstellungspunkt "
        "(Windows-Suche -> 'Wiederherstellungspunkt erstellen').\n"
        "• Rückgängig machen: Mit 'SAFE ROLLBACK' stellst du Energieplan, NIC-Stromsparmodi, "
        "Telemetrie-Richtlinie und die App-Firewall-Regel jederzeit zurück.",
    ),
    (
        "Schritt 3 von 5: Live-Konsole & Telemetrie (Zero-Phone-Home)",
        "Rechts neben den 3 Haupt-Tabs siehst du dauerhaft die farbcodierte Live-Diagnose-Konsole:\n\n"
        "• Zero-Phone-Home: Beim App-Start und im Leerlauf sendet NetMax Pro keinerlei Daten nach außen. "
        "Die öffentliche IP-Prüfung erfolgt ausschließlich nach deinem Klick auf 'Telemetrie' oder beim Tunnel-Start.\n"
        "• Automatische Anonymisierung: Über 'Log kopieren' werden alle WireGuard-Keys als [REDACTED] und lokale "
        "Benutzerpfade als C:\\Users\\[USER]\\ maskiert, bevor sie in die Zwischenablage gehen.\n"
        "• Latenz & Handshake: Ein stabiler Ping zu 1.1.1.1 und ein aktueller WireGuard-Handshake (< 3 Minuten) "
        "zeigen an, dass der Tunnel sauber arbeitet.",
    ),
    (
        "Schritt 4 von 5: Windows-Netzwerk & System gezielt anpassen",
        "Im Tab 'Windows-Netzwerk & System' aktivierst du genau die Module, die du wirklich brauchst:\n\n"
        "• Stufe 1 (Max Power): Hilfreich gegen USB-/PCIe-Stromspar-Aussetzer bei Desktop-PCs. Auf Laptops im Akkubetrieb optional deaktivieren.\n"
        "• Stufe 2 (NIC & RSS/TCP): Deaktiviert nur aktive Energiespar-Keys (*EEE, GreenEthernet, GigaLite) und startet die Karte "
        "ausschließlich dann einmalig neu, wenn sich ein Wert geändert hat.\n"
        "• Stufe 3 (Firewall): Legt eine gezielte ausgehende UDP-Allow-Regel für wireguard.exe an und lässt Localhost (127.0.0.1) unangetastet.\n"
        "• Telemetrie-Reduktion: Optional und schonend — Windows Update und Microsoft Defender bleiben unberührt.",
    ),
    (
        "Schritt 5 von 5: Official WireGuard Sync, Optimizer & Handshake",
        "So nutzt du die Tabs 'Dashboard & Steuerung' und 'Wissenschaftlicher VPN-Optimizer' sauber und sicher:\n\n"
        "• Official Service Sync & Live-MTU-Sync: NetMax Pro synchronisiert sich direkt mit dem offiziellen WireGuard-Dienst "
        "(grünes Taskleisten-Symbol bleibt aktiv) und zieht deine Ziel-MTU (z. B. 1360 B) auch bei .conf.dpapi-Profilen automatisch live nach.\n"
        "• Wissenschaftlicher VPN-Optimizer: Misst per PMTUD (ping -f -l) deine exakte Pfad-MTU, berechnet den Protokoll-Overhead "
        "(60 B IPv4 / 80 B Dual-Stack), prüft Keepalive/DNS/PSK, zeigt Keys nur als [REDACTED] und legt vor Änderungen ein .conf.bak-Backup an.\n"
        "• Dienst auf Manual & Watchdog: Der Tunnel-Dienst startet erst nach bestandenem Gateway-Ping (Stufe 4). "
        "Der optionale 30-Sekunden-Watchdog stellt die Verbindung bei kurzen Ausfällen automatisch wieder her.\n\n"
        "Was bedeutet „Handshake“ / „Kein Handshake“?\n"
        "• Ein WireGuard-Handshake ist der digitale Schlüsseltausch („Handschlag“) zwischen deinem PC und dem VPN-Server.\n"
        "• Wenn du dich im eigenen Heimnetz befindest (z. B. direkt an der eigenen FRITZ!Box), ist die Anzeige "
        "„Kein Handshake“ trotz grünem Tunnel-Status völlig normal (NAT-Loopback) und kein Fehler. "
        "Für einen echten VPN-Verbindungstest verbinde den PC kurz mit einem fremden Netz oder einem Handy-Hotspot.",
    ),
]

LEXICON_ENTRIES: List[Tuple[str, str, str, str]] = [
    (
        "System-Scan & Live-Telemetrie",
        "Erkennt Windows-Build, aktive Netzwerkadapter, Link-Speed, Gateway, Latenz und WireGuard-Status.",
        "Adminrechte: Nein (nur für Detailabfragen hilfreich) | WireGuard: Nein",
        "Rein lesend (gefahrlos). Ändert keine Windows-Einstellungen.",
    ),
    (
        "Stufe 1: Ultimative Leistung + USB/PCIe Max Power",
        "Aktiviert das Windows-Hochleistungsprofil (Fallback: Höchstleistung) und deaktiviert USB-Suspend sowie PCIe-ASPM.",
        "Adminrechte: Ja | WireGuard: Nein",
        "Ändert Windows-Energieeinstellungen (über Safe Rollback auf Original-Schema rückgängig machbar).",
    ),
    (
        "Stufe 2: NIC-Energiesparmodi aus (*EEE, GreenEthernet, GigaLite)",
        "Verhindert Verbindungsabbrüche und Latenzspitzen durch aggressive Netzwerkkarten-Stromsparmodi.",
        "Adminrechte: Ja | WireGuard: Nein",
        "Ändert Adapter-Registry-Werte per -NoRestart; startet Adapter nur bei tatsächlicher Änderung einmalig neu (per Rollback umkehrbar).",
    ),
    (
        "Stufe 2: Receive-Side Scaling (RSS) & TCP-Autotuning normal",
        "Verteilt Netzwerklast auf mehrere CPU-Kerne und hält das Windows-TCP-Autotuning im stabilen Standardmodus.",
        "Adminrechte: Ja | WireGuard: Nein",
        "Schonende Standard-Netzwerkeinstellung (kein destruktives Abschalten von Windows-Funktionen).",
    ),
    (
        "Stufe 3: WireGuard-Firewall-Allow & Localhost-Schutz",
        "Erlaubt ausgehenden UDP-Verkehr für wireguard.exe und prüft, dass Localhost (127.0.0.1) nicht blockiert wird.",
        "Adminrechte: Ja | WireGuard: Empfohlen",
        "Erstellt genau eine benannte Firewall-Regel (wird durch Safe Rollback wieder vollständig entfernt).",
    ),
    (
        "Schonende Telemetrie-Reduktion",
        "Setzt AllowTelemetry auf 1 und den Diagnosedienst (DiagTrack) auf Starttyp Manual.",
        "Adminrechte: Ja | WireGuard: Nein",
        "Ändert Policy/Dienst-Starttyp; Windows Update & Microsoft Defender bleiben aktiv (per Rollback rückgängig machbar).",
    ),
    (
        "Official WireGuard Service Sync & Automatischer Live-MTU-Sync",
        "Synchronisiert sich nahtlos mit der offiziellen WireGuard-App (grünes Taskleisten-Symbol) und zieht die "
        "Ziel-MTU am aktiven Wintun-Interface auch bei .conf.dpapi-Profilen nach externen Neustarts live nach.",
        "Adminrechte: Ja | WireGuard: Ja",
        "Steuert offizielle WireGuard-Dienste und setzt die Wintun-Interface-MTU; Profile bleiben unbeschädigt.",
    ),
    (
        "Wissenschaftlicher WireGuard-Config-Optimizer (PMTUD & Audit)",
        "Misst per binärer Suche (ping -f -l) die fragmentierungsfreie Pfad-MTU, berechnet den Overhead (60 B / 80 B), "
        "prüft Keepalive, DNS, PSK & AllowedIPs und maskiert alle Schlüssel in der Vorschau strikt mit [REDACTED].",
        "Adminrechte: Nein für Analyse | Ja für Anwenden auf .conf / Live-MTU",
        "Analyse ist rein lesend; vor Änderungen wird automatisch eine .conf.bak-Sicherung angelegt.",
    ),
    (
        "WireGuard-Handshake (Statusanzeige 'vor X s' / 'Kein Handshake')",
        "Ein Handshake ist der digitale Schlüsseltausch (Handschlag) mit dem VPN-Server. Im eigenen Heimnetz "
        "(z. B. direkt an der eigenen FRITZ!Box) ist 'Kein Handshake' wegen NAT-Loopback völlig normal — "
        "der echte Tunnel lässt sich am besten über ein fremdes Netz oder einen Handy-Hotspot testen.",
        "Adminrechte: Nein | WireGuard: Ja",
        "Rein lesende Statusanzeige über wg.exe show <tunnel> latest-handshakes.",
    ),
    (
        "Autostart ohne UAC-Popup (Windows-Aufgabenplanung)",
        "Registriert eine geplante Aufgabe (AtLogOn, RunLevel Highest) mit --autostart --minimized für den System-Tray-Start.",
        "Adminrechte: Ja | WireGuard: Optional",
        "Legt genau eine Aufgabe in der Aufgabenplanung an; per Schalter jederzeit mit einem Klick wieder entfernbar.",
    ),
]


class TutorialDialog(ctk.CTkToplevel):
    """Integrierte Bedienungsanleitung mit 4 Kapiteln und interaktivem 5-Schritte-Tutorial."""

    TAB_NAMES = [
        "1. Voraussetzungen",
        "2. Schritt-für-Schritt",
        "3. Modul-Lexikon",
        "4. Notfall & Rollback",
    ]

    def __init__(self, parent: "NetMaxDashboardApp", initial_tab_index: int = 0) -> None:
        super().__init__(parent)
        self.parent_app = parent
        self._step_idx = 0
        self.var_hide_on_start = ctk.BooleanVar(
            value=not bool(parent.config.get("show_tutorial_on_start", True))
        )

        self.title("Bedienungsanleitung & Interaktives Tutorial — Win11 NetMax Pro")
        self.geometry("880x690")
        self.minsize(760, 580)
        self.configure(fg_color=C_BG)
        self.transient(parent)

        self._build()
        self.select_tab(initial_tab_index)
        self.after(15, self._bring_to_front)

    def _bring_to_front(self) -> None:
        try:
            if self.winfo_exists():
                self.lift()
                self.focus_force()
        except Exception:
            pass

    def select_tab(self, tab_index: int) -> None:
        idx = max(0, min(len(self.TAB_NAMES) - 1, tab_index))
        self.tabview.set(self.TAB_NAMES[idx])

    def _build(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self.tabview = ctk.CTkTabview(
            self,
            fg_color=C_PANEL,
            segmented_button_fg_color=C_SURFACE,
            segmented_button_selected_color=C_ACCENT,
            segmented_button_selected_hover_color=C_ACCENT_HOVER,
            segmented_button_unselected_color=C_SURFACE,
            segmented_button_unselected_hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            corner_radius=10,
        )
        self.tabview.grid(row=0, column=0, sticky="nsew", padx=16, pady=(12, 10))

        t1 = self.tabview.add(self.TAB_NAMES[0])
        t2 = self.tabview.add(self.TAB_NAMES[1])
        t3 = self.tabview.add(self.TAB_NAMES[2])
        t4 = self.tabview.add(self.TAB_NAMES[3])

        self._build_tab_prerequisites(t1)
        self._build_tab_workflow(t2)
        self._build_tab_lexicon(t3)
        self._build_tab_troubleshooting(t4)

        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 14))

        ctk.CTkCheckBox(
            footer,
            text="Beim Start nicht mehr automatisch anzeigen",
            variable=self.var_hide_on_start,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            command=self._on_toggle_hide_on_start,
        ).pack(side="left")

        ctk.CTkButton(
            footer,
            text="Schließen",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            width=120,
            height=34,
            command=self.destroy,
        ).pack(side="right")

    def _on_toggle_hide_on_start(self) -> None:
        self.parent_app.config.set("show_tutorial_on_start", not bool(self.var_hide_on_start.get()))

    def _build_tab_prerequisites(self, tab: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        sections = [
            (
                "1. Betriebssystem: Windows 11",
                "Die App ist gezielt für Windows 11 entwickelt und nutzt Windows-Bordmittel "
                "(PowerShell, powercfg, netsh, Windows-Firewall und Aufgabenplanung). Alle Diagnose-Module laufen rein lesend.",
            ),
            (
                "2. Administratorrechte (UAC) — wofür genau?",
                "Windows erlaubt Änderungen an Energieplänen, Netzwerkkarten-Treibern, Firewall-Regeln, "
                "WireGuard-Systemdiensten und der Aufgabenplanung ausschließlich mit Administratorrechten. "
                "Ohne Adminrechte startet die App sicher im Lesemodus für Diagnose & System-Checks.",
            ),
            (
                "3. WireGuard & eigene .conf-Konfiguration (optional)",
                "Wenn du die integrierte VPN-Steuerung nutzen möchtest, installiere WireGuard für Windows "
                "(wireguard.com/install) und exportiere eine eigene .conf-Datei aus deinem Router "
                "(z. B. Router-VPN-Menü) oder deinem eigenen VPN-Server. Teile niemals deine echte .conf-Datei oder Private Keys.",
            ),
            (
                "4. Empfehlung vor ersten Systemänderungen: Sicherung & Wiederherstellungspunkt",
                "Win11 NetMax Pro legt lokale Snapshots unter %LOCALAPPDATA%\\Win11NetMaxPro\\backups an "
                "und bietet einen 1-Klick-Rollback. Zusätzlich empfiehlt sich vor erstmaliger Nutzung ein "
                "regulärer Windows-Systemwiederherstellungspunkt.",
            ),
        ]
        for title, body in sections:
            card = ctk.CTkFrame(scroll, fg_color=C_SURFACE, corner_radius=8)
            card.pack(fill="x", pady=6)
            ctk.CTkLabel(
                card, text=title, font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"), text_color=C_TEXT
            ).pack(anchor="w", padx=14, pady=(10, 4))
            ctk.CTkLabel(
                card, text=body, font=ctk.CTkFont(family="Segoe UI", size=12), text_color=C_MUTED, wraplength=760, justify="left"
            ).pack(anchor="w", padx=14, pady=(0, 10))

    def _build_tab_workflow(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        prog_bar = ctk.CTkFrame(tab, fg_color=C_SURFACE, corner_radius=8)
        prog_bar.grid(row=0, column=0, sticky="ew", padx=8, pady=(8, 8))
        self.lbl_step_title = ctk.CTkLabel(
            prog_bar, text="", font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"), text_color=C_TEXT
        )
        self.lbl_step_title.pack(anchor="w", padx=14, pady=12)

        body_card = ctk.CTkFrame(tab, fg_color=C_SURFACE, corner_radius=8)
        body_card.grid(row=1, column=0, sticky="nsew", padx=8, pady=(0, 10))
        self.lbl_step_body = ctk.CTkLabel(
            body_card,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=C_TEXT,
            wraplength=760,
            justify="left",
            anchor="nw",
        )
        self.lbl_step_body.pack(fill="both", expand=True, padx=16, pady=16)

        nav = ctk.CTkFrame(tab, fg_color="transparent")
        nav.grid(row=2, column=0, sticky="ew", padx=8, pady=(0, 8))
        self.btn_prev = ctk.CTkButton(
            nav, text="Zurück", fg_color=C_NEUTRAL_BTN, hover_color=C_NEUTRAL_BTN_HOVER, text_color=C_TEXT, width=120, height=34, command=self._prev_step
        )
        self.btn_prev.pack(side="left")
        self.lbl_step_counter = ctk.CTkLabel(
            nav, text="1 / 5", font=ctk.CTkFont(family="Consolas", size=12, weight="bold"), text_color=C_MUTED
        )
        self.lbl_step_counter.pack(side="left", expand=True)
        self.btn_next = ctk.CTkButton(
            nav, text="Weiter", fg_color=C_ACCENT, hover_color=C_ACCENT_HOVER, text_color="#FFFFFF", width=120, height=34, command=self._next_step
        )
        self.btn_next.pack(side="right")

        self._render_step()

    def _render_step(self) -> None:
        title, body = TUTORIAL_WORKFLOW_STEPS[self._step_idx]
        self.lbl_step_title.configure(text=title)
        self.lbl_step_body.configure(text=body)
        self.lbl_step_counter.configure(text=f"Schritt {self._step_idx + 1} / {len(TUTORIAL_WORKFLOW_STEPS)}")
        self.btn_prev.configure(state="normal" if self._step_idx > 0 else "disabled")
        self.btn_next.configure(
            state="normal" if self._step_idx < len(TUTORIAL_WORKFLOW_STEPS) - 1 else "disabled"
        )

    def _prev_step(self) -> None:
        if self._step_idx > 0:
            self._step_idx -= 1
            self._render_step()

    def _next_step(self) -> None:
        if self._step_idx < len(TUTORIAL_WORKFLOW_STEPS) - 1:
            self._step_idx += 1
            self._render_step()

    def _build_tab_lexicon(self, tab: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        for name, purpose, req, risk in LEXICON_ENTRIES:
            card = ctk.CTkFrame(scroll, fg_color=C_SURFACE, corner_radius=8)
            card.pack(fill="x", pady=5)
            ctk.CTkLabel(
                card, text=name, font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"), text_color=C_TEXT
            ).pack(anchor="w", padx=14, pady=(10, 4))
            ctk.CTkLabel(
                card, text=f"Zweck: {purpose}", font=ctk.CTkFont(family="Segoe UI", size=12), text_color=C_TEXT, wraplength=760, justify="left"
            ).pack(anchor="w", padx=14, pady=1)
            ctk.CTkLabel(
                card, text=f"Voraussetzung: {req}", font=ctk.CTkFont(family="Consolas", size=11), text_color="#93C5FD", wraplength=760, justify="left"
            ).pack(anchor="w", padx=14, pady=1)
            ctk.CTkLabel(
                card, text=f"Auswirkung / Risiko: {risk}", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED, wraplength=760, justify="left"
            ).pack(anchor="w", padx=14, pady=(1, 10))

    def _build_tab_troubleshooting(self, tab: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=6, pady=6)

        items = [
            (
                "1. Eingebauter Safe Rollback (empfohlener Weg)",
                "Klicke im Hauptfenster oben rechts auf 'SAFE ROLLBACK'.\n"
                "Dabei werden automatisch wiederhergestellt:\n"
                "• Dein ursprünglicher Windows-Energieplan (bzw. 'Ausbalanciert')\n"
                "• USB-Selective-Suspend & PCIe-Energiesparmodi auf Windows-Standard\n"
                "• NIC-Stromsparwerte (*EEE, GreenEthernet etc.) auf Standard\n"
                "• Die benutzerdefinierte Firewall-Regel 'Win11NetMaxPro_WireGuard_Out_UDP' wird entfernt\n"
                "• Telemetrie-Richtlinie & DiagTrack kehren zum Standard zurück (WireGuard-Profile bleiben unangetastet).",
            ),
            (
                "2. Autostart entfernen",
                "Deaktiviere einfach den Schalter 'Autostart mit Max Power & WireGuard aktivieren' oder führe "
                "in einer Admin-Eingabeaufforderung aus:\n"
                "schtasks /Delete /TN Win11_NetMax_WireGuard_Pro_Autostart /F",
            ),
            (
                "3. Manuelles Zurücksetzen per Windows-Bordmitteln (Notfall)",
                "Falls du Windows-Netzwerk oder Energieeinstellungen unabhängig von der App zurücksetzen möchtest "
                "(Eingabeaufforderung als Administrator):\n"
                "• powercfg /setactive 381b4222-f694-41f0-9685-ff5bb260df2e\n"
                "• netsh int tcp set global autotuninglevel=normal\n"
                "• netsh int ip reset\n"
                "• Windows-Einstellungen -> Netzwerk und Internet -> Erweiterte Netzwerkeinstellungen -> Netzwerk zurücksetzen.",
            ),
        ]
        for title, body in items:
            card = ctk.CTkFrame(scroll, fg_color=C_SURFACE, corner_radius=8)
            card.pack(fill="x", pady=6)
            ctk.CTkLabel(
                card, text=title, font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"), text_color=C_TEXT
            ).pack(anchor="w", padx=14, pady=(10, 4))
            ctk.CTkLabel(
                card, text=body, font=ctk.CTkFont(family="Segoe UI", size=12), text_color=C_MUTED, wraplength=760, justify="left"
            ).pack(anchor="w", padx=14, pady=(0, 10))


# ==============================================================================
# DIALOG 3: INFO & RECHTLICHE HINWEISE (MIT, MARKEN, DATENSCHUTZ, HAFTUNG)
# ==============================================================================

class LegalInfoDialog(ctk.CTkToplevel):
    """Rechtliche Hinweise, Lizenz, Markenabgrenzung und Netzwerk-Transparenz."""

    def __init__(self, parent: "NetMaxDashboardApp") -> None:
        super().__init__(parent)
        self.title("Info & Rechtliches — Win11 NetMax Pro")
        self.geometry("760x600")
        self.minsize(660, 500)
        self.configure(fg_color=C_BG)
        self.transient(parent)
        self.protocol("WM_DELETE_WINDOW", self._close_only)

        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(
            self, fg_color=C_PANEL, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        scroll.grid(row=0, column=0, sticky="nsew", padx=16, pady=(14, 10))

        blocks = [
            (
                f"1. Lizenz — {APP_TITLE} (v{APP_VERSION})",
                f"MIT © 2026 {APP_AUTHOR} (Open Source, ohne Gewährleistung / „AS IS“).\n"
                f"Privates, nicht-kommerzielles Open-Source-Projekt.\n"
                f"Repository: {APP_REPO_URL}",
            ),
            (
                "2. Markenabgrenzung",
                "„WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld.\n"
                "NetMax ist ein unabhängiges Open-Source-Projekt und steht in keiner offiziellen "
                "Verbindung zu WireGuard oder Microsoft/Windows.\n"
                "„Windows 11“ ist eine Marke der Microsoft Corporation.",
            ),
            (
                "3. Admin- & Systemeingriff-Warnung",
                "Änderungen an lokalen Netzwerk-, Adapter- und WireGuard-Konfigurationen "
                "(teilweise mit Windows-Administratorrechten / UAC) erfolgen auf eigene Gefahr. "
                "Vor Änderungen wird eine Sicherung bestehender .conf-Dateien und Netzwerkeinstellungen "
                "sowie ein Windows-Systemwiederherstellungspunkt empfohlen.",
            ),
            (
                "4. Einsatzbereich & Datenschutz",
                "Ausschließlich für eigene oder ausdrücklich autorisierte Systeme und Netzwerke.\n"
                "Rein lokale Verarbeitung, keine Telemetrie, kein Versand von Schlüsseln oder IPs "
                "an Dritte; Logs werden automatisch bereinigt (sanitize_log_text).\n"
                "Lokale Dateien liegen unter %LOCALAPPDATA%\\Win11NetMaxPro\\; optionale Status-Checks "
                "(ICMP-Ping / öffentliche IP-Abfrage) erfolgen nur auf Nutzeraktion.",
            ),
            (
                "Drittanbieter-Komponenten (THIRD_PARTY_NOTICES.md)",
                "• Python (PSF License) · CustomTkinter (MIT License) · psutil (BSD-3-Clause)\n"
                "• Pillow (MIT-CMU / HPND) · pystray (LGPL-3.0)\n"
                "• Optional für EXE-Build: PyInstaller (GPL-2.0 mit Bootloader-Ausnahme)",
            ),
        ]

        for heading, text in blocks:
            card = ctk.CTkFrame(scroll, fg_color=C_SURFACE, corner_radius=8)
            card.pack(fill="x", padx=8, pady=5)
            ctk.CTkLabel(
                card, text=heading, font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"), text_color=C_TEXT
            ).pack(anchor="w", padx=14, pady=(10, 4))
            ctk.CTkLabel(
                card, text=text, font=ctk.CTkFont(family="Segoe UI", size=12), text_color=C_MUTED, wraplength=670, justify="left"
            ).pack(anchor="w", padx=14, pady=(0, 10))

        ctk.CTkButton(
            self,
            text="Schließen",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            width=120,
            height=34,
            command=self._close_only,
        ).grid(row=1, column=0, sticky="e", padx=16, pady=(0, 14))

        self.after(15, self._bring_to_front)

    def _bring_to_front(self) -> None:
        try:
            if self.winfo_exists():
                self.lift()
                self.focus_force()
                self.grab_set()
        except Exception:
            pass

    def _close_only(self) -> None:
        try:
            self.grab_release()
        except Exception:
            pass
        self.destroy()


# ==============================================================================
# EINHEITLICHES DARK-THEME-DASHBOARD (RESPONSIVE TABS + GROSSE LIVE-KONSOLE)
# ==============================================================================

class NetMaxDashboardApp(ctk.CTk):
    """
    Hochkontrastreiches, DPI-sicheres Dark-Theme-Dashboard mit:
    - Kompakter Top-Statusleiste & Hauptaktionen
    - Links: 3 aufgeräumte Tabs in CTkScrollableFrame (nichts wird abgeschnitten)
      1) Dashboard & Steuerung
      2) Wissenschaftlicher VPN-Optimizer (PMTUD, Protokoll-Audit, Vorher/Nachher, Backup & Apply)
      3) Windows-Netzwerk & System
    - Rechts: Großes, farbcodiertes Monospace-Ausgabe-/Log-Fenster (~42 % Breite, volle Höhe)
    - Strikte Thread-Safety (_schedule_ui / after(0, ...) / winfo_exists()) & Dialog-Deduplizierung
    """

    TAB_DASHBOARD = "Dashboard"
    TAB_SCIENTIFIC = "VPN-Optimizer"
    TAB_EVENT_HORIZON = "Event Horizon DNS"
    TAB_SYSTEM = "System & LAN"

    def __init__(
        self,
        engine: NetMaxEngine,
        config: ConfigManager,
        logger: AppLogger,
        autostart_mode: bool = False,
        start_minimized: bool = False,
    ) -> None:
        super().__init__()
        self.engine = engine
        self.config = config
        self.logger = logger
        self.autostart_mode = autostart_mode
        self.start_minimized = start_minimized

        self._stop_event = threading.Event()
        self._tray_icon: Optional[pystray.Icon] = None
        self._tray_status_key = "WARN"
        self._is_closing = False

        # Einzelinstanz-Referenzen gegen doppeltes Öffnen derselben Dialoge
        self._scan_dialog: Optional[FirstRunScanDialog] = None
        self._tutorial_dialog: Optional[TutorialDialog] = None
        self._legal_dialog: Optional[LegalInfoDialog] = None

        # Zustand für den Wissenschaftlichen WireGuard-Config-Optimizer
        self._sci_custom_conf_path: Optional[Path] = None
        self._sci_last_report: Optional[ScientificAnalysisReport] = None
        self._sci_running = False
        self._eh_ui_refresh_pending = False

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        self._setup_window_geometry(1240, 820, 1020, 700)
        self.configure(fg_color=C_BG)

        self.protocol("WM_DELETE_WINDOW", self._on_window_close)

        self.var_power = ctk.BooleanVar(value=bool(self.config.get("power_ultimate", True)))
        self.var_nic = ctk.BooleanVar(value=bool(self.config.get("nic_power_saving_off", True)))
        self.var_rss = ctk.BooleanVar(value=bool(self.config.get("rss_tcp_tuning", True)))
        self.var_telemetry = ctk.BooleanVar(value=bool(self.config.get("telemetry_reduction", False)))
        self.var_firewall = ctk.BooleanVar(value=bool(self.config.get("firewall_wg_protection", True)))
        self.var_mtu = ctk.BooleanVar(value=bool(self.config.get("mtu_optimize_1360", True)))
        self.var_watchdog = ctk.BooleanVar(value=bool(self.config.get("watchdog_enabled", True)))
        self.var_autostart = ctk.BooleanVar(value=False)
        self.var_tunnel = ctk.StringVar(value=str(self.config.get("selected_tunnel") or "Suche..."))
        self.var_sci_ipv6_reserve = ctk.BooleanVar(
            value=bool(self.config.get("scientific_ipv6_reserve", True))
        )
        self.var_eh_mode = ctk.StringVar(
            value=EH_MODE_LABELS.get(self.engine.event_horizon.mode, EH_MODE_LABELS[BlackholeMode.SCIENTIFIC])
        )
        self.var_eh_upstream = ctk.StringVar(
            value=EH_UPSTREAM_LABELS.get(
                self.engine.event_horizon.upstream.provider,
                EH_UPSTREAM_LABELS[UpstreamProvider.QUAD9_DOH],
            )
        )
        self.var_eh_auto_ks = ctk.BooleanVar(
            value=bool(self.engine.event_horizon.auto_kill_switch_on_vpn_drop)
        )
        self.var_eh_domain_input = ctk.StringVar(value="")

        self._build_ui()
        self._bind_event_horizon_callbacks()
        self._start_tray()
        self._start_background_workers()

        self.after(150, self._poll_log_queue)
        self.after(400, self._initial_load)

        if self.start_minimized:
            self.withdraw()
            self.logger.info("Im minimierten System-Tray-Modus gestartet (--minimized).")

    def _setup_window_geometry(self, target_w: int, target_h: int, min_w: int, min_h: int) -> None:
        """Setzt eine großzügige, DPI-sichere und zentrierte Standardgröße."""
        try:
            sw = int(self.winfo_screenwidth() or target_w)
            sh = int(self.winfo_screenheight() or target_h)
            w = min(target_w, max(min_w, sw - 60))
            h = min(target_h, max(min_h, sh - 80))
            x = max(0, (sw - w) // 2)
            y = max(0, (sh - h) // 2)
            self.geometry(f"{w}x{h}+{x}+{y}")
        except Exception:
            self.geometry(f"{target_w}x{target_h}")
        self.minsize(min_w, min_h)

    # ------------------------------------------------------------------
    # THREAD-SICHERER UI-DISPATCHER (MAIN-THREAD + winfo_exists()-SCHUTZ)
    # ------------------------------------------------------------------

    def _schedule_ui(self, fn: Callable[[], None]) -> None:
        """Plant UI-Updates aus Worker-Threads ausschließlich sicher im Tk-Main-Thread."""
        if self._is_closing or self._stop_event.is_set():
            return

        def safe_call() -> None:
            if self._is_closing or self._stop_event.is_set():
                return
            try:
                if self.winfo_exists():
                    fn()
            except Exception:
                pass

        try:
            self.after(0, safe_call)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # UI-AUFBAU: KOMPAKTER HEADER + SPLIT WORKSPACE (TABS | GROSSE KONSOLE)
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(0, weight=0)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=0)

        # 1. KOMPAKTE TOP-STATUSLEISTE & HAUPT-BUTTONS
        header = ctk.CTkFrame(
            self,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        header.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        header.grid_columnconfigure(0, weight=1)

        top_bar = ctk.CTkFrame(header, fg_color="transparent")
        top_bar.grid(row=0, column=0, sticky="ew", padx=14, pady=(10, 6))
        top_bar.grid_columnconfigure(0, weight=1)

        title_wrap = ctk.CTkFrame(top_bar, fg_color="transparent")
        title_wrap.grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            title_wrap,
            text=APP_TITLE,
            font=ctk.CTkFont(family="Segoe UI", size=17, weight="bold"),
            text_color=C_TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_wrap,
            text=(
                f"v{APP_VERSION}  |  Modus: {'ADMINISTRATOR' if is_admin() else 'LESEMODUS'}  |  "
                f"Official WireGuard Service Sync"
            ),
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
        ).pack(anchor="w", pady=(1, 0))

        action_wrap = ctk.CTkFrame(top_bar, fg_color="transparent")
        action_wrap.grid(row=0, column=1, sticky="e")

        self.btn_master_start = ctk.CTkButton(
            action_wrap,
            text="Alles starten (Power + VPN)",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            height=36,
            width=215,
            corner_radius=8,
            command=self._on_master_start,
        )
        self.btn_master_start.pack(side="left", padx=(0, 8))

        self.btn_rollback = ctk.CTkButton(
            action_wrap,
            text="Safe Rollback",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_DANGER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=36,
            width=118,
            corner_radius=8,
            command=self._on_safe_rollback,
        )
        self.btn_rollback.pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            action_wrap,
            text="System-Scan",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=36,
            width=110,
            corner_radius=8,
            command=lambda: self._on_run_system_scan(open_dialog=True),
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            action_wrap,
            text="Anleitung",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=36,
            width=95,
            corner_radius=8,
            command=lambda: self._open_tutorial(0),
        ).pack(side="left")

        # Kompakte Live-Verbindungs-Statusleiste
        status_strip = ctk.CTkFrame(header, fg_color=C_SURFACE, corner_radius=8)
        status_strip.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        status_strip.grid_columnconfigure(1, weight=1)

        self.lbl_hero_dot = ctk.CTkLabel(
            status_strip,
            text="●",
            font=ctk.CTkFont(family="Segoe UI", size=18, weight="bold"),
            text_color=C_WARN,
            width=24,
        )
        self.lbl_hero_dot.grid(row=0, column=0, sticky="w", padx=(12, 6), pady=8)

        self.lbl_hero_status = ctk.CTkLabel(
            status_strip,
            text="Initialisiere System- & WireGuard-Status...",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=C_TEXT,
            anchor="w",
        )
        self.lbl_hero_status.grid(row=0, column=1, sticky="ew", pady=8)

        self.lbl_hero_metrics = ctk.CTkLabel(
            status_strip,
            text="MTU: —  |  Ping: —  |  Handshake: —",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#93C5FD",
            anchor="e",
        )
        self.lbl_hero_metrics.grid(row=0, column=2, sticky="e", padx=(10, 14), pady=8)

        # 2. HAUPTBEREICH: LINKS TABS (~58 %) | RECHTS GROSSE LIVE-KONSOLE (~42 %)
        workspace = ctk.CTkFrame(self, fg_color="transparent")
        workspace.grid(row=1, column=0, sticky="nsew", padx=14, pady=(0, 8))
        workspace.grid_columnconfigure(0, weight=58, minsize=540)
        workspace.grid_columnconfigure(1, weight=42, minsize=390)
        workspace.grid_rowconfigure(0, weight=1)

        # LINKE SPALTE: TAB-BEREICH (JEDER TAB SCROLLBAR -> NICHTS WIRD ABGESCHNITTEN)
        self.main_tabs = ctk.CTkTabview(
            workspace,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            segmented_button_fg_color=C_SURFACE,
            segmented_button_selected_color=C_ACCENT,
            segmented_button_selected_hover_color=C_ACCENT_HOVER,
            segmented_button_unselected_color=C_SURFACE,
            segmented_button_unselected_hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            corner_radius=10,
        )
        self.main_tabs.grid(row=0, column=0, sticky="nsew", padx=(0, 8))

        tab_dash = self.main_tabs.add(self.TAB_DASHBOARD)
        tab_sci = self.main_tabs.add(self.TAB_SCIENTIFIC)
        tab_eh = self.main_tabs.add(self.TAB_EVENT_HORIZON)
        tab_sys = self.main_tabs.add(self.TAB_SYSTEM)

        self._build_tab_dashboard(tab_dash)
        self._build_tab_scientific_optimizer(tab_sci)
        self._build_tab_event_horizon(tab_eh)
        self._build_tab_system_network(tab_sys)

        # RECHTE SPALTE: GROSSES, FARBCODIERTES AUSGABE- / LOG-FENSTER
        self._build_right_console_panel(workspace)

        # 3. UNAUFDRINGLICHE FOOTER-ZEILE
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 8))

        ctk.CTkLabel(
            footer,
            text=f"MIT © 2026 {APP_AUTHOR} · Kein offizielles WireGuard®-Produkt · Nutzung auf eigene Gefahr",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
        ).pack(side="left")

        ctk.CTkButton(
            footer,
            text="Info / Lizenz",
            fg_color="transparent",
            hover_color=C_SURFACE,
            text_color="#93C5FD",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=24,
            width=105,
            command=self._open_legal_dialog,
        ).pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            footer,
            text="Anleitung / Tutorial",
            fg_color="transparent",
            hover_color=C_SURFACE,
            text_color="#93C5FD",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=24,
            width=125,
            command=lambda: self._open_tutorial(0),
        ).pack(side="right")

    # ------------------------------------------------------------------
    # TAB 1: DASHBOARD & WIREGUARD-STEUERUNG
    # ------------------------------------------------------------------

    def _build_tab_dashboard(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        scroll.grid_columnconfigure(0, weight=1)

        # Karte 1: System-Ampel (sauberes 2x2-Raster statt gequetschter 4er-Reihe)
        ampel_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        ampel_card.grid(row=0, column=0, sticky="ew", padx=4, pady=(4, 10))
        ampel_card.grid_columnconfigure(0, weight=1, uniform="dash_ampel")
        ampel_card.grid_columnconfigure(1, weight=1, uniform="dash_ampel")

        ampel_hdr = ctk.CTkFrame(ampel_card, fg_color="transparent")
        ampel_hdr.grid(row=0, column=0, columnspan=2, sticky="ew", padx=14, pady=(10, 6))
        ctk.CTkLabel(
            ampel_hdr,
            text="System-Statusübersicht",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(ampel_hdr, 0).pack(side="right")

        self.ampel_power = self._create_status_cell(ampel_card, 1, 0, "MAX POWER")
        self.ampel_nic = self._create_status_cell(ampel_card, 1, 1, "NETZWERK-ADAPTER")
        self.ampel_wg = self._create_status_cell(ampel_card, 2, 0, "WIREGUARD TUNNEL")
        self.ampel_auto = self._create_status_cell(ampel_card, 2, 1, "AUTOSTART-TASK")

        # Karte 2: WireGuard-Kontrollzentrum
        wg_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        wg_card.grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 10))
        wg_card.grid_columnconfigure(0, weight=1)

        wg_hdr = ctk.CTkFrame(wg_card, fg_color="transparent")
        wg_hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        ctk.CTkLabel(
            wg_hdr,
            text="WireGuard-Kontrollzentrum (Official Service Sync)",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(wg_hdr, 1).pack(side="right")

        sel_row = ctk.CTkFrame(wg_card, fg_color="transparent")
        sel_row.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        sel_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            sel_row,
            text="Tunnel:",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=C_MUTED,
        ).grid(row=0, column=0, sticky="w", padx=(0, 10))

        self.opt_tunnel = ctk.CTkOptionMenu(
            sel_row,
            variable=self.var_tunnel,
            values=["Suche..."],
            fg_color=C_PANEL,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            dropdown_fg_color=C_PANEL,
            dropdown_hover_color=C_ACCENT,
            dropdown_text_color=C_TEXT,
            text_color=C_TEXT,
            height=36,
            command=self._on_tunnel_selected,
        )
        self.opt_tunnel.grid(row=0, column=1, sticky="ew", padx=(0, 8))

        ctk.CTkButton(
            sel_row,
            text="Aktualisieren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            width=110,
            height=36,
            command=self._on_refresh_tunnels,
        ).grid(row=0, column=2, sticky="e")

        ctrl_row = ctk.CTkFrame(wg_card, fg_color="transparent")
        ctrl_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 12))
        for i in range(4):
            ctrl_row.grid_columnconfigure(i, weight=1, uniform="wg_ctrl")

        ctk.CTkButton(
            ctrl_row,
            text="Start",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("start"),
        ).grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            ctrl_row,
            text="Stop",
            fg_color=C_DANGER,
            hover_color=C_DANGER_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("stop"),
        ).grid(row=0, column=1, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            ctrl_row,
            text="Neustart",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("restart"),
        ).grid(row=0, column=2, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            ctrl_row,
            text=".conf Import",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=self._on_import_profile,
        ).grid(row=0, column=3, sticky="ew")

        info_box = ctk.CTkFrame(wg_card, fg_color=C_PANEL, corner_radius=8)
        info_box.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 12))
        info_box.grid_columnconfigure(1, weight=1)

        self.lbl_wg_ping = self._create_kv_row(info_box, 0, "Live-Ping (1.1.1.1):", "—")
        self.lbl_wg_mtu = self._create_kv_row(info_box, 1, "Live-MTU / Ziel-MTU:", "—")
        self.lbl_wg_dns = self._create_kv_row(info_box, 2, "Profil-DNS / Handshake:", "—")

        wg_opts = ctk.CTkFrame(wg_card, fg_color="transparent")
        wg_opts.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 12))
        wg_opts.grid_columnconfigure(0, weight=1)

        ctk.CTkSwitch(
            wg_opts,
            text="Watchdog aktiv (Auto-Reconnect & Live-Sync alle 30 Sekunden)",
            variable=self.var_watchdog,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=C_TEXT,
            progress_color=C_SUCCESS,
            button_color="#F8FAFC",
            command=self._save_toggles,
        ).grid(row=0, column=0, sticky="w", pady=(0, 10))

        self.sw_mtu_auto = ctk.CTkSwitch(
            wg_opts,
            text=f"Automatischer Live-MTU-Sync aktiv (Ziel: {self.engine.get_target_mtu()} B)",
            variable=self.var_mtu,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=C_TEXT,
            progress_color=C_ACCENT,
            button_color="#F8FAFC",
            command=self._save_toggles,
        )
        self.sw_mtu_auto.grid(row=1, column=0, sticky="w", pady=(0, 10))

        mtu_btn_row = ctk.CTkFrame(wg_opts, fg_color="transparent")
        mtu_btn_row.grid(row=2, column=0, sticky="ew")
        mtu_btn_row.grid_columnconfigure(0, weight=1)
        mtu_btn_row.grid_columnconfigure(1, weight=1)

        self.btn_apply_mtu_now = ctk.CTkButton(
            mtu_btn_row,
            text=f"Ziel-MTU ({self.engine.get_target_mtu()} B) jetzt setzen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=34,
            command=self._on_apply_mtu_now,
        )
        self.btn_apply_mtu_now.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            mtu_btn_row,
            text="Wissenschaftlich messen (PMTUD) ->",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=34,
            command=lambda: self.main_tabs.set(self.TAB_SCIENTIFIC),
        ).grid(row=0, column=1, sticky="ew", padx=(6, 0))

    # ------------------------------------------------------------------
    # TAB 2: WISSENSCHAFTLICHER WIREGUARD-CONFIG-OPTIMIZER
    # ------------------------------------------------------------------

    def _build_tab_scientific_optimizer(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        scroll.grid_columnconfigure(0, weight=1)

        # Karte 1: Profil-Auswahl & Mess-Steuerung
        ctrl_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        ctrl_card.grid(row=0, column=0, sticky="ew", padx=4, pady=(4, 10))
        ctrl_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            ctrl_card,
            text="Wissenschaftlicher WireGuard-Config-Optimizer (PMTUD + Audit)",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 2))

        ctk.CTkLabel(
            ctrl_card,
            text=(
                "Ermittelt per binärer Don't-Fragment-Suche (ping -f -l) die exakte Pfad-MTU deines Anschlusses, "
                "berechnet den realen WireGuard-Overhead (60 B IPv4 / 80 B IPv6-Reserve) und prüft Keepalive, DNS, PSK & Jitter."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_MUTED,
            wraplength=560,
            justify="left",
        ).grid(row=1, column=0, sticky="w", padx=14, pady=(0, 10))

        src_row = ctk.CTkFrame(ctrl_card, fg_color=C_PANEL, corner_radius=8)
        src_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 10))
        src_row.grid_columnconfigure(0, weight=1)

        self.lbl_sci_source = ctk.CTkLabel(
            src_row,
            text="Quelle: Aktuell gewählter WireGuard-Tunnel",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color="#93C5FD",
            anchor="w",
        )
        self.lbl_sci_source.grid(row=0, column=0, sticky="ew", padx=10, pady=8)

        src_btns = ctk.CTkFrame(src_row, fg_color="transparent")
        src_btns.grid(row=0, column=1, sticky="e", padx=8, pady=6)

        ctk.CTkButton(
            src_btns,
            text="Aktiver Tunnel",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            width=105,
            height=28,
            command=self._on_sci_use_active_tunnel,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            src_btns,
            text=".conf wählen...",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            width=105,
            height=28,
            command=self._on_sci_pick_conf,
        ).pack(side="left")

        ctk.CTkCheckBox(
            ctrl_card,
            text="IPv6- / Dual-Stack-Reserve berücksichtigen (80 B Overhead statt 60 B – empfohlen)",
            variable=self.var_sci_ipv6_reserve,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            command=self._save_toggles,
        ).grid(row=3, column=0, sticky="w", padx=14, pady=(0, 10))

        self.btn_sci_analyze = ctk.CTkButton(
            ctrl_card,
            text="Wissenschaftliche Analyse starten (PMTUD + Audit)",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            height=40,
            corner_radius=8,
            command=self._on_sci_analyze,
        )
        self.btn_sci_analyze.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 8))

        self.sci_progress = ctk.CTkProgressBar(
            ctrl_card,
            mode="indeterminate",
            progress_color=C_ACCENT,
            fg_color=C_PANEL,
            height=6,
        )
        self.sci_progress.grid(row=5, column=0, sticky="ew", padx=14, pady=(0, 12))
        self.sci_progress.set(0)

        # Karte 2: Messergebnis, Formel & Qualitäts-Score
        res_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        res_card.grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 10))
        res_card.grid_columnconfigure(0, weight=1)

        score_hdr = ctk.CTkFrame(res_card, fg_color="transparent")
        score_hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        score_hdr.grid_columnconfigure(1, weight=1)

        self.lbl_sci_score = ctk.CTkLabel(
            score_hdr,
            text="Score: — / 100",
            font=ctk.CTkFont(family="Consolas", size=16, weight="bold"),
            text_color=C_WARN,
        )
        self.lbl_sci_score.grid(row=0, column=0, sticky="w")

        self.lbl_sci_frag = ctk.CTkLabel(
            score_hdr,
            text="Noch keine Messung durchgeführt",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_MUTED,
            anchor="e",
        )
        self.lbl_sci_frag.grid(row=0, column=1, sticky="e")

        formula_box = ctk.CTkFrame(res_card, fg_color="#070C16", border_color=C_BORDER, border_width=1, corner_radius=8)
        formula_box.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 8))
        formula_box.grid_columnconfigure(0, weight=1)

        self.lbl_sci_formula = ctk.CTkLabel(
            formula_box,
            text="Klicke auf 'Wissenschaftliche Analyse starten', um die exakte Pfad-MTU und optimale Tunnel-MTU zu berechnen.",
            font=ctk.CTkFont(family="Consolas", size=12),
            text_color="#38BDF8",
            wraplength=540,
            justify="left",
            anchor="w",
        )
        self.lbl_sci_formula.grid(row=0, column=0, sticky="ew", padx=12, pady=10)

        self.lbl_sci_diag_line = ctk.CTkLabel(
            res_card,
            text="Endpoint-Latenz / Jitter: —   |   DNS-Check: —",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
            wraplength=560,
            justify="left",
            anchor="w",
        )
        self.lbl_sci_diag_line.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 12))

        # Karte 3: Vorher/Nachher-Audit-Parameter & Sicheres Anwenden
        diff_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        diff_card.grid(row=2, column=0, sticky="ew", padx=4, pady=(0, 10))
        diff_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            diff_card,
            text="Vorher / Nachher-Vergleich & Technische Begründung",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 8))

        self.sci_diffs_frame = ctk.CTkFrame(diff_card, fg_color="transparent")
        self.sci_diffs_frame.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 10))
        self.sci_diffs_frame.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            self.sci_diffs_frame,
            text="Nach der Analyse erscheinen hier alle geprüften Parameter (MTU, Keepalive, DNS/Leaks, PSK, AllowedIPs, Endpoint).",
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
        ).grid(row=0, column=0, sticky="w", pady=4)

        # Redacted Vorschau (PrivateKey & PresharedKey IMMER [REDACTED])
        ctk.CTkLabel(
            diff_card,
            text="Vorschau optimierte .conf (PrivateKey & PresharedKey strikt [REDACTED]):",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_MUTED,
        ).grid(row=2, column=0, sticky="w", padx=14, pady=(4, 4))

        self.txt_sci_preview = ctk.CTkTextbox(
            diff_card,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#070C16",
            text_color="#CBD5E1",
            border_color=C_BORDER,
            border_width=1,
            corner_radius=8,
            height=150,
            wrap="none",
        )
        self.txt_sci_preview.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 12))
        self.txt_sci_preview.insert("1.0", "# Noch keine Analyse-Vorschau vorhanden.\n")
        self.txt_sci_preview.configure(state="disabled")

        self.btn_sci_apply = ctk.CTkButton(
            diff_card,
            text="Wissenschaftliche Optimierung anwenden (mit .conf.bak Backup)",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            height=42,
            corner_radius=8,
            state="disabled",
            command=self._on_sci_apply,
        )
        self.btn_sci_apply.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 14))

    # ------------------------------------------------------------------
    # TAB 3: WINDOWS-NETZWERK & SYSTEM
    # ------------------------------------------------------------------

    def _build_tab_system_network(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        scroll.grid_columnconfigure(0, weight=1)

        # Karte 1: Max-Power & Netzwerk-Schalter
        opt_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        opt_card.grid(row=0, column=0, sticky="ew", padx=4, pady=(4, 10))
        opt_card.grid_columnconfigure(0, weight=1)

        opt_hdr = ctk.CTkFrame(opt_card, fg_color="transparent")
        opt_hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        ctk.CTkLabel(
            opt_hdr,
            text="Max-Power-, Adapter- & Firewall-Optimierungen (Stufen 1–3)",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(opt_hdr, 2).pack(side="right")

        toggles_spec = [
            (
                self.var_power,
                "Stufe 1: Ultimative Leistung + USB-Suspend & PCIe-ASPM aus",
                "Verhindert Energiespar-Mikroruckler und USB-/PCIe-Aussetzer bei Desktop-Systemen.",
            ),
            (
                self.var_nic,
                "Stufe 2: NIC-Energiesparmodi aus (*EEE, GreenEthernet, GigaLite)",
                "Ändert Werte sprachunabhängig per -NoRestart; startet die Netzwerkkarte nur bei echter Änderung neu.",
            ),
            (
                self.var_rss,
                "Stufe 2: Receive-Side Scaling (RSS) & TCP-Autotuning normal",
                "Verteilt Netzwerklast auf mehrere CPU-Kerne ohne destruktives Abschalten von Windows-Funktionen.",
            ),
            (
                self.var_firewall,
                "Stufe 3: WireGuard-Firewall-Allow (UDP Out) & Localhost-Schutz",
                "Erlaubt ausgehenden UDP-Verkehr für wireguard.exe; Localhost (127.0.0.1) bleibt unangetastet.",
            ),
            (
                self.var_telemetry,
                "Schonende Telemetrie-Reduktion (optional)",
                "Setzt AllowTelemetry=1 & DiagTrack=Manual; Windows Update und Microsoft Defender bleiben aktiv.",
            ),
        ]

        for idx, (var, title, subtitle) in enumerate(toggles_spec, start=1):
            row_box = ctk.CTkFrame(opt_card, fg_color=C_PANEL, corner_radius=8)
            row_box.grid(row=idx, column=0, sticky="ew", padx=14, pady=4)
            row_box.grid_columnconfigure(0, weight=1)

            ctk.CTkSwitch(
                row_box,
                text=title,
                variable=var,
                font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
                text_color=C_TEXT,
                progress_color=C_ACCENT,
                button_color="#F8FAFC",
                command=self._save_toggles,
            ).grid(row=0, column=0, sticky="w", padx=12, pady=(8, 2))

            ctk.CTkLabel(
                row_box,
                text=subtitle,
                font=ctk.CTkFont(family="Segoe UI", size=11),
                text_color=C_MUTED,
                wraplength=540,
                justify="left",
                anchor="w",
            ).grid(row=1, column=0, sticky="w", padx=12, pady=(0, 8))

        # Karte 2: Autostart ohne UAC-Popup
        auto_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        auto_card.grid(row=1, column=0, sticky="ew", padx=4, pady=(0, 10))
        auto_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            auto_card,
            text="Windows-Autostart ohne UAC-Popup",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=14, pady=(12, 6))

        self.sw_autostart = ctk.CTkSwitch(
            auto_card,
            text="Autostart mit Max Power & WireGuard aktivieren (System-Tray)",
            variable=self.var_autostart,
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=C_TEXT,
            progress_color=C_SUCCESS,
            button_color="#F8FAFC",
            command=self._on_toggle_autostart,
        )
        self.sw_autostart.grid(row=1, column=0, sticky="w", padx=14, pady=(2, 4))

        ctk.CTkLabel(
            auto_card,
            text=f"Aufgabenplanung '{TASK_NAME}'  |  AtLogOn · RunLevel Highest · --autostart --minimized",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
        ).grid(row=2, column=0, sticky="w", padx=14, pady=(0, 12))

        # Karte 3: Diagnose & Sicherungen
        diag_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        diag_card.grid(row=2, column=0, sticky="ew", padx=4, pady=(0, 10))
        diag_card.grid_columnconfigure(0, weight=1)
        diag_card.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            diag_card,
            text="Diagnose, Telemetrie & Lokale Backups",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(12, 8))

        ctk.CTkButton(
            diag_card,
            text="System-Scan neu ausführen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=36,
            command=lambda: self._on_run_system_scan(open_dialog=True),
        ).grid(row=1, column=0, sticky="ew", padx=(14, 6), pady=(0, 12))

        ctk.CTkButton(
            diag_card,
            text="Backup-Ordner öffnen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=36,
            command=self._on_open_backup_dir,
        ).grid(row=1, column=1, sticky="ew", padx=(6, 14), pady=(0, 12))

    # ------------------------------------------------------------------
    # RECHTE SPALTE: GROSSES, FARBCODIERTES AUSGABE- / LOG-FENSTER
    # ------------------------------------------------------------------

    def _build_right_console_panel(self, parent: ctk.CTkFrame) -> None:
        console_panel = ctk.CTkFrame(
            parent,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        console_panel.grid(row=0, column=1, sticky="nsew")
        console_panel.grid_columnconfigure(0, weight=1)
        console_panel.grid_rowconfigure(3, weight=1)

        # Header
        hdr = ctk.CTkFrame(console_panel, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 6))
        hdr.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            hdr,
            text="Live-Ausgabe & Diagnose-Konsole",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            hdr,
            text="netmax_wg.log",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
        ).grid(row=0, column=1, sticky="e")

        # Kompakte Live-Telemetrie-Karten (2x2)
        tel_box = ctk.CTkFrame(console_panel, fg_color=C_SURFACE, corner_radius=8)
        tel_box.grid(row=1, column=0, sticky="ew", padx=14, pady=(0, 8))
        tel_box.grid_columnconfigure(0, weight=1, uniform="rtel")
        tel_box.grid_columnconfigure(1, weight=1, uniform="rtel")

        self.tel_power = self._create_telemetry_cell(tel_box, 0, 0, "Energieplan")
        self.tel_nic = self._create_telemetry_cell(tel_box, 0, 1, "NIC / Gateway")
        self.tel_ip = self._create_telemetry_cell(tel_box, 1, 0, "Externe IP / VPN")
        self.tel_latency = self._create_telemetry_cell(tel_box, 1, 1, "Latenz / Handshake")

        # Toolbar: Kopieren, Telemetrie, Log-Datei, Leeren
        bar = ctk.CTkFrame(console_panel, fg_color="transparent")
        bar.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 8))
        for i in range(4):
            bar.grid_columnconfigure(i, weight=1, uniform="logbtn")

        ctk.CTkButton(
            bar,
            text="Log kopieren",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=self._on_copy_log_view,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 5))

        ctk.CTkButton(
            bar,
            text="Telemetrie",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            height=30,
            command=self._on_manual_telemetry,
        ).grid(row=0, column=1, sticky="ew", padx=(0, 5))

        ctk.CTkButton(
            bar,
            text="Log-Datei",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            height=30,
            command=self._on_open_log_file,
        ).grid(row=0, column=2, sticky="ew", padx=(0, 5))

        ctk.CTkButton(
            bar,
            text="Leeren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_DANGER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            height=30,
            command=self._on_clear_log_view,
        ).grid(row=0, column=3, sticky="ew")

        # Großes, skalierbares Monospace-Ausgabefenster mit Farbcodierung
        self.txt_log = ctk.CTkTextbox(
            console_panel,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#070C16",
            text_color="#CBD5E1",
            border_color=C_BORDER,
            border_width=1,
            corner_radius=8,
            wrap="word",
        )
        self.txt_log.grid(row=3, column=0, sticky="nsew", padx=14, pady=(0, 12))
        self._configure_log_tags()
        self.txt_log.configure(state="disabled")

    def _configure_log_tags(self) -> None:
        """Konfiguriert Farbcodierung für INFO, OK, WARN, ERROR und Sektions-Header."""
        try:
            tb = self.txt_log._textbox
            tb.tag_config("log_info", foreground="#CBD5E1")
            tb.tag_config("log_ok", foreground="#4ADE80")
            tb.tag_config("log_warn", foreground="#FBBF24")
            tb.tag_config("log_error", foreground="#F87171")
            tb.tag_config("log_header", foreground="#38BDF8")
        except Exception:
            pass

    def _create_help_btn(self, parent: ctk.CTkFrame, tutorial_tab_index: int) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text="?",
            width=26,
            height=26,
            corner_radius=13,
            fg_color=C_PANEL,
            hover_color=C_ACCENT,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=lambda: self._open_tutorial(tutorial_tab_index),
        )

    def _create_status_cell(
        self, parent: ctk.CTkFrame, row: int, col: int, title: str
    ) -> Tuple[ctk.CTkLabel, ctk.CTkLabel]:
        cell = ctk.CTkFrame(parent, fg_color=C_PANEL, corner_radius=8)
        cell.grid(
            row=row,
            column=col,
            sticky="ew",
            padx=(12 if col == 0 else 5, 5 if col == 0 else 12),
            pady=(4, 10 if row == 2 else 4),
        )

        top = ctk.CTkFrame(cell, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(8, 2))

        ctk.CTkLabel(
            top,
            text=title,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=C_MUTED,
        ).pack(side="left")

        badge = ctk.CTkLabel(
            top,
            text="PRÜFE",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color=C_WARN,
        )
        badge.pack(side="right")

        detail = ctk.CTkLabel(
            cell,
            text="Initialisiere...",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_TEXT,
            anchor="w",
        )
        detail.pack(fill="x", padx=12, pady=(0, 8))
        return badge, detail

    def _create_kv_row(
        self, parent: ctk.CTkFrame, row: int, key: str, value: str
    ) -> ctk.CTkLabel:
        ctk.CTkLabel(
            parent,
            text=key,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_MUTED,
        ).grid(row=row, column=0, sticky="w", padx=12, pady=5)
        val_lbl = ctk.CTkLabel(
            parent,
            text=value,
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color=C_TEXT,
            anchor="e",
        )
        val_lbl.grid(row=row, column=1, sticky="e", padx=12, pady=5)
        return val_lbl

    def _create_telemetry_cell(
        self, parent: ctk.CTkFrame, row: int, col: int, label: str
    ) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.grid(row=row, column=col, sticky="ew", padx=10, pady=6)
        ctk.CTkLabel(
            box,
            text=label,
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            text_color=C_MUTED,
            anchor="w",
        ).pack(fill="x")
        val = ctk.CTkLabel(
            box,
            text="—",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color=C_TEXT,
            anchor="w",
        )
        val.pack(fill="x", pady=(1, 0))
        return val

    # ------------------------------------------------------------------
    # DIALOG-AUFRUFE (SINGLE-INSTANCE PRO DIALOGTYP, KEIN DOPPEL-ÖFFNEN)
    # ------------------------------------------------------------------

    def _open_scan_dialog(
        self,
        scan_result: FirstRunScanResult,
        on_completed: Optional[Callable[[], None]] = None,
    ) -> None:
        if self._scan_dialog is not None:
            try:
                if self._scan_dialog.winfo_exists():
                    self._scan_dialog.lift()
                    self._scan_dialog.focus_force()
                    return
            except Exception:
                pass
        self._scan_dialog = FirstRunScanDialog(self, scan_result, on_completed=on_completed)

    def _open_tutorial(self, tab_index: int = 0) -> None:
        if self._tutorial_dialog is not None:
            try:
                if self._tutorial_dialog.winfo_exists():
                    self._tutorial_dialog.select_tab(tab_index)
                    self._tutorial_dialog.lift()
                    self._tutorial_dialog.focus_force()
                    return
            except Exception:
                pass
        self._tutorial_dialog = TutorialDialog(self, initial_tab_index=tab_index)

    def _open_legal_dialog(self) -> None:
        if self._legal_dialog is not None:
            try:
                if self._legal_dialog.winfo_exists():
                    self._legal_dialog.lift()
                    self._legal_dialog.focus_force()
                    return
            except Exception:
                pass
        self._legal_dialog = LegalInfoDialog(self)

    def _on_run_system_scan(self, open_dialog: bool = True, chain_tutorial: bool = False) -> None:
        self.logger.info("Starte rein lesenden System- & Umgebungs-Scan (Worker-Thread)...")

        def worker() -> None:
            result = self.engine.run_readonly_system_scan()
            self.engine.refresh_telemetry()

            def finish() -> None:
                self._apply_state_to_ui()
                if open_dialog and not self._is_closing and not self.start_minimized:
                    next_cb = (
                        (lambda: self._open_tutorial(0))
                        if (chain_tutorial and bool(self.config.get("show_tutorial_on_start", True)))
                        else None
                    )
                    self._open_scan_dialog(result, on_completed=next_cb)

            self._schedule_ui(finish)

        threading.Thread(target=worker, daemon=True, name="SystemScanWorker").start()

    # ------------------------------------------------------------------
    # STATUS- & FARBCODIERTE LOG-AKTUALISIERUNG (NUR MAIN-THREAD)
    # ------------------------------------------------------------------

    @staticmethod
    def _classify_log_line_tag(line: str) -> str:
        if "[ERROR]" in line:
            return "log_error"
        if "[WARN]" in line:
            return "log_warn"
        if "[OK]" in line:
            return "log_ok"
        if "===" in line or "[PMTUD]" in line or "[Audit]" in line:
            return "log_header"
        return "log_info"

    def _poll_log_queue(self) -> None:
        if self._is_closing:
            return
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        lines: List[str] = []
        while len(lines) < 60:
            try:
                lines.append(self.logger.ui_queue.get_nowait())
            except queue.Empty:
                break
        if lines:
            self.txt_log.configure(state="normal")
            tb = getattr(self.txt_log, "_textbox", None)
            for line in lines:
                tag = self._classify_log_line_tag(line)
                if tb is not None:
                    try:
                        tb.insert("end", line + "\n", tag)
                    except Exception:
                        self.txt_log.insert("end", line + "\n")
                else:
                    self.txt_log.insert("end", line + "\n")
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")
        self.after(180, self._poll_log_queue)

    def _set_ampel(
        self,
        ampel: Tuple[ctk.CTkLabel, ctk.CTkLabel],
        status: str,
        detail: str,
    ) -> None:
        badge, detail_lbl = ampel
        if status == "OK":
            badge.configure(text="AKTIV", text_color=C_SUCCESS)
        elif status == "ERR":
            badge.configure(text="FEHLER", text_color=C_DANGER)
        else:
            badge.configure(text="BEREIT", text_color=C_WARN)
        short = detail if len(detail) <= 38 else detail[:35] + "..."
        detail_lbl.configure(text=short)

    def _apply_state_to_ui(self) -> None:
        if self._is_closing:
            return
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return

        st = self.engine.state
        target_mtu = self.engine.get_target_mtu()

        self._set_ampel(self.ampel_power, st.power_status, st.power_label)
        self._set_ampel(self.ampel_nic, st.nic_status, f"{st.nic_name} ({st.nic_speed})")
        self._set_ampel(self.ampel_wg, st.wg_status, st.wg_label)
        self._set_ampel(
            self.ampel_auto,
            st.autostart_status,
            "Geplant (ohne UAC)" if st.autostart_enabled else "Nicht aktiv",
        )
        self.var_autostart.set(st.autostart_enabled)

        # Top-Verbindungsleiste aktualisieren
        if st.wg_status == "OK":
            self.lbl_hero_dot.configure(text_color=C_SUCCESS)
            self.lbl_hero_status.configure(text=f"WireGuard verbunden · {st.wg_label}")
        elif st.wg_status == "ERR":
            self.lbl_hero_dot.configure(text_color=C_DANGER)
            self.lbl_hero_status.configure(text=f"WireGuard-Fehler · {st.wg_label}")
        else:
            self.lbl_hero_dot.configure(text_color=C_WARN)
            self.lbl_hero_status.configure(text=f"WireGuard bereit · {st.wg_label}")

        self.sw_mtu_auto.configure(
            text=f"Automatischer Live-MTU-Sync aktiv (Ziel: {target_mtu} B)"
        )
        self.btn_apply_mtu_now.configure(text=f"Ziel-MTU ({target_mtu} B) jetzt setzen")

        tunnel_names = [t.name for t in st.tunnels]
        active_mtu_str = f"Ziel {target_mtu} B"
        if tunnel_names:
            self.opt_tunnel.configure(values=tunnel_names)
            selected = str(self.config.get("selected_tunnel") or tunnel_names[0])
            if selected not in tunnel_names:
                selected = tunnel_names[0]
            self.var_tunnel.set(selected)
            cur = next((t for t in st.tunnels if t.name == selected), None)
            if cur:
                if cur.live_mtu == target_mtu:
                    suffix = "Live-Sync (.dpapi)" if cur.is_dpapi else "Live-Sync (optimal)"
                    self.lbl_wg_mtu.configure(text=f"{target_mtu} B {suffix}", text_color=C_SUCCESS)
                    active_mtu_str = f"{cur.live_mtu} B (Sync)"
                elif cur.live_mtu:
                    self.lbl_wg_mtu.configure(
                        text=f"{cur.live_mtu} B Live (Ziel: {target_mtu} B)",
                        text_color=C_WARN,
                    )
                    active_mtu_str = f"{cur.live_mtu} B"
                elif cur.is_dpapi:
                    self.lbl_wg_mtu.configure(
                        text=f"DPAPI-Profil (Auto-MTU {target_mtu} B bei Start)",
                        text_color=C_WARN,
                    )
                elif cur.mtu == target_mtu:
                    self.lbl_wg_mtu.configure(text=f"{target_mtu} B (optimal)", text_color=C_SUCCESS)
                    active_mtu_str = f"{cur.mtu} B"
                elif cur.mtu:
                    self.lbl_wg_mtu.configure(
                        text=f"{cur.mtu} B (Ziel: {target_mtu} B)",
                        text_color=C_WARN,
                    )
                    active_mtu_str = f"{cur.mtu} B"
                else:
                    self.lbl_wg_mtu.configure(
                        text=f"Standard (Ziel: {target_mtu} B)",
                        text_color=C_WARN,
                    )
                dns_txt = cur.dns if cur.dns else "Auto"
                self.lbl_wg_dns.configure(text=f"{dns_txt} | {st.handshake_age}")
                if self._sci_custom_conf_path is None:
                    kind = ".conf.dpapi" if cur.is_dpapi else ".conf"
                    self.lbl_sci_source.configure(text=f"Quelle: Tunnel '{cur.name}' ({kind})")
        else:
            self.opt_tunnel.configure(values=["Kein Tunnel gefunden"])
            self.var_tunnel.set("Kein Tunnel gefunden")
            self.lbl_wg_mtu.configure(text="Kein Profil", text_color=C_MUTED)
            self.lbl_wg_dns.configure(text="—")

        ping_txt = f"{st.ping_ms} ms" if st.ping_ms is not None else "—"
        self.lbl_hero_metrics.configure(
            text=f"MTU: {active_mtu_str}  |  Ping: {ping_txt}  |  Handshake: {st.handshake_age}"
        )

        if st.ping_ms is not None:
            self.lbl_wg_ping.configure(text=f"{st.ping_ms} ms (OK)", text_color=C_SUCCESS)
            self.tel_latency.configure(text=f"{st.ping_ms} ms | {st.handshake_age}")
        else:
            self.lbl_wg_ping.configure(text="Kein Reply", text_color=C_WARN)
            self.tel_latency.configure(text=f"— | {st.handshake_age}")

        self.tel_power.configure(text=st.power_label)
        self.tel_nic.configure(text=f"{st.nic_speed} | GW {st.nic_gateway}")
        if st.external_ip and st.external_ip != "—":
            self.tel_ip.configure(text=f"{st.external_ip} ({st.wg_status})")
        else:
            self.tel_ip.configure(text="Auf Klick (Telemetrie)")
        self._update_event_horizon_ui()
        self._update_tray_appearance()

    # ------------------------------------------------------------------
    # SCIENTIFIC WIREGUARD CONFIG OPTIMIZER — UI-HANDLER & RENDERING
    # ------------------------------------------------------------------

    def _on_sci_use_active_tunnel(self) -> None:
        self._sci_custom_conf_path = None
        sel = self.var_tunnel.get()
        self.lbl_sci_source.configure(text=f"Quelle: Aktiver Tunnel ({sel})")
        self.logger.info(f"[Optimizer] Quelle auf aktiven Tunnel '{sel}' gesetzt.")

    def _on_sci_pick_conf(self) -> None:
        file_path = filedialog.askopenfilename(
            title="WireGuard .conf-Datei für wissenschaftliche Analyse wählen",
            filetypes=[("WireGuard Konfiguration", "*.conf"), ("Alle Dateien", "*.*")],
        )
        if not file_path:
            return
        self._sci_custom_conf_path = Path(file_path)
        self.lbl_sci_source.configure(text=f"Quelle: {self._sci_custom_conf_path.name}")
        self.logger.info(f"[Optimizer] Konfigurationsdatei gewählt: {self._sci_custom_conf_path.name}")

    def _on_sci_analyze(self) -> None:
        if self._sci_running:
            self.logger.warn("[Optimizer] Eine Analyse läuft bereits – bitte kurz warten.")
            return
        self._sci_running = True
        custom_path = self._sci_custom_conf_path
        force_v6 = bool(self.var_sci_ipv6_reserve.get())

        self.btn_sci_analyze.configure(state="disabled", text="Messe Pfad-MTU (PMTUD) & analysiere...")
        self.btn_sci_apply.configure(state="disabled")
        try:
            self.sci_progress.start()
        except Exception:
            pass

        def worker() -> None:
            report: Optional[ScientificAnalysisReport] = None
            err_msg = ""
            try:
                report = self.engine.analyze_wireguard_config(
                    conf_path=custom_path,
                    force_ipv6_reserve=force_v6,
                )
            except Exception as exc:
                err_msg = str(exc)
                self.logger.error(f"[Optimizer] Analyse fehlgeschlagen: {exc}")

            def finish() -> None:
                self._sci_running = False
                try:
                    self.sci_progress.stop()
                    self.sci_progress.set(1.0 if report else 0.0)
                except Exception:
                    pass
                self.btn_sci_analyze.configure(
                    state="normal",
                    text="Wissenschaftliche Analyse starten (PMTUD + Audit)",
                )
                if report is not None:
                    self._sci_last_report = report
                    self._render_scientific_report(report)
                elif err_msg:
                    self.lbl_sci_frag.configure(text=f"Fehler: {err_msg}", text_color=C_DANGER)

            self._schedule_ui(finish)

        threading.Thread(target=worker, daemon=True, name="ScientificOptimizerWorker").start()

    def _render_scientific_report(self, report: ScientificAnalysisReport) -> None:
        """Zeigt Formel, Score, Vorher/Nachher-Diffs und strikt [REDACTED] Config-Vorschau an."""
        score_color = (
            C_SUCCESS if report.quality_score >= 85 else (C_WARN if report.quality_score >= 60 else C_DANGER)
        )
        self.lbl_sci_score.configure(text=f"Score: {report.quality_score} / 100", text_color=score_color)
        self.lbl_sci_frag.configure(text=report.fragmentation_status, text_color=score_color)
        self.lbl_sci_formula.configure(text=report.pmtud.formula_text)

        ep_txt = "—"
        if report.endpoint_latency:
            el = report.endpoint_latency
            if el.received > 0:
                ep_txt = f"{el.host}: Ø {el.avg_ms} ms | Jitter {el.jitter_ms} ms | Verlust {el.loss_pct} %"
            else:
                ep_txt = f"{el.host}: keine ICMP-Antwort"
        self.lbl_sci_diag_line.configure(
            text=f"Endpoint: {ep_txt}\nDNS / Tunnel-Modus: {report.tunnel_mode} · {report.dns_leak_warning}"
        )

        # Alte Diff-Karten sauber entfernen
        for child in list(self.sci_diffs_frame.winfo_children()):
            try:
                child.destroy()
            except Exception:
                pass

        for idx, item in enumerate(report.diffs):
            card = ctk.CTkFrame(self.sci_diffs_frame, fg_color=C_PANEL, corner_radius=8)
            card.grid(row=idx, column=0, sticky="ew", pady=4)
            card.grid_columnconfigure(0, weight=1)

            top = ctk.CTkFrame(card, fg_color="transparent")
            top.grid(row=0, column=0, sticky="ew", padx=10, pady=(8, 2))

            ctk.CTkLabel(
                top,
                text=item.parameter,
                font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
                text_color=C_TEXT,
            ).pack(side="left")

            st_color = (
                C_SUCCESS
                if item.status == "OK"
                else (C_DANGER if item.status == "WARNUNG" else ("#38BDF8" if item.status == "OPTIMIEREN" else C_WARN))
            )
            ctk.CTkLabel(
                top,
                text=item.status,
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                text_color=st_color,
            ).pack(side="right")

            ctk.CTkLabel(
                card,
                text=f"Vorher: {item.before}   →   Nachher: {item.after}",
                font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
                text_color="#E2E8F0",
                wraplength=520,
                justify="left",
                anchor="w",
            ).grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 2))

            ctk.CTkLabel(
                card,
                text=item.reason,
                font=ctk.CTkFont(family="Segoe UI", size=11),
                text_color=C_MUTED,
                wraplength=520,
                justify="left",
                anchor="w",
            ).grid(row=2, column=0, sticky="ew", padx=10, pady=(0, 8))

        # Redacted Vorschau (garantiert ohne PrivateKey/PresharedKey im Klartext)
        self.txt_sci_preview.configure(state="normal")
        self.txt_sci_preview.delete("1.0", "end")
        self.txt_sci_preview.insert("1.0", redact_wg_conf_text(report.after_preview_redacted))
        self.txt_sci_preview.configure(state="disabled")

        self.btn_sci_apply.configure(
            state="normal",
            text=f"Wissenschaftliche Optimierung anwenden (MTU {report.recommended_mtu} B + .bak Backup)",
        )

    def _on_sci_apply(self) -> None:
        report = self._sci_last_report
        if report is None:
            self.logger.warn("[Optimizer] Bitte zuerst eine Analyse ausführen.")
            return
        if is_windows() and not is_admin() and (report.is_dpapi_only or bool(report.tunnel_name)):
            if not self._require_admin_guard("Wissenschaftliche WireGuard-Optimierung anwenden"):
                return

        confirm = messagebox.askyesno(
            "Wissenschaftliche Optimierung anwenden",
            f"Profil: {report.source_label}\n"
            f"Optimale Tunnel-MTU: {report.recommended_mtu} B\n"
            f"PersistentKeepalive: {report.recommended_keepalive} s\n\n"
            "Es wird automatisch ein Backup (<name>.conf.bak) angelegt und der aktive Tunnel "
            "danach kontrolliert neu synchronisiert. Fortfahren?",
        )
        if not confirm:
            return

        self.btn_sci_apply.configure(state="disabled", text="Wende Optimierung an...")

        def job() -> None:
            ok, msg = self.engine.apply_scientific_optimization(report)
            if ok:
                self.logger.ok(f"[Optimizer] {msg}")
            else:
                self.logger.error(f"[Optimizer] {msg}")
            self._schedule_ui(
                lambda: self.btn_sci_apply.configure(
                    state="normal",
                    text=f"Wissenschaftliche Optimierung anwenden (MTU {report.recommended_mtu} B + .bak Backup)",
                )
            )

        self._run_async(job)

    # ------------------------------------------------------------------
    # TAB 3: EVENT HORIZON AI DNS-BLACKHOLE (100 % LOKAL & ZERO-MITM)
    # ------------------------------------------------------------------

    def _build_tab_event_horizon(self, tab_parent: ctk.CTkFrame) -> None:
        scroll = ctk.CTkScrollableFrame(tab_parent, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=4, pady=4)
        scroll.grid_columnconfigure(0, weight=1)

        # 1. STATUS- & STEUERKARTE
        ctrl_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        ctrl_card.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        ctrl_card.grid_columnconfigure(0, weight=1)

        hdr = ctk.CTkFrame(ctrl_card, fg_color="transparent")
        hdr.grid(row=0, column=0, sticky="ew", padx=12, pady=(10, 4))
        ctk.CTkLabel(
            hdr,
            text="EVENT HORIZON AI DNS-BLACKHOLE",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color="#A855F7",
        ).pack(side="left")

        self.lbl_eh_status_badge = ctk.CTkLabel(
            hdr,
            text="BEREIT (AUS)",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color=C_MUTED,
        )
        self.lbl_eh_status_badge.pack(side="right")

        ctk.CTkLabel(
            ctrl_card,
            text=(
                "100 % lokaler DNS-Schutz (127.0.0.1:53 · Zero-MITM · Zero-Phone-Home): "
                "Blockiert Werbung, Tracker, CNAME-Cloaking & DGA-Malware lokal per Offline-KI "
                "mit Zero-Breakage-Whitelist und automatischem Windows-DNS-Crash-Backup."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 8))

        # Haupt-Buttons (2x2 Grid -> nichts abgeschnitten)
        btn_grid = ctk.CTkFrame(ctrl_card, fg_color="transparent")
        btn_grid.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 8))
        btn_grid.grid_columnconfigure((0, 1), weight=1)

        self.btn_eh_start = ctk.CTkButton(
            btn_grid,
            text="Event Horizon starten (Port 53)",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=34,
            command=self._on_eh_start,
        )
        self.btn_eh_start.grid(row=0, column=0, sticky="ew", padx=(0, 4), pady=(0, 6))

        self.btn_eh_stop = ctk.CTkButton(
            btn_grid,
            text="Stoppen & DNS wiederherstellen",
            fg_color=C_DANGER,
            hover_color=C_DANGER_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=34,
            command=self._on_eh_stop,
        )
        self.btn_eh_stop.grid(row=0, column=1, sticky="ew", padx=(4, 0), pady=(0, 6))

        self.btn_eh_pause = ctk.CTkButton(
            btn_grid,
            text="5 Min. pausieren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=self._on_eh_pause,
        )
        self.btn_eh_pause.grid(row=1, column=0, sticky="ew", padx=(0, 4))

        self.btn_eh_load_list = ctk.CTkButton(
            btn_grid,
            text="Blocklist (.txt/.hosts) laden",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=self._on_eh_load_blocklist,
        )
        self.btn_eh_load_list.grid(row=1, column=1, sticky="ew", padx=(4, 0))

        # Modus & Verschlüsselter Upstream
        opt_frame = ctk.CTkFrame(ctrl_card, fg_color=C_PANEL, corner_radius=8)
        opt_frame.grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 10))
        opt_frame.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            opt_frame,
            text="Schutzmodus:",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=(10, 8), pady=(8, 4))

        self.opt_eh_mode = ctk.CTkOptionMenu(
            opt_frame,
            variable=self.var_eh_mode,
            values=[
                EH_MODE_LABELS[BlackholeMode.SCIENTIFIC],
                EH_MODE_LABELS[BlackholeMode.STRICT],
                EH_MODE_LABELS[BlackholeMode.KILL_SWITCH],
            ],
            fg_color=C_SURFACE,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            command=self._on_eh_mode_changed,
        )
        self.opt_eh_mode.grid(row=0, column=1, sticky="ew", padx=(0, 10), pady=(8, 4))

        ctk.CTkLabel(
            opt_frame,
            text="Upstream (DoH):",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=1, column=0, sticky="w", padx=(10, 8), pady=4)

        self.opt_eh_upstream = ctk.CTkOptionMenu(
            opt_frame,
            variable=self.var_eh_upstream,
            values=[
                EH_UPSTREAM_LABELS[UpstreamProvider.QUAD9_DOH],
                EH_UPSTREAM_LABELS[UpstreamProvider.MULLVAD_DOH],
                EH_UPSTREAM_LABELS[UpstreamProvider.CLOUDFLARE_DOH],
                EH_UPSTREAM_LABELS[UpstreamProvider.WIREGUARD_DNS],
            ],
            fg_color=C_SURFACE,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            command=self._on_eh_upstream_changed,
        )
        self.opt_eh_upstream.grid(row=1, column=1, sticky="ew", padx=(0, 10), pady=4)

        self.sw_eh_auto_ks = ctk.CTkSwitch(
            opt_frame,
            text="Auto-Kill-Switch bei WireGuard-Abbruch (* -> 0.0.0.0, LAN bleibt erreichbar)",
            variable=self.var_eh_auto_ks,
            command=self._on_eh_toggle_auto_ks,
            progress_color=C_DANGER,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_TEXT,
        )
        self.sw_eh_auto_ks.grid(row=2, column=0, columnspan=2, sticky="w", padx=10, pady=(4, 8))

        # 2. 4-CELL TELEMETRIE-STREIFEN (KPI)
        kpi_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        kpi_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        kpi_card.grid_columnconfigure((0, 1), weight=1)

        self.lbl_eh_kpi_swallowed = self._create_eh_kpi_cell(kpi_card, 0, 0, "VERSCHLUCKT (BLACKHOLE)", "0")
        self.lbl_eh_kpi_ai = self._create_eh_kpi_cell(kpi_card, 0, 1, "KI- & CNAME-TREFFER", "0")
        self.lbl_eh_kpi_latency = self._create_eh_kpi_cell(kpi_card, 1, 0, "Ø DNS-LATENZ", "0.0 ms")
        self.lbl_eh_kpi_saved = self._create_eh_kpi_cell(kpi_card, 1, 1, "GESCH. ERSPARNIS / REGELN", "0 KB")

        # 3. LOKALER OFFLINE KI-ANALYSATOR & ERKLÄR-ASSISTENT (1-KLICK RETTEN / BLOCKIEREN)
        ai_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        ai_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        ai_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            ai_card,
            text="LOKALE OFFLINE-KI & 1-KLICK WHITELIST-RETTUNG",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 6))

        row_in = ctk.CTkFrame(ai_card, fg_color="transparent")
        row_in.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 6))
        row_in.grid_columnconfigure(0, weight=1)

        self.ent_eh_domain = ctk.CTkEntry(
            row_in,
            textvariable=self.var_eh_domain_input,
            placeholder_text="Domain prüfen, retten oder blockieren (z. B. x9q4m8k2p7z1.xyz oder tracker.example.com)",
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Consolas", size=11),
            height=32,
        )
        self.ent_eh_domain.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        ctk.CTkButton(
            row_in,
            text="KI prüfen & erklären",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=32,
            width=135,
            command=self._on_eh_check_domain,
        ).grid(row=0, column=1)

        row_act = ctk.CTkFrame(ai_card, fg_color="transparent")
        row_act.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 6))
        row_act.grid_columnconfigure((0, 1), weight=1)

        ctk.CTkButton(
            row_act,
            text="Aus dem Schwarzen Loch retten (Whitelist)",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=self._on_eh_rescue_domain,
        ).grid(row=0, column=0, sticky="ew", padx=(0, 4))

        ctk.CTkButton(
            row_act,
            text="Domain dauerhaft blockieren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_DANGER,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=self._on_eh_block_domain,
        ).grid(row=0, column=1, sticky="ew", padx=(4, 0))

        self.lbl_eh_explanation = ctk.CTkLabel(
            ai_card,
            text="Gib oben eine beliebige Domain ein, um Entropie, DGA-/Phishing-Score und eine verständliche deutsche Erklärung zu erhalten (funktioniert auch offline ohne aktiven Port 53).",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
            anchor="w",
        )
        self.lbl_eh_explanation.grid(row=3, column=0, sticky="ew", padx=12, pady=(2, 10))

        # 4. LIVE-DOMAIN-FEED (LETZTE DNS-EREIGNISSE)
        feed_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        feed_card.grid(row=3, column=0, sticky="ew", pady=(0, 8))
        feed_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            feed_card,
            text="LIVE-DNS-EREIGNISSTROM (LETZTE ANFRAGEN)",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))

        self.txt_eh_feed = ctk.CTkTextbox(
            feed_card,
            height=175,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#070C16",
            text_color="#CBD5E1",
            border_color=C_BORDER,
            border_width=1,
            corner_radius=8,
            wrap="none",
        )
        self.txt_eh_feed.grid(row=1, column=0, sticky="ew", padx=12, pady=(0, 10))
        self.txt_eh_feed.insert(
            "1.0",
            "Noch keine DNS-Anfragen protokolliert. Starte Event Horizon oder teste eine Domain im KI-Analysator oben.\n",
        )
        self.txt_eh_feed.configure(state="disabled")

    def _create_eh_kpi_cell(
        self, parent: ctk.CTkFrame, row: int, col: int, title: str, initial: str
    ) -> ctk.CTkLabel:
        cell = ctk.CTkFrame(parent, fg_color=C_PANEL, corner_radius=8)
        cell.grid(
            row=row,
            column=col,
            sticky="ew",
            padx=(10 if col == 0 else 4, 4 if col == 0 else 10),
            pady=(8 if row == 0 else 4, 4 if row == 0 else 8),
        )
        ctk.CTkLabel(
            cell,
            text=title,
            font=ctk.CTkFont(family="Segoe UI", size=10, weight="bold"),
            text_color=C_MUTED,
        ).pack(anchor="w", padx=10, pady=(6, 1))
        val = ctk.CTkLabel(
            cell,
            text=initial,
            font=ctk.CTkFont(family="Consolas", size=13, weight="bold"),
            text_color=C_TEXT,
        )
        val.pack(anchor="w", padx=10, pady=(0, 6))
        return val

    def _bind_event_horizon_callbacks(self) -> None:
        eh = self.engine.event_horizon

        def trigger_refresh(*_args: Any) -> None:
            if self._eh_ui_refresh_pending or self._is_closing:
                return
            self._eh_ui_refresh_pending = True

            def _do() -> None:
                self._eh_ui_refresh_pending = False
                self._update_event_horizon_ui()

            self._schedule_ui(_do)

        eh.on_domain_swallowed.append(trigger_refresh)
        eh.on_domain_allowed.append(trigger_refresh)
        eh.on_ai_threat.append(trigger_refresh)
        eh.on_kill_switch_changed.append(trigger_refresh)

    def _update_event_horizon_ui(self) -> None:
        if not hasattr(self, "lbl_eh_status_badge"):
            return
        eh = self.engine.event_horizon
        stats = eh.get_stats()

        if stats.running:
            if stats.mode == BlackholeMode.KILL_SWITCH.value:
                self.lbl_eh_status_badge.configure(text="KILL-SWITCH AKTIV", text_color=C_DANGER)
            elif stats.mode == BlackholeMode.PAUSED.value:
                rem = max(0, int(stats.paused_until_ts - time.time()))
                self.lbl_eh_status_badge.configure(text=f"PAUSIERT ({rem} s)", text_color=C_WARN)
            else:
                self.lbl_eh_status_badge.configure(
                    text=f"AKTIV ({stats.bind_address})", text_color=C_SUCCESS
                )
        elif stats.port_conflict_reason:
            self.lbl_eh_status_badge.configure(text="PAUSIERT (Port-Konflikt)", text_color=C_WARN)
        else:
            self.lbl_eh_status_badge.configure(text="BEREIT (AUS)", text_color=C_MUTED)

        self.lbl_eh_kpi_swallowed.configure(
            text=f"{stats.swallowed_total} / {stats.total_queries}",
            text_color="#A855F7" if stats.swallowed_total > 0 else C_TEXT,
        )
        self.lbl_eh_kpi_ai.configure(
            text=f"{stats.ai_threats_detected} KI | {stats.cname_cloaked_blocked} CNAME",
            text_color=C_WARN if stats.ai_threats_detected > 0 else C_TEXT,
        )
        self.lbl_eh_kpi_latency.configure(text=f"{stats.avg_latency_ms:.2f} ms")
        self.lbl_eh_kpi_saved.configure(
            text=f"{stats.estimated_saved_kb:.0f} KB | {stats.blocklist_size} Regeln"
        )

        # Live-Feed aktualisieren
        events: List[DnsEventRecord] = list(eh.recent_events)[:40]
        if events:
            lines = []
            for ev in events:
                ai_tag = f" [AI {ev.ai_score:.2f}]" if ev.ai_score >= 0.50 else ""
                lines.append(
                    f"{ev.timestamp} [{ev.action:<11}] {ev.qtype:<5} {ev.domain}{ai_tag} ({ev.latency_ms:.1f} ms) — {ev.reason}"
                )
            self.txt_eh_feed.configure(state="normal")
            self.txt_eh_feed.delete("1.0", "end")
            self.txt_eh_feed.insert("1.0", "\n".join(lines) + "\n")
            self.txt_eh_feed.configure(state="disabled")

    def _on_eh_start(self) -> None:
        if not self._require_admin_guard("Event Horizon AI DNS-Blackhole starten (Port 53 & lokales DNS-Backup)"):
            return

        def job() -> None:
            adapters: List[str] = []
            if is_windows():
                nic = self.engine.detect_physical_nic()
                if nic and nic.get("Name"):
                    adapters.append(str(nic["Name"]))
                tunnel = self.engine.get_selected_tunnel()
                if tunnel and is_tunnel_active(tunnel):
                    adapters.append(tunnel.name)
            ok, msg = self.engine.event_horizon.start(bind_adapters=adapters or None)
            if not ok and not msg.startswith("Pausiert (Port-Konflikt)"):
                self.logger.error(f"[Event Horizon] {msg}")
            self._schedule_ui(self._update_event_horizon_ui)

        self._run_async(job)

    def _on_eh_stop(self) -> None:
        def job() -> None:
            self.engine.event_horizon.stop(restore_dns=True)
            self._schedule_ui(self._update_event_horizon_ui)

        self._run_async(job)

    def _on_eh_pause(self) -> None:
        eh = self.engine.event_horizon
        if eh.mode == BlackholeMode.PAUSED:
            eh.resume_from_pause()
            self.btn_eh_pause.configure(text="5 Min. pausieren")
        else:
            eh.pause_for_seconds(300)
            self.btn_eh_pause.configure(text="Pause jetzt beenden")
        self._update_event_horizon_ui()

    def _on_eh_mode_changed(self, selected_label: str) -> None:
        for mode, label in EH_MODE_LABELS.items():
            if label == selected_label:
                self.engine.event_horizon.set_mode(mode)
                break
        self._update_event_horizon_ui()

    def _on_eh_upstream_changed(self, selected_label: str) -> None:
        tunnel = self.engine.get_selected_tunnel()
        wg_dns = tunnel.dns if tunnel and tunnel.dns else ""
        for prov, label in EH_UPSTREAM_LABELS.items():
            if label == selected_label:
                self.engine.event_horizon.set_upstream(prov, wireguard_dns_ip=wg_dns)
                break
        self._update_event_horizon_ui()

    def _on_eh_toggle_auto_ks(self) -> None:
        self.engine.event_horizon.set_auto_kill_switch(bool(self.var_eh_auto_ks.get()))
        self._update_event_horizon_ui()

    def _on_eh_load_blocklist(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Lokale Blocklist (.txt oder .hosts) in Event Horizon laden",
            filetypes=[("Blocklist / Hosts", "*.txt *.hosts *.list"), ("Alle Dateien", "*.*")],
        )
        if not file_path:
            return
        ok, count, msg = self.engine.event_horizon.load_hosts_or_domain_file(Path(file_path))
        if ok:
            self.lbl_eh_explanation.configure(text=f"Blocklist geladen: {msg}", text_color=C_SUCCESS)
        else:
            self.lbl_eh_explanation.configure(text=msg, text_color=C_DANGER)
        self._update_event_horizon_ui()

    def _on_eh_check_domain(self) -> None:
        raw = self.var_eh_domain_input.get().strip()
        if not raw:
            self.lbl_eh_explanation.configure(
                text="Bitte gib eine Domain ein (z. B. doubleclick.net oder x9q4m8k2p7z1.xyz).",
                text_color=C_WARN,
            )
            return
        exp = self.engine.event_horizon.explain_domain(raw)
        verdict_color = (
            C_DANGER
            if exp.verdict in ("BLOCKED", "KI-BLOCK", "CNAME-BLOCK", "KILL-SWITCH")
            else (C_WARN if exp.verdict == "AUDIT" else C_SUCCESS)
        )
        summary = (
            f"Urteil: [{exp.verdict}] {exp.domain} (KI-Score {exp.ai_score:.2f} · Entropie {exp.entropy:.2f} Bit)\n"
            f"Was ist das? {exp.what_is_it}\n"
            f"Warum? {exp.why_decision}\n"
            f"Auswirkung: {exp.whitelist_impact}"
        )
        self.lbl_eh_explanation.configure(text=summary, text_color=verdict_color)
        self.logger.info(f"[Event Horizon KI-Check] {exp.domain} -> {exp.verdict} (Score {exp.ai_score:.2f})")

    def _on_eh_rescue_domain(self) -> None:
        raw = self.var_eh_domain_input.get().strip()
        if not raw:
            self.lbl_eh_explanation.configure(text="Bitte zuerst eine Domain eingeben.", text_color=C_WARN)
            return
        ok, msg = self.engine.event_horizon.rescue_domain(raw)
        self.lbl_eh_explanation.configure(text=msg, text_color=C_SUCCESS if ok else C_DANGER)
        self._update_event_horizon_ui()

    def _on_eh_block_domain(self) -> None:
        raw = self.var_eh_domain_input.get().strip()
        if not raw:
            self.lbl_eh_explanation.configure(text="Bitte zuerst eine Domain eingeben.", text_color=C_WARN)
            return
        ok, msg = self.engine.event_horizon.block_domain(raw)
        self.lbl_eh_explanation.configure(text=msg, text_color=C_WARN if ok else C_DANGER)
        self._update_event_horizon_ui()

    # ------------------------------------------------------------------
    # SYSTEM-TRAY (PYSTRAY)
    # ------------------------------------------------------------------

    def _start_tray(self) -> None:
        menu = pystray.Menu(
            pystray.MenuItem("Dashboard öffnen", self._tray_show_window, default=True),
            pystray.MenuItem("Alles jetzt starten (Max Power + VPN)", self._tray_run_all),
            pystray.MenuItem("WireGuard neu starten", self._tray_restart_wg),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("Beenden", self._tray_quit),
        )
        self._tray_icon = pystray.Icon(
            "Win11NetMaxPro",
            create_tray_icon_image("WARN"),
            "WIN11 NETMAX PRO | Initialisiere...",
            menu,
        )
        threading.Thread(target=self._tray_icon.run, daemon=True, name="TrayThread").start()

    def _update_tray_appearance(self) -> None:
        if not self._tray_icon:
            return
        st = self.engine.state
        if st.power_status == "OK" and st.nic_status == "OK" and st.wg_status == "OK":
            key = "OK"
        elif "ERR" in (st.power_status, st.nic_status, st.wg_status):
            key = "ERR"
        else:
            key = "WARN"

        ping_str = f"{st.ping_ms} ms" if st.ping_ms is not None else "n/a"
        tooltip = f"WIN11 NETMAX PRO | Power: {st.power_status} | VPN: {st.wg_status} ({ping_str})"
        try:
            self._tray_icon.title = tooltip[:120]
            if key != self._tray_status_key:
                self._tray_status_key = key
                self._tray_icon.icon = create_tray_icon_image(key)
        except Exception:
            pass

    def _tray_show_window(self, *_args: Any) -> None:
        self._schedule_ui(self.show_dashboard)

    def _tray_run_all(self, *_args: Any) -> None:
        self._schedule_ui(self._on_master_start)

    def _tray_restart_wg(self, *_args: Any) -> None:
        self._schedule_ui(lambda: self._on_wg_action("restart"))

    def _tray_quit(self, *_args: Any) -> None:
        self._schedule_ui(self._shutdown_completely)

    def show_dashboard(self) -> None:
        self.deiconify()
        self.state("normal")
        self.lift()
        self.focus_force()

    def _on_window_close(self) -> None:
        self.withdraw()
        self.logger.info("Fenster ins System-Tray minimiert (Doppelklick zum Öffnen).")

    def _shutdown_completely(self) -> None:
        self._is_closing = True
        self._stop_event.set()
        try:
            self.engine.event_horizon.stop(restore_dns=True)
        except Exception:
            pass
        for dlg_attr in ("_scan_dialog", "_tutorial_dialog", "_legal_dialog"):
            dlg = getattr(self, dlg_attr, None)
            if dlg is not None:
                try:
                    if dlg.winfo_exists():
                        dlg.destroy()
                except Exception:
                    pass
                setattr(self, dlg_attr, None)
        if self._tray_icon:
            try:
                self._tray_icon.stop()
            except Exception:
                pass
        try:
            self.logger.close()
        except Exception:
            pass
        try:
            self.quit()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass

    # ------------------------------------------------------------------
    # HINTERGRUND-THREADS (ERSTSTART-SCAN, TELEMETRIE, WATCHDOG)
    # ------------------------------------------------------------------

    def _initial_load(self) -> None:
        first_run = not bool(self.config.get("first_run_completed", False))
        show_tut = bool(self.config.get("show_tutorial_on_start", True))

        def worker() -> None:
            # Crash-Recovery (rein lokale JSON-Prüfung, 0 externe Netzwerkanfragen)
            self.engine.event_horizon.recover_from_previous_crash_if_needed()
            scan_res = self.engine.run_readonly_system_scan()
            if self._is_closing or self._stop_event.is_set():
                return
            self.engine.refresh_telemetry()
            if self._is_closing or self._stop_event.is_set():
                return
            # Keine automatische externe HTTPS-Abfrage beim App-Start (strikt Zero-Phone-Home;
            # externe IP wird ausschließlich auf explizite Nutzeraktion abgerufen).
            self._schedule_ui(self._apply_state_to_ui)

            if self.autostart_mode:
                self.logger.info("Parameter --autostart erkannt – starte 5-Stufen-Sequenz...")
                self.engine.run_full_boot_sequence(force_restart_vpn=True)
                self.engine.refresh_telemetry()
                self._schedule_ui(self._apply_state_to_ui)
                return

            if not self.start_minimized:
                if first_run:
                    self._schedule_ui(
                        lambda: self._open_scan_dialog(
                            scan_res,
                            on_completed=(lambda: self._open_tutorial(0)) if show_tut else None,
                        )
                    )
                elif show_tut:
                    self._schedule_ui(lambda: self._open_tutorial(0))

        threading.Thread(target=worker, daemon=True, name="InitWorker").start()

    def _start_background_workers(self) -> None:
        def watchdog_loop() -> None:
            while not self._stop_event.is_set():
                interval = max(15, int(self.config.get("watchdog_interval_sec", 30)))
                if self._stop_event.wait(interval):
                    break
                try:
                    self.engine.watchdog_tick()
                    self.engine.refresh_telemetry()
                    self._schedule_ui(self._apply_state_to_ui)
                except Exception as exc:
                    self.logger.warn(f"Hintergrund-Zyklus Hinweis: {exc}")

        threading.Thread(target=watchdog_loop, daemon=True, name="WatchdogWorker").start()

    # ------------------------------------------------------------------
    # UI-EVENT-HANDLER (ALLE TK-VARIABLEN WERDEN IM MAIN-THREAD GELESEN)
    # ------------------------------------------------------------------

    def _require_admin_guard(self, action_label: str) -> bool:
        if not is_windows() or is_admin():
            return True
        ask = messagebox.askyesno(
            "Administratorrechte erforderlich",
            f"Für '{action_label}' sind Windows-Administratorrechte erforderlich.\n\n"
            "Möchtest du die Anwendung jetzt als Administrator neu starten?",
        )
        if ask and relaunch_as_admin(sys.argv[1:]):
            self._shutdown_completely()
        return False

    def _run_async(self, fn: Callable[[], None]) -> None:
        def wrapper() -> None:
            try:
                fn()
            except Exception as exc:
                self.logger.error(f"Unerwarteter Fehler: {exc}")
            finally:
                try:
                    self.engine.refresh_telemetry()
                except Exception:
                    pass
                self._schedule_ui(self._apply_state_to_ui)

        threading.Thread(target=wrapper, daemon=True).start()

    def _save_toggles(self) -> None:
        self.config.update(
            {
                "power_ultimate": bool(self.var_power.get()),
                "usb_pcie_max_power": bool(self.var_power.get()),
                "nic_power_saving_off": bool(self.var_nic.get()),
                "rss_tcp_tuning": bool(self.var_rss.get()),
                "telemetry_reduction": bool(self.var_telemetry.get()),
                "firewall_wg_protection": bool(self.var_firewall.get()),
                "mtu_optimize_1360": bool(self.var_mtu.get()),
                "watchdog_enabled": bool(self.var_watchdog.get()),
                "scientific_ipv6_reserve": bool(self.var_sci_ipv6_reserve.get()),
            }
        )
        self.logger.info("Einstellungen lokal in user_config.json gespeichert.")

    def _on_master_start(self) -> None:
        if not self._require_admin_guard("Alles jetzt starten (Max Power + VPN)"):
            return
        self._save_toggles()
        self._run_async(lambda: self.engine.run_full_boot_sequence(force_restart_vpn=True))

    def _on_safe_rollback(self) -> None:
        if not self._require_admin_guard("Safe Rollback"):
            return
        confirm = messagebox.askyesno(
            "Safe Rollback bestätigen",
            "Sollen Energieplan, NIC-Stromsparmodi, Telemetrie-Richtlinie und die benutzerdefinierte "
            "WireGuard-Firewall-Regel auf Windows-Standard zurückgesetzt werden?\n\n"
            "(WireGuard-Profile bleiben unberührt.)",
        )
        if not confirm:
            return
        self._run_async(self.engine.run_safe_rollback)

    def _on_tunnel_selected(self, choice: str) -> None:
        if choice and choice not in ("Suche...", "Kein Tunnel gefunden"):
            self.engine.mark_tunnel_managed(choice)
            self.config.set("selected_tunnel", choice)
            self.logger.info(f"Aktiver WireGuard-Tunnel gewählt: {choice}")
            self._run_async(lambda: None)

    def _on_refresh_tunnels(self) -> None:
        self.logger.info("Aktualisiere WireGuard-Dienste & Profile...")
        self._run_async(lambda: self.engine.discover_tunnels())

    def _on_wg_action(self, action: str) -> None:
        if not self._require_admin_guard(f"WireGuard-Aktion ({action})"):
            return
        tunnel = self.var_tunnel.get()
        if not tunnel or tunnel in ("Suche...", "Kein Tunnel gefunden"):
            self.logger.warn("Kein gültiger WireGuard-Tunnel ausgewählt.")
            return

        def job() -> None:
            if not self.engine.op_lock.acquire(blocking=False):
                self.logger.warn("Ein Vorgang läuft bereits – bitte kurz warten.")
                return
            try:
                if action == "stop":
                    self.engine.stop_tunnel(tunnel)
                elif action == "start":
                    gw_ok, _ = self.engine.run_stage4_gateway_test()
                    if gw_ok:
                        self.engine.start_or_restart_tunnel(tunnel, force_restart=False)
                        self.engine.refresh_external_ip()
                elif action == "restart":
                    gw_ok, _ = self.engine.run_stage4_gateway_test()
                    if gw_ok:
                        self.engine.start_or_restart_tunnel(tunnel, force_restart=True)
                        self.engine.refresh_external_ip()
            finally:
                self.engine.op_lock.release()

        self._run_async(job)

    def _on_import_profile(self) -> None:
        if not self._require_admin_guard("WireGuard .conf-Import"):
            return
        file_path = filedialog.askopenfilename(
            title="WireGuard .conf-Profil importieren",
            filetypes=[("WireGuard Konfiguration", "*.conf"), ("Alle Dateien", "*.*")],
        )
        if not file_path:
            return

        def job() -> None:
            ok, msg = self.engine.import_wireguard_profile(Path(file_path))
            if ok:
                self.logger.ok(msg)
            else:
                self.logger.error(msg)

        self._run_async(job)

    def _on_apply_mtu_now(self) -> None:
        def job() -> None:
            tunnel = self.engine.get_selected_tunnel()
            if not tunnel:
                self.logger.warn("Kein Tunnel für MTU-Optimierung ausgewählt.")
                return
            ok, msg = self.engine.optimize_mtu_1360(tunnel)
            if ok:
                self.logger.ok(f"[{tunnel.name}] {msg}")
            else:
                self.logger.warn(f"[{tunnel.name}] {msg}")

        self._run_async(job)

    def _on_toggle_autostart(self) -> None:
        if not self._require_admin_guard("Autostart-Aufgabenplanung"):
            self.var_autostart.set(self.engine.state.autostart_enabled)
            return
        desired = bool(self.var_autostart.get())

        def job() -> None:
            ok, msg = self.engine.set_autostart(desired)
            if not ok:
                self.logger.error(msg)

        self._run_async(job)

    def _on_manual_telemetry(self) -> None:
        self.logger.info("Aktualisiere Live-Telemetrie & externe IP...")
        self._run_async(lambda: self.engine.refresh_external_ip())

    def _on_open_backup_dir(self) -> None:
        ok, bdir = self.engine.ensure_backup_dir()
        if ok and is_windows():
            try:
                os.startfile(str(bdir))  # type: ignore[attr-defined]
            except Exception as exc:
                self.logger.error(f"Konnte Backup-Ordner nicht öffnen: {exc}")
        else:
            self.logger.info(f"Backup-Ordner: {bdir}")

    def _on_open_log_file(self) -> None:
        if LOG_PATH.exists() and is_windows():
            try:
                os.startfile(str(LOG_PATH))  # type: ignore[attr-defined]
            except Exception as exc:
                self.logger.error(f"Konnte Log-Datei nicht öffnen: {exc}")

    def _on_copy_log_view(self) -> None:
        try:
            content = self.txt_log.get("1.0", "end").strip()
            safe_content = sanitize_log_text(content)
            self.clipboard_clear()
            self.clipboard_append(safe_content)
            self.logger.ok("Bereinigtes Live-Log in die Zwischenablage kopiert.")
        except Exception as exc:
            self.logger.warn(f"Kopieren in die Zwischenablage fehlgeschlagen: {exc}")

    def _on_clear_log_view(self) -> None:
        self.txt_log.configure(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.configure(state="disabled")


# ==============================================================================
# EINSTIEGSPUNKT (CLI-ARGUMENTE, SINGLE INSTANCE)
# ==============================================================================

def parse_args(argv: List[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=APP_TITLE)
    parser.add_argument(
        "--autostart",
        action="store_true",
        help="Führt beim Start automatisch die vollständige 5-Stufen-Boot-Sequenz aus.",
    )
    parser.add_argument(
        "--minimized",
        action="store_true",
        help="Startet minimiert direkt ins Windows-System-Tray.",
    )
    parser.add_argument(
        "--no-elevate",
        action="store_true",
        help="Internes Flag zur Vermeidung von UAC-Endlosschleifen.",
    )
    known_args, _unknown = parser.parse_known_args(argv)
    return known_args


def _report_fatal_startup_error(exc: BaseException) -> None:
    """Schreibt Startfehler nach crash_startup.log und zeigt unter Windows eine klare Meldung."""
    tb_text = sanitize_log_text(traceback.format_exc())
    crash_log = USER_DATA_DIR / "crash_startup.log"
    try:
        crash_log.parent.mkdir(parents=True, exist_ok=True)
        crash_log.write_text(tb_text, encoding="utf-8", errors="replace")
    except Exception:
        pass
    if is_windows():
        try:
            safe_err = sanitize_log_text(str(exc))
            msg = (
                f"{APP_TITLE} konnte nicht gestartet werden.\n\n"
                f"Fehler: {safe_err}\n\n"
                f"Details wurden bereinigt gespeichert unter:\n{crash_log}"
            )
            ctypes.windll.user32.MessageBoxW(None, msg, f"{APP_TITLE} - Startfehler", 0x10)
        except Exception:
            pass


def main() -> int:
    args = parse_args(sys.argv[1:])

    if is_windows() and args.autostart and not is_admin() and not args.no_elevate:
        if relaunch_as_admin(sys.argv[1:]):
            return 0

    guard = SingleInstanceGuard(MUTEX_NAME)
    if not guard.acquire():
        return 0

    try:
        config = ConfigManager(CONFIG_PATH, legacy_path=LEGACY_CONFIG_PATH)
        logger = AppLogger(LOG_PATH)
        logger.info(f"{APP_TITLE} v{APP_VERSION} gestartet (PID {os.getpid()}).")
        if config.last_load_recovered_corrupt:
            logger.warn(
                "Beschädigte user_config.json erkannt: Sicherung als user_config.json.corrupt.bak angelegt und Standardwerte geladen."
            )
        if not is_admin():
            logger.info(
                "Lesemodus aktiv (ohne Administratorrechte): System-Scan, Telemetrie und Anleitung verfügbar."
            )

        engine = NetMaxEngine(config=config, logger=logger)
        app = NetMaxDashboardApp(
            engine=engine,
            config=config,
            logger=logger,
            autostart_mode=args.autostart,
            start_minimized=args.minimized,
        )
        app.mainloop()
        return 0
    except Exception as exc:
        _report_fatal_startup_error(exc)
        return 1
    finally:
        guard.release()


if __name__ == "__main__":
    sys.exit(main())
```

## 2. `win11_suite/event_horizon_dns.py`

- **Pfad:** `win11_suite/event_horizon_dns.py` | **Zeilen:** 2076

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
EVENT HORIZON AI DNS-BLACKHOLE // MODUL FÜR WIN11 NETMAX PRO
=============================================================
100 % lokales, defensives DNS-Blackhole- & Privacy-Sinkhole-Modul (stdlib-only).

Kernprinzipien:
- Strikt lokal & legal: Filtert ausschließlich den eigenen lokalen DNS-Verkehr
  (127.0.0.1:53 bzw. lokale WireGuard-Schnittstelle).
- Zero-MITM: Installiert keinerlei Root-Zertifikate und bricht kein HTTPS auf.
- Zero-Phone-Home: 100 % Offline-KI-Heuristik; keinerlei Telemetrie oder Cloud-KI.
- Zero-Breakage: Kritische Whitelist (Banking, OCSP/CRL, NTP, Windows Update,
  Auth-Logins, LAN/fritz.box) wird niemals versehentlich blockiert.
- Crash-Safety: Persistentes DNS-Adapter-Backup vor jeder Änderung inkl.
  automatischem Recovery beim Neustart, Beenden und Safe Rollback.
"""

from __future__ import annotations

import collections
import contextlib
import datetime
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterator, List, Optional, Sequence, Set, Tuple

# ==============================================================================
# KONSTANTEN, ENUMS & STANDARD-LISTEN (ZERO-BREAKAGE)
# ==============================================================================

EVENT_HORIZON_VERSION = "2.2.0"
DNS_PORT_DEFAULT = 53
DNS_BIND_HOST = "127.0.0.1"
DOH_TIMEOUT_SEC = 3.5
UDP_UPSTREAM_TIMEOUT_SEC = 2.5

# RFC 8914 Extended DNS Error Codes
EDE_CODE_BLOCKED = 15
EDE_CODE_FILTERED = 17


class BlackholeMode(Enum):
    SCIENTIFIC = "scientific"    # Zero-Breakage (Score >= 0.90 block, 0.60-0.89 Audit)
    STRICT = "strict"            # KI-Strikt (Score >= 0.60 block)
    KILL_SWITCH = "kill_switch"  # Notfall-Kill-Switch (* -> 0.0.0.0, außer LAN/local)
    PAUSED = "paused"            # Temporär pausiert (z. B. 5 Minuten)


class UpstreamProvider(Enum):
    QUAD9_DOH = "quad9_doh"
    MULLVAD_DOH = "mullvad_doh"
    CLOUDFLARE_DOH = "cloudflare_doh"
    WIREGUARD_DNS = "wireguard_dns"


UPSTREAM_DOH_URLS: Dict[UpstreamProvider, str] = {
    UpstreamProvider.QUAD9_DOH: "https://9.9.9.9/dns-query",
    UpstreamProvider.MULLVAD_DOH: "https://dns.mullvad.net/dns-query",
    UpstreamProvider.CLOUDFLARE_DOH: "https://1.1.1.1/dns-query",
}

DOH_BOOTSTRAP_HOSTS: Dict[str, str] = {
    "dns.quad9.net": "9.9.9.9",
    "dns.mullvad.net": "194.242.2.2",
    "cloudflare-dns.com": "1.1.1.1",
}

UPSTREAM_LABELS: Dict[UpstreamProvider, str] = {
    UpstreamProvider.QUAD9_DOH: "Quad9 DoH (dns.quad9.net · Malware-Schutz)",
    UpstreamProvider.MULLVAD_DOH: "Mullvad DoH (dns.mullvad.net · No-Logs)",
    UpstreamProvider.CLOUDFLARE_DOH: "Cloudflare DoH (cloudflare-dns.com · Schnell)",
    UpstreamProvider.WIREGUARD_DNS: "WireGuard Tunnel-DNS (Zero-Leak direkt im VPN)",
}

MODE_LABELS: Dict[BlackholeMode, str] = {
    BlackholeMode.SCIENTIFIC: "Wissenschaftlich (Zero-Breakage)",
    BlackholeMode.STRICT: "KI-Strikt (Aggressiv)",
    BlackholeMode.KILL_SWITCH: "Notfall-Kill-Switch (Sofort Offline)",
    BlackholeMode.PAUSED: "Pausiert",
}

# Kritische Zero-Breakage-Whitelist: Banking, OCSP/CRL, NTP, OS-Updates, Auth, DoH-Upstreams
CRITICAL_ZERO_BREAKAGE_WHITELIST: Tuple[str, ...] = (
    # DoH-Upstreams selbst (verhindert Bootstrap-Deadlocks)
    "dns.quad9.net",
    "dns.mullvad.net",
    "cloudflare-dns.com",
    # Windows Update & Microsoft Core / Auth
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "download.microsoft.com",
    "ctldl.windowsupdate.com",
    "login.microsoftonline.com",
    "login.live.com",
    "account.microsoft.com",
    "msftconnecttest.com",
    "msftncsi.com",
    # Zertifikatsprüfung (OCSP / CRL / PKI)
    "ocsp.digicert.com",
    "crl3.digicert.com",
    "crl4.digicert.com",
    "ocsp.sectigo.com",
    "ocsp.pki.goog",
    "r3.o.lencr.org",
    "e5.o.lencr.org",
    "e6.o.lencr.org",
    "crl.microsoft.com",
    "oneocsp.microsoft.com",
    # Zeitsynchronisation (NTP)
    "time.windows.com",
    "pool.ntp.org",
    "time.cloudflare.com",
    "ptbtime1.ptb.de",
    "ptbtime2.ptb.de",
    # Auth- & Cloud-Kerne (Google / Apple / GitHub)
    "accounts.google.com",
    "appleid.apple.com",
    "icloud.com",
    "github.com",
    "raw.githubusercontent.com",
    # Online-Banking, Behörden & Zahlungsdienste (DACH & International)
    "sparkasse.de",
    "dkb.de",
    "ing.de",
    "commerzbank.de",
    "deutsche-bank.de",
    "postbank.de",
    "volksbank.de",
    "vr.de",
    "n26.com",
    "consorsbank.de",
    "paypal.com",
    "stripe.com",
    "klarna.com",
    "visa.com",
    "mastercard.com",
    "elster.de",
    "bundid.de",
    # Streaming- & Gaming-Kerne
    "steampowered.com",
    "steamcommunity.com",
    "xboxlive.com",
    "playstation.net",
    "netflix.com",
    "spotify.com",
    "twitch.tv",
    "youtube.com",
)

# Kuratierte Standard-Blockliste (Werbe-Tracker, Telemetrie, Fingerprinting, bekannte CNAME-Cloaker)
DEFAULT_BLOCKLIST_DOMAINS: Tuple[str, ...] = (
    # Werbe- & Tracker-Netzwerke
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "google-analytics.com",
    "analytics.google.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "taboola.com",
    "outbrain.com",
    "criteo.com",
    "criteo.net",
    "adnxs.com",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "casalemedia.com",
    "advertising.com",
    "adform.net",
    "scorecardresearch.com",
    "quantserve.com",
    "demdex.net",
    "krxd.net",
    "bluekai.com",
    "rlcdn.com",
    "exelator.com",
    "tapad.com",
    "adsrvr.org",
    "media.net",
    "amazon-adsystem.com",
    # Analytics, Session-Replay & Mobile-Tracking
    "hotjar.com",
    "mixpanel.com",
    "amplitude.com",
    "segment.io",
    "segment.com",
    "appsflyer.com",
    "adjust.com",
    "branch.io",
    "app-measurement.com",
    "crashlytics.com",
    "flurry.com",
    "bugsnag.com",
    "fullstory.com",
    "mouseflow.com",
    "clarity.ms",
    # Social-Tracking-Pixel
    "pixel.facebook.com",
    "an.facebook.com",
    "ads.tiktok.com",
    "analytics.tiktok.com",
    "ads-api.twitter.com",
    "analytics.twitter.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    "ct.pinterest.com",
    "trk.pinterest.com",
    # CNAME-Cloaking-Tracker (häufig hinter First-Party-Subdomains versteckt)
    "eulerian.net",
    "omtrdc.net",
    "2o7.net",
    "pardot.com",
    "at-o.net",
    "adobedc.net",
    "dnsdelegation.io",
    "storetail.io",
    "keyade.com",
    "wizaly.com",
    "np6.com",
    "actonsoftware.com",
    "mktoweb.com",
    # OS- & Browser-Telemetrie (Zero-Breakage-geprüft: Windows Update bleibt unberührt)
    "vortex.data.microsoft.com",
    "vortex-win.data.microsoft.com",
    "telemetry.microsoft.com",
    "watson.telemetry.microsoft.com",
    "oca.telemetry.microsoft.com",
    "sqm.telemetry.microsoft.com",
    "events.data.microsoft.com",
    "browser.events.data.msn.com",
    "telemetry.mozilla.org",
    "metrics.icloud.com",
)

# Lokale/Heimnetz-Suffixe (Split-Tunnel- & LAN-Schutz — niemals blockieren)
LOCAL_LAN_SUFFIXES: Tuple[str, ...] = (
    "localhost",
    "local",
    "lan",
    "home",
    "home.arpa",
    "internal",
    "localdomain",
    "fritz.box",
    "speedport.ip",
    "in-addr.arpa",
    "ip6.arpa",
)

# Geschützte Marken/Banking-Ziele für Offline-Typo-Squatting- & Homograph-Check
PROTECTED_TYPOSQUAT_TARGETS: Tuple[str, ...] = (
    "paypal",
    "sparkasse",
    "commerzbank",
    "deutsche-bank",
    "postbank",
    "volksbank",
    "microsoft",
    "google",
    "apple",
    "amazon",
    "github",
    "cloudflare",
    "wireguard",
    "elster",
    "dhl",
)

# Lexikalische Tracker-/Telemetrie-Muster für lokale KI-Bewertung
_LEXICAL_STRONG_RE = re.compile(
    r"(?:^|[.-])(adservice|adserver|adsystem|adtrack|adclick|doubleclick|pagead|"
    r"telemetry|track(?:er|ing)?|beacon|pixel|metrics?|analytics?|collect(?:or)?|"
    r"fingerprint|clickstream|retarget|syndication|logevent|crashreport|spyware)(?:[.-]|$)",
    re.IGNORECASE,
)
_LEXICAL_MEDIUM_RE = re.compile(
    r"(?:^|[.-])(ads|adx|trk|px|stat|stats|tag|tags|events?|ping|measure|promo|banner|popunder)(?:[.-]|$)",
    re.IGNORECASE,
)
_DOMAIN_VALID_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.?$")


# ==============================================================================
# DATENMODELLE
# ==============================================================================

@dataclass
class AiAnalysisResult:
    domain: str
    score: float
    entropy: float
    category: str
    recommended_action: str  # "ALLOW" | "AUDIT" | "BLOCK"
    features: List[str] = field(default_factory=list)
    is_beaconing: bool = False
    is_typosquatting: bool = False
    is_punycode: bool = False


@dataclass
class DnsEventRecord:
    timestamp: str
    domain: str
    qtype: str
    action: str          # "BLOCKED" | "KI-BLOCK" | "CNAME-BLOCK" | "KILL-SWITCH" | "AUDIT" | "ALLOWED"
    reason: str
    source: str          # "blocklist" | "ai" | "cname" | "kill_switch" | "whitelist" | "local" | "upstream"
    latency_ms: float
    ai_score: float = 0.0
    entropy: float = 0.0
    cname_chain: List[str] = field(default_factory=list)


@dataclass
class DomainExplanation:
    domain: str
    verdict: str
    category: str
    what_is_it: str
    why_decision: str
    whitelist_impact: str
    ai_score: float
    entropy: float
    features: List[str] = field(default_factory=list)


@dataclass
class BlackholeStats:
    running: bool = False
    mode: str = BlackholeMode.SCIENTIFIC.value
    upstream: str = UpstreamProvider.QUAD9_DOH.value
    bind_address: str = f"{DNS_BIND_HOST}:{DNS_PORT_DEFAULT}"
    total_queries: int = 0
    swallowed_total: int = 0
    ai_threats_detected: int = 0
    cname_cloaked_blocked: int = 0
    allowed_total: int = 0
    avg_latency_ms: float = 0.0
    estimated_saved_kb: float = 0.0
    estimated_saved_ms: float = 0.0
    blocklist_size: int = 0
    whitelist_size: int = 0
    paused_until_ts: float = 0.0
    wireguard_tunnel_name: str = ""
    wireguard_dns_active: bool = False
    kill_switch_auto_armed: bool = False
    backup_active: bool = False
    port_conflict_reason: str = ""
    in_maintenance: bool = False
    status_label: str = ""


# ==============================================================================
# HILFSFUNKTIONEN: NORMALISIERUNG, ENTROPIE, LEVENSHTEIN & REVERSED-DOMAIN-TRIE
# ==============================================================================

def normalize_domain(domain: str) -> str:
    """Normalisiert eine Domain (kleingeschrieben, ohne trailing dot/Whitespace)."""
    return (domain or "").strip().lower().rstrip(".")


def is_local_or_lan_domain(domain: str) -> bool:
    """Erkennt lokale/Heimnetz-Domains (Split-Tunnel- & LAN-Schutz)."""
    d = normalize_domain(domain)
    if not d:
        return True
    # Einzelnes Label ohne Punkt (z. B. NetBIOS / Drucker / NAS-Hostname)
    if "." not in d:
        return True
    for suffix in LOCAL_LAN_SUFFIXES:
        if d == suffix or d.endswith("." + suffix):
            return True
    # Direkte private IP als QNAME
    try:
        ip_obj = ipaddress.ip_address(d)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False


def shannon_entropy(text: str) -> float:
    """Berechnet die Shannon-Entropie H(X) = -sum(p_i * log2(p_i)) in Bit/Zeichen."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = float(len(text))
    entropy = 0.0
    for count in counts.values():
        p = count / length
        entropy -= p * math.log2(p)
    return round(entropy, 3)


def levenshtein_distance(a: str, b: str) -> int:
    """Berechnet die exakte Levenshtein-Editierdistanz zwischen zwei Zeichenketten."""
    if a == b:
        return 0
    if not a:
        return len(b)
    if not b:
        return len(a)
    if len(a) < len(b):
        a, b = b, a
    prev = list(range(len(b) + 1))
    for i, ch_a in enumerate(a, 1):
        curr = [i]
        for j, ch_b in enumerate(b, 1):
            cost = 0 if ch_a == ch_b else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


class ReversedDomainTrie:
    """
    Speichereffizienter Reversed-Domain-Trie für < 1 ms Exakt- und Suffix-Lookups.
    Beispiel: 'doubleclick.net' matcht 'doubleclick.net' und 'stats.g.doubleclick.net'.
    """

    def __init__(self) -> None:
        self._root: Dict[str, Any] = {}
        self._lock = threading.RLock()
        self._count = 0

    def add(self, domain: str) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False
        labels = d.split(".")[::-1]
        with self._lock:
            node = self._root
            for lbl in labels:
                nxt = node.get(lbl)
                if nxt is None:
                    nxt = {}
                    node[lbl] = nxt
                node = nxt
            if "__end__" not in node:
                node["__end__"] = d
                self._count += 1
                return True
            return False

    def add_many(self, domains: Sequence[str]) -> int:
        added = 0
        for d in domains:
            if self.add(d):
                added += 1
        return added

    def remove(self, domain: str) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False
        labels = d.split(".")[::-1]
        with self._lock:
            node = self._root
            trail: List[Tuple[Dict[str, Any], str]] = []
            for lbl in labels:
                if lbl not in node:
                    return False
                trail.append((node, lbl))
                node = node[lbl]
            if "__end__" not in node:
                return False
            del node["__end__"]
            self._count = max(0, self._count - 1)
            for parent, lbl in reversed(trail):
                child = parent.get(lbl)
                if isinstance(child, dict) and not child:
                    del parent[lbl]
                else:
                    break
            return True

    def match(self, domain: str) -> Optional[str]:
        """Liefert die matchende Regel-Domain (Exakt- oder Suffix-Treffer) oder None."""
        d = normalize_domain(domain)
        if not d:
            return None
        labels = d.split(".")[::-1]
        with self._lock:
            node = self._root
            matched: Optional[str] = None
            for lbl in labels:
                nxt = node.get(lbl)
                if nxt is None:
                    break
                node = nxt
                if "__end__" in node:
                    matched = str(node["__end__"])
            return matched

    def __contains__(self, domain: str) -> bool:
        return self.match(domain) is not None

    def __len__(self) -> int:
        with self._lock:
            return self._count


# ==============================================================================
# MODUL 2: LOKALE OFFLINE-KI-ANALYSE-ENGINE (ENTROPIE, LEXIKAL, BEACONING, TYPO)
# ==============================================================================

class BeaconingDetector:
    """
    Erkennt ungewöhnlich regelmäßige Hintergrund-Pings (z. B. exakte 60s-Intervalle
    durch Spyware/Telemetrie) anhand des Variationskoeffizienten (CV < 0.08).
    """

    def __init__(self, max_domains: int = 512, window_size: int = 8) -> None:
        self._lock = threading.Lock()
        self._max_domains = max_domains
        self._window_size = window_size
        self._history: "collections.OrderedDict[str, Deque[float]]" = collections.OrderedDict()

    def record_and_check(self, domain: str, now_ts: Optional[float] = None) -> Tuple[bool, Optional[float]]:
        d = normalize_domain(domain)
        if not d:
            return False, None
        ts = time.monotonic() if now_ts is None else float(now_ts)
        with self._lock:
            dq = self._history.get(d)
            if dq is None:
                dq = collections.deque(maxlen=self._window_size)
                self._history[d] = dq
                if len(self._history) > self._max_domains:
                    self._history.popitem(last=False)
            else:
                self._history.move_to_end(d)
            dq.append(ts)
            if len(dq) < 4:
                return False, None
            intervals = [dq[i] - dq[i - 1] for i in range(1, len(dq)) if dq[i] > dq[i - 1]]
            if len(intervals) < 3:
                return False, None
            mean = sum(intervals) / len(intervals)
            # Typisches Hintergrund-Beaconing liegt zwischen 5s und 3600s
            if mean < 5.0 or mean > 3600.0:
                return False, None
            variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
            cv = math.sqrt(variance) / mean
            return (cv < 0.08), round(mean, 1)


class LocalAiDomainAnalyzer:
    """
    100 % lokale Offline-KI- & Heuristik-Bewertung für unbekannte Domains (< 2 ms).
    Sendet niemals Anfragen an externe Cloud-KIs.
    """

    def __init__(self) -> None:
        self.beaconing = BeaconingDetector()

    @staticmethod
    def _extract_primary_label(domain: str) -> Tuple[str, str]:
        """Trennt registrierte Domain-SLD und Subdomain-Kette für Merkmalsanalyse."""
        labels = [p for p in normalize_domain(domain).split(".") if p]
        if len(labels) <= 1:
            return (labels[0] if labels else ""), ""
        sld = labels[-2]
        sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
        return sld, sub

    def analyze(
        self,
        domain: str,
        record_query: bool = True,
        now_ts: Optional[float] = None,
    ) -> AiAnalysisResult:
        d = normalize_domain(domain)
        if not d or is_local_or_lan_domain(d):
            return AiAnalysisResult(
                domain=d,
                score=0.0,
                entropy=0.0,
                category="Lokales Netzwerk",
                recommended_action="ALLOW",
                features=["Lokale Adresse (LAN/Split-Tunnel-Schutz)"],
            )

        sld, sub = self._extract_primary_label(d)
        labels = d.split(".")
        score = 0.0
        features: List[str] = []
        category = "Unauffällig"

        # 1. Shannon-Entropie (DGA-Malware & kryptische Tracking-Hashes)
        candidate_labels = [lbl for lbl in labels[:-1] if len(lbl) >= 10]
        entropies = [shannon_entropy(lbl) for lbl in candidate_labels]
        max_entropy = max(entropies) if entropies else shannon_entropy(sld)

        # Sehr hohe Entropie + lange Labels (typisches DGA- oder Hash-Muster)
        longest_lbl = max((len(lbl) for lbl in labels[:-1]), default=0)
        if max_entropy >= 3.85 and longest_lbl >= 16:
            score += 0.58
            category = "DGA-/Malware-Verdacht"
            features.append(f"Sehr hohe Shannon-Entropie ({max_entropy:.2f} Bit, Länge {longest_lbl})")
        elif max_entropy >= 3.55 and longest_lbl >= 14:
            score += 0.34
            category = "Hohe Entropie / Tracking-Hash"
            features.append(f"Erhöhte Shannon-Entropie ({max_entropy:.2f} Bit, Länge {longest_lbl})")

        # Ziffern-/Konsonanten-Verhältnis (typisch für zufallsgenerierte DGA-Domains)
        alnum_sld = re.sub(r"[^a-z0-9]", "", sld)
        if len(alnum_sld) >= 12:
            digits = sum(1 for c in alnum_sld if c.isdigit())
            vowels = sum(1 for c in alnum_sld if c in "aeiouy")
            digit_ratio = digits / len(alnum_sld)
            vowel_ratio = vowels / len(alnum_sld)
            if digit_ratio >= 0.30:
                score += 0.28
                features.append(f"Hoher Ziffernanteil in Hauptdomain ({int(digit_ratio * 100)} %)")
                if category == "Unauffällig":
                    category = "DGA-/Automatisierungs-Verdacht"
            if vowel_ratio <= 0.14:
                score += 0.25
                features.append(f"Unnatürlich wenig Vokale ({int(vowel_ratio * 100)} % — DGA-Indikator)")
                if category == "Unauffällig":
                    category = "DGA-/Malware-Verdacht"

        # 2. Lexikalische & N-Gramm-Muster (Tracker, Telemetrie, Pixel, Beacon)
        strong_hits = _LEXICAL_STRONG_RE.findall(d)
        medium_hits = _LEXICAL_MEDIUM_RE.findall(d)
        if strong_hits:
            uniq_strong = sorted({h.lower() for h in strong_hits})
            score += 0.45 + min(0.25, 0.12 * (len(uniq_strong) - 1))
            category = "Tracker / Telemetrie (KI-Muster)"
            features.append(f"Starke Tracker-Schlüsselwörter: {', '.join(uniq_strong[:4])}")
        elif medium_hits:
            uniq_med = sorted({h.lower() for h in medium_hits})
            score += 0.22 + min(0.18, 0.08 * (len(uniq_med) - 1))
            if category == "Unauffällig":
                category = "Verdächtige Subdomain-Struktur"
            features.append(f"Tracker-Indikatoren: {', '.join(uniq_med[:4])}")

        # Überlange Subdomain-Ketten (CNAME-Cloaking / Daten-Exfiltration über DNS)
        if len(labels) >= 5:
            score += 0.20
            features.append(f"Tiefe Subdomain-Kette ({len(labels)} Ebenen)")
        if len(d) >= 55:
            score += 0.18
            features.append(f"Überlange Domain ({len(d)} Zeichen)")

        # 3. Punycode-Homograph- & Typo-Squatting-Prüfung (Levenshtein-Distanz)
        is_punycode = any(lbl.startswith("xn--") for lbl in labels)
        if is_punycode:
            score += 0.35
            category = "Punycode / Homograph-Verdacht"
            features.append("Punycode-Label (xn--) erkannt (mögliche Zeichen-Nachahmung)")

        is_typosquatting = False
        if len(sld) >= 5 and sld not in PROTECTED_TYPOSQUAT_TARGETS:
            for brand in PROTECTED_TYPOSQUAT_TARGETS:
                if abs(len(sld) - len(brand)) <= 2:
                    dist = levenshtein_distance(sld, brand)
                    if 1 <= dist <= 2 and sld != brand:
                        # Nur bei echtem Nachahmungsrisiko (nicht wenn legitime Hauptdomain)
                        is_typosquatting = True
                        score += 0.68 if dist == 1 else 0.35
                        category = "Phishing / Typo-Squatting-Verdacht"
                        features.append(
                            f"Ähnlichkeit zu geschützter Marke '{brand}' (Levenshtein-Distanz {dist})"
                        )
                        break

        # 4. Beaconing- & Verhaltensanalyse
        is_beaconing = False
        if record_query:
            is_beaconing, mean_iv = self.beaconing.record_and_check(d, now_ts=now_ts)
            if is_beaconing and mean_iv is not None:
                score += 0.35
                if category == "Unauffällig":
                    category = "Periodisches Beaconing / Hintergrund-Telemetrie"
                features.append(f"Maschinell regelmäßiges Beaconing erkannt (alle ~{mean_iv:.0f} s)")

        score = round(min(1.0, max(0.0, score)), 2)

        # Zero-Breakage Konfidenz-Schwellenwerte
        if score >= 0.90:
            action = "BLOCK"
        elif score >= 0.60:
            action = "AUDIT"
        else:
            action = "ALLOW"

        if not features:
            features.append(f"Keine Auffälligkeiten (Entropie {max_entropy:.2f} Bit)")

        return AiAnalysisResult(
            domain=d,
            score=score,
            entropy=max_entropy,
            category=category,
            recommended_action=action,
            features=features,
            is_beaconing=is_beaconing,
            is_typosquatting=is_typosquatting,
            is_punycode=is_punycode,
        )


# ==============================================================================
# RFC 1035 / RFC 8914 DNS-WIRE-PROTOCOL PARSER & BUILDER (STDLIB-ONLY)
# ==============================================================================

QTYPE_NAMES: Dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    64: "SVCB",
    65: "HTTPS",
    255: "ANY",
}


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    """Dekodiert einen RFC-1035-Domainnamen inklusive Pointer-Kompression (0xC0)."""
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    hops = 0

    while pos < len(packet) and hops < 32:
        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= len(packet):
                break
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = pointer
            hops += 1
            continue
        pos += 1
        if pos + length > len(packet):
            break
        labels.append(packet[pos : pos + length].decode("ascii", errors="ignore"))
        pos += length
        if not jumped:
            end_pos = pos

    return ".".join(labels), end_pos


def parse_dns_query(packet: bytes) -> Optional[Tuple[int, int, str, int, int, int]]:
    """
    Parst ein eingehendes DNS-Abfragepaket (RFC 1035).
    Liefert (tx_id, flags, qname, qtype, qclass, question_end_offset) oder None.
    """
    if not packet or len(packet) < 12:
        return None
    tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    if qdcount < 1:
        return None
    qname, offset = _decode_dns_name(packet, 12)
    if offset + 4 > len(packet):
        return None
    qtype, qclass = struct.unpack("!HH", packet[offset : offset + 4])
    return tx_id, flags, normalize_domain(qname), qtype, qclass, offset + 4


def build_dns_query_packet(domain: str, qtype: int = 1, tx_id: int = 0x4E4D) -> bytes:
    """Erstellt ein gültiges RFC-1035-DNS-Query-Paket (für Tests & DoH-Anfragen)."""
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname_bytes = b""
    for lbl in normalize_domain(domain).split("."):
        enc = lbl.encode("ascii", errors="ignore")[:63]
        qname_bytes += bytes([len(enc)]) + enc
    qname_bytes += b"\x00"
    question = qname_bytes + struct.pack("!HH", qtype, 1)
    return header + question


def extract_cname_targets(response_packet: bytes) -> List[str]:
    """
    Extrahiert sämtliche CNAME-Ziel-Domains aus einem DNS-Antwortpaket
    zur Erkennung von verstecktem First-Party CNAME-Cloaking.
    """
    cnames: List[str] = []
    if not response_packet or len(response_packet) < 12:
        return cnames
    _tx, _flags, qdcount, ancount, _nscount, _arcount = struct.unpack("!HHHHHH", response_packet[:12])
    pos = 12
    for _ in range(qdcount):
        _, pos = _decode_dns_name(response_packet, pos)
        pos += 4
        if pos > len(response_packet):
            return cnames

    for _ in range(ancount):
        if pos >= len(response_packet):
            break
        _, pos = _decode_dns_name(response_packet, pos)
        if pos + 10 > len(response_packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", response_packet[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(response_packet):
            break
        if rtype == 5:  # CNAME
            target, _ = _decode_dns_name(response_packet, pos)
            norm = normalize_domain(target)
            if norm and norm not in cnames:
                cnames.append(norm)
        pos += rdlength
    return cnames


def _build_ede_opt_record(ede_code: int, ede_text: str) -> bytes:
    """Erstellt einen RFC-8914 Extended-DNS-Error OPT-Pseudo-Record (Option 15)."""
    text_bytes = ede_text.encode("utf-8", errors="ignore")[:96]
    opt_data = struct.pack("!H", ede_code) + text_bytes
    rdata = struct.pack("!HH", 15, len(opt_data)) + opt_data  # EDNS Option Code 15 = EDE
    # Root name (0x00), TYPE=OPT (41), UDP payload=1232, ext RCODE/version/flags=0, RDLENGTH
    return b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(rdata)) + rdata


def build_blackhole_response(
    query_packet: bytes,
    use_nxdomain: bool = False,
    ede_code: int = EDE_CODE_FILTERED,
    ede_text: str = "Event Horizon DNS-Blackhole",
) -> bytes:
    """
    Erzeugt eine sofortige, RFC-konforme Blackhole-Antwort (0.0.0.0 / :: oder NXDOMAIN)
    inklusive RFC-8914 Extended DNS Error (Code 15 Blocked / 17 Filtered), damit
    Browser ohne Timeout-Wartezeit sofort weiterladen.
    """
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, qtype, qclass, q_end = parsed
    question_section = query_packet[12:q_end]
    rd_bit = req_flags & 0x0100
    opt_rr = _build_ede_opt_record(ede_code, ede_text)

    if use_nxdomain:
        # QR=1, RA=1, RCODE=3 (NXDOMAIN)
        resp_flags = 0x8083 | rd_bit
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 1)
        return header + question_section + opt_rr

    # QR=1, RA=1, RCODE=0 (NOERROR)
    resp_flags = 0x8080 | rd_bit
    if qtype == 1:  # A -> 0.0.0.0
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, 60, 4) + b"\x00\x00\x00\x00"
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 1)
        return header + question_section + answer + opt_rr
    if qtype == 28:  # AAAA -> ::
        answer = struct.pack("!HHHIH", 0xC00C, 28, qclass, 60, 16) + (b"\x00" * 16)
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 1)
        return header + question_section + answer + opt_rr

    # Für sonstige Record-Typen (HTTPS/SVCB/TXT/MX): leere NOERROR-Antwort + EDE (schneller Abbruch)
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 1)
    return header + question_section + opt_rr


def build_servfail_response(query_packet: bytes) -> bytes:
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, _qtype, _qclass, q_end = parsed
    resp_flags = 0x8082 | (req_flags & 0x0100)  # SERVFAIL
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + query_packet[12:q_end]


# ==============================================================================
# VERSCHLÜSSELTER UPSTREAM-RESOLVER (DoH RFC 8484 + WIREGUARD TUNNEL-DNS)
# ==============================================================================

class EncryptedUpstreamResolver:
    """
    Leitet ausschließlich erlaubte Anfragen verschlüsselt per DNS-over-HTTPS (RFC 8484)
    oder direkt an den konfigurierten WireGuard-Tunnel-DNS weiter (Zero-MITM).
    """

    def __init__(
        self,
        provider: UpstreamProvider = UpstreamProvider.QUAD9_DOH,
        wireguard_dns_ip: str = "",
        user_agent: str = f"Win11NetMaxPro-EventHorizon/{EVENT_HORIZON_VERSION}",
    ) -> None:
        self.provider = provider
        self.wireguard_dns_ip = wireguard_dns_ip.strip()
        self.user_agent = user_agent
        self._ssl_ctx = ssl.create_default_context()

    def resolve(self, query_packet: bytes) -> Optional[bytes]:
        # Bootstrap-Schleifenschutz: Wenn Windows DNS auf 127.0.0.1 zeigt und der DoH-Hostname
        # selbst aufgeloest werden muss, direkt per Bootstrap-IP aufloesen statt Rekursion auszuloesen.
        parsed = parse_dns_query(query_packet)
        if parsed is not None:
            qname = parsed[2]
            bootstrap_ip = DOH_BOOTSTRAP_HOSTS.get(qname)
            if bootstrap_ip:
                return self._resolve_udp(query_packet, bootstrap_ip, 53)

        if self.provider == UpstreamProvider.WIREGUARD_DNS and self.wireguard_dns_ip:
            resp = self._resolve_udp(query_packet, self.wireguard_dns_ip, 53)
            if resp:
                return resp
            # Fallback auf Quad9 DoH falls Tunnel-DNS temporär nicht antwortet
            return self._resolve_doh(query_packet, UPSTREAM_DOH_URLS[UpstreamProvider.QUAD9_DOH])

        doh_url = UPSTREAM_DOH_URLS.get(self.provider, UPSTREAM_DOH_URLS[UpstreamProvider.QUAD9_DOH])
        return self._resolve_doh(query_packet, doh_url)

    def _resolve_doh(self, query_packet: bytes, url: str) -> Optional[bytes]:
        try:
            req = urllib.request.Request(
                url,
                data=query_packet,
                headers={
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "User-Agent": self.user_agent,
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=DOH_TIMEOUT_SEC, context=self._ssl_ctx) as resp:
                data = resp.read()
                if data and len(data) >= 12:
                    # Original TX-ID der Client-Anfrage sauber übernehmen
                    return query_packet[:2] + data[2:]
        except Exception:
            return None
        return None

    @staticmethod
    def _resolve_udp(query_packet: bytes, server_ip: str, port: int = 53) -> Optional[bytes]:
        sock: Optional[socket.socket] = None
        try:
            family = socket.AF_INET6 if ":" in server_ip else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(UDP_UPSTREAM_TIMEOUT_SEC)
            sock.sendto(query_packet, (server_ip, port))
            data, _ = sock.recvfrom(4096)
            if data and len(data) >= 12:
                return query_packet[:2] + data[2:]
        except Exception:
            return None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
        return None


# ==============================================================================
# CRASH-SAFE WINDOWS DNS-BACKUP & RECOVERY-GUARD
# ==============================================================================

class WindowsDnsRecoveryManager:
    """
    Sichert die originalen DNS-Adapter-Einstellungen persistent vor jeder Änderung
    und stellt sie beim Beenden, Crash-Neustart oder Safe Rollback zuverlässig wieder her.
    """

    def __init__(
        self,
        backup_path: Path,
        run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
        ps_quote_fn: Optional[Callable[[str], str]] = None,
    ) -> None:
        self.backup_path = backup_path
        self._run_ps = run_ps_fn
        self._ps_quote = ps_quote_fn or (lambda s: "'" + str(s).replace("'", "''") + "'")
        self._lock = threading.RLock()

    def has_active_backup(self) -> bool:
        try:
            if not self.backup_path.exists():
                return False
            data = json.loads(self.backup_path.read_text(encoding="utf-8"))
            return bool(data.get("active", False)) and bool(data.get("adapters"))
        except Exception:
            return False

    def backup_and_apply_localhost_dns(self, adapter_names: Sequence[str]) -> Tuple[bool, str]:
        """Sichert Original-DNS der angegebenen Windows-Adapter und setzt sie auf 127.0.0.1."""
        names = [n.strip() for n in adapter_names if n and n.strip()]
        if not names:
            return False, "Kein Ziel-Netzwerkadapter für DNS-Umleitung angegeben."
        if os.name != "nt" or self._run_ps is None:
            # Nicht-Windows / Testumgebung: Backup-Datei sauber simulieren/schreiben ohne OS-Eingriff
            self._write_backup_file({n: [] for n in names}, active=True)
            return True, f"DNS-Backup angelegt ({', '.join(names)})."

        with self._lock:
            # Bereits gesicherte Original-Server niemals durch 127.0.0.1 ueberschreiben
            existing_adapters: Dict[str, List[str]] = {}
            if self.has_active_backup():
                try:
                    existing_data = json.loads(self.backup_path.read_text(encoding="utf-8"))
                    if isinstance(existing_data.get("adapters"), dict):
                        existing_adapters = {
                            str(k): list(v) for k, v in existing_data["adapters"].items() if isinstance(v, list)
                        }
                except Exception:
                    existing_adapters = {}

            saved_adapters: Dict[str, List[str]] = dict(existing_adapters)
            for name in names:
                if name in saved_adapters:
                    continue
                ps_get = (
                    f"$a = Get-DnsClientServerAddress -InterfaceAlias {self._ps_quote(name)} "
                    "-AddressFamily IPv4 -ErrorAction SilentlyContinue; "
                    "if ($a -and $a.ServerAddresses) { $a.ServerAddresses -join ',' }"
                )
                rc, out, _ = self._run_ps(ps_get, 15)
                servers = [s.strip() for s in out.split(",") if s.strip() and s.strip() != "127.0.0.1"] if rc == 0 else []
                saved_adapters[name] = servers

            self._write_backup_file(saved_adapters, active=True)

            applied: List[str] = []
            for name in names:
                ps_set = (
                    f"Set-DnsClientServerAddress -InterfaceAlias {self._ps_quote(name)} "
                    "-ServerAddresses ('127.0.0.1') -ErrorAction Stop"
                )
                rc_set, _, _err = self._run_ps(ps_set, 15)
                if rc_set == 0:
                    applied.append(name)

            if not applied:
                self.restore_dns_from_backup()
                return False, "Konnte Windows-Adapter-DNS nicht auf 127.0.0.1 setzen (Adminrechte prüfen)."
            return True, f"DNS sicher gesichert & auf 127.0.0.1 umgeleitet ({', '.join(applied)})."

    def restore_dns_from_backup(self) -> Tuple[bool, str]:
        """Stellt die gesicherten Original-DNS-Einstellungen (oder DHCP) sauber wieder her."""
        with self._lock:
            if not self.backup_path.exists():
                return True, "Kein aktives Event-Horizon-DNS-Backup vorhanden."
            try:
                data = json.loads(self.backup_path.read_text(encoding="utf-8"))
            except Exception:
                return False, "Event-Horizon-DNS-Backup konnte nicht gelesen werden."

            adapters = data.get("adapters") or {}
            if not adapters:
                self._write_backup_file({}, active=False)
                return True, "Keine Adapter im DNS-Backup verzeichnet."

            if os.name == "nt" and self._run_ps is not None:
                for name, servers in adapters.items():
                    if servers:
                        srv_list = ",".join(self._ps_quote(str(s)) for s in servers)
                        ps_restore = (
                            f"Set-DnsClientServerAddress -InterfaceAlias {self._ps_quote(str(name))} "
                            f"-ServerAddresses @({srv_list}) -ErrorAction SilentlyContinue"
                        )
                    else:
                        ps_restore = (
                            f"Set-DnsClientServerAddress -InterfaceAlias {self._ps_quote(str(name))} "
                            "-ResetServerAddresses -ErrorAction SilentlyContinue"
                        )
                    self._run_ps(ps_restore, 15)

            self._write_backup_file(adapters, active=False)
            return True, f"Original-DNS wiederhergestellt ({', '.join(adapters.keys())})."

    def _write_backup_file(self, adapters: Dict[str, List[str]], active: bool) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": EVENT_HORIZON_VERSION,
            "active": active,
            "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "adapters": adapters,
        }
        tmp = self.backup_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        tmp.replace(self.backup_path)


# ==============================================================================
# PORT-53-KONFLIKTPRÜFUNG & LOKALER DNS-BLACKHOLE-SERVICE (DROP-IN ENGINE)
# ==============================================================================

def inspect_port_owner(
    port: int = DNS_PORT_DEFAULT,
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> str:
    """
    Ermittelt unter Windows den Prozess/Dienst (PID + Prozessname + ggf. Dienstname),
    der aktuell Port 53 (UDP oder TCP) belegt – fuer eine klare Konfliktmeldung ohne Error-Spam.
    """
    if port <= 0:
        return ""
    if run_ps_fn is None and sys.platform != "win32":
        return ""

    if run_ps_fn is not None:
        ps_script = f"""
$p = {int(port)}
$pids = New-Object System.Collections.Generic.HashSet[int]
try {{
    Get-NetUDPEndpoint -LocalPort $p -ErrorAction SilentlyContinue | ForEach-Object {{
        if ($_.OwningProcess -gt 0) {{ [void]$pids.Add([int]$_.OwningProcess) }}
    }}
}} catch {{}}
try {{
    Get-NetTCPConnection -LocalPort $p -ErrorAction SilentlyContinue | ForEach-Object {{
        if ($_.OwningProcess -gt 0) {{ [void]$pids.Add([int]$_.OwningProcess) }}
    }}
}} catch {{}}
$res = @()
foreach ($procId in $pids) {{
    $procName = 'Unbekannt'
    try {{
        $pr = Get-Process -Id $procId -ErrorAction SilentlyContinue
        if ($pr -and $pr.ProcessName) {{ $procName = $pr.ProcessName + '.exe' }}
    }} catch {{}}
    $svcs = @()
    try {{
        $svcs = @(Get-CimInstance Win32_Service -Filter "ProcessId=$procId" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name)
    }} catch {{}}
    $svcTag = if ($svcs.Count -gt 0) {{ ' / Dienst: ' + ($svcs -join ',') }} else {{ '' }}
    $res += ("PID " + $procId + " (" + $procName + $svcTag + ")")
}}
($res | Select-Object -Unique) -join '; '
"""
        try:
            rc, out, _ = run_ps_fn(ps_script, 10)
            if rc == 0 and out and out.strip():
                return out.strip().splitlines()[0].strip()
        except Exception:
            pass

    if sys.platform == "win32":
        try:
            kwargs: Dict[str, Any] = {
                "capture_output": True,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "timeout": 8,
            }
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            proc = subprocess.run(["netstat.exe", "-ano"], **kwargs)
            if proc.returncode == 0 and proc.stdout:
                found_pids: List[str] = []
                pat = re.compile(rf"^\s*(?:UDP|TCP)\s+\S+:{int(port)}\s+.*?(\d+)\s*$", re.IGNORECASE)
                for line in proc.stdout.splitlines():
                    m = pat.match(line)
                    if m and m.group(1) not in found_pids and m.group(1) != "0":
                        found_pids.append(m.group(1))
                if found_pids:
                    return ", ".join(f"PID {pid}" for pid in found_pids[:3])
        except Exception:
            pass
    return ""


def check_port_conflict(
    host: str = DNS_BIND_HOST,
    port: int = DNS_PORT_DEFAULT,
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> Tuple[bool, str]:
    """
    Prüft sicher vor dem Start, ob host:port (UDP & TCP) frei ist.
    Identifiziert bei Belegung (WinError 10013/10048) nach Möglichkeit PID & Prozess-/Dienstname.
    """
    udp_sock: Optional[socket.socket] = None
    tcp_sock: Optional[socket.socket] = None
    try:
        udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp_sock.bind((host, port))
        tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_sock.bind((host, port))
        return False, f"{host}:{port} ist frei."
    except OSError as exc:
        owner = inspect_port_owner(port, run_ps_fn=run_ps_fn)
        winerr = getattr(exc, "winerror", None)
        code_hint = f"WinError {winerr}" if winerr else str(exc)
        if owner:
            return True, f"Port {host}:{port} belegt durch {owner} ({code_hint})."
        return (
            True,
            f"Port {host}:{port} blockiert oder belegt ({code_hint} – z. B. Windows ICS/SharedAccess, Hyper-V, DNS-Client oder Firewall).",
        )
    finally:
        for sock in (udp_sock, tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


class EventHorizonDnsService:
    """
    Wiederverwendbare, entkoppelte Drop-in-Engine für Win11 NetMax Pro & WireGuard:
    - Lokaler UDP + TCP DNS-Stub-Resolver (127.0.0.1:53)
    - Reversed-Domain-Trie (< 1 ms), CNAME-Cloaking-Erkennung & Zero-Breakage-Whitelist
    - 100 % lokale Offline-KI-Analyse-Engine + adaptives Anti-Breakage-Lernen
    - WireGuard-Bridge (Tunnel-DNS-Routing & automatischer Tunnel-Drop Kill-Switch mit Maintenance-Grace)
    - Crash-Safe DNS-Recovery & Port-53 Fail-Safe
    """

    def __init__(
        self,
        state_dir: Path,
        logger: Optional[Any] = None,
        run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
        ps_quote_fn: Optional[Callable[[str], str]] = None,
        bind_host: str = DNS_BIND_HOST,
        bind_port: int = DNS_PORT_DEFAULT,
        upstream_resolver: Optional[EncryptedUpstreamResolver] = None,
    ) -> None:
        self.state_dir = state_dir
        self.state_path = state_dir / "event_horizon_state.json"
        self.backup_path = state_dir / "event_horizon_dns_backup.json"
        self.logger = logger
        self._run_ps_fn = run_ps_fn
        self.bind_host = bind_host
        self.bind_port = bind_port

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._udp_sock: Optional[socket.socket] = None
        self._tcp_sock: Optional[socket.socket] = None
        self._udp_thread: Optional[threading.Thread] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._running = False

        self.mode = BlackholeMode.SCIENTIFIC
        self._mode_before_pause = BlackholeMode.SCIENTIFIC
        self._paused_until_ts = 0.0
        self.use_nxdomain = False
        self.auto_kill_switch_on_vpn_drop = False
        self._kill_switch_auto_triggered = False

        # Port-53-Konflikt-Status (Anti-Spam) & Kill-Switch-Wartungsmodus (Grace Period)
        self._port_conflict_reason: str = ""
        self._port_conflict_last_logged: str = ""
        self._maintenance_depth: int = 0
        self._maintenance_reason: str = ""

        self.blocklist = ReversedDomainTrie()
        self.whitelist = ReversedDomainTrie()
        self.custom_whitelist: Set[str] = set()
        self.custom_blacklist: Set[str] = set()
        self._retry_tracker: Dict[str, Deque[float]] = {}

        self.ai = LocalAiDomainAnalyzer()
        self.upstream = upstream_resolver or EncryptedUpstreamResolver(UpstreamProvider.QUAD9_DOH)
        self.recovery = WindowsDnsRecoveryManager(
            backup_path=self.backup_path,
            run_ps_fn=run_ps_fn,
            ps_quote_fn=ps_quote_fn,
        )

        # Laufzeit-Statistiken & Feed
        self._total_queries = 0
        self._swallowed_total = 0
        self._ai_threats = 0
        self._cname_blocked = 0
        self._allowed_total = 0
        self._latency_sum_ms = 0.0
        self.recent_events: Deque[DnsEventRecord] = collections.deque(maxlen=250)

        # WireGuard-Bridge-Status
        self._wg_tunnel_name = ""
        self._wg_tunnel_dns = ""
        self._wg_was_active = False

        # Saubere Drop-in Event-Callbacks (analog C#-Events für jede App)
        self.on_domain_swallowed: List[Callable[[DnsEventRecord], None]] = []
        self.on_domain_allowed: List[Callable[[DnsEventRecord], None]] = []
        self.on_ai_threat: List[Callable[[DnsEventRecord], None]] = []
        self.on_kill_switch_changed: List[Callable[[bool, str], None]] = []

        self._load_default_rules()
        self._load_persisted_state()

    def _log(self, level: str, msg: str) -> None:
        if self.logger is None:
            return
        fn = getattr(self.logger, level, None)
        if callable(fn):
            try:
                fn(f"[EventHorizon] {msg}")
            except Exception:
                pass

    def _load_default_rules(self) -> None:
        self.whitelist.add_many(CRITICAL_ZERO_BREAKAGE_WHITELIST)
        self.blocklist.add_many(DEFAULT_BLOCKLIST_DOMAINS)

    def _load_persisted_state(self) -> None:
        try:
            if not self.state_path.exists():
                return
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            for d in data.get("custom_whitelist", []):
                norm = normalize_domain(str(d))
                if norm:
                    self.custom_whitelist.add(norm)
                    self.whitelist.add(norm)
            for d in data.get("custom_blacklist", []):
                norm = normalize_domain(str(d))
                if norm and not self.whitelist.match(norm):
                    self.custom_blacklist.add(norm)
                    self.blocklist.add(norm)
            mode_val = str(data.get("mode", "")).strip()
            for m in BlackholeMode:
                if m.value == mode_val and m != BlackholeMode.PAUSED:
                    self.mode = m
            up_val = str(data.get("upstream", "")).strip()
            for u in UpstreamProvider:
                if u.value == up_val:
                    self.upstream.provider = u
            self.auto_kill_switch_on_vpn_drop = bool(data.get("auto_kill_switch_on_vpn_drop", False))
        except Exception:
            pass

    def _save_persisted_state(self) -> None:
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            payload = {
                "version": EVENT_HORIZON_VERSION,
                "mode": self.mode.value if self.mode != BlackholeMode.PAUSED else self._mode_before_pause.value,
                "upstream": self.upstream.provider.value,
                "auto_kill_switch_on_vpn_drop": self.auto_kill_switch_on_vpn_drop,
                "custom_whitelist": sorted(self.custom_whitelist),
                "custom_blacklist": sorted(self.custom_blacklist),
            }
            tmp = self.state_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.state_path)
        except Exception:
            pass

    # ------------------------------------------------------------------
    # CRASH-RECOVERY, START / STOP & MODUS-STEUERUNG
    # ------------------------------------------------------------------

    def recover_from_previous_crash_if_needed(self) -> Tuple[bool, str]:
        """Prüft beim App-Start auf ein offenes DNS-Backup und stellt Windows-DNS ggf. sofort wieder her."""
        if self.recovery.has_active_backup():
            ok, msg = self.recovery.restore_dns_from_backup()
            self._log("warn" if ok else "error", f"Crash-Recovery ausgeführt: {msg}")
            return ok, msg
        return True, "Kein offenes DNS-Crash-Backup vorhanden."

    def set_mode(self, mode: BlackholeMode) -> None:
        with self._lock:
            prev = self.mode
            self.mode = mode
            if mode != BlackholeMode.PAUSED:
                self._mode_before_pause = mode
                self._paused_until_ts = 0.0
            if mode != BlackholeMode.KILL_SWITCH:
                self._kill_switch_auto_triggered = False
            self._save_persisted_state()
        self._log("info", f"Modus gewechselt: {MODE_LABELS.get(mode, mode.value)}")
        if (prev == BlackholeMode.KILL_SWITCH) != (mode == BlackholeMode.KILL_SWITCH):
            self._emit_kill_switch(mode == BlackholeMode.KILL_SWITCH, "Manuelle Modus-Umschaltung")

    def set_upstream(self, provider: UpstreamProvider, wireguard_dns_ip: str = "") -> None:
        with self._lock:
            self.upstream.provider = provider
            if wireguard_dns_ip:
                self.upstream.wireguard_dns_ip = wireguard_dns_ip.strip()
            self._save_persisted_state()
        self._log("info", f"Verschlüsselter Upstream gesetzt: {UPSTREAM_LABELS.get(provider, provider.value)}")

    def set_auto_kill_switch(self, enabled: bool) -> None:
        with self._lock:
            self.auto_kill_switch_on_vpn_drop = bool(enabled)
            self._save_persisted_state()
        self._log(
            "info",
            f"Automatischer WireGuard-Drop Kill-Switch: {'AKTIV' if enabled else 'AUS'}.",
        )

    def pause_for_seconds(self, seconds: int = 300) -> None:
        with self._lock:
            if self.mode != BlackholeMode.PAUSED:
                self._mode_before_pause = self.mode
            self.mode = BlackholeMode.PAUSED
            self._paused_until_ts = time.time() + max(10, int(seconds))
        self._log("warn", f"Event Horizon DNS-Blackhole für {max(10, int(seconds)) // 60} Minute(n) pausiert.")

    def resume_from_pause(self) -> None:
        with self._lock:
            if self.mode == BlackholeMode.PAUSED:
                self.mode = self._mode_before_pause
                self._paused_until_ts = 0.0
                self._log("ok", f"Event Horizon Pause beendet – Modus '{MODE_LABELS[self.mode]}' wieder aktiv.")

    def _effective_mode(self) -> BlackholeMode:
        with self._lock:
            if self.mode == BlackholeMode.PAUSED and self._paused_until_ts > 0 and time.time() >= self._paused_until_ts:
                self.mode = self._mode_before_pause
                self._paused_until_ts = 0.0
                self._log("ok", f"5-Minuten-Pause abgelaufen – Modus '{MODE_LABELS[self.mode]}' automatisch reaktiviert.")
            return self.mode

    # ------------------------------------------------------------------
    # ADAPTIVES ANTI-BREAKAGE, WHITELIST-RETTUNG & BLACKLIST
    # ------------------------------------------------------------------

    def rescue_domain(self, domain: str) -> Tuple[bool, str]:
        """1-Klick 'Aus dem Schwarzen Loch retten (Whitelist)' inkl. lokalem Lernen."""
        d = normalize_domain(domain)
        if not d:
            return False, "Ungültige Domain."
        with self._lock:
            self.custom_blacklist.discard(d)
            self.blocklist.remove(d)
            self.custom_whitelist.add(d)
            self.whitelist.add(d)
            self._save_persisted_state()
        self._log("ok", f"Domain '{d}' aus dem Schwarzen Loch gerettet (lokale Whitelist gespeichert).")
        return True, f"'{d}' wurde auf die lokale Whitelist gesetzt."

    def block_domain(self, domain: str) -> Tuple[bool, str]:
        """Fügt eine Domain zur lokalen Blacklist hinzu (Zero-Breakage-Schutz bleibt aktiv)."""
        d = normalize_domain(domain)
        if not d:
            return False, "Ungültige Domain."
        if is_local_or_lan_domain(d):
            return False, f"'{d}' ist eine lokale Netzwerk-Adresse und wird zum Schutz des LANs nicht blockiert."
        if d in CRITICAL_ZERO_BREAKAGE_WHITELIST:
            return False, f"'{d}' gehört zur geschützten Zero-Breakage-Systemliste."
        with self._lock:
            self.custom_whitelist.discard(d)
            self.whitelist.remove(d)
            self.custom_blacklist.add(d)
            self.blocklist.add(d)
            self._save_persisted_state()
        self._log("ok", f"Domain '{d}' dauerhaft ins Event-Horizon-Blackhole aufgenommen.")
        return True, f"'{d}' wird ab sofort ins Schwarze Loch (0.0.0.0) umgeleitet."

    def load_hosts_or_domain_file(self, file_path: Path) -> Tuple[bool, int, str]:
        """Lädt zusätzliche Open-Source-Listen (Hosts- oder Domain-Format) lokal in den Trie."""
        if not file_path.exists():
            return False, 0, f"Datei nicht gefunden: {file_path}"
        added = 0
        try:
            for raw in file_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = raw.split("#", 1)[0].strip()
                if not line:
                    continue
                parts = line.split()
                candidate = parts[1] if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::") else parts[0]
                norm = normalize_domain(candidate)
                if not norm or "." not in norm or is_local_or_lan_domain(norm):
                    continue
                if self.whitelist.match(norm):
                    continue
                if _DOMAIN_VALID_RE.match(norm) and self.blocklist.add(norm):
                    added += 1
        except Exception as exc:
            return False, added, f"Fehler beim Einlesen: {exc}"
        self._log("ok", f"Blocklist '{file_path.name}' geladen (+{added} neue Domains, gesamt {len(self.blocklist)}).")
        return True, added, f"+{added} Domains in den High-Speed-Trie geladen."

    def _record_retry_anti_breakage(self, domain: str) -> bool:
        """
        Adaptives Anti-Breakage-Lernen: Erkennt, wenn eine KI-blockierte Domain
        binnen 8 Sekunden 5x hintereinander angefordert wird (Hinweis im Log).
        """
        now = time.monotonic()
        with self._lock:
            dq = self._retry_tracker.setdefault(domain, collections.deque(maxlen=6))
            dq.append(now)
            recent = [t for t in dq if now - t <= 8.0]
            if len(recent) >= 5:
                dq.clear()
                self._log(
                    "warn",
                    f"[Anti-Breakage] '{domain}' wurde mehrfach rasch neu angefordert – "
                    "falls eine Website nicht lädt, per 1-Klick 'Retten (Whitelist)' freigeben.",
                )
                return True
        return False

    # ------------------------------------------------------------------
    # WIREGUARD-BRIDGE (ZERO-LEAK DNS & AUTO-KILL-SWITCH MIT GRACE-PERIOD)
    # ------------------------------------------------------------------

    def begin_maintenance(self, reason: str = "Geplante Netzwerkaenderung") -> None:
        """
        Schaltet den Auto-Kill-Switch waehrend geplanter Operationen (5-Stufen-Sequenz,
        Tunnel-Neustart, Optimizer, Safe Rollback) reentrant stumm, damit keine Falsch-Alarme
        oder Selbstblockaden beim Gateway-Check entstehen.
        """
        lifted_kill_switch = False
        with self._lock:
            self._maintenance_depth += 1
            if reason:
                self._maintenance_reason = reason
            if self._kill_switch_auto_triggered and self.mode == BlackholeMode.KILL_SWITCH:
                self.mode = self._mode_before_pause
                self._kill_switch_auto_triggered = False
                lifted_kill_switch = True
        if lifted_kill_switch:
            self._log("info", f"Auto-Kill-Switch fuer Wartungsvorgang ({reason}) voruebergehend aufgehoben.")
            self._emit_kill_switch(False, f"Wartung aktiv: {reason}")

    def end_maintenance(self) -> None:
        """Beendet einen zuvor gestarteten Wartungsabschnitt (reentrant)."""
        with self._lock:
            if self._maintenance_depth > 0:
                self._maintenance_depth -= 1
            if self._maintenance_depth == 0:
                self._maintenance_reason = ""

    def is_in_maintenance(self) -> bool:
        with self._lock:
            return self._maintenance_depth > 0

    @contextlib.contextmanager
    def maintenance_lock(self, reason: str = "Geplante Netzwerkaenderung") -> Iterator[None]:
        """Context-Manager fuer die Kill-Switch-Grace-Period bei geplanten Operationen."""
        self.begin_maintenance(reason)
        try:
            yield
        finally:
            self.end_maintenance()

    def sync_wireguard_state(self, tunnel_active: bool, tunnel_name: str = "", tunnel_dns: str = "") -> None:
        """
        Wird von der WireGuard-Engine aufgerufen: Synchronisiert Tunnel-DNS
        und löst bei unerwartetem Tunnel-Abbruch optional den Notfall-Kill-Switch aus
        (waehrend aktiver maintenance_lock-Wartung automatisch stummgeschaltet).
        """
        first_dns = ""
        if tunnel_dns:
            for item in re.split(r"[,\s]+", tunnel_dns.strip()):
                try:
                    ipaddress.ip_address(item)
                    first_dns = item
                    break
                except ValueError:
                    continue

        with self._lock:
            self._wg_tunnel_name = tunnel_name
            if first_dns:
                self._wg_tunnel_dns = first_dns
                self.upstream.wireguard_dns_ip = first_dns

            was_active = self._wg_was_active
            self._wg_was_active = bool(tunnel_active)

            if self._maintenance_depth > 0:
                # Geplanter Neustart / 5-Stufen / Rollback: niemals Falsch-Alarm ausloesen
                return

            if tunnel_active and self._kill_switch_auto_triggered and self.mode == BlackholeMode.KILL_SWITCH:
                self.mode = self._mode_before_pause
                self._kill_switch_auto_triggered = False
                self._log("ok", f"WireGuard-Tunnel '{tunnel_name}' wieder aktiv – Notfall-Kill-Switch aufgehoben.")
                self._emit_kill_switch(False, f"Tunnel '{tunnel_name}' wiederhergestellt")
            elif (
                not tunnel_active
                and was_active
                and self._running
                and self.auto_kill_switch_on_vpn_drop
                and self.mode != BlackholeMode.KILL_SWITCH
            ):
                self._mode_before_pause = self.mode if self.mode != BlackholeMode.PAUSED else self._mode_before_pause
                self.mode = BlackholeMode.KILL_SWITCH
                self._kill_switch_auto_triggered = True
                self._log(
                    "error",
                    f"[KILL-SWITCH] WireGuard-Tunnel '{tunnel_name}' abgebrochen! "
                    "Alle externen DNS-Anfragen werden sofort ins Blackhole (0.0.0.0) geleitet.",
                )
                self._emit_kill_switch(True, f"WireGuard-Tunnel '{tunnel_name}' unterbrochen")

    # ------------------------------------------------------------------
    # ENTSCHEIDUNGS-PIPELINE (EVALUIERUNG, CNAME-CLOAKING & ERKLÄRUNG)
    # ------------------------------------------------------------------

    def evaluate_domain(self, domain: str, record_query: bool = False) -> Tuple[str, str, str, AiAnalysisResult]:
        """
        Bewertet eine Domain ohne Netzwerkzugriff.
        Rückgabe: (action, source, reason, ai_result)
        """
        d = normalize_domain(domain)
        mode = self._effective_mode()

        # 1. Lokales Netzwerk / Split-Tunnel (immer erlaubt, auch im Kill-Switch!)
        if is_local_or_lan_domain(d):
            ai_res = AiAnalysisResult(d, 0.0, 0.0, "Lokales Netzwerk", "ALLOW", ["Lokale LAN-/Router-Adresse"])
            return "ALLOWED", "local", "Lokale Adresse (LAN/Split-Tunnel-Schutz)", ai_res

        # 2. Notfall-Kill-Switch (* -> 0.0.0.0)
        if mode == BlackholeMode.KILL_SWITCH:
            ai_res = AiAnalysisResult(d, 1.0, shannon_entropy(d), "Notfall-Kill-Switch", "BLOCK", ["Kill-Switch aktiv"])
            return "KILL-SWITCH", "kill_switch", "Notfall-Kill-Switch aktiv (alle externen Domains blockiert)", ai_res

        # 3. Pausiert
        if mode == BlackholeMode.PAUSED:
            ai_res = AiAnalysisResult(d, 0.0, shannon_entropy(d), "Pausiert", "ALLOW", ["Filter temporär pausiert"])
            return "ALLOWED", "paused", "Event Horizon temporär pausiert", ai_res

        # 4. Zero-Breakage- & Benutzer-Whitelist (höchste Priorität!)
        wl_hit = self.whitelist.match(d)
        if wl_hit:
            ai_res = AiAnalysisResult(
                d, 0.0, shannon_entropy(d), "Geschützte Whitelist", "ALLOW", [f"Whitelist-Regel: {wl_hit}"]
            )
            return "ALLOWED", "whitelist", f"Zero-Breakage-Whitelist ({wl_hit})", ai_res

        # 5. High-Speed Reversed-Domain-Trie Blockliste (< 1 ms)
        bl_hit = self.blocklist.match(d)
        if bl_hit:
            ai_res = AiAnalysisResult(
                d, 0.98, shannon_entropy(d), "Blockliste (Tracker / Werbung / Telemetrie)", "BLOCK",
                [f"Blocklist-Treffer: {bl_hit}"],
            )
            return "BLOCKED", "blocklist", f"Blockliste ({bl_hit})", ai_res

        # 6. 100 % Offline-KI-Analyse-Engine
        ai_res = self.ai.analyze(d, record_query=record_query)
        if ai_res.score >= 0.90:
            return "KI-BLOCK", "ai", f"Lokale KI ({ai_res.category}, Score {ai_res.score:.2f})", ai_res
        if ai_res.score >= 0.60:
            if mode == BlackholeMode.STRICT:
                return "KI-BLOCK", "ai", f"Lokale KI-Strikt ({ai_res.category}, Score {ai_res.score:.2f})", ai_res
            return "AUDIT", "ai", f"KI-Audit-Hinweis ({ai_res.category}, Score {ai_res.score:.2f} — Zero-Breakage erlaubt)", ai_res

        return "ALLOWED", "upstream", "Unauffällig (verschlüsselt aufgelöst)", ai_res

    def explain_domain(self, domain: str, event: Optional[DnsEventRecord] = None) -> DomainExplanation:
        """Lokaler Offline-Erklär-Assistent auf Deutsch (100 % ohne Cloud-KI)."""
        d = normalize_domain(domain)
        action, source, reason, ai_res = self.evaluate_domain(d, record_query=False)
        if event is not None and event.domain == d:
            action = event.action
            source = event.source
            reason = event.reason

        if source == "local":
            what = "Interne Heimnetz- oder Router-Adresse (z. B. FRITZ!Box, Drucker oder NAS)."
            why = "Wird durch den Split-Tunnel- & LAN-Schutz immer direkt durchgelassen."
            impact = "Bereits geschützt – keine Freigabe nötig."
        elif source == "whitelist":
            what = "Systemkritische oder manuell freigegebene Domain (Banking, Zertifikate, Update, Auth oder Nutzer-Whitelist)."
            why = f"Durch die Zero-Breakage-Whitelist geschützt ({reason}), damit keine Dienste kaputtgehen."
            impact = "Bereits erlaubt."
        elif source == "cname":
            chain_txt = " -> ".join(event.cname_chain) if event and event.cname_chain else "verstecktes Tracker-Ziel"
            what = "Versteckter First-Party-Tracker (CNAME-Cloaking)."
            why = f"Die Domain tarnt sich als reguläre Subdomain, verweist per DNS-CNAME jedoch auf einen bekannten Tracker ({chain_txt})."
            impact = "Bei Freigabe wird wieder nutzerbezogenes Tracking über diese Subdomain ermöglicht; die Hauptseite funktioniert in der Regel ohne sie."
        elif source == "blocklist":
            what = "Bekannter Werbe-, Tracking- oder Telemetrie-Endpunkt."
            why = f"Direkter Treffer im lokalen High-Speed-Domain-Trie ({reason})."
            impact = "Bei Freigabe werden Werbung oder Nutzungs-Tracking wieder geladen. Nur freigeben, wenn eine konkrete Funktion (z. B. Video-Player/Shop) es zwingend benötigt."
        elif source == "ai":
            what = f"Von der lokalen Offline-KI eingestuft als: {ai_res.category}."
            why = (
                f"KI-Risikoscore {ai_res.score:.2f} (Entropie {ai_res.entropy:.2f} Bit). "
                f"Merkmale: {'; '.join(ai_res.features)}."
            )
            impact = (
                "Bei Verdacht auf DGA-Malware oder Typo-Squatting NICHT freigeben! "
                "Bei einem Fehlalarm auf einer dir bekannten Website kannst du per 1-Klick 'Retten (Whitelist)' eine sichere Ausnahme anlegen."
            )
        elif source == "kill_switch":
            what = "Externe Domain während aktivem Notfall-Kill-Switch."
            why = "Der Kill-Switch blockiert alle externen Domains, um Datenlecks ohne aktiven VPN-Tunnel zu verhindern."
            impact = "Deaktiviere den Kill-Switch oder verbinde WireGuard neu, um normalen Internetzugang wiederherzustellen."
        else:
            what = "Reguläre, unauffällige Internet-Domain."
            why = f"Keine Blocklisten- oder KI-Auffälligkeiten (Score {ai_res.score:.2f}, Entropie {ai_res.entropy:.2f} Bit)."
            impact = "Wird verschlüsselt über den gewählten Upstream (DoH / WireGuard-DNS) aufgelöst."

        return DomainExplanation(
            domain=d,
            verdict=action,
            category=ai_res.category if source == "ai" else reason,
            what_is_it=what,
            why_decision=why,
            whitelist_impact=impact,
            ai_score=ai_res.score,
            entropy=ai_res.entropy,
            features=ai_res.features,
        )

    def handle_dns_packet(self, query_packet: bytes) -> bytes:
        """
        Verarbeitet ein rohes RFC-1035-DNS-Anfragepaket durch die komplette Pipeline:
        Whitelist -> Blocklist -> Lokale KI -> Verschlüsselter Upstream -> CNAME-Cloaking-Check.
        """
        t0 = time.perf_counter()
        parsed = parse_dns_query(query_packet)
        if not parsed:
            return b""
        _tx, _flags, qname, qtype, _qclass, _qend = parsed
        qtype_str = QTYPE_NAMES.get(qtype, str(qtype))

        action, source, reason, ai_res = self.evaluate_domain(qname, record_query=True)
        cname_chain: List[str] = []

        if action in ("BLOCKED", "KI-BLOCK", "KILL-SWITCH"):
            ede_code = EDE_CODE_BLOCKED if action == "KILL-SWITCH" else EDE_CODE_FILTERED
            response = build_blackhole_response(
                query_packet,
                use_nxdomain=self.use_nxdomain,
                ede_code=ede_code,
                ede_text=f"Event Horizon: {action}",
            )
            if action == "KI-BLOCK":
                self._record_retry_anti_breakage(qname)
        else:
            # Erlaubte oder Audit-markierte Anfrage verschlüsselt über Upstream auflösen
            upstream_resp = self.upstream.resolve(query_packet)
            if upstream_resp is None:
                response = build_servfail_response(query_packet)
            else:
                # CNAME-Cloaking-Erkennung auf der Upstream-Antwort
                cnames = extract_cname_targets(upstream_resp)
                cname_chain = cnames
                cloaked_hit: Optional[str] = None
                if self._effective_mode() not in (BlackholeMode.PAUSED,) and source != "whitelist":
                    for target in cnames:
                        if self.whitelist.match(target):
                            continue
                        hit = self.blocklist.match(target)
                        if hit:
                            cloaked_hit = f"{target} ({hit})"
                            break
                if cloaked_hit:
                    action = "CNAME-BLOCK"
                    source = "cname"
                    reason = f"CNAME-Cloaking enttarnt -> {cloaked_hit}"
                    response = build_blackhole_response(
                        query_packet,
                        use_nxdomain=self.use_nxdomain,
                        ede_code=EDE_CODE_FILTERED,
                        ede_text="Event Horizon: CNAME Cloaking Filtered",
                    )
                else:
                    response = upstream_resp

        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        ev = DnsEventRecord(
            timestamp=datetime.datetime.now().strftime("%H:%M:%S"),
            domain=qname,
            qtype=qtype_str,
            action=action,
            reason=reason,
            source=source,
            latency_ms=elapsed_ms,
            ai_score=ai_res.score,
            entropy=ai_res.entropy,
            cname_chain=cname_chain,
        )
        self._record_event(ev)
        return response

    def _record_event(self, ev: DnsEventRecord) -> None:
        with self._lock:
            self._total_queries += 1
            self._latency_sum_ms += ev.latency_ms
            if ev.action in ("BLOCKED", "KI-BLOCK", "CNAME-BLOCK", "KILL-SWITCH"):
                self._swallowed_total += 1
            else:
                self._allowed_total += 1
            if ev.action in ("KI-BLOCK", "AUDIT"):
                self._ai_threats += 1
            if ev.action == "CNAME-BLOCK":
                self._cname_blocked += 1
            self.recent_events.appendleft(ev)

        if ev.action in ("BLOCKED", "KI-BLOCK", "CNAME-BLOCK", "KILL-SWITCH"):
            for cb in list(self.on_domain_swallowed):
                try:
                    cb(ev)
                except Exception:
                    pass
        else:
            for cb in list(self.on_domain_allowed):
                try:
                    cb(ev)
                except Exception:
                    pass
        if ev.action in ("KI-BLOCK", "AUDIT"):
            for cb in list(self.on_ai_threat):
                try:
                    cb(ev)
                except Exception:
                    pass

    def _emit_kill_switch(self, active: bool, reason: str) -> None:
        for cb in list(self.on_kill_switch_changed):
            try:
                cb(active, reason)
            except Exception:
                pass

    # ------------------------------------------------------------------
    # LOKALER UDP + TCP SERVER-LEBENSZYKLUS
    # ------------------------------------------------------------------

    def _enter_port_conflict_failsafe(self, detail: str) -> Tuple[bool, str]:
        """
        Fail-Safe bei Port-53-Konflikt (WinError 10013 / 10048):
        - Leitet Adapter-DNS NIEMALS auf 127.0.0.1 um.
        - Setzt Event Horizon sauber in den Status 'Pausiert (Port-Konflikt)'.
        - Loggt jede eindeutige Konfliktursache nur 1x (Anti-Spam).
        """
        should_log = False
        with self._lock:
            self._running = False
            if self.mode != BlackholeMode.PAUSED:
                self._mode_before_pause = self.mode
            self.mode = BlackholeMode.PAUSED
            self._paused_until_ts = 0.0
            self._port_conflict_reason = detail
            if self._port_conflict_last_logged != detail:
                self._port_conflict_last_logged = detail
                should_log = True
        if should_log:
            self._log(
                "warn",
                f"Pausiert (Port-Konflikt): {detail} Adapter-DNS bleibt zum Schutz unveraendert.",
            )
        return False, f"Pausiert (Port-Konflikt): {detail}"

    def start(self, bind_adapters: Optional[Sequence[str]] = None) -> Tuple[bool, str]:
        """Startet den lokalen DNS-Blackhole-Server (UDP + TCP) und leitet optional Adapter-DNS um."""
        with self._lock:
            if self._running:
                return True, f"Event Horizon läuft bereits auf {self.bind_host}:{self.bind_port}."

        if self.bind_port != 0:
            conflict, msg = check_port_conflict(
                self.bind_host,
                self.bind_port,
                run_ps_fn=self._run_ps_fn,
            )
            if conflict:
                return self._enter_port_conflict_failsafe(msg)

        self._stop_event.clear()
        udp_sock: Optional[socket.socket] = None
        tcp_sock: Optional[socket.socket] = None
        try:
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            udp_sock.bind((self.bind_host, self.bind_port))
            udp_sock.settimeout(0.4)
            actual_port = int(udp_sock.getsockname()[1])

            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            tcp_sock.bind((self.bind_host, actual_port))
            tcp_sock.listen(16)
            tcp_sock.settimeout(0.4)
        except OSError as exc:
            for s in (udp_sock, tcp_sock):
                if s is not None:
                    try:
                        s.close()
                    except Exception:
                        pass
            owner = inspect_port_owner(self.bind_port, run_ps_fn=self._run_ps_fn) if self.bind_port else ""
            winerr = getattr(exc, "winerror", None)
            code_hint = f"WinError {winerr}" if winerr else str(exc)
            detail = (
                f"Port {self.bind_host}:{self.bind_port} belegt durch {owner} ({code_hint})."
                if owner
                else f"DNS-Socket-Bind auf {self.bind_host}:{self.bind_port} blockiert ({code_hint})."
            )
            return self._enter_port_conflict_failsafe(detail)

        with self._lock:
            self.bind_port = actual_port
            self._udp_sock = udp_sock
            self._tcp_sock = tcp_sock
            self._running = True
            self._port_conflict_reason = ""
            self._port_conflict_last_logged = ""
            if self.mode == BlackholeMode.PAUSED and self._paused_until_ts == 0.0:
                self.mode = self._mode_before_pause

        self._udp_thread = threading.Thread(target=self._udp_loop, daemon=True, name="EventHorizonUDP")
        self._tcp_thread = threading.Thread(target=self._tcp_loop, daemon=True, name="EventHorizonTCP")
        self._udp_thread.start()
        self._tcp_thread.start()

        adapter_note = ""
        if bind_adapters:
            ok_dns, dns_msg = self.recovery.backup_and_apply_localhost_dns(bind_adapters)
            adapter_note = f" | {dns_msg}"
            if not ok_dns:
                self._log("warn", dns_msg)

        self._log(
            "ok",
            f"Event Horizon AI DNS-Blackhole aktiv auf {self.bind_host}:{self.bind_port} "
            f"(Modus: {MODE_LABELS[self.mode]}, Upstream: {UPSTREAM_LABELS[self.upstream.provider]}){adapter_note}",
        )
        return True, f"Event Horizon aktiv auf {self.bind_host}:{self.bind_port}{adapter_note}"

    def stop(self, restore_dns: bool = True) -> Tuple[bool, str]:
        """Stoppt den DNS-Server sauber und stellt ggf. das Windows-DNS-Backup sofort wieder her."""
        self._stop_event.set()
        with self._lock:
            was_running = self._running
            self._running = False
            udp_s = self._udp_sock
            tcp_s = self._tcp_sock
            self._udp_sock = None
            self._tcp_sock = None

        for sock in (udp_s, tcp_s):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        for thr in (self._udp_thread, self._tcp_thread):
            if thr is not None and thr.is_alive():
                thr.join(timeout=1.5)

        restore_msg = ""
        if restore_dns and self.recovery.has_active_backup():
            _, r_msg = self.recovery.restore_dns_from_backup()
            restore_msg = f" | {r_msg}"

        if was_running:
            self._log("info", f"Event Horizon AI DNS-Blackhole gestoppt{restore_msg}")
        return True, f"Event Horizon gestoppt{restore_msg}"

    def _udp_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._udp_sock
            if sock is None:
                break
            try:
                data, client_addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._serve_udp_client,
                args=(sock, data, client_addr),
                daemon=True,
            ).start()

    def _serve_udp_client(self, sock: socket.socket, data: bytes, client_addr: Tuple[str, int]) -> None:
        try:
            resp = self.handle_dns_packet(data)
            if resp:
                sock.sendto(resp, client_addr)
        except Exception:
            pass

    def _tcp_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._tcp_sock
            if sock is None:
                break
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._serve_tcp_client, args=(conn,), daemon=True).start()

    def _serve_tcp_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            hdr = conn.recv(2)
            if len(hdr) < 2:
                return
            length = struct.unpack("!H", hdr)[0]
            if length <= 0 or length > 4096:
                return
            buf = b""
            while len(buf) < length:
                chunk = conn.recv(length - len(buf))
                if not chunk:
                    break
                buf += chunk
            if len(buf) == length:
                resp = self.handle_dns_packet(buf)
                if resp:
                    conn.sendall(struct.pack("!H", len(resp)) + resp)
        except Exception:
            pass
        finally:
            try:
                conn.close()
            except Exception:
                pass

    def get_stats(self) -> BlackholeStats:
        eff_mode = self._effective_mode()
        with self._lock:
            avg_ms = round(self._latency_sum_ms / self._total_queries, 2) if self._total_queries > 0 else 0.0
            return BlackholeStats(
                running=self._running,
                mode=eff_mode.value,
                upstream=self.upstream.provider.value,
                bind_address=f"{self.bind_host}:{self.bind_port}",
                total_queries=self._total_queries,
                swallowed_total=self._swallowed_total,
                ai_threats_detected=self._ai_threats,
                cname_cloaked_blocked=self._cname_blocked,
                allowed_total=self._allowed_total,
                avg_latency_ms=avg_ms,
                estimated_saved_kb=round(self._swallowed_total * 42.0, 1),
                estimated_saved_ms=round(self._swallowed_total * 110.0, 0),
                blocklist_size=len(self.blocklist),
                whitelist_size=len(self.whitelist),
                paused_until_ts=self._paused_until_ts,
                wireguard_tunnel_name=self._wg_tunnel_name,
                wireguard_dns_active=bool(self._wg_tunnel_dns),
                kill_switch_auto_armed=self.auto_kill_switch_on_vpn_drop,
                backup_active=self.recovery.has_active_backup(),
                port_conflict_reason=self._port_conflict_reason,
                in_maintenance=self._maintenance_depth > 0,
                status_label=(
                    "Pausiert (Port-Konflikt)"
                    if (not self._running and self._port_conflict_reason)
                    else ("Aktiv" if self._running else "Gestoppt")
                ),
            )
```

## 3. `win11_suite/generate_release_artifacts.py`

- **Pfad:** `win11_suite/generate_release_artifacts.py` | **Zeilen:** 194

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Stdlib-only Release-Artefakt-Generator fuer Win11 NetMax Pro // WireGuard Unified Edition:
- Berechnet SHA-256 Pruefsummen (SHA256SUMS.txt)
- Erzeugt maschinenlesbare SBOM im CycloneDX-1.5-Format (sbom.cdx.json)
- Erzeugt maschinenlesbare SBOM im SPDX-2.3-Format (sbom.spdx.json)
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import uuid
from pathlib import Path
from typing import Dict, List, Tuple

APP_NAME = "Win11 NetMax Pro // WireGuard Unified Edition"
APP_VERSION = "2.2.0"
APP_SUPPLIER = "Tiktakticus"
APP_LICENSE = "MIT"
APP_REPO = "https://github.com/Tiktakticus/<REPO>"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_requirements(req_path: Path) -> List[Tuple[str, str]]:
    deps: List[Tuple[str, str]] = []
    if not req_path.exists():
        return deps
    for raw in req_path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)\s*([><=~!]+.+)?$", line)
        if m:
            deps.append((m.group(1), (m.group(2) or "").strip() or "unspecified"))
    return deps


def generate_release_artifacts(suite_dir: Path, out_dir: Path, target_files: List[Path]) -> Dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    now_iso = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    # 1. SHA256SUMS.txt
    checksum_lines: List[str] = []
    file_hashes: List[Tuple[Path, str]] = []
    for fp in target_files:
        if fp.exists() and fp.is_file():
            digest = sha256_file(fp)
            file_hashes.append((fp, digest))
            checksum_lines.append(f"{digest}  {fp.name}")

    sums_path = out_dir / "SHA256SUMS.txt"
    sums_path.write_text("\n".join(checksum_lines) + ("\n" if checksum_lines else ""), encoding="utf-8")

    # 2. Abhaengigkeiten aus requirements.txt
    deps = parse_requirements(suite_dir / "requirements.txt")

    # 3. CycloneDX 1.5 SBOM (sbom.cdx.json)
    cdx_components = []
    for name, ver in deps:
        cdx_components.append(
            {
                "type": "library",
                "name": name,
                "version": ver,
                "purl": f"pkg:pypi/{name.lower()}",
            }
        )
    for fp, digest in file_hashes:
        cdx_components.append(
            {
                "type": "file",
                "name": fp.name,
                "version": APP_VERSION,
                "hashes": [{"alg": "SHA-256", "content": digest}],
            }
        )

    cdx_doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": now_iso,
            "component": {
                "type": "application",
                "name": APP_NAME,
                "version": APP_VERSION,
                "supplier": {"name": APP_SUPPLIER},
                "licenses": [{"license": {"id": APP_LICENSE}}],
            },
        },
        "components": cdx_components,
    }
    cdx_path = out_dir / "sbom.cdx.json"
    cdx_path.write_text(json.dumps(cdx_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    # 4. SPDX 2.3 SBOM (sbom.spdx.json)
    spdx_packages = [
        {
            "SPDXID": "SPDXRef-Application",
            "name": APP_NAME,
            "versionInfo": APP_VERSION,
            "downloadLocation": APP_REPO,
            "filesAnalyzed": False,
            "licenseConcluded": APP_LICENSE,
            "licenseDeclared": APP_LICENSE,
            "copyrightText": f"Copyright (c) 2026 {APP_SUPPLIER}",
        }
    ]
    for idx, (name, ver) in enumerate(deps, start=1):
        spdx_packages.append(
            {
                "SPDXID": f"SPDXRef-Dep-{idx}",
                "name": name,
                "versionInfo": ver,
                "downloadLocation": f"https://pypi.org/project/{name}/",
                "filesAnalyzed": False,
                "licenseConcluded": "NOASSERTION",
                "licenseDeclared": "NOASSERTION",
                "copyrightText": "NOASSERTION",
            }
        )

    spdx_files = []
    for idx, (fp, digest) in enumerate(file_hashes, start=1):
        spdx_files.append(
            {
                "SPDXID": f"SPDXRef-File-{idx}",
                "fileName": fp.name,
                "checksums": [{"algorithm": "SHA256", "checksumValue": digest}],
                "licenseConcluded": APP_LICENSE,
                "copyrightText": f"Copyright (c) 2026 {APP_SUPPLIER}",
            }
        )

    spdx_doc = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": f"Win11-NetMax-Pro-v{APP_VERSION}",
        "documentNamespace": f"https://github.com/Tiktakticus/spdx/win11-netmax-pro-{APP_VERSION}-{uuid.uuid4()}",
        "creationInfo": {
            "created": now_iso,
            "creators": [f"Organization: {APP_SUPPLIER}", "Tool: generate_release_artifacts.py"],
        },
        "packages": spdx_packages,
        "files": spdx_files,
    }
    spdx_path = out_dir / "sbom.spdx.json"
    spdx_path.write_text(json.dumps(spdx_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {"sha256sums": sums_path, "cyclonedx": cdx_path, "spdx": spdx_path}


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate SHA256SUMS + CycloneDX & SPDX SBOM.")
    parser.add_argument("--suite-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("--out-dir", type=Path, default=Path(__file__).resolve().parent)
    parser.add_argument("files", nargs="*", type=Path)
    args = parser.parse_args()

    targets = list(args.files)
    if not targets:
        for candidate in (
            args.suite_dir / "Win11_NetMax_WireGuard_Pro.exe",
            args.suite_dir / "netmax_wireguard_app.py",
            args.suite_dir / "event_horizon_dns.py",
        ):
            if candidate.exists():
                targets.append(candidate)

    result = generate_release_artifacts(args.suite_dir, args.out_dir, targets)
    for key, path in result.items():
        print(f"[OK] {key}: {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
```

## 4. `win11_suite/tests/test_netmax_core.py`

- **Pfad:** `win11_suite/tests/test_netmax_core.py` | **Zeilen:** 1111

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Automatisierte Kernlogik-Tests fuer WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION.
Nutzt ausschliesslich die Python-Standardbibliothek (unittest, unittest.mock, tempfile)
und funktioniert sowohl unter Windows 11 als auch in Headless-CI-Umgebungen ohne GUI.
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest import mock

SUITE_DIR = Path(__file__).resolve().parent.parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))


def _install_headless_stubs_if_needed() -> None:
    """Installiert minimale Stubs nur fuer fehlende optionale GUI-/Drittmodule."""
    class _DummyBase:
        def __init__(self, *args, **kwargs) -> None:
            pass

    if "tkinter" not in sys.modules:
        try:
            import tkinter  # noqa: F401
        except Exception:
            tk_mod = types.ModuleType("tkinter")
            fd_mod = types.ModuleType("tkinter.filedialog")
            mb_mod = types.ModuleType("tkinter.messagebox")
            tk_mod.filedialog = fd_mod
            tk_mod.messagebox = mb_mod
            sys.modules["tkinter"] = tk_mod
            sys.modules["tkinter.filedialog"] = fd_mod
            sys.modules["tkinter.messagebox"] = mb_mod

    if "customtkinter" not in sys.modules:
        try:
            import customtkinter  # noqa: F401
        except Exception:
            ctk_mod = types.ModuleType("customtkinter")
            for cls_name in (
                "CTk",
                "CTkToplevel",
                "CTkFrame",
                "CTkScrollableFrame",
                "CTkLabel",
                "CTkButton",
                "CTkSwitch",
                "CTkCheckBox",
                "CTkOptionMenu",
                "CTkTextbox",
                "CTkTabview",
                "CTkProgressBar",
                "CTkEntry",
                "CTkFont",
                "StringVar",
                "BooleanVar",
            ):
                setattr(ctk_mod, cls_name, _DummyBase)
            ctk_mod.set_appearance_mode = lambda *a, **kw: None
            ctk_mod.set_default_color_theme = lambda *a, **kw: None
            sys.modules["customtkinter"] = ctk_mod

    if "psutil" not in sys.modules:
        try:
            import psutil  # noqa: F401
        except Exception:
            ps_mod = types.ModuleType("psutil")
            ps_mod.net_if_stats = lambda: {}
            ps_mod.net_if_addrs = lambda: {}
            sys.modules["psutil"] = ps_mod

    if "pystray" not in sys.modules:
        try:
            import pystray  # noqa: F401
        except Exception:
            tray_mod = types.ModuleType("pystray")
            tray_mod.Icon = _DummyBase
            tray_mod.Menu = _DummyBase
            tray_mod.MenuItem = _DummyBase
            sys.modules["pystray"] = tray_mod

    if "PIL" not in sys.modules:
        try:
            from PIL import Image, ImageDraw  # noqa: F401
        except Exception:
            pil_mod = types.ModuleType("PIL")
            img_mod = types.ModuleType("PIL.Image")
            draw_mod = types.ModuleType("PIL.ImageDraw")
            img_mod.new = lambda *a, **kw: object()
            draw_mod.Draw = lambda *a, **kw: object()
            pil_mod.Image = img_mod
            pil_mod.ImageDraw = draw_mod
            sys.modules["PIL"] = pil_mod
            sys.modules["PIL.Image"] = img_mod
            sys.modules["PIL.ImageDraw"] = draw_mod


_install_headless_stubs_if_needed()

import netmax_wireguard_app as app  # noqa: E402


class TestSelectPrimaryAdapter(unittest.TestCase):
    """Prueft die deterministische Hauptadapter-Auswahl (inkl. Umlaute & virtuelle Adapter)."""

    def test_ignores_virtual_vpn_and_disconnected_and_picks_lowest_metric(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="vEthernet (WSL)",
                description="Hyper-V Virtual Ethernet Adapter",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="WireGuard Tunnel",
                description="Wintun Userspace Tunnel",
                conn_type="LAN",
                gateway="192.0.2.2",
                is_up=True,
                route_metric=2,
            ),
            app.AdapterSummary(
                name="Ethernet (Getrennt)",
                description="Realtek PCIe 2.5GbE Family Controller",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=False,
                route_metric=5,
            ),
            app.AdapterSummary(
                name="Drahtlosnetzwerkverbindung",
                description="Intel Wi-Fi 6E AX211",
                conn_type="WLAN",
                gateway="198.51.100.1",
                is_up=True,
                route_metric=35,
            ),
            app.AdapterSummary(
                name="Büro-LAN",
                description="Intel I225-V Gigabit Network Connection",
                conn_type="LAN",
                gateway="203.0.113.1",
                is_up=True,
                route_metric=15,
            ),
        ]

        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Büro-LAN")
        self.assertTrue(chosen.is_primary)
        self.assertFalse(chosen.is_virtual)
        self.assertTrue(adapters[0].is_virtual)
        self.assertTrue(adapters[1].is_virtual)

    def test_german_umlaut_wlan_chosen_when_only_active_physical(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="Hyper-V Default Switch",
                description="Hyper-V Virtual Ethernet Adapter #2",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=5,
            ),
            app.AdapterSummary(
                name="Öffentliches WLAN (Büro)",
                description="Qualcomm FastConnect Wi-Fi",
                conn_type="WLAN",
                gateway="198.51.100.1",
                is_up=True,
                route_metric=25,
            ),
        ]
        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Öffentliches WLAN (Büro)")

    def test_fallback_when_no_adapter_has_valid_gateway(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="Tailscale",
                description="Tailscale Tunnel",
                conn_type="LAN",
                gateway="192.0.2.99",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="WLAN-Gast",
                description="Intel Wireless-AC",
                conn_type="WLAN",
                gateway="0.0.0.0",
                is_up=True,
                route_metric=40,
            ),
            app.AdapterSummary(
                name="Ethernet-Hauptanschluss",
                description="Realtek Gaming 2.5GbE",
                conn_type="LAN",
                gateway="::",
                is_up=True,
                route_metric=20,
            ),
        ]
        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Ethernet-Hauptanschluss")
        self.assertFalse(app.has_valid_gateway(chosen.gateway))

    def test_returns_none_when_only_virtual_or_disconnected(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="vEthernet (Default Switch)",
                description="Hyper-V",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="Ethernet",
                description="Realtek PCIe",
                gateway="192.0.2.1",
                is_up=False,
                route_metric=10,
            ),
        ]
        self.assertIsNone(app.select_primary_adapter(adapters))
        self.assertIsNone(app.select_primary_adapter([]))


class TestWireGuardParsingAndSanitization(unittest.TestCase):
    """Prueft parse_wg_conf sowie vollstaendige Schluessel-Maskierung in Logs."""

    def test_parse_example_conf(self) -> None:
        example_conf = SUITE_DIR / "wireguard.example.conf"
        self.assertTrue(example_conf.exists())
        mtu, dns, endpoint = app.NetMaxEngine.parse_wg_conf(example_conf)
        self.assertEqual(mtu, 1360)
        self.assertEqual(dns, "1.1.1.1")
        self.assertEqual(endpoint, "vpn.example.com:51820")

    def test_parse_missing_or_invalid_conf_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does_not_exist.conf"
            self.assertEqual(app.NetMaxEngine.parse_wg_conf(missing), (None, "", ""))

            broken = Path(tmpdir) / "broken.conf"
            broken.write_text(
                "# Kommentar ohne Werte\nMTU = ungültig\nDNS = \nKeinGleichheitszeichen\n",
                encoding="utf-8",
            )
            mtu, dns, endpoint = app.NetMaxEngine.parse_wg_conf(broken)
            self.assertIsNone(mtu)
            self.assertEqual(dns, "")
            self.assertEqual(endpoint, "")

            out_of_range = Path(tmpdir) / "mtu_low.conf"
            out_of_range.write_text("MTU = 12\nEndpoint = vpn.example.com:51820\n", encoding="utf-8")
            mtu2, dns2, endpoint2 = app.NetMaxEngine.parse_wg_conf(out_of_range)
            self.assertIsNone(mtu2)
            self.assertEqual(dns2, "")
            self.assertEqual(endpoint2, "vpn.example.com:51820")

    def test_sanitize_log_text_masks_keys_and_base64_wireguard_keys(self) -> None:
        # Synthetische 44-Zeichen-Base64-Testschluessel (dynamisch erzeugt)
        synth_priv = "A" * 10 + "B" * 10 + "C" * 10 + "D" * 13 + "="
        synth_psk = "E" * 10 + "F" * 10 + "g" * 10 + "h" * 13 + "="
        synth_standalone = "x" * 11 + "y" * 11 + "z" * 11 + "9" * 10 + "="

        raw_log = (
            f"PrivateKey = {synth_priv}\n"
            f"PresharedKey={synth_psk}\n"
            f"Peer-Handshake fuer {synth_standalone} fehlgeschlagen"
        )
        sanitized = app.sanitize_log_text(raw_log)

        self.assertNotIn(synth_priv, sanitized)
        self.assertNotIn(synth_psk, sanitized)
        self.assertNotIn(synth_standalone, sanitized)
        self.assertIn("PrivateKey=[REDACTED]", sanitized.replace(" ", ""))
        self.assertIn("PresharedKey=[REDACTED]", sanitized.replace(" ", ""))
        self.assertIn("[REDACTED_KEY]", sanitized)

    def test_sanitize_log_text_anonymizes_windows_and_unix_user_paths(self) -> None:
        raw_log = (
            r"Log gespeichert unter C:\Users\MaxMustermann\AppData\Local\Win11NetMaxPro\netmax_wg.log"
            + "\n"
            + "Importpfad: C:/Users/Alice.Smith/Desktop/vpn.conf\n"
            + "Traceback File '/home/bob_dev/.win11_netmax_pro/crash_startup.log'\n"
            + r"Bereits anonym: C:\Users\[USER]\AppData\Local\Win11NetMaxPro"
        )
        sanitized = app.sanitize_log_text(raw_log)

        self.assertNotIn("MaxMustermann", sanitized)
        self.assertNotIn("Alice.Smith", sanitized)
        self.assertNotIn("bob_dev", sanitized)
        self.assertIn(r"C:\Users\[USER]\AppData\Local\Win11NetMaxPro\netmax_wg.log", sanitized)
        self.assertIn("C:/Users/[USER]/Desktop/vpn.conf", sanitized)
        self.assertIn("/home/[USER]/.win11_netmax_pro/crash_startup.log", sanitized)
        self.assertIn(r"C:\Users\[USER]\AppData\Local\Win11NetMaxPro", sanitized)

    def test_initial_load_does_not_call_external_ip_automatically(self) -> None:
        import inspect
        src = inspect.getsource(app.NetMaxDashboardApp._initial_load)
        self.assertNotIn("refresh_external_ip(", src)

    def test_strip_powershell_clixml_progress_filters_progress_but_keeps_real_errors(self) -> None:
        clixml_progress = (
            '#< CLIXML\n'
            '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN>'
            '<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Module werden fuer erstmalige Verwendung vorbereitet.</AV>'
            '<AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>'
        )
        self.assertEqual(app.strip_powershell_clixml_progress(clixml_progress), "")

        clixml_with_err = (
            '#< CLIXML\n'
            '<Objs Version="1.1.0.1"><S S="Error">Zugriff verweigert._x000D__x000A_</S></Objs>'
        )
        self.assertEqual(app.strip_powershell_clixml_progress(clixml_with_err), "Zugriff verweigert.")

    def test_run_powershell_sets_progress_preference_silently_continue(self) -> None:
        captured: dict[str, list[str]] = {}

        def fake_run_cmd(args, timeout=30):
            captured["args"] = list(args)
            return 0, "ok", "#< CLIXML\n<Objs><Obj S=\"progress\"><PR><T>Completed</T></PR></Obj></Objs>"

        with mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd):
            rc, out, err = app.run_powershell("Write-Output 'ok'")

        self.assertEqual(rc, 0)
        self.assertEqual(out, "ok")
        self.assertEqual(err, "")
        enc_idx = captured["args"].index("-EncodedCommand") + 1
        import base64
        decoded = base64.b64decode(captured["args"][enc_idx]).decode("utf-16-le")
        self.assertTrue(decoded.startswith("$ProgressPreference = 'SilentlyContinue';"))

    def test_get_handshake_age_parses_unix_timestamp_and_returns_kein_handshake_on_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
            logger = app.AppLogger(Path(tmpdir) / "test.log")
            engine = app.NetMaxEngine(config=cfg, logger=logger)
            synth_peer = "P" * 43 + "="
            try:
                now_ts = 1_750_000_000
                with mock.patch.object(engine, "find_wg_cli", return_value=Path(r"C:\Program Files\WireGuard\wg.exe")):
                    # Fall 1: Aktiver Handshake vor 14 Sekunden
                    with mock.patch.object(app, "run_cmd", return_value=(0, f"{synth_peer}\t{now_ts - 14}\n", "")):
                        with mock.patch.object(app.time, "time", return_value=float(now_ts)):
                            self.assertEqual(engine.get_handshake_age("wg0"), "vor 14 s")

                    # Fall 2: Timestamp 0 -> klar 'Kein Handshake' (nicht 'Ausstehend')
                    with mock.patch.object(app, "run_cmd", return_value=(0, f"{synth_peer}\t0\n", "")):
                        self.assertEqual(engine.get_handshake_age("wg0"), "Kein Handshake")

                    # Fall 3: Fallback ueber 'wg show all latest-handshakes' bei Case-Differenz
                    def fake_cmd(args, timeout=8):
                        if "all" in args:
                            return 0, f"WG0\t{synth_peer}\t{now_ts - 75}\n", ""
                        return 1, "", "Unable to access interface"

                    with mock.patch.object(app, "run_cmd", side_effect=fake_cmd):
                        with mock.patch.object(app.time, "time", return_value=float(now_ts)):
                            self.assertEqual(engine.get_handshake_age("wg0"), "vor 1 m 15 s")
            finally:
                logger.close()


class TestConfigManager(unittest.TestCase):
    """Prueft Speichern, Laden, Korruptions-Recovery und Schreibfehler-Resilienz."""

    def test_save_and_load_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            mgr = app.ConfigManager(cfg_path)
            self.assertTrue(mgr.last_save_ok)
            self.assertFalse(mgr.last_load_recovered_corrupt)

            mgr.set("selected_adapter", "Büro-LAN")
            mgr.set("mtu_optimize_1360", False)

            mgr_reloaded = app.ConfigManager(cfg_path)
            self.assertEqual(mgr_reloaded.get("selected_adapter"), "Büro-LAN")
            self.assertFalse(mgr_reloaded.get("mtu_optimize_1360"))

    def test_recovers_from_corrupt_json_and_creates_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            cfg_path.write_text("{ kaputtes json !!!", encoding="utf-8")

            mgr = app.ConfigManager(cfg_path)
            self.assertTrue(mgr.last_load_recovered_corrupt)
            self.assertEqual(mgr.get("ping_target"), app.DEFAULT_CONFIG["ping_target"])

            backup_path = cfg_path.with_name("user_config.json.corrupt.bak")
            self.assertTrue(backup_path.exists())
            self.assertIn("kaputtes json", backup_path.read_text(encoding="utf-8"))

            # Neu gespeicherte Datei muss jetzt valides JSON sein
            reloaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertIsInstance(reloaded, dict)
            self.assertEqual(reloaded["ping_target"], app.DEFAULT_CONFIG["ping_target"])

    def test_handles_non_writable_directory_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            with mock.patch.object(Path, "write_text", side_effect=PermissionError("read-only")):
                mgr = app.ConfigManager(cfg_path)
                self.assertFalse(mgr.last_save_ok)
                self.assertEqual(mgr.get("ping_target"), app.DEFAULT_CONFIG["ping_target"])
                mgr.set("selected_adapter", "Test-LAN")
                self.assertFalse(mgr.last_save_ok)
                self.assertEqual(mgr.get("selected_adapter"), "Test-LAN")


class TestReadonlySystemScan(unittest.TestCase):
    """Prueft run_readonly_system_scan mit gemockten Subprozessen (ohne Admin & ohne WireGuard)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_scan_succeeds_without_wireguard_and_without_admin(self) -> None:
        ps_adapters_json = json.dumps(
            [
                {
                    "Name": "vEthernet (WSL)",
                    "Description": "Hyper-V Virtual Ethernet Adapter",
                    "ConnType": "LAN",
                    "LinkSpeed": "10 Gbps",
                    "Gateway": "192.0.2.1",
                    "DnsServers": "Auto",
                    "Mtu": "1500",
                    "Ipv4": True,
                    "Ipv6": False,
                    "IsUp": True,
                    "Metric": 5,
                    "IsHardware": False,
                },
                {
                    "Name": "Büro-LAN",
                    "Description": "Intel Ethernet Controller",
                    "ConnType": "LAN",
                    "LinkSpeed": "1 Gbps",
                    "Gateway": "198.51.100.1",
                    "DnsServers": "1.1.1.1",
                    "Mtu": "1500",
                    "Ipv4": True,
                    "Ipv6": True,
                    "IsUp": True,
                    "Metric": 25,
                    "IsHardware": True,
                },
            ]
        )

        def fake_run_powershell(script: str, timeout: int = 45):
            if "Get-NetAdapter" in script:
                return 0, ps_adapters_json, ""
            if "Win32_Service" in script:
                return 0, "[]", ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(app, "get_program_files_dirs", return_value=[Path(tmpdir) / "pf"]),
                    mock.patch.object(app.shutil, "which", return_value=None),
                    mock.patch.object(app, "find_system_tool", side_effect=lambda name: Path(f"C:/Windows/System32/{name}")),
                    mock.patch.object(app, "run_powershell", side_effect=fake_run_powershell),
                ):
                    res = engine.run_readonly_system_scan()
            finally:
                engine.logger.close()

            self.assertFalse(res.is_admin)
            self.assertEqual(res.wireguard_status, "not_installed")
            self.assertIsNone(res.wireguard_exe)
            self.assertIsNotNone(res.primary_adapter)
            assert res.primary_adapter is not None
            self.assertEqual(res.primary_adapter.name, "Büro-LAN")
            self.assertEqual(len(res.virtual_adapters), 1)
            self.assertEqual(res.virtual_adapters[0].name, "vEthernet (WSL)")
            self.assertTrue(res.backup_dir_ok)

            check_keys = {c.key for c in res.checks}
            self.assertTrue({"os", "admin", "tools", "network", "virtual_adapters", "wireguard", "backup"}.issubset(check_keys))

    def test_scan_isolates_subcheck_exceptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(engine, "_scan_adapters_readonly", side_effect=RuntimeError("Simulierter PS-Fehler")),
                    mock.patch.object(engine, "find_wireguard_exe", side_effect=OSError("Simulierter Zugriffsfehler")),
                ):
                    res = engine.run_readonly_system_scan()
            finally:
                engine.logger.close()

            self.assertIsNone(res.primary_adapter)
            self.assertEqual(res.wireguard_status, "not_installed")
            self.assertTrue(res.backup_dir_ok)
            by_key = {c.key: c for c in res.checks}
            self.assertEqual(by_key["network"].status, "HINWEIS")
            self.assertEqual(by_key["wireguard"].status, "HINWEIS")
            self.assertEqual(by_key["backup"].status, "OK")

    def test_run_cmd_sets_utf8_and_platform_creationflags(self) -> None:
        fake_completed = mock.Mock(returncode=0, stdout="ok", stderr="")
        with mock.patch.object(app.subprocess, "run", return_value=fake_completed) as mock_run:
            rc, out, err = app.run_cmd(["dummy_tool", "--version"], timeout=5)
            self.assertEqual((rc, out, err), (0, "ok", ""))
            _, kwargs = mock_run.call_args
            self.assertEqual(kwargs["encoding"], "utf-8")
            self.assertEqual(kwargs["errors"], "replace")
            self.assertEqual(kwargs["timeout"], 5)
            if sys.platform == "win32":
                self.assertIn("creationflags", kwargs)
            else:
                self.assertNotIn("creationflags", kwargs)


class TestWireGuardOfficialServiceSync(unittest.TestCase):
    """Prueft Official Service Sync, Konflikt-Uebernahme und Auto-Re-Apply der Live-MTU."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "sync_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_select_active_or_preferred_tunnel_prioritizes_running_official(self) -> None:
        tunnels = [
            app.TunnelInfo(
                name="alpha_stopped",
                service_name="WireGuardTunnel$alpha_stopped",
                service_exists=True,
                service_status="Stopped",
                is_official=False,
            ),
            app.TunnelInfo(
                name="office_wg",
                service_name="WireGuardTunnel$office_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
            ),
        ]
        chosen = app.select_active_or_preferred_tunnel(tunnels, saved_name="alpha_stopped")
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "office_wg")

        # Ohne laufenden Dienst bleibt das gespeicherte Profil erhalten
        tunnels[1].service_status = "Stopped"
        chosen_stopped = app.select_active_or_preferred_tunnel(tunnels, saved_name="alpha_stopped")
        self.assertIsNotNone(chosen_stopped)
        assert chosen_stopped is not None
        self.assertEqual(chosen_stopped.name, "alpha_stopped")

    def test_start_or_restart_adopts_running_tunnel_without_disconnect_and_applies_mtu(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            running_official = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
                is_dpapi=True,
                wintun_up=True,
                live_mtu=1420,
            )
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[running_official]),
                    mock.patch.object(engine, "find_wireguard_exe", return_value=None),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                    mock.patch.object(engine, "ensure_tunnel_manual_startup", return_value=True),
                    mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                    mock.patch.object(app, "run_powershell") as mock_ps,
                ):
                    ok = engine.start_or_restart_tunnel("home_wg", force_restart=False)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            mock_mtu.assert_called_once_with("home_wg", 1360)
            mock_ps.assert_not_called()

    def test_start_or_restart_stops_conflicting_tunnel_and_uses_official_dpapi_for_tray_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            wg_exe = Path(tmpdir) / "wireguard.exe"
            wg_exe.write_text("", encoding="utf-8")
            official_dpapi = Path(tmpdir) / "home_wg.conf.dpapi"
            official_dpapi.write_text("encrypted", encoding="utf-8")

            other_running = app.TunnelInfo(
                name="other_vpn",
                service_name="WireGuardTunnel$other_vpn",
                service_exists=True,
                service_status="Running",
                is_official=True,
            )
            target_stopped = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=False,
                service_status="Unknown",
                conf_path=official_dpapi,
                official_conf_path=official_dpapi,
                is_official=True,
                is_dpapi=True,
            )
            recorded_cmds: list = []

            def fake_run_cmd(args, timeout=30):
                recorded_cmds.append(list(args))
                return 0, "", ""

            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app.time, "sleep", return_value=None),
                    mock.patch.object(engine, "discover_tunnels", return_value=[other_running, target_stopped]),
                    mock.patch.object(engine, "find_wireguard_exe", return_value=wg_exe),
                    mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                    mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                ):
                    ok = engine.start_or_restart_tunnel("home_wg", force_restart=True)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            self.assertIn([str(wg_exe), "/uninstalltunnelservice", "other_vpn"], recorded_cmds)
            self.assertIn([str(wg_exe), "/installtunnelservice", str(official_dpapi)], recorded_cmds)
            mock_mtu.assert_called_once_with("home_wg", 1360)

    def test_sync_external_tunnel_tweaks_reapplies_mtu_after_external_wireguard_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            restarted_externally = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
                is_dpapi=True,
                wintun_up=True,
                live_mtu=1420,
            )
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                ):
                    reapplied = engine.sync_external_tunnel_tweaks(restarted_externally)
            finally:
                engine.logger.close()

            self.assertTrue(reapplied)
            self.assertEqual(restarted_externally.live_mtu, 1360)
            mock_mtu.assert_called_once_with("home_wg", 1360)


class TestScientificWireGuardOptimizer(unittest.TestCase):
    """Prueft PMTUD-Binaersuche, MTU/Overhead-Mathematik, Audit, Key-Maskierung und Backup-Apply."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "sci_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_calculate_optimal_wg_mtu_ipv4_and_ipv6_reserve(self) -> None:
        # 1500 B Ethernet: pure IPv4 = 60 B Overhead -> 1440 B; Dual-Stack/IPv6-Reserve = 80 B -> 1420 B
        mtu_v4, oh_v4, _, formula_v4 = app.calculate_optimal_wg_mtu(1500, ipv6_outer=False, dual_stack_inside=False)
        self.assertEqual((mtu_v4, oh_v4), (1440, 60))
        self.assertIn("1500 B", formula_v4)
        self.assertIn("1440 B", formula_v4)

        mtu_pppoe, oh_pppoe, _, formula_pppoe = app.calculate_optimal_wg_mtu(
            1492, ipv6_outer=False, dual_stack_inside=True
        )
        self.assertEqual((mtu_pppoe, oh_pppoe), (1412, 80))
        self.assertIn("PPPoE", formula_pppoe)
        self.assertIn("1412 B", formula_pppoe)

        mtu_dslite, oh_dslite, _, formula_dslite = app.calculate_optimal_wg_mtu(
            1452, ipv6_outer=True, dual_stack_inside=True
        )
        self.assertEqual((mtu_dslite, oh_dslite), (1372, 80))
        self.assertIn("DS-Lite", formula_dslite)
        self.assertIn("1372 B", formula_dslite)

    def test_pmtud_binary_search_exact_convergence_and_fallback(self) -> None:
        # Simuliert PPPoE (1492 B Pfad-MTU -> max ICMP Payload = 1464 B) mit blockiertem Endpoint-ICMP
        def fake_probe(host: str, payload: int) -> bool:
            if host == "vpn.example.com":
                return False  # Endpoint blockiert ICMP -> Fallback auf 1.1.1.1
            return payload <= 1464

        res = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            ipv6_outer=False,
            dual_stack_inside=True,
            probe_fn=fake_probe,
        )
        self.assertTrue(res.measured_live)
        self.assertTrue(res.used_fallback)
        self.assertEqual(res.target_host, "1.1.1.1")
        self.assertEqual(res.max_payload, 1464)
        self.assertEqual(res.path_mtu, 1492)
        self.assertEqual(res.optimal_tunnel_mtu, 1412)
        self.assertLessEqual(res.probes_count, 15)

        # Alle ICMP-Sonden blockiert -> sicherer konservativer Fallback ohne Absturz
        res_blocked = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            probe_fn=lambda _h, _sz: False,
        )
        self.assertFalse(res_blocked.measured_live)
        self.assertEqual(res_blocked.optimal_tunnel_mtu, 1360)

    def test_scientific_report_redacts_private_and_preshared_keys_strictly(self) -> None:
        synth_priv = "P" * 10 + "r" * 10 + "i" * 10 + "v" * 13 + "="
        synth_psk = "Q" * 10 + "s" * 10 + "k" * 10 + "9" * 13 + "="
        raw_conf = (
            "[Interface]\n"
            f"PrivateKey = {synth_priv}\n"
            "Address = 198.51.100.2/32\n"
            "DNS = 1.1.1.1, 2001:db8::53\n"
            "MTU = 1420\n\n"
            "[Peer]\n"
            "PublicKey = " + ("K" * 43 + "=") + "\n"
            f"PresharedKey = {synth_psk}\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
        )
        pmtud = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            dual_stack_inside=True,
            probe_fn=lambda _h, sz: sz <= 1464,
        )
        ep_lat = app.measure_latency_and_jitter(
            "vpn.example.com",
            count=4,
            ping_fn=lambda _h: (True, 18),
        )
        dns_checks, dns_warn = app.evaluate_dns_and_leaks(
            ["1.1.1.1", "2001:db8::53"],
            "Full-Tunnel (IPv4 + IPv6)",
            ping_fn=lambda srv: (srv == "1.1.1.1", 12 if srv == "1.1.1.1" else None),
        )
        report = app.build_scientific_report(
            source_label="test_wg.conf",
            conf_text=raw_conf,
            conf_path=None,
            tunnel_name="test_wg",
            is_dpapi_only=False,
            live_mtu=1420,
            pmtud=pmtud,
            endpoint_latency=ep_lat,
            dns_checks=dns_checks,
            dns_leak_warning=dns_warn,
        )

        # Geheime Schluessel duerfen NIEMALS in Vorschau oder Diffs auftauchen
        self.assertNotIn(synth_priv, report.before_preview_redacted)
        self.assertNotIn(synth_psk, report.before_preview_redacted)
        self.assertNotIn(synth_priv, report.after_preview_redacted)
        self.assertNotIn(synth_psk, report.after_preview_redacted)
        self.assertIn("PrivateKey = [REDACTED]", report.after_preview_redacted)
        self.assertIn("PresharedKey = [REDACTED]", report.after_preview_redacted)
        for d in report.diffs:
            self.assertNotIn(synth_priv, d.before + d.after + d.reason)
            self.assertNotIn(synth_psk, d.before + d.after + d.reason)

        # Optimierte Roh-Config muss echte Keys erhalten, aber MTU=1412, Keepalive=25 & bereinigten DNS setzen
        self.assertIn(f"PrivateKey = {synth_priv}", report.raw_optimized_conf)
        self.assertIn(f"PresharedKey = {synth_psk}", report.raw_optimized_conf)
        self.assertIn("MTU = 1412", report.raw_optimized_conf)
        self.assertIn("PersistentKeepalive = 25", report.raw_optimized_conf)
        self.assertIn("DNS = 1.1.1.1", report.raw_optimized_conf)
        self.assertNotIn("2001:db8::53", report.raw_optimized_conf)

    def test_apply_scientific_optimization_creates_bak_and_updates_target_mtu(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "home_wg.conf"
            synth_priv = "Z" * 43 + "="
            original_text = (
                "[Interface]\n"
                f"PrivateKey = {synth_priv}\n"
                "Address = 198.51.100.2/32\n"
                "DNS = 1.1.1.1\n\n"
                "[Peer]\n"
                "PublicKey = " + ("M" * 43 + "=") + "\n"
                "Endpoint = vpn.example.com:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
            )
            conf_path.write_text(original_text, encoding="utf-8")

            pmtud = app.measure_path_mtu_binary_search(
                target_host="vpn.example.com",
                dual_stack_inside=True,
                probe_fn=lambda _h, sz: sz <= 1464,
            )
            report = app.build_scientific_report(
                source_label="home_wg.conf",
                conf_text=original_text,
                conf_path=conf_path,
                tunnel_name="home_wg",
                is_dpapi_only=False,
                live_mtu=1420,
                pmtud=pmtud,
                endpoint_latency=app.LatencyStats(host="vpn.example.com", sent=4, received=4, loss_pct=0.0, avg_ms=15.0, jitter_ms=1.2),
                dns_checks=[app.DnsCheckItem(server="1.1.1.1", is_ipv6=False, reachable=True, latency_ms=10, note="OK")],
                dns_leak_warning="OK",
            )

            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(
                        engine,
                        "discover_tunnels",
                        return_value=[
                            app.TunnelInfo(
                                name="home_wg",
                                service_name="WireGuardTunnel$home_wg",
                                service_exists=True,
                                service_status="Running",
                                conf_path=conf_path,
                            )
                        ],
                    ),
                    mock.patch.object(engine, "start_or_restart_tunnel", return_value=True) as mock_restart,
                ):
                    ok, msg = engine.apply_scientific_optimization(report)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            self.assertIn("1412", msg)
            bak_path = conf_path.with_name("home_wg.conf.bak")
            self.assertTrue(bak_path.exists())
            self.assertEqual(bak_path.read_text(encoding="utf-8"), original_text)

            updated_text = conf_path.read_text(encoding="utf-8")
            self.assertIn("MTU = 1412", updated_text)
            self.assertIn("PersistentKeepalive = 25", updated_text)
            self.assertIn(f"PrivateKey = {synth_priv}", updated_text)
            self.assertEqual(engine.get_target_mtu(), 1412)
            mock_restart.assert_called_once_with("home_wg", force_restart=True)

    def test_log_line_color_classification(self) -> None:
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [OK] Verbunden"), "log_ok")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [WARN] Hinweis"), "log_warn")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [ERROR] Abbruch"), "log_error")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [INFO] [PMTUD] 1492 B"), "log_header")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [INFO] Normal"), "log_info")


class TestConflictResolutionV23(unittest.TestCase):
    """Prueft alle 4 Konfliktbereinigungen aus Win11 NetMax Pro v2.3."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "v23_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_external_third_party_vpn_mbvpn_not_hijacked_or_killed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            mbvpn = app.TunnelInfo(
                name="mbvpn",
                service_name="WireGuardTunnel$mbvpn",
                service_exists=True,
                service_status="Running",
                is_official=False,
                wintun_up=True,
                live_mtu=1420,
            )
            mbvpn_1 = app.TunnelInfo(
                name="mbvpn 1",
                service_name="WireGuardTunnel$mbvpn 1",
                service_exists=True,
                service_status="Running",
                is_official=False,
                wintun_up=True,
                live_mtu=1420,
            )
            wg_home = app.TunnelInfo(
                name="wg_home",
                service_name="WireGuardTunnel$wg_home",
                service_exists=True,
                service_status="Stopped",
                is_official=True,
            )

            self.assertTrue(app.is_external_third_party_vpn("mbvpn"))
            self.assertTrue(app.is_external_third_party_vpn("mbvpn 1"))
            self.assertFalse(app.is_external_third_party_vpn("wg_home"))

            # Fremder laufender VPN-Client darf NICHT automatisch vor dem verwalteten Profil gekapert werden
            chosen = app.select_active_or_preferred_tunnel([mbvpn, mbvpn_1, wg_home], saved_name="wg_home")
            self.assertIsNotNone(chosen)
            assert chosen is not None
            self.assertEqual(chosen.name, "wg_home")

            # stop_conflicting_tunnels darf fremde Drittanbieter-VPNs nicht gewaltsam beenden
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[mbvpn, mbvpn_1, wg_home]),
                mock.patch.object(app, "run_cmd") as mock_cmd,
                mock.patch.object(app, "run_powershell") as mock_ps,
            ):
                stopped = engine.stop_conflicting_tunnels("wg_home")
                self.assertEqual(stopped, [])
                mock_cmd.assert_not_called()
                mock_ps.assert_not_called()

            # Auto-Sync darf fremde Drittanbieter-VPNs nicht still umschreiben
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "apply_live_interface_mtu") as mock_mtu,
            ):
                self.assertFalse(engine.sync_external_tunnel_tweaks(mbvpn))
                mock_mtu.assert_not_called()

    def test_missing_service_and_conf_aborts_cleanly_without_object_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            missing_tunnel = app.TunnelInfo(
                name="ghost_vpn",
                service_name="WireGuardTunnel$ghost_vpn",
                service_exists=False,
                service_status="Unknown",
                conf_path=None,
                official_conf_path=None,
                is_official=False,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[missing_tunnel]),
                mock.patch.object(engine, "find_wireguard_exe", return_value=None),
                mock.patch.object(app, "run_powershell") as mock_ps,
            ):
                ok = engine.start_or_restart_tunnel("ghost_vpn", force_restart=True)
            self.assertFalse(ok)
            mock_ps.assert_not_called()
            log_text = (Path(tmpdir) / "v23_test.log").read_text(encoding="utf-8")
            self.assertIn("existiert nicht", log_text)
            self.assertNotIn("#< CLIXML", log_text)
            self.assertNotIn("ObjectNotFound", log_text)

    def test_stage4_gateway_test_switches_to_arp_tcp_fallback_after_5_icmp_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            nic = {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE Family Controller",
                "Gateway": "192.168.178.1",
                "IsUp": True,
                "Ipv4": True,
                "Ipv4Address": "192.168.178.42",
            }
            icmp_calls: list[str] = []

            def fake_ping(host: str, timeout_ms: int = 1000):
                icmp_calls.append(host)
                return False, None

            with (
                mock.patch.object(app, "icmp_ping", side_effect=fake_ping),
                mock.patch.object(app.time, "sleep", return_value=None),
                mock.patch.object(engine, "_has_active_full_tunnel_or_killswitch", return_value=(False, "")),
                mock.patch.object(
                    engine,
                    "_run_gateway_fallback_check",
                    return_value=(True, "ARP-Nachbareintrag fuer 192.168.178.1 aktiv (Reachable)"),
                ) as mock_fb,
            ):
                ok, gw = engine.run_stage4_gateway_test(nic=nic)

            self.assertTrue(ok)
            self.assertEqual(gw, "192.168.178.1")
            # Nach maximal 5 ICMP-Fehlversuchen (nicht 30s!) auf ARP/TCP-Fallback wechseln
            self.assertEqual(len(icmp_calls), 5)
            mock_fb.assert_called_once_with("192.168.178.1", nic)

    def test_pmtud_prevents_downward_spiral_and_enforces_rfc_1280_floor_and_strips_clixml(self) -> None:
        # 1. Harte RFC-8200 / IPv6-Untergrenze >= 1280 B
        mtu_low, _oh, _prof, _formula = app.calculate_optimal_wg_mtu(1280, ipv6_outer=True, dual_stack_inside=True)
        self.assertGreaterEqual(mtu_low, 1280)

        # 2. Anti-Abwaertsspirale: Messung durch aktiven Tunnel (active_tunnel_mtu=1360 -> Payload 1332 B)
        # darf NICHT ein zweites Mal 80 B abziehen (kein Abfall auf 1280 oder 1200)!
        res = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            ipv6_outer=False,
            dual_stack_inside=True,
            probe_fn=lambda _h, sz: sz <= 1332,
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertEqual(res.path_mtu, 1360)
        self.assertEqual(res.optimal_tunnel_mtu, 1360)
        self.assertIn("kein doppelter 80-B-Abzug", res.formula_text)
        self.assertIn("RFC-Minimum >= 1280 B", res.formula_text)

        # 3. Zero-CLIXML-Garantie im AppLogger
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "clixml_test.log"
            logger = app.AppLogger(log_path)
            try:
                logger.log(
                    "#< CLIXML\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">Get-Service : ObjectNotFound</S></Objs>",
                    "WARN",
                )
            finally:
                logger.close()
            content = log_path.read_text(encoding="utf-8")
            self.assertNotIn("#< CLIXML", content)
            self.assertNotIn("<Objs", content)

    def test_global_operation_lock_blocks_watchdog_and_autosync_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            acquired = threading.Event()
            release = threading.Event()

            def holder() -> None:
                engine.op_lock.acquire(blocking=True, op_name="5-Stufen-Test")
                acquired.set()
                release.wait(timeout=3.0)
                engine.op_lock.release()

            t = threading.Thread(target=holder, daemon=True)
            t.start()
            self.assertTrue(acquired.wait(timeout=2.0))
            try:
                self.assertTrue(engine.op_lock.is_locked_by_other_thread())
                # Waehrend der andere Thread den globalen Mutex haelt, darf weder Watchdog noch Auto-Sync eingreifen
                with mock.patch.object(engine, "discover_tunnels") as mock_discover:
                    engine.watchdog_tick()
                    mock_discover.assert_not_called()

                sample = app.TunnelInfo(
                    name="wg_home",
                    service_name="WireGuardTunnel$wg_home",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    live_mtu=1420,
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "apply_live_interface_mtu") as mock_mtu,
                ):
                    self.assertFalse(engine.sync_external_tunnel_tweaks(sample))
                    mock_mtu.assert_not_called()
            finally:
                release.set()
                t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
```

## 5. `win11_suite/tests/test_event_horizon_dns.py`

- **Pfad:** `win11_suite/tests/test_event_horizon_dns.py` | **Zeilen:** 454

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Stdlib-only Unit- & Integrationstests für das Event Horizon AI DNS-Blackhole-Modul
und dessen Integration in Win11 NetMax Pro.
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import event_horizon_dns as eh  # noqa: E402


def _build_cname_response_packet(query_packet: bytes, cname_target: str) -> bytes:
    """Hilfsfunktion: Erzeugt ein RFC-1035-Antwortpaket mit einem CNAME-Record."""
    parsed = eh.parse_dns_query(query_packet)
    assert parsed is not None
    tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
    question = query_packet[12:q_end]
    cname_wire = b""
    for lbl in eh.normalize_domain(cname_target).split("."):
        enc = lbl.encode("ascii")
        cname_wire += bytes([len(enc)]) + enc
    cname_wire += b"\x00"
    header = struct.pack("!HHHHHH", tx_id, 0x8080 | (req_flags & 0x0100), 1, 1, 0, 0)
    # Name pointer 0xC00C, TYPE=CNAME (5), CLASS=IN, TTL=60, RDLENGTH
    answer = struct.pack("!HHHIH", 0xC00C, 5, qclass, 60, len(cname_wire)) + cname_wire
    return header + question + answer


class TestReversedDomainTrieAndWhitelist(unittest.TestCase):
    def test_exact_and_suffix_matching_and_remove(self) -> None:
        trie = eh.ReversedDomainTrie()
        trie.add("doubleclick.net")
        self.assertEqual(trie.match("doubleclick.net"), "doubleclick.net")
        self.assertEqual(trie.match("ad.stats.doubleclick.net"), "doubleclick.net")
        self.assertIsNone(trie.match("notdoubleclick.net"))
        self.assertEqual(len(trie), 1)

        self.assertTrue(trie.remove("doubleclick.net"))
        self.assertIsNone(trie.match("ad.stats.doubleclick.net"))
        self.assertEqual(len(trie), 0)

    def test_zero_breakage_whitelist_and_local_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Kritische Domains dürfen niemals blockiert werden
            for safe_domain in (
                "fritz.box",
                "nas.local",
                "printer.home.arpa",
                "windowsupdate.microsoft.com",
                "ocsp.digicert.com",
                "time.windows.com",
                "sparkasse.de",
                "dns.quad9.net",
            ):
                action, source, _reason, _ai = svc.evaluate_domain(safe_domain)
                self.assertEqual(action, "ALLOWED", f"{safe_domain} hätte erlaubt sein müssen")
                self.assertIn(source, ("local", "whitelist"))

            # Auch manuelles Blockieren kritischer/lokaler Domains wird verweigert
            ok_local, _ = svc.block_domain("fritz.box")
            self.assertFalse(ok_local)
            ok_crit, _ = svc.block_domain("windowsupdate.microsoft.com")
            self.assertFalse(ok_crit)


class TestDnsWireProtocolAndCnameCloaking(unittest.TestCase):
    def test_blackhole_a_aaaa_nxdomain_and_rfc8914_ede(self) -> None:
        q_a = eh.build_dns_query_packet("ads.doubleclick.net", qtype=1, tx_id=0x1234)
        parsed = eh.parse_dns_query(q_a)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0], 0x1234)
        self.assertEqual(parsed[2], "ads.doubleclick.net")
        self.assertEqual(parsed[3], 1)

        # A -> 0.0.0.0 + OPT EDE Record (ARCOUNT == 1)
        resp_a = eh.build_blackhole_response(q_a, use_nxdomain=False, ede_code=eh.EDE_CODE_FILTERED)
        tx, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp_a[:12])
        self.assertEqual(tx, 0x1234)
        self.assertEqual(flags & 0x000F, 0)  # NOERROR
        self.assertEqual((qd, an, ns, ar), (1, 1, 0, 1))
        self.assertIn(b"\x00\x00\x00\x00", resp_a)
        self.assertIn(b"Event Horizon", resp_a)

        # AAAA -> ::
        q_aaaa = eh.build_dns_query_packet("ads.doubleclick.net", qtype=28, tx_id=0x5678)
        resp_aaaa = eh.build_blackhole_response(q_aaaa, use_nxdomain=False)
        self.assertEqual(struct.unpack("!H", resp_aaaa[6:8])[0], 1)  # ANCOUNT == 1
        self.assertIn(b"\x00" * 16, resp_aaaa)

        # NXDOMAIN
        resp_nx = eh.build_blackhole_response(q_a, use_nxdomain=True, ede_code=eh.EDE_CODE_BLOCKED)
        self.assertEqual(struct.unpack("!H", resp_nx[2:4])[0] & 0x000F, 3)  # NXDOMAIN

    def test_cname_cloaking_detection_blocks_hidden_tracker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            query = eh.build_dns_query_packet("stats.clean-shop-example.de", qtype=1, tx_id=0x2222)
            cloaked_upstream = _build_cname_response_packet(query, "collector.eulerian.net")

            self.assertEqual(eh.extract_cname_targets(cloaked_upstream), ["collector.eulerian.net"])

            with mock.patch.object(svc.upstream, "resolve", return_value=cloaked_upstream):
                resp = svc.handle_dns_packet(query)

            # Muss als 0.0.0.0 Blackhole-Antwort + CNAME-BLOCK zurückkommen
            self.assertIn(b"\x00\x00\x00\x00", resp)
            self.assertIn(b"CNAME Cloaking", resp)
            self.assertEqual(svc.get_stats().cname_cloaked_blocked, 1)
            self.assertEqual(svc.recent_events[0].action, "CNAME-BLOCK")
            self.assertEqual(svc.recent_events[0].cname_chain, ["collector.eulerian.net"])


class TestLocalOfflineAiEngine(unittest.TestCase):
    def test_dga_entropy_blocks_in_scientific_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            dga = "x9q4m8k2p7z1w5v3b8n6r4t2.xyz"
            action, source, _reason, ai_res = svc.evaluate_domain(dga)
            self.assertGreaterEqual(ai_res.entropy, 3.8)
            self.assertGreaterEqual(ai_res.score, 0.90)
            self.assertEqual(action, "KI-BLOCK")
            self.assertEqual(source, "ai")

    def test_typosquatting_and_punycode_detection(self) -> None:
        ai = eh.LocalAiDomainAnalyzer()
        res_typo = ai.analyze("paypa1.com", record_query=False)
        self.assertTrue(res_typo.is_typosquatting)
        self.assertGreaterEqual(res_typo.score, 0.65)

        res_puny = ai.analyze("xn--pple-43d.com", record_query=False)
        self.assertTrue(res_puny.is_punycode)
        self.assertGreaterEqual(res_puny.score, 0.35)

    def test_beaconing_detector_identifies_periodic_heartbeat(self) -> None:
        det = eh.BeaconingDetector()
        base = 1000.0
        is_beacon = False
        mean_iv = None
        for i in range(6):
            is_beacon, mean_iv = det.record_and_check("telemetry-ping.example.org", now_ts=base + i * 10.0)
        self.assertTrue(is_beacon)
        self.assertIsNotNone(mean_iv)
        assert mean_iv is not None
        self.assertAlmostEqual(mean_iv, 10.0, delta=0.2)

    def test_zero_breakage_audit_vs_strict_and_rescue_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Domain mit mittlerem Risiko-Score (0.60 - 0.89): Typo-Squatting -> AUDIT im Scientific-Modus
            suspicious = "paypa1.com"
            svc.set_mode(eh.BlackholeMode.SCIENTIFIC)
            act_sci, _src, _rsn, ai_res = svc.evaluate_domain(suspicious)
            self.assertGreaterEqual(ai_res.score, 0.60)
            self.assertLess(ai_res.score, 0.90)
            self.assertEqual(act_sci, "AUDIT")

            # Im STRICT-Modus wird derselbe Score >= 0.60 hart blockiert
            svc.set_mode(eh.BlackholeMode.STRICT)
            act_strict, _, _, _ = svc.evaluate_domain(suspicious)
            self.assertEqual(act_strict, "KI-BLOCK")

            # Lokaler deutscher Erklärer funktioniert 100 % offline
            exp = svc.explain_domain(suspicious)
            self.assertEqual(exp.verdict, "KI-BLOCK")
            self.assertIn("KI-Risikoscore", exp.why_decision)

            # 1-Klick 'Retten (Whitelist)' schaltet die Domain sofort frei & persistiert sie
            ok, _msg = svc.rescue_domain(suspicious)
            self.assertTrue(ok)
            act_after, src_after, _, _ = svc.evaluate_domain(suspicious)
            self.assertEqual(act_after, "ALLOWED")
            self.assertEqual(src_after, "whitelist")

            # Persistenz über Neustart hinweg prüfen
            svc2 = eh.EventHorizonDnsService(state_dir=Path(tmp))
            self.assertEqual(svc2.evaluate_domain(suspicious)[0], "ALLOWED")


class TestLiveLocalUdpTcpServerAndKillSwitch(unittest.TestCase):
    def test_live_udp_and_tcp_blackhole_server_on_ephemeral_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            ok, msg = svc.start()
            self.assertTrue(ok, msg)
            try:
                port = svc.bind_port
                self.assertGreater(port, 0)

                # 1. Echte UDP-DNS-Anfrage gegen Blocklist-Domain
                q_udp = eh.build_dns_query_packet("pagead2.googlesyndication.com", qtype=1, tx_id=0xABCD)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                    cli.settimeout(2.0)
                    cli.sendto(q_udp, ("127.0.0.1", port))
                    resp_udp, _ = cli.recvfrom(4096)
                self.assertEqual(struct.unpack("!H", resp_udp[:2])[0], 0xABCD)
                self.assertIn(b"\x00\x00\x00\x00", resp_udp)

                # 2. Echte TCP-DNS-Anfrage (RFC 1035 2-Byte-Längenpräfix)
                q_tcp = eh.build_dns_query_packet("ads.doubleclick.net", qtype=1, tx_id=0xBEEF)
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as tcp_cli:
                    tcp_cli.sendall(struct.pack("!H", len(q_tcp)) + q_tcp)
                    hdr = tcp_cli.recv(2)
                    resp_len = struct.unpack("!H", hdr)[0]
                    resp_tcp = tcp_cli.recv(resp_len)
                self.assertEqual(struct.unpack("!H", resp_tcp[:2])[0], 0xBEEF)
                self.assertIn(b"\x00\x00\x00\x00", resp_tcp)

                stats = svc.get_stats()
                self.assertGreaterEqual(stats.swallowed_total, 2)
                self.assertEqual(stats.total_queries, 2)
            finally:
                svc.stop(restore_dns=False)

    def test_wireguard_drop_auto_kill_switch_and_pause(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            ks_events: list[tuple[bool, str]] = []
            svc.on_kill_switch_changed.append(lambda active, reason: ks_events.append((active, reason)))
            svc.set_auto_kill_switch(True)
            ok, _ = svc.start()
            self.assertTrue(ok)
            try:
                # Tunnel läuft -> normaler Modus
                svc.sync_wireguard_state(tunnel_active=True, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.upstream.wireguard_dns_ip, "10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)

                # Plötzlicher Tunnel-Abbruch -> Auto-Kill-Switch aktiviert
                svc.sync_wireguard_state(tunnel_active=False, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)
                self.assertTrue(ks_events and ks_events[-1][0] is True)

                # Externe Domains sofort im Kill-Switch, aber FRITZ!Box/LAN bleibt erreichbar!
                self.assertEqual(svc.evaluate_domain("example.com")[0], "KILL-SWITCH")
                self.assertEqual(svc.evaluate_domain("fritz.box")[0], "ALLOWED")

                # Tunnel kehrt zurück -> Kill-Switch hebt sich automatisch auf
                svc.sync_wireguard_state(tunnel_active=True, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)
                self.assertTrue(ks_events[-1][0] is False)

                # 5-Minuten-Pause erlaubt Blocklist-Domain temporär und Resume reaktiviert
                svc.pause_for_seconds(300)
                self.assertEqual(svc.evaluate_domain("doubleclick.net")[0], "ALLOWED")
                svc.resume_from_pause()
                self.assertEqual(svc.evaluate_domain("doubleclick.net")[0], "BLOCKED")
            finally:
                svc.stop(restore_dns=False)

    def test_crash_safe_dns_backup_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 20):
                ps_calls.append(script)
                return 0, "", ""

            # Simuliere ein nach einem Absturz zurückgebliebenes aktives DNS-Backup
            backup_path = Path(tmp) / "event_horizon_dns_backup.json"
            backup_path.write_text(
                json.dumps(
                    {
                        "active": True,
                        "created_at": "2026-01-01T00:00:00Z",
                        "adapters": {"Ethernet": ["192.168.178.1"]},
                    }
                ),
                encoding="utf-8",
            )

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), run_ps_fn=fake_ps)
            self.assertTrue(svc.recovery.has_active_backup())
            ok, msg = svc.recover_from_previous_crash_if_needed()
            self.assertTrue(ok, msg)
            self.assertFalse(svc.recovery.has_active_backup())

    def test_load_hosts_and_domain_list_respects_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hosts_file = Path(tmp) / "custom_blocklist.hosts"
            hosts_file.write_text(
                "# Kommentar\n"
                "0.0.0.0 tracker-test-123.example\n"
                "127.0.0.1 sparkasse.de\n"
                "0.0.0.0 fritz.box\n"
                "telemetry-custom.example\n",
                encoding="utf-8",
            )
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            ok, added, _msg = svc.load_hosts_or_domain_file(hosts_file)
            self.assertTrue(ok)
            self.assertEqual(added, 2)
            self.assertEqual(svc.evaluate_domain("tracker-test-123.example")[0], "BLOCKED")
            self.assertEqual(svc.evaluate_domain("telemetry-custom.example")[0], "BLOCKED")
            # Geschützte Banking- & LAN-Domains bleiben trotz fehlerhafter Hosts-Zeilen erlaubt!
            self.assertEqual(svc.evaluate_domain("sparkasse.de")[0], "ALLOWED")
            self.assertEqual(svc.evaluate_domain("fritz.box")[0], "ALLOWED")


class TestReleaseArtifactsAndCompliance(unittest.TestCase):
    def test_generate_release_artifacts_sha256_cyclonedx_spdx(self) -> None:
        import generate_release_artifacts as gra

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            sample = out_dir / "sample_binary.bin"
            sample.write_bytes(b"Win11NetMaxProTestPayload")
            res = gra.generate_release_artifacts(SUITE_DIR, out_dir, [sample])

            sums_txt = res["sha256sums"].read_text(encoding="utf-8")
            self.assertIn("sample_binary.bin", sums_txt)
            self.assertEqual(len(sums_txt.split()[0]), 64)

            cdx = json.loads(res["cyclonedx"].read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.5")

            spdx = json.loads(res["spdx"].read_text(encoding="utf-8"))
            self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
            self.assertGreaterEqual(len(spdx["files"]), 1)

    def test_doh_bootstrap_host_bypasses_doh_recursion(self) -> None:
        resolver = eh.EncryptedUpstreamResolver(eh.UpstreamProvider.MULLVAD_DOH)
        q = eh.build_dns_query_packet("dns.mullvad.net", qtype=1, tx_id=0x1111)
        fake_reply = q[:2] + b"\x81\x80" + q[4:]
        with mock.patch.object(resolver, "_resolve_udp", return_value=fake_reply) as mock_udp, mock.patch.object(
            resolver, "_resolve_doh", side_effect=AssertionError("Must not recurse into DoH!")
        ):
            resp = resolver.resolve(q)
            self.assertEqual(resp, fake_reply)
            mock_udp.assert_called_once_with(q, "194.242.2.2", 53)

    def test_dns_recovery_rollback_on_apply_failure_does_not_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def fake_ps(script: str, timeout: int = 15):
                if "Get-DnsClientServerAddress" in script:
                    return 0, "192.168.178.1", ""
                if "-ServerAddresses ('127.0.0.1')" in script:
                    return 1, "", "Access denied"
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "dns_backup.json", run_ps_fn=fake_ps)
            with mock.patch.object(eh.os, "name", "nt"):
                ok, msg = mgr.backup_and_apply_localhost_dns(["Ethernet"])
            self.assertFalse(ok)
            self.assertIn("Adminrechte", msg)
            self.assertFalse(mgr.has_active_backup())

    def test_port_conflict_enters_paused_failsafe_without_mutating_dns_and_deduplicates_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _FakeLogger:
                def info(self, msg: str) -> None:
                    logs.append(("INFO", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("WARN", msg))

                def error(self, msg: str) -> None:
                    logs.append(("ERROR", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("OK", msg))

            def fake_ps(script: str, timeout: int = 15):
                if "Get-NetUDPEndpoint" in script:
                    return 0, "PID 4120 (svchost.exe / Dienst: SharedAccess) [UDP]", ""
                return 0, "", ""

            svc = eh.EventHorizonDnsService(
                state_dir=Path(tmp),
                logger=_FakeLogger(),
                run_ps_fn=fake_ps,
            )

            # Simuliere WinError 10013 / Port-53-Konflikt direkt beim Bind-Check
            with (
                mock.patch.object(
                    eh,
                    "check_port_conflict",
                    return_value=(
                        True,
                        "Port 127.0.0.1:53 ist bereits belegt oder blockiert "
                        "(WinError 10013) — belegt durch PID 4120 (svchost.exe / Dienst: SharedAccess) [UDP].",
                    ),
                ),
                mock.patch.object(svc.recovery, "backup_and_apply_localhost_dns") as mock_apply_dns,
            ):
                ok1, msg1 = svc.start(bind_adapters=["Ethernet"])
                ok2, msg2 = svc.start(bind_adapters=["Ethernet"])

            self.assertFalse(ok1)
            self.assertFalse(ok2)
            self.assertIn("Pausiert (Port-Konflikt)", msg1)
            self.assertIn("SharedAccess", msg1)
            self.assertEqual(msg1, msg2)
            self.assertFalse(svc.get_stats().running)
            self.assertEqual(svc.mode, eh.BlackholeMode.PAUSED)
            self.assertEqual(svc.get_stats().status_label, "Pausiert (Port-Konflikt)")
            self.assertIn("SharedAccess", svc.get_stats().port_conflict_reason)
            # Fail-Safe: Adapter-DNS darf bei Port-53-Konflikt NIEMALS auf 127.0.0.1 umgebogen werden!
            mock_apply_dns.assert_not_called()
            self.assertFalse(svc.recovery.has_active_backup())
            # Deduplizierung: identischer Port-53-Hinweis wird nur genau 1x ins Log geschrieben
            conflict_logs = [m for _lvl, m in logs if "Pausiert (Port-Konflikt)" in m]
            self.assertEqual(len(conflict_logs), 1)

    def test_maintenance_lock_suppresses_kill_switch_false_alarms_and_lifts_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc._running = True
            svc.set_auto_kill_switch(True)
            svc.set_mode(eh.BlackholeMode.SCIENTIFIC)

            # Simuliere aktiven Tunnel -> dann Wartungsfenster (z.B. 5-Stufen-Neustart)
            svc.sync_wireguard_state(tunnel_active=True, tunnel_name="wg_home")
            with svc.maintenance_lock("5-Stufen-Test"):
                self.assertTrue(svc.is_in_maintenance())
                svc.sync_wireguard_state(tunnel_active=False, tunnel_name="wg_home")
                # Waehrend Wartung KEIN Fehlalarm-Kill-Switch!
                self.assertNotEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)
            self.assertFalse(svc.is_in_maintenance())

            # Ausserhalb des Wartungsfensters darf ein echter Drop den Kill-Switch ausloesen
            svc.sync_wireguard_state(tunnel_active=True, tunnel_name="wg_home")
            svc.sync_wireguard_state(tunnel_active=False, tunnel_name="wg_home")
            self.assertEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)

            # Ein neues Wartungsfenster hebt einen automatisch ausgeloesten Kill-Switch sauber auf
            with svc.maintenance_lock("Geplanter Reconnect"):
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)


if __name__ == "__main__":
    unittest.main()
```

## 6. `win11_suite/1_KLICK_BUILD_EXE.bat`

- **Pfad:** `win11_suite/1_KLICK_BUILD_EXE.bat` | **Zeilen:** 321

```bat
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
```

## 7. `win11_suite/Start_Direct_Admin.bat`

- **Pfad:** `win11_suite/Start_Direct_Admin.bat` | **Zeilen:** 221

```bat
@echo off
REM SPDX-License-Identifier: MIT
REM Copyright (c) 2026 Tiktakticus
setlocal
chcp 65001 >nul 2>&1
title WIN11 NETMAX PRO - DIRECT ADMIN START

cd /d "%~dp0"
if errorlevel 1 goto :ERR_WORKDIR

set "APP_DIR=%~dp0"
set "APP_SCRIPT=%~dp0netmax_wireguard_app.py"
set "REQ_FILE=%~dp0requirements.txt"

if not exist "%APP_SCRIPT%" if exist "%~dp0win11_suite\netmax_wireguard_app.py" set "APP_SCRIPT=%~dp0win11_suite\netmax_wireguard_app.py"
if not exist "%REQ_FILE%" if exist "%~dp0win11_suite\requirements.txt" set "REQ_FILE=%~dp0win11_suite\requirements.txt"

set "VENV_DIR=%~dp0.venv_build"
set "VENV_PY=%~dp0.venv_build\Scripts\python.exe"

REM ----------------------------------------------------------------------------
REM 1. Administratorrechte pruefen und bei Bedarf sauber per UAC anfordern
REM ----------------------------------------------------------------------------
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
echo   WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION - DIRECT ADMIN BOOTSTRAP
echo ============================================================================
echo.

if not exist "%APP_SCRIPT%" goto :ERR_NO_PY_FILE
if not exist "%REQ_FILE%" goto :ERR_NO_REQ_FILE

REM ----------------------------------------------------------------------------
REM 2. Erststart-Bootstrap: Falls .venv_build fehlt, Python suchen & venv bauen
REM ----------------------------------------------------------------------------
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

REM ----------------------------------------------------------------------------
REM 3. Vorhandene Laufzeitmodule im venv pruefen und ggf. nachinstallieren
REM ----------------------------------------------------------------------------
:CHECK_DEPS
"%VENV_PY%" -c "import customtkinter, pystray, PIL, psutil" >nul 2>&1
if errorlevel 1 call :INSTALL_MISSING_DEPS
if errorlevel 1 goto :ERR_PIP_INSTALL

REM ----------------------------------------------------------------------------
REM 4. Hauptanwendung mit Administratorrechten starten
REM ----------------------------------------------------------------------------
echo [START] Starte WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION...
"%VENV_PY%" "%APP_SCRIPT%" --no-elevate %*
set "APP_EXIT=%ERRORLEVEL%"
if not "%APP_EXIT%"=="0" goto :ERR_APP_EXIT
exit /b 0

REM ============================================================================
REM HILFS-SUBROUTINEN
REM ============================================================================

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

REM ============================================================================
REM FEHLERBEHANDLUNG (IMMER MIT PAUSE)
REM ============================================================================

:ERR_WORKDIR
echo [FEHLER] Konnte nicht in den Skript-Ordner wechseln: "%~dp0"
pause
exit /b 1

:ERR_UAC
echo.
echo [HINWEIS] Die UAC-Abfrage wurde abgelehnt oder konnte nicht gestartet werden.
echo           Fuer Energieplan-, NIC-, Firewall- und WireGuard-Funktionen werden
echo           Administratorrechte benoetigt.
echo           Starte Start_Direct_Admin.bat erneut und bestaetige UAC mit "Ja".
echo.
pause
exit /b 1

:ERR_NO_PY_FILE
echo [FEHLER] netmax_wireguard_app.py wurde nicht gefunden:
echo          "%APP_SCRIPT%"
pause
exit /b 1

:ERR_NO_REQ_FILE
echo [FEHLER] requirements.txt wurde nicht gefunden:
echo          "%REQ_FILE%"
pause
exit /b 1

:ERR_APP_EXIT
echo.
echo [FEHLER] Anwendung wurde mit Fehlercode %APP_EXIT% beendet.
pause
exit /b %APP_EXIT%

:ERR_NO_PYTHON
echo.
echo [FEHLER] Kein funktionsfaehiges Python 3.9+ gefunden!
echo          Bitte installiere Python 3.11 bis 3.13 (empfohlen) von:
echo          https://www.python.org/downloads/windows/
echo.
echo          WICHTIG bei der Installation:
echo          - "Add python.exe to PATH" aktivieren
echo          - "tcl/tk and IDLE" aktiviert lassen
echo.
pause
exit /b 1

:ERR_NO_TKINTER
echo.
echo [FEHLER] Die gefundene Python-Installation enthaelt kein tkinter (tcl/tk)!
echo          Starte den Python-Installer erneut - Modify - "tcl/tk and IDLE" aktivieren.
echo.
pause
exit /b 1

:ERR_VENV_CREATE
echo.
echo [FEHLER] Konnte das lokale venv (.venv_build) nicht anlegen!
echo          Pfad: "%VENV_DIR%"
echo          Pruefe Schreibrechte im Ordner und ob Python korrekt installiert ist.
echo.
pause
exit /b 1

:ERR_PIP_INSTALL
echo.
echo [FEHLER] Installation der Pakete aus requirements.txt ist fehlgeschlagen!
echo          Datei: "%REQ_FILE%"
echo          Pruefe deine Internetverbindung oder installiere empfohlen Python 3.11-3.13
echo          von https://www.python.org/downloads/windows/ und loesche danach .venv_build.
echo.
pause
exit /b 1
```

## 8. `win11_suite/requirements.txt`

- **Pfad:** `win11_suite/requirements.txt` | **Zeilen:** 4

```text
customtkinter
pystray
pillow
psutil
```

## 9. `win11_suite/version_info.txt`

- **Pfad:** `win11_suite/version_info.txt` | **Zeilen:** 37

```text
# UTF-8
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
# Windows PE Version Resource fuer PyInstaller (--version-file) — Anti-False-Positive Standard

VSVersionInfo(
  ffi=FixedFileInfo(
    filevers=(2, 2, 0, 0),
    prodvers=(2, 2, 0, 0),
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo(
      [
        StringTable(
          u'040904B0',
          [
            StringStruct(u'CompanyName', u'Tiktakticus (Open Source)'),
            StringStruct(u'FileDescription', u'Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole'),
            StringStruct(u'FileVersion', u'2.2.0.0'),
            StringStruct(u'InternalName', u'Win11_NetMax_WireGuard_Pro'),
            StringStruct(u'LegalCopyright', u'Copyright (c) 2026 Tiktakticus (MIT License)'),
            StringStruct(u'OriginalFilename', u'Win11_NetMax_WireGuard_Pro.exe'),
            StringStruct(u'ProductName', u'Win11 NetMax Pro // WireGuard Unified Edition'),
            StringStruct(u'ProductVersion', u'2.2.0'),
          ]
        )
      ]
    ),
    VarFileInfo([VarStruct(u'Translation', [1033, 1200, 1031, 1200])])
  ]
)
```

## 10. `win11_suite/setup.iss`

- **Pfad:** `win11_suite/setup.iss` | **Zeilen:** 65

```ini
; SPDX-License-Identifier: MIT
; Copyright (c) 2026 Tiktakticus
; Inno Setup 6 Installer fuer Win11 NetMax Pro // WireGuard Unified Edition (inkl. Event Horizon AI DNS-Blackhole)
; Silent-Install: Win11_NetMax_WireGuard_Pro_v2.2.0_Setup_x64.exe /VERYSILENT /NORESTART

#define MyAppName "Win11 NetMax Pro - WireGuard Unified"
#define MyAppVersion "2.2.0"
#define MyAppPublisher "Tiktakticus (Open Source)"
#define MyAppURL "https://github.com/Tiktakticus/<REPO>"
#define MyAppExeName "Win11_NetMax_WireGuard_Pro.exe"

[Setup]
AppId={{8F94C8E2-4C6B-4C7A-9D1A-2B9E6D4F1102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Win11NetMaxPro
DefaultGroupName={#MyAppName}
LicenseFile=LICENSE
OutputDir=dist
OutputBaseFilename=Win11_NetMax_WireGuard_Pro_v{#MyAppVersion}_Setup_x64
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyAppExeName}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole
VersionInfoProductName={#MyAppName}
VersionInfoCopyright=Copyright (c) 2026 Tiktakticus (MIT License)

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "Win11_NetMax_WireGuard_Pro.exe"; DestDir: "{app}"; Flags: ignoreversion
Source: "LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "SECURITY.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "THIRD_PARTY_NOTICES.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\legal\PRIVACY.md"; DestDir: "{app}\legal"; Flags: ignoreversion skipifsourcedoesntexist
Source: "..\legal\EULA_AND_DISCLAIMER_DE_EN.md"; DestDir: "{app}\legal"; Flags: ignoreversion skipifsourcedoesntexist

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyAppExeName}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyAppExeName}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Crash-Safety bei Deinstallation: stellt Windows-DNS garantiert wieder her, falls ein offenes Backup existiert
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$ProgressPreference='SilentlyContinue'; $b=Join-Path $env:LOCALAPPDATA 'Win11NetMaxPro\event_horizon_dns_backup.json'; if (Test-Path $b) { $j=Get-Content $b -Raw | ConvertFrom-Json; if ($j.active -and $j.adapters) { foreach ($p in $j.adapters.PSObject.Properties) { $ips=@($p.Value | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '::1' }); if ($ips.Count -gt 0) { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ServerAddresses $ips -ErrorAction SilentlyContinue } else { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ResetServerAddresses -ErrorAction SilentlyContinue } } } Remove-Item $b -Force -ErrorAction SilentlyContinue }"""; Flags: runhidden
```

## 11. `win11_suite/config.example.json`

- **Pfad:** `win11_suite/config.example.json` | **Zeilen:** 21

```json
{
  "_comment": "Beispiel-Vorlage fuer %LOCALAPPDATA%\\Win11NetMaxPro\\user_config.json (wird beim ersten Start automatisch lokal erzeugt).",
  "first_run_completed": false,
  "show_tutorial_on_start": true,
  "selected_adapter": "",
  "wireguard_exe_path": "",
  "backup_dir": "",
  "power_ultimate": true,
  "usb_pcie_max_power": true,
  "nic_power_saving_off": true,
  "rss_tcp_tuning": true,
  "telemetry_reduction": false,
  "firewall_wg_protection": true,
  "mtu_optimize_1360": true,
  "watchdog_enabled": true,
  "watchdog_interval_sec": 30,
  "selected_tunnel": "",
  "ping_target": "1.1.1.1",
  "gateway_timeout_sec": 30,
  "backup_power_guid": ""
}
```

## 12. `win11_suite/wireguard.example.conf`

- **Pfad:** `win11_suite/wireguard.example.conf` | **Zeilen:** 25

```ini
# Muster-Konfiguration fuer WireGuard (NICHT produktiv unveraendert nutzen)
# Ersetze alle Platzhalter durch die Werte aus deinem eigenen Router oder VPN-Server.
# WICHTIG: Niemals echte .conf-Dateien oder Private Keys in Git committen!

[Interface]
# Privater Schluessel dieses Clients (geheim halten!)
PrivateKey = <DEIN_PRIVATE_KEY>
# Beispiel-Tunnel-IP gemaess RFC 5737 Doku-Muster (an eigenes VPN-Subnetz anpassen)
Address = 198.51.100.2/32
# Oeffentlicher Beispiel-DNS (oder DNS deines VPN-Routers)
DNS = 1.1.1.1
# Empfohlene MTU fuer DSL-/PPPoE-Anschluesse zur Vermeidung von Fragmentierung
MTU = 1360

[Peer]
# Oeffentlicher Schluessel deines Routers bzw. WireGuard-Servers
PublicKey = <DEIN_SERVER_PUBLIC_KEY>
# Optionaler zusaetzlicher Pre-Shared Key (falls vom Router/Server erzeugt)
PresharedKey = <OPTIONAL_PRESHARED_KEY>
# Oeffentlicher Hostname/Port deines eigenen VPN-Endpunkts
Endpoint = vpn.example.com:51820
# 0.0.0.0/0 leitet den gesamten IPv4-Verkehr durch den Tunnel
AllowedIPs = 0.0.0.0/0
# Haelt NAT-Zustaende stabil offen
PersistentKeepalive = 25
```

## 13. `build-exe/BUILD_EXE.bat`

- **Pfad:** `build-exe/BUILD_EXE.bat` | **Zeilen:** 23

```bat
@echo off
setlocal
chcp 65001 >nul 2>&1
title Win11 NetMax Pro - Universal 1-Click EXE & Setup Builder

echo ============================================================================
echo   Win11 NetMax Pro // Universal 1-Click EXE & Installer Pipeline (v2.2.0)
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
```

## 14. `build-exe/build_exe.ps1`

- **Pfad:** `build-exe/build_exe.ps1` | **Zeilen:** 214

```powershell
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
<#
.SYNOPSIS
    Universal 1-Click Windows EXE, Setup Installer, SHA-256 & SBOM Builder
    for Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0).
.DESCRIPTION
    1. Preflight checks for Python (3.11-3.13 recommended), Nuitka/PyInstaller, and Inno Setup 6.
    2. Optional automatic PNG/SVG -> multi-size Windows .ico generation (16x16..256x256).
    3. Builds Portable x64 EXE without UPX (Nuitka primary with PyInstaller --noupx fallback)
       embedding PE VersionInfo and PerMonitorV2 app.manifest.
    4. Builds Inno Setup 6 Installer (Setup_x64.exe) if ISCC.exe is present.
    5. Generates dist/SHA256SUMS.txt, dist/sbom.cdx.json, and dist/sbom.spdx.json.
    6. Optional Code Signing hook (SignTool.exe / Azure Trusted Signing / SignPath.io).
.EXAMPLE
    .\build-exe\build_exe.ps1
.EXAMPLE
    .\build-exe\build_exe.ps1 -Compiler PyInstaller
#>
[CmdletBinding()]
param(
    [ValidateSet("Auto", "Nuitka", "PyInstaller")]
    [string]$Compiler = "Auto",
    [string]$AppVersion = "2.2.0",
    [string]$IconSource = "",
    [switch]$SkipInstaller
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"

$RootDir    = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$SuiteDir   = Join-Path $RootDir "win11_suite"
$DistDir    = Join-Path $RootDir "dist"
$VenvDir    = Join-Path $RootDir ".venv_build"
$AppPy      = Join-Path $SuiteDir "netmax_wireguard_app.py"
$VersionTxt = Join-Path $SuiteDir "version_info.txt"
$Manifest   = Join-Path $PSScriptRoot "app.manifest"
$SetupIss   = Join-Path $PSScriptRoot "setup.iss"
$GenScript  = Join-Path $SuiteDir "generate_release_artifacts.py"

$PortableName = "Win11_NetMax_Pro_v${AppVersion}_Portable_x64.exe"
$PortableOut  = Join-Path $DistDir $PortableName

Write-Host "=== [1/6] Preflight Check (Python, Compiler, Inno Setup 6) ===" -ForegroundColor Cyan

# Detect Python 3.11-3.13 (or fallback python)
$PyCmd = $null
if (Get-Command py -ErrorAction SilentlyContinue) {
    foreach ($ver in @("-3.12", "-3.13", "-3.11", "-3")) {
        $test = & py $ver --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            $PyCmd = @("py", $ver)
            Write-Host "[OK] Python detected: $test (via py $ver)" -ForegroundColor Green
            break
        }
    }
}
if (-not $PyCmd -and (Get-Command python -ErrorAction SilentlyContinue)) {
    $test = & python --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        $PyCmd = @("python")
        Write-Host "[OK] Python detected: $test" -ForegroundColor Green
    }
}
if (-not $PyCmd) {
    Write-Host "[FAIL] Python 3.11-3.13 not found!" -ForegroundColor Red
    Write-Host "       Install via Winget: winget install --id Python.Python.3.12 -e" -ForegroundColor Yellow
    exit 1
}

# Check Inno Setup 6 (optional for Setup_x64.exe)
$IsccPath = @(
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles}\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1

if ($IsccPath) {
    Write-Host "[OK] Inno Setup 6 detected: $IsccPath" -ForegroundColor Green
} else {
    Write-Host "[WARN] Inno Setup 6 (ISCC.exe) not found. Portable EXE will still be built." -ForegroundColor Yellow
    Write-Host "       To also build Setup_x64.exe: winget install --id JRSoftware.InnoSetup -e" -ForegroundColor DarkYellow
}

New-Item -ItemType Directory -Path $DistDir -Force | Out-Null

Write-Host "`n=== [2/6] Prepare Isolated Build Venv ===" -ForegroundColor Cyan
$VenvPy = Join-Path $VenvDir "Scripts\python.exe"
if (-not (Test-Path $VenvPy)) {
    if ($PyCmd.Count -eq 2) {
        & $PyCmd[0] $PyCmd[1] -m venv $VenvDir
    } else {
        & $PyCmd[0] -m venv $VenvDir
    }
}
& $VenvPy -m pip install --upgrade pip --quiet
& $VenvPy -m pip install -r (Join-Path $SuiteDir "requirements.txt") --quiet

# Optional Multi-Size Icon Generator (16, 24, 32, 48, 64, 128, 256)
$IconFile = Join-Path $PSScriptRoot "app_icon.ico"
if ($IconSource -and (Test-Path $IconSource)) {
    Write-Host "[INFO] Generating multi-size Windows .ico from $IconSource..." -ForegroundColor Cyan
    & $VenvPy -c "from PIL import Image; img=Image.open(r'$IconSource').convert('RGBA'); img.save(r'$IconFile', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])"
} elseif (-not (Test-Path $IconFile)) {
    Write-Host "[INFO] Generating default multi-size vector-styled Windows .ico (16..256px)..." -ForegroundColor Cyan
    $iconPy = @"
from PIL import Image, ImageDraw
img = Image.new('RGBA', (256, 256), (11, 17, 32, 255))
d = ImageDraw.Draw(img)
d.rounded_rectangle([16, 16, 240, 240], radius=48, fill=(15, 23, 42, 255), outline=(56, 189, 248, 255), width=10)
d.ellipse([64, 64, 192, 192], fill=(2, 6, 23, 255), outline=(16, 185, 129, 255), width=12)
d.ellipse([104, 104, 152, 152], fill=(56, 189, 248, 255))
img.save(r'$IconFile', format='ICO', sizes=[(16,16),(24,24),(32,32),(48,48),(64,64),(128,128),(256,256)])
"@
    & $VenvPy -c $iconPy
}

Write-Host "`n=== [3/6] Compile Portable EXE (Strict ZERO-UPX) ===" -ForegroundColor Cyan
$UseNuitka = $false
if ($Compiler -eq "Nuitka") {
    $UseNuitka = $true
} elseif ($Compiler -eq "Auto") {
    # Use Nuitka automatically if a C compiler (MSVC cl.exe or gcc) is available; otherwise fallback to PyInstaller --noupx
    if ((Get-Command cl.exe -ErrorAction SilentlyContinue) -or (Get-Command gcc.exe -ErrorAction SilentlyContinue)) {
        $UseNuitka = $true
    }
}

if ($UseNuitka) {
    Write-Host "[INFO] Building with Nuitka (--standalone --onefile --windows-console-mode=disable)..." -ForegroundColor Green
    & $VenvPy -m pip install nuitka ordered-set zstandard --quiet
    $nuitkaArgs = @(
        "-m", "nuitka",
        "--standalone",
        "--onefile",
        "--windows-console-mode=disable",
        "--enable-plugin=tk-inter",
        "--include-module=event_horizon_dns",
        "--company-name=Tiktakticus (Open Source)",
        "--product-name=Win11 NetMax Pro - WireGuard Unified",
        "--file-version=$AppVersion.0",
        "--product-version=$AppVersion.0",
        "--file-description=Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole",
        "--copyright=Copyright (c) 2026 Tiktakticus (MIT License)",
        "--output-dir=$DistDir",
        "--output-filename=$PortableName"
    )
    if (Test-Path $IconFile) { $nuitkaArgs += "--windows-icon-from-ico=$IconFile" }
    $nuitkaArgs += $AppPy
    $env:PYTHONPATH = $SuiteDir
    & $VenvPy @nuitkaArgs
    if ($LASTEXITCODE -ne 0) { throw "Nuitka build failed with exit code $LASTEXITCODE" }
} else {
    Write-Host "[INFO] Building with PyInstaller (--onefile --windowed --noupx + PE metadata + app.manifest)..." -ForegroundColor Green
    & $VenvPy -m pip install pyinstaller --quiet
    $pyiArgs = @(
        "-m", "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--windowed",
        "--noupx",
        "--name", [System.IO.Path]::GetFileNameWithoutExtension($PortableName),
        "--distpath", $DistDir,
        "--paths", $SuiteDir,
        "--hidden-import", "event_horizon_dns",
        "--collect-all", "customtkinter"
    )
    if (Test-Path $VersionTxt) { $pyiArgs += @("--version-file", $VersionTxt) }
    if (Test-Path $Manifest)   { $pyiArgs += @("--manifest", $Manifest) }
    if (Test-Path $IconFile)   { $pyiArgs += @("--icon", $IconFile) }
    $pyiArgs += $AppPy
    & $VenvPy @pyiArgs
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller build failed with exit code $LASTEXITCODE" }
}

if (-not (Test-Path $PortableOut)) {
    throw "Expected Portable EXE not found at $PortableOut"
}
Write-Host "[OK] Portable EXE created: $PortableOut" -ForegroundColor Green

Write-Host "`n=== [4/6] Build Inno Setup 6 Installer (Setup_x64.exe) ===" -ForegroundColor Cyan
if (-not $SkipInstaller -and $IsccPath -and (Test-Path $SetupIss)) {
    & $IsccPath "/DMyAppVersion=$AppVersion" $SetupIss
    if ($LASTEXITCODE -ne 0) { throw "Inno Setup compilation failed with exit code $LASTEXITCODE" }
    Write-Host "[OK] Setup installer created in $DistDir" -ForegroundColor Green
} else {
    Write-Host "[INFO] Setup installer skipped (ISCC.exe missing or -SkipInstaller set)." -ForegroundColor Yellow
}

Write-Host "`n=== [5/6] Optional Code Signing Hook ===" -ForegroundColor Cyan
$SignTool = $env:SIGNTOOL_PATH
$CertPfx  = $env:SIGN_CERT_PFX
if ($SignTool -and $CertPfx -and (Test-Path $SignTool) -and (Test-Path $CertPfx)) {
    Write-Host "[INFO] Signing EXEs via SignTool.exe..." -ForegroundColor Green
    Get-ChildItem -Path $DistDir -Filter "*.exe" | ForEach-Object {
        & $SignTool sign /fd SHA256 /tr http://timestamp.digicert.com /td SHA256 /f $CertPfx /p $env:SIGN_CERT_PASSWORD $_.FullName
    }
} else {
    Write-Host "[INFO] No local signing certificate env vars set (SIGNTOOL_PATH / SIGN_CERT_PFX)." -ForegroundColor DarkGray
    Write-Host "       For public releases, use Azure Trusted Signing or free Open-Source signing via SignPath.io." -ForegroundColor DarkGray
}

Write-Host "`n=== [6/6] Generate SHA256SUMS.txt, CycloneDX & SPDX SBOM ===" -ForegroundColor Cyan
if (Test-Path $GenScript) {
    & $VenvPy $GenScript --dist-dir $DistDir --version $AppVersion
} else {
    Write-Host "[WARN] generate_release_artifacts.py not found." -ForegroundColor Yellow
}

Write-Host "`n=== BUILD PIPELINE COMPLETE ===" -ForegroundColor Green
Get-ChildItem -Path $DistDir | Select-Object Name, Length | Format-Table -AutoSize
exit 0
```

## 15. `build-exe/app.manifest`

- **Pfad:** `build-exe/app.manifest` | **Zeilen:** 35

```xml
<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<!-- SPDX-License-Identifier: MIT | Copyright (c) 2026 Tiktakticus -->
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <assemblyIdentity
      version="2.2.0.0"
      processorArchitecture="amd64"
      name="Tiktakticus.Win11NetMaxPro"
      type="win32" />
  <description>Win11 NetMax Pro - WireGuard Unified &amp; Event Horizon AI DNS-Blackhole</description>

  <!-- Start read-only asInvoker; elevate explicitly on demand for admin operations -->
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="asInvoker" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>

  <!-- Crisp Per-Monitor DPI Awareness V2 (100% - 150%+ scaling on Windows 11) -->
  <application xmlns="urn:schemas-microsoft-com:asm.v3">
    <windowsSettings>
      <dpiAware xmlns="http://schemas.microsoft.com/SMI/2005/WindowsSettings">true/pm</dpiAware>
      <dpiAwareness xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">PerMonitorV2</dpiAwareness>
      <longPathAware xmlns="http://schemas.microsoft.com/SMI/2016/WindowsSettings">true</longPathAware>
    </windowsSettings>
  </application>

  <!-- Windows 10 & Windows 11 Compatibility -->
  <compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1">
    <application>
      <supportedOS Id="{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}" />
    </application>
  </compatibility>
</assembly>
```

## 16. `build-exe/setup.iss`

- **Pfad:** `build-exe/setup.iss` | **Zeilen:** 73

```ini
; SPDX-License-Identifier: MIT
; Copyright (c) 2026 Tiktakticus
; Universal Inno Setup 6 Installer for Win11 NetMax Pro // WireGuard Unified Edition (v2.2.0)
; Silent-Install: Win11_NetMax_Pro_v2.2.0_Setup_x64.exe /VERYSILENT /NORESTART

#ifndef MyAppVersion
  #define MyAppVersion "2.2.0"
#endif

#define MyAppName "Win11 NetMax Pro - WireGuard Unified"
#define MyAppPublisher "Tiktakticus (Open Source)"
#define MyAppURL "https://github.com/Tiktakticus/<REPO>"
#define MyAppExeName "Win11_NetMax_Pro_v" + MyAppVersion + "_Portable_x64.exe"
#define MyInstalledExe "Win11_NetMax_WireGuard_Pro.exe"

[Setup]
AppId={{8F94C8E2-4C6B-4C7A-9D1A-2B9E6D4F1102}
AppName={#MyAppName}
AppVersion={#MyAppVersion}
AppVerName={#MyAppName} {#MyAppVersion}
AppPublisher={#MyAppPublisher}
AppPublisherURL={#MyAppURL}
AppSupportURL={#MyAppURL}
AppUpdatesURL={#MyAppURL}/releases
DefaultDirName={autopf}\Win11NetMaxPro
DefaultGroupName={#MyAppName}
LicenseFile=..\LICENSE
OutputDir=..\dist
OutputBaseFilename=Win11_NetMax_Pro_v{#MyAppVersion}_Setup_x64
Compression=lzma2/ultra64
SolidCompression=yes
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=admin
WizardStyle=modern
UninstallDisplayIcon={app}\{#MyInstalledExe}
VersionInfoVersion={#MyAppVersion}.0
VersionInfoCompany={#MyAppPublisher}
VersionInfoDescription=Win11 NetMax Pro - WireGuard Unified & Event Horizon AI DNS-Blackhole
VersionInfoProductName={#MyAppName}
VersionInfoCopyright=Copyright (c) 2026 Tiktakticus (MIT License)

[Languages]
Name: "german"; MessagesFile: "compiler:Languages\German.isl"
Name: "english"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "{cm:CreateDesktopIcon}"; GroupDescription: "{cm:AdditionalIcons}"; Flags: unchecked

[Files]
Source: "..\dist\{#MyAppExeName}"; DestDir: "{app}"; DestName: "{#MyInstalledExe}"; Flags: ignoreversion
Source: "..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\README.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\CHANGELOG.md"; DestDir: "{app}"; Flags: ignoreversion
Source: "..\docs\MANUAL_DE.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\docs\MANUAL_EN.md"; DestDir: "{app}\docs"; Flags: ignoreversion
Source: "..\legal\PRIVACY.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\EULA_AND_DISCLAIMER_DE_EN.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\SECURITY.md"; DestDir: "{app}\legal"; Flags: ignoreversion
Source: "..\legal\THIRD_PARTY_NOTICES.md"; DestDir: "{app}\legal"; Flags: ignoreversion

[Icons]
Name: "{group}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"
Name: "{group}\Handbuch (DE)"; Filename: "{app}\docs\MANUAL_DE.md"
Name: "{group}\{cm:UninstallProgram,{#MyAppName}}"; Filename: "{uninstallexe}"
Name: "{autodesktop}\{#MyAppName}"; Filename: "{app}\{#MyInstalledExe}"; Tasks: desktopicon

[Run]
Filename: "{app}\{#MyInstalledExe}"; Description: "{cm:LaunchProgram,{#StringChange(MyAppName, '&', '&&')}}"; Flags: nowait postinstall skipifsilent

[UninstallRun]
; Crash-Safety bei Deinstallation: stellt Windows-DNS garantiert wieder her, falls ein offenes Backup existiert
Filename: "powershell.exe"; Parameters: "-NoProfile -ExecutionPolicy Bypass -Command ""$ProgressPreference='SilentlyContinue'; $b=Join-Path $env:LOCALAPPDATA 'Win11NetMaxPro\event_horizon_dns_backup.json'; if (Test-Path $b) { $j=Get-Content $b -Raw | ConvertFrom-Json; if ($j.active -and $j.adapters) { foreach ($p in $j.adapters.PSObject.Properties) { $ips=@($p.Value | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '::1' }); if ($ips.Count -gt 0) { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ServerAddresses $ips -ErrorAction SilentlyContinue } else { Set-DnsClientServerAddress -InterfaceAlias $p.Name -ResetServerAddresses -ErrorAction SilentlyContinue } } } Remove-Item $b -Force -ErrorAction SilentlyContinue }"""; Flags: runhidden
```
