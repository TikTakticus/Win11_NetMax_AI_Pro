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
import json
import logging
import os
import platform
import queue
import re
import shutil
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

# ==============================================================================
# KONSTANTEN & FESTE FARBWERTE (HIGH-CONTRAST DARK THEME)
# ==============================================================================

APP_TITLE = "WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION"
APP_VERSION = "2.1.0"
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

# Regex zum sicheren Maskieren von Schlüsseln und Base64-WireGuard-Keys in Logs
_SECRET_KV_REDACT_RE = re.compile(
    r"(?i)\b(PrivateKey|PresharedKey|PublicKey|Authorization|Bearer|Token|Password)\s*([:=])\s*([^\s,;]+)"
)
_WG_BASE64_KEY_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{43}=(?![A-Za-z0-9+/=])")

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
    "watchdog_enabled": True,
    "watchdog_interval_sec": 30,
    "selected_tunnel": "",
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
    sowie freistehende 44-Zeichen-Base64-WireGuard-Schlüssel vollständig.
    """
    cleaned = _SECRET_KV_REDACT_RE.sub(r"\1\2<REDACTED>", message)
    cleaned = _WG_BASE64_KEY_RE.sub("<REDACTED_KEY>", cleaned)
    return cleaned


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
        safe_msg = sanitize_log_text(str(message))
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


def run_powershell(script: str, timeout: int = 45) -> Tuple[int, str, str]:
    """
    Führt PowerShell mit -NoProfile -NonInteractive -ExecutionPolicy Bypass und
    expliziter UTF-8-Ausgabekodierung über -EncodedCommand (UTF-16LE Base64) aus.
    """
    ps_exe = find_system_tool("powershell.exe")
    ps_cmd = str(ps_exe) if ps_exe else "powershell.exe"
    wrapped = (
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8;\n"
        "$OutputEncoding = [System.Text.Encoding]::UTF8;\n"
        "$ErrorActionPreference = 'Stop'\n"
        + script
    )
    encoded = base64.b64encode(wrapped.encode("utf-16-le")).decode("ascii")
    return run_cmd(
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


def is_tunnel_active(tunnel: Optional[TunnelInfo]) -> bool:
    """Prüft den echten Live-Zustand (laufender WireGuardTunnel$-Dienst oder aktiver Wintun-Adapter)."""
    if not tunnel:
        return False
    return (tunnel.service_exists and tunnel.service_status.lower() == "running") or bool(tunnel.wintun_up)


def select_active_or_preferred_tunnel(
    tunnels: List[TunnelInfo],
    saved_name: str = "",
) -> Optional[TunnelInfo]:
    """
    Reine, testbare Tunnel-Auswahl mit Vorrang für tatsächlich laufende Dienste:
    1. Aktiv laufender Tunnel (bei mehreren: zuerst saved_name, dann offizielles Profil).
    2. Gespeichertes Profil (saved_name), falls vorhanden.
    3. Offizielles WireGuard-Profil vor lokalen Kopien, sonst erster Eintrag.
    """
    if not tunnels:
        return None

    saved_clean = (saved_name or "").strip()
    active = [t for t in tunnels if is_tunnel_active(t)]
    if active:
        for t in active:
            if saved_clean and t.name == saved_clean:
                return t
        active.sort(key=lambda t: (0 if t.is_official else 1, t.name.casefold()))
        return active[0]

    if saved_clean:
        for t in tunnels:
            if t.name == saved_clean:
                return t

    ordered = sorted(tunnels, key=lambda t: (0 if t.is_official else 1, t.name.casefold()))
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
        self.op_lock = threading.Lock()
        self.state = SystemState()
        self.last_scan: Optional[FirstRunScanResult] = None
        self._last_watchdog_restart = 0.0
        self._watchdog_failures = 0
        self._last_synced_active_tunnel: str = ""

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
        found_which = shutil.which("wg")
        if found_which:
            return Path(found_which)
        wg_exe = self.find_wireguard_exe()
        if wg_exe:
            sibling = wg_exe.with_name("wg.exe")
            if sibling.exists():
                return sibling
        for base in get_program_files_dirs():
            candidate = base / "WireGuard" / "wg.exe"
            if candidate.exists():
                return candidate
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

    def run_stage4_gateway_test(self, nic: Optional[Dict[str, Any]] = None) -> Tuple[bool, Optional[str]]:
        self.logger.info("=== STUFE 4: Echter Gateway-Stabilitätstest (ICMP) ===")
        timeout_sec = int(self.config.get("gateway_timeout_sec", 30))
        deadline = time.monotonic() + max(5, timeout_sec)
        gateway: Optional[str] = None
        attempt = 0

        while time.monotonic() < deadline:
            attempt += 1
            if not gateway:
                gateway = self.get_physical_gateway(nic)
                if not gateway:
                    self.logger.info(
                        f"Warte auf physisches Standard-Gateway (Versuch {attempt})..."
                    )
                    time.sleep(1.5)
                    continue

            self.state.nic_gateway = gateway
            ok, latency = icmp_ping(gateway, timeout_ms=1000)
            if ok:
                self.logger.ok(
                    f"Physisches Standard-Gateway {gateway} stabil erreichbar ({latency} ms nach Versuch {attempt})."
                )
                return True, gateway
            self.logger.info(
                f"Gateway {gateway} antwortet noch nicht (Versuch {attempt}) – warte 1s..."
            )
            time.sleep(1.0)

        self.logger.error(
            f"Gateway-Stabilitätstest nach {timeout_sec}s fehlgeschlagen (Gateway: {gateway or 'nicht ermittelt'})."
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

    def get_selected_tunnel(self) -> Optional[TunnelInfo]:
        tunnels = self.discover_tunnels()
        if not tunnels:
            return None
        saved = str(self.config.get("selected_tunnel", "")).strip()
        chosen = select_active_or_preferred_tunnel(tunnels, saved)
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

    def apply_live_interface_mtu(self, tunnel_name: str, target_mtu: int = 1360) -> Tuple[bool, str]:
        """
        Setzt MTU live am aktiven Wintun-Interface via netsh (funktioniert sowohl für
        Klartext-.conf als auch für offizielle DPAPI-verschlüsselte WireGuard-Profile).
        """
        if not is_windows():
            return False, "Live-Interface-MTU nur unter Windows verfügbar."
        current = self.get_interface_mtu(tunnel_name)
        if current == target_mtu:
            return True, f"Live-Interface-MTU für '{tunnel_name}' ist bereits optimal ({target_mtu})."

        netsh_exe = find_system_tool("netsh.exe")
        cmd = [
            str(netsh_exe) if netsh_exe else "netsh.exe",
            "interface",
            "ipv4",
            "set",
            "subinterface",
            tunnel_name,
            f"mtu={target_mtu}",
            "store=active",
        ]
        rc, out, err = run_cmd(cmd, timeout=12)
        if rc == 0:
            return True, f"Live-Interface-MTU für '{tunnel_name}' auf {target_mtu} gesetzt (vorher: {current or 'Standard'})."
        return False, f"Live-MTU-Anpassung für '{tunnel_name}' fehlgeschlagen: {err or out}"

    def optimize_mtu_1360(self, tunnel: TunnelInfo) -> Tuple[bool, str]:
        """
        Prüft und setzt MTU = 1360 für DSL-/Router-Anschlüsse.
        Bei Klartext-.conf wird die Datei (mit Backup) angepasst; bei offiziellen .conf.dpapi-Profilen
        wird die MTU live direkt am aktiven Wintun-Interface angewendet.
        """
        if not tunnel.conf_path or not tunnel.conf_path.exists() or tunnel.is_dpapi or tunnel.conf_path.name.endswith(".dpapi"):
            if is_tunnel_active(tunnel):
                ok_live, msg_live = self.apply_live_interface_mtu(tunnel.name, 1360)
                if ok_live:
                    tunnel.live_mtu = 1360
                return ok_live, msg_live
            return (
                False,
                "Offizielles DPAPI-Profil (.conf.dpapi): MTU 1360 wird automatisch live angewendet, sobald der Tunnel aktiv ist.",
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
                        new_lines.append("MTU = 1360")
                        mtu_found = True
                        changed = True
                    in_interface = stripped.lower() == "[interface]"
                    new_lines.append(line)
                    continue

                if in_interface and re.match(r"^\s*MTU\s*=", line, re.IGNORECASE):
                    mtu_found = True
                    m = re.search(r"=\s*(\d+)", line)
                    if m and int(m.group(1)) == 1360:
                        new_lines.append(line)
                    else:
                        new_lines.append("MTU = 1360")
                        changed = True
                else:
                    new_lines.append(line)

            if in_interface and not mtu_found:
                new_lines.append("MTU = 1360")
                changed = True

            if not changed:
                tunnel.mtu = 1360
                if is_tunnel_active(tunnel):
                    self.apply_live_interface_mtu(tunnel.name, 1360)
                    tunnel.live_mtu = 1360
                return True, "MTU ist bereits optimal auf 1360 gesetzt."

            b_ok, bdir = self.ensure_backup_dir()
            backup_path = (
                bdir / f"{tunnel.name}.conf.bak"
                if b_ok
                else tunnel.conf_path.with_suffix(".conf.bak")
            )
            if not backup_path.exists():
                shutil.copy2(tunnel.conf_path, backup_path)
            tunnel.conf_path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
            tunnel.mtu = 1360
            if is_tunnel_active(tunnel):
                self.apply_live_interface_mtu(tunnel.name, 1360)
                tunnel.live_mtu = 1360
            return True, f"MTU erfolgreich auf 1360 optimiert (Backup: {backup_path.name})."
        except Exception as exc:
            return False, f"MTU-Optimierung fehlgeschlagen: {exc}"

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
        Tunnel gestartet wird – damit der Nutzer in der originalen WireGuard-App nichts manuell deaktivieren muss.
        """
        stopped: List[str] = []
        tunnels = self.discover_tunnels()
        wg_exe = self.find_wireguard_exe()

        for t in tunnels:
            if t.name == keep_tunnel_name:
                continue
            if not is_tunnel_active(t):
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
        svc = f"WireGuardTunnel${tunnel_name}"
        tunnels = self.discover_tunnels()
        target = next((t for t in tunnels if t.name == tunnel_name), None)
        wg_exe = self.find_wireguard_exe()

        self.logger.info(f"Stoppe WireGuard-Tunnel '{tunnel_name}' (Official Service Sync)...")

        # Bei offiziellen WireGuard-Profilen deinstalliert /uninstalltunnelservice den Dienst
        # exakt wie der 'Deaktivieren'-Button der originalen WireGuard-App (Tray-Symbol wird grau).
        if target and (target.is_official or target.official_conf_path or target.is_dpapi) and wg_exe and wg_exe.exists():
            rc_u, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=20)
            if rc_u == 0:
                self._last_synced_active_tunnel = ""
                self.logger.ok(f"Offizieller WireGuard-Tunnel '{tunnel_name}' synchron gestoppt.")
                self.state.wg_status = "WARN"
                self.state.wg_label = f"Gestoppt ({tunnel_name})"
                return True

        ps = f"""
$s = Get-Service -Name {ps_quote(svc)} -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Stopped') {{
    Stop-Service -Name {ps_quote(svc)} -Force -ErrorAction Stop
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(15))
}}
"""
        rc, _, err = run_powershell(ps, timeout=25)
        if rc == 0:
            self._last_synced_active_tunnel = ""
            self.logger.ok(f"WireGuard-Tunnel '{tunnel_name}' sauber gestoppt.")
            self.state.wg_status = "WARN"
            self.state.wg_label = f"Gestoppt ({tunnel_name})"
            return True
        self.logger.error(f"Stoppen von '{tunnel_name}' fehlgeschlagen: {err}")
        return False

    def start_or_restart_tunnel(self, tunnel_name: str, force_restart: bool = False) -> bool:
        """
        Startet, übernimmt oder startet einen WireGuard-Tunnel konfliktfrei neu:
        - Beendet automatisch konkurrierende laufende WireGuard-Dienste.
        - Übernimmt einen bereits laufenden Ziel-Tunnel nahtlos (wenn force_restart=False).
        - Nutzt bei offiziellen Profilen stets den originalen Pfad unter
          Program Files\\WireGuard\\Data\\Configurations\\ per wireguard.exe /installtunnelservice,
          damit das grüne Tray-Symbol der originalen WireGuard-App synchron bleibt.
        - Wendet MTU = 1360 anschließend live auf das aktive Wintun-Interface an.
        """
        svc = f"WireGuardTunnel${tunnel_name}"
        self.stop_conflicting_tunnels(keep_tunnel_name=tunnel_name)

        tunnels = self.discover_tunnels()
        target = next((t for t in tunnels if t.name == tunnel_name), None)
        wg_exe = self.find_wireguard_exe()

        # 1. Nahtlose Übernahme eines bereits laufenden Tunnels (kein unnötiger Disconnect)
        if target and is_tunnel_active(target) and not force_restart:
            self.logger.ok(
                f"Laufender WireGuard-Tunnel '{tunnel_name}' automatisch übernommen (Official Service Sync)."
            )
            if self.config.get("mtu_optimize_1360", True):
                ok_mtu, msg_mtu = self.apply_live_interface_mtu(tunnel_name, 1360)
                if ok_mtu:
                    self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
                else:
                    self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
            if target.service_exists:
                self.ensure_tunnel_manual_startup(tunnel_name)
            self._last_synced_active_tunnel = tunnel_name
            return self.verify_tunnel_connectivity(tunnel_name)

        # 2. Klartext-.conf vor Start auf MTU=1360 prüfen (bei DPAPI erfolgt Live-Apply nach Start)
        if target and self.config.get("mtu_optimize_1360", True) and not target.is_dpapi and target.conf_path:
            ok_mtu, msg_mtu = self.optimize_mtu_1360(target)
            if ok_mtu:
                self.logger.info(f"MTU-Check ({tunnel_name}): {msg_mtu}")
            else:
                self.logger.warn(f"MTU-Check ({tunnel_name}): {msg_mtu}")

        # 3. Offiziellen Pfad (Program Files\WireGuard\Data\Configurations\...) bevorzugen,
        #    damit WireGuardManager das grüne Aktiv-Symbol in der Taskleiste anzeigt.
        install_conf: Optional[Path] = None
        if target:
            if target.official_conf_path and target.official_conf_path.exists():
                install_conf = target.official_conf_path
            elif target.conf_path and target.conf_path.exists():
                install_conf = target.conf_path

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
$s = Get-Service -Name $svcName -ErrorAction Stop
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
"""
            rc, _, err = run_powershell(ps_start, timeout=30)
            if rc != 0:
                self.logger.error(f"Start/Neustart von '{svc}' fehlgeschlagen: {err}")
                self.state.wg_status = "ERR"
                self.state.wg_label = f"Fehler ({tunnel_name})"
                return False

        self.ensure_tunnel_manual_startup(tunnel_name)
        self.logger.ok(f"Dienst '{svc}' läuft – synchronisiere Interface-Tweaks & Konnektivität...")
        time.sleep(1.5)

        if self.config.get("mtu_optimize_1360", True):
            ok_live, msg_live = self.apply_live_interface_mtu(tunnel_name, 1360)
            if ok_live:
                self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")
            else:
                self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")

        self._last_synced_active_tunnel = tunnel_name
        return self.verify_tunnel_connectivity(tunnel_name)

    def sync_external_tunnel_tweaks(self, tunnel: TunnelInfo) -> bool:
        """
        Erkennt, wenn ein Tunnel extern über die originale WireGuard-App gestartet oder neu gestartet wurde,
        und wendet gewünschte NetMax-Interface-Optimierungen (z. B. MTU = 1360) automatisch wieder an.
        """
        if not is_tunnel_active(tunnel):
            return False

        reapplied = False
        externally_changed = self._last_synced_active_tunnel != tunnel.name

        if self.config.get("mtu_optimize_1360", True) and is_windows() and is_admin():
            live_mtu = tunnel.live_mtu if tunnel.live_mtu is not None else self.get_interface_mtu(tunnel.name)
            if live_mtu is not None and live_mtu != 1360:
                ok_mtu, msg_mtu = self.apply_live_interface_mtu(tunnel.name, 1360)
                if ok_mtu:
                    tunnel.live_mtu = 1360
                    reapplied = True
                    self.logger.ok(
                        f"[Auto-Sync] Externer WireGuard-Start erkannt ({tunnel.name}, MTU war {live_mtu}) -> {msg_mtu}"
                    )
                else:
                    self.logger.warn(f"[Auto-Sync] Konnte Live-MTU nicht nachziehen: {msg_mtu}")
            elif live_mtu == 1360:
                tunnel.live_mtu = 1360

        if externally_changed:
            self._last_synced_active_tunnel = tunnel.name
            self.logger.info(
                f"[Auto-Sync] NetMax Pro greift aktiv auf laufenden WireGuard-Tunnel '{tunnel.name}' "
                f"(MTU: {tunnel.live_mtu or tunnel.mtu or 'Standard'})."
            )

        return reapplied

    def get_handshake_age(self, tunnel_name: str) -> str:
        wg_cli = self.find_wg_cli()
        if not wg_cli:
            return "wg.exe n/v"
        rc, out, _ = run_cmd([str(wg_cli), "show", tunnel_name, "latest-handshakes"], timeout=8)
        if rc != 0 or not out:
            return "Kein Handshake"
        latest_ts = 0
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2:
                try:
                    ts = int(parts[1])
                    if ts > latest_ts:
                        latest_ts = ts
                except ValueError:
                    pass
        if latest_ts <= 0:
            return "Ausstehend"
        delta = max(0, int(time.time()) - latest_ts)
        if delta < 60:
            return f"vor {delta}s"
        return f"vor {delta // 60}m {delta % 60}s"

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
        if not self.op_lock.acquire(blocking=False):
            self.logger.warn("Ein Vorgang läuft bereits – Anfrage übersprungen (Race-Condition-Schutz).")
            return False
        try:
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
        if not self.op_lock.acquire(blocking=False):
            self.logger.warn("Ein Vorgang läuft bereits – bitte kurz warten.")
            return False
        try:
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
            else:
                self.state.wg_status = "WARN"
                self.state.wg_label = f"Aktiv / Kein Ping ({tunnel.name})"
        elif tunnel:
            self._last_synced_active_tunnel = ""
            self.state.wg_status = "WARN"
            self.state.wg_label = f"Gestoppt ({tunnel.name})"
            self.state.ping_ms = None
            self.state.handshake_age = "—"
        else:
            self._last_synced_active_tunnel = ""
            self.state.wg_status = "WARN"
            self.state.wg_label = "Kein Tunnel"
            self.state.ping_ms = None
            self.state.handshake_age = "—"

        return self.state

    def watchdog_tick(self) -> None:
        """Prüft alle 30 Sekunden den aktiven Tunnel, zieht externe Neustarts nach und führt bei Abbruch einen Reconnect aus."""
        if not self.config.get("watchdog_enabled", True):
            return
        if self.op_lock.locked():
            return

        tunnel = self.get_selected_tunnel()
        if not tunnel or (not tunnel.service_exists and not tunnel.wintun_up and not tunnel.official_conf_path and not tunnel.conf_path):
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
            return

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

        if not self.op_lock.acquire(blocking=False):
            return
        try:
            self._last_watchdog_restart = now
            self._watchdog_failures = 0
            self.logger.warn(f"[Watchdog] Starte Auto-Reconnect für WireGuard-Tunnel '{tunnel.name}'...")
            gw_ok, _ = self.run_stage4_gateway_test()
            if gw_ok:
                self.start_or_restart_tunnel(tunnel.name, force_restart=True)
                self.refresh_external_ip()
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
        "Schritt 3 von 5: Netzwerk analysieren (Diagnose & Telemetrie)",
        "Im unteren Bereich 'Live-Telemetrie & Echtzeit-Log' siehst du jederzeit den Ist-Zustand:\n\n"
        "• Aktiver Energieplan: Zeigt, ob 'Ausbalanciert', 'Höchstleistung' oder 'Ultimative Leistung' aktiv ist.\n"
        "• NIC Link-Speed / Gateway: Prüft, ob deine LAN-Karte mit voller Geschwindigkeit läuft "
        "und welches Standard-Gateway antwortet.\n"
        "• Latenz & Handshake: Ein stabiler Ping zu 1.1.1.1 und ein aktueller WireGuard-Handshake (< 3 Minuten) "
        "zeigen an, dass der Tunnel sauber arbeitet.",
    ),
    (
        "Schritt 4 von 5: Optimierungen gezielt anwenden",
        "Statt blind alles anzuklicken, aktiviere im rechten Panel genau die Schalter, die du wirklich brauchst:\n\n"
        "• Stufe 1 (Max Power): Hilfreich gegen USB-/PCIe-Stromspar-Aussetzer bei Desktop-PCs. Auf Laptops im Akkubetrieb optional deaktivieren.\n"
        "• Stufe 2 (NIC & RSS/TCP): Deaktiviert nur aktive Energiespar-Keys (*EEE, GreenEthernet, GigaLite) und startet die Karte "
        "ausschließlich dann einmalig neu, wenn sich ein Wert geändert hat.\n"
        "• Stufe 3 (Firewall): Legt eine gezielte ausgehende UDP-Allow-Regel für wireguard.exe an und lässt Localhost (127.0.0.1) unangetastet.\n"
        "• Telemetrie-Reduktion: Optional und schonend — Windows Update und Microsoft Defender bleiben unberührt.",
    ),
    (
        "Schritt 5 von 5: WireGuard einrichten, verwalten & testen",
        "So nutzt du das WireGuard-Kontrollzentrum sauber und sicher:\n\n"
        "• Profil importieren: Klicke auf '.conf Import' und wähle deine eigene WireGuard-Konfigurationsdatei "
        "(z. B. aus deinem Router oder eigenen VPN-Server). Teile niemals echte .conf-Dateien oder Private Keys!\n"
        "• MTU 1360 (DSL/Router): Vermeidet Paketfragmentierung an DSL-Anschlüssen; vor Änderungen wird automatisch eine .bak-Sicherung erstellt.\n"
        "• Dienst auf Manual & Watchdog: Der Tunnel-Dienst startet erst nach bestandenem Gateway-Ping (Stufe 4). "
        "Der optionale 30-Sekunden-Watchdog stellt die Verbindung bei kurzen Ausfällen automatisch wieder her.",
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
        "WireGuard-Kontrollzentrum (Start/Stop/Neustart, MTU 1360, Watchdog)",
        "Verwaltet lokale WireGuard-Tunnel, setzt den Dienst auf Manual (gegen Boot-Race-Conditions) und überwacht die Verbindung.",
        "Adminrechte: Ja | WireGuard: Ja",
        "Steuert lokale WireGuard-Dienste und passt auf Wunsch MTU=1360 an (mit .bak-Backup im Backup-Ordner).",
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
# EINHEITLICHES DARK-THEME-DASHBOARD (CUSTOMTKINTER, 4 BEREICHE + FOOTER)
# ==============================================================================

class NetMaxDashboardApp(ctk.CTk):
    """Hochkontrastreiches Dark-Theme-Dashboard mit strikter Thread-Safety & Dialog-Deduplizierung."""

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

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        self.geometry("1240x860")
        self.minsize(1100, 760)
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

        self._build_ui()
        self._start_tray()
        self._start_background_workers()

        self.after(150, self._poll_log_queue)
        self.after(400, self._initial_load)

        if self.start_minimized:
            self.withdraw()
            self.logger.info("Im minimierten System-Tray-Modus gestartet (--minimized).")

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
    # UI-AUFBAU: 4 KLARE BEREICHE + UNAUFDRINGLICHE FOOTER-ZEILE
    # ------------------------------------------------------------------

    def _build_ui(self) -> None:
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        self.grid_rowconfigure(2, weight=1)

        # BEREICH 1: MASTER-STATUS-HEADER
        header = ctk.CTkFrame(
            self,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        header.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 10))
        header.grid_columnconfigure(0, weight=1)

        top_bar = ctk.CTkFrame(header, fg_color="transparent")
        top_bar.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 10))
        top_bar.grid_columnconfigure(0, weight=1)

        title_wrap = ctk.CTkFrame(top_bar, fg_color="transparent")
        title_wrap.grid(row=0, column=0, sticky="w")

        ctk.CTkLabel(
            title_wrap,
            text=APP_TITLE,
            font=ctk.CTkFont(family="Segoe UI", size=19, weight="bold"),
            text_color=C_TEXT,
        ).pack(anchor="w")
        ctk.CTkLabel(
            title_wrap,
            text=(
                f"Version {APP_VERSION}  |  Admin-Modus: {'AKTIV' if is_admin() else 'LESEMODUS'}  |  "
                f"Profil: user_config.json"
            ),
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
        ).pack(anchor="w", pady=(2, 0))

        action_wrap = ctk.CTkFrame(top_bar, fg_color="transparent")
        action_wrap.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            action_wrap,
            text="Anleitung & Tutorial",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=40,
            width=155,
            corner_radius=8,
            command=lambda: self._open_tutorial(0),
        ).pack(side="left", padx=(0, 8))

        self.btn_master_start = ctk.CTkButton(
            action_wrap,
            text="ALLES JETZT STARTEN (MAX POWER + VPN)",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            height=40,
            width=285,
            corner_radius=8,
            command=self._on_master_start,
        )
        self.btn_master_start.pack(side="left", padx=(0, 8))

        self.btn_rollback = ctk.CTkButton(
            action_wrap,
            text="SAFE ROLLBACK",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_DANGER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            height=40,
            width=140,
            corner_radius=8,
            command=self._on_safe_rollback,
        )
        self.btn_rollback.pack(side="left", padx=(0, 6))

        self._create_help_btn(action_wrap, 3).pack(side="left")

        status_row = ctk.CTkFrame(header, fg_color="transparent")
        status_row.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 14))
        for col in range(4):
            status_row.grid_columnconfigure(col, weight=1, uniform="ampel")

        self.ampel_power = self._create_status_cell(status_row, 0, "MAX POWER")
        self.ampel_nic = self._create_status_cell(status_row, 1, "NETZWERK-ADAPTER")
        self.ampel_wg = self._create_status_cell(status_row, 2, "WIREGUARD TUNNEL")
        self.ampel_auto = self._create_status_cell(status_row, 3, "AUTOSTART-TASK")

        # MITTLERE REIHE: BEREICH 2 (WIREGUARD) + BEREICH 3 (MAX-POWER)
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.grid(row=1, column=0, sticky="nsew", padx=16, pady=(0, 10))
        mid.grid_columnconfigure(0, weight=1, uniform="mid")
        mid.grid_columnconfigure(1, weight=1, uniform="mid")
        mid.grid_rowconfigure(0, weight=1)

        # BEREICH 2: WIREGUARD-KONTROLLZENTRUM
        wg_panel = ctk.CTkFrame(
            mid,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        wg_panel.grid(row=0, column=0, sticky="nsew", padx=(0, 6))
        wg_panel.grid_columnconfigure(0, weight=1)

        wg_hdr = ctk.CTkFrame(wg_panel, fg_color="transparent")
        wg_hdr.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 8))
        ctk.CTkLabel(
            wg_hdr,
            text="WireGuard-Kontrollzentrum",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(wg_hdr, 1).pack(side="right")

        sel_row = ctk.CTkFrame(wg_panel, fg_color="transparent")
        sel_row.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 10))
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
            fg_color=C_SURFACE,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            dropdown_fg_color=C_SURFACE,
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
            width=105,
            height=36,
            command=self._on_refresh_tunnels,
        ).grid(row=0, column=2, sticky="e")

        ctrl_row = ctk.CTkFrame(wg_panel, fg_color="transparent")
        ctrl_row.grid(row=2, column=0, sticky="ew", padx=16, pady=(0, 12))
        for i in range(4):
            ctrl_row.grid_columnconfigure(i, weight=1)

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

        info_box = ctk.CTkFrame(wg_panel, fg_color=C_SURFACE, corner_radius=8)
        info_box.grid(row=3, column=0, sticky="ew", padx=16, pady=(0, 12))
        info_box.grid_columnconfigure(1, weight=1)

        self.lbl_wg_ping = self._create_kv_row(info_box, 0, "Live-Ping (1.1.1.1):", "—")
        self.lbl_wg_mtu = self._create_kv_row(info_box, 1, "MTU-Status (1360-Check):", "—")
        self.lbl_wg_dns = self._create_kv_row(info_box, 2, "Profil-DNS / Handshake:", "—")

        wg_opts = ctk.CTkFrame(wg_panel, fg_color="transparent")
        wg_opts.grid(row=4, column=0, sticky="ew", padx=16, pady=(0, 14))
        wg_opts.grid_columnconfigure(0, weight=1)

        ctk.CTkSwitch(
            wg_opts,
            text="Watchdog aktiv (Auto-Reconnect alle 30 Sekunden)",
            variable=self.var_watchdog,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=C_TEXT,
            progress_color=C_SUCCESS,
            button_color="#F8FAFC",
            command=self._save_toggles,
        ).grid(row=0, column=0, sticky="w", pady=(0, 8))

        mtu_row = ctk.CTkFrame(wg_opts, fg_color="transparent")
        mtu_row.grid(row=1, column=0, sticky="ew")
        mtu_row.grid_columnconfigure(0, weight=1)

        ctk.CTkSwitch(
            mtu_row,
            text="MTU = 1360 automatisch prüfen (DSL / Router)",
            variable=self.var_mtu,
            font=ctk.CTkFont(family="Segoe UI", size=13),
            text_color=C_TEXT,
            progress_color=C_ACCENT,
            button_color="#F8FAFC",
            command=self._save_toggles,
        ).grid(row=0, column=0, sticky="w")

        ctk.CTkButton(
            mtu_row,
            text="MTU 1360 jetzt setzen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=30,
            width=155,
            command=self._on_apply_mtu_now,
        ).grid(row=0, column=1, sticky="e")

        # BEREICH 3: MAX-POWER- & NETZWERK-SCHALTER
        opt_panel = ctk.CTkFrame(
            mid,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        opt_panel.grid(row=0, column=1, sticky="nsew", padx=(6, 0))
        opt_panel.grid_columnconfigure(0, weight=1)

        opt_hdr = ctk.CTkFrame(opt_panel, fg_color="transparent")
        opt_hdr.grid(row=0, column=0, sticky="ew", padx=16, pady=(14, 10))
        ctk.CTkLabel(
            opt_hdr,
            text="Max-Power-, Netzwerk- & Autostart-Schalter",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(opt_hdr, 2).pack(side="right")

        toggles_spec = [
            (
                self.var_power,
                "Stufe 1: Ultimative Leistung + USB-Suspend & PCIe-ASPM aus",
                self._save_toggles,
            ),
            (
                self.var_nic,
                "Stufe 2: NIC-Energiesparmodi aus (*EEE, GreenEthernet, GigaLite)",
                self._save_toggles,
            ),
            (
                self.var_rss,
                "Stufe 2: Receive-Side Scaling (RSS) aktiv & TCP-Autotuning normal",
                self._save_toggles,
            ),
            (
                self.var_firewall,
                "Stufe 3: WireGuard-Firewall-Allow (UDP Out) & Localhost-Schutz",
                self._save_toggles,
            ),
            (
                self.var_telemetry,
                "Schonende Telemetrie-Reduktion (Windows Update & Defender bleiben aktiv)",
                self._save_toggles,
            ),
        ]

        for idx, (var, label, cmd) in enumerate(toggles_spec, start=1):
            ctk.CTkSwitch(
                opt_panel,
                text=label,
                variable=var,
                font=ctk.CTkFont(family="Segoe UI", size=13),
                text_color=C_TEXT,
                progress_color=C_ACCENT,
                button_color="#F8FAFC",
                command=cmd,
            ).grid(row=idx, column=0, sticky="w", padx=16, pady=6)

        sep = ctk.CTkFrame(opt_panel, fg_color=C_BORDER, height=1)
        sep.grid(row=6, column=0, sticky="ew", padx=16, pady=(10, 10))

        auto_box = ctk.CTkFrame(opt_panel, fg_color=C_SURFACE, corner_radius=8)
        auto_box.grid(row=7, column=0, sticky="ew", padx=16, pady=(0, 14))
        auto_box.grid_columnconfigure(0, weight=1)

        self.sw_autostart = ctk.CTkSwitch(
            auto_box,
            text="Autostart mit Max Power & WireGuard aktivieren (ohne UAC-Popup)",
            variable=self.var_autostart,
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=C_TEXT,
            progress_color=C_SUCCESS,
            button_color="#F8FAFC",
            command=self._on_toggle_autostart,
        )
        self.sw_autostart.grid(row=0, column=0, sticky="w", padx=12, pady=(10, 4))

        ctk.CTkLabel(
            auto_box,
            text=f"Aufgabenplanung '{TASK_NAME}'  |  AtLogOn · RunLevel Highest · --autostart --minimized",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
        ).grid(row=1, column=0, sticky="w", padx=12, pady=(0, 10))

        # BEREICH 4: LIVE-TELEMETRIE & ECHTZEIT-LOG
        bottom = ctk.CTkFrame(
            self,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            border_width=1,
            corner_radius=10,
        )
        bottom.grid(row=2, column=0, sticky="nsew", padx=16, pady=(0, 8))
        bottom.grid_columnconfigure(0, weight=1)
        bottom.grid_rowconfigure(2, weight=1)

        log_header = ctk.CTkFrame(bottom, fg_color="transparent")
        log_header.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 8))
        log_header.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            log_header,
            text="Live-Telemetrie & Echtzeit-Log (netmax_wg.log)",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=C_TEXT,
        ).grid(row=0, column=0, sticky="w")

        log_btns = ctk.CTkFrame(log_header, fg_color="transparent")
        log_btns.grid(row=0, column=1, sticky="e")

        ctk.CTkButton(
            log_btns,
            text="System-Scan neu ausführen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=30,
            width=175,
            command=lambda: self._on_run_system_scan(open_dialog=True),
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            log_btns,
            text="Telemetrie prüfen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=30,
            width=125,
            command=self._on_manual_telemetry,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            log_btns,
            text="Log-Datei öffnen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=30,
            width=115,
            command=self._on_open_log_file,
        ).pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            log_btns,
            text="Ansicht leeren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            height=30,
            width=105,
            command=self._on_clear_log_view,
        ).pack(side="left")

        tel_bar = ctk.CTkFrame(bottom, fg_color=C_SURFACE, corner_radius=8)
        tel_bar.grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 10))
        for col in range(4):
            tel_bar.grid_columnconfigure(col, weight=1, uniform="tel")

        self.tel_power = self._create_telemetry_cell(tel_bar, 0, "Aktiver Energieplan")
        self.tel_nic = self._create_telemetry_cell(tel_bar, 1, "NIC Link-Speed / Gateway")
        self.tel_ip = self._create_telemetry_cell(tel_bar, 2, "Externe IP / Tunnel")
        self.tel_latency = self._create_telemetry_cell(tel_bar, 3, "Latenz / Handshake")

        self.txt_log = ctk.CTkTextbox(
            bottom,
            font=ctk.CTkFont(family="Consolas", size=12),
            fg_color="#070C16",
            text_color="#CBD5E1",
            border_color=C_BORDER,
            border_width=1,
            corner_radius=8,
            wrap="word",
        )
        self.txt_log.grid(row=2, column=0, sticky="nsew", padx=16, pady=(0, 12))
        self.txt_log.configure(state="disabled")

        # UNAUFDRINGLICHE FOOTER-ZEILE
        footer = ctk.CTkFrame(self, fg_color="transparent")
        footer.grid(row=3, column=0, sticky="ew", padx=18, pady=(0, 10))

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
            height=26,
            width=110,
            command=self._open_legal_dialog,
        ).pack(side="right", padx=(6, 0))

        ctk.CTkButton(
            footer,
            text="Anleitung / Tutorial",
            fg_color="transparent",
            hover_color=C_SURFACE,
            text_color="#93C5FD",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=26,
            width=130,
            command=lambda: self._open_tutorial(0),
        ).pack(side="right")

    def _create_help_btn(self, parent: ctk.CTkFrame, tutorial_tab_index: int) -> ctk.CTkButton:
        return ctk.CTkButton(
            parent,
            text="?",
            width=28,
            height=28,
            corner_radius=14,
            fg_color=C_SURFACE,
            hover_color=C_ACCENT,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            command=lambda: self._open_tutorial(tutorial_tab_index),
        )

    def _create_status_cell(
        self, parent: ctk.CTkFrame, col: int, title: str
    ) -> Tuple[ctk.CTkLabel, ctk.CTkLabel]:
        cell = ctk.CTkFrame(parent, fg_color=C_SURFACE, corner_radius=8)
        cell.grid(row=0, column=col, sticky="ew", padx=(0 if col == 0 else 6, 0))

        top = ctk.CTkFrame(cell, fg_color="transparent")
        top.pack(fill="x", padx=12, pady=(10, 2))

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
        detail.pack(fill="x", padx=12, pady=(0, 10))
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
        self, parent: ctk.CTkFrame, col: int, label: str
    ) -> ctk.CTkLabel:
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.grid(row=0, column=col, sticky="ew", padx=12, pady=8)
        ctk.CTkLabel(
            box,
            text=label,
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
            anchor="w",
        ).pack(fill="x")
        val = ctk.CTkLabel(
            box,
            text="—",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color=C_TEXT,
            anchor="w",
        )
        val.pack(fill="x", pady=(2, 0))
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
    # STATUS- & LOG-AKTUALISIERUNG (NUR MAIN-THREAD)
    # ------------------------------------------------------------------

    def _poll_log_queue(self) -> None:
        if self._is_closing:
            return
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return
        lines: List[str] = []
        while len(lines) < 50:
            try:
                lines.append(self.logger.ui_queue.get_nowait())
            except queue.Empty:
                break
        if lines:
            self.txt_log.configure(state="normal")
            self.txt_log.insert("end", "\n".join(lines) + "\n")
            self.txt_log.see("end")
            self.txt_log.configure(state="disabled")
        self.after(200, self._poll_log_queue)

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
        short = detail if len(detail) <= 34 else detail[:31] + "..."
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
        self._set_ampel(self.ampel_power, st.power_status, st.power_label)
        self._set_ampel(self.ampel_nic, st.nic_status, f"{st.nic_name} ({st.nic_speed})")
        self._set_ampel(self.ampel_wg, st.wg_status, st.wg_label)
        self._set_ampel(
            self.ampel_auto,
            st.autostart_status,
            "Geplant (ohne UAC)" if st.autostart_enabled else "Nicht aktiv",
        )
        self.var_autostart.set(st.autostart_enabled)

        tunnel_names = [t.name for t in st.tunnels]
        if tunnel_names:
            self.opt_tunnel.configure(values=tunnel_names)
            selected = str(self.config.get("selected_tunnel") or tunnel_names[0])
            if selected not in tunnel_names:
                selected = tunnel_names[0]
            self.var_tunnel.set(selected)
            cur = next((t for t in st.tunnels if t.name == selected), None)
            if cur:
                if cur.live_mtu == 1360:
                    suffix = "Live-Sync (.dpapi)" if cur.is_dpapi else "Live-Sync (optimal)"
                    self.lbl_wg_mtu.configure(text=f"1360 {suffix}", text_color=C_SUCCESS)
                elif cur.live_mtu:
                    self.lbl_wg_mtu.configure(text=f"{cur.live_mtu} Live (Ziel: 1360)", text_color=C_WARN)
                elif cur.is_dpapi:
                    self.lbl_wg_mtu.configure(text="DPAPI-Profil (Auto-MTU bei Start)", text_color=C_WARN)
                elif cur.mtu == 1360:
                    self.lbl_wg_mtu.configure(text="1360 (optimal)", text_color=C_SUCCESS)
                elif cur.mtu:
                    self.lbl_wg_mtu.configure(text=f"{cur.mtu} (Empfohlen: 1360)", text_color=C_WARN)
                else:
                    self.lbl_wg_mtu.configure(text="Standard (Empfohlen: 1360)", text_color=C_WARN)
                dns_txt = cur.dns if cur.dns else "Auto"
                self.lbl_wg_dns.configure(text=f"{dns_txt} | {st.handshake_age}")
        else:
            self.opt_tunnel.configure(values=["Kein Tunnel gefunden"])
            self.var_tunnel.set("Kein Tunnel gefunden")
            self.lbl_wg_mtu.configure(text="Kein Profil", text_color=C_MUTED)
            self.lbl_wg_dns.configure(text="—")

        if st.ping_ms is not None:
            self.lbl_wg_ping.configure(text=f"{st.ping_ms} ms (OK)", text_color=C_SUCCESS)
            self.tel_latency.configure(text=f"{st.ping_ms} ms | {st.handshake_age}")
        else:
            self.lbl_wg_ping.configure(text="Kein Reply", text_color=C_WARN)
            self.tel_latency.configure(text=f"— | {st.handshake_age}")

        self.tel_power.configure(text=st.power_label)
        self.tel_nic.configure(text=f"{st.nic_speed} | GW {st.nic_gateway}")
        self.tel_ip.configure(text=f"{st.external_ip} ({st.wg_status})")
        self._update_tray_appearance()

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
            scan_res = self.engine.run_readonly_system_scan()
            if self._is_closing or self._stop_event.is_set():
                return
            self.engine.refresh_telemetry()
            if self._is_closing or self._stop_event.is_set():
                return
            self.engine.refresh_external_ip()
            if self._is_closing or self._stop_event.is_set():
                return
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

    def _on_open_log_file(self) -> None:
        if LOG_PATH.exists() and is_windows():
            try:
                os.startfile(str(LOG_PATH))  # type: ignore[attr-defined]
            except Exception as exc:
                self.logger.error(f"Konnte Log-Datei nicht öffnen: {exc}")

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
            msg = (
                f"{APP_TITLE} konnte nicht gestartet werden.\n\n"
                f"Fehler: {exc}\n\n"
                f"Details wurden gespeichert unter:\n{crash_log}"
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
