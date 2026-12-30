#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON (v2.4.2)
=============================================================
Privates, inoffizielles, nicht-kommerzielles Open-Source-Projekt (MIT License).
Copyright (c) 2026 Tiktakticus — https://github.com/Tiktakticus/win11-netmax-ai-edition

Funktionen:
- Strikt isolierte Runtime (%LOCALAPPDATA%\\Win11NetMaxAI, eigener Mutex, Task & Firewall-Regel)
- Automatische, rein lesende Erststart-Erkennung (Windows/UAC, Netzwerkadapter
  inkl. Filter gegen virtuelle/VPN-Adapter & Metrik-Priorisierung, Systemwerkzeuge,
  WireGuard-Installation & Backup-Ordner) fehlerisoliert im Worker-Thread
- Deterministische 5-Stufen-Boot-Sequenz (ohne Race-Conditions, globaler OperationLock):
  1) Max-Power-Systemprofil (Ultimative Leistung / Fallback Höchstleistung, USB & PCIe)
  2) Physische Netzwerkkarte sprachunabhängig auf Max Power (nur bei Änderung Reset) + RSS & TCP normal
  3) Firewall-Hardening mit WireGuard-Allow-Regel (UDP Out) & striktem Localhost-Schutz
  4) Intelligenter Gateway-Stabilitätstest (ICMP + ARP/TCP-Fallback ab max. 5 ICMP-Fehlern)
  5) Integrierte WireGuard-Steuerung (Official Sync, Fremd-VPN-Isolation, PMTUD >= 1280 B, 30s Watchdog)
- Event Horizon AI DNS-Blackhole (127.0.0.1:53, Port-53-Fail-Safe, Zero-MITM, Zero-Phone-Home):
  Selbstlernende Online-KI (10D Online-SGD + Online-Bigram-LM + 16D Quantum-Inspired Random-Fourier-Kernel
  + asynchroner QUBO-SQA Feature-Selektor + ADWIN-Drift-Erkennung + Anti-Poisoning & Circuit-Breaker)
- Vollautomatischer Windows-Start ohne UAC-Popup via Aufgabenplanung (RunLevel Highest)
- Safe Rollback / Standard wiederherstellen mit lokalem Backup-Ordner (%LOCALAPPDATA%\\Win11NetMaxAI)
- Integrierte Bedienungsanleitung, interaktives 6-Schritte-Tutorial & Modul-Lexikon in der GUI
- Info-/Rechtsdialog & System-Tray-Integration (pystray + Pillow)
"""

from __future__ import annotations

import argparse
import atexit
import base64
import ctypes
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import platform
import queue
import re
import shutil
import signal
import socket
import statistics
import subprocess
import sys
import threading
import time
import traceback
import urllib.request
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from enum import Enum
from pathlib import Path
from tkinter import filedialog, messagebox
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple


def _report_early_import_error(exc: BaseException) -> None:
    """Zero-dependency crash reporter for frozen --windowed EXEs if a top-level import fails."""
    tb_text = traceback.format_exc()
    local_appdata = os.environ.get("LOCALAPPDATA")
    crash_dir = (Path(local_appdata) / "Win11NetMaxAI") if local_appdata else (Path.home() / ".win11_netmax_ai")
    crash_log = crash_dir / "crash_startup.log"
    try:
        crash_dir.mkdir(parents=True, exist_ok=True)
        crash_log.write_text(tb_text, encoding="utf-8", errors="replace")
    except Exception:
        pass
    if sys.platform == "win32" or os.name == "nt":
        try:
            msg = (
                "Win11 NetMax AI Edition konnte beim Laden einer Komponente nicht gestartet werden.\n\n"
                f"Fehler: {exc}\n\n"
                f"Details wurden gespeichert unter:\n{crash_log}\n\n"
                "Tipp: Baue die EXE bitte mit dem aktualisierten BUILD_EXE.bat / build_exe.ps1 neu "
                "oder starte direkt ueber win11_suite\\Start_Direct_Admin.bat."
            )
            ctypes.windll.user32.MessageBoxW(
                None, msg, "Win11 NetMax AI Edition - Startfehler", 0x10
            )
        except Exception:
            pass


_MEIPASS_DIR = getattr(sys, "_MEIPASS", None)
if _MEIPASS_DIR and str(_MEIPASS_DIR) not in sys.path:
    sys.path.insert(0, str(_MEIPASS_DIR))

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

try:
    import customtkinter as ctk
    import psutil
    from PIL import Image, ImageDraw
    from event_horizon_dns import (  # noqa: E402
        BlackholeMode,
        DnsEventRecord,
        EventHorizonDnsService,
        MODE_LABELS as EH_MODE_LABELS,
        UPSTREAM_LABELS as EH_UPSTREAM_LABELS,
        UpstreamProvider,
        classify_dns_error,
    )
    from auto_mtu_optimizer import (  # noqa: E402
        AutoMtuHistoryEntry,
        AutoMtuOptimizerService,
        AutoMtuSettings,
        AutoMtuSnapshot,
        AutoMtuStatus,
        parse_fallback_hosts as parse_auto_mtu_fallback_hosts,
        update_wg_conf_mtu_silent,
    )
    from transactional_rollback import (  # noqa: E402
        DEADMAN_DEFAULT_TIMEOUT_SEC,
        DeadMansSwitch,
        HealthCheckReport,
        PreflightSnapshotError,
        RollbackResult,
        SystemSnapshot,
        TransactionOutcome,
        TransactionalRollbackEngine,
        atomic_write_text,
        is_valid_host_or_ip,
        normalize_dns_list,
        normalize_ip_list,
        probe_uncached_udp_dns,
        run_three_stage_health_check,
        sanitize_win_str,
    )
except BaseException as _startup_import_exc:
    _report_early_import_error(_startup_import_exc)
    raise

try:
    import pystray  # type: ignore[import-untyped]
except Exception:
    pystray = None  # type: ignore[assignment]

# ==============================================================================
# KONSTANTEN & FESTE FARBWERTE (HIGH-CONTRAST DARK THEME)
# ==============================================================================

APP_TITLE = "WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON"
APP_VERSION = "2.4.2"
APP_AUTHOR = "Tiktakticus"
APP_REPO_URL = "https://github.com/Tiktakticus/win11-netmax-ai-edition"
HTTP_USER_AGENT = f"Win11NetMaxAI/{APP_VERSION} (+{APP_REPO_URL})"

TASK_NAME = "Win11_NetMax_AI_Edition_Autostart"
FW_RULE_NAME = "Win11NetMaxAI_WireGuard_Out_UDP"
MUTEX_NAME = "Global\\Win11NetMaxAiEditionUnifiedMutex"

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

# Filter-Muster für virtuelle und Tunnel-Adapter (strikte Ausschlussliste Schritt 1)
_VIRTUAL_ADAPTER_RE = re.compile(
    r"(vEthernet|Hyper-V|\bWSL\b|Docker|VMware|VirtualBox|VBox|WireGuard|Wintun|"
    r"Tailscale|ZeroTier|\bTAP\b|TAP-Windows|\bTUN\b|Loopback|Bluetooth|"
    r"WAN\s*Miniport|\bMiniport\b|Teredo|OpenVPN|Npcap|\bVirtual\b|\bveth|\bbr-|^lo$)",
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
    %LOCALAPPDATA%\\Win11NetMaxAI (unter Nicht-Windows ~/.win11_netmax_ai).
    Strikt isoliert von der Classic-Edition (%LOCALAPPDATA%\\Win11NetMaxPro).
    """
    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        return Path(local_appdata) / "Win11NetMaxAI"
    return Path.home() / ".win11_netmax_ai"


USER_DATA_DIR: Path = get_user_data_dir()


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
        self.last_error_code: int = 0

    def acquire(self) -> bool:
        if not is_windows():
            return True
        try:
            kernel32 = ctypes.windll.kernel32
            kernel32.SetLastError(0)
            handle = kernel32.CreateMutexW(None, False, self.name)
            last_error = int(kernel32.GetLastError())
            self.last_error_code = last_error
            if not handle:
                # ERROR_ACCESS_DENIED (5): bereits von einer Admin-Instanz belegt
                if last_error == 5:
                    return False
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


def _notify_or_focus_existing_instance(access_denied: bool = False) -> None:
    """Bringt eine laufende Instanz in den Vordergrund oder zeigt einen klaren Hinweis statt stumm zu beenden."""
    if not is_windows():
        return
    try:
        user32 = ctypes.windll.user32
        hwnd = user32.FindWindowW(None, APP_TITLE)
        if hwnd:
            user32.ShowWindow(hwnd, 9)  # SW_RESTORE
            user32.SetForegroundWindow(hwnd)
            return
    except Exception:
        pass
    try:
        extra = (
            "\nHinweis: Die laufende Instanz laeuft mit Administratorrechten."
            if access_denied
            else ""
        )
        ctypes.windll.user32.MessageBoxW(
            None,
            f"{APP_TITLE} laeuft bereits.\n\n"
            "Pruefe bitte das Symbol unten rechts im Windows-System-Tray (ggf. auf das ^-Symbol klicken)."
            f"{extra}",
            APP_TITLE,
            0x40,
        )
    except Exception:
        pass


# ==============================================================================
# PERSISTENTE LOKALE KONFIGURATION (%LOCALAPPDATA%\Win11NetMaxAI\user_config.json)
# ==============================================================================

DEFAULT_CONFIG: Dict[str, Any] = {
    "first_run_completed": False,
    "show_tutorial_on_start": True,
    "selected_adapter": "",
    "wireguard_exe_path": "",
    "backup_dir": str(DEFAULT_BACKUP_DIR),
    "power_ultimate": False,
    "usb_pcie_max_power": False,
    "nic_power_saving_off": False,
    "rss_tcp_tuning": False,
    "telemetry_reduction": False,
    "firewall_wg_protection": True,
    "mtu_optimize_1360": True,
    "target_mtu": 1360,
    "tunnel_target_mtus": {},
    "tunnel_metadata_cache": {},
    "quarantined_tunnels": {},
    "tunnel_routing_cache": {},
    "tunnel_quarantine_by_net": {},
    "scientific_ipv6_reserve": True,
    "watchdog_enabled": True,
    "watchdog_auto_reconnect": False,
    "watchdog_interval_sec": 30,
    "selected_tunnel": "",
    "managed_tunnels": [],
    "ignored_tunnels": [],
    "ping_target": "1.1.1.1",
    "gateway_timeout_sec": 30,
    "backup_power_guid": "",
    "auto_mtu_enabled": True,
    "auto_mtu_dry_run": False,
    "auto_mtu_interval_min": 30,
    "auto_mtu_on_network_change": True,
    "auto_mtu_min_mtu": 1280,
    "auto_mtu_max_mtu": 1420,
    "auto_mtu_hysteresis_bytes": 8,
    "auto_mtu_confirm_count": 2,
    "auto_mtu_cooldown_min": 15,
    "auto_mtu_fallback_hosts": "1.1.1.1, 9.9.9.9",
    "pinned_remote_profiles": [],
    "unpinned_home_profiles": [],
    "auto_cleanup_profiles_enabled": True,
    "hygiene_cleaned_total": 0,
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
        self._logger = logging.getLogger("Win11NetMaxAI")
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


def _terminate_process_tree(proc: Any) -> None:
    """Beendet einen haengenden Subprocess inkl. vollstaendigem Kindprozess-Baum (Anti-WMI/NetCfg-Lock)."""
    if proc is None:
        return
    pid = getattr(proc, "pid", None)
    if sys.platform == "win32" and pid:
        try:
            tk_kw: Dict[str, Any] = {
                "capture_output": True,
                "timeout": 3,
                "shell": False,
                "check": False,
            }
            c_no_win = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            if c_no_win:
                tk_kw["creationflags"] = c_no_win
            subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)], **tk_kw)
        except Exception:
            pass
    try:
        proc.kill()
    except Exception:
        pass
    try:
        proc.communicate(timeout=1.5)
    except Exception:
        pass


def run_cmd(
    args: List[str],
    timeout: int = 12,
) -> Tuple[int, str, str]:
    """Führt Systembefehle unter Windows mit CREATE_NO_WINDOW, UTF-8, hartem Timeout (<= 12s) und Prozessbaum-Cleanup aus."""
    eff_timeout = max(1, min(int(timeout or 12), 12))
    popen_kwargs: Dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "stdin": subprocess.DEVNULL,
        "text": True,
        "encoding": "utf-8",
        "errors": "replace",
        "shell": False,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    proc: Optional[subprocess.Popen[str]] = None
    try:
        proc = subprocess.Popen(args, **popen_kwargs)
        out_s, err_s = proc.communicate(timeout=eff_timeout)
        return int(proc.returncode or 0), (out_s or "").strip(), (err_s or "").strip()
    except subprocess.TimeoutExpired:
        _terminate_process_tree(proc)
        return 124, "", f"Timeout nach {eff_timeout}s: {' '.join(args[:3])}"
    except FileNotFoundError:
        return 127, "", f"Programm nicht gefunden: {args[0]}"
    except Exception as exc:
        _terminate_process_tree(proc)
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


def run_powershell(script: str, timeout: int = 12) -> Tuple[int, str, str]:
    """
    Führt PowerShell mit -NoProfile -NonInteractive -ExecutionPolicy Bypass,
    unterdrücktem Progress-Stream ($ProgressPreference = 'SilentlyContinue'),
    hartem Timeout (<= 12s) und expliziter UTF-8-Ausgabekodierung über -EncodedCommand (UTF-16LE Base64) aus.
    """
    eff_timeout = max(2, min(int(timeout or 12), 12))
    ps_exe = find_system_tool("powershell.exe")
    ps_cmd = str(ps_exe) if ps_exe else "powershell.exe"
    wrapped = (
        "$ProgressPreference = 'SilentlyContinue';\n"
        "[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false);\n"
        "$OutputEncoding = [System.Text.UTF8Encoding]::new($false);\n"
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
        timeout=eff_timeout,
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
    """Führt einen echten ICMP-Ping über ping.exe aus (IPv4/IPv6, strikte Validierung ohne Flag-Injection)."""
    clean_host = (host or "").replace("\x00", "").strip()
    if not is_valid_host_or_ip(clean_host):
        return False, None
    ping_exe = find_system_tool("ping.exe")
    proto_flag: List[str] = []
    try:
        if ipaddress.ip_address(clean_host).version == 6:
            proto_flag = ["-6"]
    except ValueError:
        pass
    cmd = [str(ping_exe) if ping_exe else "ping.exe", *proto_flag, "-n", "1", "-w", str(timeout_ms), clean_host]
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
    conn_type: str = "Ethernet (LAN)"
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
    physical_media_type: str = ""
    has_default_route: bool = False
    is_hardware: bool = True


def classify_layer2_medium(
    physical_media_type: str = "",
    ndis_physical_medium: str = "",
    name: str = "",
    description: str = "",
) -> str:
    """
    Strikte Layer-2 Hardware-Medium-Zuordnung anhand PhysicalMediaType / NdisPhysicalMedium:
      - 802.3          -> 'Ethernet (LAN)'
      - Native 802.11  -> 'WLAN'
      - WWAN           -> 'Mobilfunk (WWAN)'
    Verhindert verbindlich, dass ein 1460-B-Kabel/DS-Lite-Ethernet-Anschluss jemals als
    'Mobilfunk' fehlklassifiziert wird.
    """
    raw_hw = f"{physical_media_type} {ndis_physical_medium}".strip()
    if raw_hw:
        if re.search(r"\bWWAN\b|Wireless\s*WAN|Cellular|Mobile\s*Broadband", raw_hw, re.IGNORECASE):
            return "Mobilfunk (WWAN)"
        if re.search(r"Native\s*802\.11|802\.11|Wireless\s*LAN|Wi-?Fi", raw_hw, re.IGNORECASE):
            return "WLAN"
        if re.search(r"802\.3|Ethernet", raw_hw, re.IGNORECASE):
            return "Ethernet (LAN)"

    combined = f"{name} {description}".strip()
    if re.search(r"\bWWAN\b|Cellular|Mobile\s*Broadband|LTE\s*Modem|5G\s*Modem", combined, re.IGNORECASE):
        return "Mobilfunk (WWAN)"
    if re.search(r"Wi-?Fi|WLAN|Drahtlos|Wireless|802\.11|^wl", combined, re.IGNORECASE):
        return "WLAN"
    return "Ethernet (LAN)"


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


def _adapter_medium_priority(conn_type: str) -> int:
    up = (conn_type or "").upper()
    if "LAN" in up or "ETHERNET" in up:
        return 0
    if "WLAN" in up or "WI-FI" in up or "WIFI" in up:
        return 1
    return 2


def select_primary_adapter(adapters: List[AdapterSummary]) -> Optional[AdapterSummary]:
    """
    Reine, deterministische Hauptadapter-Auswahl (Schritt 1):
    1. Filtert aktive physische Hardware-Adapter (is_up=True, is_hardware=True, kein virtueller/VPN-Adapter).
    2. Bevorzugt Adapter mit gewinnender 0.0.0.0/0-Default-Route bzw. echtem Standard-Gateway und
       waehlt die niedrigste Gesamtmetrik (RouteMetric + InterfaceMetric); bei Gleichstand Ethernet (LAN) vor WLAN.
    3. Fallback ohne Gateway: aktiver physischer Adapter mit niedrigster Metrik (niemals virtuell/Disconnected).
    4. Gibt None zurueck, wenn kein aktiver physischer Adapter vorhanden ist.
    """
    if not adapters:
        return None

    for adapter in adapters:
        adapter.is_primary = False
        if (not adapter.is_hardware) or (
            not adapter.is_virtual and is_virtual_or_vpn_adapter(adapter.name, adapter.description)
        ):
            adapter.is_virtual = True

    active_physical = [a for a in adapters if a.is_up and not a.is_virtual]
    if not active_physical:
        return None

    with_default_route = [a for a in active_physical if a.has_default_route and has_valid_gateway(a.gateway)]
    if with_default_route:
        pool = with_default_route
    else:
        with_gateway = [a for a in active_physical if has_valid_gateway(a.gateway)]
        pool = with_gateway if with_gateway else active_physical

    pool.sort(
        key=lambda a: (
            int(a.route_metric) if a.route_metric is not None else 9999,
            _adapter_medium_priority(a.conn_type),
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
    management_mode: str = "file"  # "file" | "live_only_managed" | "broken_server_config"


class TrackedOperationLock:
    """
    Zentraler reentranter Operations-Mutex (RLock) mit Owner- & Zeitstempel-Tracking
    sowie Context-Managern (acquire_nonblocking / acquire_blocking) fuer garantierte
    Freigabe im finally-Block.
    """

    def __init__(self) -> None:
        self._rlock = threading.RLock()
        self._meta_lock = threading.Lock()
        self._depth = 0
        self._owner_tid: Optional[int] = None
        self.owner: str = ""
        self.acquired_at: float = 0.0

    def acquire(self, blocking: bool = True, op_name: str = "") -> bool:
        acquired = self._rlock.acquire(blocking=blocking)
        if not acquired:
            return False
        with self._meta_lock:
            self._depth += 1
            self._owner_tid = threading.get_ident()
            if self._depth == 1:
                self.owner = (op_name or "unbekannt").strip() or "unbekannt"
                self.acquired_at = time.monotonic()
        return True

    def release(self) -> None:
        released_rlock = False
        try:
            self._rlock.release()
            released_rlock = True
        except RuntimeError:
            released_rlock = False
        with self._meta_lock:
            if released_rlock and self._depth > 0:
                self._depth -= 1
            if self._depth == 0:
                self._owner_tid = None
                self.owner = ""
                self.acquired_at = 0.0

    @contextmanager
    def acquire_nonblocking(self, op_name: str = "") -> Iterator[bool]:
        acquired = self.acquire(blocking=False, op_name=op_name)
        try:
            yield acquired
        finally:
            if acquired:
                self.release()

    @contextmanager
    def acquire_blocking(self, op_name: str = "") -> Iterator[bool]:
        acquired = self.acquire(blocking=True, op_name=op_name)
        try:
            yield acquired
        finally:
            if acquired:
                self.release()

    def locked(self) -> bool:
        with self._meta_lock:
            return self._depth > 0

    def is_locked(self) -> bool:
        return self.locked()

    def is_locked_by_other_thread(self) -> bool:
        tid = threading.get_ident()
        with self._meta_lock:
            return self._depth > 0 and self._owner_tid != tid

    @property
    def active_operation(self) -> str:
        with self._meta_lock:
            return self.owner

    @property
    def held_duration_sec(self) -> float:
        with self._meta_lock:
            if self._depth <= 0 or self.acquired_at <= 0.0:
                return 0.0
            return max(0.0, time.monotonic() - self.acquired_at)

    def describe_holder(self) -> Tuple[str, float]:
        with self._meta_lock:
            if self._depth <= 0:
                return ("", 0.0)
            held = max(0.0, time.monotonic() - self.acquired_at) if self.acquired_at > 0.0 else 0.0
            return (self.owner or "unbekannt", held)

    def format_busy_message(self, action_label: str = "Aktion") -> str:
        holder, held_s = self.describe_holder()
        holder_disp = holder or "unbekannt"
        return (
            f"Ein anderer Vorgang läuft bereits (Halter: '{holder_disp}' seit {held_s:.1f} s) "
            f"– {action_label} übersprungen."
        )

    def __enter__(self) -> "TrackedOperationLock":
        self.acquire(blocking=True, op_name="context")
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.release()


OperationLock = TrackedOperationLock


class OperationQueue:
    """
    Zentrale Single-Writer-Command-Queue (genau 1 Worker-Thread + 1 zentraler TrackedOperationLock).
    Serialisiert saemtliche mutierenden System-/Netzwerkoperationen ohne verschachtelte Multi-Locks,
    bietet Button-Debouncing & non-blocking Busy-Rejection fuer die GUI.
    """

    def __init__(self, op_lock: TrackedOperationLock, logger: Optional[AppLogger] = None) -> None:
        self._op_lock = op_lock
        self._logger = logger
        self._queue: "queue.Queue[Optional[Tuple[str, Callable[[], Any], Optional[Callable[[Any, Optional[BaseException]], None]], Optional[threading.Event], Optional[Dict[str, Any]]]]]" = queue.Queue()
        self._state_lock = threading.Lock()
        self._worker: Optional[threading.Thread] = None
        self._worker_tid: Optional[int] = None
        self._active_task: str = ""
        self._active_task_since: float = 0.0
        self._pending_count: int = 0
        self._shutting_down: bool = False
        self._last_debounce_ts: Dict[str, float] = {}

    def _ensure_worker(self) -> None:
        with self._state_lock:
            if self._shutting_down:
                return
            if self._worker is None or not self._worker.is_alive():
                self._worker = threading.Thread(
                    target=self._worker_loop,
                    daemon=True,
                    name="NetMaxOperationWorker",
                )
                self._worker.start()

    def _worker_loop(self) -> None:
        tid = threading.get_ident()
        with self._state_lock:
            self._worker_tid = tid
        try:
            while True:
                item = self._queue.get()
                if item is None:
                    self._queue.task_done()
                    break
                op_name, fn, on_done, done_ev, result_box = item
                with self._state_lock:
                    self._active_task = op_name
                    self._active_task_since = time.monotonic()
                res: Any = None
                err: Optional[BaseException] = None
                try:
                    with self._op_lock.acquire_blocking(op_name=f"queue:{op_name}"):
                        res = fn()
                except BaseException as exc:
                    err = exc
                    if self._logger is not None:
                        tb_clean = sanitize_log_text(traceback.format_exc()).strip()
                        self._logger.error(
                            f"Unerwarteter Fehler in '{op_name}' ({type(exc).__name__}): {exc!r}\n{tb_clean}"
                        )
                finally:
                    with self._state_lock:
                        self._active_task = ""
                        self._active_task_since = 0.0
                        if self._pending_count > 0:
                            self._pending_count -= 1
                    if result_box is not None:
                        result_box["result"] = res
                        result_box["error"] = err
                    if done_ev is not None:
                        done_ev.set()
                    if on_done is not None:
                        try:
                            on_done(res, err)
                        except Exception:
                            pass
                    self._queue.task_done()
        finally:
            with self._state_lock:
                if self._worker_tid == tid:
                    self._worker_tid = None

    def is_current_worker_thread(self) -> bool:
        tid = threading.get_ident()
        with self._state_lock:
            return self._worker_tid is not None and self._worker_tid == tid

    def is_busy(self) -> bool:
        with self._state_lock:
            if self._active_task or self._pending_count > 0:
                return True
        return self._op_lock.locked()

    def pending_count(self) -> int:
        with self._state_lock:
            return self._pending_count

    def active_task(self) -> str:
        with self._state_lock:
            return self._active_task or self._op_lock.active_operation

    def describe_holder(self) -> Tuple[str, float]:
        holder, held_s = self._op_lock.describe_holder()
        if holder:
            return holder, held_s
        with self._state_lock:
            if self._active_task:
                held = max(0.0, time.monotonic() - self._active_task_since) if self._active_task_since > 0.0 else 0.0
                return f"queue:{self._active_task}", held
        return ("", 0.0)

    def format_busy_message(self, action_label: str = "Aktion") -> str:
        holder, held_s = self.describe_holder()
        holder_disp = holder or "unbekannt"
        return (
            f"Ein anderer Vorgang läuft bereits (Halter: '{holder_disp}' seit {held_s:.1f} s) "
            f"– {action_label} übersprungen."
        )

    def enqueue(
        self,
        op_name: str,
        fn: Callable[[], Any],
        *,
        drop_if_busy: bool = True,
        debounce_sec: float = 0.0,
        debounce_key: str = "",
        on_busy: Optional[Callable[[], None]] = None,
        on_done: Optional[Callable[[Any, Optional[BaseException]], None]] = None,
    ) -> bool:
        now = time.monotonic()
        d_key = debounce_key or op_name
        rejected_busy = False
        with self._state_lock:
            if self._shutting_down:
                return False
            if debounce_sec > 0.0:
                prev = self._last_debounce_ts.get(d_key, 0.0)
                if (now - prev) < debounce_sec:
                    return False
            if drop_if_busy and (self._active_task or self._pending_count > 0 or self._op_lock.locked()):
                rejected_busy = True
            else:
                self._last_debounce_ts[d_key] = now
                self._pending_count += 1
        if rejected_busy:
            if on_busy is not None:
                try:
                    on_busy()
                except Exception:
                    pass
            return False
        self._ensure_worker()
        self._queue.put((op_name, fn, on_done, None, None))
        return True

    def submit_and_wait(
        self,
        op_name: str,
        fn: Callable[[], Any],
        timeout: Optional[float] = None,
    ) -> Any:
        if self.is_current_worker_thread():
            return fn()
        done_ev = threading.Event()
        result_box: Dict[str, Any] = {}
        with self._state_lock:
            if self._shutting_down:
                raise RuntimeError("OperationQueue faehrt herunter")
            self._pending_count += 1
        self._ensure_worker()
        self._queue.put((op_name, fn, None, done_ev, result_box))
        if not done_ev.wait(timeout=timeout):
            raise TimeoutError(f"Operation '{op_name}' hat das Warte-Limit ueberschritten")
        if result_box.get("error") is not None:
            raise result_box["error"]
        return result_box.get("result")

    def stop(self, timeout_sec: float = 1.5) -> None:
        with self._state_lock:
            if self._shutting_down:
                return
            self._shutting_down = True
            worker = self._worker
        if worker is not None and worker.is_alive():
            self._queue.put(None)
            worker.join(timeout=max(0.1, timeout_sec))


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
    exclude_broken_configs: bool = True,
) -> Optional[TunnelInfo]:
    """
    Reine, testbare Tunnel-Auswahl mit Schutz vor Fremd-VPN-Hijacking & Server-Configs:
    1. Fremd-VPN-Profile (z. B. mbvpn*), ignored_tunnels und broken_server_config (z. B. Server-Profil ohne Endpoint)
       werden im Auto-Sync NICHT automatisch als Verwaltungsziel uebernommen.
    2. Aktiv laufender verwaltbarer Tunnel (zuerst saved_name, dann offizielles Profil).
    3. Gespeichertes Profil (saved_name), falls vorhanden und gueltig.
    4. Offizielles WireGuard-Profil vor lokalen Kopien, sonst erster gueltiger Eintrag.
    """
    if not tunnels:
        return None

    saved_clean = (saved_name or "").strip()
    effective_managed = list(managed_tunnels or [])
    if saved_clean:
        effective_managed.append(saved_clean)

    non_broken = (
        [t for t in tunnels if t.management_mode != "broken_server_config"]
        if exclude_broken_configs
        else list(tunnels)
    )
    if not non_broken:
        return None

    eligible = [
        t for t in non_broken
        if not is_external_third_party_vpn(
            t.name,
            managed_tunnels=effective_managed,
            ignored_tunnels=ignored_tunnels,
        )
    ]
    pool = eligible if eligible else non_broken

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
    wg_state_reason: str = ""
    autostart_status: str = "PRÜFE"
    autostart_enabled: bool = False
    external_ip: str = "—"
    ping_ms: Optional[int] = None
    handshake_age: str = "—"
    last_connectivity_diagnosis: str = ""
    tunnels: List[TunnelInfo] = field(default_factory=list)
    hygiene_cleaned_count: int = 0
    hygiene_protected_count: int = 0
    hygiene_hidden_profiles: List[str] = field(default_factory=list)
    hygiene_invalid_profiles: List[str] = field(default_factory=list)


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
    config_valid: bool = True
    config_validation_error: str = ""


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


def classify_path_mtu(path_mtu: int, physical_medium: str = "") -> str:
    """
    Ordnet eine gemessene WAN-Pfad-MTU der typischen Encapsulation zu, ohne das
    Layer-2-Hardware-Medium zu verfälschen:
    - 'Mobilfunk' wird AUSSCHLIESSLICH bei realer WWAN-Hardware verwendet.
    - Bei Ethernet/LAN oder WLAN wird 1450–1468 B korrekt als 'Kabel / DS-Lite / PPPoE' ausgewiesen.
    """
    is_wwan = bool(re.search(r"wwan|mobilfunk|cellular", physical_medium or "", re.IGNORECASE))
    if path_mtu >= 1500:
        return "Mobilfunk (WWAN · 1500 B)" if is_wwan else "Ethernet / Glasfaser / Kabel"
    if path_mtu == 1492:
        return "PPPoE / DSL"
    if 1480 <= path_mtu < 1492:
        return "VLAN / 6in4 / PPPoE-Encapsulation"
    if 1450 <= path_mtu <= 1468:
        return "Mobilfunk (WWAN) / CGNAT" if is_wwan else "Kabel / DS-Lite / PPPoE"
    if path_mtu < 1450:
        return "Reduzierter Uplink / Tunnel-Encapsulation"
    return "Standard-Pfad"


WG_MTU_MIN_FLOOR = 1280  # RFC-8200 IPv6-Minimum: MTU darf niemals darunter fallen
WG_MTU_CABLE_DEFAULT = 1360  # Sichere Standard-Empfehlung fuer Kabel / DS-Lite (1360-1380 B)


def calculate_optimal_wg_mtu(
    path_mtu: int,
    ipv6_outer: bool = False,
    dual_stack_inside: bool = True,
    physical_medium: str = "",
    nic_speed: str = "",
) -> Tuple[int, int, str, str]:
    """
    Berechnet die mathematisch exakte WireGuard-Tunnel-MTU aus der gemessenen WAN-Pfad-MTU:
    - IPv4-Außenheader (20 B) + UDP (8 B) + WireGuard/Poly1305 (32 B) = 60 B
    - IPv6-Außenheader (40 B) + UDP (8 B) + WireGuard/Poly1305 (32 B) = 80 B
      (Standard-Formel im Koordinator: target_mtu = clamp(underlay_pmtu - 80, 1280, 1420))
    - Harte Sicherheits-Untergrenze: 1280 B (RFC-Minimum fuer IPv6 / Schutz vor Abwaertsspirale)
    """
    safe_path_mtu = max(WG_MTU_MIN_FLOOR, min(9000, int(path_mtu)))
    use_80 = bool(ipv6_outer or dual_stack_inside)
    overhead = WG_OVERHEAD_IPV6 if use_80 else WG_OVERHEAD_IPV4
    upper_bound = 1420 if use_80 else 1440
    if ipv6_outer:
        overhead_reason = "WireGuard IPv6-Overhead (40 B IPv6 + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard/IPv6-Overhead"
    elif dual_stack_inside:
        overhead_reason = "WireGuard + Dual-Stack/IPv6-Reserve (40 B IPv6-Reserve + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard/IPv6-Reserve"
    else:
        overhead_reason = "WireGuard IPv4-Overhead (20 B IPv4 + 8 B UDP + 32 B WG/AEAD)"
        short_oh = "WireGuard-IPv4-Overhead"

    optimal_mtu = max(WG_MTU_MIN_FLOOR, min(upper_bound, safe_path_mtu - overhead))
    link_type = classify_path_mtu(safe_path_mtu, physical_medium=physical_medium)
    medium_clean = (physical_medium or "").strip()
    speed_clean = (nic_speed or "").strip()
    if medium_clean:
        if speed_clean and speed_clean not in ("—", "-"):
            if "(" in medium_clean and medium_clean.endswith(")"):
                medium_tag = f"{medium_clean[:-1]} · {speed_clean})"
            else:
                medium_tag = f"{medium_clean} ({speed_clean})"
        else:
            medium_tag = medium_clean
        formula = (
            f"{medium_tag} | WAN-PMTU: {safe_path_mtu} B ({link_type}) "
            f"− {overhead} B {short_oh} -> Optimale WireGuard-MTU: {optimal_mtu} B "
            f"(0 % Fragmentierung, Floor >= {WG_MTU_MIN_FLOOR} B)"
        )
    else:
        formula = (
            f"WAN-PMTU: {safe_path_mtu} B ({link_type}) − {overhead} B {short_oh} "
            f"-> Optimale WireGuard-MTU: {optimal_mtu} B (0 % Fragmentierung, Floor >= {WG_MTU_MIN_FLOOR} B)"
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
            elif k_low == "endpoint" and val:
                host, port, is_v6 = split_endpoint_host_port(val)
                if not model.endpoint_host or (host and port is not None and model.endpoint_port is None):
                    model.endpoint = val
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


def validate_client_config(
    conf_text: str,
    local_gateway: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Validiert eine WireGuard-.conf strikt als Client-Konfiguration:
    - [Interface] und [Peer] muessen vorhanden sein
    - [Peer] muss einen gueltigen Endpoint (host:port, 1..65535) enthalten
    - [Interface] Address darf nicht identisch mit dem lokalen Standard-Gateway sein
      (z. B. FRITZ!Box Server-Config mit 192.168.178.1/24)
    """
    raw = (conf_text or "").strip()
    if not raw:
        return False, "Server-/Ungültige Config erkannt – keine Änderung (leere Konfiguration)."

    has_interface_section = False
    has_peer_section = False
    has_listen_port = False
    section = ""
    for raw_line in raw.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            if section == "interface":
                has_interface_section = True
            elif section == "peer":
                has_peer_section = True
            continue
        if section == "interface" and "=" in line:
            k_low = line.split("=", 1)[0].strip().lower()
            if k_low == "listenport":
                has_listen_port = True

    if not has_interface_section:
        return False, "Server-/Ungültige Config erkannt – keine Änderung ([Interface]-Sektion fehlt)."
    if not has_peer_section:
        return False, "Server-/Ungültige Config erkannt – keine Änderung ([Peer]-Sektion fehlt)."

    model = parse_wg_conf_full(raw)
    if not model.endpoint_host or model.endpoint_port is None or not (1 <= model.endpoint_port <= 65535):
        extra = " (ListenPort ohne Endpoint deutet auf eine Server-Config hin)" if has_listen_port else ""
        return (
            False,
            f"Server-/Ungültige Config erkannt – keine Änderung (gültiger [Peer]-Endpoint host:port fehlt{extra}).",
        )

    gw_clean = (local_gateway or "").strip()
    if gw_clean and model.address:
        try:
            gw_ip = ipaddress.ip_address(gw_clean)
            for item in model.address.split(","):
                addr_raw = item.strip().split("/", 1)[0].strip()
                if not addr_raw:
                    continue
                try:
                    if ipaddress.ip_address(addr_raw) == gw_ip:
                        return (
                            False,
                            f"Server-/Ungültige Config erkannt – keine Änderung "
                            f"([Interface] Address {addr_raw} entspricht dem lokalen Gateway {gw_clean}).",
                        )
                except ValueError:
                    continue
        except ValueError:
            pass

    return True, "OK"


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


def inject_event_horizon_loopback_dns_in_conf(
    conf_text: str,
    loopback_ip: str = "127.0.0.1",
) -> Tuple[str, bool, str]:
    """
    Stellt bei Klartext-.conf-Profilen sicher, dass '127.0.0.1' zusaetzlich zur bestehenden
    Tunnel-DNS-Zeile unter [Interface] eingetragen ist ('DNS = 127.0.0.1, <Original-DNS>'),
    damit der WireGuard-Windows WFP Kill-Switch Port 53 lokal nicht blockiert.
    """
    if not conf_text:
        return conf_text, False, ""
    target_lb = (loopback_ip or "127.0.0.1").strip() or "127.0.0.1"
    lines = conf_text.splitlines()
    new_lines: List[str] = []
    section = ""
    changed = False
    new_dns_line = ""

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            section = stripped.strip("[]").strip().lower()
            new_lines.append(line)
            continue
        if section == "interface" and re.match(r"^\s*DNS\s*=", line, re.IGNORECASE):
            _, val = line.split("=", 1)
            entries = [s.strip() for s in val.split(",") if s.strip()]
            if entries:
                has_lb = any(e.lower() in (target_lb.lower(), "127.0.0.1", "::1") for e in entries)
                if not has_lb:
                    merged = [target_lb, *entries]
                    new_dns_line = f"DNS = {', '.join(merged)}"
                    new_lines.append(new_dns_line)
                    changed = True
                    continue
        new_lines.append(line)

    out_text = "\n".join(new_lines).rstrip() + "\n"
    return out_text, changed, new_dns_line


# ==============================================================================
# v2.4.2 CONFIG-SSOT, SECURE WIPE, AUTO-HYGIENE & IPV6-PROBE HELPER
# ==============================================================================

_WIREGUARD_KEY_PLACEHOLDER_MARKERS = (
    "<",
    ">",
    "replace",
    "your_",
    "example",
    "placeholder",
    "...",
    "changeme",
)

_SECURE_WIPE_FORBIDDEN_SUFFIXES = {
    ".exe",
    ".dll",
    ".sys",
    ".drv",
    ".ocx",
    ".msi",
    ".cpl",
    ".scr",
}


class ProfileHygieneClass(Enum):
    ACTIVE_BEST = "ACTIVE_BEST"
    STANDBY_HOME_ONLY = "STANDBY_HOME_ONLY"
    INVALID_OR_OBSOLETE = "INVALID_OR_OBSOLETE"


@dataclass
class HygieneClassificationItem:
    name: str
    hygiene_class: ProfileHygieneClass
    reason: str
    strictly_invalid: bool = False
    is_pinned: bool = False
    tunnel: Optional[TunnelInfo] = None
    score: Tuple[int, float, float] = (0, 9999.0, 100.0)


def _is_protected_system_path(path: Path) -> bool:
    """Schuetzt Betriebssystem-Pfade und ausfuehrbare Systemdateien strikt vor secure_wipe_file()."""
    try:
        resolved = path.resolve()
    except Exception:
        resolved = path
    if resolved.suffix.lower() in _SECURE_WIPE_FORBIDDEN_SUFFIXES:
        return True
    parts_low = [p.lower() for p in resolved.parts]
    win_sys_roots = {"windows", "system32", "syswow64", "winsxs", "boot"}
    if any(p in win_sys_roots for p in parts_low):
        return True
    unix_sys_roots = {"etc", "usr", "bin", "sbin", "boot", "proc", "sys", "dev", "lib", "lib64"}
    if len(parts_low) >= 2 and parts_low[0] == "/" and parts_low[1] in unix_sys_roots:
        return True
    return False


def secure_wipe_file(path: Path) -> Tuple[bool, str]:
    """
    Ueberschreibt eine reguläre Datei vor dem Loeschen mit Kryptozufallsdaten + Nullen und entfernt sie.

    Hardware-Hinweis (Transparenz):
      Auf SSDs/NVMe mit Wear-Leveling, FTL oder Copy-on-Write-Dateisystemen ist ein User-Space-Overwrite
      systembedingt Best-Effort. Der primaere Datenschutz-Schutz gegen Klartext-Leaks ist daher das
      sofortige Entfernen temporaerer Klartext-.conf-Dateien direkt nach der DPAPI-Uebernahme in WireGuard.
    """
    if path is None:
        return False, "Kein Pfad angegeben."
    try:
        target = Path(path)
    except Exception as exc:
        return False, f"Ungültiger Pfad: {exc}"

    if not target.exists() and not target.is_symlink():
        return False, "Datei existiert nicht."
    if target.is_symlink():
        return False, "Symlinks werden aus Sicherheitsgründen nicht überschrieben."
    if target.is_dir():
        return False, "Verzeichnisse werden von secure_wipe_file() nicht gelöscht."
    if not target.is_file():
        return False, "Ziel ist keine reguläre Datei."
    if _is_protected_system_path(target):
        return False, f"Systemdatei/geschützter Pfad verweigert: {target}"

    chunk_size = 1024 * 1024  # 1 MiB Chunks gegen RAM-Spitzen bei groesseren Dateien
    try:
        try:
            os.chmod(target, 0o600)
        except Exception:
            pass
        with open(target, "r+b") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            if size > 0:
                # Pass 1: Kryptografisch zufaellige Bytes ueber volle Dateilaenge
                fh.seek(0)
                remaining = size
                while remaining > 0:
                    n = min(chunk_size, remaining)
                    fh.write(os.urandom(n))
                    remaining -= n
                fh.flush()
                os.fsync(fh.fileno())

                # Pass 2: Null-Bytes ueber volle Dateilaenge
                fh.seek(0)
                remaining = size
                while remaining > 0:
                    n = min(chunk_size, remaining)
                    fh.write(b"\x00" * n)
                    remaining -= n
                fh.flush()
                os.fsync(fh.fileno())
        os.unlink(target)
        return True, "Sicher überschrieben & entfernt."
    except Exception as exc:
        return False, f"secure_wipe_file fehlgeschlagen: {exc}"


def validate_wireguard_base64_key(value: str) -> bool:
    """Prueft einen WireGuard-Schluessel (exakt 44 Zeichen gueltiges Base64 -> 32 Byte dekodiert)."""
    clean = (value or "").strip()
    if len(clean) != 44:
        return False
    low = clean.lower()
    if any(marker in low for marker in _WIREGUARD_KEY_PLACEHOLDER_MARKERS):
        return False
    try:
        raw = base64.b64decode(clean.encode("ascii"), validate=True)
    except Exception:
        return False
    return len(raw) == 32


def extract_immutable_wireguard_fields(conf_text: str) -> Dict[str, Any]:
    """
    Extrahiert alle unveraenderlichen kryptografischen Identitaets- & Routing-Felder einer
    WireGuard-.conf (PrivateKey, PublicKey, PresharedKey, Address, Endpoint, AllowedIPs)
    zur Bit-Identitaets-Verifikation vor/nach Optimierungen.
    """
    fields: Dict[str, Any] = {
        "PrivateKey": "",
        "Address": "",
        "PublicKey": [],
        "PresharedKey": [],
        "Endpoint": [],
        "AllowedIPs": [],
    }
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
        k, v = line.split("=", 1)
        k_low = k.strip().lower()
        val = v.strip()
        if section == "interface":
            if k_low == "privatekey" and not fields["PrivateKey"]:
                fields["PrivateKey"] = val
            elif k_low == "address" and not fields["Address"]:
                fields["Address"] = val
        elif section == "peer":
            if k_low == "publickey":
                fields["PublicKey"].append(val)
            elif k_low == "presharedkey":
                fields["PresharedKey"].append(val)
            elif k_low == "endpoint":
                fields["Endpoint"].append(val)
            elif k_low == "allowedips":
                fields["AllowedIPs"].append(val)
    return fields


def is_example_or_dummy_profile_name(name: str) -> bool:
    """Erkennt Beispiel-/Dummy-Profile wie 'wireguard_example' oder 'wg_example' deterministisch."""
    clean = (name or "").strip().lower()
    if not clean:
        return False
    if clean in ("wireguard_example", "wg_example", "example", "dummy", "template"):
        return True
    if "wireguard_example" in clean or "wg_example" in clean:
        return True
    if clean.endswith("_example") or clean.endswith("-example") or clean.endswith(".example"):
        return True
    if clean.startswith("example_") or clean.startswith("dummy_"):
        return True
    return False


def validate_client_config_strict(
    conf_text: str,
    profile_name: str = "",
    local_gateway: Optional[str] = None,
) -> Tuple[bool, str]:
    """
    Strikte Schema- & Sicherheitspruefung (FIX 1):
    - Lehnt Beispiel-/Dummy-Dateien, Server-Configs (ListenPort ohne Endpoint) und kaputte Profile sofort ab.
    - Prueft Base64-PrivateKey (44 Zeichen, 32 Byte), Base64-PublicKey (44 Zeichen, 32 Byte),
      optionales PresharedKey, gueltigen [Peer]-Endpoint (host:port) und gueltige [Interface]-Address.
    """
    if is_example_or_dummy_profile_name(profile_name):
        return False, f"Beispiel-/Dummy-Profil '{profile_name}' abgelehnt."

    base_ok, base_reason = validate_client_config(conf_text, local_gateway=local_gateway)
    if not base_ok:
        return False, base_reason

    imm = extract_immutable_wireguard_fields(conf_text)
    if not imm["PrivateKey"] or not validate_wireguard_base64_key(imm["PrivateKey"]):
        return False, "Ungültiger oder fehlender [Interface] PrivateKey (erforderlich: 44 Zeichen Base64 / 32 Byte)."

    if not imm["Address"]:
        return False, "Fehlende [Interface] Address in der WireGuard-Konfiguration."
    valid_addr_found = False
    for token in str(imm["Address"]).split(","):
        t_clean = token.strip()
        if not t_clean:
            continue
        try:
            if "/" in t_clean:
                ipaddress.ip_interface(t_clean)
            else:
                ipaddress.ip_address(t_clean)
            valid_addr_found = True
        except ValueError:
            return False, f"Ungültige [Interface] Address '{t_clean}'."
    if not valid_addr_found:
        return False, "Keine gültige IP-Adresse in [Interface] Address gefunden."

    pub_keys = imm["PublicKey"]
    if not pub_keys or not all(validate_wireguard_base64_key(pk) for pk in pub_keys):
        return False, "Ungültiger oder fehlender [Peer] PublicKey (erforderlich: 44 Zeichen Base64 / 32 Byte)."

    psk_list = imm["PresharedKey"]
    if psk_list and not all(validate_wireguard_base64_key(psk) for psk in psk_list):
        return False, "Ungültiger [Peer] PresharedKey (erforderlich: 44 Zeichen Base64 / 32 Byte)."

    return True, "OK"


def synthesize_optimal_client_conf(
    original_text: str,
    target_mtu: int,
    include_event_horizon_dns: bool = True,
    reachable_ipv4_dns: Optional[Sequence[str]] = None,
    drop_ipv6_dns: bool = True,
    target_keepalive: int = OPTIMAL_KEEPALIVE_SEC,
) -> Tuple[str, Dict[str, Any]]:
    """
    Wissenschaftliche Parameter-Synthese (FIX 1, Hard Constraints):
    - Unveraenderliche Identitaetsfelder (PrivateKey, PublicKey, PresharedKey, Address, Endpoint, AllowedIPs)
      bleiben garantiert BIT-IDENTISCH (per Runtime-Assertion verifiziert).
    - Optimiert ausschliesslich verhandelbare Transport-/DNS-Parameter:
      * MTU (Floor >= 1280, Cap <= 1420)
      * PersistentKeepalive = 25
      * DNS rein numerisch (entfernt Hostnamen wie fritz.box sowie tote/nicht gewuenschte IPv6-DNS);
        bei aktivem/gewuenschtem Event Horizon im WFP-kompatiblen Format '127.0.0.1, <IPv4-Tunnel-DNS>'.
    """
    before_immutable = extract_immutable_wireguard_fields(original_text)
    safe_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(target_mtu)))
    safe_ka = max(0, min(65535, int(target_keepalive)))

    lines = (original_text or "").splitlines()
    new_lines: List[str] = []
    section = ""
    mtu_written = False
    dns_written = False
    keepalive_written = False
    removed_dns: List[str] = []
    final_dns: List[str] = []

    fallback_v4: List[str] = []
    for cand in (reachable_ipv4_dns or []):
        c_str = str(cand or "").strip()
        if not c_str or c_str == "127.0.0.1":
            continue
        try:
            ip_obj = ipaddress.ip_address(c_str)
            if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_unspecified:
                if str(ip_obj) not in fallback_v4:
                    fallback_v4.append(str(ip_obj))
        except ValueError:
            continue

    def _build_sanitized_dns(raw_dns_val: str) -> List[str]:
        kept_v4: List[str] = []
        kept_v6: List[str] = []
        raw_tokens = [tok.strip() for tok in re.split(r"[,\s]+", raw_dns_val or "") if tok.strip()]
        for tok in raw_tokens:
            try:
                ip_obj = ipaddress.ip_address(tok)
            except ValueError:
                removed_dns.append(tok)
                continue
            ip_str = str(ip_obj)
            if ip_obj.is_loopback:
                continue
            if ip_obj.is_unspecified:
                removed_dns.append(tok)
                continue
            if isinstance(ip_obj, ipaddress.IPv4Address):
                if ip_str not in kept_v4:
                    kept_v4.append(ip_str)
            else:
                if drop_ipv6_dns:
                    removed_dns.append(tok)
                elif ip_str not in kept_v6:
                    kept_v6.append(ip_str)

        if reachable_ipv4_dns is not None and fallback_v4:
            # Wenn explizit erreichbare IPv4-DNS-Server uebergeben wurden, diese nutzen/vorziehen
            filtered_v4 = [ip for ip in kept_v4 if ip in fallback_v4]
            for ip in fallback_v4:
                if ip not in filtered_v4:
                    filtered_v4.append(ip)
            kept_v4 = filtered_v4

        result: List[str] = []
        if include_event_horizon_dns:
            result.append("127.0.0.1")
        for ip in kept_v4:
            if ip not in result:
                result.append(ip)
        if not drop_ipv6_dns:
            for ip in kept_v6:
                if ip not in result:
                    result.append(ip)
        return result

    def flush_section_defaults(closing_section: str) -> None:
        nonlocal mtu_written, dns_written, keepalive_written, final_dns
        if closing_section == "interface":
            if not mtu_written:
                new_lines.append(f"MTU = {safe_mtu}")
                mtu_written = True
            if not dns_written and (include_event_horizon_dns or fallback_v4):
                synthesized = _build_sanitized_dns("")
                if synthesized:
                    final_dns = list(synthesized)
                    new_lines.append(f"DNS = {', '.join(synthesized)}")
                    dns_written = True
        elif closing_section == "peer":
            if not keepalive_written and safe_ka > 0:
                new_lines.append(f"PersistentKeepalive = {safe_ka}")
                keepalive_written = True

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            flush_section_defaults(section)
            section = stripped.strip("[]").strip().lower()
            new_lines.append(line)
            continue

        if section == "interface" and re.match(r"^\s*MTU\s*=", line, re.IGNORECASE):
            new_lines.append(f"MTU = {safe_mtu}")
            mtu_written = True
            continue

        if section == "interface" and re.match(r"^\s*DNS\s*=", line, re.IGNORECASE):
            _, val = line.split("=", 1)
            synthesized = _build_sanitized_dns(val)
            if synthesized:
                final_dns = list(synthesized)
                new_lines.append(f"DNS = {', '.join(synthesized)}")
            dns_written = True
            continue

        if section == "peer" and re.match(r"^\s*PersistentKeepalive\s*=", line, re.IGNORECASE):
            if safe_ka > 0:
                new_lines.append(f"PersistentKeepalive = {safe_ka}")
                keepalive_written = True
            else:
                new_lines.append(line)
            continue

        new_lines.append(line)

    flush_section_defaults(section)
    out_text = "\n".join(new_lines).rstrip() + "\n"

    after_immutable = extract_immutable_wireguard_fields(out_text)
    if after_immutable != before_immutable:
        raise ValueError(
            "Kryptografie-Integritätsfehler: Unveränderliche WireGuard-Felder wurden verändert!"
        )

    return out_text, {
        "mtu": safe_mtu,
        "keepalive": safe_ka,
        "dns": final_dns,
        "removed_dns": removed_dns,
    }


def probe_ipv6_tunnel_reachability(
    timeout_sec: float = 1.5,
    targets: Optional[Sequence[Tuple[str, int]]] = None,
) -> Tuple[bool, str]:
    """
    FIX 4: Reale IPv6-TCP-Erreichbarkeitspruefung durch das aktuelle Routing
    zu [2606:4700:4700::1111]:443 oder [2620:fe::fe]:443 (Timeout 1.5 s).
    """
    probe_targets = list(targets) if targets else [
        ("2606:4700:4700::1111", 443),
        ("2620:fe::fe", 443),
    ]
    safe_timeout = max(0.2, min(5.0, float(timeout_sec)))
    if not getattr(socket, "has_ipv6", False):
        return False, "IPv6 im OS/Python-Socket-Stack nicht verfügbar"

    last_err = "Keine IPv6-Antwort"
    for host, port in probe_targets:
        sock: Optional[socket.socket] = None
        try:
            sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            sock.settimeout(safe_timeout)
            sock.connect((host, int(port), 0, 0))
            return True, f"[{host}]:{port}"
        except Exception as exc:
            last_err = f"[{host}]:{port} ({exc})"
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return False, last_err


def format_single_truth_status_line(
    tunnel_name: str,
    mtu: Optional[int],
    event_horizon_active: bool,
    online: bool,
) -> str:
    """Formatiert die zentrale Single-Truth-Statuszeile (FIX 3)."""
    name_txt = (tunnel_name or "").strip() or "Kein Profil"
    mtu_txt = f"{int(mtu)} B" if (mtu is not None and int(mtu) > 0) else "—"
    dns_txt = "Event Horizon" if event_horizon_active else "System"
    status_txt = "ONLINE" if online else "PAUSIERT"
    return (
        f"Aktives Best-Profil (in WireGuard gespeichert): {name_txt} | "
        f"MTU: {mtu_txt} | DNS: {dns_txt} | Status: {status_txt}"
    )


def format_hygiene_summary_line(cleaned_count: int, protected_count: int) -> str:
    """Formatiert die kompakte Hygiene-Zeile (FIX 3)."""
    return f"Bereinigt: {max(0, int(cleaned_count))} Altlasten | Geschützt (Unterwegs): {max(0, int(protected_count))}"


def filter_dropdown_tunnel_names(
    tunnels: Sequence[TunnelInfo],
    invalid_or_hidden_names: Sequence[str],
    keep_selected: str = "",
) -> List[str]:
    """Blendet INVALID_OR_OBSOLETE-Profile deterministisch aus dem Tunnel-Dropdown aus (FIX 3)."""
    excluded = {str(n).strip().casefold() for n in (invalid_or_hidden_names or []) if str(n).strip()}
    keep_cf = (keep_selected or "").strip().casefold()
    visible: List[str] = []
    for t in tunnels:
        t_cf = t.name.strip().casefold()
        if t_cf in excluded and t_cf != keep_cf:
            continue
        if t.name not in visible:
            visible.append(t.name)
    if not visible and tunnels:
        # Fallback: niemals komplett leeren, wenn es noch gueltige Eintraege gibt
        visible = [t.name for t in tunnels if not is_example_or_dummy_profile_name(t.name)]
    return visible


def icmp_ping_df_probe_detailed(
    host: str,
    payload_size: int,
    timeout_ms: int = 1200,
    source_ip: str = "",
) -> Tuple[bool, bool]:
    """
    Sendet ein einzelnes ICMP-Echo-Paket mit gesetztem Don't-Fragment-Flag (-f -l <payload>).
    Rueckgabe: (ok, explicit_frag_or_unreachable) zur Unterscheidung von expliziter MTU-Grenze vs. stillem Paketverlust.
    """
    if not is_valid_host_or_ip(host):
        return False, True
    if source_ip and not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", source_ip):
        return False, True
    size = max(64, min(8972, int(payload_size)))
    if is_windows():
        ping_exe = find_system_tool("ping.exe")
        cmd = [str(ping_exe) if ping_exe else "ping.exe", "-n", "1", "-f", "-l", str(size), "-w", str(timeout_ms)]
        if source_ip:
            cmd.extend(["-S", source_ip])
        cmd.append(host)
    else:
        cmd = ["ping", "-c", "1", "-M", "do", "-s", str(size), "-W", "1"]
        if source_ip:
            cmd.extend(["-I", source_ip])
        cmd.append(host)

    rc, out, err = run_cmd(cmd, timeout=max(3, (timeout_ms // 1000) + 3))
    combined = f"{out}\n{err}"
    if re.search(
        r"fragmented|fragmentiert|DF set|DF-Flag|Message too long|emsgsize|too long|frag needed",
        combined,
        re.IGNORECASE,
    ):
        return False, True
    if rc == 0 and re.search(r"\bTTL\s*=\s*\d+", combined, re.IGNORECASE):
        return True, False
    return False, False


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
    ok, _explicit_frag = icmp_ping_df_probe_detailed(
        host,
        payload_size,
        timeout_ms=timeout_ms,
        source_ip=source_ip,
    )
    return ok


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
    probe_delay_sec: float = 0.25,
    sleep_fn: Optional[Callable[[float], None]] = None,
    physical_medium: str = "",
    nic_speed: str = "",
) -> PmtudResult:
    """
    Ermittelt per binärer Suche über ICMP Don't-Fragment die exakte maximale unfragmentierte
    Pfad-MTU zum WireGuard-Endpoint (oder Fallback-Ziel, falls der Endpoint ICMP blockiert).

    Anti-Abwaertsspirale:
    - Wenn ein WireGuard-Tunnel aktiv ist und die Messung durch den bereits gekapselten Tunnel
      laeuft (gemessene Pfad-MTU <= aktive Tunnel-MTU + 16 B), wird der
      WireGuard-Overhead NICHT ein zweites Mal abgezogen.
    - Erzwingt strikt die RFC-Untergrenze >= 1280 B (Standard-Empfehlung Kabel/DS-Lite: 1360-1380 B).
    - Bei Live-Messungen wird zwischen den Sonden 0.25 s gewartet (Schutz vor Router-ICMP-Throttling)
      und stille Timeouts ohne explizite Fragmentierung werden nach RFC 8899 einmalig nachgeprueft.
    """
    use_detailed_live = probe_fn is None
    effective_sleep = sleep_fn if sleep_fn is not None else (time.sleep if probe_fn is None else None)
    delay = max(0.0, float(probe_delay_sec))
    candidates: List[Tuple[str, bool]] = []
    clean_target = (target_host or "").strip()
    if clean_target and is_valid_host_or_ip(clean_target) and not is_ipv6_literal_or_cidr(clean_target):
        candidates.append((clean_target, False))
    for fb in fallback_hosts:
        if fb != clean_target and is_valid_host_or_ip(fb):
            candidates.append((fb, True))

    chosen_host = clean_target or fallback_hosts[0]
    used_fallback = False
    probes_count = 0
    reachable = False

    def _paced_probe_detailed(host: str, sz: int) -> Tuple[bool, bool]:
        nonlocal probes_count
        if probes_count > 0 and delay > 0.0 and effective_sleep is not None:
            effective_sleep(delay)
        probes_count += 1
        if use_detailed_live:
            return icmp_ping_df_probe_detailed(host, sz, timeout_ms=1200, source_ip=source_ip)
        assert probe_fn is not None
        ok = bool(probe_fn(host, sz))
        return ok, (not ok)

    def _paced_probe_confirm_loss(host: str, sz: int) -> bool:
        ok, explicit_frag = _paced_probe_detailed(host, sz)
        if ok:
            return True
        if explicit_frag:
            return False
        # RFC 8899 DPLPMTUD: Stiller Timeout ohne ICMP Fragmentation-Needed -> 1x bestaetigen
        ok2, _ = _paced_probe_detailed(host, sz)
        return ok2

    for cand, is_fb in candidates:
        ok, _ = _paced_probe_detailed(cand, low_payload)
        if ok:
            chosen_host = cand
            used_fallback = is_fb
            reachable = True
            break

    if not reachable:
        # Stabile PMTUD ohne 1380<->1360 Ping-Pong:
        # Wenn alle ICMP-DF-Sonden blockiert sind und bereits eine gesunde aktive Tunnel-MTU existiert,
        # wird diese NICHT blind auf 1360 B herabgestuft!
        has_healthy_existing = bool(
            active_tunnel_mtu is not None
            and WG_MTU_MIN_FLOOR <= int(active_tunnel_mtu) <= 1420
        )
        fallback_path_mtu = 1440
        opt_mtu, oh, oh_reason, _ = calculate_optimal_wg_mtu(
            fallback_path_mtu,
            ipv6_outer=ipv6_outer,
            dual_stack_inside=dual_stack_inside,
        )
        if has_healthy_existing and active_tunnel_mtu is not None:
            preserved_mtu = int(active_tunnel_mtu)
            formula = (
                f"ICMP-DF-Sonden komplett blockiert -> Bestehende stabile MTU ({preserved_mtu} B) "
                "unverändert beibehalten (Anti-Oszillation, keine blinde Abstufung)."
            )
            return PmtudResult(
                target_host=chosen_host,
                used_fallback=True,
                max_payload=preserved_mtu,
                path_mtu=preserved_mtu + oh,
                link_classification="ICMP-DF blockiert (stabile MTU beibehalten)",
                overhead_bytes=oh,
                overhead_reason=oh_reason,
                optimal_tunnel_mtu=preserved_mtu,
                formula_text=formula,
                measured_live=False,
                probes_count=probes_count,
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
    if _paced_probe_confirm_loss(chosen_host, high_payload):
        best_payload = high_payload
    else:
        lo = low_payload
        hi = high_payload - 1
        best_payload = low_payload
        while lo <= hi:
            mid = (lo + hi) // 2
            if _paced_probe_confirm_loss(chosen_host, mid):
                best_payload = mid
                lo = mid + 1
            else:
                hi = mid - 1

    path_mtu = best_payload + ICMP_IPV4_HEADER_BYTES

    # Schutz gegen rekursive PMTUD-Abwaertsspirale bei aktivem WireGuard-Tunnel:
    # Wenn die Messung erkennbar durch den laufenden Tunnel gelaufen ist (<= aktive Tunnel-MTU + 16 B),
    # darf der WireGuard-Overhead (60/80 B) NICHT erneut abgezogen werden!
    suspected_in_tunnel = False
    if tunnel_active:
        ref_ceiling = (int(active_tunnel_mtu) + 16) if (active_tunnel_mtu and active_tunnel_mtu > 0) else 1420
        if path_mtu <= ref_ceiling:
            suspected_in_tunnel = True

    if suspected_in_tunnel:
        _, oh, oh_reason, _ = calculate_optimal_wg_mtu(
            1440,
            ipv6_outer=ipv6_outer,
            dual_stack_inside=dual_stack_inside,
        )
        # Keine doppelte Overhead-Reduktion: bestehende gesunde Tunnel-MTU bzw. Kabel/DS-Lite-Empfehlung halten
        base_keep = (
            int(active_tunnel_mtu)
            if (active_tunnel_mtu and WG_MTU_MIN_FLOOR <= active_tunnel_mtu <= 1420)
            else max(path_mtu, WG_MTU_CABLE_DEFAULT)
        )
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1420, base_keep))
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
        physical_medium=physical_medium,
        nic_speed=nic_speed,
    )
    return PmtudResult(
        target_host=chosen_host,
        used_fallback=used_fallback,
        max_payload=best_payload,
        path_mtu=path_mtu,
        link_classification=classify_path_mtu(path_mtu, physical_medium=physical_medium),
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


def _is_ip_literal(value: str) -> bool:
    raw = (value or "").strip().split("/", 1)[0].strip()
    if not raw:
        return False
    try:
        ipaddress.ip_address(raw)
        return True
    except ValueError:
        return False


def evaluate_dns_and_leaks(
    dns_servers: List[str],
    tunnel_mode: str,
    ping_fn: Optional[Callable[[str], Tuple[bool, Optional[int]]]] = None,
) -> Tuple[List[DnsCheckItem], str]:
    """Prüft DNS-Server auf Erreichbarkeit/Latenz, IPv6-Timeout-Risiken, Hostnamen und mögliche DNS-Leaks."""
    fn = ping_fn or (lambda h: icmp_ping(h, timeout_ms=1000))
    checks: List[DnsCheckItem] = []
    non_ip_servers: List[str] = []

    for srv in dns_servers:
        is_v6 = is_ipv6_literal_or_cidr(srv)
        is_ip = _is_ip_literal(srv)
        if not is_ip:
            non_ip_servers.append(srv)
        ok, ms = fn(srv)
        if not is_ip:
            note = (
                f"Kein numerisches IP-Literal ('{srv}'): WireGuard für Windows benötigt IPv4/IPv6-Adressen "
                "(Hostnamen schlagen außerhalb des Heim-LANs fehl)"
            )
        elif ok:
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
        elif non_ip_servers:
            leak_warn = (
                f"Nicht-numerischer DNS-Hostname ({', '.join(non_ip_servers)}): WireGuard für Windows benötigt "
                "numerische IPv4/IPv6-Adressen (z. B. 192.168.178.1 oder 1.1.1.1) – Hostnamen funktionieren "
                "außerhalb des Heim-LANs nicht."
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
    live_model: Optional[WgConfigModel] = None,
    config_valid: bool = True,
    config_validation_error: str = "",
) -> ScientificAnalysisReport:
    """Erstellt die vollständige wissenschaftliche Vorher/Nachher-Auswertung inkl. Score & Maskierung."""
    model = parse_wg_conf_full(conf_text, conf_path) if conf_text and not is_dpapi_only else live_model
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

    # 2. MTU-Bewertung & Fragmentierungs-Status (kein Hardcode-1420 bei inaktivem DPAPI!)
    current_mtu = model.mtu if (model and model.mtu is not None) else live_mtu
    if current_mtu is None:
        if is_dpapi_only:
            frag_status = f"Unbekannt (Tunnel inaktiv – Ziel-MTU: {recommended_mtu} B)"
            diffs.append(
                OptimizationDiffItem(
                    parameter="MTU",
                    before="Unbekannt (Tunnel inaktiv)",
                    after=f"{recommended_mtu} B",
                    status="HINWEIS",
                    reason=f"Live-MTU erst bei aktivem Tunnel direkt aus Windows lesbar. {pmtud.formula_text}",
                    auto_applicable=True,
                )
            )
        else:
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
        non_ip_dns = [srv for srv in model.dns_servers if not _is_ip_literal(srv)]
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
        elif non_ip_dns:
            score -= 5
            diffs.append(
                OptimizationDiffItem(
                    parameter="DNS / Hostname-Hinweis",
                    before=", ".join(model.dns_servers),
                    after="Numerische IPv4/IPv6-DNS empfohlen (z. B. 192.168.178.1 oder 1.1.1.1)",
                    status="HINWEIS",
                    reason=dns_leak_warning,
                    auto_applicable=False,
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

    if not config_valid:
        err_txt = (
            (config_validation_error or "").strip()
            or "Server-/Ungültige Config erkannt – keine Änderung ([Peer] Endpoint fehlt)."
        )
        diffs.insert(
            0,
            OptimizationDiffItem(
                parameter="Config-Validierung (Client vs. Server)",
                before="Server-/Ungültige Config (kein [Peer] Endpoint)",
                after="Gültige Client-Config mit [Peer] Endpoint = host:port nötig",
                status="WARNUNG",
                reason=(
                    f"{err_txt} — Schreibänderungen sind zum Schutz gesperrt. "
                    "Bitte in der FRITZ!Box / auf dem VPN-Server eine echte Client-Konfiguration "
                    "(mit [Peer] Endpoint=host:port, ohne Server-ListenPort) exportieren."
                ),
                auto_applicable=False,
            ),
        )
        score = min(score - 65, 35)
        frag_status = f"Ungültige/Server-Config – Schreibschutz aktiv | PMTUD-Empfehlung: {recommended_mtu} B"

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
        config_valid=bool(config_valid),
        config_validation_error=str(config_validation_error or ""),
    )


# ==============================================================================
# LERNENDES NETZWERK-MEMORY (FINGERPRINT, VERIFIED PROFILES & DECAY BEI ROLLBACK)
# ==============================================================================


class NetworkMemoryStore:
    """
    Persistiert pro Netzwerk-Fingerprint (Gateway IP/MAC, NIC-Typ, Dual-Stack/IPv6,
    NAT-Loopback) das zuletzt verifizierte Profil (MTU, Keepalive, DNS-Modus, Score)
    atomar in network_memory.json und invalidiert/reduziert es bei Rollbacks.
    """

    SCHEMA_VERSION = 1

    def __init__(self, storage_path: Path) -> None:
        self.storage_path = Path(storage_path)
        self._lock = threading.RLock()
        self._data: Dict[str, Any] = {"schema_version": self.SCHEMA_VERSION, "profiles": {}}
        self._load()

    def _load(self) -> None:
        with self._lock:
            if not self.storage_path.exists():
                return
            try:
                raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
                if isinstance(raw, dict) and isinstance(raw.get("profiles"), dict):
                    self._data = {
                        "schema_version": int(raw.get("schema_version", self.SCHEMA_VERSION)),
                        "profiles": dict(raw["profiles"]),
                    }
            except Exception:
                self._data = {"schema_version": self.SCHEMA_VERSION, "profiles": {}}

    def _save_atomic(self) -> None:
        with self._lock:
            payload = {
                "schema_version": self.SCHEMA_VERSION,
                "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
                "profiles": self._data.get("profiles", {}),
            }
            atomic_write_text(
                self.storage_path,
                json.dumps(payload, indent=2, ensure_ascii=False),
            )

    @staticmethod
    def build_fingerprint(
        gateway_ip: str = "",
        gateway_mac: str = "",
        nic_type: str = "LAN",
        nic_name: str = "",
        dual_stack_ipv6: bool = False,
        nat_loopback: bool = False,
    ) -> Dict[str, Any]:
        gw_clean = (gateway_ip or "").replace("\x00", "").strip()
        mac_clean = re.sub(r"[^0-9a-fA-F]", "", (gateway_mac or "")).lower()
        type_clean = (nic_type or "LAN").strip().upper()
        name_clean = (nic_name or "").strip()
        canonical = "|".join([
            gw_clean,
            mac_clean,
            type_clean,
            "v6" if dual_stack_ipv6 else "v4",
            "natlb" if nat_loopback else "direct",
        ])
        fp_id = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:16]
        return {
            "fingerprint_id": fp_id,
            "gateway_ip": gw_clean,
            "gateway_mac": gateway_mac.strip(),
            "nic_type": type_clean,
            "nic_name": name_clean,
            "dual_stack_ipv6": bool(dual_stack_ipv6),
            "nat_loopback": bool(nat_loopback),
        }

    def record_verified_profile(
        self,
        fingerprint: Dict[str, Any],
        recommended_mtu: int,
        keepalive: int = 25,
        dns_mode: str = "event_horizon_doh",
        tunnel_name: str = "",
        quality_score: int = 100,
    ) -> Dict[str, Any]:
        fp_id = str(fingerprint.get("fingerprint_id") or "").strip()
        if not fp_id:
            fp_id = self.build_fingerprint()["fingerprint_id"]
        now_iso = datetime.datetime.now().isoformat(timespec="seconds")
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1440, int(recommended_mtu)))
        safe_score = max(60, min(100, int(quality_score)))
        with self._lock:
            profiles = self._data.setdefault("profiles", {})
            prev = profiles.get(fp_id) if isinstance(profiles.get(fp_id), dict) else {}
            succ = int(prev.get("success_count", 0) or 0) + 1
            prev_conf = float(prev.get("confidence", 0.50) or 0.50)
            entry = {
                "fingerprint_id": fp_id,
                "network_meta": dict(fingerprint),
                "recommended_mtu": safe_mtu,
                "keepalive": max(0, min(300, int(keepalive))),
                "dns_mode": str(dns_mode or "event_horizon_doh"),
                "tunnel_name": str(tunnel_name or ""),
                "score": safe_score,
                "confidence": round(min(1.0, max(0.55, prev_conf + 0.15)), 3),
                "success_count": succ,
                "failure_count": int(prev.get("failure_count", 0) or 0),
                "invalidated": False,
                "last_verified_at": now_iso,
                "last_updated_at": now_iso,
            }
            profiles[fp_id] = entry
            self._save_atomic()
            return dict(entry)

    def load_best_profile(
        self,
        fingerprint_id: str,
        max_age_days: int = 30,
    ) -> Optional[Dict[str, Any]]:
        fp_id = (fingerprint_id or "").strip()
        if not fp_id:
            return None
        with self._lock:
            entry = self._data.get("profiles", {}).get(fp_id)
            if not isinstance(entry, dict) or entry.get("invalidated", False):
                return None
            score = int(entry.get("score", 0) or 0)
            conf = float(entry.get("confidence", 0.0) or 0.0)
            ts_str = str(entry.get("last_verified_at") or entry.get("last_updated_at") or "").strip()
            if ts_str:
                try:
                    age_days = max(
                        0.0,
                        (datetime.datetime.now() - datetime.datetime.fromisoformat(ts_str)).total_seconds() / 86400.0,
                    )
                    if age_days > float(max_age_days):
                        return None
                    score = max(0, int(score - age_days * 1.0))
                except Exception:
                    pass
            if score < 50 or conf < 0.35:
                return None
            result = dict(entry)
            result["effective_score"] = score
            return result

    def decay_or_invalidate_on_rollback(
        self,
        fingerprint_id: Optional[str] = None,
        reason: str = "rollback",
    ) -> int:
        now_iso = datetime.datetime.now().isoformat(timespec="seconds")
        with self._lock:
            profiles = self._data.get("profiles", {})
            if not isinstance(profiles, dict) or not profiles:
                return 0
            targets: List[str] = []
            if fingerprint_id and fingerprint_id in profiles:
                targets = [fingerprint_id]
            else:
                # Wenn kein Fingerprint angegeben: zuletzt aktualisiertes aktives Profil abwerten
                active = [
                    (k, v)
                    for k, v in profiles.items()
                    if isinstance(v, dict) and not v.get("invalidated", False)
                ]
                active.sort(key=lambda kv: str(kv[1].get("last_updated_at", "")), reverse=True)
                if active:
                    targets = [active[0][0]]

            affected = 0
            for fp in targets:
                entry = profiles.get(fp)
                if not isinstance(entry, dict):
                    continue
                fails = int(entry.get("failure_count", 0) or 0) + 1
                new_score = max(0, int(entry.get("score", 0) or 0) - 35)
                new_conf = round(max(0.0, float(entry.get("confidence", 0.5) or 0.5) * 0.5), 3)
                entry["failure_count"] = fails
                entry["score"] = new_score
                entry["confidence"] = new_conf
                entry["last_rollback_reason"] = reason
                entry["last_updated_at"] = now_iso
                if fails >= 2 or new_score < 50 or new_conf < 0.30:
                    entry["invalidated"] = True
                affected += 1
            if affected > 0:
                self._save_atomic()
            return affected


# ==============================================================================
# 4-PHASEN-SYMBIONT-ARCHITEKTUR (READ-ONLY -> ANALYSE -> STAGING -> ATOMIC APPLY)
# ==============================================================================


def _default_resolve_host_ips(host: str) -> Tuple[List[str], List[str]]:
    """Loest Hostnamen oder IP-Literal deterministisch in (ipv4_list, ipv6_list) auf."""
    clean = (host or "").strip().strip("[]")
    if not clean:
        return [], []
    try:
        ip_obj = ipaddress.ip_address(clean)
        return ([str(ip_obj)], []) if ip_obj.version == 4 else ([], [str(ip_obj)])
    except ValueError:
        pass
    v4_list: List[str] = []
    v6_list: List[str] = []
    infos_box: List[List[Any]] = []

    def _resolve_worker() -> None:
        try:
            infos_box.append(socket.getaddrinfo(clean, None))
        except Exception:
            pass

    th = threading.Thread(target=_resolve_worker, name="NetMaxBoundedDns", daemon=True)
    th.start()
    th.join(timeout=1.5)
    if infos_box:
        for fam, _st, _pr, _cn, sockaddr in infos_box[0]:
            addr = str(sockaddr[0]).split("%", 1)[0].strip()
            if fam == socket.AF_INET and addr not in v4_list:
                v4_list.append(addr)
            elif fam == socket.AF_INET6 and addr not in v6_list:
                v6_list.append(addr)
    return v4_list, v6_list


def _resolve_host_ipv4_bounded(host: str, timeout_sec: float = 1.5) -> str:
    """Loest Hostnamen mit hartem Thread-Timeout auf (verhindert Lock-Haenger bei toter DNS-Aufloesung)."""
    clean = (host or "").strip().strip("[]")
    if not clean:
        return ""
    try:
        ip_obj = ipaddress.ip_address(clean)
        return str(ip_obj) if ip_obj.version == 4 else ""
    except ValueError:
        pass
    out_box: List[str] = []

    def _w() -> None:
        try:
            out_box.append(socket.gethostbyname(clean))
        except Exception:
            pass

    th = threading.Thread(target=_w, name="NetMaxIpv4Resolve", daemon=True)
    th.start()
    th.join(timeout=max(0.4, float(timeout_sec)))
    return out_box[0] if out_box else ""


def _is_global_ipv6(addr_str: str) -> Optional[ipaddress.IPv6Address]:
    try:
        ip6 = ipaddress.IPv6Address(str(addr_str).split("%", 1)[0].strip())
        if ip6.is_global and not ip6.is_link_local and not ip6.is_loopback and not ip6.is_private:
            return ip6
    except ValueError:
        return None
    return None


def _is_ula_ipv6(addr_str: str) -> Optional[ipaddress.IPv6Address]:
    """Prueft, ob eine Adresse eine IPv6 Unique Local Address (ULA, fc00::/7 bzw. fd00::/8) ist."""
    try:
        clean = str(addr_str).split("%", 1)[0].strip().strip("[]")
        if not clean:
            return None
        ip6 = ipaddress.IPv6Address(clean)
        if ip6 in ipaddress.IPv6Network("fc00::/7") and not ip6.is_loopback and not ip6.is_link_local:
            return ip6
    except ValueError:
        return None
    return None


def build_home_lan_shield_message(tunnel_name: str, detail: str = "") -> str:
    """Erzeugt den klaren Klartext-Hinweis fuer den Heimnetz-Schutz (FIX 1)."""
    clean_name = (tunnel_name or "WireGuard").strip()
    base = (
        f"[HEIMNETZ-SCHUTZ] Heimnetz-Schutz aktiv: Tunnel '{clean_name}' zeigt auf deine eigene "
        f"FRITZ!Box/dein aktuelles Heimnetz (Subnetz-/Loopback-Konflikt). Zu Hause über Ethernet "
        f"ist dieser VPN-Tunnel nicht nutzbar – er aktiviert sich erst in fremden Netzen "
        f"(z. B. Hotspot/WLAN unterwegs)."
    )
    if detail:
        return f"{base} ({detail})"
    return base


def detect_home_lan_self_loopback(
    tunnel_name: str,
    endpoint_host: str = "",
    allowed_ips: Sequence[str] = (),
    tunnel_dns: Sequence[str] = (),
    local_gateway: str = "",
    local_ipv6_addresses: Sequence[str] = (),
    public_ipv4: str = "",
    resolve_host_fn: Optional[Callable[[str], Tuple[List[str], List[str]]]] = None,
    physical_dns_servers: Sequence[str] = (),
    endpoint_ip: str = "",
) -> Tuple[bool, str]:
    """
    Präziser Schritt-2.3 Heimnetz- / FRITZ!Box-Self-Loopback-Check (ZERO False Positives):
    Klassifiziert ein Profil NUR DANN als BLOCKED_HOME_LOOPBACK, wenn:
      (a) Full-Tunnel: AllowedIPs enthält '0.0.0.0/0' oder '::/0' (Split-Tunnel niemals blockieren!)
      UND MINDESTENS EINES der folgenden Kriterien zutrifft:
      (b1) Aufgelöster/gecachter [Peer]-Endpoint entspricht nachweislich der eigenen öffentlichen WAN-IPv4
           (oder lokalem LAN-Gateway) ODER teilt das eigene globale IPv6-/56-Präfix aus Schritt 1.
      (b2) Die gecachte/gelesene Tunnel-DNS-IPv6-ULA (fd..::...) ist identisch mit der aktuellen
           IPv6-DNS-Adresse des physischen Ethernet-Adapters (eindeutiger Beweis für dieselbe FRITZ!Box!).
    Externe VPN-Server (z. B. Mullvad, Proton, eigene VPS) werden NIEMALS blockiert.
    """
    ep_host = (endpoint_host or "").strip().strip("[]")
    ep_ip_cached = (endpoint_ip or "").strip().strip("[]")
    gw = (local_gateway or "").strip()
    pub4 = (public_ipv4 or "").strip()
    allowed_clean = [str(a).strip() for a in (allowed_ips or []) if str(a).strip()]
    is_full_tunnel = (not allowed_clean) or any(a in ("0.0.0.0/0", "::/0") for a in allowed_clean)
    if not is_full_tunnel:
        return False, ""

    ep_v4s: List[str] = []
    ep_v6s: List[str] = []
    if ep_host:
        resolver = resolve_host_fn or _default_resolve_host_ips
        r_v4s, r_v6s = resolver(ep_host)
        ep_v4s.extend(r_v4s)
        ep_v6s.extend(r_v6s)
    if ep_ip_cached:
        try:
            ip_obj = ipaddress.ip_address(ep_ip_cached)
            if isinstance(ip_obj, ipaddress.IPv4Address) and str(ip_obj) not in ep_v4s:
                ep_v4s.append(str(ip_obj))
            elif isinstance(ip_obj, ipaddress.IPv6Address) and str(ip_obj) not in ep_v6s:
                ep_v6s.append(str(ip_obj))
        except ValueError:
            pass

    reasons: List[str] = []

    # Regel 1: Aufgelöste/gecachte Endpoint-IPv4 == lokales Gateway oder eigene öffentliche WAN-IPv4
    for v4 in ep_v4s:
        if gw and v4 == gw:
            reasons.append(f"Endpoint-IPv4 {v4} == lokales Gateway {gw}")
            break
        if pub4 and v4 == pub4:
            reasons.append(f"Endpoint-IPv4 {v4} == eigene öffentliche WAN-IPv4")
            break

    # Regel 2: Aufgelöste/gecachte globale Endpoint-IPv6 teilt das eigene globale /56-Präfix aus Schritt 1
    local_v6_objs = [ip6 for raw in (local_ipv6_addresses or []) if (ip6 := _is_global_ipv6(raw)) is not None]
    ep_v6_objs = [ip6 for raw in ep_v6s if (ip6 := _is_global_ipv6(raw)) is not None]
    if not reasons and local_v6_objs and ep_v6_objs:
        for ep6 in ep_v6_objs:
            ep_net = ipaddress.IPv6Network((ep6, 56), strict=False)
            for loc6 in local_v6_objs:
                loc_net = ipaddress.IPv6Network((loc6, 56), strict=False)
                if ep_net == loc_net:
                    reasons.append(f"Endpoint-IPv6 {ep6} teilt lokales /56-Präfix {loc_net}")
                    break
            if reasons:
                break

    # Regel 3: Identische IPv6-ULA-DNS-Adresse (fd..::...) zwischen Tunnel-Profil & physischem Adapter (selbe FRITZ!Box!)
    if not reasons and tunnel_dns and physical_dns_servers:
        phys_ula = {ip6 for raw in physical_dns_servers if (ip6 := _is_ula_ipv6(raw)) is not None}
        if phys_ula:
            for raw_tdns in tunnel_dns:
                t_ula = _is_ula_ipv6(raw_tdns)
                if t_ula is not None and t_ula in phys_ula:
                    reasons.append(f"Tunnel-DNS IPv6-ULA {t_ula} identisch mit physischem Adapter-DNS")
                    break

    if reasons:
        detail = "; ".join(reasons)
        return True, build_home_lan_shield_message(tunnel_name, detail=detail)
    return False, ""


class UserIntent(Enum):
    """Deterministische Benutzer-Intent- & Quarantaene-State-Machine fuer WireGuard-Tunnel & Watchdog."""

    IDLE = "IDLE"
    USER_STOPPED = "USER_STOPPED"
    MANUALLY_STOPPED = "USER_STOPPED"
    STARTING = "STARTING"
    RUNNING_VERIFIED = "RUNNING_VERIFIED"
    VERIFIED_ONLINE = "RUNNING_VERIFIED"
    RUNNING_DEGRADED = "RUNNING_DEGRADED"
    QUARANTINED_NO_INTERNET = "QUARANTINED_NO_INTERNET"
    BLOCKED_HOME_LOOPBACK = "BLOCKED_HOME_LOOPBACK"
    MAINTENANCE = "MAINTENANCE"
    ISOLATED_INVALID = "ISOLATED_INVALID"


TunnelState = UserIntent


@dataclass
class PipelineContext:
    """Einziger verbindlicher Ziel-Kontext pro Pipeline-Lauf (Single Target Binding ueber alle 4 Phasen)."""

    target_tunnel: Optional[TunnelInfo] = None
    tunnel_name: str = ""
    network_fingerprint: str = ""
    primary_nic: Optional[Dict[str, Any]] = None
    gateway_ip: str = ""
    local_ipv6_addresses: List[str] = field(default_factory=list)
    measured_target_mtu: Optional[int] = None
    home_loopback_blocked: bool = False
    home_loopback_reason: str = ""
    quarantined: bool = False


@dataclass
class ActiveTunnelContext:
    """Single Target Binding: bindet Optimizer, Auto-MTU, Pipeline & Watchdog an exakt einen Tunnel."""

    tunnel_name: str
    service_name: str
    conf_path: Optional[Path] = None
    dpapi_path: Optional[Path] = None
    config_mtu: Optional[int] = None
    live_mtu_v4: Optional[int] = None
    live_mtu_v6: Optional[int] = None
    is_dpapi: bool = False
    is_official: bool = False
    management_mode: str = "managed"


@dataclass
class Phase1DiscoverySnapshot:
    """Rein lesendes Gesamtbild aus Phase 1 (0 Schreibzugriffe, null-byte-bereinigt)."""

    is_admin: bool
    primary_nic: Optional[Dict[str, Any]]
    adapters: List[AdapterSummary]
    tunnels: List[TunnelInfo]
    live_dumps: Dict[str, Dict[str, Any]]
    port_53_conflict: bool
    port_53_detail: str
    baseline_snapshot_path: Optional[Path] = None
    emergency_script_path: Optional[Path] = None
    captured_at: str = ""


@dataclass
class Phase2AnalysisPlan:
    """Deterministischer Aenderungsplan aus Phase 2 (Pure Analysis, 0 Writes)."""

    target_ctx: Optional[ActiveTunnelContext]
    report: Optional[ScientificAnalysisReport]
    config_valid: bool
    nat_loopback_detected: bool
    dns_issues: List[str]
    blockers: List[str]
    has_changes: bool
    recommended_mtu: int
    recommended_keepalive: int
    summary: str = ""


@dataclass
class Phase3StagingPackage:
    """Isoliert vorbereitete & gepruefte Artefakte aus Phase 3 (vor jedem Live-Write)."""

    plan: Phase2AnalysisPlan
    staged_conf_path: Optional[Path] = None
    staged_conf_text: str = ""
    dns_preflight_ok: bool = True
    dns_preflight_detail: str = ""
    emergency_script_path: Optional[Path] = None
    baseline_snapshot_path: Optional[Path] = None
    ready: bool = False
    error: str = ""


@dataclass
class Phase4ApplyReport:
    """Ergebnis des atomaren Einspielens + Post-Apply-Konnektivitaets-Gates."""

    ok: bool
    status: str  # "verified" | "no_changes" | "blocked" | "rolled_back" | "failed"
    tunnel_name: str = ""
    applied_mtu_v4: Optional[int] = None
    applied_mtu_v6: Optional[int] = None
    mtu_verified: bool = False
    connectivity_verified: bool = False
    rolled_back: bool = False
    summary: str = ""


class IntentWatchdog:
    """
    Harte Watchdog-Zustandsmaschine & Netzwerk-Quarantaene (Single Source of Truth):
    - MANUALLY_STOPPED / USER_STOPPED: manuell oder extern in WireGuard gestoppte Tunnel werden NIEMALS neu gestartet.
    - QUARANTINED_NO_INTERNET: nach [TUNNEL_KEIN_INTERNET] fuer aktuellen network_fingerprint gesperrt bis Netzwechsel/Retry.
    - BLOCKED_HOME_LOOPBACK: FRITZ!Box/Heimnetz-Self-Loopback sperrt Tunnel im aktuellen Heimnetz komplett.
    - VERIFIED_ONLINE-Session-Gate: Auto-Reconnect nur wenn Tunnel in dieser Netzwerk-Session mind. 1x VERIFIED_ONLINE lief.
    - ISOLATED_INVALID: exakt 1x protokolliert (Zero-Spam).
    """

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._intents: Dict[str, UserIntent] = {}
        self._isolated_reasons: Dict[str, str] = {}
        self._quarantine_by_net: Dict[str, Dict[str, str]] = {}
        self._loopback_by_net: Dict[str, Tuple[str, str]] = {}
        self._verified_online_net: Dict[str, str] = {}

    @staticmethod
    def _key(tunnel_name: str) -> str:
        return (tunnel_name or "").replace("\x00", "").strip().casefold()

    def set_intent(self, tunnel_name: str, intent: UserIntent) -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        with self._lock:
            self._intents[k] = intent
            if intent != UserIntent.ISOLATED_INVALID:
                self._isolated_reasons.pop(k, None)

    def get_intent(self, tunnel_name: str) -> UserIntent:
        k = self._key(tunnel_name)
        if not k:
            return UserIntent.IDLE
        with self._lock:
            return self._intents.get(k, UserIntent.IDLE)

    def mark_manually_stopped(self, tunnel_name: str) -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        with self._lock:
            self._intents[k] = UserIntent.MANUALLY_STOPPED
            self._verified_online_net.pop(k, None)

    def is_user_stopped(self, tunnel_name: str) -> bool:
        return self.get_intent(tunnel_name) == UserIntent.USER_STOPPED

    def is_isolated(self, tunnel_name: str) -> bool:
        return self.get_intent(tunnel_name) == UserIntent.ISOLATED_INVALID

    def mark_verified_online(self, tunnel_name: str, network_fingerprint: str = "") -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        fp = (network_fingerprint or "").strip()
        with self._lock:
            self._intents[k] = UserIntent.VERIFIED_ONLINE
            self._verified_online_net[k] = fp
            if fp and k in self._quarantine_by_net:
                self._quarantine_by_net[k].pop(fp, None)
                self._quarantine_by_net[k].pop("", None)
                if not self._quarantine_by_net[k]:
                    self._quarantine_by_net.pop(k, None)
            else:
                self._quarantine_by_net.pop(k, None)
            self._loopback_by_net.pop(k, None)

    def was_verified_online_in_session(self, tunnel_name: str, network_fingerprint: str = "") -> bool:
        k = self._key(tunnel_name)
        if not k:
            return False
        fp = (network_fingerprint or "").strip()
        with self._lock:
            if k not in self._verified_online_net:
                return False
            saved_fp = self._verified_online_net[k]
            if fp and saved_fp and saved_fp != fp:
                return False
            return True

    def quarantine_no_internet(self, tunnel_name: str, network_fingerprint: str = "", reason: str = "") -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        fp = (network_fingerprint or "").strip()
        with self._lock:
            self._intents[k] = UserIntent.QUARANTINED_NO_INTERNET
            net_map = self._quarantine_by_net.setdefault(k, {})
            net_map[fp] = (reason or "TUNNEL_KEIN_INTERNET").strip()
            self._verified_online_net.pop(k, None)

    def is_quarantined_for_network(self, tunnel_name: str, network_fingerprint: str = "") -> Tuple[bool, str]:
        k = self._key(tunnel_name)
        if not k:
            return False, ""
        fp = (network_fingerprint or "").strip()
        with self._lock:
            net_map = self._quarantine_by_net.get(k)
            if not net_map:
                return False, ""
            if fp:
                if fp in net_map:
                    return True, net_map[fp]
                if "" in net_map:
                    return True, net_map[""]
                # Echter Netzwerkwechsel (z. B. Heimnetz -> Handy-Hotspot):
                # Quarantaene fuer dieses neue Netzwerk greift automatisch NICHT; Heimnetz-Eintrag bleibt erhalten!
                if self._intents.get(k) == UserIntent.QUARANTINED_NO_INTERNET:
                    self._intents[k] = UserIntent.IDLE
                return False, ""
            first_reason = next(iter(net_map.values()), "")
            return (True, first_reason) if first_reason else (False, "")

    def clear_quarantine(self, tunnel_name: str) -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        with self._lock:
            self._quarantine_by_net.pop(k, None)
            self._loopback_by_net.pop(k, None)
            if self._intents.get(k) in (
                UserIntent.QUARANTINED_NO_INTERNET,
                UserIntent.BLOCKED_HOME_LOOPBACK,
                UserIntent.USER_STOPPED,
            ):
                self._intents[k] = UserIntent.IDLE

    def mark_home_loopback_blocked(self, tunnel_name: str, network_fingerprint: str = "", reason: str = "") -> None:
        k = self._key(tunnel_name)
        if not k:
            return
        fp = (network_fingerprint or "").strip()
        with self._lock:
            self._intents[k] = UserIntent.BLOCKED_HOME_LOOPBACK
            self._loopback_by_net[k] = (fp, (reason or "Heimnetz-Loopback erkannt").strip())
            self._verified_online_net.pop(k, None)

    def is_home_loopback_blocked(self, tunnel_name: str, network_fingerprint: str = "") -> Tuple[bool, str]:
        k = self._key(tunnel_name)
        if not k:
            return False, ""
        fp = (network_fingerprint or "").strip()
        with self._lock:
            entry = self._loopback_by_net.get(k)
            if entry is None:
                return False, ""
            b_fp, reason = entry
            if fp and b_fp and fp != b_fp:
                self._loopback_by_net.pop(k, None)
                if self._intents.get(k) == UserIntent.BLOCKED_HOME_LOOPBACK:
                    self._intents[k] = UserIntent.IDLE
                return False, ""
            return True, reason

    def mark_isolated_once(self, tunnel_name: str, reason: str) -> bool:
        """Markiert Tunnel als ISOLATED_INVALID; gibt True nur beim ersten Mal (oder Grundwechsel) zurueck."""
        k = self._key(tunnel_name)
        if not k:
            return False
        clean_reason = (reason or "").strip()
        with self._lock:
            prev = self._isolated_reasons.get(k)
            self._intents[k] = UserIntent.ISOLATED_INVALID
            self._isolated_reasons[k] = clean_reason
            return prev != clean_reason


class BaselineVault:
    """Verwaltet die unverfaelschte Phase-1-Baseline (niemals 127.0.0.1/::1 als Ur-DNS) + SHA-256-Snapshot."""

    def __init__(self, engine: "NetMaxEngine") -> None:
        self.engine = engine
        self._lock = threading.RLock()
        self.latest_snapshot_path: Optional[Path] = None
        self.latest_emergency_ps1: Optional[Path] = None

    def capture_clean_baseline(
        self,
        operation_name: str = "symbiont_phase1_baseline",
        extra_wg_confs: Optional[Sequence[Path]] = None,
    ) -> Tuple[Optional[Path], Optional[Path]]:
        eng = self.engine
        snap_path = eng.create_state_backup_snapshot(
            operation_name=operation_name,
            extra_wg_confs=extra_wg_confs,
        )
        ps1_path = eng.tx_rollback.snapshots_dir / "EMERGENCY_ROLLBACK.ps1"
        with self._lock:
            self.latest_snapshot_path = snap_path
            self.latest_emergency_ps1 = ps1_path if ps1_path.exists() else None
        return snap_path, (ps1_path if ps1_path.exists() else None)


class WireGuardController:
    """
    Deterministischer 2-Ebenen WireGuard- & MTU-Synchronizer:
    1. Sofortiger Live-Hot-Apply (IPv4 + IPv6) + Ruecklese-Verifikation
    2. Deterministischer offizieller Dienst-Reload (.conf.dpapi):
       Maintenance -> Uninstall -> Polling bis Dienst & Wintun weg (max 10 s) ->
       Install -> Polling bis Running (max 12 s) -> Manual -> Live-MTU-Verify.
    """

    def __init__(self, engine: "NetMaxEngine") -> None:
        self.engine = engine

    def build_context(
        self,
        tunnel_name: str,
        tunnels: Optional[Sequence[TunnelInfo]] = None,
        conf_path_override: Optional[Path] = None,
    ) -> Optional[ActiveTunnelContext]:
        clean = sanitize_win_str(tunnel_name or "")
        if not clean and conf_path_override is not None:
            clean = conf_path_override.stem
        if not clean:
            return None
        all_t = list(tunnels) if tunnels is not None else self.engine.discover_tunnels()
        matched = next((t for t in all_t if t.name.casefold() == clean.casefold()), None)
        conf_p = conf_path_override
        dpapi_p: Optional[Path] = None
        if matched is not None:
            if conf_p is None and matched.conf_path and not matched.is_dpapi:
                conf_p = matched.conf_path
            if matched.official_conf_path and matched.official_conf_path.name.lower().endswith(".dpapi"):
                dpapi_p = matched.official_conf_path
            elif matched.conf_path and matched.conf_path.name.lower().endswith(".dpapi"):
                dpapi_p = matched.conf_path
        live_v4 = self.engine.get_interface_mtu(clean, "IPv4") if (is_windows() and matched and is_tunnel_active(matched)) else (matched.live_mtu if matched else None)
        live_v6 = self.engine.get_interface_mtu(clean, "IPv6") if (is_windows() and matched and is_tunnel_active(matched)) else None
        return ActiveTunnelContext(
            tunnel_name=matched.name if matched else clean,
            service_name=matched.service_name if matched else f"WireGuardTunnel${clean}",
            conf_path=conf_p,
            dpapi_path=dpapi_p,
            config_mtu=matched.mtu if matched else None,
            live_mtu_v4=live_v4,
            live_mtu_v6=live_v6,
            is_dpapi=bool(matched.is_dpapi) if matched else (conf_p is None and dpapi_p is not None),
            is_official=bool(matched.is_official) if matched else False,
            management_mode=matched.management_mode if matched else "managed",
        )

    def wait_until_service_and_interface_removed(
        self,
        tunnel_name: str,
        max_wait_sec: float = 5.0,
        poll_interval_sec: float = 0.25,
    ) -> bool:
        """
        Pollt deterministisch (max. 5 s Standard) und verifiziert ALLE DREI Bedingungen:
          1. Dienst WireGuardTunnel$<tunnel> existiert nicht mehr oder ist STOPPED (sc.exe query),
          2. wg.exe show interfaces enthaelt <tunnel> nicht mehr (sofern wg.exe vorhanden),
          3. kein aktiver Wintun-Adapter <tunnel> haengt mehr (netsh interface show interface).
        """
        if not is_windows():
            return True
        svc = f"WireGuardTunnel${tunnel_name}"
        wg_cli = None
        try:
            wg_cli = self.engine.find_wg_cli()
        except Exception:
            wg_cli = None
        interval = max(0.05, float(poll_interval_sec))
        max_attempts = max(1, int(max(0.5, float(max_wait_sec)) / interval) + 1)
        deadline = time.monotonic() + max(0.5, float(max_wait_sec))
        for _ in range(max_attempts):
            if time.monotonic() >= deadline:
                break
            rc_svc, out_svc, err_svc = run_cmd(["sc.exe", "query", svc], timeout=5)
            svc_txt = sanitize_win_str(f"{out_svc or ''} {err_svc or ''}")
            svc_upper = svc_txt.upper()
            svc_gone = (
                (rc_svc == 1060)
                or ("1060" in svc_txt)
                or ("STOPPED" in svc_upper and "RUNNING" not in svc_upper and "STOP_PENDING" not in svc_upper)
                or (rc_svc != 0 and "RUNNING" not in svc_upper and "STOP_PENDING" not in svc_upper)
            )
            wg_gone = True
            if wg_cli:
                rc_wg, out_wg, _ = run_cmd([str(wg_cli), "show", "interfaces"], timeout=5)
                if rc_wg == 0 and out_wg:
                    active_ifaces = {tok.strip().casefold() for tok in sanitize_win_str(out_wg).split() if tok.strip()}
                    wg_gone = tunnel_name.strip().casefold() not in active_ifaces
            rc_if, out_if, _ = run_cmd(["netsh", "interface", "show", "interface", f"name={tunnel_name}"], timeout=5)
            if_gone = (rc_if != 0) or (tunnel_name.lower() not in sanitize_win_str(out_if or "").lower())
            if svc_gone and wg_gone and if_gone:
                return True
            time.sleep(interval)
        return False

    def wait_until_service_running_and_interface_ready(
        self,
        tunnel_name: str,
        max_wait_sec: float = 12.0,
        poll_interval_sec: float = 0.4,
    ) -> bool:
        """Pollt deterministisch via sc.exe + netsh, bis WireGuardTunnel$<name> Running und Wintun bereit ist."""
        if not is_windows():
            return True
        svc = f"WireGuardTunnel${tunnel_name}"
        interval = max(0.05, float(poll_interval_sec))
        max_attempts = max(1, int(max(0.5, float(max_wait_sec)) / interval) + 1)
        deadline = time.monotonic() + max(0.5, float(max_wait_sec))
        for _ in range(max_attempts):
            if time.monotonic() >= deadline:
                break
            rc_svc, out_svc, _ = run_cmd(["sc.exe", "query", svc], timeout=5)
            svc_running = (rc_svc == 0) and ("RUNNING" in sanitize_win_str(out_svc or "").upper())
            rc_if, out_if, _ = run_cmd(["netsh", "interface", "show", "interface", f"name={tunnel_name}"], timeout=5)
            if_ready = (rc_if == 0) and (tunnel_name.lower() in sanitize_win_str(out_if or "").lower())
            if svc_running and if_ready:
                return True
            time.sleep(interval)
        return False

    def verify_live_mtu_matches(
        self,
        tunnel_name: str,
        expected_mtu: int,
        check_ipv6: bool = True,
    ) -> Tuple[bool, Optional[int], Optional[int]]:
        """Liest Ist-MTU (IPv4 & optional IPv6) zurueck und prueft exakte Uebereinstimmung."""
        if not is_windows():
            return True, expected_mtu, (expected_mtu if check_ipv6 else None)
        v4 = self.engine.get_interface_mtu(tunnel_name, "IPv4")
        v6 = self.engine.get_interface_mtu(tunnel_name, "IPv6") if check_ipv6 else None
        v4_ok = (v4 == expected_mtu)
        v6_ok = (not check_ipv6) or (v6 is None) or (v6 == expected_mtu)
        return bool(v4_ok and v6_ok), v4, v6

    def sync_wireguard_config_and_mtu(
        self,
        ctx: ActiveTunnelContext,
        target_mtu: int,
        updated_conf_path: Optional[Path] = None,
        include_ipv6: bool = True,
        force_dpapi_reload: bool = False,
    ) -> Tuple[bool, str, Optional[int], Optional[int]]:
        """
        Spielt neue MTU + aktualisierte Config sofort live UND dauerhaft synchron in den
        offiziellen WireGuard-Dienst (.conf.dpapi) fuer exakt ctx.tunnel_name ein.
        """
        eng = self.engine
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1440, int(target_mtu)))
        tunnel_name = ctx.tunnel_name
        conf_for_install = updated_conf_path if (updated_conf_path and updated_conf_path.exists()) else ctx.conf_path
        wg_exe = eng.find_wireguard_exe()

        eng.intent_watchdog.set_intent(tunnel_name, UserIntent.MAINTENANCE)
        eng.coordinator.pause_watchdog()
        try:
            with eng.event_horizon.maintenance_lock(f"WireGuard-2-Ebenen-Sync ({tunnel_name})"):
                # Ebene 2 (dauerhafte Persistenz in offizieller .conf.dpapi via deterministischem Reload)
                need_official_reload = bool(
                    is_windows()
                    and is_admin()
                    and wg_exe
                    and wg_exe.exists()
                    and conf_for_install is not None
                    and conf_for_install.exists()
                    and not conf_for_install.name.lower().endswith(".dpapi")
                    and (force_dpapi_reload or updated_conf_path is not None)
                )
                if need_official_reload and wg_exe is not None and conf_for_install is not None:
                    eng.logger.info(
                        f"[WireGuardSync/{tunnel_name}] Deterministischer .conf.dpapi-Reload "
                        "(Uninstall -> Poll Gone -> Install -> Manual -> Verify)..."
                    )
                    run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=12)
                    gone = self.wait_until_service_and_interface_removed(tunnel_name, max_wait_sec=10.0)
                    if not gone:
                        eng.logger.warn(
                            f"[WireGuardSync/{tunnel_name}] Dienst/Interface nach 10s noch sichtbar – versuche sauberes Install-Sync."
                        )
                    rc_inst, out_inst, err_inst = run_cmd(
                        [str(wg_exe), "/installtunnelservice", str(conf_for_install)],
                        timeout=12,
                    )
                    inst_msg = sanitize_win_str(f"{err_inst or ''} {out_inst or ''}")
                    already_running = bool(
                        re.search(
                            r"already\s*(installed|exists|running)|bereits\s*(installiert|ausgeführt|aktiv)|AlreadyRunning",
                            inst_msg,
                            re.IGNORECASE,
                        )
                    )
                    if rc_inst != 0 and not already_running:
                        return False, f"WireGuard-Dienst-Reload fehlgeschlagen (rc={rc_inst}): {inst_msg}", None, None
                    self.wait_until_service_running_and_interface_ready(tunnel_name, max_wait_sec=12.0)
                    eng.ensure_tunnel_manual_startup(tunnel_name)

                # Ebene 1 (sofortiger Live-Hot-Apply IPv4 + IPv6 + Ruecklese-Verifikation)
                if is_windows() and is_admin():
                    ok_live, msg_live = eng.apply_live_interface_mtu(
                        tunnel_name,
                        safe_mtu,
                        include_ipv6=include_ipv6,
                    )
                    if not ok_live:
                        return False, msg_live, None, None
                    mtu_ok, v4_now, v6_now = self.verify_live_mtu_matches(
                        tunnel_name,
                        safe_mtu,
                        check_ipv6=include_ipv6,
                    )
                    ctx.live_mtu_v4 = v4_now
                    ctx.live_mtu_v6 = v6_now
                    ctx.config_mtu = safe_mtu
                    if not mtu_ok:
                        return (
                            False,
                            f"Live-MTU-Verifikation fehlgeschlagen für '{tunnel_name}' (Soll={safe_mtu}, Ist IPv4={v4_now}, IPv6={v6_now}).",
                            v4_now,
                            v6_now,
                        )
                    return (
                        True,
                        f"2-Ebenen-Sync OK für '{tunnel_name}': Live-MTU IPv4={v4_now} B"
                        + (f", IPv6={v6_now} B" if v6_now is not None else "")
                        + (" + offizielles .conf.dpapi synchronisiert." if need_official_reload else " (Live-Hot-Apply)."),
                        v4_now,
                        v6_now,
                    )
                ctx.config_mtu = safe_mtu
                return True, f"Config-MTU {safe_mtu} B für '{tunnel_name}' synchronisiert.", safe_mtu, (safe_mtu if include_ipv6 else None)
        finally:
            eng.coordinator.resume_watchdog()


class Phase1SystemReader:
    """Phase 1: Vollstaendiges, rein lesendes System-Auslesen (0 Schreibzugriffe, null-byte-bereinigt)."""

    def __init__(self, engine: "NetMaxEngine", vault: BaselineVault) -> None:
        self.engine = engine
        self.vault = vault

    def read_full_system_state(
        self,
        capture_baseline: bool = True,
        operation_name: str = "symbiont_phase1",
        extra_wg_confs: Optional[Sequence[Path]] = None,
    ) -> Phase1DiscoverySnapshot:
        eng = self.engine
        eng.logger.info("[Phase 1/4] Rein lesendes System-Auslesen (0 Schreibzugriffe, null-byte-bereinigt)...")
        admin_ok = bool(is_admin())
        adapters = eng._scan_adapters_readonly()
        primary_nic = eng.detect_physical_nic()
        tunnels = eng.discover_tunnels()
        live_dumps: Dict[str, Dict[str, Any]] = {}
        for t in tunnels:
            if is_tunnel_active(t):
                dump = eng.read_live_wg_dump(t.name)
                if dump:
                    live_dumps[t.name] = dump

        port_conflict = False
        port_detail = "Port 53 frei"
        try:
            from event_horizon_dns import check_port_conflict as eh_check_port
            port_conflict, port_detail = eh_check_port(
                "127.0.0.1",
                53,
                run_ps_fn=run_powershell if is_windows() else None,
            )
        except Exception:
            pass

        snap_path: Optional[Path] = None
        ps1_path: Optional[Path] = None
        if capture_baseline and (not is_windows() or admin_ok):
            snap_path, ps1_path = self.vault.capture_clean_baseline(
                operation_name=operation_name,
                extra_wg_confs=extra_wg_confs,
            )

        return Phase1DiscoverySnapshot(
            is_admin=admin_ok,
            primary_nic=primary_nic,
            adapters=adapters,
            tunnels=tunnels,
            live_dumps=live_dumps,
            port_53_conflict=bool(port_conflict),
            port_53_detail=sanitize_win_str(port_detail or ""),
            baseline_snapshot_path=snap_path,
            emergency_script_path=ps1_path,
            captured_at=datetime.datetime.now().isoformat(timespec="seconds"),
        )


class Phase2ScientificAnalyzer:
    """Phase 2: Wissenschaftliche Analyse & Konfliktpruefung (Pure Analysis – 0 Writes)."""

    def __init__(self, engine: "NetMaxEngine", wg_ctrl: WireGuardController) -> None:
        self.engine = engine
        self.wg_ctrl = wg_ctrl

    def analyze(
        self,
        discovery: Phase1DiscoverySnapshot,
        target_tunnel_name: str = "",
        conf_path: Optional[Path] = None,
    ) -> Phase2AnalysisPlan:
        eng = self.engine
        eng.logger.info("[Phase 2/4] Wissenschaftliche Analyse & Konfliktprüfung (0 Schreibzugriffe)...")
        local_gw = sanitize_win_str((discovery.primary_nic or {}).get("Gateway") or eng.state.nic_gateway or "")
        if not local_gw:
            local_gw = sanitize_win_str(eng.detect_default_gateway() or "")

        chosen_name = sanitize_win_str(target_tunnel_name)
        if not chosen_name and conf_path is not None:
            chosen_name = conf_path.stem
        if not chosen_name:
            sel = eng.get_selected_tunnel(exclude_isolated=True)
            chosen_name = sel.name if sel else ""

        ctx = self.wg_ctrl.build_context(chosen_name, tunnels=discovery.tunnels, conf_path_override=conf_path) if chosen_name else None
        matched_tunnel = next((t for t in discovery.tunnels if ctx and t.name.casefold() == ctx.tunnel_name.casefold()), None)

        blockers: List[str] = []
        dns_issues: List[str] = []
        nat_loopback = False

        report: Optional[ScientificAnalysisReport] = None
        if matched_tunnel is not None or (conf_path is not None and conf_path.exists()):
            report = eng.analyze_wireguard_config(
                conf_path=conf_path if conf_path is not None else (ctx.conf_path if ctx else None),
                tunnel=matched_tunnel,
                force_ipv6_reserve=bool(eng.config.get("scientific_ipv6_reserve", True)),
            )

        config_valid = bool(report.config_valid) if report is not None else True
        if report is not None and not report.config_valid:
            err_txt = report.config_validation_error or "Server-/Ungültige Config erkannt – keine Änderung."
            blockers.append(err_txt)
            if ctx is not None:
                eng.intent_watchdog.mark_isolated_once(ctx.tunnel_name, err_txt)

        if matched_tunnel is not None:
            is_loopback_home, loopback_reason = eng.check_home_lan_self_loopback(matched_tunnel)
            if is_loopback_home:
                nat_loopback = True
                blockers.append(loopback_reason)
                eng.intent_watchdog.mark_home_loopback_blocked(matched_tunnel.name, loopback_reason)
            else:
                skip_info = eng._get_watchdog_reconnect_skip_reason(matched_tunnel)
                if skip_info and "nat-loopback" in skip_info[1].lower():
                    nat_loopback = True
                    blockers.append(skip_info[1])

        if report is not None and report.dns_checks:
            for dc in report.dns_checks:
                if not dc.reachable:
                    dns_issues.append(f"{dc.server}: {dc.note}")
        if report is not None and report.config_model is not None and report.config_model.dns_servers:
            numeric_dns = []
            non_numeric_dns = []
            for entry in report.config_model.dns_servers:
                try:
                    ipaddress.ip_address(entry.strip())
                    numeric_dns.append(entry.strip())
                except ValueError:
                    non_numeric_dns.append(entry.strip())
            if non_numeric_dns and not numeric_dns:
                dns_issues.append(
                    f"Nicht-numerischer DNS-Eintrag ohne Server-IP ({', '.join(non_numeric_dns)})"
                )

        rec_mtu = int(report.recommended_mtu) if report is not None else eng.get_target_mtu()
        rec_ka = int(report.recommended_keepalive) if report is not None else OPTIMAL_KEEPALIVE_SEC

        has_changes = False
        if report is not None and config_valid and not blockers:
            if report.conf_path and report.conf_path.exists() and not report.is_dpapi_only and report.raw_optimized_conf:
                cur_txt = report.conf_path.read_text(encoding="utf-8", errors="replace").strip()
                if cur_txt != report.raw_optimized_conf.strip():
                    has_changes = True
            if ctx is not None and ctx.live_mtu_v4 is not None and ctx.live_mtu_v4 != rec_mtu:
                has_changes = True
            if ctx is not None and ctx.live_mtu_v6 is not None and ctx.live_mtu_v6 != rec_mtu:
                has_changes = True

        summary = (
            f"Blocker erkannt ({'; '.join(blockers)}) – keine Änderung."
            if blockers
            else (
                f"Änderungsplan bereit: Ziel-MTU={rec_mtu} B, Keepalive={rec_ka}s"
                if has_changes
                else f"Kein Optimierungsbedarf – Konfiguration & MTU ({rec_mtu} B) bereits optimal."
            )
        )
        return Phase2AnalysisPlan(
            target_ctx=ctx,
            report=report,
            config_valid=config_valid,
            nat_loopback_detected=nat_loopback,
            dns_issues=dns_issues,
            blockers=blockers,
            has_changes=has_changes,
            recommended_mtu=rec_mtu,
            recommended_keepalive=rec_ka,
            summary=summary,
        )


class Phase3StagingAndPreflight:
    """Phase 3: Isoliertes Fixen, Staging (.conf.tmp) & Pre-Flight-Pruefung vor jedem Live-Write."""

    def __init__(self, engine: "NetMaxEngine", vault: BaselineVault) -> None:
        self.engine = engine
        self.vault = vault

    def prepare_staging(
        self,
        discovery: Phase1DiscoverySnapshot,
        plan: Phase2AnalysisPlan,
        check_event_horizon: bool = False,
    ) -> Phase3StagingPackage:
        eng = self.engine
        eng.logger.info("[Phase 3/4] Isoliertes Staging & Pre-Flight-Prüfung (vor Live-Überschreibung)...")
        pkg = Phase3StagingPackage(
            plan=plan,
            baseline_snapshot_path=discovery.baseline_snapshot_path or self.vault.latest_snapshot_path,
            emergency_script_path=discovery.emergency_script_path or self.vault.latest_emergency_ps1,
        )
        if plan.blockers or not plan.config_valid:
            pkg.ready = False
            pkg.error = "; ".join(plan.blockers) or "Konfiguration ungültig."
            return pkg

        # 1) Isoliertes Config-Staging (.tmp) + vollstaendige Syntax- & Client-Validierung
        rep = plan.report
        if rep is not None and rep.conf_path and rep.conf_path.exists() and not rep.is_dpapi_only and rep.raw_optimized_conf:
            local_gw = sanitize_win_str((discovery.primary_nic or {}).get("Gateway") or eng.state.nic_gateway or "")
            valid_staged, reason_staged = validate_client_config(rep.raw_optimized_conf, local_gateway=local_gw or None)
            if not valid_staged:
                pkg.ready = False
                pkg.error = f"Staging-Validierung fehlgeschlagen: {reason_staged}"
                return pkg
            parsed_staged = parse_wg_conf_full(rep.raw_optimized_conf, rep.conf_path)
            if parsed_staged.mtu is None or parsed_staged.mtu < WG_MTU_MIN_FLOOR:
                pkg.ready = False
                pkg.error = f"Staging-MTU ungültig ({parsed_staged.mtu} B < {WG_MTU_MIN_FLOOR} B)."
                return pkg
            staged_tmp = rep.conf_path.with_name(f"{rep.conf_path.name}.symbiont.tmp")
            atomic_write_text(staged_tmp, rep.raw_optimized_conf)
            pkg.staged_conf_path = staged_tmp
            pkg.staged_conf_text = rep.raw_optimized_conf

        # 2) Isolierter Event-Horizon-Pre-Flight (ohne Adapter-Umstellung!)
        if check_event_horizon:
            if discovery.port_53_conflict:
                pkg.dns_preflight_ok = False
                pkg.dns_preflight_detail = f"Port-53-Konflikt ({discovery.port_53_detail}) – Windows-Adapter bleiben unberührt."
            else:
                chain_ok, stage, detail = eng.event_horizon.upstream.probe_upstream_chain("example.com", timeout=2.5)
                pkg.dns_preflight_ok = bool(chain_ok)
                pkg.dns_preflight_detail = f"Pre-Flight ({stage}): {detail}"

        pkg.ready = True
        return pkg


class Phase4AtomicApplier:
    """Phase 4: Atomares Ueberschreiben, 2-Ebenen-WireGuard-Sync & striktes Post-Apply-Gate mit Auto-Rollback."""

    def __init__(self, engine: "NetMaxEngine", wg_ctrl: WireGuardController) -> None:
        self.engine = engine
        self.wg_ctrl = wg_ctrl

    def apply_and_verify(
        self,
        staging: Phase3StagingPackage,
        verify_connectivity: bool = True,
    ) -> Phase4ApplyReport:
        eng = self.engine
        plan = staging.plan
        ctx = plan.target_ctx
        tunnel_name = ctx.tunnel_name if ctx else ""

        if plan.blockers or not plan.config_valid:
            return Phase4ApplyReport(ok=False, status="blocked", tunnel_name=tunnel_name, summary=plan.summary)
        if not plan.has_changes:
            return Phase4ApplyReport(ok=True, status="no_changes", tunnel_name=tunnel_name, summary=plan.summary)
        if not staging.ready:
            return Phase4ApplyReport(ok=False, status="failed", tunnel_name=tunnel_name, summary=staging.error)

        eng.logger.info(f"[Phase 4/4] Atomares Einspielen & Post-Apply-Gate für '{tunnel_name or 'Profil'}'...")
        rep = plan.report
        orig_conf_bytes: Optional[bytes] = None
        conf_target: Optional[Path] = rep.conf_path if (rep and rep.conf_path) else None

        try:
            # 1) Atomares Ueberschreiben der Ziel-.conf aus validiertem Staging (.tmp -> live, inkl. .bak)
            if staging.staged_conf_path is not None and conf_target is not None and conf_target.exists():
                orig_conf_bytes = conf_target.read_bytes()
                bak_path = conf_target.with_name(f"{conf_target.name}.bak")
                if not bak_path.exists():
                    shutil.copy2(conf_target, bak_path)
                os.replace(staging.staged_conf_path, conf_target)
                eng.logger.ok(f"[Phase 4/4] Validierte Staging-Config atomar übernommen ({conf_target.name}).")

            eng.config.set("target_mtu", plan.recommended_mtu)
            eng.config.set("mtu_optimize_1360", True)

            # 2) Sofortige 2-Ebenen-Synchronisation in aktuellen WireGuard (Live + .conf.dpapi)
            v4_applied: Optional[int] = plan.recommended_mtu
            v6_applied: Optional[int] = None
            mtu_verified = True
            if ctx is not None:
                use_v6 = bool(
                    eng.config.get("scientific_ipv6_reserve", True)
                    or (rep and rep.config_model and rep.config_model.has_ipv6_inside)
                )
                ok_sync, msg_sync, v4_applied, v6_applied = self.wg_ctrl.sync_wireguard_config_and_mtu(
                    ctx=ctx,
                    target_mtu=plan.recommended_mtu,
                    updated_conf_path=conf_target if orig_conf_bytes is not None else None,
                    include_ipv6=use_v6,
                    force_dpapi_reload=(orig_conf_bytes is not None),
                )
                mtu_verified = bool(ok_sync)
                if not ok_sync:
                    raise RuntimeError(msg_sync)
                eng.logger.ok(f"[Phase 4/4] {msg_sync}")

            # 3) Striktes Post-Apply-Konnektivitaets-Gate (Fail-Closed + Quarantaene bei TUNNEL_KEIN_INTERNET)
            conn_ok = True
            if verify_connectivity and ctx is not None and is_windows():
                conn_ok = eng.verify_tunnel_connectivity(ctx.tunnel_name)
                if not conn_ok:
                    if eng.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
                        eng.quarantine_and_rollback_dead_tunnel(
                            ctx.tunnel_name,
                            reason="Phase-4 Post-Apply-Gate [TUNNEL_KEIN_INTERNET]",
                        )
                    raise RuntimeError(
                        f"Post-Apply-Konnektivitäts-Gate fehlgeschlagen für '{ctx.tunnel_name}' "
                        f"({eng.state.last_connectivity_diagnosis or 'keine Nutzdaten'})."
                    )

            if ctx is not None:
                eng.intent_watchdog.mark_verified_online(ctx.tunnel_name)
            return Phase4ApplyReport(
                ok=True,
                status="verified",
                tunnel_name=tunnel_name,
                applied_mtu_v4=v4_applied,
                applied_mtu_v6=v6_applied,
                mtu_verified=mtu_verified,
                connectivity_verified=conn_ok,
                rolled_back=False,
                summary=f"Phase 4 verifiziert ({tunnel_name}, MTU={v4_applied} B).",
            )
        except Exception as exc:
            eng.logger.error(f"[Phase 4/4] Fehler/Gate-Abbruch ({exc}) -> starte sofortiges Safe-Rollback...")
            # Sofortiges atomares Rueckrollen der .conf & Baseline-Snapshot
            if orig_conf_bytes is not None and conf_target is not None:
                try:
                    tmp_rb = conf_target.with_name(f"{conf_target.name}.rb.tmp")
                    tmp_rb.write_bytes(orig_conf_bytes)
                    os.replace(tmp_rb, conf_target)
                except Exception:
                    pass
            if staging.baseline_snapshot_path is not None and staging.baseline_snapshot_path.exists():
                try:
                    inactive_names = [t.name for t in eng.discover_tunnels() if not is_tunnel_active(t)]
                    eng.tx_rollback.rollback_from_snapshot(
                        snapshot_path=staging.baseline_snapshot_path,
                        inactive_tunnel_names=inactive_names,
                    )
                except Exception:
                    pass
            if ctx is not None and not eng.intent_watchdog.is_quarantined_for_network(
                ctx.tunnel_name, (eng.coordinator.last_fingerprint_id or "").strip()
            )[0]:
                eng.intent_watchdog.set_intent(ctx.tunnel_name, UserIntent.RUNNING_DEGRADED)
            return Phase4ApplyReport(
                ok=False,
                status="rolled_back",
                tunnel_name=tunnel_name,
                mtu_verified=False,
                connectivity_verified=False,
                rolled_back=True,
                summary=f"Phase 4 fehlgeschlagen ({exc}) – Safe-Rollback auf Phase-1-Baseline ausgeführt.",
            )
        finally:
            if staging.staged_conf_path is not None and staging.staged_conf_path.exists():
                try:
                    staging.staged_conf_path.unlink()
                except OSError:
                    pass


class SymbiontCoordinator:
    """
    Oberster 4-Phasen-Symbiont-Koordinator:
      Phase 1 (Read-Only) -> Phase 2 (Analyse) -> Phase 3 (Staging & Pre-Flight) -> Phase 4 (Atomic Apply & Gate).
    """

    def __init__(self, engine: "NetMaxEngine") -> None:
        self.engine = engine
        self.baseline_vault = BaselineVault(engine)
        self.wg_controller = WireGuardController(engine)
        self.intent_watchdog = IntentWatchdog()
        self.phase1_reader = Phase1SystemReader(engine, self.baseline_vault)
        self.phase2_analyzer = Phase2ScientificAnalyzer(engine, self.wg_controller)
        self.phase3_staging = Phase3StagingAndPreflight(engine, self.baseline_vault)
        self.phase4_applier = Phase4AtomicApplier(engine, self.wg_controller)
        self.active_tunnel_ctx: Optional[ActiveTunnelContext] = None

    def execute_four_phase_cycle(
        self,
        target_tunnel_name: str = "",
        conf_path: Optional[Path] = None,
        check_event_horizon: bool = False,
        verify_connectivity: bool = True,
    ) -> Phase4ApplyReport:
        """Fuehrt die unumstoessliche 4-Phasen-Symbiont-Kette deterministisch aus."""
        # Phase 1: Read-Only Discovery (blockiert keine UI)
        discovery = self.phase1_reader.read_full_system_state(
            capture_baseline=True,
            operation_name="symbiont_4phase",
            extra_wg_confs=[conf_path] if conf_path is not None else None,
        )
        # Phase 2: Pure Analysis (0 Writes)
        plan = self.phase2_analyzer.analyze(
            discovery=discovery,
            target_tunnel_name=target_tunnel_name,
            conf_path=conf_path,
        )
        self.active_tunnel_ctx = plan.target_ctx
        if plan.blockers or not plan.config_valid:
            return Phase4ApplyReport(
                ok=False,
                status="blocked",
                tunnel_name=plan.target_ctx.tunnel_name if plan.target_ctx else target_tunnel_name,
                summary=plan.summary,
            )
        if not plan.has_changes:
            return Phase4ApplyReport(
                ok=True,
                status="no_changes",
                tunnel_name=plan.target_ctx.tunnel_name if plan.target_ctx else target_tunnel_name,
                applied_mtu_v4=plan.recommended_mtu,
                mtu_verified=True,
                connectivity_verified=True,
                summary=plan.summary,
            )
        # Phase 3: Isoliertes Staging & Pre-Flight
        staging = self.phase3_staging.prepare_staging(
            discovery=discovery,
            plan=plan,
            check_event_horizon=check_event_horizon,
        )
        if not staging.ready:
            return Phase4ApplyReport(
                ok=False,
                status="failed",
                tunnel_name=plan.target_ctx.tunnel_name if plan.target_ctx else target_tunnel_name,
                summary=staging.error,
            )
        # Phase 4: Serialisiertes atomares Einspielen + Post-Apply-Gate
        with self.engine.op_lock.acquire_nonblocking("symbiont_phase4") as acquired:
            if not acquired:
                return Phase4ApplyReport(
                    ok=False,
                    status="failed",
                    tunnel_name=plan.target_ctx.tunnel_name if plan.target_ctx else target_tunnel_name,
                    summary=self.engine.op_lock.format_busy_message("Schreib-Transaktion"),
                )
            return self.phase4_applier.apply_and_verify(
                staging=staging,
                verify_connectivity=verify_connectivity,
            )


# ==============================================================================
# ZENTRALER SYSTEM COORDINATOR (STRIKTE 8-SCHRITT-PIPELINE, SCHRITTE 0-8)
# ==============================================================================


class TunnelPlanAction(Enum):
    """Deterministische Ziel-Aktion des Schritt-2 ExecutionPlan fuer WireGuard."""

    ALLOW_START = "ALLOW_START"
    SKIP_HOME_LOOPBACK = "SKIP_HOME_LOOPBACK"
    INVALID_CONFIG = "INVALID_CONFIG"
    NO_TUNNEL = "NO_TUNNEL"


class WireGuardUiState(Enum):
    """Eindeutige Single-Source-of-Truth-Zustandsmaschine fuer die UI (inkl. Teil-Erfolg bei EH Fail-Open)."""

    ACTIVE_ONLINE = "AKTIV & ONLINE"
    PARTIAL_VPN_ONLINE_EH_FAILOPEN = "TEIL-ERFOLG (VPN AKTIV & ONLINE | Event Horizon: Fail-Open / System-DNS)"
    ACTIVE_NO_HANDSHAKE = "AKTIV (KEIN HANDSHAKE / PRÜFEN)"
    PAUSED_HOME_SHIELD = "PAUSIERT (HEIMNETZ-SCHUTZ)"
    STOPPED_AUTO_ROLLBACK = "GESTOPPT (AUTO-ROLLBACK: KEIN INTERNET IM TUNNEL)"
    INACTIVE_MANUAL = "INAKTIV (MANUELL GESTOPPT)"


def reason_for_ui_state(ui_state: WireGuardUiState) -> str:
    """Bildet WireGuardUiState eindeutig auf wg_state_reason ab."""
    if ui_state in (WireGuardUiState.ACTIVE_ONLINE, WireGuardUiState.PARTIAL_VPN_ONLINE_EH_FAILOPEN):
        return "VERIFIED_ONLINE"
    if ui_state == WireGuardUiState.PAUSED_HOME_SHIELD:
        return "HOME_LOOPBACK_PAUSED"
    if ui_state == WireGuardUiState.STOPPED_AUTO_ROLLBACK:
        return "AUTO_ROLLBACK_NO_INTERNET"
    if ui_state == WireGuardUiState.INACTIVE_MANUAL:
        return "USER_STOPPED"
    return ""


def resolve_wireguard_ui_status(
    tunnel: Optional[TunnelInfo],
    intent_watchdog: Optional[IntentWatchdog] = None,
    network_fingerprint: str = "",
    handshake_age_sec: Optional[int] = None,
    live_mtu: Optional[int] = None,
    connectivity_diagnosis: str = "",
    ping_ok: Optional[bool] = None,
    wg_state_reason: str = "",
) -> Tuple[str, str, WireGuardUiState]:
    """
    Liefert den eindeutigen 5-Zustands-UI-Status (Label, Ampel-Severity 'OK'|'WARN'|'ERR'|'IDLE', Enum):
      1. AKTIV & ONLINE (MTU: <wert> B)
      2. AKTIV (KEIN HANDSHAKE / PRÜFEN)
      3. PAUSIERT (HEIMNETZ-SCHUTZ)
      4. GESTOPPT (AUTO-ROLLBACK: KEIN INTERNET IM TUNNEL)
      5. INAKTIV (MANUELL GESTOPPT)
    """
    t_name = tunnel.name if tunnel is not None else ""
    norm_reason = (wg_state_reason or "").strip().upper()
    if tunnel is not None and is_tunnel_active(tunnel):
        eff_mtu = live_mtu if live_mtu is not None else (tunnel.live_mtu or tunnel.mtu)
        is_online = (
            connectivity_diagnosis == "VERIFIED"
            or (
                connectivity_diagnosis != "TUNNEL_KEIN_INTERNET"
                and handshake_age_sec is not None
                and handshake_age_sec <= 180
                and ping_ok is not False
            )
            or (
                connectivity_diagnosis == ""
                and handshake_age_sec is None
                and ping_ok is True
            )
        )
        if is_online:
            label = f"AKTIV & ONLINE (MTU: {eff_mtu} B)" if eff_mtu else "AKTIV & ONLINE"
            return label, "OK", WireGuardUiState.ACTIVE_ONLINE
        return (
            WireGuardUiState.ACTIVE_NO_HANDSHAKE.value,
            "WARN",
            WireGuardUiState.ACTIVE_NO_HANDSHAKE,
        )

    # Tunnel ist nicht aktiv -> Stopp-Ursache strikt trennen (Auto-Rollback & Heimnetz-Schutz haben Vorrang vor pauschalem 'MANUELL GESTOPPT')
    if intent_watchdog is not None and t_name:
        intent = intent_watchdog.get_intent(t_name)
        if intent == UserIntent.QUARANTINED_NO_INTERNET:
            return (
                WireGuardUiState.STOPPED_AUTO_ROLLBACK.value,
                "ERR",
                WireGuardUiState.STOPPED_AUTO_ROLLBACK,
            )
        if intent == UserIntent.BLOCKED_HOME_LOOPBACK:
            return (
                WireGuardUiState.PAUSED_HOME_SHIELD.value,
                "WARN",
                WireGuardUiState.PAUSED_HOME_SHIELD,
            )
        if intent == UserIntent.USER_STOPPED:
            return (
                WireGuardUiState.INACTIVE_MANUAL.value,
                "IDLE",
                WireGuardUiState.INACTIVE_MANUAL,
            )
        is_quar, _ = intent_watchdog.is_quarantined_for_network(t_name, network_fingerprint)
        if is_quar:
            return (
                WireGuardUiState.STOPPED_AUTO_ROLLBACK.value,
                "ERR",
                WireGuardUiState.STOPPED_AUTO_ROLLBACK,
            )
        is_home_blk, _ = intent_watchdog.is_home_loopback_blocked(t_name, network_fingerprint)
        if is_home_blk:
            return (
                WireGuardUiState.PAUSED_HOME_SHIELD.value,
                "WARN",
                WireGuardUiState.PAUSED_HOME_SHIELD,
            )

    if norm_reason == "AUTO_ROLLBACK_NO_INTERNET":
        return (
            WireGuardUiState.STOPPED_AUTO_ROLLBACK.value,
            "ERR",
            WireGuardUiState.STOPPED_AUTO_ROLLBACK,
        )
    if norm_reason == "HOME_LOOPBACK_PAUSED":
        return (
            WireGuardUiState.PAUSED_HOME_SHIELD.value,
            "WARN",
            WireGuardUiState.PAUSED_HOME_SHIELD,
        )
    if norm_reason == "USER_STOPPED":
        return (
            WireGuardUiState.INACTIVE_MANUAL.value,
            "IDLE",
            WireGuardUiState.INACTIVE_MANUAL,
        )

    if connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
        return (
            WireGuardUiState.STOPPED_AUTO_ROLLBACK.value,
            "ERR",
            WireGuardUiState.STOPPED_AUTO_ROLLBACK,
        )

    return (
        WireGuardUiState.INACTIVE_MANUAL.value,
        "IDLE",
        WireGuardUiState.INACTIVE_MANUAL,
    )


@dataclass
class SystemContext:
    """Zentrales unveraenderliches Zustands-Objekt, das durch alle Schritte 0-8 gereicht wird."""

    trigger_source: str = "ui"
    is_admin_mode: bool = False
    read_only_mode: bool = False
    healed_stale_loopback_dns: bool = False
    primary_nic: Optional[Dict[str, Any]] = None
    physical_medium: str = "Ethernet (LAN)"
    nic_name: str = ""
    nic_description: str = ""
    nic_speed: str = "—"
    gateway_ip: str = ""
    gateway_mac: str = ""
    public_ipv4: str = ""
    local_ipv6_addresses: List[str] = field(default_factory=list)
    physical_dns_servers: List[str] = field(default_factory=list)
    active_dns: str = "Auto"
    all_tunnels: List[TunnelInfo] = field(default_factory=list)
    isolated_tunnels: List[str] = field(default_factory=list)
    target_tunnel: Optional[TunnelInfo] = None
    tunnel_name: str = ""
    network_fingerprint: str = ""
    fp_meta: Dict[str, Any] = field(default_factory=dict)
    underlay_pmtu: Optional[int] = None
    measured_target_mtu: Optional[int] = None
    live_tunnel_mtu: Optional[int] = None
    home_loopback_blocked: bool = False
    home_loopback_reason: str = ""
    quarantined: bool = False
    rollback_done: bool = False
    snapshot_path: Optional[Path] = None
    tcp_ok: Optional[bool] = None
    tcp_latency_ms: Optional[int] = None
    dns_ok: Optional[bool] = None
    lan_internet_ok: Optional[bool] = None
    lan_latency_ms: Optional[int] = None
    tunnel_internet_ok: Optional[bool] = None
    tunnel_latency_ms: Optional[int] = None
    dns_mode: str = "system_dns"
    event_horizon_active: bool = False
    event_horizon_adapter_label: str = ""
    service_status: str = "Stopped"
    wireguard_ui_state: WireGuardUiState = WireGuardUiState.INACTIVE_MANUAL
    wireguard_status_label: str = WireGuardUiState.INACTIVE_MANUAL.value
    summary_lines: List[str] = field(default_factory=list)


@dataclass
class ExecutionPlan:
    """Transparenter Ausfuehrungsplan aus Schritt 2 (vor jeglichem Schreibvorgang)."""

    target_mtu: int = WG_MTU_CABLE_DEFAULT
    underlay_pmtu: Optional[int] = None
    tunnel_action: TunnelPlanAction = TunnelPlanAction.NO_TUNNEL
    tunnel_name: str = ""
    start_event_horizon: bool = True
    has_changes: bool = True
    config_warnings: List[str] = field(default_factory=list)
    reason: str = ""


@dataclass
class PipelineResult:
    ok: bool
    status: str  # "verified" | "gateway_aborted" | "failed" | "rolled_back" | "busy" | "read_only"
    phase_reached: int = 0
    step_reached: int = 0
    fingerprint_id: str = ""
    snapshot_path: Optional[Path] = None
    dns_mode: str = ""
    tunnel_name: str = ""
    effective_mtu: Optional[int] = None
    summary: str = ""
    context: Optional[SystemContext] = None
    plan: Optional[ExecutionPlan] = None
    summary_lines: List[str] = field(default_factory=list)


class SystemCoordinator:
    """
    Zentraler Symbiont-Koordinator fuer die deterministische 8-Schritt-Pipeline (Schritte 0-8):
      Schritt 0: Isolation, exklusives Lock, Pause fuer Watchdog/Auto-MTU/Background-Polling, Admin-Check
      Schritt 1: Physisches System lesen (0.0.0.0/0 Layer-2 Uplink), Altlasten (127.0.0.1) heilen, Gate 1
      Schritt 2: Rein lesende wissenschaftliche Analyse (Underlay-PMTUD, Config-Validierung, Heimnetz-Check) -> ExecutionPlan
      Schritt 3: Atomarer Pre-Flight SHA-256 Snapshot (nur bei sauberen Ausgangszustaenden & Aenderungen)
      Schritt 4: Voraussetzungen & Staging (Firewall vor WG, kein NIC-Reset, kein Placebo-Power-Tweak)
      Schritt 5: Atomares WireGuard-Apply + sofortige Live-MTU-Synchronisierung & DPAPI-MTU-Persistenz
      Schritt 6: Harter Konnektivitaets-Gate (Service, Handshake, Route, TCP:443, DNS -> Auto-Rollback bei totem Tunnel)
      Schritt 7: Event Horizon DNS strikt NACH stabilem Transport (Pre-Flight-Gate + Fail-Open)
      Schritt 8: 5-Zustands-UI-SSoT-Sync, kontrollierte Watcher-Freigabe & exakte 4-Zeilen-[ERGEBNIS]-Ausgabe.
    """

    def __init__(self, engine: "NetMaxEngine") -> None:
        self.engine = engine
        self._meta_lock = threading.RLock()
        self._watchdog_pause_depth: int = 0
        self._polling_pause_depth: int = 0
        self.active_snapshot_path: Optional[Path] = None
        self.current_phase: int = -1
        self.current_step: int = -1
        self.last_fingerprint_id: str = ""
        self.isolated_tunnels: Set[str] = set()
        self.last_context: Optional[SystemContext] = None
        self.last_plan: Optional[ExecutionPlan] = None

    def pause_watchdog(self) -> None:
        with self._meta_lock:
            self._watchdog_pause_depth += 1

    def resume_watchdog(self) -> None:
        with self._meta_lock:
            if self._watchdog_pause_depth > 0:
                self._watchdog_pause_depth -= 1

    def is_watchdog_paused(self) -> bool:
        with self._meta_lock:
            return self._watchdog_pause_depth > 0

    def pause_background_polling(self) -> None:
        with self._meta_lock:
            self._polling_pause_depth += 1

    def resume_background_polling(self) -> None:
        with self._meta_lock:
            if self._polling_pause_depth > 0:
                self._polling_pause_depth -= 1

    def is_background_polling_paused(self) -> bool:
        with self._meta_lock:
            return self._polling_pause_depth > 0

    def pause_all_background_workers(self) -> None:
        """Pausiert Watchdog, Auto-MTU-Timer und Hintergrund-Polling atomar (Schritt 0)."""
        self.pause_watchdog()
        self.pause_background_polling()
        try:
            self.engine.auto_mtu.pause()
        except Exception:
            pass

    def resume_all_background_workers(self) -> None:
        """Gibt Watchdog, Auto-MTU-Timer und Hintergrund-Polling kontrolliert frei (Schritt 8)."""
        try:
            self.engine.auto_mtu.resume()
        except Exception:
            pass
        self.resume_background_polling()
        self.resume_watchdog()

    def is_tunnel_isolated(self, tunnel_name: str) -> bool:
        clean = (tunnel_name or "").strip().casefold()
        with self._meta_lock:
            return bool(clean and clean in self.isolated_tunnels)

    def format_result_summary(self, ctx: SystemContext) -> List[str]:
        """Erzeugt exakt die verbindliche 4-Zeilen-[ERGEBNIS]-Zusammenfassung (Schritt 8, FIX 3)."""
        desc = ctx.nic_description or ctx.nic_name or "Unbekannt"
        speed = ctx.nic_speed or "—"
        gw = ctx.gateway_ip or "—"
        pmtu_str = f"{ctx.underlay_pmtu} B" if ctx.underlay_pmtu else "N/A"
        target_str = f"{ctx.measured_target_mtu} B" if ctx.measured_target_mtu else f"{self.engine.get_target_mtu(ctx.tunnel_name)} B"
        live_str = f"{ctx.live_tunnel_mtu} B" if ctx.live_tunnel_mtu else "N/A"
        tunnel_lbl = ctx.tunnel_name or "Kein Tunnel"
        svc_lbl = ctx.service_status or "Stopped"

        if ctx.lan_internet_ok is True:
            lan_lbl = f"OK ({ctx.lan_latency_ms} ms)" if ctx.lan_latency_ms is not None else "OK"
        elif ctx.lan_internet_ok is False:
            lan_lbl = "FEHLER"
        elif ctx.tcp_ok is True and ctx.dns_ok is True and svc_lbl != "Running":
            lan_lbl = f"OK ({ctx.tcp_latency_ms} ms)" if ctx.tcp_latency_ms is not None else "OK"
        elif ctx.tcp_ok is False and svc_lbl != "Running":
            lan_lbl = "FEHLER"
        else:
            lan_lbl = "N/A"

        if ctx.tunnel_internet_ok is True:
            tun_lbl = f"OK ({ctx.tunnel_latency_ms} ms)" if ctx.tunnel_latency_ms is not None else "OK"
        elif ctx.tunnel_internet_ok is False:
            tun_lbl = "FEHLER"
        else:
            tun_lbl = "N/A"

        if ctx.event_horizon_active:
            eh_scope = (ctx.event_horizon_adapter_label or ctx.nic_name or "Ethernet").strip()
            eh_lbl = f"Aktiv ({eh_scope})" if eh_scope else "Aktiv"
        elif ctx.dns_mode == "fail_open_system_dns":
            eh_lbl = "Fail-Open / System-DNS"
        else:
            eh_lbl = "Inaktiv"

        return [
            f"[ERGEBNIS] Physischer Uplink : {ctx.physical_medium} ({desc} @ {speed}) | GW: {gw}",
            f"[ERGEBNIS] Gemessene MTU     : WAN-PMTU {pmtu_str} -> Ziel-MTU {target_str} | Live-MTU im Tunnel: {live_str}",
            f"[ERGEBNIS] WireGuard-Status  : {ctx.wireguard_status_label} | Dienst: {svc_lbl} | Tunnel: {tunnel_lbl}",
            f"[ERGEBNIS] Internet-Check    : LAN-Internet={lan_lbl} | Tunnel-Internet={tun_lbl} | Event Horizon: {eh_lbl}",
        ]

    def _run_final_live_internet_check(self, ctx: SystemContext, tunnel_active_and_verified: bool) -> None:
        """
        FIX 3: Fuehrt in Schritt 8 immer einen kurzen finalen Live-Check (Timeout 2 s) gegen den
        tatsaechlichen Endzustand aus, damit [ERGEBNIS] niemals alte Fehlerwerte aus einem bereits
        zurueckgerollten Tunnel meldet.
        """
        eng = self.engine
        try:
            fin_tcp, fin_lat, fin_dns, _detail = eng._probe_live_internet_with_latency(timeout_sec=2.0)
        except Exception:
            fin_tcp, fin_lat, fin_dns = False, None, False

        ctx.tcp_ok = fin_tcp
        ctx.dns_ok = fin_dns
        ctx.tcp_latency_ms = fin_lat
        if tunnel_active_and_verified:
            ctx.tunnel_internet_ok = bool(fin_tcp and fin_dns)
            ctx.tunnel_latency_ms = fin_lat if fin_lat is not None else ctx.tunnel_latency_ms
            if ctx.lan_internet_ok is None:
                ctx.lan_internet_ok = True
                if ctx.lan_latency_ms is None:
                    ctx.lan_latency_ms = ctx.tunnel_latency_ms
        else:
            ctx.lan_internet_ok = bool(fin_tcp and fin_dns)
            ctx.lan_latency_ms = fin_lat
            ctx.tunnel_internet_ok = None
            ctx.tunnel_latency_ms = None
            ctx.live_tunnel_mtu = None

    def _refresh_live_tunnel_service_status_for_summary(self, ctx: SystemContext) -> None:
        """FIX 2: Fragt vor Ausgabe jeder [ERGEBNIS]-Zusammenfassung den realen Windows-Dienststatus des Tunnels live ab."""
        t_name = (ctx.tunnel_name or "").strip()
        if not t_name or not is_windows():
            return
        try:
            live_tunnels = self.engine.discover_tunnels()
            match_t = next((t for t in live_tunnels if t.name.casefold() == t_name.casefold()), None)
            if match_t is not None:
                ctx.service_status = match_t.service_status or ("Running" if is_tunnel_active(match_t) else "Stopped")
                if ctx.service_status == "Running" and match_t.live_mtu:
                    ctx.live_tunnel_mtu = match_t.live_mtu
                elif ctx.service_status != "Running":
                    ctx.live_tunnel_mtu = None
                return
        except Exception:
            pass
        try:
            svc_name = f"WireGuardTunnel${t_name}"
            rc_sc, out_sc, _ = run_cmd(["sc.exe", "query", svc_name], timeout=8)
            if rc_sc == 0 and out_sc:
                upper_sc = out_sc.upper()
                if "RUNNING" in upper_sc:
                    ctx.service_status = "Running"
                elif "STOPPED" in upper_sc:
                    ctx.service_status = "Stopped"
        except Exception:
            pass

    def _emit_summary(self, ctx: SystemContext) -> List[str]:
        self._refresh_live_tunnel_service_status_for_summary(ctx)
        lines = self.format_result_summary(ctx)
        ctx.summary_lines = lines
        for ln in lines:
            self.engine.logger.info(ln)
        return lines

    def step1_read_physical_system_and_heal(self, ctx: SystemContext) -> Tuple[bool, str]:
        """
        Schritt 1:
        1. Verwaiste 127.0.0.1 / ::1 DNS-Altlasten heilen (wenn Event Horizon NICHT aktiv ist).
        2. Echten physischen Layer-2-Uplink ueber die gewinnende 0.0.0.0/0-Route lesen & Config auto-korrigieren.
        3. Gateway, Gateway-MAC, IPv6-/56-Adressen, WireGuard-Dienste/-Profile & fehlerhafte Configs einlesen.
        4. Gate 1: Pruefen, ob physischer Uplink & Gateway erreichbar sind (sonst sauberer Abbruch mit 0 Aenderungen).
        """
        eng = self.engine
        self.current_step = 1
        self.current_phase = 1
        eng.logger.info("[Schritt 1/8] Lese physisches System, prüfe DNS-Altlasten & Layer-2-Uplink...")

        # 1.1 Verwaiste 127.0.0.1/::1 DNS-Altlasten VOR jeder Messung bereinigen
        if is_windows() and is_admin() and not eng.event_horizon.is_running:
            try:
                pre_nic = eng.detect_physical_nic(auto_correct_config=True)
                heal_names = [str(pre_nic["Name"])] if (pre_nic and pre_nic.get("Name")) else []
                if heal_names:
                    _ok_h, msg_h = eng.event_horizon.recovery.heal_stale_loopback_dns(heal_names)
                    if "bereinigt" in (msg_h or "").lower():
                        ctx.healed_stale_loopback_dns = True
                        eng.logger.warn(f"[Schritt 1/8] [Auto-Heal] {msg_h}")
            except Exception as exc:
                eng.logger.warn(f"[Schritt 1/8] DNS-Altlasten-Prüfung Hinweis: {exc}")

        # 1.2 Aktiven physischen Layer-2-Uplink ermitteln (0.0.0.0/0 Route, Filterung virtueller Adapter)
        nic = eng.detect_physical_nic(auto_correct_config=True)
        ctx.primary_nic = nic
        local_gw_pre = str((nic or {}).get("Gateway") or eng.state.nic_gateway or "").strip()
        if not local_gw_pre:
            local_gw_pre = (eng.detect_default_gateway() or "").strip()

        ctx.gateway_ip = local_gw_pre
        if nic:
            ctx.nic_name = str(nic.get("Name") or "")
            ctx.nic_description = str(nic.get("Description") or ctx.nic_name)
            ctx.nic_speed = str(nic.get("LinkSpeed") or "—")
            ctx.active_dns = str(nic.get("DnsServers") or "Auto")
            ctx.physical_medium = str(
                nic.get("ConnType")
                or classify_layer2_medium(
                    physical_media_type=str(nic.get("PhysicalMediaType") or ""),
                    name=ctx.nic_name,
                    description=ctx.nic_description,
                )
            )
            eng.state.nic_name = ctx.nic_name or eng.state.nic_name
            eng.state.nic_speed = ctx.nic_speed or eng.state.nic_speed
            if ctx.gateway_ip:
                eng.state.nic_gateway = ctx.gateway_ip
        else:
            ctx.physical_medium = "Kein physischer Uplink"

        # 1.3 WireGuard-Profile einlesen & ungültige Server-Configs isolieren
        all_tunnels = eng.discover_tunnels()
        ctx.all_tunnels = all_tunnels
        newly_isolated: List[str] = []
        with self._meta_lock:
            self.isolated_tunnels.clear()
            for t in all_tunnels:
                if t.management_mode == "broken_server_config":
                    self.isolated_tunnels.add(t.name.casefold())
                    newly_isolated.append(t.name)
                elif t.conf_path and t.conf_path.exists() and not t.is_dpapi:
                    try:
                        raw_c = t.conf_path.read_text(encoding="utf-8", errors="replace")
                        ok_v, reason_v = validate_client_config(raw_c, local_gateway=ctx.gateway_ip or None)
                        if not ok_v:
                            t.management_mode = "broken_server_config"
                            self.isolated_tunnels.add(t.name.casefold())
                            newly_isolated.append(t.name)
                            eng._warn_watchdog_skip_once(t.name, reason_v)
                    except Exception:
                        pass
        ctx.isolated_tunnels = list(newly_isolated)

        # 1.4 Gateway-MAC, IPv6-Adressen, physische DNS-Server (inkl. IPv6-ULA), Ziel-Tunnel & Netzwerk-Fingerprint
        ctx.gateway_mac = eng._get_gateway_mac(ctx.gateway_ip) if (is_windows() and ctx.gateway_ip) else ""
        ctx.local_ipv6_addresses = eng._get_physical_ipv6_addresses(nic) if is_windows() else []
        phys_dns_list: List[str] = []
        if ctx.active_dns and ctx.active_dns.lower() != "auto":
            for tok in re.split(r"[,\s]+", ctx.active_dns):
                c_tok = tok.strip()
                if c_tok and c_tok not in phys_dns_list:
                    phys_dns_list.append(c_tok)
        if is_windows() and ctx.nic_name:
            for d_srv in eng.get_adapter_dns_servers(ctx.nic_name):
                if d_srv not in phys_dns_list:
                    phys_dns_list.append(d_srv)
        ctx.physical_dns_servers = phys_dns_list
        ctx.public_ipv4 = str(eng.state.external_ip or "").strip()

        dual_v6 = bool(
            (nic and nic.get("Ipv6"))
            or (eng.last_scan and eng.last_scan.primary_adapter and eng.last_scan.primary_adapter.ipv6_enabled)
            or eng.config.get("scientific_ipv6_reserve", True)
        )
        nic_type_short = (
            "WWAN"
            if "WWAN" in ctx.physical_medium.upper()
            else ("WLAN" if "WLAN" in ctx.physical_medium.upper() else "LAN")
        )
        ctx.target_tunnel = eng.get_selected_tunnel(exclude_isolated=True)
        ctx.tunnel_name = ctx.target_tunnel.name if ctx.target_tunnel else ""

        ctx.fp_meta = eng.network_memory.build_fingerprint(
            gateway_ip=ctx.gateway_ip,
            gateway_mac=ctx.gateway_mac,
            nic_type=nic_type_short,
            nic_name=ctx.nic_name,
            dual_stack_ipv6=dual_v6,
            nat_loopback=False,
        )
        ctx.network_fingerprint = ctx.fp_meta["fingerprint_id"]
        self.last_fingerprint_id = ctx.network_fingerprint

        # 1.5 Gate 1: Physischer Uplink & Gateway-Erreichbarkeit verifizieren (0 Aenderungen bei Abbruch!)
        if nic is None and is_windows():
            msg = "Kein aktiver physischer Netzwerk-Uplink (LAN/WLAN/WWAN) gefunden – Pipeline sauber abgebrochen (0 Änderungen)."
            eng.logger.error(f"[Schritt 1/8] [GATE 1] {msg}")
            eng.state.wg_status = "ERR"
            eng.state.wg_label = "Kein physischer Uplink"
            return False, msg

        gw_ok, gw_verified = eng.run_stage4_gateway_test(nic)
        if not gw_ok:
            msg = f"Gateway-Stabilitätstest fehlgeschlagen ({gw_verified or ctx.gateway_ip or 'unbekannt'}) – breche Folgeschritte sauber ab (0 Änderungen)."
            eng.logger.error(f"[Schritt 1/8] [GATE 1] {msg}")
            eng.state.wg_status = "ERR"
            eng.state.wg_label = "Gateway nicht bereit"
            return False, msg

        if gw_verified:
            ctx.gateway_ip = gw_verified
            eng.state.nic_gateway = gw_verified
            eng.event_horizon.upstream.set_lan_dns_ip(gw_verified)

        eng.logger.ok(
            f"[Schritt 1/8] OK — Uplink: {ctx.physical_medium} ({ctx.nic_description or ctx.nic_name} @ {ctx.nic_speed}) | "
            f"GW: {ctx.gateway_ip or '—'} | Ziel-Tunnel: '{ctx.tunnel_name or '—'}' | "
            f"Isolierte Configs: {len(ctx.isolated_tunnels)}"
        )
        return True, "OK"

    def step2_scientific_analysis(
        self,
        ctx: SystemContext,
        force_restart_vpn: bool = False,
    ) -> ExecutionPlan:
        """
        Schritt 2 (Strikt Read-Only, auf Basis von Schritt 1):
        1. Underlay-PMTUD VOR jeder Tunnel-Aenderung -> target_mtu = clamp(underlay_pmtu - 80, 1280, 1420)
           (Anti-Oszillation bei blockiertem ICMP-DF).
        2. WireGuard-Config-Validierung (Server-Configs isolieren, Hostname-DNS wie fritz.box melden).
        3. Praeziser Schritt-2.3 Heimnetz-Loopback-Check (nur Full-Tunnel + echter IPv4/IPv6-/56-Match).
        4. Erzeugt einen transparenten ExecutionPlan.
        """
        eng = self.engine
        self.current_step = 2
        self.current_phase = 2
        eng.logger.info("[Schritt 2/8] Wissenschaftliche Analyse (Read-Only: Underlay-PMTUD, Config & Heimnetz-Check)...")

        warnings_list: List[str] = []
        active_tunnel = ctx.target_tunnel
        saved_mtu = eng.get_target_mtu(ctx.tunnel_name)
        target_mtu = saved_mtu

        # 2.1 Underlay-PMTUD VOR Tunnel-Start
        try:
            report = eng.analyze_wireguard_config(tunnel=active_tunnel)
            if report and report.pmtud:
                ctx.underlay_pmtu = report.pmtud.path_mtu if report.pmtud.measured_live else None
                if report.pmtud.measured_live:
                    target_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(report.recommended_mtu)))
                else:
                    # ICMP-DF blockiert -> bestehende stabile MTU beibehalten (Anti-Oszillation)
                    if WG_MTU_MIN_FLOOR <= saved_mtu <= 1420:
                        target_mtu = saved_mtu
                    else:
                        target_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(report.recommended_mtu)))
            elif report:
                target_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(report.recommended_mtu)))
            cfg_model = getattr(report, "config_model", None) if report is not None else None
            if cfg_model is not None and getattr(cfg_model, "dns_servers", None):
                non_ip_dns = [d for d in cfg_model.dns_servers if not _is_ip_literal(d)]
                if non_ip_dns:
                    w_msg = f"Nicht-numerischer DNS-Hostname in Profil erkannt: {', '.join(non_ip_dns)} (mögliches DNS-Auflösungsrisiko)."
                    warnings_list.append(w_msg)
                    eng.logger.warn(f"[Schritt 2/8] {w_msg}")
        except Exception as pmtud_exc:
            eng.logger.warn(f"[Schritt 2/8] PMTUD-Hinweis (behalte stabile MTU {saved_mtu} B): {pmtud_exc}")
            target_mtu = saved_mtu

        ctx.measured_target_mtu = target_mtu

        # 2.2 Tunnel-Validierung & praeziser Heimnetz-Loopback-Check
        tunnel_action = TunnelPlanAction.NO_TUNNEL
        plan_reason = "Kein verwalteter Client-Tunnel ausgewählt."

        if active_tunnel is not None:
            if active_tunnel.management_mode == "broken_server_config" or self.is_tunnel_isolated(active_tunnel.name):
                tunnel_action = TunnelPlanAction.INVALID_CONFIG
                plan_reason = f"Profil '{active_tunnel.name}' als INVALID_OR_SERVER_CONFIG isoliert."
            else:
                nat_loopback, loopback_reason = eng.check_home_lan_self_loopback(
                    active_tunnel,
                    local_gateway=ctx.gateway_ip,
                    local_ipv6_addresses=ctx.local_ipv6_addresses,
                    public_ipv4=ctx.public_ipv4,
                    physical_dns_servers=ctx.physical_dns_servers,
                )
                ctx.home_loopback_blocked = nat_loopback
                ctx.home_loopback_reason = loopback_reason
                if nat_loopback and not force_restart_vpn:
                    ctx.fp_meta["nat_loopback"] = True
                    eng.intent_watchdog.mark_home_loopback_blocked(
                        active_tunnel.name,
                        ctx.network_fingerprint,
                        loopback_reason,
                    )
                    eng.state.wg_status = "WARN"
                    eng.state.wg_label = WireGuardUiState.PAUSED_HOME_SHIELD.value
                    eng.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
                    eng.event_horizon.disarm_vpn_killswitch(reason=loopback_reason, lan_only=True)
                    eng.logger.warn(loopback_reason)
                    tunnel_action = TunnelPlanAction.SKIP_HOME_LOOPBACK
                    plan_reason = loopback_reason
                else:
                    is_q, q_reason = eng.intent_watchdog.is_quarantined_for_network(
                        active_tunnel.name,
                        ctx.network_fingerprint,
                    )
                    if is_q and not force_restart_vpn:
                        ctx.quarantined = True
                        ctx.home_loopback_blocked = True
                        shield_msg = build_home_lan_shield_message(
                            active_tunnel.name,
                            detail=f"Netzwerk-Quarantäne '{ctx.network_fingerprint}': {q_reason}",
                        )
                        ctx.home_loopback_reason = shield_msg
                        eng.intent_watchdog.mark_home_loopback_blocked(
                            active_tunnel.name,
                            ctx.network_fingerprint,
                            shield_msg,
                        )
                        eng.state.wg_status = "WARN"
                        eng.state.wg_label = WireGuardUiState.PAUSED_HOME_SHIELD.value
                        eng.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
                        eng.event_horizon.disarm_vpn_killswitch(reason=shield_msg, lan_only=True)
                        tunnel_action = TunnelPlanAction.SKIP_HOME_LOOPBACK
                        plan_reason = shield_msg
                        eng.logger.warn(f"[Schritt 2/8] {shield_msg}")
                    else:
                        tunnel_action = TunnelPlanAction.ALLOW_START
                        plan_reason = (
                            f"Starte/Synchronisiere '{active_tunnel.name}' mit SSoT-MTU {target_mtu} B."
                        )
        elif ctx.isolated_tunnels:
            tunnel_action = TunnelPlanAction.INVALID_CONFIG
            plan_reason = f"Nur ungültige/Server-Configs gefunden ({', '.join(ctx.isolated_tunnels)})."

        start_eh = True
        has_changes = bool(
            tunnel_action == TunnelPlanAction.ALLOW_START
            or (tunnel_action == TunnelPlanAction.SKIP_HOME_LOOPBACK and active_tunnel is not None and is_tunnel_active(active_tunnel))
            or start_eh
        )
        plan = ExecutionPlan(
            target_mtu=target_mtu,
            underlay_pmtu=ctx.underlay_pmtu,
            tunnel_action=tunnel_action,
            tunnel_name=ctx.tunnel_name,
            start_event_horizon=start_eh,
            has_changes=has_changes,
            config_warnings=warnings_list,
            reason=plan_reason,
        )
        self.last_plan = plan
        eng.logger.info(
            f"[Schritt 2/8] ExecutionPlan: Aktion={plan.tunnel_action.value} | "
            f"Ziel-MTU={plan.target_mtu} B (WAN-PMTU={plan.underlay_pmtu or 'N/A'}) | "
            f"EventHorizon={'Ja' if plan.start_event_horizon else 'Nein'} | {plan.reason}"
        )
        return plan

    def step3_preflight_snapshot(self, ctx: SystemContext, plan: ExecutionPlan) -> Tuple[bool, Optional[Path]]:
        """Schritt 3: Atomarer Pre-Flight SHA-256 Snapshot eines sauberen Ausgangszustands (nur bei Aenderungen)."""
        eng = self.engine
        self.current_step = 3
        self.current_phase = 2
        if not plan.has_changes:
            eng.logger.info("[Schritt 3/8] Keine Schreibänderungen geplant – Snapshot übersprungen.")
            return True, None
        eng.logger.info("[Schritt 3/8] Erstelle atomaren SHA-256 Pre-Flight-Snapshot (sauberer Ausgangszustand)...")
        snap_path = eng.create_state_backup_snapshot(operation_name=f"pipeline_{ctx.trigger_source}")
        if is_windows() and is_admin() and snap_path is None:
            eng.logger.error("[Schritt 3/8] Pre-Flight-Snapshot fehlgeschlagen (Fail-Closed Abbruch, 0 Änderungen).")
            return False, None
        ctx.snapshot_path = snap_path
        self.active_snapshot_path = snap_path
        return True, snap_path

    def step4_prerequisites_and_staging(self, ctx: SystemContext, plan: ExecutionPlan) -> None:
        """Schritt 4: Voraussetzungen & isoliertes Staging (Firewall UDP-Out zuerst, 0 NIC-Resets)."""
        eng = self.engine
        self.current_step = 4
        self.current_phase = 3
        eng.logger.info("[Schritt 4/8] Voraussetzungen & Staging (Firewall-Regel zuerst, Zero-NIC-Reset)...")
        eng.run_stage1_max_power()
        nic_checked = eng.run_stage2_nic_tuning()
        if nic_checked:
            ctx.primary_nic = nic_checked
        fw_ok = eng.run_stage3_firewall()
        if not fw_ok:
            eng.logger.warn("[Schritt 4/8] Firewall-Regel lieferte Hinweis – fahre kontrolliert fort.")

    def step5_apply_wireguard_and_live_mtu(
        self,
        ctx: SystemContext,
        plan: ExecutionPlan,
        force_restart_vpn: bool = False,
    ) -> bool:
        """
        Schritt 5: Atomares WireGuard-Apply + sofortige Live-MTU-Synchronisierung & DPAPI-MTU-Persistenz.
        """
        eng = self.engine
        self.current_step = 5
        self.current_phase = 4
        active_tunnel = ctx.target_tunnel

        eng.config.set("target_mtu", plan.target_mtu)
        if active_tunnel is not None:
            eng.set_tunnel_target_mtu(active_tunnel.name, plan.target_mtu)

        if plan.tunnel_action == TunnelPlanAction.SKIP_HOME_LOOPBACK:
            eng.logger.warn(
                f"[Schritt 5/8] Heimnetz-Schutz aktiv für '{ctx.tunnel_name}' – Tunnel bleibt gestoppt."
            )
            if active_tunnel is not None and is_tunnel_active(active_tunnel):
                eng.stop_tunnel(active_tunnel.name, user_initiated=False, reason="HOME_LOOPBACK_PAUSED")
            eng.event_horizon.disarm_vpn_killswitch(
                reason=f"Heimnetz-Schutz aktiv ({ctx.tunnel_name})",
                lan_only=True,
            )
            ctx.service_status = "Stopped"
            ctx.wireguard_ui_state = WireGuardUiState.PAUSED_HOME_SHIELD
            ctx.wireguard_status_label = WireGuardUiState.PAUSED_HOME_SHIELD.value
            eng.state.wg_status = "WARN"
            eng.state.wg_label = ctx.wireguard_status_label
            eng.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
            return True

        if plan.tunnel_action != TunnelPlanAction.ALLOW_START or active_tunnel is None:
            eng.logger.info(f"[Schritt 5/8] Kein Tunnel-Start geplant ({plan.tunnel_action.value}).")
            ctx.service_status = "Stopped"
            return True

        eng.logger.info(
            f"[Schritt 5/8] Starte/Synchronisiere WireGuard-Tunnel '{active_tunnel.name}' "
            f"(Ziel-MTU: {plan.target_mtu} B, Starttyp: demand)..."
        )
        wg_ok = eng.start_or_restart_tunnel(
            active_tunnel.name,
            force_restart=force_restart_vpn,
            target_mtu_override=plan.target_mtu,
            auto_rollback_on_dead_tunnel=True,
        )
        if wg_ok and is_tunnel_active(active_tunnel):
            ok_live, _msg_live = eng.apply_live_interface_mtu(
                active_tunnel.name,
                plan.target_mtu,
                include_ipv6=eng._tunnel_uses_ipv6(active_tunnel),
            )
            if ok_live:
                ctx.live_tunnel_mtu = plan.target_mtu
                active_tunnel.live_mtu = plan.target_mtu
            else:
                ctx.live_tunnel_mtu = active_tunnel.live_mtu
            ctx.service_status = "Running"
        elif eng.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
            ctx.service_status = "Stopped"
            ctx.quarantined = True
        else:
            ctx.service_status = "Running" if is_tunnel_active(active_tunnel) else "Stopped"
        return wg_ok

    def step6_connectivity_gate(
        self,
        ctx: SystemContext,
        plan: ExecutionPlan,
        wg_apply_ok: bool,
    ) -> Tuple[bool, bool]:
        """
        Schritt 6: Harter Konnektivitaets-Gate (Internet-Nachweis oder sofortiges Auto-Rollback).
        Rueckgabe: (tunnel_verified, tunnel_dead_rolled_back)
        """
        eng = self.engine
        self.current_step = 6
        self.current_phase = 4
        active_tunnel = ctx.target_tunnel

        if plan.tunnel_action != TunnelPlanAction.ALLOW_START or active_tunnel is None:
            ctx.tunnel_internet_ok = None
            ctx.live_tunnel_mtu = None
            return True, False

        if not wg_apply_ok and eng.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
            # start_or_restart_tunnel(..., auto_rollback_on_dead_tunnel=True) hat bereits gestoppt & quarantiniert
            eng.event_horizon.disarm_vpn_killswitch(
                reason=f"Auto-Rollback in Schritt 6 ({active_tunnel.name})",
                lan_only=True,
            )
            ctx.quarantined = True
            ctx.rollback_done = True
            ctx.tunnel_internet_ok = False
            ctx.live_tunnel_mtu = None
            ctx.service_status = "Stopped"
            ctx.wireguard_ui_state = WireGuardUiState.STOPPED_AUTO_ROLLBACK
            ctx.wireguard_status_label = WireGuardUiState.STOPPED_AUTO_ROLLBACK.value
            eng.state.wg_status = "ERR"
            eng.state.wg_label = ctx.wireguard_status_label
            eng.state.wg_state_reason = "AUTO_ROLLBACK_NO_INTERNET"
            eng.logger.error(
                f"[Schritt 6/8] [TUNNEL_KEIN_INTERNET] Toter Tunnel '{active_tunnel.name}' gestoppt & "
                "in Quarantäne gesetzt – prüfe wiederhergestelltes LAN-Internet für Event Horizon (LAN-Only)..."
            )
            return False, True

        tunnel_verified = bool(wg_apply_ok)
        if not tunnel_verified and is_tunnel_active(active_tunnel):
            tunnel_verified = eng.verify_tunnel_connectivity(active_tunnel.name)
            if not tunnel_verified and eng.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
                eng.quarantine_and_rollback_dead_tunnel(
                    active_tunnel.name,
                    network_fingerprint=ctx.network_fingerprint,
                    reason="TUNNEL_KEIN_INTERNET in Schritt 6",
                )
                ctx.quarantined = True
                ctx.rollback_done = True
                ctx.tunnel_internet_ok = False
                ctx.live_tunnel_mtu = None
                ctx.service_status = "Stopped"
                ctx.wireguard_ui_state = WireGuardUiState.STOPPED_AUTO_ROLLBACK
                ctx.wireguard_status_label = WireGuardUiState.STOPPED_AUTO_ROLLBACK.value
                eng.state.wg_status = "ERR"
                eng.state.wg_label = ctx.wireguard_status_label
                eng.state.wg_state_reason = "AUTO_ROLLBACK_NO_INTERNET"
                return False, True

        if tunnel_verified:
            ctx.tcp_ok = True
            ctx.dns_ok = True
            ctx.tunnel_internet_ok = True
            eng.state.wg_state_reason = "VERIFIED_ONLINE"
            ctx.tunnel_latency_ms = eng.state.ping_ms
            ctx.tcp_latency_ms = eng.state.ping_ms
            ctx.lan_internet_ok = True
            ctx.service_status = "Running"
            if ctx.live_tunnel_mtu is None:
                ctx.live_tunnel_mtu = active_tunnel.live_mtu or plan.target_mtu
            eng.logger.ok(
                f"[Schritt 6/8] Konnektivitäts-Gate BESTANDEN: '{active_tunnel.name}' online "
                f"(Live-MTU: {ctx.live_tunnel_mtu} B)."
            )
            return True, False

        ctx.tcp_ok = False
        ctx.dns_ok = False
        ctx.tunnel_internet_ok = False
        return False, False

    def step7_event_horizon_dns(
        self,
        ctx: SystemContext,
        plan: ExecutionPlan,
        tunnel_dead_rolled_back: bool,
        on_deadman_armed: Optional[Callable[[str, str], None]] = None,
        on_ui_refresh: Optional[Callable[[], None]] = None,
    ) -> Tuple[bool, str, bool]:
        """
        Schritt 7 (FIX 2): Event Horizon DNS strikt NACH stabilem Transport (Pre-Flight-Gate <= 2.5s, Fail-Open).
        Bei SKIP_HOME_LOOPBACK oder nach erfolgreichem Auto-Rollback in Schritt 6:
          1. Kurz warten (1.5 s nach Rollback unter Windows) & physisches Ethernet-Internet real pruefen (TCP:443 + DNS).
          2. Wenn LAN-Internet OK ist UND Event Horizon gewuenscht ist -> Event Horizon sauber NUR auf Ethernet starten
             (ohne VPN-Kill-Switch!).
          3. Nur wenn auch das physische Ethernet-Internet offline ist -> Schritt 7 ueberspringen.
        """
        eng = self.engine
        self.current_step = 7
        self.current_phase = 5
        if not plan.start_event_horizon:
            ctx.dns_mode = "skipped"
            ctx.event_horizon_active = False
            eng.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name=ctx.tunnel_name,
                tunnel_dns="",
                tunnel_service_stopped=True,
                tunnel_verified=False,
                disarm_killswitch=True,
                lan_only=True,
            )
            return False, ctx.dns_mode, False

        lan_only_mode = bool(
            tunnel_dead_rolled_back
            or plan.tunnel_action in (
                TunnelPlanAction.SKIP_HOME_LOOPBACK,
                TunnelPlanAction.NO_TUNNEL,
                TunnelPlanAction.INVALID_CONFIG,
            )
        )
        if lan_only_mode:
            eng.event_horizon.disarm_vpn_killswitch(
                reason="Schritt 7 LAN-Only-Modus (kein verifizierter VPN-Tunnel aktiv)",
                lan_only=True,
            )

        if tunnel_dead_rolled_back or plan.tunnel_action == TunnelPlanAction.SKIP_HOME_LOOPBACK:
            if tunnel_dead_rolled_back and is_windows():
                time.sleep(1.5)
            lan_tcp_ok, lan_lat_ms, lan_dns_ok, lan_detail = eng._probe_live_internet_with_latency(timeout_sec=2.0)
            ctx.lan_internet_ok = bool(lan_tcp_ok and lan_dns_ok)
            ctx.lan_latency_ms = lan_lat_ms
            ctx.tcp_ok = lan_tcp_ok
            ctx.dns_ok = lan_dns_ok
            ctx.tcp_latency_ms = lan_lat_ms

            if not ctx.lan_internet_ok:
                ctx.dns_mode = "aborted_dead_tunnel" if tunnel_dead_rolled_back else "skipped_lan_offline"
                ctx.event_horizon_active = False
                eng.logger.warn(
                    f"[Schritt 7/8] Physisches LAN-Internet nicht erreichbar ({lan_detail}) – "
                    "Event Horizon DNS-Filter wird sicherheitshalber übersprungen."
                )
                eng.event_horizon.sync_wireguard_state(
                    tunnel_active=False,
                    tunnel_name=ctx.tunnel_name,
                    tunnel_dns="",
                    tunnel_service_stopped=True,
                    tunnel_verified=False,
                    disarm_killswitch=True,
                    lan_only=True,
                )
                return False, ctx.dns_mode, False

            eng.logger.info(
                f"[Schritt 7/8] Physisches Ethernet-Internet verifiziert ({lan_detail}) -> "
                f"starte Event Horizon DNS im LAN-Only-Modus ({ctx.nic_name or 'Ethernet'}, ohne VPN-Kill-Switch)..."
            )
        else:
            eng.logger.info("[Schritt 7/8] Event Horizon DNS (strikt nach stabilem Transport, Pre-Flight & Fail-Open)...")

        eh_kwargs: Dict[str, Any] = {
            "on_deadman_armed": on_deadman_armed,
            "on_ui_refresh": on_ui_refresh,
            "existing_snapshot_path": ctx.snapshot_path,
            "use_fail_open": True,
        }
        if lan_only_mode:
            eh_kwargs["lan_only"] = True
        eh_ok, eh_status = eng.start_event_horizon_transaction(**eh_kwargs)
        dns_mode = str(eh_status or "")
        dns_changed_to_local = bool(
            (eng.event_horizon.is_running or eh_ok) and dns_mode in ("active", "already_running")
        )
        ctx.dns_mode = dns_mode
        ctx.event_horizon_active = dns_changed_to_local

        # FIX 1: Kill-Switch darf NUR aktiv/scharf sein, wenn ein Tunnel verifiziert online ist (NIEMALS im LAN-Only-Modus!)
        active_tunnel = ctx.target_tunnel
        tunnel_is_up = bool(not lan_only_mode and active_tunnel is not None and is_tunnel_active(active_tunnel))
        tunnel_is_verified = bool(tunnel_is_up and ctx.tunnel_internet_ok is True)
        if dns_changed_to_local:
            nic_lbl = ctx.nic_name or "Ethernet"
            ctx.event_horizon_adapter_label = (
                f"{nic_lbl} + {ctx.tunnel_name}" if (tunnel_is_up and ctx.tunnel_name) else nic_lbl
            )
        else:
            ctx.event_horizon_adapter_label = ""
        eng.event_horizon.sync_wireguard_state(
            tunnel_active=tunnel_is_up,
            tunnel_name=ctx.tunnel_name if tunnel_is_up else "",
            tunnel_dns=(active_tunnel.dns or "") if (tunnel_is_up and active_tunnel) else "",
            tunnel_service_stopped=not tunnel_is_up,
            tunnel_verified=tunnel_is_verified,
            disarm_killswitch=(not tunnel_is_verified or lan_only_mode),
            lan_only=lan_only_mode,
        )
        # FIX 4 (v2.4.2): IPv6-Sackgassen-Schutz (AAAA-Filter) synchron zum verifizierten Tunnel
        eng.sync_ipv6_aaaa_filter_for_tunnel(
            ctx.tunnel_name if tunnel_is_up else "",
            tunnel_active=bool(tunnel_is_up and not lan_only_mode),
        )
        return eh_ok, dns_mode, dns_changed_to_local

    def apply_confirmed_mtu(
        self,
        tunnel_ctx: Dict[str, Any],
        target_mtu: int,
    ) -> Tuple[bool, str]:
        """
        Atomarer Koordinator-Pfad fuer bestaetigte Auto-MTU-Aenderungen:
        Aktualisiert Live-MTU (IPv4+IPv6), fuehrt Health-Check durch (Rollback bei Fehler)
        und persistiert fuer .conf + DPAPI-Per-Tunnel-Speicher.
        """
        eng = self.engine
        tunnel_name = str(tunnel_ctx.get("name") or "").strip()
        if not tunnel_name:
            return False, "Kein Tunnelname übergeben."
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(target_mtu)))
        prev_mtu = tunnel_ctx.get("live_mtu") or tunnel_ctx.get("conf_mtu") or eng.get_target_mtu(tunnel_name)
        include_ipv6 = bool(tunnel_ctx.get("has_ipv6_inside", False))

        ok_live, msg_live = eng.apply_live_interface_mtu(tunnel_name, safe_mtu, include_ipv6=include_ipv6)
        if not ok_live:
            return False, f"Live-MTU-Update fehlgeschlagen: {msg_live}"

        ping_target = str(tunnel_ctx.get("ping_target") or eng.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
        ok_health, msg_health = eng._health_check_tunnel_after_mtu(tunnel_name, ping_target)
        if not ok_health:
            rb_mtu = max(WG_MTU_MIN_FLOOR, min(1420, int(prev_mtu)))
            eng.apply_live_interface_mtu(tunnel_name, rb_mtu, include_ipv6=include_ipv6)
            return False, f"Health-Check nach MTU {safe_mtu} B fehlgeschlagen ({msg_health}) -> Rollback auf {rb_mtu} B."

        eng.set_tunnel_target_mtu(tunnel_name, safe_mtu)
        ok_p, msg_p = eng._persist_auto_mtu_silent(tunnel_ctx, safe_mtu)
        return True, f"Live-MTU {safe_mtu} B verifiziert ({msg_health}) | {msg_p if ok_p else 'Persistenz-Hinweis: ' + msg_p}"

    def run_pipeline(
        self,
        trigger_source: str = "ui",
        force_restart_vpn: bool = False,
        on_deadman_armed: Optional[Callable[[str, str], None]] = None,
        on_ui_refresh: Optional[Callable[[], None]] = None,
    ) -> PipelineResult:
        """Fuehrt die unverrueckbare 8-Schritt-Pipeline (Schritte 0-8) unter exklusivem Lock aus."""
        eng = self.engine
        ctx = SystemContext(trigger_source=trigger_source)
        self.last_context = ctx

        # ------------------------------------------------------------------
        # SCHRITT 0: Isolation, exklusives Lock & Pause aller Hintergrund-Watcher
        # ------------------------------------------------------------------
        in_op_queue = getattr(eng, "op_queue", None) is not None and eng.op_queue.is_current_worker_thread()
        if (
            eng.op_lock.is_locked_by_other_thread()
            or (eng.op_lock.is_locked() and not in_op_queue)
            or not eng.op_lock.acquire(blocking=False, op_name=f"pipeline:{trigger_source}")
        ):
            eng.logger.warn(f"[Schritt 0/8] {eng.op_lock.format_busy_message('paralleler Start')}")
            return PipelineResult(ok=False, status="busy", phase_reached=0, step_reached=0, summary="busy", context=ctx)

        self.pause_all_background_workers()
        try:
            with eng.event_horizon.maintenance_lock(f"8-Schritt-Pipeline ({trigger_source})"):
                self.current_step = 0
                self.current_phase = 0
                eng.logger.info("============================================================")
                eng.logger.info(
                    "[Schritt 0/8] Isolation aktiv: Exklusives Lock gesetzt | Watchdog, Auto-MTU & Polling pausiert..."
                )
                ctx.is_admin_mode = (not is_windows()) or is_admin()
                if is_windows() and not is_admin():
                    ctx.read_only_mode = True
                    msg = "Administratorrechte erforderlich – strikter Lesemodus aktiv (0 Änderungen, 0 Schreibzugriffe)."
                    eng.logger.warn(f"[Schritt 0/8] {msg}")
                    lines = self._emit_summary(ctx)
                    return PipelineResult(
                        ok=False,
                        status="failed",
                        phase_reached=0,
                        step_reached=0,
                        summary=msg,
                        context=ctx,
                        summary_lines=lines,
                    )

                # ----------------------------------------------------------
                # SCHRITT 1: Physisches System lesen, Altlasten heilen & Gate 1
                # ----------------------------------------------------------
                gate1_ok, gate1_msg = self.step1_read_physical_system_and_heal(ctx)
                if not gate1_ok:
                    lines = self._emit_summary(ctx)
                    return PipelineResult(
                        ok=False,
                        status="gateway_aborted",
                        phase_reached=3,
                        step_reached=1,
                        fingerprint_id=ctx.network_fingerprint,
                        summary=gate1_msg,
                        context=ctx,
                        summary_lines=lines,
                    )

                # ----------------------------------------------------------
                # SCHRITT 2: Rein lesende wissenschaftliche Analyse -> ExecutionPlan
                # ----------------------------------------------------------
                plan = self.step2_scientific_analysis(ctx, force_restart_vpn=force_restart_vpn)

                # ----------------------------------------------------------
                # SCHRITT 3: Atomarer Pre-Flight SHA-256 Snapshot
                # ----------------------------------------------------------
                snap_ok, snap_path = self.step3_preflight_snapshot(ctx, plan)
                if not snap_ok:
                    msg = "Pre-Flight-Snapshot fehlgeschlagen (Fail-Closed Abbruch, 0 Änderungen)."
                    lines = self._emit_summary(ctx)
                    return PipelineResult(
                        ok=False,
                        status="failed",
                        phase_reached=2,
                        step_reached=3,
                        fingerprint_id=ctx.network_fingerprint,
                        summary=msg,
                        context=ctx,
                        plan=plan,
                        summary_lines=lines,
                    )

                # ----------------------------------------------------------
                # SCHRITT 4: Voraussetzungen & Staging (Firewall vor WG, Zero-NIC-Reset)
                # ----------------------------------------------------------
                self.step4_prerequisites_and_staging(ctx, plan)

                # ----------------------------------------------------------
                # SCHRITT 5: Atomares WireGuard-Apply + sofortige Live-MTU-Sync
                # ----------------------------------------------------------
                wg_apply_ok = self.step5_apply_wireguard_and_live_mtu(
                    ctx,
                    plan,
                    force_restart_vpn=force_restart_vpn,
                )

                # ----------------------------------------------------------
                # SCHRITT 6: Harter Konnektivitaets-Gate (Internet-Beweis / Auto-Rollback)
                # ----------------------------------------------------------
                tunnel_verified, tunnel_dead_rolled_back = self.step6_connectivity_gate(
                    ctx,
                    plan,
                    wg_apply_ok,
                )

                # ----------------------------------------------------------
                # SCHRITT 7: Event Horizon DNS (strikt nach stabilem Transport)
                # ----------------------------------------------------------
                eh_ok, dns_mode, dns_changed_to_local = self.step7_event_horizon_dns(
                    ctx,
                    plan,
                    tunnel_dead_rolled_back,
                    on_deadman_armed=on_deadman_armed,
                    on_ui_refresh=on_ui_refresh,
                )

                # ----------------------------------------------------------
                # SCHRITT 8: UI-SSoT-Sync, Network Memory, Watcher-Freigabe & 4-Zeilen-[ERGEBNIS]
                # ----------------------------------------------------------
                self.current_step = 8
                self.current_phase = 6
                active_tunnel = ctx.target_tunnel
                tunnel_ok_or_unused = bool(
                    (
                        active_tunnel is None
                        or plan.tunnel_action in (TunnelPlanAction.SKIP_HOME_LOOPBACK, TunnelPlanAction.NO_TUNNEL, TunnelPlanAction.INVALID_CONFIG)
                        or tunnel_verified
                    )
                    and not tunnel_dead_rolled_back
                )
                eh_fail_open = dns_mode == "fail_open_system_dns"
                overall_ok = bool(
                    tunnel_ok_or_unused
                    and (eh_ok or eh_fail_open or dns_mode in ("paused_port_conflict", "skipped"))
                )

                if overall_ok:
                    eng.network_memory.record_verified_profile(
                        fingerprint=ctx.fp_meta,
                        recommended_mtu=plan.target_mtu,
                        keepalive=25,
                        dns_mode=("event_horizon_doh" if dns_changed_to_local else (dns_mode or "system_dns")),
                        tunnel_name=ctx.tunnel_name,
                        quality_score=100,
                    )
                    if active_tunnel is not None and plan.tunnel_action == TunnelPlanAction.ALLOW_START:
                        eng.intent_watchdog.mark_verified_online(active_tunnel.name, ctx.network_fingerprint)

                    vpn_online_with_eh_failopen = bool(
                        eh_fail_open
                        and active_tunnel is not None
                        and plan.tunnel_action == TunnelPlanAction.ALLOW_START
                        and tunnel_verified
                    )
                    if vpn_online_with_eh_failopen:
                        ui_enum = WireGuardUiState.PARTIAL_VPN_ONLINE_EH_FAILOPEN
                        ui_lbl = ui_enum.value
                        ui_sev = "WARN"
                    else:
                        ui_lbl, ui_sev, ui_enum = resolve_wireguard_ui_status(
                            tunnel=active_tunnel,
                            intent_watchdog=eng.intent_watchdog,
                            network_fingerprint=ctx.network_fingerprint,
                            live_mtu=ctx.live_tunnel_mtu or plan.target_mtu,
                            connectivity_diagnosis=("VERIFIED" if (plan.tunnel_action == TunnelPlanAction.ALLOW_START and tunnel_verified) else ""),
                            ping_ok=ctx.tcp_ok,
                            wg_state_reason=eng.state.wg_state_reason,
                        )
                    ctx.wireguard_ui_state = ui_enum
                    ctx.wireguard_status_label = ui_lbl
                    eng.state.wg_status = ui_sev
                    eng.state.wg_label = ui_lbl
                    eng.state.wg_state_reason = reason_for_ui_state(ui_enum)

                    eng._watchdog_failures = 0
                    eng._watchdog_backoff_sec = 60.0
                    eng._watchdog_reconnect_timestamps.clear()
                    eng._active_circuit_breaker_skips.clear()
                    eng._reset_watchdog_skip_state()
                    eng.refresh_external_ip()

                    # FIX 3: Ehrlicher finaler Live-Check gegen den tatsaechlichen Endzustand
                    tunnel_active_now = bool(
                        plan.tunnel_action == TunnelPlanAction.ALLOW_START
                        and tunnel_verified
                        and active_tunnel is not None
                    )
                    self._run_final_live_internet_check(ctx, tunnel_active_and_verified=tunnel_active_now)

                    # FIX 2 (v2.4.2): Automatische Profil-Hygiene direkt nach verifiziertem ACTIVE_BEST
                    if (
                        tunnel_active_now
                        and active_tunnel is not None
                        and bool(eng.config.get("auto_cleanup_profiles_enabled", True))
                    ):
                        try:
                            eng.auto_cleanup_profiles(
                                verified_best_tunnel=active_tunnel.name,
                                lan_ok=bool(ctx.lan_internet_ok or ctx.tcp_ok),
                            )
                        except Exception as hyg_exc:
                            eng.logger.warn(f"[Hygiene] Auto-Bereinigung übersprungen: {hyg_exc}")

                    lines = self._emit_summary(ctx)
                    if vpn_online_with_eh_failopen:
                        eng.logger.warn(
                            f"[Schritt 8/8] {WireGuardUiState.PARTIAL_VPN_ONLINE_EH_FAILOPEN.value} "
                            f"(Tunnel={ctx.tunnel_name or '—'}, MTU={plan.target_mtu} B, DNS={dns_mode}, Memory='{ctx.network_fingerprint}')."
                        )
                    else:
                        eng.logger.ok(
                            f"[Schritt 8/8] Symbiont-Pipeline BESTANDEN "
                            f"(Tunnel={ctx.tunnel_name or '—'}, MTU={plan.target_mtu} B, DNS={dns_mode}, Memory='{ctx.network_fingerprint}')."
                        )
                    return PipelineResult(
                        ok=True,
                        status="verified",
                        phase_reached=6,
                        step_reached=8,
                        fingerprint_id=ctx.network_fingerprint,
                        snapshot_path=snap_path,
                        dns_mode=dns_mode,
                        tunnel_name=ctx.tunnel_name,
                        effective_mtu=plan.target_mtu,
                        summary=(
                            WireGuardUiState.PARTIAL_VPN_ONLINE_EH_FAILOPEN.value
                            if vpn_online_with_eh_failopen
                            else "8-Schritt-Pipeline erfolgreich verifiziert."
                        ),
                        context=ctx,
                        plan=plan,
                        summary_lines=lines,
                    )

                # Kritischer Fehler in Schritt 5/6/7 -> kontrollierter Rollback (FIX 4: KEIN doppelter Rollback!)
                eng.network_memory.decay_or_invalidate_on_rollback(
                    ctx.network_fingerprint,
                    reason="step6_verification_failed",
                )
                if ctx.rollback_done:
                    eng.logger.info(
                        "[Schritt 8/8] Auto-Rollback aus Schritt 6 bereits verifiziert abgeschlossen – "
                        "kein redundanter zweiter Rollback erforderlich."
                    )
                    if not dns_changed_to_local:
                        eng.tx_rollback.deadman.disarm_silent()
                else:
                    eng.logger.error(
                        f"[Schritt 8/8] Verifikation fehlgeschlagen (TunnelOK={tunnel_verified}, DNS={eh_ok}/{dns_mode}) "
                        "-> starte transaktionalen Rollback & bewerte Network-Memory ab..."
                    )
                    eng.tx_rollback.deadman.disarm_silent()
                    if active_tunnel is not None and not tunnel_verified and not tunnel_dead_rolled_back:
                        if eng.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
                            eng.quarantine_and_rollback_dead_tunnel(
                                active_tunnel.name,
                                network_fingerprint=ctx.network_fingerprint,
                                reason="TUNNEL_KEIN_INTERNET in Schritt 6",
                            )
                            ctx.rollback_done = True
                    if dns_changed_to_local:
                        try:
                            eng.event_horizon.stop(restore_dns=True)
                            ctx.event_horizon_active = False
                            ctx.event_horizon_adapter_label = ""
                        except Exception:
                            pass
                    if snap_path is not None and snap_path.exists() and not ctx.rollback_done:
                        inactive_names = [t.name for t in eng.discover_tunnels() if not is_tunnel_active(t)]
                        eng.tx_rollback.rollback_from_snapshot(
                            snapshot_path=snap_path,
                            inactive_tunnel_names=inactive_names,
                        )
                        ctx.rollback_done = True

                ctx.service_status = "Stopped"
                ctx.live_tunnel_mtu = None
                ctx.wireguard_ui_state = WireGuardUiState.STOPPED_AUTO_ROLLBACK
                ctx.wireguard_status_label = WireGuardUiState.STOPPED_AUTO_ROLLBACK.value
                eng.state.wg_status = "ERR"
                eng.state.wg_label = ctx.wireguard_status_label
                eng.state.wg_state_reason = "AUTO_ROLLBACK_NO_INTERNET"
                eng.event_horizon.disarm_vpn_killswitch(
                    reason="Schritt 8 nach Auto-Rollback",
                    lan_only=True,
                )

                eng._watchdog_failures = 0
                eng._active_circuit_breaker_skips.clear()
                eng._reset_watchdog_skip_state()

                # FIX 3: Ehrlicher finaler Live-Check gegen den wiederhergestellten LAN-Endzustand!
                self._run_final_live_internet_check(ctx, tunnel_active_and_verified=False)

                lines = self._emit_summary(ctx)
                return PipelineResult(
                    ok=False,
                    status="rolled_back",
                    phase_reached=6,
                    step_reached=8,
                    fingerprint_id=ctx.network_fingerprint,
                    snapshot_path=snap_path,
                    dns_mode=dns_mode,
                    tunnel_name=ctx.tunnel_name,
                    effective_mtu=plan.target_mtu,
                    summary="Konnektivitäts-Gate fehlgeschlagen -> Auto-Rollback ausgeführt.",
                    context=ctx,
                    plan=plan,
                    summary_lines=lines,
                )
        finally:
            self.active_snapshot_path = None
            self.current_phase = -1
            self.current_step = -1
            self.resume_all_background_workers()
            eng.op_lock.release()

    def run_one_click_pipeline(
        self,
        trigger_source: str = "ui",
        force_restart_vpn: bool = False,
        on_deadman_armed: Optional[Callable[[str, str], None]] = None,
        on_ui_refresh: Optional[Callable[[], None]] = None,
    ) -> PipelineResult:
        """Abwaertskompatibler Alias fuer run_pipeline (fuehrt Schritte 0-8 aus)."""
        return self.run_pipeline(
            trigger_source=trigger_source,
            force_restart_vpn=force_restart_vpn,
            on_deadman_armed=on_deadman_armed,
            on_ui_refresh=on_ui_refresh,
        )


# Abwaertskompatibler Alias fuer bestehende Aufrufer & Tests
OptimizationCoordinator = SystemCoordinator


# ==============================================================================
# WINDOWS-11-SYSTEM-, NETZWERK-, FIREWALL-, SCAN- & WIREGUARD-ENGINE
# ==============================================================================

class NetMaxEngine:
    """
    Kapselt rein lesenden Erststart-Scan, die 7-Phasen-Pipeline, WireGuard-Kontrolle,
    Aufgabenplanung, Live-Telemetrie und Safe Rollback mit strikter Lock-Serialisierung.
    """

    def __init__(self, config: ConfigManager, logger: AppLogger) -> None:
        self.config = config
        self.logger = logger
        self.op_lock = OperationLock()
        self.op_queue = OperationQueue(self.op_lock, logger=self.logger)
        self.state = SystemState()
        self.last_scan: Optional[FirstRunScanResult] = None
        self._last_watchdog_restart = 0.0
        self._watchdog_failures = 0
        self._watchdog_reconnect_timestamps: List[float] = []
        self._watchdog_backoff_sec: float = 60.0
        self._last_synced_active_tunnel: str = ""
        self._handshake_hint_logged: bool = False
        self._warned_external_tunnels: Set[str] = set()
        self._active_watchdog_skips: Dict[str, str] = {}
        self._active_watchdog_failure_logged: Dict[str, Tuple[int, bool]] = {}
        self._active_circuit_breaker_skips: Set[str] = set()
        self.network_memory = NetworkMemoryStore(self.config.path.parent / "network_memory.json")
        self.tx_rollback = TransactionalRollbackEngine(
            snapshots_dir=self.config.path.parent / "snapshots",
            app_dir=APP_DIR,
            run_ps_fn=run_powershell,
            run_cmd_fn=run_cmd,
            is_windows_fn=is_windows,
            is_admin_fn=is_admin,
            log_fn=self._auto_mtu_log_bridge,
        )
        self.event_horizon = EventHorizonDnsService(
            state_dir=self.config.path.parent,
            logger=self.logger,
            run_ps_fn=run_powershell,
            ps_quote_fn=ps_quote,
        )
        self.auto_mtu = AutoMtuOptimizerService(
            get_settings_fn=self.get_auto_mtu_settings,
            get_active_tunnel_fn=self._get_auto_mtu_active_tunnel_ctx,
            get_network_context_fn=self._get_auto_mtu_network_context,
            probe_df_fn=lambda host, sz, src: icmp_ping_df_probe(host, sz, timeout_ms=1200, source_ip=src),
            apply_live_mtu_fn=self.apply_live_interface_mtu,
            persist_mtu_fn=self._persist_auto_mtu_silent,
            health_check_tunnel_fn=self._health_check_tunnel_after_mtu,
            is_admin_fn=is_admin,
            op_lock=self.op_lock,
            log_fn=self._auto_mtu_log_bridge,
        )
        self.coordinator = OptimizationCoordinator(engine=self)
        self.symbiont = SymbiontCoordinator(engine=self)
        self.wg_controller = self.symbiont.wg_controller
        self.intent_watchdog = self.symbiont.intent_watchdog
        self._load_persisted_quarantine_state()

    def _auto_mtu_log_bridge(self, level: str, msg: str) -> None:
        lvl = (level or "info").lower()
        if lvl == "ok":
            self.logger.ok(msg)
        elif lvl == "warn":
            self.logger.warn(msg)
        elif lvl == "error":
            self.logger.error(msg)
        else:
            self.logger.info(msg)

    def get_auto_mtu_settings(self) -> AutoMtuSettings:
        return AutoMtuSettings(
            enabled=bool(self.config.get("auto_mtu_enabled", True)),
            dry_run=bool(self.config.get("auto_mtu_dry_run", False)),
            interval_min=int(self.config.get("auto_mtu_interval_min", 30) or 30),
            on_network_change=bool(self.config.get("auto_mtu_on_network_change", True)),
            min_mtu=int(self.config.get("auto_mtu_min_mtu", WG_MTU_MIN_FLOOR) or WG_MTU_MIN_FLOOR),
            max_mtu=int(self.config.get("auto_mtu_max_mtu", 1420) or 1420),
            hysteresis_bytes=int(self.config.get("auto_mtu_hysteresis_bytes", 8) or 8),
            confirm_count=int(self.config.get("auto_mtu_confirm_count", 2) or 2),
            cooldown_min=int(self.config.get("auto_mtu_cooldown_min", 15) or 15),
            fallback_hosts=parse_auto_mtu_fallback_hosts(
                self.config.get("auto_mtu_fallback_hosts", "1.1.1.1, 9.9.9.9")
            ),
            dual_stack_reserve=bool(self.config.get("scientific_ipv6_reserve", True)),
        ).normalized()

    def _get_live_wg_endpoint_host(self, tunnel_name: str) -> Tuple[str, bool]:
        wg_cli = self.find_wg_cli()
        if not wg_cli or not tunnel_name:
            return "", False
        rc, out, _ = run_cmd([str(wg_cli), "show", tunnel_name, "endpoints"], timeout=6)
        if rc != 0 or not out:
            return "", False
        for line in out.splitlines():
            parts = line.strip().split()
            if len(parts) >= 2 and parts[-1] != "(none)":
                host, _port, is_v6 = split_endpoint_host_port(parts[-1])
                if host:
                    return host, is_v6
        return "", False

    def _get_auto_mtu_active_tunnel_ctx(self) -> Optional[Dict[str, Any]]:
        tunnel = self.get_selected_tunnel()
        if not tunnel or not is_tunnel_active(tunnel):
            tunnels = self.discover_tunnels()
            tunnel = next(
                (t for t in tunnels if is_tunnel_active(t) and not self.is_tunnel_external_unmanaged(t.name)),
                None,
            )
        if not tunnel or not is_tunnel_active(tunnel):
            return None

        unmanaged = self.is_tunnel_external_unmanaged(tunnel.name)
        live_mtu = self.get_interface_mtu(tunnel.name) if is_windows() else tunnel.live_mtu
        if live_mtu is not None:
            tunnel.live_mtu = live_mtu

        endpoint_host = ""
        endpoint_is_ipv6 = False
        has_ipv6_inside = False
        conf_path = tunnel.conf_path if (tunnel.conf_path and tunnel.conf_path.exists() and not tunnel.is_dpapi) else None

        if conf_path is not None:
            try:
                model = parse_wg_conf_full(conf_path.read_text(encoding="utf-8", errors="replace"), conf_path)
                endpoint_host = model.endpoint_host
                endpoint_is_ipv6 = model.endpoint_is_ipv6
                has_ipv6_inside = model.has_ipv6_inside
            except Exception:
                pass

        if not endpoint_host and tunnel.endpoint:
            endpoint_host, _p, endpoint_is_ipv6 = split_endpoint_host_port(tunnel.endpoint)
        if not endpoint_host:
            endpoint_host, endpoint_is_ipv6 = self._get_live_wg_endpoint_host(tunnel.name)

        return {
            "name": tunnel.name,
            "live_mtu": tunnel.live_mtu,
            "conf_mtu": tunnel.mtu,
            "conf_path": conf_path,
            "is_dpapi": bool(tunnel.is_dpapi or conf_path is None),
            "endpoint_host": endpoint_host,
            "endpoint_is_ipv6": endpoint_is_ipv6,
            "has_ipv6_inside": has_ipv6_inside,
            "ping_target": str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1"),
            "is_unmanaged": unmanaged,
        }

    def _get_auto_mtu_network_context(self) -> Dict[str, str]:
        if not is_windows():
            return {"fingerprint": "", "source_ip": "", "adapter_name": "", "gateway": ""}
        try:
            nic = self.detect_physical_nic()
            adapter_name = str((nic or {}).get("Name") or "").strip()
            gateway = str(self.get_physical_gateway(nic) or "").strip()
            source_ip = str(self._get_physical_ipv4_address(nic) or "").strip()
            fp = "|".join([adapter_name, source_ip, gateway]) if (adapter_name or source_ip or gateway) else ""
            return {
                "fingerprint": fp,
                "source_ip": source_ip,
                "adapter_name": adapter_name,
                "gateway": gateway,
            }
        except Exception:
            return {"fingerprint": "", "source_ip": "", "adapter_name": "", "gateway": ""}

    def _persist_auto_mtu_silent(self, tunnel_ctx: Dict[str, Any], target_mtu: int) -> Tuple[bool, str]:
        safe_mtu = max(WG_MTU_MIN_FLOOR, min(1440, int(target_mtu)))
        self.config.set("target_mtu", safe_mtu)
        self.config.set("mtu_optimize_1360", True)
        t_name = str(tunnel_ctx.get("name") or "").strip()
        if t_name:
            self.set_tunnel_target_mtu(t_name, safe_mtu)
        conf_path = tunnel_ctx.get("conf_path")
        if isinstance(conf_path, Path) and conf_path.exists() and not tunnel_ctx.get("is_dpapi", False):
            ok_b, bdir = self.ensure_backup_dir()
            return update_wg_conf_mtu_silent(conf_path, safe_mtu, backup_dir=(bdir if ok_b else None))
        return True, f"target_mtu={safe_mtu} B pro Tunnel '{t_name or 'default'}' in App-Konfiguration gespeichert (DPAPI/Live-Sync)."

    def _health_check_tunnel_after_mtu(self, tunnel_name: str, ping_target: str) -> Tuple[bool, str]:
        """
        Prueft unmittelbar nach einer Live-MTU-Aenderung mit 1-2 kleinen Paketen durch den Tunnel
        (sowie optionalem Handshake-Check bei ICMP-gesperrtem Ziel), ob der Tunnel stabil traegt.
        """
        target = (ping_target or "1.1.1.1").strip()
        for attempt in range(2):
            ok, ms = icmp_ping(target, timeout_ms=1400)
            if ok:
                return True, f"Tunnel-Ping OK ({ms} ms, Versuch {attempt + 1}/2)"

        # Fallback: pruefe frischen WireGuard-Handshake (< 180s), falls das Ping-Ziel ICMP blockiert
        wg_cli = self.find_wg_cli()
        if wg_cli:
            rc, out, _ = run_cmd([str(wg_cli), "show", tunnel_name, "latest-handshakes"], timeout=6)
            if rc == 0 and out:
                ts = self._parse_latest_handshake_timestamp(out)
                if ts > 0:
                    age = max(0, int(time.time()) - ts)
                    if age <= 180:
                        return True, f"Handshake aktiv (vor {age}s; ICMP-Ziel antwortete nicht)"
        return False, f"Tunnel-Ping zu {target} fehlgeschlagen (2/2) und kein aktueller Handshake"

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
        """Ermittelt alle Adapter (physisch & virtuell) inkl. Layer-2-Hardware-Medium, Default-Route 0.0.0.0/0, Gateway, DNS & MTU."""
        adapters: List[AdapterSummary] = []

        if is_windows():
            ps_scan = r"""
$nics = Get-NetAdapter -ErrorAction SilentlyContinue
$defaultRoutes = @(Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' })
$result = @()
foreach ($n in $nics) {
    $isUp = ($n.Status -eq 'Up')
    $ipCfg = Get-NetIPConfiguration -InterfaceIndex $n.ifIndex -ErrorAction SilentlyContinue
    $route = $defaultRoutes | Where-Object { $_.InterfaceIndex -eq $n.ifIndex } | Sort-Object RouteMetric | Select-Object -First 1
    $hasDefRoute = ($null -ne $route)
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
        $dnsList = $ipCfg.DNSServer | ForEach-Object { $_.ServerAddresses } | ForEach-Object { ([string]$_ -replace '\x00', '').Trim() } | Where-Object { $_ } | Select-Object -Unique -First 6
    }
    $mtuVal = if ($ipIf4 -and $ipIf4.NlMtu) { [string]$ipIf4.NlMtu } else { '—' }
    $physMedia = ([string]$n.PhysicalMediaType -replace '\x00', '').Trim()
    $ndisMedia = ([string]$n.NdisPhysicalMedium -replace '\x00', '').Trim()
    $isVirtProp = if ($null -ne $n.Virtual) { [bool]$n.Virtual } else { $false }
    $result += [PSCustomObject]@{
        Name              = ([string]$n.Name -replace '\x00', '').Trim()
        Description       = ([string]$n.InterfaceDescription -replace '\x00', '').Trim()
        PhysicalMediaType = $physMedia
        NdisMedium        = $ndisMedia
        LinkSpeed         = ([string]$n.LinkSpeed -replace '\x00', '').Trim()
        Gateway           = ($gw -replace '\x00', '').Trim()
        DnsServers        = if ($dnsList.Count -gt 0) { ($dnsList -join ', ') } else { 'Auto' }
        Mtu               = $mtuVal
        Ipv4              = [bool]($ipCfg -and $ipCfg.IPv4Address)
        Ipv6              = [bool]($ipCfg -and $ipCfg.IPv6Address)
        IsUp              = $isUp
        Metric            = $ifMetric
        IsHardware        = [bool]$n.HardwareInterface
        IsVirtualProp     = $isVirtProp
        HasDefaultRoute   = $hasDefRoute
    }
}
if ($result.Count -eq 0) { Write-Output '[]' } else { $result | ConvertTo-Json -Compress }
"""
            rc, out, _ = run_powershell(ps_scan, timeout=12)
            if rc == 0 and out:
                try:
                    parsed = sanitize_win_str(json.loads(out))
                    if isinstance(parsed, dict):
                        parsed = [parsed]
                    for item in parsed:
                        name = str(item.get("Name", ""))
                        desc = str(item.get("Description", ""))
                        is_hw = bool(item.get("IsHardware", True))
                        is_virt_prop = bool(item.get("IsVirtualProp", False))
                        is_virt = (not is_hw) or is_virt_prop or is_virtual_or_vpn_adapter(name, desc)
                        phys_media = str(item.get("PhysicalMediaType", "") or "")
                        ndis_media = str(item.get("NdisMedium", "") or "")
                        conn_type = classify_layer2_medium(
                            physical_media_type=phys_media,
                            ndis_physical_medium=ndis_media,
                            name=name,
                            description=desc,
                        )
                        try:
                            metric = int(item.get("Metric", 9999))
                        except (TypeError, ValueError):
                            metric = 9999
                        adapters.append(
                            AdapterSummary(
                                name=name,
                                description=desc,
                                conn_type=conn_type,
                                link_speed=str(item.get("LinkSpeed", "—")),
                                gateway=str(item.get("Gateway", "")),
                                dns_servers=str(item.get("DnsServers", "Auto")),
                                mtu=str(item.get("Mtu", "—")),
                                ipv4_enabled=bool(item.get("Ipv4", False)),
                                ipv6_enabled=bool(item.get("Ipv6", False)),
                                is_up=bool(item.get("IsUp", False)),
                                route_metric=metric,
                                is_virtual=is_virt,
                                physical_media_type=phys_media or ndis_media,
                                has_default_route=bool(item.get("HasDefaultRoute", False)),
                                is_hardware=is_hw and not is_virt_prop,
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
                    conn_type = classify_layer2_medium(name=if_name, description=if_name)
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
        # Sprach- & Umlaut-sichere UTF-8-Abfrage via CIM (verhindert CP850-Artefakte wie 'H chstleistung')
        ps_power = (
            "$p = Get-CimInstance -Namespace root\\cimv2\\power -ClassName Win32_PowerPlan "
            "-Filter \"IsActive='True'\" -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "if ($p) { [PSCustomObject]@{ Id = [string]$p.InstanceID; Name = [string]$p.ElementName } "
            "| ConvertTo-Json -Compress }"
        )
        rc_ps, out_ps, _ = run_powershell(ps_power, timeout=10)
        if rc_ps == 0 and out_ps.strip():
            try:
                data = json.loads(out_ps.strip())
                if isinstance(data, dict):
                    raw_id = str(data.get("Id") or "")
                    guid_m = re.search(
                        r"([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})",
                        raw_id,
                    )
                    guid = guid_m.group(1).lower() if guid_m else ""
                    name = str(data.get("Name") or "").strip()
                    if guid or name:
                        return guid, (name or guid)
            except Exception:
                pass

        # Fallback ueber powercfg.exe mit Popen, hartem Timeout, Prozessbaum-Cleanup und OEM-Codepage-Dekodierung
        try:
            pcfg_exe = find_system_tool("powercfg.exe")
            proc_p = subprocess.Popen(
                [str(pcfg_exe) if pcfg_exe else "powercfg.exe", "/getactivescheme"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                shell=False,
                creationflags=CREATE_NO_WINDOW,
            )
            try:
                raw_out, _raw_err = proc_p.communicate(timeout=10)
            except subprocess.TimeoutExpired:
                _terminate_process_tree(proc_p)
                return "", "Unbekannt"
            if proc_p.returncode != 0 or not raw_out:
                return "", "Unbekannt"
            oem_enc = "utf-8"
            try:
                cp_num = ctypes.windll.kernel32.GetOEMCP()
                if cp_num:
                    oem_enc = f"cp{cp_num}"
            except Exception:
                oem_enc = "cp850"
            out = raw_out.decode(oem_enc, errors="replace").strip()
        except Exception:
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

    def create_state_backup_snapshot(self, operation_name: str = "system_snapshot") -> Optional[Path]:
        """Erstellt einen SHA-256-verifizierten Pre-Flight-Snapshot inkl. Emergency-Rollback-Skript."""
        try:
            adapters: List[str] = []
            if is_windows():
                nic = self.detect_physical_nic()
                if nic and nic.get("Name"):
                    adapters.append(str(nic["Name"]))
            tunnel = self.get_selected_tunnel()
            conf_paths: List[Path] = []
            if tunnel:
                if is_windows() and is_tunnel_active(tunnel):
                    adapters.append(tunnel.name)
                if tunnel.conf_path and tunnel.conf_path.exists() and not tunnel.is_dpapi:
                    conf_paths.append(tunnel.conf_path)
            if is_windows() and is_admin() and not self.event_horizon.is_running and adapters:
                _ok_h, msg_h = self.event_horizon.recovery.heal_stale_loopback_dns(adapters)
                if "bereinigt" in msg_h:
                    self.logger.warn(f"[EventHorizon/Auto-Heal] {msg_h}")
            _snap, snap_path, _ps1_path = self.tx_rollback.create_verified_preflight_snapshot(
                operation=operation_name,
                adapter_names=adapters,
                wg_conf_paths=conf_paths,
            )
            return snap_path
        except PreflightSnapshotError as exc:
            self.logger.error(f"Pre-Flight-Snapshot fehlgeschlagen (Fail-Closed): {exc}")
            return None
        except Exception as exc:
            self.logger.warn(f"Backup-Snapshot Hinweis: {exc}")
            return None

    def run_stage1_max_power(self) -> bool:
        """
        STUFE 1 (Wissenschaftlich bereinigt — rein lesende Energieplan-Diagnose):
        Kein aggressives Umschalten auf 'Ultimative Leistung', kein USB-Suspend=0, kein PCIe-ASPM=0
        (keine messbare VPN-Durchsatzverbesserung unter Windows 11, schuetzt Modern-Standby-Systeme).
        """
        self.logger.info("=== STUFE 1: Windows-11 Energieplan-Diagnose (rein lesend) ===")
        guid, active_name = self.get_active_power_scheme()
        self.state.power_label = active_name or "Windows-Standard"
        self.state.power_status = "OK"
        self.logger.ok(
            f"Energieplan verifiziert (unveraendert belassen): {self.state.power_label}"
            f"{f' ({guid})' if guid else ''}. Placebo-/Risiko-Power-Tweaks dauerhaft deaktiviert."
        )
        return True

    # ------------------------------------------------------------------
    # STUFE 2: PHYSISCHE NETZWERKKARTE — REIN LESENDE DIAGNOSE (ZERO-RESET)
    # ------------------------------------------------------------------

    def detect_physical_nic(self, auto_correct_config: bool = True) -> Optional[Dict[str, Any]]:
        """
        Erkennt die aktive physische Netzwerkkarte mittels select_primary_adapter (gewinnende 0.0.0.0/0-Route)
        und korrigiert veraltete/virtuelle 'selected_adapter'-Einträge in user_config.json automatisch.
        """
        if not is_windows():
            return None
        adapters = self._scan_adapters_readonly()
        preferred = str(self.config.get("selected_adapter", "") or "").strip()
        chosen: Optional[AdapterSummary] = None
        if preferred:
            chosen = next(
                (
                    a
                    for a in adapters
                    if a.name == preferred and a.is_up and not a.is_virtual and has_valid_gateway(a.gateway)
                ),
                None,
            )
            if chosen is None:
                chosen = next(
                    (a for a in adapters if a.name == preferred and a.is_up and not a.is_virtual),
                    None,
                )
        if chosen is None:
            chosen = select_primary_adapter(adapters)
            if chosen is not None and auto_correct_config and preferred and preferred != chosen.name:
                self.config.set("selected_adapter", chosen.name)
                self.logger.info(
                    f"[Schritt 1] Veralteten/ungültigen Adapter '{preferred}' in user_config.json automatisch "
                    f"auf realen physischen Uplink '{chosen.name}' ({chosen.conn_type}) korrigiert."
                )
            elif chosen is not None and auto_correct_config and not preferred:
                self.config.set("selected_adapter", chosen.name)
        if chosen is None:
            return None
        return {
            "Name": chosen.name,
            "Description": chosen.description,
            "ConnType": chosen.conn_type,
            "PhysicalMediaType": chosen.physical_media_type,
            "LinkSpeed": chosen.link_speed,
            "Gateway": chosen.gateway if has_valid_gateway(chosen.gateway) else "",
            "DnsServers": chosen.dns_servers,
            "Mtu": chosen.mtu,
            "RouteMetric": chosen.route_metric,
            "IsUp": bool(chosen.is_up),
            "Ipv4": bool(chosen.ipv4_enabled),
            "Ipv6": bool(chosen.ipv6_enabled),
        }

    def detect_default_gateway(self) -> Optional[str]:
        """
        Ermittelt das aktive IPv4-Standard-Gateway rein lesend via Windows-Routingtabelle
        (Get-NetRoute -DestinationPrefix '0.0.0.0/0') mit sicherem Adapter-Fallback.
        Wirft auch im Offline-Zustand niemals eine Exception.
        """
        if not is_windows():
            return None
        try:
            ps_gw = (
                "$r = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
                "Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | "
                "Sort-Object -Property RouteMetric, InterfaceMetric | "
                "Select-Object -First 1 -Property NextHop, InterfaceAlias; "
                "if ($r) { $r | ConvertTo-Json -Compress }"
            )
            rc, out, _ = run_powershell(ps_gw, timeout=8)
            if rc == 0 and out.strip():
                data = json.loads(out.strip())
                if isinstance(data, list) and data:
                    data = data[0]
                if isinstance(data, dict):
                    hop = str(data.get("NextHop") or "").strip()
                    if has_valid_gateway(hop):
                        self.state.nic_gateway = hop
                        return hop
        except Exception:
            pass

        try:
            nic = self.detect_physical_nic()
            if nic:
                gw = str(nic.get("Gateway") or "").strip()
                if has_valid_gateway(gw):
                    self.state.nic_gateway = gw
                    return gw
        except Exception:
            pass
        return None

    def run_readonly_tcp_rss_diagnostics(self, nic_name: str) -> Dict[str, str]:
        """Prueft RSS & Windows-TCP-Autotuning strikt lesend und sprachunabhaengig per PowerShell-JSON."""
        info = {"rss": "unbekannt", "tcp_autotuning": "unbekannt"}
        if not is_windows():
            return info
        ps_diag = (
            f"$nic = Get-NetAdapter -Name {ps_quote(nic_name)} -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "$r = $null; "
            "if ($nic) { "
            "  $r = Get-NetAdapterRss -ErrorAction SilentlyContinue | "
            "    Where-Object { $_.ifIndex -eq $nic.ifIndex -or $_.Name -eq $nic.Name } | Select-Object -First 1 "
            "} else { "
            f"  $r = Get-NetAdapterRss -Name {ps_quote(nic_name)} -ErrorAction SilentlyContinue | Select-Object -First 1 "
            "}; "
            "$t = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue | Select-Object -First 1; "
            "if (-not $t) { "
            "  $t = Get-NetTCPSetting -ErrorAction SilentlyContinue | "
            "    Where-Object { $_.AutoTuningLevelLocal } | Select-Object -First 1 "
            "}; "
            "[PSCustomObject]@{ "
            "RssEnabled = if ($r -and $null -ne $r.Enabled) { [bool]$r.Enabled } else { $null }; "
            "AutoTuning = if ($t -and $null -ne $t.AutoTuningLevelLocal) { [string]$t.AutoTuningLevelLocal } else { '' } "
            "} | ConvertTo-Json -Compress"
        )
        rc, out, err = run_powershell(ps_diag, timeout=10)
        if rc != 0:
            self.logger.warn(
                f"[Diagnose] RSS/TCP-Abfrage fehlgeschlagen (rc={rc}): {(err or out or 'Keine Ausgabe').strip()}"
            )
            return info
        raw = (out or "").strip()
        if not raw:
            self.logger.warn(
                f"[Diagnose] RSS/TCP-Abfrage lieferte leere Ausgabe (stderr={(err or '').strip()!r})."
            )
            return info
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                rss_missing_key = "RssEnabled" not in data
                rss_val = data.get("RssEnabled")
                if isinstance(rss_val, bool):
                    info["rss"] = "Enabled" if rss_val else "Disabled"
                elif rss_val is None and not rss_missing_key:
                    # Normalfall bei vielen Consumer-Realtek-GbE-Treibern ohne RSS-Unterstuetzung
                    info["rss"] = "nicht unterstützt / deaktiviert"
                elif rss_val is not None and str(rss_val).strip():
                    info["rss"] = str(rss_val).strip()
                auto_val = str(data.get("AutoTuning") or "").strip()
                if auto_val:
                    info["tcp_autotuning"] = auto_val
                if rss_missing_key or info["tcp_autotuning"] == "unbekannt":
                    self.logger.warn(
                        f"[Diagnose] Unvollstaendige RSS/TCP-JSON-Daten fuer '{nic_name}': {raw}"
                    )
                return info
            self.logger.warn(f"[Diagnose] Unerwartetes RSS/TCP-JSON-Format: {raw}")
        except Exception as exc:
            first_line = raw.splitlines()[0].strip()
            if first_line in ("Enabled", "Disabled"):
                info["rss"] = first_line
            else:
                self.logger.warn(f"[Diagnose] RSS/TCP-JSON-Parsing fehlgeschlagen ({type(exc).__name__}: {exc}): {raw!r}")
        return info

    def run_stage2_nic_tuning(self) -> Optional[Dict[str, Any]]:
        """
        STUFE 2 (Wissenschaftlich bereinigt — rein lesende NIC-/RSS-/TCP-Diagnose):
        KEINE Schreibzugriffe auf *EEE/GigaLite/PowerSavingMode, KEIN Restart-NetAdapter,
        KEINE Telemetrie-Registry-/Dienst-Eingriffe (schuetzt Intel I225-V/Realtek 2.5GbE & FRITZ!Box).
        """
        self.logger.info("=== STUFE 2: Physische Netzwerkkarte & Stack-Diagnose (rein lesend, Zero-Reset) ===")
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
        self.logger.ok(
            f"Aktiver physischer Adapter erkannt (unveraendert belassen): {nic_name} "
            f"[{nic.get('Description')}] @ {nic.get('LinkSpeed')}"
        )

        diag = self.run_readonly_tcp_rss_diagnostics(nic_name)
        self.logger.info(
            f"[Diagnose] RSS: {diag['rss']} | TCP-Autotuning: {diag['tcp_autotuning']} "
            "(physischer Adapter wird niemals neu gestartet)."
        )

        self.state.nic_status = "OK"
        return nic

    # ------------------------------------------------------------------
    # STUFE 3: TRANSAKTIONALE WIREGUARD-FIREWALL-REGEL (OHNE WMI-FULL-SCAN)
    # ------------------------------------------------------------------

    def run_stage3_firewall(self) -> bool:
        self.logger.info("=== STUFE 3: Transaktionale WireGuard-Firewall-Regel (UDP Out) ===")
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
        -DisplayName 'Win11 NetMax AI - WireGuard Outbound UDP' `
        -Description 'Explizite Allow-Regel fuer WireGuard VPN (ausgehend UDP).' `
        -Direction Outbound `
        -Action Allow `
        -Protocol UDP `
        -Program $program `
        -Profile Any `
        -Enabled True | Out-Null
    $actionTaken = 'created'
}}

[PSCustomObject]@{{
    ActionTaken = $actionTaken
    Program     = $program
}} | ConvertTo-Json -Compress
"""
        rc, out, err = run_powershell(ps_fw, timeout=12)
        if rc == 0 and out:
            try:
                res = json.loads(out)
                self.logger.ok(
                    f"Firewall-Allow-Regel '{FW_RULE_NAME}' ({res.get('ActionTaken')}) für {res.get('Program')} (UDP Outbound) aktiv."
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
        rc, out, _ = run_powershell(ps_gw, timeout=12)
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

    def _get_gateway_mac(self, gateway: str) -> str:
        """Ermittelt die Link-Layer/MAC-Adresse des Gateways (rein lesend fuer Netzwerk-Fingerprint)."""
        gw = (gateway or "").replace("\x00", "").strip()
        if not gw or not is_windows():
            return ""
        try:
            ps_mac = (
                f"$n = Get-NetNeighbor -IPAddress {ps_quote(gw)} -AddressFamily IPv4 -ErrorAction SilentlyContinue | "
                "Where-Object { $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^00(-00){5}$' } | "
                "Select-Object -First 1 -ExpandProperty LinkLayerAddress; "
                "if ($n) { Write-Output ([string]$n) }"
            )
            rc, out, _ = run_powershell(ps_mac, timeout=6)
            if rc == 0 and out.strip():
                return out.strip().splitlines()[0].strip()
        except Exception:
            pass
        return ""

    @staticmethod
    def _tcp_connect_probe(host: str, port: int, timeout_sec: float = 1.5) -> bool:
        """Schneller TCP-Connect-Fallback (z. B. Router Port 80/443 oder 1.1.1.1:443)."""
        if not is_valid_host_or_ip(host):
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
            rc, out, err = run_powershell(ps_svc, timeout=12)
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

        non_admin_windows = is_windows() and not is_admin()
        for directory in self.get_conf_search_dirs():
            dir_is_official = str(directory).casefold() in official_dirs
            try:
                dir_exists = directory.exists()
            except PermissionError:
                restricted = True
                continue
            if not dir_exists:
                continue
            if non_admin_windows and dir_is_official:
                # Ohne Adminrechte keinen Zugriff auf Program Files\WireGuard\Data\Configurations versuchen ([WinError 5])
                restricted = True
                continue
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
                            info.management_mode = "live_only_managed"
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
                            info.management_mode = "file"
                            mtu, dns, endpoint = self.parse_wg_conf(entry)
                            info.mtu = mtu
                            info.dns = dns
                            info.endpoint = endpoint
                            try:
                                raw_c = entry.read_text(encoding="utf-8", errors="replace")
                                ok_cli, _ = validate_client_config(raw_c)
                                if not ok_cli:
                                    info.management_mode = "broken_server_config"
                                else:
                                    m_c = parse_wg_conf_full(raw_c, entry)
                                    self.save_tunnel_routing_metadata(
                                        t_name,
                                        endpoint_host=m_c.endpoint_host,
                                        tunnel_dns=m_c.dns_servers,
                                        allowed_ips=m_c.allowed_ips,
                                    )
                            except Exception:
                                pass
            except PermissionError:
                restricted = True
            except Exception:
                pass

        for item in found.values():
            if item.is_dpapi or (item.conf_path is not None and item.conf_path.name.endswith(".dpapi")):
                item.management_mode = "live_only_managed"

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
                f"[{context}] Fremd-VPN-Dienst '{tunnel_name}' erkannt – wird von Win11 NetMax AI NICHT automatisch beendet "
                "oder umgeschrieben (zum manuellen Verwalten bitte explizit im Dropdown auswaehlen)."
            )

    def _warn_watchdog_skip_once(self, tunnel_name: str, reason: str) -> None:
        """Protokolliert Watchdog-Schutz-Hinweise pro Tunnel + Grund genau 1x bis zum Statuswechsel."""
        clean_name = (tunnel_name or "").strip()
        clean_reason = (reason or "").strip()
        norm_name = clean_name.casefold()
        if self._active_watchdog_skips.get(norm_name) != clean_reason:
            self._active_watchdog_skips[norm_name] = clean_reason
            self.logger.warn(
                f"[Watchdog-Schutz] Tunnel '{clean_name}' übersprungen – {clean_reason}"
            )

    def _reset_watchdog_skip_state(self, tunnel_name: str = "") -> None:
        """Setzt den gemerkten Watchdog-Skip- & Fehler-Hinweis-Status bei Statuswechsel zurueck."""
        if tunnel_name:
            norm = tunnel_name.strip().casefold()
            self._active_watchdog_skips.pop(norm, None)
            self._active_watchdog_failure_logged.pop(norm, None)
        else:
            self._active_watchdog_skips.clear()
            self._active_watchdog_failure_logged.clear()

    @staticmethod
    def _format_single_line_ps_error(err: str) -> str:
        """Kuerzt mehrzeilige PowerShell-Service-Stacktraces auf Erste-Zeile + FullyQualifiedErrorId."""
        lines = [ln.strip() for ln in (err or "").splitlines() if ln.strip()]
        if not lines:
            return "Unbekannter Dienstfehler"
        first_line = lines[0]
        fqid = ""
        for ln in lines[1:]:
            if "FullyQualifiedErrorId" in ln:
                parts = ln.split(":", 1)
                fqid = parts[1].strip() if len(parts) == 2 else ln
                break
        if fqid and fqid not in first_line:
            return f"{first_line} ({fqid})"
        return first_line

    def get_selected_tunnel(self, exclude_isolated: bool = False) -> Optional[TunnelInfo]:
        tunnels = self.discover_tunnels()
        if not tunnels:
            return None
        ignored = list(self.get_ignored_tunnels())
        if exclude_isolated:
            with self.coordinator._meta_lock:
                ignored.extend(self.coordinator.isolated_tunnels)
        saved = str(self.config.get("selected_tunnel", "")).strip()
        if exclude_isolated and self.coordinator.is_tunnel_isolated(saved):
            saved = ""
        chosen = select_active_or_preferred_tunnel(
            tunnels,
            saved_name=saved,
            managed_tunnels=self.get_managed_tunnels(),
            ignored_tunnels=ignored,
        )
        if chosen and chosen.name != saved:
            if not (exclude_isolated and self.coordinator.is_tunnel_isolated(chosen.name)):
                self.config.set("selected_tunnel", chosen.name)
            if is_tunnel_active(chosen) and saved:
                self.logger.info(
                    f"Aktiver WireGuard-Tunnel '{chosen.name}' live erkannt – Steuerung automatisch synchronisiert."
                )
        if exclude_isolated and chosen and self.coordinator.is_tunnel_isolated(chosen.name):
            return None
        return chosen

    def get_interface_mtu(self, tunnel_name: str, address_family: str = "IPv4") -> Optional[int]:
        """Liest die aktuelle Live-MTU (IPv4 oder IPv6) des aktiven WireGuard-/Wintun-Interfaces."""
        if not is_windows():
            return None
        af = "IPv6" if str(address_family).upper() == "IPV6" else "IPv4"
        ps = f"""
$if = Get-NetIPInterface -InterfaceAlias {ps_quote(tunnel_name)} -AddressFamily {af} -ErrorAction SilentlyContinue
if ($if -and $if.NlMtu) {{ Write-Output ([int]$if.NlMtu) }}
"""
        rc, out, _ = run_powershell(ps, timeout=10)
        if rc == 0 and out.strip().isdigit():
            val = int(out.strip())
            if 576 <= val <= 9000:
                return val
        return None

    def set_tunnel_target_mtu(self, tunnel_name: str, mtu: int) -> int:
        """Persistiert target_mtu pro Tunnel (insbesondere fuer verschluesselte .conf.dpapi-Profile)."""
        safe_val = max(WG_MTU_MIN_FLOOR, min(1440, int(mtu)))
        clean_name = (tunnel_name or "").strip()
        if clean_name:
            raw_map = self.config.get("tunnel_target_mtus", {})
            mtu_map: Dict[str, int] = dict(raw_map) if isinstance(raw_map, dict) else {}
            mtu_map[clean_name] = safe_val
            self.config.set("tunnel_target_mtus", mtu_map)
        self.config.set("target_mtu", safe_val)
        return safe_val

    def get_target_mtu(self, tunnel_name: str = "") -> int:
        """
        Liefert die konfigurierte Ziel-MTU (pro Tunnel aus tunnel_target_mtus fuer .conf.dpapi-Sync,
        Fallback globale target_mtu / Standard 1360, strikt >= RFC-Minimum 1280 B).
        """
        clean_name = (tunnel_name or "").strip()
        if clean_name:
            raw_map = self.config.get("tunnel_target_mtus", {})
            if isinstance(raw_map, dict):
                cand = raw_map.get(clean_name)
                if cand is None:
                    for k, v in raw_map.items():
                        if str(k).casefold() == clean_name.casefold():
                            cand = v
                            break
                if cand is not None:
                    try:
                        t_val = int(cand)
                        if WG_MTU_MIN_FLOOR <= t_val <= 1440:
                            return t_val
                    except (TypeError, ValueError):
                        pass
        try:
            val = int(self.config.get("target_mtu", WG_MTU_CABLE_DEFAULT))
            if val < WG_MTU_MIN_FLOOR:
                return WG_MTU_MIN_FLOOR
            if val <= 1440:
                return val
        except (TypeError, ValueError):
            pass
        return WG_MTU_CABLE_DEFAULT

    def _resolve_current_network_fingerprint(self, allow_live_probe: bool = False) -> str:
        """Ermittelt die aktuelle Netzwerk-ID deterministisch (rein aus State/Memory, optional mit Live-Gateway-Probe)."""
        fp = (self.coordinator.last_fingerprint_id or "").strip()
        if fp:
            return fp
        gw = (self.state.nic_gateway or "").strip()
        if not gw or gw == "—":
            gw = ""
            if allow_live_probe:
                try:
                    gw = (self.detect_default_gateway() or "").strip()
                except Exception:
                    gw = ""
        nic_name = (self.state.nic_name or "").strip()
        if nic_name in ("Kein Adapter", "Kein aktiver Adapter", "—"):
            nic_name = ""
        if not gw and not nic_name:
            return ""
        try:
            fp_meta = self.network_memory.build_fingerprint(
                gateway_ip=gw,
                gateway_mac="",
                nic_type="LAN",
                nic_name=nic_name,
                dual_stack_ipv6=bool(self.config.get("scientific_ipv6_reserve", True)),
                nat_loopback=False,
            )
            fp = str(fp_meta.get("fingerprint_id") or "").strip()
            if fp:
                self.coordinator.last_fingerprint_id = fp
            return fp
        except Exception:
            return ""

    def _load_persisted_quarantine_state(self) -> None:
        """
        Laedt persistierte Netzwerk-Quarantaene-Eintraege aus user_config.json in den IntentWatchdog.
        Unterstuetzt kanonisches Schema quarantined_tunnels[<network_id>][<tunnel>] sowie Legacy tunnel_quarantine_by_net.
        """
        raw_new = self.config.get("quarantined_tunnels", {})
        if isinstance(raw_new, dict):
            for net_id, tunnels_map in raw_new.items():
                fp = str(net_id or "").strip()
                if not fp or not isinstance(tunnels_map, dict):
                    continue
                for t_name, entry in tunnels_map.items():
                    if not t_name:
                        continue
                    reason = (
                        str(entry.get("reason") or "TUNNEL_KEIN_INTERNET").strip()
                        if isinstance(entry, dict)
                        else str(entry or "TUNNEL_KEIN_INTERNET").strip()
                    )
                    self.intent_watchdog.quarantine_no_internet(str(t_name), fp, reason)

        raw_q = self.config.get("tunnel_quarantine_by_net", {})
        if isinstance(raw_q, dict):
            for t_name, entry in raw_q.items():
                if not isinstance(entry, dict):
                    continue
                fp = str(entry.get("network_id") or "").strip()
                reason = str(entry.get("reason") or "TUNNEL_KEIN_INTERNET").strip()
                if t_name and fp:
                    self.intent_watchdog.quarantine_no_internet(str(t_name), fp, reason)

    def _persist_quarantine_state(self, tunnel_name: str, network_fingerprint: str, reason: str) -> None:
        """
        Persistiert Netzwerk-Quarantaene unter quarantined_tunnels[<network_id>][<tunnel>]
        (inkl. Grund + ISO-Zeitstempel) in user_config.json (ueberlebt Neustarts).
        """
        clean_name = (tunnel_name or "").strip()
        fp = (network_fingerprint or "").strip() or self._resolve_current_network_fingerprint()
        if not clean_name or not fp:
            return
        clean_reason = (reason or "TUNNEL_KEIN_INTERNET").strip()
        ts_iso = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")

        raw_new = self.config.get("quarantined_tunnels", {})
        qt_map: Dict[str, Any] = dict(raw_new) if isinstance(raw_new, dict) else {}
        net_bucket = dict(qt_map.get(fp)) if isinstance(qt_map.get(fp), dict) else {}
        net_bucket[clean_name] = {
            "reason": clean_reason,
            "timestamp": ts_iso,
        }
        qt_map[fp] = net_bucket
        self.config.set("quarantined_tunnels", qt_map)

        # Rueckwaertskompatibler Spiegel fuer aeltere Leser
        raw_q = self.config.get("tunnel_quarantine_by_net", {})
        q_map: Dict[str, Any] = dict(raw_q) if isinstance(raw_q, dict) else {}
        q_map[clean_name] = {
            "network_id": fp,
            "reason": clean_reason,
            "timestamp": ts_iso,
        }
        self.config.set("tunnel_quarantine_by_net", q_map)

    def _clear_persisted_quarantine(self, tunnel_name: str, network_fingerprint: str = "") -> None:
        """Entfernt persistierte Netzwerk-Quarantaene fuer einen Tunnel (bei explizitem Retry oder gezieltem Netzwerk)."""
        clean_name = (tunnel_name or "").strip()
        if not clean_name:
            return
        fp = (network_fingerprint or "").strip()

        raw_new = self.config.get("quarantined_tunnels", {})
        if isinstance(raw_new, dict):
            qt_updated: Dict[str, Any] = {}
            changed_new = False
            for net_id, bucket in raw_new.items():
                if not isinstance(bucket, dict):
                    continue
                if fp and str(net_id).strip() != fp:
                    qt_updated[net_id] = bucket
                    continue
                filtered = {k: v for k, v in bucket.items() if str(k).casefold() != clean_name.casefold()}
                if len(filtered) != len(bucket):
                    changed_new = True
                if filtered:
                    qt_updated[net_id] = filtered
            if changed_new:
                self.config.set("quarantined_tunnels", qt_updated)

        raw_q = self.config.get("tunnel_quarantine_by_net", {})
        if isinstance(raw_q, dict):
            updated = {k: v for k, v in raw_q.items() if str(k).casefold() != clean_name.casefold()}
            if len(updated) != len(raw_q):
                self.config.set("tunnel_quarantine_by_net", updated)

    def get_tunnel_routing_metadata(self, tunnel_name: str) -> Dict[str, Any]:
        """
        Liefert unkritische gecachte Routing-Metadaten pro Tunnel (niemals Keys!) aus user_config.json.
        Liest primaer aus tunnel_metadata_cache[<tunnel>] mit Fallback auf Legacy tunnel_routing_cache.
        """
        clean_name = (tunnel_name or "").strip()
        if not clean_name:
            return {}
        entry = None
        for key_name in ("tunnel_metadata_cache", "tunnel_routing_cache"):
            raw_cache = self.config.get(key_name, {})
            if not isinstance(raw_cache, dict):
                continue
            cand = raw_cache.get(clean_name)
            if cand is None:
                for k, v in raw_cache.items():
                    if str(k).casefold() == clean_name.casefold():
                        cand = v
                        break
            if isinstance(cand, dict):
                entry = cand
                break
        if not isinstance(entry, dict):
            return {}
        dns_v4 = [str(x).strip() for x in (entry.get("tunnel_dns_v4") or []) if str(x).strip()]
        dns_v6 = [str(x).strip() for x in (entry.get("tunnel_dns_v6") or []) if str(x).strip()]
        dns_all = [str(x).strip() for x in (entry.get("tunnel_dns") or []) if str(x).strip()]
        if not dns_all and (dns_v4 or dns_v6):
            dns_all = dns_v4 + dns_v6
        if not dns_v4 and not dns_v6 and dns_all:
            for d in dns_all:
                try:
                    ip_obj = ipaddress.ip_address(d)
                    if ip_obj.version == 4:
                        dns_v4.append(d)
                    else:
                        dns_v6.append(d)
                except ValueError:
                    pass
        ep_port_raw = entry.get("endpoint_port")
        ep_port: Optional[int] = None
        try:
            if ep_port_raw is not None and str(ep_port_raw).strip():
                ep_port = int(ep_port_raw)
        except (TypeError, ValueError):
            ep_port = None
        return {
            "endpoint_host": str(entry.get("endpoint_host") or "").strip(),
            "endpoint_ip": str(entry.get("endpoint_ip") or "").strip(),
            "endpoint_port": ep_port,
            "tunnel_dns_v4": dns_v4,
            "tunnel_dns_v6": dns_v6,
            "tunnel_dns": dns_all,
            "allowed_ips": [str(x).strip() for x in (entry.get("allowed_ips") or []) if str(x).strip()],
            "is_full_tunnel": bool(entry.get("is_full_tunnel", False)),
        }

    def save_tunnel_routing_metadata(
        self,
        tunnel_name: str,
        *,
        endpoint_host: str = "",
        endpoint_ip: str = "",
        endpoint_port: Optional[int] = None,
        tunnel_dns: Optional[Sequence[str]] = None,
        tunnel_dns_v4: Optional[Sequence[str]] = None,
        tunnel_dns_v6: Optional[Sequence[str]] = None,
        allowed_ips: Optional[Sequence[str]] = None,
        is_full_tunnel: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """
        Speichert ausschliesslich unkritische Routing-Metadaten (niemals Private-/Public-/Preshared-Keys!)
        pro Tunnel in user_config.json unter tunnel_metadata_cache[<tunnel>],
        damit auch .conf.dpapi-Profile VOR dem Start geprueft werden koennen.
        """
        clean_name = (tunnel_name or "").strip()
        if not clean_name:
            return {}
        existing = self.get_tunnel_routing_metadata(clean_name)
        ep_host = (endpoint_host or "").strip().strip("[]") or existing.get("endpoint_host", "")
        ep_ip = (endpoint_ip or "").strip().strip("[]") or existing.get("endpoint_ip", "")
        if not ep_ip and ep_host:
            try:
                ep_ip = str(ipaddress.ip_address(ep_host))
            except ValueError:
                pass
        ep_port = endpoint_port if endpoint_port is not None else existing.get("endpoint_port")

        raw_dns_list: List[str] = []
        if tunnel_dns is not None and any(str(x).strip() for x in tunnel_dns):
            raw_dns_list = [str(x).strip() for x in tunnel_dns if str(x).strip()]
        else:
            raw_dns_list = list(existing.get("tunnel_dns") or [])

        v4_list: List[str] = (
            [str(x).strip() for x in tunnel_dns_v4 if str(x).strip()]
            if tunnel_dns_v4 is not None and any(str(x).strip() for x in tunnel_dns_v4)
            else []
        )
        v6_list: List[str] = (
            [str(x).strip() for x in tunnel_dns_v6 if str(x).strip()]
            if tunnel_dns_v6 is not None and any(str(x).strip() for x in tunnel_dns_v6)
            else []
        )
        for d in raw_dns_list:
            try:
                ip_obj = ipaddress.ip_address(d)
                if ip_obj.version == 4 and d not in v4_list:
                    v4_list.append(d)
                elif ip_obj.version == 6 and d not in v6_list:
                    v6_list.append(d)
            except ValueError:
                pass
        if not v4_list:
            v4_list = list(existing.get("tunnel_dns_v4") or [])
        if not v6_list:
            v6_list = list(existing.get("tunnel_dns_v6") or [])
        clean_dns: List[str] = []
        for item in raw_dns_list + v4_list + v6_list:
            if item and item not in clean_dns:
                clean_dns.append(item)

        clean_aips = (
            [str(x).strip() for x in allowed_ips if str(x).strip()]
            if allowed_ips is not None and any(str(x).strip() for x in allowed_ips)
            else list(existing.get("allowed_ips") or [])
        )
        if is_full_tunnel is None:
            if clean_aips:
                full_flag = any(a in ("0.0.0.0/0", "::/0") for a in clean_aips)
            else:
                full_flag = bool(existing.get("is_full_tunnel", False))
        else:
            full_flag = bool(is_full_tunnel)

        record = {
            "endpoint_host": ep_host,
            "endpoint_ip": ep_ip,
            "endpoint_port": ep_port,
            "tunnel_dns_v4": v4_list,
            "tunnel_dns_v6": v6_list,
            "tunnel_dns": clean_dns,
            "allowed_ips": clean_aips,
            "is_full_tunnel": full_flag,
        }
        if not (ep_host or ep_ip or clean_dns or clean_aips):
            return existing
        if record == existing:
            return record

        raw_meta = self.config.get("tunnel_metadata_cache", {})
        meta_map: Dict[str, Any] = dict(raw_meta) if isinstance(raw_meta, dict) else {}
        meta_map[clean_name] = record
        self.config.set("tunnel_metadata_cache", meta_map)

        # Rueckwaertskompatibler Spiegel fuer tunnel_routing_cache
        raw_cache = self.config.get("tunnel_routing_cache", {})
        cache_map: Dict[str, Any] = dict(raw_cache) if isinstance(raw_cache, dict) else {}
        cache_map[clean_name] = record
        self.config.set("tunnel_routing_cache", cache_map)
        return record

    def get_adapter_dns_servers(
        self,
        interface_alias: str,
        address_family: Optional[str] = None,
    ) -> List[str]:
        """Liest aktuelle DNS-Server (optional gefiltert nach IPv4/IPv6) eines Windows-Adapters rein lesend."""
        alias = sanitize_win_str(interface_alias or "")
        if not alias or not is_windows():
            return []
        af_arg = ""
        if address_family in ("IPv4", "IPv6"):
            af_arg = f" -AddressFamily {address_family}"
        ps = (
            f"@(Get-DnsClientServerAddress -InterfaceAlias {ps_quote(alias)}{af_arg} -ErrorAction SilentlyContinue "
            "| ForEach-Object { $_.ServerAddresses } "
            "| ForEach-Object { ([string]$_ -replace '\\x00', '').Trim() } "
            "| Where-Object { $_ } | Select-Object -Unique) | ConvertTo-Json -Compress"
        )
        try:
            rc, out, _ = run_powershell(ps, timeout=8)
        except Exception:
            return []
        if rc == 0 and out and out.strip():
            try:
                parsed = sanitize_win_str(json.loads(out))
                if isinstance(parsed, str):
                    return [parsed] if parsed else []
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except Exception:
                pass
        return []

    def detect_active_tunnel_dns_ipv4(self, tunnel_name: str) -> str:
        """
        FIX 1: Liest die aktive IPv4-Tunnel-DNS-IP live vom WireGuard-Interface aus
        (entscheidend fuer .conf.dpapi-Profile), mit sicherem Fallback auf gespeicherte Tunnel-Metadaten.
        """
        clean = (tunnel_name or "").strip()
        if not clean:
            return ""
        candidates: List[str] = []
        if is_windows():
            candidates.extend(self.get_adapter_dns_servers(clean, address_family="IPv4"))
        if not candidates:
            cached = self.get_tunnel_routing_metadata(clean)
            if isinstance(cached.get("tunnel_dns"), list):
                candidates.extend(str(x).strip() for x in cached["tunnel_dns"] if str(x).strip())
            for t in (self.state.tunnels or []):
                if t.name.casefold() == clean.casefold() and t.dns:
                    candidates.extend(p.strip() for p in re.split(r"[,\s]+", t.dns) if p.strip())
                    break
        for cand in candidates:
            try:
                ip_obj = ipaddress.ip_address(cand)
                if isinstance(ip_obj, ipaddress.IPv4Address) and not ip_obj.is_loopback and not ip_obj.is_unspecified:
                    return str(ip_obj)
            except ValueError:
                continue
        return ""

    def is_active_tunnel_ipv4_only(self, tunnel_name: str) -> bool:
        """
        FIX 1: Prueft, ob ein aktiver WireGuard-Tunnel IPv4-only ist (keine globale IPv6-Default-Route ::/0).
        Verhindert IPv6-Blackhole-Timeouts im Pre-Flight & Upstream-Client.
        """
        clean = sanitize_win_str((tunnel_name or "").strip())
        if not clean:
            return False
        if is_windows():
            ps = (
                f"$r6 = @(Get-NetRoute -InterfaceAlias {ps_quote(clean)} -AddressFamily IPv6 -ErrorAction SilentlyContinue "
                "| Where-Object { $_.DestinationPrefix -eq '::/0' }); "
                f"$r4 = @(Get-NetRoute -InterfaceAlias {ps_quote(clean)} -AddressFamily IPv4 -ErrorAction SilentlyContinue "
                "| Where-Object { $_.DestinationPrefix -eq '0.0.0.0/0' }); "
                "if ($r6.Count -eq 0 -and $r4.Count -gt 0) { Write-Output 'IPV4_ONLY' } "
                "elseif ($r6.Count -gt 0) { Write-Output 'DUAL_STACK' } "
                "else { Write-Output 'UNKNOWN' }"
            )
            try:
                rc, out, _ = run_powershell(ps, timeout=8)
                if rc == 0 and out:
                    verdict = out.strip().splitlines()[-1].strip().upper()
                    if verdict == "IPV4_ONLY":
                        return True
                    if verdict == "DUAL_STACK":
                        return False
            except Exception:
                pass
        cached = self.get_tunnel_routing_metadata(clean)
        allowed = cached.get("allowed_ips") if isinstance(cached.get("allowed_ips"), list) else []
        if allowed:
            has_v4_default = any(str(a).strip() == "0.0.0.0/0" for a in allowed)
            has_v6_default = any(str(a).strip() == "::/0" for a in allowed)
            if has_v4_default and not has_v6_default:
                return True
            if has_v6_default:
                return False
        for t in (self.state.tunnels or []):
            if t.name.casefold() == clean.casefold():
                t_allowed = getattr(t, "allowed_ips", None) or []
                has_v4 = any("0.0.0.0/0" in str(a) or "." in str(a) for a in t_allowed)
                has_v6 = any("::/0" in str(a) for a in t_allowed)
                if has_v4 and not has_v6:
                    return True
                if has_v6:
                    return False
                t_addr = str(getattr(t, "address", "") or "")
                if t_addr and ":" not in t_addr:
                    return True
                break
        return False

    # ------------------------------------------------------------------
    # FIX 4 (v2.4.2): IPv6-Sackgassen-Schutz (AAAA-Filter-Sync)
    # ------------------------------------------------------------------

    def probe_ipv6_tunnel_reachability(self, timeout_sec: float = 1.5) -> Tuple[bool, str]:
        """Reale IPv6-TCP-Probe zu [2606:4700:4700::1111]:443 oder [2620:fe::fe]:443 (Timeout 1.5 s)."""
        return probe_ipv6_tunnel_reachability(timeout_sec=timeout_sec)

    def sync_ipv6_aaaa_filter_for_tunnel(self, tunnel_name: str, tunnel_active: bool) -> bool:
        """
        Prueft bei aktivem WireGuard-Tunnel die reale IPv6-Erreichbarkeit und schaltet
        event_horizon.strip_aaaa_when_ipv4_only deterministisch um.
        Gibt True zurueck, wenn der AAAA-Filter aktiv ist.
        """
        clean = (tunnel_name or "").strip()
        if not tunnel_active or not clean:
            self.event_horizon.set_strip_aaaa_when_ipv4_only(False)
            return False
        ipv6_ok, _ = self.probe_ipv6_tunnel_reachability(timeout_sec=1.5)
        if not ipv6_ok:
            self.event_horizon.set_strip_aaaa_when_ipv4_only(True)
            return True
        self.event_horizon.set_strip_aaaa_when_ipv4_only(False)
        return False

    # ------------------------------------------------------------------
    # FIX 1 & FIX 2 (v2.4.2): Config-SSoT, Pinning & Auto-Hygiene-Engine
    # ------------------------------------------------------------------

    def get_pinned_remote_profiles(self) -> List[str]:
        raw = self.config.get("pinned_remote_profiles", [])
        if not isinstance(raw, list):
            return []
        return [str(x).strip() for x in raw if str(x).strip()]

    def get_unpinned_home_profiles(self) -> List[str]:
        raw = self.config.get("unpinned_home_profiles", [])
        if not isinstance(raw, list):
            return []
        return [str(x).strip() for x in raw if str(x).strip()]

    def is_tunnel_pinned(self, tunnel_name: str) -> bool:
        clean = (tunnel_name or "").strip().casefold()
        if not clean:
            return False
        return any(p.casefold() == clean for p in self.get_pinned_remote_profiles())

    def set_tunnel_pinned(self, tunnel_name: str, pinned: bool) -> bool:
        clean = (tunnel_name or "").strip()
        if not clean:
            return False
        pinned_list = self.get_pinned_remote_profiles()
        unpinned_list = self.get_unpinned_home_profiles()
        if pinned:
            if not any(p.casefold() == clean.casefold() for p in pinned_list):
                pinned_list.append(clean)
            unpinned_list = [u for u in unpinned_list if u.casefold() != clean.casefold()]
        else:
            pinned_list = [p for p in pinned_list if p.casefold() != clean.casefold()]
            if not any(u.casefold() == clean.casefold() for u in unpinned_list):
                unpinned_list.append(clean)
        self.config.update(
            {
                "pinned_remote_profiles": pinned_list,
                "unpinned_home_profiles": unpinned_list,
            }
        )
        self.state.hygiene_protected_count = len(pinned_list)
        return True

    def _compute_scientific_mtu_for_commit(
        self,
        tunnel_name: str,
        target_mtu_override: Optional[int] = None,
    ) -> int:
        """Berechnet deterministische Ziel-MTU aus Underlay-PMTUD/Cache (Floor >= 1280, Cap <= 1420)."""
        if target_mtu_override is not None:
            return max(WG_MTU_MIN_FLOOR, min(1420, int(target_mtu_override)))
        # Prüfe Network-Memory-Cache für das aktuelle Netzwerk
        try:
            fp = self._resolve_current_network_fingerprint()
            if fp and hasattr(self, "network_memory"):
                rec = self.network_memory.get_verified_profile(fp)
                if rec is not None and getattr(rec, "recommended_mtu", 0):
                    return max(WG_MTU_MIN_FLOOR, min(1420, int(rec.recommended_mtu)))
        except Exception:
            pass
        # Live-MTU-Ziel oder WAN-PMTU-Ableitung (WAN-PMTU - 80 B, Floor >= 1280, Cap <= 1420)
        try:
            current_target = int(self.get_target_mtu(tunnel_name))
            return max(WG_MTU_MIN_FLOOR, min(1420, current_target))
        except Exception:
            return 1380

    def apply_and_commit_profile(
        self,
        source_conf: Path,
        tunnel_name: Optional[str] = None,
        include_event_horizon_dns: Optional[bool] = None,
        target_mtu_override: Optional[int] = None,
        verify: bool = True,
        run_auto_cleanup: Optional[bool] = None,
        staging_dir: Optional[Path] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        FIX 1 (v2.4.2): Atomare Import- & Optimierungs-Pipeline mit direkter .conf.dpapi-Uebernahme:
          1. Strikte Schema- & Sicherheitspruefung (Base64-Keys 44 Zeichen / 32 Byte, Endpoint, Address).
          2. Wissenschaftliche Parameter-Synthese (MTU, Keepalive=25, numerisches DNS; Credentials bit-identisch!).
          3. Temporaere Staging-Datei -> wireguard.exe /installtunnelservice <staging_conf> (.conf.dpapi),
             Starttyp Manual (demand), Live-MTU (IPv4 + IPv6).
          4. 3-Stufen-Verifikation (Handshake <= 180 s + TCP 443 + DNS).
          5. SSoT-Persistenz (selected_tunnel in user_config.json) & sofortiges secure_wipe_file(staging_conf).
        """
        meta: Dict[str, Any] = {
            "tunnel_name": "",
            "mtu": 0,
            "dns": [],
            "verified": False,
            "staging_wiped": False,
            "immutable_verified": False,
        }
        src_path = Path(source_conf)
        if not src_path.exists() or src_path.suffix.lower() != ".conf":
            return False, "Bitte eine gültige WireGuard .conf-Datei auswählen.", meta

        with self.op_lock.acquire_nonblocking("apply_and_commit_profile") as acquired:
            if not acquired:
                return False, self.op_lock.format_busy_message("Profil-Commit"), meta

            raw_stem = (tunnel_name or src_path.stem or "wg_tunnel").strip()
            safe_stem = re.sub(r"[^A-Za-z0-9_\-]", "_", raw_stem)[:32] or "wg_tunnel"
            meta["tunnel_name"] = safe_stem

            try:
                raw_conf = src_path.read_text(encoding="utf-8", errors="replace")
            except Exception as exc:
                return False, f"Konnte .conf-Datei nicht lesen: {exc}", meta

            local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
            valid_ok, valid_reason = validate_client_config_strict(
                raw_conf,
                profile_name=safe_stem,
                local_gateway=local_gw,
            )
            if not valid_ok:
                return False, valid_reason, meta

            before_imm = extract_immutable_wireguard_fields(raw_conf)
            target_mtu = self._compute_scientific_mtu_for_commit(safe_stem, target_mtu_override=target_mtu_override)
            eh_desired = (
                bool(include_event_horizon_dns)
                if include_event_horizon_dns is not None
                else bool(self.event_horizon.is_running or self.config.get("event_horizon_desired", True))
            )

            try:
                synthesized_conf, synth_info = synthesize_optimal_client_conf(
                    raw_conf,
                    target_mtu=target_mtu,
                    include_event_horizon_dns=eh_desired,
                    drop_ipv6_dns=True,
                    target_keepalive=OPTIMAL_KEEPALIVE_SEC,
                )
            except Exception as exc:
                return False, f"Parameter-Synthese fehlgeschlagen: {exc}", meta

            after_imm = extract_immutable_wireguard_fields(synthesized_conf)
            if after_imm != before_imm:
                return False, "Kryptografie-Integritätsfehler: Unveränderliche Felder weichen ab.", meta
            meta["immutable_verified"] = True
            meta["mtu"] = int(synth_info["mtu"])
            meta["dns"] = list(synth_info["dns"])
            meta["synthesized_conf"] = synthesized_conf

            # Unkritische Routing-Metadaten cachen (niemals Keys!)
            parsed_model = parse_wg_conf_full(synthesized_conf)
            self.save_tunnel_routing_metadata(
                safe_stem,
                endpoint_host=parsed_model.endpoint_host,
                endpoint_port=parsed_model.endpoint_port,
                tunnel_dns=list(synth_info["dns"]),
                allowed_ips=list(parsed_model.allowed_ips),
            )

            wg_exe = self.find_wireguard_exe()
            if not wg_exe or not wg_exe.exists():
                return (
                    False,
                    "wireguard.exe wurde nicht gefunden – direkte .conf.dpapi-Übernahme nicht möglich. "
                    "Bitte WireGuard installieren oder Pfad im System-Scan wählen.",
                    meta,
                )

            stage_root = Path(staging_dir) if staging_dir is not None else (USER_DATA_DIR / "staging")
            stage_root.mkdir(parents=True, exist_ok=True)
            staging_conf = stage_root / f"{safe_stem}.conf"

            try:
                atomic_write_text(staging_conf, synthesized_conf)
                self.stop_conflicting_tunnels(keep_tunnel_name=safe_stem)
                run_cmd([str(wg_exe), "/uninstalltunnelservice", safe_stem], timeout=12)
                if is_windows():
                    self.wg_controller.wait_until_service_and_interface_removed(safe_stem, max_wait_sec=5.0)
                else:
                    time.sleep(0.1)

                rc, out, err = run_cmd([str(wg_exe), "/installtunnelservice", str(staging_conf)], timeout=12)
                if rc != 0:
                    detail = (err or "").strip() or (out or "").strip() or f"Exit-Code {rc}"
                    return False, f"Tunnel-Dienst-Installation fehlgeschlagen (rc={rc}): {detail}", meta

                if is_windows():
                    self.wg_controller.wait_until_service_running_and_interface_ready(safe_stem, max_wait_sec=5.0)

                self.ensure_tunnel_manual_startup(safe_stem)
                use_ipv6 = any(":" in str(a) for a in (parsed_model.allowed_ips or [])) or (":" in (parsed_model.address or ""))
                self.apply_live_interface_mtu(safe_stem, meta["mtu"], include_ipv6=use_ipv6)
                self.set_tunnel_target_mtu(safe_stem, meta["mtu"])
                self.mark_tunnel_managed(safe_stem)

                verified_ok = True
                if verify:
                    verified_ok = bool(self.verify_tunnel_connectivity(safe_stem))
                meta["verified"] = verified_ok

                if verified_ok:
                    current_fp = self._resolve_current_network_fingerprint()
                    self.intent_watchdog.mark_verified_online(safe_stem, current_fp)
                    self._clear_persisted_quarantine(safe_stem, network_fingerprint=current_fp)
                    self.config.set("selected_tunnel", safe_stem)
                    self._last_synced_active_tunnel = safe_stem
                    self.sync_ipv6_aaaa_filter_for_tunnel(safe_stem, tunnel_active=True)
                    self.discover_tunnels()
                else:
                    self.sync_ipv6_aaaa_filter_for_tunnel(safe_stem, tunnel_active=False)
                    return (
                        False,
                        f"Profil '{safe_stem}' in WireGuard übernommen, aber 3-Stufen-Verifikation "
                        "(Handshake <= 180 s + TCP 443 + DNS) nicht bestanden.",
                        meta,
                    )
            except Exception as exc:
                return False, f"Commit-Fehler für '{safe_stem}': {exc}", meta
            finally:
                if staging_conf.exists():
                    wipe_ok, _ = secure_wipe_file(staging_conf)
                    meta["staging_wiped"] = wipe_ok
                    if wipe_ok:
                        self.logger.info(
                            f"[SSoT] Temporäre Klartext-Staging-Datei '{staging_conf.name}' sicher überschrieben & entfernt."
                        )

            should_cleanup = (
                bool(run_auto_cleanup)
                if run_auto_cleanup is not None
                else bool(self.config.get("auto_cleanup_profiles_enabled", True))
            )
            if meta["verified"] and should_cleanup:
                try:
                    self.auto_cleanup_profiles(verified_best_tunnel=safe_stem, lan_ok=True)
                except Exception as hyg_exc:
                    self.logger.warn(f"[Hygiene] Nachgelagerte Bereinigung übersprungen: {hyg_exc}")

            return (
                True,
                f"Profil '{safe_stem}' optimiert (MTU {meta['mtu']} B, DNS {', '.join(meta['dns']) or 'Auto'}), "
                "direkt als .conf.dpapi in WireGuard gespeichert, verifiziert und als SSoT-Ziel gesetzt.",
                meta,
            )

    def classify_profiles(
        self,
        tunnels: Optional[List[TunnelInfo]] = None,
        verified_best_tunnel: Optional[str] = None,
        local_gateway: str = "",
    ) -> List[HygieneClassificationItem]:
        """
        FIX 2 (v2.4.2): Deterministische 3-Klassen-Profil-Klassifikation:
          - ACTIVE_BEST: Genau EIN verifiziertes, online faehiges Client-Profil (Score: Verifiziert > Latenz > Paketverlust).
          - STANDBY_HOME_ONLY: Gueltige Client-Profile, die wegen Heimnetz-NAT-Loopback lokal pausiert oder gepinnt sind.
          - INVALID_OR_OBSOLETE: Server-Configs ohne Endpoint, Beispiel-Configs, kaputte Configs, ersetzte Alt-Profile.
        """
        pool = list(tunnels) if tunnels is not None else list(self.state.tunnels or self.discover_tunnels())
        gw = (local_gateway or self.state.nic_gateway or "").strip()
        if not gw:
            try:
                gw = (self.detect_default_gateway() or "").strip()
            except Exception:
                gw = ""

        pinned_set = {p.casefold() for p in self.get_pinned_remote_profiles()}
        unpinned_set = {u.casefold() for u in self.get_unpinned_home_profiles()}
        best_cf = (verified_best_tunnel or "").strip().casefold()

        items: List[HygieneClassificationItem] = []
        valid_candidates: List[Tuple[TunnelInfo, Tuple[int, float, float]]] = []

        for t in pool:
            if self.is_tunnel_external_unmanaged(t.name):
                # Fremd-VPNs (z. B. mbvpn*) niemals klassifizieren/antasten
                continue
            name_cf = t.name.strip().casefold()

            # 1) Beispiel-/Dummy-Name
            if is_example_or_dummy_profile_name(t.name):
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.INVALID_OR_OBSOLETE,
                        reason="Beispiel-/Dummy-Config",
                        strictly_invalid=True,
                        tunnel=t,
                    )
                )
                continue

            # 2) Klartext-.conf strikt pruefen (Server-Config, fehlender Endpoint, ungueltige Keys)
            conf_checked_invalid = False
            if t.conf_path and t.conf_path.exists() and not t.is_dpapi:
                try:
                    raw_txt = t.conf_path.read_text(encoding="utf-8", errors="replace")
                    ok_cfg, cfg_reason = validate_client_config_strict(
                        raw_txt,
                        profile_name=t.name,
                        local_gateway=gw,
                    )
                    if not ok_cfg:
                        items.append(
                            HygieneClassificationItem(
                                name=t.name,
                                hygiene_class=ProfileHygieneClass.INVALID_OR_OBSOLETE,
                                reason=cfg_reason,
                                strictly_invalid=True,
                                tunnel=t,
                            )
                        )
                        conf_checked_invalid = True
                except Exception as exc:
                    items.append(
                        HygieneClassificationItem(
                            name=t.name,
                            hygiene_class=ProfileHygieneClass.INVALID_OR_OBSOLETE,
                            reason=f"Defekte/unlesbare Config ({exc})",
                            strictly_invalid=True,
                            tunnel=t,
                        )
                    )
                    conf_checked_invalid = True
            if conf_checked_invalid:
                continue

            # 2b) Bereits als isolierte Server-/Ungueltige-Config markiertes Profil
            w_state = self.intent_watchdog.get_intent(t.name)
            w_reason = str(
                self.intent_watchdog._isolated_reasons.get(self.intent_watchdog._key(t.name), "") or ""
            ).lower()
            if w_state == UserIntent.ISOLATED_INVALID or "server-" in w_reason or "endpoint" in w_reason:
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.INVALID_OR_OBSOLETE,
                        reason="Server-Config ohne Endpoint oder ungültige Konfiguration",
                        strictly_invalid=True,
                        tunnel=t,
                    )
                )
                continue

            # 3) Heimnetz-/FRITZ!Box-Loopback (STANDBY_HOME_ONLY)
            is_home_loop = False
            home_reason = ""
            if w_state == UserIntent.BLOCKED_HOME_LOOPBACK:
                is_home_loop = True
                home_reason = "Heimnetz-NAT-Loopback (geschütztes Unterwegs-Profil)"
            else:
                try:
                    loop_hit, loop_msg = self.check_home_lan_self_loopback(t, local_gateway=gw)
                    if loop_hit:
                        is_home_loop = True
                        home_reason = loop_msg or "Heimnetz-NAT-Loopback (geschütztes Unterwegs-Profil)"
                except Exception:
                    pass

            if is_home_loop and name_cf not in unpinned_set and name_cf != best_cf:
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.STANDBY_HOME_ONLY,
                        reason=home_reason,
                        strictly_invalid=False,
                        is_pinned=True,
                        tunnel=t,
                    )
                )
                continue

            # 4) Explizit gepinntes Unterwegs-Profil (sofern nicht der aktive Best-Gewinner)
            if name_cf in pinned_set and name_cf != best_cf:
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.STANDBY_HOME_ONLY,
                        reason="Manuell geschütztes Unterwegs-Profil (Pin)",
                        strictly_invalid=False,
                        is_pinned=True,
                        tunnel=t,
                    )
                )
                continue

            # 5) Gueltiger Client-Kandidat -> Score: Verifiziert > Latenz > Paketverlust
            is_verified = (
                name_cf == best_cf
                or w_state == UserIntent.VERIFIED_ONLINE
                or (
                    is_tunnel_active(t)
                    and self.state.last_connectivity_diagnosis == "VERIFIED"
                    and (self.config.get("selected_tunnel") or "").strip().casefold() == name_cf
                )
            )
            lat_ms = float(self.state.ping_ms) if (is_verified and self.state.ping_ms is not None) else 9999.0
            loss_pct = 0.0 if is_verified else 100.0
            score = (1 if is_verified else 0, -lat_ms, -loss_pct)
            valid_candidates.append((t, score))

        # Genau EIN ACTIVE_BEST bestimmen (nur wenn mindestens ein Kandidat verifiziert ist)
        verified_candidates = [(t, sc) for (t, sc) in valid_candidates if sc[0] == 1]
        active_best_name_cf = ""
        if verified_candidates:
            verified_candidates.sort(
                key=lambda pair: (
                    1 if pair[0].name.strip().casefold() == best_cf else 0,
                    pair[1][0],
                    pair[1][1],
                    pair[1][2],
                    1 if pair[0].is_official else 0,
                ),
                reverse=True,
            )
            winner_t, winner_sc = verified_candidates[0]
            active_best_name_cf = winner_t.name.strip().casefold()
            items.append(
                HygieneClassificationItem(
                    name=winner_t.name,
                    hygiene_class=ProfileHygieneClass.ACTIVE_BEST,
                    reason="Verifiziertes aktives Best-Profil",
                    strictly_invalid=False,
                    is_pinned=(active_best_name_cf in pinned_set),
                    tunnel=winner_t,
                    score=winner_sc,
                )
            )

        for t, sc in valid_candidates:
            t_cf = t.name.strip().casefold()
            if active_best_name_cf and t_cf == active_best_name_cf:
                continue
            if active_best_name_cf:
                # Neues ACTIVE_BEST verifiziert -> altes ersetztes Profil ist obsolet
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.INVALID_OR_OBSOLETE,
                        reason=f"Ersetztes Alt-Profil (abgelöst durch '{verified_candidates[0][0].name}')",
                        strictly_invalid=False,
                        is_pinned=False,
                        tunnel=t,
                        score=sc,
                    )
                )
            else:
                # Anti-Self-Destruct: Ohne verifiziertes ACTIVE_BEST bleiben gueltige Profile geschuetzt!
                items.append(
                    HygieneClassificationItem(
                        name=t.name,
                        hygiene_class=ProfileHygieneClass.STANDBY_HOME_ONLY,
                        reason="Ungeprüftes gültiges Client-Profil (Anti-Self-Destruct geschützt)",
                        strictly_invalid=False,
                        is_pinned=(t_cf in pinned_set),
                        tunnel=t,
                        score=sc,
                    )
                )

        # State-Zaehler fuer UI synchronisieren
        protected_items = [
            it for it in items
            if it.hygiene_class == ProfileHygieneClass.STANDBY_HOME_ONLY and it.is_pinned
        ]
        invalid_names = [
            it.name for it in items if it.hygiene_class == ProfileHygieneClass.INVALID_OR_OBSOLETE
        ]
        hidden_standby = [
            it.name for it in items
            if it.hygiene_class == ProfileHygieneClass.STANDBY_HOME_ONLY
            and it.is_pinned
            and "heimnetz" in it.reason.lower()
        ]
        self.state.hygiene_protected_count = len(protected_items)
        self.state.hygiene_invalid_profiles = invalid_names
        self.state.hygiene_hidden_profiles = hidden_standby
        return items

    def auto_cleanup_profiles(
        self,
        verified_best_tunnel: Optional[str] = None,
        lan_ok: Optional[bool] = None,
        tunnels: Optional[List[TunnelInfo]] = None,
        extra_search_dirs: Optional[Sequence[Path]] = None,
    ) -> Dict[str, Any]:
        """
        FIX 2 (v2.4.2): Automatische Profil-Hygiene unter TrackedOperationLock mit harten Schutzregeln:
          - Anti-Self-Destruct: Bei LAN_OK == False werden 0 Profile geloescht!
          - ACTIVE_BEST wird NIEMALS geloescht.
          - Ohne verifiziertes ACTIVE_BEST werden ausschliesslich streng ungueltige Dateien (strictly_invalid=True,
            .bak/.tmp) entfernt – niemals funktionierende oder ungepruefte Client-Profile.
          - STANDBY_HOME_ONLY-Profile (z. B. FRITZ!Box) bleiben geschuetzt, solange sie nicht explizit entpinnt wurden.
        """
        result: Dict[str, Any] = {
            "ok": False,
            "aborted_offline": False,
            "removed": [],
            "removed_artifacts": [],
            "protected": [],
            "kept_best": "",
        }
        with self.op_lock.acquire_nonblocking("auto_cleanup_profiles") as acquired:
            if not acquired:
                self.logger.warn(f"[Hygiene] {self.op_lock.format_busy_message('Profil-Hygiene')}")
                return result

            # Harte Schutzregel: Anti-Self-Destruct bei fehlender Internetverbindung (LAN_OK == False)
            if lan_ok is None:
                live_lan_ok = bool(
                    self._tcp_connect_probe("1.1.1.1", 443, timeout_sec=1.8)
                    or self._tcp_connect_probe("9.9.9.9", 443, timeout_sec=1.8)
                )
            else:
                live_lan_ok = bool(lan_ok)

            if not live_lan_ok:
                result["aborted_offline"] = True
                self.logger.warn(
                    "[Hygiene] Anti-Self-Destruct aktiv (LAN_OK=False / offline) -> "
                    "0 Profile gelöscht, alle bestehenden Profile bleiben unberührt."
                )
                return result

            classified = self.classify_profiles(
                tunnels=tunnels,
                verified_best_tunnel=verified_best_tunnel,
            )
            best_item = next(
                (it for it in classified if it.hygiene_class == ProfileHygieneClass.ACTIVE_BEST),
                None,
            )
            best_name = best_item.name if best_item else ""
            result["kept_best"] = best_name
            result["protected"] = [
                it.name for it in classified if it.hygiene_class == ProfileHygieneClass.STANDBY_HOME_ONLY
            ]

            wg_exe = self.find_wireguard_exe()
            search_dirs: List[Path] = [LOCAL_PROFILES_DIR, USER_DATA_DIR / "staging"]
            try:
                b_dir = Path(str(self.config.get("backup_dir") or DEFAULT_BACKUP_DIR))
                if b_dir not in search_dirs:
                    search_dirs.append(b_dir)
            except Exception:
                pass
            if is_windows() and is_admin():
                for od in self.get_official_conf_dirs():
                    if od not in search_dirs:
                        search_dirs.append(od)
            for ed in (extra_search_dirs or []):
                ep = Path(ed)
                if ep not in search_dirs:
                    search_dirs.append(ep)

            removed_count = 0
            for item in classified:
                if item.hygiene_class != ProfileHygieneClass.INVALID_OR_OBSOLETE:
                    continue
                # Harte Schutzregel 1: ACTIVE_BEST darf niemals geloescht werden
                if best_name and item.name.casefold() == best_name.casefold():
                    continue
                # Harte Schutzregel 2: Ohne verifiziertes ACTIVE_BEST NUR strictly_invalid bereinigen
                if not best_name and not item.strictly_invalid:
                    continue

                # 1) WireGuard-Dienst sauber deinstallieren & warten
                if wg_exe and wg_exe.exists():
                    try:
                        run_cmd([str(wg_exe), "/uninstalltunnelservice", item.name], timeout=12)
                        if is_windows():
                            self.wg_controller.wait_until_service_and_interface_removed(item.name, max_wait_sec=5.0)
                    except Exception as exc:
                        self.logger.warn(f"[Hygiene] Deinstallation von '{item.name}' meldete Hinweis: {exc}")

                # 2) Zugehoerige .conf.dpapi, lokale .conf, .conf.bak & .tmp per secure_wipe_file() entfernen
                candidate_files: List[Path] = []
                if item.tunnel is not None:
                    for p_attr in (item.tunnel.official_conf_path, item.tunnel.conf_path):
                        if p_attr is not None:
                            candidate_files.append(Path(p_attr))
                for d in search_dirs:
                    for suffix in (".conf.dpapi", ".conf", ".conf.bak", ".tmp"):
                        candidate_files.append(d / f"{item.name}{suffix}")

                seen_paths: Set[str] = set()
                wiped_any = False
                for fp in candidate_files:
                    key = str(fp).casefold()
                    if key in seen_paths:
                        continue
                    seen_paths.add(key)
                    if fp.exists() and fp.is_file():
                        ok_w, _ = secure_wipe_file(fp)
                        if ok_w:
                            wiped_any = True

                removed_count += 1
                result["removed"].append({"name": item.name, "reason": item.reason, "wiped": wiped_any})
                self.logger.ok(
                    f"[Hygiene] Entfernt & sicher überschrieben: '{item.name}' (Grund: {item.reason})"
                )

            # 3) Veraltete .conf.bak- und .tmp-Staging-Artefakte in lokalen Arbeitsordnern bereinigen
            artifact_dirs = [LOCAL_PROFILES_DIR, USER_DATA_DIR / "staging"]
            for ed in (extra_search_dirs or []):
                ep = Path(ed)
                if ep not in artifact_dirs:
                    artifact_dirs.append(ep)
            for ad in artifact_dirs:
                if not ad.exists() or not ad.is_dir():
                    continue
                try:
                    for fp in list(ad.iterdir()):
                        if not fp.is_file() or fp.is_symlink():
                            continue
                        low_name = fp.name.lower()
                        if low_name.endswith(".conf.bak") or low_name.endswith(".tmp"):
                            ok_w, _ = secure_wipe_file(fp)
                            if ok_w:
                                removed_count += 1
                                result["removed_artifacts"].append(str(fp.name))
                                self.logger.ok(
                                    f"[Hygiene] Entfernt & sicher überschrieben: '{fp.name}' "
                                    "(Grund: veraltete .conf.bak-/Staging-Datei)"
                                )
                except Exception:
                    pass

            if best_name:
                self.config.set("selected_tunnel", best_name)

            prev_total = int(self.config.get("hygiene_cleaned_total", 0) or 0)
            new_total = prev_total + removed_count
            self.config.set("hygiene_cleaned_total", new_total)
            self.state.hygiene_cleaned_count = new_total
            self.state.hygiene_protected_count = len(
                [it for it in classified if it.hygiene_class == ProfileHygieneClass.STANDBY_HOME_ONLY and it.is_pinned]
            )
            if tunnels is None:
                try:
                    self.discover_tunnels()
                except Exception:
                    pass
            result["ok"] = True
            return result

    def capture_live_tunnel_routing_metadata(
        self,
        tunnel_name: str,
        dump: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """
        Erfasst unkritische Live-Routing-Metadaten (Endpoint-IP/Port, AllowedIPs, Wintun-DNS IPv4 + IPv6-ULA)
        sobald ein Tunnel kurz aktiv ist (entscheidend fuer verschluesselte .conf.dpapi-Profile VOR Auto-Rollback).
        """
        clean_name = (tunnel_name or "").strip()
        if not clean_name:
            return {}
        live_dump = dump
        if live_dump is None:
            try:
                live_dump = self.read_live_wg_dump(clean_name)
            except Exception:
                live_dump = None
        ep_host = str((live_dump or {}).get("endpoint_host") or "").strip()
        ep_port = (live_dump or {}).get("endpoint_port")
        ep_ip = ""
        if ep_host:
            try:
                ep_ip = str(ipaddress.ip_address(ep_host.strip("[]")))
            except ValueError:
                ep_ip = ""
        aips = list((live_dump or {}).get("allowed_ips") or [])
        live_dns = self.get_adapter_dns_servers(clean_name) if (live_dump and is_windows()) else []
        return self.save_tunnel_routing_metadata(
            clean_name,
            endpoint_host=ep_host,
            endpoint_ip=ep_ip,
            endpoint_port=ep_port if isinstance(ep_port, int) else None,
            tunnel_dns=live_dns if live_dns else None,
            allowed_ips=aips if aips else None,
        )

    def _probe_live_internet_with_latency(self, timeout_sec: float = 2.0) -> Tuple[bool, Optional[int], bool, str]:
        """
        Schneller ehrlicher Live-Internet-Check (TCP 1.1.1.1:443 / 9.9.9.9:443 + RTT ms + DNS).
        Rueckgabe: (tcp_ok, tcp_latency_ms, dns_ok, detail)
        """
        tcp_ok = False
        tcp_latency_ms: Optional[int] = None
        tcp_host = ""
        for cand in ("1.1.1.1", "9.9.9.9"):
            t0 = time.monotonic()
            if self._tcp_connect_probe(cand, 443, timeout_sec=timeout_sec):
                tcp_ok = True
                tcp_latency_ms = max(1, int(round((time.monotonic() - t0) * 1000.0)))
                tcp_host = f"{cand}:443"
                break
        dns_ok, dns_detail = self._probe_dns_resolution("example.com", timeout_sec=timeout_sec)
        detail = (
            f"TCP={'OK (' + tcp_host + ', ' + str(tcp_latency_ms) + ' ms)' if tcp_ok else 'FEHLER'} | "
            f"DNS={'OK (' + dns_detail + ')' if dns_ok else 'FEHLER (' + dns_detail + ')'}"
        )
        return tcp_ok, tcp_latency_ms, dns_ok, detail

    def apply_live_interface_mtu(
        self,
        tunnel_name: str,
        target_mtu: Optional[int] = None,
        include_ipv6: bool = False,
    ) -> Tuple[bool, str]:
        """
        Setzt MTU unterbrechungsfrei (Hot-Apply) direkt am aktiven WireGuardNT-/Wintun-Interface
        via netsh (mit Set-NetIPInterface-Fallback) fuer IPv4 und – falls aktiv – IPv6.
        Erfordert Administratorrechte; stoppt oder startet den Tunnel NIEMALS neu.
        Ueberspringt alle Schreibbefehle (No-Op), wenn IPv4 und IPv6 bereits optimal sind.
        """
        mtu_val = self.get_target_mtu() if target_mtu is None else max(WG_MTU_MIN_FLOOR, min(1440, int(target_mtu)))
        if not is_windows():
            return False, "Live-Interface-MTU nur unter Windows verfügbar."
        if not is_admin():
            return False, "Administratorrechte erforderlich für Live-MTU-Anpassung auf Adapter-Ebene."

        current_v4 = self.get_interface_mtu(tunnel_name)
        current_v6 = self.get_interface_mtu(tunnel_name, address_family="IPv6") if include_ipv6 else None

        v4_needs_set = current_v4 != mtu_val
        v6_needs_set = bool(
            include_ipv6
            and (
                (current_v6 is not None and current_v6 != mtu_val)
                or (current_v4 is None and current_v6 is None)
            )
        )

        if not v4_needs_set and not v6_needs_set:
            return True, f"Live-Interface-MTU für '{tunnel_name}' ist bereits optimal ({mtu_val})."

        ipv4_ok = not v4_needs_set
        ipv4_err = ""
        if v4_needs_set:
            netsh_exe = find_system_tool("netsh.exe")
            cmd_v4 = [
                str(netsh_exe) if netsh_exe else "netsh.exe",
                "interface",
                "ipv4",
                "set",
                "subinterface",
                tunnel_name,
                f"mtu={mtu_val}",
                "store=active",
            ]
            rc, out, err = run_cmd(cmd_v4, timeout=12)
            if rc == 0:
                ipv4_ok = True
            else:
                ps_v4 = (
                    f"Set-NetIPInterface -InterfaceAlias {ps_quote(tunnel_name)} "
                    f"-AddressFamily IPv4 -NlMtuBytes {mtu_val} -ErrorAction Stop"
                )
                rc_ps, out_ps, err_ps = run_powershell(ps_v4, timeout=12)
                if rc_ps == 0:
                    ipv4_ok = True
                else:
                    ipv4_err = err_ps or err or out_ps or out

        if not ipv4_ok:
            return False, f"Live-MTU-Anpassung für '{tunnel_name}' fehlgeschlagen: {ipv4_err}"

        ipv6_changed = False
        if v6_needs_set:
            netsh_exe = find_system_tool("netsh.exe")
            cmd_v6 = [
                str(netsh_exe) if netsh_exe else "netsh.exe",
                "interface",
                "ipv6",
                "set",
                "subinterface",
                tunnel_name,
                f"mtu={mtu_val}",
                "store=active",
            ]
            rc6, _, _ = run_cmd(cmd_v6, timeout=10)
            if rc6 == 0:
                ipv6_changed = True
            else:
                ps_v6 = (
                    f"$if6 = Get-NetIPInterface -InterfaceAlias {ps_quote(tunnel_name)} "
                    f"-AddressFamily IPv6 -ErrorAction SilentlyContinue; "
                    f"if ($if6) {{ Set-NetIPInterface -InterfaceAlias {ps_quote(tunnel_name)} "
                    f"-AddressFamily IPv6 -NlMtuBytes {mtu_val} -ErrorAction SilentlyContinue }}"
                )
                rc6_ps, _, _ = run_powershell(ps_v6, timeout=10)
                if rc6_ps == 0:
                    ipv6_changed = True

        if not v4_needs_set and not ipv6_changed:
            return True, f"Live-Interface-MTU für '{tunnel_name}' ist bereits optimal ({mtu_val})."

        family_lbl = (
            "IPv4 + IPv6"
            if (v4_needs_set and ipv6_changed)
            else ("IPv6" if ipv6_changed else "IPv4")
        )
        prev_lbl = (
            f"{current_v6 or 'Standard'}"
            if (not v4_needs_set and ipv6_changed)
            else f"{current_v4 or 'Standard'}"
        )
        return (
            True,
            f"Live-Interface-MTU ({family_lbl}) für '{tunnel_name}' unterbrechungsfrei auf {mtu_val} gesetzt "
            f"(vorher: {prev_lbl}).",
        )

    def _tunnel_uses_ipv6(
        self,
        tunnel: Optional[TunnelInfo] = None,
        conf_text: str = "",
    ) -> bool:
        """Prueft, ob fuer den Tunnel IPv6 (Dual-Stack im Tunnel oder IPv6-Reserve) beruecksichtigt werden soll."""
        raw = conf_text or ""
        if not raw and tunnel and tunnel.conf_path and tunnel.conf_path.exists() and not tunnel.is_dpapi:
            try:
                raw = tunnel.conf_path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                raw = ""
        if raw:
            model = parse_wg_conf_full(raw)
            if model.has_ipv6_inside or model.endpoint_is_ipv6:
                return True
        return bool(self.config.get("scientific_ipv6_reserve", True))

    def optimize_mtu_1360(self, tunnel: TunnelInfo, target_mtu: Optional[int] = None) -> Tuple[bool, str]:
        """
        Prüft und setzt die Ziel-MTU (Standard 1360 oder wissenschaftlich gemessene MTU).
        Blockiert Server-/ungültige Configs vor jedem Schreibzugriff und aktualisiert bei Dual-Stack
        sowohl IPv4 als auch IPv6 live am aktiven Wintun-Interface.
        """
        mtu_val = max(
            WG_MTU_MIN_FLOOR,
            min(1440, self.get_target_mtu() if target_mtu is None else int(target_mtu)),
        )
        if not tunnel.conf_path or not tunnel.conf_path.exists() or tunnel.is_dpapi or tunnel.conf_path.name.endswith(".dpapi"):
            if is_tunnel_active(tunnel):
                ok_live, msg_live = self.apply_live_interface_mtu(
                    tunnel.name,
                    mtu_val,
                    include_ipv6=self._tunnel_uses_ipv6(tunnel),
                )
                if ok_live:
                    tunnel.live_mtu = mtu_val
                return ok_live, msg_live
            return (
                False,
                f"Offizielles DPAPI-Profil (.conf.dpapi): MTU {mtu_val} wird automatisch live angewendet, sobald der Tunnel aktiv ist.",
            )

        try:
            original = tunnel.conf_path.read_text(encoding="utf-8", errors="replace")
            local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
            valid_cfg, valid_reason = validate_client_config(original, local_gateway=local_gw)
            if not valid_cfg:
                return False, valid_reason

            use_ipv6 = self._tunnel_uses_ipv6(tunnel, conf_text=original)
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
                    self.apply_live_interface_mtu(tunnel.name, mtu_val, include_ipv6=use_ipv6)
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
            atomic_write_text(tunnel.conf_path, "\n".join(new_lines) + "\n")
            tunnel.mtu = mtu_val
            if is_tunnel_active(tunnel):
                self.apply_live_interface_mtu(tunnel.name, mtu_val, include_ipv6=use_ipv6)
                tunnel.live_mtu = mtu_val
            return True, f"MTU erfolgreich auf {mtu_val} optimiert (Backup: {backup_path.name})."
        except Exception as exc:
            return False, f"MTU-Optimierung fehlgeschlagen: {exc}"

    def read_live_wg_dump(self, tunnel_name: str) -> Optional[Dict[str, Any]]:
        """
        Liest Live-Peer-Daten (Endpoint, AllowedIPs, latest-handshake, Keepalive) fuer laufende
        WireGuard-Tunnel (inkl. verschluesselter .conf.dpapi-Profile) direkt via 'wg.exe show <tunnel> dump'.
        """
        if not tunnel_name:
            return None
        wg_cli = self.find_wg_cli()
        if not wg_cli:
            return None

        out = ""
        is_all = False
        rc, out_one, _ = run_cmd([str(wg_cli), "show", tunnel_name, "dump"], timeout=8)
        if rc == 0 and out_one.strip():
            out = out_one
        else:
            rc_all, out_all, _ = run_cmd([str(wg_cli), "show", "all", "dump"], timeout=8)
            if rc_all == 0 and out_all.strip():
                out = out_all
                is_all = True
        if not out:
            return None

        endpoint_raw = ""
        endpoint_host = ""
        endpoint_port: Optional[int] = None
        endpoint_is_ipv6 = False
        allowed_ips: List[str] = []
        latest_handshake = 0
        persistent_keepalive: Optional[int] = None
        has_preshared_key = False
        peer_seen = False

        for line in out.splitlines():
            cols = line.split("\t")
            if is_all:
                if len(cols) < 9 or cols[0].casefold() != tunnel_name.casefold():
                    continue
                peer_cols = cols[1:]
            else:
                if len(cols) < 8:
                    continue
                peer_cols = cols
            peer_seen = True
            psk = peer_cols[1].strip()
            if psk and psk != "(none)":
                has_preshared_key = True
            ep = peer_cols[2].strip()
            if ep and ep != "(none)" and not endpoint_host:
                endpoint_raw = ep
                endpoint_host, endpoint_port, endpoint_is_ipv6 = split_endpoint_host_port(ep)
            aips = peer_cols[3].strip()
            if aips and aips != "(none)":
                for item in aips.split(","):
                    c = item.strip()
                    if c and c not in allowed_ips:
                        allowed_ips.append(c)
            try:
                hs = int(peer_cols[4].strip())
                if hs > latest_handshake:
                    latest_handshake = hs
            except ValueError:
                pass
            ka_raw = peer_cols[7].strip()
            if ka_raw.isdigit():
                persistent_keepalive = int(ka_raw)

        if not peer_seen:
            return None

        result_dump = {
            "endpoint": endpoint_raw,
            "endpoint_host": endpoint_host,
            "endpoint_port": endpoint_port,
            "endpoint_is_ipv6": endpoint_is_ipv6,
            "allowed_ips": allowed_ips,
            "has_ipv6_inside": any(is_ipv6_literal_or_cidr(c) for c in allowed_ips),
            "latest_handshake": latest_handshake,
            "persistent_keepalive": persistent_keepalive,
            "has_preshared_key": has_preshared_key,
        }
        try:
            self.save_tunnel_routing_metadata(
                tunnel_name,
                endpoint_host=endpoint_host,
                endpoint_port=endpoint_port,
                allowed_ips=allowed_ips if allowed_ips else None,
            )
        except Exception:
            pass
        return result_dump

    def analyze_wireguard_config(
        self,
        conf_path: Optional[Path] = None,
        tunnel: Optional[TunnelInfo] = None,
        force_ipv6_reserve: bool = True,
    ) -> ScientificAnalysisReport:
        """
        Führt eine vollständige wissenschaftliche Analyse (PMTUD, Protokoll-Overhead,
        Endpoint-Latenz/Jitter, DNS-/Leak-Check & Sicherheits-Audit) durch.
        Isoliert Analyse-Kontext strikt auf das gewählte Profil (keine Endpoint-Vermischung
        mit einem anderen aktuell laufenden WireGuard-Tunnel).
        """
        active_conf_path = conf_path
        known_tunnels = list(self.state.tunnels or [])
        if tunnel is not None:
            requested_name = tunnel.name
            matched_tunnel: Optional[TunnelInfo] = tunnel
        elif active_conf_path is not None:
            requested_name = active_conf_path.stem
            matched_tunnel = next(
                (t for t in known_tunnels if t.name.casefold() == requested_name.casefold()),
                None,
            )
        else:
            matched_tunnel = self.get_selected_tunnel()
            requested_name = matched_tunnel.name if matched_tunnel else ""

        is_dpapi_only = False
        tunnel_name = requested_name
        live_mtu = matched_tunnel.live_mtu if matched_tunnel else None
        if live_mtu is None and matched_tunnel is not None and is_tunnel_active(matched_tunnel) and tunnel_name:
            live_mtu = self.get_interface_mtu(tunnel_name, "IPv4")
            if live_mtu is not None:
                matched_tunnel.live_mtu = live_mtu

        if active_conf_path is None and matched_tunnel is not None:
            if matched_tunnel.conf_path and matched_tunnel.conf_path.exists() and not matched_tunnel.is_dpapi:
                active_conf_path = matched_tunnel.conf_path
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
        # wg.exe show dump NUR lesen, wenn der exakt zum Analyse-Profil passende Tunnel aktiv laeuft!
        exact_running_tunnel = bool(
            matched_tunnel is not None
            and tunnel_name
            and matched_tunnel.name.casefold() == tunnel_name.casefold()
            and is_tunnel_active(matched_tunnel)
        )
        live_dump: Optional[Dict[str, Any]] = None
        if exact_running_tunnel and (is_dpapi_only or model is None or not model.endpoint_host):
            live_dump = self.read_live_wg_dump(tunnel_name)
            if live_dump:
                if model is None:
                    model = WgConfigModel(path=active_conf_path)
                if not model.endpoint_host and live_dump.get("endpoint_host"):
                    model.endpoint = str(live_dump["endpoint"])
                    model.endpoint_host = str(live_dump["endpoint_host"])
                    model.endpoint_port = live_dump.get("endpoint_port")
                    model.endpoint_is_ipv6 = bool(live_dump.get("endpoint_is_ipv6"))
                if not model.allowed_ips and live_dump.get("allowed_ips"):
                    model.allowed_ips = list(live_dump["allowed_ips"])
                if live_dump.get("has_ipv6_inside"):
                    model.has_ipv6_inside = True
                if model.persistent_keepalive is None and live_dump.get("persistent_keepalive") is not None:
                    model.persistent_keepalive = live_dump.get("persistent_keepalive")
                if live_dump.get("has_preshared_key"):
                    model.has_preshared_key = True

        source_label = (
            active_conf_path.name
            if active_conf_path
            else (f"{tunnel_name} (offizielles .conf.dpapi)" if tunnel_name else "Aktiver Anschluss (ohne .conf)")
        )

        self.logger.info(f"=== WISSENSCHAFTLICHE WIREGUARD-ANALYSE: {source_label} ===")

        valid_cfg = True
        valid_reason = ""
        if conf_text:
            local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
            valid_cfg, valid_reason = validate_client_config(conf_text, local_gateway=local_gw)
            if not valid_cfg:
                self.logger.warn(f"[Optimizer] {valid_reason}")

        target_host = ""
        used_fallback_target = False
        if model and model.endpoint_host:
            target_host = model.endpoint_host
            if is_dpapi_only and live_dump:
                self.logger.info(
                    f"[PMTUD] Live-Endpoint aus wg.exe show dump für '{tunnel_name}' gelesen: {model.endpoint}"
                )
        elif matched_tunnel and matched_tunnel.endpoint and (not active_conf_path or exact_running_tunnel):
            target_host, _, _ = split_endpoint_host_port(matched_tunnel.endpoint)
        if not target_host:
            target_host = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
            used_fallback_target = True

        ipv6_outer = bool(model and model.endpoint_is_ipv6)
        dual_stack_inside = bool(force_ipv6_reserve or (model and model.has_ipv6_inside))
        if used_fallback_target:
            oh_bytes = WG_OVERHEAD_IPV6 if (ipv6_outer or dual_stack_inside) else WG_OVERHEAD_IPV4
            if is_dpapi_only and exact_running_tunnel and tunnel_name:
                self.logger.info(
                    f"[PMTUD] Kein Endpoint im laufenden Tunnel '{tunnel_name}' (wg.exe show dump) – "
                    f"verwende Fallback-Referenzziel '{target_host}' ({oh_bytes} B Protokoll-Overhead-Reserve)."
                )
            else:
                self.logger.info(
                    f"[PMTUD] Kein gültiger [Peer]-Endpoint in der Config – verwende Fallback-Referenzziel "
                    f"'{target_host}' ({oh_bytes} B Protokoll-Overhead-Reserve für IPv4/IPv6)."
                )

        # Pruefen, ob aktuell ein WireGuard-Tunnel aktiv ist (Anti-Abwaertsspirale)
        active_tunnels = [t for t in (self.state.tunnels or []) if is_tunnel_active(t)]
        if not active_tunnels and matched_tunnel and is_tunnel_active(matched_tunnel):
            active_tunnels = [matched_tunnel]
        tunnel_currently_active = bool(active_tunnels)
        active_tun_mtu = live_mtu
        if active_tun_mtu is None and active_tunnels:
            active_tun_mtu = active_tunnels[0].live_mtu or active_tunnels[0].mtu

        phys_source_ip = ""
        phys_nic = self.detect_physical_nic() if is_windows() else None
        phys_medium = str((phys_nic or {}).get("ConnType") or "Ethernet (LAN)")
        phys_speed = str((phys_nic or {}).get("LinkSpeed") or self.state.nic_speed or "")
        if tunnel_currently_active and is_windows():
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
            physical_medium=phys_medium,
            nic_speed=phys_speed,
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
            live_model=model,
            config_valid=valid_cfg,
            config_validation_error=valid_reason if not valid_cfg else "",
        )
        audit_log_fn = self.logger.ok if report.config_valid else self.logger.warn
        audit_log_fn(
            f"[Audit] Qualitäts-Score: {report.quality_score}/100 | "
            f"Empfohlene MTU: {report.recommended_mtu} B | {report.fragmentation_status}"
        )
        return report

    def apply_scientific_optimization(
        self,
        report: ScientificAnalysisReport,
        emit_result_log: bool = True,
    ) -> Tuple[bool, str]:
        """
        Erstellt automatisch ein Backup (<name>.conf.bak), wendet die wissenschaftlich ermittelte
        Konfiguration (MTU >= 1280 B, PersistentKeepalive, ggf. DNS-Bereinigung) an, speichert die neue
        Ziel-MTU für den Auto-Sync und synchronisiert den Tunnel kontrolliert neu.
        """
        if not getattr(report, "config_valid", True):
            return False, (
                getattr(report, "config_validation_error", "")
                or "Server-/Ungültige Config erkannt – keine Änderung."
            )
        with self.op_lock.acquire_nonblocking("optimizer") as acquired:
            if not acquired:
                return False, self.op_lock.format_busy_message("Optimierung")
            try:
                with self.event_horizon.maintenance_lock("Wissenschaftlicher Optimizer"):
                    safe_rec_mtu = max(WG_MTU_MIN_FLOOR, min(1440, int(report.recommended_mtu)))
                    local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
                    existing_conf_text = ""
                    has_plaintext_conf = bool(
                        report.conf_path
                        and report.conf_path.exists()
                        and not report.is_dpapi_only
                        and report.raw_optimized_conf
                    )
                    effective_opt_conf = report.raw_optimized_conf or ""
                    if has_plaintext_conf and report.conf_path is not None:
                        existing_conf_text = report.conf_path.read_text(encoding="utf-8", errors="replace")
                        valid_cfg, valid_reason = validate_client_config(existing_conf_text, local_gateway=local_gw)
                        if not valid_cfg:
                            return False, valid_reason
                        if self.event_horizon.is_running or bool(self.config.get("event_horizon_desired", False)):
                            effective_opt_conf, dns_lb_added, dns_lb_line = inject_event_horizon_loopback_dns_in_conf(
                                effective_opt_conf
                            )
                            if dns_lb_added:
                                self.logger.info(
                                    f"[Optimizer] Event Horizon aktiv/gewünscht: {dns_lb_line} in '{report.conf_path.name}' eingetragen."
                                )

                    # Single Target Binding: niemals einen falschen Tunnel synchronisieren!
                    target_tunnel = sanitize_win_str(report.tunnel_name or "")
                    if not target_tunnel and report.conf_path is not None:
                        target_tunnel = report.conf_path.stem
                    if not target_tunnel:
                        target_tunnel = sanitize_win_str(str(self.config.get("selected_tunnel") or ""))
                    tunnels = self.discover_tunnels()
                    matched = next((t for t in tunnels if t.name.casefold() == target_tunnel.casefold()), None)
                    active_ctx = self.wg_controller.build_context(
                        target_tunnel,
                        tunnels=tunnels,
                        conf_path_override=report.conf_path if has_plaintext_conf else None,
                    )
                    if active_ctx is not None:
                        self.symbiont.active_tunnel_ctx = active_ctx

                    file_needs_write = bool(
                        has_plaintext_conf
                        and existing_conf_text.strip() != effective_opt_conf.strip()
                    )
                    current_live_mtu: Optional[int] = None
                    if matched and is_windows() and is_admin() and is_tunnel_active(matched):
                        current_live_mtu = (
                            matched.live_mtu
                            if matched.live_mtu is not None
                            else self.get_interface_mtu(matched.name)
                        )
                    live_needs_update = bool(
                        matched
                        and is_windows()
                        and is_admin()
                        and is_tunnel_active(matched)
                        and current_live_mtu != safe_rec_mtu
                    )

                    # No-Op-Transaktionsschutz: bei 0 Änderungen weder Snapshot anlegen noch Datei/Tunnel anfassen
                    if not file_needs_write and not live_needs_update and (
                        has_plaintext_conf or (matched is not None and is_tunnel_active(matched))
                    ):
                        self.config.set("target_mtu", safe_rec_mtu)
                        self.logger.info(
                            f"[Optimizer] Keine Änderung erforderlich (Config & Live-MTU bereits optimal: {safe_rec_mtu} B) – "
                            "kein Snapshot erstellt und keine Datei geschrieben."
                        )
                        return True, f"Keine Änderung erforderlich – Konfiguration und MTU ({safe_rec_mtu} B) sind bereits optimal."

                    self.config.set("target_mtu", safe_rec_mtu)
                    self.config.set("mtu_optimize_1360", True)

                    backup_created_msg = ""
                    non_mtu_changed = any(
                        (d.parameter or "").strip().lower() != "mtu"
                        and (d.status or "").strip().upper() == "OPTIMIEREN"
                        for d in (report.diffs or [])
                    )
                    if file_needs_write and report.conf_path is not None:
                        # Phase 3 Staging-Validierung vor jedem Live-Write
                        valid_opt, reason_opt = validate_client_config(effective_opt_conf, local_gateway=local_gw)
                        if not valid_opt:
                            return False, f"Staging-Validierung fehlgeschlagen: {reason_opt}"
                        # Pre-Flight-Snapshot nur anlegen, wenn keine aktive Pipeline-Transaktion bereits schuetzt
                        existing_pipeline_snap = self.coordinator.active_snapshot_path
                        if existing_pipeline_snap is None:
                            try:
                                self.tx_rollback.create_verified_preflight_snapshot(
                                    operation="scientific_wg_optimizer",
                                    adapter_names=[matched.name] if (is_windows() and matched) else (),
                                    wg_conf_paths=[report.conf_path],
                                )
                            except PreflightSnapshotError as snap_exc:
                                self.logger.error(f"[Optimizer] Fail-Closed Abbruch: {snap_exc}")
                                return False, f"Pre-Flight-Snapshot fehlgeschlagen (0 Änderungen durchgeführt): {snap_exc}"
                        bak_sibling = report.conf_path.with_name(f"{report.conf_path.name}.bak")
                        if not bak_sibling.exists():
                            shutil.copy2(report.conf_path, bak_sibling)
                        b_ok, bdir = self.ensure_backup_dir()
                        if b_ok:
                            ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                            try:
                                shutil.copy2(report.conf_path, bdir / f"{report.conf_path.stem}_{ts_tag}.conf.bak")
                            except Exception:
                                pass
                        atomic_write_text(report.conf_path, effective_opt_conf)
                        backup_created_msg = f"Backup: {bak_sibling.name}"
                        self.logger.ok(
                            f"[Optimizer] Optimierte Konfiguration atomar geschrieben ({report.conf_path.name}, "
                            f"MTU={safe_rec_mtu}, Keepalive={report.recommended_keepalive}s, {backup_created_msg})."
                        )

                    if matched and is_windows() and is_admin():
                        use_ipv6 = self._tunnel_uses_ipv6(matched, conf_text=effective_opt_conf or existing_conf_text)
                        if report.is_dpapi_only or (is_tunnel_active(matched) and not non_mtu_changed and not file_needs_write):
                            if is_tunnel_active(matched):
                                ok_live, msg_live = self.apply_live_interface_mtu(
                                    matched.name,
                                    safe_rec_mtu,
                                    include_ipv6=use_ipv6,
                                )
                                if ok_live:
                                    matched.live_mtu = safe_rec_mtu
                                    mode_tag = "Live-Only-Managed (.conf.dpapi)" if report.is_dpapi_only else "Zero-Downtime Hot-Apply"
                                    self.logger.ok(f"[Optimizer] {mode_tag}: {msg_live}")
                                    return True, f"{mode_tag}: Live-MTU {safe_rec_mtu} B ohne Neustart auf '{matched.name}' angewendet."
                                return False, msg_live
                            dpapi_note = (
                                f"Live-Only-Managed (.conf.dpapi): Ziel-MTU {safe_rec_mtu} B gespeichert — "
                                "wird beim Start live angewendet (keine Klartext-Datei verändert)."
                                if report.is_dpapi_only
                                else f"Ziel-MTU {safe_rec_mtu} B gespeichert – wird beim nächsten Tunnel-Start live angewendet."
                            )
                            if emit_result_log:
                                self.logger.info(f"[Optimizer] {dpapi_note}")
                            return True, dpapi_note

                        # 2-Ebenen-Synchronisation (sofort live IPv4+IPv6 + dauerhaft in offizieller .conf.dpapi)
                        if active_ctx is not None and file_needs_write and report.conf_path is not None:
                            ok_sync, msg_sync, _v4, _v6 = self.wg_controller.sync_wireguard_config_and_mtu(
                                ctx=active_ctx,
                                target_mtu=safe_rec_mtu,
                                updated_conf_path=report.conf_path,
                                include_ipv6=use_ipv6,
                                force_dpapi_reload=True,
                            )
                            if ok_sync:
                                self.logger.ok(f"[Optimizer] {msg_sync}")
                                return (
                                    True,
                                    f"Optimierung angewendet ({backup_created_msg}, MTU {safe_rec_mtu} B) und Tunnel '{matched.name}' live & dauerhaft (.conf.dpapi) synchronisiert.",
                                )
                            self.logger.warn(f"[Optimizer] 2-Ebenen-Sync Hinweis ({msg_sync}) – nutze Dienst-Synchronisation.")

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

    def import_wireguard_profile(self, source_conf: Path) -> Tuple[bool, str]:
        """
        Importiert eine .conf via atomarer v2.4.2 SSoT-Pipeline (apply_and_commit_profile):
        - Strikte Base64-Key-/Endpoint-Pruefung, wissenschaftliche Parameter-Synthese, direkte
          .conf.dpapi-Uebernahme in WireGuard, sofortiges secure_wipe_file() der Staging-Datei.
        - Faellt sauber auf lokale validierte Ablage zurueck, falls wireguard.exe noch nicht installiert ist.
        """
        if not source_conf.exists() or source_conf.suffix.lower() != ".conf":
            return False, "Bitte eine gültige WireGuard .conf-Datei auswählen."

        wg_exe = self.find_wireguard_exe()
        if wg_exe and wg_exe.exists():
            ok, msg, _ = self.apply_and_commit_profile(
                source_conf=source_conf,
                verify=False,
                run_auto_cleanup=False,
            )
            return ok, msg

        with self.op_lock.acquire_nonblocking("import_profile") as acquired:
            if not acquired:
                return False, self.op_lock.format_busy_message("Import")
            try:
                raw_conf = source_conf.read_text(encoding="utf-8", errors="replace")
                local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
                safe_stem = re.sub(r"[^A-Za-z0-9_\-]", "_", source_conf.stem)[:32] or "wg_tunnel"
                valid_cfg, valid_reason = validate_client_config_strict(
                    raw_conf,
                    profile_name=safe_stem,
                    local_gateway=local_gw,
                )
                if not valid_cfg:
                    return False, valid_reason

                LOCAL_PROFILES_DIR.mkdir(parents=True, exist_ok=True)
                dest_conf = LOCAL_PROFILES_DIR / f"{safe_stem}.conf"
                target_mtu = self._compute_scientific_mtu_for_commit(safe_stem)
                synth_conf, _ = synthesize_optimal_client_conf(
                    raw_conf,
                    target_mtu=target_mtu,
                    include_event_horizon_dns=bool(
                        self.event_horizon.is_running or self.config.get("event_horizon_desired", True)
                    ),
                )
                atomic_write_text(dest_conf, synth_conf)
                self.config.set("selected_tunnel", safe_stem)
                return (
                    False,
                    "Profil lokal optimiert gespeichert, aber wireguard.exe wurde nicht gefunden. "
                    "Bitte WireGuard installieren oder Pfad im System-Scan wählen.",
                )
            except Exception as exc:
                return False, f"Import-Fehler: {exc}"

    def ensure_tunnel_manual_startup(self, tunnel_name: str) -> bool:
        svc = f"WireGuardTunnel${tunnel_name}"
        sc_exe = find_system_tool("sc.exe")
        rc, out, err = run_cmd(
            [str(sc_exe) if sc_exe else "sc.exe", "config", svc, "start=", "demand"],
            timeout=12,
        )
        if rc == 0:
            self.logger.ok(f"Dienst '{svc}' auf Starttyp 'Manual' (demand) gesichert.")
            return True
        detail = err.strip() or out.strip() or "Unbekannter Fehler"
        self.logger.warn(
            f"Konnte Starttyp für '{svc}' nicht auf Manual setzen (rc={rc}, out={out.strip()!r}, err={err.strip()!r}): {detail}"
        )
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
                rc_u, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", t.name], timeout=12)
                if rc_u == 0:
                    ok = True
            if not ok:
                ps_stop = f"""
$s = Get-Service -Name {ps_quote(t.service_name)} -ErrorAction SilentlyContinue
if ($s -and $s.Status -ne 'Stopped') {{
    Stop-Service -Name {ps_quote(t.service_name)} -Force -ErrorAction SilentlyContinue
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(8))
}}
"""
                run_powershell(ps_stop, timeout=12)
            stopped.append(t.name)

        if stopped:
            time.sleep(0.8)
        return stopped

    def _apply_stopped_ui_state(self, stop_reason: str) -> None:
        """Setzt UI-Status nach verifiziertem Stopp strikt entsprechend der Stopp-Ursache (Fix 2)."""
        norm_reason = (stop_reason or "").strip().upper()
        if norm_reason == "AUTO_ROLLBACK_NO_INTERNET":
            self.state.wg_status = "ERR"
            self.state.wg_label = WireGuardUiState.STOPPED_AUTO_ROLLBACK.value
            self.state.wg_state_reason = "AUTO_ROLLBACK_NO_INTERNET"
        elif norm_reason == "HOME_LOOPBACK_PAUSED":
            self.state.wg_status = "WARN"
            self.state.wg_label = WireGuardUiState.PAUSED_HOME_SHIELD.value
            self.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
        elif norm_reason == "USER_STOPPED":
            self.state.wg_status = "IDLE"
            self.state.wg_label = WireGuardUiState.INACTIVE_MANUAL.value
            self.state.wg_state_reason = "USER_STOPPED"
        else:
            # System-Stopp ohne expliziten Benutzerklick darf NIEMALS als 'MANUELL GESTOPPT' ueberschrieben werden
            if self.state.wg_state_reason not in ("AUTO_ROLLBACK_NO_INTERNET", "HOME_LOOPBACK_PAUSED"):
                self.state.wg_state_reason = norm_reason or "SYSTEM_STOPPED"

    def stop_tunnel(self, tunnel_name: str, user_initiated: bool = True, reason: str = "") -> bool:
        with self.op_lock.acquire_nonblocking(f"stop_tunnel:{tunnel_name}") as acquired:
            if not acquired:
                self.logger.warn(self.op_lock.format_busy_message("Stop-Anfrage"))
                return False
            stop_reason = (reason or "").strip().upper() or ("USER_STOPPED" if user_initiated else "SYSTEM_STOPPED")
            is_user_stop = stop_reason == "USER_STOPPED"
            if is_user_stop:
                # UserIntent = USER_STOPPED NUR bei echtem Benutzerklick setzen -> Watchdog startet diesen Tunnel NIEMALS neu!
                self.intent_watchdog.set_intent(tunnel_name, UserIntent.USER_STOPPED)
            with self.event_horizon.maintenance_lock(f"Tunnel-Stop ({tunnel_name})"):
                svc = f"WireGuardTunnel${tunnel_name}"
                wg_exe = self.find_wireguard_exe()

                self.logger.info(f"Stoppe WireGuard-Tunnel '{tunnel_name}' (Official Service Sync, Grund: {stop_reason})...")

                # FIX 4: Immer wireguard.exe /uninstalltunnelservice <tunnel> nutzen, sobald wireguard.exe existiert
                # (100 % synchron mit der offiziellen WireGuard-Client-App)
                if wg_exe and wg_exe.exists():
                    rc_u, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=12)
                    if rc_u == 0:
                        stop_verified = self.wg_controller.wait_until_service_and_interface_removed(
                            tunnel_name, max_wait_sec=5.0
                        )
                        if not stop_verified:
                            self.logger.warn(
                                f"Offizieller Stopp von '{tunnel_name}' nach 5 s noch nicht vollständig verifiziert – "
                                "prüfe Dienst-Fallback..."
                            )
                        else:
                            self._last_synced_active_tunnel = ""
                            self.event_horizon.disarm_vpn_killswitch(
                                reason=f"Tunnel '{tunnel_name}' gestoppt ({stop_reason})",
                                lan_only=True,
                            )
                            self.event_horizon.sync_wireguard_state(
                                tunnel_active=False,
                                tunnel_name=tunnel_name,
                                user_stopped=is_user_stop,
                                tunnel_service_stopped=True,
                                tunnel_verified=False,
                                disarm_killswitch=True,
                                lan_only=True,
                            )
                            self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                            self.logger.ok(f"Offizieller WireGuard-Tunnel '{tunnel_name}' synchron gestoppt.")
                            self._apply_stopped_ui_state(stop_reason)
                            return True

                ps = f"""
$s = Get-Service -Name {ps_quote(svc)} -ErrorAction SilentlyContinue
if (-not $s) {{
    Write-Output 'SERVICE_NOT_FOUND'
    exit 0
}}
if ($s.Status -ne 'Stopped') {{
    Stop-Service -Name {ps_quote(svc)} -Force -ErrorAction Stop
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(8))
}}
"""
                rc, out, err = run_powershell(ps, timeout=12)
                if rc == 0:
                    if is_windows():
                        self.wg_controller.wait_until_service_and_interface_removed(tunnel_name, max_wait_sec=5.0)
                    self._last_synced_active_tunnel = ""
                    self.event_horizon.disarm_vpn_killswitch(
                        reason=f"Tunnel '{tunnel_name}' gestoppt ({stop_reason})",
                        lan_only=True,
                    )
                    self.event_horizon.sync_wireguard_state(
                        tunnel_active=False,
                        tunnel_name=tunnel_name,
                        user_stopped=is_user_stop,
                        tunnel_service_stopped=True,
                        tunnel_verified=False,
                        disarm_killswitch=True,
                        lan_only=True,
                    )
                    self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                    if "SERVICE_NOT_FOUND" in (out or ""):
                        self.logger.info(f"WireGuard-Dienst '{svc}' existiert nicht mehr (bereits inaktiv).")
                    else:
                        self.logger.ok(f"WireGuard-Tunnel '{tunnel_name}' sauber gestoppt.")
                    self._apply_stopped_ui_state(stop_reason)
                    return True
                self.logger.error(f"Stoppen von '{tunnel_name}' fehlgeschlagen: {err}")
                return False

    def stop_wireguard(self, tunnel_name: str, user_initiated: bool = True, reason: str = "") -> bool:
        """Expliziter Alias fuer stop_tunnel(..., reason=...) (Fix 2/4)."""
        return self.stop_tunnel(tunnel_name, user_initiated=user_initiated, reason=reason)

    def _get_physical_ipv6_addresses(self, nic: Optional[Dict[str, Any]] = None) -> List[str]:
        """Liest globale IPv6-Adressen des physischen Adapters (rein lesend) fuer den Heimnetz-Praefix-Check."""
        if not is_windows():
            return []
        alias = str((nic or {}).get("Name") or "").strip()
        if not alias:
            alias = str(self.state.nic_name or "").strip()
        if not alias:
            try:
                target_nic = self.detect_physical_nic()
                alias = str((target_nic or {}).get("Name") or "").strip()
            except Exception:
                return []
        if not alias:
            return []
        ps = (
            f"@(Get-NetIPAddress -InterfaceAlias {ps_quote(alias)} -AddressFamily IPv6 "
            "-ErrorAction SilentlyContinue | Where-Object { $_.IPAddress -and $_.IPAddress -notmatch '^(fe80|::1|fc|fd)' } "
            "| ForEach-Object { ([string]$_.IPAddress -replace '\\x00', '').Trim() }) | ConvertTo-Json -Compress"
        )
        try:
            rc, out, _ = run_powershell(ps, timeout=8)
        except Exception:
            return []
        if rc == 0 and out and out.strip():
            try:
                parsed = sanitize_win_str(json.loads(out))
                if isinstance(parsed, str):
                    return [parsed] if parsed else []
                if isinstance(parsed, list):
                    return [str(x).strip() for x in parsed if str(x).strip()]
            except Exception:
                pass
        return []

    def check_home_lan_self_loopback(
        self,
        tunnel: Optional[TunnelInfo],
        local_gateway: str = "",
        local_ipv6_addresses: Optional[Sequence[str]] = None,
        public_ipv4: str = "",
        resolve_host_fn: Optional[Callable[[str], Tuple[List[str], List[str]]]] = None,
        physical_dns_servers: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, str]:
        """Phase-2 Pre-Flight-Pruefung auf FRITZ!Box- / Heimnetz-Self-Loopback VOR jedem Tunnel-Start (inkl. .conf.dpapi-Metadaten-Cache)."""
        if tunnel is None:
            return False, ""
        endpoint_host = ""
        endpoint_ip = ""
        allowed_ips: List[str] = []
        tunnel_dns: List[str] = []

        if tunnel.conf_path and tunnel.conf_path.exists() and not tunnel.is_dpapi:
            try:
                raw_txt = tunnel.conf_path.read_text(encoding="utf-8", errors="replace")
                m = parse_wg_conf_full(raw_txt, tunnel.conf_path)
                endpoint_host = (m.endpoint_host or "").strip()
                allowed_ips = list(m.allowed_ips or [])
                tunnel_dns = list(m.dns_servers or [])
                self.save_tunnel_routing_metadata(
                    tunnel.name,
                    endpoint_host=endpoint_host,
                    tunnel_dns=tunnel_dns,
                    allowed_ips=allowed_ips,
                )
            except Exception:
                pass
        if not endpoint_host and tunnel.endpoint:
            endpoint_host, _, _ = split_endpoint_host_port(tunnel.endpoint)
        if not tunnel_dns and tunnel.dns:
            tunnel_dns = [d.strip() for d in re.split(r"[,\s]+", tunnel.dns) if d.strip()]
        if (not endpoint_host or not allowed_ips) and tunnel.is_dpapi and is_tunnel_active(tunnel):
            try:
                dump = self.read_live_wg_dump(tunnel.name)
            except Exception:
                dump = None
            if dump:
                if not endpoint_host:
                    endpoint_host = str(dump.get("endpoint_host") or "").strip()
                if not allowed_ips:
                    allowed_ips = list(dump.get("allowed_ips") or [])
                if not tunnel_dns and is_windows():
                    tunnel_dns = self.get_adapter_dns_servers(tunnel.name)
                if endpoint_host or allowed_ips or tunnel_dns:
                    self.save_tunnel_routing_metadata(
                        tunnel.name,
                        endpoint_host=endpoint_host,
                        tunnel_dns=tunnel_dns if tunnel_dns else None,
                        allowed_ips=allowed_ips if allowed_ips else None,
                    )

        # Fallback auf gespeicherten Routing-Metadaten-Cache (entscheidend fuer inaktive .conf.dpapi-Profile!)
        cached_meta = self.get_tunnel_routing_metadata(tunnel.name)
        if cached_meta:
            if not endpoint_host:
                endpoint_host = str(cached_meta.get("endpoint_host") or "").strip()
            if not endpoint_ip:
                endpoint_ip = str(cached_meta.get("endpoint_ip") or "").strip()
            if not allowed_ips:
                allowed_ips = list(cached_meta.get("allowed_ips") or [])
            if not tunnel_dns:
                tunnel_dns = list(cached_meta.get("tunnel_dns") or [])
            if not allowed_ips and cached_meta.get("is_full_tunnel"):
                allowed_ips = ["0.0.0.0/0"]

        if not endpoint_host and not endpoint_ip and not tunnel_dns:
            return False, ""

        gw = (local_gateway or self.state.nic_gateway or "").strip()
        if not gw:
            try:
                gw = (self.detect_default_gateway() or "").strip()
            except Exception:
                gw = ""
        pub4 = (public_ipv4 or "").strip()
        if not pub4 and re.match(r"^\d{1,3}(\.\d{1,3}){3}$", (self.state.external_ip or "").strip()):
            pub4 = self.state.external_ip.strip()

        v6_list = list(local_ipv6_addresses) if local_ipv6_addresses is not None else self._get_physical_ipv6_addresses()
        if physical_dns_servers is not None:
            phys_dns = [str(x).strip() for x in physical_dns_servers if str(x).strip()]
        else:
            phys_dns = []
            if is_windows() and self.state.nic_name and any(_is_ula_ipv6(d) is not None for d in tunnel_dns):
                phys_dns = self.get_adapter_dns_servers(self.state.nic_name)
        return detect_home_lan_self_loopback(
            tunnel_name=tunnel.name,
            endpoint_host=endpoint_host,
            allowed_ips=allowed_ips,
            tunnel_dns=tunnel_dns,
            local_gateway=gw,
            local_ipv6_addresses=v6_list,
            public_ipv4=pub4,
            resolve_host_fn=resolve_host_fn,
            physical_dns_servers=phys_dns,
            endpoint_ip=endpoint_ip,
        )

    def quarantine_and_rollback_dead_tunnel(
        self,
        tunnel_name: str,
        network_fingerprint: str = "",
        reason: str = "TUNNEL_KEIN_INTERNET",
    ) -> bool:
        """
        Fail-Closed Auto-Rollback bei [TUNNEL_KEIN_INTERNET]:
        1. Erfasst noch kurz die Live-Routing-Metadaten (Endpoint & IPv4/IPv6-ULA-DNS) fuer zukuenftigen Heimnetz-Schutz.
        2. Stoppt den toten Tunnel SOFORT mit reason='AUTO_ROLLBACK_NO_INTERNET' (niemals USER_STOPPED!) & entschaerft Kill-Switch.
        3. Setzt QUARANTINED_NO_INTERNET fuer den aktuellen network_fingerprint (persistent unter quarantined_tunnels[<net_id>][<tunnel>]).
        4. Verifiziert, dass das normale LAN-Internet (TCP 1.1.1.1:443 / 9.9.9.9:443) wieder laeuft.
        """
        fp = (network_fingerprint or "").strip() or self._resolve_current_network_fingerprint(allow_live_probe=True)
        try:
            self.capture_live_tunnel_routing_metadata(tunnel_name)
        except Exception:
            pass
        self.logger.error(
            f"[AUTO-ROLLBACK] Stoppe toten Tunnel '{tunnel_name}' sofort ({reason}) und stelle LAN-Internet wieder her..."
        )
        self.event_horizon.disarm_vpn_killswitch(
            reason=f"Auto-Rollback ({tunnel_name}): {reason}",
            lan_only=True,
        )
        self.stop_tunnel(tunnel_name, user_initiated=False, reason="AUTO_ROLLBACK_NO_INTERNET")
        self.intent_watchdog.quarantine_no_internet(tunnel_name, fp, reason)
        self._persist_quarantine_state(tunnel_name, fp, reason)
        self.state.wg_status = "ERR"
        self.state.wg_label = WireGuardUiState.STOPPED_AUTO_ROLLBACK.value
        self.state.wg_state_reason = "AUTO_ROLLBACK_NO_INTERNET"

        lan_ok = (
            self._tcp_connect_probe("1.1.1.1", 443, timeout_sec=2.0)
            or self._tcp_connect_probe("9.9.9.9", 443, timeout_sec=2.0)
        )
        if lan_ok:
            self.logger.ok(
                f"[POST-ROLLBACK] Reguläres LAN-Internet wieder aktiv | '{tunnel_name}' für Netzwerk "
                f"'{fp or 'aktuell'}' in Quarantäne (Watchdog gesperrt bis Netzwerkwechsel oder manuellem Retry)."
            )
        else:
            self.logger.warn(
                f"[POST-ROLLBACK] Tunnel '{tunnel_name}' gestoppt & in Quarantäne – LAN-Internet-Probe noch ohne Antwort."
            )
        return lan_ok

    def start_or_restart_tunnel(
        self,
        tunnel_name: str,
        force_restart: bool = False,
        target_mtu_override: Optional[int] = None,
        user_initiated: bool = False,
        auto_rollback_on_dead_tunnel: bool = True,
        bypass_home_loopback_guard: bool = False,
    ) -> bool:
        """
        Startet oder übernimmt den ausgewählten WireGuard-Tunnel deterministisch:
        - Phase-2 Heimnetz-/FRITZ!Box-Self-Loopback-Schutz VOR jedem Start.
        - Nutzt frisch validierte SSoT-MTU (überschreibt laufende gute Live-MTU nicht blind mit altem Cache).
        - Bei [TUNNEL_KEIN_INTERNET]: sofortiges Fail-Closed Auto-Rollback + Quarantäne + LAN-Verifikation!
        """
        with self.op_lock.acquire_nonblocking(f"start_tunnel:{tunnel_name}") as acquired:
            if not acquired:
                self.logger.warn(self.op_lock.format_busy_message(f"Tunnel-Start '{tunnel_name}'"))
                return False
            current_fp = self._resolve_current_network_fingerprint()
            if user_initiated or bypass_home_loopback_guard:
                self.intent_watchdog.clear_quarantine(tunnel_name)
                self._clear_persisted_quarantine(tunnel_name)
            self.intent_watchdog.set_intent(tunnel_name, UserIntent.STARTING)
            with self.event_horizon.maintenance_lock(f"WireGuard Start ({tunnel_name})"):
                svc = f"WireGuardTunnel${tunnel_name}"
                tunnels = self.discover_tunnels()
                target = next((t for t in tunnels if t.name == tunnel_name), None)
                wg_exe = self.find_wireguard_exe()

                # 0a. Server-/Ungültige-Config-Schutz vor jeder Aktivierung (wenn Klartext-.conf vorliegt)
                if target and target.conf_path and target.conf_path.exists() and not target.is_dpapi:
                    try:
                        raw_conf = target.conf_path.read_text(encoding="utf-8", errors="replace")
                        local_gw = (self.state.nic_gateway or "").strip() or self.detect_default_gateway()
                        valid_cfg, valid_reason = validate_client_config(raw_conf, local_gateway=local_gw)
                        if not valid_cfg:
                            self.intent_watchdog.mark_isolated_once(tunnel_name, valid_reason)
                            self.logger.error(f"[WireGuard/{tunnel_name}] {valid_reason}")
                            self.state.wg_status = "ERR"
                            self.state.wg_label = f"Ungültige Config ({tunnel_name})"
                            return False
                    except Exception:
                        pass

                # 0b. Phase-2 Heimnetz- / FRITZ!Box-Self-Loopback-Schutz VOR jedem Tunnel-Start
                if target is not None and not bypass_home_loopback_guard:
                    is_loop, loop_msg = self.check_home_lan_self_loopback(target)
                    if is_loop:
                        self.intent_watchdog.mark_home_loopback_blocked(tunnel_name, current_fp, loop_msg)
                        self.event_horizon.disarm_vpn_killswitch(reason=loop_msg, lan_only=True)
                        self.logger.warn(loop_msg)
                        self.state.wg_status = "WARN"
                        self.state.wg_label = WireGuardUiState.PAUSED_HOME_SHIELD.value
                        self.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
                        return False

                self.stop_conflicting_tunnels(keep_tunnel_name=tunnel_name)

                # 1. Ziel-MTU bestimmen (frischer SSoT-Wert oder per-Tunnel DPAPI-Persistenz)
                target_mtu = (
                    max(WG_MTU_MIN_FLOOR, min(1440, int(target_mtu_override)))
                    if target_mtu_override is not None
                    else self.get_target_mtu(tunnel_name)
                )
                if target_mtu_override is not None:
                    self.set_tunnel_target_mtu(tunnel_name, target_mtu)
                use_ipv6 = self._tunnel_uses_ipv6(target)
                if target and is_tunnel_active(target) and not force_restart:
                    self.logger.ok(
                        f"Laufender WireGuard-Tunnel '{tunnel_name}' automatisch übernommen (Official Service Sync)."
                    )
                    if self.config.get("mtu_optimize_1360", True):
                        # Ohne expliziten frischen SSoT-Override keine bereits optimierte Live-MTU (< 1420) blind ueberschreiben
                        should_apply_live = (
                            target_mtu_override is not None
                            or target.live_mtu is None
                            or target.live_mtu >= 1420
                            or target.live_mtu < WG_MTU_MIN_FLOOR
                        )
                        if should_apply_live and target.live_mtu != target_mtu:
                            ok_mtu, msg_mtu = self.apply_live_interface_mtu(
                                tunnel_name,
                                target_mtu,
                                include_ipv6=use_ipv6,
                            )
                            if ok_mtu:
                                self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
                            else:
                                self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_mtu}")
                    if target.service_exists:
                        self.ensure_tunnel_manual_startup(tunnel_name)
                    self._last_synced_active_tunnel = tunnel_name
                    verified = self.verify_tunnel_connectivity(tunnel_name)
                    if verified:
                        self.intent_watchdog.mark_verified_online(tunnel_name, current_fp)
                        self.state.wg_state_reason = "VERIFIED_ONLINE"
                        self.event_horizon.arm_vpn_killswitch(tunnel_name)
                        self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=True)
                    elif self.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET" and auto_rollback_on_dead_tunnel:
                        self.quarantine_and_rollback_dead_tunnel(tunnel_name, network_fingerprint=current_fp)
                        self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                    else:
                        self.intent_watchdog.set_intent(tunnel_name, UserIntent.RUNNING_DEGRADED)
                        self.event_horizon.disarm_vpn_killswitch(
                            reason=f"Tunnel '{tunnel_name}' nicht verifiziert online"
                        )
                        self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                    return verified

                # 2. Klartext-.conf vor Start auf Ziel-MTU & Event-Horizon-Loopback-DNS prüfen (bei DPAPI erfolgt Live-Apply nach Start)
                if target and not target.is_dpapi and target.conf_path and target.conf_path.exists():
                    if self.config.get("mtu_optimize_1360", True):
                        ok_mtu, msg_mtu = self.optimize_mtu_1360(target, target_mtu=target_mtu)
                        if ok_mtu:
                            self.logger.info(f"MTU-Check ({tunnel_name}): {msg_mtu}")
                        else:
                            self.logger.warn(f"MTU-Check ({tunnel_name}): {msg_mtu}")
                    if self.event_horizon.is_running or bool(self.config.get("event_horizon_desired", False)):
                        try:
                            cur_conf = target.conf_path.read_text(encoding="utf-8", errors="replace")
                            updated_conf, dns_lb_changed, dns_lb_line = inject_event_horizon_loopback_dns_in_conf(cur_conf)
                            if dns_lb_changed:
                                b_ok, bdir = self.ensure_backup_dir()
                                backup_path = (
                                    bdir / f"{tunnel_name}.conf.bak"
                                    if b_ok
                                    else target.conf_path.with_suffix(".conf.bak")
                                )
                                if not backup_path.exists():
                                    shutil.copy2(target.conf_path, backup_path)
                                atomic_write_text(target.conf_path, updated_conf)
                                self.logger.info(
                                    f"[EventHorizon] WFP-Loopback-DNS in '{target.conf_path.name}' eingetragen: {dns_lb_line}"
                                )
                        except Exception as exc:
                            self.logger.warn(f"[EventHorizon] Klartext-.conf DNS-Vorbereitung übersprungen: {exc}")

                # 3. Offiziellen Pfad (Program Files\WireGuard\Data\Configurations\...) bevorzugen
                install_conf: Optional[Path] = None
                if target:
                    if target.official_conf_path and target.official_conf_path.exists():
                        install_conf = target.official_conf_path
                    elif target.conf_path and target.conf_path.exists():
                        install_conf = target.conf_path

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
                            rc_uninst, _, _ = run_cmd([str(wg_exe), "/uninstalltunnelservice", tunnel_name], timeout=12)
                            if rc_uninst == 0:
                                self.wg_controller.wait_until_service_and_interface_removed(tunnel_name, max_wait_sec=10.0)
                        else:
                            self.logger.info(
                                f"Aktiviere offiziellen WireGuard-Tunnel '{tunnel_name}' (Tray-Sync)..."
                            )
                        rc_inst, out_inst, err_inst = run_cmd(
                            [str(wg_exe), "/installtunnelservice", str(install_conf)],
                            timeout=12,
                        )
                        inst_msg = f"{err_inst or ''} {out_inst or ''}".strip()
                        already_running_hint = bool(
                            re.search(
                                r"already\s*(installed|exists|running)|bereits\s*(installiert|ausgeführt|aktiv)|AlreadyRunning",
                                inst_msg,
                                re.IGNORECASE,
                            )
                        )
                        if rc_inst == 0:
                            started_via_official_cli = True
                            time.sleep(1.2)
                        elif already_running_hint:
                            self.logger.ok(
                                f"WireGuard-Tunnel '{tunnel_name}' läuft bereits (AlreadyRunning) – übernehme laufenden Dienst nahtlos."
                            )
                            started_via_official_cli = True
                            time.sleep(0.5)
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
    $s.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(8))
    Start-Sleep -Milliseconds 700
}}
$s.Refresh()
if ($s.Status -ne 'Running') {{
    Start-Service -Name $svcName -ErrorAction Stop
    $s.WaitForStatus('Running', [TimeSpan]::FromSeconds(8))
}}
Write-Output 'SERVICE_STARTED'
"""
                    rc, out, err = run_powershell(ps_start, timeout=12)
                    if "SERVICE_NOT_FOUND" in (out or ""):
                        self.logger.warn(
                            f"Windows-Dienst '{svc}' nicht gefunden – Start sauber abgebrochen (kein ObjectNotFound-Fehler)."
                        )
                        self.state.wg_status = "WARN"
                        self.state.wg_label = f"Dienst fehlt ({tunnel_name})"
                        return False
                    if rc != 0:
                        short_err = self._format_single_line_ps_error(err)
                        self.logger.error(f"Start/Neustart von '{svc}' fehlgeschlagen: {short_err}")
                        self.state.wg_status = "ERR"
                        self.state.wg_label = f"Fehler ({tunnel_name})"
                        return False

                # Schritt 5: Max 5 s aktiv pollen bis ServiceStatus == Running UND Wintun-Interface existiert
                if is_windows():
                    ready_ok = self.wg_controller.wait_until_service_running_and_interface_ready(
                        tunnel_name, max_wait_sec=5.0
                    )
                    if not ready_ok:
                        self.logger.warn(
                            f"[Schritt 5] Dienst '{svc}' oder Wintun-Interface noch nicht vollständig bereit nach 5 s."
                        )
                self.ensure_tunnel_manual_startup(tunnel_name)
                self.logger.ok(f"Dienst '{svc}' läuft – synchronisiere Live-MTU & Konnektivität...")

                if self.config.get("mtu_optimize_1360", True):
                    ok_live, msg_live = self.apply_live_interface_mtu(
                        tunnel_name,
                        target_mtu,
                        include_ipv6=use_ipv6,
                    )
                    if ok_live:
                        self.logger.ok(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")
                    else:
                        self.logger.warn(f"MTU-Live-Sync ({tunnel_name}): {msg_live}")

                self._last_synced_active_tunnel = tunnel_name
                try:
                    self.capture_live_tunnel_routing_metadata(tunnel_name)
                except Exception:
                    pass
                verified = self.verify_tunnel_connectivity(tunnel_name)
                if verified:
                    self.intent_watchdog.mark_verified_online(tunnel_name, current_fp)
                    self._clear_persisted_quarantine(tunnel_name, network_fingerprint=current_fp)
                    self.state.wg_state_reason = "VERIFIED_ONLINE"
                    self.event_horizon.arm_vpn_killswitch(tunnel_name)
                    self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=True)
                elif self.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET" and auto_rollback_on_dead_tunnel:
                    self.quarantine_and_rollback_dead_tunnel(tunnel_name, network_fingerprint=current_fp)
                    self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                else:
                    self.intent_watchdog.set_intent(tunnel_name, UserIntent.RUNNING_DEGRADED)
                    self.event_horizon.disarm_vpn_killswitch(
                        reason=f"Tunnel '{tunnel_name}' nicht verifiziert online"
                    )
                    self.sync_ipv6_aaaa_filter_for_tunnel(tunnel_name, tunnel_active=False)
                return verified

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
        with self.op_lock.acquire_nonblocking(f"auto_sync:{tunnel.name}") as acquired:
            if not acquired:
                return False
            reapplied = False
            externally_changed = self._last_synced_active_tunnel != tunnel.name
            target_mtu = self.get_target_mtu(tunnel.name)

            if self.config.get("mtu_optimize_1360", True) and is_windows() and is_admin():
                live_mtu = tunnel.live_mtu if tunnel.live_mtu is not None else self.get_interface_mtu(tunnel.name)
                if live_mtu is not None and live_mtu != target_mtu:
                    ok_mtu, msg_mtu = self.apply_live_interface_mtu(
                        tunnel.name,
                        target_mtu,
                        include_ipv6=self._tunnel_uses_ipv6(tunnel),
                    )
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
                self.sync_ipv6_aaaa_filter_for_tunnel(tunnel.name, tunnel_active=True)
                self.logger.info(
                    f"[Auto-Sync] Win11 NetMax AI greift aktiv auf laufenden WireGuard-Tunnel '{tunnel.name}' "
                    f"(MTU: {tunnel.live_mtu or tunnel.mtu or 'Standard'})."
                )

            return reapplied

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

    def get_handshake_age_seconds(self, tunnel_name: str) -> Optional[int]:
        """Liefert das Alter des letzten WireGuard-Handshakes in Sekunden (>= 0) oder None bei keinem Handshake."""
        wg_cli = self.find_wg_cli()
        if not wg_cli:
            return None

        latest_ts = 0
        rc, out, _ = run_cmd([str(wg_cli), "show", tunnel_name, "latest-handshakes"], timeout=8)
        if rc == 0 and out:
            latest_ts = self._parse_latest_handshake_timestamp(out)
        else:
            rc_all, out_all, _ = run_cmd([str(wg_cli), "show", "all", "latest-handshakes"], timeout=8)
            if rc_all == 0 and out_all:
                latest_ts = self._parse_latest_handshake_timestamp(out_all, tunnel_filter=tunnel_name)

        if latest_ts <= 0:
            return None
        return max(0, int(time.time()) - latest_ts)

    def get_handshake_age(self, tunnel_name: str) -> str:
        wg_cli = self.find_wg_cli()
        if not wg_cli:
            return "wg.exe n/v"

        delta = self.get_handshake_age_seconds(tunnel_name)
        if delta is None:
            return "Kein Handshake"
        if delta < 60:
            return f"vor {delta} s"
        if delta < 3600:
            return f"vor {delta // 60} m {delta % 60} s"
        return f"vor {delta // 3600} h {(delta % 3600) // 60} m"

    def _check_route_uses_tunnel(self, target_host: str, tunnel_name: str) -> Optional[bool]:
        """
        Prüft unter Windows mittels Find-NetRoute, ob der Verkehr zu target_host
        tatsächlich über das WireGuard-Interface 'tunnel_name' geroutet wird.
        """
        if not is_windows():
            return None
        resolved_ip = (target_host or "").strip()
        if not resolved_ip:
            return None
        resolved_ip = _resolve_host_ipv4_bounded(resolved_ip, timeout_sec=1.5)
        if not resolved_ip:
            return None

        ps_route = (
            f"$r = Find-NetRoute -RemoteIPAddress {ps_quote(resolved_ip)} -ErrorAction SilentlyContinue "
            "| Select-Object -First 1; "
            "if ($r) { "
            "$if = Get-NetIPInterface -InterfaceIndex $r.InterfaceIndex -ErrorAction SilentlyContinue "
            "| Select-Object -First 1; "
            "if ($if) { Write-Output ([string]$if.InterfaceAlias) } "
            "}"
        )
        rc, out, _ = run_powershell(ps_route, timeout=8)
        if rc != 0 or not out.strip():
            return None
        alias = out.strip().splitlines()[0].strip()
        if not alias:
            return None
        return alias.casefold() == tunnel_name.casefold()

    def _maybe_log_handshake_hint(self, ping_ok: bool, handshake_age: str) -> None:
        """Loggt einmalig einen Hinweis, wenn Ping läuft, aber 'Kein Handshake' anliegt (z. B. NAT-Loopback)."""
        if ping_ok and handshake_age == "Kein Handshake" and not self._handshake_hint_logged:
            self._handshake_hint_logged = True
            self.logger.info(
                "Hinweis: 'Kein Handshake' deutet im Heimnetz häufig auf NAT-Loopback (z. B. eigene FRITZ!Box) "
                "oder Bypass-Routing hin – für einen echten VPN-Test bitte über ein fremdes Netz oder Hotspot testen."
            )

    def _probe_dns_resolution(self, domain: str = "example.com", timeout_sec: float = 2.5) -> Tuple[bool, str]:
        """Prueft reale DNS-Aufloesung ueber das aktive Netz/Tunnel (ohne unendliches Haengen)."""
        clean_dom = sanitize_win_str(domain or "example.com") or "example.com"
        result_holder: List[Tuple[bool, str]] = []

        def _worker() -> None:
            try:
                infos = socket.getaddrinfo(clean_dom, 443, type=socket.SOCK_STREAM)
                if infos:
                    ip_first = infos[0][4][0]
                    result_holder.append((True, f"{clean_dom} -> {ip_first}"))
                else:
                    result_holder.append((False, f"{clean_dom}: leere Antwort"))
            except Exception as exc:
                result_holder.append((False, f"{type(exc).__name__}: {exc}"))

        th = threading.Thread(target=_worker, name="NetMaxDnsProbe", daemon=True)
        th.start()
        th.join(timeout=max(0.5, float(timeout_sec)))
        if result_holder:
            return result_holder[0]
        return False, f"DNS-Timeout nach {timeout_sec:.1f}s ({clean_dom})"

    def _verify_real_internet_data_plane(self, timeout_sec: float = 2.5) -> Tuple[bool, bool, str]:
        """
        Verifiziert realen End-to-End Nutzdatenverkehr:
          1. TCP-Connect auf 1.1.1.1:443 oder 9.9.9.9:443 (Timeout 2,5 s)
          2. Reale DNS-Aufloesung (example.com)
        Rueckgabe: (tcp_ok, dns_ok, detail)
        """
        tcp_ok = False
        tcp_host = ""
        for cand in ("1.1.1.1", "9.9.9.9"):
            if self._tcp_connect_probe(cand, 443, timeout_sec=timeout_sec):
                tcp_ok = True
                tcp_host = f"{cand}:443"
                break
        dns_ok, dns_detail = self._probe_dns_resolution("example.com", timeout_sec=timeout_sec)
        detail = f"TCP={'OK (' + tcp_host + ')' if tcp_ok else 'FEHLER (1.1.1.1/9.9.9.9:443)'} | DNS={'OK (' + dns_detail + ')' if dns_ok else 'FEHLER (' + dns_detail + ')'}"
        return tcp_ok, dns_ok, detail

    def verify_tunnel_connectivity(self, tunnel_name: str) -> bool:
        """
        Verifiziert einen WireGuard-Tunnel streng gegen Falsch-Positive (Zero-Dead-Tunnel-Gate):
        VERIFIED NUR, wenn ALLE Bedingungen erfuellt sind:
          (a) wg.exe latest-handshakes liefert echten Timestamp > 0 mit Alter <= 180 s
          (b) unter Windows bestaetigt Find-NetRoute, dass die Route ueber das WireGuard-Interface laeuft
          (c) REALER Nutzdatenverkehr fliesst: erfolgreicher TCP-Connect auf 1.1.1.1:443 oder 9.9.9.9:443
              UND erfolgreiche DNS-Aufloesung.
        Handshake OK bei 0 % Nutzdaten/Internet wird NIEMALS als VERIFIED gemeldet, sondern explizit als
        TUNNEL_KEIN_INTERNET (moeglicher NAT-Loopback / Heimnetz-Konflikt) diagnostiziert!
        """
        ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
        ok = False
        latency: Optional[int] = None
        for attempt in range(1, 3):
            ok, latency = icmp_ping(ping_target, timeout_ms=1500)
            if ok:
                break
            if attempt < 2:
                time.sleep(0.5)

        hs_sec = self.get_handshake_age_seconds(tunnel_name)
        hs = self.get_handshake_age(tunnel_name)
        route_via_tunnel = self._check_route_uses_tunnel(ping_target, tunnel_name) if is_windows() else True
        self.state.handshake_age = hs
        self.state.ping_ms = latency

        handshake_valid = hs_sec is not None and hs_sec <= 180
        route_valid = (route_via_tunnel is True) if is_windows() else True

        if handshake_valid and route_valid:
            tcp_ok, dns_ok, dp_detail = self._verify_real_internet_data_plane(timeout_sec=2.5)
            if tcp_ok and dns_ok:
                lat_tag = f"{latency} ms" if (ok and latency is not None) else "ICMP stumm · TCP/443+DNS OK"
                ping_detail = (
                    f"Ping {ping_target} = {latency} ms"
                    if (ok and latency is not None)
                    else f"ICMP {ping_target} stumm, aber realer Nutzdatenverkehr aktiv"
                )
                self.state.last_connectivity_diagnosis = "VERIFIED"
                self.state.wg_status = "OK"
                self.state.wg_label = f"VERIFIED ({tunnel_name} · {lat_tag})"
                self.logger.ok(
                    f"[VERIFIED] WireGuard-Tunnel '{tunnel_name}' bestätigt: "
                    f"{ping_detail} | {dp_detail} | Handshake: {hs} | Route via Tunnel: Ja"
                )
                return True

            # Handshake OK + Route via Tunnel, aber KEIN realer Nutzdatenverkehr -> TUNNEL_KEIN_INTERNET!
            self.state.last_connectivity_diagnosis = "TUNNEL_KEIN_INTERNET"
            self.state.wg_status = "ERR"
            self.state.wg_label = f"TUNNEL_KEIN_INTERNET ({tunnel_name})"
            self.logger.error(
                f"[TUNNEL_KEIN_INTERNET] WireGuard-Tunnel '{tunnel_name}' hat Handshake ({hs}) & Tunnel-Route, "
                f"aber 0 % Nutzdaten/Internet ({dp_detail}) – möglicher NAT-Loopback / Heimnetz-Konflikt!"
            )
            return False

        route_txt = (
            "Ja (WireGuard)"
            if route_via_tunnel is True
            else ("NEIN (BYPASS über anderen Adapter)" if route_via_tunnel is False else "Unbekannt")
        )
        self.state.last_connectivity_diagnosis = "UNVERIFIED_BYPASS"
        self.state.wg_status = "WARN"
        self.state.wg_label = f"UNVERIFIED / BYPASS ({tunnel_name})"
        self.logger.warn(
            f"[UNVERIFIED / BYPASS] WireGuard-Tunnel '{tunnel_name}' NICHT verifiziert: "
            f"Ping {ping_target}={'OK (' + str(latency) + ' ms)' if ok else 'FEHLER'} | "
            f"Handshake: {hs} (erforderlich <= 180 s) | Route via Tunnel: {route_txt}"
        )
        self._maybe_log_handshake_hint(ok, hs)
        return False

    def run_symbiont_pipeline(
        self,
        target_tunnel_name: str = "",
        conf_path: Optional[Path] = None,
        check_event_horizon: bool = False,
        verify_connectivity: bool = True,
    ) -> Phase4ApplyReport:
        """Startet die strikte 4-Phasen-Symbiont-Pipeline (Read-Only -> Analyse -> Staging -> Atomic Apply)."""
        return self.symbiont.execute_four_phase_cycle(
            target_tunnel_name=target_tunnel_name,
            conf_path=conf_path,
            check_event_horizon=check_event_horizon,
            verify_connectivity=verify_connectivity,
        )

    def run_one_click_pipeline(
        self,
        trigger_source: str = "ui",
        force_restart_vpn: bool = False,
        on_deadman_armed: Optional[Callable[[str, str], None]] = None,
        on_ui_refresh: Optional[Callable[[], None]] = None,
    ) -> PipelineResult:
        return self.coordinator.run_one_click_pipeline(
            trigger_source=trigger_source,
            force_restart_vpn=force_restart_vpn,
            on_deadman_armed=on_deadman_armed,
            on_ui_refresh=on_ui_refresh,
        )

    def run_full_boot_sequence(self, force_restart_vpn: bool = True) -> bool:
        """Führt die vollständige kausale 7-Phasen-Pipeline über den OptimizationCoordinator aus."""
        res = self.coordinator.run_one_click_pipeline(
            trigger_source="boot_sequence",
            force_restart_vpn=force_restart_vpn,
        )
        return bool(res.ok)

    # ------------------------------------------------------------------
    # ECHTES TRANSAKTIONALES ROLLBACK & POST-ROLLBACK-VERIFIKATION
    # ------------------------------------------------------------------

    def run_safe_rollback(self, snapshot_path: Optional[Path] = None) -> bool:
        with self.op_lock.acquire_nonblocking("safe_rollback") as acquired:
            if not acquired:
                self.logger.warn(self.op_lock.format_busy_message("Rollback"))
                return False
            self.coordinator.pause_watchdog()
            try:
                with self.event_horizon.maintenance_lock("Transaktionales Rollback"):
                    self.logger.info("=== TRANSAKTIONALES ROLLBACK: Verifizierten Urzustand wiederherstellen ===")

                    # 1) Event Horizon sauber stoppen und DHCP/IPv6-DNS wiederherstellen
                    try:
                        self.event_horizon.stop(restore_dns=True)
                        if self.event_horizon.recovery.has_active_backup():
                            _, dns_msg = self.event_horizon.recovery.restore_dns_from_backup()
                            self.logger.ok(f"Event Horizon DNS-Rollback: {dns_msg}")
                    except Exception as eh_exc:
                        self.logger.warn(f"Event Horizon Rollback-Hinweis: {eh_exc}")

                    # 2) Inaktive/gestoppte Tunnel ermitteln (werden als SKIPPED_INACTIVE behandelt)
                    inactive_tunnels: List[str] = []
                    try:
                        inactive_tunnels = [
                            t.name for t in self.discover_tunnels() if not is_tunnel_active(t)
                        ]
                    except Exception:
                        inactive_tunnels = []

                    # 3) Verifizierten Snapshot laden und exakt wiederherstellen (OHNE Restart-NetAdapter!)
                    has_target_snap = (
                        (snapshot_path is not None and Path(snapshot_path).exists())
                        or (self.tx_rollback.load_latest_snapshot() is not None)
                    )
                    if has_target_snap:
                        rb_res = self.tx_rollback.rollback_from_snapshot(
                            snapshot_path=snapshot_path,
                            inactive_tunnel_names=inactive_tunnels,
                        )
                        self.network_memory.decay_or_invalidate_on_rollback(
                            fingerprint_id=self.coordinator.last_fingerprint_id or None,
                            reason="safe_rollback",
                        )
                        if rb_res.restored_ok and rb_res.all_verified:
                            self.logger.ok(
                                f"[RESTORED_VERIFIED] {rb_res.summary} (physische NIC nicht neu gestartet)."
                            )
                            return True
                        failed_details = [
                            f"{v.subsystem}:{v.target} ({v.actual})"
                            for v in rb_res.verifications
                            if v.status == "RESTORE_FAILED"
                        ]
                        self.logger.error(
                            f"[RESTORE_FAILED] {rb_res.summary}"
                            + (f" — Abweichungen: {'; '.join(failed_details)}" if failed_details else "")
                        )
                        return False

                    # Fallback falls noch kein Snapshot existiert (nur eigene NetMax-Regeln + DNS/ARP-Flush,
                    # KEIN Restart-NetAdapter, KEIN blindes Schreiben von '1' in NIC-Treiber!)
                    if is_windows():
                        run_powershell(
                            f"Get-NetFirewallRule -Name 'Win11NetMaxAI_*' -ErrorAction SilentlyContinue | "
                            "Remove-NetFirewallRule -ErrorAction SilentlyContinue; "
                            "Clear-DnsClientCache -ErrorAction SilentlyContinue",
                            timeout=12,
                        )
                    self.logger.ok(
                        "Kein aelterer Transaktions-Snapshot vorhanden – eigene Win11NetMaxAI-Firewall-Regeln "
                        "bereinigt, DNS-Cache geleert und Event Horizon gestoppt (WireGuard-Profile & NIC unberuehrt)."
                    )
                    return True
            finally:
                self.coordinator.resume_watchdog()

    def start_event_horizon_transaction(
        self,
        on_deadman_armed: Optional[Callable[[str, str], None]] = None,
        on_ui_refresh: Optional[Callable[[], None]] = None,
        existing_snapshot_path: Optional[Path] = None,
        use_fail_open: bool = True,
        lan_only: bool = False,
    ) -> Tuple[bool, str]:
        """
        Idempotenter Start von Event Horizon inklusive Pre-Flight-Snapshot (sofern nicht durch
        uebergeordnete Pipeline bereits erstellt), Fallback-Kette (DoH -> DoT -> System Fail-Open),
        3-Stufen-Gesundheitstest und 25s-Totmannschalter.
        Mit lan_only=True wird strikt nur der aktive physische Adapter (z. B. Ethernet) gebunden
        und kein VPN-Kill-Switch aktiviert.
        """
        if lan_only:
            self.event_horizon.disarm_vpn_killswitch(
                reason="Event Horizon LAN-Only-Modus",
                lan_only=True,
            )

        if self.event_horizon.is_running:
            self.logger.info(
                f"[Event Horizon] DNS-Filter läuft bereits auf "
                f"{self.event_horizon.bind_host}:{self.event_horizon.bind_port} – "
                "kein erneuter Snapshot oder Neustart nötig."
            )
            if on_ui_refresh is not None:
                on_ui_refresh()
            return True, "already_running"

        if self.tx_rollback.deadman.is_armed:
            self.logger.warn(
                "[Event Horizon] Ein aktiver Totmannschalter wartet bereits auf Bestätigung – Start übersprungen."
            )
            if on_ui_refresh is not None:
                on_ui_refresh()
            return False, "deadman_already_armed"

        with self.op_lock.acquire_nonblocking("event_horizon_start") as acquired:
            if not acquired:
                self.logger.warn(f"[Event Horizon] {self.op_lock.format_busy_message('Start')}")
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return False, "busy"

            # Zweite Pruefung unter op_lock gegen parallele Doppelklick-Rennen
            if self.event_horizon.is_running:
                self.logger.info(
                    f"[Event Horizon] DNS-Filter läuft bereits auf "
                    f"{self.event_horizon.bind_host}:{self.event_horizon.bind_port} – "
                    "kein erneuter Snapshot oder Neustart nötig."
                )
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return True, "already_running"

            if self.tx_rollback.deadman.is_armed:
                self.logger.warn(
                    "[Event Horizon] Ein aktiver Totmannschalter wartet bereits auf Bestätigung – Start übersprungen."
                )
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return False, "deadman_already_armed"

            self.config.set("event_horizon_desired", True)

            adapters: List[str] = []
            gw_ip = ""
            active_wg_tunnel: Optional[TunnelInfo] = None
            if is_windows():
                nic = self.detect_physical_nic()
                if nic and nic.get("Name"):
                    adapters.append(str(nic["Name"]))
                gw_ip = str(self.detect_default_gateway() or "").strip()
                if gw_ip:
                    self.event_horizon.upstream.set_lan_dns_ip(gw_ip)
                if not lan_only:
                    active_wg_tunnel = self.get_selected_tunnel(exclude_isolated=True)
                    if active_wg_tunnel and is_tunnel_active(active_wg_tunnel):
                        adapters.append(active_wg_tunnel.name)
            elif not lan_only:
                active_wg_tunnel = self.get_selected_tunnel(exclude_isolated=True)

            # FIX 1: Live IPv4 Tunnel-DNS (.conf.dpapi) & WFP-Killswitch-Kontext fuer Pre-Flight/Upstream setzen
            if lan_only:
                self.event_horizon.set_force_ipv4(False)
                self.event_horizon.set_strip_aaaa_when_ipv4_only(False)
                self.event_horizon.set_wireguard_context(tunnel_name="", tunnel_dns="", tunnel_active=False)
            elif active_wg_tunnel and is_tunnel_active(active_wg_tunnel):
                live_wg_dns = self.detect_active_tunnel_dns_ipv4(active_wg_tunnel.name)
                live_dns_all = self.get_adapter_dns_servers(active_wg_tunnel.name) if is_windows() else []
                if live_wg_dns and not active_wg_tunnel.dns:
                    active_wg_tunnel.dns = live_wg_dns
                resolved_dns = live_wg_dns or active_wg_tunnel.dns or ""
                self.event_horizon.set_wireguard_context(
                    tunnel_name=active_wg_tunnel.name,
                    tunnel_dns=resolved_dns,
                    tunnel_active=True,
                )
                if resolved_dns:
                    self.event_horizon.set_wireguard_dns_ip(resolved_dns)
                ipv4_only = self.is_active_tunnel_ipv4_only(active_wg_tunnel.name)
                self.event_horizon.set_force_ipv4(ipv4_only)
                self.sync_ipv6_aaaa_filter_for_tunnel(active_wg_tunnel.name, tunnel_active=True)
                if ipv4_only:
                    self.logger.info(
                        f"[Event Horizon/Pre-Flight] Tunnel '{active_wg_tunnel.name}' ist IPv4-only -> "
                        "erzwinge IPv4-First (socket.AF_INET) & Bootstrap-IPs fuer Upstream/Pre-Flight."
                    )
                if active_wg_tunnel.is_dpapi and is_windows() and live_dns_all:
                    has_lb = any(s in ("127.0.0.1", "::1") for s in live_dns_all)
                    allowed_list = list(getattr(active_wg_tunnel, "allowed_ips", None) or [])
                    if not allowed_list:
                        cached_meta = self.get_tunnel_routing_metadata(active_wg_tunnel.name)
                        if isinstance(cached_meta.get("allowed_ips"), list):
                            allowed_list = [str(x) for x in cached_meta["allowed_ips"]]
                    has_killswitch = any(str(a).strip() == "0.0.0.0/0" for a in allowed_list) or not allowed_list
                    if not has_lb and has_killswitch:
                        self.logger.info(
                            f"[Event Horizon/Pre-Flight] DPAPI-Profil '{active_wg_tunnel.name}' nutzt "
                            f"DNS ({', '.join(live_dns_all)}) ohne 127.0.0.1 – prüfe WFP-Port-53-Freigabe via Health-Check."
                        )
            else:
                self.event_horizon.set_force_ipv4(False)
                self.event_horizon.set_wireguard_context(tunnel_name="", tunnel_dns="", tunnel_active=False)

            if is_windows() and is_admin() and adapters:
                _ok_h, msg_h = self.event_horizon.recovery.heal_stale_loopback_dns(adapters)
                if "bereinigt" in msg_h:
                    self.logger.warn(f"[EventHorizon/Auto-Heal] {msg_h}")

            # Fail-Closed Pre-Flight-Snapshot vor Adapter-DNS-Umstellung (ausser Pipeline stellt bereits einen)
            snap_tx_id = ""
            snap_path: Optional[Path] = existing_snapshot_path or self.coordinator.active_snapshot_path
            if is_windows() and adapters and snap_path is None:
                try:
                    snap, snap_path, _ps1 = self.tx_rollback.create_verified_preflight_snapshot(
                        operation="event_horizon_dns_start",
                        adapter_names=adapters,
                    )
                    snap_tx_id = snap.tx_id
                except PreflightSnapshotError as snap_exc:
                    self.logger.error(
                        f"[Event Horizon/Fail-Closed] Start abgebrochen (0 Adapter geändert): {snap_exc}"
                    )
                    if on_ui_refresh is not None:
                        on_ui_refresh()
                    return False, f"snapshot_failed: {snap_exc}"
            elif snap_path is not None:
                snap_tx_id = snap_path.stem

            if use_fail_open and hasattr(self.event_horizon, "start_with_fail_open"):
                ok, msg, start_meta = self.event_horizon.start_with_fail_open(
                    bind_adapters=adapters or None,
                    prefer_system_doh_on_failure=True,
                )
            else:
                ok, msg = self.event_horizon.start(bind_adapters=adapters or None)
                start_meta = {
                    "mode": "active" if ok else ("paused_port_conflict" if msg.startswith("Pausiert (Port-Konflikt)") else "failed"),
                }

            eh_mode = str(start_meta.get("mode") or ("active" if ok else "failed"))
            if eh_mode == "fail_open_system_dns":
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return ok, "fail_open_system_dns"
            if eh_mode == "paused_port_conflict":
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return False, "paused_port_conflict"
            if not ok:
                if not msg.startswith("Pausiert (Port-Konflikt)"):
                    self.logger.error(f"[Event Horizon] {msg}")
                if on_ui_refresh is not None:
                    on_ui_refresh()
                return False, msg

            # 3-Stufen-Gesundheitstest + 25s Totmannschalter nur nach scharfer lokaler DNS-Umschaltung
            if is_windows() and adapters and snap_path is not None:
                bind_port = int(getattr(self.event_horizon, "bind_port", 53) or 53)

                def _eh_dns_probe() -> Tuple[bool, str]:
                    ok_d, det_d = probe_uncached_udp_dns(
                        "127.0.0.1", "example.com", timeout_sec=3.5, port=bind_port
                    )
                    if ok_d:
                        return True, det_d
                    if bind_port == 53 and "RCODE=" not in det_d:
                        try:
                            infos = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
                            if infos:
                                return True, f"System-Resolver-Fallback OK (example.com -> {infos[0][4][0]})"
                        except OSError:
                            pass
                    return False, det_d

                hc = run_three_stage_health_check(
                    gateway_ip=gw_ip,
                    check_dns_fn=_eh_dns_probe,
                    run_ps_fn=run_powershell,
                    max_total_sec=12.0,
                )
                if not hc.overall_ok:
                    self.logger.error(
                        f"[Event Horizon] 3-Stufen-Gesundheitstest fehlgeschlagen ({hc.summary}) "
                        "-> sofortiger automatischer Rollback!"
                    )
                    self.event_horizon.stop(restore_dns=True)
                    inactive_tunnels = [t.name for t in self.discover_tunnels() if not is_tunnel_active(t)]
                    self.tx_rollback.rollback_from_snapshot(
                        snapshot_path=snap_path,
                        inactive_tunnel_names=inactive_tunnels,
                    )
                    if on_ui_refresh is not None:
                        on_ui_refresh()
                    return False, f"health_check_failed: {hc.summary}"

                self.logger.ok(f"[Event Horizon] 3-Stufen-Gesundheitstest bestanden: {hc.summary}")

                def _auto_rollback_eh(reason: str) -> None:
                    self.logger.warn(f"[Event Horizon/Totmannschalter] {reason} -> stelle Snapshot wieder her...")
                    try:
                        self.event_horizon.stop(restore_dns=True)
                    except Exception:
                        pass
                    inactive_tunnels = [t.name for t in self.discover_tunnels() if not is_tunnel_active(t)]
                    rb = self.tx_rollback.rollback_from_snapshot(
                        snapshot_path=snap_path,
                        inactive_tunnel_names=inactive_tunnels,
                    )
                    self.network_memory.decay_or_invalidate_on_rollback(
                        fingerprint_id=self.coordinator.last_fingerprint_id or None,
                        reason="deadman_auto_rollback",
                    )
                    if rb.restored_ok and rb.all_verified:
                        self.logger.ok(f"[RESTORED_VERIFIED] {rb.summary}")
                    else:
                        self.logger.error(f"[RESTORE_FAILED] {rb.summary}")
                    if on_ui_refresh is not None:
                        on_ui_refresh()

                tx_label = snap_tx_id or "eh_dns"
                self.tx_rollback.deadman.arm(
                    tx_id=tx_label,
                    timeout_sec=DEADMAN_DEFAULT_TIMEOUT_SEC,
                    on_rollback=_auto_rollback_eh,
                )
                if on_deadman_armed is not None:
                    on_deadman_armed(tx_label, ", ".join(adapters))

            if on_ui_refresh is not None:
                on_ui_refresh()
            return True, "active"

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
        rc, out, _ = run_powershell(ps, timeout=12)
        enabled = rc == 0 and "EXISTS" in out
        self.state.autostart_enabled = enabled
        self.state.autostart_status = "OK" if enabled else "WARN"
        return enabled

    def set_autostart(self, enable: bool) -> Tuple[bool, str]:
        if not enable:
            ps_rm = f"Unregister-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Confirm:$false -ErrorAction SilentlyContinue"
            rc, out, err = run_powershell(ps_rm, timeout=12)
            rc_sch: Optional[int] = None
            out_sch = ""
            err_sch = ""
            if rc != 0:
                sch_exe = find_system_tool("schtasks.exe")
                rc_sch, out_sch, err_sch = run_cmd(
                    [str(sch_exe) if sch_exe else "schtasks.exe", "/Delete", "/TN", TASK_NAME, "/F"],
                    timeout=12,
                )
            self.is_autostart_enabled()
            if not self.state.autostart_enabled:
                self.logger.ok("Autostart-Aufgabe aus der Windows-Aufgabenplanung entfernt.")
                return True, "Autostart deaktiviert."
            detail = (
                err.strip()
                or out.strip()
                or err_sch.strip()
                or out_sch.strip()
                or "Aufgabe existiert weiterhin (ggf. fehlende Rechte)"
            )
            return (
                False,
                f"Entfernen fehlgeschlagen (rc={rc}, schtasks_rc={rc_sch}): {detail}",
            )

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
    -Description 'Win11 NetMax AI Edition // WireGuard & Event Horizon (v2.4.1) - Vollautomatischer Max-Power & VPN Start ohne UAC-Popup.' `
    -Force | Out-Null
"""
        rc, out, err = run_powershell(ps_reg, timeout=12)
        if rc == 0:
            self.is_autostart_enabled()
            self.logger.ok(
                f"Autostart-Aufgabe '{TASK_NAME}' (AtLogOn, RunLevel Highest, --autostart --minimized) registriert."
            )
            return True, "Autostart ohne UAC aktiviert."

        detail = err.strip() or out.strip() or f"Exit-Code {rc}"
        self.logger.error(f"Autostart-Registrierung fehlgeschlagen (rc={rc}): {detail}")
        return False, f"Fehler bei Aufgabenplanung (rc={rc}): {detail}"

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
        """Aktualisiert Live-Status für Dashboard & System-Tray (strikt rein lesend — keine System-Mutationen)."""
        _guid, p_name = self.get_active_power_scheme()
        self.state.power_label = p_name or "Windows-Standard"
        self.state.power_status = "OK"

        nic = self.detect_physical_nic()
        if nic:
            self.state.nic_status = "OK"
            self.state.nic_name = str(nic.get("Name", "LAN"))
            self.state.nic_speed = str(nic.get("LinkSpeed", "—"))
            gw = str(nic.get("Gateway") or "").strip()
            if gw:
                self.state.nic_gateway = gw
                local_ip = self._get_physical_ipv4_address(nic)
                self.event_horizon.upstream.set_lan_dns_ip(gw, local_ips=[local_ip] if local_ip else None)
        else:
            self.state.nic_status = "ERR" if is_windows() else "WARN"
            self.state.nic_name = "Kein aktiver Adapter"
            self.state.nic_speed = "—"

        self.is_autostart_enabled()

        selected_cfg_name = str(self.config.get("selected_tunnel", "") or "").strip()
        tunnel = self.get_selected_tunnel()
        fp_now = (self.coordinator.last_fingerprint_id or "").strip()

        # FIX 4: Echte Live-Synchronisierung mit offizieller WireGuard-App!
        # Falls der gewaehlte Tunnel inaktiv ist, aber ein ANDERER WireGuardTunnel$*-Dienst im Hintergrund laeuft,
        # NIEMALS faelschlich 'INAKTIV' anzeigen, sondern ehrlich den laufenden Tunnel sichtbar machen!
        effective_active_tunnel: Optional[TunnelInfo] = None
        if tunnel and is_tunnel_active(tunnel):
            effective_active_tunnel = tunnel
        else:
            effective_active_tunnel = next(
                (t for t in (self.state.tunnels or []) if is_tunnel_active(t)),
                None,
            )

        if effective_active_tunnel is not None:
            ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
            ok, latency = icmp_ping(ping_target, timeout_ms=1200)
            self.state.ping_ms = latency
            hs_sec = self.get_handshake_age_seconds(effective_active_tunnel.name)
            self.state.handshake_age = self.get_handshake_age(effective_active_tunnel.name)
            ui_lbl, ui_sev, ui_state = resolve_wireguard_ui_status(
                tunnel=effective_active_tunnel,
                intent_watchdog=self.intent_watchdog,
                network_fingerprint=fp_now,
                handshake_age_sec=hs_sec,
                live_mtu=effective_active_tunnel.live_mtu or effective_active_tunnel.mtu,
                connectivity_diagnosis=self.state.last_connectivity_diagnosis,
                ping_ok=ok,
                wg_state_reason=self.state.wg_state_reason,
            )
            if (
                tunnel is None
                or effective_active_tunnel.name.casefold() != tunnel.name.casefold()
                or (selected_cfg_name and effective_active_tunnel.name.casefold() != selected_cfg_name.casefold())
            ):
                ui_lbl = f"{ui_lbl} · Hintergrund-Tunnel: {effective_active_tunnel.name}"
            self.state.wg_status = ui_sev
            self.state.wg_label = ui_lbl
            is_verified_online = ui_state == WireGuardUiState.ACTIVE_ONLINE
            if is_verified_online:
                self.state.wg_state_reason = "VERIFIED_ONLINE"
            if ok:
                self._maybe_log_handshake_hint(True, self.state.handshake_age)
            # FIX 1: Kill-Switch darf NUR scharfgeschaltet werden, wenn der Tunnel VERIFIZIERT ONLINE ist!
            self.event_horizon.sync_wireguard_state(
                tunnel_active=True,
                tunnel_name=effective_active_tunnel.name,
                tunnel_dns=effective_active_tunnel.dns or "",
                tunnel_service_stopped=False,
                tunnel_verified=is_verified_online,
            )
        elif tunnel:
            self._last_synced_active_tunnel = ""
            ui_lbl, ui_sev, ui_state = resolve_wireguard_ui_status(
                tunnel=tunnel,
                intent_watchdog=self.intent_watchdog,
                network_fingerprint=fp_now,
                connectivity_diagnosis=self.state.last_connectivity_diagnosis,
                wg_state_reason=self.state.wg_state_reason,
            )
            self.state.wg_status = ui_sev
            self.state.wg_label = ui_lbl
            self.state.wg_state_reason = reason_for_ui_state(ui_state)
            self.state.ping_ms = None
            self.state.handshake_age = "—"
            non_drop_stop = ui_state in (
                WireGuardUiState.PAUSED_HOME_SHIELD,
                WireGuardUiState.STOPPED_AUTO_ROLLBACK,
                WireGuardUiState.INACTIVE_MANUAL,
            )
            self.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name=tunnel.name,
                tunnel_dns=tunnel.dns or "",
                tunnel_service_stopped=True,
                user_stopped=(ui_state == WireGuardUiState.INACTIVE_MANUAL),
                tunnel_verified=False,
                disarm_killswitch=non_drop_stop,
                lan_only=(ui_state in (WireGuardUiState.PAUSED_HOME_SHIELD, WireGuardUiState.STOPPED_AUTO_ROLLBACK)),
            )
        else:
            self._last_synced_active_tunnel = ""
            self.state.wg_status = "IDLE"
            self.state.wg_label = WireGuardUiState.INACTIVE_MANUAL.value
            self.state.wg_state_reason = "USER_STOPPED"
            self.state.ping_ms = None
            self.state.handshake_age = "—"
            self.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name="",
                tunnel_dns="",
                tunnel_service_stopped=True,
                user_stopped=True,
                tunnel_verified=False,
                disarm_killswitch=True,
                lan_only=True,
            )

        return self.state

    def _get_watchdog_reconnect_skip_reason(self, tunnel: TunnelInfo) -> Optional[Tuple[str, str]]:
        """
        Phase-2 Pre-Flight fuer den Watchdog:
        Prueft Server-Config, fehlenden [Peer]-Endpoint UND FRITZ!Box/Heimnetz-Self-Loopback
        (IPv4-Gateway, oeffentliche IPv4, IPv6-/56- bzw. /48-Praefix, *.myfritz.net + Gateway-DNS).
        """
        local_gw = (self.state.nic_gateway or "").strip() or (self.detect_default_gateway() or "")
        endpoint_host = ""

        if tunnel.conf_path and tunnel.conf_path.exists() and not tunnel.is_dpapi:
            try:
                conf_text = tunnel.conf_path.read_text(encoding="utf-8", errors="replace")
                valid_cfg, valid_reason = validate_client_config(conf_text, local_gateway=local_gw or None)
                if not valid_cfg:
                    return (tunnel.name, valid_reason)
                model = parse_wg_conf_full(conf_text, tunnel.conf_path)
                endpoint_host = (model.endpoint_host or "").strip()
            except Exception:
                pass
        elif tunnel.endpoint:
            endpoint_host, _, _ = split_endpoint_host_port(tunnel.endpoint)
        elif tunnel.is_dpapi and is_tunnel_active(tunnel):
            live_dump = self.read_live_wg_dump(tunnel.name)
            if live_dump:
                endpoint_host = str(live_dump.get("endpoint_host") or "").strip()

        if endpoint_host and local_gw:
            if endpoint_host == local_gw:
                return (
                    tunnel.name,
                    f"NAT-Loopback erkannt (Endpoint {endpoint_host} == lokales Gateway {local_gw})",
                )
            resolved = _resolve_host_ipv4_bounded(endpoint_host, timeout_sec=1.5)
            if resolved and resolved == local_gw:
                return (
                    tunnel.name,
                    f"NAT-Loopback erkannt (Endpoint '{endpoint_host}' löst auf lokales Gateway {local_gw} auf)",
                )

        is_loop, loop_msg = self.check_home_lan_self_loopback(tunnel, local_gateway=local_gw)
        if is_loop:
            return (tunnel.name, loop_msg)
        return None

    def watchdog_tick(self) -> None:
        """
        Harte Watchdog-Zustandsmaschine (niemals blinder Browser-Killer!):
        - Respektiert Watchdog-Pause, QUARANTINED_NO_INTERNET (pro network_fingerprint),
          BLOCKED_HOME_LOOPBACK und MANUALLY_STOPPED (inkl. externem WireGuard-Stopp).
        - Auto-Reconnect ist standardmaessig AUS (watchdog_auto_reconnect=False -> passiver Hinweis-Modus)
          und greift selbst bei Aktivierung NUR, wenn der Tunnel in dieser Session mind. 1x VERIFIED_ONLINE lief.
        - Fuehrt jeden Reconnect ueber Phase-2 Heimnetz-Check und rollt bei [TUNNEL_KEIN_INTERNET] sofort zurueck.
        """
        if not self.config.get("watchdog_enabled", True):
            return
        if self.coordinator.is_watchdog_paused():
            return
        if self.op_lock.locked():
            return
        with self.op_lock.acquire_nonblocking("watchdog") as acquired:
            if not acquired:
                return
            tunnel = self.get_selected_tunnel()
            if not tunnel:
                return
            current_fp = (self.coordinator.last_fingerprint_id or "").strip()

            # 1) FIX 2: Quarantaene & Heimnetz-Loopback VOR externem Stopp pruefen!
            #    Ein nach Auto-Rollback oder Heimnetz-Schutz deinstallierter Dienst (service_exists=False)
            #    darf NIEMALS faelschlich als MANUALLY_STOPPED ueberschrieben werden!
            is_q, q_reason = self.intent_watchdog.is_quarantined_for_network(tunnel.name, current_fp)
            if is_q:
                self._warn_watchdog_skip_once(
                    tunnel.name,
                    f"Quarantäne aktiv ({q_reason}) – Auto-Reconnect bis Netzwerkwechsel/Retry gesperrt",
                )
                return
            is_lb, lb_reason = self.intent_watchdog.is_home_loopback_blocked(tunnel.name, current_fp)
            if is_lb:
                self._warn_watchdog_skip_once(tunnel.name, lb_reason)
                return
            if self.intent_watchdog.is_user_stopped(tunnel.name):
                self._watchdog_failures = 0
                return

            # 2) Externe Deaktivierung in der offiziellen WireGuard-App (Dienst entfernt & Wintun aus)
            #    -> als MANUALLY_STOPPED werten, NIEMALS eigenmaechtig wieder einschalten!
            if not tunnel.service_exists and not tunnel.wintun_up:
                if self.state.wg_state_reason not in ("AUTO_ROLLBACK_NO_INTERNET", "HOME_LOOPBACK_PAUSED"):
                    self.intent_watchdog.mark_manually_stopped(tunnel.name)
                    self.state.wg_state_reason = "USER_STOPPED"
                self.event_horizon.disarm_vpn_killswitch(
                    reason=f"Tunnel '{tunnel.name}' inaktiv/extern gestoppt",
                    lan_only=True,
                )
                self._watchdog_failures = 0
                return
            if self.coordinator.is_tunnel_isolated(tunnel.name) or self.intent_watchdog.is_isolated(tunnel.name):
                self._warn_watchdog_skip_once(tunnel.name, "Tunnel in Phase 0/2 isoliert (ungültige/Server-Config)")
                return
            if self.is_tunnel_external_unmanaged(tunnel.name):
                self._warn_external_tunnel_once(tunnel.name, "Watchdog")
                return

            # 3) Phase-2 Pre-Flight (Server-Config, fehlender Endpoint & FRITZ!Box Heimnetz-Self-Loopback)
            skip_info = self._get_watchdog_reconnect_skip_reason(tunnel)
            if skip_info:
                skip_tunnel_name, skip_reason = skip_info
                if "heimnetz-schutz" in skip_reason.lower() or "nat-loopback" in skip_reason.lower():
                    self.intent_watchdog.mark_home_loopback_blocked(skip_tunnel_name, current_fp, skip_reason)
                    self.state.wg_state_reason = "HOME_LOOPBACK_PAUSED"
                    self.event_horizon.disarm_vpn_killswitch(reason=skip_reason, lan_only=True)
                self._warn_watchdog_skip_once(skip_tunnel_name, skip_reason)
                return

            ping_target = str(self.config.get("ping_target", "1.1.1.1") or "1.1.1.1")
            service_running = is_tunnel_active(tunnel)
            ping_ok, latency = icmp_ping(ping_target, timeout_ms=1500) if service_running else (False, None)
            self.state.ping_ms = latency

            # Echter Datenebenen-Check: Ping OK oder TCP :443 erreichbar (Handshake allein beweist kein Internet!)
            tunnel_healthy = bool(service_running and ping_ok)
            if service_running and not tunnel_healthy:
                if self._tcp_connect_probe(ping_target, 443, timeout_sec=1.8):
                    tunnel_healthy = True

            if tunnel_healthy:
                self._watchdog_failures = 0
                self._watchdog_backoff_sec = 60.0
                self._watchdog_reconnect_timestamps.clear()
                self._active_circuit_breaker_skips.discard(tunnel.name.strip().casefold())
                self._reset_watchdog_skip_state(tunnel.name)
                self.intent_watchdog.mark_verified_online(tunnel.name, current_fp)
                mtu_tag = f" · MTU {tunnel.live_mtu}" if tunnel.live_mtu else ""
                lat_tag = f" · {latency} ms" if latency is not None else " · TCP/443 OK"
                self.state.wg_status = "OK"
                self.state.wg_label = f"AKTIV & ONLINE (MTU: {tunnel.live_mtu} B)" if tunnel.live_mtu else f"Sync aktiv ({tunnel.name}{lat_tag}{mtu_tag})"
                self.state.wg_state_reason = "VERIFIED_ONLINE"
                self.event_horizon.sync_wireguard_state(
                    tunnel_active=True,
                    tunnel_name=tunnel.name,
                    tunnel_dns=tunnel.dns or "",
                    tunnel_service_stopped=False,
                    tunnel_verified=True,
                )
                return

            now = time.monotonic()
            self._watchdog_reconnect_timestamps = [
                ts for ts in self._watchdog_reconnect_timestamps if (now - ts) < 1800.0
            ]
            norm_cb = tunnel.name.strip().casefold()
            if len(self._watchdog_reconnect_timestamps) >= 2:
                self._watchdog_failures = min(2, self._watchdog_failures)
                if norm_cb not in self._active_circuit_breaker_skips:
                    self._active_circuit_breaker_skips.add(norm_cb)
                    self.logger.warn(
                        f"[Watchdog] Circuit-Breaker aktiv für '{tunnel.name}': "
                        "Maximal 2 Auto-Reconnects in 30 Minuten erreicht – pausiere automatische Neustarts bis Erholung."
                    )
                return

            # FIX 1: Kill-Switch nur dann scharfschalten/ausloesen, wenn der Tunnel zuvor VERIFIED_ONLINE war UND der Dienst gestoppt ist!
            was_verified_before = self.intent_watchdog.was_verified_online_in_session(tunnel.name, current_fp)
            self.event_horizon.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name=tunnel.name,
                tunnel_dns=tunnel.dns or "",
                tunnel_service_stopped=(not service_running),
                tunnel_verified=False,
                disarm_killswitch=(not was_verified_before),
            )
            self._watchdog_failures = min(2, self._watchdog_failures + 1)
            fail_sig = (self._watchdog_failures, bool(service_running))
            if self._active_watchdog_failure_logged.get(norm_cb) != fail_sig:
                self._active_watchdog_failure_logged[norm_cb] = fail_sig
                self.logger.warn(
                    f"[Watchdog] Verbindungsprüfung fehlgeschlagen ({self._watchdog_failures}/2) für '{tunnel.name}' "
                    f"(Dienst aktiv: {service_running})."
                )
            if self._watchdog_failures < 2:
                return

            # 4) Harte Auto-Reconnect-Voraussetzungen:
            #    (a) explizit freigegeben (watchdog_auto_reconnect=True; Standard AUS = passiver Hinweis-Modus)
            #    (b) Tunnel lief in dieser Netzwerk-Session zuvor mind. 1x erfolgreich als VERIFIED_ONLINE!
            if not self.config.get("watchdog_auto_reconnect", False):
                self._warn_watchdog_skip_once(
                    tunnel.name,
                    "Passiver Hinweis-Modus (watchdog_auto_reconnect=AUS) – kein automatischer Neustart.",
                )
                return
            if not self.intent_watchdog.was_verified_online_in_session(tunnel.name, current_fp):
                self._warn_watchdog_skip_once(
                    tunnel.name,
                    "Tunnel war in dieser Netzwerk-Session noch nie VERIFIED_ONLINE – kein automatischer Neustart.",
                )
                return

            if now - self._last_watchdog_restart < self._watchdog_backoff_sec:
                self.logger.info(
                    f"[Watchdog] Exponentieller Backoff aktiv ({int(self._watchdog_backoff_sec)}s) – warte vor nächstem Reconnect."
                )
                return

            self._last_watchdog_restart = now
            self._watchdog_reconnect_timestamps.append(now)
            self._watchdog_backoff_sec = min(180.0, self._watchdog_backoff_sec * 3.0)
            self._watchdog_failures = 0
            with self.event_horizon.maintenance_lock(f"Watchdog-Reconnect ({tunnel.name})"):
                self.logger.warn(f"[Watchdog] Starte Auto-Reconnect für WireGuard-Tunnel '{tunnel.name}'...")
                gw_ok, _ = self.run_stage4_gateway_test()
                if gw_ok:
                    ok_rec = self.start_or_restart_tunnel(
                        tunnel.name,
                        force_restart=True,
                        auto_rollback_on_dead_tunnel=True,
                    )
                    if not ok_rec and self.state.last_connectivity_diagnosis == "TUNNEL_KEIN_INTERNET":
                        self.logger.warn(
                            f"[Watchdog] Reconnect für '{tunnel.name}' lieferte [TUNNEL_KEIN_INTERNET] – "
                            "Tunnel wurde sofort gestoppt und in Netzwerk-Quarantäne verschoben."
                        )
                else:
                    self.logger.warn("[Watchdog] Physisches Gateway offline – warte auf nächsten Zyklus.")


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
        "Schritt 1 von 6: Übersicht der 8-Schritte-Symbiont-Pipeline („Alles starten“)",
        "Ein Klick auf „Alles starten“ im Dashboard führt eine transaktionale, sichere 8-Schritte-Pipeline aus "
        "(ohne destruktive NIC-Resets oder wirkungslose Placebo-Tweaks):\n\n"
        "1. System- & Netzwerk-Scan (Read-Only): Erkennt Adapter, Gateway, IPv4/IPv6-Präfix, WireGuard & Port-53-Status.\n"
        "2. Profil- & Heimnetz-Prüfung: Prüft das gewählte WireGuard-Profil auf Gültigkeit und FRITZ!Box-/Heimnetz-Loopbacks.\n"
        "3. Atomarer SHA-256 Pre-Flight-Snapshot: Sichert Adapter-DNS, MTU, Energieplan, Registry & lokales Notfall-Skript.\n"
        "4. Underlay-PMTUD & Auto-MTU: Misst die reale Pfad-MTU (z. B. 1460 B bei Kabel/DS-Lite/PPPoE → 1380 B Tunnel-MTU).\n"
        "5. Official WireGuard Service Sync & Live-MTU Hot-Apply: Synchronisiert den Tunnel (auch bei .conf.dpapi).\n"
        "6. Online-Verifikation & Auto-Rollback: Prüft echten Internet-Durchsatz — tote Tunnel werden automatisch gestoppt.\n"
        "7. Event Horizon DNS (127.0.0.1:53): Startet lokalen DoH/DoT-Filter (mit LAN-Only-Modus & smartem VPN-Kill-Switch).\n"
        "8. 3-Stufen-Gesundheitstest & Totmannschalter: Bestätigt stabiles Internet oder rollt automatisch sauber zurück.",
    ),
    (
        "Schritt 2 von 6: Das richtige WireGuard-Profil wählen (Zu Hause vs. Unterwegs)",
        "Wähle je nach Einsatzort das passende WireGuard-Profil:\n\n"
        "• Zu Hause am LAN/WLAN (Empfohlen): Nutze einen externen VPN-Anbieter wie Proton VPN Free, Mullvad, "
        "Windscribe, Cloudflare WARP (wgcf) oder einen eigenen VPS.\n"
        "• Kostenlose Proton-VPN-Free-Einrichtung in 4 Schritten:\n"
        "  1. Auf account.protonvpn.com kostenlos anmelden und im Menü „Downloads“ öffnen.\n"
        "  2. Unter „WireGuard-Konfiguration“ Plattform „Windows“ sowie einen kostenlosen Server wählen.\n"
        "  3. Die fertige .conf-Datei herunterladen (Private Key niemals teilen!).\n"
        "  4. In NetMax auf „.conf Import“ klicken und die Datei direkt einbinden.\n\n"
        "• FRITZ!Box- / Heimnetz-VPN: Ein Full-Tunnel zur eigenen FRITZ!Box kann im eigenen Heimnetz technisch "
        "kein Internet liefern (Loopback-Konflikt). Der eingebaute Heimnetz-Schutz pausiert diesen Tunnel zu Hause "
        "automatisch, hält Event Horizon DNS im LAN-Only-Modus aktiv und nutzt das FRITZ!Box-VPN erst unterwegs "
        "(z. B. über Handy-Hotspot oder Hotel-WLAN).",
    ),
    (
        "Schritt 3 von 6: System-Check, Adminrechte & Zero-Phone-Home",
        "Öffne oben „System-Scan neu ausführen“ und prüfe die Status-Ampeln:\n\n"
        "• Administratorrechte (UAC): Reine Diagnose, PMTUD-Messung und Offline-Analyse laufen ohne Adminrechte "
        "(Lesemodus). Für WireGuard-Dienste, Live-MTU, Port-53-DNS und Firewall-Regeln sind Adminrechte erforderlich.\n"
        "• Isolierte Laufzeit: Alle Einstellungen, Snapshots, Backups und das KI-Modell liegen strikt lokal unter "
        "%LOCALAPPDATA%\\Win11NetMaxAI — ohne Cloud-Telemetrie oder Übertragung nach außen (Zero-Phone-Home).\n"
        "• Automatische Log-Anonymisierung: „Log kopieren“ maskiert Private Keys automatisch als [REDACTED] und "
        "lokale Benutzerpfade als C:\\Users\\[USER]\\.",
    ),
    (
        "Schritt 4 von 6: Underlay-PMTUD, Live-MTU, Quarantäne & .conf.dpapi",
        "Im Tab „VPN-Optimizer“ sowie während „Alles starten“ schützen dich messbasierte Prüfungen:\n\n"
        "• Echte Pfad-MTU (ping -f -l): Binäre Don't-Fragment-Suche mit RFC-8899-Reprobe, Anti-Oszillationsschutz "
        "(kein Pendeln 1380 ↔ 1360) und RFC-8200-Untergrenze (>= 1280 B) — z. B. 1460 B Pfad-MTU − 80 B Reserve = 1380 B.\n"
        "• Official Sync & DPAPI-Metadaten-Cache: Zieht Live-MTU (IPv4/IPv6) am Wintun-Interface nach — auch bei "
        ".conf.dpapi-Profilen — und stoppt Tunnel sauber mit 3-Wege-Verifikation (sc + wg + netsh).\n"
        "• Datenebenen-Schutz: Ein Handshake allein genügt nicht — bricht TCP/443- & DNS-Durchsatz weg (TUNNEL_KEIN_INTERNET), "
        "rollt NetMax sofort zurück und legt das Profil für dieses Netzwerk (Fingerprint) in Quarantäne.",
    ),
    (
        "Schritt 5 von 6: Event Horizon DNS (127.0.0.1:53 · LAN-Only & Kill-Switch)",
        "Im Tab „Event Horizon DNS“ schützt dich der lokale DNS-Filter ohne Root-Zertifikat (Zero-MITM):\n\n"
        "• Smartes Kill-Switch-Gating: Der VPN-Kill-Switch wird ausschließlich dann scharf geschaltet, wenn ein "
        "WireGuard-Tunnel nachweislich VERIFIED_ONLINE ist. Im LAN-Only-Modus (Heimnetz-Schutz oder nach "
        "Auto-Rollback) bleibt dein reguläres LAN-Internet immer erreichbar.\n"
        "• DoH-Upstreams & Stabilität: Quad9, Cloudflare, Mullvad oder Tunnel-DNS mit RFC-8767 Serve-Stale-Fallback, "
        "1.5s-Internet-Gate, Port-53-Fail-Safe und automatischem Crash-Recovery beim App-Start.\n"
        "• Lokale Online-KI / QiML: Bewertet unbekannte Domains in < 2 ms rein lokal auf der CPU; Whitelist-/Blocklist-"
        "Klicks trainieren das lokale Modell sofort mit (Circuit-Breaker schützt vor Fehlblockaden).",
    ),
    (
        "Schritt 6 von 6: Transaktionales Safe Rollback & Notfall-Skript",
        "Jeder Eingriff in Netzwerk, DNS oder Energieplan ist atomar umkehrbar:\n\n"
        "• SHA-256 Pre-Flight-Snapshots: Sichern echten DHCP-/Static-DNS (TCPIP-Registry), IPv4/IPv6-MTU, Energieplan, "
        "Firewall & binär-identische .conf-Dateien (inkl. Bereinigung von Nullbyte-/Loopback-Altlasten).\n"
        "• Verifiziertes 1-Klick Safe Rollback: Stellt den Urzustand her und prüft jeden Adapter gegen den Snapshot "
        "(RESTORED_VERIFIED; gestoppte Tunnel-Adapter gelten sauber als SKIPPED_INACTIVE).\n"
        "• Eigenständiges Notfall-Skript: Bei jedem Lauf entsteht lokal EMERGENCY_ROLLBACK.ps1/.bat (PowerShell 5.1, "
        "auf Wunsch auf dem Desktop speicherbar) — funktioniert komplett ohne Python oder gestartete App.",
    ),
]

LEXICON_ENTRIES: List[Tuple[str, str, str, str]] = [
    (
        "8-Schritte-Symbiont-Pipeline („Alles starten“)",
        "Führt Diagnose, Heimnetz-Schutz, SHA-256 Pre-Flight-Snapshot, Underlay-PMTUD, WireGuard Service Sync, "
        "Online-Verifikation, Event Horizon DNS und 3-Stufen-Gesundheitstest in transaktionaler Reihenfolge aus.",
        "Adminrechte: Ja (ohne Adminrechte sicherer Lesemodus) | WireGuard: Empfohlen",
        "Fail-Closed: Bei Verbindungsverlust greift sofort das automatische Rollback auf den gesicherten Urzustand.",
    ),
    (
        "Heimnetz-Schutz & Netzwerk-Quarantäne (FRITZ!Box / Loopback)",
        "Erkennt automatisch, wenn ein Full-Tunnel-Profil (z. B. eigenes FRITZ!Box-VPN) im eigenen Heimnetz auf "
        "den lokalen Router zurückschleift, pausiert den Tunnel sicher und hält Event Horizon DNS im LAN-Only-Modus aktiv.",
        "Adminrechte: Nein für Erkennung | WireGuard: Ja",
        "Verhindert blockiertes LAN-Internet zu Hause; hebt sich in fremden Netzen (Hotspot/Hotel-WLAN) automatisch auf.",
    ),
    (
        "Underlay-PMTUD & Live-MTU Hot-Apply",
        "Misst per binärer Don't-Fragment-Suche (ping -f -l) die reale Pfad-MTU (mit RFC-8200-Untergrenze >= 1280 B) "
        "und setzt die optimale Tunnel-MTU live auf dem Wintun-Interface — auch bei offiziellen .conf.dpapi-Profilen.",
        "Adminrechte: Nein für Messung | Ja für Live-MTU / .conf-Anpassung",
        "Messung ist rein lesend; vor .conf-Änderungen wird automatisch ein .conf.bak-Backup angelegt.",
    ),
    (
        "Official WireGuard Service Sync & .conf Import",
        "Synchronisiert sich mit dem offiziellen WireGuard-Windows-Client (wireguard.exe / wg.exe), importiert "
        "externe .conf-Profile (z. B. Proton VPN Free, Mullvad, eigener VPS) und lässt Fremd-VPNs unberührt.",
        "Adminrechte: Ja | WireGuard: Ja",
        "Schützt Original-Profile und verifiziert nach dem Start realen Internet-Durchsatz (Auto-Rollback bei totem Tunnel).",
    ),
    (
        "Event Horizon DNS-Filter (127.0.0.1:53 · LAN-Only & Kill-Switch)",
        "100 % lokaler UDP/TCP-DNS-Filter ohne Root-Zertifikat (Zero-MITM) mit verschlüsseltem DoH/DoT-Upstream, "
        "IPv6-Leak-Schutz, Port-53-Fail-Safe, LAN-Only-Modus und intelligentem VPN-Kill-Switch.",
        "Adminrechte: Ja (für Port 53 & Windows-DNS-Umleitung) | WireGuard: Optional",
        "Kill-Switch wird erst bei verifiziertem Online-VPN scharf; Original-DNS wird vorab transaktional gesichert.",
    ),
    (
        "Selbstlernende lokale Online-KI (10D Online-SGD & Bigram-Surprisal)",
        "Bewertet unbekannte Domains rein lokal in < 2 ms anhand statistischer Merkmale (Entropie, Bigram-Surprisal, "
        "Typo-Squatting) und lernt live aus deinem Whitelist-/Blocklist-Feedback ohne Cloud-Anbindung.",
        "Adminrechte: Nein | WireGuard: Nein",
        "100 % lokal auf CPU (Python-Stdlib). Anti-Poisoning-Gate & Circuit-Breaker verhindern Fehlblockaden.",
    ),
    (
        "Transaktionales Safe Rollback & EMERGENCY_ROLLBACK.ps1/.bat",
        "Stellt anhand atomarer SHA-256 Pre-Flight-Snapshots den verifizierten Urzustand (RESTORED_VERIFIED) von "
        "Adapter-DNS, MTU, Energieplan, Registry und Firewall wieder her — auch offline über das lokale Notfall-Skript.",
        "Adminrechte: Ja | WireGuard: Nein",
        "Kein Risiko für bestehende WireGuard-Profile; das Notfall-Skript arbeitet komplett unabhängig ohne Python.",
    ),
    (
        "Stufe 1–4: System- & LAN-Optionen (Energie, NIC, Firewall, Telemetrie)",
        "Optionale, schonende Windows-Anpassungen (Hochleistungsplan, NIC-Stromsparmodi, gezielte WireGuard-UDP-Regel, "
        "ARP/TCP-Gateway-Fallback) ohne riskante NIC-Resets oder Eingriffe in Windows Update/Defender.",
        "Adminrechte: Ja | WireGuard: Optional",
        "Jede Änderung ist einzeln abschaltbar und wird über Safe Rollback sauber rückgängig gemacht.",
    ),
]


class TutorialDialog(ctk.CTkToplevel):
    """Integrierte Bedienungsanleitung mit 4 Kapiteln und interaktivem 6-Schritte-Tutorial."""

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

        self.title(f"Bedienungsanleitung & Interaktives Tutorial — Win11 NetMax AI Edition (v{APP_VERSION})")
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
                f"1. Betriebssystem & Edition: Windows 11 — Win11 NetMax AI Edition (v{APP_VERSION})",
                "Die App ist gezielt für Windows 11 entwickelt und nutzt Windows-Bordmittel "
                "(PowerShell, powercfg, netsh, Windows-Firewall und Aufgabenplanung). Alle Diagnose- und "
                "Offline-KI-Analysemodule laufen rein lesend und zu 100 % lokal auf deiner CPU.",
            ),
            (
                "2. Administratorrechte (UAC) — wofür genau?",
                "Windows erlaubt Änderungen an Energieplänen, Netzwerkkarten-Treibern, Firewall-Regeln, "
                "WireGuard-Systemdiensten, der Aufgabenplanung sowie die Port-53-DNS-Bindung (Event Horizon) "
                "ausschließlich mit Administratorrechten. Ohne Adminrechte startet die App sicher im Lesemodus.",
            ),
            (
                "3. WireGuard-Profil richtig wählen (Externes VPN vs. FRITZ!Box)",
                "Installiere den offiziellen WireGuard-Client für Windows (wireguard.com/install).\n"
                "• Zu Hause am eigenen LAN/WLAN (Empfohlen): Verwende ein externes WireGuard-Profil — z. B. "
                "kostenlos über Proton VPN Free (account.protonvpn.com → Downloads → WireGuard-Konfiguration → "
                "Windows → .conf laden → in NetMax über „.conf Import“ einbinden), Mullvad, Windscribe oder einen eigenen VPS.\n"
                "• FRITZ!Box- / Heimnetz-VPN: Ein Full-Tunnel zur eigenen FRITZ!Box kann im eigenen Heimnetz "
                "wegen des Loopback-Konflikts kein Internet liefern. Der Heimnetz-Schutz pausiert diesen Tunnel "
                "zu Hause automatisch, hält Event Horizon DNS im LAN-Only-Modus aktiv und nutzt das FRITZ!Box-VPN "
                "erst unterwegs in fremden Netzen (z. B. Handy-Hotspot oder Hotel-WLAN).",
            ),
            (
                "4. Lokale Datenspeicherung, Safe Rollback & Zero-Phone-Home",
                "Win11 NetMax AI Edition speichert alle Einstellungen, SHA-256 Pre-Flight-Snapshots, Notfall-Skripte "
                "(EMERGENCY_ROLLBACK.ps1/.bat) und das lokale KI-Modell strikt unter %LOCALAPPDATA%\\Win11NetMaxAI. "
                "Es findet keinerlei Cloud-Telemetrie oder Übertragung von Keys/Logs statt.",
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
            nav, text=f"1 / {len(TUTORIAL_WORKFLOW_STEPS)}", font=ctk.CTkFont(family="Consolas", size=12, weight="bold"), text_color=C_MUTED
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
                "1. Eingebautes transaktionales Safe Rollback (empfohlener Weg)",
                "Klicke im Hauptfenster oben rechts auf „SAFE ROLLBACK“.\n"
                "Anhand des atomaren SHA-256 Pre-Flight-Snapshots wird der verifizierte Urzustand (RESTORED_VERIFIED) wiederhergestellt:\n"
                "• Original-DNS-Server (DHCP oder statisch) & Original-MTU aller angepassten Netzwerkadapter\n"
                "• Sauberer Stopp von Event Horizon DNS & Entschärfung des VPN-Kill-Switches\n"
                "• Ursprünglicher Windows-Energieplan, USB-/PCIe- & NIC-Energiesparwerte\n"
                f"• Entfernung der eigenen Firewall-Regel '{FW_RULE_NAME}' (WireGuard-Profile bleiben unberührt).",
            ),
            (
                "2. Lokal erzeugtes Notfall-Skript (EMERGENCY_ROLLBACK.ps1 / .bat)",
                "Vor jeder Änderung erzeugt NetMax automatisch ein eigenständiges PowerShell-Notfall-Skript "
                "unter %LOCALAPPDATA%\\Win11NetMaxAI\\snapshots\\ (und auf Wunsch per Button auf dem Desktop).\n"
                "• Doppelklick auf EMERGENCY_ROLLBACK.bat bzw. Ausführen von EMERGENCY_ROLLBACK.ps1 als Administrator "
                "stellt DNS, MTU, Registry und Firewall komplett ohne Python oder gestartete App wieder her.\n"
                "• Nach einem unerwarteten Neustart stellt der Crash-Recovery-Guard DNS-Einstellungen zusätzlich beim nächsten Start her.",
            ),
            (
                "3. FRITZ!Box-Profil pausiert / Tunnel bricht ab / KI-Modell zurücksetzen",
                "• Status „PAUSIERT (HEIMNETZ-SCHUTZ)“: Zu Hause im eigenen LAN/WLAN ist das bei einem FRITZ!Box-VPN "
                "genau richtig — Event Horizon DNS läuft im LAN-Only-Modus weiter. Für VPN zu Hause nutze z. B. Proton VPN Free.\n"
                "• KI-Modell zurücksetzen: Im Tab „Event Horizon DNS“ per Klick auf „KI-Modell zurücksetzen“.\n"
                "• Autostart entfernen: Schalter deaktivieren oder in einer Admin-CMD ausführen:\n"
                f"schtasks /Delete /TN {TASK_NAME} /F",
            ),
            (
                "4. Manuelles Zurücksetzen per Windows-Bordmitteln (Notfall)",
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
    """Rechtliche Hinweise, Lizenz, Markenabgrenzung, KI/QiML-Transparenz und Datenschutz."""

    def __init__(self, parent: "NetMaxDashboardApp") -> None:
        super().__init__(parent)
        self.title(f"Info & Rechtliches — Win11 NetMax AI Edition (v{APP_VERSION})")
        self.geometry("760x620")
        self.minsize(660, 520)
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
                f"Eigenständiges, privates, nicht-kommerzielles Open-Source-Projekt (isoliert von der Classic-Edition).\n"
                f"Repository: {APP_REPO_URL}",
            ),
            (
                "2. Markenabgrenzung",
                "„WireGuard“ ist eine eingetragene Marke von Jason A. Donenfeld.\n"
                "Win11 NetMax AI Edition ist ein unabhängiges Open-Source-Projekt und steht in keiner offiziellen "
                "Verbindung zu WireGuard oder Microsoft/Windows.\n"
                "„Windows 11“ ist eine Marke der Microsoft Corporation.",
            ),
            (
                "3. Admin- & Systemeingriff-Warnung",
                "Änderungen an lokalen Netzwerk-, Adapter-, DNS- und WireGuard-Konfigurationen "
                "(teilweise mit Windows-Administratorrechten / UAC) erfolgen auf eigene Gefahr. "
                "Vor Änderungen werden automatische Backups angelegt (inkl. event_horizon_dns_backup.json und .conf.bak); "
                "zusätzlich wird ein Windows-Systemwiederherstellungspunkt empfohlen.",
            ),
            (
                "4. Einsatzbereich, Runtime-Isolation & Datenschutz",
                "Ausschließlich für eigene oder ausdrücklich autorisierte Systeme und Netzwerke.\n"
                "Rein lokale Verarbeitung (Zero-Phone-Home, Zero-MITM), keine Telemetrie, kein Versand von Schlüsseln, "
                "DNS-Verläufen oder IPs an Dritte; Logs werden automatisch bereinigt (sanitize_log_text).\n"
                "Alle lokalen Dateien (user_config.json, event_horizon_ai_model.json, event_horizon_dns_backup.json) "
                "liegen strikt isoliert unter %LOCALAPPDATA%\\Win11NetMaxAI\\.",
            ),
            (
                "5. Wissenschaftliche Transparenz zur lokalen Domain-Analyse (v2.4.0)",
                "Event Horizon v2.4.0 nutzt rein lokal auf der CPU ausgeführte Python-Stdlib-Algorithmen: "
                "Blocklisten-Trie, CNAME-Cloaking-Prüfung, 10D Online-SGD mit L2-Regularisierung und Online-Bigram-Sprachmodell.\n"
                "Schutzmechanismen: Anti-Poisoning-Gate (Schutz gegen Modell-Vergiftung) und Circuit-Breaker "
                "(automatischer Fallback bei hoher Fehler-/Latenzrate). Technische Grenze: Schutz wirkt auf DNS-Ebene "
                "(127.0.0.1:53), nicht gegen direkte IP-Verbindungen oder browser-eigenes DoH.",
            ),
            (
                "6. Drittanbieter-Komponenten (THIRD_PARTY_NOTICES.md)",
                "• Python (PSF License) · CustomTkinter (MIT License) · psutil (BSD-3-Clause)\n"
                "• Pillow (MIT-CMU / HPND) · pystray (LGPL-3.0) · KI-Kern: 100 % Python-Standardbibliothek\n"
                "• Optional für EXE-Build: PyInstaller (GPL-2.0 mit Bootloader-Ausnahme) & Inno Setup",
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


class DeadMansSwitchDialog(ctk.CTkToplevel):
    """
    25-Sekunden-Totmannschalter-Dialog (Monitor-Aufloesungs-Prinzip):
    Laeuft gegen den unabhaengigen Hintergrund-Thread von DeadMansSwitch.
    Ohne aktive Bestaetigung durch den Benutzer wird die Aenderung automatisch rueckgaengig gemacht.
    """

    def __init__(
        self,
        parent: "NetMaxDashboardApp",
        deadman: DeadMansSwitch,
        operation_label: str,
        on_resolved: Optional[Callable[[], None]] = None,
    ) -> None:
        super().__init__(parent)
        self._parent_app = parent
        self._deadman = deadman
        self._on_resolved = on_resolved
        self._closed = False

        self.title("Netzwerk-Stabilität bestätigen (Totmannschalter)")
        self.geometry("540x290")
        self.minsize(480, 260)
        self.configure(fg_color=C_BG)
        self.resizable(False, False)
        self.protocol("WM_DELETE_WINDOW", self._on_rollback_now)

        card = ctk.CTkFrame(self, fg_color=C_PANEL, border_color=C_WARN, border_width=2, corner_radius=12)
        card.pack(fill="both", expand=True, padx=16, pady=16)
        card.grid_columnconfigure(0, weight=1)
        card.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            card,
            text="Netzwerk-Änderung aktiv – Verbindung bitte bestätigen",
            font=ctk.CTkFont(family="Segoe UI", size=15, weight="bold"),
            text_color=C_WARN,
        ).grid(row=0, column=0, columnspan=2, sticky="w", padx=16, pady=(14, 6))

        ctk.CTkLabel(
            card,
            text=(
                f"Aktion: {operation_label}\n"
                "Der 3-Stufen-Gesundheitstest (Gateway, uncached DNS, extern) war erfolgreich.\n"
                "Wenn du nicht innerhalb des Countdowns bestätigst, wird dein vorheriger\n"
                "Snapshot automatisch & verifiziert wiederhergestellt."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            justify="left",
            wraplength=470,
        ).grid(row=1, column=0, columnspan=2, sticky="w", padx=16, pady=(0, 10))

        self.lbl_countdown = ctk.CTkLabel(
            card,
            text=f"Automatischer Rollback in {self._deadman.get_remaining_sec()} s ...",
            font=ctk.CTkFont(family="Consolas", size=18, weight="bold"),
            text_color=C_ACCENT,
        )
        self.lbl_countdown.grid(row=2, column=0, columnspan=2, pady=(4, 14))

        ctk.CTkButton(
            card,
            text="Verbindung stabil – behalten",
            fg_color=C_SUCCESS,
            hover_color="#16A34A",
            text_color="#052E16",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            height=40,
            command=self._on_confirm_keep,
        ).grid(row=3, column=0, sticky="ew", padx=(16, 6), pady=(0, 16))

        ctk.CTkButton(
            card,
            text="Sofort zurückrollen",
            fg_color=C_DANGER,
            hover_color="#DC2626",
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            height=40,
            command=self._on_rollback_now,
        ).grid(row=3, column=1, sticky="ew", padx=(6, 16), pady=(0, 16))

        try:
            self.transient(parent)
            self.lift()
            self.focus_force()
            self.grab_set()
        except Exception:
            pass

        self.after(200, self._poll_countdown)

    def _poll_countdown(self) -> None:
        if self._closed:
            return
        try:
            if not self.winfo_exists():
                return
        except Exception:
            return

        if not self._deadman.is_armed:
            self._finish_and_close()
            return

        rem = self._deadman.get_remaining_sec()
        self.lbl_countdown.configure(
            text=f"Automatischer Rollback in {rem} s ...",
            text_color=C_DANGER if rem <= 7 else C_ACCENT,
        )
        self.after(250, self._poll_countdown)

    def _on_confirm_keep(self) -> None:
        if self._deadman.confirm_keep():
            self._parent_app.logger.ok("[Totmannschalter] Änderung vom Benutzer bestätigt und dauerhaft übernommen.")
        self._finish_and_close()

    def _on_rollback_now(self) -> None:
        self._parent_app.logger.warn("[Totmannschalter] Manueller Sofort-Rollback angefordert...")
        threading.Thread(
            target=lambda: self._deadman.trigger_manual_rollback("Manueller Abbruch durch Benutzer"),
            daemon=True,
        ).start()
        self._finish_and_close()

    def _finish_and_close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self.grab_release()
        except Exception:
            pass
        try:
            if self.winfo_exists():
                self.destroy()
        except Exception:
            pass
        if self._on_resolved is not None:
            try:
                self._parent_app._schedule_ui(self._on_resolved)
            except Exception:
                pass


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
        classic_ui: bool = False,
    ) -> None:
        super().__init__()
        self.engine = engine
        self.config = config
        self.logger = logger
        self.autostart_mode = autostart_mode
        self.start_minimized = start_minimized
        self.classic_ui = bool(classic_ui)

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
        self._eh_tx_busy = False
        self._ui_debounce_ts: Dict[str, float] = {}

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        self._setup_window_geometry(1240, 820, 1020, 700)
        self.configure(fg_color=C_BG)

        self.protocol("WM_DELETE_WINDOW", self._on_window_close)
        self._win_old_wndproc: Optional[int] = None
        self._win_wndproc_ref: Any = None
        self.after(250, self._install_windows_endsession_hook)

        self.var_power = ctk.BooleanVar(value=False)
        self.var_nic = ctk.BooleanVar(value=False)
        self.var_rss = ctk.BooleanVar(value=False)
        self.var_telemetry = ctk.BooleanVar(value=False)
        self.var_firewall = ctk.BooleanVar(value=bool(self.config.get("firewall_wg_protection", True)))
        self.var_mtu = ctk.BooleanVar(value=bool(self.config.get("mtu_optimize_1360", True)))
        self.var_watchdog = ctk.BooleanVar(value=bool(self.config.get("watchdog_enabled", True)))
        self.var_autostart = ctk.BooleanVar(value=False)
        self.var_tunnel = ctk.StringVar(value=str(self.config.get("selected_tunnel") or "Suche..."))
        self.var_sci_ipv6_reserve = ctk.BooleanVar(
            value=bool(self.config.get("scientific_ipv6_reserve", True))
        )
        self.var_auto_cleanup_profiles = ctk.BooleanVar(
            value=bool(self.config.get("auto_cleanup_profiles_enabled", True))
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

        # Zyklische Zero-Downtime Auto-MTU UI-Variablen
        _am_cfg = self.engine.get_auto_mtu_settings()
        self.var_auto_mtu_enabled = ctk.BooleanVar(value=_am_cfg.enabled)
        self.var_auto_mtu_dry_run = ctk.BooleanVar(value=_am_cfg.dry_run)
        self.var_auto_mtu_netchange = ctk.BooleanVar(value=_am_cfg.on_network_change)
        _iv_label = f"{_am_cfg.interval_min} Min" if _am_cfg.interval_min in (15, 30, 60) else "30 Min"
        self.var_auto_mtu_interval = ctk.StringVar(value=_iv_label)
        self.var_auto_mtu_confirm = ctk.StringVar(value=str(_am_cfg.confirm_count if _am_cfg.confirm_count in (2, 3) else 2))
        self.var_auto_mtu_min = ctk.StringVar(value=str(_am_cfg.min_mtu))
        self.var_auto_mtu_max = ctk.StringVar(value=str(_am_cfg.max_mtu))
        self.var_auto_mtu_hysteresis = ctk.StringVar(value=str(_am_cfg.hysteresis_bytes))
        self.var_auto_mtu_cooldown = ctk.StringVar(value=str(_am_cfg.cooldown_min))
        self.var_auto_mtu_fallbacks = ctk.StringVar(value=", ".join(_am_cfg.fallback_hosts))

        self._build_ui()
        self._bind_event_horizon_callbacks()
        self._bind_auto_mtu_callbacks()
        self._start_tray()
        self._start_background_workers()

        self.after(150, self._poll_log_queue)
        self.after(400, self._initial_load)

        # Optionales isoliertes Plugin: Freiwilliger Support-Hinweis beim Start (strikt try/except-gekapselt)
        try:
            from modules.support_tip.plugin_entry import schedule_startup_support_dialog
            schedule_startup_support_dialog(
                self,
                app_name=APP_TITLE,
                start_minimized=self.start_minimized,
                autostart_mode=self.autostart_mode,
            )
        except Exception:
            pass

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
        # Optionales isoliertes UI-Modul: Randloses All-in-One Cockpit (Fallback: Klassik-UI via --classic-ui oder ui_mode='classic')
        try:
            from modules.modern_ui.plugin_entry import build_modern_cockpit_ui, should_use_modern_ui
            if should_use_modern_ui(self.config, force_classic=self.classic_ui):
                if build_modern_cockpit_ui(self):
                    return
        except Exception as _ui_exc:
            try:
                self.logger.warn(f"[UI] Modern-Cockpit-Fallback auf Klassik-UI: {_ui_exc}")
            except Exception:
                pass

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
                f"Official WireGuard Sync & Lokaler DNS-Filter"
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
        self.lbl_hero_metrics.grid(row=0, column=2, sticky="e", padx=(10, 14), pady=(8, 2))

        self.lbl_single_truth_status = ctk.CTkLabel(
            status_strip,
            text=format_single_truth_status_line(
                str(self.config.get("selected_tunnel") or ""),
                self.engine.get_target_mtu(),
                False,
                False,
            ),
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            text_color="#E2E8F0",
            anchor="w",
        )
        self.lbl_single_truth_status.grid(row=1, column=0, columnspan=3, sticky="ew", padx=14, pady=(0, 2))

        self.lbl_hygiene_summary = ctk.CTkLabel(
            status_strip,
            text=format_hygiene_summary_line(
                int(self.config.get("hygiene_cleaned_total", 0) or 0),
                len(self.engine.get_pinned_remote_profiles()),
            ),
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color=C_MUTED,
            anchor="w",
        )
        self.lbl_hygiene_summary.grid(row=2, column=0, columnspan=3, sticky="ew", padx=14, pady=(0, 8))

        # Optionales isoliertes Plugin: Konflikt-Wächter & Gaming-Modus (Fallback auf Gaming-Leiste) — strikt try/except-gekapselt
        self._conflict_guard_bar = None
        self._gaming_mode_bar = None
        try:
            from modules.conflict_guard.plugin_entry import attach_conflict_guard_bar
            self._conflict_guard_bar = attach_conflict_guard_bar(
                header,
                engine=self.engine,
                config=self.config,
                app_logger=self.logger,
                schedule_ui=self._schedule_ui,
                grid_row=2,
            )
        except Exception:
            self._conflict_guard_bar = None
            try:
                from modules.gaming_mode.plugin_entry import attach_gaming_mode_bar
                self._gaming_mode_bar = attach_gaming_mode_bar(
                    header,
                    app_logger=self.logger,
                    schedule_ui=self._schedule_ui,
                    grid_row=2,
                )
            except Exception:
                self._gaming_mode_bar = None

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

        # Optionales isoliertes Plugin: Onion-Routing (Tor) — Standard AUS, strikt try/except-gekapselt
        try:
            from modules.onion_routing.plugin_entry import attach_onion_routing_tab
            self._onion_routing_ui = attach_onion_routing_tab(
                self.main_tabs,
                app_logger=self.logger,
                schedule_ui=self._schedule_ui,
            )
        except Exception:
            self._onion_routing_ui = None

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

        # Optionales isoliertes Plugin: Unaufdringlicher Support-Button in der Fußzeile
        try:
            from modules.support_tip.plugin_entry import attach_support_footer_button
            attach_support_footer_button(
                footer,
                self,
                app_name=APP_TITLE,
                font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
                text_color="#F59E0B",
                hover_color=C_SURFACE,
                height=24,
                padx=(0, 6),
            )
        except Exception:
            pass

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
        self.btn_dash_auto_mtu_badge = ctk.CTkButton(
            ampel_hdr,
            text="Auto-MTU: Live",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            height=24,
            corner_radius=12,
            command=self._on_jump_to_auto_mtu,
        )
        self.btn_dash_auto_mtu_badge.pack(side="right", padx=(0, 8))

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

        self.btn_pin_remote_profile = ctk.CTkButton(
            sel_row,
            text="Unterwegs-Profil schützen (Pin)",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            width=195,
            height=36,
            command=self._on_toggle_pin_remote_profile,
        )
        self.btn_pin_remote_profile.grid(row=0, column=2, sticky="e", padx=(0, 8))

        ctk.CTkButton(
            sel_row,
            text="Aktualisieren",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            width=110,
            height=36,
            command=self._on_refresh_tunnels,
        ).grid(row=0, column=3, sticky="e")

        ctrl_row = ctk.CTkFrame(wg_card, fg_color="transparent")
        ctrl_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 12))
        for i in range(4):
            ctrl_row.grid_columnconfigure(i, weight=1, uniform="wg_ctrl")

        self.btn_wg_start = ctk.CTkButton(
            ctrl_row,
            text="Start",
            fg_color=C_SUCCESS,
            hover_color=C_SUCCESS_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("start"),
        )
        self.btn_wg_start.grid(row=0, column=0, sticky="ew", padx=(0, 6))

        self.btn_wg_stop = ctk.CTkButton(
            ctrl_row,
            text="Stop",
            fg_color=C_DANGER,
            hover_color=C_DANGER_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("stop"),
        )
        self.btn_wg_stop.grid(row=0, column=1, sticky="ew", padx=(0, 6))

        self.btn_wg_restart = ctk.CTkButton(
            ctrl_row,
            text="Neustart",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=lambda: self._on_wg_action("restart"),
        )
        self.btn_wg_restart.grid(row=0, column=2, sticky="ew", padx=(0, 6))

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

        self.btn_wg_force_test = ctk.CTkButton(
            ctrl_row,
            text="Trotzdem erzwingen (Test)",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            border_color=C_WARN,
            border_width=1,
            text_color=C_WARN,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=30,
            command=lambda: self._on_wg_action("force_test"),
        )
        self.btn_wg_force_test.grid(row=1, column=0, columnspan=4, sticky="ew", pady=(6, 0))

        info_box = ctk.CTkFrame(wg_card, fg_color=C_PANEL, corner_radius=8)
        info_box.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 12))
        info_box.grid_columnconfigure(1, weight=1)

        self.lbl_wg_ping = self._create_kv_row(info_box, 0, "Live-Ping (1.1.1.1):", "—")
        self.lbl_wg_mtu = self._create_kv_row(info_box, 1, "Live-MTU / Ziel-MTU:", "—")
        self.lbl_wg_dns = self._create_kv_row(info_box, 2, "Profil-DNS / Handshake:", "—")
        self.lbl_wg_home_shield = ctk.CTkLabel(
            info_box,
            text="",
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_WARN,
            justify="left",
            wraplength=460,
            anchor="w",
        )
        self.lbl_wg_home_shield.grid(row=3, column=0, columnspan=2, sticky="ew", padx=10, pady=(0, 6))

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

        self.chk_auto_cleanup_profiles = ctk.CTkCheckBox(
            wg_opts,
            text="Alte/fehlerhafte Profile nach Verifikation automatisch sicher löschen",
            variable=self.var_auto_cleanup_profiles,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            command=self._save_toggles,
        )
        self.chk_auto_cleanup_profiles.grid(row=2, column=0, sticky="w", pady=(0, 10))

        mtu_btn_row = ctk.CTkFrame(wg_opts, fg_color="transparent")
        mtu_btn_row.grid(row=3, column=0, sticky="ew")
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

        self.btn_hygiene_cleanup = ctk.CTkButton(
            wg_opts,
            text="Jetzt aufräumen (nur bestes Profil behalten)",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_DANGER_HOVER,
            border_color=C_BORDER,
            border_width=1,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=34,
            command=self._on_hygiene_cleanup,
        )
        self.btn_hygiene_cleanup.grid(row=4, column=0, sticky="ew", pady=(8, 0))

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

        # Karte 4: Zyklische Zero-Downtime Auto-MTU-Optimierung
        am_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        am_card.grid(row=3, column=0, sticky="ew", padx=4, pady=(0, 10))
        am_card.grid_columnconfigure(0, weight=1)

        am_hdr = ctk.CTkFrame(am_card, fg_color="transparent")
        am_hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 2))
        ctk.CTkLabel(
            am_hdr,
            text="Zyklische Zero-Downtime Auto-MTU-Optimierung",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self.lbl_auto_mtu_mode_tag = ctk.CTkLabel(
            am_hdr,
            text="LIVE-HOT-APPLY",
            font=ctk.CTkFont(family="Consolas", size=11, weight="bold"),
            text_color="#4ADE80",
        )
        self.lbl_auto_mtu_mode_tag.pack(side="right")

        ctk.CTkLabel(
            am_card,
            text=(
                "Misst periodisch sowie bei Netzwerkwechsel die physische Underlay-Pfad-MTU außerhalb des Tunnels "
                "und passt die Live-MTU (IPv4/IPv6) ohne Tunnel-Neustart an — geschützt durch Hysterese, "
                "Mehrfach-Bestätigung, Cooldown und automatischen Rollback."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_MUTED,
            wraplength=560,
            justify="left",
        ).grid(row=1, column=0, sticky="w", padx=14, pady=(0, 10))

        # Schalterzeile: Aktiv, Dry-Run, Netzwerkwechsel
        sw_row = ctk.CTkFrame(am_card, fg_color=C_PANEL, corner_radius=8)
        sw_row.grid(row=2, column=0, sticky="ew", padx=14, pady=(0, 10))

        ctk.CTkSwitch(
            sw_row,
            text="Zyklische Auto-MTU aktiv",
            variable=self.var_auto_mtu_enabled,
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_TEXT,
            progress_color=C_SUCCESS,
            command=self._on_auto_mtu_settings_changed,
        ).pack(side="left", padx=(12, 14), pady=9)

        ctk.CTkSwitch(
            sw_row,
            text="Dry-Run (Nur messen)",
            variable=self.var_auto_mtu_dry_run,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            progress_color=C_WARN,
            command=self._on_auto_mtu_settings_changed,
        ).pack(side="left", padx=(0, 14), pady=9)

        ctk.CTkCheckBox(
            sw_row,
            text="Netzwerkwechsel-Trigger",
            variable=self.var_auto_mtu_netchange,
            font=ctk.CTkFont(family="Segoe UI", size=12),
            text_color=C_TEXT,
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            command=self._on_auto_mtu_settings_changed,
        ).pack(side="left", padx=(0, 10), pady=9)

        # Konfigurations-Raster (Intervall, Bestätigungen, Hysterese, Cooldown, Min/Max-MTU)
        cfg_grid = ctk.CTkFrame(am_card, fg_color="transparent")
        cfg_grid.grid(row=3, column=0, sticky="ew", padx=14, pady=(0, 8))
        for col_i in range(3):
            cfg_grid.grid_columnconfigure(col_i, weight=1, uniform="am_cfg")

        # Zeile 0: Intervall | Bestätigungen | Hysterese
        f_iv = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_iv.grid(row=0, column=0, sticky="ew", padx=(0, 6), pady=(0, 6))
        ctk.CTkLabel(f_iv, text="Prüfintervall", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkOptionMenu(
            f_iv,
            variable=self.var_auto_mtu_interval,
            values=["15 Min", "30 Min", "60 Min"],
            fg_color=C_PANEL,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            text_color=C_TEXT,
            height=30,
            command=lambda _v: self._on_auto_mtu_settings_changed(),
        ).pack(fill="x", pady=(2, 0))

        f_cf = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_cf.grid(row=0, column=1, sticky="ew", padx=3, pady=(0, 6))
        ctk.CTkLabel(f_cf, text="Bestätigungen", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkOptionMenu(
            f_cf,
            variable=self.var_auto_mtu_confirm,
            values=["2", "3"],
            fg_color=C_PANEL,
            button_color=C_ACCENT,
            button_hover_color=C_ACCENT_HOVER,
            text_color=C_TEXT,
            height=30,
            command=lambda _v: self._on_auto_mtu_settings_changed(),
        ).pack(fill="x", pady=(2, 0))

        f_hy = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_hy.grid(row=0, column=2, sticky="ew", padx=(6, 0), pady=(0, 6))
        ctk.CTkLabel(f_hy, text="Hysterese (Bytes)", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkEntry(
            f_hy,
            textvariable=self.var_auto_mtu_hysteresis,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            height=30,
        ).pack(fill="x", pady=(2, 0))

        # Zeile 1: Min-MTU | Max-MTU | Cooldown
        f_min = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_min.grid(row=1, column=0, sticky="ew", padx=(0, 6), pady=(0, 6))
        ctk.CTkLabel(f_min, text="Min-MTU (≥ 1280 B)", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkEntry(
            f_min,
            textvariable=self.var_auto_mtu_min,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            height=30,
        ).pack(fill="x", pady=(2, 0))

        f_max = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_max.grid(row=1, column=1, sticky="ew", padx=3, pady=(0, 6))
        ctk.CTkLabel(f_max, text="Max-MTU (≤ 1440 B)", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkEntry(
            f_max,
            textvariable=self.var_auto_mtu_max,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            height=30,
        ).pack(fill="x", pady=(2, 0))

        f_cd = ctk.CTkFrame(cfg_grid, fg_color="transparent")
        f_cd.grid(row=1, column=2, sticky="ew", padx=(6, 0), pady=(0, 6))
        ctk.CTkLabel(f_cd, text="Cooldown (Min)", font=ctk.CTkFont(family="Segoe UI", size=11), text_color=C_MUTED).pack(anchor="w")
        ctk.CTkEntry(
            f_cd,
            textvariable=self.var_auto_mtu_cooldown,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            height=30,
        ).pack(fill="x", pady=(2, 0))

        # Fallback-Referenzziele + Aktionsbuttons
        fb_row = ctk.CTkFrame(am_card, fg_color="transparent")
        fb_row.grid(row=4, column=0, sticky="ew", padx=14, pady=(0, 10))
        fb_row.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            fb_row,
            text="Fallback-Ziele:",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=C_MUTED,
        ).grid(row=0, column=0, sticky="w", padx=(0, 8))

        ctk.CTkEntry(
            fb_row,
            textvariable=self.var_auto_mtu_fallbacks,
            fg_color=C_PANEL,
            border_color=C_BORDER,
            text_color=C_TEXT,
            height=32,
        ).grid(row=0, column=1, sticky="ew", padx=(0, 8))

        ctk.CTkButton(
            fb_row,
            text="Speichern",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_NEUTRAL_BTN_HOVER,
            text_color=C_TEXT,
            width=92,
            height=32,
            command=self._on_auto_mtu_settings_changed,
        ).grid(row=0, column=2, sticky="e", padx=(0, 6))

        self.btn_auto_mtu_now = ctk.CTkButton(
            fb_row,
            text="Jetzt messen",
            fg_color=C_ACCENT,
            hover_color=C_ACCENT_HOVER,
            text_color="#FFFFFF",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            width=125,
            height=32,
            command=self._on_auto_mtu_measure_now,
        )
        self.btn_auto_mtu_now.grid(row=0, column=3, sticky="e")

        # Live-Statusbox
        status_box = ctk.CTkFrame(am_card, fg_color=C_PANEL, corner_radius=8)
        status_box.grid(row=5, column=0, sticky="ew", padx=14, pady=(0, 8))
        status_box.grid_columnconfigure(0, weight=1)
        self.lbl_auto_mtu_status = ctk.CTkLabel(
            status_box,
            text="Status: Wartet (Inaktiv)  |  Live-MTU: —  |  Letzte PMTU: —  |  Bestätigung: 0/2",
            font=ctk.CTkFont(family="Consolas", size=11),
            text_color="#93C5FD",
            wraplength=540,
            justify="left",
            anchor="w",
        )
        self.lbl_auto_mtu_status.grid(row=0, column=0, sticky="ew", padx=10, pady=8)

        # Strukturierter Mess- & Entscheidungsverlauf
        ctk.CTkLabel(
            am_card,
            text="Auto-MTU-Verlauf (Zeit | Auslöser | Phys-PMTU | Ziel | Vorher | Status):",
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            text_color=C_MUTED,
        ).grid(row=6, column=0, sticky="w", padx=14, pady=(0, 4))

        self.txt_auto_mtu_history = ctk.CTkTextbox(
            am_card,
            font=ctk.CTkFont(family="Consolas", size=11),
            fg_color="#070C16",
            text_color="#CBD5E1",
            border_color=C_BORDER,
            border_width=1,
            corner_radius=8,
            height=135,
            wrap="none",
        )
        self.txt_auto_mtu_history.grid(row=7, column=0, sticky="ew", padx=14, pady=(0, 14))
        self.txt_auto_mtu_history.insert("1.0", "# Noch keine zyklischen Auto-MTU-Messungen aufgezeichnet.\n")
        self.txt_auto_mtu_history.configure(state="disabled")

    # ------------------------------------------------------------------
    # TAB 3: WINDOWS-NETZWERK & SYSTEM
    # ------------------------------------------------------------------

    def _build_tab_system_network(self, tab: ctk.CTkFrame) -> None:
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(0, weight=1)

        scroll = ctk.CTkScrollableFrame(tab, fg_color="transparent")
        scroll.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
        scroll.grid_columnconfigure(0, weight=1)

        # Karte 1: Bereinigte Sicherheits- & Firewall-Steuerung (Forensik-Audit)
        opt_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        opt_card.grid(row=0, column=0, sticky="ew", padx=4, pady=(4, 10))
        opt_card.grid_columnconfigure(0, weight=1)

        opt_hdr = ctk.CTkFrame(opt_card, fg_color="transparent")
        opt_hdr.grid(row=0, column=0, sticky="ew", padx=14, pady=(12, 8))
        ctk.CTkLabel(
            opt_hdr,
            text="Netzwerk-Schutz & Wissenschaftliche System-Diagnose",
            font=ctk.CTkFont(family="Segoe UI", size=14, weight="bold"),
            text_color=C_TEXT,
        ).pack(side="left")
        self._create_help_btn(opt_hdr, 2).pack(side="right")

        fw_box = ctk.CTkFrame(opt_card, fg_color=C_PANEL, corner_radius=8)
        fw_box.grid(row=1, column=0, sticky="ew", padx=14, pady=4)
        fw_box.grid_columnconfigure(0, weight=1)

        ctk.CTkSwitch(
            fw_box,
            text="Stufe 3: WireGuard-Firewall-Allow (UDP Out) & Localhost-Schutz",
            variable=self.var_firewall,
            font=ctk.CTkFont(family="Segoe UI", size=13, weight="bold"),
            text_color=C_TEXT,
            progress_color=C_ACCENT,
            button_color="#F8FAFC",
            command=self._save_toggles,
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(8, 2))

        ctk.CTkLabel(
            fw_box,
            text=(
                "Erlaubt ausgehenden UDP-Verkehr für wireguard.exe (Prefix Win11NetMaxAI_*). "
                "Localhost (127.0.0.1) und bestehende Windows-Regeln bleiben unangetastet."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
            anchor="w",
        ).grid(row=1, column=0, sticky="w", padx=12, pady=(0, 8))

        audit_box = ctk.CTkFrame(opt_card, fg_color=C_PANEL, border_color=C_SUCCESS, border_width=1, corner_radius=8)
        audit_box.grid(row=2, column=0, sticky="ew", padx=14, pady=(6, 12))
        audit_box.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            audit_box,
            text="Forensik-Schutz aktiv: Risiko- & Placebo-Tweaks dauerhaft entfernt",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            text_color=C_SUCCESS,
        ).grid(row=0, column=0, sticky="w", padx=12, pady=(8, 2))

        ctk.CTkLabel(
            audit_box,
            text=(
                "Stufe 1 (Energieplan) und Stufe 2 (NIC/RSS/TCP) arbeiten ab sofort rein lesend als Diagnose.\n"
                "Kein Restart-NetAdapter, keine NIC-Treiber-Schreibzugriffe (*EEE/GreenEthernet), kein USB/PCIe-Power-Eingriff "
                "und keine Telemetrie-/DiagTrack-Änderungen mehr – schützt Windows 11 & FRITZ!Box zuverlässig vor Verbindungsabbrüchen."
            ),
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
        ).grid(row=1, column=1, sticky="ew", padx=(6, 14), pady=(0, 8))

        ctk.CTkButton(
            diag_card,
            text="Letzten Snapshot zurückrollen & verifizieren",
            fg_color=C_WARN,
            hover_color="#D97706",
            text_color="#0F172A",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=self._on_safe_rollback,
        ).grid(row=2, column=0, sticky="ew", padx=(14, 6), pady=(0, 12))

        ctk.CTkButton(
            diag_card,
            text="Notfall-Skript (EMERGENCY_ROLLBACK) auf Desktop",
            fg_color=C_ACCENT,
            hover_color="#0284C7",
            text_color="#0F172A",
            font=ctk.CTkFont(family="Segoe UI", size=12, weight="bold"),
            height=36,
            command=self._on_export_emergency_script,
        ).grid(row=2, column=1, sticky="ew", padx=(6, 14), pady=(0, 12))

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
        elif status == "IDLE":
            badge.configure(text="INAKTIV", text_color=C_MUTED)
        else:
            badge.configure(text="PAUSIERT", text_color=C_WARN)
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
        sel_name = str(self.config.get("selected_tunnel") or "")
        target_mtu = self.engine.get_target_mtu(sel_name)

        self._set_ampel(self.ampel_power, st.power_status, st.power_label)
        self._set_ampel(self.ampel_nic, st.nic_status, f"{st.nic_name} ({st.nic_speed})")
        self._set_ampel(self.ampel_wg, st.wg_status, st.wg_label)
        self._set_ampel(
            self.ampel_auto,
            "OK" if st.autostart_enabled else "IDLE",
            "Geplant (ohne UAC)" if st.autostart_enabled else "Nicht aktiv",
        )
        self.var_autostart.set(st.autostart_enabled)

        # Top-Verbindungsleiste aktualisieren (exakte 5-Zustands-SSoT, niemals vages 'Bereit')
        if st.wg_status == "OK":
            self.lbl_hero_dot.configure(text_color=C_SUCCESS)
            self.lbl_hero_status.configure(text=f"WireGuard · {st.wg_label}")
        elif st.wg_status == "ERR":
            self.lbl_hero_dot.configure(text_color=C_DANGER)
            self.lbl_hero_status.configure(text=f"WireGuard · {st.wg_label}")
        elif st.wg_status == "IDLE":
            self.lbl_hero_dot.configure(text_color=C_MUTED)
            self.lbl_hero_status.configure(text=f"WireGuard · {st.wg_label}")
        else:
            self.lbl_hero_dot.configure(text_color=C_WARN)
            self.lbl_hero_status.configure(text=f"WireGuard · {st.wg_label}")

        self.sw_mtu_auto.configure(
            text=f"Automatischer Live-MTU-Sync aktiv (Ziel: {target_mtu} B)"
        )
        self.btn_apply_mtu_now.configure(text=f"Ziel-MTU ({target_mtu} B) jetzt setzen")

        tunnel_names = filter_dropdown_tunnel_names(
            st.tunnels,
            invalid_or_hidden_names=st.hygiene_invalid_profiles,
            keep_selected=sel_name if sel_name not in (st.hygiene_invalid_profiles or []) else "",
        )
        active_mtu_str = f"Ziel {target_mtu} B"
        display_mtu_val: Optional[int] = target_mtu
        selected_for_truth = sel_name
        if tunnel_names:
            self.opt_tunnel.configure(values=tunnel_names)
            selected = str(self.config.get("selected_tunnel") or tunnel_names[0])
            if selected not in tunnel_names:
                selected = tunnel_names[0]
            selected_for_truth = selected
            self.var_tunnel.set(selected)
            cur = next((t for t in st.tunnels if t.name == selected), None)
            if cur:
                if cur.live_mtu:
                    display_mtu_val = cur.live_mtu
                elif cur.mtu:
                    display_mtu_val = cur.mtu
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
                if st.wg_state_reason == "HOME_LOOPBACK_PAUSED" or st.wg_label == WireGuardUiState.PAUSED_HOME_SHIELD.value:
                    self.lbl_wg_home_shield.configure(
                        text=(
                            "FRITZ!Box-/Heimnetz-VPN kann im eigenen Heimnetz nicht aktiv sein – nutzt automatisch Ethernet. "
                            "Aktiviert sich erst in fremden Netzen (z. B. Hotspot) oder mit einem externen VPN-Profil."
                        ),
                        text_color=C_WARN,
                    )
                elif st.wg_state_reason == "AUTO_ROLLBACK_NO_INTERNET" or st.wg_label == WireGuardUiState.STOPPED_AUTO_ROLLBACK.value:
                    self.lbl_wg_home_shield.configure(
                        text=(
                            f"Auto-Rollback: Tunnel '{cur.name}' hatte kein Internet und wurde zum Schutz gestoppt "
                            "(möglicher Heimnetz-/FRITZ!Box-Loopback-Konflikt). Ethernet-Internet & Event Horizon (LAN-Only) laufen weiter."
                        ),
                        text_color=C_DANGER,
                    )
                else:
                    self.lbl_wg_home_shield.configure(text="")
                if self._sci_custom_conf_path is None:
                    kind = ".conf.dpapi" if cur.is_dpapi else ".conf"
                    self.lbl_sci_source.configure(text=f"Quelle: Tunnel '{cur.name}' ({kind})")
        else:
            self.opt_tunnel.configure(values=["Kein Tunnel gefunden"])
            self.var_tunnel.set("Kein Tunnel gefunden")
            selected_for_truth = ""
            self.lbl_wg_mtu.configure(text="Kein Profil", text_color=C_MUTED)
            self.lbl_wg_dns.configure(text="—")
            self.lbl_wg_home_shield.configure(text="")

        # FIX 3 (v2.4.2): Single-Truth-Statuskarte, Hygiene-Zeile & Pin-Status synchronisieren
        is_online_now = st.wg_status == "OK"
        eh_active_now = bool(self.engine.event_horizon.is_running)
        self.lbl_single_truth_status.configure(
            text=format_single_truth_status_line(
                selected_for_truth,
                display_mtu_val,
                eh_active_now,
                is_online_now,
            ),
            text_color=C_SUCCESS if is_online_now else C_WARN,
        )
        cleaned_total = max(
            int(st.hygiene_cleaned_count or 0),
            int(self.config.get("hygiene_cleaned_total", 0) or 0),
        )
        protected_total = max(
            int(st.hygiene_protected_count or 0),
            len(self.engine.get_pinned_remote_profiles()),
        )
        self.lbl_hygiene_summary.configure(
            text=format_hygiene_summary_line(cleaned_total, protected_total)
        )
        if selected_for_truth and self.engine.is_tunnel_pinned(selected_for_truth):
            self.btn_pin_remote_profile.configure(
                text="Geschützt (Pin aktiv)",
                fg_color=C_SUCCESS,
                hover_color=C_SUCCESS_HOVER,
                text_color="#FFFFFF",
            )
        else:
            self.btn_pin_remote_profile.configure(
                text="Unterwegs-Profil schützen (Pin)",
                fg_color=C_NEUTRAL_BTN,
                hover_color=C_NEUTRAL_BTN_HOVER,
                text_color=C_TEXT,
            )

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
        if self._sci_running or self._is_debounced("sci_analyze", 0.35):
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
                err_msg = f"{type(exc).__name__}: {exc}"
                self.logger.error(f"[Optimizer] Analyse fehlgeschlagen: {exc!r}\n{sanitize_log_text(traceback.format_exc())}")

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

        # Rein lesender Analyse-Job: darf niemals den schreibenden op_lock/op_queue blockieren!
        threading.Thread(target=worker, daemon=True, name="ScientificAnalyzeWorker").start()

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

        if getattr(report, "config_valid", True):
            self.btn_sci_apply.configure(
                state="normal",
                text=f"Wissenschaftliche Optimierung anwenden (MTU {report.recommended_mtu} B + .bak Backup)",
            )
        else:
            self.btn_sci_apply.configure(
                state="disabled",
                text="Schreibschutz: Server-/Ungültige Config (erst [Peer] Endpoint ergänzen)",
            )

    def _on_sci_apply(self) -> None:
        if self._is_debounced("sci_apply", 0.35):
            return
        report = self._sci_last_report
        if report is None:
            self.logger.warn("[Optimizer] Bitte zuerst eine Analyse ausführen.")
            return
        if not getattr(report, "config_valid", True):
            self.logger.warn(
                f"[Optimizer] {getattr(report, 'config_validation_error', '') or 'Server-/Ungültige Config erkannt – keine Änderung.'}"
            )
            return
        if is_windows() and not is_admin() and (report.is_dpapi_only or bool(report.tunnel_name)):
            if not self._require_admin_guard("Wissenschaftliche WireGuard-Optimierung anwenden"):
                return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Optimizer] {self.engine.op_queue.format_busy_message('Optimierung anwenden')}")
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
            try:
                ok, msg = self.engine.apply_scientific_optimization(report, emit_result_log=False)
                if ok:
                    self.logger.ok(f"[Optimizer] {msg}")
                else:
                    self.logger.error(f"[Optimizer] {msg}")
            finally:
                self._schedule_ui(
                    lambda: self.btn_sci_apply.configure(
                        state="normal",
                        text=f"Wissenschaftliche Optimierung anwenden (MTU {report.recommended_mtu} B + .bak Backup)",
                    )
                )

        def _on_busy_apply() -> None:
            self.btn_sci_apply.configure(
                state="normal",
                text=f"Wissenschaftliche Optimierung anwenden (MTU {report.recommended_mtu} B + .bak Backup)",
            )
            self.logger.warn(f"[Optimizer] {self.engine.op_queue.format_busy_message('Optimierung anwenden')}")

        self._run_async(job, op_name="sci_apply", drop_if_busy=True, on_busy=_on_busy_apply)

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
            text=f"EVENT HORIZON AI DNS-BLACKHOLE (v{APP_VERSION} · ONLINE-KI & QIML)",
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
                "100 % lokaler DNS-Schutz (127.0.0.1:53 · Port-53-Fail-Safe · Zero-MITM · Zero-Phone-Home): "
                "Blockiert Werbung, Tracker, CNAME-Cloaking & DGA-Malware per Blocklisten-Trie & lokaler Online-Analyse "
                "(10D Online-SGD & Bigram-Sprachmodell) "
                "mit Anti-Poisoning, Circuit-Breaker, Zero-Breakage-Whitelist & Crash-Backup in Win11NetMaxAI."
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

        # 2. 6-CELL TELEMETRIE-STREIFEN (KPI INKL. LOKALER ONLINE-ANALYSE & SCHUTZSTATUS)
        kpi_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        kpi_card.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        kpi_card.grid_columnconfigure((0, 1), weight=1)

        self.lbl_eh_kpi_swallowed = self._create_eh_kpi_cell(kpi_card, 0, 0, "VERSCHLUCKT (BLACKHOLE)", "0")
        self.lbl_eh_kpi_ai = self._create_eh_kpi_cell(kpi_card, 0, 1, "KI- & CNAME-TREFFER", "0")
        self.lbl_eh_kpi_latency = self._create_eh_kpi_cell(kpi_card, 1, 0, "Ø DNS-LATENZ", "0.0 ms")
        self.lbl_eh_kpi_saved = self._create_eh_kpi_cell(kpi_card, 1, 1, "GESCH. ERSPARNIS / REGELN", "0 KB")
        self.lbl_eh_kpi_ml = self._create_eh_kpi_cell(
            kpi_card, 2, 0, "SELBSTLERNENDE KI (SAMPLES / FEEDBACK)", "0 Samples | 0 Feedback"
        )
        self.lbl_eh_kpi_guard = self._create_eh_kpi_cell(
            kpi_card, 2, 1, "DNS-SCHUTZ / UPSTREAM", "Inaktiv (Port 53 aus)"
        )

        # 3. LOKALER OFFLINE KI-ANALYSATOR & ERKLÄR-ASSISTENT (1-KLICK RETTEN / BLOCKIEREN)
        ai_card = ctk.CTkFrame(
            scroll, fg_color=C_SURFACE, border_color=C_BORDER, border_width=1, corner_radius=10
        )
        ai_card.grid(row=2, column=0, sticky="ew", pady=(0, 10))
        ai_card.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            ai_card,
            text="LOKALE SELBSTLERNENDE KI & 1-KLICK WHITELIST-RETTUNG",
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

        row_ml = ctk.CTkFrame(ai_card, fg_color="transparent")
        row_ml.grid(row=3, column=0, sticky="ew", padx=12, pady=(0, 6))
        row_ml.grid_columnconfigure(0, weight=1)

        ctk.CTkButton(
            row_ml,
            text="KI-Modell zurücksetzen",
            fg_color=C_NEUTRAL_BTN,
            hover_color=C_WARN,
            text_color=C_TEXT,
            font=ctk.CTkFont(family="Segoe UI", size=11, weight="bold"),
            height=28,
            command=self._on_eh_reset_ai_model,
        ).grid(row=0, column=0, sticky="ew")

        self.lbl_eh_explanation = ctk.CTkLabel(
            ai_card,
            text=(
                "Gib oben eine Domain ein, um Entropie, Online-ML-Score und eine deutsche Erklärung zu erhalten "
                "(funktioniert offline ohne Port 53). Whitelist/Blocklist-Klicks trainieren das lokale Modell "
                "(event_horizon_ai_model.json) mit Anti-Poisoning-Schutz sofort mit."
            ),
            font=ctk.CTkFont(family="Segoe UI", size=11),
            text_color=C_MUTED,
            wraplength=540,
            justify="left",
            anchor="w",
        )
        self.lbl_eh_explanation.grid(row=4, column=0, sticky="ew", padx=12, pady=(2, 10))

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

    def _bind_auto_mtu_callbacks(self) -> None:
        self.engine.auto_mtu._on_state_change = (
            lambda snap: self._schedule_ui(lambda s=snap: self._apply_auto_mtu_snapshot_to_ui(s))
        )
        self._schedule_ui(lambda: self._apply_auto_mtu_snapshot_to_ui(self.engine.auto_mtu.get_snapshot()))

    def _on_jump_to_auto_mtu(self) -> None:
        try:
            self.main_tabs.set(self.TAB_SCIENTIFIC)
        except Exception:
            pass

    def _on_auto_mtu_settings_changed(self) -> None:
        try:
            iv_raw = str(self.var_auto_mtu_interval.get() or "30 Min").split()[0]
            iv_val = int(iv_raw)
        except (TypeError, ValueError):
            iv_val = 30
        try:
            cf_val = int(str(self.var_auto_mtu_confirm.get() or "2").strip())
        except (TypeError, ValueError):
            cf_val = 2
        try:
            min_val = int(str(self.var_auto_mtu_min.get() or "1280").strip())
        except (TypeError, ValueError):
            min_val = WG_MTU_MIN_FLOOR
        try:
            max_val = int(str(self.var_auto_mtu_max.get() or "1420").strip())
        except (TypeError, ValueError):
            max_val = 1420
        try:
            hy_val = int(str(self.var_auto_mtu_hysteresis.get() or "8").strip())
        except (TypeError, ValueError):
            hy_val = 8
        try:
            cd_val = int(str(self.var_auto_mtu_cooldown.get() or "15").strip())
        except (TypeError, ValueError):
            cd_val = 15

        fallbacks = parse_auto_mtu_fallback_hosts(self.var_auto_mtu_fallbacks.get())
        normalized = AutoMtuSettings(
            enabled=bool(self.var_auto_mtu_enabled.get()),
            dry_run=bool(self.var_auto_mtu_dry_run.get()),
            interval_min=iv_val,
            on_network_change=bool(self.var_auto_mtu_netchange.get()),
            min_mtu=min_val,
            max_mtu=max_val,
            hysteresis_bytes=hy_val,
            confirm_count=cf_val,
            cooldown_min=cd_val,
            fallback_hosts=fallbacks,
            dual_stack_reserve=bool(self.var_sci_ipv6_reserve.get()),
        ).normalized()

        self.var_auto_mtu_min.set(str(normalized.min_mtu))
        self.var_auto_mtu_max.set(str(normalized.max_mtu))
        self.var_auto_mtu_hysteresis.set(str(normalized.hysteresis_bytes))
        self.var_auto_mtu_cooldown.set(str(normalized.cooldown_min))
        self.var_auto_mtu_fallbacks.set(", ".join(normalized.fallback_hosts))

        self.config.update(
            {
                "auto_mtu_enabled": normalized.enabled,
                "auto_mtu_dry_run": normalized.dry_run,
                "auto_mtu_interval_min": normalized.interval_min,
                "auto_mtu_on_network_change": normalized.on_network_change,
                "auto_mtu_min_mtu": normalized.min_mtu,
                "auto_mtu_max_mtu": normalized.max_mtu,
                "auto_mtu_hysteresis_bytes": normalized.hysteresis_bytes,
                "auto_mtu_confirm_count": normalized.confirm_count,
                "auto_mtu_cooldown_min": normalized.cooldown_min,
                "auto_mtu_fallback_hosts": ", ".join(normalized.fallback_hosts),
            }
        )
        self.engine.auto_mtu.notify_settings_changed()
        mode_str = "Dry-Run" if normalized.dry_run else ("Live-Hot-Apply" if normalized.enabled else "Pausiert")
        self.logger.info(
            f"[Auto-MTU] Einstellungen gespeichert ({mode_str}, Intervall {normalized.interval_min} Min, "
            f"Grenzen {normalized.min_mtu}-{normalized.max_mtu} B, Hysterese {normalized.hysteresis_bytes} B, "
            f"Bestätigungen {normalized.confirm_count}, Cooldown {normalized.cooldown_min} Min)."
        )

    def _on_auto_mtu_measure_now(self) -> None:
        self._on_auto_mtu_settings_changed()
        if hasattr(self, "btn_auto_mtu_now"):
            self.btn_auto_mtu_now.configure(state="disabled", text="Misst...")
        self.engine.auto_mtu.trigger_manual_async(
            on_done=lambda _entry: self._schedule_ui(self._on_auto_mtu_manual_done)
        )

    def _on_auto_mtu_manual_done(self) -> None:
        if hasattr(self, "btn_auto_mtu_now"):
            self.btn_auto_mtu_now.configure(state="normal", text="Jetzt messen")
        self._apply_auto_mtu_snapshot_to_ui(self.engine.auto_mtu.get_snapshot())

    def _apply_auto_mtu_snapshot_to_ui(self, snap: AutoMtuSnapshot) -> None:
        if self._is_closing:
            return
        try:
            # 1) Dashboard-Statusbadge aktualisieren
            if hasattr(self, "btn_dash_auto_mtu_badge"):
                color_map = {
                    "OK": (C_SUCCESS, C_SUCCESS_HOVER),
                    "WARN": (C_WARN, "#B45309"),
                    "ERR": (C_DANGER, C_DANGER_HOVER),
                    "IDLE": (C_NEUTRAL_BTN, C_NEUTRAL_BTN_HOVER),
                }
                fg, hv = color_map.get(snap.badge_level, (C_NEUTRAL_BTN, C_NEUTRAL_BTN_HOVER))
                self.btn_dash_auto_mtu_badge.configure(text=snap.badge_text, fg_color=fg, hover_color=hv)

            # 2) Modus-Tag im Wissenschaftlichen Tab
            if hasattr(self, "lbl_auto_mtu_mode_tag"):
                if not snap.enabled:
                    self.lbl_auto_mtu_mode_tag.configure(text="PAUSIERT", text_color=C_MUTED)
                elif snap.dry_run:
                    self.lbl_auto_mtu_mode_tag.configure(text="DRY-RUN (NUR MESSEN)", text_color="#FBBF24")
                elif not snap.is_admin:
                    self.lbl_auto_mtu_mode_tag.configure(text="ADMINRECHTE FEHLEN", text_color="#F87171")
                else:
                    self.lbl_auto_mtu_mode_tag.configure(text="LIVE-HOT-APPLY AKTIV", text_color="#4ADE80")

            # 3) Live-Statuszeile
            if hasattr(self, "lbl_auto_mtu_status"):
                live_s = f"{snap.current_live_mtu} B" if snap.current_live_mtu else "—"
                pmtu_s = f"{snap.last_physical_pmtu} B" if snap.last_physical_pmtu else "—"
                next_s = f"{max(1, (snap.next_run_in_sec + 59) // 60)} Min" if snap.next_run_in_sec is not None else "—"
                cd_s = f" | Cooldown: {max(1, (snap.cooldown_remaining_sec + 59) // 60)}m" if snap.cooldown_remaining_sec > 0 else ""
                admin_warn = " | [!] Adminrechte fehlen fuer Live-Apply" if (not snap.is_admin and snap.enabled and not snap.dry_run) else ""
                self.lbl_auto_mtu_status.configure(
                    text=(
                        f"Status: {snap.last_status} ({snap.last_run_at}) | Tunnel: {snap.tunnel_name or '—'} "
                        f"| Live-MTU: {live_s} | Underlay-PMTU: {pmtu_s} "
                        f"| Bestät.: {snap.confirm_progress}/{snap.confirm_required} | Nächste: {next_s}{cd_s}{admin_warn}"
                    )
                )

            if hasattr(self, "btn_auto_mtu_now"):
                if snap.running_probe:
                    self.btn_auto_mtu_now.configure(state="disabled", text="Misst...")
                else:
                    self.btn_auto_mtu_now.configure(state="normal", text="Jetzt messen")

            # 4) Strukturierter Verlauf
            if hasattr(self, "txt_auto_mtu_history"):
                self.txt_auto_mtu_history.configure(state="normal")
                self.txt_auto_mtu_history.delete("1.0", "end")
                if not snap.history:
                    self.txt_auto_mtu_history.insert("1.0", "# Noch keine zyklischen Auto-MTU-Messungen aufgezeichnet.\n")
                else:
                    for item in snap.history[:30]:
                        pm = f"{item.physical_pmtu}B" if item.physical_pmtu else "—"
                        tg = f"{item.target_mtu}B" if item.target_mtu else "—"
                        pr = f"{item.previous_mtu}B" if item.previous_mtu else "—"
                        line = (
                            f"[{item.timestamp}] {item.trigger:<15} | PMTU:{pm:<6} | Ziel:{tg:<6} "
                            f"| Vorher:{pr:<6} | {item.status} — {item.detail}\n"
                        )
                        self.txt_auto_mtu_history.insert("end", line)
                self.txt_auto_mtu_history.configure(state="disabled")
        except Exception:
            pass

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
            self.lbl_eh_status_badge.configure(text="INAKTIV (AUS)", text_color=C_MUTED)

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
        if hasattr(self, "lbl_eh_kpi_ml"):
            if stats.ai_circuit_breaker_open:
                self.lbl_eh_kpi_ml.configure(
                    text=f"CIRCUIT-BREAKER · {stats.ml_samples_learned} Samples | {stats.ml_user_feedback} Feedback",
                    text_color=C_DANGER,
                )
            else:
                self.lbl_eh_kpi_ml.configure(
                    text=f"{stats.ml_samples_learned} Samples | {stats.ml_user_feedback} Feedback",
                    text_color=C_SUCCESS if stats.ml_samples_learned > 0 else C_TEXT,
                )
        if hasattr(self, "lbl_eh_kpi_guard"):
            up_lbl = EH_UPSTREAM_LABELS.get(eh.upstream.provider, "Quad9 DoH")
            state_lbl = f"Aktiv ({up_lbl})" if eh.is_running else "Inaktiv (Port 53 aus)"
            self.lbl_eh_kpi_guard.configure(
                text=state_lbl,
                text_color=C_SUCCESS if eh.is_running else C_TEXT,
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

        if not getattr(self, "_eh_tx_busy", False):
            has_backup = False
            try:
                has_backup = bool(eh.recovery.has_active_backup())
            except Exception:
                has_backup = False
            for attr in ("btn_eh_start", "btn_eh_stop", "btn_eh_pause"):
                btn = getattr(self, attr, None)
                if btn is not None:
                    try:
                        if attr == "btn_eh_start":
                            btn.configure(state="disabled" if stats.running else "normal")
                        elif attr == "btn_eh_stop":
                            btn.configure(state="normal" if (stats.running or has_backup) else "disabled")
                        elif attr == "btn_eh_pause":
                            btn.configure(state="normal" if stats.running else "disabled")
                            if not stats.running:
                                btn.configure(text="5 Min. pausieren")
                    except Exception:
                        pass

    def _set_eh_buttons_busy(self, busy: bool) -> None:
        """Sperrt/entsperrt Event-Horizon-Aktionsbuttons auf dem UI-Thread gegen Doppelklick-Spam."""
        self._eh_tx_busy = bool(busy)
        eh = self.engine.event_horizon
        eh_running = bool(getattr(eh, "is_running", False))
        has_backup = False
        try:
            has_backup = bool(eh.recovery.has_active_backup())
        except Exception:
            has_backup = False
        for attr in ("btn_eh_start", "btn_eh_stop", "btn_eh_pause"):
            btn = getattr(self, attr, None)
            if btn is not None:
                try:
                    if busy:
                        btn.configure(state="disabled")
                    elif attr == "btn_eh_start":
                        btn.configure(state="disabled" if eh_running else "normal")
                    elif attr == "btn_eh_stop":
                        btn.configure(state="normal" if (eh_running or has_backup) else "disabled")
                    elif attr == "btn_eh_pause":
                        btn.configure(state="normal" if eh_running else "disabled")
                        if not eh_running:
                            btn.configure(text="5 Min. pausieren")
                except Exception:
                    pass

    def _set_wg_buttons_busy(self, busy: bool) -> None:
        """Sperrt/entsperrt WireGuard- und Transaktions-Buttons auf dem UI-Thread gegen Doppelklick-Spam."""
        state = "disabled" if busy else "normal"
        for attr in (
            "btn_wg_start",
            "btn_wg_stop",
            "btn_wg_restart",
            "btn_wg_force_test",
            "btn_master_start",
            "btn_apply_mtu_now",
            "btn_rollback",
        ):
            btn = getattr(self, attr, None)
            if btn is not None:
                try:
                    btn.configure(state=state)
                except Exception:
                    pass

    def _on_eh_start(self) -> None:
        if getattr(self, "_eh_tx_busy", False) or self._is_debounced("eh_start", 0.35):
            return
        if self.engine.event_horizon.is_running:
            self.logger.info(
                f"[Event Horizon] DNS-Filter läuft bereits auf "
                f"{self.engine.event_horizon.bind_host}:{self.engine.event_horizon.bind_port} – "
                "kein erneuter Start nötig."
            )
            self._update_event_horizon_ui()
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Event Horizon] {self.engine.op_queue.format_busy_message('Start')}")
            return
        if not self._require_admin_guard("Event Horizon DNS-Filter starten (Port 53 & lokales DNS-Backup)"):
            return
        self._set_eh_buttons_busy(True)

        def job() -> None:
            try:
                def _show_deadman(_tx_id: str, adapters_lbl: str) -> None:
                    self._schedule_ui(
                        lambda: DeadMansSwitchDialog(
                            self,
                            deadman=self.engine.tx_rollback.deadman,
                            operation_label=f"Event Horizon DNS-Umschaltung ({adapters_lbl})",
                            on_resolved=self._update_event_horizon_ui,
                        )
                    )

                try:
                    from modules.conflict_guard.plugin_entry import notify_conflict_guard_action
                    notify_conflict_guard_action("eh_start")
                except Exception:
                    pass
                self.engine.start_event_horizon_transaction(
                    on_deadman_armed=_show_deadman,
                    on_ui_refresh=lambda: self._schedule_ui(self._update_event_horizon_ui),
                )
            finally:
                self._schedule_ui(lambda: self._set_eh_buttons_busy(False))

        self._run_async(
            job,
            op_name="eh_start",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_eh_buttons_busy(False)),
        )

    def _on_eh_stop(self) -> None:
        if getattr(self, "_eh_tx_busy", False) or self._is_debounced("eh_stop", 0.35):
            return
        eh = self.engine.event_horizon
        has_backup = False
        try:
            has_backup = bool(eh.recovery.has_active_backup())
        except Exception:
            has_backup = False
        if not eh.is_running and not has_backup:
            eh.stop(restore_dns=False)
            self.config.set("event_horizon_desired", False)
            self._update_event_horizon_ui()
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Event Horizon] {self.engine.op_queue.format_busy_message('Stop')}")
            return
        self._set_eh_buttons_busy(True)

        def job() -> None:
            try:
                self.config.set("event_horizon_desired", False)
                self.engine.event_horizon.stop(restore_dns=True)
                try:
                    from modules.conflict_guard.plugin_entry import notify_conflict_guard_action
                    notify_conflict_guard_action("eh_stop")
                except Exception:
                    pass
                self._schedule_ui(self._update_event_horizon_ui)
            finally:
                self._schedule_ui(lambda: self._set_eh_buttons_busy(False))

        self._run_async(
            job,
            op_name="eh_stop",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_eh_buttons_busy(False)),
        )

    def _on_eh_pause(self) -> None:
        eh = self.engine.event_horizon
        if not eh.is_running:
            eh.pause_for_seconds(300)
            self.btn_eh_pause.configure(text="5 Min. pausieren")
            self._update_event_horizon_ui()
            return
        if eh.mode == BlackholeMode.PAUSED:
            eh.resume_from_pause()
            self.btn_eh_pause.configure(text="5 Min. pausieren")
        else:
            if eh.pause_for_seconds(300):
                self.btn_eh_pause.configure(text="Pause jetzt beenden")
        self._update_event_horizon_ui()

    def _on_eh_mode_changed(self, selected_label: str) -> None:
        for mode, label in EH_MODE_LABELS.items():
            if label == selected_label:
                self.engine.event_horizon.set_mode(mode)
                break
        self._update_event_horizon_ui()

    def _on_eh_upstream_changed(self, selected_label: str) -> None:
        """FIX 3: Kein blockierendes discover_tunnels()/PowerShell auf dem UI-Main-Thread."""
        chosen_prov = None
        for prov, label in EH_UPSTREAM_LABELS.items():
            if label == selected_label:
                chosen_prov = prov
                break
        if chosen_prov is None:
            return
        saved_name = str(self.config.get("selected_tunnel", "") or "").strip()
        cached_tunnels = list(getattr(self.engine.state, "tunnels", []) or [])
        cached_tunnel = select_active_or_preferred_tunnel(cached_tunnels, saved_name=saved_name)
        wg_dns_cached = cached_tunnel.dns if (cached_tunnel and cached_tunnel.dns) else ""
        self.engine.event_horizon.set_upstream(chosen_prov, wireguard_dns_ip=wg_dns_cached)
        self._update_event_horizon_ui()

        if chosen_prov == UpstreamProvider.WIREGUARD_DNS:
            def _refresh_live_wg_dns() -> None:
                tunnel = self.engine.get_selected_tunnel(exclude_isolated=True)
                if tunnel is not None:
                    live_dns = self.engine.detect_active_tunnel_dns_ipv4(tunnel.name) or tunnel.dns or ""
                    if live_dns:
                        self.engine.event_horizon.set_wireguard_dns_ip(live_dns)
                self._schedule_ui(self._update_event_horizon_ui)

            threading.Thread(
                target=_refresh_live_wg_dns,
                daemon=True,
                name="EhRefreshWgDnsWorker",
            ).start()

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

    def _on_eh_reset_ai_model(self) -> None:
        confirm = messagebox.askyesno(
            "KI-Modell zurücksetzen",
            "Möchtest du das lokal gelernte Online-KI-Modell auf die Werkskalibrierung zurücksetzen?\n\n"
            "Deine Whitelist- und Blocklist-Einträge bleiben dabei vollständig erhalten.",
        )
        if not confirm:
            return
        ok, msg = self.engine.event_horizon.reset_ai_model()
        self.lbl_eh_explanation.configure(text=msg, text_color=C_WARN if ok else C_DANGER)
        self._update_event_horizon_ui()

    # ------------------------------------------------------------------
    # SYSTEM-TRAY (PYSTRAY)
    # ------------------------------------------------------------------

    def _start_tray(self) -> None:
        if pystray is None:
            self.logger.warn(
                "System-Tray-Modul (pystray) nicht verfügbar – Hauptfenster bleibt normal bedienbar."
            )
            return
        try:
            menu = pystray.Menu(
                pystray.MenuItem("Dashboard öffnen", self._tray_show_window, default=True),
                pystray.MenuItem("Alles jetzt starten (Max Power + VPN)", self._tray_run_all),
                pystray.MenuItem("WireGuard neu starten", self._tray_restart_wg),
                pystray.Menu.SEPARATOR,
                pystray.MenuItem("Beenden", self._tray_quit),
            )
            self._tray_icon = pystray.Icon(
                "Win11NetMaxAI",
                create_tray_icon_image("WARN"),
                "WIN11 NETMAX AI EDITION | Initialisiere...",
                menu,
            )
            threading.Thread(target=self._tray_icon.run, daemon=True, name="TrayThread").start()
        except Exception as exc:
            self._tray_icon = None
            self.logger.warn(f"System-Tray konnte nicht initialisiert werden (GUI bleibt aktiv): {exc}")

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
        tooltip = f"WIN11 NETMAX AI v{APP_VERSION} | Power: {st.power_status} | VPN: {st.wg_status} ({ping_str})"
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
        cleanup_done = threading.Event()

        def _bg_cleanup() -> None:
            try:
                self.engine.auto_mtu.stop()
            except Exception:
                pass
            try:
                # FIX 3: stop(restore_dns=True) stellt zuerst Original-DNS her und schliesst dann den Listener-Socket
                self.engine.event_horizon.stop(restore_dns=True)
            except Exception:
                pass
            try:
                self.engine.op_queue.stop(timeout_sec=0.8)
            except Exception:
                pass
            try:
                from modules.onion_routing.plugin_entry import shutdown_onion_routing_safe
                shutdown_onion_routing_safe()
            except Exception:
                pass
            try:
                from modules.conflict_guard.plugin_entry import shutdown_conflict_guard_safe
                shutdown_conflict_guard_safe()
            except Exception:
                pass
            try:
                from modules.gaming_mode.plugin_entry import shutdown_gaming_mode_safe
                shutdown_gaming_mode_safe()
            except Exception:
                pass
            cleanup_done.set()

        t_clean = threading.Thread(target=_bg_cleanup, daemon=True, name="ShutdownCleanupWorker")
        t_clean.start()
        cleanup_done.wait(timeout=3.0)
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
            if is_windows() and is_admin() and not self.engine.event_horizon.is_running:
                try:
                    nic = self.engine.detect_physical_nic()
                    if nic and nic.get("Name"):
                        _ok_h, msg_h = self.engine.event_horizon.recovery.heal_stale_loopback_dns([str(nic["Name"])])
                        if "bereinigt" in msg_h:
                            self.logger.warn(f"[EventHorizon/Auto-Heal] {msg_h}")
                except Exception:
                    pass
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
        if is_windows() and not is_admin():
            # Im Lesemodus ohne Administratorrechte keine zyklischen Hintergrund-Watchdog-/Auto-MTU-Scans starten
            return

        def watchdog_loop() -> None:
            while not self._stop_event.is_set():
                interval = max(15, int(self.config.get("watchdog_interval_sec", 30)))
                if self._stop_event.wait(interval):
                    break
                if (
                    self.engine.coordinator.is_background_polling_paused()
                    or self.engine.op_lock.locked()
                    or self.engine.op_queue.is_busy()
                ):
                    continue
                try:
                    self.engine.watchdog_tick()
                    if not self.engine.coordinator.is_background_polling_paused():
                        # Rein lesende Telemetrie darf niemals den schreibenden op_lock blockieren
                        self.engine.refresh_telemetry()
                        self._schedule_ui(self._apply_state_to_ui)
                except Exception as exc:
                    self.logger.warn(f"Hintergrund-Zyklus Hinweis ({type(exc).__name__}): {exc!r}")

        threading.Thread(target=watchdog_loop, daemon=True, name="WatchdogWorker").start()
        self.engine.auto_mtu.start(initial_delay_sec=25.0)

    # ------------------------------------------------------------------
    # UI-EVENT-HANDLER (ALLE TK-VARIABLEN WERDEN IM MAIN-THREAD GELESEN)
    # ------------------------------------------------------------------

    def _is_debounced(self, key: str, min_interval_sec: float = 0.35) -> bool:
        now = time.monotonic()
        prev = self._ui_debounce_ts.get(key, 0.0)
        if (now - prev) < min_interval_sec:
            return True
        self._ui_debounce_ts[key] = now
        return False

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

    def _run_async(
        self,
        fn: Callable[[], None],
        *,
        op_name: str = "ui_task",
        drop_if_busy: bool = False,
        debounce_sec: float = 0.0,
        on_busy: Optional[Callable[[], None]] = None,
        refresh_after: bool = True,
    ) -> bool:
        def queued_job() -> None:
            try:
                fn()
            finally:
                if refresh_after and not self._is_closing and not self._stop_event.is_set():
                    try:
                        self.engine.refresh_telemetry()
                    except Exception:
                        pass
                if not self._is_closing and not self._stop_event.is_set():
                    self._schedule_ui(self._apply_state_to_ui)

        return self.engine.op_queue.enqueue(
            op_name,
            queued_job,
            drop_if_busy=drop_if_busy,
            debounce_sec=debounce_sec,
            on_busy=on_busy,
        )

    def _save_toggles(self) -> None:
        self.config.update(
            {
                "power_ultimate": False,
                "usb_pcie_max_power": False,
                "nic_power_saving_off": False,
                "rss_tcp_tuning": False,
                "telemetry_reduction": False,
                "firewall_wg_protection": bool(self.var_firewall.get()),
                "mtu_optimize_1360": bool(self.var_mtu.get()),
                "watchdog_enabled": bool(self.var_watchdog.get()),
                "scientific_ipv6_reserve": bool(self.var_sci_ipv6_reserve.get()),
                "auto_cleanup_profiles_enabled": bool(self.var_auto_cleanup_profiles.get()),
            }
        )
        self.logger.info("Einstellungen lokal in user_config.json gespeichert.")

    def _on_master_start(self) -> None:
        if self._is_debounced("master_start", 0.35):
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Schritt 0/8] {self.engine.op_queue.format_busy_message('paralleler Start')}")
            return
        if not self._require_admin_guard("Alles jetzt starten (7-Phasen-Pipeline + VPN + DNS)"):
            return
        self._save_toggles()
        self._set_wg_buttons_busy(True)

        def job() -> None:
            try:
                def _show_deadman(_tx_id: str, adapters_lbl: str) -> None:
                    self._schedule_ui(
                        lambda: DeadMansSwitchDialog(
                            self,
                            deadman=self.engine.tx_rollback.deadman,
                            operation_label=f"Event Horizon DNS-Umschaltung ({adapters_lbl})",
                            on_resolved=self._update_event_horizon_ui,
                        )
                    )

                try:
                    from modules.conflict_guard.plugin_entry import notify_conflict_guard_action
                    notify_conflict_guard_action("master_start")
                except Exception:
                    pass
                self.engine.run_one_click_pipeline(
                    trigger_source="ui",
                    force_restart_vpn=False,
                    on_deadman_armed=_show_deadman,
                    on_ui_refresh=lambda: self._schedule_ui(self._update_event_horizon_ui),
                )
            finally:
                self._schedule_ui(lambda: self._set_wg_buttons_busy(False))

        self._run_async(
            job,
            op_name="master_start",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_wg_buttons_busy(False)),
        )

    def _on_safe_rollback(self) -> None:
        if self._is_debounced("safe_rollback", 0.35):
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Rollback] {self.engine.op_queue.format_busy_message('Rollback')}")
            return
        if not self._require_admin_guard("Transaktionales Rollback"):
            return
        confirm = messagebox.askyesno(
            "Transaktionales Rollback bestätigen",
            "Soll der letzte SHA-256-verifizierte System-Snapshot (Adapter-DNS inkl. DHCP/IPv6, "
            "MTU, eigene Win11NetMaxAI-Firewall-Regeln & .conf) exakt wiederhergestellt und "
            "anschließend gegen den Soll-Zustand verifiziert werden?\n\n"
            "(Physische Netzwerkkarten werden dabei NICHT neu gestartet.)",
        )
        if not confirm:
            return
        self._set_wg_buttons_busy(True)

        def job() -> None:
            try:
                self.engine.run_safe_rollback()
            finally:
                self._schedule_ui(lambda: self._set_wg_buttons_busy(False))

        self._run_async(
            job,
            op_name="safe_rollback",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_wg_buttons_busy(False)),
        )

    def _on_export_emergency_script(self) -> None:
        def job() -> None:
            if self.engine.tx_rollback.load_latest_snapshot() is None:
                self.engine.create_state_backup_snapshot(operation_name="manual_emergency_export")
            ok, msg = self.engine.tx_rollback.export_emergency_script_to_desktop()
            if ok:
                self.logger.ok(f"[Notfall-Skript] {msg}")
                self._schedule_ui(lambda: messagebox.showinfo("Notfall-Skript erstellt", msg))
            else:
                self.logger.warn(f"[Notfall-Skript] {msg}")
                self._schedule_ui(lambda: messagebox.showwarning("Notfall-Skript Hinweis", msg))

        self._run_async(job, op_name="export_emergency_script", drop_if_busy=True)

    def _on_tunnel_selected(self, choice: str) -> None:
        if choice and choice not in ("Suche...", "Kein Tunnel gefunden"):
            self.engine.mark_tunnel_managed(choice)
            self.config.set("selected_tunnel", choice)
            self.logger.info(f"Aktiver WireGuard-Tunnel gewählt: {choice}")
            self._run_async(lambda: None, op_name="tunnel_selected", drop_if_busy=True)

    def _on_refresh_tunnels(self) -> None:
        if self._is_debounced("refresh_tunnels", 0.35):
            return
        if self.engine.op_queue.is_busy():
            return
        self.logger.info("Aktualisiere WireGuard-Dienste & Profile...")
        self._run_async(lambda: self.engine.discover_tunnels(), op_name="refresh_tunnels", drop_if_busy=True)

    def _on_wg_action(self, action: str) -> None:
        if self._is_debounced(f"wg_{action}", 0.35):
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(self.engine.op_queue.format_busy_message(f"WireGuard-{action}"))
            return
        if not self._require_admin_guard(f"WireGuard-Aktion ({action})"):
            return
        tunnel = self.var_tunnel.get()
        if not tunnel or tunnel in ("Suche...", "Kein Tunnel gefunden"):
            self.logger.warn("Kein gültiger WireGuard-Tunnel ausgewählt.")
            return
        self._set_wg_buttons_busy(True)

        def job() -> None:
            try:
                if action == "stop":
                    try:
                        from modules.conflict_guard.plugin_entry import notify_conflict_guard_action
                        notify_conflict_guard_action("wg_stop")
                    except Exception:
                        pass
                    self.engine.stop_tunnel(tunnel)
                elif action == "start":
                    try:
                        from modules.conflict_guard.plugin_entry import notify_conflict_guard_action
                        notify_conflict_guard_action("wg_start")
                    except Exception:
                        pass
                    gw_ok, _ = self.engine.run_stage4_gateway_test()
                    if gw_ok:
                        self.engine.start_or_restart_tunnel(tunnel, force_restart=False)
                        self.engine.refresh_external_ip()
                elif action == "restart":
                    gw_ok, _ = self.engine.run_stage4_gateway_test()
                    if gw_ok:
                        self.engine.start_or_restart_tunnel(tunnel, force_restart=True)
                        self.engine.refresh_external_ip()
                elif action == "force_test":
                    self.logger.warn(
                        f"[Heimnetz-Schutz] Manueller Test erzwungen: hebe Quarantäne & Heimnetz-Schutz "
                        f"für '{tunnel}' einmalig auf..."
                    )
                    gw_ok, _ = self.engine.run_stage4_gateway_test()
                    if gw_ok:
                        self.engine.start_or_restart_tunnel(
                            tunnel,
                            force_restart=True,
                            user_initiated=True,
                            bypass_home_loopback_guard=True,
                        )
                        self.engine.refresh_external_ip()
            finally:
                self._schedule_ui(lambda: self._set_wg_buttons_busy(False))

        self._run_async(
            job,
            op_name=f"wg_{action}",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_wg_buttons_busy(False)),
        )

    def _on_import_profile(self) -> None:
        if self._is_debounced("import_profile", 0.35):
            return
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

        self._run_async(job, op_name="import_profile", drop_if_busy=True)

    def _on_toggle_pin_remote_profile(self) -> None:
        if self._is_debounced("toggle_pin_profile", 0.25):
            return
        tunnel = (self.var_tunnel.get() or "").strip()
        if not tunnel or tunnel in ("Suche...", "Kein Tunnel gefunden"):
            self.logger.warn("[Hygiene] Bitte zuerst ein gültiges Tunnel-Profil auswählen.")
            return
        currently_pinned = self.engine.is_tunnel_pinned(tunnel)
        new_pinned = not currently_pinned
        self.engine.set_tunnel_pinned(tunnel, new_pinned)
        if new_pinned:
            self.logger.ok(f"[Hygiene] Profil '{tunnel}' als geschütztes Unterwegs-Profil gepinnt.")
        else:
            self.logger.info(f"[Hygiene] Pin-Schutz für Profil '{tunnel}' aufgehoben.")
        self._apply_state_to_ui()

    def _on_hygiene_cleanup(self) -> None:
        if self._is_debounced("hygiene_cleanup", 0.35):
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(f"[Hygiene] {self.engine.op_queue.format_busy_message('Bereinigung')}")
            return
        if not self._require_admin_guard("Profil-Hygiene (Altlasten sicher entfernen)"):
            return

        def job() -> None:
            res = self.engine.auto_cleanup_profiles()
            if res.get("aborted_offline"):
                self.logger.warn("[Hygiene] Offline-Schutz: 0 Profile gelöscht.")
            else:
                n_rem = len(res.get("removed") or []) + len(res.get("removed_artifacts") or [])
                best = res.get("kept_best") or "—"
                self.logger.ok(
                    f"[Hygiene] Bereinigung abgeschlossen: {n_rem} Altlast(en) entfernt | Best-Profil: {best}."
                )

        self._run_async(job, op_name="hygiene_cleanup", drop_if_busy=True)

    def _on_apply_mtu_now(self) -> None:
        if self._is_debounced("apply_mtu_now", 0.35):
            return
        if self.engine.op_queue.is_busy():
            self.logger.warn(self.engine.op_queue.format_busy_message("MTU-Anpassung"))
            return
        self._set_wg_buttons_busy(True)

        def job() -> None:
            try:
                tunnel = self.engine.get_selected_tunnel()
                if not tunnel:
                    self.logger.warn("Kein Tunnel für MTU-Optimierung ausgewählt.")
                    return
                ok, msg = self.engine.optimize_mtu_1360(tunnel)
                if ok:
                    self.logger.ok(f"[{tunnel.name}] {msg}")
                else:
                    self.logger.warn(f"[{tunnel.name}] {msg}")
            finally:
                self._schedule_ui(lambda: self._set_wg_buttons_busy(False))

        self._run_async(
            job,
            op_name="apply_mtu_now",
            drop_if_busy=True,
            on_busy=lambda: self._schedule_ui(lambda: self._set_wg_buttons_busy(False)),
        )

    def _on_toggle_autostart(self) -> None:
        if not self._require_admin_guard("Autostart-Aufgabenplanung"):
            self.var_autostart.set(self.engine.state.autostart_enabled)
            return
        desired = bool(self.var_autostart.get())

        def job() -> None:
            ok, msg = self.engine.set_autostart(desired)
            if not ok:
                self.logger.error(msg)

        self._run_async(job, op_name="toggle_autostart", drop_if_busy=True)

    def _on_manual_telemetry(self) -> None:
        if self._is_debounced("manual_telemetry", 0.35) or getattr(self, "_telemetry_refresh_running", False):
            return
        self._telemetry_refresh_running = True
        self.logger.info("Aktualisiere Live-Telemetrie & externe IP...")

        def _worker() -> None:
            try:
                self.engine.refresh_telemetry()
                self.engine.refresh_external_ip()
            finally:
                self._telemetry_refresh_running = False
                if not self._is_closing and not self._stop_event.is_set():
                    self._schedule_ui(self._apply_state_to_ui)

        # Rein lesende Telemetrie: darf niemals den schreibenden op_lock blockieren
        threading.Thread(target=_worker, daemon=True, name="ManualTelemetryWorker").start()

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

    def _install_windows_endsession_hook(self) -> None:
        """
        Subclassed Windows-Nachrichtenschleife fuer WM_QUERYENDSESSION (0x0011) & WM_ENDSESSION (0x0016):
        stellt beim Herunterfahren/Abmelden synchron den Original-DNS wieder her, sodass niemals
        127.0.0.1 nach einem Reboot haengen bleibt.
        """
        if not is_windows() or self._win_wndproc_ref is not None:
            return
        try:
            hwnd = int(self.winfo_id())
            if not hwnd:
                return
            user32 = ctypes.windll.user32
            GWL_WNDPROC = -4
            WM_QUERYENDSESSION = 0x0011
            WM_ENDSESSION = 0x0016
            WNDPROC = ctypes.WINFUNCTYPE(
                ctypes.c_ssize_t,
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_size_t,
                ctypes.c_ssize_t,
            )
            set_wnd_proc = getattr(user32, "SetWindowLongPtrW", user32.SetWindowLongW)
            set_wnd_proc.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_void_p]
            set_wnd_proc.restype = ctypes.c_void_p
            call_wnd_proc = user32.CallWindowProcW
            call_wnd_proc.argtypes = [
                ctypes.c_void_p,
                ctypes.c_void_p,
                ctypes.c_uint,
                ctypes.c_size_t,
                ctypes.c_ssize_t,
            ]
            call_wnd_proc.restype = ctypes.c_ssize_t

            def _restore_dns_sync() -> None:
                try:
                    if self.engine.event_horizon.is_running or self.engine.event_horizon.recovery.has_active_backup():
                        self.engine.event_horizon.stop(restore_dns=True)
                except Exception:
                    pass
                try:
                    from modules.onion_routing.plugin_entry import shutdown_onion_routing_safe
                    shutdown_onion_routing_safe()
                except Exception:
                    pass
                try:
                    from modules.conflict_guard.plugin_entry import shutdown_conflict_guard_safe
                    shutdown_conflict_guard_safe()
                except Exception:
                    pass
                try:
                    from modules.gaming_mode.plugin_entry import shutdown_gaming_mode_safe
                    shutdown_gaming_mode_safe()
                except Exception:
                    pass

            def _wnd_proc(h: int, msg: int, wparam: int, lparam: int) -> int:
                if msg in (WM_QUERYENDSESSION, WM_ENDSESSION):
                    _restore_dns_sync()
                    if msg == WM_QUERYENDSESSION:
                        return 1
                if self._win_old_wndproc:
                    return int(call_wnd_proc(self._win_old_wndproc, h, msg, wparam, lparam))
                return 0

            self._win_wndproc_ref = WNDPROC(_wnd_proc)
            old_proc = set_wnd_proc(
                ctypes.c_void_p(hwnd),
                GWL_WNDPROC,
                ctypes.cast(self._win_wndproc_ref, ctypes.c_void_p),
            )
            self._win_old_wndproc = int(old_proc) if old_proc else None
        except Exception:
            self._win_wndproc_ref = None
            self._win_old_wndproc = None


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
    parser.add_argument(
        "--check-startup",
        action="store_true",
        help="Prueft beim EXE-Build ohne GUI, ob alle gebuendelten Module sauber geladen werden koennen.",
    )
    parser.add_argument(
        "--classic-ui",
        action="store_true",
        help="Startet die klassische Fenster-Oberfläche als Fallback statt des randlosen Vollbild-Cockpits.",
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

    if args.check_startup:
        assert ctk is not None
        assert psutil is not None
        assert socket is not None
        assert EventHorizonDnsService is not None
        assert AutoMtuOptimizerService is not None
        assert TransactionalRollbackEngine is not None
        if is_windows():
            assert pystray is not None, "pystray._win32 wurde nicht in die EXE gebuendelt!"
        return 0

    if is_windows() and args.autostart and not is_admin() and not args.no_elevate:
        if relaunch_as_admin(sys.argv[1:]):
            return 0

    guard = SingleInstanceGuard(MUTEX_NAME)
    if not guard.acquire():
        if not args.minimized and not args.autostart:
            _notify_or_focus_existing_instance(access_denied=(guard.last_error_code == 5))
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

        # Shutdown-, Signal- & Logoff-Hook: stellt Original-DNS bei Prozessende/Windows-Abmeldung synchron wieder her
        _cleanup_done = threading.Event()

        def _emergency_dns_cleanup() -> None:
            if _cleanup_done.is_set():
                return
            _cleanup_done.set()
            try:
                if engine.event_horizon.is_running or engine.event_horizon.recovery.has_active_backup():
                    engine.event_horizon.stop(restore_dns=True)
            except Exception:
                pass
            try:
                from modules.onion_routing.plugin_entry import shutdown_onion_routing_safe
                shutdown_onion_routing_safe()
            except Exception:
                pass
            try:
                from modules.conflict_guard.plugin_entry import shutdown_conflict_guard_safe
                shutdown_conflict_guard_safe()
            except Exception:
                pass
            try:
                from modules.gaming_mode.plugin_entry import shutdown_gaming_mode_safe
                shutdown_gaming_mode_safe()
            except Exception:
                pass

        atexit.register(_emergency_dns_cleanup)
        for _sig_name in ("SIGINT", "SIGTERM", "SIGBREAK"):
            _sig = getattr(signal, _sig_name, None)
            if _sig is not None:
                try:
                    signal.signal(_sig, lambda _s, _f: (_emergency_dns_cleanup(), sys.exit(0)))
                except Exception:
                    pass

        _win_ctrl_handler_ref = None
        if is_windows():
            try:
                HANDLER_ROUTINE = ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_uint)

                def _ctrl_handler(_ctrl_type: int) -> bool:
                    _emergency_dns_cleanup()
                    return False

                _win_ctrl_handler_ref = HANDLER_ROUTINE(_ctrl_handler)
                ctypes.windll.kernel32.SetConsoleCtrlHandler(_win_ctrl_handler_ref, True)
            except Exception:
                _win_ctrl_handler_ref = None

        app = NetMaxDashboardApp(
            engine=engine,
            config=config,
            logger=logger,
            autostart_mode=args.autostart,
            start_minimized=args.minimized,
            classic_ui=bool(getattr(args, "classic_ui", False)),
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
