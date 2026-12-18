# Win11 NetMax AI Edition (v2.4) — Studio-Master-Prompt für ein separates, neues GitHub-Repository

Kopiere den gesamten Prompt-Block unten 1:1 in dein Studio (z. B. Google AI Studio, Cursor, Windsurf oder GitHub Copilot Workspace) und gib deine bisherige `README_COMPLETE_CODE(2).md` als **rein lesende Vorlage** mit.

Die alte Version und das alte Repository bleiben zu 100 % unverändert — das Studio erzeugt ein komplett isoliertes neues Repo inkl. getrennter Windows-Laufzeitkennungen (kein Überschreiben von Configs, Installer oder Autostart der Altversion).

````
ROLE:
Du bist ein Principal Windows-Netzwerk- & Python-Architekt, Applied-ML-Engineer (Online/Streaming Anomaly Detection) und strenger wissenschaftlicher Code-Auditor / Open-Source-Release-Engineer.

AUFGABE:
Erstelle ein **komplett neues, eigenständiges GitHub-Repository** namens `win11-netmax-ai-edition` (Produktname: **Win11 NetMax AI Edition // WireGuard & Self-Learning Event Horizon**), basierend auf der bereitgestellten Vorlage (`README_COMPLETE_CODE(2).md`), erweitert um die vollständige selbstlernende **Event Horizon Self-Learning AI & QiML Engine (v2.4.0-ml)**.

---

### TEIL 0: STRIKTE TRENNUNG VON DER ALTEN VERSION (REPO- & WINDOWS-ISOLATION)

Das bisherige Repository (`Win11 NetMax Pro` v2.2/v2.3) darf **weder verändert, noch überschrieben, noch in seiner Git-Historie angefasst werden**.

1. **Neues, sauberes GitHub-Repository (`win11-netmax-ai-edition/`):**
   - Lege einen komplett neuen Projektordner `win11-netmax-ai-edition/` mit neuer Git-Historie (`git init`, kein Force-Push ins alte Repo) an.
   - Erstelle verpflichtend folgende Repo-Standarddateien:
     - `.gitignore` (ignoriert strikt `.venv_build/`, `build/`, `dist/`, `*.spec`, `*.exe`, `*.log`, `*.bak`, `*.conf`, `*.conf.dpapi`, `user_config.json`, `event_horizon_ai_model.json`, `event_horizon_dns_backup.json`, `__pycache__/`)
     - `LICENSE` (MIT © 2026 Tiktakticus)
     - `README.md` (klare Abgrenzung zur Classic-Version, Architektur, Funktionsweise der selbstlernenden KI + QiML, Quickstart, Sicherheitsgrenzen)
     - `CHANGELOG.md` (Start mit `v2.4.0` als neuer, eigenständiger KI-Release)
     - `SECURITY.md` (Zero-MITM, Zero-Phone-Home, lokale Verarbeitung, verantwortungsvolle Meldung)
     - `SCIENTIFIC_AUDIT.md` (verpflichtender technischer & wissenschaftlicher Prüfbericht vor GitHub-Upload)
     - `.github/workflows/ci.yml` (führt bei jedem Push/PR automatisch `python win11_suite/event_horizon_dns.py --selftest` und `python -m unittest discover -s win11_suite/tests -v` unter Python 3.12 aus — bricht bei Fehler ab)

2. **Anti-Glitch Windows-Parallelbetrieb-Isolation (damit alte und neue EXE sich lokal niemals überschreiben):**
   Ändere in den Dateien des **neuen** Repos konsequent folgende Kennungen, damit alte Installation und neue KI-Edition sauber koexistieren können:
   - `APP_TITLE = "WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON"`
   - `APP_VERSION = "2.4.0"`
   - `APP_REPO_URL = "https://github.com/Tiktakticus/win11-netmax-ai-edition"`
   - Benutzerdaten-Ordner (`get_user_data_dir()`): `%LOCALAPPDATA%\Win11NetMaxAI` (Unix: `~/.win11_netmax_ai`) — überschreibt niemals `%LOCALAPPDATA%\Win11NetMaxPro`!
   - `MUTEX_NAME = "Global\\Win11NetMaxAiEditionUnifiedMutex"`
   - `TASK_NAME = "Win11_NetMax_AI_Edition_Autostart"`
   - `FW_RULE_NAME = "Win11NetMaxAI_WireGuard_Out_UDP"`
   - EXE- & Installer-Namen: `Win11_NetMax_AI_Pro.exe` / `Win11_NetMax_AI_v2.4.0_Portable_x64.exe` / `Win11_NetMax_AI_v2.4.0_Setup_x64.exe`
   - Inno Setup (`win11_suite/setup.iss` & `build-exe/setup.iss`):
     - Neue eindeutige `AppId={{B3D91F4A-7E2C-4A81-9F60-4C2E8A1D7B24}` (NICHT die alte GUID!)
     - `DefaultDirName={autopf}\Win11NetMaxAI`
     - `[UninstallRun]` prüft `%LOCALAPPDATA%\Win11NetMaxAI\event_horizon_dns_backup.json`
   - `build-exe/app.manifest`: `name="Tiktakticus.Win11NetMaxAI"`, `version="2.4.0.0"`
   - **Hinweis in README.md (Physik-/OS-Grenze):** Port 53 (UDP/TCP) und WireGuard-Dienste existieren windowsweit nur einmal — alte und neue Version können parallel installiert sein, es darf aber jeweils nur eine der beiden aktiv Port 53 binden (der Port-53-Fail-Safe fängt einen versehentlichen Doppelstart automatisch ab).

---

### STRIKTE ARCHITEKTUR- & ANTI-GLITCH-REGELN (UNVERHANDELBAR)

1. **100 % stdlib-only im KI-Kern:** `win11_suite/requirements.txt` bleibt strikt bei `customtkinter`, `pystray`, `pillow`, `psutil`. KEIN `numpy`, `scipy`, `scikit-learn`, `river`, `torch` oder `tensorflow` hinzufügen (sonst explodiert die PyInstaller-/Nuitka-EXE auf 200–500 MB und bricht unter Python 3.14+).
2. **Kein Bruch bewährter v2.3-Schutzmechanismen:** Folgende Funktionen aus der Vorlage MÜSSEN vollständig erhalten bleiben:
   - Event Horizon Port-53-Fail-Safe (`Pausiert (Port-Konflikt)`, Adapter-DNS wird bei Konflikt niemals verändert)
   - Kill-Switch-Grace-Period (`maintenance_lock`) bei 5-Stufen-Sequenz, Tunnel-Start/Stop, Optimizer und Safe Rollback
   - Globaler reentranter `OperationLock` gegen Watchdog/Auto-Sync-Race-Conditions
   - Drittanbieter-VPN-Isolation (`EXTERNAL_THIRD_PARTY_VPN_RE`, z. B. `mbvpn`)
   - Stufe-4-ARP/TCP-Fallback nach max. 5 stummen ICMP-Versuchen
   - PMTUD-Anti-Abwärtsspirale und hartes RFC-8200-Minimum `>= 1280 B`
   - PowerShell-CLIXML-Filter & Zero-Phone-Home (keine Cloud-KI, keine automatische externe IP-Abfrage beim App-Start, volle Key-Maskierung `[REDACTED]`)
3. **Wissenschaftliche Redlichkeit:** Keine Esoterik, keine fiktive „Quanten-Firewall“. Quantum-Inspired ML (QiML) bezeichnet ausschließlich die real auf klassischer CPU laufenden Algorithmen: trigonometrisches Random-Fourier-Kernel-Embedding und den asynchronen Path-Integral-QUBO-Solver (Simulated Quantum Annealing / SQA).
4. **Vollständiger Code ohne Platzhalter:** Gib jede Datei vollständig aus (`# ... rest of code` oder `TODO` ist verboten).

---

### TEIL 1: DROP-IN-DATEI `win11_suite/event_horizon_dns.py` (1:1 IN DAS NEUE REPO ÜBERNEHMEN)

Schreibe `win11_suite/event_horizon_dns.py` im neuen Repository exakt mit folgendem vollständigen Code:

```python
#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
EVENT HORIZON SELF-LEARNING AI DNS-BLACKHOLE // MODUL FÜR WIN11 NETMAX AI EDITION
==================================================================================
100 % lokales, defensives, selbstlernendes DNS-Blackhole- & Privacy-Sinkhole-Modul
(100 % Python-Standardbibliothek — keine schweren ML-Pakete, kompatibel mit
1_KLICK_BUILD_EXE.bat, build_exe.ps1, PyInstaller und Nuitka).

Kernfunktionen (v2.4 — Self-Learning Online-ML + QiML):
- Strikt lokal & legal: Filtert ausschließlich den eigenen lokalen DNS-Verkehr
  (127.0.0.1:53 bzw. lokale WireGuard-Schnittstelle).
- Zero-MITM & Zero-Phone-Home: Keine Root-Zertifikate, keine Cloud-KI, keine Telemetrie.
- Echte selbstlernende Online-KI (stdlib-only, < 0.5 ms im DNS-Hot-Path):
  1) 10-dimensionaler Feature-Extraktor (Shannon-Entropie, Label-Länge, Ziffern/Vokale,
     online gelernter Zeichen-Bigramm-Surprisal, Lexikalik, DNS-Tunneling-Signale inkl.
     TXT/NULL/ANY & Subdomain-Tiefe, Typo-Squatting/Punycode, Beaconing, Burstiness).
  2) Online-SGD-Klassifikator + Quantum-Inspired Random-Fourier-Kernel-Embedding
     (trigonometrische Pauli-Rotations-inspirierte Abbildung phi(x) = cos(w*x + b)).
  3) Direktes Lernen aus Nutzer-Feedback: "Aus dem Schwarzen Loch retten (Whitelist)"
     trainiert sofort gegen Fehlalarme (Label 0), "Domain dauerhaft blockieren" sowie
     enttarntes CNAME-Cloaking trainieren aktiv neue Bedrohungsmuster (Label 1).
  4) Strenger Anti-Poisoning-Schutz: Grauzonen-Domains (0.18 < Score < 0.90) werden
     niemals automatisch ins Modell trainiert (nur explizites Nutzer-Feedback).
  5) Asynchroner Quantum-Inspired QUBO-Feature-Optimierer (Simulated Quantum Annealing /
     Path-Integral-Replikas im Hintergrund-Thread — blockiert niemals Port 53).
  6) ADWIN-Concept-Drift-Detektor & Auto-Block-Circuit-Breaker (verhindert Netz-Selbstabschuss
     bei CDN-Wechseln oder Windows-Updates).
  7) Persistentes lokales Modell (%LOCALAPPDATA%\\Win11NetMaxAI\\event_horizon_ai_model.json).
- Zero-Breakage & Crash-Safety: Geschützte Whitelist (Banking, OCSP/CRL, NTP,
  Windows Update, Auth, LAN/fritz.box), persistentes DNS-Backup & Port-53-Fail-Safe.
"""

from __future__ import annotations

import argparse
import collections
import contextlib
import datetime
import ipaddress
import json
import math
import os
import random
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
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

EVENT_HORIZON_VERSION = "2.4.0-ml"
DNS_PORT_DEFAULT = 53
DNS_BIND_HOST = "127.0.0.1"
DOH_TIMEOUT_SEC = 3.5
UDP_UPSTREAM_TIMEOUT_SEC = 2.5

# RFC 8914 Extended DNS Error Codes
EDE_CODE_BLOCKED = 15
EDE_CODE_FILTERED = 17

# Feature-Namen des 10-dimensionalen Online-ML-Vektors
ML_FEATURE_NAMES: Tuple[str, ...] = (
    "entropy_norm",        # 0: Normierte Shannon-Entropie
    "label_len_norm",      # 1: Maximale Label-Laenge
    "digit_ratio",         # 2: Ziffernanteil in Hauptdomain
    "vowel_deficit",       # 3: Vokal-Defizit (DGA/Tunneling)
    "bigram_surprisal",    # 4: Online gelernter Zeichen-Bigramm-Surprisal
    "lexical_signal",      # 5: Tracker-/Telemetrie-Schluesselwoerter
    "tunnel_depth_len",    # 6: Subdomain-Tiefe + Gesamtlaenge (DNS-Tunneling)
    "phish_homograph",     # 7: Typo-Squatting & Punycode (xn--)
    "beaconing_signal",    # 8: Regelmaessiges Hintergrund-Beaconing
    "qtype_burst_signal",  # 9: Ungewoehnlicher Record-Typ (TXT/NULL/ANY) + Burst
)
ML_NUM_FEATURES = len(ML_FEATURE_NAMES)
QIML_KERNEL_DIM = 16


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
    "dns.quad9.net",
    "dns.mullvad.net",
    "cloudflare-dns.com",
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
    "time.windows.com",
    "pool.ntp.org",
    "time.cloudflare.com",
    "ptbtime1.ptb.de",
    "ptbtime2.ptb.de",
    "accounts.google.com",
    "appleid.apple.com",
    "icloud.com",
    "github.com",
    "raw.githubusercontent.com",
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
    "steampowered.com",
    "steamcommunity.com",
    "xboxlive.com",
    "playstation.net",
    "netflix.com",
    "spotify.com",
    "twitch.tv",
    "youtube.com",
)

DEFAULT_BLOCKLIST_DOMAINS: Tuple[str, ...] = (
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

_SEED_BENIGN_BIGRAMS: Tuple[str, ...] = (
    "er", "en", "in", "an", "de", "te", "re", "on", "es", "st", "ar", "al",
    "or", "ti", "co", "om", "ne", "et", "le", "li", "ri", "ra", "se", "ro",
    "ch", "nd", "ie", "ge", "el", "me", "ma", "la", "si", "di", "ic", "is",
    "it", "to", "nt", "ng", "he", "be", "ve", "tr", "pr", "sp", "cl", "ou",
    "ud", "ap", "pp", "pl", "go", "og", "gl", "mi", "cr", "so", "of", "ft",
    "wi", "nd", "do", "ow", "ws", "up", "da", "at", "ba", "nk", "pa", "ay",
    "am", "az", "zo", "gi", "th", "hu", "ub", "ne", "et", "fl", "ix", "yo",
    "tu", "be", "st", "re", "ea", "am", "ho", "me", "ma", "il", "lo", "og",
    "in", "ac", "cc", "un", "cd", "dn", "ns", "ap", "pi", "ww", "ww", "se",
    "rv", "ve", "ic", "ce", "au", "ut", "th", "sc", "ch", "ei", "eu", "un",
)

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
    heuristic_score: float = 0.0
    online_ml_score: float = 0.0
    qiml_kernel_score: float = 0.0
    bigram_surprisal: float = 0.0
    drift_detected: bool = False
    model_samples: int = 0
    feature_vector: List[float] = field(default_factory=list)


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
    ml_samples_learned: int = 0
    ml_user_feedback: int = 0
    ml_drift_events: int = 0
    qubo_energy: float = 0.0
    qubo_active_features: int = ML_NUM_FEATURES
    ai_circuit_breaker_open: bool = False


# ==============================================================================
# HILFSFUNKTIONEN: NORMALISIERUNG, ENTROPIE, LEVENSHTEIN & REVERSED-DOMAIN-TRIE
# ==============================================================================

def normalize_domain(domain: str) -> str:
    return (domain or "").strip().lower().rstrip(".")


def is_local_or_lan_domain(domain: str) -> bool:
    d = normalize_domain(domain)
    if not d:
        return True
    if "." not in d:
        return True
    for suffix in LOCAL_LAN_SUFFIXES:
        if d == suffix or d.endswith("." + suffix):
            return True
    try:
        ip_obj = ipaddress.ip_address(d)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local
    except ValueError:
        return False


def shannon_entropy(text: str) -> float:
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


def _sigmoid(z: float) -> float:
    clamped = max(-30.0, min(30.0, float(z)))
    return 1.0 / (1.0 + math.exp(-clamped))


class ReversedDomainTrie:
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
# MODUL 2: SELBSTLERNENDE ONLINE-KI, BIGRAMM-MODELL, ADWIN & QUBO-OPTIMIERER
# ==============================================================================

class BeaconingDetector:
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
            if mean < 5.0 or mean > 3600.0:
                return False, None
            variance = sum((x - mean) ** 2 for x in intervals) / len(intervals)
            cv = math.sqrt(variance) / mean
            return (cv < 0.08), round(mean, 1)


class OnlineBigramLanguageModel:
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._counts: Dict[str, float] = {}
        self._total: float = 0.0
        self._seed_defaults()

    def _seed_defaults(self) -> None:
        for bg in _SEED_BENIGN_BIGRAMS:
            self._counts[bg] = self._counts.get(bg, 0.0) + 4.0
            self._total += 4.0
        for dom in CRITICAL_ZERO_BREAKAGE_WHITELIST:
            self.observe_benign(dom, weight=2.0)

    def observe_benign(self, domain: str, weight: float = 1.0) -> None:
        cleaned = re.sub(r"[^a-z0-9]", "", normalize_domain(domain).rsplit(".", 1)[0])
        if len(cleaned) < 4:
            return
        with self._lock:
            for i in range(len(cleaned) - 1):
                bg = cleaned[i : i + 2]
                self._counts[bg] = self._counts.get(bg, 0.0) + weight
                self._total += weight
            if len(self._counts) > 1400 or self._total > 50000.0:
                self._counts = {k: v * 0.5 for k, v in self._counts.items() if v * 0.5 >= 0.5}
                self._total = sum(self._counts.values())

    def surprisal_score(self, label: str) -> float:
        cleaned = re.sub(r"[^a-z0-9]", "", (label or "").lower())
        if len(cleaned) < 4:
            return 0.0
        with self._lock:
            vocab = 1296.0
            denom = self._total + vocab
            nll_sum = 0.0
            n_bg = len(cleaned) - 1
            for i in range(n_bg):
                bg = cleaned[i : i + 2]
                prob = (self._counts.get(bg, 0.0) + 1.0) / denom
                nll_sum += -math.log2(max(1e-9, prob))
        avg_bits = nll_sum / float(n_bg)
        return round(max(0.0, min(1.0, (avg_bits - 5.5) / 5.0)), 3)

    def to_dict(self) -> Dict[str, Any]:
        with self._lock:
            top_items = sorted(self._counts.items(), key=lambda kv: kv[1], reverse=True)[:600]
            return {
                "counts": {k: round(v, 3) for k, v in top_items},
                "total": round(self._total, 3),
            }

    def load_dict(self, data: Dict[str, Any]) -> None:
        if not isinstance(data, dict):
            return
        raw_counts = data.get("counts")
        if isinstance(raw_counts, dict) and raw_counts:
            with self._lock:
                self._counts = {str(k): float(v) for k, v in raw_counts.items() if float(v) > 0}
                self._total = max(1.0, float(data.get("total", sum(self._counts.values()))))


class AdwinDriftDetector:
    def __init__(self, delta: float = 0.02, max_window: int = 160, min_subwindow: int = 16) -> None:
        self.delta = max(1e-4, min(0.2, float(delta)))
        self.max_window = max(40, int(max_window))
        self.min_subwindow = max(8, int(min_subwindow))
        self._lock = threading.Lock()
        self._window: List[float] = []
        self.drift_count: int = 0

    def update(self, value: float) -> bool:
        v = max(0.0, min(1.0, float(value)))
        with self._lock:
            self._window.append(v)
            if len(self._window) > self.max_window:
                self._window.pop(0)
            n = len(self._window)
            if n < self.min_subwindow * 2:
                return False

            prefix = [0.0] * (n + 1)
            for idx, val in enumerate(self._window):
                prefix[idx + 1] = prefix[idx] + val
            total_sum = prefix[n]

            best_cut = -1
            for cut in range(self.min_subwindow, n - self.min_subwindow + 1, 4):
                n0 = float(cut)
                n1 = float(n - cut)
                mean0 = prefix[cut] / n0
                mean1 = (total_sum - prefix[cut]) / n1
                m_harm = 1.0 / ((1.0 / n0) + (1.0 / n1))
                eps_cut = math.sqrt((1.0 / (2.0 * m_harm)) * math.log(4.0 / self.delta))
                if abs(mean0 - mean1) >= eps_cut:
                    best_cut = cut
                    break

            if best_cut > 0:
                self._window = self._window[best_cut:]
                self.drift_count += 1
                return True
            return False


class QuboFeatureOptimizer:
    def __init__(self, n_features: int = ML_NUM_FEATURES, seed: int = 1337) -> None:
        self.n_features = n_features
        self.seed = seed

    @staticmethod
    def build_qubo_matrix(
        class0_mean: Sequence[float],
        class0_var: Sequence[float],
        class1_mean: Sequence[float],
        class1_var: Sequence[float],
        corr_matrix: Sequence[Sequence[float]],
        sparsity_penalty: float = 0.06,
        redundancy_weight: float = 0.22,
    ) -> List[List[float]]:
        n = len(class0_mean)
        q: List[List[float]] = [[0.0] * n for _ in range(n)]
        for i in range(n):
            diff = class1_mean[i] - class0_mean[i]
            denom = max(0.04, class0_var[i] + class1_var[i] + 0.04)
            fisher = min(2.5, (diff * diff) / denom)
            q[i][i] = -fisher + sparsity_penalty
        for i in range(n):
            for j in range(i + 1, n):
                c_val = abs(corr_matrix[i][j])
                pen = redundancy_weight * c_val
                q[i][j] = pen
                q[j][i] = pen
        return q

    @staticmethod
    def energy(q_mat: Sequence[Sequence[float]], bits: Sequence[int]) -> float:
        n = len(bits)
        e = 0.0
        for i in range(n):
            if bits[i]:
                e += q_mat[i][i]
                for j in range(i + 1, n):
                    if bits[j]:
                        e += 2.0 * q_mat[i][j]
        return e

    def solve_sqa(
        self,
        q_mat: Sequence[Sequence[float]],
        n_replicas: int = 4,
        sweeps: int = 45,
        min_active_features: int = 4,
    ) -> Tuple[List[int], float]:
        n = len(q_mat)
        rng = random.Random(self.seed + int(sum(abs(q_mat[i][i]) for i in range(n)) * 1000))
        replicas = [[1 if rng.random() > 0.35 else 0 for _ in range(n)] for _ in range(n_replicas)]

        best_bits = [1] * n
        best_e = self.energy(q_mat, best_bits)

        for step in range(sweeps):
            frac = step / float(max(1, sweeps - 1))
            temp = max(0.02, 1.2 * ((1.0 - frac) ** 1.5))
            gamma = max(0.01, 1.0 * (1.0 - frac))
            j_perp = -0.5 * temp * math.log(max(1e-6, math.tanh(gamma / max(0.05, n_replicas * temp))))

            for r in range(n_replicas):
                rep = replicas[r]
                prev_rep = replicas[(r - 1) % n_replicas]
                next_rep = replicas[(r + 1) % n_replicas]

                for i in range(n):
                    old_bit = rep[i]
                    new_bit = 1 - old_bit
                    delta_local = q_mat[i][i]
                    for j in range(n):
                        if j != i and rep[j]:
                            delta_local += 2.0 * q_mat[i][j]
                    delta_e = delta_local if new_bit == 1 else -delta_local

                    s_old = 1 if old_bit == 1 else -1
                    s_new = -s_old
                    s_neighbors = (1 if prev_rep[i] == 1 else -1) + (1 if next_rep[i] == 1 else -1)
                    delta_trotter = -j_perp * (s_new - s_old) * s_neighbors

                    total_delta = (delta_e / n_replicas) + delta_trotter
                    if total_delta <= 0.0 or rng.random() < math.exp(-total_delta / temp):
                        rep[i] = new_bit

                cand_e = self.energy(q_mat, rep)
                if sum(rep) >= min_active_features and cand_e < best_e:
                    best_e = cand_e
                    best_bits = list(rep)

        if sum(best_bits) < min_active_features:
            ranked = sorted(range(n), key=lambda idx: q_mat[idx][idx])
            for idx in ranked[:min_active_features]:
                best_bits[idx] = 1
            best_e = self.energy(q_mat, best_bits)

        return best_bits, round(best_e, 4)


class SelfLearningOnlineModel:
    def __init__(self, model_path: Optional[Path] = None, log_fn: Optional[Callable[[str, str], None]] = None) -> None:
        self.model_path = model_path
        self._log_fn = log_fn
        self._lock = threading.RLock()

        rng = random.Random(2026053)
        self._rff_omega: List[List[float]] = [
            [rng.gauss(0.0, 1.35) for _ in range(ML_NUM_FEATURES)]
            for _ in range(QIML_KERNEL_DIM)
        ]
        self._rff_bias: List[float] = [rng.uniform(0.0, 2.0 * math.pi) for _ in range(QIML_KERNEL_DIM)]

        self.bigrams = OnlineBigramLanguageModel()
        self.adwin = AdwinDriftDetector()
        self.qubo_solver = QuboFeatureOptimizer(n_features=ML_NUM_FEATURES)

        self._recent_train_seen: Dict[str, float] = {}
        self._ai_block_window: Deque[Tuple[float, str]] = collections.deque(maxlen=256)
        self.max_ai_blocks_per_min: int = 25
        self._circuit_breaker_until: float = 0.0
        self._qubo_running: bool = False
        self._updates_since_qubo: int = 0
        self._dirty_updates: int = 0

        self._init_weights()
        self.load()

    def _init_weights(self) -> None:
        self.weights: List[float] = [
            1.65, 0.85, 1.15, 1.10, 1.25, 1.55, 1.05, 1.75, 1.20, 0.95,
        ]
        self.bias: float = -2.35
        self.kernel_weights: List[float] = [0.0] * QIML_KERNEL_DIM
        self.qubo_mask: List[int] = [1] * ML_NUM_FEATURES
        self.qubo_energy: float = 0.0

        self.samples_learned: int = 0
        self.benign_samples: int = 0
        self.malicious_samples: int = 0
        self.user_feedback_count: int = 0

        self._c0_mean: List[float] = [0.0] * ML_NUM_FEATURES
        self._c0_m2: List[float] = [0.0] * ML_NUM_FEATURES
        self._c1_mean: List[float] = [0.0] * ML_NUM_FEATURES
        self._c1_m2: List[float] = [0.0] * ML_NUM_FEATURES
        self._all_mean: List[float] = [0.0] * ML_NUM_FEATURES
        self._all_cov_sum: List[List[float]] = [[0.0] * ML_NUM_FEATURES for _ in range(ML_NUM_FEATURES)]

    def _log(self, level: str, msg: str) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(level, msg)
            except Exception:
                pass

    def _qiml_embed(self, x: Sequence[float]) -> List[float]:
        scale = math.sqrt(2.0 / float(QIML_KERNEL_DIM))
        phi: List[float] = []
        for k in range(QIML_KERNEL_DIM):
            omega_k = self._rff_omega[k]
            dot = self._rff_bias[k]
            for i in range(ML_NUM_FEATURES):
                dot += omega_k[i] * x[i]
            phi.append(scale * math.cos(dot))
        return phi

    def _effective_feature_mult(self, idx: int) -> float:
        return 1.0 if self.qubo_mask[idx] == 1 else 0.35

    def predict(self, x: Sequence[float]) -> Tuple[float, float, float]:
        with self._lock:
            z_lin = self.bias
            for i in range(ML_NUM_FEATURES):
                z_lin += self.weights[i] * self._effective_feature_mult(i) * x[i]

            phi = self._qiml_embed(x)
            z_q = 0.0
            for k in range(QIML_KERNEL_DIM):
                z_q += self.kernel_weights[k] * phi[k]

            lin_prob = _sigmoid(z_lin)
            q_prob = _sigmoid(z_q)
            combined_prob = _sigmoid(z_lin + 0.65 * z_q)
            return round(combined_prob, 3), round(lin_prob, 3), round(q_prob, 3)

    def blend_with_heuristic(self, heuristic_score: float, ml_score: float) -> float:
        with self._lock:
            eff_n = self.samples_learned + (self.user_feedback_count * 6)
        if eff_n <= 0:
            return round(max(0.0, min(1.0, heuristic_score)), 2)
        alpha = min(0.55, eff_n / float(eff_n + 24.0))
        blended = (1.0 - alpha) * heuristic_score + alpha * ml_score
        return round(max(0.0, min(1.0, blended)), 2)

    def _update_welford_stats_locked(self, x: Sequence[float], label: int) -> None:
        if label == 0:
            self.benign_samples += 1
            n = float(self.benign_samples)
            for i in range(ML_NUM_FEATURES):
                delta = x[i] - self._c0_mean[i]
                self._c0_mean[i] += delta / n
                self._c0_m2[i] += delta * (x[i] - self._c0_mean[i])
        else:
            self.malicious_samples += 1
            n = float(self.malicious_samples)
            for i in range(ML_NUM_FEATURES):
                delta = x[i] - self._c1_mean[i]
                self._c1_mean[i] += delta / n
                self._c1_m2[i] += delta * (x[i] - self._c1_mean[i])

        n_all = float(self.samples_learned)
        deltas = [x[i] - self._all_mean[i] for i in range(ML_NUM_FEATURES)]
        for i in range(ML_NUM_FEATURES):
            self._all_mean[i] += deltas[i] / n_all
        deltas2 = [x[i] - self._all_mean[i] for i in range(ML_NUM_FEATURES)]
        for i in range(ML_NUM_FEATURES):
            row = self._all_cov_sum[i]
            di = deltas[i]
            for j in range(i, ML_NUM_FEATURES):
                val = row[j] + di * deltas2[j]
                row[j] = val
                self._all_cov_sum[j][i] = val

    def learn_sample(
        self,
        domain: str,
        x: Sequence[float],
        is_malicious: bool,
        explicit_feedback: bool = False,
        heuristic_score: float = 0.0,
    ) -> bool:
        d = normalize_domain(domain)
        if not d:
            return False

        if not explicit_feedback:
            if not is_malicious and heuristic_score > 0.22:
                return False
            if is_malicious and heuristic_score < 0.85:
                return False

        now = time.monotonic()
        with self._lock:
            if not explicit_feedback:
                last_seen = self._recent_train_seen.get(d, 0.0)
                if now - last_seen < 300.0:
                    return False
                self._recent_train_seen[d] = now
                if len(self._recent_train_seen) > 2048:
                    cutoff = now - 300.0
                    self._recent_train_seen = {k: v for k, v in self._recent_train_seen.items() if v >= cutoff}

            y = 1.0 if is_malicious else 0.0
            lr = (0.28 if explicit_feedback else (0.035 if is_malicious else 0.018))
            l2 = 0.002

            z_lin = self.bias
            for i in range(ML_NUM_FEATURES):
                z_lin += self.weights[i] * self._effective_feature_mult(i) * x[i]
            phi = self._qiml_embed(x)
            z_q = sum(self.kernel_weights[k] * phi[k] for k in range(QIML_KERNEL_DIM))
            pred = _sigmoid(z_lin + 0.65 * z_q)
            err = y - pred

            self.bias = max(-6.0, min(4.0, self.bias + lr * err))
            for i in range(ML_NUM_FEATURES):
                grad = err * x[i] - l2 * self.weights[i]
                self.weights[i] = max(-5.0, min(6.0, self.weights[i] + lr * grad))

            lr_q = lr * 0.65
            for k in range(QIML_KERNEL_DIM):
                grad_q = err * phi[k] - l2 * self.kernel_weights[k]
                self.kernel_weights[k] = max(-4.0, min(4.0, self.kernel_weights[k] + lr_q * grad_q))

            if not is_malicious:
                self.bigrams.observe_benign(d, weight=2.5 if explicit_feedback else 0.6)

            self.samples_learned += 1
            if explicit_feedback:
                self.user_feedback_count += 1
            self._update_welford_stats_locked(x, 1 if is_malicious else 0)
            self._updates_since_qubo += 1
            self._dirty_updates += 1

            should_run_qubo = (
                not self._qubo_running
                and self.benign_samples >= 5
                and self.malicious_samples >= 5
                and self._updates_since_qubo >= 20
            )
            should_save = explicit_feedback or (self._dirty_updates >= 25)
            if should_save:
                self._dirty_updates = 0

        if should_save:
            self.save()
        if should_run_qubo:
            self.trigger_async_qubo_optimization()
        return True

    def check_drift(self, score: float) -> bool:
        drifted = self.adwin.update(score)
        if drifted:
            with self._lock:
                self.kernel_weights = [w * 0.90 for w in self.kernel_weights]
            self._log(
                "warn",
                f"[KI-Drift] ADWIN hat Veraenderung im DNS-Verkehrsmuster erkannt (Drift #{self.adwin.drift_count}) – "
                "Lernfenster angepasst.",
            )
        return drifted

    def is_circuit_breaker_open(self) -> bool:
        with self._lock:
            return time.monotonic() < self._circuit_breaker_until

    def record_ai_block_and_check_breaker(self, domain: str) -> bool:
        now = time.monotonic()
        with self._lock:
            if now < self._circuit_breaker_until:
                return True
            self._ai_block_window.append((now, domain))
            while self._ai_block_window and now - self._ai_block_window[0][0] > 60.0:
                self._ai_block_window.popleft()
            unique_recent = {dom for _t, dom in self._ai_block_window}
            if len(unique_recent) > self.max_ai_blocks_per_min:
                self._circuit_breaker_until = now + 300.0
                self._ai_block_window.clear()
                self._log(
                    "warn",
                    f"[KI-Circuit-Breaker] Mehr als {self.max_ai_blocks_per_min} neue KI-Blocks in 60 s – "
                    "schalte KI fuer 5 Min. in sicheren Audit-Modus (Blockliste bleibt aktiv).",
                )
                return True
            return False

    def optimize_qubo_sync(self) -> Tuple[List[int], float]:
        with self._lock:
            if self.benign_samples < 2 or self.malicious_samples < 2:
                return list(self.qubo_mask), self.qubo_energy
            c0_var = [self._c0_m2[i] / max(1, self.benign_samples - 1) for i in range(ML_NUM_FEATURES)]
            c1_var = [self._c1_m2[i] / max(1, self.malicious_samples - 1) for i in range(ML_NUM_FEATURES)]
            n_all = max(1, self.samples_learned - 1)
            stds = [math.sqrt(max(1e-6, self._all_cov_sum[i][i] / n_all)) for i in range(ML_NUM_FEATURES)]
            corr = [[0.0] * ML_NUM_FEATURES for _ in range(ML_NUM_FEATURES)]
            for i in range(ML_NUM_FEATURES):
                for j in range(ML_NUM_FEATURES):
                    if i == j:
                        corr[i][j] = 1.0
                    else:
                        cov_ij = self._all_cov_sum[i][j] / n_all
                        corr[i][j] = max(-1.0, min(1.0, cov_ij / max(1e-6, stds[i] * stds[j])))

            q_mat = self.qubo_solver.build_qubo_matrix(
                self._c0_mean, c0_var, self._c1_mean, c1_var, corr
            )

        best_mask, best_e = self.qubo_solver.solve_sqa(q_mat)
        with self._lock:
            self.qubo_mask = best_mask
            self.qubo_energy = best_e
            self._updates_since_qubo = 0
        self.save()
        return best_mask, best_e

    def trigger_async_qubo_optimization(self) -> None:
        with self._lock:
            if self._qubo_running:
                return
            self._qubo_running = True

        def _worker() -> None:
            try:
                mask, energy = self.optimize_qubo_sync()
                active_names = [ML_FEATURE_NAMES[i] for i, b in enumerate(mask) if b == 1]
                self._log(
                    "info",
                    f"[QiML-QUBO] Feature-Optimierung abgeschlossen: E={energy:.3f}, "
                    f"{len(active_names)}/{ML_NUM_FEATURES} Hauptmerkmale priorisiert.",
                )
            except Exception:
                pass
            finally:
                with self._lock:
                    self._qubo_running = False

        threading.Thread(target=_worker, daemon=True, name="EventHorizonQUBO").start()

    def reset(self) -> None:
        with self._lock:
            self._init_weights()
            self.bigrams = OnlineBigramLanguageModel()
            self.adwin = AdwinDriftDetector()
            self._circuit_breaker_until = 0.0
            self._recent_train_seen.clear()
        self.save()

    def save(self) -> None:
        if self.model_path is None:
            return
        try:
            with self._lock:
                payload = {
                    "version": EVENT_HORIZON_VERSION,
                    "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
                    "weights": [round(w, 6) for w in self.weights],
                    "bias": round(self.bias, 6),
                    "kernel_weights": [round(w, 6) for w in self.kernel_weights],
                    "qubo_mask": list(self.qubo_mask),
                    "qubo_energy": round(self.qubo_energy, 5),
                    "samples_learned": self.samples_learned,
                    "benign_samples": self.benign_samples,
                    "malicious_samples": self.malicious_samples,
                    "user_feedback_count": self.user_feedback_count,
                    "drift_count": self.adwin.drift_count,
                    "c0_mean": [round(v, 6) for v in self._c0_mean],
                    "c0_m2": [round(v, 6) for v in self._c0_m2],
                    "c1_mean": [round(v, 6) for v in self._c1_mean],
                    "c1_m2": [round(v, 6) for v in self._c1_m2],
                    "all_mean": [round(v, 6) for v in self._all_mean],
                    "bigrams": self.bigrams.to_dict(),
                }
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.model_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
            tmp.replace(self.model_path)
        except Exception:
            pass

    def load(self) -> None:
        if self.model_path is None or not self.model_path.exists():
            return
        try:
            data = json.loads(self.model_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                return
            with self._lock:
                w = data.get("weights")
                if isinstance(w, list) and len(w) == ML_NUM_FEATURES:
                    self.weights = [float(v) for v in w]
                if "bias" in data:
                    self.bias = float(data["bias"])
                kw = data.get("kernel_weights")
                if isinstance(kw, list) and len(kw) == QIML_KERNEL_DIM:
                    self.kernel_weights = [float(v) for v in kw]
                qm = data.get("qubo_mask")
                if isinstance(qm, list) and len(qm) == ML_NUM_FEATURES:
                    self.qubo_mask = [1 if int(v) else 0 for v in qm]
                self.qubo_energy = float(data.get("qubo_energy", 0.0))
                self.samples_learned = int(data.get("samples_learned", 0))
                self.benign_samples = int(data.get("benign_samples", 0))
                self.malicious_samples = int(data.get("malicious_samples", 0))
                self.user_feedback_count = int(data.get("user_feedback_count", 0))
                self.adwin.drift_count = int(data.get("drift_count", 0))
                for attr, key in (
                    ("_c0_mean", "c0_mean"),
                    ("_c0_m2", "c0_m2"),
                    ("_c1_mean", "c1_mean"),
                    ("_c1_m2", "c1_m2"),
                    ("_all_mean", "all_mean"),
                ):
                    arr = data.get(key)
                    if isinstance(arr, list) and len(arr) == ML_NUM_FEATURES:
                        setattr(self, attr, [float(v) for v in arr])
                if isinstance(data.get("bigrams"), dict):
                    self.bigrams.load_dict(data["bigrams"])
        except Exception:
            pass


class LocalAiDomainAnalyzer:
    def __init__(
        self,
        model_path: Optional[Path] = None,
        log_fn: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.beaconing = BeaconingDetector()
        self.online_model = SelfLearningOnlineModel(model_path=model_path, log_fn=log_fn)
        self._burst_lock = threading.Lock()
        self._burst_window: Dict[str, Deque[float]] = {}

    @staticmethod
    def _extract_primary_label(domain: str) -> Tuple[str, str]:
        labels = [p for p in normalize_domain(domain).split(".") if p]
        if len(labels) <= 1:
            return (labels[0] if labels else ""), ""
        sld = labels[-2]
        sub = ".".join(labels[:-2]) if len(labels) > 2 else ""
        return sld, sub

    def _compute_burst_signal(self, domain: str, qtype: int, record_query: bool) -> float:
        sig = 0.0
        if qtype in (10, 16, 255):
            sig += 0.45
        if record_query:
            sld, _sub = self._extract_primary_label(domain)
            now = time.monotonic()
            with self._burst_lock:
                dq = self._burst_window.setdefault(sld, collections.deque(maxlen=40))
                dq.append(now)
                while dq and now - dq[0] > 15.0:
                    dq.popleft()
                if len(dq) >= 15:
                    sig += 0.55
                elif len(dq) >= 8:
                    sig += 0.25
                if len(self._burst_window) > 1024:
                    self._burst_window.pop(next(iter(self._burst_window)))
        return min(1.0, sig)

    def extract_feature_vector(
        self,
        domain: str,
        qtype: int = 1,
        record_query: bool = False,
        now_ts: Optional[float] = None,
    ) -> Tuple[List[float], Dict[str, Any]]:
        d = normalize_domain(domain)
        sld, _sub = self._extract_primary_label(d)
        labels = [p for p in d.split(".") if p]

        candidate_labels = [lbl for lbl in labels[:-1] if len(lbl) >= 10]
        entropies = [shannon_entropy(lbl) for lbl in candidate_labels]
        max_entropy = max(entropies) if entropies else shannon_entropy(sld)
        longest_lbl = max((len(lbl) for lbl in labels[:-1]), default=len(sld))

        entropy_norm = min(1.0, max_entropy / 5.17)
        label_len_norm = min(1.0, longest_lbl / 32.0)

        alnum_sld = re.sub(r"[^a-z0-9]", "", sld)
        digit_ratio = 0.0
        vowel_ratio = 0.35
        vowel_deficit = 0.0
        if len(alnum_sld) >= 6:
            digits = sum(1 for c in alnum_sld if c.isdigit())
            vowels = sum(1 for c in alnum_sld if c in "aeiouy")
            digit_ratio = digits / float(len(alnum_sld))
            vowel_ratio = vowels / float(len(alnum_sld))
            vowel_deficit = max(0.0, min(1.0, (0.30 - vowel_ratio) / 0.30))

        target_for_bg = max(labels[:-1], key=len) if len(labels) > 1 else sld
        bigram_surp = self.online_model.bigrams.surprisal_score(target_for_bg)

        strong_hits = _LEXICAL_STRONG_RE.findall(d)
        medium_hits = _LEXICAL_MEDIUM_RE.findall(d)
        lexical_sig = 0.0
        if strong_hits:
            lexical_sig = min(1.0, 0.70 + 0.15 * (len(set(h.lower() for h in strong_hits)) - 1))
        elif medium_hits:
            lexical_sig = min(0.65, 0.35 + 0.12 * (len(set(h.lower() for h in medium_hits)) - 1))

        tunnel_depth_len = 0.0
        if len(labels) >= 5:
            tunnel_depth_len += 0.50
        elif len(labels) == 4:
            tunnel_depth_len += 0.20
        if len(d) >= 55:
            tunnel_depth_len += 0.50
        elif len(d) >= 40:
            tunnel_depth_len += 0.20
        tunnel_depth_len = min(1.0, tunnel_depth_len)

        is_punycode = any(lbl.startswith("xn--") for lbl in labels)
        is_typosquatting = False
        typo_brand = ""
        typo_dist = 0
        if len(sld) >= 5 and sld not in PROTECTED_TYPOSQUAT_TARGETS:
            for brand in PROTECTED_TYPOSQUAT_TARGETS:
                if abs(len(sld) - len(brand)) <= 2:
                    dist = levenshtein_distance(sld, brand)
                    if 1 <= dist <= 2 and sld != brand:
                        is_typosquatting = True
                        typo_brand = brand
                        typo_dist = dist
                        break

        phish_sig = 0.0
        if is_punycode:
            phish_sig += 0.50
        if is_typosquatting:
            phish_sig += 0.85 if typo_dist == 1 else 0.50
        phish_sig = min(1.0, phish_sig)

        is_beaconing = False
        mean_iv: Optional[float] = None
        if record_query:
            is_beaconing, mean_iv = self.beaconing.record_and_check(d, now_ts=now_ts)
        beacon_sig = 1.0 if is_beaconing else 0.0

        qtype_burst_sig = self._compute_burst_signal(d, qtype=qtype, record_query=record_query)

        vec = [
            round(entropy_norm, 4),
            round(label_len_norm, 4),
            round(digit_ratio, 4),
            round(vowel_deficit, 4),
            round(bigram_surp, 4),
            round(lexical_sig, 4),
            round(tunnel_depth_len, 4),
            round(phish_sig, 4),
            round(beacon_sig, 4),
            round(qtype_burst_sig, 4),
        ]
        meta = {
            "sld": sld,
            "labels": labels,
            "max_entropy": max_entropy,
            "longest_lbl": longest_lbl,
            "alnum_sld_len": len(alnum_sld),
            "digit_ratio": digit_ratio,
            "vowel_ratio": vowel_ratio,
            "bigram_surprisal": bigram_surp,
            "strong_hits": strong_hits,
            "medium_hits": medium_hits,
            "is_punycode": is_punycode,
            "is_typosquatting": is_typosquatting,
            "typo_brand": typo_brand,
            "typo_dist": typo_dist,
            "is_beaconing": is_beaconing,
            "mean_iv": mean_iv,
            "qtype_burst_sig": qtype_burst_sig,
        }
        return vec, meta

    def analyze(
        self,
        domain: str,
        record_query: bool = True,
        now_ts: Optional[float] = None,
        qtype: int = 1,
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

        vec, meta = self.extract_feature_vector(d, qtype=qtype, record_query=record_query, now_ts=now_ts)
        max_entropy = float(meta["max_entropy"])
        longest_lbl = int(meta["longest_lbl"])
        labels = meta["labels"]
        h_score = 0.0
        features: List[str] = []
        category = "Unauffällig"

        if max_entropy >= 3.85 and longest_lbl >= 16:
            h_score += 0.58
            category = "DGA-/Malware-Verdacht"
            features.append(f"Sehr hohe Shannon-Entropie ({max_entropy:.2f} Bit, Länge {longest_lbl})")
        elif max_entropy >= 3.55 and longest_lbl >= 14:
            h_score += 0.34
            category = "Hohe Entropie / Tracking-Hash"
            features.append(f"Erhöhte Shannon-Entropie ({max_entropy:.2f} Bit, Länge {longest_lbl})")

        if meta["alnum_sld_len"] >= 12:
            if meta["digit_ratio"] >= 0.30:
                h_score += 0.28
                features.append(f"Hoher Ziffernanteil in Hauptdomain ({int(meta['digit_ratio'] * 100)} %)")
                if category == "Unauffällig":
                    category = "DGA-/Automatisierungs-Verdacht"
            if meta["vowel_ratio"] <= 0.14:
                h_score += 0.25
                features.append(f"Unnatürlich wenig Vokale ({int(meta['vowel_ratio'] * 100)} % — DGA-Indikator)")
                if category == "Unauffällig":
                    category = "DGA-/Malware-Verdacht"

        bg_surp = float(meta["bigram_surprisal"])
        if bg_surp >= 0.80 and longest_lbl >= 14:
            h_score += 0.18
            features.append(f"Unnatürliche Zeichenfolge (Bigramm-Surprisal {bg_surp:.2f})")
            if category == "Unauffällig":
                category = "DNS-Tunneling / DGA-Verdacht"

        if qtype in (10, 16, 255) and longest_lbl >= 18:
            h_score += 0.28
            category = "DNS-Tunneling-Verdacht (TXT/NULL)"
            features.append(f"Verdächtiger Record-Typ ({QTYPE_NAMES.get(qtype, str(qtype))}) mit langem Label")

        if meta["strong_hits"]:
            uniq_strong = sorted({h.lower() for h in meta["strong_hits"]})
            h_score += 0.45 + min(0.25, 0.12 * (len(uniq_strong) - 1))
            category = "Tracker / Telemetrie (KI-Muster)"
            features.append(f"Starke Tracker-Schlüsselwörter: {', '.join(uniq_strong[:4])}")
        elif meta["medium_hits"]:
            uniq_med = sorted({h.lower() for h in meta["medium_hits"]})
            h_score += 0.22 + min(0.18, 0.08 * (len(uniq_med) - 1))
            if category == "Unauffällig":
                category = "Verdächtige Subdomain-Struktur"
            features.append(f"Tracker-Indikatoren: {', '.join(uniq_med[:4])}")

        if len(labels) >= 5:
            h_score += 0.20
            features.append(f"Tiefe Subdomain-Kette ({len(labels)} Ebenen)")
        if len(d) >= 55:
            h_score += 0.18
            features.append(f"Überlange Domain ({len(d)} Zeichen)")

        if meta["is_punycode"]:
            h_score += 0.35
            category = "Punycode / Homograph-Verdacht"
            features.append("Punycode-Label (xn--) erkannt (mögliche Zeichen-Nachahmung)")

        if meta["is_typosquatting"]:
            dist = int(meta["typo_dist"])
            h_score += 0.68 if dist == 1 else 0.35
            category = "Phishing / Typo-Squatting-Verdacht"
            features.append(
                f"Ähnlichkeit zu geschützter Marke '{meta['typo_brand']}' (Levenshtein-Distanz {dist})"
            )

        if meta["is_beaconing"] and meta["mean_iv"] is not None:
            h_score += 0.35
            if category == "Unauffällig":
                category = "Periodisches Beaconing / Hintergrund-Telemetrie"
            features.append(f"Maschinell regelmäßiges Beaconing erkannt (alle ~{meta['mean_iv']:.0f} s)")

        h_score = round(min(1.0, max(0.0, h_score)), 2)

        ml_score, _lin_score, q_score = self.online_model.predict(vec)
        final_score = self.online_model.blend_with_heuristic(h_score, ml_score)

        drift_detected = False
        if record_query:
            drift_detected = self.online_model.check_drift(final_score)

        if self.online_model.samples_learned > 0:
            features.append(
                f"Selbstlernendes Modell ({self.online_model.samples_learned} Samples): "
                f"ML={ml_score:.2f} | QiML-Kernel={q_score:.2f}"
            )

        if final_score >= 0.90:
            action = "BLOCK"
        elif final_score >= 0.60:
            action = "AUDIT"
        else:
            action = "ALLOW"

        if not features:
            features.append(f"Keine Auffälligkeiten (Entropie {max_entropy:.2f} Bit)")

        return AiAnalysisResult(
            domain=d,
            score=final_score,
            entropy=max_entropy,
            category=category,
            recommended_action=action,
            features=features,
            is_beaconing=bool(meta["is_beaconing"]),
            is_typosquatting=bool(meta["is_typosquatting"]),
            is_punycode=bool(meta["is_punycode"]),
            heuristic_score=h_score,
            online_ml_score=ml_score,
            qiml_kernel_score=q_score,
            bigram_surprisal=bg_surp,
            drift_detected=drift_detected,
            model_samples=self.online_model.samples_learned,
            feature_vector=vec,
        )

    def learn_from_feedback(
        self,
        domain: str,
        is_malicious: bool,
        explicit_feedback: bool = True,
        qtype: int = 1,
        heuristic_score: Optional[float] = None,
    ) -> bool:
        d = normalize_domain(domain)
        if not d or is_local_or_lan_domain(d):
            return False
        vec, _meta = self.extract_feature_vector(d, qtype=qtype, record_query=False)
        h_sc = heuristic_score if heuristic_score is not None else (1.0 if is_malicious else 0.0)
        return self.online_model.learn_sample(
            domain=d,
            x=vec,
            is_malicious=is_malicious,
            explicit_feedback=explicit_feedback,
            heuristic_score=h_sc,
        )


# ==============================================================================
# RFC 1035 / RFC 8914 DNS-WIRE-PROTOCOL PARSER & BUILDER (STDLIB-ONLY)
# ==============================================================================

QTYPE_NAMES: Dict[int, str] = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 10: "NULL", 12: "PTR",
    15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 64: "SVCB", 65: "HTTPS", 255: "ANY",
}


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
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
    header = struct.pack("!HHHHHH", tx_id & 0xFFFF, 0x0100, 1, 0, 0, 0)
    qname_bytes = b""
    for lbl in normalize_domain(domain).split("."):
        enc = lbl.encode("ascii", errors="ignore")[:63]
        qname_bytes += bytes([len(enc)]) + enc
    qname_bytes += b"\x00"
    question = qname_bytes + struct.pack("!HH", qtype, 1)
    return header + question


def extract_cname_targets(response_packet: bytes) -> List[str]:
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
        if rtype == 5:
            target, _ = _decode_dns_name(response_packet, pos)
            norm = normalize_domain(target)
            if norm and norm not in cnames:
                cnames.append(norm)
        pos += rdlength
    return cnames


def _build_ede_opt_record(ede_code: int, ede_text: str) -> bytes:
    text_bytes = ede_text.encode("utf-8", errors="ignore")[:96]
    opt_data = struct.pack("!H", ede_code) + text_bytes
    rdata = struct.pack("!HH", 15, len(opt_data)) + opt_data
    return b"\x00" + struct.pack("!HHIH", 41, 1232, 0, len(rdata)) + rdata


def build_blackhole_response(
    query_packet: bytes,
    use_nxdomain: bool = False,
    ede_code: int = EDE_CODE_FILTERED,
    ede_text: str = "Event Horizon DNS-Blackhole",
) -> bytes:
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, qtype, qclass, q_end = parsed
    question_section = query_packet[12:q_end]
    rd_bit = req_flags & 0x0100
    opt_rr = _build_ede_opt_record(ede_code, ede_text)

    if use_nxdomain:
        resp_flags = 0x8083 | rd_bit
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 1)
        return header + question_section + opt_rr

    resp_flags = 0x8080 | rd_bit
    if qtype == 1:
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, 60, 4) + b"\x00\x00\x00\x00"
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 1)
        return header + question_section + answer + opt_rr
    if qtype == 28:
        answer = struct.pack("!HHHIH", 0xC00C, 28, qclass, 60, 16) + (b"\x00" * 16)
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 1)
        return header + question_section + answer + opt_rr

    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 1)
    return header + question_section + opt_rr


def build_servfail_response(query_packet: bytes) -> bytes:
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, _qtype, _qclass, q_end = parsed
    resp_flags = 0x8082 | (req_flags & 0x0100)
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + query_packet[12:q_end]


# ==============================================================================
# VERSCHLÜSSELTER UPSTREAM-RESOLVER (DoH RFC 8484 + WIREGUARD TUNNEL-DNS)
# ==============================================================================

class EncryptedUpstreamResolver:
    def __init__(
        self,
        provider: UpstreamProvider = UpstreamProvider.QUAD9_DOH,
        wireguard_dns_ip: str = "",
        user_agent: str = f"Win11NetMaxAI-EventHorizon/{EVENT_HORIZON_VERSION}",
    ) -> None:
        self.provider = provider
        self.wireguard_dns_ip = wireguard_dns_ip.strip()
        self.user_agent = user_agent
        self._ssl_ctx = ssl.create_default_context()

    def resolve(self, query_packet: bytes) -> Optional[bytes]:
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
        names = [n.strip() for n in adapter_names if n and n.strip()]
        if not names:
            return False, "Kein Ziel-Netzwerkadapter für DNS-Umleitung angegeben."
        if os.name != "nt" or self._run_ps is None:
            self._write_backup_file({n: [] for n in names}, active=True)
            return True, f"DNS-Backup angelegt ({', '.join(names)})."

        with self._lock:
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
        self.model_path = state_dir / "event_horizon_ai_model.json"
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

        self._port_conflict_reason: str = ""
        self._port_conflict_last_logged: str = ""
        self._maintenance_depth: int = 0
        self._maintenance_reason: str = ""

        self.blocklist = ReversedDomainTrie()
        self.whitelist = ReversedDomainTrie()
        self.custom_whitelist: Set[str] = set()
        self.custom_blacklist: Set[str] = set()
        self._retry_tracker: Dict[str, Deque[float]] = {}

        self.ai = LocalAiDomainAnalyzer(model_path=self.model_path, log_fn=self._log)
        self.upstream = upstream_resolver or EncryptedUpstreamResolver(UpstreamProvider.QUAD9_DOH)
        self.recovery = WindowsDnsRecoveryManager(
            backup_path=self.backup_path,
            run_ps_fn=run_ps_fn,
            ps_quote_fn=ps_quote_fn,
        )

        self._total_queries = 0
        self._swallowed_total = 0
        self._ai_threats = 0
        self._cname_blocked = 0
        self._allowed_total = 0
        self._latency_sum_ms = 0.0
        self.recent_events: Deque[DnsEventRecord] = collections.deque(maxlen=250)

        self._wg_tunnel_name = ""
        self._wg_tunnel_dns = ""
        self._wg_was_active = False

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

    def recover_from_previous_crash_if_needed(self) -> Tuple[bool, str]:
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

    def rescue_domain(self, domain: str) -> Tuple[bool, str]:
        d = normalize_domain(domain)
        if not d:
            return False, "Ungültige Domain."
        with self._lock:
            self.custom_blacklist.discard(d)
            self.blocklist.remove(d)
            self.custom_whitelist.add(d)
            self.whitelist.add(d)
            self._save_persisted_state()
        self.ai.learn_from_feedback(d, is_malicious=False, explicit_feedback=True)
        self._log(
            "ok",
            f"Domain '{d}' aus dem Schwarzen Loch gerettet (Whitelist + Online-KI-Feedback #{self.ai.online_model.user_feedback_count}).",
        )
        return True, f"'{d}' wurde auf die lokale Whitelist gesetzt (selbstlernende KI angepasst)."

    def block_domain(self, domain: str) -> Tuple[bool, str]:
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
        self.ai.learn_from_feedback(d, is_malicious=True, explicit_feedback=True)
        self._log(
            "ok",
            f"Domain '{d}' dauerhaft ins Event-Horizon-Blackhole aufgenommen (Online-KI trainiert, "
            f"Samples: {self.ai.online_model.samples_learned}).",
        )
        return True, f"'{d}' wird ab sofort ins Schwarze Loch (0.0.0.0) umgeleitet (KI trainiert)."

    def reset_ai_model(self) -> Tuple[bool, str]:
        self.ai.online_model.reset()
        self._log("warn", "Selbstlernendes Online-KI-Modell auf Werkskalibrierung zurückgesetzt.")
        return True, "KI-Modell auf Werkskalibrierung zurückgesetzt."

    def optimize_model_qubo(self) -> Tuple[List[int], float]:
        return self.ai.online_model.optimize_qubo_sync()

    def load_hosts_or_domain_file(self, file_path: Path) -> Tuple[bool, int, str]:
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

    def begin_maintenance(self, reason: str = "Geplante Netzwerkaenderung") -> None:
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
        self.begin_maintenance(reason)
        try:
            yield
        finally:
            self.end_maintenance()

    def sync_wireguard_state(self, tunnel_active: bool, tunnel_name: str = "", tunnel_dns: str = "") -> None:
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

    def evaluate_domain(
        self,
        domain: str,
        record_query: bool = False,
        qtype: int = 1,
    ) -> Tuple[str, str, str, AiAnalysisResult]:
        d = normalize_domain(domain)
        mode = self._effective_mode()

        if is_local_or_lan_domain(d):
            ai_res = AiAnalysisResult(d, 0.0, 0.0, "Lokales Netzwerk", "ALLOW", ["Lokale LAN-/Router-Adresse"])
            return "ALLOWED", "local", "Lokale Adresse (LAN/Split-Tunnel-Schutz)", ai_res

        if mode == BlackholeMode.KILL_SWITCH:
            ai_res = AiAnalysisResult(d, 1.0, shannon_entropy(d), "Notfall-Kill-Switch", "BLOCK", ["Kill-Switch aktiv"])
            return "KILL-SWITCH", "kill_switch", "Notfall-Kill-Switch aktiv (alle externen Domains blockiert)", ai_res

        if mode == BlackholeMode.PAUSED:
            ai_res = AiAnalysisResult(d, 0.0, shannon_entropy(d), "Pausiert", "ALLOW", ["Filter temporär pausiert"])
            return "ALLOWED", "paused", "Event Horizon temporär pausiert", ai_res

        wl_hit = self.whitelist.match(d)
        if wl_hit:
            ai_res = AiAnalysisResult(
                d, 0.0, shannon_entropy(d), "Geschützte Whitelist", "ALLOW", [f"Whitelist-Regel: {wl_hit}"]
            )
            return "ALLOWED", "whitelist", f"Zero-Breakage-Whitelist ({wl_hit})", ai_res

        bl_hit = self.blocklist.match(d)
        if bl_hit:
            ai_res = AiAnalysisResult(
                d, 0.98, shannon_entropy(d), "Blockliste (Tracker / Werbung / Telemetrie)", "BLOCK",
                [f"Blocklist-Treffer: {bl_hit}"],
            )
            return "BLOCKED", "blocklist", f"Blockliste ({bl_hit})", ai_res

        ai_res = self.ai.analyze(d, record_query=record_query, qtype=qtype)
        breaker_open = self.ai.online_model.is_circuit_breaker_open()
        if ai_res.score >= 0.90:
            if breaker_open:
                return "AUDIT", "ai", f"KI-Circuit-Breaker aktiv (Safe-Audit, Score {ai_res.score:.2f})", ai_res
            return "KI-BLOCK", "ai", f"Selbstlernende KI ({ai_res.category}, Score {ai_res.score:.2f})", ai_res
        if ai_res.score >= 0.60:
            if mode == BlackholeMode.STRICT and not breaker_open:
                return "KI-BLOCK", "ai", f"Selbstlernende KI-Strikt ({ai_res.category}, Score {ai_res.score:.2f})", ai_res
            return "AUDIT", "ai", f"KI-Audit-Hinweis ({ai_res.category}, Score {ai_res.score:.2f} — Zero-Breakage erlaubt)", ai_res

        return "ALLOWED", "upstream", "Unauffällig (verschlüsselt aufgelöst)", ai_res

    def explain_domain(self, domain: str, event: Optional[DnsEventRecord] = None) -> DomainExplanation:
        d = normalize_domain(domain)
        action, source, reason, ai_res = self.evaluate_domain(d, record_query=False)
        if event is not None and event.domain == d:
            action = event.action
            source = event.source
            reason = event.reason

        om = self.ai.online_model
        active_qubo = sum(om.qubo_mask)
        ml_meta = (
            f"Online-KI: {om.samples_learned} Lernmuster ({om.user_feedback_count} Nutzer-Feedbacks) · "
            f"QiML-QUBO: {active_qubo}/{ML_NUM_FEATURES} Merkmale (E={om.qubo_energy:.2f}) · "
            f"ADWIN-Drifts: {om.adwin.drift_count}"
        )

        if source == "local":
            what = "Interne Heimnetz- oder Router-Adresse (z. B. FRITZ!Box, Drucker oder NAS)."
            why = "Wird durch den Split-Tunnel- & LAN-Schutz immer direkt durchgelassen."
            impact = "Bereits geschützt – keine Freigabe nötig."
        elif source == "whitelist":
            what = "Systemkritische oder manuell freigegebene Domain (Banking, Zertifikate, Update, Auth oder Nutzer-Whitelist)."
            why = f"Durch die Zero-Breakage-Whitelist geschützt ({reason}). {ml_meta}."
            impact = "Bereits erlaubt."
        elif source == "cname":
            chain_txt = " -> ".join(event.cname_chain) if event and event.cname_chain else "verstecktes Tracker-Ziel"
            what = "Versteckter First-Party-Tracker (CNAME-Cloaking)."
            why = f"Die Domain tarnt sich als reguläre Subdomain, verweist per DNS-CNAME jedoch auf einen bekannten Tracker ({chain_txt})."
            impact = "Bei Freigabe wird wieder nutzerbezogenes Tracking über diese Subdomain ermöglicht; die Hauptseite funktioniert in der Regel ohne sie."
        elif source == "blocklist":
            what = "Bekannter Werbe-, Tracking- oder Telemetrie-Endpunkt."
            why = f"Direkter Treffer im lokalen High-Speed-Domain-Trie ({reason}). {ml_meta}."
            impact = "Bei Freigabe werden Werbung oder Nutzungs-Tracking wieder geladen (und die KI passt ihre Gewichte entsprechend an)."
        elif source == "ai":
            what = f"Von der lokalen selbstlernenden KI eingestuft als: {ai_res.category}."
            why = (
                f"KI-Risikoscore {ai_res.score:.2f} (Heuristik {ai_res.heuristic_score:.2f} · "
                f"Online-ML {ai_res.online_ml_score:.2f} · QiML-Kernel {ai_res.qiml_kernel_score:.2f} · "
                f"Entropie {ai_res.entropy:.2f} Bit). "
                f"Merkmale: {'; '.join(ai_res.features)}. [{ml_meta}]"
            )
            impact = (
                "Bei Verdacht auf DGA-Malware oder Typo-Squatting NICHT freigeben! "
                "Bei einem Fehlalarm trainiert ein Klick auf 'Retten (Whitelist)' die KI sofort um."
            )
        elif source == "kill_switch":
            what = "Externe Domain während aktivem Notfall-Kill-Switch."
            why = "Der Kill-Switch blockiert alle externen Domains, um Datenlecks ohne aktiven VPN-Tunnel zu verhindern."
            impact = "Deaktiviere den Kill-Switch oder verbinde WireGuard neu, um normalen Internetzugang wiederherzustellen."
        else:
            what = "Reguläre, unauffällige Internet-Domain."
            why = (
                f"Keine Blocklisten- oder KI-Auffälligkeiten (KI-Risikoscore {ai_res.score:.2f}, "
                f"Online-ML {ai_res.online_ml_score:.2f}, Entropie {ai_res.entropy:.2f} Bit). [{ml_meta}]"
            )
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
        t0 = time.perf_counter()
        parsed = parse_dns_query(query_packet)
        if not parsed:
            return b""
        _tx, _flags, qname, qtype, _qclass, _qend = parsed
        qtype_str = QTYPE_NAMES.get(qtype, str(qtype))

        action, source, reason, ai_res = self.evaluate_domain(qname, record_query=True, qtype=qtype)
        cname_chain: List[str] = []

        if action == "KI-BLOCK":
            if self.ai.online_model.record_ai_block_and_check_breaker(qname):
                action = "AUDIT"
                reason = f"KI-Circuit-Breaker aktiv -> Safe-Audit (Score {ai_res.score:.2f})"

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
                self.ai.learn_from_feedback(
                    qname,
                    is_malicious=True,
                    explicit_feedback=False,
                    qtype=qtype,
                    heuristic_score=ai_res.heuristic_score,
                )
            elif action == "BLOCKED":
                self.ai.learn_from_feedback(
                    qname,
                    is_malicious=True,
                    explicit_feedback=False,
                    qtype=qtype,
                    heuristic_score=0.98,
                )
        else:
            upstream_resp = self.upstream.resolve(query_packet)
            if upstream_resp is None:
                response = build_servfail_response(query_packet)
            else:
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
                    self.ai.learn_from_feedback(
                        qname,
                        is_malicious=True,
                        explicit_feedback=False,
                        qtype=qtype,
                        heuristic_score=0.95,
                    )
                else:
                    response = upstream_resp
                    if source in ("whitelist", "upstream") and ai_res.heuristic_score <= 0.18:
                        self.ai.learn_from_feedback(
                            qname,
                            is_malicious=False,
                            explicit_feedback=False,
                            qtype=qtype,
                            heuristic_score=ai_res.heuristic_score,
                        )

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

    def _enter_port_conflict_failsafe(self, detail: str) -> Tuple[bool, str]:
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
            f"Event Horizon Self-Learning AI DNS-Blackhole aktiv auf {self.bind_host}:{self.bind_port} "
            f"(Modus: {MODE_LABELS[self.mode]}, Upstream: {UPSTREAM_LABELS[self.upstream.provider]}, "
            f"KI-Samples: {self.ai.online_model.samples_learned}){adapter_note}",
        )
        return True, f"Event Horizon aktiv auf {self.bind_host}:{self.bind_port}{adapter_note}"

    def stop(self, restore_dns: bool = True) -> Tuple[bool, str]:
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

        self.ai.online_model.save()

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
        om = self.ai.online_model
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
                ml_samples_learned=om.samples_learned,
                ml_user_feedback=om.user_feedback_count,
                ml_drift_events=om.adwin.drift_count,
                qubo_energy=om.qubo_energy,
                qubo_active_features=sum(om.qubo_mask),
                ai_circuit_breaker_open=om.is_circuit_breaker_open(),
            )


def run_self_test() -> int:
    print(f"=== Event Horizon Self-Learning AI Selbsttest (v{EVENT_HORIZON_VERSION}) ===")
    with tempfile.TemporaryDirectory() as tmp:
        svc = EventHorizonDnsService(state_dir=Path(tmp))

        act_dga, src_dga, _, ai_dga = svc.evaluate_domain("x9q4m8k2p7z1w5v3b8n6r4t2.xyz")
        assert act_dga == "KI-BLOCK" and src_dga == "ai" and ai_dga.score >= 0.90, f"DGA Fail: {ai_dga}"
        act_typo, _, _, ai_typo = svc.evaluate_domain("paypa1.com")
        assert act_typo == "AUDIT" and 0.60 <= ai_typo.score < 0.90, f"Typo Fail: {ai_typo}"
        print(f"[OK] Kaltstart-Check: DGA={ai_dga.score:.2f} (KI-BLOCK), Typosquat={ai_typo.score:.2f} (AUDIT)")

        test_mal = "telemetry-x8k2-collector.example-ad.org"
        score_before = svc.ai.analyze(test_mal, record_query=False).score
        for idx in range(6):
            svc.block_domain(f"telemetry-x{idx}k9-collector.example-ad.org")
            svc.rescue_domain(f"docs-release-{idx}.mein-projekt.de")
        score_after = svc.ai.analyze("telemetry-x9k5-collector.example-ad.org", record_query=False).score
        assert svc.ai.online_model.samples_learned >= 12
        assert score_after >= score_before, f"Online-Lernen hat Score nicht erhoeht: {score_before} -> {score_after}"
        print(
            f"[OK] Online-Feedback-Lernen: Samples={svc.ai.online_model.samples_learned}, "
            f"Score={score_before:.2f} -> {score_after:.2f}"
        )

        before_n = svc.ai.online_model.samples_learned
        trained_gray = svc.ai.learn_from_feedback(
            "ambiguous-gray-zone.example", is_malicious=False, explicit_feedback=False, heuristic_score=0.55
        )
        assert not trained_gray and svc.ai.online_model.samples_learned == before_n
        print("[OK] Anti-Poisoning-Gate: Grauzonen-Update blockiert.")

        mask, energy = svc.optimize_model_qubo()
        assert len(mask) == ML_NUM_FEATURES and sum(mask) >= 4
        print(f"[OK] QiML-QUBO (SQA): E={energy:.4f}, aktive Merkmale={sum(mask)}/{ML_NUM_FEATURES}")

        drifted = False
        for _ in range(30):
            svc.ai.online_model.adwin.update(0.05)
        for _ in range(30):
            if svc.ai.online_model.adwin.update(0.92):
                drifted = True
                break
        assert drifted, "ADWIN hat simulierten Drift nicht erkannt!"
        print(f"[OK] ADWIN-Concept-Drift erkannt (Drift-Zaehler={svc.ai.online_model.adwin.drift_count}).")

        svc.ai.online_model.save()
        svc2 = EventHorizonDnsService(state_dir=Path(tmp))
        assert svc2.ai.online_model.samples_learned == svc.ai.online_model.samples_learned
        assert svc2.ai.online_model.user_feedback_count == svc.ai.online_model.user_feedback_count
        print("[OK] Modell-Persistenz (event_horizon_ai_model.json) verifiziert.")

    print("=== ALLE SELBSTTESTS BESTANDEN ===")
    return 0


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Event Horizon Self-Learning AI DNS-Blackhole")
    parser.add_argument("--selftest", action="store_true", help="Fuehrt den lokalen Online-ML-/QiML-Selbsttest aus.")
    args = parser.parse_args()
    if args.selftest:
        raise SystemExit(run_self_test())
    print(f"Event Horizon v{EVENT_HORIZON_VERSION} bereit. Starte mit --selftest fuer den Funktionscheck.")
```

---

### TEIL 2: GEZIELTE UI-INTEGRATION & ISOLATION IN `win11_suite/netmax_wireguard_app.py`

Übernimm `win11_suite/netmax_wireguard_app.py` in das neue Repo, wende die Isolations-Konstanten aus Teil 0 an (`Win11NetMaxAI`, neuer Mutex/Task/Firewall-Name/Titel/Version `2.4.0`) und ergänze den bestehenden Tab `Event Horizon DNS` (`_build_tab_event_horizon` und `_update_event_horizon_ui`) minimal-invasiv um die Steuerung und Live-Telemetrie der selbstlernenden Online-KI:

1. **Zusätzliche KPI-Zeile in `kpi_card` (Row 2, 2 Spalten):**
   - `self.lbl_eh_kpi_ml` -> Titel: `SELBSTLERNENDE KI (SAMPLES / FEEDBACK)` -> zeigt `"{stats.ml_samples_learned} Samples | {stats.ml_user_feedback} Feedback"` (bzw. `C_WARN`/`C_DANGER` mit `CIRCUIT-BREAKER` falls `stats.ai_circuit_breaker_open` True ist).
   - `self.lbl_eh_kpi_qubo` -> Titel: `QIML-QUBO / ADWIN-DRIFT` -> zeigt `"{stats.qubo_active_features}/10 Merkmale (E={stats.qubo_energy:.2f}) | {stats.ml_drift_events} Drifts"`.
2. **Zwei kompakte KI-Steuerbuttons in `ai_card` (direkt unter den Buttons `Retten` / `Blockieren`):**
   - `QUBO-Merkmale jetzt optimieren` -> ruft asynchron (`self._run_async`) `self.engine.event_horizon.optimize_model_qubo()` auf, loggt das Ergebnis und aktualisiert `self.lbl_eh_explanation` + `_update_event_horizon_ui()`.
   - `KI-Modell zurücksetzen` -> fragt per `messagebox.askyesno` nach und ruft `self.engine.event_horizon.reset_ai_model()` auf.
3. **Build- & Release-Skripte im neuen Repo konsistent auf `Win11_NetMax_AI_Pro` / `v2.4.0` anpassen:**
   - `win11_suite/1_KLICK_BUILD_EXE.bat`, `win11_suite/Start_Direct_Admin.bat`, `win11_suite/generate_release_artifacts.py`, `win11_suite/version_info.txt`, `win11_suite/setup.iss`
   - `build-exe/BUILD_EXE.bat`, `build-exe/build_exe.ps1`, `build-exe/app.manifest`, `build-exe/setup.iss`

---

### TEIL 3: ERWEITERTE TESTSUITE (`win11_suite/tests/test_event_horizon_dns.py`)

Behalte ALLE bestehenden Tests 100 % grün und ergänze eine neue Testklasse `TestSelfLearningOnlineAiAndQiML(unittest.TestCase)` mit folgenden verpflichtenden Tests:
1. `test_online_learning_from_explicit_rescue_and_block_feedback`: Explizite `block_domain`-Aufrufe erhöhen den Score ähnlicher Bedrohungs-Domains; `rescue_domain` trainiert gegen Fehlalarme (`user_feedback_count` & `samples_learned` steigen).
2. `test_anti_poisoning_gate_blocks_ambiguous_auto_updates`: Automatische Updates (`explicit_feedback=False`) im Grauzonen-Bereich (`0.22 < heuristic_score < 0.85`) werden strikt abgelehnt.
3. `test_qubo_matrix_symmetry_and_sqa_min_features`: `Q[i][j] == Q[j][i]` und `solve_sqa` liefert immer `>= 4` aktive Merkmale sowie eine gültige, endliche Energie.
4. `test_adwin_detects_synthetic_concept_drift`: Abrupter Shift im Score-Stream (`0.05` -> `0.92`) löst `drift_count >= 1` aus.
5. `test_circuit_breaker_switches_to_safe_audit_on_block_storm`: Nach `> max_ai_blocks_per_min` eindeutigen KI-Blocks binnen 60 s gilt `is_circuit_breaker_open() == True` und die nächste hochbewertete KI-Domain fällt sicher auf `AUDIT` (statische Blockliste bleibt aktiv).
6. `test_model_persistence_and_reset_roundtrip`: Speichern/Laden von `event_horizon_ai_model.json` über Neustart + vollständiges Zurücksetzen via `reset_ai_model()`.
7. `test_hot_path_latency_budget`: 200 `evaluate_domain`-Aufrufe im Durchschnitt unter `2.0 ms`.
8. `test_runtime_isolation_identifiers`: Verifiziert in `test_netmax_core.py`, dass `USER_DATA_DIR`, `MUTEX_NAME`, `TASK_NAME` und `FW_RULE_NAME` eindeutig von der Altversion (`Win11NetMaxPro`) getrennt sind.

---

### TEIL 4: VERBINDLICHE ABSCHLUSSPRÜFUNG & `SCIENTIFIC_AUDIT.md`

Führe vor Abschluss im neuen Repo-Ordner alle Checks aus und erzeuge `SCIENTIFIC_AUDIT.md`:
1. `python win11_suite/event_horizon_dns.py --selftest` (Exit-Code 0)
2. `python -m unittest discover -s win11_suite/tests -v` (alle Tests in `test_netmax_core.py` UND `test_event_horizon_dns.py` grün)
3. Dokumentiere in `SCIENTIFIC_AUDIT.md`:
   - Exakte Funktionsweise des 10D-Feature-Vektors, Online-SGD, Bigramm-Surprisal, 16D-Random-Fourier-Kernel-Embeddings und QUBO-SQA-Solvers
   - Reale lokale Benchmark-Werte (Cold-Start vs. Trained Score, Hot-Path-Latenz in ms, Anti-Poisoning- & Circuit-Breaker-Verifikation)
   - Klare technische Grenzen (DNS-Ebene blockiert Namensauflösung; direkte IP-Verbindungen oder fremde DoH-Browser-Resolver ohne Egress-Policy liegen außerhalb von Port 53).

Gib zuerst die komplette Verzeichnisstruktur des **neuen** Repositories `win11-netmax-ai-edition/` aus, generiere alle Dateien vollständig und führe anschließend die Verifikation aus.

````

---

## Checkliste: Als neues GitHub-Repo hochladen (alte Version bleibt unberührt)

1. **Auf GitHub ein neues, leeres Repository anlegen:**
   - Name z. B.: `win11-netmax-ai-edition`
   - **Ohne** vorgefertigte `README.md`, `.gitignore` oder `LICENSE` erstellen (die bringt das neue Paket sauber mit).
   - Das alte Repository (`Win11 NetMax Pro`) bleibt komplett unberührt.

2. **Neuen lokalen Ordner trennen & prüfen (PowerShell im neuen Ordner `win11-netmax-ai-edition`):**
   ```powershell
   python win11_suite/event_horizon_dns.py --selftest
   python -m unittest discover -s win11_suite/tests -v
   ```

3. **Sauber als neues Repo initialisieren & pushen:**
   ```powershell
   git init
   git add .
   git status   # Kontrolle: keine .conf, .exe, .log oder user_config.json im Staging!
   git commit -m "Initial release v2.4.0: Win11 NetMax AI Edition (Self-Learning Online-ML + QiML-QUBO)"
   git branch -M main
   git remote add origin https://github.com/Tiktakticus/win11-netmax-ai-edition.git
   git push -u origin main
   ```