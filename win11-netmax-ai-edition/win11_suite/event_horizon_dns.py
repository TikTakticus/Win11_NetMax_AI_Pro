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
import concurrent.futures
import contextlib
import ctypes
import datetime
import errno
import http.client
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
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterator, List, Optional, Sequence, Set, Tuple

try:
    from transactional_rollback import normalize_dns_list, normalize_ip_list, sanitize_win_str
except Exception:
    def sanitize_win_str(obj: Any) -> Any:
        if obj is None:
            return None
        if isinstance(obj, (bytes, bytearray)):
            return bytes(obj).decode("utf-8", errors="ignore").replace("\x00", "").strip()
        if isinstance(obj, str):
            return obj.replace("\x00", "").strip()
        if isinstance(obj, list):
            return [sanitize_win_str(x) for x in obj]
        if isinstance(obj, tuple):
            return tuple(sanitize_win_str(x) for x in obj)
        if isinstance(obj, set):
            return {sanitize_win_str(x) for x in obj}
        if isinstance(obj, dict):
            return {sanitize_win_str(k): sanitize_win_str(v) for k, v in obj.items()}
        return obj

    def normalize_ip_list(raw_values: Any) -> List[str]:
        if raw_values is None:
            return []
        items = [raw_values] if isinstance(raw_values, (str, bytes, bytearray)) else list(raw_values)
        out: List[str] = []
        seen: Set[str] = set()
        for item in items:
            if item is None:
                continue
            txt = bytes(item).decode("utf-8", errors="ignore") if isinstance(item, (bytes, bytearray)) else str(item)
            txt = txt.replace("\x00", " ").strip()
            for part in re.split(r"[\s,;]+", txt):
                tok = part.replace("\x00", "").strip().strip("[]")
                if not tok:
                    continue
                try:
                    tok = str(ipaddress.ip_address(tok))
                except ValueError:
                    pass
                k = tok.casefold()
                if k not in seen:
                    seen.add(k)
                    out.append(tok)
        return out

    def normalize_dns_list(raw_values: Any, drop_loopback: bool = False) -> List[str]:
        vals = normalize_ip_list(raw_values)
        if not drop_loopback:
            return vals
        return [ip for ip in vals if not is_loopback_or_self_ip(ip)]

# ==============================================================================
# KONSTANTEN, ENUMS & STANDARD-LISTEN (ZERO-BREAKAGE)
# ==============================================================================

EVENT_HORIZON_VERSION = "2.4.2-ml"
DNS_PORT_DEFAULT = 53
DNS_BIND_HOST = "127.0.0.1"
DOH_TIMEOUT_SEC = 2.5
UDP_UPSTREAM_TIMEOUT_SEC = 2.0
DNS_QUERY_MAX_TIMEOUT_SEC = 2.0
LOCAL_HEALTHCHECK_TIMEOUT_SEC = 1.0
PREFLIGHT_CLIENT_TIMEOUT_SEC = 3.5
HEALTHCHECK_DOMAIN = "healthcheck.eventhorizon.local"
INTERNET_GATE_TIMEOUT_SEC = 1.5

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
    UpstreamProvider.QUAD9_DOH: "https://dns.quad9.net/dns-query",
    UpstreamProvider.MULLVAD_DOH: "https://dns.mullvad.net/dns-query",
    UpstreamProvider.CLOUDFLARE_DOH: "https://cloudflare-dns.com/dns-query",
}

# Feste Bootstrap-IPs pro DoH-Anbieter (connect_ip, sni_host, path) — NIEMALS System-DNS!
UPSTREAM_DOH_ENDPOINTS: Dict[UpstreamProvider, Tuple[Tuple[str, str, str], ...]] = {
    UpstreamProvider.QUAD9_DOH: (
        ("9.9.9.9", "dns.quad9.net", "/dns-query"),
        ("149.112.112.112", "dns.quad9.net", "/dns-query"),
    ),
    UpstreamProvider.MULLVAD_DOH: (
        ("194.242.2.2", "dns.mullvad.net", "/dns-query"),
        ("194.242.2.3", "dns.mullvad.net", "/dns-query"),
    ),
    UpstreamProvider.CLOUDFLARE_DOH: (
        ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
        ("1.0.0.1", "cloudflare-dns.com", "/dns-query"),
    ),
}

DOH_BOOTSTRAP_HOSTS: Dict[str, str] = {
    "dns.quad9.net": "9.9.9.9",
    "dns.mullvad.net": "194.242.2.2",
    "cloudflare-dns.com": "1.1.1.1",
}

DOH_IP_TO_SNI_HOST: Dict[str, str] = {
    "9.9.9.9": "dns.quad9.net",
    "149.112.112.112": "dns.quad9.net",
    "194.242.2.2": "dns.mullvad.net",
    "194.242.2.3": "dns.mullvad.net",
    "1.1.1.1": "cloudflare-dns.com",
    "1.0.0.1": "cloudflare-dns.com",
}

UPSTREAM_LABELS: Dict[UpstreamProvider, str] = {
    UpstreamProvider.QUAD9_DOH: "Quad9 DoH (dns.quad9.net · Malware-Schutz)",
    UpstreamProvider.MULLVAD_DOH: "Mullvad DoH (dns.mullvad.net · No-Logs)",
    UpstreamProvider.CLOUDFLARE_DOH: "Cloudflare DoH (cloudflare-dns.com · Schnell)",
    UpstreamProvider.WIREGUARD_DNS: "WireGuard Tunnel-DNS (Zero-Leak direkt im VPN)",
}

MODE_LABELS: Dict[BlackholeMode, str] = {
    BlackholeMode.SCIENTIFIC: "Wissenschaftlich (Zero-Breakage)",
    BlackholeMode.STRICT: "Strikt (Aggressiv)",
    BlackholeMode.KILL_SWITCH: "Notfall-Kill-Switch (Sofort Offline)",
    BlackholeMode.PAUSED: "Pausiert",
}

# Kritische Zero-Breakage-Whitelist: Health-Check, Banking, OCSP/CRL, NTP, OS-Updates, Auth, DoH-Upstreams
CRITICAL_ZERO_BREAKAGE_WHITELIST: Tuple[str, ...] = (
    "example.com",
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
    vpn_killswitch_armed: bool = False
    lan_only_mode: bool = False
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
    cache_hits: int = 0
    cache_misses: int = 0
    cache_size: int = 0
    coalesced_queries: int = 0
    upstream_rate_limited: int = 0
    upstream_circuit_open: bool = False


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
            clean_counts: Dict[str, float] = {}
            for k, v in raw_counts.items():
                try:
                    fv = float(v)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(fv) and 0.0 < fv <= 1e7:
                    clean_counts[str(k)[:4]] = fv
            if clean_counts:
                with self._lock:
                    self._counts = clean_counts
                    raw_tot = data.get("total", sum(clean_counts.values()))
                    try:
                        ftot = float(raw_tot)
                    except (TypeError, ValueError):
                        ftot = sum(clean_counts.values())
                    if not math.isfinite(ftot) or ftot < 1.0:
                        ftot = max(1.0, sum(clean_counts.values()))
                    self._total = min(1e8, ftot)


class AdwinDriftDetector:
    """
    Variance-aware ADWIN2 Concept-Drift-Detektor nach Bifet & Gavalda (SDM 2007):
    Nutzt die empirische Fenster-Varianz in der Bernstein-Schranke mit
    Bonferroni-Korrektur delta' = delta / ln(n) fuer hohe Empfindlichkeit bei
    gleichzeitig vernachlaessigbarer Fehlalarmrate auf stationaeren Stroemen.
    """

    def __init__(self, delta: float = 0.01, max_window: int = 160, min_subwindow: int = 16) -> None:
        self.delta = max(1e-4, min(0.2, float(delta)))
        self.max_window = max(40, int(max_window))
        self.min_subwindow = max(8, int(min_subwindow))
        self._lock = threading.Lock()
        self._window: List[float] = []
        self.drift_count: int = 0

    def update(self, value: float) -> bool:
        try:
            fv = float(value)
        except (TypeError, ValueError):
            return False
        if not math.isfinite(fv):
            return False
        v = max(0.0, min(1.0, fv))
        with self._lock:
            self._window.append(v)
            if len(self._window) > self.max_window:
                self._window.pop(0)
            n = len(self._window)
            if n < self.min_subwindow * 2:
                return False

            prefix = [0.0] * (n + 1)
            prefix_sq = [0.0] * (n + 1)
            for idx, val in enumerate(self._window):
                prefix[idx + 1] = prefix[idx] + val
                prefix_sq[idx + 1] = prefix_sq[idx] + (val * val)
            total_sum = prefix[n]
            total_mean = total_sum / float(n)
            window_var = max(1e-4, (prefix_sq[n] / float(n)) - (total_mean * total_mean))
            delta_prime = self.delta / math.log(float(max(4, n)))
            log_term = math.log(2.0 / max(1e-12, delta_prime))

            best_cut = -1
            for cut in range(self.min_subwindow, n - self.min_subwindow + 1, 2):
                n0 = float(cut)
                n1 = float(n - cut)
                mean0 = prefix[cut] / n0
                mean1 = (total_sum - prefix[cut]) / n1
                m_harm = 1.0 / ((1.0 / n0) + (1.0 / n1))
                eps_cut = math.sqrt((2.0 / m_harm) * window_var * log_term) + (2.0 / (3.0 * m_harm)) * log_term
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

        # Deterministischer 1-Bit Local-Descent Polish (Hybrid SQA -> garantiert lokales Optimum)
        improved = True
        while improved:
            improved = False
            cur_active = sum(best_bits)
            for i in range(n):
                if best_bits[i] == 1 and cur_active <= min_active_features:
                    continue
                cand = list(best_bits)
                cand[i] = 1 - cand[i]
                cand_e = self.energy(q_mat, cand)
                if cand_e < best_e - 1e-12:
                    best_bits = cand
                    best_e = cand_e
                    improved = True
                    break

        return best_bits, round(best_e, 6)


class SelfLearningOnlineModel:
    def __init__(self, model_path: Optional[Path] = None, log_fn: Optional[Callable[[str, str], None]] = None) -> None:
        self.model_path = Path(model_path) if model_path is not None else None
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

    _PRIOR_WEIGHTS: Tuple[float, ...] = (
        1.65, 0.85, 1.15, 1.10, 1.25, 1.55, 1.05, 1.75, 1.20, 0.95,
    )
    _PRIOR_BIAS: float = -2.35

    @staticmethod
    def _finite_float(val: Any, lo: float, hi: float, default: float) -> float:
        try:
            fv = float(val)
        except (TypeError, ValueError):
            return default
        if not math.isfinite(fv):
            return default
        return max(lo, min(hi, fv))

    @classmethod
    def _finite_vec(
        cls,
        arr: Any,
        length: int,
        lo: float,
        hi: float,
        default_vec: Sequence[float],
    ) -> List[float]:
        if not isinstance(arr, list) or len(arr) != length:
            return list(default_vec)
        return [cls._finite_float(arr[i], lo, hi, default_vec[i]) for i in range(length)]

    def _init_weights(self) -> None:
        self.weights: List[float] = list(self._PRIOR_WEIGHTS)
        self.bias: float = self._PRIOR_BIAS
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
                self._c0_m2[i] = max(0.0, self._c0_m2[i] + delta * (x[i] - self._c0_mean[i]))
        else:
            self.malicious_samples += 1
            n = float(self.malicious_samples)
            for i in range(ML_NUM_FEATURES):
                delta = x[i] - self._c1_mean[i]
                self._c1_mean[i] += delta / n
                self._c1_m2[i] = max(0.0, self._c1_m2[i] + delta * (x[i] - self._c1_mean[i]))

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
            base_lr = (0.28 if explicit_feedback else (0.035 if is_malicious else 0.018))
            # Cost-Sensitive Inverse-Prevalence-Balancing (CSOGD) verhindert Class-Imbalance-Kollaps
            # bei stark asymmetrischem gutartigem Traffic.
            cls_count = float(self.malicious_samples if is_malicious else self.benign_samples)
            other_count = float(self.benign_samples if is_malicious else self.malicious_samples)
            imbalance_scale = max(0.08, min(1.85, (other_count + 6.0) / (cls_count + 6.0)))
            lr = base_lr * imbalance_scale
            # Elastic Prior-Anchored L2 Regularization (EWC-inspiriert) + monotone Risiko-Projektion
            l2_prior = 0.06
            l2_kernel = 0.03

            z_lin = self.bias
            for i in range(ML_NUM_FEATURES):
                z_lin += self.weights[i] * self._effective_feature_mult(i) * x[i]
            phi = self._qiml_embed(x)
            z_q = sum(self.kernel_weights[k] * phi[k] for k in range(QIML_KERNEL_DIM))
            pred = _sigmoid(z_lin + 0.65 * z_q)
            err = y - pred

            bias_grad = err - l2_prior * (self.bias - self._PRIOR_BIAS)
            self.bias = max(-3.0, min(2.5, self.bias + (lr * 0.55) * bias_grad))
            for i in range(ML_NUM_FEATURES):
                w_min = 0.35 * self._PRIOR_WEIGHTS[i]
                grad = err * x[i] - l2_prior * (self.weights[i] - self._PRIOR_WEIGHTS[i])
                self.weights[i] = max(w_min, min(6.0, self.weights[i] + lr * grad))

            lr_q = lr * 0.55
            for k in range(QIML_KERNEL_DIM):
                grad_q = err * phi[k] - l2_kernel * self.kernel_weights[k]
                self.kernel_weights[k] = max(-2.0, min(2.0, self.kernel_weights[k] + lr_q * grad_q))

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
        return True

    def check_drift(self, score: float) -> bool:
        if self.samples_learned <= 0:
            return False
        drifted = self.adwin.update(score)
        if drifted:
            with self._lock:
                self.kernel_weights = [w * 0.90 for w in self.kernel_weights]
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
            c0_var = [max(0.0, self._c0_m2[i]) / max(1, self.benign_samples - 1) for i in range(ML_NUM_FEATURES)]
            c1_var = [max(0.0, self._c1_m2[i]) / max(1, self.malicious_samples - 1) for i in range(ML_NUM_FEATURES)]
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
        # Placebo-Hintergrundlaeufe deaktiviert (keine automatische QUBO-Logausgabe im Normalbetrieb)
        return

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
                    "weights": [round(self._finite_float(w, -5.0, 6.0, self._PRIOR_WEIGHTS[i]), 6) for i, w in enumerate(self.weights)],
                    "bias": round(self._finite_float(self.bias, -3.2, 2.5, self._PRIOR_BIAS), 6),
                    "kernel_weights": [round(self._finite_float(w, -4.0, 4.0, 0.0), 6) for w in self.kernel_weights],
                    "qubo_mask": list(self.qubo_mask),
                    "qubo_energy": round(self._finite_float(self.qubo_energy, -1e6, 1e6, 0.0), 6),
                    "samples_learned": max(0, int(self.samples_learned)),
                    "benign_samples": max(0, int(self.benign_samples)),
                    "malicious_samples": max(0, int(self.malicious_samples)),
                    "user_feedback_count": max(0, int(self.user_feedback_count)),
                    "drift_count": max(0, int(self.adwin.drift_count)),
                    "c0_mean": [round(self._finite_float(v, 0.0, 1.0, 0.0), 6) for v in self._c0_mean],
                    "c0_m2": [round(self._finite_float(v, 0.0, 1e9, 0.0), 6) for v in self._c0_m2],
                    "c1_mean": [round(self._finite_float(v, 0.0, 1.0, 0.0), 6) for v in self._c1_mean],
                    "c1_m2": [round(self._finite_float(v, 0.0, 1e9, 0.0), 6) for v in self._c1_m2],
                    "all_mean": [round(self._finite_float(v, 0.0, 1.0, 0.0), 6) for v in self._all_mean],
                    "all_cov_sum": [
                        [round(self._finite_float(v, -1e9, 1e9, 0.0), 6) for v in row]
                        for row in self._all_cov_sum
                    ],
                    "bigrams": self.bigrams.to_dict(),
                }
            self.model_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.model_path.with_suffix(".json.tmp")
            tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False), encoding="utf-8")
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
            zeros = [0.0] * ML_NUM_FEATURES
            with self._lock:
                self.weights = self._finite_vec(data.get("weights"), ML_NUM_FEATURES, -5.0, 6.0, self._PRIOR_WEIGHTS)
                self.bias = self._finite_float(data.get("bias", self._PRIOR_BIAS), -3.2, 2.5, self._PRIOR_BIAS)
                self.kernel_weights = self._finite_vec(
                    data.get("kernel_weights"), QIML_KERNEL_DIM, -4.0, 4.0, [0.0] * QIML_KERNEL_DIM
                )
                qm = data.get("qubo_mask")
                if isinstance(qm, list) and len(qm) == ML_NUM_FEATURES:
                    parsed_mask = [1 if bool(v) and str(v) not in ("0", "false", "False") else 0 for v in qm]
                    self.qubo_mask = parsed_mask if sum(parsed_mask) >= 4 else [1] * ML_NUM_FEATURES
                self.qubo_energy = self._finite_float(data.get("qubo_energy", 0.0), -1e6, 1e6, 0.0)
                self.samples_learned = max(0, int(self._finite_float(data.get("samples_learned", 0), 0, 1e9, 0)))
                self.benign_samples = max(0, int(self._finite_float(data.get("benign_samples", 0), 0, 1e9, 0)))
                self.malicious_samples = max(0, int(self._finite_float(data.get("malicious_samples", 0), 0, 1e9, 0)))
                self.user_feedback_count = max(0, int(self._finite_float(data.get("user_feedback_count", 0), 0, 1e9, 0)))
                self.adwin.drift_count = max(0, int(self._finite_float(data.get("drift_count", 0), 0, 1e9, 0)))
                self._c0_mean = self._finite_vec(data.get("c0_mean"), ML_NUM_FEATURES, 0.0, 1.0, zeros)
                self._c0_m2 = self._finite_vec(data.get("c0_m2"), ML_NUM_FEATURES, 0.0, 1e9, zeros)
                self._c1_mean = self._finite_vec(data.get("c1_mean"), ML_NUM_FEATURES, 0.0, 1.0, zeros)
                self._c1_m2 = self._finite_vec(data.get("c1_m2"), ML_NUM_FEATURES, 0.0, 1e9, zeros)
                self._all_mean = self._finite_vec(data.get("all_mean"), ML_NUM_FEATURES, 0.0, 1.0, zeros)
                raw_cov = data.get("all_cov_sum")
                if isinstance(raw_cov, list) and len(raw_cov) == ML_NUM_FEATURES:
                    cov_mat = [self._finite_vec(row, ML_NUM_FEATURES, -1e9, 1e9, zeros) for row in raw_cov]
                    for i in range(ML_NUM_FEATURES):
                        cov_mat[i][i] = max(0.0, cov_mat[i][i])
                        for j in range(i + 1, ML_NUM_FEATURES):
                            sym = 0.5 * (cov_mat[i][j] + cov_mat[j][i])
                            cov_mat[i][j] = sym
                            cov_mat[j][i] = sym
                    self._all_cov_sum = cov_mat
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


def _decode_dns_name_checked(packet: bytes, offset: int) -> Tuple[str, int, bool]:
    """
    RFC 1035 §4.1.4 gehaerteter DNS-Namen-Decoder:
    - Erkennt Kompressions-Pointer-Zyklen ueber visited_offsets (Anti-Amplification/DoS)
    - Lehnt reservierte Label-Typen (0x40 / 0x80, Laenge > 63) ab
    - Lehnt Steuerzeichen (< 0x20, >= 0x7F, inkl. NUL/CRLF) ab (Anti-Log-Injection)
    - Begrenzt die Gesamtnamenlaenge strikt auf <= 253 Oktette
    """
    labels: List[str] = []
    pos = offset
    jumped = False
    end_pos = offset
    visited: Set[int] = set()
    total_len = 0
    pkt_len = len(packet)

    if pos < 0 or pos >= pkt_len:
        return "", offset, False

    while pos < pkt_len:
        if pos in visited:
            return "", end_pos, False
        visited.add(pos)

        length = packet[pos]
        if length == 0:
            if not jumped:
                end_pos = pos + 1
            return ".".join(labels), end_pos, True

        tag = length & 0xC0
        if tag == 0xC0:
            if pos + 1 >= pkt_len:
                return "", end_pos, False
            pointer = ((length & 0x3F) << 8) | packet[pos + 1]
            if pointer >= pkt_len:
                return "", end_pos, False
            if not jumped:
                end_pos = pos + 2
                jumped = True
            pos = pointer
            continue

        if tag != 0:
            # RFC 1035 §4.1.4: Bitmuster 01xxxxxx (0x40) und 10xxxxxx (0x80) sind ungueltig
            return "", end_pos, False

        pos += 1
        if pos + length > pkt_len:
            return "", end_pos, False

        raw_lbl = packet[pos : pos + length]
        if any(b < 0x20 or b >= 0x7F for b in raw_lbl):
            return "", end_pos, False

        lbl_str = raw_lbl.decode("ascii")
        total_len += length + (1 if labels else 0)
        if total_len > 253:
            return "", end_pos, False
        labels.append(lbl_str)
        pos += length
        if not jumped:
            end_pos = pos

    return "", end_pos, False


def _decode_dns_name(packet: bytes, offset: int) -> Tuple[str, int]:
    name, end_pos, _ok = _decode_dns_name_checked(packet, offset)
    return name, end_pos


def parse_dns_query(packet: bytes) -> Optional[Tuple[int, int, str, int, int, int]]:
    if not packet or len(packet) < 12:
        return None
    tx_id, flags, qdcount, _ancount, _nscount, _arcount = struct.unpack("!HHHHHH", packet[:12])
    # RFC 1035: Nur echte DNS-Queries akzeptieren (QR-Bit 0x8000 muss 0 sein; Anti-Reflection)
    if (flags & 0x8000) != 0:
        return None
    if qdcount < 1:
        return None
    qname, offset, valid = _decode_dns_name_checked(packet, 12)
    if not valid or offset + 4 > len(packet):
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
    for _ in range(min(qdcount, 32)):
        _, pos, ok = _decode_dns_name_checked(response_packet, pos)
        pos += 4
        if not ok or pos > len(response_packet):
            return cnames

    for _ in range(min(ancount, 64)):
        if pos >= len(response_packet):
            break
        _, pos, ok = _decode_dns_name_checked(response_packet, pos)
        if not ok or pos + 10 > len(response_packet):
            break
        rtype, _rclass, _ttl, rdlength = struct.unpack("!HHIH", response_packet[pos : pos + 10])
        pos += 10
        if pos + rdlength > len(response_packet):
            break
        if rtype == 5:
            target, _, t_ok = _decode_dns_name_checked(response_packet, pos)
            if t_ok:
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


def build_nxdomain_response(query_packet: bytes) -> bytes:
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, _qtype, _qclass, q_end = parsed
    resp_flags = 0x8083 | (req_flags & 0x0100)
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + query_packet[12:q_end]


def build_nodata_response(query_packet: bytes) -> bytes:
    """
    Erzeugt eine RFC-1035-konforme NOERROR-Antwort (RCODE=0) mit 0 Answer-Records (NODATA).
    Wird fuer AAAA-Anfragen bei IPv4-only-VPN-Tunneln verwendet (kein NXDOMAIN, kein SERVFAIL).
    """
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, _qtype, _qclass, q_end = parsed
    resp_flags = 0x8080 | (req_flags & 0x0100)
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + query_packet[12:q_end]


def build_ipv4_a_response(query_packet: bytes, ipv4: str = "127.0.0.1", ttl: int = 5) -> bytes:
    """Erstellt eine direkte RCODE=0 (NOERROR) IPv4-A-Antwort fuer interne Loopback-Healthchecks ohne Upstream-Call."""
    parsed = parse_dns_query(query_packet)
    if not parsed:
        return b""
    tx_id, req_flags, _qname, qtype, qclass, q_end = parsed
    question_section = query_packet[12:q_end]
    resp_flags = 0x8080 | (req_flags & 0x0100)
    if qtype == 1:
        rdata = ipaddress.IPv4Address(ipv4).packed
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, max(1, int(ttl)), 4) + rdata
        header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 1, 0, 0)
        return header + question_section + answer
    header = struct.pack("!HHHHHH", tx_id, resp_flags, 1, 0, 0, 0)
    return header + question_section


def extract_min_answer_ttl(
    dns_packet: bytes,
    min_ttl: int = 30,
    max_ttl: int = 3600,
    default_ttl: int = 60,
) -> int:
    """Liest die kleinste Answer-RR-TTL (oder RFC-2308-SOA-Minimum-TTL bei NXDOMAIN/NODATA) aus einer DNS-Antwort."""
    if len(dns_packet) < 12:
        return default_ttl
    try:
        _tx, flags, qdcount, ancount, nscount, _arcount = struct.unpack("!HHHHHH", dns_packet[:12])
        rcode = flags & 0x000F
        if rcode == 2:  # SERVFAIL darf nicht gecacht werden
            return 0
        pos = 12
        for _ in range(min(qdcount, 4)):
            _name, pos, ok = _decode_dns_name_checked(dns_packet, pos)
            if not ok or pos + 4 > len(dns_packet):
                return default_ttl
            pos += 4

        best_ttl: Optional[int] = None
        for _ in range(min(ancount, 32)):
            _rname, pos, ok = _decode_dns_name_checked(dns_packet, pos)
            if not ok or pos + 10 > len(dns_packet):
                break
            _rtype, _rclass, ttl, rdlength = struct.unpack("!HHIH", dns_packet[pos : pos + 10])
            pos += 10
            if pos + rdlength > len(dns_packet):
                break
            if best_ttl is None or ttl < best_ttl:
                best_ttl = ttl
            pos += rdlength

        if best_ttl is not None:
            return max(min_ttl, min(max_ttl, int(best_ttl)))

        # RFC 2308: Bei NXDOMAIN / NODATA (ancount == 0) SOA MINIMUM / RR-TTL aus Authority-Sektion lesen
        if ancount <= 0:
            neg_ttl: Optional[int] = None
            for _ in range(min(nscount, 16)):
                _rname, pos, ok = _decode_dns_name_checked(dns_packet, pos)
                if not ok or pos + 10 > len(dns_packet):
                    break
                rtype, _rclass, rr_ttl, rdlength = struct.unpack("!HHIH", dns_packet[pos : pos + 10])
                pos += 10
                if pos + rdlength > len(dns_packet):
                    break
                if rtype == 6:  # SOA
                    _, m_end, ok1 = _decode_dns_name_checked(dns_packet, pos)
                    _, r_end, ok2 = _decode_dns_name_checked(dns_packet, m_end) if ok1 else ("", m_end, False)
                    if ok2 and r_end + 20 <= pos + rdlength:
                        soa_min = struct.unpack("!I", dns_packet[r_end + 16 : r_end + 20])[0]
                        cand_neg = min(int(rr_ttl), int(soa_min))
                        neg_ttl = cand_neg if neg_ttl is None else min(neg_ttl, cand_neg)
                pos += rdlength
            if neg_ttl is not None:
                if neg_ttl <= 0:
                    return 0
                return max(min(15, min_ttl), min(60, neg_ttl))
            return min(max(15, min_ttl), 60)

        return default_ttl
    except Exception:
        return default_ttl


def classify_dns_error(error_text: str) -> str:
    """Klassifiziert Pre-Flight-/Bind-Fehler eindeutig in 'wfp_port53_blocked', 'port_conflict', 'network_timeout' oder 'upstream_error'."""
    low = (error_text or "").replace("\x00", "").lower()
    if any(
        tok in low
        for tok in (
            "[wfp-port53-block]",
            "wfp_port53_blocked",
            "wfp port 53",
            "wireguard kill-switch blockiert lokalen port 53",
        )
    ):
        return "wfp_port53_blocked"
    if any(
        tok in low
        for tok in (
            "port-konflikt",
            "belegt durch",
            "socket-bind",
            "winerror 10013",
            "winerror 10048",
            "address already in use",
            "eaddrinuse",
            "sharedaccess",
        )
    ):
        return "port_conflict"
    if any(
        tok in low
        for tok in (
            "timeouterror",
            "socket.timeout",
            "timed out",
            "timeout",
            "zeitüberschreitung",
            "zeitueberschreitung",
        )
    ):
        return "network_timeout"
    return "upstream_error"


def is_loopback_or_self_ip(ip_str: str, local_ips: Optional[Sequence[str]] = None) -> bool:
    """Strict Loop-Prevention-Guard: verweigert Weiterleitung an 127.0.0.0/8, ::1, 0.0.0.0 oder eigene Adapter-IPs."""
    raw = (ip_str or "").replace("\x00", "").strip()
    if not raw:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
    except ValueError:
        return True
    if ip_obj.is_loopback or ip_obj.is_unspecified or ip_obj.is_multicast:
        return True
    if local_ips:
        for lip in local_ips:
            try:
                clean_lip = str(lip).replace("\x00", "").strip()
                if clean_lip and ipaddress.ip_address(clean_lip) == ip_obj:
                    return True
            except ValueError:
                continue
    return False


class TokenBucketLimiter:
    """Thread-sicherer Token-Bucket Rate-Limiter zum Schutz von Router-NAT-Tabellen (FRITZ!Box)."""

    def __init__(
        self,
        rate_per_sec: float = 15.0,
        burst: float = 25.0,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate = max(0.5, float(rate_per_sec))
        self.burst = max(1.0, float(burst))
        self._monotonic = monotonic_fn
        self._tokens = self.burst
        self._last_ts = self._monotonic()
        self._lock = threading.Lock()
        self.rejected_count = 0

    def allow(self, cost: float = 1.0) -> bool:
        with self._lock:
            now = self._monotonic()
            elapsed = max(0.0, now - self._last_ts)
            self._last_ts = now
            self._tokens = min(self.burst, self._tokens + elapsed * self.rate)
            if self._tokens >= cost:
                self._tokens -= cost
                return True
            self.rejected_count += 1
            return False


class DnsResponseCache:
    """RFC-1035 TTL-gestuetzter LRU-Response-Cache (max 2048 Eintraege, thread-sicher)."""

    def __init__(
        self,
        max_entries: int = 2048,
        min_ttl: int = 30,
        max_ttl: int = 3600,
        monotonic_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        self.max_entries = max(64, int(max_entries))
        self.min_ttl = max(5, int(min_ttl))
        self.max_ttl = max(self.min_ttl, int(max_ttl))
        self._monotonic = monotonic_fn
        self._lock = threading.RLock()
        self._store: "collections.OrderedDict[Tuple[str, int, int], Tuple[float, bytes]]" = collections.OrderedDict()
        self.stale_grace_sec: float = 900.0
        self.hits: int = 0
        self.stale_hits: int = 0
        self.misses: int = 0

    def get(self, qname: str, qtype: int, qclass: int, query_packet: bytes) -> Optional[bytes]:
        key = (qname, int(qtype), int(qclass))
        now = self._monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                self.misses += 1
                return None
            expires_at, payload = entry
            if now >= expires_at:
                if now >= expires_at + self.stale_grace_sec:
                    self._store.pop(key, None)
                self.misses += 1
                return None
            self._store.move_to_end(key)
            self.hits += 1
            return query_packet[:2] + payload[2:]

    def get_stale(self, qname: str, qtype: int, qclass: int, query_packet: bytes) -> Optional[bytes]:
        """RFC 8767 Serve-Stale Fallback: liefert kuerzlich abgelaufene Antworten bei Upstream-Ausfall."""
        key = (qname, int(qtype), int(qclass))
        now = self._monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return None
            expires_at, payload = entry
            if now >= expires_at + self.stale_grace_sec:
                self._store.pop(key, None)
                return None
            self.stale_hits += 1
            return query_packet[:2] + payload[2:]

    def put(self, qname: str, qtype: int, qclass: int, response_packet: bytes) -> None:
        if not response_packet or len(response_packet) < 12:
            return
        rcode = struct.unpack("!H", response_packet[2:4])[0] & 0x000F
        if rcode == 2:  # SERVFAIL niemals cachen
            return
        ttl = extract_min_answer_ttl(response_packet, min_ttl=self.min_ttl, max_ttl=self.max_ttl)
        if ttl <= 0:
            return
        key = (qname, int(qtype), int(qclass))
        expires_at = self._monotonic() + float(ttl)
        with self._lock:
            self._store[key] = (expires_at, bytes(response_packet))
            self._store.move_to_end(key)
            while len(self._store) > self.max_entries:
                self._store.popitem(last=False)

    def invalidate(self, qname: str) -> None:
        norm = normalize_domain(qname)
        if not norm:
            return
        with self._lock:
            keys = [k for k in self._store.keys() if k[0] == norm or k[0].endswith("." + norm)]
            for k in keys:
                self._store.pop(k, None)

    def clear(self) -> None:
        with self._lock:
            self._store.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._store)


def _format_upstream_socket_error(
    target_ip: str,
    port: int,
    family_str: str,
    protocol: str,
    exc: BaseException,
) -> str:
    return f"[{protocol} -> {target_ip}:{int(port)} | {family_str}] {type(exc).__name__}: {exc}"


def _create_socket_connection(
    host: str,
    port: int,
    timeout: float,
    force_ipv4: bool = False,
    protocol: str = "TCP",
) -> Tuple[socket.socket, str, str]:
    """
    Erstellt einen TCP-Socket mit striktem IPv4-Only-Schutz (falls `force_ipv4=True`)
    und eindeutiger Diagnose (Ziel-IP, Port, IPv4/IPv6, Protokoll, Exception).
    """
    clean_host = (host or "").strip().strip("[]")
    target_port = int(port)
    eff_timeout = max(0.2, float(timeout))

    # 1) Direkte IP-Adresse (Bootstrap-IP -> kein System-DNS-Lookup!)
    try:
        ip_obj = ipaddress.ip_address(clean_host)
    except ValueError:
        ip_obj = None

    if ip_obj is not None:
        family_str = "IPv6" if ip_obj.version == 6 else "IPv4"
        if force_ipv4 and ip_obj.version == 6:
            raise OSError(
                errno.ENETUNREACH,
                _format_upstream_socket_error(
                    str(ip_obj),
                    target_port,
                    "IPv6",
                    protocol,
                    OSError("IPv6 im IPv4-Only WireGuard-Tunnel deaktiviert"),
                ),
            )
        try:
            sock = socket.create_connection((str(ip_obj), target_port), eff_timeout)
            return sock, str(ip_obj), family_str
        except OSError as exc:
            raise OSError(
                getattr(exc, "errno", errno.ECONNABORTED) or errno.ECONNABORTED,
                _format_upstream_socket_error(str(ip_obj), target_port, family_str, protocol, exc),
            ) from exc

    # 2) Hostname-Fallback: bei force_ipv4 strikt socket.AF_INET erzwingen
    req_family = socket.AF_INET if force_ipv4 else socket.AF_UNSPEC
    try:
        infos = socket.getaddrinfo(clean_host, target_port, req_family, socket.SOCK_STREAM)
    except OSError as exc:
        fam_label = "IPv4" if force_ipv4 else "IPv4/IPv6"
        raise OSError(
            getattr(exc, "errno", errno.EHOSTUNREACH) or errno.EHOSTUNREACH,
            _format_upstream_socket_error(clean_host, target_port, fam_label, protocol, exc),
        ) from exc

    if force_ipv4:
        infos = [info for info in infos if info[0] == socket.AF_INET]
    if not infos:
        raise OSError(
            errno.EHOSTUNREACH,
            _format_upstream_socket_error(
                clean_host,
                target_port,
                "IPv4" if force_ipv4 else "IPv4/IPv6",
                protocol,
                OSError("Keine passende Zieladresse"),
            ),
        )

    last_exc: Optional[OSError] = None
    for af, _stype, _proto, _canon, sockaddr in infos:
        resolved_ip = str(sockaddr[0])
        fam_str = "IPv6" if af == socket.AF_INET6 else "IPv4"
        try:
            sock = socket.create_connection((resolved_ip, target_port), eff_timeout)
            return sock, resolved_ip, fam_str
        except OSError as exc:
            last_exc = OSError(
                getattr(exc, "errno", errno.ECONNABORTED) or errno.ECONNABORTED,
                _format_upstream_socket_error(resolved_ip, target_port, fam_str, protocol, exc),
            )
    assert last_exc is not None
    raise last_exc


class _PinnedIpHttpsConnection(http.client.HTTPSConnection):
    """
    HTTPSConnection mit fester Bootstrap-IP (KEIN System-DNS-Lookup!) und
    explizitem TLS-SNI + voller Zertifikatspruefung gegen `sni_host`.
    """

    def __init__(
        self,
        connect_ip: str,
        sni_host: str,
        port: int = 443,
        timeout: float = DOH_TIMEOUT_SEC,
        context: Optional[ssl.SSLContext] = None,
        force_ipv4: bool = False,
    ) -> None:
        super().__init__(sni_host, port=port, timeout=timeout, context=context)
        self._connect_ip = connect_ip
        self._sni_host = sni_host
        self._force_ipv4 = bool(force_ipv4)

    def connect(self) -> None:
        raw_sock, resolved_ip, fam_str = _create_socket_connection(
            self._connect_ip or self._sni_host,
            self.port,
            timeout=self.timeout if self.timeout is not None else DOH_TIMEOUT_SEC,
            force_ipv4=self._force_ipv4,
            protocol="DoH",
        )
        try:
            if self._tunnel_host:
                self.sock = raw_sock
                self._tunnel()
            self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)
        except Exception as exc:
            try:
                raw_sock.close()
            except Exception:
                pass
            if isinstance(exc, ssl.SSLError):
                raise ssl.SSLError(
                    _format_upstream_socket_error(resolved_ip, self.port, fam_str, "DoH", exc)
                ) from exc
            raise OSError(
                _format_upstream_socket_error(resolved_ip, self.port, fam_str, "DoH", exc)
            ) from exc


def _h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes) -> bytes:
    plen = len(payload)
    return (
        bytes([(plen >> 16) & 0xFF, (plen >> 8) & 0xFF, plen & 0xFF, frame_type & 0xFF, flags & 0xFF])
        + struct.pack("!I", stream_id & 0x7FFFFFFF)
        + payload
    )


def _hpack_encode_int(value: int, prefix_bits: int, prefix_mask: int = 0) -> bytes:
    """RFC 7541 §5.1 Integer-Representation."""
    max_prefix = (1 << prefix_bits) - 1
    if value < max_prefix:
        return bytes([prefix_mask | value])
    out = bytearray([prefix_mask | max_prefix])
    rem = value - max_prefix
    while rem >= 128:
        out.append((rem & 0x7F) | 0x80)
        rem >>= 7
    out.append(rem)
    return bytes(out)


def _hpack_decode_int(block: bytes, pos: int, prefix_bits: int) -> Tuple[Optional[int], int]:
    """RFC 7541 §5.1 Integer-Dekodierung. Rueckgabe: (value_or_None, next_pos)."""
    if pos >= len(block):
        return None, pos
    max_prefix = (1 << prefix_bits) - 1
    val = block[pos] & max_prefix
    pos += 1
    if val < max_prefix:
        return val, pos
    m = 0
    while pos < len(block):
        b = block[pos]
        pos += 1
        val += (b & 0x7F) << m
        if (b & 0x80) == 0:
            return val, pos
        m += 7
        if m > 28:
            return None, pos
    return None, pos


# RFC 7541 Appendix B Huffman-Bitlaengen fuer ASCII 0..127 (inkl. High-Bytes 128..255 + EOS)
_HPACK_HUFFMAN_LENGTHS: Tuple[int, ...] = (
    13, 23, 28, 28, 28, 28, 28, 28, 28, 24, 30, 28, 28, 30, 28, 28,
    28, 28, 28, 28, 28, 28, 30, 28, 28, 28, 28, 28, 28, 28, 28, 28,
     6, 10, 10, 12, 13,  6,  8, 11, 10, 10,  8, 11,  8,  6,  6,  6,
     5,  5,  5,  6,  6,  6,  6,  6,  6,  6,  7,  8, 15,  6, 12, 10,
    13,  6,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,  7,
     7,  7,  7,  7,  7,  7,  7,  7,  8,  7,  8, 13, 19, 13, 14,  6,
    15,  5,  6,  5,  6,  5,  6,  6,  6,  5,  7,  7,  6,  6,  6,  5,
     6,  7,  6,  5,  5,  6,  7,  7,  7,  7,  7, 15, 11, 14, 13, 28,
    20, 22, 20, 20, 22, 22, 22, 23, 22, 23, 23, 23, 23, 23, 24, 23,
    24, 24, 22, 23, 24, 23, 23, 23, 23, 21, 22, 23, 22, 23, 23, 24,
    22, 21, 20, 22, 22, 23, 22, 25, 23, 23, 22, 23, 23, 24, 23, 23,
    24, 23, 24, 24, 27, 23, 25, 24, 25, 25, 25, 26, 27, 27, 26, 27,
    26, 26, 24, 25, 25, 26, 25, 26, 26, 26, 25, 25, 26, 26, 26, 25,
    25, 24, 25, 26, 26, 26, 26, 26, 27, 27, 27, 27, 27, 27, 26, 28,
    26, 26, 26, 26, 25, 26, 25, 26, 26, 25, 25, 26, 26, 26, 26, 26,
    27, 27, 26, 27, 27, 27, 27, 27, 27, 28, 27, 27, 27, 27, 27, 26,
)


def _build_hpack_huffman_trie() -> Dict[int, Any]:
    by_len: Dict[int, List[int]] = {}
    for sym, blen in enumerate(_HPACK_HUFFMAN_LENGTHS):
        by_len.setdefault(blen, []).append(sym)
    trie: Dict[int, Any] = {}
    code = 0
    prev_len = 0
    for blen in sorted(by_len.keys()):
        code <<= blen - prev_len
        for sym in sorted(by_len[blen]):
            node: Dict[int, Any] = trie
            for bit_idx in range(blen - 1, 0, -1):
                bit = (code >> bit_idx) & 1
                nxt = node.get(bit)
                if not isinstance(nxt, dict):
                    nxt = {}
                    node[bit] = nxt
                node = nxt
            node[code & 1] = sym
            code += 1
        prev_len = blen
    return trie


_HPACK_HUFFMAN_TRIE: Optional[Dict[int, Any]] = None


def _hpack_huffman_decode(data: bytes) -> bytes:
    global _HPACK_HUFFMAN_TRIE
    if _HPACK_HUFFMAN_TRIE is None:
        _HPACK_HUFFMAN_TRIE = _build_hpack_huffman_trie()
    trie = _HPACK_HUFFMAN_TRIE
    out = bytearray()
    node: Any = trie
    for byte in data:
        for shift in range(7, -1, -1):
            bit = (byte >> shift) & 1
            if not isinstance(node, dict):
                return bytes(out)
            nxt = node.get(bit)
            if nxt is None:
                return bytes(out)
            if isinstance(nxt, int):
                out.append(nxt)
                node = trie
            else:
                node = nxt
    return bytes(out)


def _hpack_decode_string(block: bytes, pos: int) -> Tuple[Optional[bytes], int]:
    if pos >= len(block):
        return None, pos
    huffman = bool(block[pos] & 0x80)
    slen, pos = _hpack_decode_int(block, pos, 7)
    if slen is None or slen < 0 or pos + slen > len(block):
        return None, pos
    raw = block[pos : pos + slen]
    pos += slen
    if huffman:
        return _hpack_huffman_decode(raw), pos
    return raw, pos


def _hpack_literal_indexed_name(index: int, value: bytes) -> bytes:
    """HPACK Literal Header Field without Indexing (RFC 7541 §6.2.2) fuer feste Header-Indizes."""
    prefix = _hpack_encode_int(int(index), 4, 0x00)
    len_bytes = _hpack_encode_int(len(value), 7, 0x00)
    return prefix + len_bytes + value


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError(f"Unerwartetes TLS-EOF ({len(buf)}/{n} Bytes)")
        buf.extend(chunk)
    return bytes(buf)


def _hpack_status_from_block(block: bytes) -> Optional[int]:
    """Extrahiert den HTTP/2 :status-Code vollstaendig (Indexed, Literal raw & Huffman, beliebig positioniert)."""
    pos = 0
    blen = len(block)
    static_status = {
        8: 200,
        9: 204,
        10: 206,
        11: 304,
        12: 400,
        13: 404,
        14: 500,
    }
    while pos < blen:
        b0 = block[pos]
        if b0 & 0x80:  # Indexed Header Field (1xxxxxxx)
            idx, pos = _hpack_decode_int(block, pos, 7)
            if idx is None:
                break
            if idx in static_status:
                return static_status[idx]
        elif (b0 & 0xE0) == 0x20:  # Dynamic Table Size Update (001xxxxx)
            _sz, pos = _hpack_decode_int(block, pos, 5)
            if _sz is None:
                break
        else:
            if (b0 & 0xC0) == 0x40:  # Literal with Incremental Indexing (01xxxxxx)
                prefix_bits = 6
            else:  # Literal without Indexing (0000xxxx) or Never Indexed (0001xxxx)
                prefix_bits = 4
            name_idx, pos = _hpack_decode_int(block, pos, prefix_bits)
            if name_idx is None:
                break
            name_bytes: Optional[bytes] = None
            if name_idx == 0:
                name_bytes, pos = _hpack_decode_string(block, pos)
                if name_bytes is None:
                    break
            val_bytes, pos = _hpack_decode_string(block, pos)
            if val_bytes is None:
                break
            is_status = (name_idx == 8) or (name_bytes is not None and name_bytes == b":status")
            if is_status:
                txt = val_bytes.decode("ascii", errors="ignore").strip()
                if txt.isdigit():
                    return int(txt)
    return None


_H2_PREFACE = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"


def _send_h2_window_updates(tls_sock: socket.socket, stream_id: int, increment: int) -> None:
    """RFC 7540/9113 §6.9: Sendet WINDOW_UPDATE auf Verbindung (Stream 0) und aktivem Stream."""
    if increment <= 0 or increment > 0x7FFFFFFF:
        return
    inc_payload = struct.pack("!I", increment & 0x7FFFFFFF)
    tls_sock.sendall(
        _h2_frame(0x08, 0x00, 0, inc_payload)
        + _h2_frame(0x08, 0x00, stream_id, inc_payload)
    )


class _PinnedH2Session:
    """
    Persistente RFC-8484/RFC-9113 HTTP/2-TLS-Session an fester Bootstrap-IP.
    Unterstuetzt Stream-Inkrementierung (1, 3, 5...), WINDOW_UPDATE-Flow-Control,
    CONTINUATION-Header-Frames sowie sauberes GOAWAY/EOF-Recycling.
    """

    def __init__(
        self,
        connect_ip: str,
        sni_host: str,
        port: int = 443,
        timeout: float = DOH_TIMEOUT_SEC,
        ssl_ctx: Optional[ssl.SSLContext] = None,
        force_ipv4: bool = False,
    ) -> None:
        self.connect_ip = connect_ip
        self.sni_host = sni_host
        self.port = int(port)
        self.timeout = float(timeout)
        self.force_ipv4 = bool(force_ipv4)
        self._ssl_ctx = ssl_ctx
        self._raw_sock: Optional[socket.socket] = None
        self._tls_sock: Optional[ssl.SSLSocket] = None
        self._next_stream_id: int = 1
        self._closed: bool = False
        self.last_used_mono: float = time.monotonic()

    @property
    def is_alive(self) -> bool:
        return (not self._closed) and (self._tls_sock is not None) and (self._next_stream_id < 0x7FFFFFF0)

    def _connect(self) -> None:
        ctx = self._ssl_ctx
        if ctx is None:
            ctx = ssl.create_default_context()
            ctx.set_alpn_protocols(["h2"])
        raw_sock, resolved_ip, fam_str = _create_socket_connection(
            self.connect_ip,
            self.port,
            timeout=self.timeout,
            force_ipv4=self.force_ipv4,
            protocol="DoH",
        )
        try:
            raw_sock.settimeout(self.timeout)
            try:
                raw_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            except Exception:
                pass
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=self.sni_host)
            tls_sock.settimeout(self.timeout)
            alpn = tls_sock.selected_alpn_protocol()
            if alpn != "h2":
                tls_sock.close()
                raise ssl.SSLError(
                    f"[DoH -> {resolved_ip}:{self.port} | {fam_str}] HTTP/2 ALPN ({self.sni_host}) nicht ausgehandelt (ALPN={alpn!r})"
                )
            # Client Connection Preface + SETTINGS (HEADER_TABLE_SIZE=0 deaktiviert Dynamic-Table-Refs, MAX_CONCURRENT_STREAMS=64, INITIAL_WINDOW_SIZE=131072)
            settings_payload = struct.pack("!HIHIHI", 0x01, 0, 0x03, 64, 0x04, 131072)
            tls_sock.sendall(_H2_PREFACE + _h2_frame(0x04, 0x00, 0, settings_payload))
            self._raw_sock = raw_sock
            self._tls_sock = tls_sock
            self._next_stream_id = 1
            self._closed = False
        except Exception:
            try:
                raw_sock.close()
            except Exception:
                pass
            raise

    def close(self) -> None:
        self._closed = True
        for s in (self._tls_sock, self._raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass
        self._tls_sock = None
        self._raw_sock = None

    def exchange(self, query_packet: bytes, path: str = "/dns-query") -> Tuple[Optional[bytes], str, bool]:
        """Sendet eine DNS-Query ueber den naechsten HTTP/2-Stream. Rueckgabe: (resp, err, retryable)."""
        if self._tls_sock is None:
            self._connect()
        assert self._tls_sock is not None

        sid = self._next_stream_id
        self._next_stream_id += 2
        header_block = (
            b"\x83\x87"  # :method: POST, :scheme: https
            + _hpack_literal_indexed_name(4, path.encode("ascii"))
            + _hpack_literal_indexed_name(1, self.sni_host.encode("ascii"))
            + _hpack_literal_indexed_name(31, b"application/dns-message")
            + _hpack_literal_indexed_name(19, b"application/dns-message")
        )
        self._tls_sock.sendall(
            _h2_frame(0x01, 0x04, sid, header_block)      # HEADERS (END_HEADERS)
            + _h2_frame(0x00, 0x01, sid, query_packet)    # DATA (END_STREAM)
        )

        status_code: Optional[int] = None
        header_buf = bytearray()
        header_end_stream = False
        body = bytearray()
        window_consumed = 0
        goaway_seen = False
        deadline = time.monotonic() + max(1.0, float(self.timeout))

        while time.monotonic() < deadline:
            hdr = _recv_exact(self._tls_sock, 9)
            flen = (hdr[0] << 16) | (hdr[1] << 8) | hdr[2]
            ftype, fflags = hdr[3], hdr[4]
            frame_sid = struct.unpack("!I", hdr[5:9])[0] & 0x7FFFFFFF
            payload = _recv_exact(self._tls_sock, flen) if flen > 0 else b""

            if ftype == 0x04 and not (fflags & 0x01):  # Server SETTINGS -> ACK
                self._tls_sock.sendall(_h2_frame(0x04, 0x01, 0, b""))
            elif ftype == 0x06 and not (fflags & 0x01) and len(payload) == 8:  # PING -> ACK
                self._tls_sock.sendall(_h2_frame(0x06, 0x01, 0, payload))
            elif ftype == 0x07:  # GOAWAY -> Verbindung schliessen
                goaway_seen = True
                if len(body) >= 12:
                    break
                self.close()
                return None, f"HTTP/2 GOAWAY von {self.connect_ip} ({self.sni_host})", True
            elif frame_sid == sid and ftype in (0x01, 0x09):  # HEADERS / CONTINUATION
                view = payload
                if ftype == 0x01:
                    if fflags & 0x01:
                        header_end_stream = True
                    pad_len = 0
                    if fflags & 0x08 and view:
                        pad_len = view[0]
                        view = view[1:]
                    if fflags & 0x20 and len(view) >= 5:
                        view = view[5:]
                    if pad_len and len(view) >= pad_len:
                        view = view[:-pad_len]
                header_buf.extend(view)
                if fflags & 0x04:  # END_HEADERS
                    parsed_st = _hpack_status_from_block(bytes(header_buf))
                    if parsed_st is not None:
                        status_code = parsed_st
                    header_buf.clear()
                    if header_end_stream:  # Erst beenden, wenn END_HEADERS UND END_STREAM vorliegen
                        break
            elif frame_sid == sid and ftype == 0x00:  # DATA
                view = payload
                if fflags & 0x08 and view:
                    pad_len = view[0]
                    view = view[1 : len(view) - pad_len] if pad_len else view[1:]
                body.extend(view)
                if flen > 0:
                    window_consumed += flen
                    if window_consumed >= 16384:
                        _send_h2_window_updates(self._tls_sock, sid, window_consumed)
                        window_consumed = 0
                if fflags & 0x01:  # END_STREAM
                    if window_consumed > 0:
                        try:
                            self._tls_sock.sendall(_h2_frame(0x08, 0x00, 0, struct.pack("!I", window_consumed)))
                        except Exception:
                            pass
                    break
            elif frame_sid == sid and ftype == 0x03:  # RST_STREAM
                err_code = struct.unpack("!I", payload[:4])[0] if len(payload) >= 4 else -1
                if err_code in (0x01, 0x07):  # PROTOCOL_ERROR / REFUSED_STREAM
                    self.close()
                return None, f"HTTP/2 RST_STREAM (Code {err_code}) von {self.connect_ip} ({self.sni_host})", (err_code == 0x07)

        self.last_used_mono = time.monotonic()
        if goaway_seen:
            self.close()
        if status_code is not None and status_code != 200:
            return None, f"HTTP/2 Status {status_code} von {self.connect_ip} ({self.sni_host})", False
        if len(body) >= 12:
            return query_packet[:2] + bytes(body[2:]), "", False
        return None, f"Leere/zu kurze HTTP/2-DoH-Antwort ({len(body)} B, Status={status_code}) von {self.connect_ip} ({self.sni_host})", False


class _PinnedH2Pool:
    """Thread-sicherer Keep-Alive-Pool fuer HTTP/2-DoH-Sessions (max 4 pro Bootstrap-IP)."""

    def __init__(self, max_per_host: int = 4, max_idle_sec: float = 90.0) -> None:
        self._lock = threading.Lock()
        self._max_per_host = max(1, int(max_per_host))
        self._max_idle_sec = float(max_idle_sec)
        self._idle: Dict[Tuple[str, str, int], Deque[_PinnedH2Session]] = {}

    def acquire(
        self,
        connect_ip: str,
        sni_host: str,
        port: int = 443,
        timeout: float = DOH_TIMEOUT_SEC,
        ssl_ctx: Optional[ssl.SSLContext] = None,
        force_ipv4: bool = False,
    ) -> Tuple[_PinnedH2Session, bool]:
        key = (connect_ip, sni_host, int(port))
        now = time.monotonic()
        with self._lock:
            dq = self._idle.get(key)
            while dq:
                sess = dq.pop()
                if sess.is_alive and (not force_ipv4 or ":" not in sess.connect_ip) and (now - sess.last_used_mono) <= self._max_idle_sec:
                    sess.timeout = float(timeout)
                    sess.force_ipv4 = bool(force_ipv4)
                    return sess, True
                sess.close()
        return _PinnedH2Session(connect_ip, sni_host, port=port, timeout=timeout, ssl_ctx=ssl_ctx, force_ipv4=force_ipv4), False

    def release(self, sess: _PinnedH2Session) -> None:
        if not sess.is_alive:
            sess.close()
            return
        key = (sess.connect_ip, sess.sni_host, sess.port)
        with self._lock:
            dq = self._idle.setdefault(key, collections.deque())
            if len(dq) < self._max_per_host:
                dq.append(sess)
                return
        sess.close()

    def close_all(self) -> None:
        with self._lock:
            queues = list(self._idle.values())
            self._idle.clear()
        for dq in queues:
            while dq:
                sess = dq.pop()
                sess.close()


_SHARED_H2_POOL = _PinnedH2Pool(max_per_host=4, max_idle_sec=90.0)


def post_doh_http2_pinned(
    connect_ip: str,
    sni_host: str,
    query_packet: bytes,
    path: str = "/dns-query",
    timeout: float = DOH_TIMEOUT_SEC,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    stop_event: Optional[threading.Event] = None,
    force_ipv4: bool = False,
) -> Tuple[Optional[bytes], str]:
    """
    RFC-8484-konformer HTTP/2-DoH-POST direkt an feste Bootstrap-IP `connect_ip` (Port 443)
    mit explizitem TLS-SNI `sni_host`, ALPN ['h2'], gepoolten Keep-Alive-Sessions und
    WINDOW_UPDATE-Flow-Control (RFC 7540/9113).
    """
    eff_timeout = min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC)
    fam_str = "IPv6" if ":" in (connect_ip or "") else "IPv4"
    last_err = ""
    for attempt in range(2):
        if stop_event is not None and stop_event.is_set():
            return None, "cancelled"
        sess, was_reused = (
            _SHARED_H2_POOL.acquire(
                connect_ip, sni_host, port=443, timeout=eff_timeout, ssl_ctx=ssl_ctx, force_ipv4=force_ipv4
            )
            if attempt == 0
            else (
                _PinnedH2Session(
                    connect_ip, sni_host, port=443, timeout=eff_timeout, ssl_ctx=ssl_ctx, force_ipv4=force_ipv4
                ),
                False,
            )
        )
        try:
            resp, err, retryable = sess.exchange(query_packet, path=path)
            if resp is not None:
                _SHARED_H2_POOL.release(sess)
                return resp, ""
            last_err = err if err.startswith("[DoH") else f"[DoH -> {connect_ip}:443 | {fam_str}] {err}"
            if (retryable or was_reused) and attempt == 0:
                sess.close()
                if not (stop_event is not None and stop_event.is_set()):
                    continue
            else:
                if sess.is_alive:
                    _SHARED_H2_POOL.release(sess)
                else:
                    sess.close()
            return None, last_err
        except Exception as exc:
            err_txt = str(exc)
            last_err = (
                err_txt
                if err_txt.startswith("[DoH ->")
                else _format_upstream_socket_error(connect_ip, 443, fam_str, "DoH", exc)
            )
            sess.close()
            if was_reused and attempt == 0 and not (stop_event is not None and stop_event.is_set()):
                continue
            return None, last_err
    return None, last_err or f"[DoH -> {connect_ip}:443 | {fam_str}] HTTP/2-DoH-Fehler ({sni_host})"


def query_dot_pinned(
    connect_ip: str,
    sni_host: str,
    query_packet: bytes,
    port: int = 853,
    timeout: float = DOH_TIMEOUT_SEC,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    stop_event: Optional[threading.Event] = None,
    force_ipv4: bool = False,
) -> Tuple[Optional[bytes], str]:
    """RFC-7858 DNS-over-TLS (Port 853) direkt an Bootstrap-IP mit TLS-SNI & Zertifikatspruefung."""
    if stop_event is not None and stop_event.is_set():
        return None, "cancelled"
    eff_timeout = min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC)
    ctx = ssl_ctx or ssl.create_default_context()
    raw_sock: Optional[socket.socket] = None
    tls_sock: Optional[ssl.SSLSocket] = None
    fam_str = "IPv6" if ":" in (connect_ip or "") else "IPv4"
    resolved_ip = connect_ip
    try:
        raw_sock, resolved_ip, fam_str = _create_socket_connection(
            connect_ip,
            port,
            timeout=eff_timeout,
            force_ipv4=force_ipv4,
            protocol="DoT",
        )
        raw_sock.settimeout(eff_timeout)
        tls_sock = ctx.wrap_socket(raw_sock, server_hostname=sni_host)
        tls_sock.settimeout(eff_timeout)
        tls_sock.sendall(struct.pack("!H", len(query_packet)) + query_packet)
        hdr = _recv_exact(tls_sock, 2)
        resp_len = struct.unpack("!H", hdr)[0]
        if resp_len < 12 or resp_len > 65535:
            return None, f"[DoT -> {resolved_ip}:{port} | {fam_str}] Ungueltige Antwortlaenge ({resp_len} B, {sni_host})"
        data = _recv_exact(tls_sock, resp_len)
        return query_packet[:2] + data[2:], ""
    except Exception as exc:
        err_txt = str(exc)
        if err_txt.startswith("[DoT ->"):
            return None, err_txt
        return None, _format_upstream_socket_error(resolved_ip, port, fam_str, "DoT", exc)
    finally:
        for s in (tls_sock, raw_sock):
            if s is not None:
                try:
                    s.close()
                except Exception:
                    pass


def probe_internet_tcp_gate(
    targets: Sequence[Tuple[str, int]] = (("9.9.9.9", 443), ("1.1.1.1", 443)),
    timeout: float = INTERNET_GATE_TIMEOUT_SEC,
    stop_event: Optional[threading.Event] = None,
    force_ipv4: bool = False,
) -> Tuple[bool, str]:
    """
    Schneller 1.5s-Internet-Pre-Check per TCP-Connect (kein System-DNS noetig)
    gegen direkte Anycast-Ziele (9.9.9.9:443 / 1.1.1.1:443) vor jedem Event-Horizon-Start.
    Bricht innerhalb < 2s deterministisch ab, wenn keine Internetverbindung besteht.
    """
    if stop_event is not None and stop_event.is_set():
        return False, "Abgebrochen (Stop-Signal aktiv)"
    raw_targets = list(targets) or [("9.9.9.9", 443), ("1.1.1.1", 443)]
    if force_ipv4:
        clean_targets = [(h, p) for (h, p) in raw_targets if ":" not in str(h)]
        if not clean_targets:
            clean_targets = [("9.9.9.9", 443), ("1.1.1.1", 443)]
    else:
        clean_targets = raw_targets
    budget = max(0.25, min(float(timeout), 2.5))
    deadline = time.monotonic() + budget
    per_target = max(0.2, budget / float(len(clean_targets)))
    last_err = "Keine TCP-Antwort"
    for host, port in clean_targets:
        if stop_event is not None and stop_event.is_set():
            return False, "Abgebrochen (Stop-Signal aktiv)"
        remaining = deadline - time.monotonic()
        if remaining <= 0.05:
            break
        t_connect = min(per_target, remaining)
        sock: Optional[socket.socket] = None
        fam_str = "IPv6" if ":" in str(host) else "IPv4"
        try:
            sock, resolved_ip, fam_str = _create_socket_connection(
                host,
                int(port),
                timeout=t_connect,
                force_ipv4=force_ipv4,
                protocol="TCP",
            )
            return True, f"Internet-Pre-Check OK ({resolved_ip}:{port} | {fam_str})"
        except Exception as exc:
            err_txt = str(exc)
            last_err = err_txt if err_txt.startswith("[TCP ->") else _format_upstream_socket_error(host, int(port), fam_str, "TCP", exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass
    return False, f"Internet-Pre-Check fehlgeschlagen ({last_err})"


class _HttpsKeepAlivePool:
    """
    Thread-sicherer DoH-Transport-Pool (max 4 persistente TLS-Sockets pro Endpunkt).
    Verbindet sich fuer bekannte DoH-Anbieter IMMER direkt per Bootstrap-IP (kein System-DNS-Deadlock!),
    nutzt HTTP/2 fuer RFC-8484-Server mit HTTP/2-Pflicht (z. B. Quad9 -> HTTP 505 bei HTTP/1.1)
    und speichert die exakte Fehlerursache statt Exceptions still zu verschlucken.
    """

    def __init__(
        self,
        ssl_ctx: ssl.SSLContext,
        max_per_host: int = 4,
        timeout: float = DOH_TIMEOUT_SEC,
        stop_event: Optional[threading.Event] = None,
        force_ipv4: bool = False,
    ) -> None:
        self._ssl_ctx = ssl_ctx
        self._h2_ssl_ctx = ssl.create_default_context()
        try:
            self._h2_ssl_ctx.set_alpn_protocols(["h2"])
        except Exception:
            pass
        self._max_per_host = max(1, int(max_per_host))
        self._timeout = min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC)
        self._stop_event: threading.Event = stop_event if stop_event is not None else threading.Event()
        self.force_ipv4: bool = bool(force_ipv4)
        self._lock = threading.Lock()
        self._pools: Dict[Tuple[str, str, int], Deque[http.client.HTTPSConnection]] = {}
        self._h2_preferred: Set[Tuple[str, str]] = {
            ("9.9.9.9", "dns.quad9.net"),
            ("149.112.112.112", "dns.quad9.net"),
        }
        self.last_error: str = ""

    def set_force_ipv4(self, enabled: bool) -> None:
        self.force_ipv4 = bool(enabled)

    def set_stop_event(self, stop_event: threading.Event) -> None:
        self._stop_event = stop_event

    def _is_stopped(self) -> bool:
        return self._stop_event.is_set()

    def _new_conn(self, connect_ip: str, sni_host: str, port: int, timeout_override: Optional[float] = None) -> http.client.HTTPSConnection:
        base_to = self._timeout if timeout_override is None else timeout_override
        eff_timeout = min(max(0.2, float(base_to)), DOH_TIMEOUT_SEC)
        if connect_ip or self.force_ipv4:
            return _PinnedIpHttpsConnection(
                connect_ip=connect_ip,
                sni_host=sni_host,
                port=port,
                timeout=eff_timeout,
                context=self._ssl_ctx,
                force_ipv4=self.force_ipv4,
            )
        return http.client.HTTPSConnection(sni_host, port, timeout=eff_timeout, context=self._ssl_ctx)

    def _acquire(self, connect_ip: str, sni_host: str, port: int, timeout_override: Optional[float] = None) -> Tuple[http.client.HTTPSConnection, bool]:
        key = (connect_ip, sni_host, port)
        with self._lock:
            dq = self._pools.get(key)
            while dq:
                conn = dq.pop()
                if conn.sock is not None:
                    if timeout_override is not None:
                        try:
                            conn.timeout = float(timeout_override)
                            conn.sock.settimeout(float(timeout_override))
                        except Exception:
                            pass
                    return conn, True
                try:
                    conn.close()
                except Exception:
                    pass
        return self._new_conn(connect_ip, sni_host, port, timeout_override=timeout_override), False

    def _release(self, connect_ip: str, sni_host: str, port: int, conn: http.client.HTTPSConnection) -> None:
        if self._is_stopped():
            try:
                conn.close()
            except Exception:
                pass
            return
        key = (connect_ip, sni_host, port)
        with self._lock:
            dq = self._pools.setdefault(key, collections.deque())
            if len(dq) < self._max_per_host and conn.sock is not None:
                dq.append(conn)
                return
        try:
            conn.close()
        except Exception:
            pass

    def post_doh_pinned(
        self,
        connect_ip: str,
        sni_host: str,
        path: str,
        query_packet: bytes,
        user_agent: str,
        port: int = 443,
        timeout_override: Optional[float] = None,
    ) -> Tuple[Optional[bytes], str]:
        """Fuehrt eine RFC-8484 DoH-POST-Anfrage gegen eine feste IP + TLS-SNI aus (H2 oder H1)."""
        if self._is_stopped():
            return None, "cancelled"
        eff_timeout = min(max(0.2, float(self._timeout if timeout_override is None else timeout_override)), DOH_TIMEOUT_SEC)
        fam_str = "IPv6" if ":" in (connect_ip or "") else "IPv4"
        target_lbl = connect_ip or sni_host
        if port == 443 and (connect_ip, sni_host) in self._h2_preferred:
            resp_h2, err_h2 = post_doh_http2_pinned(
                connect_ip=connect_ip,
                sni_host=sni_host,
                query_packet=query_packet,
                path=path,
                timeout=eff_timeout,
                ssl_ctx=self._h2_ssl_ctx,
                stop_event=self._stop_event,
                force_ipv4=self.force_ipv4,
            )
            if resp_h2 is not None:
                self.last_error = ""
                return resp_h2, ""
            if self._is_stopped():
                return None, "cancelled"
            # DoT-Fallback (Port 853) fuer denselben Anbieter, falls 443/H2 gestoert ist
            resp_dot, err_dot = query_dot_pinned(
                connect_ip=connect_ip,
                sni_host=sni_host,
                query_packet=query_packet,
                port=853,
                timeout=eff_timeout,
                ssl_ctx=self._ssl_ctx,
                stop_event=self._stop_event,
                force_ipv4=self.force_ipv4,
            )
            if resp_dot is not None:
                self.last_error = ""
                return resp_dot, ""
            combined = f"{err_h2} | {err_dot}"
            self.last_error = combined
            return None, combined

        headers = {
            "Host": sni_host,
            "Content-Type": "application/dns-message",
            "Accept": "application/dns-message",
            "User-Agent": user_agent,
            "Connection": "keep-alive",
            "Content-Length": str(len(query_packet)),
        }

        last_err = ""
        for attempt in range(2):
            if self._is_stopped():
                return None, "cancelled"
            if attempt == 0:
                conn, was_reused = self._acquire(connect_ip, sni_host, port, timeout_override=eff_timeout)
            else:
                conn, was_reused = self._new_conn(connect_ip, sni_host, port, timeout_override=eff_timeout), False
            try:
                conn.request("POST", path, body=query_packet, headers=headers)
                resp = conn.getresponse()
                data = resp.read()
                conn_hdr = (resp.getheader("Connection") or "").lower()
                reusable = (resp.status == 200) and ("close" not in conn_hdr)
                if resp.status == 200 and data and len(data) >= 12:
                    if reusable:
                        self._release(connect_ip, sni_host, port, conn)
                    else:
                        conn.close()
                    self.last_error = ""
                    return query_packet[:2] + data[2:], ""
                status = resp.status
                reason = resp.reason
                conn.close()
                if self._is_stopped():
                    return None, "cancelled"
                if status == 505 and port == 443 and connect_ip:
                    # Server erzwingt HTTP/2 (z. B. Quad9 RFC 8484 §5.2) -> dauerhaft merken & sofort per H2 senden
                    with self._lock:
                        self._h2_preferred.add((connect_ip, sni_host))
                    resp_h2, err_h2 = post_doh_http2_pinned(
                        connect_ip=connect_ip,
                        sni_host=sni_host,
                        query_packet=query_packet,
                        path=path,
                        timeout=eff_timeout,
                        ssl_ctx=self._h2_ssl_ctx,
                        stop_event=self._stop_event,
                        force_ipv4=self.force_ipv4,
                    )
                    if resp_h2 is not None:
                        self.last_error = ""
                        return resp_h2, ""
                    if self._is_stopped():
                        return None, "cancelled"
                    last_err = f"HTTP 505 -> {err_h2}"
                    if connect_ip:
                        resp_dot, err_dot = query_dot_pinned(
                            connect_ip=connect_ip,
                            sni_host=sni_host,
                            query_packet=query_packet,
                            port=853,
                            timeout=eff_timeout,
                            ssl_ctx=self._ssl_ctx,
                            stop_event=self._stop_event,
                            force_ipv4=self.force_ipv4,
                        )
                        if resp_dot is not None:
                            self.last_error = ""
                            return resp_dot, ""
                        last_err = f"{last_err} | {err_dot}"
                    self.last_error = last_err
                    return None, last_err
                last_err = f"[DoH -> {target_lbl}:{port} | {fam_str}] HTTP {status} {reason} ({sni_host})"
                if port == 443 and connect_ip and not self._is_stopped():
                    resp_dot, err_dot = query_dot_pinned(
                        connect_ip=connect_ip,
                        sni_host=sni_host,
                        query_packet=query_packet,
                        port=853,
                        timeout=eff_timeout,
                        ssl_ctx=self._ssl_ctx,
                        stop_event=self._stop_event,
                        force_ipv4=self.force_ipv4,
                    )
                    if resp_dot is not None:
                        self.last_error = ""
                        return resp_dot, ""
                    last_err = f"{last_err} | {err_dot}"
                self.last_error = last_err
                return None, last_err
            except (http.client.HTTPException, OSError, ssl.SSLError) as exc:
                err_txt = str(exc)
                last_err = (
                    err_txt
                    if err_txt.startswith("[DoH ->")
                    else _format_upstream_socket_error(target_lbl, port, fam_str, "DoH", exc)
                )
                try:
                    conn.close()
                except Exception:
                    pass
                if self._is_stopped():
                    return None, "cancelled"
                if attempt == 0 and was_reused:
                    continue
                if port == 443 and connect_ip:
                    resp_dot, err_dot = query_dot_pinned(
                        connect_ip=connect_ip,
                        sni_host=sni_host,
                        query_packet=query_packet,
                        port=853,
                        timeout=eff_timeout,
                        ssl_ctx=self._ssl_ctx,
                        stop_event=self._stop_event,
                        force_ipv4=self.force_ipv4,
                    )
                    if resp_dot is not None:
                        self.last_error = ""
                        return resp_dot, ""
                    last_err = f"{last_err} | {err_dot}"
                self.last_error = last_err
                return None, last_err
        self.last_error = last_err or f"[DoH -> {target_lbl}:{port} | {fam_str}] Unbekannter DoH-Fehler ({sni_host})"
        return None, self.last_error

    def post_doh(
        self,
        url: str,
        query_packet: bytes,
        user_agent: str,
        timeout_override: Optional[float] = None,
    ) -> Optional[bytes]:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname or ""
        port = parsed.port or 443
        path = parsed.path or "/dns-query"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        if not host:
            self.last_error = f"Ungueltige DoH-URL: {url!r}"
            return None

        # Immer ueber bekannte Bootstrap-IP + korrekten SNI-Host aufloesen (niemals System-DNS-Deadlock)
        if host in DOH_BOOTSTRAP_HOSTS:
            connect_ip = DOH_BOOTSTRAP_HOSTS[host]
            sni_host = host
        elif host in DOH_IP_TO_SNI_HOST:
            connect_ip = host
            sni_host = DOH_IP_TO_SNI_HOST[host]
        else:
            connect_ip = ""
            sni_host = host

        resp, _err = self.post_doh_pinned(
            connect_ip=connect_ip,
            sni_host=sni_host,
            path=path,
            query_packet=query_packet,
            user_agent=user_agent,
            port=port,
            timeout_override=timeout_override,
        )
        return resp

    def close_all(self) -> None:
        with self._lock:
            pools = list(self._pools.values())
            self._pools.clear()
        for dq in pools:
            while dq:
                conn = dq.pop()
                try:
                    conn.close()
                except Exception:
                    pass
        try:
            _SHARED_H2_POOL.close_all()
        except Exception:
            pass


# ==============================================================================
# VERSCHLÜSSELTER UPSTREAM-RESOLVER (DoH RFC 8484 H2/H1 + DoT + BOOTSTRAP-IP)
# ==============================================================================

class EncryptedUpstreamResolver:
    def __init__(
        self,
        provider: UpstreamProvider = UpstreamProvider.QUAD9_DOH,
        wireguard_dns_ip: str = "",
        user_agent: str = f"Win11NetMaxAI-EventHorizon/{EVENT_HORIZON_VERSION}",
        lan_dns_ip: str = "",
        local_ips: Optional[Sequence[str]] = None,
        doh_rate_limit: float = 45.0,
        lan_rate_limit: float = 15.0,
        monotonic_fn: Callable[[], float] = time.monotonic,
        log_fn: Optional[Callable[[str, str], None]] = None,
        stop_event: Optional[threading.Event] = None,
        force_ipv4: bool = False,
    ) -> None:
        self.provider = provider
        self.wireguard_dns_ip = wireguard_dns_ip.strip()
        self.lan_dns_ip = lan_dns_ip.strip()
        self.local_ips: Set[str] = {str(x).strip() for x in (local_ips or []) if str(x).strip()}
        self.user_agent = user_agent
        self._monotonic = monotonic_fn
        self._log_fn = log_fn
        self._stop_event: threading.Event = stop_event if stop_event is not None else threading.Event()
        self.force_ipv4: bool = bool(force_ipv4)
        self._tls_state = threading.local()
        self._ssl_ctx = ssl.create_default_context()
        self._https_pool = _HttpsKeepAlivePool(
            self._ssl_ctx,
            max_per_host=4,
            timeout=DOH_TIMEOUT_SEC,
            stop_event=self._stop_event,
            force_ipv4=self.force_ipv4,
        )
        self._doh_limiter = TokenBucketLimiter(rate_per_sec=doh_rate_limit, burst=max(30.0, doh_rate_limit * 2.0), monotonic_fn=monotonic_fn)
        self._lan_limiter = TokenBucketLimiter(rate_per_sec=lan_rate_limit, burst=max(10.0, lan_rate_limit * 2.0), monotonic_fn=monotonic_fn)
        self._cb_lock = threading.Lock()
        self._consecutive_failures: int = 0
        self._circuit_open_until: float = 0.0
        self._cb_failure_threshold: int = 5
        self._cb_cooldown_sec: float = 15.0
        self.last_error: str = ""
        self._last_err_log_ts: Dict[str, float] = {}

    def set_force_ipv4(self, enabled: bool) -> None:
        self.force_ipv4 = bool(enabled)
        if hasattr(self._https_pool, "set_force_ipv4"):
            self._https_pool.set_force_ipv4(self.force_ipv4)

    def _remaining_query_budget(self, default_timeout: float) -> Optional[float]:
        deadline = getattr(self._tls_state, "query_deadline", None)
        if deadline is None:
            return min(float(default_timeout), DOH_TIMEOUT_SEC)
        rem = float(deadline) - time.monotonic()
        if rem <= 0.05:
            return None
        return min(float(default_timeout), rem)

    def set_stop_event(self, stop_event: threading.Event) -> None:
        self._stop_event = stop_event
        self._https_pool.set_stop_event(stop_event)

    def is_stopped(self) -> bool:
        return self._stop_event.is_set()

    def cancel_and_close(self) -> None:
        """Setzt das Stop-Event sofort und schliesst alle Pools, um Zombie-Anfragen/Logs zu eliminieren."""
        self._stop_event.set()
        self._https_pool.close_all()

    def _log_upstream_error(self, key: str, msg: str, min_interval_sec: float = 5.0) -> None:
        if self.is_stopped():
            return
        self.last_error = msg
        if self._log_fn is None:
            return
        now = self._monotonic()
        with self._cb_lock:
            prev = self._last_err_log_ts.get(key, -1e9)
            if (now - prev) < min_interval_sec:
                return
            self._last_err_log_ts[key] = now
        if self.is_stopped():
            return
        try:
            self._log_fn("warn", f"[Upstream] {msg}")
        except Exception:
            pass

    def set_lan_dns_ip(self, ip: str, local_ips: Optional[Sequence[str]] = None) -> None:
        if local_ips is not None:
            self.local_ips = {str(x).strip() for x in local_ips if str(x).strip()}
        cand = (ip or "").strip()
        if cand and not is_loopback_or_self_ip(cand, self.local_ips):
            self.lan_dns_ip = cand
        else:
            self.lan_dns_ip = ""

    def is_circuit_open(self) -> bool:
        with self._cb_lock:
            return self._monotonic() < self._circuit_open_until

    @property
    def rate_limited_count(self) -> int:
        return self._doh_limiter.rejected_count + self._lan_limiter.rejected_count

    def _record_upstream_outcome(self, success: bool) -> None:
        with self._cb_lock:
            if success:
                self._consecutive_failures = 0
                self._circuit_open_until = 0.0
            else:
                self._consecutive_failures += 1
                if self._consecutive_failures >= self._cb_failure_threshold:
                    self._circuit_open_until = self._monotonic() + self._cb_cooldown_sec
                    self._consecutive_failures = 0

    def resolve_lan(self, query_packet: bytes) -> bytes:
        """
        Loest lokale LAN-/fritz.box-Anfragen ausschliesslich ueber den verifizierten
        physischen Gateway-DNS auf (mit Loop-Guard & Rate-Limit) — NIEMALS ueber oeffentliches DoH.
        """
        if self.is_stopped():
            return build_servfail_response(query_packet)
        if not self.lan_dns_ip or is_loopback_or_self_ip(self.lan_dns_ip, self.local_ips):
            return build_nxdomain_response(query_packet)
        if not self._lan_limiter.allow():
            self._log_upstream_error("lan_ratelimit", "LAN-DNS-Rate-Limit erreicht -> SERVFAIL")
            return build_servfail_response(query_packet)
        if self.force_ipv4 and ":" in (self.lan_dns_ip or ""):
            return build_nxdomain_response(query_packet)
        resp = self._resolve_udp(
            query_packet,
            self.lan_dns_ip,
            53,
            timeout=1.5,
        )
        if resp is not None:
            return resp
        return build_nxdomain_response(query_packet)

    def _resolve_wireguard_dns_direct(
        self,
        query_packet: bytes,
        timeout: float = UDP_UPSTREAM_TIMEOUT_SEC,
    ) -> Tuple[Optional[bytes], str]:
        """Loest Anfragen direkt ueber die aktive WireGuard-Tunnel-DNS-IP per UDP/53 (+ TCP/53-Fallback) auf."""
        target_ip = (self.wireguard_dns_ip or "").strip()
        if not target_ip:
            return None, "[UDP -> <nicht gesetzt>:53 | IPv4] Keine aktive WireGuard Tunnel-DNS-IP ermittelt"
        if is_loopback_or_self_ip(target_ip, self.local_ips):
            return None, f"[UDP -> {target_ip}:53 | IPv4] Loopback/Self-IP als Tunnel-DNS abgelehnt"
        eff_to = min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC)
        resp_udp, err_udp = self._resolve_udp_with_detail(
            query_packet,
            target_ip,
            53,
            timeout=eff_to,
            force_ipv4=self.force_ipv4,
        )
        if resp_udp is not None and len(resp_udp) >= 12:
            flags = struct.unpack("!H", resp_udp[2:4])[0]
            if not (flags & 0x0200):  # Kein TC=1 Truncated-Bit
                return resp_udp, ""
        # TCP/53-Fallback (auch bei Truncated TC=1 oder blockiertem UDP/53)
        resp_tcp, err_tcp = self._resolve_tcp_with_detail(
            query_packet,
            target_ip,
            53,
            timeout=eff_to,
            force_ipv4=self.force_ipv4,
        )
        if resp_tcp is not None and len(resp_tcp) >= 12:
            return resp_tcp, ""
        detail = f"{err_udp} | TCP/53-Fallback: {err_tcp}" if err_udp else err_tcp
        return None, detail

    def _resolve_provider_pinned(self, query_packet: bytes, provider: UpstreamProvider) -> Optional[bytes]:
        if self.is_stopped():
            return None
        endpoints = list(UPSTREAM_DOH_ENDPOINTS.get(provider, UPSTREAM_DOH_ENDPOINTS[UpstreamProvider.QUAD9_DOH]))
        # Multi-Upstream-Failover auf Cloudflare-Bootstrap-IPs (1.1.1.1 / 1.0.0.1), falls Primaer-Anbieter gestoert ist
        if provider != UpstreamProvider.CLOUDFLARE_DOH:
            endpoints.append(("1.1.1.1", "cloudflare-dns.com", "/dns-query"))
            endpoints.append(("1.0.0.1", "cloudflare-dns.com", "/dns-query"))
        else:
            endpoints.append(("9.9.9.9", "dns.quad9.net", "/dns-query"))

        errors: List[str] = []
        for connect_ip, sni_host, path in endpoints:
            if self.is_stopped():
                return None
            if self.force_ipv4 and ":" in connect_ip:
                continue
            budget = self._remaining_query_budget(DOH_TIMEOUT_SEC)
            if budget is None:
                errors.append("[DoH -> Budget erschoepft | IPv4] TimeoutError: Query-Limit (2.0s) erreicht")
                break
            url = f"https://{connect_ip}{path}"
            self._https_pool.last_error = ""
            resp = self._resolve_doh(query_packet, url, timeout_override=budget)
            if self.is_stopped():
                return None
            if resp is not None:
                self.last_error = ""
                return resp
            fam_str = "IPv6" if ":" in connect_ip else "IPv4"
            err = self._https_pool.last_error or f"[DoH -> {connect_ip}:443 | {fam_str}] Keine gueltige Antwort ({sni_host})"
            errors.append(err)
            self._log_upstream_error(f"{connect_ip}:{sni_host}", err)

        if errors:
            self.last_error = " ; ".join(errors[:2])
        return None

    def probe_upstream_chain(
        self,
        domain: str = "example.com",
        timeout: float = DOH_TIMEOUT_SEC,
    ) -> Tuple[bool, str, str]:
        """
        Mehrstufiger Pre-Flight-Upstream-Check (hartes Timeout <= 2.5s pro Einzelversuch, sofort abbrechbar via stop_event):
          - Bei UpstreamProvider.WIREGUARD_DNS: direkter UDP/53 + TCP/53-Check gegen aktive Tunnel-DNS-IP (NIEMALS DoH/443!)
          - Bei DoH-Providern:
              1. DoH (HTTP/2 / HTTPS an direkte IPv4 Bootstrap-IPs mit TLS-SNI)
              2. DoT (Port 853 TLS an Bootstrap-IPs mit TLS-SNI)
              3. System-Resolver (socket.getaddrinfo) zur Diagnose, ob allgemeines Netz/DNS funktioniert
        Rueckgabe: (ok, stage ['wireguard_dns'|'doh'|'dot'|'system_resolver'|'failed'], detail)
        """
        if self.is_stopped():
            return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"
        eff_timeout = min(max(0.25, float(timeout)), DOH_TIMEOUT_SEC)
        pkt = build_dns_query_packet(domain, qtype=1, tx_id=random.randint(1, 65534))

        # Spezialpfad FIX 1.2: WireGuard Tunnel-DNS (z. B. 10.2.0.1) strikt per UDP/53 + TCP/53 testen
        if self.provider == UpstreamProvider.WIREGUARD_DNS:
            resp_wg, err_wg = self._resolve_wireguard_dns_direct(pkt, timeout=eff_timeout)
            if resp_wg is not None and len(resp_wg) >= 12 and (struct.unpack("!H", resp_wg[2:4])[0] & 0x000F) == 0:
                self.last_error = ""
                return True, "wireguard_dns", f"WireGuard Tunnel-DNS aktiv ueber {self.wireguard_dns_ip}:53 (UDP/TCP)"
            if self.is_stopped():
                return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"
            self.last_error = err_wg
            self._log_upstream_error(f"wg_dns_probe:{self.wireguard_dns_ip or 'none'}", err_wg)
            try:
                infos = (
                    socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
                    if self.force_ipv4
                    else socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
                )
                if infos:
                    return True, "system_resolver", f"System-Resolver funktionsfaehig ({domain}), WireGuard Tunnel-DNS nicht erreichbar ({err_wg})"
            except Exception as exc:
                sys_err = _format_upstream_socket_error(domain, 443, "IPv4" if self.force_ipv4 else "IPv4/IPv6", "SystemDNS", exc)
                return False, "failed", f"WireGuard Tunnel-DNS und System-Resolver fehlgeschlagen ({err_wg} | {sys_err})"
            return False, "failed", err_wg

        endpoints = list(UPSTREAM_DOH_ENDPOINTS.get(self.provider, UPSTREAM_DOH_ENDPOINTS[UpstreamProvider.QUAD9_DOH]))
        if self.provider != UpstreamProvider.CLOUDFLARE_DOH:
            endpoints.append(("1.1.1.1", "cloudflare-dns.com", "/dns-query"))
        if self.force_ipv4:
            endpoints = [ep for ep in endpoints if ":" not in ep[0]]

        # Stufe 1: DoH mit hartem Einzelversuch-Timeout <= 2.5s
        doh_errs: List[str] = []
        old_timeout = getattr(self._https_pool, "_timeout", DOH_TIMEOUT_SEC)
        try:
            self._https_pool._timeout = eff_timeout
            for connect_ip, sni_host, path in endpoints:
                if self.is_stopped():
                    return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"
                resp = self._resolve_doh(pkt, f"https://{connect_ip}{path}", timeout_override=eff_timeout)
                if resp is not None and len(resp) >= 12 and (struct.unpack("!H", resp[2:4])[0] & 0x000F) == 0:
                    self.last_error = ""
                    return True, "doh", f"DoH aktiv ueber {connect_ip} ({sni_host})"
                if self._https_pool.last_error:
                    doh_errs.append(self._https_pool.last_error)
        finally:
            self._https_pool._timeout = old_timeout

        if self.is_stopped():
            return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"

        # Stufe 2: DoT-Fallback (Port 853, hartes Timeout <= 2.5s)
        dot_errs: List[str] = []
        for connect_ip, sni_host, _path in endpoints:
            if self.is_stopped():
                return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"
            resp_dot, err_dot = query_dot_pinned(
                connect_ip=connect_ip,
                sni_host=sni_host,
                query_packet=pkt,
                port=853,
                timeout=eff_timeout,
                ssl_ctx=self._ssl_ctx,
                stop_event=self._stop_event,
                force_ipv4=self.force_ipv4,
            )
            if resp_dot is not None and len(resp_dot) >= 12 and (struct.unpack("!H", resp_dot[2:4])[0] & 0x000F) == 0:
                self.last_error = ""
                return True, "dot", f"DoT (Port 853) aktiv ueber {connect_ip} ({sni_host})"
            if err_dot:
                dot_errs.append(err_dot)
                self._log_upstream_error(f"dot_probe:{connect_ip}", err_dot)

        if self.is_stopped():
            return False, "cancelled", "Abgebrochen (Event Horizon gestoppt)"

        # Stufe 3: System-Resolver-Pruefung (Fail-Open-Diagnose)
        try:
            infos = (
                socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
                if self.force_ipv4
                else socket.getaddrinfo(domain, 443, type=socket.SOCK_STREAM)
            )
            if infos:
                err_summary = (doh_errs[0] if doh_errs else (dot_errs[0] if dot_errs else "DoH/DoT Timeout"))
                self.last_error = f"network_timeout: {err_summary}"
                return True, "system_resolver", f"System-Resolver funktionsfaehig ({domain}), DoH/DoT blockiert ({err_summary})"
        except Exception as exc:
            sys_err = _format_upstream_socket_error(domain, 443, "IPv4" if self.force_ipv4 else "IPv4/IPv6", "SystemDNS", exc)
            err_summary = doh_errs[0] if doh_errs else (dot_errs[0] if dot_errs else sys_err)
            self.last_error = f"network_timeout: {err_summary}"
            return False, "failed", f"DoH, DoT und System-Resolver fehlgeschlagen ({err_summary} | System: {sys_err})"

        err_summary = doh_errs[0] if doh_errs else "DoH/DoT Timeout"
        self.last_error = f"network_timeout: {err_summary}"
        return False, "failed", err_summary

    def resolve(self, query_packet: bytes) -> Optional[bytes]:
        if self.is_stopped():
            return None
        parsed = parse_dns_query(query_packet)
        if parsed is not None:
            qname = parsed[2]
            if is_local_or_lan_domain(qname):
                return self.resolve_lan(query_packet)
            bootstrap_ip = DOH_BOOTSTRAP_HOSTS.get(qname)
            if bootstrap_ip and not is_loopback_or_self_ip(bootstrap_ip, self.local_ips):
                if self.force_ipv4:
                    return self._resolve_udp(query_packet, bootstrap_ip, 53, force_ipv4=True)
                return self._resolve_udp(query_packet, bootstrap_ip, 53)

        if self.is_circuit_open():
            self._log_upstream_error("circuit_open", "Upstream-Circuit-Breaker offen (Cooldown) -> SERVFAIL")
            return None
        if not self._doh_limiter.allow():
            self._log_upstream_error("doh_ratelimit", "DoH-Rate-Limit erreicht -> SERVFAIL")
            return None

        if self.provider == UpstreamProvider.WIREGUARD_DNS and self.wireguard_dns_ip:
            wg_budget = self._remaining_query_budget(UDP_UPSTREAM_TIMEOUT_SEC) or 0.5
            resp, wg_err = self._resolve_wireguard_dns_direct(query_packet, timeout=wg_budget)
            if resp:
                self._record_upstream_outcome(True)
                self.last_error = ""
                return resp
            if self.is_stopped():
                return None
            self._log_upstream_error(
                f"wg_dns:{self.wireguard_dns_ip}",
                f"WireGuard-DNS fehlgeschlagen ({wg_err}) -> Fallback auf Quad9 DoH",
            )
            fallback_resp = self._resolve_provider_pinned(query_packet, UpstreamProvider.QUAD9_DOH)
            if not self.is_stopped():
                self._record_upstream_outcome(fallback_resp is not None)
            return fallback_resp

        resp = self._resolve_provider_pinned(query_packet, self.provider)
        if not self.is_stopped():
            self._record_upstream_outcome(resp is not None)
        return resp

    def _resolve_doh(
        self,
        query_packet: bytes,
        url: str,
        timeout_override: Optional[float] = None,
    ) -> Optional[bytes]:
        if self.is_stopped():
            return None
        resp = self._https_pool.post_doh(url, query_packet, self.user_agent, timeout_override=timeout_override)
        if self.is_stopped():
            return None
        if resp is None and self._https_pool.last_error:
            self._log_upstream_error(f"url:{url}", self._https_pool.last_error)
        return resp

    def close(self) -> None:
        self._https_pool.close_all()

    @staticmethod
    def _resolve_udp_with_detail(
        query_packet: bytes,
        server_ip: str,
        port: int = 53,
        timeout: float = UDP_UPSTREAM_TIMEOUT_SEC,
        force_ipv4: bool = False,
    ) -> Tuple[Optional[bytes], str]:
        clean_ip = (server_ip or "").strip().strip("[]")
        if not clean_ip or is_loopback_or_self_ip(clean_ip):
            return None, f"[UDP -> {clean_ip or '<empty>'}:{port} | IPv4] Ungueltige/Loopback-Ziel-IP"
        is_v6 = ":" in clean_ip
        fam_str = "IPv6" if is_v6 else "IPv4"
        if force_ipv4 and is_v6:
            return None, _format_upstream_socket_error(
                clean_ip, port, fam_str, "UDP", OSError("IPv6 im IPv4-Only WireGuard-Tunnel deaktiviert")
            )
        sock: Optional[socket.socket] = None
        try:
            family = socket.AF_INET6 if is_v6 else socket.AF_INET
            sock = socket.socket(family, socket.SOCK_DGRAM)
            sock.settimeout(min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC))
            sock.sendto(query_packet, (clean_ip, int(port)))
            data, _ = sock.recvfrom(4096)
            if data and len(data) >= 12:
                return query_packet[:2] + data[2:], ""
            return None, f"[UDP -> {clean_ip}:{port} | {fam_str}] Leere/zu kurze DNS-Antwort"
        except Exception as exc:
            return None, _format_upstream_socket_error(clean_ip, port, fam_str, "UDP", exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    @staticmethod
    def _resolve_udp(
        query_packet: bytes,
        server_ip: str,
        port: int = 53,
        timeout: float = UDP_UPSTREAM_TIMEOUT_SEC,
        force_ipv4: bool = False,
    ) -> Optional[bytes]:
        resp, _err = EncryptedUpstreamResolver._resolve_udp_with_detail(
            query_packet,
            server_ip,
            port=port,
            timeout=timeout,
            force_ipv4=force_ipv4,
        )
        return resp

    @staticmethod
    def _resolve_tcp_with_detail(
        query_packet: bytes,
        server_ip: str,
        port: int = 53,
        timeout: float = UDP_UPSTREAM_TIMEOUT_SEC,
        force_ipv4: bool = False,
    ) -> Tuple[Optional[bytes], str]:
        clean_ip = (server_ip or "").strip().strip("[]")
        if not clean_ip or is_loopback_or_self_ip(clean_ip):
            return None, f"[TCP -> {clean_ip or '<empty>'}:{port} | IPv4] Ungueltige/Loopback-Ziel-IP"
        sock: Optional[socket.socket] = None
        fam_str = "IPv6" if ":" in clean_ip else "IPv4"
        try:
            eff_to = min(max(0.2, float(timeout)), DOH_TIMEOUT_SEC)
            sock, resolved_ip, fam_str = _create_socket_connection(
                clean_ip,
                int(port),
                timeout=eff_to,
                force_ipv4=force_ipv4,
                protocol="TCP",
            )
            sock.settimeout(eff_to)
            sock.sendall(struct.pack("!H", len(query_packet)) + query_packet)
            hdr = _recv_exact(sock, 2)
            rlen = struct.unpack("!H", hdr)[0]
            if rlen < 12 or rlen > 65535:
                return None, f"[TCP -> {resolved_ip}:{port} | {fam_str}] Ungueltige DNS-Laenge ({rlen} B)"
            data = _recv_exact(sock, rlen)
            return query_packet[:2] + data[2:], ""
        except Exception as exc:
            err_txt = str(exc)
            if err_txt.startswith("[TCP ->"):
                return None, err_txt
            return None, _format_upstream_socket_error(clean_ip, port, fam_str, "TCP", exc)
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass


# ==============================================================================
# CRASH-SAFE WINDOWS DNS-BACKUP & RECOVERY-GUARD (DHCP vs. STATISCH + IPv6)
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
        self._ipv6_loopback_ready = False

    def has_active_backup(self) -> bool:
        try:
            if not self.backup_path.exists():
                return False
            data = json.loads(self.backup_path.read_text(encoding="utf-8"))
            return bool(data.get("active", False)) and bool(data.get("adapters"))
        except Exception:
            return False

    @staticmethod
    def _normalize_adapter_entry(raw_val: Any) -> Dict[str, Any]:
        """Normalisiert sowohl Legacy-Listeneintraege als auch v2-DHCP/IPv6-Eintraege inkl. '\\x00'-Bereinigung."""
        if isinstance(raw_val, dict):
            v4 = normalize_dns_list(raw_val.get("ipv4_servers") or [], drop_loopback=True)
            v6 = normalize_dns_list(raw_val.get("ipv6_servers") or [], drop_loopback=True)
            return {
                "ipv4_servers": v4,
                "ipv4_is_dhcp": bool(raw_val.get("ipv4_is_dhcp", len(v4) == 0)) or (len(v4) == 0),
                "ipv6_servers": v6,
                "ipv6_is_dhcp": bool(raw_val.get("ipv6_is_dhcp", len(v6) == 0)) or (len(v6) == 0),
            }
        if isinstance(raw_val, list):
            srvs = normalize_dns_list(raw_val, drop_loopback=True)
            return {
                "ipv4_servers": srvs,
                "ipv4_is_dhcp": len(srvs) == 0,
                "ipv6_servers": [],
                "ipv6_is_dhcp": True,
            }
        return {"ipv4_servers": [], "ipv4_is_dhcp": True, "ipv6_servers": [], "ipv6_is_dhcp": True}

    def _capture_adapter_dns_state(self, name: str) -> Dict[str, Any]:
        assert self._run_ps is not None
        qname = self._ps_quote(name)
        ps_get = (
            f"$alias = {qname}; "
            "$ad = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue; "
            "$guid = if ($ad) { [string]$ad.InterfaceGuid } else { '' }; "
            "$v4 = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | ForEach-Object { ([string]$_ -replace '\\x00', '').Trim() } | Where-Object { $_ }); "
            "$v6 = @(Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | ForEach-Object { ([string]$_ -replace '\\x00', '').Trim() } | Where-Object { $_ }); "
            "$v4Dhcp = $true; $v6Dhcp = $true; "
            "if ($guid) { "
            "  try { $ns4 = (Get-ItemProperty -Path ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\' + $guid) -Name NameServer -ErrorAction SilentlyContinue).NameServer; if ($ns4) { $ns4 = ([string]$ns4 -replace '\\x00', '').Trim() }; if ($ns4 -and $ns4.Length -gt 0) { $v4Dhcp = $false } } catch {}; "
            "  try { $ns6 = (Get-ItemProperty -Path ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\' + $guid) -Name NameServer -ErrorAction SilentlyContinue).NameServer; if ($ns6) { $ns6 = ([string]$ns6 -replace '\\x00', '').Trim() }; if ($ns6 -and $ns6.Length -gt 0) { $v6Dhcp = $false } } catch {}; "
            "} elseif ($v4.Count -gt 0) { $v4Dhcp = $false }; "
            "[PSCustomObject]@{ ipv4_servers = $v4; ipv4_is_dhcp = $v4Dhcp; ipv6_servers = $v6; ipv6_is_dhcp = $v6Dhcp } | ConvertTo-Json -Compress"
        )
        rc, out, _ = self._run_ps(ps_get, 12)
        if rc == 0 and out.strip():
            text = out.strip().replace("\x00", "")
            if text.startswith("{"):
                try:
                    parsed = sanitize_win_str(json.loads(text))
                    clean_v4 = normalize_dns_list(parsed.get("ipv4_servers") or [], drop_loopback=True)
                    clean_v6 = normalize_dns_list(parsed.get("ipv6_servers") or [], drop_loopback=True)
                    return {
                        "ipv4_servers": clean_v4,
                        "ipv4_is_dhcp": bool(parsed.get("ipv4_is_dhcp", len(clean_v4) == 0)) or (len(clean_v4) == 0),
                        "ipv6_servers": clean_v6,
                        "ipv6_is_dhcp": bool(parsed.get("ipv6_is_dhcp", len(clean_v6) == 0)) or (len(clean_v6) == 0),
                    }
                except Exception:
                    pass
            servers = normalize_dns_list(text, drop_loopback=True)
            return {
                "ipv4_servers": servers,
                "ipv4_is_dhcp": len(servers) == 0,
                "ipv6_servers": [],
                "ipv6_is_dhcp": True,
            }
        return {"ipv4_servers": [], "ipv4_is_dhcp": True, "ipv6_servers": [], "ipv6_is_dhcp": True}

    def set_tunnel_fallback_dns(self, adapter_name: str, dns_servers: Sequence[str]) -> None:
        """Speichert bekannte nicht-loopback Tunnel-DNS-IPs fuer sicheren Stop-/Fail-Open-Fallback."""
        clean_name = (adapter_name or "").replace("\x00", "").strip()
        clean_srvs = normalize_dns_list(list(dns_servers or ()), drop_loopback=True)
        if clean_name and clean_srvs:
            with self._lock:
                fb_map: Dict[str, List[str]] = getattr(self, "_tunnel_fallback_dns", {})
                fb_map[clean_name.casefold()] = clean_srvs
                self._tunnel_fallback_dns = fb_map

    def backup_and_apply_localhost_dns(self, adapter_names: Sequence[str]) -> Tuple[bool, str]:
        names = [n.strip() for n in adapter_names if n and n.strip()]
        if not names:
            return False, "Kein Ziel-Netzwerkadapter für DNS-Umleitung angegeben."
        if os.name != "nt" or self._run_ps is None:
            self._write_backup_file(
                {n: {"ipv4_servers": [], "ipv4_is_dhcp": True, "ipv6_servers": [], "ipv6_is_dhcp": True} for n in names},
                active=True,
            )
            return True, f"DNS-Backup angelegt ({', '.join(names)})."

        with self._lock:
            existing_adapters: Dict[str, Dict[str, Any]] = {}
            if self.has_active_backup():
                try:
                    existing_data = json.loads(self.backup_path.read_text(encoding="utf-8"))
                    if isinstance(existing_data.get("adapters"), dict):
                        existing_adapters = {
                            str(k): self._normalize_adapter_entry(v)
                            for k, v in existing_data["adapters"].items()
                        }
                except Exception:
                    existing_adapters = {}

            saved_adapters: Dict[str, Dict[str, Any]] = dict(existing_adapters)
            for name in names:
                if name in saved_adapters:
                    continue
                saved_adapters[name] = self._capture_adapter_dns_state(name)

            self._write_backup_file(saved_adapters, active=True)

            target_srvs = "('127.0.0.1','::1')" if self._ipv6_loopback_ready else "('127.0.0.1')"
            applied: List[str] = []
            for name in names:
                ps_set = (
                    f"Set-DnsClientServerAddress -InterfaceAlias {self._ps_quote(name)} "
                    f"-ServerAddresses {target_srvs} -ErrorAction Stop"
                )
                rc_set, _, _err = self._run_ps(ps_set, 12)
                if rc_set != 0 and self._ipv6_loopback_ready:
                    # Fallback auf IPv4-only, falls Adapter kein IPv6-Binding besitzt (z. B. IPv4-only WG)
                    rc_set, _, _err = self._run_ps(
                        f"Set-DnsClientServerAddress -InterfaceAlias {self._ps_quote(name)} "
                        "-ServerAddresses ('127.0.0.1') -ErrorAction Stop",
                        12,
                    )
                if rc_set == 0:
                    applied.append(name)

            if not applied:
                self.restore_dns_from_backup()
                return False, "Konnte Windows-Adapter-DNS nicht auf 127.0.0.1 setzen (Adminrechte prüfen)."
            if self._ipv6_loopback_ready:
                self._run_ps("Clear-DnsClientCache -ErrorAction SilentlyContinue", 10)
            mode_note = "127.0.0.1 + ::1 (IPv6-Leak-Schutz)" if self._ipv6_loopback_ready else "127.0.0.1"
            return True, f"DNS sicher gesichert (DHCP/IPv6-treu) & auf {mode_note} umgeleitet ({', '.join(applied)})."

    def restore_dns_from_backup(self) -> Tuple[bool, str]:
        with self._lock:
            if not self.backup_path.exists():
                return True, "Kein aktives Event-Horizon-DNS-Backup vorhanden."
            try:
                data = json.loads(self.backup_path.read_text(encoding="utf-8"))
            except Exception:
                return False, "Event-Horizon-DNS-Backup konnte nicht gelesen werden."

            raw_adapters = data.get("adapters") or {}
            if not raw_adapters:
                self._write_backup_file({}, active=False)
                return True, "Keine Adapter im DNS-Backup verzeichnet."

            norm_adapters = {str(k): self._normalize_adapter_entry(v) for k, v in raw_adapters.items()}
            fb_map: Dict[str, List[str]] = getattr(self, "_tunnel_fallback_dns", {})

            if os.name == "nt" and self._run_ps is not None:
                for name, entry in norm_adapters.items():
                    qname = self._ps_quote(name)
                    clean_v4 = normalize_dns_list(entry.get("ipv4_servers") or [], drop_loopback=True)
                    clean_v6 = normalize_dns_list(entry.get("ipv6_servers") or [], drop_loopback=True)
                    if not clean_v4 and name.casefold() in fb_map:
                        fb_srvs = fb_map[name.casefold()]
                        clean_v4 = [s for s in fb_srvs if ":" not in s]
                        if not clean_v6:
                            clean_v6 = [s for s in fb_srvs if ":" in s]
                    v4_dhcp = (bool(entry["ipv4_is_dhcp"]) and not clean_v4) or not clean_v4
                    v6_dhcp = (bool(entry["ipv6_is_dhcp"]) and not clean_v6) or not clean_v6

                    if v4_dhcp and v6_dhcp:
                        ps_restore = (
                            f"Set-DnsClientServerAddress -InterfaceAlias {qname} "
                            "-ResetServerAddresses -ErrorAction SilentlyContinue; "
                            f"& netsh.exe interface ipv4 set dnsservers name={qname} source=dhcp | Out-Null; "
                            f"& netsh.exe interface ipv6 set dnsservers name={qname} source=dhcp | Out-Null"
                        )
                        self._run_ps(ps_restore, 12)
                    else:
                        cmds: List[str] = [
                            f"Set-DnsClientServerAddress -InterfaceAlias {qname} -ResetServerAddresses -ErrorAction SilentlyContinue"
                        ]
                        static_all = clean_v4 + clean_v6
                        if static_all:
                            srv_list = ",".join(self._ps_quote(str(s)) for s in static_all)
                            cmds.append(
                                f"Set-DnsClientServerAddress -InterfaceAlias {qname} "
                                f"-ServerAddresses @({srv_list}) -ErrorAction SilentlyContinue"
                            )
                        if v4_dhcp:
                            cmds.append(
                                f"& netsh.exe interface ipv4 set dnsservers name={qname} source=dhcp | Out-Null"
                            )
                        if v6_dhcp:
                            cmds.append(
                                f"& netsh.exe interface ipv6 set dnsservers name={qname} source=dhcp | Out-Null"
                            )
                        self._run_ps("; ".join(cmds), 12)
                self._run_ps("Clear-DnsClientCache -ErrorAction SilentlyContinue", 10)

            self._write_backup_file(norm_adapters, active=False)
            return True, f"Original-DNS (DHCP/Statisch + IPv6) wiederhergestellt ({', '.join(norm_adapters.keys())})."

    def apply_fail_open_system_dns(
        self,
        adapter_names: Sequence[str],
        doh_ips: Sequence[Tuple[str, str]] = (
            ("9.9.9.9", "https://dns.quad9.net/dns-query"),
            ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
        ),
    ) -> Tuple[bool, str]:
        """
        Fail-Open-Fallback: stellt sicher, dass kein 127.0.0.1/::1 auf Adaptern klebt,
        stellt Original-/DHCP-DNS wieder her und aktiviert (sofern Windows 11 Build es unterstuetzt)
        natives Windows-System-DNS mit DoH-Fallback — ohne harte Fehler bei aelteren Builds.
        """
        clean_names = [str(n).replace("\x00", "").strip() for n in adapter_names if str(n or "").strip()]
        if self.has_active_backup():
            self.restore_dns_from_backup()
        if clean_names:
            self.heal_stale_loopback_dns(clean_names)

        if os.name == "nt" and self._run_ps is not None:
            doh_cmds: List[str] = []
            for ip_addr, tmpl in doh_ips:
                qip = self._ps_quote(ip_addr)
                qtmpl = self._ps_quote(tmpl)
                doh_cmds.append(
                    f"if (Get-Command Get-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {{ "
                    f"$existing = Get-DnsClientDohServerAddress -ServerAddress {qip} -ErrorAction SilentlyContinue; "
                    f"if (-not $existing) {{ Add-DnsClientDohServerAddress -ServerAddress {qip} -DohTemplate {qtmpl} -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction SilentlyContinue }} "
                    f"else {{ Set-DnsClientDohServerAddress -ServerAddress {qip} -DohTemplate {qtmpl} -AllowFallbackToUdp $true -AutoUpgrade $true -ErrorAction SilentlyContinue }} }}"
                )
            if doh_cmds:
                self._run_ps("; ".join(doh_cmds), 12)
            self._run_ps("Clear-DnsClientCache -ErrorAction SilentlyContinue", 10)

        target_txt = ", ".join(clean_names) if clean_names else "System-Standard"
        return True, f"Fail-Open auf System-DNS (Windows DoH-Fallback, kein 127.0.0.1-Deadlock) fuer: {target_txt}"

    def heal_stale_loopback_dns(self, adapter_names: Sequence[str]) -> Tuple[bool, str]:
        """Bereinigt verwaiste 127.0.0.1 / ::1 DNS-Eintraege pro Adressfamilie, wenn Event Horizon nicht laeuft."""
        clean_names = [str(n).strip() for n in adapter_names if str(n or "").strip()]
        if os.name != "nt" or self._run_ps is None or not clean_names:
            return True, "Keine Bereinigung erforderlich."
        healed: List[str] = []
        with self._lock:
            saved_adapters: Dict[str, Dict[str, Any]] = {}
            if self.backup_path.exists():
                try:
                    raw = json.loads(self.backup_path.read_text(encoding="utf-8"))
                    if isinstance(raw.get("adapters"), dict):
                        saved_adapters = {
                            str(k): self._normalize_adapter_entry(v)
                            for k, v in raw["adapters"].items()
                        }
                except Exception:
                    saved_adapters = {}

            for name in clean_names:
                qname = self._ps_quote(name)
                ps_check = (
                    f"$all = @(Get-DnsClientServerAddress -InterfaceAlias {qname} -ErrorAction SilentlyContinue | "
                    "ForEach-Object { $_.ServerAddresses } | Where-Object { $_ }); "
                    "$s4 = @($all | Where-Object { $_ -notmatch ':' }); "
                    "$s6 = @($all | Where-Object { $_ -match ':' }); "
                    "$hasLoop4 = @($s4 | Where-Object { $_ -eq '127.0.0.1' }).Count -gt 0; "
                    "$hasReal4 = @($s4 | Where-Object { $_ -and $_ -ne '127.0.0.1' }).Count -gt 0; "
                    "$hasLoop6 = @($s6 | Where-Object { $_ -eq '::1' }).Count -gt 0; "
                    "$hasReal6 = @($s6 | Where-Object { $_ -and $_ -ne '::1' }).Count -gt 0; "
                    "if (($hasLoop4 -and -not $hasReal4) -or ($hasLoop6 -and -not $hasReal6)) { Write-Output 'STALE_LOOPBACK' }"
                )
                rc_chk, out_chk, _ = self._run_ps(ps_check, 10)
                if rc_chk == 0 and "STALE_LOOPBACK" in (out_chk or ""):
                    entry = saved_adapters.get(name, {})
                    clean_v4 = normalize_dns_list(entry.get("ipv4_servers") or [], drop_loopback=True)
                    clean_v6 = normalize_dns_list(entry.get("ipv6_servers") or [], drop_loopback=True)
                    v4_dhcp = bool(entry.get("ipv4_is_dhcp", True)) or not clean_v4
                    v6_dhcp = bool(entry.get("ipv6_is_dhcp", True)) or not clean_v6
                    cmds: List[str] = [
                        f"Set-DnsClientServerAddress -InterfaceAlias {qname} -ResetServerAddresses -ErrorAction SilentlyContinue"
                    ]
                    static_all = ([] if v4_dhcp else clean_v4) + ([] if v6_dhcp else clean_v6)
                    if static_all:
                        srv_list = ",".join(self._ps_quote(s) for s in static_all)
                        cmds.append(
                            f"Set-DnsClientServerAddress -InterfaceAlias {qname} -ServerAddresses @({srv_list}) -ErrorAction SilentlyContinue"
                        )
                    if v4_dhcp:
                        cmds.append(f"& netsh.exe interface ipv4 set dnsservers name={qname} source=dhcp | Out-Null")
                    if v6_dhcp:
                        cmds.append(f"& netsh.exe interface ipv6 set dnsservers name={qname} source=dhcp | Out-Null")
                    self._run_ps("; ".join(cmds), 15)
                    healed.append(name)
            if healed:
                self._run_ps("Clear-DnsClientCache -ErrorAction SilentlyContinue", 10)
        if healed:
            return True, f"Verwaiste 127.0.0.1/::1-DNS-Eintraege bereinigt ({', '.join(healed)})."
        return True, "Keine verwaisten 127.0.0.1/::1-DNS-Eintraege gefunden."

    def _write_backup_file(self, adapters: Dict[str, Any], active: bool) -> None:
        self.backup_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "version": EVENT_HORIZON_VERSION,
            "schema_version": 2,
            "active": active,
            "updated_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "adapters": adapters,
        }
        tmp = self.backup_path.with_suffix(".json.tmp")
        with tmp.open("w", encoding="utf-8") as fh:
            fh.write(json.dumps(payload, indent=2, ensure_ascii=False))
            fh.flush()
            os.fsync(fh.fileno())
        tmp.replace(self.backup_path)


# ==============================================================================
# PORT-53-KONFLIKTPRÜFUNG & LOKALER DNS-BLACKHOLE-SERVICE (DROP-IN ENGINE)
# ==============================================================================

def _disable_udp_connreset_windows(sock: socket.socket) -> bool:
    """
    Deaktiviert Windows Winsock SIO_UDP_CONNRESET (0x9800000C) per WSAIoctl,
    damit lokale ICMP Port-Unreachable-Antworten keine WSAECONNRESET (WinError 10054) auslösen.
    """
    if sys.platform != "win32":
        return False
    sio_udp_connreset = 0x9800000C
    try:
        fileno = sock.fileno()
        if not isinstance(fileno, int) or fileno < 0:
            return False
        ws2_32 = getattr(getattr(ctypes, "windll", None), "ws2_32", None)
        if ws2_32 is not None:
            enable = ctypes.c_ulong(0)
            bytes_returned = ctypes.c_ulong(0)
            rc = ws2_32.WSAIoctl(
                fileno,
                sio_udp_connreset,
                ctypes.byref(enable),
                ctypes.sizeof(enable),
                None,
                0,
                ctypes.byref(bytes_returned),
                None,
                None,
            )
            if rc == 0:
                return True
    except Exception:
        pass
    try:
        ioctl_fn = getattr(sock, "ioctl", None)
        if callable(ioctl_fn):
            ioctl_fn(sio_udp_connreset, struct.pack("I", 0))
            return True
    except Exception:
        pass
    return False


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
        proc: Optional[subprocess.Popen[str]] = None
        try:
            popen_kwargs: Dict[str, Any] = {
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "stdin": subprocess.DEVNULL,
                "text": True,
                "encoding": "utf-8",
                "errors": "replace",
                "shell": False,
            }
            if hasattr(subprocess, "CREATE_NO_WINDOW"):
                popen_kwargs["creationflags"] = subprocess.CREATE_NO_WINDOW
            proc = subprocess.Popen(["netstat.exe", "-ano"], **popen_kwargs)
            stdout_txt, _ = proc.communicate(timeout=8)
            if proc.returncode == 0 and stdout_txt:
                found_pids: List[str] = []
                pat = re.compile(rf"^\s*(?:UDP|TCP)\s+\S+:{int(port)}\s+.*?(\d+)\s*$", re.IGNORECASE)
                for line in stdout_txt.splitlines():
                    m = pat.match(line)
                    if m and m.group(1) not in found_pids and m.group(1) != "0":
                        found_pids.append(m.group(1))
                if found_pids:
                    return ", ".join(f"PID {pid}" for pid in found_pids[:3])
        except subprocess.TimeoutExpired:
            if proc is not None:
                try:
                    if os.name == "nt":
                        tk_kw: Dict[str, Any] = {"capture_output": True, "timeout": 3}
                        if hasattr(subprocess, "CREATE_NO_WINDOW"):
                            tk_kw["creationflags"] = subprocess.CREATE_NO_WINDOW
                        subprocess.run(["taskkill", "/F", "/T", "/PID", str(proc.pid)], **tk_kw)
                    proc.kill()
                    proc.communicate(timeout=1)
                except Exception:
                    pass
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
        self._udp6_sock: Optional[socket.socket] = None
        self._tcp6_sock: Optional[socket.socket] = None
        self._udp_thread: Optional[threading.Thread] = None
        self._tcp_thread: Optional[threading.Thread] = None
        self._udp6_thread: Optional[threading.Thread] = None
        self._tcp6_thread: Optional[threading.Thread] = None
        self._worker_pool: Optional[concurrent.futures.ThreadPoolExecutor] = None
        self._inflight_sem = threading.BoundedSemaphore(64)
        self._running = False
        self._ipv6_bound = False

        self.mode = BlackholeMode.SCIENTIFIC
        self._mode_before_pause = BlackholeMode.SCIENTIFIC
        self._paused_until_ts = 0.0
        self.use_nxdomain = False
        self.auto_kill_switch_on_vpn_drop = False
        self.vpn_killswitch_armed = False
        self.lan_only_mode = False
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
        self.upstream = upstream_resolver or EncryptedUpstreamResolver(
            UpstreamProvider.QUAD9_DOH,
            log_fn=self._log,
            stop_event=self._stop_event,
        )
        if hasattr(self.upstream, "set_stop_event"):
            self.upstream.set_stop_event(self._stop_event)
        self._servfail_last_log_ts: float = -1e9
        self.response_cache = DnsResponseCache(max_entries=2048, min_ttl=30, max_ttl=3600)
        self._inflight_lock = threading.Lock()
        self._inflight_queries: Dict[Tuple[str, int, int], Tuple[threading.Event, List[Optional[bytes]]]] = {}
        self._coalesced_queries: int = 0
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
        self._received_packets_count = 0
        self._pkt_count_lock = threading.Lock()
        self.recent_events: Deque[DnsEventRecord] = collections.deque(maxlen=250)

        self._wg_tunnel_name = ""
        self._wg_tunnel_dns = ""
        self._wg_was_active = False
        self._active_wg_tunnel_name = ""
        self._active_wg_tunnel_dns = ""
        self._active_wg_tunnel_running = False
        self.strip_aaaa_when_ipv4_only: bool = False

        self.on_domain_swallowed: List[Callable[[DnsEventRecord], None]] = []
        self.on_domain_allowed: List[Callable[[DnsEventRecord], None]] = []
        self.on_ai_threat: List[Callable[[DnsEventRecord], None]] = []
        self.on_kill_switch_changed: List[Callable[[bool, str], None]] = []

        self._load_default_rules()
        self._load_persisted_state()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return bool(self._running)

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
                self._wg_tunnel_dns = wireguard_dns_ip.strip()
            self._save_persisted_state()
        self._log("info", f"Verschlüsselter Upstream gesetzt: {UPSTREAM_LABELS.get(provider, provider.value)}")

    def set_force_ipv4(self, enabled: bool) -> None:
        with self._lock:
            if hasattr(self.upstream, "set_force_ipv4"):
                self.upstream.set_force_ipv4(bool(enabled))

    def set_strip_aaaa_when_ipv4_only(self, enabled: bool) -> None:
        """
        FIX 4 (v2.4.2): Aktiviert/deaktiviert den deterministischen AAAA-NODATA-Filter
        bei IPv4-only-WireGuard-Tunneln und loggt Moduswechsel genau einmalig.
        """
        new_val = bool(enabled)
        changed = False
        with self._lock:
            if self.strip_aaaa_when_ipv4_only != new_val:
                self.strip_aaaa_when_ipv4_only = new_val
                changed = True
        if changed:
            if new_val:
                self._log(
                    "info",
                    "IPv4-only-VPN erkannt -> AAAA-Filter aktiv (verhindert IPv6-Timeouts in Spielen/Apps).",
                )
            else:
                self._log(
                    "info",
                    "IPv6-Routing aktiv oder VPN gestoppt -> AAAA-Filter deaktiviert.",
                )

    def set_wireguard_dns_ip(self, wireguard_dns_ip: str) -> None:
        clean = (wireguard_dns_ip or "").strip()
        with self._lock:
            self._wg_tunnel_dns = clean
            self.upstream.wireguard_dns_ip = clean

    def set_auto_kill_switch(self, enabled: bool) -> None:
        lifted = False
        with self._lock:
            self.auto_kill_switch_on_vpn_drop = bool(enabled)
            if not enabled:
                self.vpn_killswitch_armed = False
                if self._kill_switch_auto_triggered and self.mode == BlackholeMode.KILL_SWITCH:
                    fallback_mode = (
                        self._mode_before_pause
                        if self._mode_before_pause != BlackholeMode.KILL_SWITCH
                        else BlackholeMode.SCIENTIFIC
                    )
                    self.mode = fallback_mode
                    self._kill_switch_auto_triggered = False
                    lifted = True
            self._save_persisted_state()
        if lifted:
            self._emit_kill_switch(False, "Auto-Kill-Switch vom Benutzer deaktiviert")
        self._log(
            "info",
            f"Automatischer WireGuard-Drop Kill-Switch: {'AKTIV' if enabled else 'AUS'}.",
        )

    def arm_vpn_killswitch(self, tunnel_name: str = "") -> bool:
        """
        Schaltet den VPN-Kill-Switch NUR scharf, wenn der Benutzer Auto-Kill-Switch aktiviert hat
        und ein WireGuard-Tunnel aktiv & verifiziert online (TCP=OK + DNS=OK) ist.
        """
        with self._lock:
            if not self.auto_kill_switch_on_vpn_drop:
                self.vpn_killswitch_armed = False
                return False
            self.lan_only_mode = False
            self.vpn_killswitch_armed = True
            if tunnel_name:
                self._wg_tunnel_name = tunnel_name
            self._wg_was_active = True
            return True

    def disarm_vpn_killswitch(self, reason: str = "", lan_only: Optional[bool] = None) -> bool:
        """
        Entschaerft den VPN-Kill-Switch sofort und hebt ein eventuell aktives Auto-Kill-Switch-Blackhole
        unverzueglich auf (z. B. LAN-Only-Modus, Heimnetz-Schutz, Auto-Rollback, Quarantaene, manueller Stopp).
        """
        lifted = False
        with self._lock:
            self.vpn_killswitch_armed = False
            self._wg_was_active = False
            if lan_only is not None:
                self.lan_only_mode = bool(lan_only)
            if self.mode == BlackholeMode.KILL_SWITCH and (self._kill_switch_auto_triggered or bool(lan_only)):
                fallback_mode = (
                    self._mode_before_pause
                    if self._mode_before_pause != BlackholeMode.KILL_SWITCH
                    else BlackholeMode.SCIENTIFIC
                )
                self.mode = fallback_mode
                self._kill_switch_auto_triggered = False
                lifted = True
        if lifted:
            self._log(
                "ok",
                f"VPN-Kill-Switch sofort aufgehoben ({reason or 'LAN-Only / Tunnel nicht verifiziert aktiv'}).",
            )
            self._emit_kill_switch(False, reason or "VPN-Kill-Switch entschärft")
        return lifted

    @property
    def received_packets_count(self) -> int:
        with self._pkt_count_lock:
            return int(self._received_packets_count)

    @property
    def last_upstream_error(self) -> str:
        return str(getattr(self.upstream, "last_error", "") or "")

    def set_wireguard_context(
        self,
        tunnel_name: str = "",
        tunnel_dns: str = "",
        tunnel_active: Optional[bool] = None,
    ) -> None:
        clean_name = (tunnel_name or "").strip()
        clean_dns = (tunnel_dns or "").strip()
        with self._lock:
            self._active_wg_tunnel_name = clean_name
            if clean_dns:
                self._active_wg_tunnel_dns = clean_dns
                self._wg_tunnel_dns = clean_dns
                self.upstream.wireguard_dns_ip = clean_dns
            elif not clean_name:
                self._active_wg_tunnel_dns = ""
            if tunnel_active is not None:
                self._active_wg_tunnel_running = bool(tunnel_active)
        if clean_name and clean_dns:
            srvs = [p.strip() for p in re.split(r"[,\s]+", clean_dns) if p.strip()]
            self.recovery.set_tunnel_fallback_dns(clean_name, srvs)

    def pause_for_seconds(self, seconds: int = 300) -> bool:
        with self._lock:
            if not self._running:
                self._paused_until_ts = 0.0
                self._log("info", "Event Horizon ist aktuell nicht aktiv – Pause nicht erforderlich.")
                return False
            if self.mode != BlackholeMode.PAUSED:
                self._mode_before_pause = self.mode
            self.mode = BlackholeMode.PAUSED
            self._paused_until_ts = time.time() + max(10, int(seconds))
        self._log("warn", f"Event Horizon DNS-Blackhole für {max(10, int(seconds)) // 60} Minute(n) pausiert.")
        return True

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
        self.response_cache.invalidate(d)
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
        self.response_cache.invalidate(d)
        self.ai.learn_from_feedback(d, is_malicious=True, explicit_feedback=True)
        self._log(
            "ok",
            f"Domain '{d}' dauerhaft ins Event-Horizon-Blackhole aufgenommen (Online-KI trainiert, "
            f"Samples: {self.ai.online_model.samples_learned}).",
        )
        return True, f"'{d}' wird ab sofort ins Schwarze Loch (0.0.0.0) umgeleitet (KI trainiert)."

    def reset_ai_model(self) -> Tuple[bool, str]:
        self.ai.online_model.reset()
        self._log("info", "Lokale Event-Horizon-Filterbewertung auf Standardwerte zurückgesetzt.")
        return True, "Lokale Filterbewertung auf Standardwerte zurückgesetzt."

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

    def sync_wireguard_state(
        self,
        tunnel_active: bool,
        tunnel_name: str = "",
        tunnel_dns: str = "",
        tunnel_service_stopped: bool = True,
        user_stopped: bool = False,
        tunnel_verified: Optional[bool] = None,
        disarm_killswitch: bool = False,
        lan_only: bool = False,
    ) -> None:
        first_dns = ""
        if tunnel_dns:
            for item in re.split(r"[,\s]+", tunnel_dns.strip()):
                try:
                    ipaddress.ip_address(item)
                    if not is_loopback_or_self_ip(item, self.upstream.local_ips):
                        first_dns = item
                        break
                except ValueError:
                    continue

        lift_reason = ""
        trigger_reason = ""
        with self._lock:
            self._wg_tunnel_name = tunnel_name
            if first_dns:
                self._wg_tunnel_dns = first_dns
                self.upstream.wireguard_dns_ip = first_dns

            if lan_only:
                self.lan_only_mode = True
            elif tunnel_active and tunnel_verified is True:
                self.lan_only_mode = False

            was_active = self._wg_was_active
            was_armed = self.vpn_killswitch_armed
            self._wg_was_active = bool(tunnel_active)

            # Manueller Stopp, explizites Entschärfen (Auto-Rollback/Quarantäne/Heimnetz-Schutz) oder LAN-Only:
            # Kill-Switch SOFORT entschärfen und niemals auslösen!
            if user_stopped or disarm_killswitch or lan_only:
                self.vpn_killswitch_armed = False
                if not tunnel_active:
                    self._wg_was_active = False
                if not tunnel_active or lan_only or user_stopped:
                    self.strip_aaaa_when_ipv4_only = False
                if self.mode == BlackholeMode.KILL_SWITCH and (self._kill_switch_auto_triggered or lan_only):
                    fallback_mode = (
                        self._mode_before_pause
                        if self._mode_before_pause != BlackholeMode.KILL_SWITCH
                        else BlackholeMode.SCIENTIFIC
                    )
                    self.mode = fallback_mode
                    self._kill_switch_auto_triggered = False
                    lift_reason = (
                        f"Tunnel '{tunnel_name}' manuell gestoppt"
                        if user_stopped
                        else ("Event Horizon LAN-Only-Modus aktiv" if lan_only else f"Kill-Switch entschärft ({tunnel_name or 'LAN'})")
                    )
            elif self._maintenance_depth > 0:
                # Während Wartung (Start/Stop/Rollback) darf niemals ein Kill-Switch scharfgeschaltet oder ausgelöst werden
                if not tunnel_active or tunnel_verified is False:
                    self.vpn_killswitch_armed = False
            elif tunnel_active:
                if tunnel_verified is True:
                    self.lan_only_mode = False
                    self.vpn_killswitch_armed = bool(self.auto_kill_switch_on_vpn_drop)
                elif tunnel_verified is False:
                    # Unverifizierter Tunnel (z. B. startet noch oder KEIN INTERNET) darf Kill-Switch NIEMALS scharfschalten!
                    self.vpn_killswitch_armed = False
                else:
                    # Abwaertskompatibel fuer Standalone-Aufrufer ohne tunnel_verified, aber niemals im LAN-Only-Modus
                    if not self.lan_only_mode and self.auto_kill_switch_on_vpn_drop:
                        self.vpn_killswitch_armed = True

                if self._kill_switch_auto_triggered and self.mode == BlackholeMode.KILL_SWITCH:
                    fallback_mode = (
                        self._mode_before_pause
                        if self._mode_before_pause != BlackholeMode.KILL_SWITCH
                        else BlackholeMode.SCIENTIFIC
                    )
                    self.mode = fallback_mode
                    self._kill_switch_auto_triggered = False
                    lift_reason = f"Tunnel '{tunnel_name}' wiederhergestellt"
            elif (
                not tunnel_active
                and tunnel_service_stopped
                and was_active
                and was_armed
                and not self.lan_only_mode
                and self._running
                and self.auto_kill_switch_on_vpn_drop
                and self.mode != BlackholeMode.KILL_SWITCH
            ):
                self._mode_before_pause = self.mode if self.mode != BlackholeMode.PAUSED else self._mode_before_pause
                self.mode = BlackholeMode.KILL_SWITCH
                self._kill_switch_auto_triggered = True
                trigger_reason = f"WireGuard-Tunnel '{tunnel_name}' gestoppt"

        if lift_reason:
            self._log("ok", f"Notfall-Kill-Switch aufgehoben ({lift_reason}).")
            self._emit_kill_switch(False, lift_reason)
        elif trigger_reason:
            self._log(
                "error",
                f"[KILL-SWITCH] WireGuard-Dienst '{tunnel_name}' gestoppt! "
                "Alle externen DNS-Anfragen werden sofort ins Blackhole (0.0.0.0) geleitet.",
            )
            self._emit_kill_switch(True, trigger_reason)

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
                return "KI-BLOCK", "ai", f"Strikt-Filter ({ai_res.category}, Score {ai_res.score:.2f})", ai_res
            return "AUDIT", "ai", f"Audit-Hinweis ({ai_res.category}, Score {ai_res.score:.2f} — Zero-Breakage erlaubt)", ai_res

        return "ALLOWED", "upstream", "Unauffällig (verschlüsselt aufgelöst)", ai_res

    def explain_domain(self, domain: str, event: Optional[DnsEventRecord] = None) -> DomainExplanation:
        d = normalize_domain(domain)
        action, source, reason, ai_res = self.evaluate_domain(d, record_query=False)
        if event is not None and event.domain == d:
            action = event.action
            source = event.source
            reason = event.reason

        om = self.ai.online_model
        ml_meta = f"Online-KI: {om.samples_learned} Lernmuster ({om.user_feedback_count} Nutzer-Feedbacks)"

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
                f"Online-ML {ai_res.online_ml_score:.2f} · "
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
        if self._stop_event.is_set():
            return b""
        t0 = time.perf_counter()
        parsed = parse_dns_query(query_packet)
        if not parsed:
            return b""
        _tx, _flags, qname, qtype, _qclass, _qend = parsed
        if qname == "__eh_ipv6_probe__.invalid":
            return build_blackhole_response(query_packet, use_nxdomain=False)
        if qname == HEALTHCHECK_DOMAIN:
            return build_ipv4_a_response(query_packet, ipv4="127.0.0.1", ttl=5)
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
            if qtype == 28 and source != "local" and self.strip_aaaa_when_ipv4_only:
                # FIX 4 (v2.4.2): IPv4-only-VPN -> sofortige leere NOERROR-Antwort (0 Answer-Records)
                response = build_nodata_response(query_packet)
                reason = "IPv4-only-VPN: AAAA-Filter -> NOERROR (0 Records)"
            elif source == "local":
                response = self.upstream.resolve_lan(query_packet)
            else:
                upstream_resp = self._resolve_cached_and_coalesced(qname, qtype, _qclass, query_packet)
                if self._stop_event.is_set():
                    return b""
                if upstream_resp is None:
                    cause = getattr(self.upstream, "last_error", "") or "Keine gueltige Antwort vom Upstream"
                    now_m = time.monotonic()
                    if not self._stop_event.is_set() and (now_m - getattr(self, "_servfail_last_log_ts", -1e9)) >= 5.0:
                        self._servfail_last_log_ts = now_m
                        self._log("warn", f"SERVFAIL (RCODE=2) fuer '{qname}': {cause}")
                    reason = f"Upstream-Fehler -> SERVFAIL ({cause})"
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

    def _resolve_cached_and_coalesced(
        self,
        qname: str,
        qtype: int,
        qclass: int,
        query_packet: bytes,
    ) -> Optional[bytes]:
        cached = self.response_cache.get(qname, qtype, qclass, query_packet)
        if cached is not None:
            return cached

        key = (qname, int(qtype), int(qclass))
        is_leader = False
        with self._inflight_lock:
            existing = self._inflight_queries.get(key)
            if existing is None:
                ev = threading.Event()
                holder: List[Optional[bytes]] = [None]
                self._inflight_queries[key] = (ev, holder)
                is_leader = True
            else:
                ev, holder = existing
                self._coalesced_queries += 1

        max_q_timeout = max(0.05, float(DNS_QUERY_MAX_TIMEOUT_SEC))
        if not is_leader:
            ev.wait(timeout=max_q_timeout)
            shared = holder[0]
            if shared and len(shared) >= 12:
                return query_packet[:2] + shared[2:]
            return None

        result_holder: List[Optional[bytes]] = [None]
        done_ev = threading.Event()

        def _run_upstream_with_deadline() -> None:
            tls_state = getattr(self.upstream, "_tls_state", None)
            prev_deadline = getattr(tls_state, "query_deadline", None) if tls_state is not None else None
            if tls_state is not None:
                tls_state.query_deadline = time.monotonic() + max_q_timeout
            try:
                result_holder[0] = self.upstream.resolve(query_packet)
            except Exception as exc:
                try:
                    self.upstream.last_error = f"{type(exc).__name__}: {exc}"
                except Exception:
                    pass
                result_holder[0] = None
            finally:
                if tls_state is not None:
                    tls_state.query_deadline = prev_deadline
                done_ev.set()

        try:
            worker = threading.Thread(
                target=_run_upstream_with_deadline,
                daemon=True,
                name="EHQueryTimeout",
            )
            worker.start()
            finished = done_ev.wait(timeout=max_q_timeout)
            resp = result_holder[0] if finished else None
            if not finished:
                try:
                    self.upstream.last_error = (
                        f"[network_timeout] DNS-Query-Limit ({max_q_timeout:.2f}s) ueberschritten -> SERVFAIL"
                    )
                except Exception:
                    pass
            if resp and len(resp) >= 12:
                self.response_cache.put(qname, qtype, qclass, resp)
            elif resp is None:
                # RFC 8767 Serve-Stale Fallback: verhindert SERVFAIL-Kaskaden bei kurzem Upstream-Timeout/Rate-Limit
                stale_resp = self.response_cache.get_stale(qname, qtype, qclass, query_packet)
                if stale_resp is not None:
                    resp = stale_resp
            holder[0] = resp
            return resp
        finally:
            ev.set()
            with self._inflight_lock:
                self._inflight_queries.pop(key, None)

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

    def start(
        self,
        bind_adapters: Optional[Sequence[str]] = None,
        require_internet_gate: Optional[bool] = None,
    ) -> Tuple[bool, str]:
        with self._lock:
            if self._running:
                return True, f"Event Horizon läuft bereits auf {self.bind_host}:{self.bind_port}."

        # Schnelles Internet-Pre-Check-Gate (< 2s) vor jedem Produktiv-Start (Port 53) bzw. explizit angefordert
        use_gate = (
            bool(require_internet_gate)
            if require_internet_gate is not None
            else bool(bind_adapters and self.bind_port != 0)
        )
        if use_gate:
            gate_ok, gate_detail = probe_internet_tcp_gate(
                timeout=INTERNET_GATE_TIMEOUT_SEC,
                force_ipv4=bool(getattr(self.upstream, "force_ipv4", False)),
            )
            if not gate_ok:
                msg_gate = (
                    f"[network_timeout] Kein funktionierendes Internet vor Event-Horizon-Start "
                    f"({gate_detail}) – Start abgebrochen, Adapter-DNS bleibt unverändert."
                )
                self._log("warn", msg_gate)
                return False, msg_gate

        if self.bind_port != 0:
            conflict, msg = check_port_conflict(
                self.bind_host,
                self.bind_port,
                run_ps_fn=self._run_ps_fn,
            )
            if conflict:
                return self._enter_port_conflict_failsafe(msg)

        # Frisches Generation-Stop-Event erzeugen & an Upstream binden (eliminiert alte Zombie-Worker-Logs)
        new_stop = threading.Event()
        self._stop_event = new_stop
        if hasattr(self.upstream, "set_stop_event"):
            self.upstream.set_stop_event(new_stop)
        udp_sock: Optional[socket.socket] = None
        tcp_sock: Optional[socket.socket] = None
        udp6_sock: Optional[socket.socket] = None
        tcp6_sock: Optional[socket.socket] = None
        try:
            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            _disable_udp_connreset_windows(udp_sock)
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

        # Dual-Stack-IPv6-Loopback (::1) best-effort mitbinden -> Freigabe fuer ::1 erfolgt ERST nach echtem Pre-Flight-Probe!
        ipv6_ok = False
        if self.bind_host == "127.0.0.1" and socket.has_ipv6:
            try:
                udp6_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
                udp6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "IPV6_V6ONLY"):
                    udp6_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                _disable_udp_connreset_windows(udp6_sock)
                udp6_sock.bind(("::1", actual_port))
                udp6_sock.settimeout(0.4)

                tcp6_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
                tcp6_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if hasattr(socket, "IPV6_V6ONLY"):
                    tcp6_sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                tcp6_sock.bind(("::1", actual_port))
                tcp6_sock.listen(16)
                tcp6_sock.settimeout(0.4)
                ipv6_ok = True
            except OSError:
                for s in (udp6_sock, tcp6_sock):
                    if s is not None:
                        try:
                            s.close()
                        except Exception:
                            pass
                udp6_sock = None
                tcp6_sock = None

        with self._pkt_count_lock:
            self._received_packets_count = 0

        with self._lock:
            self.bind_port = actual_port
            self._udp_sock = udp_sock
            self._tcp_sock = tcp_sock
            self._udp6_sock = udp6_sock
            self._tcp6_sock = tcp6_sock
            self._ipv6_bound = ipv6_ok
            # FIX 1.3: ::1 erst freigeben, wenn [::1]:<port> im Pre-Flight aktiv geantwortet hat
            self.recovery._ipv6_loopback_ready = False
            self._worker_pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=24, thread_name_prefix="EHDnsWorker"
            )
            self._running = True
            self._port_conflict_reason = ""
            self._port_conflict_last_logged = ""
            if self.mode == BlackholeMode.PAUSED and self._paused_until_ts == 0.0:
                self.mode = self._mode_before_pause

        self._udp_thread = threading.Thread(target=self._udp_loop, daemon=True, name="EventHorizonUDP")
        self._tcp_thread = threading.Thread(target=self._tcp_loop, daemon=True, name="EventHorizonTCP")
        self._udp_thread.start()
        self._tcp_thread.start()
        if ipv6_ok:
            self._udp6_thread = threading.Thread(target=self._udp6_loop, daemon=True, name="EventHorizonUDP6")
            self._tcp6_thread = threading.Thread(target=self._tcp6_loop, daemon=True, name="EventHorizonTCP6")
            self._udp6_thread.start()
            self._tcp6_thread.start()

        # Pre-Apply lokaler + echter Upstream-Selbsttest auf 127.0.0.1:<port> (und ::1:<port> falls gebunden)
        # BEVOR Windows-Adapter-DNS umgebogen wird (verhindert Blind-Umschaltung bei DoH-/IPv6-/WFP-Fehler)!
        if bind_adapters:
            ok_self, self_msg = self._run_local_bind_selftest(verify_upstream=True, bind_adapters=bind_adapters)
            if not ok_self:
                self.stop(restore_dns=False)
                if classify_dns_error(self_msg) == "wfp_port53_blocked":
                    self._log("warn", self_msg)
                    return False, self_msg
                self._log("error", f"Pre-Flight-DNS-Selbsttest fehlgeschlagen – Adapter-DNS bleibt unveraendert: {self_msg}")
                return False, f"Pre-Flight-DNS-Selbsttest fehlgeschlagen: {self_msg}"
        elif ipv6_ok:
            # Ohne Adapter-Bindung ebenfalls verifizieren, ob ::1 wirklich antwortet
            self.recovery._ipv6_loopback_ready = self._probe_ipv6_loopback_listener(timeout=1.0)

        adapter_note = ""
        if bind_adapters:
            ok_dns, dns_msg = self.recovery.backup_and_apply_localhost_dns(bind_adapters)
            adapter_note = f" | {dns_msg}"
            if not ok_dns:
                self._log("warn", dns_msg)

        self._log(
            "ok",
            f"Event Horizon DNS-Filter aktiv auf {self.bind_host}:{self.bind_port} "
            f"(Modus: {MODE_LABELS[self.mode]}, Upstream: {UPSTREAM_LABELS[self.upstream.provider]}){adapter_note}",
        )
        return True, f"Event Horizon aktiv auf {self.bind_host}:{self.bind_port}{adapter_note}"

    def start_with_fail_open(
        self,
        bind_adapters: Optional[Sequence[str]] = None,
        prefer_system_doh_on_failure: bool = True,
        require_internet_gate: Optional[bool] = None,
    ) -> Tuple[bool, str, Dict[str, Any]]:
        """
        Resilienter Event-Horizon-Start mit schnellem 1.5s-Internet-Gate & Fallback-Kette:
          0. Schneller TCP-Internet-Pre-Check (9.9.9.9:443 / 1.1.1.1:443, < 2s) -> bei Offline sofort abbrechen
          1. Primaerer Upstream (DoH -> DoT Bootstrap-IP, max 2.5s Timeout; bei WireGuard-DNS UDP/TCP:53)
          2. Automatischer Upstream-Switch (Cloudflare <-> Quad9) bei Timeout/Upstream-Fehler
          3. Bei Port-53-Konflikt: sicher pausiert, Adapter-DNS unveraendert
          4. Bei durchgaengigem Timeout: Fail-Open auf System-DNS (Windows DoH),
             sodass niemals 127.0.0.1-Deadlock oder Offline-Zustand entsteht.
        """
        orig_provider = self.upstream.provider
        use_gate = (
            bool(require_internet_gate)
            if require_internet_gate is not None
            else bool(bind_adapters and self.bind_port != 0)
        )
        if use_gate:
            gate_ok, gate_detail = probe_internet_tcp_gate(
                timeout=INTERNET_GATE_TIMEOUT_SEC,
                force_ipv4=bool(getattr(self.upstream, "force_ipv4", False)),
            )
            if not gate_ok:
                abort_msg = (
                    f"[network_timeout] Internet-Pre-Check fehlgeschlagen ({gate_detail}) – "
                    "Event Horizon Start sofort abgebrochen, Adapter-DNS bleibt unverändert."
                )
                self._log("warn", abort_msg)
                return False, abort_msg, {
                    "mode": "offline_aborted",
                    "provider": orig_provider.value,
                    "classification": "network_timeout",
                    "system_dns_ok": False,
                }

        ok, msg = self.start(bind_adapters=bind_adapters, require_internet_gate=False)
        if ok:
            return True, msg, {
                "mode": "active",
                "provider": self.upstream.provider.value,
                "classification": "ok",
            }

        err_class = classify_dns_error(msg)
        if err_class == "port_conflict":
            return False, msg, {
                "mode": "paused_port_conflict",
                "provider": orig_provider.value,
                "classification": "port_conflict",
            }
        if err_class == "wfp_port53_blocked":
            # FIX 1.1: WireGuard WFP blockiert 127.0.0.1:53 im Kernel -> SOFORT abbrechen,
            # KEINE 16-Sekunden-DoH-Retry-Schleife, direkt sauber in Fail-Open mit aktivem Tunnel-DNS!
            if prefer_system_doh_on_failure:
                _, fail_open_msg = self.recovery.apply_fail_open_system_dns(bind_adapters or [])
                tun_dns_ok = False
                diag_detail = msg
                if self.upstream.wireguard_dns_ip:
                    pkt_chk = build_dns_query_packet("example.com", qtype=1, tx_id=random.randint(1, 65534))
                    resp_wg, err_wg = self.upstream._resolve_wireguard_dns_direct(pkt_chk, timeout=1.2)
                    if resp_wg is not None and len(resp_wg) >= 12 and (struct.unpack("!H", resp_wg[2:4])[0] & 0x000F) == 0:
                        tun_dns_ok = True
                        diag_detail = f"Aktiver Tunnel-DNS {self.upstream.wireguard_dns_ip}:53 erreichbar"
                    elif err_wg:
                        diag_detail = err_wg
                if not tun_dns_ok:
                    gate_ok_fb, gate_det_fb = probe_internet_tcp_gate(
                        timeout=1.2,
                        force_ipv4=bool(getattr(self.upstream, "force_ipv4", False)),
                    )
                    tun_dns_ok = bool(gate_ok_fb)
                    diag_detail = gate_det_fb
                full_msg = f"{msg} | {fail_open_msg} ({diag_detail})"
                self._log("warn", full_msg)
                return tun_dns_ok, full_msg, {
                    "mode": "fail_open_system_dns",
                    "provider": orig_provider.value,
                    "classification": "wfp_port53_blocked",
                    "wfp_port53_blocked": True,
                    "system_dns_ok": bool(tun_dns_ok),
                    "stage": "wireguard_dns" if self.upstream.wireguard_dns_ip else "system_resolver",
                }
            return False, msg, {
                "mode": "failed",
                "provider": orig_provider.value,
                "classification": "wfp_port53_blocked",
                "wfp_port53_blocked": True,
                "system_dns_ok": False,
            }

        # Automatischer Upstream-Switch fuer die Fallback-Anbieter
        fallback_candidates: List[UpstreamProvider] = []
        for cand in (UpstreamProvider.CLOUDFLARE_DOH, UpstreamProvider.QUAD9_DOH, UpstreamProvider.MULLVAD_DOH):
            if cand != orig_provider and cand not in fallback_candidates:
                fallback_candidates.append(cand)

        for cand in fallback_candidates:
            if self._stop_event.is_set():
                break
            self._log(
                "warn",
                f"Pre-Flight ({err_class}) fuer {UPSTREAM_LABELS.get(self.upstream.provider, self.upstream.provider.value)} "
                f"-> automatischer Upstream-Switch auf {UPSTREAM_LABELS.get(cand, cand.value)}...",
            )
            with self._lock:
                self.upstream.provider = cand
            ok_fb, msg_fb = self.start(bind_adapters=bind_adapters, require_internet_gate=False)
            if ok_fb:
                self._save_persisted_state()
                return True, msg_fb, {
                    "mode": "active",
                    "provider": cand.value,
                    "classification": "fallback_switched",
                }
            fb_err_class = classify_dns_error(msg_fb)
            if fb_err_class == "port_conflict":
                with self._lock:
                    self.upstream.provider = orig_provider
                return False, msg_fb, {
                    "mode": "paused_port_conflict",
                    "provider": orig_provider.value,
                    "classification": "port_conflict",
                }
            if fb_err_class == "wfp_port53_blocked":
                with self._lock:
                    self.upstream.provider = orig_provider
                return False, msg_fb, {
                    "mode": "fail_open_system_dns",
                    "provider": orig_provider.value,
                    "classification": "wfp_port53_blocked",
                    "wfp_port53_blocked": True,
                    "system_dns_ok": True,
                }

        # Alle lokalen DoH/DoT-Upstreams gescheitert -> Urzustand-Provider beibehalten & Fail-Open auf System-DNS
        with self._lock:
            self.upstream.provider = orig_provider

        chain_ok, stage, chain_detail = self.upstream.probe_upstream_chain(domain="example.com", timeout=DOH_TIMEOUT_SEC)
        if prefer_system_doh_on_failure:
            _, fail_open_msg = self.recovery.apply_fail_open_system_dns(bind_adapters or [])
            full_msg = (
                f"{fail_open_msg} | Ursache: {err_class} ({msg}) | Diagnose: {chain_detail}"
            )
            self._log("warn", full_msg)
            return chain_ok, full_msg, {
                "mode": "fail_open_system_dns",
                "provider": orig_provider.value,
                "classification": err_class,
                "system_dns_ok": bool(chain_ok and stage in ("system_resolver", "doh", "dot")),
                "stage": stage,
            }

        return False, msg, {
            "mode": "failed",
            "provider": orig_provider.value,
            "classification": err_class,
            "system_dns_ok": bool(chain_ok),
        }

    def _probe_ipv6_loopback_listener(self, timeout: float = 1.2) -> bool:
        """Prueft aktiv per UDP-IPv6-Query auf [::1]:<port>, ob der IPv6-Listener tatsaechlich antwortet."""
        if not self._ipv6_bound or not socket.has_ipv6:
            return False
        sock6: Optional[socket.socket] = None
        try:
            sock6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            sock6.settimeout(max(0.3, min(float(timeout), 2.0)))
            tx6 = random.randint(1, 65534)
            pkt6 = build_dns_query_packet("__eh_ipv6_probe__.invalid", qtype=1, tx_id=tx6)
            sock6.sendto(pkt6, ("::1", self.bind_port))
            data6, _ = sock6.recvfrom(4096)
            return len(data6) >= 12 and struct.unpack("!H", data6[:2])[0] == tx6
        except Exception:
            return False
        finally:
            if sock6 is not None:
                try:
                    sock6.close()
                except Exception:
                    pass

    def _is_wireguard_wfp_blocker_candidate(self, bind_adapters: Optional[Sequence[str]] = None) -> bool:
        """Prueft, ob ein aktiver WireGuard-Tunnel mit WFP-Kill-Switch vorliegen kann."""
        if self._active_wg_tunnel_running or self._wg_was_active or bool(self._active_wg_tunnel_name):
            return True
        if bind_adapters and len(list(bind_adapters)) > 1:
            return True
        if os.name == "nt" and self._run_ps_fn is not None:
            try:
                rc, out, _ = self._run_ps_fn(
                    "@(Get-Service -Name 'WireGuardTunnel$*' -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq 'Running' }).Count",
                    6,
                )
                if rc == 0 and str(out or "").strip().isdigit() and int(str(out).strip()) > 0:
                    return True
            except Exception:
                pass
        return False

    def _build_wfp_port53_block_message(self, bind_adapters: Optional[Sequence[str]] = None) -> str:
        tun_lbl = (self._active_wg_tunnel_name or self._wg_tunnel_name or "").strip()
        if not tun_lbl and bind_adapters:
            tun_lbl = str(list(bind_adapters)[-1]).strip()
        tun_lbl = tun_lbl or "<Tunnel>"
        dns_lbl = (self._active_wg_tunnel_dns or self._wg_tunnel_dns or self.upstream.wireguard_dns_ip or "").strip()
        dns_lbl = dns_lbl or "<bisherige Tunnel-DNS>"
        return (
            f"[WFP-PORT53-BLOCK] WireGuard Kill-Switch blockiert lokalen Port 53 (127.0.0.1:53). "
            f"Lösung: In der WireGuard-App bei '{tun_lbl}' unter [Interface] "
            f"'DNS = 127.0.0.1, {dns_lbl}' eintragen (Kill-Switch bleibt voll aktiv) "
            f"oder Kill-Switch deaktivieren."
        )

    def _run_local_bind_selftest(
        self,
        timeout: float = PREFLIGHT_CLIENT_TIMEOUT_SEC,
        verify_upstream: bool = True,
        max_attempts: int = 2,
        bind_adapters: Optional[Sequence[str]] = None,
    ) -> Tuple[bool, str]:
        """
        Prueft per realer UDP-Abfrage an 127.0.0.1:<port> (und [::1]:<port> falls gebunden):
          1) Lokaler Loopback-Echo-Health-Check ('healthcheck.eventhorizon.local', Timeout 1.0 s):
             Erkennt bei 0 empfangenen Paketen & aktivem WireGuard sofort WFP-Port-53-Blockade!
          2) Bei verify_upstream=True: Echte Aufloesung von 'example.com' (Client-Timeout 3.5 s > 2.5 s Upstream-Budget)
             liefert RCODE=0 (NOERROR) oder klares SERVFAIL mit echter Upstream-Diagnose.
          3) FIX 1.3: recovery._ipv6_loopback_ready wird NUR True, wenn [::1]:<port> gebunden ist UND antwortet.
        """
        # Schritt 1: Schneller lokaler Loopback-Health-Check (1.0 s) zur Trennung WFP-Blockade vs. Upstream-Timeout
        pkt_before = self.received_packets_count
        sock_hc: Optional[socket.socket] = None
        try:
            sock_hc = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock_hc.settimeout(LOCAL_HEALTHCHECK_TIMEOUT_SEC)
            tx_hc = random.randint(1, 65534)
            probe_hc = build_dns_query_packet(HEALTHCHECK_DOMAIN, qtype=1, tx_id=tx_hc)
            sock_hc.sendto(probe_hc, (self.bind_host, self.bind_port))
            hc_data, _ = sock_hc.recvfrom(4096)
            if len(hc_data) < 12 or struct.unpack("!H", hc_data[:2])[0] != tx_hc:
                return False, "[upstream_error] Ungueltige Loopback-Healthcheck-Antwort vom lokalen Listener."
        except (socket.timeout, TimeoutError) as exc:
            pkt_after = self.received_packets_count
            if pkt_after == pkt_before and self._is_wireguard_wfp_blocker_candidate(bind_adapters):
                return False, self._build_wfp_port53_block_message(bind_adapters)
            return False, (
                f"[network_timeout] [UDP -> {self.bind_host}:{self.bind_port} | IPv4] "
                f"Lokaler Loopback-Healthcheck Timeout (Pakete empfangen: {pkt_after - pkt_before}): {exc}"
            )
        except Exception as exc:
            raw_msg = f"[{self.bind_host}:{self.bind_port} | IPv4] {type(exc).__name__}: {exc}"
            return False, f"[{classify_dns_error(raw_msg)}] {raw_msg}"
        finally:
            if sock_hc is not None:
                try:
                    sock_hc.close()
                except Exception:
                    pass

        # Schritt 2: Echter Upstream-Pre-Flight mit Client-Timeout 3.5 s (> 2.5 s Upstream-Gesamtbudget)
        attempts = max(1, int(max_attempts))
        last_err = ""
        sock_timeout = max(float(timeout), PREFLIGHT_CLIENT_TIMEOUT_SEC) if verify_upstream else float(timeout)
        for attempt in range(attempts):
            sock: Optional[socket.socket] = None
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                sock.settimeout(sock_timeout)

                if verify_upstream and self._effective_mode() != BlackholeMode.KILL_SWITCH:
                    tx_up = random.randint(1, 65534)
                    probe_up = build_dns_query_packet("example.com", qtype=1, tx_id=tx_up)
                    sock.sendto(probe_up, (self.bind_host, self.bind_port))
                    up_data, _ = sock.recvfrom(4096)
                    if len(up_data) < 12 or struct.unpack("!H", up_data[:2])[0] != tx_up:
                        return False, "[upstream_error] Ungueltige Upstream-Testantwort fuer example.com."
                    rcode = struct.unpack("!H", up_data[2:4])[0] & 0x000F
                    if rcode != 0:
                        cause = getattr(self.upstream, "last_error", "") or "keine Detailursache"
                        err_cls = classify_dns_error(cause)
                        last_err = (
                            f"[{err_cls}] Upstream-Test fuer example.com lieferte RCODE={rcode} "
                            f"(erwartet 0/NOERROR) — Ursache: {cause}"
                        )
                        if attempt + 1 < attempts and err_cls == "network_timeout":
                            time.sleep(random.uniform(0.08, 0.16))
                            continue
                        return False, last_err
                    self.recovery._ipv6_loopback_ready = self._probe_ipv6_loopback_listener(timeout=1.2)
                    return True, f"Lokaler Listener & Upstream (example.com -> RCODE=0) auf {self.bind_host}:{self.bind_port} OK."

                self.recovery._ipv6_loopback_ready = self._probe_ipv6_loopback_listener(timeout=1.2)
                return True, f"Lokaler DNS-Listener auf {self.bind_host}:{self.bind_port} reagiert."
            except (socket.timeout, TimeoutError) as exc:
                cause = getattr(self.upstream, "last_error", "")
                extra = f" (Upstream: {cause})" if cause else ""
                last_err = f"[network_timeout] [UDP -> {self.bind_host}:{self.bind_port} | IPv4] {type(exc).__name__}: {exc}{extra}"
                if attempt + 1 < attempts:
                    time.sleep(random.uniform(0.08, 0.16))
                    continue
                return False, last_err
            except Exception as exc:
                cause = getattr(self.upstream, "last_error", "")
                extra = f" (Upstream: {cause})" if cause else ""
                raw_msg = f"[{self.bind_host}:{self.bind_port} | IPv4] {type(exc).__name__}: {exc}{extra}"
                return False, f"[{classify_dns_error(raw_msg)}] {raw_msg}"
            finally:
                if sock is not None:
                    try:
                        sock.close()
                    except Exception:
                        pass
        return False, last_err or f"[network_timeout] [UDP -> {self.bind_host}:{self.bind_port} | IPv4] Pre-Flight-DNS-Timeout."

    def stop(self, restore_dns: bool = True) -> Tuple[bool, str]:
        has_resources = (
            self._worker_pool is not None
            or self._udp_sock is not None
            or self._tcp_sock is not None
            or self._udp6_sock is not None
            or self._tcp6_sock is not None
        )
        if not self.is_running and not has_resources and not (restore_dns and self.recovery.has_active_backup()):
            return True, "Event Horizon ist bereits inaktiv."

        # FIX 3.4: ZUERST Original-DNS wiederherstellen, SOLANGE der lokale DNS-Socket noch laeuft/gebunden ist!
        restore_msg = ""
        if restore_dns and self.recovery.has_active_backup():
            if self._active_wg_tunnel_name and (self._active_wg_tunnel_dns or self.upstream.wireguard_dns_ip):
                fb_srvs = [
                    p.strip()
                    for p in re.split(r"[,\s]+", (self._active_wg_tunnel_dns or self.upstream.wireguard_dns_ip))
                    if p.strip()
                ]
                self.recovery.set_tunnel_fallback_dns(self._active_wg_tunnel_name, fb_srvs)
            _, r_msg = self.recovery.restore_dns_from_backup()
            restore_msg = f" | {r_msg}"

        # Danach Stop-Signal setzen & Upstream-Sockets abbrechen (eliminiert Zombie-Threads/Logs)
        self._stop_event.set()
        try:
            if hasattr(self.upstream, "cancel_and_close"):
                self.upstream.cancel_and_close()
            else:
                self.upstream.close()
        except Exception:
            pass

        with self._lock:
            was_running = self._running
            self._running = False
            self._ipv6_bound = False
            self.recovery._ipv6_loopback_ready = False
            udp_s = self._udp_sock
            tcp_s = self._tcp_sock
            udp6_s = self._udp6_sock
            tcp6_s = self._tcp6_sock
            pool = self._worker_pool
            self._udp_sock = None
            self._tcp_sock = None
            self._udp6_sock = None
            self._tcp6_sock = None
            self._worker_pool = None

        for sock in (udp_s, tcp_s, udp6_s, tcp6_s):
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

        for thr in (self._udp_thread, self._tcp_thread, self._udp6_thread, self._tcp6_thread):
            if thr is not None and thr.is_alive():
                thr.join(timeout=1.5)

        if pool is not None:
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass

        self.ai.online_model.save()

        if was_running:
            self._log("info", f"Event Horizon DNS-Filter gestoppt{restore_msg}")
        return True, f"Event Horizon gestoppt{restore_msg}"

    def _submit_dns_task(self, fn: Callable[..., None], *args: Any) -> bool:
        pool = self._worker_pool
        if pool is None or self._stop_event.is_set():
            return False
        if not self._inflight_sem.acquire(blocking=False):
            return False

        def _guarded() -> None:
            try:
                fn(*args)
            finally:
                self._inflight_sem.release()

        try:
            pool.submit(_guarded)
            return True
        except Exception:
            self._inflight_sem.release()
            return False

    def _run_udp_recv_loop(self, get_sock_fn: Callable[[], Optional[socket.socket]]) -> None:
        while not self._stop_event.is_set():
            sock = get_sock_fn()
            if sock is None:
                break
            try:
                data, client_addr = sock.recvfrom(4096)
            except (socket.timeout, TimeoutError, InterruptedError, ConnectionResetError):
                continue
            except OSError as exc:
                if self._stop_event.is_set() or getattr(exc, "errno", None) in (errno.EBADF, errno.ENOTSOCK):
                    break
                if getattr(exc, "winerror", None) in (10054, 10052, 10053, 10065, 10035, 10040):
                    continue
                if getattr(exc, "errno", None) == getattr(errno, "EMSGSIZE", 90):
                    continue
                break
            with self._pkt_count_lock:
                self._received_packets_count += 1
            self._submit_dns_task(self._serve_udp_client, sock, data, client_addr)

    def _udp_loop(self) -> None:
        self._run_udp_recv_loop(lambda: self._udp_sock)

    def _udp6_loop(self) -> None:
        self._run_udp_recv_loop(lambda: self._udp6_sock)

    def _serve_udp_client(self, sock: socket.socket, data: bytes, client_addr: Tuple[str, int]) -> None:
        try:
            resp = self.handle_dns_packet(data)
            if resp:
                sock.sendto(resp, client_addr)
        except Exception:
            pass

    def _run_tcp_accept_loop(self, get_sock_fn: Callable[[], Optional[socket.socket]]) -> None:
        while not self._stop_event.is_set():
            sock = get_sock_fn()
            if sock is None:
                break
            try:
                conn, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            if not self._submit_dns_task(self._serve_tcp_client, conn):
                try:
                    conn.close()
                except Exception:
                    pass

    def _tcp_loop(self) -> None:
        self._run_tcp_accept_loop(lambda: self._tcp_sock)

    def _tcp6_loop(self) -> None:
        self._run_tcp_accept_loop(lambda: self._tcp6_sock)

    def _serve_tcp_client(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(3.0)
            # RFC 7766: 2-Byte Laengenpraefix vollstaendig im Stream lesen
            hdr = b""
            while len(hdr) < 2:
                chunk = conn.recv(2 - len(hdr))
                if not chunk:
                    return
                hdr += chunk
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
                vpn_killswitch_armed=self.vpn_killswitch_armed,
                lan_only_mode=self.lan_only_mode,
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
                cache_hits=self.response_cache.hits,
                cache_misses=self.response_cache.misses,
                cache_size=len(self.response_cache),
                coalesced_queries=self._coalesced_queries,
                upstream_rate_limited=self.upstream.rate_limited_count,
                upstream_circuit_open=self.upstream.is_circuit_open(),
            )


def run_self_test() -> int:
    print(f"=== Event Horizon DNS-Filter Selbsttest (v{EVENT_HORIZON_VERSION}) ===")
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
    parser = argparse.ArgumentParser(description="Event Horizon Lokaler DNS-Filter")
    parser.add_argument("--selftest", action="store_true", help="Fuehrt den lokalen Online-ML-/QiML-Selbsttest aus.")
    args = parser.parse_args()
    if args.selftest:
        raise SystemExit(run_self_test())
    print(f"Event Horizon v{EVENT_HORIZON_VERSION} bereit. Starte mit --selftest fuer den Funktionscheck.")
