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
