#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Win11 NetMax AI Edition — Zyklische Zero-Downtime Auto-MTU-Optimierung (v2.4.0-mtu)
===================================================================================
100 % Python-Standardbibliothek, thread-sicher, deterministisch testbar.

Kernprinzipien (Zero-Downtime):
1. Kein Tunnel-Neustart, kein paralleler Schatten-Tunnel.
2. Underlay-PMTUD: Misst die physische Pfad-MTU ausserhalb des Tunnels
   (primaer direkt gegen die WireGuard-Endpoint-IP ueber deren /32-Underlay-Route,
   sekundaer ueber konfigurierbare Referenzziele gebunden an die physische Quell-IP)
   inkl. Schutz gegen Tunnel-Kappung / Abwaertsspirale.
3. Live-Hot-Apply auf Windows-Adapter-Ebene (IPv4 + IPv6) mit stiller Hintergrund-
   Persistenz in der .conf-Datei (ohne Dienst-Reload).
4. Vierstufiger Stabilitaetsschutz:
   - Hysterese (>= 8 B, Ausnahme: harte Fragmentierungsgefahr)
   - Mehrfach-Bestaetigung (2-3 konsistente Messungen)
   - Cooldown nach jeder Aenderung (z. B. 15 Minuten)
   - Sofortiger Post-Apply Tunnel-Health-Check mit automatischem Rollback.
"""

from __future__ import annotations

import collections
import datetime
import ipaddress
import os
import re
import shutil
import threading
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Callable, Deque, Dict, List, Optional, Sequence, Tuple

AUTO_MTU_VERSION = "2.4.0-mtu"

MTU_MIN_FLOOR = 1280          # RFC-8200 IPv6-Minimum
MTU_MAX_CEILING = 1440        # Sichere Obergrenze (1500 - 60 B IPv4-WG-Overhead)
ICMP_IPV4_HEADER_BYTES = 28   # 20 B IPv4 + 8 B ICMP Echo
WG_OVERHEAD_IPV4 = 60         # 20 B IPv4 + 8 B UDP + 32 B WireGuard/Poly1305
WG_OVERHEAD_IPV6 = 80         # 40 B IPv6 + 8 B UDP + 32 B WireGuard/Poly1305
PMTUD_MIN_PAYLOAD = 1200
PMTUD_MAX_PAYLOAD = 1472      # 1472 + 28 = 1500 B Standard-Ethernet

DEFAULT_PROBE_DELAY_SEC = 0.25         # Pacing zwischen ICMP-DF-Sonden (FRITZ!Box-/Router-Schutz)
CIRCUIT_BREAKER_ERROR_THRESHOLD = 2    # Nach 2 Fehlzyklen in Folge 60 Min Pause
CIRCUIT_BREAKER_PAUSE_SEC = 3600.0
NET_CHANGE_DEBOUNCE_SEC = 30.0         # Anti-Flapping-Debounce nach Adapter-/IP-Wechsel
NET_CHANGE_MIN_INTERVAL_SEC = 300.0    # Max. 1 Netzwerkwechsel-Messung pro 5 Minuten


class AutoMtuStatus(Enum):
    APPLIED = "Übernommen"
    SKIPPED_HYSTERESIS = "Übersprungen (Hysterese)"
    SKIPPED_ALREADY_OPTIMAL = "Optimal (unverändert)"
    CONFIRMING = "Bestätigung ausstehend"
    COOLDOWN = "Cooldown aktiv"
    CIRCUIT_BREAKER = "Circuit-Breaker (pausiert)"
    DRY_RUN = "Dry-Run (nur gemessen)"
    ROLLBACK = "Rollback ausgeführt"
    NO_ADMIN = "Adminrechte fehlen"
    INCONCLUSIVE = "Unklare Messlage (Abbruch)"
    NO_TUNNEL = "Kein aktiver Tunnel"
    LOCKED = "Übersprungen (Busy)"
    ERROR = "Fehler"


_FQDN_SAFE_RE = re.compile(
    r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$"
)


def _is_valid_host_or_ip(value: str) -> bool:
    if not value or len(value) > 253 or value.startswith("-"):
        return False
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return bool(_FQDN_SAFE_RE.match(value))


def parse_fallback_hosts(raw: Any, default: Tuple[str, ...] = ("1.1.1.1", "9.9.9.9")) -> Tuple[str, ...]:
    """Validiert kommagetrennte Fallback-Referenzziele strikt als IP-Adresse oder RFC-1123-FQDN."""
    if isinstance(raw, (list, tuple)):
        items = [str(x).strip() for x in raw]
    elif isinstance(raw, str):
        items = [p.strip() for p in raw.split(",") if p.strip()]
    else:
        items = []

    cleaned: List[str] = []
    seen = set()
    for item in items:
        if not _is_valid_host_or_ip(item):
            continue
        low = item.lower()
        if low not in seen:
            seen.add(low)
            cleaned.append(item)
        if len(cleaned) >= 6:
            break
    return tuple(cleaned) if cleaned else default


def is_ipv6_literal(host: str) -> bool:
    h = (host or "").strip()
    return ":" in h and not h.startswith("http")


@dataclass
class AutoMtuSettings:
    enabled: bool = True
    dry_run: bool = False
    interval_min: int = 30
    on_network_change: bool = True
    min_mtu: int = 1280
    max_mtu: int = 1420
    hysteresis_bytes: int = 8
    confirm_count: int = 2
    cooldown_min: int = 15
    fallback_hosts: Tuple[str, ...] = ("1.1.1.1", "9.9.9.9")
    dual_stack_reserve: bool = True

    def normalized(self) -> "AutoMtuSettings":
        lo = max(MTU_MIN_FLOOR, min(MTU_MAX_CEILING, int(self.min_mtu)))
        hi = max(lo, min(MTU_MAX_CEILING, int(self.max_mtu)))
        return AutoMtuSettings(
            enabled=bool(self.enabled),
            dry_run=bool(self.dry_run),
            interval_min=max(5, min(1440, int(self.interval_min))),
            on_network_change=bool(self.on_network_change),
            min_mtu=lo,
            max_mtu=hi,
            hysteresis_bytes=max(2, min(64, int(self.hysteresis_bytes))),
            confirm_count=max(1, min(5, int(self.confirm_count))),
            cooldown_min=max(1, min(120, int(self.cooldown_min))),
            fallback_hosts=parse_fallback_hosts(self.fallback_hosts),
            dual_stack_reserve=bool(self.dual_stack_reserve),
        )


@dataclass
class UnderlayPmtudMeasurement:
    reachable: bool
    inconclusive_in_tunnel: bool
    target_host: str
    used_fallback: bool
    physical_pmtu: Optional[int]
    overhead_bytes: int
    optimal_mtu: Optional[int]
    probes_count: int
    reason: str


@dataclass
class AutoMtuHistoryEntry:
    timestamp: str
    trigger: str
    tunnel_name: str
    physical_pmtu: Optional[int]
    target_mtu: Optional[int]
    previous_mtu: Optional[int]
    status: str
    detail: str


@dataclass
class AutoMtuSnapshot:
    enabled: bool
    dry_run: bool
    running_probe: bool
    is_admin: bool
    tunnel_name: str
    current_live_mtu: Optional[int]
    last_physical_pmtu: Optional[int]
    last_target_mtu: Optional[int]
    last_status: str
    last_detail: str
    last_run_at: str
    next_run_in_sec: Optional[int]
    confirm_progress: int
    confirm_required: int
    pending_candidate_mtu: Optional[int]
    cooldown_remaining_sec: int
    network_fingerprint: str
    badge_text: str
    badge_level: str
    history: List[AutoMtuHistoryEntry] = field(default_factory=list)


def compute_optimal_wg_mtu(
    physical_pmtu: int,
    ipv6_outer: bool = False,
    dual_stack_inside: bool = True,
    min_mtu: int = MTU_MIN_FLOOR,
    max_mtu: int = 1420,
) -> Tuple[int, int]:
    """
    Berechnet die optimale WireGuard-MTU aus der gemessenen physischen Pfad-MTU:
    - IPv4-Endpoint + reiner IPv4-Traffic: 60 B Overhead (20 IPv4 + 8 UDP + 32 WG)
    - IPv6-Endpoint oder Dual-Stack im Tunnel: 80 B Overhead (40 IPv6 + 8 UDP + 32 WG)
    - Begrenzt sauber innerhalb [min_mtu..max_mtu] (strikter RFC-Floor >= 1280 B).
    """
    safe_min = max(MTU_MIN_FLOOR, min(MTU_MAX_CEILING, int(min_mtu)))
    safe_max = max(safe_min, min(MTU_MAX_CEILING, int(max_mtu)))
    safe_pmtu = max(MTU_MIN_FLOOR, min(9000, int(physical_pmtu)))
    overhead = WG_OVERHEAD_IPV6 if (ipv6_outer or dual_stack_inside) else WG_OVERHEAD_IPV4
    optimal = max(safe_min, min(safe_max, safe_pmtu - overhead))
    return optimal, overhead


def measure_underlay_pmtu(
    endpoint_host: str,
    probe_df_fn: Callable[[str, int, str], bool],
    fallback_hosts: Sequence[str] = ("1.1.1.1", "9.9.9.9"),
    physical_source_ip: str = "",
    ipv6_outer: bool = False,
    dual_stack_inside: bool = True,
    min_mtu: int = MTU_MIN_FLOOR,
    max_mtu: int = 1420,
    tunnel_active: bool = True,
    active_tunnel_mtu: Optional[int] = None,
    low_payload: int = PMTUD_MIN_PAYLOAD,
    high_payload: int = PMTUD_MAX_PAYLOAD,
    probe_delay_sec: float = DEFAULT_PROBE_DELAY_SEC,
    sleep_fn: Optional[Callable[[float], None]] = time.sleep,
) -> UnderlayPmtudMeasurement:
    """
    Schlanke binaere Underlay-PMTUD-Suche per ICMP-DF mit Inter-Probe-Pacing:
    1. Primaer direkt gegen die WireGuard-Endpoint-IP (nutzt unter Windows automatisch die
       explizite /32-Underlay-Host-Route ausserhalb des Tunnels).
    2. Falls der WireGuard-Server ICMP blockiert, Fallback auf konfigurierbare Referenzziele
       gebunden an die physische Quell-IP (source_ip).
    3. Erkennt bei Fallback-Zielen zuverlaessig, ob die Messung dennoch durch die aktive
       Tunnel-MTU abgeschnitten wurde (<= active_tunnel_mtu + 16 B) und bricht in diesem
       Fall sauber ohne MTU-Aenderung ab (Schutz vor Abwaertsspirale).
    4. Zwischen aufeinanderfolgenden Sonden wird eine Pause (Standard 0.25 s) eingehalten,
       um ICMP-Burst-Throttling auf Routern (z. B. FRITZ!Box) zu vermeiden.
    """
    overhead = WG_OVERHEAD_IPV6 if (ipv6_outer or dual_stack_inside) else WG_OVERHEAD_IPV4
    candidates: List[Tuple[str, bool, str]] = []
    clean_ep = (endpoint_host or "").strip()
    if clean_ep and _is_valid_host_or_ip(clean_ep) and not is_ipv6_literal(clean_ep):
        # Beim WireGuard-Endpoint direkt routet Windows per /32-Host-Route ueber das physische Gateway;
        # source_ip wird optional mitgegeben, um Bindung ans physische Interface zu staerken.
        candidates.append((clean_ep, False, physical_source_ip))

    for fb in parse_fallback_hosts(list(fallback_hosts)):
        if fb != clean_ep and not is_ipv6_literal(fb):
            candidates.append((fb, True, physical_source_ip))

    if not candidates:
        return UnderlayPmtudMeasurement(
            reachable=False,
            inconclusive_in_tunnel=False,
            target_host="",
            used_fallback=True,
            physical_pmtu=None,
            overhead_bytes=overhead,
            optimal_mtu=None,
            probes_count=0,
            reason="Kein gueltiges IPv4-Messziel (Endpoint oder Fallback) konfiguriert.",
        )

    probes = 0
    delay = max(0.0, float(probe_delay_sec))

    def _run_probe(target: str, payload: int, src: str) -> bool:
        nonlocal probes
        if probes > 0 and delay > 0.0 and sleep_fn is not None:
            sleep_fn(delay)
        probes += 1
        return bool(probe_df_fn(target, payload, src))

    chosen_host = ""
    used_fallback = False
    chosen_src = ""
    for cand, is_fb, src_ip in candidates:
        if _run_probe(cand, low_payload, src_ip):
            chosen_host = cand
            used_fallback = is_fb
            chosen_src = src_ip
            break

    if not chosen_host:
        return UnderlayPmtudMeasurement(
            reachable=False,
            inconclusive_in_tunnel=False,
            target_host=candidates[0][0],
            used_fallback=candidates[0][1],
            physical_pmtu=None,
            overhead_bytes=overhead,
            optimal_mtu=None,
            probes_count=probes,
            reason="ICMP-DF-Sonde auf Endpoint und Fallback-Zielen blockiert oder offline – keine Aenderung.",
        )

    # Schnellpfad: pruefe volle Ethernet-MTU (1472 Payload = 1500 B) zuerst
    if _run_probe(chosen_host, high_payload, chosen_src):
        best_payload = high_payload
    else:
        lo = low_payload
        hi = high_payload - 1
        best_payload = low_payload
        while lo <= hi:
            mid = (lo + hi) // 2
            if _run_probe(chosen_host, mid, chosen_src):
                best_payload = mid
                lo = mid + 1
            else:
                hi = mid - 1

    physical_pmtu = best_payload + ICMP_IPV4_HEADER_BYTES

    # Kritischer Schutz gegen In-Tunnel-Verfaelschung:
    # Nur bei Fallback-Zielen (z.B. 1.1.1.1 bei AllowedIPs=0.0.0.0/0) koennte Windows das Paket
    # trotz -S in den Tunnel gelenkt haben. Wenn die gemessene PMTU genau an oder unterhalb der
    # aktiven Tunnel-MTU (+16 B) klebt, ist die Messung als Underlay unklar -> sauber abbrechen!
    if used_fallback and tunnel_active and active_tunnel_mtu is not None and active_tunnel_mtu > 0:
        if physical_pmtu <= active_tunnel_mtu + 16:
            return UnderlayPmtudMeasurement(
                reachable=True,
                inconclusive_in_tunnel=True,
                target_host=chosen_host,
                used_fallback=True,
                physical_pmtu=physical_pmtu,
                overhead_bytes=overhead,
                optimal_mtu=None,
                probes_count=probes,
                reason=(
                    f"Fallback-Ziel {chosen_host} wurde auf {physical_pmtu} B begrenzt "
                    f"(nahe aktiver Tunnel-MTU {active_tunnel_mtu} B – vermutlich In-Tunnel-Route). "
                    "Messung verworfen, keine MTU-Aenderung."
                ),
            )

    optimal_mtu, used_oh = compute_optimal_wg_mtu(
        physical_pmtu=physical_pmtu,
        ipv6_outer=ipv6_outer,
        dual_stack_inside=dual_stack_inside,
        min_mtu=min_mtu,
        max_mtu=max_mtu,
    )
    src_note = f"Fallback {chosen_host}" if used_fallback else f"Endpoint {chosen_host}"
    return UnderlayPmtudMeasurement(
        reachable=True,
        inconclusive_in_tunnel=False,
        target_host=chosen_host,
        used_fallback=used_fallback,
        physical_pmtu=physical_pmtu,
        overhead_bytes=used_oh,
        optimal_mtu=optimal_mtu,
        probes_count=probes,
        reason=(
            f"Underlay-PMTU via {src_note}: {physical_pmtu} B - {used_oh} B Overhead "
            f"= Ziel-MTU {optimal_mtu} B ({probes} Sonden)"
        ),
    )


def update_wg_conf_mtu_silent(
    conf_path: Path,
    target_mtu: int,
    backup_dir: Optional[Path] = None,
) -> Tuple[bool, str]:
    """
    Aktualisiert still den Eintrag 'MTU = <target_mtu>' im [Interface]-Block einer
    Klartext-WireGuard-.conf (atomar mit .bak-Backup) OHNE Tunnel-Neustart.
    Gibt (changed_or_ok, detail_msg) zurueck.
    """
    safe_mtu = max(MTU_MIN_FLOOR, min(MTU_MAX_CEILING, int(target_mtu)))
    if not conf_path or not conf_path.exists():
        return False, "Keine beschreibbare Klartext-.conf vorhanden."
    if conf_path.name.lower().endswith(".dpapi"):
        return False, "Offizielles DPAPI-Profil (.conf.dpapi) – Ziel-MTU ueber App-Konfiguration persistiert."

    try:
        original = conf_path.read_text(encoding="utf-8", errors="replace")
        lines = original.splitlines()
        new_lines: List[str] = []
        in_interface = False
        mtu_found = False
        changed = False

        for line in lines:
            stripped = line.strip()
            if stripped.startswith("[") and stripped.endswith("]"):
                if in_interface and not mtu_found:
                    new_lines.append(f"MTU = {safe_mtu}")
                    mtu_found = True
                    changed = True
                in_interface = stripped.lower() == "[interface]"
                new_lines.append(line)
                continue

            if in_interface and re.match(r"^\s*MTU\s*=", line, re.IGNORECASE):
                mtu_found = True
                m = re.search(r"=\s*(\d+)", line)
                if m and int(m.group(1)) == safe_mtu:
                    new_lines.append(line)
                else:
                    new_lines.append(f"MTU = {safe_mtu}")
                    changed = True
            else:
                new_lines.append(line)

        if in_interface and not mtu_found:
            new_lines.append(f"MTU = {safe_mtu}")
            changed = True

        if not changed:
            return True, f"{conf_path.name} enthaelt bereits MTU = {safe_mtu}."

        bak_path = conf_path.with_name(f"{conf_path.name}.bak")
        if not bak_path.exists():
            try:
                shutil.copy2(conf_path, bak_path)
            except Exception:
                pass
        if backup_dir is not None:
            try:
                backup_dir.mkdir(parents=True, exist_ok=True)
                ts_tag = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
                shutil.copy2(conf_path, backup_dir / f"{conf_path.stem}_{ts_tag}_automtu.conf.bak")
            except Exception:
                pass

        tmp_path = conf_path.with_suffix(".conf.tmp")
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            fh.write("\n".join(new_lines).rstrip() + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        tmp_path.replace(conf_path)
        return True, f"{conf_path.name} still im Hintergrund auf MTU = {safe_mtu} aktualisiert (ohne Reload)."
    except Exception as exc:
        return False, f"Stille .conf-Aktualisierung fehlgeschlagen: {exc}"


class AutoMtuOptimizerService:
    """
    Thread-sicherer zyklischer Zero-Downtime Auto-MTU-Dienst mit:
    - Konfigurierbarem Zeitzyklus (15/30/60 Min)
    - Optionalem Windows-Netzwerkwechsel-Trigger (Adapter/IPv4/Gateway-Fingerprint)
    - Hysterese, Mehrfach-Bestaetigung (2-3 Messungen), Cooldown & automatischem Rollback
    - Dry-Run-Modus und Vorab-Adminrechtepruefung
    """

    def __init__(
        self,
        get_settings_fn: Callable[[], AutoMtuSettings],
        get_active_tunnel_fn: Callable[[], Optional[Dict[str, Any]]],
        get_network_context_fn: Callable[[], Dict[str, str]],
        probe_df_fn: Callable[[str, int, str], bool],
        apply_live_mtu_fn: Callable[[str, int, bool], Tuple[bool, str]],
        persist_mtu_fn: Callable[[Dict[str, Any], int], Tuple[bool, str]],
        health_check_tunnel_fn: Callable[[str, str], Tuple[bool, str]],
        is_admin_fn: Callable[[], bool],
        op_lock: Optional[Any] = None,
        log_fn: Optional[Callable[[str, str], None]] = None,
        on_state_change_fn: Optional[Callable[[AutoMtuSnapshot], None]] = None,
        monotonic_fn: Callable[[], float] = time.monotonic,
        now_str_fn: Optional[Callable[[], str]] = None,
        sleep_fn: Optional[Callable[[float], None]] = time.sleep,
        probe_delay_sec: float = DEFAULT_PROBE_DELAY_SEC,
    ) -> None:
        self._get_settings = get_settings_fn
        self._get_active_tunnel = get_active_tunnel_fn
        self._get_network_context = get_network_context_fn
        self._probe_df = probe_df_fn
        self._apply_live_mtu = apply_live_mtu_fn
        self._persist_mtu = persist_mtu_fn
        self._health_check = health_check_tunnel_fn
        self._is_admin = is_admin_fn
        self._op_lock = op_lock
        self._log_fn = log_fn
        self._on_state_change = on_state_change_fn
        self._monotonic = monotonic_fn
        self._now_str = now_str_fn or (lambda: datetime.datetime.now().strftime("%H:%M:%S"))
        self._sleep_fn = sleep_fn
        self._probe_delay_sec = max(0.0, float(probe_delay_sec))

        self._state_lock = threading.RLock()
        self._probe_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._pause_depth: int = 0

        self._running_probe: bool = False
        self._tunnel_name: str = ""
        self._current_live_mtu: Optional[int] = None
        self._last_physical_pmtu: Optional[int] = None
        self._last_target_mtu: Optional[int] = None
        self._last_status: str = "Wartet (Inaktiv)"
        self._last_detail: str = "Wartet auf ersten Messzyklus."
        self._last_run_at: str = "—"
        self._last_cycle_mono: float = 0.0
        self._next_run_mono: Optional[float] = None
        self._cooldown_until_mono: float = 0.0

        self._consecutive_errors: int = 0
        self._circuit_breaker_until_mono: float = 0.0

        self._pending_candidate_mtu: Optional[int] = None
        self._confirm_hits: int = 0
        self._confirm_followup_mono: Optional[float] = None

        self._last_net_fingerprint: str = ""
        self._pending_net_change_mono: Optional[float] = None
        self._last_net_change_probe_mono: float = 0.0
        self._history: Deque[AutoMtuHistoryEntry] = collections.deque(maxlen=50)

    def _log(self, level: str, msg: str) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(level, msg)
            except Exception:
                pass

    def _emit_snapshot(self) -> AutoMtuSnapshot:
        snap = self.get_snapshot()
        if self._on_state_change is not None:
            try:
                self._on_state_change(snap)
            except Exception:
                pass
        return snap

    def _record_history(
        self,
        trigger: str,
        tunnel_name: str,
        physical_pmtu: Optional[int],
        target_mtu: Optional[int],
        previous_mtu: Optional[int],
        status: AutoMtuStatus,
        detail: str,
    ) -> AutoMtuHistoryEntry:
        entry = AutoMtuHistoryEntry(
            timestamp=self._now_str(),
            trigger=trigger,
            tunnel_name=tunnel_name or "—",
            physical_pmtu=physical_pmtu,
            target_mtu=target_mtu,
            previous_mtu=previous_mtu,
            status=status.value,
            detail=detail,
        )
        with self._state_lock:
            self._history.appendleft(entry)
            self._last_status = status.value
            self._last_detail = detail
            self._last_run_at = entry.timestamp
            if tunnel_name:
                self._tunnel_name = tunnel_name
            if physical_pmtu is not None:
                self._last_physical_pmtu = physical_pmtu
            if target_mtu is not None:
                self._last_target_mtu = target_mtu
        return entry

    def get_snapshot(self) -> AutoMtuSnapshot:
        settings = self._get_settings().normalized()
        now = self._monotonic()
        admin_ok = bool(self._is_admin())

        with self._state_lock:
            cooldown_rem = max(0, int(self._cooldown_until_mono - now)) if self._cooldown_until_mono > now else 0
            next_in: Optional[int] = None
            if settings.enabled and self._next_run_mono is not None:
                next_in = max(0, int(self._next_run_mono - now))
                if self._confirm_followup_mono is not None and self._confirm_followup_mono < self._next_run_mono:
                    next_in = max(0, int(self._confirm_followup_mono - now))

            cb_rem = max(0, int(self._circuit_breaker_until_mono - now)) if self._circuit_breaker_until_mono > now else 0
            mtu_suffix = f" · {self._current_live_mtu} B" if self._current_live_mtu else ""
            if not settings.enabled:
                badge_text = "Auto-MTU: Pausiert"
                badge_level = "IDLE"
            elif self._running_probe:
                badge_text = f"Auto-MTU: Misst...{mtu_suffix}"
                badge_level = "WARN"
            elif cb_rem > 0:
                mins_cb = max(1, (cb_rem + 59) // 60)
                badge_text = f"Auto-MTU: Circuit-Breaker ({mins_cb}m){mtu_suffix}"
                badge_level = "ERR"
            elif settings.dry_run:
                badge_text = f"Auto-MTU: Dry-Run{mtu_suffix}"
                badge_level = "WARN"
            elif not admin_ok:
                badge_text = f"Auto-MTU: Admin fehlt{mtu_suffix}"
                badge_level = "ERR"
            elif self._last_status == AutoMtuStatus.ROLLBACK.value:
                badge_text = f"Auto-MTU: Rollback{mtu_suffix}"
                badge_level = "ERR"
            elif cooldown_rem > 0:
                mins = max(1, (cooldown_rem + 59) // 60)
                badge_text = f"Auto-MTU: Cooldown ({mins}m){mtu_suffix}"
                badge_level = "OK"
            elif self._confirm_hits > 0 and self._pending_candidate_mtu is not None:
                badge_text = f"Auto-MTU: Bestät. {self._confirm_hits}/{settings.confirm_count}{mtu_suffix}"
                badge_level = "WARN"
            else:
                badge_text = f"Auto-MTU: Live{mtu_suffix}"
                badge_level = "OK"

            return AutoMtuSnapshot(
                enabled=settings.enabled,
                dry_run=settings.dry_run,
                running_probe=self._running_probe,
                is_admin=admin_ok,
                tunnel_name=self._tunnel_name,
                current_live_mtu=self._current_live_mtu,
                last_physical_pmtu=self._last_physical_pmtu,
                last_target_mtu=self._last_target_mtu,
                last_status=self._last_status,
                last_detail=self._last_detail,
                last_run_at=self._last_run_at,
                next_run_in_sec=next_in,
                confirm_progress=self._confirm_hits,
                confirm_required=settings.confirm_count,
                pending_candidate_mtu=self._pending_candidate_mtu,
                cooldown_remaining_sec=cooldown_rem,
                network_fingerprint=self._last_net_fingerprint,
                badge_text=badge_text,
                badge_level=badge_level,
                history=list(self._history),
            )

    def reset_stability_state(self) -> None:
        with self._state_lock:
            self._pending_candidate_mtu = None
            self._confirm_hits = 0
            self._confirm_followup_mono = None
            self._cooldown_until_mono = 0.0
            self._consecutive_errors = 0
            self._circuit_breaker_until_mono = 0.0

    def reset_circuit_breaker(self) -> None:
        """Setzt den 60-Minuten-Circuit-Breaker manuell zurueck."""
        with self._state_lock:
            self._consecutive_errors = 0
            self._circuit_breaker_until_mono = 0.0

    def is_circuit_breaker_open(self) -> bool:
        with self._state_lock:
            return self._circuit_breaker_until_mono > self._monotonic()

    def pause(self) -> None:
        """Pausiert Auto-MTU-Timer & Netzwerkwechsel-Polling deterministisch (z. B. während SystemCoordinator Schritt 0-8)."""
        with self._state_lock:
            self._pause_depth += 1

    def resume(self) -> None:
        """Hebt eine Koordinator-Pause wieder auf."""
        with self._state_lock:
            if self._pause_depth > 0:
                self._pause_depth -= 1

    def is_paused(self) -> bool:
        with self._state_lock:
            return self._pause_depth > 0

    def _register_cycle_error(self) -> bool:
        """Erhoeht den Fehlerzaehler und oeffnet bei >= 2 Fehlern in Folge den 60-Min-Circuit-Breaker."""
        with self._state_lock:
            self._consecutive_errors += 1
            if self._consecutive_errors >= CIRCUIT_BREAKER_ERROR_THRESHOLD:
                self._circuit_breaker_until_mono = self._monotonic() + CIRCUIT_BREAKER_PAUSE_SEC
                self._pending_candidate_mtu = None
                self._confirm_hits = 0
                self._confirm_followup_mono = None
                return True
            return False

    def _reset_cycle_errors(self) -> None:
        with self._state_lock:
            self._consecutive_errors = 0
            self._circuit_breaker_until_mono = 0.0

    def run_cycle(self, trigger: str = "Zyklus", force_bypass_cooldown: bool = False) -> AutoMtuHistoryEntry:
        """
        Fuehrt einen vollstaendigen, unterbrechungsfreien Auto-MTU-Pruefzyklus aus.
        Kann zyklisch, bei Netzwerkwechsel oder manuell ueber 'Jetzt messen' gestartet werden.
        """
        settings = self._get_settings().normalized()
        now = self._monotonic()

        with self._state_lock:
            if self._pause_depth > 0 and trigger != "Manuell":
                entry = self._record_history(
                    trigger,
                    self._tunnel_name,
                    None,
                    None,
                    self._current_live_mtu,
                    AutoMtuStatus.LOCKED,
                    "Pausiert während aktiver System-Pipeline (Schritt 0-8).",
                )
                self._emit_snapshot()
                return entry
            if trigger == "Manuell":
                self._consecutive_errors = 0
                self._circuit_breaker_until_mono = 0.0
            elif self._circuit_breaker_until_mono > now:
                mins_left = max(1, int((self._circuit_breaker_until_mono - now + 59) // 60))
                msg = (
                    f"Auto-MTU Circuit-Breaker aktiv (noch ~{mins_left} Min Pause nach "
                    f"{CIRCUIT_BREAKER_ERROR_THRESHOLD} Fehlzyklen in Folge – keine ICMP-Sonden gesendet)."
                )
                entry = self._record_history(
                    trigger,
                    self._tunnel_name,
                    None,
                    None,
                    self._current_live_mtu,
                    AutoMtuStatus.CIRCUIT_BREAKER,
                    msg,
                )
                self._emit_snapshot()
                return entry

        if not self._probe_lock.acquire(blocking=False):
            entry = self._record_history(
                trigger,
                self._tunnel_name,
                None,
                None,
                self._current_live_mtu,
                AutoMtuStatus.LOCKED,
                "Eine Auto-MTU-Messung laeuft bereits.",
            )
            self._emit_snapshot()
            return entry

        acquired_op_lock = False
        try:
            with self._state_lock:
                self._running_probe = True
                self._confirm_followup_mono = None
            self._emit_snapshot()

            # Respektiere globale App-Operationssperre (keine Kollision mit Watchdog / Start / Stop)
            if self._op_lock is not None:
                if not self._op_lock.acquire(blocking=False, op_name="auto_mtu"):
                    busy_reason = "Uebersprungen: Ein anderer Netzwerk- oder Tunnel-Vorgang laeuft bereits."
                    fmt_fn = getattr(self._op_lock, "format_busy_message", None)
                    if callable(fmt_fn):
                        busy_reason = fmt_fn("Auto-MTU-Messung")
                    entry = self._record_history(
                        trigger,
                        self._tunnel_name,
                        None,
                        None,
                        self._current_live_mtu,
                        AutoMtuStatus.LOCKED,
                        busy_reason,
                    )
                    return entry
                acquired_op_lock = True

            tunnel_ctx = self._get_active_tunnel()
            if not tunnel_ctx or not tunnel_ctx.get("name"):
                entry = self._record_history(
                    trigger,
                    "",
                    None,
                    None,
                    None,
                    AutoMtuStatus.NO_TUNNEL,
                    "Kein aktiver verwalteter WireGuard-Tunnel gefunden.",
                )
                return entry

            tunnel_name = str(tunnel_ctx["name"])
            if tunnel_ctx.get("is_unmanaged", False):
                entry = self._record_history(
                    trigger,
                    tunnel_name,
                    None,
                    None,
                    None,
                    AutoMtuStatus.NO_TUNNEL,
                    f"Fremd-VPN '{tunnel_name}' wird aus Sicherheitsgruenden nicht veraendert.",
                )
                return entry

            current_mtu = tunnel_ctx.get("live_mtu") or tunnel_ctx.get("conf_mtu")
            current_mtu_int = int(current_mtu) if current_mtu is not None else None
            with self._state_lock:
                self._tunnel_name = tunnel_name
                self._current_live_mtu = current_mtu_int

            net_ctx = self._get_network_context() or {}
            source_ip = str(net_ctx.get("source_ip") or "").strip()
            fp = str(net_ctx.get("fingerprint") or "").strip()
            if fp:
                with self._state_lock:
                    self._last_net_fingerprint = fp

            endpoint_host = str(tunnel_ctx.get("endpoint_host") or "").strip()
            ipv6_outer = bool(tunnel_ctx.get("endpoint_is_ipv6", False))
            has_ipv6_inside = bool(tunnel_ctx.get("has_ipv6_inside", False))
            dual_stack = bool(settings.dual_stack_reserve or has_ipv6_inside)

            measurement = measure_underlay_pmtu(
                endpoint_host=endpoint_host,
                probe_df_fn=self._probe_df,
                fallback_hosts=settings.fallback_hosts,
                physical_source_ip=source_ip,
                ipv6_outer=ipv6_outer,
                dual_stack_inside=dual_stack,
                min_mtu=settings.min_mtu,
                max_mtu=settings.max_mtu,
                tunnel_active=True,
                active_tunnel_mtu=current_mtu_int,
                probe_delay_sec=self._probe_delay_sec,
                sleep_fn=self._sleep_fn,
            )

            if not measurement.reachable or measurement.inconclusive_in_tunnel or measurement.optimal_mtu is None:
                with self._state_lock:
                    self._pending_candidate_mtu = None
                    self._confirm_hits = 0
                tripped = self._register_cycle_error()
                detail_msg = measurement.reason
                if tripped:
                    detail_msg += " | Circuit-Breaker: Auto-MTU fuer 60 Min pausiert."
                self._log("warn", f"[Auto-MTU/{trigger}] {detail_msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    measurement.physical_pmtu,
                    None,
                    current_mtu_int,
                    AutoMtuStatus.CIRCUIT_BREAKER if tripped else AutoMtuStatus.INCONCLUSIVE,
                    detail_msg,
                )

            self._reset_cycle_errors()
            target_mtu = measurement.optimal_mtu
            phys_pmtu = measurement.physical_pmtu
            overhead = measurement.overhead_bytes

            # 1) Pruefe ob bereits exakt optimal
            if current_mtu_int is not None and target_mtu == current_mtu_int:
                with self._state_lock:
                    self._pending_candidate_mtu = None
                    self._confirm_hits = 0
                msg = (
                    f"MTU {current_mtu_int} B ist bereits optimal "
                    f"(Underlay-PMTU {phys_pmtu} B - {overhead} B Overhead)."
                )
                self._log("info", f"[Auto-MTU/{trigger}] {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.SKIPPED_ALREADY_OPTIMAL,
                    msg,
                )

            # 2) Hysterese vs. harte Fragmentierungsgefahr
            # Harte Fragmentierungsgefahr besteht, wenn die aktive Tunnel-MTU + Overhead
            # groesser als die real gemessene physische Pfad-MTU ist.
            hard_frag_hazard = (
                current_mtu_int is not None
                and phys_pmtu is not None
                and target_mtu < current_mtu_int
                and (current_mtu_int + overhead) > phys_pmtu
            )
            diff = abs(target_mtu - current_mtu_int) if current_mtu_int is not None else settings.hysteresis_bytes

            if current_mtu_int is not None and diff < settings.hysteresis_bytes and not hard_frag_hazard:
                with self._state_lock:
                    self._pending_candidate_mtu = None
                    self._confirm_hits = 0
                msg = (
                    f"Abweichung {diff} B < Hysterese {settings.hysteresis_bytes} B "
                    f"(aktuell {current_mtu_int} B, Ziel {target_mtu} B, Underlay {phys_pmtu} B)."
                )
                self._log("info", f"[Auto-MTU/{trigger}] Uebersprungen (Hysterese): {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.SKIPPED_HYSTERESIS,
                    msg,
                )

            # 3) Dry-Run / Nur messen Modus -> keine Live-Aenderung!
            if settings.dry_run:
                hazard_tag = " [Fragmentierungsgefahr]" if hard_frag_hazard else ""
                msg = (
                    f"Dry-Run: Wuerde '{tunnel_name}' von {current_mtu_int or 'Unbekannt'} B "
                    f"auf {target_mtu} B umstellen (Underlay-PMTU {phys_pmtu} B){hazard_tag}."
                )
                self._log("info", f"[Auto-MTU/{trigger}] {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.DRY_RUN,
                    msg,
                )

            # 4) Cooldown-Pruefung (ausser bei harter Fragmentierungsgefahr oder manuellem Override)
            with self._state_lock:
                cooldown_rem = max(0.0, self._cooldown_until_mono - now)
            if cooldown_rem > 0.0 and not force_bypass_cooldown and not hard_frag_hazard:
                mins_left = max(1, int((cooldown_rem + 59) // 60))
                msg = (
                    f"Cooldown aktiv (noch ~{mins_left} Min) – geplante Aenderung "
                    f"{current_mtu_int} B -> {target_mtu} B verschoben."
                )
                self._log("info", f"[Auto-MTU/{trigger}] {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.COOLDOWN,
                    msg,
                )

            # 5) Mehrfach-Bestaetigung (2-3 konsistente Messungen innerhalb +-4 B)
            with self._state_lock:
                if (
                    self._pending_candidate_mtu is not None
                    and abs(self._pending_candidate_mtu - target_mtu) <= 4
                ):
                    self._confirm_hits += 1
                    self._pending_candidate_mtu = target_mtu
                else:
                    self._pending_candidate_mtu = target_mtu
                    self._confirm_hits = 1
                hits = self._confirm_hits

            if hits < settings.confirm_count:
                with self._state_lock:
                    # Schnelle Folge-Bestaetigung in 20s ansetzen, damit nicht volle 30 Min gewartet wird
                    self._confirm_followup_mono = self._monotonic() + 20.0
                msg = (
                    f"Bestaetigung {hits}/{settings.confirm_count} fuer Ziel-MTU {target_mtu} B "
                    f"(Underlay-PMTU {phys_pmtu} B) – warte auf konsistente Folgemessung."
                )
                self._log("info", f"[Auto-MTU/{trigger}] {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.CONFIRMING,
                    msg,
                )

            # 6) Vorab-Pruefung auf Administratorrechte fuer Live-MTU-Anpassung
            if not self._is_admin():
                msg = (
                    f"Administratorrechte erforderlich, um Live-MTU auf '{tunnel_name}' "
                    f"von {current_mtu_int or '?'} B auf {target_mtu} B zu aendern. "
                    "Bitte Win11 NetMax AI als Administrator starten."
                )
                self._log("warn", f"[Auto-MTU/{trigger}] {msg}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.NO_ADMIN,
                    msg,
                )

            # 7) Zero-Downtime Live-Hot-Apply (IPv4 + optional IPv6, OHNE Tunnel-Neustart!)
            include_ipv6 = bool(has_ipv6_inside)
            ok_apply, msg_apply = self._apply_live_mtu(tunnel_name, target_mtu, include_ipv6)
            if not ok_apply:
                self._register_cycle_error()
                self._log("error", f"[Auto-MTU/{trigger}] Live-Hot-Apply fehlgeschlagen: {msg_apply}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.ERROR,
                    msg_apply,
                )

            # 8) Sofortiger Tunnel-Health-Check nach Live-Update -> Rollback bei Fehlschlag!
            ping_target = str(tunnel_ctx.get("ping_target") or "1.1.1.1")
            ok_health, msg_health = self._health_check(tunnel_name, ping_target)
            if not ok_health:
                rollback_target = current_mtu_int if current_mtu_int is not None else 1360
                ok_rb, msg_rb = self._apply_live_mtu(tunnel_name, rollback_target, include_ipv6)
                with self._state_lock:
                    self._current_live_mtu = rollback_target if ok_rb else target_mtu
                    self._pending_candidate_mtu = None
                    self._confirm_hits = 0
                    self._cooldown_until_mono = self._monotonic() + (settings.cooldown_min * 60.0)
                self._register_cycle_error()
                rb_detail = (
                    f"Tunnel-Check nach Live-MTU {target_mtu} B fehlgeschlagen ({msg_health}) -> "
                    f"Rollback auf {rollback_target} B ({'OK' if ok_rb else msg_rb})."
                )
                self._log("warn", f"[Auto-MTU/{trigger}] {rb_detail}")
                return self._record_history(
                    trigger,
                    tunnel_name,
                    phys_pmtu,
                    target_mtu,
                    current_mtu_int,
                    AutoMtuStatus.ROLLBACK,
                    rb_detail,
                )

            # 9) Stille Hintergrund-Persistenz (.conf + target_mtu Sync, OHNE Tunnel-Neustart)
            ok_persist, msg_persist = self._persist_mtu(tunnel_ctx, target_mtu)
            with self._state_lock:
                self._current_live_mtu = target_mtu
                self._pending_candidate_mtu = None
                self._confirm_hits = 0
                self._cooldown_until_mono = self._monotonic() + (settings.cooldown_min * 60.0)

            persist_note = f" | Persistenz: {msg_persist}" if msg_persist else ""
            if not ok_persist and msg_persist:
                self._log("warn", f"[Auto-MTU/{trigger}] Live-MTU aktiv, Persistenz-Hinweis: {msg_persist}")

            applied_msg = (
                f"Live-MTU unterbrechungsfrei von {current_mtu_int or '?'} B auf {target_mtu} B aktualisiert "
                f"(Underlay-PMTU {phys_pmtu} B, Check: {msg_health}){persist_note}"
            )
            self._log("ok", f"[Auto-MTU/{trigger}] {applied_msg}")
            return self._record_history(
                trigger,
                tunnel_name,
                phys_pmtu,
                target_mtu,
                current_mtu_int,
                AutoMtuStatus.APPLIED,
                applied_msg,
            )
        except Exception as exc:
            self._register_cycle_error()
            import traceback as _tb
            tb_frames = _tb.extract_tb(exc.__traceback__)
            loc = f"{Path(tb_frames[-1].filename).name}:{tb_frames[-1].lineno}" if tb_frames else "unknown"
            err_msg = f"Unerwarteter Fehler im Auto-MTU-Zyklus ({type(exc).__name__} @ {loc}): {exc!r}"
            self._log("error", f"[Auto-MTU/{trigger}] {err_msg}")
            return self._record_history(
                trigger,
                self._tunnel_name,
                None,
                None,
                self._current_live_mtu,
                AutoMtuStatus.ERROR,
                err_msg,
            )
        finally:
            with self._state_lock:
                self._running_probe = False
                self._last_cycle_mono = self._monotonic()
                if settings.enabled:
                    self._next_run_mono = self._last_cycle_mono + (settings.interval_min * 60.0)
                else:
                    self._next_run_mono = None
            if acquired_op_lock and self._op_lock is not None:
                try:
                    self._op_lock.release()
                except Exception:
                    pass
            self._probe_lock.release()
            self._emit_snapshot()

    def check_network_change_once(self) -> bool:
        """
        Prueft leichtgewichtig, ob sich der physische Netzwerk-Fingerprint
        (Adapter + IPv4 + Gateway) geaendert hat. Gibt True bei echtem Wechsel zurueck.
        Mit 30 s Anti-Flapping-Debounce und 5-Minuten-Mindestabstand gegen Port-Flapping.
        """
        net_ctx = self._get_network_context() or {}
        fp = str(net_ctx.get("fingerprint") or "").strip()
        if not fp:
            return False
        now = self._monotonic()
        with self._state_lock:
            if not self._last_net_fingerprint:
                self._last_net_fingerprint = fp
                return False
            if fp != self._last_net_fingerprint:
                old_fp = self._last_net_fingerprint
                self._last_net_fingerprint = fp
                self._pending_candidate_mtu = None
                self._confirm_hits = 0
                self._confirm_followup_mono = None
                since_last = now - self._last_net_change_probe_mono
                if self._last_net_change_probe_mono > 0.0 and since_last < NET_CHANGE_MIN_INTERVAL_SEC:
                    wait_sec = max(NET_CHANGE_DEBOUNCE_SEC, NET_CHANGE_MIN_INTERVAL_SEC - since_last)
                    self._pending_net_change_mono = now + wait_sec
                    self._log(
                        "info",
                        f"[Auto-MTU] Netzwerkwechsel erkannt ({old_fp} -> {fp}) – Anti-Flapping aktiv "
                        f"(naechste Messung fruehestens in {int(wait_sec)} s).",
                    )
                else:
                    self._pending_net_change_mono = now + NET_CHANGE_DEBOUNCE_SEC
                    self._log(
                        "info",
                        f"[Auto-MTU] Netzwerkwechsel erkannt ({old_fp} -> {fp}) – plane Zero-Downtime-Messung "
                        f"in {int(NET_CHANGE_DEBOUNCE_SEC)} s.",
                    )
                return True
        return False

    def notify_settings_changed(self) -> None:
        settings = self._get_settings().normalized()
        now = self._monotonic()
        with self._state_lock:
            if settings.enabled:
                if self._next_run_mono is None:
                    self._next_run_mono = now + 15.0
                else:
                    max_next = now + (settings.interval_min * 60.0)
                    if self._next_run_mono > max_next:
                        self._next_run_mono = max_next
            else:
                self._next_run_mono = None
                self._confirm_followup_mono = None
                self._pending_net_change_mono = None
        self._wake_event.set()
        self._emit_snapshot()

    def trigger_manual_async(self, on_done: Optional[Callable[[AutoMtuHistoryEntry], None]] = None) -> None:
        def _worker() -> None:
            entry = self.run_cycle(trigger="Manuell", force_bypass_cooldown=True)
            if on_done is not None:
                try:
                    on_done(entry)
                except Exception:
                    pass

        threading.Thread(target=_worker, name="AutoMtuManualProbe", daemon=True).start()

    def start(self, initial_delay_sec: float = 25.0) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._wake_event.clear()
        settings = self._get_settings().normalized()
        now = self._monotonic()
        with self._state_lock:
            self._next_run_mono = (now + max(5.0, initial_delay_sec)) if settings.enabled else None
        self._thread = threading.Thread(target=self._scheduler_loop, name="AutoMtuScheduler", daemon=True)
        self._thread.start()
        self._emit_snapshot()

    def stop(self) -> None:
        self._stop_event.set()
        self._wake_event.set()
        t = self._thread
        if t is not None and t.is_alive() and t is not threading.current_thread():
            t.join(timeout=2.0)
        self._thread = None

    def _scheduler_loop(self) -> None:
        last_net_poll = 0.0
        while not self._stop_event.is_set():
            settings = self._get_settings().normalized()
            now = self._monotonic()

            if settings.enabled and not self.is_paused():
                if settings.on_network_change and (now - last_net_poll >= 30.0):
                    last_net_poll = now
                    try:
                        self.check_network_change_once()
                    except Exception:
                        pass

                due_trigger: Optional[str] = None
                with self._state_lock:
                    if self._pending_net_change_mono is not None and now >= self._pending_net_change_mono:
                        self._pending_net_change_mono = None
                        self._last_net_change_probe_mono = now
                        due_trigger = "Netzwerkwechsel"
                    elif self._confirm_followup_mono is not None and now >= self._confirm_followup_mono:
                        self._confirm_followup_mono = None
                        due_trigger = "Bestätigung"
                    elif self._next_run_mono is not None and now >= self._next_run_mono:
                        due_trigger = "Zyklus"

                if due_trigger is not None:
                    self.run_cycle(trigger=due_trigger, force_bypass_cooldown=False)
                    continue

            self._wake_event.wait(timeout=5.0)
            self._wake_event.clear()
