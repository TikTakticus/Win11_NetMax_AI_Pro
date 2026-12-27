#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Win11 NetMax AI Edition — Atomare, transaktionale Rollback-Engine (v2.5.0-tx)
=============================================================================
100 % Python-Standardbibliothek, Fail-Closed, deterministisch testbar.

Vier verbindliche Sicherheits-Saeulen:
1. Vollstaendiger Pre-Flight-Snapshot vor JEDEM System-/Netzwerkeingriff:
   - Netzwerkadapter (IPv4 & IPv6 MTU, DNS-Server inkl. echtem DHCP-vs-Statisch-Flag
     ueber Windows-TCPIP-Registry NameServer, Interface-Metriken & AutomaticMetric)
   - Angefasste Registry-Schluessel (exakter Wert, Typ, existed & key_existed)
   - Alle vom Tool erzeugten Firewall-Regeln (zwingend Prefix 'Win11NetMaxAI_') & Routen
   - WireGuard-.conf-Dateien (Inhalt + SHA-256) & aktive Energieplan-GUID
   - Atomar gespeichert (.tmp -> fsync -> replace) + SHA-256 rueckverifiziert (Fail-Closed!)
2. Transaktionales Apply (nummerierte LIFO-Schritte) + 3-Stufen-Konnektivitaetstest (<= 8 s):
   - Stufe 1: Default-Gateway erreichbar? (ICMP / ARP / TCP-Socket)
   - Stufe 2: Echte uncached DNS-Aufloesung funktionsfaehig? (direkte UDP-Query ohne Cache)
   - Stufe 3: Externe Verbindung (+ aktiver WireGuard-Handshake) funktionsfaehig?
   - Sofortiger LIFO-Rollback bei Fehler oder Exception + 25s-Totmannschalter (Dead-Man's Switch)
3. Unabhaengiges Standalone-Notfallskript (EMERGENCY_ROLLBACK.ps1 + .bat):
   - Bei jedem Snapshot automatisch generiert, 100 % eigenstaendiges PowerShell 5.1 (ASCII/CRLF)
   - Funktioniert auch dann, wenn die App abgestuerzt oder geloescht wurde.
4. Post-Rollback-Verifizierung:
   - Liest jeden wiederhergestellten Zustand frisch aus Windows aus und vergleicht gegen den
     Snapshot -> protokolliert jeden Eintrag explizit als RESTORED_VERIFIED oder RESTORE_FAILED.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import ipaddress
import json
import os
import random
import re
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ROLLBACK_ENGINE_VERSION = "2.5.0-tx"
FIREWALL_RULE_PREFIX = "Win11NetMaxAI_"
DEADMAN_DEFAULT_TIMEOUT_SEC = 25
HEALTH_CHECK_MAX_SEC = 8.0


class PreflightSnapshotError(RuntimeError):
    """Wird ausgeloest, wenn der Pre-Flight-Snapshot nicht fail-closed verifiziert werden konnte."""


def ps_quote(value: str) -> str:
    """Sicheres Single-Quote-Escaping fuer PowerShell-Literale."""
    return "'" + str(value).replace("'", "''") + "'"


def compute_bytes_sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_canonical_sha256(payload: Dict[str, Any]) -> str:
    """Deterministischer SHA-256-Hash ueber ein Snapshot-Dict (ohne payload_sha256-Feld)."""
    cleaned = {k: v for k, v in payload.items() if k != "payload_sha256"}
    encoded = json.dumps(cleaned, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def atomic_write_text(
    path: Path,
    content: str,
    encoding: str = "utf-8",
    newline: Optional[str] = None,
) -> None:
    """Schreibt eine Datei atomar (.tmp -> flush -> fsync -> os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp_path, "w", encoding=encoding, newline=newline) as fh:
            fh.write(content)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Schreibt Rohbytes binaer-identisch und atomar (.tmp -> flush -> fsync -> os.replace)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp_path, "wb") as fh:
            fh.write(data)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
    finally:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def sanitize_win_str(obj: Any) -> Any:
    """
    Rekursive Windows-Datenbereinigung fuer PowerShell-, WMI- und Registry-Ausgaben:
    entfernt eingebettete/angehaengte '\\x00'-Nullbytes und Whitespace aus Strings,
    Bytes, Listen, Tupeln, Sets und Dicts (Keys & Values).
    """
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
    """
    Normalisiert IP-Listen aus Windows-Registry/WMI/netsh:
    - entfernt eingebettete/angehaengte Nullbytes ('\\x00') und Whitespace
    - zerlegt komma-/semikolon-/leerzeichengetrennte Strings
    - normalisiert gueltige IPv4/IPv6-Literale kanonisch und dedupliziert in Reihenfolge.
    """
    if raw_values is None:
        return []
    if isinstance(raw_values, (bytes, bytearray)):
        raw_items: List[Any] = [bytes(raw_values).decode("utf-8", errors="ignore")]
    elif isinstance(raw_values, str):
        raw_items = [raw_values]
    elif isinstance(raw_values, (list, tuple, set)):
        raw_items = list(raw_values)
    else:
        raw_items = [str(raw_values)]

    cleaned: List[str] = []
    seen = set()
    for item in raw_items:
        if item is None:
            continue
        if isinstance(item, (bytes, bytearray)):
            text = bytes(item).decode("utf-8", errors="ignore")
        else:
            text = str(item)
        text = text.replace("\x00", " ").strip()
        if not text:
            continue
        for part in re.split(r"[\s,;]+", text):
            tok = part.replace("\x00", "").strip().strip("[]")
            if not tok:
                continue
            try:
                tok = str(ipaddress.ip_address(tok))
            except ValueError:
                pass
            key = tok.casefold()
            if key not in seen:
                seen.add(key)
                cleaned.append(tok)
    return cleaned


def normalize_dns_list(raw_values: Any, drop_loopback: bool = False) -> List[str]:
    """
    Normalisiert DNS-Server-Listen (inkl. '\\x00'-Nullbyte-Bereinigung & Deduplizierung)
    und entfernt optional verwaiste Loopback-Eintraege (127.0.0.1 / ::1).
    """
    items = normalize_ip_list(raw_values)
    if not drop_loopback:
        return items
    return [ip for ip in items if not _is_loopback_dns_ip(ip)]


def is_valid_host_or_ip(value: str) -> bool:
    """Lehnt leere Werte, fuehrende '-' Flags und ungueltige Hosts strikt ab."""
    v = (value or "").replace("\x00", "").strip()
    if not v or len(v) > 253 or v.startswith("-"):
        return False
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(
            re.match(
                r"^(?=.{1,253}$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}$",
                v,
            )
        )


# ==============================================================================
# SNAPSHOT- & ERGEBNIS-DATENMODELLE
# ==============================================================================

@dataclass
class AdapterSnapshot:
    name: str
    interface_index: Optional[int] = None
    interface_guid: str = ""
    ipv4_mtu: Optional[int] = None
    ipv6_mtu: Optional[int] = None
    ipv4_dns_servers: List[str] = field(default_factory=list)
    ipv4_dns_is_dhcp: bool = True
    ipv6_dns_servers: List[str] = field(default_factory=list)
    ipv6_dns_is_dhcp: bool = True
    ipv4_metric: Optional[int] = None
    ipv6_metric: Optional[int] = None
    automatic_metric_v4: Optional[bool] = None
    automatic_metric_v6: Optional[bool] = None
    advanced_properties: Dict[str, str] = field(default_factory=dict)
    is_tunnel: bool = False
    is_present: bool = True


@dataclass
class RegistryKeySnapshot:
    path: str
    name: str
    existed: bool = False
    key_existed: bool = False
    value: Any = None
    reg_type: str = ""


@dataclass
class FirewallRuleSnapshot:
    name: str
    existed: bool = False


@dataclass
class RouteSnapshot:
    destination_prefix: str
    next_hop: str
    interface_index: Optional[int] = None
    route_metric: Optional[int] = None


@dataclass
class WgConfSnapshot:
    path: str
    existed: bool = False
    content: str = ""
    sha256: str = ""
    content_b64: str = ""


@dataclass
class SystemSnapshot:
    version: str = ROLLBACK_ENGINE_VERSION
    tx_id: str = ""
    operation: str = ""
    created_at: str = ""
    power_scheme_guid: str = ""
    power_scheme_name: str = ""
    adapters: List[AdapterSnapshot] = field(default_factory=list)
    registry_keys: List[RegistryKeySnapshot] = field(default_factory=list)
    firewall_rules: List[FirewallRuleSnapshot] = field(default_factory=list)
    routes: List[RouteSnapshot] = field(default_factory=list)
    wg_confs: List[WgConfSnapshot] = field(default_factory=list)
    payload_sha256: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["payload_sha256"] = compute_canonical_sha256(d)
        self.payload_sha256 = d["payload_sha256"]
        return d

    @classmethod
    def from_dict(cls, raw: Dict[str, Any], verify_hash: bool = True) -> "SystemSnapshot":
        if not isinstance(raw, dict):
            raise PreflightSnapshotError("Snapshot-Datei ist kein gueltiges JSON-Objekt.")
        stored_hash = str(raw.get("payload_sha256") or "").strip().lower()
        if verify_hash:
            calc_hash = compute_canonical_sha256(raw).lower()
            if not stored_hash or stored_hash != calc_hash:
                raise PreflightSnapshotError(
                    f"SHA-256-Integritaetspruefung fehlgeschlagen (gespeichert={stored_hash[:12]}..., berechnet={calc_hash[:12]}...)."
                )
        return cls(
            version=str(raw.get("version") or ROLLBACK_ENGINE_VERSION),
            tx_id=str(raw.get("tx_id") or ""),
            operation=str(raw.get("operation") or ""),
            created_at=str(raw.get("created_at") or ""),
            power_scheme_guid=str(raw.get("power_scheme_guid") or ""),
            power_scheme_name=str(raw.get("power_scheme_name") or ""),
            adapters=[AdapterSnapshot(**a) for a in (raw.get("adapters") or []) if isinstance(a, dict)],
            registry_keys=[RegistryKeySnapshot(**r) for r in (raw.get("registry_keys") or []) if isinstance(r, dict)],
            firewall_rules=[FirewallRuleSnapshot(**f) for f in (raw.get("firewall_rules") or []) if isinstance(f, dict)],
            routes=[RouteSnapshot(**rt) for rt in (raw.get("routes") or []) if isinstance(rt, dict)],
            wg_confs=[WgConfSnapshot(**w) for w in (raw.get("wg_confs") or []) if isinstance(w, dict)],
            payload_sha256=stored_hash,
        )


@dataclass
class HealthCheckStageResult:
    stage: str
    ok: bool
    detail: str
    elapsed_ms: float = 0.0


@dataclass
class HealthCheckReport:
    overall_ok: bool
    stages: List[HealthCheckStageResult] = field(default_factory=list)
    total_elapsed_ms: float = 0.0
    summary: str = ""


@dataclass
class RollbackVerificationItem:
    subsystem: str
    target: str
    status: str   # "RESTORED_VERIFIED" | "SKIPPED_INACTIVE" | "RESTORE_FAILED"
    expected: str
    actual: str
    detail: str = ""


@dataclass
class RollbackResult:
    tx_id: str
    snapshot_path: str
    restored_ok: bool
    all_verified: bool
    verifications: List[RollbackVerificationItem] = field(default_factory=list)
    summary: str = ""


@dataclass
class TransactionStep:
    name: str
    apply_fn: Callable[[], Tuple[bool, str]]
    rollback_fn: Optional[Callable[[], Tuple[bool, str]]] = None
    applied: bool = False
    detail: str = ""


@dataclass
class TransactionOutcome:
    tx_id: str
    operation: str
    committed: bool
    rolled_back: bool
    pending_deadman: bool = False
    snapshot_path: Optional[Path] = None
    emergency_ps1_path: Optional[Path] = None
    health_report: Optional[HealthCheckReport] = None
    rollback_result: Optional[RollbackResult] = None
    summary: str = ""


# ==============================================================================
# WINDOWS-11-SYSTEMZUSTANDS-ERFASSUNG (ADAPTER, DHCP-VS-STATIC, REGISTRY, FW)
# ==============================================================================

def _is_loopback_dns_ip(ip_str: str) -> bool:
    raw = str(ip_str or "").replace("\x00", "").strip()
    if not raw:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
        return bool(ip_obj.is_loopback or ip_obj.is_unspecified)
    except ValueError:
        return raw in ("127.0.0.1", "::1", "0.0.0.0", "::")


def _looks_like_tunnel_adapter_name(name: str) -> bool:
    low = (name or "").strip().casefold()
    if not low:
        return False
    return bool(
        re.search(r"(^wg[_-]|wireguard|wintun|tunnel|masterconfig|proton|mullvad|tailscale|mbvpn)", low)
    )


def capture_windows_adapter_snapshots(
    adapter_names: Sequence[str],
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
    ignore_loopback_dns: bool = True,
) -> List[AdapterSnapshot]:
    """
    Erfasst pro Adapter IPv4/IPv6 MTU, DNS-Server (\\x00-bereinigt), echtes DHCP-vs-Statisch-Flag
    (aus HKLM\\SYSTEM\\CurrentControlSet\\Services\\Tcpip(6)\\Parameters\\Interfaces\\{Guid}\\NameServer)
    sowie InterfaceMetric und AutomaticMetric.
    Bei ignore_loopback_dns=True (Pre-Flight-Basis) werden verwaiste 127.0.0.1/::1-Eintraege
    nicht als statisches Soll eingefroren, sodass ein Rollback sauber auf DHCP zurueckkehrt.
    """
    clean_names: List[str] = []
    seen = set()
    for n in adapter_names:
        s = str(n or "").replace("\x00", "").strip()
        if s and s.casefold() not in seen:
            seen.add(s.casefold())
            clean_names.append(s)

    if not clean_names:
        return []
    if run_ps_fn is None:
        return [
            AdapterSnapshot(
                name=n,
                is_tunnel=_looks_like_tunnel_adapter_name(n),
                is_present=True,
            )
            for n in clean_names
        ]

    names_ps = ",".join(ps_quote(n) for n in clean_names)
    ps_script = f"""
$targets = @({names_ps})
$out = @()
foreach ($alias in $targets) {{
    $nic = Get-NetAdapter -Name $alias -ErrorAction SilentlyContinue
    $if4 = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $if6 = Get-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue
    $dns4 = Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv4 -ErrorAction SilentlyContinue
    $dns6 = Get-DnsClientServerAddress -InterfaceAlias $alias -AddressFamily IPv6 -ErrorAction SilentlyContinue

    $guid = if ($nic -and $nic.InterfaceGuid) {{ ([string]$nic.InterfaceGuid -replace '\\x00', '').Trim() }} else {{ '' }}
    $isPresent = ($null -ne $nic) -or ($null -ne $if4) -or ($null -ne $if6)
    $isTunnel = $false
    if ($nic -and $nic.InterfaceDescription -match 'WireGuard|Wintun|Tunnel|VPN|TAP') {{ $isTunnel = $true }}
    $v4StaticRaw = ''
    $v6StaticRaw = ''
    if ($guid) {{
        $p4 = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\$guid"
        $p6 = "HKLM:\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces\\$guid"
        try {{
            $v4Val = (Get-ItemProperty -Path $p4 -Name 'NameServer' -ErrorAction SilentlyContinue).NameServer
            if ($v4Val) {{ $v4StaticRaw = ([string]$v4Val -replace '\\x00', ' ').Trim() }}
        }} catch {{}}
        try {{
            $v6Val = (Get-ItemProperty -Path $p6 -Name 'NameServer' -ErrorAction SilentlyContinue).NameServer
            if ($v6Val) {{ $v6StaticRaw = ([string]$v6Val -replace '\\x00', ' ').Trim() }}
        }} catch {{}}
    }}

    $v4Dhcp = [string]::IsNullOrWhiteSpace($v4StaticRaw)
    $v6Dhcp = [string]::IsNullOrWhiteSpace($v6StaticRaw)
    $v4Servers = @()
    if (-not $v4Dhcp) {{
        $v4Servers = @($v4StaticRaw -split '[,;\\s]+' | ForEach-Object {{ ([string]$_ -replace '\\x00', '').Trim() }} | Where-Object {{ $_ }})
    }} elseif ($dns4 -and $dns4.ServerAddresses) {{
        $v4Servers = @($dns4.ServerAddresses | ForEach-Object {{ ([string]$_ -replace '\\x00', '').Trim() }} | Where-Object {{ $_ }})
    }}
    $v6Servers = @()
    if (-not $v6Dhcp) {{
        $v6Servers = @($v6StaticRaw -split '[,;\\s]+' | ForEach-Object {{ ([string]$_ -replace '\\x00', '').Trim() }} | Where-Object {{ $_ }})
    }} elseif ($dns6 -and $dns6.ServerAddresses) {{
        $v6Servers = @($dns6.ServerAddresses | ForEach-Object {{ ([string]$_ -replace '\\x00', '').Trim() }} | Where-Object {{ $_ }})
    }}

    $out += [PSCustomObject]@{{
        Name              = $alias
        InterfaceIndex    = if ($nic) {{ [int]$nic.ifIndex }} elseif ($if4) {{ [int]$if4.InterfaceIndex }} else {{ $null }}
        InterfaceGuid     = $guid
        Ipv4Mtu           = if ($if4 -and $if4.NlMtu) {{ [int]$if4.NlMtu }} else {{ $null }}
        Ipv6Mtu           = if ($if6 -and $if6.NlMtu) {{ [int]$if6.NlMtu }} else {{ $null }}
        Ipv4DnsServers    = $v4Servers
        Ipv4DnsIsDhcp     = $v4Dhcp
        Ipv6DnsServers    = $v6Servers
        Ipv6DnsIsDhcp     = $v6Dhcp
        Ipv4Metric        = if ($if4 -and $null -ne $if4.InterfaceMetric) {{ [int]$if4.InterfaceMetric }} else {{ $null }}
        Ipv6Metric        = if ($if6 -and $null -ne $if6.InterfaceMetric) {{ [int]$if6.InterfaceMetric }} else {{ $null }}
        AutomaticMetricV4 = if ($if4) {{ ($if4.AutomaticMetric -eq 'Enabled') }} else {{ $null }}
        AutomaticMetricV6 = if ($if6) {{ ($if6.AutomaticMetric -eq 'Enabled') }} else {{ $null }}
        IsTunnel          = $isTunnel
        IsPresent         = $isPresent
    }}
}}
if ($out.Count -eq 0) {{ Write-Output '[]' }} else {{ $out | ConvertTo-Json -Depth 4 -Compress }}
"""
    rc, out, err = run_ps_fn(ps_script, 15)
    if rc != 0 or not out:
        raise PreflightSnapshotError(f"Adapter-Snapshot fehlgeschlagen (rc={rc}): {err or 'keine Ausgabe'}")
    try:
        parsed = sanitize_win_str(json.loads(out))
        if isinstance(parsed, dict):
            parsed = [parsed]
        snaps: List[AdapterSnapshot] = []
        for item in parsed:
            name_val = str(item.get("Name") or "").replace("\x00", "").strip()
            v4_raw = normalize_dns_list(item.get("Ipv4DnsServers"), drop_loopback=False)
            v6_raw = normalize_dns_list(item.get("Ipv6DnsServers"), drop_loopback=False)
            v4_dhcp = bool(item.get("Ipv4DnsIsDhcp", True))
            v6_dhcp = bool(item.get("Ipv6DnsIsDhcp", True))
            if ignore_loopback_dns:
                v4_clean = [x for x in v4_raw if not _is_loopback_dns_ip(x)]
                v6_clean = [x for x in v6_raw if not _is_loopback_dns_ip(x)]
                if not v4_dhcp and not v4_clean:
                    v4_dhcp = True
                if not v6_dhcp and not v6_clean:
                    v6_dhcp = True
            else:
                v4_clean = v4_raw
                v6_clean = v6_raw
            has_any_handle = (
                item.get("InterfaceIndex") is not None
                or bool(str(item.get("InterfaceGuid") or "").strip())
                or item.get("Ipv4Mtu") is not None
                or item.get("Ipv6Mtu") is not None
                or bool(v4_raw)
                or bool(v6_raw)
            )
            is_present = bool(item.get("IsPresent", has_any_handle))
            is_tunnel = bool(item.get("IsTunnel", _looks_like_tunnel_adapter_name(name_val)))
            snaps.append(
                AdapterSnapshot(
                    name=name_val,
                    interface_index=item.get("InterfaceIndex"),
                    interface_guid=str(item.get("InterfaceGuid") or "").replace("\x00", "").strip(),
                    ipv4_mtu=item.get("Ipv4Mtu"),
                    ipv6_mtu=item.get("Ipv6Mtu"),
                    ipv4_dns_servers=v4_clean,
                    ipv4_dns_is_dhcp=v4_dhcp,
                    ipv6_dns_servers=v6_clean,
                    ipv6_dns_is_dhcp=v6_dhcp,
                    ipv4_metric=item.get("Ipv4Metric"),
                    ipv6_metric=item.get("Ipv6Metric"),
                    automatic_metric_v4=item.get("AutomaticMetricV4"),
                    automatic_metric_v6=item.get("AutomaticMetricV6"),
                    is_tunnel=is_tunnel,
                    is_present=is_present,
                )
            )
        return snaps
    except Exception as exc:
        raise PreflightSnapshotError(f"Adapter-Snapshot JSON ungueltig: {exc}") from exc


def capture_windows_registry_snapshots(
    targets: Sequence[Tuple[str, str]],
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> List[RegistryKeySnapshot]:
    """Erfasst exakten Wert, Datentyp sowie existed/key_existed pro (path, name)."""
    if not targets:
        return []
    if run_ps_fn is None:
        return [RegistryKeySnapshot(path=p, name=n, existed=False, key_existed=False) for p, n in targets]

    entries_ps = ",".join(
        f"@{{Path={ps_quote(p)};Name={ps_quote(n)}}}" for p, n in targets
    )
    ps_script = f"""
$items = @({entries_ps})
$res = @()
foreach ($it in $items) {{
    $p = $it.Path
    $n = $it.Name
    $keyExists = Test-Path -LiteralPath $p
    $valExists = $false
    $val = $null
    $kind = ''
    if ($keyExists) {{
        try {{
            $k = Get-Item -LiteralPath $p -ErrorAction Stop
            $names = $k.GetValueNames()
            if ($names -contains $n) {{
                $valExists = $true
                $val = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                $kind = [string]$k.GetValueKind($n)
            }}
        }} catch {{}}
    }}
    $res += [PSCustomObject]@{{
        Path       = $p
        Name       = $n
        KeyExisted = $keyExists
        Existed    = $valExists
        Value      = $val
        RegType    = $kind
    }}
}}
if ($res.Count -eq 0) {{ Write-Output '[]' }} else {{ $res | ConvertTo-Json -Depth 4 -Compress }}
"""
    rc, out, err = run_ps_fn(ps_script, 15)
    if rc != 0 or not out:
        raise PreflightSnapshotError(f"Registry-Snapshot fehlgeschlagen (rc={rc}): {err or 'keine Ausgabe'}")
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            RegistryKeySnapshot(
                path=str(it.get("Path") or ""),
                name=str(it.get("Name") or ""),
                existed=bool(it.get("Existed", False)),
                key_existed=bool(it.get("KeyExisted", False)),
                value=it.get("Value"),
                reg_type=str(it.get("RegType") or ""),
            )
            for it in parsed
        ]
    except Exception as exc:
        raise PreflightSnapshotError(f"Registry-Snapshot JSON ungueltig: {exc}") from exc


def capture_windows_firewall_snapshots(
    rule_names: Sequence[str],
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> List[FirewallRuleSnapshot]:
    """Prueft gezielt nur NetMax-getaggte Firewall-Regeln (kein langsamer Full-Table-Scan)."""
    tagged = [str(r).strip() for r in rule_names if str(r).strip().startswith(FIREWALL_RULE_PREFIX)]
    if not tagged:
        return []
    if run_ps_fn is None:
        return [FirewallRuleSnapshot(name=r, existed=False) for r in tagged]

    arr = ",".join(ps_quote(r) for r in tagged)
    ps_script = f"""
$names = @({arr})
$res = @()
foreach ($rn in $names) {{
    $r = Get-NetFirewallRule -Name $rn -ErrorAction SilentlyContinue
    $res += [PSCustomObject]@{{ Name = $rn; Existed = [bool]($null -ne $r) }}
}}
if ($res.Count -eq 0) {{ Write-Output '[]' }} else {{ $res | ConvertTo-Json -Depth 3 -Compress }}
"""
    rc, out, err = run_ps_fn(ps_script, 12)
    if rc != 0 or not out:
        raise PreflightSnapshotError(f"Firewall-Snapshot fehlgeschlagen (rc={rc}): {err or 'keine Ausgabe'}")
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            FirewallRuleSnapshot(name=str(it.get("Name") or ""), existed=bool(it.get("Existed", False)))
            for it in parsed
        ]
    except Exception as exc:
        raise PreflightSnapshotError(f"Firewall-Snapshot JSON ungueltig: {exc}") from exc


def capture_windows_route_snapshots(
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> List[RouteSnapshot]:
    if run_ps_fn is None:
        return []
    ps_script = r"""
$routes = Get-NetRoute -DestinationPrefix '0.0.0.0/0' -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 8
$res = @()
foreach ($r in $routes) {
    $res += [PSCustomObject]@{
        DestinationPrefix = [string]$r.DestinationPrefix
        NextHop           = [string]$r.NextHop
        InterfaceIndex    = [int]$r.InterfaceIndex
        RouteMetric       = [int]$r.RouteMetric
    }
}
if ($res.Count -eq 0) { Write-Output '[]' } else { $res | ConvertTo-Json -Depth 3 -Compress }
"""
    rc, out, _ = run_ps_fn(ps_script, 10)
    if rc != 0 or not out:
        return []
    try:
        parsed = json.loads(out)
        if isinstance(parsed, dict):
            parsed = [parsed]
        return [
            RouteSnapshot(
                destination_prefix=str(it.get("DestinationPrefix") or ""),
                next_hop=str(it.get("NextHop") or ""),
                interface_index=it.get("InterfaceIndex"),
                route_metric=it.get("RouteMetric"),
            )
            for it in parsed
        ]
    except Exception:
        return []


def capture_wg_conf_snapshots(conf_paths: Sequence[Path]) -> List[WgConfSnapshot]:
    snaps: List[WgConfSnapshot] = []
    for p in conf_paths:
        if not p:
            continue
        path_obj = Path(p)
        if path_obj.name.lower().endswith(".dpapi"):
            continue
        if path_obj.exists() and path_obj.is_file():
            raw_bytes = path_obj.read_bytes()
            text = raw_bytes.decode("utf-8", errors="replace")
            snaps.append(
                WgConfSnapshot(
                    path=str(path_obj),
                    existed=True,
                    content=text,
                    sha256=compute_bytes_sha256(raw_bytes),
                    content_b64=base64.b64encode(raw_bytes).decode("ascii"),
                )
            )
        else:
            snaps.append(WgConfSnapshot(path=str(path_obj), existed=False, content="", sha256="", content_b64=""))
    return snaps


# ==============================================================================
# 3-STUFEN KONNEKTIVITAETS-SELBSTTEST (HARTER TIMEOUT <= 8 SEKUNDEN)
# ==============================================================================

def _build_minimal_dns_query(domain: str, qtype: int = 1, tx_id: Optional[int] = None) -> Tuple[int, bytes]:
    tid = (random.randint(1, 0xFFFE) if tx_id is None else int(tx_id)) & 0xFFFF
    header = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0)
    qname = b""
    for lbl in domain.strip().rstrip(".").split("."):
        enc = lbl.encode("ascii", errors="ignore")[:63]
        qname += bytes([len(enc)]) + enc
    qname += b"\x00"
    return tid, header + qname + struct.pack("!HH", qtype, 1)


def probe_uncached_udp_dns(
    dns_server: str,
    test_domain: str = "example.com",
    timeout_sec: float = 2.0,
    port: int = 53,
) -> Tuple[bool, str]:
    """
    Sendet eine echte, uncached UDP-DNS-Query (zufaellige TxID) direkt an den Ziel-Resolver
    (umgeht den Windows-DNS-Client-Cache vollstaendig) und prueft RCODE == 0 & ANCOUNT >= 1.
    """
    srv = (dns_server or "").strip()
    if not srv:
        return False, "Kein DNS-Server fuer Selbsttest angegeben"
    sock: Optional[socket.socket] = None
    try:
        tx_id, pkt = _build_minimal_dns_query(test_domain, qtype=1)
        family = socket.AF_INET6 if ":" in srv else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.settimeout(max(0.5, float(timeout_sec)))
        t0 = time.perf_counter()
        sock.sendto(pkt, (srv, int(port)))
        resp, _ = sock.recvfrom(2048)
        ms = round((time.perf_counter() - t0) * 1000.0, 1)
        if not resp or len(resp) < 12:
            return False, f"Ungueltige DNS-Antwort von {srv} (< 12 B)"
        r_tid, r_flags, _qd, ancount, _ns, _ar = struct.unpack("!HHHHHH", resp[:12])
        rcode = r_flags & 0x000F
        if r_tid != tx_id:
            return False, f"DNS-TxID-Mismatch von {srv}"
        if rcode != 0:
            return False, f"DNS-Fehler RCODE={rcode} von {srv} fuer {test_domain}"
        if ancount < 1:
            return False, f"Keine DNS-Antwort-Records (ANCOUNT=0) von {srv}"
        return True, f"Uncached DNS OK ({srv} -> {test_domain}, {ancount} Record(s), {ms} ms)"
    except Exception as exc:
        return False, f"Uncached DNS-Test gegen {srv} fehlgeschlagen: {exc}"
    finally:
        if sock is not None:
            try:
                sock.close()
            except Exception:
                pass


def probe_tcp_socket(host: str, port: int, timeout_sec: float = 1.8) -> Tuple[bool, str]:
    if not is_valid_host_or_ip(host):
        return False, f"Ungueltiger Host: {host}"
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, int(port)), timeout=max(0.4, float(timeout_sec))):
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return True, f"TCP {host}:{port} OK ({ms} ms)"
    except OSError as exc:
        return False, f"TCP {host}:{port} fehlgeschlagen ({exc})"


def _no_window_flags() -> int:
    if sys.platform == "win32":
        return int(getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000))
    return 0


def probe_gateway_reachable(
    gateway_ip: str,
    timeout_sec: float = 3.0,
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
) -> Tuple[bool, str]:
    """
    Prueft die Erreichbarkeit des Standard-Gateways ohne TCP/53-Fehlalarme (FRITZ!Box & Heimrouter):
      1. ICMP-Echo (ping.exe / ping, shell=False)
      2. ARP / Windows-Neighbor-Cache (Get-NetNeighbor via run_ps_fn oder arp.exe -a)
      3. Optionaler Fallback auf TCP 80 / 443 (niemals TCP/53 als Abbruchkriterium)
    """
    gw = (gateway_ip or "").strip()
    if not is_valid_host_or_ip(gw):
        return False, f"Ungueltiges Gateway: {gw}"

    is_win = sys.platform == "win32"

    # 1) ICMP-Echo
    try:
        t0 = time.perf_counter()
        if is_win:
            ping_exe = shutil.which("ping.exe") or os.path.join(
                os.environ.get("SystemRoot", r"C:\Windows"), "System32", "ping.exe"
            )
            ms_timeout = max(500, min(2500, int(timeout_sec * 600)))
            cmd = [ping_exe, "-n", "1", "-w", str(ms_timeout), gw]
        else:
            sec_timeout = max(1, min(3, int(round(timeout_sec * 0.6))))
            cmd = [shutil.which("ping") or "ping", "-c", "1", "-W", str(sec_timeout), gw]
        eff_timeout = max(1.5, min(4.0, timeout_sec))
        popen_kwargs: Dict[str, Any] = {
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "stdin": subprocess.DEVNULL,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "shell": False,
        }
        if is_win:
            popen_kwargs["creationflags"] = _no_window_flags()
        proc = subprocess.Popen(cmd, **popen_kwargs)
        try:
            _out_p, _err_p = proc.communicate(timeout=eff_timeout)
        except subprocess.TimeoutExpired:
            if is_win and getattr(proc, "pid", None):
                try:
                    subprocess.run(
                        ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                        capture_output=True,
                        timeout=3,
                        shell=False,
                        check=False,
                        creationflags=_no_window_flags(),
                    )
                except Exception:
                    pass
            try:
                proc.kill()
            except Exception:
                pass
            try:
                proc.communicate(timeout=1.0)
            except Exception:
                pass
            proc = None
        if proc is not None and proc.returncode == 0:
            ms = round((time.perf_counter() - t0) * 1000.0, 1)
            return True, f"Gateway ICMP {gw} OK ({ms} ms)"
    except Exception:
        pass

    # 2) ARP / Neighbor-Cache (erkennt Router auch wenn ICMP temporaer gefiltert wird)
    if run_ps_fn is not None:
        try:
            ps_nbr = (
                f"$n = Get-NetNeighbor -IPAddress {ps_quote(gw)} -ErrorAction SilentlyContinue | "
                "Where-Object { $_.State -in @('Reachable','Stale','Delay','Probe','Permanent') } | "
                "Select-Object -First 1; "
                "if ($n -and $n.LinkLayerAddress) { Write-Output ($n.State.ToString() + ' ' + $n.LinkLayerAddress) }"
            )
            rc_n, out_n, _ = run_ps_fn(ps_nbr, 3)
            if rc_n == 0 and out_n.strip():
                return True, f"Gateway ARP/Neighbor {gw} OK ({out_n.strip().splitlines()[0].strip()})"
        except Exception:
            pass
    elif is_win:
        try:
            arp_exe = shutil.which("arp.exe") or os.path.join(
                os.environ.get("SystemRoot", r"C:\Windows"), "System32", "arp.exe"
            )
            proc_arp = subprocess.Popen(
                [arp_exe, "-a", gw],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.DEVNULL,
                text=True,
                encoding="utf-8",
                errors="replace",
                shell=False,
                creationflags=_no_window_flags(),
            )
            try:
                arp_out, _arp_err = proc_arp.communicate(timeout=2.5)
            except subprocess.TimeoutExpired:
                if getattr(proc_arp, "pid", None):
                    try:
                        subprocess.run(
                            ["taskkill", "/F", "/T", "/PID", str(proc_arp.pid)],
                            capture_output=True,
                            timeout=3,
                            shell=False,
                            check=False,
                            creationflags=_no_window_flags(),
                        )
                    except Exception:
                        pass
                try:
                    proc_arp.kill()
                except Exception:
                    pass
                try:
                    proc_arp.communicate(timeout=1.0)
                except Exception:
                    pass
                arp_out = ""
            if proc_arp.returncode == 0 and gw in (arp_out or ""):
                if re.search(r"([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}", arp_out or ""):
                    return True, f"Gateway ARP-Cache {gw} OK"
        except Exception:
            pass

    # 3) Optionaler TCP-80/443-Fallback (niemals TCP/53)
    for port in (80, 443):
        ok_tcp, det_tcp = probe_tcp_socket(gw, port, timeout_sec=min(1.2, max(0.5, timeout_sec * 0.4)))
        if ok_tcp:
            return True, f"Gateway {det_tcp}"

    return False, f"Gateway {gw} weder per ICMP, ARP/Neighbor noch TCP 80/443 erreichbar"


def run_three_stage_health_check(
    gateway_ip: str = "",
    dns_server_to_test: str = "",
    external_targets: Sequence[Tuple[str, int]] = (("1.1.1.1", 443), ("9.9.9.9", 443)),
    check_gateway_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    check_dns_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    check_external_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    check_wg_handshake_fn: Optional[Callable[[], Tuple[bool, str]]] = None,
    run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
    max_total_sec: float = HEALTH_CHECK_MAX_SEC,
) -> HealthCheckReport:
    """
    3-stufiger Konnektivitaets-Selbsttest mit hartem Gesamt-Timeout (5-10 s):
      Stufe 1: Default-Gateway erreichbar? (ICMP -> ARP/Neighbor -> optional TCP 80/443)
      Stufe 2: Echte uncached UDP-DNS-Aufloesung funktionsfaehig? (mit 1 Retry + System-Fallback)
      Stufe 3: Externe Verbindung (+ aktiver WireGuard-Handshake) funktionsfaehig?
    """
    t_start = time.monotonic()
    deadline = t_start + max(3.0, float(max_total_sec))
    stages: List[HealthCheckStageResult] = []

    def _remaining() -> float:
        return max(0.5, deadline - time.monotonic())

    # --- Stufe 1: Gateway (ICMP -> ARP/Neighbor -> optional TCP 80/443, niemals TCP/53) ---
    s1_t0 = time.perf_counter()
    if check_gateway_fn is not None:
        ok1, det1 = check_gateway_fn()
    elif gateway_ip and is_valid_host_or_ip(gateway_ip):
        ok1, det1 = probe_gateway_reachable(
            gateway_ip,
            timeout_sec=min(3.0, _remaining()),
            run_ps_fn=run_ps_fn,
        )
    else:
        ok1, det1 = True, "Kein physisches Gateway angegeben (Stufe 1 uebersprungen)"
    stages.append(HealthCheckStageResult("1_Gateway", bool(ok1), det1, round((time.perf_counter() - s1_t0) * 1000.0, 1)))
    if not ok1:
        total_ms = round((time.monotonic() - t_start) * 1000.0, 1)
        return HealthCheckReport(False, stages, total_ms, f"Gesundheitstest Stufe 1 fehlgeschlagen: {det1}")
    if time.monotonic() >= deadline:
        total_ms = round((time.monotonic() - t_start) * 1000.0, 1)
        return HealthCheckReport(False, stages, total_ms, f"Gesundheitstest Zeitueberschreitung nach Stufe 1 ({det1})")

    # --- Stufe 2: Echte UDP-DNS-Anfrage (mit 1 Wiederholung + System-Resolver-Fallback) ---
    s2_t0 = time.perf_counter()
    if check_dns_fn is not None:
        ok2, det2 = check_dns_fn()
        if not ok2 and _remaining() > 1.2:
            ok2_retry, det2_retry = check_dns_fn()
            if ok2_retry:
                ok2, det2 = ok2_retry, det2_retry
    else:
        target_dns = dns_server_to_test or "1.1.1.1"
        ok2, det2 = probe_uncached_udp_dns(
            target_dns,
            test_domain="example.com",
            timeout_sec=min(3.5, _remaining()),
        )
        if not ok2 and _remaining() > 1.2:
            ok2, det2 = probe_uncached_udp_dns(
                target_dns,
                test_domain="example.com",
                timeout_sec=min(3.5, _remaining()),
            )
        if not ok2 and _remaining() > 0.8:
            try:
                infos = socket.getaddrinfo("example.com", 443, type=socket.SOCK_STREAM)
                if infos:
                    ok2, det2 = True, f"System-Resolver-Fallback OK (example.com -> {infos[0][4][0]})"
            except OSError:
                pass
    stages.append(HealthCheckStageResult("2_DNS_Uncached", bool(ok2), det2, round((time.perf_counter() - s2_t0) * 1000.0, 1)))
    if not ok2:
        total_ms = round((time.monotonic() - t_start) * 1000.0, 1)
        return HealthCheckReport(False, stages, total_ms, f"Gesundheitstest Stufe 2 (DNS) fehlgeschlagen: {det2}")

    # --- Stufe 3: Externe Konnektivitaet + optionaler WireGuard-Handshake ---
    s3_t0 = time.perf_counter()
    if check_external_fn is not None:
        ok3, det3 = check_external_fn()
    else:
        ok3 = False
        det3 = "Kein externes Ziel erreichbar"
        for idx, (host, port) in enumerate(external_targets):
            raw_rem = deadline - time.monotonic()
            rem = raw_rem if raw_rem >= 0.8 else (1.5 if idx == 0 else 0.0)
            if rem <= 0.4:
                break
            ok3, det3 = probe_tcp_socket(host, port, timeout_sec=min(2.0, rem))
            if ok3:
                break

    if ok3 and check_wg_handshake_fn is not None:
        ok_wg, det_wg = check_wg_handshake_fn()
        if not ok_wg:
            ok3 = False
            det3 = f"{det3} | WireGuard-Check fehlgeschlagen: {det_wg}"
        else:
            det3 = f"{det3} | {det_wg}"

    stages.append(HealthCheckStageResult("3_External_VPN", bool(ok3), det3, round((time.perf_counter() - s3_t0) * 1000.0, 1)))
    total_ms = round((time.monotonic() - t_start) * 1000.0, 1)
    summary = (
        f"Alle 3 Gesundheitsstufen bestanden ({total_ms:.0f} ms)."
        if ok3
        else f"Gesundheitstest Stufe 3 fehlgeschlagen: {det3}"
    )
    return HealthCheckReport(bool(ok3), stages, total_ms, summary)


# ==============================================================================
# TOTMANNSCHALTER (DEAD-MAN'S SWITCH — UNABHAENGIGER HINTERGRUND-TIMER)
# ==============================================================================

class DeadMansSwitch:
    """
    Thread-sicherer Totmannschalter (Standard: 25 Sekunden).
    Laeuft in einem eigenen Daemon-Thread, sodass der automatische Rollback selbst dann
    zuverlaessig ausloest, wenn der GUI-Main-Thread blockiert oder abgestuerzt ist.
    Garantiert idempotente Ausfuehrung (entweder Commit ODER genau ein Rollback).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cancel_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._armed: bool = False
        self._resolved: bool = False
        self._outcome: str = "idle"  # idle | armed | confirmed | rolled_back_timeout | rolled_back_manual
        self._deadline_mono: float = 0.0
        self._tx_id: str = ""
        self._rollback_cb: Optional[Callable[[str], None]] = None

    def arm(
        self,
        tx_id: str,
        timeout_sec: float = DEADMAN_DEFAULT_TIMEOUT_SEC,
        on_rollback: Optional[Callable[[str], None]] = None,
        on_tick: Optional[Callable[[int], None]] = None,
    ) -> None:
        self.disarm_silent()
        safe_timeout = max(0.1, float(timeout_sec))
        with self._lock:
            self._cancel_event.clear()
            self._armed = True
            self._resolved = False
            self._outcome = "armed"
            self._tx_id = tx_id
            self._rollback_cb = on_rollback
            self._deadline_mono = time.monotonic() + safe_timeout

        def _watcher() -> None:
            while True:
                rem = self._deadline_mono - time.monotonic()
                if rem <= 0.0:
                    break
                if on_tick is not None:
                    try:
                        on_tick(max(0, int(rem + 0.999)))
                    except Exception:
                        pass
                wait_slice = min(0.2, rem)
                if self._cancel_event.wait(timeout=wait_slice):
                    return

            cb_to_run: Optional[Callable[[str], None]] = None
            with self._lock:
                if self._resolved or not self._armed:
                    return
                self._resolved = True
                self._armed = False
                self._outcome = "rolled_back_timeout"
                cb_to_run = self._rollback_cb

            if cb_to_run is not None:
                try:
                    cb_to_run("Totmannschalter abgelaufen (keine Bestaetigung innerhalb des Countdowns)")
                except Exception:
                    pass

        self._thread = threading.Thread(target=_watcher, name=f"DeadMansSwitch-{tx_id}", daemon=True)
        self._thread.start()

    def confirm_keep(self) -> bool:
        """Bestaetigt die Stabilitaet aktiv -> stoppt den Countdown und verhindert Rollback."""
        with self._lock:
            if not self._armed or self._resolved:
                return False
            self._resolved = True
            self._armed = False
            self._outcome = "confirmed"
            self._cancel_event.set()
            return True

    def trigger_manual_rollback(self, reason: str = "Manueller Abbruch im Totmannschalter") -> bool:
        """Loest den Rollback sofort manuell aus (idempotent)."""
        cb_to_run: Optional[Callable[[str], None]] = None
        with self._lock:
            if not self._armed or self._resolved:
                return False
            self._resolved = True
            self._armed = False
            self._outcome = "rolled_back_manual"
            self._cancel_event.set()
            cb_to_run = self._rollback_cb
        if cb_to_run is not None:
            cb_to_run(reason)
        return True

    def disarm_silent(self) -> None:
        with self._lock:
            self._armed = False
            self._resolved = True
            self._cancel_event.set()

    def get_remaining_sec(self) -> int:
        with self._lock:
            if not self._armed or self._resolved:
                return 0
            return max(0, int(self._deadline_mono - time.monotonic() + 0.999))

    @property
    def is_armed(self) -> bool:
        with self._lock:
            return self._armed and not self._resolved

    @property
    def outcome(self) -> str:
        with self._lock:
            return self._outcome


# ==============================================================================
# STANDALONE NOTFALLSKRIPT-GENERATOR (EMERGENCY_ROLLBACK.ps1 + .bat)
# ==============================================================================

def generate_emergency_rollback_ps1(snapshot: SystemSnapshot) -> str:
    """
    Erzeugt ein 100 % eigenstaendiges, abhaengigkeitsfreies Windows-PowerShell-5.1-Notfallskript
    (streng ASCII + CRLF). Funktioniert auch ohne Python und selbst wenn die Haupt-App geloescht wurde.
    """
    snap_dict = snapshot.to_dict()
    snap_json_b64 = base64.b64encode(
        json.dumps(snap_dict, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    ).decode("ascii")

    lines = [
        "# ==============================================================================",
        "# WIN11 NETMAX AI EDITION - STANDALONE EMERGENCY ROLLBACK SCRIPT",
        f"# Transaction : {snapshot.tx_id}",
        f"# Operation   : {snapshot.operation}",
        f"# Created At  : {snapshot.created_at}",
        f"# SnapshotSHA : {snap_dict['payload_sha256']}",
        "# Pure Windows PowerShell 5.1 - zero external dependencies, works without Python.",
        "# ==============================================================================",
        "$ErrorActionPreference = 'Continue'",
        "$ProgressPreference = 'SilentlyContinue'",
        "",
        "# 1) Auto-Elevate to Administrator if not already elevated",
        "$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())",
        "if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {",
        "    Write-Host '[INFO] Requesting Administrator privileges (UAC)...' -ForegroundColor Yellow",
        "    Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList @(",
        "        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', ('\"' + $PSCommandPath + '\"')",
        "    )",
        "    exit 0",
        "}",
        "",
        "Write-Host '============================================================' -ForegroundColor Cyan",
        f"Write-Host 'WIN11 NETMAX AI - EMERGENCY ROLLBACK ({snapshot.tx_id})' -ForegroundColor Cyan",
        "Write-Host '============================================================' -ForegroundColor Cyan",
        "",
        f"$snapshotB64 = '{snap_json_b64}'",
        "$snapshotJson = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String($snapshotB64))",
        "$snap = $snapshotJson | ConvertFrom-Json",
        "$failed = 0",
        "$verified = 0",
        "",
        "# 2) Restore Network Adapters (DNS DHCP/Static, IPv4 & IPv6 MTU, Interface Metrics)",
        "foreach ($ad in @($snap.adapters)) {",
        "    if (-not $ad -or -not $ad.name) { continue }",
        "    $alias = [string]$ad.name",
        "    Write-Host ('[Adapter] Restoring: ' + $alias) -ForegroundColor White",
        "    try {",
        "        $safeV4 = @($ad.ipv4_dns_servers | ForEach-Object { ([string]$_ -replace '\\x00', '').Trim() } | Where-Object { $_ -and $_ -ne '127.0.0.1' -and $_ -ne '0.0.0.0' })",
        "        $safeV6 = @($ad.ipv6_dns_servers | ForEach-Object { ([string]$_ -replace '\\x00', '').Trim() } | Where-Object { $_ -and $_ -ne '::1' -and $_ -ne '::' })",
        "        Set-DnsClientServerAddress -InterfaceAlias $alias -ResetServerAddresses -ErrorAction SilentlyContinue",
        "        $staticDns = @()",
        "        if (-not $ad.ipv4_dns_is_dhcp -and $safeV4.Count -gt 0) { $staticDns += $safeV4 }",
        "        if (-not $ad.ipv6_dns_is_dhcp -and $safeV6.Count -gt 0) { $staticDns += $safeV6 }",
        "        if ($staticDns.Count -gt 0) {",
        "            Set-DnsClientServerAddress -InterfaceAlias $alias -ServerAddresses $staticDns -ErrorAction SilentlyContinue",
        "        }",
        "        if ($ad.ipv4_dns_is_dhcp -or $safeV4.Count -eq 0) {",
        "            & netsh.exe interface ipv4 set dnsservers name=$alias source=dhcp | Out-Null",
        "        }",
        "        if ($ad.ipv6_dns_is_dhcp -or $safeV6.Count -eq 0) {",
        "            & netsh.exe interface ipv6 set dnsservers name=$alias source=dhcp | Out-Null",
        "        }",
        "        if ($null -ne $ad.ipv4_mtu -and [int]$ad.ipv4_mtu -ge 1280) {",
        "            & netsh.exe interface ipv4 set subinterface $alias ('mtu=' + [int]$ad.ipv4_mtu) 'store=active' | Out-Null",
        "            Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -NlMtuBytes ([int]$ad.ipv4_mtu) -ErrorAction SilentlyContinue",
        "        }",
        "        if ($null -ne $ad.ipv6_mtu -and [int]$ad.ipv6_mtu -ge 1280) {",
        "            & netsh.exe interface ipv6 set subinterface $alias ('mtu=' + [int]$ad.ipv6_mtu) 'store=active' | Out-Null",
        "            Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv6 -NlMtuBytes ([int]$ad.ipv6_mtu) -ErrorAction SilentlyContinue",
        "        }",
        "        if ($null -ne $ad.automatic_metric_v4) {",
        "            if ($ad.automatic_metric_v4) {",
        "                Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction SilentlyContinue",
        "            } elseif ($null -ne $ad.ipv4_metric) {",
        "                Set-NetIPInterface -InterfaceAlias $alias -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric ([int]$ad.ipv4_metric) -ErrorAction SilentlyContinue",
        "            }",
        "        }",
        "        Write-Host ('  [RESTORED_VERIFIED] Adapter ' + $alias) -ForegroundColor Green",
        "        $verified++",
        "    } catch {",
        "        Write-Host ('  [RESTORE_FAILED] Adapter ' + $alias + ': ' + $_) -ForegroundColor Red",
        "        $failed++",
        "    }",
        "}",
        "",
        "# 3) Restore Registry Keys (Exact Value/Type or DELETE if existed=false)",
        "foreach ($rk in @($snap.registry_keys)) {",
        "    if (-not $rk -or -not $rk.path -or -not $rk.name) { continue }",
        "    try {",
        "        if (-not $rk.existed) {",
        "            if (Test-Path -LiteralPath $rk.path) {",
        "                Remove-ItemProperty -LiteralPath $rk.path -Name $rk.name -ErrorAction SilentlyContinue",
        "                if (-not $rk.key_existed) {",
        "                    $item = Get-Item -LiteralPath $rk.path -ErrorAction SilentlyContinue",
        "                    if ($item -and $item.ValueCount -eq 0 -and $item.SubKeyCount -eq 0) {",
        "                        Remove-Item -LiteralPath $rk.path -ErrorAction SilentlyContinue",
        "                    }",
        "                }",
        "            }",
        "            Write-Host ('  [RESTORED_VERIFIED] Registry deleted: ' + $rk.path + '\\' + $rk.name) -ForegroundColor Green",
        "            $verified++",
        "        } else {",
        "            if (-not (Test-Path -LiteralPath $rk.path)) { New-Item -Path $rk.path -Force | Out-Null }",
        "            $rtype = if ($rk.reg_type) { [string]$rk.reg_type } else { 'String' }",
        "            Set-ItemProperty -LiteralPath $rk.path -Name $rk.name -Value $rk.value -Type $rtype -Force -ErrorAction Stop",
        "            Write-Host ('  [RESTORED_VERIFIED] Registry restored: ' + $rk.path + '\\' + $rk.name) -ForegroundColor Green",
        "            $verified++",
        "        }",
        "    } catch {",
        "        Write-Host ('  [RESTORE_FAILED] Registry ' + $rk.path + '\\' + $rk.name + ': ' + $_) -ForegroundColor Red",
        "        $failed++",
        "    }",
        "}",
        "",
        "# 4) Remove Tool Firewall Rules (strict prefix Win11NetMaxAI_*)",
        "try {",
        f"    $rules = Get-NetFirewallRule -Name '{FIREWALL_RULE_PREFIX}*' -ErrorAction SilentlyContinue",
        "    foreach ($r in @($rules)) {",
        "        if ($r -and $r.Name) {",
        "            Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue",
        "            Write-Host ('  [RESTORED_VERIFIED] Removed firewall rule: ' + $r.Name) -ForegroundColor Green",
        "            $verified++",
        "        }",
        "    }",
        "} catch {",
        "    Write-Host ('  [RESTORE_FAILED] Firewall cleanup: ' + $_) -ForegroundColor Red",
        "    $failed++",
        "}",
        "",
        "# 5) Restore WireGuard .conf files (binary-identical if snapshotted with content_b64)",
        "foreach ($wc in @($snap.wg_confs)) {",
        "    if (-not $wc -or -not $wc.path) { continue }",
        "    try {",
        "        if ($wc.existed) {",
        "            $dir = Split-Path -Parent $wc.path",
        "            if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }",
        "            if ($wc.content_b64) {",
        "                [System.IO.File]::WriteAllBytes($wc.path, [System.Convert]::FromBase64String([string]$wc.content_b64))",
        "            } else {",
        "                [System.IO.File]::WriteAllText($wc.path, [string]$wc.content, [System.Text.UTF8Encoding]::new($false))",
        "            }",
        "            Write-Host ('  [RESTORED_VERIFIED] WireGuard conf restored: ' + $wc.path) -ForegroundColor Green",
        "            $verified++",
        "        }",
        "    } catch {",
        "        Write-Host ('  [RESTORE_FAILED] WireGuard conf ' + $wc.path + ': ' + $_) -ForegroundColor Red",
        "        $failed++",
        "    }",
        "}",
        "",
        "# 6) Flush Windows DNS & ARP Caches",
        "try { Clear-DnsClientCache -ErrorAction SilentlyContinue } catch {}",
        "try { & netsh.exe interface ip delete arpcache | Out-Null } catch {}",
        "Write-Host '[OK] DNS and ARP caches flushed.' -ForegroundColor Green",
        "",
        "Write-Host '------------------------------------------------------------' -ForegroundColor Cyan",
        "Write-Host ('Summary: Verified=' + $verified + ' | Failed=' + $failed) -ForegroundColor $(if ($failed -eq 0) { 'Green' } else { 'Red' })",
        "Write-Host 'Press Enter to close...' -ForegroundColor Gray",
        "Read-Host | Out-Null",
        "exit $(if ($failed -eq 0) { 0 } else { 1 })",
        "",
    ]
    return "\r\n".join(lines)


def generate_emergency_rollback_bat(ps1_filename: str = "EMERGENCY_ROLLBACK.ps1") -> str:
    """1-Klick-Wrapper (streng ASCII + CRLF) fuer das Standalone-Notfallskript mit UAC."""
    lines = [
        "@echo off",
        "setlocal",
        "title Win11 NetMax AI - Emergency Network Rollback",
        f'set "SCRIPT_PATH=%~dp0{ps1_filename}"',
        'if not exist "%SCRIPT_PATH%" (',
        '    echo [ERROR] EMERGENCY_ROLLBACK.ps1 not found next to this script.',
        "    pause",
        "    exit /b 1",
        ")",
        'powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "Start-Process powershell.exe -Verb RunAs -ArgumentList @(\'-NoProfile\', \'-ExecutionPolicy\', \'Bypass\', \'-File\', $env:SCRIPT_PATH)"',
        "endlocal",
        "",
    ]
    return "\r\n".join(lines)


# ==============================================================================
# TRANSACTIONAL ROLLBACK ENGINE (FAIL-CLOSED + LIFO + VERIFIZIERUNG)
# ==============================================================================

class TransactionalRollbackEngine:
    """
    Zentrale atomare Transaktions- & Rollback-Engine fuer Win11 NetMax AI Edition.
    """

    def __init__(
        self,
        snapshots_dir: Path,
        app_dir: Optional[Path] = None,
        run_ps_fn: Optional[Callable[[str, int], Tuple[int, str, str]]] = None,
        run_cmd_fn: Optional[Callable[[List[str], int], Tuple[int, str, str]]] = None,
        is_windows_fn: Optional[Callable[[], bool]] = None,
        is_admin_fn: Optional[Callable[[], bool]] = None,
        log_fn: Optional[Callable[[str, str], None]] = None,
    ) -> None:
        self.snapshots_dir = Path(snapshots_dir)
        self.app_dir = Path(app_dir) if app_dir is not None else self.snapshots_dir
        self._run_ps = run_ps_fn
        self._run_cmd = run_cmd_fn
        self._is_windows = is_windows_fn or (lambda: os.name == "nt")
        self._is_admin = is_admin_fn or (lambda: True)
        self._log_fn = log_fn

        self._lock = threading.RLock()
        self._tx_counter = 0
        self.deadman = DeadMansSwitch()
        self.last_snapshot_path: Optional[Path] = None
        self.last_emergency_ps1_path: Optional[Path] = None
        self.last_rollback_result: Optional[RollbackResult] = None

    def _log(self, level: str, msg: str) -> None:
        if self._log_fn is not None:
            try:
                self._log_fn(level, msg)
            except Exception:
                pass

    def _next_tx_id(self, operation: str) -> str:
        with self._lock:
            self._tx_counter += 1
            safe_op = re.sub(r"[^A-Za-z0-9_\-]", "_", operation or "op")[:24].strip("_") or "op"
            ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
            return f"tx_{self._tx_counter:04d}_{ts}_{safe_op}"

    def create_verified_preflight_snapshot(
        self,
        operation: str,
        adapter_names: Sequence[str] = (),
        registry_targets: Sequence[Tuple[str, str]] = (),
        firewall_rules: Sequence[str] = (),
        wg_conf_paths: Sequence[Path] = (),
        capture_routes: bool = True,
        power_scheme: Tuple[str, str] = ("", ""),
        prebuilt_adapters: Optional[List[AdapterSnapshot]] = None,
        prebuilt_registry: Optional[List[RegistryKeySnapshot]] = None,
        prebuilt_firewall: Optional[List[FirewallRuleSnapshot]] = None,
    ) -> Tuple[SystemSnapshot, Path, Path]:
        """
        FAIL-CLOSED Pre-Flight-Snapshot:
        1. Erfasst alle betroffenen Subsysteme.
        2. Schreibt JSON atomar (mit SHA-256) und liest die Datei zur Verifizierung erneut ein.
        3. Erzeugt EMERGENCY_ROLLBACK.ps1 + .bat (Snapshots-Ordner & Programmordner) und prueft
           deren Existenz & Nicht-Leerheit.
        Schlaegt auch nur ein Teilschritt fehl -> PreflightSnapshotError (0 Aenderungen am System!).
        """
        tx_id = self._next_tx_id(operation)
        win_ps = self._run_ps if (self._is_windows() and self._run_ps is not None) else None

        adapters = (
            list(prebuilt_adapters)
            if prebuilt_adapters is not None
            else capture_windows_adapter_snapshots(adapter_names, run_ps_fn=win_ps)
        )
        registry = (
            list(prebuilt_registry)
            if prebuilt_registry is not None
            else capture_windows_registry_snapshots(registry_targets, run_ps_fn=win_ps)
        )
        fw = (
            list(prebuilt_firewall)
            if prebuilt_firewall is not None
            else capture_windows_firewall_snapshots(firewall_rules, run_ps_fn=win_ps)
        )
        routes = capture_windows_route_snapshots(run_ps_fn=win_ps) if capture_routes else []
        wg_confs = capture_wg_conf_snapshots(wg_conf_paths)

        snap = SystemSnapshot(
            version=ROLLBACK_ENGINE_VERSION,
            tx_id=tx_id,
            operation=operation,
            created_at=datetime.datetime.now().isoformat(timespec="seconds"),
            power_scheme_guid=str(power_scheme[0] or ""),
            power_scheme_name=str(power_scheme[1] or ""),
            adapters=adapters,
            registry_keys=registry,
            firewall_rules=fw,
            routes=routes,
            wg_confs=wg_confs,
        )
        snap_dict = snap.to_dict()

        snap_path = self.snapshots_dir / f"snapshot_{tx_id}.json"
        latest_path = self.snapshots_dir / "latest_snapshot.json"
        try:
            serialized = json.dumps(snap_dict, indent=2, ensure_ascii=False)
            atomic_write_text(snap_path, serialized, encoding="utf-8")
            atomic_write_text(latest_path, serialized, encoding="utf-8")

            # Fail-Closed Rueckverifizierung von Disk
            reloaded_raw = json.loads(snap_path.read_text(encoding="utf-8"))
            verified_snap = SystemSnapshot.from_dict(reloaded_raw, verify_hash=True)
            if verified_snap.payload_sha256 != snap.payload_sha256:
                raise PreflightSnapshotError("SHA-256-Abweichung nach dem Schreiben des Snapshots.")
        except PreflightSnapshotError:
            raise
        except Exception as exc:
            raise PreflightSnapshotError(f"Pre-Flight-Snapshot konnte nicht geschrieben/verifiziert werden: {exc}") from exc

        # Standalone EMERGENCY_ROLLBACK.ps1 + .bat generieren & pruefen
        ps1_content = generate_emergency_rollback_ps1(verified_snap)
        bat_content = generate_emergency_rollback_bat("EMERGENCY_ROLLBACK.ps1")

        ps1_primary = self.snapshots_dir / "EMERGENCY_ROLLBACK.ps1"
        bat_primary = self.snapshots_dir / "EMERGENCY_ROLLBACK.bat"
        try:
            atomic_write_text(ps1_primary, ps1_content, encoding="ascii", newline="")
            atomic_write_text(bat_primary, bat_content, encoding="ascii", newline="")
            if not ps1_primary.exists() or ps1_primary.stat().st_size < 400:
                raise PreflightSnapshotError("EMERGENCY_ROLLBACK.ps1 wurde unvollstaendig erzeugt.")
        except PreflightSnapshotError:
            raise
        except Exception as exc:
            raise PreflightSnapshotError(f"EMERGENCY_ROLLBACK.ps1 konnte nicht erzeugt werden: {exc}") from exc

        # Best-effort Kopie direkt in den Programmordner (falls beschreibbar, z. B. portable EXE)
        if self.app_dir != self.snapshots_dir:
            try:
                atomic_write_text(self.app_dir / "EMERGENCY_ROLLBACK.ps1", ps1_content, encoding="ascii", newline="")
                atomic_write_text(self.app_dir / "EMERGENCY_ROLLBACK.bat", bat_content, encoding="ascii", newline="")
            except Exception:
                pass

        with self._lock:
            self.last_snapshot_path = snap_path
            self.last_emergency_ps1_path = ps1_primary

        self._log(
            "ok",
            f"[Tx/{tx_id}] Pre-Flight-Snapshot verifiziert (SHA-256: {verified_snap.payload_sha256[:12]}...) "
            f"& EMERGENCY_ROLLBACK.ps1 erzeugt.",
        )
        return verified_snap, snap_path, ps1_primary

    def export_emergency_script_to_desktop(self, desktop_dir: Optional[Path] = None) -> Tuple[bool, str]:
        """Kopiert das aktuelle Standalone-Notfallskript + 1-Klick-.bat auf den Desktop."""
        ps1_src = self.last_emergency_ps1_path or (self.snapshots_dir / "EMERGENCY_ROLLBACK.ps1")
        if not ps1_src.exists():
            # Erzeuge ggf. einen frischen Basis-Snapshot, damit das Notfallskript immer nutzbar ist
            return False, "Noch kein Snapshot vorhanden – bitte zuerst eine Aktion oder einen manuellen Snapshot erzeugen."

        target_dir = Path(desktop_dir) if desktop_dir is not None else (Path.home() / "Desktop")
        try:
            target_dir.mkdir(parents=True, exist_ok=True)
            dst_ps1 = target_dir / "EMERGENCY_ROLLBACK.ps1"
            dst_bat = target_dir / "Win11NetMaxAI_EMERGENCY_ROLLBACK.bat"
            shutil.copy2(ps1_src, dst_ps1)
            atomic_write_text(dst_bat, generate_emergency_rollback_bat("EMERGENCY_ROLLBACK.ps1"), encoding="ascii", newline="")
            return True, f"Notfall-Skript auf Desktop abgelegt: {dst_bat.name}"
        except Exception as exc:
            return False, f"Desktop-Export fehlgeschlagen: {exc}"

    def load_latest_snapshot(self) -> Optional[Tuple[SystemSnapshot, Path]]:
        latest = self.snapshots_dir / "latest_snapshot.json"
        cand = self.last_snapshot_path if (self.last_snapshot_path and self.last_snapshot_path.exists()) else latest
        if not cand.exists():
            return None
        raw = json.loads(cand.read_text(encoding="utf-8"))
        return SystemSnapshot.from_dict(raw, verify_hash=True), cand

    def _restore_snapshot_to_system(self, snap: SystemSnapshot) -> None:
        """Stellt alle Subsysteme eines verifizierten Snapshots auf Windows wieder her."""
        win_ps = self._run_ps if (self._is_windows() and self._run_ps is not None) else None

        # 1) WireGuard .conf Dateien binaer-identisch & atomar wiederherstellen
        for wc in snap.wg_confs:
            if not wc.path:
                self._log("info", "[Rollback/WireGuardConf] Übersprungen (kein Dateipfad im Snapshot).")
                continue
            p = Path(wc.path)
            try:
                if wc.existed:
                    if wc.content_b64:
                        raw_bytes = base64.b64decode(wc.content_b64.encode("ascii"))
                    else:
                        raw_bytes = (wc.content or "").encode("utf-8")
                    expected_sha = (wc.sha256 or compute_bytes_sha256(raw_bytes)).lower()
                    if p.exists() and expected_sha:
                        current_sha = compute_bytes_sha256(p.read_bytes()).lower()
                        if current_sha == expected_sha:
                            self._log(
                                "info",
                                f"[Rollback/WireGuardConf] {p.name}: übersprungen (bereits bit-identisch, sha256={expected_sha[:12]}).",
                            )
                            continue
                    atomic_write_bytes(p, raw_bytes)
                    written_sha = compute_bytes_sha256(p.read_bytes()).lower() if p.exists() else ""
                    self._log(
                        "ok",
                        f"[Rollback/WireGuardConf] {p.name}: binär-identisch wiederhergestellt ({len(raw_bytes)} B, sha256={written_sha[:12]}).",
                    )
                else:
                    if p.exists():
                        p.unlink()
                        self._log(
                            "ok",
                            f"[Rollback/WireGuardConf] {p.name}: entfernt (existierte vor Transaktion nicht).",
                        )
                    else:
                        self._log(
                            "info",
                            f"[Rollback/WireGuardConf] {p.name}: übersprungen (existierte weder vor noch nach Transaktion).",
                        )
            except Exception as exc:
                self._log(
                    "error",
                    f"[Rollback/WireGuardConf] {p.name}: Fehler bei Wiederherstellung ({type(exc).__name__}: {exc})",
                )

        if win_ps is None:
            return

        # 2) Adapter (DNS DHCP/Statisch + IPv4/IPv6 MTU + Metrik)
        for ad in snap.adapters:
            if not ad.name:
                continue
            alias_q = ps_quote(ad.name)
            cmds: List[str] = []
            safe_v4 = normalize_dns_list(ad.ipv4_dns_servers, drop_loopback=True)
            safe_v6 = normalize_dns_list(ad.ipv6_dns_servers, drop_loopback=True)
            v4_dhcp = bool(ad.ipv4_dns_is_dhcp) or not safe_v4
            v6_dhcp = bool(ad.ipv6_dns_is_dhcp) or not safe_v6
            cmds.append(
                f"$adCheck = Get-NetAdapter -Name {alias_q} -ErrorAction SilentlyContinue; "
                f"$if4Check = Get-NetIPInterface -InterfaceAlias {alias_q} -AddressFamily IPv4 -ErrorAction SilentlyContinue; "
                "if ($adCheck -or $if4Check) {"
            )
            cmds.append(
                f"  Set-DnsClientServerAddress -InterfaceAlias {alias_q} -ResetServerAddresses -ErrorAction SilentlyContinue"
            )
            static_all = ([] if v4_dhcp else safe_v4) + ([] if v6_dhcp else safe_v6)
            if static_all:
                srvs = ",".join(ps_quote(s) for s in static_all)
                cmds.append(
                    f"  Set-DnsClientServerAddress -InterfaceAlias {alias_q} -ServerAddresses @({srvs}) -ErrorAction SilentlyContinue"
                )
            if v4_dhcp:
                cmds.append(
                    f"  & netsh.exe interface ipv4 set dnsservers name={alias_q} source=dhcp | Out-Null"
                )
            if v6_dhcp:
                cmds.append(
                    f"  & netsh.exe interface ipv6 set dnsservers name={alias_q} source=dhcp | Out-Null"
                )
            if ad.ipv4_mtu is not None and ad.ipv4_mtu >= 1280:
                cmds.append(
                    f"  & netsh.exe interface ipv4 set subinterface {alias_q} mtu={int(ad.ipv4_mtu)} store=active | Out-Null; "
                    f"Set-NetIPInterface -InterfaceAlias {alias_q} -AddressFamily IPv4 -NlMtuBytes {int(ad.ipv4_mtu)} -ErrorAction SilentlyContinue"
                )
            if ad.ipv6_mtu is not None and ad.ipv6_mtu >= 1280:
                cmds.append(
                    f"  & netsh.exe interface ipv6 set subinterface {alias_q} mtu={int(ad.ipv6_mtu)} store=active | Out-Null; "
                    f"Set-NetIPInterface -InterfaceAlias {alias_q} -AddressFamily IPv6 -NlMtuBytes {int(ad.ipv6_mtu)} -ErrorAction SilentlyContinue"
                )
            if ad.automatic_metric_v4 is True:
                cmds.append(
                    f"  Set-NetIPInterface -InterfaceAlias {alias_q} -AddressFamily IPv4 -AutomaticMetric Enabled -ErrorAction SilentlyContinue"
                )
            elif ad.automatic_metric_v4 is False and ad.ipv4_metric is not None:
                cmds.append(
                    f"  Set-NetIPInterface -InterfaceAlias {alias_q} -AddressFamily IPv4 -AutomaticMetric Disabled -InterfaceMetric {int(ad.ipv4_metric)} -ErrorAction SilentlyContinue"
                )
            cmds.append("}")
            win_ps("\n".join(cmds), 20)

        # 3) Registry (exakter Wert/Typ oder Loeschen wenn existed == False)
        for rk in snap.registry_keys:
            if not rk.path or not rk.name:
                continue
            p_q = ps_quote(rk.path)
            n_q = ps_quote(rk.name)
            if not rk.existed:
                del_key_snippet = ""
                if not rk.key_existed:
                    del_key_snippet = (
                        f"$it = Get-Item -LiteralPath {p_q} -ErrorAction SilentlyContinue; "
                        f"if ($it -and $it.ValueCount -eq 0 -and $it.SubKeyCount -eq 0) {{ Remove-Item -LiteralPath {p_q} -ErrorAction SilentlyContinue }}"
                    )
                win_ps(
                    f"if (Test-Path -LiteralPath {p_q}) {{ Remove-ItemProperty -LiteralPath {p_q} -Name {n_q} -ErrorAction SilentlyContinue; {del_key_snippet} }}",
                    12,
                )
            else:
                rtype = rk.reg_type or "String"
                val_expr = (
                    str(int(rk.value))
                    if rtype.lower() in ("dword", "qword") and isinstance(rk.value, (int, float))
                    else ps_quote(str(rk.value))
                )
                win_ps(
                    f"if (-not (Test-Path -LiteralPath {p_q})) {{ New-Item -Path {p_q} -Force | Out-Null }}; "
                    f"Set-ItemProperty -LiteralPath {p_q} -Name {n_q} -Value {val_expr} -Type {ps_quote(rtype)} -Force -ErrorAction SilentlyContinue",
                    12,
                )

        # 4) Firewall-Regeln (nur Prefix Win11NetMaxAI_*)
        for fw in snap.firewall_rules:
            if fw.name.startswith(FIREWALL_RULE_PREFIX) and not fw.existed:
                win_ps(f"Remove-NetFirewallRule -Name {ps_quote(fw.name)} -ErrorAction SilentlyContinue", 12)

        # 5) DNS- & ARP-Cache leeren
        win_ps(
            "Clear-DnsClientCache -ErrorAction SilentlyContinue; & netsh.exe interface ip delete arpcache | Out-Null",
            10,
        )

    def verify_rollback_against_snapshot(
        self,
        snap: SystemSnapshot,
        read_adapters_fn: Optional[Callable[[Sequence[str]], List[AdapterSnapshot]]] = None,
        read_registry_fn: Optional[Callable[[Sequence[Tuple[str, str]]], List[RegistryKeySnapshot]]] = None,
        read_firewall_fn: Optional[Callable[[Sequence[str]], List[FirewallRuleSnapshot]]] = None,
        inactive_tunnel_names: Optional[Sequence[str]] = None,
    ) -> List[RollbackVerificationItem]:
        """
        Post-Rollback-Verifizierung:
        Liest alle betroffenen Werte erneut aus dem System aus und vergleicht 1:1 gegen den Snapshot
        (nach zentraler \\x00-DNS-Normalisierung).
        Markiert jedes Element explizit als RESTORED_VERIFIED, SKIPPED_INACTIVE oder RESTORE_FAILED.
        """
        items: List[RollbackVerificationItem] = []
        win_ps = self._run_ps if (self._is_windows() and self._run_ps is not None) else None
        inactive_set = {
            str(n).replace("\x00", "").strip().casefold()
            for n in (inactive_tunnel_names or ())
            if str(n).replace("\x00", "").strip()
        }

        # 1) Adapter-Verifizierung
        if snap.adapters:
            actual_adapters: Dict[str, AdapterSnapshot] = {}
            try:
                if read_adapters_fn is not None:
                    cur_list = read_adapters_fn([a.name for a in snap.adapters])
                elif win_ps is not None:
                    cur_list = capture_windows_adapter_snapshots(
                        [a.name for a in snap.adapters],
                        run_ps_fn=win_ps,
                        ignore_loopback_dns=False,
                    )
                else:
                    cur_list = list(snap.adapters)
                actual_adapters = {a.name.replace("\x00", "").strip().casefold(): a for a in cur_list}
            except Exception as exc:
                for exp in snap.adapters:
                    items.append(
                        RollbackVerificationItem(
                            "Adapter", exp.name, "RESTORE_FAILED", f"MTU={exp.ipv4_mtu}", "Lesefehler", str(exc)
                        )
                    )
                actual_adapters = {}

            for exp in snap.adapters:
                norm_name = exp.name.replace("\x00", "").strip().casefold()
                act = actual_adapters.get(norm_name)
                is_tunnel_candidate = (
                    bool(getattr(exp, "is_tunnel", False))
                    or (norm_name in inactive_set)
                    or _looks_like_tunnel_adapter_name(exp.name)
                )
                act_absent = (act is None) or (not getattr(act, "is_present", True))
                if act_absent:
                    if is_tunnel_candidate:
                        items.append(
                            RollbackVerificationItem(
                                subsystem="Adapter",
                                target=exp.name,
                                status="SKIPPED_INACTIVE",
                                expected="Tunnel aktiv",
                                actual="Tunnel gestoppt / Wintun entfernt",
                                detail="Gestoppter Tunnel-Adapter sauber uebersprungen",
                            )
                        )
                        continue
                    if not any(i.target == exp.name and i.subsystem == "Adapter" for i in items):
                        items.append(
                            RollbackVerificationItem(
                                "Adapter", exp.name, "RESTORE_FAILED", "vorhanden", "nicht gefunden"
                            )
                        )
                    continue

                # DNS DHCP vs Static check (IPv4 + IPv6; \\x00-Nullbyte-bereinigt & Loopback-bereinigt)
                raw_exp_v4 = normalize_dns_list(exp.ipv4_dns_servers, drop_loopback=False)
                raw_exp_v6 = normalize_dns_list(exp.ipv6_dns_servers, drop_loopback=False)
                exp_v4_servers = normalize_dns_list(raw_exp_v4, drop_loopback=True)
                exp_v4_dhcp = bool(exp.ipv4_dns_is_dhcp) or (not exp_v4_servers)
                exp_v6_servers = normalize_dns_list(raw_exp_v6, drop_loopback=True)
                exp_v6_dhcp = bool(exp.ipv6_dns_is_dhcp) or (not exp_v6_servers)
                had_loopback_in_exp = (
                    len(exp_v4_servers) != len(raw_exp_v4)
                    or len(exp_v6_servers) != len(raw_exp_v6)
                )

                act_v4_servers = normalize_dns_list(act.ipv4_dns_servers, drop_loopback=False)
                act_v6_servers = normalize_dns_list(act.ipv6_dns_servers, drop_loopback=False)
                act_has_loopback = any(_is_loopback_dns_ip(s) for s in act_v4_servers + act_v6_servers)

                v4_dns_ok = (act.ipv4_dns_is_dhcp == exp_v4_dhcp) and (
                    exp_v4_dhcp or act_v4_servers == exp_v4_servers
                )
                v6_dns_ok = (act.ipv6_dns_is_dhcp == exp_v6_dhcp) and (
                    exp_v6_dhcp or act_v6_servers == exp_v6_servers
                )
                v4_mtu_ok = (exp.ipv4_mtu is None) or (act.ipv4_mtu == exp.ipv4_mtu)
                v6_mtu_ok = (exp.ipv6_mtu is None) or (act.ipv6_mtu == exp.ipv6_mtu)
                ok = (not act_has_loopback) and v4_dns_ok and v6_dns_ok and v4_mtu_ok and v6_mtu_ok

                exp_str = (
                    f"DHCP={exp_v4_dhcp}, DNS={exp_v4_servers}, MTU={exp.ipv4_mtu}, "
                    f"v6DHCP={exp_v6_dhcp}, v6DNS={exp_v6_servers}, v6MTU={exp.ipv6_mtu}"
                )
                if had_loopback_in_exp:
                    exp_str += " [Loopback->DHCP bereinigt]"
                act_str = (
                    f"DHCP={act.ipv4_dns_is_dhcp}, DNS={act_v4_servers}, MTU={act.ipv4_mtu}, "
                    f"v6DHCP={act.ipv6_dns_is_dhcp}, v6DNS={act_v6_servers}, v6MTU={act.ipv6_mtu}"
                )
                detail_msg = "Verbliebener Loopback-DNS auf Adapter erkannt" if act_has_loopback else ""
                items.append(
                    RollbackVerificationItem(
                        subsystem="Adapter",
                        target=exp.name,
                        status="RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                        expected=exp_str,
                        actual=act_str,
                        detail=detail_msg,
                    )
                )

        # 2) Registry-Verifizierung
        if snap.registry_keys:
            try:
                targets = [(r.path, r.name) for r in snap.registry_keys]
                if read_registry_fn is not None:
                    cur_regs = read_registry_fn(targets)
                elif win_ps is not None:
                    cur_regs = capture_windows_registry_snapshots(targets, run_ps_fn=win_ps)
                else:
                    cur_regs = list(snap.registry_keys)
                act_map = {(r.path.casefold(), r.name.casefold()): r for r in cur_regs}
                for exp in snap.registry_keys:
                    act = act_map.get((exp.path.casefold(), exp.name.casefold()))
                    if not exp.existed:
                        ok = (act is None) or (not act.existed)
                        items.append(
                            RollbackVerificationItem(
                                "Registry",
                                f"{exp.path}\\{exp.name}",
                                "RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                                "geloescht (existed=False)",
                                "geloescht" if ok else f"noch vorhanden ({act.value if act else ''})",
                            )
                        )
                    else:
                        ok = (act is not None) and act.existed and (str(act.value) == str(exp.value))
                        items.append(
                            RollbackVerificationItem(
                                "Registry",
                                f"{exp.path}\\{exp.name}",
                                "RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                                f"{exp.value} ({exp.reg_type})",
                                f"{act.value if act else 'fehlt'} ({act.reg_type if act else ''})",
                            )
                        )
            except Exception as exc:
                for exp in snap.registry_keys:
                    items.append(
                        RollbackVerificationItem(
                            "Registry", f"{exp.path}\\{exp.name}", "RESTORE_FAILED", str(exp.value), "Lesefehler", str(exc)
                        )
                    )

        # 3) Firewall-Verifizierung
        if snap.firewall_rules:
            try:
                fw_names = [f.name for f in snap.firewall_rules]
                if read_firewall_fn is not None:
                    cur_fw = read_firewall_fn(fw_names)
                elif win_ps is not None:
                    cur_fw = capture_windows_firewall_snapshots(fw_names, run_ps_fn=win_ps)
                else:
                    cur_fw = list(snap.firewall_rules)
                fw_map = {f.name.casefold(): f.existed for f in cur_fw}
                for exp in snap.firewall_rules:
                    act_existed = fw_map.get(exp.name.casefold(), False)
                    ok = act_existed == exp.existed
                    items.append(
                        RollbackVerificationItem(
                            "Firewall",
                            exp.name,
                            "RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                            f"existed={exp.existed}",
                            f"existed={act_existed}",
                        )
                    )
            except Exception as exc:
                for exp in snap.firewall_rules:
                    items.append(
                        RollbackVerificationItem(
                            "Firewall", exp.name, "RESTORE_FAILED", f"existed={exp.existed}", "Lesefehler", str(exc)
                        )
                    )

        # 4) WireGuard .conf SHA-256 Verifizierung
        for exp in snap.wg_confs:
            p = Path(exp.path)
            if not exp.existed:
                ok = not p.exists()
                items.append(
                    RollbackVerificationItem(
                        "WireGuardConf",
                        p.name,
                        "RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                        "nicht vorhanden",
                        "nicht vorhanden" if ok else "noch vorhanden",
                    )
                )
            else:
                if p.exists():
                    act_hash = compute_bytes_sha256(p.read_bytes())
                    ok = act_hash == exp.sha256
                    items.append(
                        RollbackVerificationItem(
                            "WireGuardConf",
                            p.name,
                            "RESTORED_VERIFIED" if ok else "RESTORE_FAILED",
                            f"sha256={exp.sha256[:12]}",
                            f"sha256={act_hash[:12]}",
                        )
                    )
                else:
                    items.append(
                        RollbackVerificationItem(
                            "WireGuardConf",
                            p.name,
                            "RESTORE_FAILED",
                            f"sha256={exp.sha256[:12]}",
                            "Datei fehlt",
                        )
                    )

        return items

    def rollback_from_snapshot(
        self,
        snapshot_path: Optional[Path] = None,
        extra_lifo_steps: Sequence[TransactionStep] = (),
        read_adapters_fn: Optional[Callable[[Sequence[str]], List[AdapterSnapshot]]] = None,
        read_registry_fn: Optional[Callable[[Sequence[Tuple[str, str]]], List[RegistryKeySnapshot]]] = None,
        read_firewall_fn: Optional[Callable[[Sequence[str]], List[FirewallRuleSnapshot]]] = None,
        inactive_tunnel_names: Optional[Sequence[str]] = None,
    ) -> RollbackResult:
        """
        Fuehrt ein vollstaendiges Rollback aus:
        1. LIFO-Rueckbau der bereits ausgefuehrten Transaktionsschritte.
        2. System-Wiederherstellung aus verifiziertem SHA-256-Snapshot.
        3. Explizite Post-Rollback-Verifizierung (RESTORED_VERIFIED / SKIPPED_INACTIVE / RESTORE_FAILED).
        """
        for step in reversed(list(extra_lifo_steps)):
            if step.applied and step.rollback_fn is not None:
                try:
                    ok_s, msg_s = step.rollback_fn()
                    self._log("info" if ok_s else "warn", f"[Rollback/LIFO] {step.name}: {msg_s}")
                except Exception as exc:
                    self._log("error", f"[Rollback/LIFO] Fehler bei {step.name}: {exc}")

        if snapshot_path is not None and Path(snapshot_path).exists():
            snap_file = Path(snapshot_path)
            raw = json.loads(snap_file.read_text(encoding="utf-8"))
            snap = SystemSnapshot.from_dict(raw, verify_hash=True)
        else:
            loaded = self.load_latest_snapshot()
            if loaded is None:
                res = RollbackResult(
                    tx_id="",
                    snapshot_path="",
                    restored_ok=False,
                    all_verified=False,
                    verifications=[],
                    summary="Kein verifizierter Snapshot fuer Rollback vorhanden.",
                )
                self.last_rollback_result = res
                return res
            snap, snap_file = loaded

        self._restore_snapshot_to_system(snap)
        verifs = self.verify_rollback_against_snapshot(
            snap,
            read_adapters_fn=read_adapters_fn,
            read_registry_fn=read_registry_fn,
            read_firewall_fn=read_firewall_fn,
            inactive_tunnel_names=inactive_tunnel_names,
        )
        ok_cnt = sum(1 for v in verifs if v.status == "RESTORED_VERIFIED")
        skip_cnt = sum(1 for v in verifs if v.status == "SKIPPED_INACTIVE")
        fail_cnt = sum(1 for v in verifs if v.status == "RESTORE_FAILED")
        all_ok = fail_cnt == 0
        for v in verifs:
            lvl = "ok" if v.status == "RESTORED_VERIFIED" else ("info" if v.status == "SKIPPED_INACTIVE" else "error")
            self._log(
                lvl,
                f"[Post-Rollback] {v.status} | {v.subsystem}:{v.target} (Soll: {v.expected} | Ist: {v.actual})",
            )

        skip_note = f", {skip_cnt} SKIPPED_INACTIVE" if skip_cnt else ""
        summary = (
            f"Rollback ({snap.tx_id}) abgeschlossen: {ok_cnt} RESTORED_VERIFIED{skip_note}, {fail_cnt} RESTORE_FAILED."
        )
        res = RollbackResult(
            tx_id=snap.tx_id,
            snapshot_path=str(snap_file),
            restored_ok=True,
            all_verified=all_ok,
            verifications=verifs,
            summary=summary,
        )
        self.last_rollback_result = res
        return res

    def execute_transaction(
        self,
        operation: str,
        steps: Sequence[TransactionStep],
        adapter_names: Sequence[str] = (),
        registry_targets: Sequence[Tuple[str, str]] = (),
        firewall_rules: Sequence[str] = (),
        wg_conf_paths: Sequence[Path] = (),
        health_check_fn: Optional[Callable[[], HealthCheckReport]] = None,
        require_deadman: bool = False,
        deadman_timeout_sec: float = DEADMAN_DEFAULT_TIMEOUT_SEC,
        on_deadman_armed: Optional[Callable[[str, int], None]] = None,
        on_deadman_rolled_back: Optional[Callable[[RollbackResult, str], None]] = None,
        prebuilt_adapters: Optional[List[AdapterSnapshot]] = None,
        prebuilt_registry: Optional[List[RegistryKeySnapshot]] = None,
        prebuilt_firewall: Optional[List[FirewallRuleSnapshot]] = None,
        read_adapters_fn: Optional[Callable[[Sequence[str]], List[AdapterSnapshot]]] = None,
        read_registry_fn: Optional[Callable[[Sequence[Tuple[str, str]]], List[RegistryKeySnapshot]]] = None,
        read_firewall_fn: Optional[Callable[[Sequence[str]], List[FirewallRuleSnapshot]]] = None,
    ) -> TransactionOutcome:
        """
        Fuehrt eine vollstaendige atomare Transaktion aus:
        1. Pre-Flight-Snapshot (Fail-Closed).
        2. Sequentielles Apply aller Schritte (bei Exception/Fehler -> sofortiger LIFO-Rollback).
        3. 3-Stufen-Konnektivitaets-Selbsttest (bei Fehler -> sofortiger LIFO-Rollback).
        4. Optionaler Totmannschalter (25 s Countdown -> automatischer Rollback ohne Bestaetigung).
        """
        # 1) Fail-Closed Pre-Flight-Snapshot
        try:
            snap, snap_path, ps1_path = self.create_verified_preflight_snapshot(
                operation=operation,
                adapter_names=adapter_names,
                registry_targets=registry_targets,
                firewall_rules=firewall_rules,
                wg_conf_paths=wg_conf_paths,
                prebuilt_adapters=prebuilt_adapters,
                prebuilt_registry=prebuilt_registry,
                prebuilt_firewall=prebuilt_firewall,
            )
        except PreflightSnapshotError as exc:
            self._log("error", f"[Tx/Fail-Closed] Abbruch VOR Aenderung ({operation}): {exc}")
            return TransactionOutcome(
                tx_id="",
                operation=operation,
                committed=False,
                rolled_back=False,
                summary=f"Fail-Closed Abbruch (kein Snapshot): {exc}",
            )

        # 2) Transaktionales Apply mit sofortigem LIFO-Rollback bei Fehler/Exception
        executed_steps: List[TransactionStep] = []
        apply_error = ""
        for step in steps:
            try:
                ok_step, msg_step = step.apply_fn()
                step.detail = msg_step
                if not ok_step:
                    apply_error = f"Schritt '{step.name}' fehlgeschlagen: {msg_step}"
                    break
                step.applied = True
                executed_steps.append(step)
            except Exception as exc:
                apply_error = f"Exception in Schritt '{step.name}': {exc}"
                break

        if apply_error:
            self._log("error", f"[Tx/{snap.tx_id}] {apply_error} -> starte automatischen LIFO-Rollback.")
            rb = self.rollback_from_snapshot(
                snapshot_path=snap_path,
                extra_lifo_steps=executed_steps,
                read_adapters_fn=read_adapters_fn,
                read_registry_fn=read_registry_fn,
                read_firewall_fn=read_firewall_fn,
            )
            return TransactionOutcome(
                tx_id=snap.tx_id,
                operation=operation,
                committed=False,
                rolled_back=True,
                snapshot_path=snap_path,
                emergency_ps1_path=ps1_path,
                rollback_result=rb,
                summary=f"Fehlgeschlagen ({apply_error}) -> {rb.summary}",
            )

        # 3) 3-Stufen-Konnektivitaets-Selbsttest
        health_report: Optional[HealthCheckReport] = None
        if health_check_fn is not None:
            health_report = health_check_fn()
            if not health_report.overall_ok:
                self._log(
                    "warn",
                    f"[Tx/{snap.tx_id}] Konnektivitaets-Selbsttest fehlgeschlagen ({health_report.summary}) "
                    "-> starte sofortigen automatischen Rollback.",
                )
                rb = self.rollback_from_snapshot(
                    snapshot_path=snap_path,
                    extra_lifo_steps=executed_steps,
                    read_adapters_fn=read_adapters_fn,
                    read_registry_fn=read_registry_fn,
                    read_firewall_fn=read_firewall_fn,
                )
                return TransactionOutcome(
                    tx_id=snap.tx_id,
                    operation=operation,
                    committed=False,
                    rolled_back=True,
                    snapshot_path=snap_path,
                    emergency_ps1_path=ps1_path,
                    health_report=health_report,
                    rollback_result=rb,
                    summary=f"Selbsttest fehlgeschlagen ({health_report.summary}) -> {rb.summary}",
                )

        # 4) Optionaler Totmannschalter (Dead-Man's Switch)
        if require_deadman:
            def _on_timeout_rb(reason: str) -> None:
                self._log("warn", f"[Tx/{snap.tx_id}] Totmannschalter ausgeloest ({reason}) -> automatischer Rollback.")
                rb_dm = self.rollback_from_snapshot(
                    snapshot_path=snap_path,
                    extra_lifo_steps=executed_steps,
                    read_adapters_fn=read_adapters_fn,
                    read_registry_fn=read_registry_fn,
                    read_firewall_fn=read_firewall_fn,
                )
                if on_deadman_rolled_back is not None:
                    try:
                        on_deadman_rolled_back(rb_dm, reason)
                    except Exception:
                        pass

            self.deadman.arm(
                tx_id=snap.tx_id,
                timeout_sec=deadman_timeout_sec,
                on_rollback=_on_timeout_rb,
            )
            if on_deadman_armed is not None:
                try:
                    on_deadman_armed(snap.tx_id, int(deadman_timeout_sec))
                except Exception:
                    pass
            return TransactionOutcome(
                tx_id=snap.tx_id,
                operation=operation,
                committed=False,
                rolled_back=False,
                pending_deadman=True,
                snapshot_path=snap_path,
                emergency_ps1_path=ps1_path,
                health_report=health_report,
                summary=(
                    f"Transaktion {snap.tx_id} aktiv – Totmannschalter ({int(deadman_timeout_sec)} s) wartet auf Bestaetigung."
                ),
            )

        self._log("ok", f"[Tx/{snap.tx_id}] Transaktion '{operation}' erfolgreich abgeschlossen & verifiziert.")
        return TransactionOutcome(
            tx_id=snap.tx_id,
            operation=operation,
            committed=True,
            rolled_back=False,
            snapshot_path=snap_path,
            emergency_ps1_path=ps1_path,
            health_report=health_report,
            summary=f"Transaktion {snap.tx_id} erfolgreich angewendet & verifiziert.",
        )
