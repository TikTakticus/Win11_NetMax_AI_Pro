# SPDX-License-Identifier: MIT
"""Unit tests for the isolated Conflict-Guard ("Anti-Fehler-Automatik") module."""
from __future__ import annotations

import sys
import tempfile
import unittest
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from modules.conflict_guard.plugin_entry import (
    notify_conflict_guard_action,
    shutdown_conflict_guard_safe,
)
from modules.conflict_guard.rule_engine import ConflictGuardEngine, GuardState
from modules.gaming_mode.snapshot_manager import GamingModeSnapshot


# ----------------------------------------------------------------------
# Lightweight fakes for deterministic unit tests (zero host mutation)
# ----------------------------------------------------------------------


class _FakeConfig:
    def __init__(self, initial: Optional[Dict[str, Any]] = None) -> None:
        self._data: Dict[str, Any] = dict(initial or {"watchdog_enabled": True, "selected_tunnel": "ProtonNL"})

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)

    def set(self, key: str, value: Any) -> None:
        self._data[key] = value


class _FakeOpLock:
    def __init__(self, locked: bool = False) -> None:
        self._locked = locked

    def locked(self) -> bool:
        return self._locked


class _FakeIntentWatchdog:
    def __init__(self) -> None:
        self.stopped: set[str] = set()

    def mark_manually_stopped(self, name: str) -> None:
        self.stopped.add(name)

    def is_user_stopped(self, name: str) -> bool:
        return name in self.stopped


class _FakeRecovery:
    def __init__(self, has_stale_loopback: bool = False) -> None:
        self.has_stale_loopback = has_stale_loopback
        self.heal_calls: List[List[str]] = []

    def heal_stale_loopback_dns(self, adapter_names: List[str]) -> Tuple[bool, str]:
        self.heal_calls.append(list(adapter_names))
        if self.has_stale_loopback:
            self.has_stale_loopback = False
            return True, "Verwaistes 127.0.0.1-DNS bereinigt."
        return True, "Alles sauber."


@dataclass
class _FakeEhStats:
    mode: str = "active"
    kill_switch_armed: bool = False
    last_error: str = ""


class _FakeEventHorizon:
    def __init__(
        self,
        running: bool = True,
        mode: str = "active",
        kill_switch_armed: bool = True,
        stale_loopback: bool = False,
        last_error: str = "",
    ) -> None:
        self.is_running = running
        self.mode_str = mode
        self.kill_switch_armed = kill_switch_armed
        self.last_error = last_error
        self.recovery = _FakeRecovery(has_stale_loopback=stale_loopback)
        self.events: List[str] = []

    def get_stats(self) -> _FakeEhStats:
        return _FakeEhStats(
            mode=self.mode_str,
            kill_switch_armed=self.kill_switch_armed,
            last_error=self.last_error,
        )

    def disarm_vpn_killswitch(self, reason: str = "", lan_only: Optional[bool] = None) -> bool:
        self.events.append("eh_disarm_ks")
        self.kill_switch_armed = False
        return True

    def set_mode(self, mode: Any) -> None:
        val = getattr(mode, "value", str(mode))
        self.mode_str = str(val)
        self.events.append(f"eh_set_mode:{self.mode_str}")

    def stop(self, restore_dns: bool = True) -> Tuple[bool, str]:
        self.events.append(f"eh_stop:restore={restore_dns}")
        self.is_running = False
        return True, "Stopped"


@dataclass
class _FakeTunnel:
    name: str
    is_running: bool = True
    status: str = "running"


class _FakeNetMaxEngine:
    def __init__(
        self,
        tunnel_running: bool = True,
        eh_running: bool = True,
        eh_mode: str = "active",
        eh_ks_armed: bool = True,
        eh_stale_lb: bool = False,
        eh_last_err: str = "",
    ) -> None:
        self.config = _FakeConfig()
        self.op_lock = _FakeOpLock(False)
        self.intent_watchdog = _FakeIntentWatchdog()
        self.event_horizon = _FakeEventHorizon(
            running=eh_running,
            mode=eh_mode,
            kill_switch_armed=eh_ks_armed,
            stale_loopback=eh_stale_lb,
            last_error=eh_last_err,
        )
        self.tunnel = _FakeTunnel(name="ProtonNL", is_running=tunnel_running, status="running" if tunnel_running else "stopped")
        self.call_order: List[str] = []

    def discover_tunnels(self) -> List[_FakeTunnel]:
        return [self.tunnel]

    def detect_physical_nic(self, auto_correct_config: bool = True) -> Dict[str, Any]:
        return {"Name": "Ethernet"}

    def stop_tunnel(self, name: str, user_initiated: bool = True, reason: str = "") -> bool:
        # Record that Watchdog & Kill-Switch were ALREADY disabled before VPN stops!
        self.call_order.append(
            f"wg_stop:{name}:wd={self.config.get('watchdog_enabled')}:ks={self.event_horizon.kill_switch_armed}"
        )
        self.tunnel.is_running = False
        self.tunnel.status = "stopped"
        return True

    def start_or_restart_tunnel(self, name: str, force_restart: bool = False) -> bool:
        if name != self.tunnel.name:
            return False
        self.call_order.append(f"wg_start:{name}")
        self.tunnel.is_running = True
        self.tunnel.status = "running"
        return True

    def start_event_horizon_transaction(self) -> bool:
        self.call_order.append("eh_start_tx")
        self.event_horizon.is_running = True
        return True


class _FakeOnionState(Enum):
    OFF = "OFF"
    ACTIVE = "ACTIVE"


@dataclass
class _FakeOnionSnap:
    state: _FakeOnionState
    system_proxy_enabled: bool = True


class _FakeOnionProxyMgr:
    def __init__(self, has_bkp: bool = False) -> None:
        self._has_bkp = has_bkp
        self.restore_calls = 0

    def has_backup(self) -> bool:
        return self._has_bkp

    def restore(self) -> Tuple[bool, str]:
        self.restore_calls += 1
        self._has_bkp = False
        return True, "Restored"


class _FakeOnionController:
    def __init__(self, active: bool = True, has_proxy_backup: bool = False) -> None:
        self._state = _FakeOnionState.ACTIVE if active else _FakeOnionState.OFF
        self.proxy_manager = _FakeOnionProxyMgr(has_bkp=has_proxy_backup)
        self.stop_calls = 0

    def get_status(self) -> _FakeOnionSnap:
        return _FakeOnionSnap(state=self._state, system_proxy_enabled=True)

    def stop(self) -> Tuple[bool, str]:
        self.stop_calls += 1
        self._state = _FakeOnionState.OFF
        return True, "Stopped"


class _FakeBackend:
    def __init__(
        self,
        proxy_enable: Optional[int] = 0,
        proxy_server: Optional[str] = None,
    ) -> None:
        self.proxy_enable = proxy_enable
        self.proxy_server = proxy_server
        self.proxy_override: Optional[str] = "<local>"
        self.auto_config_url: Optional[str] = None
        self.winhttp_direct = True
        self.power_plan_guid: Optional[str] = "381b4222-f694-41f0-9685-ff5bb260df2e"
        self.auto_game_mode: Optional[int] = 0
        self.mmcss_throttling: Optional[int] = 10
        self.mmcss_responsiveness: Optional[int] = 20
        self.services: Dict[str, bool] = {"wuauserv": True, "DoSvc": False, "bits": True}
        self.flush_calls = 0
        self.disable_proxy_calls = 0
        self.restore_proxy_calls = 0

    def capture_system_state(self) -> GamingModeSnapshot:
        return GamingModeSnapshot(
            proxy_enable=self.proxy_enable,
            proxy_server=self.proxy_server,
            proxy_override=self.proxy_override,
            auto_config_url=self.auto_config_url,
            winhttp_was_direct=self.winhttp_direct,
            power_plan_guid=self.power_plan_guid,
            auto_game_mode_enabled=self.auto_game_mode,
            network_throttling_index=self.mmcss_throttling,
            system_responsiveness=self.mmcss_responsiveness,
        )

    def disable_proxies_direct(self, snapshot: GamingModeSnapshot) -> Tuple[bool, str]:
        self.disable_proxy_calls += 1
        self.proxy_enable = 0
        self.auto_config_url = None
        self.winhttp_direct = True
        return True, "Direct"

    def restore_proxies(self, snapshot: GamingModeSnapshot) -> Tuple[bool, str]:
        self.restore_proxy_calls += 1
        self.proxy_enable = snapshot.proxy_enable
        self.proxy_server = snapshot.proxy_server
        self.proxy_override = snapshot.proxy_override
        self.auto_config_url = snapshot.auto_config_url
        return True, "Restored"

    def flush_dns_cache(self) -> Tuple[bool, str]:
        self.flush_calls += 1
        return True, "Flushed"

    def is_service_running(self, service_name: str) -> bool:
        return bool(self.services.get(service_name, False))

    def stop_service(self, service_name: str) -> bool:
        self.services[service_name] = False
        return True

    def start_service(self, service_name: str) -> bool:
        self.services[service_name] = True
        return True

    def activate_gaming_power_plan(self) -> Tuple[bool, str]:
        self.power_plan_guid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
        return True, "HighPerf"

    def restore_power_plan(self, guid: Optional[str]) -> Tuple[bool, str]:
        self.power_plan_guid = guid
        return True, "Restored"

    def set_windows_game_mode(self, enabled: Optional[int]) -> Tuple[bool, str]:
        self.auto_game_mode = enabled
        return True, "OK"

    def apply_mmcss_gaming_priority(self) -> Tuple[bool, str]:
        self.mmcss_throttling = 0xFFFFFFFF
        self.mmcss_responsiveness = 10
        return True, "OK"

    def restore_mmcss_priority(self, t: Optional[int], r: Optional[int]) -> Tuple[bool, str]:
        self.mmcss_throttling = t
        self.mmcss_responsiveness = r
        return True, "OK"

    def read_live_proxy_status(self) -> Tuple[bool, str]:
        if self.proxy_enable and int(self.proxy_enable) != 0:
            return False, f"Proxy aktiv ({self.proxy_server})"
        return True, "Direktverbindung frei."


class _FakeLiveOps:
    """Deterministic fake for WindowsLiveOpsProtocol (simulates real Windows 11 services/MTU/DNS)."""

    def __init__(
        self,
        running_wg: Optional[List[str]] = None,
        app_tor_running: bool = False,
        adapter_name: str = "Ethernet",
        dns_ipv4: Optional[List[str]] = None,
        dns_ipv6: Optional[List[str]] = None,
        dns_was_dhcp_v4: bool = False,
        dns_was_dhcp_v6: bool = True,
        mtu_ipv4: int = 1500,
        optimal_mtu: int = 1460,
        stubborn_wg: bool = False,
    ) -> None:
        self.running_wg: List[str] = list(running_wg if running_wg is not None else [])
        self.app_tor_running = app_tor_running
        self.adapter_name = adapter_name
        self.dns_ipv4: List[str] = list(dns_ipv4 if dns_ipv4 is not None else ["127.0.0.1"])
        self.dns_ipv6: List[str] = list(dns_ipv6 if dns_ipv6 is not None else [])
        self.dns_was_dhcp_v4 = dns_was_dhcp_v4
        self.dns_was_dhcp_v6 = dns_was_dhcp_v6
        self.mtu_ipv4 = mtu_ipv4
        self.optimal_mtu = optimal_mtu
        self.stubborn_wg = stubborn_wg
        self.stop_wg_calls: List[str] = []
        self.start_wg_calls: List[str] = []
        self.mtu_set_calls: List[Tuple[str, int]] = []
        self.dns_reset_calls: List[str] = []
        self.dns_restore_calls: List[Tuple[str, List[str], List[str], bool, bool]] = []
        self.tor_kill_calls = 0

    def list_running_wireguard_services(self) -> List[str]:
        return list(self.running_wg)

    def stop_wireguard_tunnel_windows(self, tunnel_name: str) -> Tuple[bool, str]:
        self.stop_wg_calls.append(tunnel_name)
        if not self.stubborn_wg:
            self.running_wg = [t for t in self.running_wg if t.lower() != tunnel_name.lower()]
            return True, f"Stopped {tunnel_name}"
        return False, "Access denied"

    def start_wireguard_tunnel_windows(self, tunnel_name: str) -> Tuple[bool, str]:
        self.start_wg_calls.append(tunnel_name)
        if tunnel_name not in self.running_wg:
            self.running_wg.append(tunnel_name)
        return True, f"Started {tunnel_name}"

    def is_app_tor_running(self) -> bool:
        return self.app_tor_running

    def stop_app_tor_processes(self) -> int:
        self.tor_kill_calls += 1
        if self.app_tor_running:
            self.app_tor_running = False
            return 1
        return 0

    def detect_active_physical_adapter(self) -> str:
        return self.adapter_name

    def capture_adapter_dns_and_mtu(self, adapter_name: str) -> Any:
        from modules.conflict_guard.win_live_ops import AdapterNetworkSnapshot

        return AdapterNetworkSnapshot(
            adapter_name=adapter_name or self.adapter_name,
            dns_ipv4=list(self.dns_ipv4),
            dns_ipv6=list(self.dns_ipv6),
            dns_was_dhcp_v4=self.dns_was_dhcp_v4,
            dns_was_dhcp_v6=self.dns_was_dhcp_v6,
            mtu_ipv4=self.mtu_ipv4,
        )

    def reset_adapter_dns_to_dhcp(self, adapter_name: str) -> Tuple[bool, str]:
        self.dns_reset_calls.append(adapter_name)
        self.dns_ipv4 = ["192.168.178.1"]
        self.dns_ipv6 = []
        return True, "DHCP"

    def restore_adapter_dns(
        self,
        adapter_name: str,
        dns_ipv4: Any,
        dns_ipv6: Any,
        was_dhcp_v4: bool,
        was_dhcp_v6: bool,
    ) -> Tuple[bool, str]:
        self.dns_restore_calls.append(
            (adapter_name, list(dns_ipv4), list(dns_ipv6), was_dhcp_v4, was_dhcp_v6)
        )
        self.dns_ipv4 = list(dns_ipv4) if not was_dhcp_v4 else ["192.168.178.1"]
        self.dns_ipv6 = list(dns_ipv6) if not was_dhcp_v6 else []
        return True, "Restored"

    def probe_optimal_gaming_mtu(self, adapter_name: str) -> int:
        return self.optimal_mtu

    def set_adapter_mtu_live(self, adapter_name: str, mtu: int) -> Tuple[bool, str]:
        self.mtu_set_calls.append((adapter_name, int(mtu)))
        self.mtu_ipv4 = int(mtu)
        return True, f"MTU={mtu}"

    def read_adapter_dns_servers(self, adapter_name: str) -> List[str]:
        return list(self.dns_ipv4) + list(self.dns_ipv6)

    def read_adapter_mtu_ipv4(self, adapter_name: str) -> int:
        return self.mtu_ipv4


# ----------------------------------------------------------------------
# Test Cases covering Rules A, B, C, D, 1-Click Auto-Fix & plain-language UI
# ----------------------------------------------------------------------


class TestConflictGuardRules(unittest.TestCase):
    def test_rule_a_and_d_safe_order_gaming_on_and_off(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = _FakeNetMaxEngine(tunnel_running=True, eh_running=True, eh_ks_armed=True, eh_stale_lb=True)
            onion = _FakeOnionController(active=True)
            backend = _FakeBackend(proxy_enable=1, proxy_server="socks=127.0.0.1:9060")
            live_ops = _FakeLiveOps(
                running_wg=["ProtonNL"],
                app_tor_running=True,
                dns_ipv4=["9.9.9.9", "149.112.112.112"],
                dns_was_dhcp_v4=False,
                mtu_ipv4=1500,
                optimal_mtu=1460,
            )

            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=backend,
                live_ops=live_ops,
                onion_provider=lambda: onion,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 15,
            )

            # Rule A: Gaming-Modus ON (3-step real Windows 1-Click Auto-Fix)
            ok, view = guard.enable_gaming_mode(keep_vpn=False)
            self.assertTrue(ok)
            self.assertEqual(view.state, GuardState.ACTIVE_READY)
            self.assertIn("100 % frei", view.headline)
            self.assertIn("MTU 1460", view.headline)
            self.assertIn("15 ms", view.headline)
            self.assertIn("Spiel-Launcher", view.sub_hint)

            # Verify snapshot saved to gaming_snapshot.json
            self.assertTrue((Path(tmp) / "gaming_snapshot.json").is_file())

            # Verify CRITICAL safe order: Watchdog=False & Kill-Switch=False BEFORE WireGuard stopped!
            self.assertEqual(eng.call_order[0], "wg_stop:ProtonNL:wd=False:ks=False")
            self.assertEqual(onion.stop_calls, 1)
            self.assertEqual(live_ops.tor_kill_calls, 1)
            self.assertEqual(live_ops.running_wg, [])
            self.assertEqual(live_ops.mtu_ipv4, 1460)
            self.assertEqual(live_ops.dns_ipv4, ["192.168.178.1"])
            self.assertFalse(eng.event_horizon.is_running)
            self.assertFalse(eng.tunnel.is_running)
            self.assertEqual(backend.proxy_enable, 0)
            self.assertGreaterEqual(backend.flush_calls, 1)
            self.assertFalse(eng.event_horizon.recovery.has_stale_loopback)

            # Rule D: Gaming-Modus OFF -> 5-step reverse restore (MTU -> DNS -> Services -> WG -> WD/EH)
            ok_off, headline_off = guard.disable_gaming_mode(for_shutdown=False)
            self.assertTrue(ok_off)
            self.assertEqual(guard.get_status().state, GuardState.OFF)
            self.assertIn("normalen Schutz-Einstellungen sind wieder aktiv", headline_off)
            self.assertTrue(eng.tunnel.is_running)
            self.assertTrue(eng.config.get("watchdog_enabled"))
            self.assertTrue(eng.event_horizon.is_running)
            self.assertEqual(live_ops.mtu_ipv4, 1500)
            self.assertEqual(live_ops.dns_ipv4, ["9.9.9.9", "149.112.112.112"])
            self.assertEqual(eng.call_order[1:], ["wg_start:ProtonNL", "eh_start_tx"])
            # Dead Tor proxy (9060) must NOT be restored since Tor stays safely OFF
            self.assertEqual(backend.proxy_enable, 0)
            self.assertEqual(backend.power_plan_guid, "381b4222-f694-41f0-9685-ff5bb260df2e")
            self.assertTrue(backend.services["wuauserv"])
            self.assertFalse(backend.services["DoSvc"])
            self.assertTrue(backend.services["bits"])

    def test_autofix_stops_external_wireguard_service_not_in_app_config(self) -> None:
        """
        Real bug from netmax_wg.log: wg-NL-FREE-92 runs as a Windows service even if
        another tunnel is selected in config. 1-Click Auto-Fix must stop ALL running
        WireGuardTunnel$* services and restore them on Gaming-Modus OFF.
        """
        with tempfile.TemporaryDirectory() as tmp:
            eng = _FakeNetMaxEngine(tunnel_running=False, eh_running=False)
            live_ops = _FakeLiveOps(
                running_wg=["wg-NL-FREE-92"],
                dns_ipv4=["127.0.0.1"],
                dns_was_dhcp_v4=False,
                mtu_ipv4=1500,
                optimal_mtu=1460,
            )
            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=_FakeBackend(),
                live_ops=live_ops,
                onion_provider=lambda: None,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 21,
            )

            ok, view = guard.enable_gaming_mode(keep_vpn=False)
            self.assertTrue(ok)
            self.assertEqual(view.state, GuardState.ACTIVE_READY)
            self.assertIn("wg-NL-FREE-92", live_ops.stop_wg_calls)
            self.assertEqual(live_ops.running_wg, [])
            self.assertEqual(live_ops.mtu_ipv4, 1460)

            guard.disable_gaming_mode(for_shutdown=False)
            self.assertIn("wg-NL-FREE-92", live_ops.start_wg_calls)
            self.assertEqual(live_ops.mtu_ipv4, 1500)

    def test_never_fakes_green_when_windows_blocker_remains_and_autofix_resolves(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = _FakeNetMaxEngine(tunnel_running=False, eh_running=False)
            live_ops = _FakeLiveOps(
                running_wg=["wg-NL-FREE-92"],
                stubborn_wg=True,  # refuses to stop on initial attempt
                mtu_ipv4=1500,
                optimal_mtu=1460,
            )
            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=_FakeBackend(),
                live_ops=live_ops,
                onion_provider=lambda: None,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 22,
            )

            _ok, view = guard.enable_gaming_mode(keep_vpn=False)
            # Must NEVER show fake Green while wg-NL-FREE-92 is still running!
            self.assertEqual(view.state, GuardState.ACTIVE_BLOCKED)
            self.assertTrue(view.can_auto_fix)
            self.assertIn("wg-NL-FREE-92", view.headline)

            # Now simulate blocker becomes stoppable and user clicks "Jetzt automatisch beheben"
            live_ops.stubborn_wg = False
            fixed_ok, fixed_view = guard.auto_fix_blockers()
            self.assertTrue(fixed_ok)
            self.assertEqual(fixed_view.state, GuardState.ACTIVE_READY)
            self.assertFalse(fixed_view.can_auto_fix)
            self.assertIn("100 % frei", fixed_view.headline)

    def test_rule_a_respects_keep_vpn_option(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = _FakeNetMaxEngine(tunnel_running=True, eh_running=False)
            backend = _FakeBackend()
            live_ops = _FakeLiveOps(running_wg=["ProtonNL"], mtu_ipv4=1500, optimal_mtu=1500)
            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=backend,
                live_ops=live_ops,
                onion_provider=lambda: None,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 20,
            )
            ok, view = guard.enable_gaming_mode(keep_vpn=True)
            self.assertTrue(ok)
            # Honest verification: when VPN stays ON by user choice, warn rather than faking "VPN aus"
            self.assertEqual(view.state, GuardState.ACTIVE_WARNING)
            # VPN must remain running when keep_vpn=True
            self.assertTrue(eng.tunnel.is_running)
            self.assertEqual(eng.call_order, [])
            self.assertEqual(live_ops.stop_wg_calls, [])

    def test_rule_b_tor_started_during_gaming_ends_gaming_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            eng = _FakeNetMaxEngine(tunnel_running=False, eh_running=False)
            onion = _FakeOnionController(active=False)
            backend = _FakeBackend()
            live_ops = _FakeLiveOps(running_wg=[], mtu_ipv4=1500, optimal_mtu=1500)
            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=backend,
                live_ops=live_ops,
                onion_provider=lambda: onion,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 11,
            )
            guard.enable_gaming_mode()
            self.assertTrue(guard.is_gaming_active())

            # Simulate user turning Tor ON in the Onion tab
            onion._state = _FakeOnionState.ACTIVE
            backend.proxy_enable = 1
            backend.proxy_server = "socks=127.0.0.1:9062"

            guard.run_monitor_tick()

            self.assertFalse(guard.is_gaming_active())
            self.assertIn("Onion-Routing gestartet wurde", guard.get_status().headline)
            # Crucial: must NOT overwrite Tor's new proxy while exiting Gaming-Modus!
            self.assertEqual(backend.proxy_enable, 1)
            self.assertEqual(backend.proxy_server, "socks=127.0.0.1:9062")

    def test_rule_c_heals_hanging_tor_proxy_and_dead_dns_and_killswitch_and_port53(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # 1. Hanging Tor proxy (127.0.0.1:9060) while Tor is OFF and port is dead
            eng = _FakeNetMaxEngine(tunnel_running=False, eh_running=False, eh_stale_lb=True)
            onion = _FakeOnionController(active=False, has_proxy_backup=False)
            backend = _FakeBackend(proxy_enable=1, proxy_server="socks=127.0.0.1:9060")
            guard = ConflictGuardEngine(
                engine=eng,
                config=eng.config,
                data_dir=Path(tmp),
                backend=backend,
                live_ops=_FakeLiveOps(),
                onion_provider=lambda: onion,
                port_probe_fn=lambda _h, _p: False,  # port 9060 dead
            )
            heals = guard.run_monitor_tick()
            codes = {h.code for h in heals}
            self.assertIn("HANGING_PROXY_HEALED", codes)
            self.assertIn("DEAD_LOOPBACK_DNS_HEALED", codes)
            self.assertEqual(backend.proxy_enable, 0)
            self.assertFalse(eng.event_horizon.recovery.has_stale_loopback)

            # 2. Kill-Switch misfire after intentional user VPN stop
            eng2 = _FakeNetMaxEngine(tunnel_running=False, eh_running=True, eh_mode="kill_switch", eh_ks_armed=True)
            eng2.intent_watchdog.mark_manually_stopped("ProtonNL")
            guard2 = ConflictGuardEngine(
                engine=eng2,
                config=eng2.config,
                data_dir=Path(tmp) / "g2",
                backend=_FakeBackend(),
                live_ops=_FakeLiveOps(),
                onion_provider=lambda: None,
            )
            heals2 = guard2.run_monitor_tick()
            self.assertIn("KILLSWITCH_DISARMED", {h.code for h in heals2})
            self.assertFalse(eng2.event_horizon.kill_switch_armed)
            self.assertEqual(eng2.event_horizon.mode_str, "scientific")

            # 3. Port-53 block conflict ("WFP-PORT53-BLOCK")
            eng3 = _FakeNetMaxEngine(
                tunnel_running=True,
                eh_running=True,
                eh_last_err="WFP-PORT53-BLOCK: Port 53 blocked by WireGuard Kill-Switch",
            )
            guard3 = ConflictGuardEngine(
                engine=eng3,
                config=eng3.config,
                data_dir=Path(tmp) / "g3",
                backend=_FakeBackend(),
                live_ops=_FakeLiveOps(),
                onion_provider=lambda: None,
            )
            heals3 = guard3.run_monitor_tick()
            self.assertIn("PORT53_CONFLICT_HEALED", {h.code for h in heals3})
            self.assertFalse(eng3.event_horizon.is_running)

    def test_no_forbidden_jargon_in_ui_bar_source(self) -> None:
        ui_src = (SUITE_DIR / "modules" / "conflict_guard" / "ui_bar.py").read_text(encoding="utf-8").lower()
        for forbidden in ("wfp-filter", "loopback-deadlock", "deterministisch", "qubo", "fail-closed"):
            self.assertNotIn(forbidden, ui_src)

    def test_plugin_entry_hooks_never_raise_when_uninitialized(self) -> None:
        notify_conflict_guard_action("wg_start")
        shutdown_conflict_guard_safe()


if __name__ == "__main__":
    unittest.main()
