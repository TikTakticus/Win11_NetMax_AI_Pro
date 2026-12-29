# SPDX-License-Identifier: MIT
"""Unit tests for the strictly isolated Gaming-Modus plugin module."""
from __future__ import annotations

import sys
import tempfile
import threading
import unittest
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Tuple

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from modules.gaming_mode.gaming_engine import GamingModeController, GamingState
from modules.gaming_mode.plugin_entry import shutdown_gaming_mode_safe
from modules.gaming_mode.readiness_check import run_gaming_readiness_check
from modules.gaming_mode.snapshot_manager import (
    GamingModeSnapshot,
    parse_winhttp_proxy_output,
)


class _FakeGamingBackend:
    """In-memory Windows system backend recording every mutation and restore."""

    def __init__(
        self,
        proxy_enable: Optional[int] = 1,
        proxy_server: Optional[str] = "127.0.0.1:8888",
        proxy_override: Optional[str] = "<local>",
        auto_config_url: Optional[str] = "http://corp.local/proxy.pac",
        winhttp_direct: bool = False,
        winhttp_server: Optional[str] = "proxy.corp:8080",
        power_plan_guid: str = "381b4222-f694-41f0-9685-ff5bb260df2e",
        auto_game_mode: Optional[int] = 0,
        mmcss_throttling: Optional[int] = 10,
        mmcss_responsiveness: Optional[int] = 20,
        services: Optional[Dict[str, bool]] = None,
    ) -> None:
        self.proxy_enable = proxy_enable
        self.proxy_server = proxy_server
        self.proxy_override = proxy_override
        self.auto_config_url = auto_config_url
        self.winhttp_direct = winhttp_direct
        self.winhttp_server = winhttp_server
        self.winhttp_bypass: Optional[str] = "<local>" if not winhttp_direct else None
        self.power_plan_guid: Optional[str] = power_plan_guid
        self.auto_game_mode = auto_game_mode
        self.mmcss_throttling = mmcss_throttling
        self.mmcss_responsiveness = mmcss_responsiveness
        self.services: Dict[str, bool] = (
            dict(services)
            if services is not None
            else {"wuauserv": True, "DoSvc": False, "bits": True}
        )
        self.flush_calls = 0
        self.started_services: List[str] = []
        self.stopped_services: List[str] = []

    def capture_system_state(self) -> GamingModeSnapshot:
        return GamingModeSnapshot(
            created_at_epoch=1700000000.0,
            owner_pid=4242,
            proxy_enable=self.proxy_enable,
            proxy_server=self.proxy_server,
            proxy_override=self.proxy_override,
            auto_config_url=self.auto_config_url,
            winhttp_was_direct=self.winhttp_direct,
            winhttp_proxy_server=self.winhttp_server,
            winhttp_bypass_list=self.winhttp_bypass,
            power_plan_guid=self.power_plan_guid,
            auto_game_mode_enabled=self.auto_game_mode,
            network_throttling_index=self.mmcss_throttling,
            system_responsiveness=self.mmcss_responsiveness,
        )

    def disable_proxies_direct(self, snapshot: GamingModeSnapshot) -> Tuple[bool, str]:
        self.proxy_enable = 0
        self.auto_config_url = None
        self.winhttp_direct = True
        self.winhttp_server = None
        return True, "Direktverbindung aktiv."

    def restore_proxies(self, snapshot: GamingModeSnapshot) -> Tuple[bool, str]:
        self.proxy_enable = snapshot.proxy_enable
        self.proxy_server = snapshot.proxy_server
        self.proxy_override = snapshot.proxy_override
        self.auto_config_url = snapshot.auto_config_url
        self.winhttp_direct = snapshot.winhttp_was_direct
        self.winhttp_server = snapshot.winhttp_proxy_server
        self.winhttp_bypass = snapshot.winhttp_bypass_list
        return True, "Proxy wiederhergestellt."

    def flush_dns_cache(self) -> Tuple[bool, str]:
        self.flush_calls += 1
        return True, "DNS-Cache geleert."

    def is_service_running(self, service_name: str) -> bool:
        return bool(self.services.get(service_name, False))

    def stop_service(self, service_name: str) -> bool:
        self.services[service_name] = False
        self.stopped_services.append(service_name)
        return True

    def start_service(self, service_name: str) -> bool:
        self.services[service_name] = True
        self.started_services.append(service_name)
        return True

    def activate_gaming_power_plan(self) -> Tuple[bool, str]:
        self.power_plan_guid = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
        return True, "Höchstleistung aktiv."

    def restore_power_plan(self, guid: Optional[str]) -> Tuple[bool, str]:
        self.power_plan_guid = guid
        return True, "Energieplan wiederhergestellt."

    def set_windows_game_mode(self, enabled: Optional[int]) -> Tuple[bool, str]:
        self.auto_game_mode = enabled
        return True, f"GameMode={enabled}"

    def apply_mmcss_gaming_priority(self) -> Tuple[bool, str]:
        self.mmcss_throttling = 0xFFFFFFFF
        self.mmcss_responsiveness = 10
        return True, "MMCSS aktiv."

    def restore_mmcss_priority(
        self,
        throttling_index: Optional[int],
        system_responsiveness: Optional[int],
    ) -> Tuple[bool, str]:
        self.mmcss_throttling = throttling_index
        self.mmcss_responsiveness = system_responsiveness
        return True, "MMCSS wiederhergestellt."

    def read_live_proxy_status(self) -> Tuple[bool, str]:
        if self.proxy_enable and int(self.proxy_enable) != 0:
            return False, f"Proxy aktiv ({self.proxy_server})"
        if self.auto_config_url:
            return False, f"PAC aktiv ({self.auto_config_url})"
        if not self.winhttp_direct:
            return False, f"WinHTTP-Proxy aktiv ({self.winhttp_server})"
        return True, "Direktverbindung frei."


class _FakeOnionState(Enum):
    OFF = "OFF"
    ACTIVE = "ACTIVE"


@dataclass
class _FakeOnionSnap:
    state: _FakeOnionState
    system_proxy_enabled: bool = True


class _FakeOnionController:
    def __init__(self, active: bool = True) -> None:
        self._state = _FakeOnionState.ACTIVE if active else _FakeOnionState.OFF
        self.stop_calls = 0
        self.start_calls: List[bool] = []
        self.start_event = threading.Event()

    def get_status(self) -> _FakeOnionSnap:
        return _FakeOnionSnap(state=self._state, system_proxy_enabled=True)

    def stop(self) -> Tuple[bool, str]:
        self.stop_calls += 1
        self._state = _FakeOnionState.OFF
        return True, "Stopped"

    def start(self, enable_system_proxy: bool = True) -> Tuple[bool, str]:
        self.start_calls.append(enable_system_proxy)
        self._state = _FakeOnionState.ACTIVE
        self.start_event.set()
        return True, "Started"


class TestWinHttpParser(unittest.TestCase):
    def test_german_and_english_direct_access(self) -> None:
        self.assertEqual(
            parse_winhttp_proxy_output("Aktuelle WinHTTP-Proxyeinstellungen:\n\n    Direkter Zugriff (kein Proxyserver).\n"),
            (True, None, None),
        )
        self.assertEqual(
            parse_winhttp_proxy_output("Current WinHTTP proxy settings:\n\n    Direct access (no proxy server).\n"),
            (True, None, None),
        )

    def test_active_winhttp_proxy_parsed(self) -> None:
        sample = (
            "Aktuelle WinHTTP-Proxyeinstellungen:\n\n"
            "    Proxyserver:  127.0.0.1:8080\n"
            "    Umgehungsliste:  localhost;127.0.0.1;<local>\n"
        )
        self.assertEqual(
            parse_winhttp_proxy_output(sample),
            (False, "127.0.0.1:8080", "localhost;127.0.0.1;<local>"),
        )


class TestGamingModeLifecycleAndRollback(unittest.TestCase):
    def test_default_off_and_full_on_off_exact_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = _FakeGamingBackend()
            ctrl = GamingModeController(
                data_dir=Path(tmp),
                backend=backend,
                onion_controller_provider=lambda: None,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 14,
            )

            # Default must be strictly OFF
            self.assertEqual(ctrl.get_status().state, GamingState.OFF)
            self.assertFalse(ctrl.store.exists())

            # Enable Gaming-Modus
            ok, view = ctrl.enable()
            self.assertTrue(ok)
            self.assertEqual(view.state, GamingState.ACTIVE_READY)
            self.assertIn("Leitung frei & bereit für Spiele-Start", view.headline)
            self.assertIn("14 ms", view.headline)
            self.assertTrue(ctrl.store.exists())
            self.assertEqual(backend.proxy_enable, 0)
            self.assertIsNone(backend.auto_config_url)
            self.assertTrue(backend.winhttp_direct)
            self.assertEqual(backend.flush_calls, 1)
            self.assertEqual(backend.auto_game_mode, 1)
            self.assertEqual(backend.power_plan_guid, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
            self.assertEqual(backend.mmcss_throttling, 0xFFFFFFFF)
            # Only running services (wuauserv, bits) were stopped; DoSvc was already stopped
            self.assertEqual(set(backend.stopped_services), {"wuauserv", "bits"})

            # Disable Gaming-Modus -> 1:1 exact restore
            ok_off, msg_off = ctrl.disable(for_shutdown=False)
            self.assertTrue(ok_off)
            self.assertIn("Normalbetrieb wiederhergestellt", msg_off)
            self.assertEqual(ctrl.get_status().state, GamingState.OFF)
            self.assertFalse(ctrl.store.exists())
            self.assertEqual(backend.proxy_enable, 1)
            self.assertEqual(backend.proxy_server, "127.0.0.1:8888")
            self.assertEqual(backend.auto_config_url, "http://corp.local/proxy.pac")
            self.assertFalse(backend.winhttp_direct)
            self.assertEqual(backend.winhttp_server, "proxy.corp:8080")
            self.assertEqual(backend.power_plan_guid, "381b4222-f694-41f0-9685-ff5bb260df2e")
            self.assertEqual(backend.auto_game_mode, 0)
            self.assertEqual(backend.mmcss_throttling, 10)
            self.assertEqual(backend.mmcss_responsiveness, 20)
            # ONLY wuauserv and bits restarted; DoSvc stays False
            self.assertEqual(set(backend.started_services), {"wuauserv", "bits"})
            self.assertFalse(backend.services["DoSvc"])

    def test_pauses_and_resumes_onion_routing_without_modifying_onion_code(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = _FakeGamingBackend(proxy_enable=0, proxy_server=None, auto_config_url=None, winhttp_direct=True)
            fake_onion = _FakeOnionController(active=True)
            ctrl = GamingModeController(
                data_dir=Path(tmp),
                backend=backend,
                onion_controller_provider=lambda: fake_onion,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 18,
            )

            ok, view = ctrl.enable()
            self.assertTrue(ok)
            self.assertEqual(view.state, GamingState.ACTIVE_READY)
            self.assertEqual(fake_onion.stop_calls, 1)

            # Normal OFF resumes Onion-Routing asynchronously
            ctrl.disable(for_shutdown=False)
            self.assertTrue(fake_onion.start_event.wait(timeout=2.0))
            self.assertEqual(fake_onion.start_calls, [True])

    def test_crash_recovery_restores_state_without_restarting_onion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backend = _FakeGamingBackend(power_plan_guid="381b4222-f694-41f0-9685-ff5bb260df2e")
            fake_onion = _FakeOnionController(active=True)
            ctrl1 = GamingModeController(
                data_dir=Path(tmp),
                backend=backend,
                onion_controller_provider=lambda: fake_onion,
                vpn_detector_fn=lambda: [],
                dns_probe_fn=lambda: (True, "DNS OK"),
                latency_probe_fn=lambda: 12,
            )
            ctrl1.enable()
            self.assertTrue(ctrl1.store.exists())

            # Simulate unexpected crash: create brand-new controller pointing to same data_dir
            ctrl2 = GamingModeController(
                data_dir=Path(tmp),
                backend=backend,
                onion_controller_provider=lambda: fake_onion,
            )
            recovered, _msg = ctrl2.recover_from_previous_crash_if_needed()
            self.assertTrue(recovered)
            self.assertFalse(ctrl2.store.exists())
            self.assertEqual(backend.power_plan_guid, "381b4222-f694-41f0-9685-ff5bb260df2e")
            self.assertEqual(backend.proxy_enable, 1)
            # On crash recovery / shutdown, Onion-Routing must NOT be restarted
            self.assertEqual(fake_onion.start_calls, [])


class TestReadinessCheckSemantics(unittest.TestCase):
    def test_yellow_warning_when_external_vpn_detected(self) -> None:
        backend = _FakeGamingBackend(
            proxy_enable=0,
            auto_config_url=None,
            winhttp_direct=True,
            services={"wuauserv": False, "DoSvc": False, "bits": False},
        )
        rep = run_gaming_readiness_check(
            backend=backend,
            is_onion_active_fn=lambda: False,
            vpn_detector_fn=lambda: ["ProtonVPN"],
            dns_probe_fn=lambda: (True, "DNS OK"),
            latency_probe_fn=lambda: 22,
        )
        self.assertEqual(rep.level, "yellow")
        self.assertIn("ProtonVPN", rep.headline)
        self.assertEqual(rep.ping_ms, 22)

    def test_red_blocker_when_proxy_or_dns_fails(self) -> None:
        backend = _FakeGamingBackend(
            proxy_enable=1,
            proxy_server="127.0.0.1:9060",
            winhttp_direct=True,
            services={"wuauserv": False, "DoSvc": False, "bits": False},
        )
        rep = run_gaming_readiness_check(
            backend=backend,
            is_onion_active_fn=lambda: False,
            vpn_detector_fn=lambda: [],
            dns_probe_fn=lambda: (False, "DNS-Auflösung fehlgeschlagen"),
            latency_probe_fn=lambda: None,
        )
        self.assertEqual(rep.level, "red")
        self.assertFalse(rep.direct_ok)
        self.assertFalse(rep.dns_ok)

    def test_shutdown_hook_is_idempotent(self) -> None:
        shutdown_gaming_mode_safe()
        shutdown_gaming_mode_safe()


if __name__ == "__main__":
    unittest.main()
