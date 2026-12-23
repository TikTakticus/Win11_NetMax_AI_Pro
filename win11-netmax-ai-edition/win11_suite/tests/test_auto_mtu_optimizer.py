#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Deterministische Unit- & Integrationstests fuer die zyklische Zero-Downtime
Auto-MTU-Optimierung (auto_mtu_optimizer.py + NetMaxEngine Live-MTU-Integration).
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
SUITE_DIR = TESTS_DIR.parent
for _p in (str(SUITE_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import auto_mtu_optimizer as amo  # noqa: E402
from test_netmax_core import _install_headless_stubs_if_needed  # noqa: E402

_install_headless_stubs_if_needed()
import netmax_wireguard_app as app  # noqa: E402


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.t = start

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


class TestUnderlayPmtudAndOverheadMath(unittest.TestCase):
    def test_overhead_ipv4_60b_vs_ipv6_dual_stack_80b_and_bounds(self) -> None:
        mtu_v4, oh_v4 = amo.compute_optimal_wg_mtu(1500, ipv6_outer=False, dual_stack_inside=False, min_mtu=1280, max_mtu=1440)
        self.assertEqual((mtu_v4, oh_v4), (1440, 60))

        mtu_ds, oh_ds = amo.compute_optimal_wg_mtu(1500, ipv6_outer=False, dual_stack_inside=True, min_mtu=1280, max_mtu=1440)
        self.assertEqual((mtu_ds, oh_ds), (1420, 80))

        mtu_v6, oh_v6 = amo.compute_optimal_wg_mtu(1492, ipv6_outer=True, dual_stack_inside=False, min_mtu=1280, max_mtu=1440)
        self.assertEqual((mtu_v6, oh_v6), (1412, 80))

        # Clamping auf konfigurierte Grenzen [1280..1420]
        mtu_clamped_hi, _ = amo.compute_optimal_wg_mtu(1500, ipv6_outer=False, dual_stack_inside=False, min_mtu=1280, max_mtu=1420)
        self.assertEqual(mtu_clamped_hi, 1420)
        mtu_clamped_lo, _ = amo.compute_optimal_wg_mtu(1300, ipv6_outer=True, dual_stack_inside=True, min_mtu=1280, max_mtu=1420)
        self.assertEqual(mtu_clamped_lo, 1280)

    def test_endpoint_underlay_probe_preferred_and_handles_icmp_blocked_fallback(self) -> None:
        # Fall 1: Endpoint antwortet direkt ueber /32-Underlay-Route mit 1492 B (PPPoE -> 1464 Payload)
        def probe_ep(host: str, payload: int, _src: str) -> bool:
            if host == "203.0.113.10":
                return payload <= 1464
            return False

        res = amo.measure_underlay_pmtu(
            endpoint_host="203.0.113.10",
            probe_df_fn=probe_ep,
            fallback_hosts=("1.1.1.1",),
            ipv6_outer=False,
            dual_stack_inside=True,
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertTrue(res.reachable)
        self.assertFalse(res.used_fallback)
        self.assertFalse(res.inconclusive_in_tunnel)
        self.assertEqual(res.physical_pmtu, 1492)
        self.assertEqual(res.optimal_mtu, 1412)

        # Fall 2: Endpoint blockiert ICMP, Fallback 1.1.1.1 antwortet ueber physische Quelle mit 1500 B
        def probe_fb(host: str, payload: int, src: str) -> bool:
            if host == "203.0.113.10":
                return False
            if host == "1.1.1.1" and src == "192.168.178.20":
                return payload <= 1472
            return False

        res_fb = amo.measure_underlay_pmtu(
            endpoint_host="203.0.113.10",
            probe_df_fn=probe_fb,
            fallback_hosts=("1.1.1.1", "9.9.9.9"),
            physical_source_ip="192.168.178.20",
            ipv6_outer=False,
            dual_stack_inside=True,
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertTrue(res_fb.reachable)
        self.assertTrue(res_fb.used_fallback)
        self.assertFalse(res_fb.inconclusive_in_tunnel)
        self.assertEqual(res_fb.physical_pmtu, 1500)
        self.assertEqual(res_fb.optimal_mtu, 1420)

    def test_fallback_truncated_by_active_tunnel_aborts_as_inconclusive(self) -> None:
        # Wenn Endpoint ICMP blockiert und der Fallback 1.1.1.1 bei 1360 B (aktive Tunnel-MTU) abschneidet,
        # darf der Overhead NICHT ein zweites Mal abgezogen werden -> sauberer Abbruch ohne Aenderung!
        def probe_in_tunnel(host: str, payload: int, _src: str) -> bool:
            if host == "203.0.113.10":
                return False
            return payload <= (1360 - 28)

        res = amo.measure_underlay_pmtu(
            endpoint_host="203.0.113.10",
            probe_df_fn=probe_in_tunnel,
            fallback_hosts=("1.1.1.1",),
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertTrue(res.reachable)
        self.assertTrue(res.inconclusive_in_tunnel)
        self.assertIsNone(res.optimal_mtu)

    def test_all_icmp_blocked_aborts_cleanly_without_change(self) -> None:
        res = amo.measure_underlay_pmtu(
            endpoint_host="203.0.113.10",
            probe_df_fn=lambda _h, _p, _s: False,
            fallback_hosts=("1.1.1.1", "9.9.9.9"),
        )
        self.assertFalse(res.reachable)
        self.assertIsNone(res.optimal_mtu)

    def test_parse_fallback_hosts_rejects_shell_metacharacters(self) -> None:
        parsed = amo.parse_fallback_hosts("1.1.1.1, 8.8.8.8; rm -rf /, -n, bad&host, dns.quad9.net, 9.9.9.9")
        self.assertEqual(parsed, ("1.1.1.1", "dns.quad9.net", "9.9.9.9"))


class TestAutoMtuStateMachineAndZeroDowntime(unittest.TestCase):
    def _build_harness(
        self,
        *,
        initial_mtu: int = 1360,
        underlay_pmtu: int = 1500,
        settings: amo.AutoMtuSettings | None = None,
        is_admin: bool = True,
        health_ok: bool = True,
        conf_path: Path | None = None,
        has_ipv6_inside: bool = True,
        is_unmanaged: bool = False,
    ):
        clock = _FakeClock(1000.0)
        state = {
            "live_mtu": initial_mtu,
            "underlay_pmtu": underlay_pmtu,
            "settings": settings or amo.AutoMtuSettings(enabled=True, dry_run=False, hysteresis_bytes=8, confirm_count=2, cooldown_min=15),
            "is_admin": is_admin,
            "health_ok": health_ok,
            "fingerprint": "Ethernet|192.168.178.20|192.168.178.1",
            "applied_calls": [],
            "persisted_calls": [],
            "logs": [],
        }

        def get_tunnel():
            return {
                "name": "wg_home",
                "live_mtu": state["live_mtu"],
                "conf_mtu": state["live_mtu"],
                "conf_path": conf_path,
                "is_dpapi": conf_path is None,
                "endpoint_host": "203.0.113.5",
                "endpoint_is_ipv6": False,
                "has_ipv6_inside": has_ipv6_inside,
                "ping_target": "1.1.1.1",
                "is_unmanaged": is_unmanaged,
            }

        def probe_df(host: str, payload: int, _src: str) -> bool:
            if host != "203.0.113.5":
                return False
            return (payload + 28) <= state["underlay_pmtu"]

        def apply_live(tunnel_name: str, mtu: int, include_v6: bool):
            state["applied_calls"].append((tunnel_name, mtu, include_v6))
            state["live_mtu"] = mtu
            return True, f"Live-MTU={mtu}"

        def persist_mtu(tctx, mtu: int):
            state["persisted_calls"].append(mtu)
            if conf_path is not None:
                return amo.update_wg_conf_mtu_silent(conf_path, mtu)
            return True, "config-only"

        def health_check(_tname: str, _target: str):
            return (True, "Tunnel-Ping OK (12 ms)") if state["health_ok"] else (False, "Timeout")

        svc = amo.AutoMtuOptimizerService(
            get_settings_fn=lambda: state["settings"],
            get_active_tunnel_fn=get_tunnel,
            get_network_context_fn=lambda: {
                "fingerprint": state["fingerprint"],
                "source_ip": "192.168.178.20",
                "adapter_name": "Ethernet",
                "gateway": "192.168.178.1",
            },
            probe_df_fn=probe_df,
            apply_live_mtu_fn=apply_live,
            persist_mtu_fn=persist_mtu,
            health_check_tunnel_fn=health_check,
            is_admin_fn=lambda: state["is_admin"],
            log_fn=lambda lvl, msg: state["logs"].append((lvl, msg)),
            monotonic_fn=clock,
            now_str_fn=lambda: "12:00:00",
        )
        return svc, state, clock

    def test_confirmation_then_zero_downtime_apply_silent_conf_and_cooldown(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            conf = Path(tmp) / "wg_home.conf"
            conf.write_text(
                "[Interface]\nPrivateKey = SUPERSECRETKEY=\nAddress = 10.0.0.2/32, fd00::2/128\nMTU = 1360\n\n"
                "[Peer]\nPublicKey = PUBKEY=\nEndpoint = 203.0.113.5:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n",
                encoding="utf-8",
            )
            svc, state, clock = self._build_harness(initial_mtu=1360, underlay_pmtu=1500, conf_path=conf)

            # 1. Messung: Bestaetigung 1/2 -> noch KEINE Live-Aenderung!
            e1 = svc.run_cycle(trigger="Zyklus")
            self.assertEqual(e1.status, amo.AutoMtuStatus.CONFIRMING.value)
            self.assertEqual(state["applied_calls"], [])
            self.assertEqual(state["live_mtu"], 1360)

            # 2. konsistente Messung: Bestaetigung 2/2 -> Live-Apply IPv4+IPv6 + stille .conf-Persistenz!
            clock.advance(25.0)
            e2 = svc.run_cycle(trigger="Bestätigung")
            self.assertEqual(e2.status, amo.AutoMtuStatus.APPLIED.value)
            self.assertEqual(e2.physical_pmtu, 1500)
            self.assertEqual(e2.target_mtu, 1420)
            self.assertEqual(e2.previous_mtu, 1360)
            self.assertEqual(state["applied_calls"], [("wg_home", 1420, True)])
            self.assertEqual(state["persisted_calls"], [1420])

            # Stille .conf-Aktualisierung hat Key erhalten, Backup erstellt und MTU auf 1420 geaendert
            updated_text = conf.read_text(encoding="utf-8")
            self.assertIn("MTU = 1420", updated_text)
            self.assertIn("PrivateKey = SUPERSECRETKEY=", updated_text)
            self.assertTrue(conf.with_name("wg_home.conf.bak").exists())

            # 3. Waehrend 15-Min-Cooldown wird neue (nicht-kritische) Aenderung verschoben
            state["underlay_pmtu"] = 1480  # Ziel 1400 vs 1420 (Delta 20 B), aber 1420+80=1500 > 1480 waere Frag!
            # Teste Cooldown fuer ERHOEHUNG (keine Fragmentierungsgefahr):
            state["live_mtu"] = 1380
            state["underlay_pmtu"] = 1500
            clock.advance(60.0)
            e3 = svc.run_cycle(trigger="Zyklus")
            self.assertEqual(e3.status, amo.AutoMtuStatus.COOLDOWN.value)
            self.assertEqual(len(state["applied_calls"]), 1)

    def test_hysteresis_skips_small_delta_but_hard_fragmentation_hazard_overrides(self) -> None:
        # Fall A: Kleine Verbesserung um 4 B (< 8 B Hysterese) -> ueberspringen
        svc, state, _clock = self._build_harness(initial_mtu=1416, underlay_pmtu=1500)
        e_skip = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e_skip.status, amo.AutoMtuStatus.SKIPPED_HYSTERESIS.value)
        self.assertEqual(state["applied_calls"], [])

        # Fall B: Physische PMTU schrumpft auf 1492 B (1416 + 80 = 1496 > 1492 -> Fragmentierungsgefahr, Delta nur 4 B!)
        # Trotz Delta < 8 B darf die Harte-Fragmentierungs-Ausnahme greifen!
        state["underlay_pmtu"] = 1492  # optimal = 1412, diff = 4 B < 8 B, aber 1416+80=1496 > 1492!
        e_c1 = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e_c1.status, amo.AutoMtuStatus.CONFIRMING.value)
        e_c2 = svc.run_cycle(trigger="Bestätigung")
        self.assertEqual(e_c2.status, amo.AutoMtuStatus.APPLIED.value)
        self.assertEqual(state["live_mtu"], 1412)

    def test_automatic_rollback_when_post_apply_tunnel_health_check_fails(self) -> None:
        svc, state, _clock = self._build_harness(
            initial_mtu=1360,
            underlay_pmtu=1500,
            settings=amo.AutoMtuSettings(enabled=True, dry_run=False, confirm_count=1, cooldown_min=15),
            health_ok=False,
        )
        entry = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(entry.status, amo.AutoMtuStatus.ROLLBACK.value)
        # Erst auf 1420 gesetzt, nach fehlgeschlagenem Health-Check sofort auf 1360 zurueckgerollt!
        self.assertEqual(state["applied_calls"], [("wg_home", 1420, True), ("wg_home", 1360, True)])
        self.assertEqual(state["live_mtu"], 1360)
        self.assertEqual(state["persisted_calls"], [])

    def test_dry_run_and_missing_admin_rights_never_mutate_interface(self) -> None:
        svc_dry, state_dry, _ = self._build_harness(
            initial_mtu=1360,
            underlay_pmtu=1500,
            settings=amo.AutoMtuSettings(enabled=True, dry_run=True, confirm_count=1),
        )
        e_dry = svc_dry.run_cycle(trigger="Manuell")
        self.assertEqual(e_dry.status, amo.AutoMtuStatus.DRY_RUN.value)
        self.assertEqual(state_dry["applied_calls"], [])
        self.assertEqual(svc_dry.get_snapshot().badge_level, "WARN")

        svc_no_admin, state_na, _ = self._build_harness(
            initial_mtu=1360,
            underlay_pmtu=1500,
            settings=amo.AutoMtuSettings(enabled=True, dry_run=False, confirm_count=1),
            is_admin=False,
        )
        e_na = svc_no_admin.run_cycle(trigger="Zyklus")
        self.assertEqual(e_na.status, amo.AutoMtuStatus.NO_ADMIN.value)
        self.assertEqual(state_na["applied_calls"], [])
        self.assertEqual(svc_no_admin.get_snapshot().badge_level, "ERR")

    def test_network_change_detection_resets_confirmation_and_schedules_probe(self) -> None:
        svc, state, _clock = self._build_harness(initial_mtu=1360, underlay_pmtu=1500)
        # Erstes Einlesen setzt Baseline-Fingerprint ohne Trigger
        self.assertFalse(svc.check_network_change_once())
        # 1. Bestaetigung auf Ethernet
        svc.run_cycle(trigger="Zyklus")
        self.assertEqual(svc.get_snapshot().confirm_progress, 1)

        # Wechsel von Ethernet auf 5G-Hotspot -> erkennt Wechsel & setzt Bestaetigung zurueck
        state["fingerprint"] = "WLAN|172.20.10.4|172.20.10.1"
        self.assertTrue(svc.check_network_change_once())
        self.assertEqual(svc.get_snapshot().confirm_progress, 0)

    def test_unmanaged_third_party_vpn_is_never_touched(self) -> None:
        svc, state, _ = self._build_harness(
            initial_mtu=1360,
            underlay_pmtu=1500,
            settings=amo.AutoMtuSettings(enabled=True, dry_run=False, confirm_count=1),
            is_unmanaged=True,
        )
        e = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e.status, amo.AutoMtuStatus.NO_TUNNEL.value)
        self.assertEqual(state["applied_calls"], [])

    def test_engine_apply_live_interface_mtu_checks_admin_and_supports_ipv4_ipv6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = app.ConfigManager(Path(tmp) / "user_config.json")
            logger = app.AppLogger(Path(tmp) / "test.log")
            engine = app.NetMaxEngine(cfg, logger)

            # Ohne Adminrechte unter Windows -> klare Fehlermeldung ohne netsh/PowerShell-Aufruf
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=False),
                mock.patch.object(app, "run_cmd") as mock_cmd,
            ):
                ok, msg = engine.apply_live_interface_mtu("wg_home", 1420, include_ipv6=True)
            self.assertFalse(ok)
            self.assertIn("Administratorrechte", msg)
            mock_cmd.assert_not_called()

            # Mit Adminrechten: netsh IPv4 + IPv6 werden direkt ausgefuehrt
            calls = []

            def fake_run_cmd(cmd, timeout=12):
                calls.append(list(cmd))
                return 0, "Ok.", ""

            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "get_interface_mtu", return_value=1360),
                mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
            ):
                ok2, msg2 = engine.apply_live_interface_mtu("wg_home", 1420, include_ipv6=True)
            self.assertTrue(ok2)
            self.assertIn("IPv4 + IPv6", msg2)
            self.assertEqual(len(calls), 2)
            self.assertIn("ipv4", calls[0])
            self.assertIn("ipv6", calls[1])
            logger.close()

    def test_underlay_pmtu_inter_probe_pacing_and_two_error_circuit_breaker(self) -> None:
        sleeps: list[float] = []

        def probe_ok(host: str, payload: int, _src: str) -> bool:
            return host == "203.0.113.10" and payload <= 1464

        res = amo.measure_underlay_pmtu(
            endpoint_host="203.0.113.10",
            probe_df_fn=probe_ok,
            fallback_hosts=(),
            probe_delay_sec=0.25,
            sleep_fn=sleeps.append,
        )
        self.assertTrue(res.reachable)
        self.assertGreaterEqual(len(sleeps), 4)
        self.assertTrue(all(abs(s - 0.25) < 1e-6 for s in sleeps))

        # Circuit-Breaker: 2 aufeinanderfolgende Fehler -> 60 Minuten Pause (0 Sonden waehrend offen)
        svc, state, clock = self._build_harness(initial_mtu=1360, underlay_pmtu=1500)
        probe_calls = 0

        def broken_probe(_h: str, _p: int, _s: str) -> bool:
            nonlocal probe_calls
            probe_calls += 1
            return False

        svc._probe_df = broken_probe
        svc._sleep_fn = lambda _s: None

        e1 = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e1.status, amo.AutoMtuStatus.INCONCLUSIVE.value)
        e2 = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e2.status, amo.AutoMtuStatus.CIRCUIT_BREAKER.value)
        snap_open = svc.get_snapshot()
        self.assertEqual(snap_open.last_status, amo.AutoMtuStatus.CIRCUIT_BREAKER.value)
        self.assertIn("Circuit-Breaker", snap_open.badge_text)

        # Waehrend Circuit-Breaker offen ist -> 0 weitere ICMP-Sonden!
        probes_before = probe_calls
        clock.advance(600.0)
        e3 = svc.run_cycle(trigger="Zyklus")
        self.assertEqual(e3.status, amo.AutoMtuStatus.CIRCUIT_BREAKER.value)
        self.assertEqual(probe_calls, probes_before)

        # Manueller Reset oeffnet Circuit-Breaker wieder
        svc.reset_circuit_breaker()
        self.assertFalse(svc.is_circuit_breaker_open())

    def test_network_change_debounce_is_30s_and_min_interval_300s(self) -> None:
        self.assertGreaterEqual(amo.NET_CHANGE_DEBOUNCE_SEC, 30.0)
        self.assertGreaterEqual(amo.NET_CHANGE_MIN_INTERVAL_SEC, 300.0)

        svc, state, clock = self._build_harness(initial_mtu=1360, underlay_pmtu=1500)
        self.assertFalse(svc.check_network_change_once())

        # Erster Wechsel -> plant Messung mit 30 s Debounce
        state["fingerprint"] = "WLAN|172.20.10.4|172.20.10.1"
        self.assertTrue(svc.check_network_change_once())
        self.assertAlmostEqual(svc._pending_net_change_mono or 0.0, clock() + 30.0, delta=0.1)

        # Nach ausgefuehrter Netzwerkwechsel-Messung erzwingt ein schneller Flapping-Wechsel nach 60 s
        # den 300-Sekunden-Mindestabstand (mindestens 240 s Wartezeit statt 30 s)!
        svc._last_net_change_probe_mono = clock()
        clock.advance(60.0)
        state["fingerprint"] = "Ethernet|192.168.178.20|192.168.178.1"
        self.assertTrue(svc.check_network_change_once())
        self.assertGreaterEqual((svc._pending_net_change_mono or 0.0) - clock(), 239.0)


if __name__ == "__main__":
    unittest.main()

