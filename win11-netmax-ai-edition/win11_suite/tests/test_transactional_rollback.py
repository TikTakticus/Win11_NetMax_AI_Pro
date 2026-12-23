#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Stdlib-only Unit- & Integrationstests fuer transactional_rollback.py:
- SHA-256 Snapshot-Integritaet & Manipulationsschutz
- Fail-Closed Pre-Flight-Gate (0 Aenderungen bei fehlendem/defektem Snapshot)
- Exakte DHCP-vs-Statisch IPv4/IPv6 DNS- & MTU-Wiederherstellung
- Registry existed=False (Loeschen) vs existed=True (Wert+Typ wiederherstellen)
- Transaktionaler LIFO-Rollback bei Fehler/Exception im Apply
- 3-Stufen-Gesundheitstest & automatischer Rollback bei Stufe-1/2/3-Fehler
- 25s Totmannschalter (Timeout-Auto-Rollback vs confirm_keep vs manual rollback)
- Standalone EMERGENCY_ROLLBACK.ps1 & .bat (strikte ASCII + CRLF + Vollstaendigkeit)
- Post-Rollback-Verifizierung (RESTORED_VERIFIED vs RESTORE_FAILED)
"""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import transactional_rollback as tr  # noqa: E402


class TestSnapshotIntegrityAndFailClosed(unittest.TestCase):
    def test_snapshot_sha256_roundtrip_and_tamper_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            conf = tmp_path / "wg_home.conf"
            conf.write_text("[Interface]\nMTU = 1420\n", encoding="utf-8")

            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=tmp_path / "snaps",
                app_dir=tmp_path / "app",
                is_windows_fn=lambda: False,
            )
            snap, snap_path, ps1_path = engine.create_verified_preflight_snapshot(
                operation="unit_test_op",
                prebuilt_adapters=[
                    tr.AdapterSnapshot(
                        name="Ethernet",
                        ipv4_dns_is_dhcp=True,
                        ipv4_dns_servers=["192.168.178.1"],
                        ipv6_dns_is_dhcp=True,
                        ipv6_dns_servers=[],
                        ipv4_mtu=1500,
                        ipv6_mtu=1500,
                        ipv4_metric=25,
                        automatic_metric_v4=True,
                    )
                ],
                wg_conf_paths=[conf],
            )
            self.assertTrue(snap_path.exists())
            self.assertTrue(ps1_path.exists())
            self.assertEqual(len(snap.payload_sha256), 64)

            # Manipulation an der Snapshot-Datei muss beim Laden mit SHA-256-Fehler abgewiesen werden
            tampered = json.loads(snap_path.read_text(encoding="utf-8"))
            tampered["adapters"][0]["ipv4_mtu"] = 1280
            snap_path.write_text(json.dumps(tampered), encoding="utf-8")
            with self.assertRaises(tr.PreflightSnapshotError):
                tr.SystemSnapshot.from_dict(tampered, verify_hash=True)

    def test_fail_closed_gate_aborts_before_any_mutation_when_snapshot_write_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=Path(tmp) / "snaps",
                is_windows_fn=lambda: False,
            )
            applied_mutations: list[str] = []

            step = tr.TransactionStep(
                name="dangerous_dns_change",
                apply_fn=lambda: (applied_mutations.append("mutated") or True, "ok"),
            )
            with mock.patch.object(tr, "atomic_write_text", side_effect=PermissionError("Disk full / read-only")):
                outcome = engine.execute_transaction(operation="fail_closed_test", steps=[step])

            self.assertFalse(outcome.committed)
            self.assertFalse(outcome.rolled_back)
            self.assertEqual(applied_mutations, [], "Fail-Closed verletzt: Schritt lief trotz Snapshot-Fehler!")
            self.assertIn("Fail-Closed", outcome.summary)


class TestLifoRollbackRegistryDhcpAndVerification(unittest.TestCase):
    def test_lifo_rollback_on_mid_transaction_exception_and_wg_conf_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            conf = tmp_path / "wg_home.conf"
            original_conf = "[Interface]\nMTU = 1380\nDNS = 1.1.1.1\n"
            conf.write_text(original_conf, encoding="utf-8")

            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=tmp_path / "snaps",
                is_windows_fn=lambda: False,
            )
            lifo_order: list[str] = []

            def apply_s1():
                conf.write_text("[Interface]\nMTU = 1420\nDNS = 127.0.0.1\n", encoding="utf-8")
                return True, "conf updated"

            def rb_s1():
                lifo_order.append("rb_step1")
                return True, "step1 undone"

            def apply_s2():
                return True, "step2 ok"

            def rb_s2():
                lifo_order.append("rb_step2")
                return True, "step2 undone"

            def apply_s3_crash():
                raise RuntimeError("Simulierter Treiberfehler")

            steps = [
                tr.TransactionStep("step1", apply_s1, rb_s1),
                tr.TransactionStep("step2", apply_s2, rb_s2),
                tr.TransactionStep("step3_crash", apply_s3_crash),
            ]
            outcome = engine.execute_transaction(
                operation="lifo_crash_test",
                steps=steps,
                wg_conf_paths=[conf],
            )
            self.assertFalse(outcome.committed)
            self.assertTrue(outcome.rolled_back)
            # Strikte LIFO-Reihenfolge: erst step2, dann step1
            self.assertEqual(lifo_order, ["rb_step2", "rb_step1"])
            # WireGuard .conf wurde exakt per SHA-256 wiederhergestellt & verifiziert
            self.assertEqual(conf.read_text(encoding="utf-8"), original_conf)
            self.assertIsNotNone(outcome.rollback_result)
            assert outcome.rollback_result is not None
            self.assertTrue(outcome.rollback_result.all_verified)
            self.assertTrue(
                any(v.subsystem == "WireGuardConf" and v.status == "RESTORED_VERIFIED" for v in outcome.rollback_result.verifications)
            )

    def test_dhcp_vs_static_dns_and_registry_existed_false_vs_true_restore_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_commands: list[str] = []

            def fake_ps(script: str, timeout: int = 20):
                ps_commands.append(script)
                return 0, "", ""

            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=Path(tmp) / "snaps",
                run_ps_fn=fake_ps,
                is_windows_fn=lambda: True,
            )
            adapters = [
                tr.AdapterSnapshot(
                    name="Ethernet",
                    ipv4_dns_is_dhcp=True,
                    ipv4_dns_servers=["192.168.178.1"],
                    ipv6_dns_is_dhcp=True,
                    ipv6_dns_servers=[],
                    ipv4_mtu=1500,
                    ipv6_mtu=1500,
                    ipv4_metric=25,
                    automatic_metric_v4=True,
                ),
                tr.AdapterSnapshot(
                    name="StaticLAN",
                    ipv4_dns_is_dhcp=False,
                    ipv4_dns_servers=["9.9.9.9", "149.112.112.112"],
                    ipv6_dns_is_dhcp=False,
                    ipv6_dns_servers=["2620:fe::fe"],
                    ipv4_mtu=1492,
                    ipv6_mtu=None,
                    ipv4_metric=15,
                    automatic_metric_v4=False,
                ),
            ]
            regs = [
                tr.RegistryKeySnapshot(
                    path=r"HKLM:\SOFTWARE\TestKey",
                    name="NewVal",
                    existed=False,
                    key_existed=False,
                ),
                tr.RegistryKeySnapshot(
                    path=r"HKLM:\SOFTWARE\TestKey",
                    name="OldDword",
                    existed=True,
                    key_existed=True,
                    value=3,
                    reg_type="DWord",
                ),
            ]
            fw_rules = [
                tr.FirewallRuleSnapshot(name="Win11NetMaxAI_WireGuard_Out_UDP", existed=False),
            ]
            _snap, snap_path, _ps1 = engine.create_verified_preflight_snapshot(
                operation="dhcp_reg_test",
                prebuilt_adapters=adapters,
                prebuilt_registry=regs,
                prebuilt_firewall=fw_rules,
                capture_routes=False,
            )

            # 1) Verifizierung gegen exakten Soll-Zustand -> RESTORED_VERIFIED
            res_ok = engine.rollback_from_snapshot(
                snapshot_path=snap_path,
                read_adapters_fn=lambda _names: adapters,
                read_registry_fn=lambda _targets: regs,
                read_firewall_fn=lambda _names: fw_rules,
            )
            self.assertTrue(res_ok.restored_ok)
            self.assertTrue(res_ok.all_verified)
            self.assertTrue(all(v.status == "RESTORED_VERIFIED" for v in res_ok.verifications))

            joined_ps = "\n".join(ps_commands)
            self.assertIn("-ResetServerAddresses", joined_ps)
            self.assertIn("'9.9.9.9','149.112.112.112'", joined_ps)
            self.assertIn("'2620:fe::fe'", joined_ps)
            self.assertIn("Remove-ItemProperty", joined_ps)
            self.assertIn("Set-ItemProperty", joined_ps)
            self.assertIn("Remove-NetFirewallRule -Name 'Win11NetMaxAI_WireGuard_Out_UDP'", joined_ps)
            self.assertIn("Clear-DnsClientCache", joined_ps)
            self.assertIn("arpcache", joined_ps)
            self.assertNotIn("Restart-NetAdapter", joined_ps)

            # 2) Verifizierung bei Abweichung -> explizites RESTORE_FAILED
            drifted_adapters = [
                tr.AdapterSnapshot(
                    name="Ethernet",
                    ipv4_dns_is_dhcp=False,
                    ipv4_dns_servers=["127.0.0.1"],
                    ipv4_mtu=1500,
                ),
                adapters[1],
            ]
            res_fail = engine.rollback_from_snapshot(
                snapshot_path=snap_path,
                read_adapters_fn=lambda _names: drifted_adapters,
                read_registry_fn=lambda _targets: regs,
                read_firewall_fn=lambda _names: fw_rules,
            )
            self.assertFalse(res_fail.all_verified)
            self.assertTrue(
                any(v.target == "Ethernet" and v.status == "RESTORE_FAILED" for v in res_fail.verifications)
            )


class TestHealthCheckDeadMansSwitchAndEmergencyScript(unittest.TestCase):
    def test_three_stage_health_check_failure_triggers_automatic_rollback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=Path(tmp) / "snaps",
                is_windows_fn=lambda: False,
            )
            rolled_back_flag: list[bool] = []
            step = tr.TransactionStep(
                name="apply_dns",
                apply_fn=lambda: (True, "applied"),
                rollback_fn=lambda: (rolled_back_flag.append(True) or True, "reverted"),
            )

            def failing_health_check() -> tr.HealthCheckReport:
                return tr.run_three_stage_health_check(
                    check_gateway_fn=lambda: (True, "GW OK"),
                    check_dns_fn=lambda: (False, "DNS RCODE=2 SERVFAIL"),
                    check_external_fn=lambda: (True, "TCP OK"),
                )

            outcome = engine.execute_transaction(
                operation="dns_health_fail",
                steps=[step],
                health_check_fn=failing_health_check,
            )
            self.assertFalse(outcome.committed)
            self.assertTrue(outcome.rolled_back)
            self.assertEqual(rolled_back_flag, [True])
            self.assertIsNotNone(outcome.health_report)
            assert outcome.health_report is not None
            self.assertFalse(outcome.health_report.overall_ok)
            self.assertEqual(len(outcome.health_report.stages), 2)

    def test_dead_mans_switch_auto_rolls_back_on_timeout_and_cancels_on_confirm(self) -> None:
        # Fall 1: Keine Bestaetigung -> automatischer Rollback nach kurzem Timeout
        dms_timeout = tr.DeadMansSwitch()
        done = threading.Event()
        reasons: list[str] = []

        def on_rb(reason: str) -> None:
            reasons.append(reason)
            done.set()

        dms_timeout.arm(tx_id="tx_timeout", timeout_sec=0.2, on_rollback=on_rb)
        self.assertTrue(done.wait(timeout=2.0), "DeadMansSwitch loeste bei Timeout nicht aus!")
        self.assertEqual(dms_timeout.outcome, "rolled_back_timeout")
        self.assertEqual(len(reasons), 1)
        # Idempotenz: nach Timeout darf confirm_keep nicht mehr greifen
        self.assertFalse(dms_timeout.confirm_keep())

        # Fall 2: Benutzer bestaetigt aktiv -> kein Rollback
        dms_ok = tr.DeadMansSwitch()
        called = threading.Event()
        dms_ok.arm(tx_id="tx_ok", timeout_sec=0.25, on_rollback=lambda _r: called.set())
        self.assertTrue(dms_ok.confirm_keep())
        self.assertFalse(called.wait(timeout=0.45), "DeadMansSwitch rollte trotz confirm_keep zurueck!")
        self.assertEqual(dms_ok.outcome, "confirmed")

    def test_standalone_emergency_rollback_ps1_and_bat_are_ascii_crlf_and_complete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            engine = tr.TransactionalRollbackEngine(
                snapshots_dir=tmp_path / "snaps",
                app_dir=tmp_path / "app",
                is_windows_fn=lambda: False,
            )
            snap, _snap_path, ps1_path = engine.create_verified_preflight_snapshot(
                operation="emergency_script_test",
                prebuilt_adapters=[
                    tr.AdapterSnapshot(
                        name="Ethernet",
                        ipv4_dns_is_dhcp=True,
                        ipv4_dns_servers=["192.168.178.1"],
                        ipv4_mtu=1500,
                    )
                ],
                prebuilt_registry=[
                    tr.RegistryKeySnapshot(
                        path=r"HKLM:\SOFTWARE\Example",
                        name="AddedValue",
                        existed=False,
                        key_existed=True,
                    )
                ],
                prebuilt_firewall=[
                    tr.FirewallRuleSnapshot(name="Win11NetMaxAI_WireGuard_Out_UDP", existed=False)
                ],
            )
            bat_path = tmp_path / "snaps" / "EMERGENCY_ROLLBACK.bat"
            self.assertTrue(ps1_path.exists())
            self.assertTrue(bat_path.exists())

            ps1_bytes = ps1_path.read_bytes()
            bat_bytes = bat_path.read_bytes()
            ps1_text = ps1_bytes.decode("ascii")
            bat_text = bat_bytes.decode("ascii")

            self.assertTrue(ps1_text.isascii())
            self.assertTrue(bat_text.isascii())
            self.assertIn(b"\r\n", ps1_bytes)
            self.assertIn(b"\r\n", bat_bytes)
            # Kein einsames LF ohne CR
            self.assertNotIn(b"\n", ps1_bytes.replace(b"\r\n", b""))
            self.assertNotIn(b"\n", bat_bytes.replace(b"\r\n", b""))

            for token in (
                snap.tx_id,
                snap.payload_sha256,
                "ResetServerAddresses",
                "Remove-ItemProperty",
                "Win11NetMaxAI_*",
                "Clear-DnsClientCache",
                "arpcache",
                "RESTORED_VERIFIED",
            ):
                self.assertIn(token, ps1_text)
            self.assertNotIn("Restart-NetAdapter", ps1_text)

            # Desktop-Export testen
            desktop_dir = tmp_path / "Desktop"
            ok_exp, msg_exp = engine.export_emergency_script_to_desktop(desktop_dir=desktop_dir)
            self.assertTrue(ok_exp, msg_exp)
            self.assertTrue((desktop_dir / "EMERGENCY_ROLLBACK.ps1").exists())
            self.assertTrue((desktop_dir / "Win11NetMaxAI_EMERGENCY_ROLLBACK.bat").exists())

    def test_probe_gateway_reachable_uses_icmp_arp_tcp80_443_and_never_tcp53(self) -> None:
        # 1) Erfolg ueber ICMP
        fake_ok = mock.Mock(returncode=0, stdout="Reply", stderr="")
        with mock.patch.object(tr.subprocess, "run", return_value=fake_ok):
            ok, det = tr.probe_gateway_reachable("192.168.178.1", timeout_sec=2.0)
        self.assertTrue(ok)
        self.assertIn("ICMP", det)

        # 2) ICMP schlaegt fehl -> Fallback auf ARP/Neighbor via run_ps_fn
        fake_fail = mock.Mock(returncode=1, stdout="", stderr="")
        with mock.patch.object(tr.subprocess, "run", return_value=fake_fail):
            ok_arp, det_arp = tr.probe_gateway_reachable(
                "192.168.178.1",
                timeout_sec=2.0,
                run_ps_fn=lambda _ps, _t: (0, "Reachable AA-BB-CC-DD-EE-FF", ""),
            )
        self.assertTrue(ok_arp)
        self.assertIn("ARP/Neighbor", det_arp)

        # 3) ICMP & ARP schlagen fehl -> TCP nur auf 80 & 443, NIEMALS Port 53
        probed_ports: list[int] = []

        def fake_tcp(host: str, port: int, timeout_sec: float = 1.8):
            probed_ports.append(port)
            return False, f"TCP {host}:{port} timeout"

        with (
            mock.patch.object(tr.subprocess, "run", return_value=fake_fail),
            mock.patch.object(tr, "probe_tcp_socket", side_effect=fake_tcp),
        ):
            ok_none, _det_none = tr.probe_gateway_reachable(
                "192.168.178.1",
                timeout_sec=2.0,
                run_ps_fn=lambda _ps, _t: (0, "", ""),
            )
        self.assertFalse(ok_none)
        self.assertEqual(probed_ports, [80, 443])
        self.assertNotIn(53, probed_ports)

    def test_three_stage_health_check_stage2_retries_once_and_passes(self) -> None:
        attempts = {"n": 0}

        def flaky_dns():
            attempts["n"] += 1
            if attempts["n"] == 1:
                return False, "UDP DNS Timeout"
            return True, "DNS example.com OK (14.2 ms)"

        report = tr.run_three_stage_health_check(
            check_gateway_fn=lambda: (True, "Gateway ICMP 192.168.178.1 OK (1.0 ms)"),
            check_dns_fn=flaky_dns,
            check_external_fn=lambda: (True, "TCP 1.1.1.1:443 OK (12.0 ms)"),
            max_total_sec=8.0,
        )
        self.assertTrue(report.overall_ok)
        self.assertEqual(attempts["n"], 2)


if __name__ == "__main__":
    unittest.main()

