#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Stdlib-only Unit- & Integrationstests für das Event Horizon AI DNS-Blackhole-Modul
und dessen Integration in Win11 NetMax Pro.
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

import event_horizon_dns as eh  # noqa: E402


def _build_cname_response_packet(query_packet: bytes, cname_target: str) -> bytes:
    """Hilfsfunktion: Erzeugt ein RFC-1035-Antwortpaket mit einem CNAME-Record."""
    parsed = eh.parse_dns_query(query_packet)
    assert parsed is not None
    tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
    question = query_packet[12:q_end]
    cname_wire = b""
    for lbl in eh.normalize_domain(cname_target).split("."):
        enc = lbl.encode("ascii")
        cname_wire += bytes([len(enc)]) + enc
    cname_wire += b"\x00"
    header = struct.pack("!HHHHHH", tx_id, 0x8080 | (req_flags & 0x0100), 1, 1, 0, 0)
    # Name pointer 0xC00C, TYPE=CNAME (5), CLASS=IN, TTL=60, RDLENGTH
    answer = struct.pack("!HHHIH", 0xC00C, 5, qclass, 60, len(cname_wire)) + cname_wire
    return header + question + answer


class TestReversedDomainTrieAndWhitelist(unittest.TestCase):
    def test_exact_and_suffix_matching_and_remove(self) -> None:
        trie = eh.ReversedDomainTrie()
        trie.add("doubleclick.net")
        self.assertEqual(trie.match("doubleclick.net"), "doubleclick.net")
        self.assertEqual(trie.match("ad.stats.doubleclick.net"), "doubleclick.net")
        self.assertIsNone(trie.match("notdoubleclick.net"))
        self.assertEqual(len(trie), 1)

        self.assertTrue(trie.remove("doubleclick.net"))
        self.assertIsNone(trie.match("ad.stats.doubleclick.net"))
        self.assertEqual(len(trie), 0)

    def test_zero_breakage_whitelist_and_local_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Kritische Domains dürfen niemals blockiert werden
            for safe_domain in (
                "fritz.box",
                "nas.local",
                "printer.home.arpa",
                "windowsupdate.microsoft.com",
                "ocsp.digicert.com",
                "time.windows.com",
                "sparkasse.de",
                "dns.quad9.net",
            ):
                action, source, _reason, _ai = svc.evaluate_domain(safe_domain)
                self.assertEqual(action, "ALLOWED", f"{safe_domain} hätte erlaubt sein müssen")
                self.assertIn(source, ("local", "whitelist"))

            # Auch manuelles Blockieren kritischer/lokaler Domains wird verweigert
            ok_local, _ = svc.block_domain("fritz.box")
            self.assertFalse(ok_local)
            ok_crit, _ = svc.block_domain("windowsupdate.microsoft.com")
            self.assertFalse(ok_crit)


class TestDnsWireProtocolAndCnameCloaking(unittest.TestCase):
    def test_blackhole_a_aaaa_nxdomain_and_rfc8914_ede(self) -> None:
        q_a = eh.build_dns_query_packet("ads.doubleclick.net", qtype=1, tx_id=0x1234)
        parsed = eh.parse_dns_query(q_a)
        self.assertIsNotNone(parsed)
        assert parsed is not None
        self.assertEqual(parsed[0], 0x1234)
        self.assertEqual(parsed[2], "ads.doubleclick.net")
        self.assertEqual(parsed[3], 1)

        # A -> 0.0.0.0 + OPT EDE Record (ARCOUNT == 1)
        resp_a = eh.build_blackhole_response(q_a, use_nxdomain=False, ede_code=eh.EDE_CODE_FILTERED)
        tx, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", resp_a[:12])
        self.assertEqual(tx, 0x1234)
        self.assertEqual(flags & 0x000F, 0)  # NOERROR
        self.assertEqual((qd, an, ns, ar), (1, 1, 0, 1))
        self.assertIn(b"\x00\x00\x00\x00", resp_a)
        self.assertIn(b"Event Horizon", resp_a)

        # AAAA -> ::
        q_aaaa = eh.build_dns_query_packet("ads.doubleclick.net", qtype=28, tx_id=0x5678)
        resp_aaaa = eh.build_blackhole_response(q_aaaa, use_nxdomain=False)
        self.assertEqual(struct.unpack("!H", resp_aaaa[6:8])[0], 1)  # ANCOUNT == 1
        self.assertIn(b"\x00" * 16, resp_aaaa)

        # NXDOMAIN
        resp_nx = eh.build_blackhole_response(q_a, use_nxdomain=True, ede_code=eh.EDE_CODE_BLOCKED)
        self.assertEqual(struct.unpack("!H", resp_nx[2:4])[0] & 0x000F, 3)  # NXDOMAIN

    def test_cname_cloaking_detection_blocks_hidden_tracker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            query = eh.build_dns_query_packet("stats.clean-shop-example.de", qtype=1, tx_id=0x2222)
            cloaked_upstream = _build_cname_response_packet(query, "collector.eulerian.net")

            self.assertEqual(eh.extract_cname_targets(cloaked_upstream), ["collector.eulerian.net"])

            with mock.patch.object(svc.upstream, "resolve", return_value=cloaked_upstream):
                resp = svc.handle_dns_packet(query)

            # Muss als 0.0.0.0 Blackhole-Antwort + CNAME-BLOCK zurückkommen
            self.assertIn(b"\x00\x00\x00\x00", resp)
            self.assertIn(b"CNAME Cloaking", resp)
            self.assertEqual(svc.get_stats().cname_cloaked_blocked, 1)
            self.assertEqual(svc.recent_events[0].action, "CNAME-BLOCK")
            self.assertEqual(svc.recent_events[0].cname_chain, ["collector.eulerian.net"])


class TestLocalOfflineAiEngine(unittest.TestCase):
    def test_dga_entropy_blocks_in_scientific_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            dga = "x9q4m8k2p7z1w5v3b8n6r4t2.xyz"
            action, source, _reason, ai_res = svc.evaluate_domain(dga)
            self.assertGreaterEqual(ai_res.entropy, 3.8)
            self.assertGreaterEqual(ai_res.score, 0.90)
            self.assertEqual(action, "KI-BLOCK")
            self.assertEqual(source, "ai")

    def test_typosquatting_and_punycode_detection(self) -> None:
        ai = eh.LocalAiDomainAnalyzer()
        res_typo = ai.analyze("paypa1.com", record_query=False)
        self.assertTrue(res_typo.is_typosquatting)
        self.assertGreaterEqual(res_typo.score, 0.65)

        res_puny = ai.analyze("xn--pple-43d.com", record_query=False)
        self.assertTrue(res_puny.is_punycode)
        self.assertGreaterEqual(res_puny.score, 0.35)

    def test_beaconing_detector_identifies_periodic_heartbeat(self) -> None:
        det = eh.BeaconingDetector()
        base = 1000.0
        is_beacon = False
        mean_iv = None
        for i in range(6):
            is_beacon, mean_iv = det.record_and_check("telemetry-ping.example.org", now_ts=base + i * 10.0)
        self.assertTrue(is_beacon)
        self.assertIsNotNone(mean_iv)
        assert mean_iv is not None
        self.assertAlmostEqual(mean_iv, 10.0, delta=0.2)

    def test_zero_breakage_audit_vs_strict_and_rescue_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Domain mit mittlerem Risiko-Score (0.60 - 0.89): Typo-Squatting -> AUDIT im Scientific-Modus
            suspicious = "paypa1.com"
            svc.set_mode(eh.BlackholeMode.SCIENTIFIC)
            act_sci, _src, _rsn, ai_res = svc.evaluate_domain(suspicious)
            self.assertGreaterEqual(ai_res.score, 0.60)
            self.assertLess(ai_res.score, 0.90)
            self.assertEqual(act_sci, "AUDIT")

            # Im STRICT-Modus wird derselbe Score >= 0.60 hart blockiert
            svc.set_mode(eh.BlackholeMode.STRICT)
            act_strict, _, _, _ = svc.evaluate_domain(suspicious)
            self.assertEqual(act_strict, "KI-BLOCK")

            # Lokaler deutscher Erklärer funktioniert 100 % offline
            exp = svc.explain_domain(suspicious)
            self.assertEqual(exp.verdict, "KI-BLOCK")
            self.assertIn("KI-Risikoscore", exp.why_decision)

            # 1-Klick 'Retten (Whitelist)' schaltet die Domain sofort frei & persistiert sie
            ok, _msg = svc.rescue_domain(suspicious)
            self.assertTrue(ok)
            act_after, src_after, _, _ = svc.evaluate_domain(suspicious)
            self.assertEqual(act_after, "ALLOWED")
            self.assertEqual(src_after, "whitelist")

            # Persistenz über Neustart hinweg prüfen
            svc2 = eh.EventHorizonDnsService(state_dir=Path(tmp))
            self.assertEqual(svc2.evaluate_domain(suspicious)[0], "ALLOWED")


class TestLiveLocalUdpTcpServerAndKillSwitch(unittest.TestCase):
    def test_live_udp_and_tcp_blackhole_server_on_ephemeral_port(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            ok, msg = svc.start()
            self.assertTrue(ok, msg)
            try:
                port = svc.bind_port
                self.assertGreater(port, 0)

                # 1. Echte UDP-DNS-Anfrage gegen Blocklist-Domain
                q_udp = eh.build_dns_query_packet("pagead2.googlesyndication.com", qtype=1, tx_id=0xABCD)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli:
                    cli.settimeout(2.0)
                    cli.sendto(q_udp, ("127.0.0.1", port))
                    resp_udp, _ = cli.recvfrom(4096)
                self.assertEqual(struct.unpack("!H", resp_udp[:2])[0], 0xABCD)
                self.assertIn(b"\x00\x00\x00\x00", resp_udp)

                # 2. Echte TCP-DNS-Anfrage (RFC 1035 2-Byte-Längenpräfix)
                q_tcp = eh.build_dns_query_packet("ads.doubleclick.net", qtype=1, tx_id=0xBEEF)
                with socket.create_connection(("127.0.0.1", port), timeout=2.0) as tcp_cli:
                    tcp_cli.sendall(struct.pack("!H", len(q_tcp)) + q_tcp)
                    hdr = tcp_cli.recv(2)
                    resp_len = struct.unpack("!H", hdr)[0]
                    resp_tcp = tcp_cli.recv(resp_len)
                self.assertEqual(struct.unpack("!H", resp_tcp[:2])[0], 0xBEEF)
                self.assertIn(b"\x00\x00\x00\x00", resp_tcp)

                stats = svc.get_stats()
                self.assertGreaterEqual(stats.swallowed_total, 2)
                self.assertEqual(stats.total_queries, 2)
            finally:
                svc.stop(restore_dns=False)

    def test_wireguard_drop_auto_kill_switch_and_pause(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            ks_events: list[tuple[bool, str]] = []
            svc.on_kill_switch_changed.append(lambda active, reason: ks_events.append((active, reason)))
            svc.set_auto_kill_switch(True)
            ok, _ = svc.start()
            self.assertTrue(ok)
            try:
                # Tunnel läuft -> normaler Modus
                svc.sync_wireguard_state(tunnel_active=True, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.upstream.wireguard_dns_ip, "10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)

                # Plötzlicher Tunnel-Abbruch -> Auto-Kill-Switch aktiviert
                svc.sync_wireguard_state(tunnel_active=False, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)
                self.assertTrue(ks_events and ks_events[-1][0] is True)

                # Externe Domains sofort im Kill-Switch, aber FRITZ!Box/LAN bleibt erreichbar!
                self.assertEqual(svc.evaluate_domain("example.com")[0], "KILL-SWITCH")
                self.assertEqual(svc.evaluate_domain("fritz.box")[0], "ALLOWED")

                # Tunnel kehrt zurück -> Kill-Switch hebt sich automatisch auf
                svc.sync_wireguard_state(tunnel_active=True, tunnel_name="home_vpn", tunnel_dns="10.0.0.1")
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)
                self.assertTrue(ks_events[-1][0] is False)

                # 5-Minuten-Pause erlaubt Blocklist-Domain temporär und Resume reaktiviert
                svc.pause_for_seconds(300)
                self.assertEqual(svc.evaluate_domain("doubleclick.net")[0], "ALLOWED")
                svc.resume_from_pause()
                self.assertEqual(svc.evaluate_domain("doubleclick.net")[0], "BLOCKED")
            finally:
                svc.stop(restore_dns=False)

    def test_crash_safe_dns_backup_and_recovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 20):
                ps_calls.append(script)
                return 0, "", ""

            # Simuliere ein nach einem Absturz zurückgebliebenes aktives DNS-Backup
            backup_path = Path(tmp) / "event_horizon_dns_backup.json"
            backup_path.write_text(
                json.dumps(
                    {
                        "active": True,
                        "created_at": "2026-01-01T00:00:00Z",
                        "adapters": {"Ethernet": ["192.168.178.1"]},
                    }
                ),
                encoding="utf-8",
            )

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), run_ps_fn=fake_ps)
            self.assertTrue(svc.recovery.has_active_backup())
            ok, msg = svc.recover_from_previous_crash_if_needed()
            self.assertTrue(ok, msg)
            self.assertFalse(svc.recovery.has_active_backup())

    def test_load_hosts_and_domain_list_respects_whitelist(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            hosts_file = Path(tmp) / "custom_blocklist.hosts"
            hosts_file.write_text(
                "# Kommentar\n"
                "0.0.0.0 tracker-test-123.example\n"
                "127.0.0.1 sparkasse.de\n"
                "0.0.0.0 fritz.box\n"
                "telemetry-custom.example\n",
                encoding="utf-8",
            )
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            ok, added, _msg = svc.load_hosts_or_domain_file(hosts_file)
            self.assertTrue(ok)
            self.assertEqual(added, 2)
            self.assertEqual(svc.evaluate_domain("tracker-test-123.example")[0], "BLOCKED")
            self.assertEqual(svc.evaluate_domain("telemetry-custom.example")[0], "BLOCKED")
            # Geschützte Banking- & LAN-Domains bleiben trotz fehlerhafter Hosts-Zeilen erlaubt!
            self.assertEqual(svc.evaluate_domain("sparkasse.de")[0], "ALLOWED")
            self.assertEqual(svc.evaluate_domain("fritz.box")[0], "ALLOWED")


class TestReleaseArtifactsAndCompliance(unittest.TestCase):
    def test_generate_release_artifacts_sha256_cyclonedx_spdx(self) -> None:
        import generate_release_artifacts as gra

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            sample = out_dir / "sample_binary.bin"
            sample.write_bytes(b"Win11NetMaxProTestPayload")
            res = gra.generate_release_artifacts(SUITE_DIR, out_dir, [sample])

            sums_txt = res["sha256sums"].read_text(encoding="utf-8")
            self.assertIn("sample_binary.bin", sums_txt)
            self.assertEqual(len(sums_txt.split()[0]), 64)

            cdx = json.loads(res["cyclonedx"].read_text(encoding="utf-8"))
            self.assertEqual(cdx["bomFormat"], "CycloneDX")
            self.assertEqual(cdx["specVersion"], "1.5")

            spdx = json.loads(res["spdx"].read_text(encoding="utf-8"))
            self.assertEqual(spdx["spdxVersion"], "SPDX-2.3")
            self.assertGreaterEqual(len(spdx["files"]), 1)

    def test_doh_bootstrap_host_bypasses_doh_recursion(self) -> None:
        resolver = eh.EncryptedUpstreamResolver(eh.UpstreamProvider.MULLVAD_DOH)
        q = eh.build_dns_query_packet("dns.mullvad.net", qtype=1, tx_id=0x1111)
        fake_reply = q[:2] + b"\x81\x80" + q[4:]
        with mock.patch.object(resolver, "_resolve_udp", return_value=fake_reply) as mock_udp, mock.patch.object(
            resolver, "_resolve_doh", side_effect=AssertionError("Must not recurse into DoH!")
        ):
            resp = resolver.resolve(q)
            self.assertEqual(resp, fake_reply)
            mock_udp.assert_called_once_with(q, "194.242.2.2", 53)

    def test_dns_recovery_rollback_on_apply_failure_does_not_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            def fake_ps(script: str, timeout: int = 15):
                if "Get-DnsClientServerAddress" in script:
                    return 0, "192.168.178.1", ""
                if "-ServerAddresses ('127.0.0.1')" in script:
                    return 1, "", "Access denied"
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "dns_backup.json", run_ps_fn=fake_ps)
            with mock.patch.object(eh.os, "name", "nt"):
                ok, msg = mgr.backup_and_apply_localhost_dns(["Ethernet"])
            self.assertFalse(ok)
            self.assertIn("Adminrechte", msg)
            self.assertFalse(mgr.has_active_backup())

    def test_port_conflict_enters_paused_failsafe_without_mutating_dns_and_deduplicates_log(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _FakeLogger:
                def info(self, msg: str) -> None:
                    logs.append(("INFO", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("WARN", msg))

                def error(self, msg: str) -> None:
                    logs.append(("ERROR", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("OK", msg))

            def fake_ps(script: str, timeout: int = 15):
                if "Get-NetUDPEndpoint" in script:
                    return 0, "PID 4120 (svchost.exe / Dienst: SharedAccess) [UDP]", ""
                return 0, "", ""

            svc = eh.EventHorizonDnsService(
                state_dir=Path(tmp),
                logger=_FakeLogger(),
                run_ps_fn=fake_ps,
            )

            # Simuliere WinError 10013 / Port-53-Konflikt direkt beim Bind-Check
            with (
                mock.patch.object(
                    eh,
                    "check_port_conflict",
                    return_value=(
                        True,
                        "Port 127.0.0.1:53 ist bereits belegt oder blockiert "
                        "(WinError 10013) — belegt durch PID 4120 (svchost.exe / Dienst: SharedAccess) [UDP].",
                    ),
                ),
                mock.patch.object(svc.recovery, "backup_and_apply_localhost_dns") as mock_apply_dns,
            ):
                ok1, msg1 = svc.start(bind_adapters=["Ethernet"])
                ok2, msg2 = svc.start(bind_adapters=["Ethernet"])

            self.assertFalse(ok1)
            self.assertFalse(ok2)
            self.assertIn("Pausiert (Port-Konflikt)", msg1)
            self.assertIn("SharedAccess", msg1)
            self.assertEqual(msg1, msg2)
            self.assertFalse(svc.get_stats().running)
            self.assertEqual(svc.mode, eh.BlackholeMode.PAUSED)
            self.assertEqual(svc.get_stats().status_label, "Pausiert (Port-Konflikt)")
            self.assertIn("SharedAccess", svc.get_stats().port_conflict_reason)
            # Fail-Safe: Adapter-DNS darf bei Port-53-Konflikt NIEMALS auf 127.0.0.1 umgebogen werden!
            mock_apply_dns.assert_not_called()
            self.assertFalse(svc.recovery.has_active_backup())
            # Deduplizierung: identischer Port-53-Hinweis wird nur genau 1x ins Log geschrieben
            conflict_logs = [m for _lvl, m in logs if "Pausiert (Port-Konflikt)" in m]
            self.assertEqual(len(conflict_logs), 1)

    def test_maintenance_lock_suppresses_kill_switch_false_alarms_and_lifts_active(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc._running = True
            svc.set_auto_kill_switch(True)
            svc.set_mode(eh.BlackholeMode.SCIENTIFIC)

            # Simuliere aktiven Tunnel -> dann Wartungsfenster (z.B. 5-Stufen-Neustart)
            svc.sync_wireguard_state(tunnel_active=True, tunnel_name="wg_home")
            with svc.maintenance_lock("5-Stufen-Test"):
                self.assertTrue(svc.is_in_maintenance())
                svc.sync_wireguard_state(tunnel_active=False, tunnel_name="wg_home")
                # Waehrend Wartung KEIN Fehlalarm-Kill-Switch!
                self.assertNotEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)
            self.assertFalse(svc.is_in_maintenance())

            # Ausserhalb des Wartungsfensters darf ein echter Drop den Kill-Switch ausloesen
            svc.sync_wireguard_state(tunnel_active=True, tunnel_name="wg_home")
            svc.sync_wireguard_state(tunnel_active=False, tunnel_name="wg_home")
            self.assertEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)

            # Ein neues Wartungsfenster hebt einen automatisch ausgeloesten Kill-Switch sauber auf
            with svc.maintenance_lock("Geplanter Reconnect"):
                self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)


if __name__ == "__main__":
    unittest.main()

