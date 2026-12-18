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
import math
import random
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


class TestSelfLearningOnlineAiAndQiML(unittest.TestCase):
    """Prueft alle v2.4.0-ml Self-Learning Online-ML-, QiML-QUBO-, ADWIN- & Circuit-Breaker-Garantien."""

    def test_online_learning_from_explicit_rescue_and_block_feedback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            probe_mal = "telemetry-x9k5-collector.example-ad.org"
            score_before = svc.ai.analyze(probe_mal, record_query=False).score

            for idx in range(6):
                ok_b, _ = svc.block_domain(f"telemetry-x{idx}k9-collector.example-ad.org")
                self.assertTrue(ok_b)
                ok_r, _ = svc.rescue_domain(f"docs-release-{idx}.mein-projekt.de")
                self.assertTrue(ok_r)

            score_after = svc.ai.analyze(probe_mal, record_query=False).score
            self.assertGreaterEqual(svc.ai.online_model.samples_learned, 12)
            self.assertGreaterEqual(svc.ai.online_model.user_feedback_count, 12)
            self.assertGreaterEqual(score_after, score_before)

            # Explizites Rescue senkt Fehlalarm-Score fuer aehnliche gutartige Muster
            benign_probe = "docs-release-99.mein-projekt.de"
            benign_res = svc.ai.analyze(benign_probe, record_query=False)
            self.assertLess(benign_res.score, 0.50)

    def test_anti_poisoning_gate_blocks_ambiguous_auto_updates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            before_n = svc.ai.online_model.samples_learned

            # Grauzone (0.22 < heuristic_score < 0.85) darf niemals automatisch trainiert werden
            t1 = svc.ai.learn_from_feedback(
                "ambiguous-gray-benign.example",
                is_malicious=False,
                explicit_feedback=False,
                heuristic_score=0.55,
            )
            t2 = svc.ai.learn_from_feedback(
                "ambiguous-gray-malicious.example",
                is_malicious=True,
                explicit_feedback=False,
                heuristic_score=0.68,
            )
            self.assertFalse(t1)
            self.assertFalse(t2)
            self.assertEqual(svc.ai.online_model.samples_learned, before_n)

    def test_qubo_matrix_symmetry_and_sqa_min_features(self) -> None:
        n = eh.ML_NUM_FEATURES
        c0_mean = [0.10 + 0.01 * i for i in range(n)]
        c0_var = [0.05] * n
        c1_mean = [0.85 if i % 2 == 0 else 0.15 for i in range(n)]
        c1_var = [0.06] * n
        corr = [[1.0 if i == j else (0.35 if abs(i - j) == 1 else 0.05) for j in range(n)] for i in range(n)]

        opt = eh.QuboFeatureOptimizer(n_features=n, seed=1337)
        q_mat = opt.build_qubo_matrix(c0_mean, c0_var, c1_mean, c1_var, corr)

        # Symmetrie Q[i][j] == Q[j][i]
        self.assertEqual(len(q_mat), n)
        for i in range(n):
            for j in range(n):
                self.assertAlmostEqual(q_mat[i][j], q_mat[j][i], places=9)

        mask, energy = opt.solve_sqa(q_mat, min_active_features=4)
        self.assertEqual(len(mask), n)
        self.assertTrue(all(b in (0, 1) for b in mask))
        self.assertGreaterEqual(sum(mask), 4)
        self.assertTrue(eh.math.isfinite(energy))

    def test_adwin_detects_synthetic_concept_drift(self) -> None:
        det = eh.AdwinDriftDetector()
        drifted = False
        for _ in range(30):
            det.update(0.05)
        for _ in range(30):
            if det.update(0.92):
                drifted = True
                break
        self.assertTrue(drifted)
        self.assertGreaterEqual(det.drift_count, 1)

    def test_circuit_breaker_switches_to_safe_audit_on_block_storm(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            limit = svc.ai.online_model.max_ai_blocks_per_min

            tripped = False
            for idx in range(limit + 3):
                if svc.ai.online_model.record_ai_block_and_check_breaker(f"x9q4m8k2p7z1w5v3b{idx:04d}.xyz"):
                    tripped = True
                    break

            self.assertTrue(tripped)
            self.assertTrue(svc.ai.online_model.is_circuit_breaker_open())

            # Naechste hochbewertete KI-Domain faellt sicher auf AUDIT statt KI-BLOCK
            action_ai, src_ai, reason_ai, _ = svc.evaluate_domain("x9q4m8k2p7z1w5v3b8n6r4t2.xyz")
            self.assertEqual(action_ai, "AUDIT")
            self.assertEqual(src_ai, "ai")
            self.assertIn("Circuit-Breaker", reason_ai)

            # Statische Blockliste bleibt trotz offenem KI-Circuit-Breaker aktiv!
            action_bl, src_bl, _, _ = svc.evaluate_domain("doubleclick.net")
            self.assertEqual(action_bl, "BLOCKED")
            self.assertEqual(src_bl, "blocklist")

    def test_model_persistence_and_reset_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            svc1 = eh.EventHorizonDnsService(state_dir=tmp_path)
            for idx in range(4):
                svc1.block_domain(f"adtrack-beacon-{idx}9x.malicious.example")
                svc1.rescue_domain(f"internal-docs-{idx}.company.de")
            svc1.optimize_model_qubo()
            svc1.ai.online_model.save()

            model_file = tmp_path / "event_horizon_ai_model.json"
            self.assertTrue(model_file.exists())

            svc2 = eh.EventHorizonDnsService(state_dir=tmp_path)
            self.assertEqual(svc2.ai.online_model.samples_learned, svc1.ai.online_model.samples_learned)
            self.assertEqual(svc2.ai.online_model.user_feedback_count, svc1.ai.online_model.user_feedback_count)
            self.assertEqual(svc2.ai.online_model.qubo_mask, svc1.ai.online_model.qubo_mask)
            self.assertAlmostEqual(svc2.ai.online_model.bias, svc1.ai.online_model.bias, places=5)

            ok_reset, _msg = svc2.reset_ai_model()
            self.assertTrue(ok_reset)
            self.assertEqual(svc2.ai.online_model.samples_learned, 0)
            self.assertEqual(svc2.ai.online_model.user_feedback_count, 0)
            self.assertEqual(svc2.ai.online_model.qubo_mask, [1] * eh.ML_NUM_FEATURES)

    def test_hot_path_latency_budget(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            domains = [
                "example.com",
                "doubleclick.net",
                "sparkasse.de",
                "x9q4m8k2p7z1w5v3b8n6r4t2.xyz",
                "paypa1.com",
                "fritz.box",
                "cdn-static-01.service.de",
                "telemetry-x8k2-collector.example-ad.org",
            ]
            t0 = eh.time.perf_counter()
            for i in range(200):
                svc.evaluate_domain(domains[i % len(domains)], record_query=False)
            elapsed_ms = (eh.time.perf_counter() - t0) * 1000.0
            avg_ms = elapsed_ms / 200.0
            self.assertLess(avg_ms, 2.0, f"Hot-Path avg latency {avg_ms:.3f} ms exceeded 2.0 ms budget")


class TestScientificHardeningAudit(unittest.TestCase):
    """Regressions- & Fuzz-Tests fuer die wissenschaftliche Haertung (v2.4.0 Audit)."""

    @staticmethod
    def _mk_dns_pkt(flags: int, qname_bytes: bytes, qdcount: int = 1, qtype: int = 1, qclass: int = 1) -> bytes:
        hdr = struct.pack("!HHHHHH", 0x1234, flags, qdcount, 0, 0, 0)
        return hdr + qname_bytes + struct.pack("!HH", qtype, qclass)

    def test_rfc1035_malformed_dns_packets_rejected_and_fuzz_crash_free(self) -> None:
        adversarial = [
            ("QR=1 response", self._mk_dns_pkt(0x8180, b"\x03www\x07example\x03com\x00")),
            ("self-loop 0xC00C", self._mk_dns_pkt(0x0100, b"\xC0\x0C")),
            ("www + self-loop", self._mk_dns_pkt(0x0100, b"\x03www\xC0\x0C")),
            ("mutual 2-node loop", struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xC0\x0E\xC0\x0C\x00\x01\x00\x01"),
            ("OOB ptr 0xC0FF", self._mk_dns_pkt(0x0100, b"\xC0\xFF")),
            ("reserved 0x40", self._mk_dns_pkt(0x0100, b"\x40" + b"a" * 64 + b"\x00")),
            ("reserved 0x80", self._mk_dns_pkt(0x0100, b"\x80abc\x00")),
            ("NUL control byte", self._mk_dns_pkt(0x0100, b"\x05a\x00b\nc\x03com\x00")),
            ("CRLF log injection", self._mk_dns_pkt(0x0100, b"\x06a\r\nbcd\x03com\x00")),
            ("truncated label", struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\x10abc"),
            ("truncated header", b"\x00\x01\x01\x00"),
            ("qdcount=0", self._mk_dns_pkt(0x0100, b"\x03www\x03com\x00", qdcount=0)),
        ]
        for label, pkt in adversarial:
            with self.subTest(case=label):
                self.assertIsNone(eh.parse_dns_query(pkt))

        rng = random.Random(202607)
        for _ in range(300):
            pkt = bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 260)))
            parsed = eh.parse_dns_query(pkt)
            if parsed is not None:
                dom = parsed[2]
                self.assertLessEqual(len(dom), 253)
                self.assertTrue(all(33 <= ord(c) <= 126 for c in dom))
            for cname in eh.extract_cname_targets(pkt):
                self.assertLessEqual(len(cname), 253)
                self.assertTrue(all(33 <= ord(c) <= 126 for c in cname))

    def test_corrupt_json_model_loading_enforces_finiteness_and_invariants(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            model_path = Path(tmp) / "corrupt_model.json"
            model_path.write_text(
                json.dumps(
                    {
                        "weights": [float("inf"), float("-inf"), float("nan")] + [1e9] * 7,
                        "bias": float("inf"),
                        "kernel_weights": [float("nan")] * eh.QIML_KERNEL_DIM,
                        "qubo_mask": [0] * eh.ML_NUM_FEATURES,
                        "c0_n": -5,
                        "c1_n": -10,
                        "c0_mean": [float("nan")] * eh.ML_NUM_FEATURES,
                        "c0_m2": [-99.0] * eh.ML_NUM_FEATURES,
                        "c1_mean": [float("inf")] * eh.ML_NUM_FEATURES,
                        "c1_m2": [float("nan")] * eh.ML_NUM_FEATURES,
                        "all_mean": [float("nan")] * eh.ML_NUM_FEATURES,
                        "all_m2": [-1.0] * eh.ML_NUM_FEATURES,
                        "all_cov_sum": [[float("nan")] * eh.ML_NUM_FEATURES for _ in range(eh.ML_NUM_FEATURES)],
                        "bigram": {"benign_counts": {"ab": -5}, "malicious_counts": {"xy": "invalid"}},
                    },
                    allow_nan=True,
                ),
                encoding="utf-8",
            )
            analyzer = eh.LocalAiDomainAnalyzer(model_path=model_path)
            model = analyzer.online_model
            self.assertGreaterEqual(sum(model.qubo_mask), 4)
            self.assertTrue(all(math.isfinite(w) for w in model.weights))
            self.assertTrue(math.isfinite(model.bias))
            self.assertTrue(all(math.isfinite(w) for w in model.kernel_weights))
            self.assertGreaterEqual(model.benign_samples, 0)
            self.assertGreaterEqual(model.malicious_samples, 0)

            x, _ = analyzer.extract_feature_vector("github.com")
            comb, lin, q = model.predict(x)
            self.assertTrue(all(math.isfinite(v) and 0.0 <= v <= 1.0 for v in (comb, lin, q)))

            model.save()
            saved = model_path.read_text(encoding="utf-8")
            self.assertNotIn("NaN", saved)
            self.assertNotIn("Infinity", saved)

    def test_class_imbalance_resilience_after_200_benign_feedbacks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            analyzer = eh.LocalAiDomainAnalyzer(model_path=Path(tmp) / "imbal.json")
            dga = "x9q4m8k2p7z1w5v3b8n6r4t2.xyz"
            benign = "docs.python.org"

            for idx in range(200):
                analyzer.learn_from_feedback(f"service-{idx}.mein-unternehmen.de", is_malicious=False)

            dga_score = analyzer.analyze(dga, record_query=False).score
            benign_score = analyzer.analyze(benign, record_query=False).score
            self.assertGreaterEqual(dga_score, 0.80, f"DGA collapsed under benign imbalance: {dga_score}")
            self.assertLessEqual(benign_score, 0.25, f"Benign score drifted too high: {benign_score}")

    def test_adwin2_bernstein_bound_medium_drift_and_low_stationary_fp(self) -> None:
        # Stationaerer Strom darf bei delta=0.002 keine Fehl-Drifts erzeugen
        rng_stat = random.Random(42)
        det_stat = eh.AdwinDriftDetector(delta=0.002, max_window=128)
        false_drifts = 0
        for _ in range(300):
            if det_stat.update(max(0.0, min(1.0, rng_stat.gauss(0.20, 0.06)))):
                false_drifts += 1
        self.assertEqual(false_drifts, 0)
        # Ungueltige Werte (NaN/Inf) werden sicher ignoriert
        self.assertFalse(det_stat.update(float("nan")))
        self.assertFalse(det_stat.update(float("inf")))

        # Moderater Drift (0.20 -> 0.55, std=0.06) muss zuverlaessig erkannt werden
        rng_drift = random.Random(205)
        det_drift = eh.AdwinDriftDetector(delta=0.002, max_window=128)
        for _ in range(80):
            det_drift.update(max(0.0, min(1.0, rng_drift.gauss(0.20, 0.06))))
        detected = False
        for _ in range(80):
            if det_drift.update(max(0.0, min(1.0, rng_drift.gauss(0.55, 0.06)))):
                detected = True
                break
        self.assertTrue(detected)

    def test_qubo_sqa_local_descent_matches_exact_optimum_and_persists_covariance(self) -> None:
        for trial in range(5):
            rng = random.Random(700 + trial)
            c0_m = [rng.uniform(0.05, 0.40) for _ in range(eh.ML_NUM_FEATURES)]
            c1_m = [rng.uniform(0.20, 0.95) for _ in range(eh.ML_NUM_FEATURES)]
            c0_v = [rng.uniform(0.02, 0.15) for _ in range(eh.ML_NUM_FEATURES)]
            c1_v = [rng.uniform(0.02, 0.15) for _ in range(eh.ML_NUM_FEATURES)]
            corr = [[1.0 if i == j else 0.0 for j in range(eh.ML_NUM_FEATURES)] for i in range(eh.ML_NUM_FEATURES)]
            for i in range(eh.ML_NUM_FEATURES):
                for j in range(i + 1, eh.ML_NUM_FEATURES):
                    c = rng.uniform(-0.80, 0.80)
                    corr[i][j] = corr[j][i] = c

            q_mat = eh.QuboFeatureOptimizer.build_qubo_matrix(c0_m, c0_v, c1_m, c1_v, corr)
            exact_best = min(
                eh.QuboFeatureOptimizer.energy(q_mat, [(m >> k) & 1 for k in range(eh.ML_NUM_FEATURES)])
                for m in range(1, 1 << eh.ML_NUM_FEATURES)
                if bin(m).count("1") >= 4
            )
            opt = eh.QuboFeatureOptimizer(n_features=eh.ML_NUM_FEATURES, seed=90 + trial)
            _bits, sqa_energy = opt.solve_sqa(q_mat, min_active_features=4)
            self.assertLessEqual(sqa_energy - exact_best, 1e-5)

        # Persistenz der symmetrischen 10x10-Kovarianzmatrix ueber Neustarts
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "cov_model.json"
            a1 = eh.LocalAiDomainAnalyzer(model_path=p)
            for idx in range(6):
                a1.learn_from_feedback(f"tracker-{idx}9k.ad-net.xyz", is_malicious=True)
                a1.learn_from_feedback(f"docs-{idx}.example.org", is_malicious=False)
            a1.online_model.save()
            cov_before = [row[:] for row in a1.online_model._all_cov_sum]

            a2 = eh.LocalAiDomainAnalyzer(model_path=p)
            for i in range(eh.ML_NUM_FEATURES):
                for j in range(eh.ML_NUM_FEATURES):
                    self.assertAlmostEqual(a2.online_model._all_cov_sum[i][j], cov_before[i][j], places=5)

    def test_bounded_worker_pool_and_backpressure_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Verifiziere begrenzten Worker-Pool + Backpressure-Semaphor ohne OS-Port-53-Bindung
            svc._worker_pool = eh.concurrent.futures.ThreadPoolExecutor(max_workers=4, thread_name_prefix="TestEH")
            svc._inflight_sem = eh.threading.BoundedSemaphore(2)
            gate = eh.threading.Event()
            started = eh.threading.Event()
            ran: list[int] = []

            def blocker(val: int) -> None:
                ran.append(val)
                if len(ran) >= 2:
                    started.set()
                gate.wait(timeout=2.0)

            self.assertTrue(svc._submit_dns_task(blocker, 1))
            self.assertTrue(svc._submit_dns_task(blocker, 2))
            # 3. Task muss bei vollem Semaphor sofort per Backpressure abgewiesen werden
            self.assertFalse(svc._submit_dns_task(blocker, 3))
            gate.set()
            svc.stop(restore_dns=False)
            self.assertIsNone(svc._worker_pool)
            self.assertEqual(sorted(ran), [1, 2])


if __name__ == "__main__":
    unittest.main()


