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


class TestForensicDnsHardening(unittest.TestCase):
    """Forensik-Audit Regressionstests fuer DNS-Cache, Coalescing, Loopback-Guard, Rate-Limit & DHCP-Restore."""

    @staticmethod
    def _build_a_response_packet(query_packet: bytes, ipv4: str = "93.184.216.34", ttl: int = 120) -> bytes:
        parsed = eh.parse_dns_query(query_packet)
        assert parsed is not None
        tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
        question = query_packet[12:q_end]
        header = struct.pack("!HHHHHH", tx_id, 0x8180 | (req_flags & 0x0100), 1, 1, 0, 0)
        rdata = socket.inet_aton(ipv4)
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, ttl, len(rdata)) + rdata
        return header + question + answer

    def test_dns_response_cache_hit_and_txid_rewrite_and_no_servfail_cache(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            q1 = eh.build_dns_query_packet("example.org", qtype=1, tx_id=0x1111)
            q2 = eh.build_dns_query_packet("example.org", qtype=1, tx_id=0x2222)
            resp1 = self._build_a_response_packet(q1, ttl=180)

            upstream_calls = 0

            def fake_resolve(pkt: bytes) -> bytes:
                nonlocal upstream_calls
                upstream_calls += 1
                return resp1

            with mock.patch.object(svc.upstream, "resolve", side_effect=fake_resolve):
                r1 = svc.handle_dns_packet(q1)
                r2 = svc.handle_dns_packet(q2)

            self.assertEqual(upstream_calls, 1, "Zweite Query haette aus dem RFC-1035-Cache kommen muessen!")
            self.assertEqual(struct.unpack("!H", r1[:2])[0], 0x1111)
            self.assertEqual(struct.unpack("!H", r2[:2])[0], 0x2222)
            self.assertEqual(svc.get_stats().cache_hits, 1)

            # SERVFAIL darf NICHT gecacht werden
            q_sf = eh.build_dns_query_packet("broken-upstream.example", qtype=1, tx_id=0x3333)
            servfail_resp = eh.build_servfail_response(q_sf)
            svc.response_cache.put("broken-upstream.example", 1, 1, servfail_resp)
            q_sf2 = eh.build_dns_query_packet("broken-upstream.example", qtype=1, tx_id=0x4444)
            self.assertIsNone(svc.response_cache.get("broken-upstream.example", 1, 1, q_sf2))

    def test_inflight_query_coalescing_deduplicates_concurrent_upstream_calls(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            q_a = eh.build_dns_query_packet("coalesce-test.example", qtype=1, tx_id=0x0101)
            q_b = eh.build_dns_query_packet("coalesce-test.example", qtype=1, tx_id=0x0202)
            entered = eh.threading.Event()
            release = eh.threading.Event()
            call_count = 0

            def slow_upstream(pkt: bytes) -> bytes:
                nonlocal call_count
                call_count += 1
                entered.set()
                release.wait(timeout=2.0)
                return self._build_a_response_packet(pkt, ttl=90)

            results: list[bytes] = []

            def worker(pkt: bytes) -> None:
                res = svc._resolve_cached_and_coalesced("coalesce-test.example", 1, 1, pkt)
                if res is not None:
                    results.append(res)

            with mock.patch.object(svc.upstream, "resolve", side_effect=slow_upstream):
                t1 = eh.threading.Thread(target=worker, args=(q_a,))
                t2 = eh.threading.Thread(target=worker, args=(q_b,))
                t1.start()
                self.assertTrue(entered.wait(timeout=1.5))
                t2.start()
                eh.time.sleep(0.08)
                release.set()
                t1.join(timeout=2.0)
                t2.join(timeout=2.0)

            self.assertEqual(call_count, 1, "Parallele Queries muessen auf 1 Upstream-Request zusammengefuehrt werden!")
            self.assertEqual(len(results), 2)
            tx_ids = {struct.unpack("!H", r[:2])[0] for r in results}
            self.assertEqual(tx_ids, {0x0101, 0x0202})
            self.assertGreaterEqual(svc.get_stats().coalesced_queries, 1)

    def test_loopback_guard_and_fritzbox_lan_isolation_never_hit_public_doh(self) -> None:
        self.assertTrue(eh.is_loopback_or_self_ip("127.0.0.1"))
        self.assertTrue(eh.is_loopback_or_self_ip("127.0.0.53"))
        self.assertTrue(eh.is_loopback_or_self_ip("::1"))
        self.assertTrue(eh.is_loopback_or_self_ip("0.0.0.0"))
        self.assertTrue(eh.is_loopback_or_self_ip("192.168.178.42", local_ips={"192.168.178.42"}))
        self.assertFalse(eh.is_loopback_or_self_ip("192.168.178.1", local_ips={"192.168.178.42"}))

        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            # Loopback-IP darf niemals als LAN-DNS akzeptiert werden
            svc.upstream.set_lan_dns_ip("127.0.0.1")
            self.assertEqual(svc.upstream.lan_dns_ip, "")

            # Ohne LAN-DNS: fritz.box bekommt sauberes NXDOMAIN und geht NIEMALS an Public DoH!
            q_fritz = eh.build_dns_query_packet("fritz.box", qtype=1, tx_id=0x5555)
            with mock.patch.object(
                svc.upstream, "_resolve_doh", side_effect=AssertionError("LAN-Domain darf niemals an Public DoH gehen!")
            ):
                resp_nx = svc.handle_dns_packet(q_fritz)
            self.assertEqual(struct.unpack("!H", resp_nx[2:4])[0] & 0x000F, 3)  # NXDOMAIN

            # Mit gueltigem FRITZ!Box-Gateway: wird ausschliesslich an LAN-Gateway geschickt
            svc.upstream.set_lan_dns_ip("192.168.178.1", local_ips={"192.168.178.42"})
            self.assertEqual(svc.upstream.lan_dns_ip, "192.168.178.1")
            fake_lan_reply = self._build_a_response_packet(q_fritz, ipv4="192.168.178.1", ttl=60)
            with (
                mock.patch.object(svc.upstream, "_resolve_udp", return_value=fake_lan_reply) as mock_udp,
                mock.patch.object(
                    svc.upstream, "_resolve_doh", side_effect=AssertionError("LAN-Domain darf niemals an Public DoH gehen!")
                ),
            ):
                resp_lan = svc.handle_dns_packet(q_fritz)
            self.assertEqual(resp_lan, fake_lan_reply)
            mock_udp.assert_called_once()

    def test_upstream_rate_limiter_and_circuit_breaker(self) -> None:
        limiter = eh.TokenBucketLimiter(rate_per_sec=1.0, burst=2.0)
        self.assertTrue(limiter.allow())
        self.assertTrue(limiter.allow())
        self.assertFalse(limiter.allow())

        resolver = eh.EncryptedUpstreamResolver(eh.UpstreamProvider.QUAD9_DOH)
        q = eh.build_dns_query_packet("cb-test.example", qtype=1, tx_id=0x7777)
        with mock.patch.object(resolver, "_resolve_doh", return_value=None):
            for _ in range(5):
                resolver.resolve(q)
        self.assertTrue(resolver.is_circuit_open())
        # Bei offenem Circuit-Breaker sofort None ohne weiteren DoH-Versuch
        with mock.patch.object(resolver, "_resolve_doh", side_effect=AssertionError("CB muss offen sein!")):
            self.assertIsNone(resolver.resolve(q))

    def test_dns_recovery_restores_dhcp_via_reset_server_addresses_and_static_ipv6(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_scripts: list[str] = []

            def fake_ps(script: str, timeout: int = 20):
                ps_scripts.append(script)
                return 0, "", ""

            backup_path = Path(tmp) / "event_horizon_dns_backup.json"
            backup_path.write_text(
                json.dumps(
                    {
                        "active": True,
                        "schema": 2,
                        "adapters": {
                            "Ethernet": {
                                "ipv4_is_dhcp": True,
                                "ipv4_servers": ["192.168.178.1"],
                                "ipv6_is_dhcp": True,
                                "ipv6_servers": [],
                            },
                            "StaticNIC": {
                                "ipv4_is_dhcp": False,
                                "ipv4_servers": ["9.9.9.9"],
                                "ipv6_is_dhcp": False,
                                "ipv6_servers": ["2620:fe::fe"],
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            mgr = eh.WindowsDnsRecoveryManager(backup_path, run_ps_fn=fake_ps)
            with mock.patch.object(eh.os, "name", "nt"):
                ok, _msg = mgr.restore_dns_from_backup()
            self.assertTrue(ok)
            joined = "\n".join(ps_scripts)
            self.assertNotIn("-AddressFamily", joined)
            self.assertIn("-InterfaceAlias 'Ethernet' -ResetServerAddresses", joined)
            self.assertIn("-ServerAddresses @('9.9.9.9','2620:fe::fe')", joined)
            self.assertIn("Clear-DnsClientCache", joined)


class TestLog4DoHBootstrapAndPreflightFixes(unittest.TestCase):
    """Regressionstests fuer netmax_wg_4.log: DoH-Bootstrap-IP, SERVFAIL-Logging & Pre-Flight-Gate."""

    @staticmethod
    def _build_a_response(query_packet: bytes, ipv4: str = "93.184.216.34", ttl: int = 120) -> bytes:
        parsed = eh.parse_dns_query(query_packet)
        assert parsed is not None
        tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
        question = query_packet[12:q_end]
        header = struct.pack("!HHHHHH", tx_id, 0x8180 | (req_flags & 0x0100), 1, 1, 0, 0)
        rdata = socket.inet_aton(ipv4)
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, ttl, len(rdata)) + rdata
        return header + question + answer

    def test_doh_pinned_bootstrap_never_calls_system_dns(self) -> None:
        resolver = eh.EncryptedUpstreamResolver(eh.UpstreamProvider.QUAD9_DOH)
        q = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x2468)
        fake_resp = self._build_a_response(q)
        captured: list[tuple[str, str, str]] = []

        def fake_h2(connect_ip: str, sni_host: str, query_packet: bytes, path: str = "/dns-query", **_kw):
            captured.append((connect_ip, sni_host, path))
            return fake_resp, ""

        try:
            with (
                mock.patch.object(
                    socket,
                    "getaddrinfo",
                    side_effect=AssertionError("System-DNS darf beim DoH-Bootstrap niemals aufgerufen werden!"),
                ),
                mock.patch.object(eh, "post_doh_http2_pinned", side_effect=fake_h2),
            ):
                resp = resolver.resolve(q)
            self.assertIsNotNone(resp)
            assert resp is not None
            self.assertEqual(struct.unpack("!H", resp[2:4])[0] & 0x000F, 0)
            self.assertEqual(captured, [("9.9.9.9", "dns.quad9.net", "/dns-query")])
        finally:
            resolver.close()

        # Zusaetzlich pruefen: _PinnedIpHttpsConnection verbindet direkt per IP + TLS-SNI ohne getaddrinfo
        fake_raw = mock.MagicMock()
        fake_tls = mock.MagicMock()
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls
        conn = eh._PinnedIpHttpsConnection(
            connect_ip="9.9.9.9",
            sni_host="dns.quad9.net",
            port=443,
            timeout=2.0,
            context=fake_ctx,
        )
        with (
            mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("Kein getaddrinfo!")),
            mock.patch.object(socket, "create_connection", return_value=fake_raw) as mock_create,
        ):
            conn.connect()
        mock_create.assert_called_once_with(("9.9.9.9", 443), 2.0)
        fake_ctx.wrap_socket.assert_called_once_with(fake_raw, server_hostname="dns.quad9.net")

    def test_servfail_rcode2_logs_explicit_upstream_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _MemLogger:
                def info(self, msg: str) -> None:
                    logs.append(("INFO", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("WARN", msg))

                def error(self, msg: str) -> None:
                    logs.append(("ERROR", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("OK", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_MemLogger())
            q = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x3579)
            err_msg = "HTTP 505 HTTP Version Not Supported von 9.9.9.9:443 (dns.quad9.net)"
            with mock.patch.object(svc.upstream._https_pool, "post_doh_pinned", return_value=(None, err_msg)):
                # post_doh_pinned setzt last_error im echten Pfad -> hier per side_effect nachbilden
                def _fail_pinned(*_a, **_kw):
                    svc.upstream._https_pool.last_error = err_msg
                    return None, err_msg

                with mock.patch.object(svc.upstream._https_pool, "post_doh_pinned", side_effect=_fail_pinned):
                    resp = svc.handle_dns_packet(q)

            self.assertEqual(struct.unpack("!H", resp[2:4])[0] & 0x000F, 2)  # SERVFAIL
            joined = "\n".join(m for _lvl, m in logs)
            self.assertIn("SERVFAIL (RCODE=2)", joined)
            self.assertIn("HTTP 505", joined)

    def test_start_aborts_before_switching_adapter_dns_when_upstream_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)

            def _always_fail(_pkt: bytes) -> None:
                svc.upstream.last_error = "Simulierter DoH-Timeout zu 9.9.9.9:443"
                return None

            with (
                mock.patch.object(svc.upstream, "resolve", side_effect=_always_fail),
                mock.patch.object(svc.recovery, "backup_and_apply_localhost_dns") as mock_apply_dns,
            ):
                ok, msg = svc.start(bind_adapters=["Ethernet"])

            self.assertFalse(ok)
            self.assertIn("RCODE=2", msg)
            self.assertIn("Simulierter DoH-Timeout", msg)
            mock_apply_dns.assert_not_called()
            self.assertFalse(svc.get_stats().running)

    def test_start_switches_adapter_dns_only_after_preflight_example_com_rcode0(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            with (
                mock.patch.object(
                    svc.upstream,
                    "resolve",
                    side_effect=lambda pkt: self._build_a_response(pkt),
                ),
                mock.patch.object(
                    svc.recovery,
                    "backup_and_apply_localhost_dns",
                    return_value=(True, "Adapter-DNS auf 127.0.0.1 gesetzt"),
                ) as mock_apply_dns,
            ):
                ok, msg = svc.start(bind_adapters=["Ethernet"])
            try:
                self.assertTrue(ok, msg)
                mock_apply_dns.assert_called_once_with(["Ethernet"])
            finally:
                svc.stop(restore_dns=False)

    def test_example_com_allowed_in_strict_mode_and_labels_cleaned(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc.set_mode(eh.BlackholeMode.STRICT)
            action, source, _reason, _ai = svc.evaluate_domain("example.com")
            self.assertEqual(action, "ALLOWED")
            self.assertEqual(source, "whitelist")
            self.assertEqual(eh.MODE_LABELS[eh.BlackholeMode.STRICT], "Strikt (Aggressiv)")
            self.assertNotIn("KI-Strikt", eh.MODE_LABELS[eh.BlackholeMode.STRICT])

    def test_udp_loop_survives_connection_reset_error_and_serves_next_query(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            q = eh.build_dns_query_packet("doubleclick.net", qtype=1, tx_id=0x7777)
            fake_sock = mock.MagicMock()
            sent_replies: list[tuple[bytes, tuple[str, int]]] = []
            calls = {"n": 0}

            def fake_recvfrom(_buf: int):
                calls["n"] += 1
                if calls["n"] == 1:
                    raise ConnectionResetError(10054, "WinError 10054 simulated")
                if calls["n"] == 2:
                    return q, ("127.0.0.1", 55123)
                svc._stop_event.set()
                raise OSError("stopped")

            fake_sock.recvfrom.side_effect = fake_recvfrom
            fake_sock.sendto.side_effect = lambda data, addr: sent_replies.append((data, addr))

            with (
                mock.patch.object(svc, "_udp_sock", fake_sock),
                mock.patch.object(svc, "_submit_dns_task", side_effect=lambda fn, *a: fn(*a) or True),
            ):
                svc._udp_loop()

            self.assertEqual(len(sent_replies), 1)
            self.assertEqual(struct.unpack("!H", sent_replies[0][0][:2])[0], 0x7777)

    def test_heal_stale_loopback_dns_resets_stuck_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 15):
                ps_calls.append(script)
                if "STALE_LOOPBACK" in script:
                    return 0, "STALE_LOOPBACK", ""
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "event_horizon_dns_backup.json", run_ps_fn=fake_ps)
            with mock.patch.object(eh.os, "name", "nt"):
                ok, msg = mgr.heal_stale_loopback_dns(["Ethernet"])
            self.assertTrue(ok)
            self.assertIn("Ethernet", msg)
            joined = "\n".join(ps_calls)
            self.assertIn("-ResetServerAddresses", joined)
            self.assertNotIn("-AddressFamily", joined)

    def test_heal_stale_loopback_dns_catches_dual_stack_ipv4_loopback_with_ipv6_router_dns(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 15):
                ps_calls.append(script)
                if "STALE_LOOPBACK" in script:
                    # Simuliert Dual-Stack-Adapter: IPv4 haengt auf 127.0.0.1 trotz IPv6-Router-DNS
                    return 0, "STALE_LOOPBACK", ""
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "eh_dual.json", run_ps_fn=fake_ps)
            with mock.patch.object(eh.os, "name", "nt"):
                ok, msg = mgr.heal_stale_loopback_dns(["Ethernet"])
            self.assertTrue(ok)
            self.assertIn("Ethernet", msg)
            self.assertIn("$_ -notmatch ':'", ps_calls[0])
            self.assertIn("$_ -match ':'", ps_calls[0])
            self.assertNotIn("-AddressFamily", "\n".join(ps_calls))

    def test_backup_and_apply_localhost_dns_sets_ipv6_loopback_and_falls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 15):
                ps_calls.append(script)
                if "127.0.0.1','::1" in script and "'TunnelIPv4Only'" in script:
                    return 1, "", "IPv6 binding missing"
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "eh_v6_backup.json", run_ps_fn=fake_ps)
            mgr._ipv6_loopback_ready = True
            with mock.patch.object(eh.os, "name", "nt"):
                ok, msg = mgr.backup_and_apply_localhost_dns(["Ethernet", "TunnelIPv4Only"])
            self.assertTrue(ok)
            self.assertIn("::1", msg)
            joined = "\n".join(ps_calls)
            self.assertIn("('127.0.0.1','::1')", joined)
            self.assertIn("('127.0.0.1')", joined)

    def test_h2_pooled_session_reuses_connection_and_emits_window_update(self) -> None:
        eh._SHARED_H2_POOL.close_all()
        q1 = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x1111)
        q2 = eh.build_dns_query_packet("example.org", qtype=1, tx_id=0x2222)
        dns_resp1 = self._build_a_response(q1, "93.184.216.34")
        dns_resp2 = self._build_a_response(q2, "93.184.216.35")

        stream_1_reply = (
            eh._h2_frame(0x04, 0x00, 0, b"")
            + eh._h2_frame(0x01, 0x04, 1, b"\x88")  # :status: 200 (END_HEADERS)
            + eh._h2_frame(0x00, 0x01, 1, dns_resp1)  # DATA (END_STREAM)
        )
        stream_3_reply = (
            eh._h2_frame(0x01, 0x04, 3, b"\x88")
            + eh._h2_frame(0x00, 0x01, 3, dns_resp2)
        )

        class _FakeH2TlsSock:
            def __init__(self, rx_bytes: bytes) -> None:
                self._buf = bytearray(rx_bytes)
                self.sent = bytearray()
                self.closed = False

            def settimeout(self, _t: float) -> None:
                return None

            def selected_alpn_protocol(self) -> str:
                return "h2"

            def sendall(self, data: bytes) -> None:
                self.sent.extend(data)

            def recv(self, n: int) -> bytes:
                if not self._buf:
                    return b""
                chunk = bytes(self._buf[:n])
                del self._buf[:n]
                return chunk

            def close(self) -> None:
                self.closed = True

        fake_raw = mock.MagicMock()
        fake_tls = _FakeH2TlsSock(stream_1_reply + stream_3_reply)
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls

        try:
            with mock.patch.object(eh.socket, "create_connection", return_value=fake_raw) as mock_conn:
                r1, e1 = eh.post_doh_http2_pinned("1.1.1.1", "cloudflare-dns.com", q1, ssl_ctx=fake_ctx)
                r2, e2 = eh.post_doh_http2_pinned("1.1.1.1", "cloudflare-dns.com", q2, ssl_ctx=fake_ctx)
            self.assertEqual(mock_conn.call_count, 1)  # Zweite Anfrage nutzt bestehende Keep-Alive-Session!
            self.assertEqual(e1, "")
            self.assertEqual(e2, "")
            self.assertIsNotNone(r1)
            self.assertIsNotNone(r2)
            assert r1 is not None and r2 is not None
            self.assertEqual(r1[:2], q1[:2])
            self.assertEqual(r2[:2], q2[:2])
            # Client muss SETTINGS + WINDOW_UPDATE-Frame (Typ 0x08) gesendet haben
            sent_bytes = bytes(fake_tls.sent)
            self.assertIn(eh._H2_PREFACE, sent_bytes)
            self.assertIn(eh._h2_frame(0x08, 0x00, 0, struct.pack("!I", len(dns_resp1))), sent_bytes)
        finally:
            eh._SHARED_H2_POOL.close_all()

    def test_disable_udp_connreset_windows_safe_on_mocks(self) -> None:
        fake_sock = mock.MagicMock()
        res = eh._disable_udp_connreset_windows(fake_sock)
        self.assertIsInstance(res, bool)

    def test_extract_min_answer_ttl_reads_real_rr_ttl_and_rfc2308_soa_negative_ttl(self) -> None:
        # 1) Answer RR mit TTL=180s darf NICHT still durch NameError auf default_ttl=60 fallen!
        q = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x5555)
        ans_pkt = self._build_a_response(q, "93.184.216.34", ttl=180)
        self.assertEqual(eh.extract_min_answer_ttl(ans_pkt, min_ttl=30, max_ttl=3600, default_ttl=60), 180)

        # 2) Kurze TTL=12s wird sauber auf min_ttl=30 geclampt
        ans_short = self._build_a_response(q, "93.184.216.34", ttl=12)
        self.assertEqual(eh.extract_min_answer_ttl(ans_short, min_ttl=30, max_ttl=3600, default_ttl=60), 30)

        # 3) RFC 2308 NXDOMAIN mit SOA MINIMUM=19s in Authority-Sektion
        nx_hdr = struct.pack("!HHHHHH", 0x5555, 0x8183, 1, 0, 1, 0)
        q_sec = q[12:]
        soa_rdata = b"\x03ns1\xc0\x0c" + b"\x04host\xc0\x0c" + struct.pack("!IIIII", 1, 3600, 600, 86400, 19)
        soa_rr = b"\xc0\x0c" + struct.pack("!HHIH", 6, 1, 45, len(soa_rdata)) + soa_rdata
        self.assertEqual(eh.extract_min_answer_ttl(nx_hdr + q_sec + soa_rr, min_ttl=30, max_ttl=3600, default_ttl=60), 19)

    def test_hpack_status_and_continuation_with_huffman_and_header_table_size_zero(self) -> None:
        # 1) Huffman-kodiertes :status: 403 hinter einem anderen Header (server: ok)
        # RFC 7541: literal without indexing name 'server' (Huffman), literal :status (idx 8) Huffman '403'
        # Einfachere Huffman-Probe: Literal with Indexing name_idx=0 name=":status" (raw), value Huffman("403")
        # Kodieren per HPACK-Trie-Umkehrtest:
        def huff_enc(s: bytes) -> bytes:
            by_len: dict[int, list[int]] = {}
            for sym, bl in enumerate(eh._HPACK_HUFFMAN_LENGTHS):
                by_len.setdefault(bl, []).append(sym)
            tbl: dict[int, tuple[int, int]] = {}
            c = prev = 0
            for bl in sorted(by_len):
                c <<= (bl - prev)
                for sym in sorted(by_len[bl]):
                    tbl[sym] = (c, bl)
                    c += 1
                prev = bl
            bits = nbits = 0
            out = bytearray()
            for ch in s:
                hc, hl = tbl[ch]
                bits = (bits << hl) | hc
                nbits += hl
                while nbits >= 8:
                    nbits -= 8
                    out.append((bits >> nbits) & 0xFF)
                    bits &= (1 << nbits) - 1
            if nbits > 0:
                out.append(((bits << (8 - nbits)) | ((1 << (8 - nbits)) - 1)) & 0xFF)
            return bytes(out)

        h_429 = huff_enc(b"429")
        h_srv = huff_enc(b"cloudflare")
        # Dynamic Table Size Update (0 -> 0x20), Custom Header (name_idx=54 'server'=0x0f 0x27, raw val 'edge'), dann :status=429 (idx 8 + Huffman)
        block = (
            b"\x20"
            + b"\x0f\x27\x04edge"
            + bytes([0x08, 0x80 | len(h_429)]) + h_429
            + b"\x00\x06server" + bytes([0x80 | len(h_srv)]) + h_srv
        )
        self.assertEqual(eh._hpack_status_from_block(block), 429)

        # 2) SETTINGS_HEADER_TABLE_SIZE=0 + split HEADERS(END_STREAM, ohne END_HEADERS) + CONTINUATION(END_HEADERS)
        eh._SHARED_H2_POOL.close_all()
        q1 = eh.build_dns_query_packet("example.net", qtype=1, tx_id=0x4444)
        # HEADERS Frame mit END_STREAM (0x01), OHNE END_HEADERS (0x00), gefolgt von CONTINUATION (END_HEADERS 0x04) mit :status=404 (0x8D)
        stream_reply = (
            eh._h2_frame(0x04, 0x00, 0, b"")
            + eh._h2_frame(0x01, 0x01, 1, b"\x0f\x27\x04edge")  # HEADERS (END_STREAM=1, END_HEADERS=0)
            + eh._h2_frame(0x09, 0x04, 1, b"\x8d")  # CONTINUATION (END_HEADERS=1 -> :status=404!)
        )

        class _FakeTls:
            def __init__(self, rx: bytes) -> None:
                self._buf = bytearray(rx)
                self.sent = bytearray()

            def settimeout(self, _t: float) -> None:
                return None

            def selected_alpn_protocol(self) -> str:
                return "h2"

            def sendall(self, data: bytes) -> None:
                self.sent.extend(data)

            def recv(self, n: int) -> bytes:
                chunk = bytes(self._buf[:n])
                del self._buf[:n]
                return chunk

            def close(self) -> None:
                return None

        fake_tls = _FakeTls(stream_reply)
        fake_ctx = mock.MagicMock()
        fake_ctx.wrap_socket.return_value = fake_tls
        try:
            with mock.patch.object(eh.socket, "create_connection", return_value=mock.MagicMock()):
                resp, err = eh.post_doh_http2_pinned("1.1.1.1", "cloudflare-dns.com", q1, ssl_ctx=fake_ctx)
            self.assertIsNone(resp)
            # Muss auf CONTINUATION gewartet und den exakten HTTP/2 Status 404 gemeldet haben!
            self.assertIn("Status 404", err)
            # Client muss SETTINGS_HEADER_TABLE_SIZE=0 (0x0001 00000000) gesendet haben
            self.assertIn(struct.pack("!HI", 0x01, 0), bytes(fake_tls.sent))
        finally:
            eh._SHARED_H2_POOL.close_all()

    def test_udp_loop_survives_wsaemsgsize_10040_and_restore_runs_netsh_unconditionally(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            q = eh.build_dns_query_packet("doubleclick.net", qtype=1, tx_id=0x8888)
            fake_sock = mock.MagicMock()
            sent_replies: list[bytes] = []
            calls = {"n": 0}

            def fake_recvfrom(_buf: int):
                calls["n"] += 1
                if calls["n"] == 1:
                    err = OSError("WSAEMSGSIZE")
                    err.winerror = 10040
                    raise err
                if calls["n"] == 2:
                    return q, ("127.0.0.1", 55124)
                svc._stop_event.set()
                raise OSError("stopped")

            fake_sock.recvfrom.side_effect = fake_recvfrom
            fake_sock.sendto.side_effect = lambda data, _addr: sent_replies.append(data)
            with (
                mock.patch.object(svc, "_udp_sock", fake_sock),
                mock.patch.object(svc, "_submit_dns_task", side_effect=lambda fn, *a: fn(*a) or True),
            ):
                svc._udp_loop()
            self.assertEqual(len(sent_replies), 1)
            self.assertEqual(struct.unpack("!H", sent_replies[0][:2])[0], 0x8888)

            # restore_dns_from_backup fuehrt netsh ipv4 + ipv6 auch dann aus, wenn -ResetServerAddresses rc=0 liefert
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 15):
                ps_calls.append(script)
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "eh_backup.json", run_ps_fn=fake_ps)
            mgr._write_backup_file(
                {"Ethernet": {"ipv4_is_dhcp": True, "ipv4_servers": [], "ipv6_is_dhcp": True, "ipv6_servers": []}},
                active=True,
            )
            with mock.patch.object(eh.os, "name", "nt"):
                ok, _ = mgr.restore_dns_from_backup()
            self.assertTrue(ok)
            joined = "\n".join(ps_calls)
            self.assertIn("-ResetServerAddresses", joined)
            self.assertIn("interface ipv4 set dnsservers", joined)
            self.assertIn("interface ipv6 set dnsservers", joined)
            self.assertNotIn("-AddressFamily", joined)


class TestEventHorizonFailOpenAndFallbackChain(unittest.TestCase):
    """Regressionstests fuer netmax_wg_6.log Bug #2: Pre-Flight-Fallback, Fehlerklassifizierung & Fail-Open."""

    def test_classify_dns_error_distinguishes_port_conflict_timeout_and_upstream(self) -> None:
        self.assertEqual(
            eh.classify_dns_error("Port-Konflikt: UDP 53 ist belegt durch dnscache"),
            "port_conflict",
        )
        self.assertEqual(
            eh.classify_dns_error("Pre-Flight fehlgeschlagen: TimeoutError: timed out nach 6.0s"),
            "network_timeout",
        )
        self.assertEqual(
            eh.classify_dns_error("HTTP 505 HTTP Version Not Supported von 9.9.9.9"),
            "upstream_error",
        )

    def test_probe_upstream_chain_falls_back_doh_to_dot_then_system_resolver(self) -> None:
        resolver = eh.EncryptedUpstreamResolver(provider=eh.UpstreamProvider.QUAD9_DOH)
        q_dummy = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x1010)
        dot_ok_resp = struct.pack("!HHHHHH", 0x1010, 0x8180, 1, 1, 0, 0) + q_dummy[12:]

        try:
            # 1) DoH schlaegt fehl -> DoT (Port 853) uebernimmt sauber
            with (
                mock.patch.object(resolver, "_resolve_doh", return_value=None),
                mock.patch.object(eh, "query_dot_pinned", return_value=(dot_ok_resp, "")) as mock_dot,
                mock.patch.object(eh.time, "sleep", return_value=None),
            ):
                ok_dot, stage_dot, det_dot = resolver.probe_upstream_chain("example.com", timeout=3.0)
            self.assertTrue(ok_dot)
            self.assertEqual(stage_dot, "dot")
            self.assertIn("DoT", det_dot)
            self.assertGreaterEqual(mock_dot.call_count, 1)

            # 2) DoH & DoT blockiert -> System-Resolver-Diagnose meldet system_resolver
            with (
                mock.patch.object(resolver, "_resolve_doh", return_value=None),
                mock.patch.object(eh, "query_dot_pinned", return_value=(None, "TimeoutError: timed out")),
                mock.patch.object(eh.time, "sleep", return_value=None),
                mock.patch.object(
                    eh.socket,
                    "getaddrinfo",
                    return_value=[(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))],
                ),
            ):
                ok_sys, stage_sys, _det_sys = resolver.probe_upstream_chain("example.com", timeout=3.0)
            self.assertTrue(ok_sys)
            self.assertEqual(stage_sys, "system_resolver")
        finally:
            resolver.close()

    def test_start_with_fail_open_switches_upstream_or_applies_system_dns_without_loopback_deadlock(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)

            # Fall 1: Port-53-Konflikt -> paused_port_conflict, kein Fail-Open-Overwrite & kein Adapter-DNS-Change
            with (
                mock.patch.object(svc, "start", return_value=(False, "Port-Konflikt: Port 53 belegt durch SharedAccess")),
                mock.patch.object(svc.recovery, "apply_fail_open_system_dns") as mock_fail_open,
            ):
                ok_pc, _msg_pc, meta_pc = svc.start_with_fail_open(bind_adapters=["Ethernet"])
            self.assertFalse(ok_pc)
            self.assertEqual(meta_pc["mode"], "paused_port_conflict")
            mock_fail_open.assert_not_called()

            # Fall 2: Durchgaengiger Timeout auf DoH/DoT -> automatisches Fail-Open auf System-DNS
            with (
                mock.patch.object(svc, "start", return_value=(False, "TimeoutError: timed out bei example.com")),
                mock.patch.object(
                    svc.upstream,
                    "probe_upstream_chain",
                    return_value=(True, "system_resolver", "System-Resolver OK"),
                ),
                mock.patch.object(
                    svc.recovery,
                    "apply_fail_open_system_dns",
                    return_value=(True, "Fail-Open aktiv"),
                ) as mock_fail_open2,
            ):
                ok_fo, msg_fo, meta_fo = svc.start_with_fail_open(
                    bind_adapters=["Ethernet"],
                    prefer_system_doh_on_failure=True,
                )
            self.assertTrue(ok_fo)
            self.assertEqual(meta_fo["mode"], "fail_open_system_dns")
            self.assertTrue(meta_fo["system_dns_ok"])
            self.assertIn("Fail-Open", msg_fo)
            mock_fail_open2.assert_called_once_with(["Ethernet"])

    def test_recovery_manager_normalizes_nullbytes_on_backup_and_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ps_scripts: list[str] = []

            def fake_ps(script: str, timeout: int = 15):
                ps_scripts.append(script)
                return 0, "", ""

            mgr = eh.WindowsDnsRecoveryManager(Path(tmp) / "eh_null_backup.json", run_ps_fn=fake_ps)
            mgr._write_backup_file(
                {
                    "Ethernet": {
                        "ipv4_is_dhcp": False,
                        "ipv4_servers": ["192.168.178.1\x00"],
                        "ipv6_is_dhcp": True,
                        "ipv6_servers": ["fd00::1\x00"],
                    }
                },
                active=True,
            )
            with mock.patch.object(eh.os, "name", "nt"):
                ok, _msg = mgr.restore_dns_from_backup()
            self.assertTrue(ok)
            joined = "\n".join(ps_scripts)
            self.assertNotIn("\x00", joined)
            self.assertIn("'192.168.178.1'", joined)


class TestSymbiontEventHorizonHardening(unittest.TestCase):
    """Symbiont Bug #4: RFC 8767 Serve-Stale Fallback, USER_STOPPED Kill-Switch-Guard & Burst-Limit."""

    @staticmethod
    def _build_a_reply(query_packet: bytes, ipv4: str = "93.184.216.34", ttl: int = 30) -> bytes:
        parsed = eh.parse_dns_query(query_packet)
        assert parsed is not None
        tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
        question = query_packet[12:q_end]
        header = struct.pack("!HHHHHH", tx_id, 0x8180 | (req_flags & 0x0100), 1, 1, 0, 0)
        rdata = socket.inet_aton(ipv4)
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, ttl, len(rdata)) + rdata
        return header + question + answer

    def test_rfc8767_serve_stale_cache_returns_cached_answer_when_upstream_fails(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            q1 = eh.build_dns_query_packet("stale-ok.example", qtype=1, tx_id=0x1111)
            q2 = eh.build_dns_query_packet("stale-ok.example", qtype=1, tx_id=0x2222)
            resp1 = self._build_a_reply(q1, ipv4="93.184.216.34", ttl=30)

            with mock.patch.object(svc.upstream, "resolve", return_value=resp1):
                first = svc.handle_dns_packet(q1)
            self.assertEqual(struct.unpack("!H", first[2:4])[0] & 0x000F, 0)

            # Eintrag im Cache knapp ueber Ablaufzeit setzen (innerhalb der 900s Stale-Grace-Period)
            key = ("stale-ok.example", 1, 1)
            with svc.response_cache._lock:
                _exp, payload = svc.response_cache._store[key]
                svc.response_cache._store[key] = (eh.time.monotonic() - 5.0, payload)

            # Upstream faellt komplett aus -> RFC 8767 Serve-Stale liefert gecachte Antwort statt SERVFAIL
            with mock.patch.object(svc.upstream, "resolve", return_value=None):
                second = svc.handle_dns_packet(q2)
            self.assertEqual(struct.unpack("!H", second[:2])[0], 0x2222)
            self.assertEqual(struct.unpack("!H", second[2:4])[0] & 0x000F, 0)

    def test_sync_wireguard_state_never_arms_kill_switch_when_user_stopped(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc._running = True
            svc.set_auto_kill_switch(True)
            svc.sync_wireguard_state(True, user_stopped=False)
            self.assertNotEqual(svc.get_stats().mode, eh.BlackholeMode.KILL_SWITCH.value)

            # Manueller Stopp (USER_STOPPED) darf Kill-Switch NIEMALS ausloesen
            svc.sync_wireguard_state(False, user_stopped=True)
            self.assertNotEqual(svc.get_stats().mode, eh.BlackholeMode.KILL_SWITCH.value)

            # Ungeplanter Drop (user_stopped=False) darf Kill-Switch bei expliziter Aktivierung ausloesen
            svc.sync_wireguard_state(True, user_stopped=False)
            svc.sync_wireguard_state(False, user_stopped=False)
            self.assertEqual(svc.get_stats().mode, eh.BlackholeMode.KILL_SWITCH.value)

    def test_doh_rate_limit_burst_handles_system_burst_without_dropping_queries(self) -> None:
        resolver = eh.EncryptedUpstreamResolver(eh.UpstreamProvider.QUAD9_DOH)
        try:
            self.assertGreaterEqual(resolver._doh_limiter.rate, 45.0)
            self.assertGreaterEqual(resolver._doh_limiter.burst, 90.0)
            # 60 parallele Burst-Queries duerfen nicht vom Token-Bucket verworfen werden
            self.assertTrue(all(resolver._doh_limiter.allow() for _ in range(60)))
        finally:
            resolver.close()


class TestEventHorizonFix5InternetGateAndZeroZombies(unittest.TestCase):
    """Regressions-Tests fuer FIX 5: 1.5s Internet-Gate, max 2.5s Timeout & 0 Zombie-Logs nach stop()."""

    def test_fix5_hard_timeout_constants_and_fast_internet_gate_abort_under_2s(self) -> None:
        self.assertLessEqual(eh.DOH_TIMEOUT_SEC, 2.5)
        self.assertLessEqual(eh.INTERNET_GATE_TIMEOUT_SEC, 1.5)

        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger(), bind_port=0)
            t0 = eh.time.monotonic()
            with (
                mock.patch.object(eh.socket, "create_connection", side_effect=OSError("Network unreachable")),
                mock.patch.object(svc.recovery, "backup_and_apply_localhost_dns") as mock_apply_dns,
                mock.patch.object(svc.upstream, "probe_upstream_chain") as mock_probe,
            ):
                ok, msg, meta = svc.start_with_fail_open(
                    bind_adapters=["Ethernet"],
                    require_internet_gate=True,
                )
            elapsed = eh.time.monotonic() - t0
            self.assertFalse(ok)
            self.assertLess(elapsed, 2.0)
            self.assertEqual(meta["mode"], "offline_aborted")
            self.assertIn("Internet-Pre-Check", msg)
            mock_apply_dns.assert_not_called()
            mock_probe.assert_not_called()
            self.assertFalse(svc.is_running)

    def test_fix5_stop_cancels_upstream_immediately_and_emits_zero_zombie_upstream_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger(), bind_port=0)
            ok_start, _ = svc.start(bind_adapters=None, require_internet_gate=False)
            self.assertTrue(ok_start)

            # Stoppen -> muss stop_event sofort an Upstream durchreichen
            svc.stop(restore_dns=False)
            stop_idx = next(
                (i for i, (_lvl, m) in enumerate(logs) if "Event Horizon DNS-Filter gestoppt" in m),
                -1,
            )
            self.assertGreaterEqual(stop_idx, 0)
            self.assertTrue(svc.upstream.is_stopped())

            # Nach stop(): jeder Upstream-Versuch / Probe / Fehlerlog bricht sofort lautlos ab
            q = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x4321)
            with mock.patch.object(svc.upstream._https_pool, "post_doh") as mock_post:
                self.assertIsNone(svc.upstream.resolve(q))
                ok_p, stage_p, _ = svc.upstream.probe_upstream_chain("example.com", timeout=2.5)
                self.assertFalse(ok_p)
                self.assertEqual(stage_p, "cancelled")
                svc.upstream._log_upstream_error("zombie_key", "HTTP/2-DoH-Fehler Zombie")
                self.assertEqual(svc.handle_dns_packet(q), b"")
                mock_post.assert_not_called()

            # Null [Upstream]- oder SERVFAIL-Warnungen nach 'gestoppt'!
            trailing = logs[stop_idx + 1 :]
            self.assertEqual(trailing, [])


class TestEventHorizonFix1KillSwitchGating(unittest.TestCase):
    """FIX 1: Explizites vpn_killswitch_armed-Flag — niemals Kill-Switch im LAN-Only-Modus oder nach Auto-Rollback."""

    def test_killswitch_never_arms_for_unverified_tunnel_or_lan_only_and_lifts_immediately(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc._running = True
            svc.set_auto_kill_switch(True)
            self.assertFalse(svc.vpn_killswitch_armed)

            # 1) Unverifizierter Tunnel (z. B. startet noch oder KEIN INTERNET) darf Kill-Switch NIEMALS scharfschalten
            svc.sync_wireguard_state(
                tunnel_active=True,
                tunnel_name="SampleClient",
                tunnel_service_stopped=False,
                tunnel_verified=False,
            )
            self.assertFalse(svc.vpn_killswitch_armed)

            # Auto-Rollback / Stopp des unverifizierten Tunnels darf KEINEN Kill-Switch ausloesen
            svc.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name="SampleClient",
                tunnel_service_stopped=True,
                tunnel_verified=False,
            )
            self.assertFalse(svc.vpn_killswitch_armed)
            self.assertNotEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)
            act, _, _, _ = svc.evaluate_domain("example.com")
            self.assertNotEqual(act, "KILL-SWITCH")

            # 2) Erst wenn Tunnel VERIFIZIERT ONLINE ist, wird vpn_killswitch_armed=True
            svc.sync_wireguard_state(
                tunnel_active=True,
                tunnel_name="ExternalVPN",
                tunnel_service_stopped=False,
                tunnel_verified=True,
            )
            self.assertTrue(svc.vpn_killswitch_armed)
            self.assertTrue(svc.get_stats().vpn_killswitch_armed)

            # Unerwarteter VPN-Drop nach verifiziertem Online-Betrieb -> Kill-Switch greift
            svc.sync_wireguard_state(
                tunnel_active=False,
                tunnel_name="ExternalVPN",
                tunnel_service_stopped=True,
            )
            self.assertEqual(svc.mode, eh.BlackholeMode.KILL_SWITCH)

            # 3) Wechsel in LAN-Only / Heimnetz-Schutz / Auto-Rollback hebt Kill-Switch SOFORT auf!
            lifted = svc.disarm_vpn_killswitch(reason="LAN-Only Ethernet", lan_only=True)
            self.assertTrue(lifted)
            self.assertFalse(svc.vpn_killswitch_armed)
            self.assertTrue(svc.lan_only_mode)
            self.assertEqual(svc.mode, eh.BlackholeMode.SCIENTIFIC)
            act2, _, _, _ = svc.evaluate_domain("example.com")
            self.assertEqual(act2, "ALLOWED")


class TestV240EventHorizonVpnAndFreezeFixes(unittest.TestCase):
    """Verifiziert v2.4.0 FIX 1 (IPv4-First/WireGuard-DNS/[::1]-Probe) und FIX 3 (Stop-Reihenfolge & 2s Query-Timeout)."""

    def test_ipv4_only_vpn_enforces_af_inet_and_logs_structured_upstream_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger())
            resolver = svc.upstream
            resolver.set_force_ipv4(True)
            self.assertTrue(resolver.force_ipv4)

            # 1) IPv6-Ziel muss bei force_ipv4=True sofort abgewiesen werden (kein IPv6-Socket-Versuch)
            with mock.patch.object(eh.socket, "create_connection") as mock_conn:
                with self.assertRaises(OSError) as ctx_v6:
                    eh._create_socket_connection("2620:fe::fe", 443, timeout=2.5, force_ipv4=True, protocol="DoH")
            mock_conn.assert_not_called()
            self.assertIn("IPv6", str(ctx_v6.exception))
            self.assertIn("DoH", str(ctx_v6.exception))

            # 2) IPv4-Ziel nutzt socket.AF_INET und formatiert strukturierte Exception (IP, Port, IPv4, Protokoll)
            with (
                mock.patch.object(
                    eh.socket,
                    "getaddrinfo",
                    return_value=[(eh.socket.AF_INET, eh.socket.SOCK_STREAM, 6, "", ("9.9.9.9", 443))],
                ) as mock_gai,
                mock.patch.object(eh.socket, "create_connection", side_effect=TimeoutError("timed out")),
            ):
                with self.assertRaises(OSError) as ctx_v4:
                    eh._create_socket_connection("dns.quad9.net", 443, timeout=2.5, force_ipv4=True, protocol="DoH")
            self.assertEqual(mock_gai.call_args[0][2], eh.socket.AF_INET)
            err_msg = str(ctx_v4.exception)
            self.assertIn("9.9.9.9:443", err_msg)
            self.assertIn("IPv4", err_msg)
            self.assertIn("DoH", err_msg)
            self.assertIn("TimeoutError", err_msg)

    def test_wireguard_tunnel_dns_uses_direct_udp53_with_tcp53_fallback_never_doh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp))
            svc.set_upstream(eh.UpstreamProvider.WIREGUARD_DNS, wireguard_dns_ip="10.2.0.1")
            resolver = svc.upstream
            q = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x1234)
            ok_resp = eh.build_blackhole_response(q, use_nxdomain=False)

            with (
                mock.patch.object(eh, "post_doh_http2_pinned") as mock_h2,
                mock.patch.object(resolver._https_pool, "post_doh") as mock_h1,
                mock.patch.object(resolver, "_resolve_udp_with_detail", return_value=(None, "Timeout UDP/53")),
                mock.patch.object(resolver, "_resolve_tcp_with_detail", return_value=(ok_resp, "")) as mock_tcp,
            ):
                ok_probe, stage, detail = resolver.probe_upstream_chain("example.com", timeout=2.5)
                resolved = resolver.resolve(q)

            self.assertTrue(ok_probe)
            self.assertEqual(stage, "wireguard_dns")
            self.assertIn("10.2.0.1:53", detail)
            self.assertIn("UDP/TCP", detail)
            self.assertEqual(resolved, ok_resp)
            self.assertGreaterEqual(mock_tcp.call_count, 2)
            mock_h2.assert_not_called()
            mock_h1.assert_not_called()

    def test_ipv6_loopback_ready_requires_live_probe_and_stop_restores_dns_before_socket_close(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)

            # 1) Wenn IPv6-Loopback-Probe fehlschlaegt -> _ipv6_loopback_ready bleibt False
            with (
                mock.patch.object(svc, "_run_local_bind_selftest", return_value=(True, "OK")),
                mock.patch.object(svc, "_probe_ipv6_loopback_listener", return_value=False),
            ):
                ok_s, _ = svc.start(bind_adapters=None, require_internet_gate=False)
            self.assertTrue(ok_s)
            self.assertFalse(svc.recovery._ipv6_loopback_ready)

            # 2) stop(restore_dns=True) muss restore_dns_from_backup() VOR Schliessen der Sockets aufrufen
            call_order: list[str] = []
            orig_udp_close = svc._udp_sock.close if svc._udp_sock is not None else None

            class _SockProxy:
                def __init__(self, real_sock: Any, name: str) -> None:
                    self._real = real_sock
                    self._name = name

                def close(self) -> None:
                    call_order.append(f"close_{self._name}")
                    if self._real is not None:
                        self._real.close()

                def __getattr__(self, item: str) -> Any:
                    return getattr(self._real, item)

            if svc._udp_sock is not None:
                svc._udp_sock = _SockProxy(svc._udp_sock, "udp")  # type: ignore[assignment]
            if svc._tcp_sock is not None:
                svc._tcp_sock = _SockProxy(svc._tcp_sock, "tcp")  # type: ignore[assignment]

            def _rec_restore() -> tuple[bool, str]:
                call_order.append("restore_dns")
                return True, "Restored"

            with (
                mock.patch.object(svc.recovery, "has_active_backup", return_value=True),
                mock.patch.object(svc.recovery, "restore_dns_from_backup", side_effect=_rec_restore),
            ):
                svc.stop(restore_dns=True)
            _ = orig_udp_close
            self.assertIn("restore_dns", call_order)
            self.assertIn("close_udp", call_order)
            self.assertLess(call_order.index("restore_dns"), call_order.index("close_udp"))

    def test_dns_query_max_timeout_returns_servfail_fast(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            svc._running = True
            q = eh.build_dns_query_packet("slow.example.com", qtype=1, tx_id=0x55AA)

            def _slow_upstream(_raw: bytes) -> bytes:
                eh.time.sleep(0.5)
                return eh.build_blackhole_response(q, use_nxdomain=False)

            with (
                mock.patch.object(eh, "DNS_QUERY_MAX_TIMEOUT_SEC", 0.12),
                mock.patch.object(svc.upstream, "resolve", side_effect=_slow_upstream),
            ):
                t0 = eh.time.monotonic()
                resp = svc.handle_dns_packet(q)
                elapsed = eh.time.monotonic() - t0
            self.assertLess(elapsed, 0.45)
            # Muss RCODE=2 (SERVFAIL) liefern
            self.assertGreaterEqual(len(resp), 12)
            self.assertEqual(resp[3] & 0x0F, 2)


class TestV241WfpPort53AndLockFixes(unittest.TestCase):
    """Regressions- & Abnahmetests fuer v2.4.1 (WFP-Port-53-Blockade, Timeout-Hierarchie, Pause/Stop-Guard)."""

    def test_wfp_port53_block_case_a_aborts_fast_and_enters_fail_open(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger(), bind_port=0)
            svc.set_wireguard_context(tunnel_name="wg-NL-FREE-92", tunnel_dns="10.2.0.1", tunnel_active=True)

            # Simuliere Fall A: WFP blockiert 127.0.0.1:53 im Kernel -> Timeout auf healthcheck.eventhorizon.local,
            # received_packets_count bleibt 0 bei aktivem WireGuard-Tunnel.
            class _FakeWfpSocket:
                def __init__(self, family: int = socket.AF_INET, _type: int = socket.SOCK_DGRAM) -> None:
                    self._family = family
                    self._is_listener = False

                def setsockopt(self, *_a: Any, **_kw: Any) -> None:
                    pass

                def settimeout(self, _t: float) -> None:
                    pass

                def bind(self, _addr: Any) -> None:
                    if self._family == socket.AF_INET6:
                        raise OSError("IPv6 disabled in test")
                    self._is_listener = True

                def listen(self, _n: int) -> None:
                    pass

                def getsockname(self) -> tuple[str, int]:
                    return ("127.0.0.1", 53535)

                def accept(self) -> tuple[Any, Any]:
                    eh.time.sleep(0.05)
                    raise socket.timeout("accept timeout")

                def sendto(self, _data: bytes, _addr: Any) -> int:
                    return len(_data)

                def recvfrom(self, _bufsize: int) -> tuple[bytes, Any]:
                    if self._is_listener:
                        eh.time.sleep(0.05)
                    raise socket.timeout("timed out")

                def close(self) -> None:
                    pass

            ok_reply = eh.build_blackhole_response(
                eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x1111),
                use_nxdomain=False,
            )

            with (
                mock.patch.object(eh, "check_port_conflict", return_value=(False, "Port frei")),
                mock.patch.object(eh.socket, "socket", side_effect=_FakeWfpSocket),
                mock.patch.object(svc.recovery, "apply_fail_open_system_dns", return_value=(True, "Fail-Open aktiv")) as mock_fo,
                mock.patch.object(svc.upstream, "_resolve_wireguard_dns_direct", return_value=(ok_reply, "")),
                mock.patch.object(svc.upstream._https_pool, "post_doh", side_effect=AssertionError("Darf keine DoH-Schleife fahren!")),
            ):
                t0 = eh.time.monotonic()
                ok, msg, meta = svc.start_with_fail_open(
                    bind_adapters=["Ethernet", "wg-NL-FREE-92"],
                    prefer_system_doh_on_failure=True,
                    require_internet_gate=False,
                )
                elapsed = eh.time.monotonic() - t0

            self.assertLess(elapsed, 1.5)
            self.assertTrue(ok)
            self.assertEqual(meta["mode"], "fail_open_system_dns")
            self.assertEqual(meta["classification"], "wfp_port53_blocked")
            self.assertTrue(meta["wfp_port53_blocked"])
            self.assertIn("[WFP-PORT53-BLOCK]", msg)
            self.assertIn("DNS = 127.0.0.1, 10.2.0.1", msg)
            mock_fo.assert_called_once()
            self.assertFalse(svc.is_running)

    def test_wfp_case_b_healthcheck_passes_and_timeout_hierarchy_exposes_servfail(self) -> None:
        self.assertGreater(eh.PREFLIGHT_CLIENT_TIMEOUT_SEC, eh.DNS_QUERY_MAX_TIMEOUT_SEC)
        self.assertLessEqual(eh.DNS_QUERY_MAX_TIMEOUT_SEC, 2.5)
        self.assertLessEqual(eh.LOCAL_HEALTHCHECK_TIMEOUT_SEC, 1.0)

        with tempfile.TemporaryDirectory() as tmp:
            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), bind_port=0)
            ok_start, _ = svc.start(bind_adapters=None, require_internet_gate=False)
            self.assertTrue(ok_start)
            try:
                # 1) Lokaler Healthcheck auf healthcheck.eventhorizon.local -> < 50 ms mit 127.0.0.1, kein Upstream-Call
                hc_q = eh.build_dns_query_packet(eh.HEALTHCHECK_DOMAIN, qtype=1, tx_id=0x2345)
                with (
                    mock.patch.object(svc.upstream, "resolve", side_effect=AssertionError("Healthcheck darf Upstream nicht aufrufen!")),
                    socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as cli,
                ):
                    cli.settimeout(1.0)
                    t0 = eh.time.monotonic()
                    cli.sendto(hc_q, ("127.0.0.1", svc.bind_port))
                    hc_resp, _ = cli.recvfrom(4096)
                    hc_ms = (eh.time.monotonic() - t0) * 1000.0
                self.assertLess(hc_ms, 500.0)
                self.assertEqual(struct.unpack("!H", hc_resp[:2])[0], 0x2345)
                self.assertEqual(struct.unpack("!H", hc_resp[2:4])[0] & 0x000F, 0)
                self.assertIn(socket.inet_aton("127.0.0.1"), hc_resp[-4:])

                # 2) Upstream-Fehler bei aktivem Healthcheck liefert RCODE=2 (SERVFAIL) mit echter Ursache
                def _fail_upstream(_raw: bytes) -> None:
                    svc.upstream.last_error = "[network_timeout] [UDP -> 10.2.0.1:53 | IPv4] TimeoutError: timed out"
                    return None

                with mock.patch.object(svc.upstream, "resolve", side_effect=_fail_upstream):
                    ok_pf, msg_pf = svc._run_local_bind_selftest(verify_upstream=True, max_attempts=1)
                self.assertFalse(ok_pf)
                self.assertIn("RCODE=2", msg_pf)
                self.assertIn("10.2.0.1:53", msg_pf)
                self.assertIn("TimeoutError", msg_pf)

                # 3) Fall B: Healthcheck + Upstream OK -> True
                with mock.patch.object(
                    svc.upstream,
                    "resolve",
                    side_effect=lambda raw: raw[:2] + b"\x81\x80" + raw[4:],
                ):
                    ok_b, _msg_b = svc._run_local_bind_selftest(verify_upstream=True, max_attempts=1)
                self.assertTrue(ok_b, _msg_b)
            finally:
                svc.stop(restore_dns=False)

    def test_stop_restores_tunnel_fallback_dns_without_loopback_only_and_guards_inactive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            ps_scripts: list[str] = []

            def _fake_ps(script: str, timeout: int = 12):
                ps_scripts.append(script)
                return 0, "", ""

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger(), bind_port=0, run_ps_fn=_fake_ps)

            # Inaktiv: stop() & pause_for_seconds() sind sofortiges No-Op ohne Warning-Spam / Timer
            self.assertFalse(svc.pause_for_seconds(300))
            self.assertEqual(svc._paused_until_ts, 0.0)
            self.assertTrue(any("nicht aktiv" in m for lvl, m in logs if lvl == "info"))

            ok_noop, msg_noop = svc.stop(restore_dns=True)
            self.assertTrue(ok_noop)
            self.assertIn("inaktiv", msg_noop)
            self.assertFalse(any(lvl == "warn" for lvl, _ in logs))

            # Aktiver Backup-Restore bei Tunnel mit Loopback-Snapshot -> muss echte Tunnel-DNS 10.2.0.1 herstellen!
            backup_path = Path(tmp) / "event_horizon_dns_backup.json"
            backup_path.write_text(
                json.dumps(
                    {
                        "active": True,
                        "adapters": {"wg-NL-FREE-92": ["127.0.0.1"]},
                        "tunnel_fallback_dns": {"wg-NL-FREE-92": ["10.2.0.1"]},
                    }
                ),
                encoding="utf-8",
            )
            svc.set_wireguard_context(tunnel_name="wg-NL-FREE-92", tunnel_dns="10.2.0.1", tunnel_active=True)
            with mock.patch.object(eh.os, "name", "nt"):
                svc.stop(restore_dns=True)

            self.assertTrue(any("10.2.0.1" in sc and "Set-DnsClientServerAddress" in sc for sc in ps_scripts))
            self.assertFalse(svc.recovery.has_active_backup())


class TestV242Ipv6DeadEndAaaaFilter(unittest.TestCase):
    """v2.4.2 FIX 4: Deterministischer AAAA-Filter (NOERROR / 0 Answers) bei IPv4-only-VPN."""

    @staticmethod
    def _build_a_reply(query_packet: bytes, ipv4: str = "93.184.216.34", ttl: int = 120) -> bytes:
        parsed = eh.parse_dns_query(query_packet)
        assert parsed is not None
        tx_id, req_flags, _qname, _qtype, qclass, q_end = parsed
        question = query_packet[12:q_end]
        header = struct.pack("!HHHHHH", tx_id, 0x8180 | (req_flags & 0x0100), 1, 1, 0, 0)
        rdata = socket.inet_aton(ipv4)
        answer = struct.pack("!HHHIH", 0xC00C, 1, qclass, ttl, len(rdata)) + rdata
        return header + question + answer

    def test_aaaa_returns_immediate_nodata_noerror_while_a_resolves_and_logs_once(self) -> None:
        self.assertEqual(eh.EVENT_HORIZON_VERSION, "2.4.2-ml")
        with tempfile.TemporaryDirectory() as tmp:
            logs: list[tuple[str, str]] = []

            class _RecLogger:
                def info(self, msg: str) -> None:
                    logs.append(("info", msg))

                def warn(self, msg: str) -> None:
                    logs.append(("warn", msg))

                def error(self, msg: str) -> None:
                    logs.append(("error", msg))

                def ok(self, msg: str) -> None:
                    logs.append(("ok", msg))

            svc = eh.EventHorizonDnsService(state_dir=Path(tmp), logger=_RecLogger(), bind_port=0)

            # Aktivierung muss genau einmal die geforderte Logzeile ausgeben
            svc.set_strip_aaaa_when_ipv4_only(True)
            svc.set_strip_aaaa_when_ipv4_only(True)
            self.assertTrue(svc.strip_aaaa_when_ipv4_only)
            expected_log = (
                "[EventHorizon] IPv4-only-VPN erkannt -> AAAA-Filter aktiv "
                "(verhindert IPv6-Timeouts in Spielen/Apps)."
            )
            matching_logs = [m for _, m in logs if m == expected_log]
            self.assertEqual(len(matching_logs), 1, f"Logs waren: {logs}")

            # AAAA (QTYPE 28) -> sofort NOERROR (RCODE=0) mit ANCOUNT=0 und 0 Upstream-Aufrufen!
            q_aaaa = eh.build_dns_query_packet("example.com", qtype=28, tx_id=0xAAAA)
            with mock.patch.object(
                svc.upstream,
                "resolve",
                side_effect=AssertionError("AAAA-Query darf bei aktivem AAAA-Filter keinen Upstream rufen!"),
            ):
                resp_aaaa = svc.handle_dns_packet(q_aaaa)
            self.assertIsNotNone(resp_aaaa)
            assert resp_aaaa is not None
            tx_id, flags, qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", resp_aaaa[:12])
            self.assertEqual(tx_id, 0xAAAA)
            self.assertEqual(flags & 0x000F, 0)  # NOERROR (kein NXDOMAIN=3, kein SERVFAIL=2)
            self.assertEqual(qdcount, 1)
            self.assertEqual(ancount, 0)
            self.assertEqual(nscount, 0)
            self.assertEqual(arcount, 0)

            # A (QTYPE 1) -> wird normal ueber Upstream aufgeloest und liefert IPv4-Antwort
            q_a = eh.build_dns_query_packet("example.com", qtype=1, tx_id=0x4444)
            fake_a_reply = self._build_a_reply(q_a, ipv4="93.184.216.34")
            with mock.patch.object(svc.upstream, "resolve", return_value=fake_a_reply) as mock_up:
                resp_a = svc.handle_dns_packet(q_a)
            mock_up.assert_called_once()
            self.assertEqual(resp_a, fake_a_reply)

            # Tunnel-Stopp deaktiviert AAAA-Filter sofort automatisch
            svc.sync_wireguard_state(tunnel_active=False, tunnel_name="wg-NL-FREE-92", lan_only=True)
            self.assertFalse(svc.strip_aaaa_when_ipv4_only)


if __name__ == "__main__":
    unittest.main()







