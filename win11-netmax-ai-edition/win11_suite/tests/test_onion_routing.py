# SPDX-License-Identifier: MIT
"""Unit tests for the strictly isolated Onion-Routing (Tor) plugin module."""
from __future__ import annotations

import hashlib
import io
import socket
import struct
import sys
import tarfile
import tempfile
import threading
import unittest
from pathlib import Path
from typing import List, Optional

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from modules.onion_routing.plugin_entry import shutdown_onion_routing_safe
from modules.onion_routing.proxy_backup import (
    LOCAL_PROXY_BYPASS_ENTRIES,
    ProxySnapshot,
    SystemProxyBackupManager,
    build_safe_proxy_override,
)
from modules.onion_routing.tor_checker import socks5h_connect
from modules.onion_routing.tor_manager import (
    RESERVED_TOR_PORTS,
    OnionRoutingController,
    OnionState,
    find_free_port_pair,
    parse_sha256_for_filename,
    safe_extract_tar_gz,
)


class _InMemoryProxyBackend:
    """Fake Windows WinINET proxy backend recording all reads, writes, and restores."""

    def __init__(
        self,
        proxy_enable: Optional[int] = 0,
        proxy_server: Optional[str] = None,
        proxy_override: Optional[str] = "mycorp.internal;<local>",
        auto_config_url: Optional[str] = "http://wpad.local/wpad.dat",
        fail_on_apply: bool = False,
    ) -> None:
        self.proxy_enable = proxy_enable
        self.proxy_server = proxy_server
        self.proxy_override = proxy_override
        self.auto_config_url = auto_config_url
        self.fail_on_apply = fail_on_apply
        self.apply_calls: List[tuple] = []
        self.restore_calls: List[ProxySnapshot] = []

    def read_current(self) -> ProxySnapshot:
        return ProxySnapshot(
            proxy_enable=self.proxy_enable,
            proxy_server=self.proxy_server,
            proxy_override=self.proxy_override,
            auto_config_url=self.auto_config_url,
            created_at_epoch=1700000000.0,
            owner_pid=1234,
        )

    def apply_socks_proxy(self, host: str, port: int, proxy_override: str) -> None:
        if self.fail_on_apply:
            raise OSError("Simulated registry write failure")
        self.apply_calls.append((host, port, proxy_override))
        self.proxy_enable = 1
        self.proxy_server = f"socks={host}:{port}"
        self.proxy_override = proxy_override
        self.auto_config_url = None

    def restore_snapshot(self, snapshot: ProxySnapshot) -> None:
        self.restore_calls.append(snapshot)
        self.proxy_enable = snapshot.proxy_enable
        self.proxy_server = snapshot.proxy_server
        self.proxy_override = snapshot.proxy_override
        self.auto_config_url = snapshot.auto_config_url


class TestProxyBackupAndBypass(unittest.TestCase):
    def test_safe_proxy_override_excludes_localhost_and_private_lan(self) -> None:
        merged = build_safe_proxy_override("custom.internal; localhost ; <local>")
        parts = [p.lower() for p in merged.split(";")]
        for required in ("localhost", "127.0.0.1", "::1", "[::1]", "10.*", "172.16.*", "192.168.*", "fritz.box"):
            self.assertIn(required, parts)
        self.assertIn("custom.internal", parts)
        self.assertEqual(parts[-1], "<local>")
        # No duplicate localhost entries
        self.assertEqual(parts.count("localhost"), 1)
        self.assertEqual(parts.count("<local>"), 1)
        self.assertGreaterEqual(len(LOCAL_PROXY_BYPASS_ENTRIES), 20)

    def test_backup_apply_and_exact_restore(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backup_file = Path(tmp) / "proxy_backup.json"
            backend = _InMemoryProxyBackend(
                proxy_enable=0,
                proxy_server="oldproxy:8080",
                proxy_override="intra.local",
                auto_config_url="http://pac.local/proxy.pac",
            )
            mgr = SystemProxyBackupManager(backup_file, backend=backend)

            ok, _msg = mgr.enable_tor_proxy("127.0.0.1", 9064)
            self.assertTrue(ok)
            self.assertTrue(backup_file.is_file())
            self.assertEqual(backend.proxy_enable, 1)
            self.assertEqual(backend.proxy_server, "socks=127.0.0.1:9064")
            self.assertIn("127.0.0.1", backend.proxy_override or "")
            self.assertIn("192.168.*", backend.proxy_override or "")
            self.assertIsNone(backend.auto_config_url)

            ok_r, _msg_r = mgr.restore()
            self.assertTrue(ok_r)
            self.assertFalse(backup_file.is_file())
            self.assertEqual(backend.proxy_enable, 0)
            self.assertEqual(backend.proxy_server, "oldproxy:8080")
            self.assertEqual(backend.proxy_override, "intra.local")
            self.assertEqual(backend.auto_config_url, "http://pac.local/proxy.pac")

    def test_crash_recovery_restores_stale_backup_on_next_boot(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backup_file = Path(tmp) / "proxy_backup.json"
            backend = _InMemoryProxyBackend(proxy_enable=0, proxy_server=None, proxy_override=None, auto_config_url=None)
            mgr1 = SystemProxyBackupManager(backup_file, backend=backend)
            ok, _ = mgr1.enable_tor_proxy("127.0.0.1", 9072)
            self.assertTrue(ok)
            self.assertEqual(backend.proxy_enable, 1)

            # Simulate process crash: create a fresh manager instance pointing to same backup file
            mgr2 = SystemProxyBackupManager(backup_file, backend=backend)
            recovered, _msg = mgr2.recover_from_crash_if_needed()
            self.assertTrue(recovered)
            self.assertFalse(backup_file.is_file())
            self.assertEqual(backend.proxy_enable, 0)
            self.assertIsNone(backend.proxy_server)

    def test_failed_apply_rolls_back_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            backup_file = Path(tmp) / "proxy_backup.json"
            backend = _InMemoryProxyBackend(proxy_enable=0, fail_on_apply=True)
            mgr = SystemProxyBackupManager(backup_file, backend=backend)
            ok, _ = mgr.enable_tor_proxy("127.0.0.1", 9066)
            self.assertFalse(ok)
            self.assertFalse(backup_file.is_file())
            self.assertEqual(len(backend.restore_calls), 1)


class TestDynamicPortsAndArchiveSecurity(unittest.TestCase):
    def test_dynamic_ports_skip_occupied_and_reserved_tor_browser_ports(self) -> None:
        # Hold 9060 busy to simulate another service/instance
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        busy_port = blocker.getsockname()[1]
        blocker.listen(1)
        try:
            p1, p2 = find_free_port_pair(start_port=busy_port, end_port=busy_port + 30)
            self.assertNotEqual(p1, busy_port)
            self.assertNotEqual(p2, busy_port)
            self.assertNotEqual(p1, p2)
            self.assertNotIn(p1, RESERVED_TOR_PORTS)
            self.assertNotIn(p2, RESERVED_TOR_PORTS)
        finally:
            blocker.close()

    def test_default_port_scan_never_returns_9050_or_9150(self) -> None:
        p1, p2 = find_free_port_pair(start_port=9050, end_port=9170)
        self.assertNotIn(p1, RESERVED_TOR_PORTS)
        self.assertNotIn(p2, RESERVED_TOR_PORTS)

    def test_sha256_parsing_and_verified_tar_extraction(self) -> None:
        sample = (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa  other.tar.gz\n"
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef *tor-expert-bundle-windows-x86_64-14.0.tar.gz\n"
        )
        parsed = parse_sha256_for_filename(sample, "tor-expert-bundle-windows-x86_64-14.0.tar.gz")
        self.assertEqual(parsed, "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            archive = tmp_path / "bundle.tar.gz"
            exe_name = "tor.exe" if sys.platform == "win32" else "tor"
            with tarfile.open(archive, "w:gz") as tf:
                payload = b"#!/bin/sh\necho tor\n"
                info = tarfile.TarInfo(name=f"tor/{exe_name}")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))

            good_sha = hashlib.sha256(archive.read_bytes()).hexdigest()
            ctrl = OnionRoutingController(
                data_dir=tmp_path / "data",
                suite_dir=tmp_path / "suite",
                proxy_backend=_InMemoryProxyBackend(),
            )
            # Default state MUST be OFF
            self.assertEqual(ctrl.get_status().state, OnionState.OFF)

            # Wrong checksum must be rejected
            ok_bad, msg_bad = ctrl.install_tor_bundle_from_archive(archive, expected_sha256="f" * 64)
            self.assertFalse(ok_bad)
            self.assertIn("SHA-256", msg_bad)

            # Valid checksum must succeed
            ok_good, bin_path = ctrl.install_tor_bundle_from_archive(archive, expected_sha256=good_sha)
            self.assertTrue(ok_good)
            self.assertTrue(Path(bin_path).is_file())

    def test_tar_path_traversal_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            evil_tar = tmp_path / "evil.tar.gz"
            with tarfile.open(evil_tar, "w:gz") as tf:
                data = b"pwn"
                info = tarfile.TarInfo(name="../escaped.txt")
                info.size = len(data)
                tf.addfile(info, io.BytesIO(data))

            with self.assertRaises(ValueError):
                safe_extract_tar_gz(evil_tar, tmp_path / "out")


class TestSocks5hAndControlPortProtocol(unittest.TestCase):
    def test_socks5h_connect_uses_domain_atyp_0x03_for_zero_dns_leak(self) -> None:
        captured_req = bytearray()
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(1)

        def _server() -> None:
            conn, _ = srv.accept()
            try:
                greeting = conn.recv(3)
                assert greeting == b"\x05\x01\x00"
                conn.sendall(b"\x05\x00")
                req = conn.recv(512)
                captured_req.extend(req)
                # Reply: VER=5, REP=0 (OK), RSV=0, ATYP=1 (IPv4), 0.0.0.0:0
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            finally:
                conn.close()

        t = threading.Thread(target=_server, daemon=True)
        t.start()
        try:
            sock = socks5h_connect("127.0.0.1", port, "check.torproject.org", 443, timeout_sec=3.0)
            sock.close()
        finally:
            t.join(timeout=2.0)
            srv.close()

        # Verify VER=5, CMD=1(CONNECT), RSV=0, ATYP=3(DOMAINNAME -> remote Tor DNS)
        self.assertGreaterEqual(len(captured_req), 4)
        self.assertEqual(bytes(captured_req[:4]), b"\x05\x01\x00\x03")
        domain_len = captured_req[4]
        domain = bytes(captured_req[5 : 5 + domain_len]).decode("ascii")
        dest_port = struct.unpack("!H", bytes(captured_req[5 + domain_len : 7 + domain_len]))[0]
        self.assertEqual(domain, "check.torproject.org")
        self.assertEqual(dest_port, 443)

    def test_control_port_cookie_auth_and_newnym_rotation(self) -> None:
        received_cmds: List[str] = []
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        cport = srv.getsockname()[1]
        srv.listen(1)

        def _ctrl_server() -> None:
            conn, _ = srv.accept()
            try:
                f = conn.makefile("rwb", buffering=0)
                line1 = f.readline().decode("ascii").strip()
                received_cmds.append(line1)
                f.write(b"250 OK\r\n")
                line2 = f.readline().decode("ascii").strip()
                received_cmds.append(line2)
                f.write(b"250 OK\r\n")
            finally:
                conn.close()

        t = threading.Thread(target=_ctrl_server, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            cookie_file = tmp_path / "cookie"
            cookie_bytes = b"\xde\xad\xbe\xef" * 8
            cookie_file.write_bytes(cookie_bytes)

            ctrl = OnionRoutingController(
                data_dir=tmp_path / "data",
                suite_dir=tmp_path / "suite",
                proxy_backend=_InMemoryProxyBackend(),
            )
            ctrl._status.state = OnionState.ACTIVE
            ctrl._status.control_port = cport
            ctrl._active_cookie_file = cookie_file

            ok, _msg = ctrl.request_new_identity()
            self.assertTrue(ok)
            self.assertEqual(ctrl.get_status().identity_rotations, 1)

        t.join(timeout=2.0)
        srv.close()
        self.assertEqual(received_cmds[0], f"AUTHENTICATE {cookie_bytes.hex()}")
        self.assertEqual(received_cmds[1], "SIGNAL NEWNYM")

    def test_shutdown_hook_is_always_safe_and_idempotent(self) -> None:
        shutdown_onion_routing_safe()
        shutdown_onion_routing_safe()


class TestSimulatedTorLifecycle(unittest.TestCase):
    def test_full_start_bootstrap_proxy_and_clean_stop(self) -> None:
        if sys.platform == "win32":
            self.skipTest("POSIX executable stub test runs on Linux CI")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            fake_tor = tmp_path / "tor"
            fake_tor.write_text(
                "#!/bin/sh\n"
                "echo 'Nov 01 00:00:00.000 [notice] Bootstrapped 25% (loading_status): Loading networkstatus'\n"
                "echo 'Nov 01 00:00:01.000 [notice] Bootstrapped 100% (done): Done'\n"
                "sleep 30\n",
                encoding="utf-8",
            )
            fake_tor.chmod(0o755)

            backend = _InMemoryProxyBackend(proxy_enable=0, proxy_server=None, proxy_override="orig.local")
            ctrl = OnionRoutingController(
                data_dir=tmp_path / "data",
                suite_dir=tmp_path / "suite",
                proxy_backend=backend,
            )
            ok_set, _ = ctrl.set_custom_tor_binary(fake_tor)
            self.assertTrue(ok_set)

            ok_start, _msg = ctrl.start(enable_system_proxy=True, bootstrap_timeout_sec=10.0)
            self.assertTrue(ok_start)
            snap = ctrl.get_status()
            self.assertEqual(snap.state, OnionState.ACTIVE)
            self.assertEqual(snap.bootstrap_pct, 100)
            self.assertTrue(snap.system_proxy_enabled)
            self.assertNotIn(snap.socks_port, RESERVED_TOR_PORTS)
            self.assertEqual(backend.proxy_enable, 1)
            self.assertEqual(backend.proxy_server, f"socks=127.0.0.1:{snap.socks_port}")

            ok_stop, _ = ctrl.stop()
            self.assertTrue(ok_stop)
            self.assertEqual(ctrl.get_status().state, OnionState.OFF)
            self.assertEqual(backend.proxy_enable, 0)
            self.assertIsNone(backend.proxy_server)
            self.assertEqual(backend.proxy_override, "orig.local")


if __name__ == "__main__":
    unittest.main()
