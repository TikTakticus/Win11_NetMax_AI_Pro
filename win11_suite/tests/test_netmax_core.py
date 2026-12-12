#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""
Automatisierte Kernlogik-Tests fuer WIN11 NETMAX PRO // WIREGUARD UNIFIED EDITION.
Nutzt ausschliesslich die Python-Standardbibliothek (unittest, unittest.mock, tempfile)
und funktioniert sowohl unter Windows 11 als auch in Headless-CI-Umgebungen ohne GUI.
"""

from __future__ import annotations

import json
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

SUITE_DIR = Path(__file__).resolve().parent.parent
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))


def _install_headless_stubs_if_needed() -> None:
    """Installiert minimale Stubs nur fuer fehlende optionale GUI-/Drittmodule."""
    class _DummyBase:
        def __init__(self, *args, **kwargs) -> None:
            pass

    if "tkinter" not in sys.modules:
        try:
            import tkinter  # noqa: F401
        except Exception:
            tk_mod = types.ModuleType("tkinter")
            fd_mod = types.ModuleType("tkinter.filedialog")
            mb_mod = types.ModuleType("tkinter.messagebox")
            tk_mod.filedialog = fd_mod
            tk_mod.messagebox = mb_mod
            sys.modules["tkinter"] = tk_mod
            sys.modules["tkinter.filedialog"] = fd_mod
            sys.modules["tkinter.messagebox"] = mb_mod

    if "customtkinter" not in sys.modules:
        try:
            import customtkinter  # noqa: F401
        except Exception:
            ctk_mod = types.ModuleType("customtkinter")
            for cls_name in (
                "CTk",
                "CTkToplevel",
                "CTkFrame",
                "CTkScrollableFrame",
                "CTkLabel",
                "CTkButton",
                "CTkSwitch",
                "CTkCheckBox",
                "CTkOptionMenu",
                "CTkTextbox",
                "CTkTabview",
                "CTkProgressBar",
                "CTkEntry",
                "CTkFont",
                "StringVar",
                "BooleanVar",
            ):
                setattr(ctk_mod, cls_name, _DummyBase)
            ctk_mod.set_appearance_mode = lambda *a, **kw: None
            ctk_mod.set_default_color_theme = lambda *a, **kw: None
            sys.modules["customtkinter"] = ctk_mod

    if "psutil" not in sys.modules:
        try:
            import psutil  # noqa: F401
        except Exception:
            ps_mod = types.ModuleType("psutil")
            ps_mod.net_if_stats = lambda: {}
            ps_mod.net_if_addrs = lambda: {}
            sys.modules["psutil"] = ps_mod

    if "pystray" not in sys.modules:
        try:
            import pystray  # noqa: F401
        except Exception:
            tray_mod = types.ModuleType("pystray")
            tray_mod.Icon = _DummyBase
            tray_mod.Menu = _DummyBase
            tray_mod.MenuItem = _DummyBase
            sys.modules["pystray"] = tray_mod

    if "PIL" not in sys.modules:
        try:
            from PIL import Image, ImageDraw  # noqa: F401
        except Exception:
            pil_mod = types.ModuleType("PIL")
            img_mod = types.ModuleType("PIL.Image")
            draw_mod = types.ModuleType("PIL.ImageDraw")
            img_mod.new = lambda *a, **kw: object()
            draw_mod.Draw = lambda *a, **kw: object()
            pil_mod.Image = img_mod
            pil_mod.ImageDraw = draw_mod
            sys.modules["PIL"] = pil_mod
            sys.modules["PIL.Image"] = img_mod
            sys.modules["PIL.ImageDraw"] = draw_mod


_install_headless_stubs_if_needed()

import netmax_wireguard_app as app  # noqa: E402


class TestSelectPrimaryAdapter(unittest.TestCase):
    """Prueft die deterministische Hauptadapter-Auswahl (inkl. Umlaute & virtuelle Adapter)."""

    def test_ignores_virtual_vpn_and_disconnected_and_picks_lowest_metric(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="vEthernet (WSL)",
                description="Hyper-V Virtual Ethernet Adapter",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="WireGuard Tunnel",
                description="Wintun Userspace Tunnel",
                conn_type="LAN",
                gateway="192.0.2.2",
                is_up=True,
                route_metric=2,
            ),
            app.AdapterSummary(
                name="Ethernet (Getrennt)",
                description="Realtek PCIe 2.5GbE Family Controller",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=False,
                route_metric=5,
            ),
            app.AdapterSummary(
                name="Drahtlosnetzwerkverbindung",
                description="Intel Wi-Fi 6E AX211",
                conn_type="WLAN",
                gateway="198.51.100.1",
                is_up=True,
                route_metric=35,
            ),
            app.AdapterSummary(
                name="Büro-LAN",
                description="Intel I225-V Gigabit Network Connection",
                conn_type="LAN",
                gateway="203.0.113.1",
                is_up=True,
                route_metric=15,
            ),
        ]

        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Büro-LAN")
        self.assertTrue(chosen.is_primary)
        self.assertFalse(chosen.is_virtual)
        self.assertTrue(adapters[0].is_virtual)
        self.assertTrue(adapters[1].is_virtual)

    def test_german_umlaut_wlan_chosen_when_only_active_physical(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="Hyper-V Default Switch",
                description="Hyper-V Virtual Ethernet Adapter #2",
                conn_type="LAN",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=5,
            ),
            app.AdapterSummary(
                name="Öffentliches WLAN (Büro)",
                description="Qualcomm FastConnect Wi-Fi",
                conn_type="WLAN",
                gateway="198.51.100.1",
                is_up=True,
                route_metric=25,
            ),
        ]
        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Öffentliches WLAN (Büro)")

    def test_fallback_when_no_adapter_has_valid_gateway(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="Tailscale",
                description="Tailscale Tunnel",
                conn_type="LAN",
                gateway="192.0.2.99",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="WLAN-Gast",
                description="Intel Wireless-AC",
                conn_type="WLAN",
                gateway="0.0.0.0",
                is_up=True,
                route_metric=40,
            ),
            app.AdapterSummary(
                name="Ethernet-Hauptanschluss",
                description="Realtek Gaming 2.5GbE",
                conn_type="LAN",
                gateway="::",
                is_up=True,
                route_metric=20,
            ),
        ]
        chosen = app.select_primary_adapter(adapters)
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "Ethernet-Hauptanschluss")
        self.assertFalse(app.has_valid_gateway(chosen.gateway))

    def test_returns_none_when_only_virtual_or_disconnected(self) -> None:
        adapters = [
            app.AdapterSummary(
                name="vEthernet (Default Switch)",
                description="Hyper-V",
                gateway="192.0.2.1",
                is_up=True,
                route_metric=1,
            ),
            app.AdapterSummary(
                name="Ethernet",
                description="Realtek PCIe",
                gateway="192.0.2.1",
                is_up=False,
                route_metric=10,
            ),
        ]
        self.assertIsNone(app.select_primary_adapter(adapters))
        self.assertIsNone(app.select_primary_adapter([]))


class TestWireGuardParsingAndSanitization(unittest.TestCase):
    """Prueft parse_wg_conf sowie vollstaendige Schluessel-Maskierung in Logs."""

    def test_parse_example_conf(self) -> None:
        example_conf = SUITE_DIR / "wireguard.example.conf"
        self.assertTrue(example_conf.exists())
        mtu, dns, endpoint = app.NetMaxEngine.parse_wg_conf(example_conf)
        self.assertEqual(mtu, 1360)
        self.assertEqual(dns, "1.1.1.1")
        self.assertEqual(endpoint, "vpn.example.com:51820")

    def test_parse_missing_or_invalid_conf_without_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            missing = Path(tmpdir) / "does_not_exist.conf"
            self.assertEqual(app.NetMaxEngine.parse_wg_conf(missing), (None, "", ""))

            broken = Path(tmpdir) / "broken.conf"
            broken.write_text(
                "# Kommentar ohne Werte\nMTU = ungültig\nDNS = \nKeinGleichheitszeichen\n",
                encoding="utf-8",
            )
            mtu, dns, endpoint = app.NetMaxEngine.parse_wg_conf(broken)
            self.assertIsNone(mtu)
            self.assertEqual(dns, "")
            self.assertEqual(endpoint, "")

            out_of_range = Path(tmpdir) / "mtu_low.conf"
            out_of_range.write_text("MTU = 12\nEndpoint = vpn.example.com:51820\n", encoding="utf-8")
            mtu2, dns2, endpoint2 = app.NetMaxEngine.parse_wg_conf(out_of_range)
            self.assertIsNone(mtu2)
            self.assertEqual(dns2, "")
            self.assertEqual(endpoint2, "vpn.example.com:51820")

    def test_sanitize_log_text_masks_keys_and_base64_wireguard_keys(self) -> None:
        # Synthetische 44-Zeichen-Base64-Testschluessel (dynamisch erzeugt)
        synth_priv = "A" * 10 + "B" * 10 + "C" * 10 + "D" * 13 + "="
        synth_psk = "E" * 10 + "F" * 10 + "g" * 10 + "h" * 13 + "="
        synth_standalone = "x" * 11 + "y" * 11 + "z" * 11 + "9" * 10 + "="

        raw_log = (
            f"PrivateKey = {synth_priv}\n"
            f"PresharedKey={synth_psk}\n"
            f"Peer-Handshake fuer {synth_standalone} fehlgeschlagen"
        )
        sanitized = app.sanitize_log_text(raw_log)

        self.assertNotIn(synth_priv, sanitized)
        self.assertNotIn(synth_psk, sanitized)
        self.assertNotIn(synth_standalone, sanitized)
        self.assertIn("PrivateKey=<REDACTED>", sanitized.replace(" ", ""))
        self.assertIn("PresharedKey=<REDACTED>", sanitized.replace(" ", ""))
        self.assertIn("<REDACTED_KEY>", sanitized)


class TestConfigManager(unittest.TestCase):
    """Prueft Speichern, Laden, Korruptions-Recovery und Schreibfehler-Resilienz."""

    def test_save_and_load_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            mgr = app.ConfigManager(cfg_path)
            self.assertTrue(mgr.last_save_ok)
            self.assertFalse(mgr.last_load_recovered_corrupt)

            mgr.set("selected_adapter", "Büro-LAN")
            mgr.set("mtu_optimize_1360", False)

            mgr_reloaded = app.ConfigManager(cfg_path)
            self.assertEqual(mgr_reloaded.get("selected_adapter"), "Büro-LAN")
            self.assertFalse(mgr_reloaded.get("mtu_optimize_1360"))

    def test_recovers_from_corrupt_json_and_creates_backup(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            cfg_path.write_text("{ kaputtes json !!!", encoding="utf-8")

            mgr = app.ConfigManager(cfg_path)
            self.assertTrue(mgr.last_load_recovered_corrupt)
            self.assertEqual(mgr.get("ping_target"), app.DEFAULT_CONFIG["ping_target"])

            backup_path = cfg_path.with_name("user_config.json.corrupt.bak")
            self.assertTrue(backup_path.exists())
            self.assertIn("kaputtes json", backup_path.read_text(encoding="utf-8"))

            # Neu gespeicherte Datei muss jetzt valides JSON sein
            reloaded = json.loads(cfg_path.read_text(encoding="utf-8"))
            self.assertIsInstance(reloaded, dict)
            self.assertEqual(reloaded["ping_target"], app.DEFAULT_CONFIG["ping_target"])

    def test_handles_non_writable_directory_gracefully(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg_path = Path(tmpdir) / "user_config.json"
            with mock.patch.object(Path, "write_text", side_effect=PermissionError("read-only")):
                mgr = app.ConfigManager(cfg_path)
                self.assertFalse(mgr.last_save_ok)
                self.assertEqual(mgr.get("ping_target"), app.DEFAULT_CONFIG["ping_target"])
                mgr.set("selected_adapter", "Test-LAN")
                self.assertFalse(mgr.last_save_ok)
                self.assertEqual(mgr.get("selected_adapter"), "Test-LAN")


class TestReadonlySystemScan(unittest.TestCase):
    """Prueft run_readonly_system_scan mit gemockten Subprozessen (ohne Admin & ohne WireGuard)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_scan_succeeds_without_wireguard_and_without_admin(self) -> None:
        ps_adapters_json = json.dumps(
            [
                {
                    "Name": "vEthernet (WSL)",
                    "Description": "Hyper-V Virtual Ethernet Adapter",
                    "ConnType": "LAN",
                    "LinkSpeed": "10 Gbps",
                    "Gateway": "192.0.2.1",
                    "DnsServers": "Auto",
                    "Mtu": "1500",
                    "Ipv4": True,
                    "Ipv6": False,
                    "IsUp": True,
                    "Metric": 5,
                    "IsHardware": False,
                },
                {
                    "Name": "Büro-LAN",
                    "Description": "Intel Ethernet Controller",
                    "ConnType": "LAN",
                    "LinkSpeed": "1 Gbps",
                    "Gateway": "198.51.100.1",
                    "DnsServers": "1.1.1.1",
                    "Mtu": "1500",
                    "Ipv4": True,
                    "Ipv6": True,
                    "IsUp": True,
                    "Metric": 25,
                    "IsHardware": True,
                },
            ]
        )

        def fake_run_powershell(script: str, timeout: int = 45):
            if "Get-NetAdapter" in script:
                return 0, ps_adapters_json, ""
            if "Win32_Service" in script:
                return 0, "[]", ""
            return 0, "", ""

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(app, "get_program_files_dirs", return_value=[Path(tmpdir) / "pf"]),
                    mock.patch.object(app.shutil, "which", return_value=None),
                    mock.patch.object(app, "find_system_tool", side_effect=lambda name: Path(f"C:/Windows/System32/{name}")),
                    mock.patch.object(app, "run_powershell", side_effect=fake_run_powershell),
                ):
                    res = engine.run_readonly_system_scan()
            finally:
                engine.logger.close()

            self.assertFalse(res.is_admin)
            self.assertEqual(res.wireguard_status, "not_installed")
            self.assertIsNone(res.wireguard_exe)
            self.assertIsNotNone(res.primary_adapter)
            assert res.primary_adapter is not None
            self.assertEqual(res.primary_adapter.name, "Büro-LAN")
            self.assertEqual(len(res.virtual_adapters), 1)
            self.assertEqual(res.virtual_adapters[0].name, "vEthernet (WSL)")
            self.assertTrue(res.backup_dir_ok)

            check_keys = {c.key for c in res.checks}
            self.assertTrue({"os", "admin", "tools", "network", "virtual_adapters", "wireguard", "backup"}.issubset(check_keys))

    def test_scan_isolates_subcheck_exceptions(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(engine, "_scan_adapters_readonly", side_effect=RuntimeError("Simulierter PS-Fehler")),
                    mock.patch.object(engine, "find_wireguard_exe", side_effect=OSError("Simulierter Zugriffsfehler")),
                ):
                    res = engine.run_readonly_system_scan()
            finally:
                engine.logger.close()

            self.assertIsNone(res.primary_adapter)
            self.assertEqual(res.wireguard_status, "not_installed")
            self.assertTrue(res.backup_dir_ok)
            by_key = {c.key: c for c in res.checks}
            self.assertEqual(by_key["network"].status, "HINWEIS")
            self.assertEqual(by_key["wireguard"].status, "HINWEIS")
            self.assertEqual(by_key["backup"].status, "OK")

    def test_run_cmd_sets_utf8_and_platform_creationflags(self) -> None:
        fake_completed = mock.Mock(returncode=0, stdout="ok", stderr="")
        with mock.patch.object(app.subprocess, "run", return_value=fake_completed) as mock_run:
            rc, out, err = app.run_cmd(["dummy_tool", "--version"], timeout=5)
            self.assertEqual((rc, out, err), (0, "ok", ""))
            _, kwargs = mock_run.call_args
            self.assertEqual(kwargs["encoding"], "utf-8")
            self.assertEqual(kwargs["errors"], "replace")
            self.assertEqual(kwargs["timeout"], 5)
            if sys.platform == "win32":
                self.assertIn("creationflags", kwargs)
            else:
                self.assertNotIn("creationflags", kwargs)


class TestWireGuardOfficialServiceSync(unittest.TestCase):
    """Prueft Official Service Sync, Konflikt-Uebernahme und Auto-Re-Apply der Live-MTU."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "sync_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_select_active_or_preferred_tunnel_prioritizes_running_official(self) -> None:
        tunnels = [
            app.TunnelInfo(
                name="alpha_stopped",
                service_name="WireGuardTunnel$alpha_stopped",
                service_exists=True,
                service_status="Stopped",
                is_official=False,
            ),
            app.TunnelInfo(
                name="office_wg",
                service_name="WireGuardTunnel$office_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
            ),
        ]
        chosen = app.select_active_or_preferred_tunnel(tunnels, saved_name="alpha_stopped")
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "office_wg")

        # Ohne laufenden Dienst bleibt das gespeicherte Profil erhalten
        tunnels[1].service_status = "Stopped"
        chosen_stopped = app.select_active_or_preferred_tunnel(tunnels, saved_name="alpha_stopped")
        self.assertIsNotNone(chosen_stopped)
        assert chosen_stopped is not None
        self.assertEqual(chosen_stopped.name, "alpha_stopped")

    def test_start_or_restart_adopts_running_tunnel_without_disconnect_and_applies_mtu(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            running_official = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
                is_dpapi=True,
                wintun_up=True,
                live_mtu=1420,
            )
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[running_official]),
                    mock.patch.object(engine, "find_wireguard_exe", return_value=None),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                    mock.patch.object(engine, "ensure_tunnel_manual_startup", return_value=True),
                    mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                    mock.patch.object(app, "run_powershell") as mock_ps,
                ):
                    ok = engine.start_or_restart_tunnel("home_wg", force_restart=False)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            mock_mtu.assert_called_once_with("home_wg", 1360)
            mock_ps.assert_not_called()

    def test_start_or_restart_stops_conflicting_tunnel_and_uses_official_dpapi_for_tray_sync(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            wg_exe = Path(tmpdir) / "wireguard.exe"
            wg_exe.write_text("", encoding="utf-8")
            official_dpapi = Path(tmpdir) / "home_wg.conf.dpapi"
            official_dpapi.write_text("encrypted", encoding="utf-8")

            other_running = app.TunnelInfo(
                name="other_vpn",
                service_name="WireGuardTunnel$other_vpn",
                service_exists=True,
                service_status="Running",
                is_official=True,
            )
            target_stopped = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=False,
                service_status="Unknown",
                conf_path=official_dpapi,
                official_conf_path=official_dpapi,
                is_official=True,
                is_dpapi=True,
            )
            recorded_cmds: list = []

            def fake_run_cmd(args, timeout=30):
                recorded_cmds.append(list(args))
                return 0, "", ""

            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app.time, "sleep", return_value=None),
                    mock.patch.object(engine, "discover_tunnels", return_value=[other_running, target_stopped]),
                    mock.patch.object(engine, "find_wireguard_exe", return_value=wg_exe),
                    mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                    mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                ):
                    ok = engine.start_or_restart_tunnel("home_wg", force_restart=True)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            self.assertIn([str(wg_exe), "/uninstalltunnelservice", "other_vpn"], recorded_cmds)
            self.assertIn([str(wg_exe), "/installtunnelservice", str(official_dpapi)], recorded_cmds)
            mock_mtu.assert_called_once_with("home_wg", 1360)

    def test_sync_external_tunnel_tweaks_reapplies_mtu_after_external_wireguard_restart(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            restarted_externally = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                is_official=True,
                is_dpapi=True,
                wintun_up=True,
                live_mtu=1420,
            )
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "MTU 1360")) as mock_mtu,
                ):
                    reapplied = engine.sync_external_tunnel_tweaks(restarted_externally)
            finally:
                engine.logger.close()

            self.assertTrue(reapplied)
            self.assertEqual(restarted_externally.live_mtu, 1360)
            mock_mtu.assert_called_once_with("home_wg", 1360)


if __name__ == "__main__":
    unittest.main()
