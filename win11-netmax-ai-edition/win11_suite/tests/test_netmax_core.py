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
import threading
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
        self.assertIn("PrivateKey=[REDACTED]", sanitized.replace(" ", ""))
        self.assertIn("PresharedKey=[REDACTED]", sanitized.replace(" ", ""))
        self.assertIn("[REDACTED_KEY]", sanitized)

    def test_sanitize_log_text_anonymizes_windows_and_unix_user_paths(self) -> None:
        raw_log = (
            r"Log gespeichert unter C:\Users\MaxMustermann\AppData\Local\Win11NetMaxPro\netmax_wg.log"
            + "\n"
            + "Importpfad: C:/Users/Alice.Smith/Desktop/vpn.conf\n"
            + "Traceback File '/home/bob_dev/.win11_netmax_pro/crash_startup.log'\n"
            + r"Bereits anonym: C:\Users\[USER]\AppData\Local\Win11NetMaxPro"
        )
        sanitized = app.sanitize_log_text(raw_log)

        self.assertNotIn("MaxMustermann", sanitized)
        self.assertNotIn("Alice.Smith", sanitized)
        self.assertNotIn("bob_dev", sanitized)
        self.assertIn(r"C:\Users\[USER]\AppData\Local\Win11NetMaxPro\netmax_wg.log", sanitized)
        self.assertIn("C:/Users/[USER]/Desktop/vpn.conf", sanitized)
        self.assertIn("/home/[USER]/.win11_netmax_pro/crash_startup.log", sanitized)
        self.assertIn(r"C:\Users\[USER]\AppData\Local\Win11NetMaxPro", sanitized)

    def test_initial_load_does_not_call_external_ip_automatically(self) -> None:
        import inspect
        src = inspect.getsource(app.NetMaxDashboardApp._initial_load)
        self.assertNotIn("refresh_external_ip(", src)

    def test_strip_powershell_clixml_progress_filters_progress_but_keeps_real_errors(self) -> None:
        clixml_progress = (
            '#< CLIXML\n'
            '<Objs Version="1.1.0.1" xmlns="http://schemas.microsoft.com/powershell/2004/04">'
            '<Obj S="progress" RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T></TN>'
            '<MS><I64 N="SourceId">1</I64><PR N="Record"><AV>Module werden fuer erstmalige Verwendung vorbereitet.</AV>'
            '<AI>0</AI><Nil /><PI>-1</PI><PC>-1</PC><T>Completed</T><SR>-1</SR><SD> </SD></PR></MS></Obj></Objs>'
        )
        self.assertEqual(app.strip_powershell_clixml_progress(clixml_progress), "")

        clixml_with_err = (
            '#< CLIXML\n'
            '<Objs Version="1.1.0.1"><S S="Error">Zugriff verweigert._x000D__x000A_</S></Objs>'
        )
        self.assertEqual(app.strip_powershell_clixml_progress(clixml_with_err), "Zugriff verweigert.")

    def test_run_powershell_sets_progress_preference_silently_continue(self) -> None:
        captured: dict[str, list[str]] = {}

        def fake_run_cmd(args, timeout=30):
            captured["args"] = list(args)
            return 0, "ok", "#< CLIXML\n<Objs><Obj S=\"progress\"><PR><T>Completed</T></PR></Obj></Objs>"

        with mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd):
            rc, out, err = app.run_powershell("Write-Output 'ok'")

        self.assertEqual(rc, 0)
        self.assertEqual(out, "ok")
        self.assertEqual(err, "")
        enc_idx = captured["args"].index("-EncodedCommand") + 1
        import base64
        decoded = base64.b64decode(captured["args"][enc_idx]).decode("utf-16-le")
        self.assertTrue(decoded.startswith("$ProgressPreference = 'SilentlyContinue';"))

    def test_get_handshake_age_parses_unix_timestamp_and_returns_kein_handshake_on_zero(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
            logger = app.AppLogger(Path(tmpdir) / "test.log")
            engine = app.NetMaxEngine(config=cfg, logger=logger)
            synth_peer = "P" * 43 + "="
            try:
                now_ts = 1_750_000_000
                with mock.patch.object(engine, "find_wg_cli", return_value=Path(r"C:\Program Files\WireGuard\wg.exe")):
                    # Fall 1: Aktiver Handshake vor 14 Sekunden
                    with mock.patch.object(app, "run_cmd", return_value=(0, f"{synth_peer}\t{now_ts - 14}\n", "")):
                        with mock.patch.object(app.time, "time", return_value=float(now_ts)):
                            self.assertEqual(engine.get_handshake_age("wg0"), "vor 14 s")

                    # Fall 2: Timestamp 0 -> klar 'Kein Handshake' (nicht 'Ausstehend')
                    with mock.patch.object(app, "run_cmd", return_value=(0, f"{synth_peer}\t0\n", "")):
                        self.assertEqual(engine.get_handshake_age("wg0"), "Kein Handshake")

                    # Fall 3: Fallback ueber 'wg show all latest-handshakes' bei Case-Differenz
                    def fake_cmd(args, timeout=8):
                        if "all" in args:
                            return 0, f"WG0\t{synth_peer}\t{now_ts - 75}\n", ""
                        return 1, "", "Unable to access interface"

                    with mock.patch.object(app, "run_cmd", side_effect=fake_cmd):
                        with mock.patch.object(app.time, "time", return_value=float(now_ts)):
                            self.assertEqual(engine.get_handshake_age("wg0"), "vor 1 m 15 s")
            finally:
                logger.close()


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
            mock_mtu.assert_called_once_with("home_wg", 1360, include_ipv6=True)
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
            mock_mtu.assert_called_once_with("home_wg", 1360, include_ipv6=True)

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
            mock_mtu.assert_called_once_with("home_wg", 1360, include_ipv6=True)


class TestScientificWireGuardOptimizer(unittest.TestCase):
    """Prueft PMTUD-Binaersuche, MTU/Overhead-Mathematik, Audit, Key-Maskierung und Backup-Apply."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "sci_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_calculate_optimal_wg_mtu_ipv4_and_ipv6_reserve(self) -> None:
        # 1500 B Ethernet: pure IPv4 = 60 B Overhead -> 1440 B; Dual-Stack/IPv6-Reserve = 80 B -> 1420 B
        mtu_v4, oh_v4, _, formula_v4 = app.calculate_optimal_wg_mtu(1500, ipv6_outer=False, dual_stack_inside=False)
        self.assertEqual((mtu_v4, oh_v4), (1440, 60))
        self.assertIn("1500 B", formula_v4)
        self.assertIn("1440 B", formula_v4)

        mtu_pppoe, oh_pppoe, _, formula_pppoe = app.calculate_optimal_wg_mtu(
            1492, ipv6_outer=False, dual_stack_inside=True
        )
        self.assertEqual((mtu_pppoe, oh_pppoe), (1412, 80))
        self.assertIn("PPPoE", formula_pppoe)
        self.assertIn("1412 B", formula_pppoe)

        mtu_dslite, oh_dslite, _, formula_dslite = app.calculate_optimal_wg_mtu(
            1452, ipv6_outer=True, dual_stack_inside=True
        )
        self.assertEqual((mtu_dslite, oh_dslite), (1372, 80))
        self.assertIn("DS-Lite", formula_dslite)
        self.assertIn("1372 B", formula_dslite)

    def test_pmtud_binary_search_exact_convergence_and_fallback(self) -> None:
        # Simuliert PPPoE (1492 B Pfad-MTU -> max ICMP Payload = 1464 B) mit blockiertem Endpoint-ICMP
        def fake_probe(host: str, payload: int) -> bool:
            if host == "vpn.example.com":
                return False  # Endpoint blockiert ICMP -> Fallback auf 1.1.1.1
            return payload <= 1464

        res = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            ipv6_outer=False,
            dual_stack_inside=True,
            probe_fn=fake_probe,
        )
        self.assertTrue(res.measured_live)
        self.assertTrue(res.used_fallback)
        self.assertEqual(res.target_host, "1.1.1.1")
        self.assertEqual(res.max_payload, 1464)
        self.assertEqual(res.path_mtu, 1492)
        self.assertEqual(res.optimal_tunnel_mtu, 1412)
        self.assertLessEqual(res.probes_count, 15)

        # Alle ICMP-Sonden blockiert -> sicherer konservativer Fallback ohne Absturz
        res_blocked = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            probe_fn=lambda _h, _sz: False,
        )
        self.assertFalse(res_blocked.measured_live)
        self.assertEqual(res_blocked.optimal_tunnel_mtu, 1360)

    def test_scientific_report_redacts_private_and_preshared_keys_strictly(self) -> None:
        synth_priv = "P" * 10 + "r" * 10 + "i" * 10 + "v" * 13 + "="
        synth_psk = "Q" * 10 + "s" * 10 + "k" * 10 + "9" * 13 + "="
        raw_conf = (
            "[Interface]\n"
            f"PrivateKey = {synth_priv}\n"
            "Address = 198.51.100.2/32\n"
            "DNS = 1.1.1.1, 2001:db8::53\n"
            "MTU = 1420\n\n"
            "[Peer]\n"
            "PublicKey = " + ("K" * 43 + "=") + "\n"
            f"PresharedKey = {synth_psk}\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
        )
        pmtud = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            dual_stack_inside=True,
            probe_fn=lambda _h, sz: sz <= 1464,
        )
        ep_lat = app.measure_latency_and_jitter(
            "vpn.example.com",
            count=4,
            ping_fn=lambda _h: (True, 18),
        )
        dns_checks, dns_warn = app.evaluate_dns_and_leaks(
            ["1.1.1.1", "2001:db8::53"],
            "Full-Tunnel (IPv4 + IPv6)",
            ping_fn=lambda srv: (srv == "1.1.1.1", 12 if srv == "1.1.1.1" else None),
        )
        report = app.build_scientific_report(
            source_label="test_wg.conf",
            conf_text=raw_conf,
            conf_path=None,
            tunnel_name="test_wg",
            is_dpapi_only=False,
            live_mtu=1420,
            pmtud=pmtud,
            endpoint_latency=ep_lat,
            dns_checks=dns_checks,
            dns_leak_warning=dns_warn,
        )

        # Geheime Schluessel duerfen NIEMALS in Vorschau oder Diffs auftauchen
        self.assertNotIn(synth_priv, report.before_preview_redacted)
        self.assertNotIn(synth_psk, report.before_preview_redacted)
        self.assertNotIn(synth_priv, report.after_preview_redacted)
        self.assertNotIn(synth_psk, report.after_preview_redacted)
        self.assertIn("PrivateKey = [REDACTED]", report.after_preview_redacted)
        self.assertIn("PresharedKey = [REDACTED]", report.after_preview_redacted)
        for d in report.diffs:
            self.assertNotIn(synth_priv, d.before + d.after + d.reason)
            self.assertNotIn(synth_psk, d.before + d.after + d.reason)

        # Optimierte Roh-Config muss echte Keys erhalten, aber MTU=1412, Keepalive=25 & bereinigten DNS setzen
        self.assertIn(f"PrivateKey = {synth_priv}", report.raw_optimized_conf)
        self.assertIn(f"PresharedKey = {synth_psk}", report.raw_optimized_conf)
        self.assertIn("MTU = 1412", report.raw_optimized_conf)
        self.assertIn("PersistentKeepalive = 25", report.raw_optimized_conf)
        self.assertIn("DNS = 1.1.1.1", report.raw_optimized_conf)
        self.assertNotIn("2001:db8::53", report.raw_optimized_conf)

    def test_apply_scientific_optimization_creates_bak_and_updates_target_mtu(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "home_wg.conf"
            synth_priv = "Z" * 43 + "="
            original_text = (
                "[Interface]\n"
                f"PrivateKey = {synth_priv}\n"
                "Address = 198.51.100.2/32\n"
                "DNS = 1.1.1.1\n\n"
                "[Peer]\n"
                "PublicKey = " + ("M" * 43 + "=") + "\n"
                "Endpoint = vpn.example.com:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
            )
            conf_path.write_text(original_text, encoding="utf-8")

            pmtud = app.measure_path_mtu_binary_search(
                target_host="vpn.example.com",
                dual_stack_inside=True,
                probe_fn=lambda _h, sz: sz <= 1464,
            )
            report = app.build_scientific_report(
                source_label="home_wg.conf",
                conf_text=original_text,
                conf_path=conf_path,
                tunnel_name="home_wg",
                is_dpapi_only=False,
                live_mtu=1420,
                pmtud=pmtud,
                endpoint_latency=app.LatencyStats(host="vpn.example.com", sent=4, received=4, loss_pct=0.0, avg_ms=15.0, jitter_ms=1.2),
                dns_checks=[app.DnsCheckItem(server="1.1.1.1", is_ipv6=False, reachable=True, latency_ms=10, note="OK")],
                dns_leak_warning="OK",
            )

            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(
                        engine,
                        "discover_tunnels",
                        return_value=[
                            app.TunnelInfo(
                                name="home_wg",
                                service_name="WireGuardTunnel$home_wg",
                                service_exists=True,
                                service_status="Running",
                                conf_path=conf_path,
                            )
                        ],
                    ),
                    mock.patch.object(engine, "start_or_restart_tunnel", return_value=True) as mock_restart,
                ):
                    ok, msg = engine.apply_scientific_optimization(report)
            finally:
                engine.logger.close()

            self.assertTrue(ok)
            self.assertIn("1412", msg)
            bak_path = conf_path.with_name("home_wg.conf.bak")
            self.assertTrue(bak_path.exists())
            self.assertEqual(bak_path.read_text(encoding="utf-8"), original_text)

            updated_text = conf_path.read_text(encoding="utf-8")
            self.assertIn("MTU = 1412", updated_text)
            self.assertIn("PersistentKeepalive = 25", updated_text)
            self.assertIn(f"PrivateKey = {synth_priv}", updated_text)
            self.assertEqual(engine.get_target_mtu(), 1412)
            mock_restart.assert_called_once_with("home_wg", force_restart=True)

    def test_scientific_report_blocks_server_config_and_flags_non_ip_dns_hostname(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            server_conf = (
                "[Interface]\n"
                f"PrivateKey = {'A' * 43}=\n"
                "Address = 192.168.178.1/24\n"
                "ListenPort = 51820\n"
                "DNS = fritz.box\n"
                "MTU = 1380\n\n"
                "[Peer]\n"
                f"PublicKey = {'B' * 43}=\n"
                "AllowedIPs = 192.168.178.201/32\n"
            )
            valid_cfg, valid_err = app.validate_client_config(server_conf, local_gateway="192.168.178.1")
            self.assertFalse(valid_cfg)
            dns_checks, dns_warn = app.evaluate_dns_and_leaks(
                ["fritz.box"],
                "Split-Tunnel",
                ping_fn=lambda _srv: (True, 1),
            )
            self.assertIn("fritz.box", dns_warn)
            self.assertIn("IPv4/IPv6-Adressen", dns_warn)

            pmtud = app.measure_path_mtu_binary_search(
                target_host="1.1.1.1",
                dual_stack_inside=True,
                probe_fn=lambda _h, sz: sz <= 1432,
            )
            report = app.build_scientific_report(
                source_label="wg_config.conf",
                conf_text=server_conf,
                conf_path=None,
                tunnel_name="wg_config",
                is_dpapi_only=False,
                live_mtu=1380,
                pmtud=pmtud,
                endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=22.0, jitter_ms=3.0),
                dns_checks=dns_checks,
                dns_leak_warning=dns_warn,
                config_valid=valid_cfg,
                config_validation_error=valid_err,
            )
            self.assertFalse(report.config_valid)
            self.assertLessEqual(report.quality_score, 35)
            self.assertNotIn("Optimal", report.fragmentation_status)
            self.assertEqual(report.diffs[0].status, "WARNUNG")
            self.assertIn("Config-Validierung", report.diffs[0].parameter)
            self.assertTrue(any(d.parameter == "DNS / Hostname-Hinweis" for d in report.diffs))

            ok_apply, msg_apply = engine.apply_scientific_optimization(report)
            self.assertFalse(ok_apply)
            self.assertIn("Server-/Ungültige Config", msg_apply)

    def test_log_line_color_classification(self) -> None:
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [OK] Verbunden"), "log_ok")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [WARN] Hinweis"), "log_warn")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [ERROR] Abbruch"), "log_error")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [INFO] [PMTUD] 1492 B"), "log_header")
        self.assertEqual(app.NetMaxDashboardApp._classify_log_line_tag("[12:00:00] [INFO] Normal"), "log_info")


class TestConflictResolutionV23(unittest.TestCase):
    """Prueft alle 4 Konfliktbereinigungen aus Win11 NetMax Pro v2.3."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "v23_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_external_third_party_vpn_mbvpn_not_hijacked_or_killed(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            mbvpn = app.TunnelInfo(
                name="mbvpn",
                service_name="WireGuardTunnel$mbvpn",
                service_exists=True,
                service_status="Running",
                is_official=False,
                wintun_up=True,
                live_mtu=1420,
            )
            mbvpn_1 = app.TunnelInfo(
                name="mbvpn 1",
                service_name="WireGuardTunnel$mbvpn 1",
                service_exists=True,
                service_status="Running",
                is_official=False,
                wintun_up=True,
                live_mtu=1420,
            )
            wg_home = app.TunnelInfo(
                name="wg_home",
                service_name="WireGuardTunnel$wg_home",
                service_exists=True,
                service_status="Stopped",
                is_official=True,
            )

            self.assertTrue(app.is_external_third_party_vpn("mbvpn"))
            self.assertTrue(app.is_external_third_party_vpn("mbvpn 1"))
            self.assertFalse(app.is_external_third_party_vpn("wg_home"))

            # Fremder laufender VPN-Client darf NICHT automatisch vor dem verwalteten Profil gekapert werden
            chosen = app.select_active_or_preferred_tunnel([mbvpn, mbvpn_1, wg_home], saved_name="wg_home")
            self.assertIsNotNone(chosen)
            assert chosen is not None
            self.assertEqual(chosen.name, "wg_home")

            # stop_conflicting_tunnels darf fremde Drittanbieter-VPNs nicht gewaltsam beenden
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[mbvpn, mbvpn_1, wg_home]),
                mock.patch.object(app, "run_cmd") as mock_cmd,
                mock.patch.object(app, "run_powershell") as mock_ps,
            ):
                stopped = engine.stop_conflicting_tunnels("wg_home")
                self.assertEqual(stopped, [])
                mock_cmd.assert_not_called()
                mock_ps.assert_not_called()

            # Auto-Sync darf fremde Drittanbieter-VPNs nicht still umschreiben
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "apply_live_interface_mtu") as mock_mtu,
            ):
                self.assertFalse(engine.sync_external_tunnel_tweaks(mbvpn))
                mock_mtu.assert_not_called()

    def test_missing_service_and_conf_aborts_cleanly_without_object_not_found(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            missing_tunnel = app.TunnelInfo(
                name="ghost_vpn",
                service_name="WireGuardTunnel$ghost_vpn",
                service_exists=False,
                service_status="Unknown",
                conf_path=None,
                official_conf_path=None,
                is_official=False,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[missing_tunnel]),
                mock.patch.object(engine, "find_wireguard_exe", return_value=None),
                mock.patch.object(app, "run_powershell") as mock_ps,
            ):
                ok = engine.start_or_restart_tunnel("ghost_vpn", force_restart=True)
            self.assertFalse(ok)
            mock_ps.assert_not_called()
            log_text = (Path(tmpdir) / "v23_test.log").read_text(encoding="utf-8")
            self.assertIn("existiert nicht", log_text)
            self.assertNotIn("#< CLIXML", log_text)
            self.assertNotIn("ObjectNotFound", log_text)

    def test_stage4_gateway_test_switches_to_arp_tcp_fallback_after_5_icmp_failures(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            nic = {
                "Name": "Ethernet",
                "InterfaceDescription": "Realtek PCIe GbE Family Controller",
                "Gateway": "192.168.178.1",
                "IsUp": True,
                "Ipv4": True,
                "Ipv4Address": "192.168.178.42",
            }
            icmp_calls: list[str] = []

            def fake_ping(host: str, timeout_ms: int = 1000):
                icmp_calls.append(host)
                return False, None

            with (
                mock.patch.object(app, "icmp_ping", side_effect=fake_ping),
                mock.patch.object(app.time, "sleep", return_value=None),
                mock.patch.object(engine, "_has_active_full_tunnel_or_killswitch", return_value=(False, "")),
                mock.patch.object(
                    engine,
                    "_run_gateway_fallback_check",
                    return_value=(True, "ARP-Nachbareintrag fuer 192.168.178.1 aktiv (Reachable)"),
                ) as mock_fb,
            ):
                ok, gw = engine.run_stage4_gateway_test(nic=nic)

            self.assertTrue(ok)
            self.assertEqual(gw, "192.168.178.1")
            # Nach maximal 5 ICMP-Fehlversuchen (nicht 30s!) auf ARP/TCP-Fallback wechseln
            self.assertEqual(len(icmp_calls), 5)
            mock_fb.assert_called_once_with("192.168.178.1", nic)

    def test_pmtud_prevents_downward_spiral_and_enforces_rfc_1280_floor_and_strips_clixml(self) -> None:
        # 1. Harte RFC-8200 / IPv6-Untergrenze >= 1280 B
        mtu_low, _oh, _prof, _formula = app.calculate_optimal_wg_mtu(1280, ipv6_outer=True, dual_stack_inside=True)
        self.assertGreaterEqual(mtu_low, 1280)

        # 2. Anti-Abwaertsspirale: Messung durch aktiven Tunnel (active_tunnel_mtu=1360 -> Payload 1332 B)
        # darf NICHT ein zweites Mal 80 B abziehen (kein Abfall auf 1280 oder 1200)!
        res = app.measure_path_mtu_binary_search(
            target_host="vpn.example.com",
            ipv6_outer=False,
            dual_stack_inside=True,
            probe_fn=lambda _h, sz: sz <= 1332,
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertEqual(res.path_mtu, 1360)
        self.assertEqual(res.optimal_tunnel_mtu, 1360)
        self.assertIn("kein doppelter 80-B-Abzug", res.formula_text)
        self.assertIn("RFC-Minimum >= 1280 B", res.formula_text)

        # 3. Zero-CLIXML-Garantie im AppLogger
        with tempfile.TemporaryDirectory() as tmpdir:
            log_path = Path(tmpdir) / "clixml_test.log"
            logger = app.AppLogger(log_path)
            try:
                logger.log(
                    "#< CLIXML\n<Objs Version=\"1.1.0.1\"><S S=\"Error\">Get-Service : ObjectNotFound</S></Objs>",
                    "WARN",
                )
            finally:
                logger.close()
            content = log_path.read_text(encoding="utf-8")
            self.assertNotIn("#< CLIXML", content)
            self.assertNotIn("<Objs", content)

    def test_global_operation_lock_blocks_watchdog_and_autosync_race(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            acquired = threading.Event()
            release = threading.Event()

            def holder() -> None:
                engine.op_lock.acquire(blocking=True, op_name="5-Stufen-Test")
                acquired.set()
                release.wait(timeout=3.0)
                engine.op_lock.release()

            t = threading.Thread(target=holder, daemon=True)
            t.start()
            self.assertTrue(acquired.wait(timeout=2.0))
            try:
                self.assertTrue(engine.op_lock.is_locked_by_other_thread())
                # Waehrend der andere Thread den globalen Mutex haelt, darf weder Watchdog noch Auto-Sync eingreifen
                with mock.patch.object(engine, "discover_tunnels") as mock_discover:
                    engine.watchdog_tick()
                    mock_discover.assert_not_called()

                sample = app.TunnelInfo(
                    name="wg_home",
                    service_name="WireGuardTunnel$wg_home",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    live_mtu=1420,
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "apply_live_interface_mtu") as mock_mtu,
                ):
                    self.assertFalse(engine.sync_external_tunnel_tweaks(sample))
                    mock_mtu.assert_not_called()
            finally:
                release.set()
                t.join(timeout=2.0)

    def test_runtime_isolation_identifiers(self) -> None:
        # Strikt isolierte Kennungen gegenueber der Altversion (Win11NetMaxPro)
        self.assertEqual(app.APP_VERSION, "2.4.0")
        self.assertEqual(app.APP_TITLE, "WIN11 NETMAX AI EDITION // WIREGUARD & EVENT HORIZON")
        self.assertEqual(app.APP_REPO_URL, "https://github.com/Tiktakticus/win11-netmax-ai-edition")
        self.assertEqual(app.MUTEX_NAME, "Global\\Win11NetMaxAiEditionUnifiedMutex")
        self.assertEqual(app.TASK_NAME, "Win11_NetMax_AI_Edition_Autostart")
        self.assertEqual(app.FW_RULE_NAME, "Win11NetMaxAI_WireGuard_Out_UDP")

        user_dir_str = str(app.USER_DATA_DIR)
        self.assertNotIn("Win11NetMaxPro", user_dir_str)
        self.assertNotIn("win11_netmax_pro", user_dir_str)
        self.assertTrue(
            user_dir_str.endswith("Win11NetMaxAI") or user_dir_str.endswith(".win11_netmax_ai"),
            f"Unexpected USER_DATA_DIR: {user_dir_str}",
        )
        self.assertNotIn("Win11NetMaxPro", app.MUTEX_NAME)
        self.assertNotIn("Win11NetMaxPro", app.TASK_NAME)
        self.assertNotIn("Win11NetMaxPro", app.FW_RULE_NAME)

    def test_exe_build_script_includes_required_hidden_imports_and_startup_smoke_flag(self) -> None:
        build_dir = Path(__file__).resolve().parents[2] / "build-exe"
        ps1_path = build_dir / "build_exe.ps1"
        bat_path = build_dir / "BUILD_EXE.bat"
        ps1_text = ps1_path.read_text(encoding="utf-8")
        bat_text = bat_path.read_text(encoding="utf-8")

        # Strikte ASCII-Kompatibilitaet fuer Windows PowerShell 5.1 / cmd.exe
        self.assertTrue(ps1_text.isascii(), "build_exe.ps1 must remain strict ASCII")
        self.assertTrue(bat_text.isascii(), "BUILD_EXE.bat must remain strict ASCII")

        # Kein unescaped '&' in title/echo-Zeilen von BUILD_EXE.bat (verhindert 'Der Befehl Setup...')
        for line in bat_text.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith(("title ", "echo ")):
                self.assertNotIn(" & ", line, f"Unescaped '&' in BUILD_EXE.bat line: {line}")

        for token in (
            "pystray._win32",
            "darkdetect",
            "PIL._tkinter_finder",
            "event_horizon_dns",
            "auto_mtu_optimizer",
            "transactional_rollback",
            "customtkinter",
            "--check-startup",
            "Clear-TargetExeLock",
            "Stop-Process",
            "build_stage_",
        ):
            self.assertIn(token, ps1_text, f"Missing critical EXE build token: {token}")

        parsed = app.parse_args(["--check-startup"])
        self.assertTrue(parsed.check_startup)
        with mock.patch.object(app.sys, "argv", ["netmax_wireguard_app.py", "--check-startup"]):
            self.assertEqual(app.main(), 0)


class TestForensicAuditHardening(unittest.TestCase):
    """Forensik-Audit-Garantien: keine riskanten Tweaks, strikt lesende Telemetrie, Watchdog-Cap & Flag-Schutz."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "forensic_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_socket_imported_and_flag_injection_blocked_in_icmp_probes(self) -> None:
        self.assertTrue(hasattr(app, "socket"))
        with mock.patch.object(app, "run_cmd") as mock_cmd:
            self.assertEqual(app.icmp_ping("-t"), (False, None))
            self.assertEqual(app.icmp_ping("--evil"), (False, None))
            self.assertFalse(app.icmp_ping_df_probe("-a", 1400))
            self.assertFalse(app.icmp_ping_df_probe("1.1.1.1", 1400, source_ip="-S"))
            mock_cmd.assert_not_called()

    def test_stage1_and_stage2_are_strictly_readonly_without_restart_netadapter(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            ps_calls: list[str] = []

            def fake_ps(script: str, timeout: int = 30):
                ps_calls.append(script)
                return 0, "Normal", ""

            cmd_calls: list[list[str]] = []

            def fake_cmd(args, timeout=12):
                cmd_calls.append(list(args))
                return 0, "Receive Window Auto-Tuning Level : normal", ""

            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine, "get_active_power_scheme", return_value=("381b4222", "Ausbalanciert")),
                mock.patch.object(
                    engine,
                    "detect_physical_nic",
                    return_value={"Name": "Ethernet", "InterfaceDescription": "Intel I225-V", "Gateway": "192.168.178.1"},
                ),
                mock.patch.object(app, "run_powershell", side_effect=fake_ps),
                mock.patch.object(app, "run_cmd", side_effect=fake_cmd),
            ):
                self.assertTrue(engine.run_stage1_max_power())
                self.assertTrue(engine.run_stage2_nic_tuning())

            joined = "\n".join(ps_calls + [" ".join(c) for c in cmd_calls])
            for forbidden in (
                "Restart-NetAdapter",
                "Set-NetAdapterAdvancedProperty",
                "powercfg",
                "AllowTelemetry",
                "DiagTrack",
                "set global",
            ):
                self.assertNotIn(forbidden, joined)

    def test_refresh_telemetry_is_strictly_readonly_and_never_calls_sync_external_tunnel_tweaks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            running_tunnel = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1420,
            )
            with (
                mock.patch.object(engine, "get_active_power_scheme", return_value=("", "Ausbalanciert")),
                mock.patch.object(
                    engine,
                    "detect_physical_nic",
                    return_value={"Name": "Ethernet", "Gateway": "192.168.178.1", "LinkSpeed": "1 Gbps"},
                ),
                mock.patch.object(engine, "discover_tunnels", return_value=[running_tunnel]),
                mock.patch.object(engine, "get_handshake_age", return_value="vor 5 s"),
                mock.patch.object(app, "icmp_ping", return_value=(True, 12)),
                mock.patch.object(engine, "sync_external_tunnel_tweaks") as mock_sync,
            ):
                engine.refresh_telemetry()
                mock_sync.assert_not_called()

    def test_watchdog_does_not_arm_kill_switch_on_transient_icmp_timeout_when_service_running(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            engine.event_horizon._running = True
            engine.event_horizon.set_auto_kill_switch(True)
            engine.event_horizon.sync_wireguard_state(tunnel_active=True, tunnel_name="home_wg")

            running_tunnel = app.TunnelInfo(
                name="home_wg",
                service_name="WireGuardTunnel$home_wg",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1360,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[running_tunnel]),
                mock.patch.object(app, "icmp_ping", return_value=(False, None)),
                mock.patch.object(engine, "_tcp_connect_probe", return_value=False),
                mock.patch.object(engine, "get_handshake_age", return_value="Kein Handshake"),
                mock.patch.object(engine, "start_or_restart_tunnel") as mock_restart,
            ):
                engine.watchdog_tick()
                mock_restart.assert_not_called()
                # Da der WireGuard-Dienst weiterlaeuft, darf ein einzelner Timeout KEINEN Kill-Switch ausloesen!
                self.assertNotEqual(engine.event_horizon.mode, app.BlackholeMode.KILL_SWITCH)


class TestLogAuditElevenFixes(unittest.TestCase):
    """Deckt alle 11 Fixes aus dem netmax_wg_2.log-Audit inkl. statischem AST-Attributcheck ab."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        logger = app.AppLogger(Path(tmpdir) / "test.log")
        return app.NetMaxEngine(config=cfg, logger=logger)

    def test_ast_zero_missing_engine_attributes(self) -> None:
        """BUG #1: Alle self.engine.<attr>-Zugriffe muessen auf NetMaxEngine existieren."""
        import ast

        src_path = Path(__file__).resolve().parents[1] / "netmax_wireguard_app.py"
        tree = ast.parse(src_path.read_text(encoding="utf-8"))

        defined_attrs: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef) and node.name == "NetMaxEngine":
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        defined_attrs.add(item.name)
                        if item.name == "__init__":
                            for sub in ast.walk(item):
                                if (
                                    isinstance(sub, ast.Assign)
                                    for _ in (0,)
                                ):
                                    if isinstance(sub, ast.Assign):
                                        for tgt in sub.targets:
                                            if (
                                                isinstance(tgt, ast.Attribute)
                                                and isinstance(tgt.value, ast.Name)
                                                and tgt.value.id == "self"
                                            ):
                                                defined_attrs.add(tgt.attr)
                                    elif (
                                        isinstance(sub, ast.AnnAssign)
                                        and isinstance(sub.target, ast.Attribute)
                                        and isinstance(sub.target.value, ast.Name)
                                        and sub.target.value.id == "self"
                                    ):
                                        defined_attrs.add(sub.target.attr)

        missing: list[tuple[int, str]] = []
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Attribute)
                and isinstance(node.value, ast.Attribute)
                and isinstance(node.value.value, ast.Name)
                and node.value.value.id == "self"
                and node.value.attr == "engine"
            ):
                if node.attr not in defined_attrs:
                    missing.append((node.lineno, node.attr))
        self.assertEqual(missing, [], f"Fehlende NetMaxEngine-Attribute: {missing}")

    def test_detect_default_gateway_parses_netroute_and_handles_offline(self) -> None:
        """BUG #1: detect_default_gateway liest Get-NetRoute JSON und wirft offline keine Exception."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(
                        app,
                        "run_powershell",
                        return_value=(0, '{"NextHop":"192.168.178.1","InterfaceAlias":"Ethernet"}', ""),
                    ),
                ):
                    self.assertEqual(engine.detect_default_gateway(), "192.168.178.1")

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "run_powershell", return_value=(1, "", "offline")),
                    mock.patch.object(engine, "detect_physical_nic", return_value=None),
                ):
                    self.assertIsNone(engine.detect_default_gateway())
            finally:
                engine.logger.close()

    def test_verify_tunnel_connectivity_rejects_bypass_and_missing_handshake(self) -> None:
        """BUG #2: Ping-OK ohne frischen Handshake oder mit Bypass-Route darf NICHT VERIFIED sein."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                # Fall 1: Ping OK, aber kein Handshake -> UNVERIFIED / BYPASS
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "icmp_ping", return_value=(True, 11)),
                    mock.patch.object(engine, "get_handshake_age_seconds", return_value=None),
                    mock.patch.object(engine, "get_handshake_age", return_value="Kein Handshake"),
                    mock.patch.object(engine, "_check_route_uses_tunnel", return_value=False),
                ):
                    self.assertFalse(engine.verify_tunnel_connectivity("wg_config"))
                    self.assertIn("UNVERIFIED / BYPASS", engine.state.wg_label)

                # Fall 2: Ping OK, Handshake 25s, Route geht ueber WireGuard -> VERIFIED
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "icmp_ping", return_value=(True, 14)),
                    mock.patch.object(engine, "get_handshake_age_seconds", return_value=25),
                    mock.patch.object(engine, "get_handshake_age", return_value="vor 25 s"),
                    mock.patch.object(engine, "_check_route_uses_tunnel", return_value=True),
                ):
                    self.assertTrue(engine.verify_tunnel_connectivity("wg_config"))
                    self.assertIn("VERIFIED", engine.state.wg_label)
            finally:
                engine.logger.close()

    def test_validate_client_config_blocks_fritzbox_server_config_and_accepts_client(self) -> None:
        """BUG #3: Server-Config ohne Endpoint oder mit lokaler Gateway-IP wird blockiert."""
        fritz_server_conf = (
            "[Interface]\n"
            "PrivateKey = " + ("A" * 43 + "=") + "\n"
            "ListenPort = 51820\n"
            "Address = 192.168.178.1/24\n\n"
            "[Peer]\n"
            "PublicKey = " + ("B" * 43 + "=") + "\n"
            "AllowedIPs = 192.168.178.201/32\n"
        )
        ok_srv, msg_srv = app.validate_client_config(fritz_server_conf, local_gateway="192.168.178.1")
        self.assertFalse(ok_srv)
        self.assertIn("Server-/Ungültige Config erkannt", msg_srv)

        gw_conflict_conf = (
            "[Interface]\n"
            "PrivateKey = " + ("A" * 43 + "=") + "\n"
            "Address = 192.168.178.1/24\n\n"
            "[Peer]\n"
            "PublicKey = " + ("B" * 43 + "=") + "\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        ok_gw, msg_gw = app.validate_client_config(gw_conflict_conf, local_gateway="192.168.178.1")
        self.assertFalse(ok_gw)
        self.assertIn("Gateway", msg_gw)

        valid_client_conf = (
            "[Interface]\n"
            "PrivateKey = " + ("A" * 43 + "=") + "\n"
            "Address = 10.66.0.2/32, fd00::2/128\n"
            "MTU = 1360\n\n"
            "[Peer]\n"
            "PublicKey = " + ("B" * 43 + "=") + "\n"
            "Endpoint = vpn.example.com:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = 25\n"
        )
        ok_cli, _ = app.validate_client_config(valid_client_conf, local_gateway="192.168.178.1")
        self.assertTrue(ok_cli)

    def test_apply_scientific_optimization_noop_skips_snapshot_and_file_write(self) -> None:
        """BUG #4: Bei 0 Aenderungen darf kein Pre-Flight-Snapshot erstellt und keine Datei geschrieben werden."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "client_wg.conf"
            already_optimal = (
                "[Interface]\n"
                "PrivateKey = " + ("C" * 43 + "=") + "\n"
                "Address = 10.66.0.2/32\n"
                "MTU = 1412\n\n"
                "[Peer]\n"
                "PublicKey = " + ("D" * 43 + "=") + "\n"
                "Endpoint = vpn.example.com:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
                "PersistentKeepalive = 25\n"
            )
            conf_path.write_text(already_optimal, encoding="utf-8")
            pmtud = app.measure_path_mtu_binary_search(
                target_host="vpn.example.com",
                dual_stack_inside=True,
                probe_fn=lambda _h, sz: sz <= 1464,
            )
            report = app.build_scientific_report(
                source_label="client_wg.conf",
                conf_text=already_optimal,
                conf_path=conf_path,
                tunnel_name="client_wg",
                is_dpapi_only=False,
                live_mtu=1412,
                pmtud=pmtud,
                endpoint_latency=app.LatencyStats(host="vpn.example.com", sent=4, received=4, loss_pct=0.0, avg_ms=15.0, jitter_ms=1.0),
                dns_checks=[],
                dns_leak_warning="OK",
            )
            report.raw_optimized_conf = already_optimal
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[]),
                    mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"),
                    mock.patch.object(engine.tx_rollback, "create_verified_preflight_snapshot") as mock_snap,
                    mock.patch.object(app, "atomic_write_text") as mock_write,
                ):
                    ok, msg = engine.apply_scientific_optimization(report)
                self.assertTrue(ok)
                self.assertIn("Keine Änderung erforderlich", msg)
                mock_snap.assert_not_called()
                mock_write.assert_not_called()
            finally:
                engine.logger.close()

    def test_dual_stack_live_mtu_sets_include_ipv6_true(self) -> None:
        """BUG #5: Dual-Stack-Tunnel muss include_ipv6=True an apply_live_interface_mtu uebergeben."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "dual_wg.conf"
            conf_path.write_text(
                "[Interface]\n"
                "PrivateKey = " + ("E" * 43 + "=") + "\n"
                "Address = 10.66.0.2/32, fd00::2/128\n"
                "MTU = 1360\n\n"
                "[Peer]\n"
                "PublicKey = " + ("F" * 43 + "=") + "\n"
                "Endpoint = vpn.example.com:51820\n"
                "AllowedIPs = 0.0.0.0/0, ::/0\n",
                encoding="utf-8",
            )
            tunnel = app.TunnelInfo(
                name="dual_wg",
                service_name="WireGuardTunnel$dual_wg",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                conf_path=conf_path,
            )
            try:
                with (
                    mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")) as mock_live,
                ):
                    ok, _ = engine.optimize_mtu_1360(tunnel, target_mtu=1360)
                self.assertTrue(ok)
                mock_live.assert_called_once_with("dual_wg", 1360, include_ipv6=True)
            finally:
                engine.logger.close()

    def test_non_admin_discover_skips_program_files_without_winerror5(self) -> None:
        """BUG #6: Ohne Adminrechte darf Program Files\\WireGuard\\Data\\Configurations nicht gescannt werden."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            official_dir = Path(tmpdir) / "official_wg_dir"
            official_dir.mkdir()
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(engine, "get_official_conf_dirs", return_value=[official_dir]),
                    mock.patch.object(engine, "get_conf_search_dirs", return_value=[official_dir]),
                    mock.patch.object(app, "run_powershell", return_value=(0, "", "")),
                    mock.patch.object(Path, "iterdir", side_effect=AssertionError("darf nicht aufgerufen werden")),
                ):
                    _tunnels, restricted = engine.discover_tunnels_with_status()
                self.assertTrue(restricted)
            finally:
                engine.logger.close()

    def test_power_scheme_utf8_and_powershell_json_tcp_rss_diagnostics(self) -> None:
        """BUG #8: Umlaute in 'Höchstleistung' und PowerShell-JSON fuer RSS + TCP-Autotuning."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(
                        app,
                        "run_powershell",
                        return_value=(
                            0,
                            '{"Id":"Microsoft:PowerPlan\\\\{8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c}","Name":"Höchstleistung"}',
                            "",
                        ),
                    ),
                ):
                    guid, name = engine.get_active_power_scheme()
                self.assertEqual(guid, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
                self.assertEqual(name, "Höchstleistung")

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(
                        app,
                        "run_powershell",
                        return_value=(0, '{"RssEnabled":true,"AutoTuning":"Normal"}', ""),
                    ),
                ):
                    diag = engine.run_readonly_tcp_rss_diagnostics("Ethernet")
                self.assertEqual(diag["rss"], "Enabled")
                self.assertEqual(diag["tcp_autotuning"], "Normal")
            finally:
                engine.logger.close()

    def test_watchdog_skips_missing_endpoint_and_nat_loopback(self) -> None:
        """BUG #10: Watchdog darf bei fehlendem Endpoint oder NAT-Loopback keinen Reconnect starten."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "loopback_wg.conf"
            conf_path.write_text(
                "[Interface]\n"
                "PrivateKey = " + ("G" * 43 + "=") + "\n"
                "Address = 10.66.0.2/32\n\n"
                "[Peer]\n"
                "PublicKey = " + ("H" * 43 + "=") + "\n"
                "Endpoint = 192.168.178.1:51820\n"
                "AllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            tunnel = app.TunnelInfo(
                name="loopback_wg",
                service_name="WireGuardTunnel$loopback_wg",
                service_exists=True,
                service_status="Running",
                conf_path=conf_path,
            )
            engine.state.nic_gateway = "192.168.178.1"
            try:
                with (
                    mock.patch.object(engine, "get_selected_tunnel", return_value=tunnel),
                    mock.patch.object(engine, "start_or_restart_tunnel") as mock_restart,
                ):
                    engine.watchdog_tick()
                mock_restart.assert_not_called()
            finally:
                engine.logger.close()

    def test_set_autostart_disable_error_is_never_blank(self) -> None:
        """BUG #11: Fehlermeldungen in set_autostart(False) muessen rc & Diagnose enthalten."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            engine.state.autostart_enabled = True
            try:
                with (
                    mock.patch.object(app, "run_powershell", return_value=(1, "", "")),
                    mock.patch.object(app, "run_cmd", return_value=(5, "", "")),
                    mock.patch.object(engine, "is_autostart_enabled", return_value=True),
                ):
                    ok, msg = engine.set_autostart(False)
                self.assertFalse(ok)
                self.assertIn("rc=1", msg)
                self.assertIn("schtasks_rc=5", msg)
                self.assertFalse(msg.rstrip().endswith(":"))
            finally:
                engine.logger.close()

    def test_dpapi_tunnel_reads_live_endpoint_and_allowed_ips_via_wg_dump(self) -> None:
        """Nachfix #2: Fuer .conf.dpapi-Tunnel werden Endpoint & AllowedIPs per wg.exe show <name> dump gelesen."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            dpapi_path = Path(tmpdir) / "wg_config.conf.dpapi"
            dpapi_path.write_bytes(b"DPAPI_ENCRYPTED_BLOB")
            tunnel = app.TunnelInfo(
                name="wg_config",
                service_name="WireGuardTunnel$wg_config",
                service_exists=True,
                service_status="Running",
                conf_path=dpapi_path,
                official_conf_path=dpapi_path,
                is_official=True,
                is_dpapi=True,
                wintun_up=True,
                live_mtu=1360,
            )
            pub_a = "A" * 43 + "="
            pub_b = "B" * 43 + "="
            psk_val = "C" * 43 + "="
            wg_dump_out = (
                f"(hidden)\t{pub_a}\t51820\toff\n"
                f"{pub_b}\t{psk_val}\t203.0.113.45:51820\t0.0.0.0/0,::/0\t1750000100\t12345\t67890\t25\n"
            )
            captured_targets: list[str] = []

            real_pmtud = app.measure_path_mtu_binary_search

            def fake_pmtud(target_host: str, **_kw):
                captured_targets.append(target_host)
                return real_pmtud(
                    target_host=target_host,
                    dual_stack_inside=True,
                    probe_fn=lambda _h, sz: sz <= 1464,
                )

            try:
                with (
                    mock.patch.object(engine, "find_wg_cli", return_value=Path(r"C:\Program Files\WireGuard\wg.exe")),
                    mock.patch.object(app, "run_cmd", return_value=(0, wg_dump_out, "")),
                    mock.patch.object(engine, "get_selected_tunnel", return_value=tunnel),
                    mock.patch.object(app, "measure_path_mtu_binary_search", side_effect=fake_pmtud),
                    mock.patch.object(
                        app,
                        "measure_latency_and_jitter",
                        return_value=app.LatencyStats(host="203.0.113.45", sent=4, received=4, loss_pct=0.0, avg_ms=14.0, jitter_ms=0.8),
                    ),
                ):
                    report = engine.analyze_wireguard_config(tunnel=tunnel)
                self.assertEqual(captured_targets, ["203.0.113.45"])
                self.assertIsNotNone(report.config_model)
                assert report.config_model is not None
                self.assertEqual(report.config_model.endpoint_host, "203.0.113.45")
                self.assertEqual(report.config_model.endpoint_port, 51820)
                self.assertEqual(report.config_model.persistent_keepalive, 25)
                self.assertTrue(report.config_model.has_preshared_key)
                self.assertIn("Full-Tunnel", report.tunnel_mode)
            finally:
                engine.logger.close()

    def test_apply_live_interface_mtu_skips_set_commands_when_already_optimal(self) -> None:
        """Nachfix #4: Wenn IPv4 & IPv6 bereits Ziel-MTU haben, werden 0 Set-Befehle ausgefuehrt."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "get_interface_mtu", return_value=1360) as mock_get,
                    mock.patch.object(app, "run_cmd") as mock_cmd,
                    mock.patch.object(app, "run_powershell") as mock_ps,
                ):
                    ok, msg = engine.apply_live_interface_mtu("wg_config", 1360, include_ipv6=True)
                self.assertTrue(ok)
                self.assertIn("ist bereits optimal (1360)", msg)
                self.assertEqual(mock_get.call_count, 2)
                mock_cmd.assert_not_called()
                mock_ps.assert_not_called()
            finally:
                engine.logger.close()

    def test_run_readonly_tcp_rss_diagnostics_logs_explicit_error_on_nonzero_rc(self) -> None:
        """Nachfix #3: Nicht-Null-Exitcode bei RSS/TCP-Diagnose wird explizit ins Log geschrieben."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "run_powershell", return_value=(1, "", "Get-NetAdapterRss failed")),
                ):
                    diag = engine.run_readonly_tcp_rss_diagnostics("Ethernet")
                self.assertEqual(diag["rss"], "unbekannt")
                self.assertEqual(diag["tcp_autotuning"], "unbekannt")
            finally:
                engine.logger.close()
            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("rc=1", log_text)
            self.assertIn("Get-NetAdapterRss failed", log_text)

    def test_event_horizon_logs_no_dead_ai_labels_on_reset(self) -> None:
        """Nachfix #5: Event Horizon protokolliert keine alten 'Self-Learning AI' / 'KI-Samples'-Labels mehr."""
        import event_horizon_dns as eh_mod

        with tempfile.TemporaryDirectory() as tmpdir:
            logger = app.AppLogger(Path(tmpdir) / "eh_test.log")
            try:
                eh = eh_mod.EventHorizonDnsService(
                    state_dir=Path(tmpdir),
                    logger=logger,
                )
                eh.reset_ai_model()
            finally:
                logger.close()
            joined = (Path(tmpdir) / "eh_test.log").read_text(encoding="utf-8")
        self.assertNotIn("Online-KI-Modell", joined)
        self.assertNotIn("Self-Learning AI", joined)
        self.assertNotIn("KI-Samples", joined)


class TestLog4RegressionFixes(unittest.TestCase):
    """Regressionstests fuer netmax_wg_4.log: Watchdog-String, RSS-null & einzeilige PS-Fehler."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "log4_test.log")
        self.addCleanup(logger.close)
        return app.NetMaxEngine(cfg, logger)

    def test_watchdog_skip_separates_tunnel_name_and_reason_without_colon_concat(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            conf_path = Path(tmpdir) / "wg_config.conf"
            conf_path.write_text(
                "[Interface]\n"
                "PrivateKey = " + ("A" * 43 + "=") + "\n"
                "Address = 10.66.0.2/32\n\n"
                "[Peer]\n"
                "PublicKey = " + ("B" * 43 + "=") + "\n"
                "AllowedIPs = 10.66.0.2/32\n",
                encoding="utf-8",
            )
            tunnel = app.TunnelInfo(
                name="wg_config",
                service_name="WireGuardTunnel$wg_config",
                service_exists=True,
                service_status="Running",
                conf_path=conf_path,
            )
            try:
                skip = engine._get_watchdog_reconnect_skip_reason(tunnel)
                self.assertIsNotNone(skip)
                assert skip is not None
                skip_name, skip_reason = skip
                self.assertEqual(skip_name, "wg_config")
                self.assertNotIn(":", skip_name)
                self.assertIn("Endpoint", skip_reason)

                with (
                    mock.patch.object(engine, "get_selected_tunnel", return_value=tunnel),
                    mock.patch.object(engine, "start_or_restart_tunnel") as mock_restart,
                ):
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                mock_restart.assert_not_called()
            finally:
                engine.logger.close()

            log_text = log_path.read_text(encoding="utf-8")
            self.assertIn("[Watchdog-Schutz] Tunnel 'wg_config' übersprungen", log_text)
            self.assertNotIn("Fremd-VPN-Dienst 'wg_config:", log_text)
            self.assertEqual(log_text.count("[Watchdog-Schutz] Tunnel 'wg_config' übersprungen"), 1)

    def test_rss_null_maps_to_unsupported_without_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            try:
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(
                        app,
                        "run_powershell",
                        return_value=(0, '{"RssEnabled":null,"AutoTuning":"Normal"}', ""),
                    ),
                ):
                    diag = engine.run_readonly_tcp_rss_diagnostics("Ethernet")
                self.assertEqual(diag["rss"], "nicht unterstützt / deaktiviert")
                self.assertEqual(diag["tcp_autotuning"], "Normal")
            finally:
                engine.logger.close()

            log_text = log_path.read_text(encoding="utf-8")
            self.assertNotIn("[WARN]", log_text)
            self.assertNotIn("[WARNING]", log_text)

    def test_format_single_line_ps_error_shortens_multiline_start_service_stacktrace(self) -> None:
        raw_ps_err = (
            "Start-Service : Der Dienst \"WireGuardTunnel$wg_config\" kann nicht gestartet werden.\r\n"
            "In Zeile:1 Zeichen:1\r\n"
            "+ Start-Service -Name 'WireGuardTunnel$wg_config' -ErrorAction Stop\r\n"
            "+ ~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~\r\n"
            "    + CategoryInfo          : OpenError: (System.ServiceProcess.ServiceController:ServiceController) [Start-Service], ServiceCommandException\r\n"
            "    + FullyQualifiedErrorId : ServiceStartFailed,Microsoft.PowerShell.Commands.StartServiceCommand\r\n"
        )
        formatted = app.NetMaxEngine._format_single_line_ps_error(raw_ps_err)
        self.assertNotIn("\n", formatted)
        self.assertNotIn("\r", formatted)
        self.assertIn("kann nicht gestartet werden", formatted)
        self.assertIn("ServiceStartFailed", formatted)
        self.assertNotIn("In Zeile:1", formatted)

    def test_idempotent_event_horizon_start_skips_snapshot_and_second_deadman(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.event_horizon._running = True
                engine.event_horizon.bind_port = 53
                armed_callbacks: list[tuple[str, str]] = []
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine.tx_rollback, "create_verified_preflight_snapshot") as mock_snap,
                    mock.patch.object(engine.event_horizon, "start") as mock_eh_start,
                    mock.patch.object(engine.tx_rollback.deadman, "arm") as mock_arm,
                ):
                    ok, status = engine.start_event_horizon_transaction(
                        on_deadman_armed=lambda tx, ad: armed_callbacks.append((tx, ad))
                    )
                self.assertTrue(ok)
                self.assertEqual(status, "already_running")
                mock_snap.assert_not_called()
                mock_eh_start.assert_not_called()
                mock_arm.assert_not_called()
                self.assertEqual(armed_callbacks, [])

                # Auch bei aktivem Totmannschalter darf kein weiterer Snapshot / Start ausgeloest werden
                engine.event_horizon._running = False
                engine.tx_rollback.deadman.arm("tx_active", timeout_sec=5.0)
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine.tx_rollback, "create_verified_preflight_snapshot") as mock_snap2,
                    mock.patch.object(engine.event_horizon, "start") as mock_eh_start2,
                ):
                    ok2, status2 = engine.start_event_horizon_transaction()
                self.assertFalse(ok2)
                self.assertEqual(status2, "deadman_already_armed")
                mock_snap2.assert_not_called()
                mock_eh_start2.assert_not_called()
                engine.tx_rollback.deadman.disarm_silent()
            finally:
                engine.logger.close()

    def test_watchdog_skip_deduplicated_until_status_change(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            broken_conf = Path(tmpdir) / "wg_config.conf"
            broken_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\nListenPort = 51820\n",
                encoding="utf-8",
            )
            valid_conf = Path(tmpdir) / "wg_valid.conf"
            valid_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\n\n[Peer]\nPublicKey = "
                + ("B" * 43 + "=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            broken_tunnel = app.TunnelInfo(
                name="wg_config",
                service_name="WireGuardTunnel$wg_config",
                service_exists=True,
                service_status="Stopped",
                conf_path=broken_conf,
            )
            healthy_tunnel = app.TunnelInfo(
                name="wg_config",
                service_name="WireGuardTunnel$wg_config",
                service_exists=True,
                service_status="Running",
                conf_path=valid_conf,
            )
            try:
                # 3 Ticks in Folge mit gleichem Grund -> genau 1 Log-Eintrag
                with mock.patch.object(engine, "get_selected_tunnel", return_value=broken_tunnel):
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                    engine.watchdog_tick()

                # Statuswechsel: Tunnel wird voruebergehend gueltig & gesund -> Skip-Status wird zurueckgesetzt
                with (
                    mock.patch.object(engine, "get_selected_tunnel", return_value=healthy_tunnel),
                    mock.patch.object(app, "icmp_ping", return_value=(True, 11)),
                ):
                    engine.watchdog_tick()

                # Zurueck im fehlerhaften Zustand -> nach Statuswechsel genau 1 neuer Eintrag (= insgesamt 2)
                with mock.patch.object(engine, "get_selected_tunnel", return_value=broken_tunnel):
                    engine.watchdog_tick()
                    engine.watchdog_tick()
            finally:
                engine.logger.close()

            log_text = log_path.read_text(encoding="utf-8")
            self.assertEqual(log_text.count("[Watchdog-Schutz] Tunnel 'wg_config' übersprungen"), 2)

    def test_get_active_power_scheme_powercfg_fallback_no_nameerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 0
            fake_proc.stdout = (
                b"Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)\r\n"
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "run_powershell", return_value=(1, "", "CIM unavailable")),
                mock.patch.object(app.subprocess, "run", return_value=fake_proc) as mock_sub,
            ):
                guid, name = engine.get_active_power_scheme()
            self.assertEqual(guid, "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c")
            self.assertEqual(name, "High performance")
            self.assertEqual(mock_sub.call_args.kwargs.get("creationflags"), app.CREATE_NO_WINDOW)

    def test_pmtud_does_not_misclassify_1420b_wan_when_active_tunnel_is_1360(self) -> None:
        # Wenn aktiver Tunnel=1360 B (Schwelle 1376 B) und Endpunkt-Sonde 1420 B (= 1392 B Payload) erreicht,
        # darf das echte Underlay NICHT wegen max(1420, 1376) als In-Tunnel verworfen werden.
        res = app.measure_path_mtu_binary_search(
            target_host="203.0.113.10",
            ipv6_outer=False,
            dual_stack_inside=True,
            probe_fn=lambda _h, sz: sz <= 1392,
            tunnel_active=True,
            active_tunnel_mtu=1360,
        )
        self.assertTrue(res.measured_live)
        self.assertEqual(res.path_mtu, 1420)
        self.assertEqual(res.optimal_tunnel_mtu, 1340)

    def test_pmtud_rfc8899_reprobes_once_on_transient_silent_timeout(self) -> None:
        # Simuliert 1x stillen Paketverlust (False, False) auf 1472 B, danach Erfolg -> kein falscher Downward-Bisect
        calls: list[tuple[str, int]] = []

        def flaky_detailed(host: str, size: int, timeout_ms: int = 1200, source_ip: str = ""):
            calls.append((host, size))
            if size == 1472 and sum(1 for _, s in calls if s == 1472) == 1:
                return False, False
            return (size <= 1472), (size > 1472)

        with mock.patch.object(app, "icmp_ping_df_probe_detailed", side_effect=flaky_detailed):
            res = app.measure_path_mtu_binary_search(
                target_host="1.1.1.1",
                ipv6_outer=False,
                dual_stack_inside=True,
                probe_delay_sec=0.0,
                sleep_fn=lambda _s: None,
            )
        self.assertTrue(res.measured_live)
        self.assertEqual(res.path_mtu, 1500)
        self.assertEqual(res.optimal_tunnel_mtu, 1420)
        self.assertEqual(sum(1 for _, s in calls if s == 1472), 2)


if __name__ == "__main__":
    unittest.main()





