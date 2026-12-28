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

import contextlib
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
        example_conf = SUITE_DIR.parent / "examples" / "example.conf.template"
        self.assertTrue(example_conf.exists())
        mtu, dns, endpoint = app.NetMaxEngine.parse_wg_conf(example_conf)
        self.assertEqual(mtu, 1380)
        self.assertEqual(dns, "1.1.1.1")
        self.assertEqual(endpoint, "198.51.100.1:51820")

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
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
        fake_proc = mock.MagicMock()
        fake_proc.returncode = 0
        fake_proc.communicate.return_value = ("ok", "")
        with mock.patch.object(app.subprocess, "Popen", return_value=fake_proc) as mock_popen:
            rc, out, err = app.run_cmd(["dummy_tool", "--version"], timeout=5)
            self.assertEqual((rc, out, err), (0, "ok", ""))
            _, kwargs = mock_popen.call_args
            self.assertEqual(kwargs["encoding"], "utf-8")
            self.assertEqual(kwargs["errors"], "replace")
            fake_proc.communicate.assert_called_once_with(timeout=5)
            if sys.platform == "win32":
                self.assertIn("creationflags", kwargs)
            else:
                self.assertNotIn("creationflags", kwargs)

        # TimeoutExpired muss Prozessbaum beenden (taskkill /F /T /PID unter Windows + proc.kill()) und rc=124 liefern
        hanging_proc = mock.MagicMock()
        hanging_proc.pid = 42424
        hanging_proc.communicate.side_effect = [app.subprocess.TimeoutExpired(cmd=["dummy"], timeout=5), ("", "")]
        with (
            mock.patch.object(app.subprocess, "Popen", return_value=hanging_proc),
            mock.patch.object(app.sys, "platform", "win32"),
            mock.patch.object(app.subprocess, "run") as mock_tk,
        ):
            rc_to, _out_to, err_to = app.run_cmd(["dummy_tool", "--hang"], timeout=5)
        self.assertEqual(rc_to, 124)
        self.assertIn("Timeout", err_to)
        hanging_proc.kill.assert_called_once()
        self.assertEqual(mock_tk.call_args[0][0], ["taskkill", "/F", "/T", "/PID", "42424"])


class TestWireGuardOfficialServiceSync(unittest.TestCase):
    """Prueft Official Service Sync, Konflikt-Uebernahme und Auto-Re-Apply der Live-MTU."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "sync_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
                source_label="sample_wg_cfg.conf",
                conf_text=server_conf,
                conf_path=None,
                tunnel_name="sample_wg_cfg",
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
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
        self.assertEqual(app.APP_VERSION, "2.4.2")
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
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
    """Deckt alle 11 Fixes aus dem audit-log-Audit inkl. statischem AST-Attributcheck ab."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        logger = app.AppLogger(Path(tmpdir) / "test.log")
        eng = app.NetMaxEngine(config=cfg, logger=logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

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
                    self.assertFalse(engine.verify_tunnel_connectivity("sample_wg_cfg"))
                    self.assertIn("UNVERIFIED / BYPASS", engine.state.wg_label)

                # Fall 2: Ping OK, Handshake 25s, Route geht ueber WireGuard + TCP/443 & DNS OK -> VERIFIED
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "icmp_ping", return_value=(True, 14)),
                    mock.patch.object(engine, "get_handshake_age_seconds", return_value=25),
                    mock.patch.object(engine, "get_handshake_age", return_value="vor 25 s"),
                    mock.patch.object(engine, "_check_route_uses_tunnel", return_value=True),
                    mock.patch.object(engine, "_tcp_connect_probe", return_value=True),
                    mock.patch.object(engine, "_probe_dns_resolution", return_value=(True, "example.com -> 93.184.216.34")),
                ):
                    self.assertTrue(engine.verify_tunnel_connectivity("sample_wg_cfg"))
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
            dpapi_path = Path(tmpdir) / "sample_wg_cfg.conf.dpapi"
            dpapi_path.write_bytes(b"DPAPI_ENCRYPTED_BLOB")
            tunnel = app.TunnelInfo(
                name="sample_wg_cfg",
                service_name="WireGuardTunnel$sample_wg_cfg",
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
                    ok, msg = engine.apply_live_interface_mtu("sample_wg_cfg", 1360, include_ipv6=True)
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
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_watchdog_skip_separates_tunnel_name_and_reason_without_colon_concat(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            conf_path = Path(tmpdir) / "sample_wg_cfg.conf"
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
                name="sample_wg_cfg",
                service_name="WireGuardTunnel$sample_wg_cfg",
                service_exists=True,
                service_status="Running",
                conf_path=conf_path,
            )
            try:
                skip = engine._get_watchdog_reconnect_skip_reason(tunnel)
                self.assertIsNotNone(skip)
                assert skip is not None
                skip_name, skip_reason = skip
                self.assertEqual(skip_name, "sample_wg_cfg")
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
            self.assertIn("[Watchdog-Schutz] Tunnel 'sample_wg_cfg' übersprungen", log_text)
            self.assertNotIn("Fremd-VPN-Dienst 'sample_wg_cfg:", log_text)
            self.assertEqual(log_text.count("[Watchdog-Schutz] Tunnel 'sample_wg_cfg' übersprungen"), 1)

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
            "Start-Service : Der Dienst \"WireGuardTunnel$sample_wg_cfg\" kann nicht gestartet werden.\r\n"
            "In Zeile:1 Zeichen:1\r\n"
            "+ Start-Service -Name 'WireGuardTunnel$sample_wg_cfg' -ErrorAction Stop\r\n"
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
            broken_conf = Path(tmpdir) / "sample_wg_cfg.conf"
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
                name="sample_wg_cfg",
                service_name="WireGuardTunnel$sample_wg_cfg",
                service_exists=True,
                service_status="Stopped",
                conf_path=broken_conf,
            )
            healthy_tunnel = app.TunnelInfo(
                name="sample_wg_cfg",
                service_name="WireGuardTunnel$sample_wg_cfg",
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
            self.assertEqual(log_text.count("[Watchdog-Schutz] Tunnel 'sample_wg_cfg' übersprungen"), 2)

    def test_get_active_power_scheme_powercfg_fallback_no_nameerror(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            fake_proc = mock.MagicMock()
            fake_proc.returncode = 0
            fake_proc.communicate.return_value = (
                b"Power Scheme GUID: 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c  (High performance)\r\n",
                b"",
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "run_powershell", return_value=(1, "", "CIM unavailable")),
                mock.patch.object(app.subprocess, "Popen", return_value=fake_proc) as mock_sub,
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


class TestMasterPromptScientificPipelineAndFixes(unittest.TestCase):
    """Regressionstests fuer netmax_wg_6.log Bugs #3-#5, NetworkMemoryStore & Phasen 0-6 Coordinator."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "pipeline_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_already_running_tunnel_adopts_service_without_start_service_collision(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            dpapi_conf = Path(tmpdir) / "live_dpapi.conf.dpapi"
            dpapi_conf.write_bytes(b"DPAPI")
            tunnel = app.TunnelInfo(
                name="live_dpapi",
                service_name="WireGuardTunnel$live_dpapi",
                service_exists=True,
                service_status="Stopped",
                conf_path=dpapi_conf,
                official_conf_path=dpapi_conf,
                is_official=True,
                is_dpapi=True,
                management_mode="live_only_managed",
            )
            fake_wg_exe = Path(tmpdir) / "wireguard.exe"
            fake_wg_exe.write_bytes(b"WG")
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "stop_conflicting_tunnels"),
                mock.patch.object(engine, "discover_tunnels", return_value=[tunnel]),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg_exe),
                mock.patch.object(app, "run_cmd", return_value=(1, "", "Error: AlreadyRunning")),
                mock.patch.object(app, "run_powershell") as mock_ps,
                mock.patch.object(engine, "ensure_tunnel_manual_startup"),
                mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")),
                mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                mock.patch.object(app.time, "sleep", return_value=None),
            ):
                ok = engine.start_or_restart_tunnel("live_dpapi", force_restart=True)
            self.assertTrue(ok)
            mock_ps.assert_not_called()

    def test_watchdog_circuit_breaker_caps_failures_at_2_deduplicates_and_resets_when_healthy(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            log_path = engine.logger.log_path
            valid_conf = Path(tmpdir) / "live_wg.conf"
            valid_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\n\n[Peer]\nPublicKey = "
                + ("B" * 43 + "=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            tunnel = app.TunnelInfo(
                name="live_wg",
                service_name="WireGuardTunnel$live_wg",
                service_exists=True,
                service_status="Stopped",
                conf_path=valid_conf,
            )
            # Simuliere bereits 2 Reconnects im 30-Minuten-Fenster -> Circuit-Breaker muss sofort greifen
            now = app.time.monotonic()
            engine._watchdog_reconnect_timestamps = [now - 10.0, now - 5.0]
            engine._watchdog_failures = 2

            with (
                mock.patch.object(engine, "get_selected_tunnel", return_value=tunnel),
                mock.patch.object(engine, "start_or_restart_tunnel") as mock_restart,
            ):
                for _ in range(5):
                    engine.watchdog_tick()

            mock_restart.assert_not_called()
            self.assertLessEqual(engine._watchdog_failures, 2)
            log_txt = log_path.read_text(encoding="utf-8")
            self.assertEqual(log_txt.count("Circuit-Breaker aktiv für 'live_wg'"), 1)
            self.assertNotIn("9/2", log_txt)
            self.assertNotIn("3/2", log_txt)

            # Tunnel erholt sich -> Counter & Skip-State werden sauber zurueckgesetzt
            healthy_tunnel = app.TunnelInfo(
                name="live_wg",
                service_name="WireGuardTunnel$live_wg",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                conf_path=valid_conf,
            )
            with (
                mock.patch.object(engine, "get_selected_tunnel", return_value=healthy_tunnel),
                mock.patch.object(app, "icmp_ping", return_value=(True, 15)),
            ):
                engine.watchdog_tick()
            self.assertEqual(engine._watchdog_failures, 0)
            self.assertEqual(engine._watchdog_reconnect_timestamps, [])
            self.assertNotIn("live_wg", engine._active_circuit_breaker_skips)

    def test_verify_tunnel_connectivity_accepts_100pct_icmp_loss_when_handshake_and_route_valid(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "icmp_ping", return_value=(False, None)),
                mock.patch.object(engine, "get_handshake_age_seconds", return_value=19),
                mock.patch.object(engine, "get_handshake_age", return_value="vor 19 s"),
                mock.patch.object(engine, "_check_route_uses_tunnel", return_value=True),
                mock.patch.object(engine, "_tcp_connect_probe", return_value=True),
                mock.patch.object(engine, "_probe_dns_resolution", return_value=(True, "example.com -> 93.184.216.34")),
                mock.patch.object(app.time, "sleep", return_value=None),
            ):
                ok = engine.verify_tunnel_connectivity("dpapi_tunnel")
            self.assertTrue(ok)
            self.assertEqual(engine.state.wg_status, "OK")
            self.assertIn("VERIFIED", engine.state.wg_label)
            self.assertIn("ICMP stumm", engine.state.wg_label)
            self.assertIn("TCP/443+DNS OK", engine.state.wg_label)

    def test_network_memory_store_roundtrip_decay_and_invalidation(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            mem_path = Path(tmpdir) / "network_memory.json"
            store = app.NetworkMemoryStore(mem_path)
            fp = store.build_fingerprint(
                gateway_ip="192.168.178.1",
                gateway_mac="aa:bb:cc:dd:ee:ff",
                nic_type="LAN",
                nic_name="Ethernet",
                dual_stack_ipv6=True,
                nat_loopback=False,
            )
            store.record_verified_profile(
                fingerprint=fp,
                recommended_mtu=1380,
                keepalive=25,
                dns_mode="event_horizon_doh",
                tunnel_name="home_dpapi",
                quality_score=95,
            )
            loaded = store.load_best_profile(fp["fingerprint_id"])
            self.assertIsNotNone(loaded)
            assert loaded is not None
            self.assertEqual(loaded["recommended_mtu"], 1380)

            # Neuladen von Disk (atomisches JSON)
            store2 = app.NetworkMemoryStore(mem_path)
            loaded2 = store2.load_best_profile(fp["fingerprint_id"])
            self.assertIsNotNone(loaded2)

            # 1x Rollback -> Score sinkt (95 -> 60), Confidence halbiert (0.85 -> 0.425)
            store2.decay_or_invalidate_on_rollback(fp["fingerprint_id"], reason="phase6_fail")
            # 2x Rollback -> fails >= 2 -> Profil sauber invalidiert
            store2.decay_or_invalidate_on_rollback(fp["fingerprint_id"], reason="phase6_fail_again")
            self.assertIsNone(store2.load_best_profile(fp["fingerprint_id"]))

    def test_optimization_coordinator_pipeline_phases_0_to_6_single_snapshot_and_gateway_abort(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            broken_conf = Path(tmpdir) / "sample_wg_cfg.conf"
            broken_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\nListenPort = 51820\n",
                encoding="utf-8",
            )
            broken_tunnel = app.TunnelInfo(
                name="sample_wg_cfg",
                service_name="WireGuardTunnel$sample_wg_cfg",
                service_exists=True,
                service_status="Stopped",
                conf_path=broken_conf,
                management_mode="broken_server_config",
            )
            dpapi_conf = Path(tmpdir) / "home_dpapi.conf.dpapi"
            dpapi_conf.write_bytes(b"DPAPI")
            good_tunnel = app.TunnelInfo(
                name="home_dpapi",
                service_name="WireGuardTunnel$home_dpapi",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1380,
                conf_path=dpapi_conf,
                official_conf_path=dpapi_conf,
                is_official=True,
                is_dpapi=True,
                management_mode="live_only_managed",
            )
            fake_report = app.ScientificAnalysisReport(
                source_label="home_dpapi.conf.dpapi",
                conf_path=dpapi_conf,
                tunnel_name="home_dpapi",
                is_dpapi_only=True,
                config_model=None,
                pmtud=app.PmtudResult(
                    target_host="203.0.113.10",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="DS-Lite / CGNAT",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6-Reserve",
                    optimal_tunnel_mtu=1380,
                    formula_text="1460 - 80 = 1380",
                    measured_live=True,
                    probes_count=10,
                ),
                endpoint_latency=None,
                dns_checks=[],
                dns_leak_warning="OK",
                tunnel_mode="Full-Tunnel (IPv4+IPv6)",
                diffs=[],
                quality_score=100,
                fragmentation_status="Optimal",
                recommended_mtu=1380,
                recommended_keepalive=25,
                before_preview_redacted="",
                after_preview_redacted="",
            )
            snap_file = Path(tmpdir) / "backups" / "tx_single.json"
            snap_file.parent.mkdir(parents=True, exist_ok=True)
            snap_file.write_text("{}", encoding="utf-8")

            # Fall A: Vollstaendige Phase 0-6 Pipeline -> genau 1 Snapshot, broken Tunnel isoliert, Memory gespeichert
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[broken_tunnel, good_tunnel]),
                mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Description": "Intel LAN", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"),
                mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file) as mock_snap,
                mock.patch.object(engine, "run_stage1_max_power", return_value=True),
                mock.patch.object(engine, "run_stage2_nic_tuning", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "run_stage3_firewall", return_value=True),
                mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")),
                mock.patch.object(engine, "start_or_restart_tunnel", return_value=True),
                mock.patch.object(engine, "analyze_wireguard_config", return_value=fake_report),
                mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")),
                mock.patch.object(engine, "start_event_horizon_transaction", return_value=(True, "active")) as mock_eh,
                mock.patch.object(engine, "refresh_external_ip", return_value="203.0.113.10"),
            ):
                res = engine.run_one_click_pipeline(trigger_source="unit_test")

            self.assertTrue(res.ok)
            self.assertEqual(res.status, "verified")
            self.assertEqual(res.phase_reached, 6)
            self.assertEqual(res.tunnel_name, "home_dpapi")
            self.assertEqual(mock_snap.call_count, 1)
            self.assertEqual(mock_eh.call_args.kwargs.get("existing_snapshot_path"), snap_file)
            self.assertTrue(engine.coordinator.is_tunnel_isolated("sample_wg_cfg"))
            self.assertIsNotNone(engine.network_memory.load_best_profile(res.fingerprint_id))
            self.assertFalse(engine.coordinator.is_watchdog_paused())

            # Fall B: Gateway-Test in Phase 3 schlaegt fehl -> Phasen 4-5 werden strikt uebersprungen
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[good_tunnel]),
                mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Description": "Intel LAN", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"),
                mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file),
                mock.patch.object(engine, "run_stage1_max_power", return_value=True),
                mock.patch.object(engine, "run_stage2_nic_tuning", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "run_stage3_firewall", return_value=True),
                mock.patch.object(engine, "run_stage4_gateway_test", return_value=(False, "192.168.178.1")),
                mock.patch.object(engine, "start_or_restart_tunnel") as mock_wg_abort,
                mock.patch.object(engine, "start_event_horizon_transaction") as mock_eh_abort,
            ):
                res_gw = engine.run_one_click_pipeline(trigger_source="gw_fail")

            self.assertFalse(res_gw.ok)
            self.assertEqual(res_gw.status, "gateway_aborted")
            self.assertEqual(res_gw.phase_reached, 3)
            mock_wg_abort.assert_not_called()
            mock_eh_abort.assert_not_called()
            self.assertFalse(engine.coordinator.is_watchdog_paused())

            # Fall C: Phase 6 Tunnel-Verifikation schlaegt fehl -> Rollback + NetworkMemory-Abwertung
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[good_tunnel]),
                mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Description": "Intel LAN", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"),
                mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file),
                mock.patch.object(engine, "run_stage1_max_power", return_value=True),
                mock.patch.object(engine, "run_stage2_nic_tuning", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}),
                mock.patch.object(engine, "run_stage3_firewall", return_value=True),
                mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")),
                mock.patch.object(engine, "start_or_restart_tunnel", return_value=False),
                mock.patch.object(engine, "verify_tunnel_connectivity", return_value=False),
                mock.patch.object(engine, "analyze_wireguard_config", return_value=fake_report),
                mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")),
                mock.patch.object(engine, "start_event_horizon_transaction", return_value=(True, "fail_open_system_dns")),
                mock.patch.object(engine.tx_rollback, "rollback_from_snapshot") as mock_rb,
            ):
                res_rb = engine.run_one_click_pipeline(trigger_source="phase6_fail")

            self.assertFalse(res_rb.ok)
            self.assertEqual(res_rb.status, "rolled_back")
            self.assertEqual(res_rb.phase_reached, 6)
            mock_rb.assert_called_once()
            # Nach 1. Rollback sank Score (100 -> 65) und failure_count == 1
            entry_after = engine.network_memory._data["profiles"][res.fingerprint_id]
            self.assertEqual(entry_after["failure_count"], 1)
            self.assertEqual(entry_after["score"], 65)


class TestSymbiontFourPhaseArchitectureAndBugFixes(unittest.TestCase):
    """Symbiont-Architektur & Bugfixes #2-#5 (Datenebenen-Gate, USER_STOPPED, Anti-Oszillation, 2-Ebenen-Sync & 4-Phasen)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "symbiont_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_verify_tunnel_connectivity_diagnoses_dead_handshake_tunnel_as_tunnel_kein_internet(self) -> None:
        """Symbiont Bug #2: Handshake OK + Tunnel-Route, aber TCP/443 & DNS tot -> NIEMALS VERIFIED."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "icmp_ping", return_value=(False, None)),
                mock.patch.object(engine, "get_handshake_age_seconds", return_value=12),
                mock.patch.object(engine, "get_handshake_age", return_value="vor 12 s"),
                mock.patch.object(engine, "_check_route_uses_tunnel", return_value=True),
                mock.patch.object(engine, "_tcp_connect_probe", return_value=False),
                mock.patch.object(engine, "_probe_dns_resolution", return_value=(False, "DNS Timeout")),
                mock.patch.object(app.time, "sleep", return_value=None),
            ):
                ok = engine.verify_tunnel_connectivity("SampleTunnel")
            self.assertFalse(ok)
            self.assertEqual(engine.state.wg_status, "ERR")
            self.assertEqual(engine.state.last_connectivity_diagnosis, "TUNNEL_KEIN_INTERNET")
            self.assertIn("TUNNEL_KEIN_INTERNET", engine.state.wg_label)
            self.assertNotIn("VERIFIED", engine.state.wg_label)

    def test_user_stopped_intent_prevents_watchdog_auto_restart(self) -> None:
        """Symbiont Bug #4: Manueller Stopp (USER_STOPPED) blockiert Watchdog-Auto-Restart vollstaendig."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            valid_conf = Path(tmpdir) / "SampleTunnel.conf"
            valid_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\nMTU = 1380\n\n"
                "[Peer]\nPublicKey = " + ("B" * 43 + "=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            stopped_tunnel = app.TunnelInfo(
                name="SampleTunnel",
                service_name="WireGuardTunnel$SampleTunnel",
                service_exists=True,
                service_status="Stopped",
                conf_path=valid_conf,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "find_wireguard_exe", return_value=None),
                mock.patch.object(app, "run_powershell", return_value=(0, "", "")),
            ):
                ok_stop = engine.stop_tunnel("SampleTunnel")
            self.assertTrue(ok_stop)
            self.assertEqual(engine.intent_watchdog.get_intent("SampleTunnel"), app.UserIntent.USER_STOPPED)

            with (
                mock.patch.object(engine, "get_selected_tunnel", return_value=stopped_tunnel),
                mock.patch.object(engine, "start_or_restart_tunnel") as mock_restart,
            ):
                for _ in range(3):
                    engine.watchdog_tick()
            mock_restart.assert_not_called()

    def test_pmtud_anti_oscillation_preserves_healthy_active_tunnel_mtu_when_icmp_blocked(self) -> None:
        """Symbiont Bug #3: Bei komplett blockiertem ICMP-DF bleibt gesunde aktive MTU 1380 erhalten (kein 1380<->1360)."""
        res = app.measure_path_mtu_binary_search(
            target_host="1.1.1.1",
            ipv6_outer=False,
            dual_stack_inside=True,
            tunnel_active=True,
            active_tunnel_mtu=1380,
            probe_fn=lambda _host, _size: False,
        )
        self.assertEqual(res.optimal_tunnel_mtu, 1380)
        self.assertEqual(res.path_mtu, 1460)

    def test_wireguard_controller_two_level_sync_binds_single_target_and_verifies_live_mtu(self) -> None:
        """Symbiont Bug #3: 2-Ebenen-Sync (Uninstall->Poll->Install->Poll->Manual->Live-MTU->Verify) nur auf ctx.tunnel_name."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            conf_path = Path(tmpdir) / "SampleTunnel.conf"
            conf_path.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\nMTU = 1380\n\n"
                "[Peer]\nPublicKey = " + ("B" * 43 + "=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            fake_wg = Path(tmpdir) / "wireguard.exe"
            fake_wg.write_bytes(b"WG")
            ctx = app.ActiveTunnelContext(
                tunnel_name="SampleTunnel",
                service_name="WireGuardTunnel$SampleTunnel",
                conf_path=conf_path,
                dpapi_path=None,
                is_dpapi=False,
                is_official=True,
                management_mode="full_config_managed",
            )
            call_order: list[str] = []

            def fake_run_cmd(cmd, timeout=20):
                call_order.append(" ".join(cmd[:2]))
                if "/uninstalltunnelservice" in cmd:
                    self.assertEqual(cmd[-1], "SampleTunnel")
                    return 0, "", ""
                if "/installtunnelservice" in cmd:
                    self.assertEqual(cmd[-1], str(conf_path))
                    return 0, "", ""
                return 0, "", ""

            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(app, "is_admin", return_value=True),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg),
                mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(
                    engine.wg_controller,
                    "wait_until_service_and_interface_removed",
                    side_effect=lambda name, **_kw: (call_order.append(f"poll_gone:{name}") or True),
                ),
                mock.patch.object(
                    engine.wg_controller,
                    "wait_until_service_running_and_interface_ready",
                    side_effect=lambda name, **_kw: (call_order.append(f"poll_ready:{name}") or True),
                ),
                mock.patch.object(
                    engine,
                    "ensure_tunnel_manual_startup",
                    side_effect=lambda name: call_order.append(f"manual:{name}"),
                ),
                mock.patch.object(
                    engine,
                    "apply_live_interface_mtu",
                    side_effect=lambda name, mtu, include_ipv6=True: (call_order.append(f"live_mtu:{name}:{mtu}") or (True, "OK")),
                ),
                mock.patch.object(
                    engine.wg_controller,
                    "verify_live_mtu_matches",
                    return_value=(True, 1380, 1380),
                ),
            ):
                ok, msg, v4, v6 = engine.wg_controller.sync_wireguard_config_and_mtu(
                    ctx,
                    target_mtu=1380,
                    updated_conf_path=conf_path,
                    include_ipv6=True,
                )
            self.assertTrue(ok, msg)
            self.assertEqual(v4, 1380)
            self.assertEqual(v6, 1380)
            self.assertEqual(
                call_order,
                [
                    f"{fake_wg} /uninstalltunnelservice",
                    "poll_gone:SampleTunnel",
                    f"{fake_wg} /installtunnelservice",
                    "poll_ready:SampleTunnel",
                    "manual:SampleTunnel",
                    "live_mtu:SampleTunnel:1380",
                ],
            )

    def test_symbiont_four_phase_pipeline_blocks_server_config_applies_valid_and_rolls_back_on_gate_failure(self) -> None:
        """Strikte 4-Phasen-Symbiont-Pipeline: Phase-2-Blocker (0 Writes), Valid-Apply (Verified) & Auto-Rollback."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)

            # --- Fall 1: Server-Config ohne Endpoint -> Phase 2 blockiert sauber mit 0 Writes ---
            srv_conf = Path(tmpdir) / "wg_server.conf"
            srv_bytes = (
                "[Interface]\n"
                "PrivateKey = " + ("A" * 43 + "=") + "\n"
                "ListenPort = 51820\n"
                "Address = 192.168.178.1/24\n\n"
                "[Peer]\n"
                "PublicKey = " + ("B" * 43 + "=") + "\n"
                "AllowedIPs = 192.168.178.201/32\n"
            ).encode("utf-8")
            srv_conf.write_bytes(srv_bytes)
            srv_tunnel = app.TunnelInfo(
                name="wg_server",
                service_name="WireGuardTunnel$wg_server",
                service_exists=False,
                service_status="Nicht installiert",
                conf_path=srv_conf,
            )
            fake_snapshot = app.Phase1DiscoverySnapshot(
                is_admin=True,
                primary_nic={"Name": "Ethernet", "Gateway": "192.168.178.1"},
                adapters=[],
                tunnels=[srv_tunnel],
                live_dumps={},
                port_53_conflict=False,
                port_53_detail="Port 53 frei",
                captured_at="2026-12-27T00:00:00",
            )
            with mock.patch.object(engine.symbiont.phase1_reader, "read_full_system_state", return_value=fake_snapshot):
                rep_block = engine.run_symbiont_pipeline(target_tunnel_name="wg_server", conf_path=srv_conf)
            self.assertFalse(rep_block.ok)
            self.assertEqual(rep_block.status, "blocked")
            self.assertEqual(srv_conf.read_bytes(), srv_bytes)
            self.assertFalse(srv_conf.with_suffix(".conf.bak").exists())

            # --- Fall 2: Gueltige Client-Config -> Phase 1 -> 2 -> 3 (.symbiont.tmp) -> 4 (Atomic + Sync + Verified) ---
            cli_conf = Path(tmpdir) / "SampleTunnel.conf"
            orig_cli_text = (
                "[Interface]\n"
                "PrivateKey = " + ("A" * 43 + "=") + "\n"
                "Address = 10.66.0.2/32\n"
                "DNS = 192.168.178.1, fritz.box\n"
                "MTU = 1420\n\n"
                "[Peer]\n"
                "PublicKey = " + ("B" * 43 + "=") + "\n"
                "Endpoint = 203.0.113.10:51820\n"
                "AllowedIPs = 0.0.0.0/0\n"
            )
            cli_conf.write_text(orig_cli_text, encoding="utf-8")
            cli_tunnel = app.TunnelInfo(
                name="SampleTunnel",
                service_name="WireGuardTunnel$SampleTunnel",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                conf_path=cli_conf,
            )
            cli_snapshot = app.Phase1DiscoverySnapshot(
                is_admin=True,
                primary_nic={"Name": "Ethernet", "Gateway": "192.168.178.1"},
                adapters=[],
                tunnels=[cli_tunnel],
                live_dumps={},
                port_53_conflict=False,
                port_53_detail="Port 53 frei",
                captured_at="2026-12-27T00:00:00",
            )
            fake_pmtud = app.PmtudResult(
                target_host="203.0.113.10",
                used_fallback=False,
                max_payload=1432,
                path_mtu=1460,
                link_classification="DS-Lite",
                overhead_bytes=80,
                overhead_reason="WireGuard/IPv6",
                optimal_tunnel_mtu=1380,
                formula_text="1460 - 80 = 1380 B",
                measured_live=True,
                probes_count=6,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine.symbiont.phase1_reader, "read_full_system_state", return_value=cli_snapshot),
                mock.patch.object(app, "measure_path_mtu_binary_search", return_value=fake_pmtud),
                mock.patch.object(
                    engine.wg_controller,
                    "sync_wireguard_config_and_mtu",
                    return_value=(True, "2-Ebenen-Sync OK", 1380, 1380),
                ),
                mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
            ):
                rep_ok = engine.run_symbiont_pipeline(target_tunnel_name="SampleTunnel", conf_path=cli_conf)
            self.assertTrue(rep_ok.ok, rep_ok.summary)
            self.assertEqual(rep_ok.status, "verified")
            self.assertEqual(rep_ok.applied_mtu_v4, 1380)
            updated_txt = cli_conf.read_text(encoding="utf-8")
            self.assertIn("MTU = 1380", updated_txt)
            self.assertIn("PersistentKeepalive = 25", updated_txt)
            self.assertIn("DNS = 192.168.178.1, fritz.box", updated_txt)
            self.assertTrue(cli_conf.with_suffix(".conf.bak").exists())

            # --- Fall 3: Phase 4 Post-Apply-Gate scheitert -> sofortiges atomares Rollback auf Urzustand ---
            cli_conf.write_text(orig_cli_text, encoding="utf-8")
            with (
                mock.patch.object(app, "is_windows", return_value=True),
                mock.patch.object(engine.symbiont.phase1_reader, "read_full_system_state", return_value=cli_snapshot),
                mock.patch.object(app, "measure_path_mtu_binary_search", return_value=fake_pmtud),
                mock.patch.object(engine, "discover_tunnels", return_value=[cli_tunnel]),
                mock.patch.object(
                    engine.wg_controller,
                    "sync_wireguard_config_and_mtu",
                    return_value=(True, "2-Ebenen-Sync OK", 1380, 1380),
                ),
                mock.patch.object(engine, "verify_tunnel_connectivity", return_value=False),
            ):
                rep_rb = engine.run_symbiont_pipeline(target_tunnel_name="SampleTunnel", conf_path=cli_conf)
            self.assertFalse(rep_rb.ok)
            self.assertEqual(rep_rb.status, "rolled_back")
            self.assertTrue(rep_rb.rolled_back)
            # Exakte Original-Config wurde durch Rollback wiederhergestellt!
            self.assertEqual(cli_conf.read_text(encoding="utf-8"), orig_cli_text)


class TestFollowUpFixes1To6Regression(unittest.TestCase):
    """Regressions-Suite fuer alle 6 Follow-Up-Fixes (audit-log / 09:59 Audit)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        base = Path(tmpdir)
        cfg = app.ConfigManager(base / "config.json")
        cfg.set("backup_dir", str(base / "backups"))
        logger = app.AppLogger(base / "netmax.log")
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_fix1_watchdog_default_off_manual_external_stop_and_quarantine_state_machine(self) -> None:
        # 1) Default fuer Auto-Reconnect ist explizit AUS (passiver Benachrichtigungsmodus)
        self.assertFalse(app.DEFAULT_CONFIG["watchdog_auto_reconnect"])
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                self.assertFalse(bool(engine.config.get("watchdog_auto_reconnect", True)))
                engine.config.set("selected_tunnel", "SampleClient")
                engine.coordinator.last_fingerprint_id = "fp_home_lan"

                # 2) Externer Stopp in der offiziellen WireGuard-App (Dienst entfernt & Wintun Down)
                stopped_ext = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    service_exists=False,
                    service_status="NotInstalled",
                    wintun_up=False,
                    is_official=True,
                    is_dpapi=True,
                )
                engine.config.set("watchdog_auto_reconnect", True)
                engine.intent_watchdog.mark_verified_online("SampleClient", "fp_home_lan")

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[stopped_ext]),
                    mock.patch.object(engine, "start_or_restart_tunnel") as mock_start,
                ):
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                self.assertEqual(
                    engine.intent_watchdog.get_intent("SampleClient"),
                    app.UserIntent.MANUALLY_STOPPED,
                )
                mock_start.assert_not_called()

                # 3) Tunnel ohne vorherigen VERIFIED_ONLINE darf selbst bei Opt-In nicht auto-gestartet werden
                engine.intent_watchdog.clear_quarantine("NewTunnel")
                engine.config.set("selected_tunnel", "NewTunnel")
                degraded_t = app.TunnelInfo(
                    name="NewTunnel",
                    service_name="WireGuardTunnel$NewTunnel",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    is_official=True,
                    is_dpapi=True,
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[degraded_t]),
                    mock.patch.object(engine, "verify_tunnel_connectivity", return_value=False),
                    mock.patch.object(engine, "start_or_restart_tunnel") as mock_start2,
                ):
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                    engine.watchdog_tick()
                mock_start2.assert_not_called()

                # 4) QUARANTINED_NO_INTERNET sperrt im selben Netzwerk, hebt sich bei Netzwechsel automatisch auf
                engine.intent_watchdog.quarantine_no_internet("SampleClient", "fp_home_lan", "TUNNEL_KEIN_INTERNET")
                is_q_home, _ = engine.intent_watchdog.is_quarantined_for_network("SampleClient", "fp_home_lan")
                is_q_mobile, _ = engine.intent_watchdog.is_quarantined_for_network("SampleClient", "fp_mobile_5g")
                self.assertTrue(is_q_home)
                self.assertFalse(is_q_mobile)
            finally:
                engine.logger.close()

    def test_fix2_tunnel_kein_internet_triggers_immediate_auto_rollback_quarantine_and_aborts_event_horizon(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.coordinator.last_fingerprint_id = "fp_home_lan"
                engine.config.set("selected_tunnel", "SampleClient")
                dead_t = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    is_official=True,
                    is_dpapi=True,
                    live_mtu=1380,
                )

                def _fail_connectivity(_name: str) -> bool:
                    engine.state.last_connectivity_diagnosis = "TUNNEL_KEIN_INTERNET"
                    return False

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[dead_t]),
                    mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")),
                    mock.patch.object(engine, "ensure_tunnel_manual_startup", return_value=True),
                    mock.patch.object(engine, "verify_tunnel_connectivity", side_effect=_fail_connectivity),
                    mock.patch.object(engine, "stop_tunnel", return_value=True) as mock_stop,
                    mock.patch.object(engine, "_tcp_connect_probe", return_value=True) as mock_lan_probe,
                ):
                    ok = engine.start_or_restart_tunnel("SampleClient", force_restart=False, target_mtu_override=1380)

                self.assertFalse(ok)
                mock_stop.assert_called_once_with(
                    "SampleClient", user_initiated=False, reason="AUTO_ROLLBACK_NO_INTERNET"
                )
                self.assertTrue(mock_lan_probe.called)
                is_q, _ = engine.intent_watchdog.is_quarantined_for_network("SampleClient", "fp_home_lan")
                self.assertTrue(is_q)

                # Auch in der 1-Klick-Pipeline: bei TUNNEL_KEIN_INTERNET darf Event Horizon (Phase 5) NIEMALS starten!
                engine.intent_watchdog.clear_quarantine("SampleClient")
                fake_pmtud = app.PmtudResult(
                    target_host="1.1.1.1",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="DS-Lite",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6",
                    optimal_tunnel_mtu=1380,
                    formula_text="1460 - 80 = 1380 B",
                    measured_live=True,
                    probes_count=6,
                )
                fake_rep = app.build_scientific_report(
                    source_label="SampleClient (.conf.dpapi)",
                    conf_text="",
                    conf_path=None,
                    tunnel_name="SampleClient",
                    is_dpapi_only=True,
                    live_mtu=1380,
                    pmtud=fake_pmtud,
                    endpoint_latency=None,
                    dns_checks=[],
                    dns_leak_warning="",
                )
                snap_dummy = Path(tmpdir) / "tx_snap_fix2.json"
                snap_dummy.write_text("{}", encoding="utf-8")
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[dead_t]))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}))
                    stack.enter_context(mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"))
                    stack.enter_context(mock.patch.object(engine, "_get_gateway_mac", return_value="aa-bb-cc-dd-ee-ff"))
                    stack.enter_context(mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]))
                    stack.enter_context(mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")))
                    stack.enter_context(mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_dummy))
                    stack.enter_context(mock.patch.object(engine.tx_rollback, "rollback_from_snapshot", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "run_stage1_max_power", return_value=None))
                    stack.enter_context(mock.patch.object(engine, "run_stage2_nic_tuning", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}))
                    stack.enter_context(mock.patch.object(engine, "run_stage3_firewall", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")))
                    stack.enter_context(mock.patch.object(engine, "analyze_wireguard_config", return_value=fake_rep))
                    stack.enter_context(
                        mock.patch.object(
                            engine,
                            "start_or_restart_tunnel",
                            side_effect=lambda *a, **kw: (setattr(engine.state, "last_connectivity_diagnosis", "TUNNEL_KEIN_INTERNET") or False),
                        )
                    )
                    stack.enter_context(mock.patch.object(engine, "_probe_live_internet_with_latency", return_value=(False, None, False, "TCP=FEHLER | DNS=FEHLER")))
                    mock_eh = stack.enter_context(mock.patch.object(engine, "start_event_horizon_transaction"))
                    stack.enter_context(mock.patch.object(app.time, "sleep", return_value=None))
                    res = engine.coordinator.run_one_click_pipeline(trigger_source="test")

                self.assertFalse(res.ok)
                self.assertEqual(res.dns_mode, "aborted_dead_tunnel")
                mock_eh.assert_not_called()
            finally:
                engine.logger.close()

    def test_fix3_home_lan_fritzbox_self_loopback_blocks_start_and_watchdog_with_heimnetz_schutz(self) -> None:
        # 1) Direkter IPv6-/56-Praefix-Treffer (exaktes Szenario aus audit-log: dyndns.example.net + 3fff:1234::)
        blocked_v6, msg_v6 = app.detect_home_lan_self_loopback(
            tunnel_name="SampleClient",
            endpoint_host="example-router.example.net",
            allowed_ips=["0.0.0.0/0", "::/0"],
            tunnel_dns=["192.168.178.1"],
            local_gateway="192.168.178.1",
            local_ipv6_addresses=["3fff:1234:0:12::abcd"],
            public_ipv4="84.118.10.20",
            resolve_host_fn=lambda _h: ([], ["3fff:1234:0:30::138d"]),
        )
        self.assertTrue(blocked_v6)
        self.assertIn("[HEIMNETZ-SCHUTZ]", msg_v6)
        self.assertIn("FRITZ!Box", msg_v6)

        # 2) Direkter IPv4-Public-IP-Treffer
        blocked_v4, msg_v4 = app.detect_home_lan_self_loopback(
            tunnel_name="HomeVPN",
            endpoint_host="home.example.dyndns.org",
            allowed_ips=["0.0.0.0/0"],
            tunnel_dns=["1.1.1.1"],
            local_gateway="192.168.178.1",
            local_ipv6_addresses=[],
            public_ipv4="84.118.10.20",
            resolve_host_fn=lambda _h: (["84.118.10.20"], []),
        )
        self.assertTrue(blocked_v4)
        self.assertIn("[HEIMNETZ-SCHUTZ]", msg_v4)

        # 3) Externer VPN-Server darf NICHT blockiert werden
        blocked_ext, _ = app.detect_home_lan_self_loopback(
            tunnel_name="MullvadDE",
            endpoint_host="de-fra-wg-001.relays.mullvad.net",
            allowed_ips=["0.0.0.0/0", "::/0"],
            tunnel_dns=["10.64.0.1"],
            local_gateway="192.168.178.1",
            local_ipv6_addresses=["3fff:1234:0:12::abcd"],
            public_ipv4="84.118.10.20",
            resolve_host_fn=lambda _h: (["193.27.14.10"], ["2001:db8:cafe::1"]),
        )
        self.assertFalse(blocked_ext)

        # 4) start_or_restart_tunnel bricht VOR Tunnel-Start ab und markiert BLOCKED_HOME_LOOPBACK
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                t_fritz = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    endpoint="example-router.example.net:53165",
                    dns="192.168.178.1",
                    is_official=True,
                    is_dpapi=True,
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[t_fritz]),
                    mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(True, msg_v6)),
                    mock.patch.object(app, "run_cmd") as mock_cmd,
                    mock.patch.object(app, "run_powershell") as mock_ps,
                ):
                    ok = engine.start_or_restart_tunnel("SampleClient")
                self.assertFalse(ok)
                self.assertEqual(
                    engine.intent_watchdog.get_intent("SampleClient"),
                    app.UserIntent.BLOCKED_HOME_LOOPBACK,
                )
                mock_cmd.assert_not_called()
                mock_ps.assert_not_called()
            finally:
                engine.logger.close()

    def test_fix4_strict_phase_order_pmtud_before_start_and_dpapi_inactive_mtu_not_hardcoded_1420(self) -> None:
        # 1) Inaktiver .conf.dpapi-Tunnel darf NIEMALS blind "Standard 1420 B" behaupten
        fake_pmtud = app.PmtudResult(
            target_host="1.1.1.1",
            used_fallback=False,
            max_payload=1432,
            path_mtu=1460,
            link_classification="DS-Lite",
            overhead_bytes=80,
            overhead_reason="WireGuard/IPv6",
            optimal_tunnel_mtu=1380,
            formula_text="1460 - 80 = 1380 B",
            measured_live=True,
            probes_count=6,
        )
        rep = app.build_scientific_report(
            source_label="SampleClient (.conf.dpapi)",
            conf_text="",
            conf_path=None,
            tunnel_name="SampleClient",
            is_dpapi_only=True,
            live_mtu=None,
            pmtud=fake_pmtud,
            endpoint_latency=None,
            dns_checks=[],
            dns_leak_warning="",
            live_model=None,
        )
        self.assertIn("Unbekannt (Tunnel inaktiv", rep.fragmentation_status)
        self.assertNotIn("Standard 1420 B", rep.fragmentation_status)
        mtu_diff = next((d for d in rep.diffs if d.parameter == "MTU"), None)
        self.assertIsNotNone(mtu_diff)
        assert mtu_diff is not None
        self.assertIn("Unbekannt (Tunnel inaktiv", mtu_diff.before)
        self.assertNotIn("Standard 1420 B", mtu_diff.before)

        # 2) Strikte Reihenfolge in 1-Klick-Pipeline: Underlay-PMTUD (analyze_wireguard_config) VOR start_or_restart_tunnel
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.config.set("target_mtu", 1360)  # veralteter Cache-Wert!
                engine.config.set("selected_tunnel", "SampleClient")
                t_active = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    is_official=True,
                    is_dpapi=True,
                    live_mtu=1380,
                )
                call_order: List[str] = []
                received_mtu_override: List[Optional[int]] = []

                def _fake_analyze(*_a, **_kw):
                    call_order.append("analyze_pmtud")
                    return rep

                def _fake_start(_name: str, **kw) -> bool:
                    call_order.append("start_tunnel")
                    received_mtu_override.append(kw.get("target_mtu_override"))
                    return True

                snap_dummy4 = Path(tmpdir) / "tx_snap_fix4.json"
                snap_dummy4.write_text("{}", encoding="utf-8")
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[t_active]),
                    mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}),
                    mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"),
                    mock.patch.object(engine, "_get_gateway_mac", return_value="aa-bb-cc-dd-ee-ff"),
                    mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]),
                    mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")),
                    mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_dummy4),
                    mock.patch.object(engine, "run_stage1_max_power", return_value=None),
                    mock.patch.object(engine, "run_stage2_nic_tuning", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1"}),
                    mock.patch.object(engine, "run_stage3_firewall", return_value=True),
                    mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")),
                    mock.patch.object(engine, "analyze_wireguard_config", side_effect=_fake_analyze),
                    mock.patch.object(engine, "start_or_restart_tunnel", side_effect=_fake_start),
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")),
                    mock.patch.object(engine, "start_event_horizon_transaction", return_value=(True, "active")),
                    mock.patch.object(engine, "refresh_external_ip", return_value=None),
                ):
                    res = engine.coordinator.run_one_click_pipeline(trigger_source="test")

                self.assertTrue(res.ok)
                self.assertEqual(call_order, ["analyze_pmtud", "start_tunnel"])
                self.assertEqual(received_mtu_override, [1380])
                self.assertEqual(engine.config.get("target_mtu"), 1380)
            finally:
                engine.logger.close()

    def test_fix6_broken_server_config_sample_wg_cfg_excluded_and_single_pipeline_context_bound(self) -> None:
        # 1) broken_server_config wird von select_active_or_preferred_tunnel niemals gewaehlt
        broken_srv = app.TunnelInfo(
            name="sample_wg_cfg",
            service_name="WireGuardTunnel$sample_wg_cfg",
            service_exists=False,
            service_status="NotInstalled",
            wintun_up=False,
            management_mode="broken_server_config",
        )
        valid_cli = app.TunnelInfo(
            name="SampleClient",
            service_name="WireGuardTunnel$SampleClient",
            service_exists=False,
            service_status="NotInstalled",
            wintun_up=False,
            is_official=True,
            is_dpapi=True,
            management_mode="live_only_managed",
        )
        chosen = app.select_active_or_preferred_tunnel([broken_srv, valid_cli], saved_name="sample_wg_cfg")
        self.assertIsNotNone(chosen)
        assert chosen is not None
        self.assertEqual(chosen.name, "SampleClient")

        # Wenn nur eine kaputte Server-Config existiert -> None (kein Auto-Sync auf sample_wg_cfg!)
        self.assertIsNone(app.select_active_or_preferred_tunnel([broken_srv], saved_name="sample_wg_cfg"))

        # 2) engine.discover_tunnels_with_status markiert echte Server-Config ohne Endpoint sofort als broken_server_config
        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            engine = self._build_engine(tmpdir)
            try:
                srv_conf = base / "sample_wg_cfg.conf"
                srv_conf.write_text(
                    "[Interface]\n"
                    "PrivateKey = AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n"
                    "ListenPort = 51820\n"
                    "Address = 10.0.0.1/24\n"
                    "\n"
                    "[Peer]\n"
                    "PublicKey = BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n"
                    "AllowedIPs = 10.0.0.2/32\n",
                    encoding="utf-8",
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=False),
                    mock.patch.object(engine, "get_official_conf_dirs", return_value=[]),
                    mock.patch.object(engine, "get_conf_search_dirs", return_value=[base]),
                ):
                    tunnels, _restricted = engine.discover_tunnels_with_status()
                matched = next((t for t in tunnels if t.name == "sample_wg_cfg"), None)
                self.assertIsNotNone(matched)
                assert matched is not None
                self.assertEqual(matched.management_mode, "broken_server_config")
            finally:
                engine.logger.close()


class TestSystemCoordinator8StepPipeline(unittest.TestCase):
    """Umfassende Verifikation der strikten 8-Schritt-Symbiont-Pipeline (Schritte 0-8) & Anti-Pattern-Regeln."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "pipeline_8step_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_step0_isolation_pauses_watchdog_automtu_polling_and_enforces_readonly_non_admin(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                # 1) Nicht-Admin unter Windows -> strikter Lesemodus, 0 Schreibzugriffe, 4-Zeilen-[ERGEBNIS]
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=False),
                    mock.patch.object(engine, "create_state_backup_snapshot") as mock_snap,
                    mock.patch.object(engine, "start_or_restart_tunnel") as mock_wg,
                    mock.patch.object(engine, "start_event_horizon_transaction") as mock_eh,
                ):
                    res = engine.coordinator.run_pipeline(trigger_source="readonly_test")

                self.assertFalse(res.ok)
                self.assertEqual(res.step_reached, 0)
                self.assertIsNotNone(res.context)
                assert res.context is not None
                self.assertTrue(res.context.read_only_mode)
                self.assertEqual(len(res.summary_lines), 4)
                mock_snap.assert_not_called()
                mock_wg.assert_not_called()
                mock_eh.assert_not_called()
                self.assertFalse(engine.coordinator.is_watchdog_paused())
                self.assertFalse(engine.coordinator.is_background_polling_paused())
                self.assertFalse(engine.auto_mtu.is_paused())

                # 2) Waehrend laufender Pipeline sind Watchdog, Auto-MTU UND Background-Polling pausiert
                observed_pauses: Dict[str, bool] = {}

                def _inspect_in_step1(_nic):
                    observed_pauses["watchdog"] = engine.coordinator.is_watchdog_paused()
                    observed_pauses["polling"] = engine.coordinator.is_background_polling_paused()
                    observed_pauses["auto_mtu"] = engine.auto_mtu.is_paused()
                    return False, "192.168.178.1"

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "ConnType": "Ethernet (LAN)", "Gateway": "192.168.178.1"}),
                    mock.patch.object(engine, "discover_tunnels", return_value=[]),
                    mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"),
                    mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]),
                    mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", return_value=(True, "OK")),
                    mock.patch.object(engine, "run_stage4_gateway_test", side_effect=_inspect_in_step1),
                ):
                    res_p = engine.coordinator.run_pipeline(trigger_source="pause_check")

                self.assertFalse(res_p.ok)
                self.assertEqual(res_p.status, "gateway_aborted")
                self.assertEqual(observed_pauses, {"watchdog": True, "polling": True, "auto_mtu": True})
                self.assertFalse(engine.coordinator.is_watchdog_paused())
                self.assertFalse(engine.coordinator.is_background_polling_paused())
                self.assertFalse(engine.auto_mtu.is_paused())

                # 3) Paralleler Doppelklick wird sofort abgewiesen (status == "busy")
                self.assertTrue(engine.op_lock.acquire(blocking=False, op_name="external_hold"))
                try:
                    res_busy = engine.coordinator.run_pipeline(trigger_source="double_click")
                    self.assertFalse(res_busy.ok)
                    self.assertEqual(res_busy.status, "busy")
                finally:
                    engine.op_lock.release()
            finally:
                engine.logger.close()

    def test_step1_layer2_hardware_medium_virtual_filter_and_selected_adapter_autocorrect(self) -> None:
        # 1) Exakte Layer-2 Hardware-Medium-Zuordnung
        self.assertEqual(app.classify_layer2_medium(physical_media_type="802.3"), "Ethernet (LAN)")
        self.assertEqual(app.classify_layer2_medium(physical_media_type="Native 802.11"), "WLAN")
        self.assertEqual(app.classify_layer2_medium(physical_media_type="WWAN"), "Mobilfunk (WWAN)")

        # 2) Vollstaendige Ausschlussliste virtueller Adapter
        for virt_name in (
            "WireGuard Tunnel",
            "Wintun Userspace Tunnel",
            "TAP-Windows Adapter V9",
            "TUN Interface",
            "VirtualBox Host-Only",
            "Hyper-V Virtual Ethernet",
            "vEthernet (WSL)",
            "Bluetooth Network Connection",
            "VMware Network Adapter VMnet8",
            "Loopback Pseudo-Interface 1",
            "Npcap Loopback Adapter",
            "Teredo Tunneling Pseudo-Interface",
            "WAN Miniport (IP)",
        ):
            self.assertTrue(
                app.is_virtual_or_vpn_adapter(virt_name),
                f"Virtueller Adapter nicht herausgefiltert: {virt_name}",
            )

        # 3) Gewinnende 0.0.0.0/0-Route gewinnt + Auto-Korrektur von veraltetem selected_adapter
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.config.set("selected_adapter", "vEthernet (WSL)")
                scanned = [
                    app.AdapterSummary(
                        name="vEthernet (WSL)",
                        description="Hyper-V Virtual Ethernet Adapter",
                        conn_type="Ethernet (LAN)",
                        gateway="172.24.0.1",
                        is_up=True,
                        route_metric=5,
                        is_virtual=True,
                        has_default_route=True,
                        is_hardware=False,
                    ),
                    app.AdapterSummary(
                        name="WLAN",
                        description="Intel Wi-Fi 6E AX211",
                        conn_type="WLAN",
                        physical_media_type="Native 802.11",
                        link_speed="866 Mbps",
                        gateway="192.168.178.1",
                        is_up=True,
                        route_metric=45,
                        is_virtual=False,
                        has_default_route=True,
                        is_hardware=True,
                    ),
                    app.AdapterSummary(
                        name="Ethernet",
                        description="Realtek PCIe 2.5GbE Family Controller",
                        conn_type="Ethernet (LAN)",
                        physical_media_type="802.3",
                        link_speed="1 Gbps",
                        gateway="192.168.178.1",
                        is_up=True,
                        route_metric=25,
                        is_virtual=False,
                        has_default_route=True,
                        is_hardware=True,
                    ),
                ]
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "_scan_adapters_readonly", return_value=scanned),
                ):
                    nic = engine.detect_physical_nic(auto_correct_config=True)

                self.assertIsNotNone(nic)
                assert nic is not None
                self.assertEqual(nic["Name"], "Ethernet")
                self.assertEqual(nic["ConnType"], "Ethernet (LAN)")
                self.assertEqual(engine.config.get("selected_adapter"), "Ethernet")
            finally:
                engine.logger.close()

    def test_step2_wan_pmtu_1460_ethernet_never_mobilfunk_and_strict_home_loopback(self) -> None:
        # 1) 1460 B auf Ethernet (LAN) darf NIEMALS 'Mobilfunk' ausgeben!
        cls_eth = app.classify_path_mtu(1460, physical_medium="Ethernet (LAN)")
        self.assertEqual(cls_eth, "Kabel / DS-Lite / PPPoE")
        self.assertNotIn("Mobilfunk", cls_eth)

        mtu_eth, oh_eth, _reason, formula_eth = app.calculate_optimal_wg_mtu(
            1460,
            ipv6_outer=False,
            dual_stack_inside=True,
            physical_medium="Ethernet (LAN)",
            nic_speed="1 Gbps",
        )
        self.assertEqual((mtu_eth, oh_eth), (1380, 80))
        self.assertIn("Ethernet (LAN · 1 Gbps)", formula_eth)
        self.assertIn("WAN-PMTU: 1460 B (Kabel / DS-Lite / PPPoE)", formula_eth)
        self.assertIn("1380 B", formula_eth)
        self.assertNotIn("Mobilfunk", formula_eth)

        # Nur echte WWAN-Hardware darf 'Mobilfunk' verwenden
        cls_wwan = app.classify_path_mtu(1460, physical_medium="Mobilfunk (WWAN)")
        self.assertIn("Mobilfunk (WWAN)", cls_wwan)

        # 2) Strikter Schritt-2.3 Heimnetz-Loopback-Check (ZERO False Positives)
        # Split-Tunnel auf Heimnetz-Endpoint darf NICHT blockiert werden
        blk_split, _ = app.detect_home_lan_self_loopback(
            tunnel_name="HomeSplit",
            endpoint_host="home-router.example.net",
            allowed_ips=["192.168.178.0/24"],
            local_gateway="192.168.178.1",
            public_ipv4="84.118.10.20",
            resolve_host_fn=lambda _h: (["84.118.10.20"], []),
        )
        self.assertFalse(blk_split)

        # MyFRITZ!-Host OHNE IPv4-/IPv6-Match (z. B. fremde FRITZ!Box der Eltern) darf NICHT falsch blockiert werden!
        blk_other_fritz, _ = app.detect_home_lan_self_loopback(
            tunnel_name="ElternFritz",
            endpoint_host="remote-router.example.net",
            allowed_ips=["0.0.0.0/0", "::/0"],
            tunnel_dns=["192.168.178.1"],
            local_gateway="192.168.178.1",
            local_ipv6_addresses=["3fff:1234:0:12::abcd"],
            public_ipv4="84.118.10.20",
            resolve_host_fn=lambda _h: (["91.64.22.11"], ["2001:db8:9999::1"]),
        )
        self.assertFalse(blk_other_fritz)

    def test_step5_per_tunnel_dpapi_mtu_persistence_and_coordinator_apply_confirmed_mtu(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.set_tunnel_target_mtu("SampleClient", 1380)
                engine.set_tunnel_target_mtu("OfficeVPN", 1340)
                self.assertEqual(engine.get_target_mtu("SampleClient"), 1380)
                self.assertEqual(engine.get_target_mtu("sampleclient"), 1380)
                self.assertEqual(engine.get_target_mtu("OfficeVPN"), 1340)

                # Auto-MTU bestaetigtes Update ueber SystemCoordinator.apply_confirmed_mtu (PASS & Rollback)
                tun_ctx = {"name": "SampleClient", "live_mtu": 1420, "is_dpapi": True, "has_ipv6_inside": True}
                with (
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "Live-MTU OK")) as mock_live,
                    mock.patch.object(engine, "_health_check_tunnel_after_mtu", return_value=(True, "Ping 18 ms")),
                ):
                    ok_a, msg_a = engine.coordinator.apply_confirmed_mtu(tun_ctx, 1380)
                self.assertTrue(ok_a)
                self.assertIn("1380 B", msg_a)
                mock_live.assert_called_once_with("SampleClient", 1380, include_ipv6=True)

                # Bei fehlgeschlagenem Health-Check sofortiger Rollback auf vorherige MTU (1420)
                with (
                    mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")) as mock_live_rb,
                    mock.patch.object(engine, "_health_check_tunnel_after_mtu", return_value=(False, "Timeout")),
                ):
                    ok_rb, msg_rb = engine.coordinator.apply_confirmed_mtu(tun_ctx, 1300)
                self.assertFalse(ok_rb)
                self.assertIn("Rollback auf 1420 B", msg_rb)
                self.assertEqual(mock_live_rb.call_count, 2)
                self.assertEqual(mock_live_rb.call_args_list[1].args[:2], ("SampleClient", 1420))
            finally:
                engine.logger.close()

    def test_step6_to_step8_5state_ui_ssot_and_4line_ergebnis_summary_with_step1_heal_order(self) -> None:
        # 1) Alle 5 UI-SSoT-Zustaende exakt pruefen (kein vages 'Bereit')
        iw = app.IntentWatchdog()
        t_up = app.TunnelInfo(
            name="SampleClient",
            service_name="WireGuardTunnel$SampleClient",
            service_status="Running",
            wintun_up=True,
            live_mtu=1380,
        )
        t_down = app.TunnelInfo(
            name="SampleClient",
            service_name="WireGuardTunnel$SampleClient",
            service_status="Stopped",
            wintun_up=False,
        )

        lbl1, sev1, st1 = app.resolve_wireguard_ui_status(t_up, iw, "fp1", handshake_age_sec=12, live_mtu=1380, connectivity_diagnosis="VERIFIED")
        self.assertEqual((lbl1, sev1, st1), ("AKTIV & ONLINE (MTU: 1380 B)", "OK", app.WireGuardUiState.ACTIVE_ONLINE))

        lbl2, sev2, st2 = app.resolve_wireguard_ui_status(t_up, iw, "fp1", handshake_age_sec=None, ping_ok=False)
        self.assertEqual((lbl2, sev2, st2), ("AKTIV (KEIN HANDSHAKE / PRÜFEN)", "WARN", app.WireGuardUiState.ACTIVE_NO_HANDSHAKE))

        iw.mark_home_loopback_blocked("SampleClient", "fp1", "Heimnetz")
        lbl3, sev3, st3 = app.resolve_wireguard_ui_status(t_down, iw, "fp1")
        self.assertEqual((lbl3, sev3, st3), ("PAUSIERT (HEIMNETZ-SCHUTZ)", "WARN", app.WireGuardUiState.PAUSED_HOME_SHIELD))

        iw.quarantine_no_internet("SampleClient", "fp1", "dead")
        lbl4, sev4, st4 = app.resolve_wireguard_ui_status(t_down, iw, "fp1")
        self.assertEqual(
            (lbl4, sev4, st4),
            ("GESTOPPT (AUTO-ROLLBACK: KEIN INTERNET IM TUNNEL)", "ERR", app.WireGuardUiState.STOPPED_AUTO_ROLLBACK),
        )

        iw.set_intent("SampleClient", app.UserIntent.USER_STOPPED)
        lbl5, sev5, st5 = app.resolve_wireguard_ui_status(t_down, iw, "fp_other")
        self.assertEqual((lbl5, sev5, st5), ("INAKTIV (MANUELL GESTOPPT)", "IDLE", app.WireGuardUiState.INACTIVE_MANUAL))

        # 2) Vollstaendige Schritt 0-8 Reihenfolge: Altlasten-Heal (Schritt 1) -> PMTUD (Schritt 2) -> Snapshot (Schritt 3)
        #    -> Firewall (Schritt 4) -> WG-Start (Schritt 5) -> Event Horizon (Schritt 7) -> 4-Zeilen-[ERGEBNIS] (Schritt 8)
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                order: List[str] = []
                snap_file = Path(tmpdir) / "tx_8step.json"
                snap_file.write_text("{}", encoding="utf-8")
                t_active = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    live_mtu=1380,
                    is_official=True,
                    is_dpapi=True,
                )
                pmtud_1460 = app.PmtudResult(
                    target_host="1.1.1.1",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="Kabel / DS-Lite / PPPoE",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6",
                    optimal_tunnel_mtu=1380,
                    formula_text="Ethernet (LAN · 1 Gbps) | WAN-PMTU: 1460 B (Kabel / DS-Lite / PPPoE) -> 1380 B",
                    measured_live=True,
                    probes_count=6,
                )
                rep_1380 = app.build_scientific_report(
                    source_label="SampleClient",
                    conf_text="",
                    conf_path=None,
                    tunnel_name="SampleClient",
                    is_dpapi_only=True,
                    live_mtu=1380,
                    pmtud=pmtud_1460,
                    endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=18.0),
                    dns_checks=[],
                    dns_leak_warning="",
                    live_model=None,
                )
                nic_eth = {
                    "Name": "Ethernet",
                    "Description": "Realtek PCIe 2.5GbE",
                    "ConnType": "Ethernet (LAN)",
                    "LinkSpeed": "1 Gbps",
                    "Gateway": "192.168.178.1",
                    "Ipv6": True,
                }

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                    stack.enter_context(mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", side_effect=lambda _a: (order.append("step1_heal") or True, "Altlast 127.0.0.1 bereinigt")))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_active]))
                    stack.enter_context(mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"))
                    stack.enter_context(mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]))
                    stack.enter_context(mock.patch.object(engine, "get_adapter_dns_servers", return_value=[]))
                    stack.enter_context(mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")))
                    stack.enter_context(mock.patch.object(engine, "analyze_wireguard_config", side_effect=lambda **_kw: (order.append("step2_pmtud"), rep_1380)[1]))
                    stack.enter_context(mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")))
                    stack.enter_context(mock.patch.object(engine, "create_state_backup_snapshot", side_effect=lambda **_kw: (order.append("step3_snapshot"), snap_file)[1]))
                    stack.enter_context(mock.patch.object(engine, "run_stage1_max_power", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "run_stage2_nic_tuning", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "run_stage3_firewall", side_effect=lambda: (order.append("step4_firewall"), True)[1]))
                    stack.enter_context(mock.patch.object(engine, "start_or_restart_tunnel", side_effect=lambda *_a, **_kw: (order.append("step5_wg_apply"), True)[1]))
                    stack.enter_context(mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")))
                    stack.enter_context(mock.patch.object(engine, "start_event_horizon_transaction", side_effect=lambda **_kw: (order.append("step7_event_horizon"), (True, "active"))[1]))
                    stack.enter_context(mock.patch.object(engine, "_probe_live_internet_with_latency", return_value=(True, 18, True, "TCP=OK (1.1.1.1:443, 18 ms) | DNS=OK")))
                    stack.enter_context(mock.patch.object(engine, "refresh_external_ip", return_value="203.0.113.5"))
                    res = engine.coordinator.run_pipeline(trigger_source="full_8step_test")

                self.assertTrue(res.ok)
                self.assertEqual(res.step_reached, 8)
                self.assertEqual(
                    order,
                    ["step1_heal", "step2_pmtud", "step3_snapshot", "step4_firewall", "step5_wg_apply", "step7_event_horizon"],
                )
                self.assertEqual(len(res.summary_lines), 4)
                self.assertIn("[ERGEBNIS] Physischer Uplink : Ethernet (LAN) (Realtek PCIe 2.5GbE @ 1 Gbps) | GW: 192.168.178.1", res.summary_lines[0])
                self.assertIn("[ERGEBNIS] Gemessene MTU     : WAN-PMTU 1460 B -> Ziel-MTU 1380 B | Live-MTU im Tunnel: 1380 B", res.summary_lines[1])
                self.assertIn("[ERGEBNIS] WireGuard-Status  : AKTIV & ONLINE (MTU: 1380 B) | Dienst: Running | Tunnel: SampleClient", res.summary_lines[2])
                self.assertIn("[ERGEBNIS] Internet-Check    : LAN-Internet=OK", res.summary_lines[3])
                self.assertIn("Tunnel-Internet=OK (18 ms)", res.summary_lines[3])
                self.assertIn("Event Horizon: Aktiv (Ethernet + SampleClient)", res.summary_lines[3])
                self.assertNotIn("Mobilfunk", "\n".join(res.summary_lines))
                self.assertNotIn("Bereit", "\n".join(res.summary_lines))
            finally:
                engine.logger.close()


class TestTargetedFourFixesLog1055(unittest.TestCase):
    """Tests fuer die 4 gezielten Feinschliff-Fixes aus dem Log 10:55-10:59."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        logger = app.AppLogger(Path(tmpdir) / "netmax_wg.log")
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_fix1_dpapi_routing_metadata_cache_ula_dns_and_quarantine_block_before_start(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                # 1) Unkritische Routing-Metadaten speichern (niemals Keys!)
                saved = engine.save_tunnel_routing_metadata(
                    "SampleClient",
                    endpoint_host="example-router.example.net",
                    endpoint_ip="3fff:1234:0:30::138d",
                    tunnel_dns=["192.168.178.1", "fd92:c8ab:db44:0:2e3a:fdff:fea1:406d"],
                    allowed_ips=["0.0.0.0/0", "::/0"],
                )
                self.assertTrue(saved["is_full_tunnel"])
                self.assertNotIn("private_key", saved)
                self.assertNotIn("preshared_key", saved)
                self.assertEqual(saved["endpoint_host"], "example-router.example.net")

                # 2) Inaktives .conf.dpapi-Profil wird VOR dem Start anhand ULA-IPv6-DNS-Match erkannt
                t_dpapi = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=True,
                    service_status="Stopped",
                    wintun_up=False,
                    management_mode="live_only_managed",
                )
                blocked_ula, msg_ula = engine.check_home_lan_self_loopback(
                    t_dpapi,
                    local_gateway="192.168.178.1",
                    local_ipv6_addresses=[],
                    public_ipv4="",
                    resolve_host_fn=lambda _h: ([], []),
                    physical_dns_servers=["192.168.178.1", "fd92:c8ab:db44:0:2e3a:fdff:fea1:406d"],
                )
                self.assertTrue(blocked_ula)
                self.assertIn("Heimnetz-Schutz aktiv: Tunnel 'SampleClient' zeigt auf deine eigene FRITZ!Box/dein aktuelles Heimnetz", msg_ula)
                self.assertIn("Hotspot/WLAN unterwegs", msg_ula)

                # 3) Auch per gecachter endpoint_ip (IPv6 /56 Match) wird das inaktive .conf.dpapi-Profil VOR Start blockiert
                blocked_v6, _ = engine.check_home_lan_self_loopback(
                    t_dpapi,
                    local_gateway="192.168.178.1",
                    local_ipv6_addresses=["3fff:1234:0:12::abcd"],
                    public_ipv4="",
                    resolve_host_fn=lambda _h: ([], []),
                    physical_dns_servers=[],
                )
                self.assertTrue(blocked_v6)

                # 4) Persistierte Quarantaene ueberlebt Engine-Neustart und fuehrt in Schritt 2 direkt zu SKIP_HOME_LOOPBACK
                engine._persist_quarantine_state("SampleClient", "fp_test_home_001", "TUNNEL_KEIN_INTERNET")
                engine2 = self._build_engine(tmpdir)
                try:
                    is_q, _ = engine2.intent_watchdog.is_quarantined_for_network("SampleClient", "fp_test_home_001")
                    self.assertTrue(is_q)
                    ctx = app.SystemContext(
                        target_tunnel=t_dpapi,
                        tunnel_name="SampleClient",
                        network_fingerprint="fp_test_home_001",
                        gateway_ip="192.168.178.1",
                    )
                    with (
                        mock.patch.object(engine2, "analyze_wireguard_config", return_value=None),
                        mock.patch.object(engine2, "check_home_lan_self_loopback", return_value=(False, "")),
                    ):
                        plan = engine2.coordinator.step2_scientific_analysis(ctx)
                    self.assertEqual(plan.tunnel_action, app.TunnelPlanAction.SKIP_HOME_LOOPBACK)
                    self.assertTrue(ctx.home_loopback_blocked)
                    self.assertIn("Heimnetz-Schutz aktiv: Tunnel 'SampleClient'", plan.reason)
                finally:
                    engine2.logger.close()
            finally:
                engine.logger.close()

    def test_fix2_and_fix3_home_shield_starts_event_horizon_lan_only_and_reports_honest_ergebnis(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                t_dpapi = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=True,
                    service_status="Stopped",
                    wintun_up=False,
                    management_mode="live_only_managed",
                )
                nic_eth = {
                    "Name": "Ethernet",
                    "Description": "Realtek PCIe GbE Family Controller",
                    "ConnType": "Ethernet (LAN)",
                    "LinkSpeed": "1 Gbps",
                    "Gateway": "192.168.178.1",
                    "DnsServers": "192.168.178.1, fd92:c8ab:db44:0:2e3a:fdff:fea1:406d",
                    "Ipv6": True,
                }
                pmtud_1460 = app.PmtudResult(
                    target_host="1.1.1.1",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="Kabel / DS-Lite / PPPoE",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6",
                    optimal_tunnel_mtu=1380,
                    formula_text="WAN-PMTU 1460 -> 1380",
                    measured_live=True,
                    probes_count=6,
                )
                rep_1380 = app.build_scientific_report(
                    source_label="SampleClient",
                    conf_text="",
                    conf_path=None,
                    tunnel_name="SampleClient",
                    is_dpapi_only=True,
                    live_mtu=None,
                    pmtud=pmtud_1460,
                    endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=20.0),
                    dns_checks=[],
                    dns_leak_warning="",
                    live_model=None,
                )
                snap_file = Path(tmpdir) / "snap_home.json"
                snap_file.write_text("{}", encoding="utf-8")
                eh_calls: List[Dict[str, Any]] = []

                def fake_eh(**kw: Any) -> Tuple[bool, str]:
                    eh_calls.append(dict(kw))
                    return True, "active"

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                    stack.enter_context(mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", return_value=(True, "OK")))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_dpapi]))
                    stack.enter_context(mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"))
                    stack.enter_context(mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=["3fff:1234:0:12::abcd"]))
                    stack.enter_context(mock.patch.object(engine, "get_adapter_dns_servers", return_value=["192.168.178.1", "fd92:c8ab:db44:0:2e3a:fdff:fea1:406d"]))
                    stack.enter_context(mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")))
                    stack.enter_context(mock.patch.object(engine, "analyze_wireguard_config", return_value=rep_1380))
                    stack.enter_context(
                        mock.patch.object(
                            engine,
                            "check_home_lan_self_loopback",
                            return_value=(True, app.build_home_lan_shield_message("SampleClient")),
                        )
                    )
                    stack.enter_context(mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file))
                    stack.enter_context(mock.patch.object(engine, "run_stage1_max_power", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "run_stage2_nic_tuning", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "run_stage3_firewall", return_value=True))
                    mock_wg_start = stack.enter_context(mock.patch.object(engine, "start_or_restart_tunnel"))
                    stack.enter_context(mock.patch.object(engine, "start_event_horizon_transaction", side_effect=fake_eh))
                    stack.enter_context(mock.patch.object(engine, "_probe_live_internet_with_latency", return_value=(True, 20, True, "TCP=OK (1.1.1.1:443, 20 ms) | DNS=OK")))
                    stack.enter_context(mock.patch.object(engine, "refresh_external_ip", return_value="84.118.10.20"))
                    res = engine.coordinator.run_pipeline(trigger_source="home_lan_test")

                self.assertTrue(res.ok)
                mock_wg_start.assert_not_called()
                self.assertEqual(len(eh_calls), 1)
                self.assertTrue(eh_calls[0].get("lan_only"), "Event Horizon muss im Heimnetz strikt mit lan_only=True starten!")
                self.assertEqual(
                    res.summary_lines[0],
                    "[ERGEBNIS] Physischer Uplink : Ethernet (LAN) (Realtek PCIe GbE Family Controller @ 1 Gbps) | GW: 192.168.178.1",
                )
                self.assertEqual(
                    res.summary_lines[1],
                    "[ERGEBNIS] Gemessene MTU     : WAN-PMTU 1460 B -> Ziel-MTU 1380 B | Live-MTU im Tunnel: N/A",
                )
                self.assertEqual(
                    res.summary_lines[2],
                    "[ERGEBNIS] WireGuard-Status  : PAUSIERT (HEIMNETZ-SCHUTZ) | Dienst: Stopped | Tunnel: SampleClient",
                )
                self.assertEqual(
                    res.summary_lines[3],
                    "[ERGEBNIS] Internet-Check    : LAN-Internet=OK (20 ms) | Tunnel-Internet=N/A | Event Horizon: Aktiv (Ethernet)",
                )
            finally:
                engine.logger.close()

    def test_fix2_fix3_fix4_after_auto_rollback_starts_eh_lan_only_no_double_rollback_and_honest_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                t_dead = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=True,
                    service_status="Stopped",
                    wintun_up=False,
                    management_mode="live_only_managed",
                )
                nic_eth = {
                    "Name": "Ethernet",
                    "Description": "Realtek PCIe GbE Family Controller",
                    "ConnType": "Ethernet (LAN)",
                    "LinkSpeed": "1 Gbps",
                    "Gateway": "192.168.178.1",
                    "Ipv6": True,
                }
                pmtud_1460 = app.PmtudResult(
                    target_host="1.1.1.1",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="Kabel / DS-Lite / PPPoE",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6",
                    optimal_tunnel_mtu=1380,
                    formula_text="WAN-PMTU 1460 -> 1380",
                    measured_live=True,
                    probes_count=6,
                )
                rep_1380 = app.build_scientific_report(
                    source_label="SampleClient",
                    conf_text="",
                    conf_path=None,
                    tunnel_name="SampleClient",
                    is_dpapi_only=True,
                    live_mtu=None,
                    pmtud=pmtud_1460,
                    endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=20.0),
                    dns_checks=[],
                    dns_leak_warning="",
                    live_model=None,
                )
                snap_file = Path(tmpdir) / "snap_rb.json"
                snap_file.write_text("{}", encoding="utf-8")
                eh_calls: List[Dict[str, Any]] = []

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                    stack.enter_context(mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", return_value=(True, "OK")))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_dead]))
                    stack.enter_context(mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"))
                    stack.enter_context(mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]))
                    stack.enter_context(mock.patch.object(engine, "get_adapter_dns_servers", return_value=[]))
                    stack.enter_context(mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")))
                    stack.enter_context(mock.patch.object(engine, "analyze_wireguard_config", return_value=rep_1380))
                    stack.enter_context(mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")))
                    stack.enter_context(mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file))
                    stack.enter_context(mock.patch.object(engine, "run_stage1_max_power", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "run_stage2_nic_tuning", return_value=nic_eth))
                    stack.enter_context(mock.patch.object(engine, "run_stage3_firewall", return_value=True))
                    stack.enter_context(
                        mock.patch.object(
                            engine,
                            "start_or_restart_tunnel",
                            side_effect=lambda *_a, **_kw: (setattr(engine.state, "last_connectivity_diagnosis", "TUNNEL_KEIN_INTERNET") or False),
                        )
                    )
                    stack.enter_context(
                        mock.patch.object(
                            engine,
                            "start_event_horizon_transaction",
                            side_effect=lambda **kw: (eh_calls.append(dict(kw)) or (True, "active")),
                        )
                    )
                    mock_second_rb = stack.enter_context(mock.patch.object(engine.tx_rollback, "rollback_from_snapshot"))
                    stack.enter_context(mock.patch.object(engine, "_probe_live_internet_with_latency", return_value=(True, 22, True, "TCP=OK (1.1.1.1:443, 22 ms) | DNS=OK")))
                    stack.enter_context(mock.patch.object(app.time, "sleep", return_value=None))
                    res = engine.coordinator.run_pipeline(trigger_source="dead_tunnel_test")

                # FIX 4: Schritt 6 hat bereits Auto-Rollback erledigt -> Schritt 8 darf KEINEN zweiten Snapshot-Rollback starten!
                self.assertTrue(res.context.rollback_done)
                mock_second_rb.assert_not_called()
                # FIX 2: LAN-Internet wieder OK -> Event Horizon startet sauber im LAN-Only-Modus!
                self.assertEqual(len(eh_calls), 1)
                self.assertTrue(eh_calls[0].get("lan_only"))
                # FIX 3: Ehrlicher Post-Rollback-Check im [ERGEBNIS]-Block (kein veraltetes TCP=FEHLER!)
                self.assertIn("LAN-Internet=OK (22 ms) | Tunnel-Internet=N/A | Event Horizon: Aktiv (Ethernet)", res.summary_lines[3])
            finally:
                engine.logger.close()

    def test_fix4_optimizer_dpapi_logs_exactly_once_without_duplicate(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                t_dpapi = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=True,
                    service_status="Stopped",
                    wintun_up=False,
                    management_mode="live_only_managed",
                )
                pmtud_1460 = app.PmtudResult(
                    target_host="1.1.1.1",
                    used_fallback=False,
                    max_payload=1432,
                    path_mtu=1460,
                    link_classification="Kabel / DS-Lite / PPPoE",
                    overhead_bytes=80,
                    overhead_reason="WireGuard/IPv6",
                    optimal_tunnel_mtu=1380,
                    formula_text="WAN-PMTU 1460 -> 1380",
                    measured_live=True,
                    probes_count=6,
                )
                rep = app.build_scientific_report(
                    source_label="SampleClient (.conf.dpapi)",
                    conf_text="",
                    conf_path=None,
                    tunnel_name="SampleClient",
                    is_dpapi_only=True,
                    live_mtu=None,
                    pmtud=pmtud_1460,
                    endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=20.0),
                    dns_checks=[],
                    dns_leak_warning="",
                    live_model=None,
                )
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(app, "is_admin", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[t_dpapi]),
                ):
                    # UI-Pfad: apply_scientific_optimization(emit_result_log=False) + einmaliger UI-Log -> genau 1 Zeile!
                    ok, msg = engine.apply_scientific_optimization(rep, emit_result_log=False)
                    self.assertTrue(ok)
                    engine.logger.ok(f"[Optimizer] {msg}")

                log_text = (Path(tmpdir) / "netmax_wg.log").read_text(encoding="utf-8")
                self.assertEqual(log_text.count("Live-Only-Managed (.conf.dpapi): Ziel-MTU 1380 B gespeichert"), 1)
            finally:
                engine.logger.close()


class TestLog1120TargetedFixes1To4(unittest.TestCase):
    """Regressions-Tests fuer die 4 gezielten Fixes (Log 11:20–11:24 & Screenshot)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        tmp = Path(tmpdir)
        cfg = app.ConfigManager(tmp / "user_config.json")
        logger = app.AppLogger(tmp / "netmax_wg.log")
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_fix1_auto_rollback_and_lan_only_never_trigger_killswitch_even_when_enabled(self) -> None:
        """FIX 1: Auto-Rollback eines unverifizierten Tunnels + Event Horizon LAN-Only darf NIEMALS Kill-Switch ausloesen."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.event_horizon._running = True
                engine.event_horizon.set_auto_kill_switch(True)
                engine.coordinator.last_fingerprint_id = "fp_home_1120"

                t_starting = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                )
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1", "LinkSpeed": "1 Gbps"}))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_starting]))
                    stack.enter_context(mock.patch.object(app, "icmp_ping", return_value=(False, None)))
                    stack.enter_context(mock.patch.object(engine, "get_handshake_age_seconds", return_value=None))
                    stack.enter_context(mock.patch.object(engine, "get_handshake_age", return_value="Kein Handshake"))
                    # Refresh waehrend totem Tunnel -> KEIN VERIFIED ONLINE -> vpn_killswitch_armed bleibt False!
                    engine.refresh_telemetry()

                self.assertFalse(engine.event_horizon.vpn_killswitch_armed)
                self.assertNotEqual(engine.event_horizon.mode, app.BlackholeMode.KILL_SWITCH)

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "find_wireguard_exe", return_value=None))
                    stack.enter_context(mock.patch.object(app, "run_powershell", return_value=(0, "", "")))
                    stack.enter_context(mock.patch.object(engine.wg_controller, "wait_until_service_and_interface_removed", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "_tcp_connect_probe", return_value=True))
                    engine.quarantine_and_rollback_dead_tunnel("SampleClient", network_fingerprint="fp_home_1120")

                self.assertFalse(engine.event_horizon.vpn_killswitch_armed)
                self.assertTrue(engine.event_horizon.lan_only_mode)
                self.assertNotEqual(engine.event_horizon.mode, app.BlackholeMode.KILL_SWITCH)
            finally:
                engine.logger.close()

    def test_fix2_stop_reason_and_watchdog_never_overwrite_auto_rollback_or_home_shield_as_manual(self) -> None:
        """FIX 2: stop_tunnel(reason=AUTO_ROLLBACK_NO_INTERNET) & watchdog_tick zeigen NIEMALS 'INAKTIV (MANUELL GESTOPPT)'."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                engine.coordinator.last_fingerprint_id = "fp_home_fix2"
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "find_wireguard_exe", return_value=None))
                    stack.enter_context(mock.patch.object(app, "run_powershell", return_value=(0, "SERVICE_NOT_FOUND", "")))
                    stack.enter_context(mock.patch.object(engine.wg_controller, "wait_until_service_and_interface_removed", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "_tcp_connect_probe", return_value=True))
                    engine.quarantine_and_rollback_dead_tunnel("SampleClient", network_fingerprint="fp_home_fix2")

                self.assertEqual(engine.state.wg_state_reason, "AUTO_ROLLBACK_NO_INTERNET")
                self.assertEqual(engine.state.wg_label, "GESTOPPT (AUTO-ROLLBACK: KEIN INTERNET IM TUNNEL)")
                self.assertEqual(engine.intent_watchdog.get_intent("SampleClient"), app.UserIntent.QUARANTINED_NO_INTERNET)

                # Simuliere deinstallierten Dienst nach /uninstalltunnelservice (service_exists=False, wintun_up=False)
                t_uninstalled = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    service_exists=False,
                    service_status="Stopped",
                    wintun_up=False,
                )
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1", "LinkSpeed": "1 Gbps"}))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_uninstalled]))
                    engine.watchdog_tick()
                    engine.refresh_telemetry()

                # Watchdog + Telemetry duerfen QUARANTINED_NO_INTERNET NICHT zu MANUALLY_STOPPED/INAKTIV ueberschreiben!
                self.assertEqual(engine.intent_watchdog.get_intent("SampleClient"), app.UserIntent.QUARANTINED_NO_INTERNET)
                self.assertEqual(engine.state.wg_state_reason, "AUTO_ROLLBACK_NO_INTERNET")
                self.assertEqual(engine.state.wg_label, "GESTOPPT (AUTO-ROLLBACK: KEIN INTERNET IM TUNNEL)")

                # Manueller Benutzer-Stopp setzt hingegen sauber USER_STOPPED & INAKTIV (MANUELL GESTOPPT)
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "find_wireguard_exe", return_value=None))
                    stack.enter_context(mock.patch.object(app, "run_powershell", return_value=(0, "SERVICE_NOT_FOUND", "")))
                    stack.enter_context(mock.patch.object(engine.wg_controller, "wait_until_service_and_interface_removed", return_value=True))
                    ok_user_stop = engine.stop_wireguard("SampleClient", user_initiated=True, reason="USER_STOPPED")
                self.assertTrue(ok_user_stop)
                self.assertEqual(engine.state.wg_state_reason, "USER_STOPPED")
                self.assertEqual(engine.state.wg_label, "INAKTIV (MANUELL GESTOPPT)")
            finally:
                engine.logger.close()

    def test_fix3_dpapi_metadata_cache_and_quarantined_tunnels_persist_and_skip_on_home_only(self) -> None:
        """FIX 3: tunnel_metadata_cache + quarantined_tunnels persistieren & greifen im Heimnetz, aber nicht im Hotspot."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine1 = self._build_engine(tmpdir)
            try:
                engine1.coordinator.last_fingerprint_id = "fp_home_net_1"
                fake_dump = {
                    "endpoint": "203.0.113.55:51820",
                    "endpoint_host": "203.0.113.55",
                    "endpoint_port": 51820,
                    "allowed_ips": ["0.0.0.0/0", "::/0"],
                }
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine1, "read_live_wg_dump", return_value=fake_dump))
                    stack.enter_context(mock.patch.object(engine1, "get_adapter_dns_servers", return_value=["192.168.178.1", "fd00:db8::1"]))
                    stack.enter_context(mock.patch.object(engine1, "find_wireguard_exe", return_value=None))
                    stack.enter_context(mock.patch.object(app, "run_powershell", return_value=(0, "", "")))
                    stack.enter_context(mock.patch.object(engine1.wg_controller, "wait_until_service_and_interface_removed", return_value=True))
                    stack.enter_context(mock.patch.object(engine1, "_tcp_connect_probe", return_value=True))
                    engine1.quarantine_and_rollback_dead_tunnel("SampleClient", network_fingerprint="fp_home_net_1")
            finally:
                engine1.logger.close()

            # Pruefe kanonisches JSON-Schema in user_config.json (niemals Keys!)
            raw_cfg = json.loads((Path(tmpdir) / "user_config.json").read_text(encoding="utf-8"))
            meta = raw_cfg["tunnel_metadata_cache"]["SampleClient"]
            self.assertEqual(meta["endpoint_ip"], "203.0.113.55")
            self.assertEqual(meta["endpoint_port"], 51820)
            self.assertEqual(meta["tunnel_dns_v4"], ["192.168.178.1"])
            self.assertEqual(meta["tunnel_dns_v6"], ["fd00:db8::1"])
            self.assertIn("0.0.0.0/0", meta["allowed_ips"])
            self.assertNotIn("private_key", json.dumps(meta).lower())

            q_entry = raw_cfg["quarantined_tunnels"]["fp_home_net_1"]["SampleClient"]
            self.assertEqual(q_entry["reason"], "TUNNEL_KEIN_INTERNET")
            self.assertTrue(bool(q_entry["timestamp"]))

            # Neustart der App -> Schritt 2 im selben Heimnetz blockiert SOFORT ohne Startversuch!
            engine2 = self._build_engine(tmpdir)
            try:
                t_dpapi = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    is_dpapi=True,
                    is_official=True,
                    service_exists=False,
                    service_status="Stopped",
                    wintun_up=False,
                    management_mode="live_only_managed",
                )
                ctx_home = app.SystemContext(
                    nic_name="Ethernet",
                    gateway_ip="192.168.178.1",
                    network_fingerprint="fp_home_net_1",
                    target_tunnel=t_dpapi,
                    tunnel_name="SampleClient",
                    fp_meta={"fingerprint_id": "fp_home_net_1"},
                )
                with mock.patch.object(engine2, "analyze_wireguard_config", return_value=None):
                    plan_home = engine2.coordinator.step2_scientific_analysis(ctx_home)
                self.assertEqual(plan_home.tunnel_action, app.TunnelPlanAction.SKIP_HOME_LOOPBACK)
                self.assertEqual(engine2.state.wg_state_reason, "HOME_LOOPBACK_PAUSED")
                self.assertEqual(engine2.state.wg_label, "PAUSIERT (HEIMNETZ-SCHUTZ)")

                # Anderes Netzwerk (Handy-Hotspot) -> Quarantaene greift automatisch NICHT!
                ctx_hotspot = app.SystemContext(
                    nic_name="WLAN",
                    gateway_ip="172.20.10.1",
                    public_ipv4="198.51.100.88",
                    network_fingerprint="fp_mobile_hotspot_2",
                    target_tunnel=t_dpapi,
                    tunnel_name="SampleClient",
                    fp_meta={"fingerprint_id": "fp_mobile_hotspot_2"},
                )
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(engine2, "analyze_wireguard_config", return_value=None))
                    stack.enter_context(mock.patch.object(engine2, "_get_physical_ipv6_addresses", return_value=[]))
                    plan_hotspot = engine2.coordinator.step2_scientific_analysis(ctx_hotspot)
                self.assertEqual(plan_hotspot.tunnel_action, app.TunnelPlanAction.ALLOW_START)
            finally:
                engine2.logger.close()

    def test_fix4_synchronous_official_stop_3way_verify_and_background_tunnel_ui_sync(self) -> None:
        """FIX 4: Immer /uninstalltunnelservice + 3-Wege-Poll (sc + wg + netsh) + ehrliche Anzeige laufender Hintergrund-Tunnel."""
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                fake_wg_exe = Path(tmpdir) / "wireguard.exe"
                fake_wg_exe.write_text("", encoding="utf-8")
                fake_wg_cli = Path(tmpdir) / "wg.exe"
                fake_wg_cli.write_text("", encoding="utf-8")

                # 1) 3-Wege-Poll wartet bis sc.exe + wg.exe show interfaces + netsh ALLE sauber frei sind
                poll_calls: List[List[str]] = []
                state_step = {"n": 0}

                def _fake_run_cmd(cmd: List[str], timeout: int = 10):
                    poll_calls.append(list(cmd))
                    exe = Path(cmd[0]).name.lower()
                    if exe == "wireguard.exe":
                        return (0, "", "")
                    if exe == "sc.exe":
                        state_step["n"] += 1
                        if state_step["n"] == 1:
                            return (0, "STATE : 4 RUNNING", "")
                        return (1060, "", "The specified service does not exist")
                    if exe == "wg.exe":
                        if state_step["n"] == 1:
                            return (0, "SampleClient", "")
                        return (0, "", "")
                    if exe == "netsh":
                        return (1, "", "not found")
                    return (0, "", "")

                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg_exe))
                    stack.enter_context(mock.patch.object(engine, "find_wg_cli", return_value=fake_wg_cli))
                    stack.enter_context(mock.patch.object(app, "run_cmd", side_effect=_fake_run_cmd))
                    stack.enter_context(mock.patch.object(app.time, "sleep", return_value=None))
                    ok_stop = engine.stop_tunnel("SampleClient", user_initiated=True, reason="USER_STOPPED")

                self.assertTrue(ok_stop)
                self.assertTrue(any("/uninstalltunnelservice" in c for c in poll_calls))
                self.assertTrue(any(Path(c[0]).name.lower() == "wg.exe" and "interfaces" in c for c in poll_calls))
                self.assertEqual(state_step["n"], 2)

                # 2) Wenn ein anderer Tunnel in der offiziellen WireGuard-App laeuft -> NIEMALS 'INAKTIV' anzeigen!
                t_selected_off = app.TunnelInfo(
                    name="SampleClient",
                    service_name="WireGuardTunnel$SampleClient",
                    service_exists=False,
                    service_status="Stopped",
                    wintun_up=False,
                )
                t_bg_running = app.TunnelInfo(
                    name="OfficeVPN",
                    service_name="WireGuardTunnel$OfficeVPN",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    live_mtu=1380,
                )
                engine.config.set("selected_tunnel", "SampleClient")
                with contextlib.ExitStack() as stack:
                    stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                    stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value={"Name": "Ethernet", "Gateway": "192.168.178.1", "LinkSpeed": "1 Gbps"}))
                    stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_selected_off, t_bg_running]))
                    stack.enter_context(mock.patch.object(app, "icmp_ping", return_value=(True, 18)))
                    stack.enter_context(mock.patch.object(engine, "get_handshake_age_seconds", return_value=12))
                    stack.enter_context(mock.patch.object(engine, "get_handshake_age", return_value="vor 12 s"))
                    engine.refresh_telemetry()

                self.assertNotIn("INAKTIV", engine.state.wg_label)
                self.assertIn("OfficeVPN", engine.state.wg_label)
                self.assertEqual(engine.state.wg_status, "OK")
            finally:
                engine.logger.close()


class TestV240SymbiontAndConcurrencyFixes(unittest.TestCase):
    """v2.4.0 Verifikation: Live DPAPI Tunnel-DNS/IPv4-Only, Step 8 Teil-Erfolg, Watchdog Edge-Triggering & Parallel-Click Stress Test."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "v240_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_fix1_live_dpapi_tunnel_dns_and_ipv4_only_wired_into_event_horizon(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            dpapi_conf = Path(tmpdir) / "wg-NL-FREE-92.conf.dpapi"
            dpapi_conf.write_bytes(b"DPAPI")
            tunnel = app.TunnelInfo(
                name="wg-NL-FREE-92",
                service_name="WireGuardTunnel$wg-NL-FREE-92",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1380,
                conf_path=dpapi_conf,
                is_official=True,
                is_dpapi=True,
                dns="",
                management_mode="live_only_managed",
            )
            nic_eth = {"Name": "Ethernet", "Gateway": "192.168.178.1"}

            def _fake_ps(script: str, timeout: int = 8) -> tuple[int, str, str]:
                if "Get-DnsClientServerAddress" in script and "-AddressFamily IPv4" in script:
                    return (0, '["10.2.0.1"]', "")
                if "Get-NetRoute" in script and "DestinationPrefix" in script:
                    return (0, "IPV4_ONLY", "")
                return (0, "", "")

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                stack.enter_context(mock.patch.object(app, "run_powershell", side_effect=_fake_ps))
                stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value=nic_eth))
                stack.enter_context(mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"))
                stack.enter_context(mock.patch.object(engine, "get_selected_tunnel", return_value=tunnel))
                stack.enter_context(mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", return_value=(True, "OK")))
                stack.enter_context(mock.patch.object(engine.tx_rollback, "create_verified_preflight_snapshot", return_value=(mock.MagicMock(tx_id="tx1"), Path(tmpdir) / "s.json", "")))
                stack.enter_context(mock.patch.object(engine.event_horizon, "start_with_fail_open", return_value=(True, "Fail-Open", {"mode": "fail_open_system_dns"})))
                ok, mode = engine.start_event_horizon_transaction(lan_only=False)

            self.assertTrue(ok)
            self.assertEqual(mode, "fail_open_system_dns")
            self.assertEqual(engine.event_horizon.upstream.wireguard_dns_ip, "10.2.0.1")
            self.assertTrue(engine.event_horizon.upstream.force_ipv4)

    def test_fix2_step8_partial_success_when_vpn_online_and_eh_fail_open_never_rolls_back(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            snap_file = Path(tmpdir) / "tx_partial.json"
            snap_file.write_text("{}", encoding="utf-8")
            t_active = app.TunnelInfo(
                name="wg-NL-FREE-92",
                service_name="WireGuardTunnel$wg-NL-FREE-92",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1380,
                is_official=True,
                is_dpapi=True,
                management_mode="live_only_managed",
            )
            pmtud_1460 = app.PmtudResult(
                target_host="1.1.1.1",
                used_fallback=False,
                max_payload=1432,
                path_mtu=1460,
                link_classification="Kabel / DS-Lite",
                overhead_bytes=80,
                overhead_reason="WireGuard/IPv6",
                optimal_tunnel_mtu=1380,
                formula_text="1460 -> 1380",
                measured_live=True,
                probes_count=6,
            )
            rep_1380 = app.build_scientific_report(
                source_label="wg-NL-FREE-92",
                conf_text="",
                conf_path=None,
                tunnel_name="wg-NL-FREE-92",
                is_dpapi_only=True,
                live_mtu=1380,
                pmtud=pmtud_1460,
                endpoint_latency=app.LatencyStats(host="1.1.1.1", sent=4, received=4, loss_pct=0.0, avg_ms=35.0),
                dns_checks=[],
                dns_leak_warning="",
                live_model=None,
            )
            nic_eth = {
                "Name": "Ethernet",
                "Description": "Realtek PCIe 2.5GbE",
                "ConnType": "Ethernet (LAN)",
                "LinkSpeed": "1 Gbps",
                "Gateway": "192.168.178.1",
                "Ipv6": True,
            }

            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(app, "is_windows", return_value=True))
                stack.enter_context(mock.patch.object(app, "is_admin", return_value=True))
                stack.enter_context(mock.patch.object(engine.event_horizon.recovery, "heal_stale_loopback_dns", return_value=(True, "OK")))
                stack.enter_context(mock.patch.object(engine, "detect_physical_nic", return_value=nic_eth))
                mock_disc = stack.enter_context(mock.patch.object(engine, "discover_tunnels", return_value=[t_active]))
                stack.enter_context(mock.patch.object(engine, "_get_gateway_mac", return_value="aa:bb:cc:dd:ee:ff"))
                stack.enter_context(mock.patch.object(engine, "_get_physical_ipv6_addresses", return_value=[]))
                stack.enter_context(mock.patch.object(engine, "get_adapter_dns_servers", return_value=[]))
                stack.enter_context(mock.patch.object(engine, "run_stage4_gateway_test", return_value=(True, "192.168.178.1")))
                stack.enter_context(mock.patch.object(engine, "analyze_wireguard_config", return_value=rep_1380))
                stack.enter_context(mock.patch.object(engine, "check_home_lan_self_loopback", return_value=(False, "")))
                stack.enter_context(mock.patch.object(engine, "create_state_backup_snapshot", return_value=snap_file))
                stack.enter_context(mock.patch.object(engine, "run_stage1_max_power", return_value=True))
                stack.enter_context(mock.patch.object(engine, "run_stage2_nic_tuning", return_value=nic_eth))
                stack.enter_context(mock.patch.object(engine, "run_stage3_firewall", return_value=True))
                stack.enter_context(mock.patch.object(engine, "start_or_restart_tunnel", return_value=True))
                stack.enter_context(mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")))
                stack.enter_context(mock.patch.object(engine, "start_event_horizon_transaction", return_value=(True, "fail_open_system_dns")))
                stack.enter_context(mock.patch.object(engine, "_probe_live_internet_with_latency", return_value=(True, 35, True, "TCP=OK (1.1.1.1:443, 35 ms) | DNS=OK")))
                stack.enter_context(mock.patch.object(engine, "refresh_external_ip", return_value="198.51.100.42"))
                mock_rb = stack.enter_context(mock.patch.object(engine.tx_rollback, "rollback_from_snapshot"))
                mock_q = stack.enter_context(mock.patch.object(engine, "quarantine_and_rollback_dead_tunnel"))
                res = engine.coordinator.run_pipeline(trigger_source="vpn_online_eh_failopen")

            self.assertTrue(res.ok)
            self.assertEqual(res.status, "verified")
            self.assertEqual(res.dns_mode, "fail_open_system_dns")
            mock_rb.assert_not_called()
            mock_q.assert_not_called()
            assert res.context is not None
            self.assertEqual(res.context.wireguard_ui_state, app.WireGuardUiState.PARTIAL_VPN_ONLINE_EH_FAILOPEN)
            self.assertIn("TEIL-ERFOLG (VPN AKTIV & ONLINE | Event Horizon: Fail-Open / System-DNS)", res.summary_lines[2])
            self.assertIn("Dienst: Running", res.summary_lines[2])
            self.assertIn("Event Horizon: Fail-Open / System-DNS", res.summary_lines[3])
            self.assertNotIn("GESTOPPT (AUTO-ROLLBACK", "\n".join(res.summary_lines))
            self.assertGreaterEqual(mock_disc.call_count, 2)

    def test_fix4_watchdog_passive_mode_edge_triggered_no_log_spam(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            engine.config.set("watchdog_auto_reconnect", False)
            valid_conf = Path(tmpdir) / "wg_valid.conf"
            valid_conf.write_text(
                "[Interface]\nPrivateKey = " + ("A" * 43 + "=") + "\n\n[Peer]\nPublicKey = "
                + ("B" * 43 + "=") + "\nEndpoint = 203.0.113.10:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            stopped_tunnel = app.TunnelInfo(
                name="wg_valid",
                service_name="WireGuardTunnel$wg_valid",
                service_exists=True,
                service_status="Stopped",
                wintun_up=False,
                conf_path=valid_conf,
            )
            healthy_tunnel = app.TunnelInfo(
                name="wg_valid",
                service_name="WireGuardTunnel$wg_valid",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                live_mtu=1380,
                conf_path=valid_conf,
            )

            with (
                mock.patch.object(app, "icmp_ping", return_value=(False, None)),
                mock.patch.object(engine, "_tcp_connect_probe", return_value=False),
            ):
                with mock.patch.object(engine, "get_selected_tunnel", return_value=stopped_tunnel):
                    for _ in range(5):
                        engine.watchdog_tick()

                # Zwischenzeitliche Erholung setzt den Edge-Trigger sauber zurueck
                with (
                    mock.patch.object(engine, "get_selected_tunnel", return_value=healthy_tunnel),
                    mock.patch.object(app, "icmp_ping", return_value=(True, 12)),
                ):
                    engine.watchdog_tick()

                # Erneutes Stoppen -> genau 1x erneut loggen (kein Dauer-Spam)
                with mock.patch.object(engine, "get_selected_tunnel", return_value=stopped_tunnel):
                    for _ in range(3):
                        engine.watchdog_tick()

            engine.logger.close()
            log_text = engine.logger.log_path.read_text(encoding="utf-8")
            self.assertEqual(log_text.count("Passiver Hinweis-Modus (watchdog_auto_reconnect=AUS)"), 2)
            self.assertEqual(log_text.count("Verbindungsprüfung fehlgeschlagen (2/2)"), 2)

    def test_fix3_parallel_click_stress_test_single_writer_and_nonblocking_watchers(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                in_flight = 0
                max_in_flight = 0
                executed = 0
                rejected = 0
                wd_skipped = 0
                stat_lock = app.threading.Lock()
                gate_started = app.threading.Event()
                gate_release = app.threading.Event()

                def _slow_writer_op() -> None:
                    nonlocal in_flight, max_in_flight, executed
                    with stat_lock:
                        in_flight += 1
                        max_in_flight = max(max_in_flight, in_flight)
                    gate_started.set()
                    gate_release.wait(timeout=2.0)
                    with stat_lock:
                        executed += 1
                        in_flight -= 1

                # 1) Erster Klick startet Single-Writer-Operation
                accepted_first = engine.op_queue.enqueue("stress_first", _slow_writer_op, drop_if_busy=True)
                self.assertTrue(accepted_first)
                self.assertTrue(gate_started.wait(timeout=1.5))

                # 2) Paralleler Doppelklick-/Multi-Thread-Stresstest + Watchdog waehrend aktiver Operation
                barrier = app.threading.Barrier(12)

                def _hammer(idx: int) -> None:
                    nonlocal rejected, wd_skipped
                    barrier.wait(timeout=2.0)
                    if idx % 3 == 0:
                        # Hintergrund-Watchdog darf niemals blockieren
                        t0 = app.time.monotonic()
                        engine.watchdog_tick()
                        self.assertLess(app.time.monotonic() - t0, 0.25)
                        with stat_lock:
                            wd_skipped += 1
                    else:
                        ok_enq = engine.op_queue.enqueue(
                            f"stress_click_{idx}",
                            _slow_writer_op,
                            drop_if_busy=True,
                        )
                        if not ok_enq:
                            with stat_lock:
                                rejected += 1

                threads = [app.threading.Thread(target=_hammer, args=(i,)) for i in range(12)]
                for th in threads:
                    th.start()
                for th in threads:
                    th.join(timeout=2.5)

                gate_release.set()
                engine.op_queue.stop(timeout_sec=1.5)

                self.assertEqual(max_in_flight, 1)
                self.assertEqual(executed, 1)
                self.assertEqual(rejected, 8)
                self.assertEqual(wd_skipped, 4)

                # 3) _on_eh_upstream_changed blockiert UI-Main-Thread niemals mit discover_tunnels()
                fake_app = app.NetMaxDashboardApp.__new__(app.NetMaxDashboardApp)
                fake_app.engine = engine
                fake_app.config = engine.config
                fake_app._eh_ui_refresh_pending = False
                fake_app._is_closing = False
                engine.op_queue = app.OperationQueue(engine.op_lock, logger=engine.logger)
                engine.state.tunnels = [
                    app.TunnelInfo(
                        name="wg-NL-FREE-92",
                        service_name="WireGuardTunnel$wg-NL-FREE-92",
                        service_exists=True,
                        service_status="Running",
                        dns="10.2.0.1",
                    )
                ]
                with (
                    mock.patch.object(engine, "discover_tunnels", side_effect=AssertionError("UI thread blocked!")) as mock_disc_ui,
                    mock.patch.object(fake_app, "_update_event_horizon_ui"),
                    mock.patch.object(fake_app, "_schedule_ui"),
                ):
                    app.NetMaxDashboardApp._on_eh_upstream_changed(
                        fake_app,
                        app.EH_UPSTREAM_LABELS[app.UpstreamProvider.QUAD9_DOH],
                    )
                mock_disc_ui.assert_not_called()
                engine.op_queue.stop(timeout_sec=1.0)
            finally:
                engine.logger.close()


class TestV241LockTransparencyAndAnalysisIsolation(unittest.TestCase):
    """Regressions- & Abnahmetests fuer v2.4.1 (TrackedOperationLock, Read-Only Entkopplung, Pause/Stop, Analyse-Kontext)."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        base = Path(tmpdir)
        cfg = app.ConfigManager(base / "config.json")
        cfg.set("backup_dir", str(base / "backups"))
        logger = app.AppLogger(base / "netmax.log")
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_tracked_operation_lock_reports_owner_duration_and_releases_on_exception(self) -> None:
        lock = app.TrackedOperationLock()
        self.assertEqual(lock.describe_holder(), ("", 0.0))

        # Exception im Context-Manager muss Lock im finally: zwingend wieder freigeben
        with self.assertRaises(RuntimeError):
            with lock.acquire_nonblocking("op_crash_test") as acq:
                self.assertTrue(acq)
                self.assertEqual(lock.owner, "op_crash_test")
                raise RuntimeError("boom")
        self.assertFalse(lock.locked())
        self.assertEqual(lock.owner, "")

        # Paralleler Zugriff sieht exakten Halter + Dauer im deutschen Hinweisformat
        entered = app.threading.Event()
        release = app.threading.Event()
        holder_res: dict[str, Any] = {}

        def _hold() -> None:
            with lock.acquire_nonblocking("master_pipeline") as acq:
                self.assertTrue(acq)
                app.time.sleep(0.08)
                entered.set()
                release.wait(timeout=2.0)

        t = app.threading.Thread(target=_hold)
        t.start()
        self.assertTrue(entered.wait(timeout=1.5))
        try:
            with lock.acquire_nonblocking("parallel_click") as acq2:
                holder_res["acq"] = acq2
                holder_res["msg"] = lock.format_busy_message("Tunnel-Start")
            self.assertFalse(holder_res["acq"])
            self.assertIn("Halter: 'master_pipeline' seit", holder_res["msg"])
            self.assertIn("Tunnel-Start übersprungen.", holder_res["msg"])
        finally:
            release.set()
            t.join(timeout=2.0)
        self.assertFalse(lock.locked())

    def test_readonly_analysis_telemetry_and_eh_stop_pause_do_not_block_on_op_lock(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                fake_app = app.NetMaxDashboardApp.__new__(app.NetMaxDashboardApp)
                fake_app.engine = engine
                fake_app.config = engine.config
                fake_app.logger = engine.logger
                fake_app._is_closing = False
                fake_app._eh_tx_busy = False
                fake_app._eh_ui_refresh_pending = False
                fake_app._ui_debounce_ts = {}
                fake_app._sci_running = False
                fake_app._sci_custom_conf_path = None
                fake_app.var_sci_ipv6_reserve = mock.MagicMock()
                fake_app.var_sci_ipv6_reserve.get.return_value = True
                fake_app.btn_sci_analyze = mock.MagicMock()
                fake_app.btn_sci_apply = mock.MagicMock()
                fake_app.sci_progress = mock.MagicMock()
                fake_app.btn_eh_pause = mock.MagicMock()
                fake_app._schedule_ui = mock.MagicMock()
                fake_app._update_event_horizon_ui = mock.MagicMock()
                fake_app._update_sci_report_ui = mock.MagicMock()
                fake_app._refresh_all_ui = mock.MagicMock()
                fake_app._set_eh_buttons_busy = mock.MagicMock()

                entered = app.threading.Event()
                release = app.threading.Event()

                def _hold_write_lock() -> None:
                    with engine.op_lock.acquire_nonblocking("slow_writer_op"):
                        entered.set()
                        release.wait(timeout=2.0)

                t = app.threading.Thread(target=_hold_write_lock)
                t.start()
                self.assertTrue(entered.wait(timeout=1.5))
                try:
                    # 1) Event Horizon Stop im bereits gestoppten Zustand -> No-Op ohne Lock-Warnspam
                    app.NetMaxDashboardApp._on_eh_stop(fake_app)

                    # 2) Event Horizon Pause im gestoppten Zustand -> abgewiesen ohne Timer
                    app.NetMaxDashboardApp._on_eh_pause(fake_app)
                    self.assertEqual(engine.event_horizon._paused_until_ts, 0.0)

                    # 3) _on_sci_analyze & _on_manual_telemetry entkoppelt von op_queue -> blockieren NICHT
                    fake_app._get_selected_tunnel_name = mock.MagicMock(return_value="")
                    done_ev = app.threading.Event()
                    fake_rep = mock.MagicMock(spec=app.ScientificAnalysisReport)

                    def _fake_analyze(**_kw: Any) -> app.ScientificAnalysisReport:
                        done_ev.set()
                        return fake_rep

                    with mock.patch.object(engine, "analyze_wireguard_config", side_effect=_fake_analyze):
                        app.NetMaxDashboardApp._on_sci_analyze(fake_app)
                        self.assertTrue(done_ev.wait(timeout=1.5))
                finally:
                    release.set()
                    t.join(timeout=2.0)

                engine.logger.close()
                log_text = engine.logger.log_path.read_text(encoding="utf-8")
                self.assertNotIn("Stop übersprungen", log_text)
                self.assertIn("Event Horizon ist aktuell nicht aktiv – Pause nicht erforderlich.", log_text)
            finally:
                engine.logger.close()

    def test_plaintext_conf_loopback_dns_injection_when_event_horizon_desired(self) -> None:
        raw_conf = (
            "[Interface]\n"
            "PrivateKey = " + ("A" * 43 + "=") + "\n"
            "Address = 10.2.0.2/32\n"
            "DNS = 10.2.0.1, 2a07:b944::2:1\n\n"
            "[Peer]\n"
            "PublicKey = " + ("B" * 43 + "=") + "\n"
            "Endpoint = 185.177.126.140:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        updated, changed, line = app.inject_event_horizon_loopback_dns_in_conf(raw_conf)
        self.assertTrue(changed)
        self.assertEqual(line, "DNS = 127.0.0.1, 10.2.0.1, 2a07:b944::2:1")
        self.assertIn("DNS = 127.0.0.1, 10.2.0.1, 2a07:b944::2:1", updated)

        # Idempotent beim zweiten Aufruf
        updated2, changed2, _ = app.inject_event_horizon_loopback_dns_in_conf(updated)
        self.assertFalse(changed2)
        self.assertEqual(updated2, updated)

    def test_analysis_context_isolation_does_not_leak_foreign_running_tunnel_endpoint(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            try:
                inactive_conf = Path(tmpdir) / "wg_config.conf"
                inactive_conf.write_text(
                    "[Interface]\n"
                    "PrivateKey = " + ("A" * 43 + "=") + "\n"
                    "Address = 10.66.0.2/32\n"
                    "DNS = 192.168.178.1\n\n"
                    "[Peer]\n"
                    "PublicKey = " + ("B" * 43 + "=") + "\n"
                    "Endpoint = 203.0.113.77:51820\n"
                    "AllowedIPs = 0.0.0.0/0\n",
                    encoding="utf-8",
                )
                foreign_active = app.TunnelInfo(
                    name="wg-NL-FREE-92",
                    service_name="WireGuardTunnel$wg-NL-FREE-92",
                    service_exists=True,
                    service_status="Running",
                    wintun_up=True,
                    is_official=True,
                    is_dpapi=True,
                    endpoint="185.177.126.140:51820",
                )

                pmtud_targets: list[str] = []

                def _fake_pmtud(target_host: str = "", **_kw: Any) -> app.PmtudResult:
                    pmtud_targets.append(target_host)
                    return app.PmtudResult(
                        target_host=target_host,
                        used_fallback=False,
                        max_payload=1432,
                        path_mtu=1460,
                        link_classification="DS-Lite",
                        overhead_bytes=80,
                        overhead_reason="WireGuard/IPv6",
                        optimal_tunnel_mtu=1380,
                        formula_text="1460 - 80 = 1380",
                        measured_live=True,
                        probes_count=4,
                    )

                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[foreign_active]),
                    mock.patch.object(
                        engine,
                        "read_live_wg_dump",
                        side_effect=AssertionError("Darf keinen Live-Dump des fremden Tunnels wg-NL-FREE-92 lesen!"),
                    ) as mock_dump,
                    mock.patch.object(engine, "detect_physical_nic", return_value=None),
                    mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"),
                    mock.patch.object(app, "measure_path_mtu_binary_search", side_effect=_fake_pmtud),
                    mock.patch.object(
                        app,
                        "measure_latency_and_jitter",
                        return_value=app.LatencyStats(host="203.0.113.77", sent=2, received=2, loss_pct=0.0, avg_ms=20.0),
                    ),
                    mock.patch.object(app, "evaluate_dns_and_leaks", return_value=([], "OK")),
                ):
                    rep = engine.analyze_wireguard_config(conf_path=inactive_conf, tunnel=None)

                mock_dump.assert_not_called()
                self.assertEqual(pmtud_targets, ["203.0.113.77"])
                self.assertEqual(rep.tunnel_name, "wg_config")

                # Umgekehrt: Analyse direkt auf dem aktiven Tunnel wg-NL-FREE-92 DARF read_live_wg_dump nutzen
                with (
                    mock.patch.object(app, "is_windows", return_value=True),
                    mock.patch.object(engine, "discover_tunnels", return_value=[foreign_active]),
                    mock.patch.object(engine, "detect_physical_nic", return_value=None),
                    mock.patch.object(engine, "detect_default_gateway", return_value="192.168.178.1"),
                    mock.patch.object(
                        engine,
                        "read_live_wg_dump",
                        return_value={
                            "endpoint": "185.177.126.140:51820",
                            "endpoint_host": "185.177.126.140",
                            "endpoint_port": 51820,
                            "endpoint_is_ipv6": False,
                            "allowed_ips": ["0.0.0.0/0"],
                            "has_ipv6_inside": False,
                            "latest_handshake": 1700000000,
                            "persistent_keepalive": 25,
                        },
                    ) as mock_dump_match,
                    mock.patch.object(app, "measure_path_mtu_binary_search", side_effect=_fake_pmtud),
                    mock.patch.object(
                        app,
                        "measure_latency_and_jitter",
                        return_value=app.LatencyStats(host="185.177.126.140", sent=2, received=2, loss_pct=0.0, avg_ms=25.0),
                    ),
                    mock.patch.object(app, "evaluate_dns_and_leaks", return_value=([], "OK")),
                ):
                    engine.analyze_wireguard_config(conf_path=None, tunnel=foreign_active)

                mock_dump_match.assert_called_once_with("wg-NL-FREE-92")
                self.assertEqual(pmtud_targets[-1], "185.177.126.140")
            finally:
                engine.logger.close()


class TestV242ConfigSsotHygieneAndIpv6Filter(unittest.TestCase):
    """v2.4.2 Abnahme-Tests: Krypto-Integritaet, SSoT .conf.dpapi Commit, Auto-Hygiene, Anti-Self-Destruct & IPv6-Filter."""

    def _build_engine(self, tmpdir: str) -> app.NetMaxEngine:
        cfg = app.ConfigManager(Path(tmpdir) / "user_config.json")
        cfg.set("backup_dir", str(Path(tmpdir) / "backups"))
        logger = app.AppLogger(Path(tmpdir) / "v242_test.log")
        self.addCleanup(logger.close)
        eng = app.NetMaxEngine(cfg, logger)
        eng.tx_rollback.app_dir = Path(tmpdir)
        return eng

    def test_crypto_integrity_and_apply_and_commit_profile_wg_nl_free_92(self) -> None:
        """Hard Constraint #1 & FIX 1: Keys/Endpoint/Address/AllowedIPs bleiben bit-identisch; Staging wird per secure_wipe_file entfernt."""
        import base64 as _b64

        priv_key = _b64.b64encode(bytes(range(1, 33))).decode("ascii")
        pub_key = _b64.b64encode(bytes(range(33, 65))).decode("ascii")
        psk_key = _b64.b64encode(bytes(range(65, 97))).decode("ascii")

        orig_conf = (
            "[Interface]\n"
            f"PrivateKey = {priv_key}\n"
            "Address = 10.2.0.2/32\n"
            "DNS = 10.2.0.1, fritz.box, 2606:4700:4700::1111\n"
            "MTU = 1420\n\n"
            "[Peer]\n"
            f"PublicKey = {pub_key}\n"
            f"PresharedKey = {psk_key}\n"
            "Endpoint = 185.177.126.140:51820\n"
            "AllowedIPs = 0.0.0.0/0\n"
        )
        before_imm = app.extract_immutable_wireguard_fields(orig_conf)

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            engine = self._build_engine(tmpdir)
            src_conf = base / "wg-NL-FREE-92.conf"
            src_conf.write_text(orig_conf, encoding="utf-8")
            staging_dir = base / "staging"

            fake_wg = base / "wireguard.exe"
            fake_wg.write_bytes(b"WG")
            captured_staged_text: List[str] = []
            captured_staged_path: List[Path] = []

            def fake_run_cmd(cmd, timeout=12):
                if "/installtunnelservice" in cmd:
                    p = Path(cmd[-1])
                    captured_staged_path.append(p)
                    captured_staged_text.append(p.read_text(encoding="utf-8"))
                    return 0, "", ""
                return 0, "", ""

            with (
                mock.patch.object(app, "is_windows", return_value=False),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg),
                mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
                mock.patch.object(engine, "stop_conflicting_tunnels", return_value=[]),
                mock.patch.object(engine, "ensure_tunnel_manual_startup", return_value=True),
                mock.patch.object(engine, "apply_live_interface_mtu", return_value=(True, "OK")) as mock_mtu,
                mock.patch.object(engine, "verify_tunnel_connectivity", return_value=True),
                mock.patch.object(engine, "discover_tunnels", return_value=[]),
                mock.patch.object(engine, "probe_ipv6_tunnel_reachability", return_value=(False, "IPv6 timeout")),
            ):
                ok, msg, meta = engine.apply_and_commit_profile(
                    source_conf=src_conf,
                    include_event_horizon_dns=True,
                    target_mtu_override=1380,
                    verify=True,
                    run_auto_cleanup=False,
                    staging_dir=staging_dir,
                )

            self.assertTrue(ok, msg)
            self.assertTrue(meta["immutable_verified"])
            self.assertTrue(meta["verified"])
            self.assertTrue(meta["staging_wiped"])
            self.assertEqual(meta["mtu"], 1380)
            self.assertEqual(meta["dns"], ["127.0.0.1", "10.2.0.1"])
            self.assertEqual(engine.config.get("selected_tunnel"), "wg-NL-FREE-92")
            self.assertTrue(engine.event_horizon.strip_aaaa_when_ipv4_only)
            mock_mtu.assert_called_once()

            # Staging-Datei wurde in WireGuard eingelesen und danach sicher ueberschrieben & entfernt
            self.assertEqual(len(captured_staged_text), 1)
            staged_txt = captured_staged_text[0]
            self.assertFalse(captured_staged_path[0].exists())

            # Bit-Identitaet aller unveraenderlichen Felder pruefen
            after_imm = app.extract_immutable_wireguard_fields(staged_txt)
            self.assertEqual(after_imm, before_imm)
            self.assertIn("MTU = 1380", staged_txt)
            self.assertIn("PersistentKeepalive = 25", staged_txt)
            self.assertIn("DNS = 127.0.0.1, 10.2.0.1", staged_txt)
            self.assertNotIn("fritz.box", staged_txt)
            self.assertNotIn("2606:4700:4700::1111", staged_txt)

            # Strikte Ablehnung von Server-Config, wireguard_example und defektem Base64-Key
            server_conf = (
                f"[Interface]\nPrivateKey = {priv_key}\nListenPort = 51820\nAddress = 10.0.0.1/24\n\n"
                f"[Peer]\nPublicKey = {pub_key}\nAllowedIPs = 10.0.0.2/32\n"
            )
            self.assertFalse(app.validate_client_config_strict(server_conf, profile_name="wg_config")[0])
            self.assertFalse(app.validate_client_config_strict(orig_conf, profile_name="wireguard_example")[0])
            bad_key_conf = orig_conf.replace(priv_key, "SHORT_BAD_KEY")
            self.assertFalse(app.validate_client_config_strict(bad_key_conf, profile_name="broken")[0])

            # secure_wipe_file: schuetzt Verzeichnisse & Systemdateien, entfernt regulaere Datei vollstaendig
            self.assertFalse(app.secure_wipe_file(staging_dir)[0])
            self.assertFalse(app.secure_wipe_file(Path("/etc/passwd"))[0])
            wipe_target = base / "secret_tmp.conf"
            wipe_target.write_text("PrivateKey = topsecret", encoding="utf-8")
            self.assertTrue(app.secure_wipe_file(wipe_target)[0])
            self.assertFalse(wipe_target.exists())

    def test_hygiene_classification_cleanup_and_anti_self_destruct_offline(self) -> None:
        """FIX 2 & Hard Constraint #3: wg_config/wireguard_example weg, MasterConfigxx geschuetzt, wg-NL-FREE-92 bleibt, Offline loescht 0."""
        import base64 as _b64

        priv_key = _b64.b64encode(bytes(range(10, 42))).decode("ascii")
        pub_key = _b64.b64encode(bytes(range(42, 74))).decode("ascii")

        with tempfile.TemporaryDirectory() as tmpdir:
            base = Path(tmpdir)
            engine = self._build_engine(tmpdir)
            conf_dir = base / "profiles"
            conf_dir.mkdir(parents=True, exist_ok=True)
            fake_wg = base / "wireguard.exe"
            fake_wg.write_bytes(b"WG")

            # 1) wg_config: Server-Config ohne Endpoint -> INVALID_OR_OBSOLETE
            srv_path = conf_dir / "wg_config.conf"
            srv_path.write_text(
                f"[Interface]\nPrivateKey = {priv_key}\nListenPort = 51820\nAddress = 192.168.178.1/24\n\n"
                f"[Peer]\nPublicKey = {pub_key}\nAllowedIPs = 192.168.178.201/32\n",
                encoding="utf-8",
            )
            t_srv = app.TunnelInfo(
                name="wg_config",
                service_name="WireGuardTunnel$wg_config",
                conf_path=srv_path,
            )

            # 2) wireguard_example: Dummy-Config -> INVALID_OR_OBSOLETE
            ex_path = conf_dir / "wireguard_example.conf"
            ex_path.write_text(
                f"[Interface]\nPrivateKey = {priv_key}\nAddress = 10.8.0.2/32\n\n"
                f"[Peer]\nPublicKey = {pub_key}\nEndpoint = 198.51.100.1:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            t_ex = app.TunnelInfo(
                name="wireguard_example",
                service_name="WireGuardTunnel$wireguard_example",
                conf_path=ex_path,
            )

            # 3) MasterConfigxx: FRITZ!Box Home-Loopback -> STANDBY_HOME_ONLY (geschuetzt!)
            fritz_path = conf_dir / "MasterConfigxx.conf"
            fritz_path.write_text(
                f"[Interface]\nPrivateKey = {priv_key}\nAddress = 192.168.178.201/24\nDNS = 192.168.178.1\n\n"
                f"[Peer]\nPublicKey = {pub_key}\nEndpoint = home.myfritz.net:53165\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            t_fritz = app.TunnelInfo(
                name="MasterConfigxx",
                service_name="WireGuardTunnel$MasterConfigxx",
                conf_path=fritz_path,
                endpoint="home.myfritz.net:53165",
                dns="192.168.178.1",
            )
            engine.intent_watchdog.mark_home_loopback_blocked(
                "MasterConfigxx", "fp_home", "[HEIMNETZ-SCHUTZ] FRITZ!Box Loopback"
            )

            # 4) wg-NL-FREE-92: Verifiziertes ACTIVE_BEST
            best_dpapi = conf_dir / "wg-NL-FREE-92.conf.dpapi"
            best_dpapi.write_bytes(b"DPAPI_ENCRYPTED_PAYLOAD")
            t_best = app.TunnelInfo(
                name="wg-NL-FREE-92",
                service_name="WireGuardTunnel$wg-NL-FREE-92",
                service_exists=True,
                service_status="Running",
                wintun_up=True,
                is_official=True,
                is_dpapi=True,
                official_conf_path=best_dpapi,
                conf_path=best_dpapi,
                live_mtu=1380,
                dns="127.0.0.1, 10.2.0.1",
            )
            engine.intent_watchdog.mark_verified_online("wg-NL-FREE-92", "fp_home")

            # 5) Veraltete .conf.bak-Datei
            stale_bak = conf_dir / "old_replaced.conf.bak"
            stale_bak.write_text("stale backup", encoding="utf-8")

            all_tunnels = [t_srv, t_ex, t_fritz, t_best]
            uninstalled: List[str] = []

            def fake_run_cmd(cmd, timeout=12):
                if "/uninstalltunnelservice" in cmd:
                    uninstalled.append(str(cmd[-1]))
                return 0, "", ""

            # --- Anti-Self-Destruct bei LAN_OK == False: 0 Profile geloescht! ---
            with (
                mock.patch.object(app, "is_windows", return_value=False),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg),
                mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
            ):
                res_offline = engine.auto_cleanup_profiles(
                    verified_best_tunnel="wg-NL-FREE-92",
                    lan_ok=False,
                    tunnels=all_tunnels,
                    extra_search_dirs=[conf_dir],
                )
            self.assertFalse(res_offline["ok"])
            self.assertTrue(res_offline["aborted_offline"])
            self.assertEqual(res_offline["removed"], [])
            self.assertEqual(uninstalled, [])
            self.assertTrue(srv_path.exists())
            self.assertTrue(ex_path.exists())
            self.assertTrue(fritz_path.exists())
            self.assertTrue(best_dpapi.exists())

            # --- Online-Hygiene mit verifiziertem ACTIVE_BEST ---
            with (
                mock.patch.object(app, "is_windows", return_value=False),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg),
                mock.patch.object(app, "run_cmd", side_effect=fake_run_cmd),
            ):
                res_clean = engine.auto_cleanup_profiles(
                    verified_best_tunnel="wg-NL-FREE-92",
                    lan_ok=True,
                    tunnels=all_tunnels,
                    extra_search_dirs=[conf_dir],
                )

            self.assertTrue(res_clean["ok"])
            self.assertEqual(res_clean["kept_best"], "wg-NL-FREE-92")
            removed_names = {entry["name"] for entry in res_clean["removed"]}
            self.assertEqual(removed_names, {"wg_config", "wireguard_example"})
            self.assertEqual(set(uninstalled), {"wg_config", "wireguard_example"})
            self.assertIn("MasterConfigxx", res_clean["protected"])

            # Dateien verifizieren: Altlasten & .bak weg, MasterConfigxx & wg-NL-FREE-92 intakt!
            self.assertFalse(srv_path.exists())
            self.assertFalse(ex_path.exists())
            self.assertFalse(stale_bak.exists())
            self.assertTrue(fritz_path.exists())
            self.assertTrue(best_dpapi.exists())
            self.assertEqual(engine.config.get("selected_tunnel"), "wg-NL-FREE-92")

            log_text = (base / "v242_test.log").read_text(encoding="utf-8")
            self.assertIn("[Hygiene] Entfernt & sicher überschrieben: 'wg_config'", log_text)
            self.assertIn("[Hygiene] Entfernt & sicher überschrieben: 'wireguard_example'", log_text)

            # --- Ohne verifiziertes ACTIVE_BEST darf ein gueltiges Client-Profil NIEMALS geloescht werden ---
            valid_unverified = conf_dir / "backup_valid_vpn.conf"
            valid_unverified.write_text(
                f"[Interface]\nPrivateKey = {priv_key}\nAddress = 10.9.0.2/32\n\n"
                f"[Peer]\nPublicKey = {pub_key}\nEndpoint = 198.51.100.44:51820\nAllowedIPs = 0.0.0.0/0\n",
                encoding="utf-8",
            )
            t_unverified = app.TunnelInfo(
                name="backup_valid_vpn",
                service_name="WireGuardTunnel$backup_valid_vpn",
                conf_path=valid_unverified,
            )
            with (
                mock.patch.object(app, "is_windows", return_value=False),
                mock.patch.object(engine, "find_wireguard_exe", return_value=fake_wg),
                mock.patch.object(app, "run_cmd", return_value=(0, "", "")),
            ):
                res_no_best = engine.auto_cleanup_profiles(
                    verified_best_tunnel=None,
                    lan_ok=True,
                    tunnels=[t_unverified],
                    extra_search_dirs=[conf_dir],
                )
            self.assertTrue(res_no_best["ok"])
            self.assertEqual(res_no_best["removed"], [])
            self.assertTrue(valid_unverified.exists())

    def test_zero_confusion_ui_helpers_and_ipv6_probe_aaaa_wiring(self) -> None:
        """FIX 3 & FIX 4: Single-Truth-Status, Dropdown-Filterung, Pinning & IPv6-Probe -> AAAA-Filter."""
        truth = app.format_single_truth_status_line("wg-NL-FREE-92", 1380, True, True)
        self.assertEqual(
            truth,
            "Aktives Best-Profil (in WireGuard gespeichert): wg-NL-FREE-92 | MTU: 1380 B | DNS: Event Horizon | Status: ONLINE",
        )
        hyg = app.format_hygiene_summary_line(3, 1)
        self.assertEqual(hyg, "Bereinigt: 3 Altlasten | Geschützt (Unterwegs): 1")

        tunnels = [
            app.TunnelInfo(name="wg-NL-FREE-92", service_name="WireGuardTunnel$wg-NL-FREE-92"),
            app.TunnelInfo(name="wg_config", service_name="WireGuardTunnel$wg_config"),
            app.TunnelInfo(name="wireguard_example", service_name="WireGuardTunnel$wireguard_example"),
            app.TunnelInfo(name="MasterConfigxx", service_name="WireGuardTunnel$MasterConfigxx"),
        ]
        filtered = app.filter_dropdown_tunnel_names(
            tunnels,
            invalid_or_hidden_names=["wg_config", "wireguard_example"],
            keep_selected="wg-NL-FREE-92",
        )
        self.assertEqual(filtered, ["wg-NL-FREE-92", "MasterConfigxx"])

        with tempfile.TemporaryDirectory() as tmpdir:
            engine = self._build_engine(tmpdir)
            engine.set_tunnel_pinned("MasterConfigxx", True)
            self.assertTrue(engine.is_tunnel_pinned("MasterConfigxx"))
            self.assertIn("MasterConfigxx", engine.get_pinned_remote_profiles())

            # IPv6-Probe schlaegt fehl -> AAAA-Filter aktiv
            with mock.patch.object(engine, "probe_ipv6_tunnel_reachability", return_value=(False, "timeout")):
                self.assertTrue(engine.sync_ipv6_aaaa_filter_for_tunnel("wg-NL-FREE-92", True))
                self.assertTrue(engine.event_horizon.strip_aaaa_when_ipv4_only)

            # IPv6-Probe erfolgreich -> AAAA-Filter sofort wieder aus
            with mock.patch.object(engine, "probe_ipv6_tunnel_reachability", return_value=(True, "[2606:4700:4700::1111]:443")):
                self.assertFalse(engine.sync_ipv6_aaaa_filter_for_tunnel("wg-NL-FREE-92", True))
                self.assertFalse(engine.event_horizon.strip_aaaa_when_ipv4_only)

            # Tunnel gestoppt -> AAAA-Filter aus
            engine.event_horizon.set_strip_aaaa_when_ipv4_only(True)
            self.assertFalse(engine.sync_ipv6_aaaa_filter_for_tunnel("wg-NL-FREE-92", False))
            self.assertFalse(engine.event_horizon.strip_aaaa_when_ipv4_only)


if __name__ == "__main__":
    unittest.main()








