# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Tiktakticus
"""Headless unit tests for the isolated voluntary support module (`modules/support_tip/`)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Callable, List, Tuple

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from modules.support_tip.config_store import (
    DEFAULT_BTC_PLACEHOLDER,
    SupportConfig,
    SupportPrefs,
    get_prefs_path,
    is_valid_btc_address,
    load_support_config,
    load_support_prefs,
    sanitize_http_url,
    save_support_prefs,
    should_show_on_startup,
)
from modules.support_tip.plugin_entry import schedule_startup_support_dialog
from modules.support_tip.qr_encoder import (
    _compute_format_bits,
    _rs_compute_remainder,
    encode_qr,
)
from modules.support_tip.support_dialog import render_qr_on_canvas


class _FakeCanvas:
    def __init__(self) -> None:
        self.configured: dict[str, Any] = {}
        self.rects: List[Tuple[int, int, int, int, str]] = []
        self.cleared = False

    def configure(self, **kwargs: Any) -> None:
        self.configured.update(kwargs)

    def delete(self, tag: str) -> None:
        if tag == "all":
            self.cleared = True
            self.rects.clear()

    def create_rectangle(
        self, x0: int, y0: int, x1: int, y1: int, *, fill: str = "", outline: str = ""
    ) -> None:
        self.rects.append((x0, y0, x1, y1, fill))


class _FakeApp:
    def __init__(self) -> None:
        self.scheduled: List[Tuple[int, Callable[[], None]]] = []
        self._is_closing = False

    def after(self, ms: int, fn: Callable[[], None]) -> str:
        self.scheduled.append((ms, fn))
        return f"after_{len(self.scheduled)}"

    def winfo_exists(self) -> bool:
        return not self._is_closing


class TestSupportTipModule(unittest.TestCase):
    def test_bundled_support_config_json_defaults(self) -> None:
        cfg_path = SUITE_DIR / "modules" / "support_tip" / "support_config.json"
        self.assertTrue(cfg_path.is_file())
        cfg = load_support_config(cfg_path)
        self.assertEqual(cfg.creator_name, "Tiktakticus")
        self.assertEqual(cfg.btc_address, "bc1q2axxy4dwm53u85e7d5w4jywg5xtf3pdc2x67mx")
        self.assertTrue(cfg.has_real_btc_address)
        self.assertEqual(cfg.btc_uri, "bitcoin:bc1q2axxy4dwm53u85e7d5w4jywg5xtf3pdc2x67mx")
        self.assertEqual(cfg.clean_buymeacoffee_url, "")
        self.assertEqual(cfg.clean_github_sponsors_url, "")
        self.assertTrue(cfg.show_on_startup)
        self.assertIn("kostenlos", cfg.message.lower())

    def test_btc_address_validation(self) -> None:
        # Valid addresses (Legacy, P2SH, Bech32 SegWit, Bech32m Taproot)
        self.assertTrue(is_valid_btc_address("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"))
        self.assertTrue(is_valid_btc_address("3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy"))
        self.assertTrue(is_valid_btc_address("bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh"))
        self.assertTrue(
            is_valid_btc_address("bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297")
        )

        # Placeholders and invalid values must be rejected
        for bad in (
            "",
            "   ",
            DEFAULT_BTC_PLACEHOLDER,
            "HIER_IRGENDWAS",
            "bc1QmixedCaseNotAllowed1234567890",
            "not-a-btc-address",
            "bc1q with spaces inside",
        ):
            self.assertFalse(is_valid_btc_address(bad), f"Should reject: {bad!r}")

    def test_optional_url_sanitization_hides_empty_and_unsafe_urls(self) -> None:
        self.assertEqual(sanitize_http_url(""), "")
        self.assertEqual(sanitize_http_url("   "), "")
        self.assertEqual(sanitize_http_url("javascript:alert(1)"), "")
        self.assertEqual(sanitize_http_url("file:///C:/Windows/calc.exe"), "")
        self.assertEqual(sanitize_http_url("https://buymeacoffee.com/tiktakticus"), "https://buymeacoffee.com/tiktakticus")
        self.assertEqual(
            sanitize_http_url("  https://github.com/sponsors/Tiktakticus  "),
            "https://github.com/sponsors/Tiktakticus",
        )

    def test_prefs_persistence_and_startup_visibility_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            prefs_path = get_prefs_path("Win11_NetMax_AI_Pro", "Tiktakticus", base_dir=Path(tmp))
            self.assertTrue(str(prefs_path).endswith("Tiktakticus/Win11_NetMax_AI_Pro/support_prefs.json") or str(prefs_path).endswith("Tiktakticus\\Win11_NetMax_AI_Pro\\support_prefs.json"))

            # Default before saving
            loaded = load_support_prefs(prefs_path)
            self.assertFalse(loaded.hide_on_startup)

            # Save hide_on_startup = True and reload
            self.assertTrue(save_support_prefs(prefs_path, SupportPrefs(hide_on_startup=True)))
            reloaded = load_support_prefs(prefs_path)
            self.assertTrue(reloaded.hide_on_startup)

            # Startup gate matrix
            cfg_on = SupportConfig(show_on_startup=True)
            cfg_off = SupportConfig(show_on_startup=False)
            self.assertTrue(should_show_on_startup(cfg_on, SupportPrefs(hide_on_startup=False)))
            self.assertFalse(should_show_on_startup(cfg_on, SupportPrefs(hide_on_startup=True)))
            self.assertFalse(should_show_on_startup(cfg_off, SupportPrefs(hide_on_startup=False)))
            self.assertFalse(should_show_on_startup(cfg_on, SupportPrefs(hide_on_startup=False), start_minimized=True))
            self.assertFalse(should_show_on_startup(cfg_on, SupportPrefs(hide_on_startup=False), autostart_mode=True))

    def test_startup_scheduler_non_blocking_behavior(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            cfg_file = tmp_dir / "support_config.json"
            cfg_file.write_text(
                json.dumps(
                    {
                        "creator_name": "Tiktakticus",
                        "btc_address": "bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
                        "buymeacoffee_url": "",
                        "github_sponsors_url": "",
                        "show_on_startup": True,
                        "message": "Hallo!",
                    }
                ),
                encoding="utf-8",
            )
            prefs_file = tmp_dir / "support_prefs.json"

            app = _FakeApp()
            scheduled = schedule_startup_support_dialog(
                app,
                config_path=cfg_file,
                prefs_path=prefs_file,
                delay_ms=300,
            )
            self.assertTrue(scheduled)
            self.assertEqual(len(app.scheduled), 1)
            self.assertEqual(app.scheduled[0][0], 300)

            # After user checks "Beim Start nicht mehr anzeigen", scheduler skips immediately
            save_support_prefs(prefs_file, SupportPrefs(hide_on_startup=True))
            app2 = _FakeApp()
            self.assertFalse(
                schedule_startup_support_dialog(
                    app2,
                    config_path=cfg_file,
                    prefs_path=prefs_file,
                )
            )
            self.assertEqual(app2.scheduled, [])

    def test_qr_encoder_iso_18004_compliance_and_canvas_render(self) -> None:
        # 1. Verify known ISO/IEC 18004 Reed-Solomon example (Version 1-M: 16 data -> 10 EC bytes)
        iso_data = [
            0x20, 0x5B, 0x0B, 0x78, 0xD1, 0x72, 0xDC, 0x4D,
            0x43, 0x40, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
        ]
        iso_expected_ec = [196, 35, 39, 119, 235, 215, 231, 226, 93, 23]
        self.assertEqual(_rs_compute_remainder(iso_data, 10), iso_expected_ec)

        # 2. Verify known ISO/IEC 18004 format info bits for Level M (00), Mask 0 -> 0x5412
        self.assertEqual(_compute_format_bits(0b00, 0), 0x5412)
        # Level M (00), Mask 1 -> 0b00001 -> BCH 00001_10100110111 -> XOR 0x5412 = 0x5125
        self.assertEqual(_compute_format_bits(0b00, 1), 0x5125)

        # 3. Encode real Bitcoin URIs across Legacy, SegWit Bech32 (incl. configured address), and Taproot
        samples = [
            "bitcoin:bc1q2axxy4dwm53u85e7d5w4jywg5xtf3pdc2x67mx",
            "bitcoin:1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
            "bitcoin:bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh",
            "bitcoin:bc1p5d7rjq7g6rdk2yhzks9smlaqtedr4dekq08ge8ztwac72sfr9rusxg3297",
        ]
        for uri in samples:
            qr = encode_qr(uri)
            expected_size = 17 + 4 * qr.version
            self.assertEqual(qr.size, expected_size)
            self.assertEqual(len(qr.modules), expected_size)
            self.assertTrue(all(len(row) == expected_size for row in qr.modules))
            # Dark module invariant at (4*V + 9, 8)
            self.assertTrue(qr.modules[4 * qr.version + 9][8])
            # Finder pattern centers (top-left, top-right, bottom-left) must be dark
            self.assertTrue(qr.modules[3][3])
            self.assertTrue(qr.modules[3][qr.size - 4])
            self.assertTrue(qr.modules[qr.size - 4][3])
            # Timing pattern alternating dark/light on row 6
            for i in range(8, qr.size - 8):
                self.assertEqual(qr.modules[6][i], i % 2 == 0)

            # Canvas rendering draws white background + all dark modules cleanly
            canvas = _FakeCanvas()
            px = render_qr_on_canvas(canvas, qr, target_px=168)
            self.assertGreater(px, 0)
            self.assertTrue(canvas.cleared)
            dark_count = sum(1 for row in qr.modules for cell in row if cell)
            # 1 white backdrop + dark_count module rectangles
            self.assertEqual(len(canvas.rects), 1 + dark_count)

    def test_personal_setup_guide_exists_and_covers_all_4_steps(self) -> None:
        guide = (SUITE_DIR / "modules" / "support_tip" / "EINRICHTUNG_FUER_MICH.txt").read_text(encoding="utf-8")
        self.assertIn("support_config.json", guide)
        self.assertIn("bc1q2axxy4dwm53u85e7d5w4jywg5xtf3pdc2x67mx", guide)
        self.assertIn("buymeacoffee_url", guide)
        self.assertIn("Unterstützen", guide)
        self.assertIn("support_prefs.json", guide)


if __name__ == "__main__":
    unittest.main()
