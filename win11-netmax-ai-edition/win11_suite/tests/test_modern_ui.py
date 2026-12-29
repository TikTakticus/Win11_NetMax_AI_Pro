# SPDX-License-Identifier: MIT
"""Headless unit tests for the isolated Futuristic Borderless Cockpit UI (`modules/modern_ui/`)."""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path
from typing import Any, Dict, List

SUITE_DIR = Path(__file__).resolve().parents[1]
if str(SUITE_DIR) not in sys.path:
    sys.path.insert(0, str(SUITE_DIR))

from modules.modern_ui.frameless_window import (
    MonitorMetrics,
    WorkAreaRect,
    apply_physical_geometry_safe,
    compute_window_geometry,
    physical_to_ctk_logical_geometry,
)
from modules.modern_ui.ping_graph import PingSeriesModel
from modules.modern_ui.plugin_entry import should_use_modern_ui
from modules.modern_ui.theme import (
    BG_DEEP,
    CARD_BG,
    CYAN,
    DANGER_RED,
    EMERALD,
    GAMING_AMBER,
    TEXT_MUTED,
    TEXT_PRIMARY,
    TEXT_SECONDARY,
    compute_responsive_metrics,
    compute_ui_scale,
    wcag_contrast_ratio,
)
import netmax_wireguard_app


class _FakeCfg:
    def __init__(self, data: Dict[str, Any]) -> None:
        self._data = dict(data)

    def get(self, key: str, default: Any = None) -> Any:
        return self._data.get(key, default)


class _FakeCtkWindow:
    """Simulates CustomTkinter's geometry scaling to verify zero double-scaling overflow."""

    def __init__(self, scaling: float) -> None:
        self._scaling = scaling
        self.minsize_calls: List[tuple[int, int]] = []
        self.physical_applied_w = 0
        self.physical_applied_h = 0

    def _get_window_scaling(self) -> float:
        return self._scaling

    def minsize(self, w: int, h: int) -> None:
        self.minsize_calls.append((w, h))

    def geometry(self, spec: str) -> None:
        # CustomTkinter multiplies width & height passed to CTk.geometry() by _get_window_scaling()
        m = re.match(r"^(\d+)x(\d+)\+(-?\d+)\+(-?\d+)$", spec)
        assert m is not None, f"Invalid geometry string: {spec}"
        lw, lh = int(m.group(1)), int(m.group(2))
        self.physical_applied_w = int(round(lw * self._scaling))
        self.physical_applied_h = int(round(lh * self._scaling))


class TestModernCockpitUI(unittest.TestCase):
    def test_ping_series_model_ring_buffer_stats_and_coords(self) -> None:
        model = PingSeriesModel(maxlen=60)
        for i in range(75):
            model.push(18.0 + (i % 5))

        self.assertEqual(len(model.values()), 60)
        st = model.stats()
        self.assertEqual(st.count, 60)
        self.assertEqual(st.min_ms, 18.0)
        self.assertEqual(st.max_ms, 22.0)
        self.assertIsNotNone(st.avg_ms)
        self.assertIsNotNone(st.jitter_ms)
        self.assertGreaterEqual(st.jitter_ms or 0.0, 0.0)

        pts, y_max = model.compute_points(width=420, height=150)
        self.assertEqual(len(pts), 60)
        self.assertEqual(y_max, 40.0)
        xs = [p[0] for p in pts]
        self.assertEqual(xs, sorted(xs))
        self.assertGreater(xs[-1], xs[0])

    def test_theme_high_contrast_wcag_for_windows_11_readability(self) -> None:
        for bg in (BG_DEEP, CARD_BG):
            self.assertGreaterEqual(wcag_contrast_ratio(TEXT_PRIMARY, bg), 12.0)
            self.assertGreaterEqual(wcag_contrast_ratio(TEXT_SECONDARY, bg), 9.0)
            self.assertGreaterEqual(wcag_contrast_ratio(TEXT_MUTED, bg), 5.0)
            self.assertGreaterEqual(wcag_contrast_ratio(CYAN, bg), 7.0)
            self.assertGreaterEqual(wcag_contrast_ratio(EMERALD, bg), 6.0)
            self.assertGreaterEqual(wcag_contrast_ratio(GAMING_AMBER, bg), 7.0)
            self.assertGreaterEqual(wcag_contrast_ratio(DANGER_RED, bg), 4.5)

    def test_monitor_metrics_and_zero_double_scaling_across_windows_dpis(self) -> None:
        scenarios = [
            # (label, phys_w, phys_h, dpi_scale, expected_logical_w, expected_logical_h)
            ("1080p @ 100%", 1920, 1032, 1.00, 1920, 1032),
            ("1080p @ 125%", 1920, 1032, 1.25, 1536, 826),
            ("1080p @ 150%", 1920, 1032, 1.50, 1280, 688),
            ("1080p @ 175%", 1920, 1032, 1.75, 1097, 590),
            ("1440p @ 125%", 2560, 1392, 1.25, 2048, 1114),
            ("4K @ 150%", 3840, 2100, 1.50, 2560, 1400),
        ]
        for label, pw, ph, dpi, exp_lw, exp_lh in scenarios:
            with self.subTest(label=label):
                wa = WorkAreaRect(x=0, y=0, width=pw, height=ph)
                mon = MonitorMetrics(workarea=wa, dpi_scale=dpi, ctk_window_scaling=dpi)
                self.assertEqual(mon.logical_width, exp_lw)
                self.assertEqual(mon.logical_height, exp_lh)

                # Fullscreen must match exact workarea (0 px overflow)
                fw, fh, fx, fy = compute_window_geometry(wa, fullscreen=True)
                self.assertEqual((fw, fh, fx, fy), (pw, ph, 0, 0))

                # Applying geometry to a CTk-scaling window must NEVER double-scale beyond workarea!
                fake_win = _FakeCtkWindow(scaling=dpi)
                apply_physical_geometry_safe(fake_win, fw, fh, fx, fy)
                self.assertIn((0, 0), fake_win.minsize_calls)
                self.assertLessEqual(abs(fake_win.physical_applied_w - pw), 2)
                self.assertLessEqual(abs(fake_win.physical_applied_h - ph), 2)

                # Windowed mode (92% x 90%) stays strictly centered inside workarea
                ww, wh, wx, wy = compute_window_geometry(wa, fullscreen=False)
                self.assertLessEqual(ww, pw)
                self.assertLessEqual(wh, ph)
                self.assertGreaterEqual(wx, wa.x)
                self.assertGreaterEqual(wy, wa.y)
                self.assertLessEqual(wx + ww, wa.x + pw)
                self.assertLessEqual(wy + wh, wa.y + ph)

                # Verify physical_to_ctk_logical_geometry helper directly
                lw, lh, _lx, _ly = physical_to_ctk_logical_geometry(fw, fh, fx, fy, dpi)
                self.assertEqual(lw, exp_lw)
                self.assertEqual(lh, exp_lh)

    def test_responsive_metrics_scaling_fonts_and_compact_mode(self) -> None:
        # 1080p @ 150% -> 1280x688 logical: must enable compact_mode and stay within crisp bounds
        m_150 = compute_responsive_metrics(1280, 688)
        self.assertTrue(m_150.compact_mode)
        self.assertGreaterEqual(m_150.ui_scale, 0.72)
        self.assertLess(m_150.ui_scale, 0.85)
        self.assertTrue(14 <= m_150.font_title <= 18)
        self.assertTrue(11 <= m_150.font_card_header <= 13)
        self.assertTrue(15 <= m_150.font_kpi <= 22)
        self.assertTrue(10 <= m_150.font_body <= 12)
        self.assertTrue(9 <= m_150.font_log <= 11)
        # Log dock stays compact (~15-18% of logical height) so 3 columns have full breathing room
        self.assertLessEqual(m_150.log_height, int(688 * 0.22))

        # 1080p @ 125% -> 1536x826 logical
        m_125 = compute_responsive_metrics(1536, 826)
        self.assertFalse(m_125.compact_mode)
        self.assertGreater(m_125.ui_scale, m_150.ui_scale)

        # 4K @ 150% -> 2560x1400 logical: capped cleanly at 1.15
        m_4k = compute_responsive_metrics(2560, 1400)
        self.assertEqual(m_4k.ui_scale, 1.15)
        self.assertEqual(compute_ui_scale(3840, 2160), 1.15)
        self.assertEqual(compute_ui_scale(800, 600), 0.72)

    def test_cockpit_builder_has_no_rigid_oversized_widths(self) -> None:
        src = (SUITE_DIR / "modules" / "modern_ui" / "cockpit_builder.py").read_text(encoding="utf-8")
        # Ensure no hardcoded width>=100 remains on buttons/inputs that could push past 1280px logical screens
        oversized = re.findall(r"\bwidth\s*=\s*(\d{3,})", src)
        self.assertEqual(oversized, [], f"Found rigid oversized pixel widths in cockpit_builder.py: {oversized}")

    def test_classic_ui_fallback_flag_and_config_switch(self) -> None:
        self.assertTrue(should_use_modern_ui(_FakeCfg({}), force_classic=False))
        self.assertTrue(should_use_modern_ui(_FakeCfg({"ui_mode": "modern"}), force_classic=False))
        self.assertFalse(should_use_modern_ui(_FakeCfg({"ui_mode": "classic"}), force_classic=False))
        self.assertFalse(should_use_modern_ui(_FakeCfg({"ui_mode": "modern"}), force_classic=True))

        args_default = netmax_wireguard_app.parse_args([])
        self.assertFalse(args_default.classic_ui)
        args_classic = netmax_wireguard_app.parse_args(["--classic-ui"])
        self.assertTrue(args_classic.classic_ui)

    def test_no_forbidden_jargon_in_modern_ui_sources(self) -> None:
        modern_dir = SUITE_DIR / "modules" / "modern_ui"
        forbidden_terms = ("wfp-filter", "loopback-deadlock", "deterministisch", "qubo", "fail-closed")
        for py_file in modern_dir.glob("*.py"):
            src = py_file.read_text(encoding="utf-8").lower()
            for term in forbidden_terms:
                self.assertNotIn(term, src, f"Forbidden jargon '{term}' found in {py_file.name}")


if __name__ == "__main__":
    unittest.main()
