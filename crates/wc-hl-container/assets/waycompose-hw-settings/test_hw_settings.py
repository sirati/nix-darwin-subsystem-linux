"""Headless unit tests for Waycompose macOS Hardware Settings."""

from __future__ import annotations

import json
import math
from pathlib import Path
import sys
import unittest
from typing import Any

_THIS_DIR = Path(__file__).resolve().parent
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))

from core import (  # noqa: E402
    DesktopEnv,
    DisplayConfigScope,
    HW_EN_FALLBACKS,
    HardwareCapabilities,
    I18n,
    UiBackend,
    choose_ui_backend,
    clamp_unit,
    detect_desktop_env,
    escape_pango_markup,
    escape_qt_mnemonic,
    parse_capabilities_json,
    parse_cli_args,
    percent_to_unit,
    should_use_csd,
    unit_to_percent,
)
from dbus_client import (  # noqa: E402
    BRIDGE_IFACE,
    BRIDGE_PATH,
    BRIDGE_SERVICE,
    DbusCallSpec,
    HARDWARE_DISPLAY_IFACE,
    HARDWARE_PATH,
    HARDWARE_POWER_IFACE,
    HARDWARE_SERVICE,
    HardwareClient,
    HardwareClientError,
)


class MockTransport:
    """In-memory mock D-Bus transport verifying wire call specs and bus routing."""

    def __init__(self, responses: dict[str, tuple[Any, ...]] | None = None) -> None:
        self.calls: list[tuple[DbusCallSpec, bool]] = []
        self.responses: dict[str, tuple[Any, ...]] = dict(responses or {})
        self.fail_methods: set[str] = set()

    def call(
        self,
        spec: DbusCallSpec,
        *,
        system_bus: bool = False,
        timeout_ms: int = 3000,
    ) -> tuple[Any, ...]:
        self.calls.append((spec, system_bus))
        if spec.method in self.fail_methods:
            raise HardwareClientError(f"mock failure for {spec.method}")
        if spec.method in self.responses:
            return self.responses[spec.method]
        raise HardwareClientError(f"unexpected call {spec.method}")


class TestDesktopAndToolkitSelection(unittest.TestCase):
    def test_detect_desktop_env(self) -> None:
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "GNOME"}), DesktopEnv.GNOME)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "KDE"}), DesktopEnv.KDE)
        self.assertEqual(detect_desktop_env({"XDG_SESSION_DESKTOP": "plasmawayland"}), DesktopEnv.KDE)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "COSMIC"}), DesktopEnv.COSMIC)
        self.assertEqual(detect_desktop_env({}), DesktopEnv.GENERIC)

    def test_choose_ui_backend_auto_preferences(self) -> None:
        self.assertEqual(
            choose_ui_backend(DesktopEnv.GNOME, has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.ADWAITA,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.KDE, has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.QT6,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.KDE, has_adwaita=False, has_gtk4=True, has_qt6=False),
            UiBackend.GTK4,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.COSMIC, has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.GTK4,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.COSMIC, has_adwaita=False, has_gtk4=False, has_qt6=True),
            UiBackend.QT6,
        )
        self.assertTrue(should_use_csd(DesktopEnv.GNOME, UiBackend.ADWAITA))
        self.assertFalse(should_use_csd(DesktopEnv.KDE, UiBackend.QT6))
        self.assertFalse(should_use_csd(DesktopEnv.COSMIC, UiBackend.GTK4))

    def test_choose_ui_backend_errors_when_unavailable(self) -> None:
        with self.assertRaises(RuntimeError):
            choose_ui_backend(DesktopEnv.GNOME)
        with self.assertRaises(RuntimeError):
            choose_ui_backend(DesktopEnv.KDE, requested="qt6", has_gtk4=True, has_qt6=False)


class TestClampingAndCapabilitiesParsing(unittest.TestCase):
    def test_clamping_helpers(self) -> None:
        self.assertEqual(clamp_unit(-0.5), 0.0)
        self.assertEqual(clamp_unit(0.0), 0.0)
        self.assertAlmostEqual(clamp_unit(0.42), 0.42)
        self.assertEqual(clamp_unit(1.5), 1.0)
        self.assertEqual(clamp_unit(math.nan), 0.0)
        self.assertEqual(clamp_unit(math.inf), 1.0)
        self.assertEqual(clamp_unit(-math.inf), 0.0)
        self.assertEqual(clamp_unit("bad"), 0.0)

        self.assertEqual(unit_to_percent(0.735), 74)
        self.assertEqual(unit_to_percent(-1.0), 0)
        self.assertEqual(unit_to_percent(2.0), 100)
        self.assertAlmostEqual(percent_to_unit(65), 0.65)
        self.assertEqual(percent_to_unit(-15), 0.0)
        self.assertEqual(percent_to_unit(150), 1.0)

    def test_parse_capabilities_json_full_and_clamped(self) -> None:
        raw = json.dumps(
            {
                "true_tone_supported": True,
                "true_tone_enabled": True,
                "night_shift_supported": True,
                "night_shift_enabled": True,
                "night_shift_strength": 1.4,
                "auto_brightness_supported": True,
                "auto_brightness_enabled": False,
                "kbd_backlight_supported": True,
                "kbd_backlight_level": -0.2,
                "sole_wm_mode": True,
                "display_config_scope": "permanent",
            }
        )
        caps = parse_capabilities_json(raw)
        self.assertTrue(caps.true_tone_supported)
        self.assertTrue(caps.true_tone_enabled)
        self.assertTrue(caps.night_shift_supported)
        self.assertTrue(caps.night_shift_enabled)
        self.assertEqual(caps.night_shift_strength, 1.0)
        self.assertTrue(caps.auto_brightness_supported)
        self.assertFalse(caps.auto_brightness_enabled)
        self.assertTrue(caps.kbd_backlight_supported)
        self.assertEqual(caps.kbd_backlight_level, 0.0)
        self.assertTrue(caps.sole_wm_mode)
        self.assertEqual(caps.display_config_scope, DisplayConfigScope.PERMANENT)

    def test_parse_capabilities_json_malformed_returns_safe_defaults(self) -> None:
        for bad in ("", "not-json", "[]", "null"):
            caps = parse_capabilities_json(bad)
            self.assertEqual(caps, HardwareCapabilities())
            self.assertEqual(caps.display_config_scope, DisplayConfigScope.SESSION)


class TestMockDbusClient(unittest.TestCase):
    def test_hardware_client_methods_and_clamping(self) -> None:
        sample_caps = json.dumps(
            {
                "true_tone_supported": True,
                "true_tone_enabled": False,
                "night_shift_supported": True,
                "night_shift_enabled": True,
                "night_shift_strength": 0.65,
                "auto_brightness_supported": True,
                "auto_brightness_enabled": True,
                "kbd_backlight_supported": True,
                "kbd_backlight_level": 0.5,
                "sole_wm_mode": False,
                "display_config_scope": "session",
            }
        )
        transport = MockTransport(
            {
                "GetHardwareCapabilities": (sample_caps,),
                "SetTrueTone": (True,),
                "SetNightShift": (True,),
                "SetAutoBrightness": (False,),
                "SetKeyboardBacklight": (0.8,),
                "GetMacosDecorations": (True,),
                "SetMacosDecorations": (False,),
            }
        )
        client = HardwareClient(transport)

        caps = client.get_capabilities()
        self.assertTrue(caps.true_tone_supported)
        self.assertAlmostEqual(caps.night_shift_strength, 0.65)
        self.assertEqual(caps.display_config_scope, DisplayConfigScope.SESSION)

        self.assertTrue(client.set_true_tone(True))
        self.assertTrue(client.set_night_shift(True, 2.5))
        self.assertFalse(client.set_auto_brightness(False))
        self.assertAlmostEqual(client.set_keyboard_backlight(-0.3), 0.8)
        self.assertTrue(client.get_macos_decorations())
        self.assertFalse(client.set_macos_decorations(False))

        # Verify system vs session bus routing and wire clamping
        spec_caps, is_sys_caps = transport.calls[0]
        self.assertTrue(is_sys_caps)
        self.assertEqual(spec_caps.service, HARDWARE_SERVICE)
        self.assertEqual(spec_caps.path, HARDWARE_PATH)
        self.assertEqual(spec_caps.interface, HARDWARE_DISPLAY_IFACE)

        spec_ns, is_sys_ns = transport.calls[2]
        self.assertTrue(is_sys_ns)
        self.assertEqual(spec_ns.signature, "bd")
        self.assertEqual(spec_ns.args, (True, 1.0))

        spec_kbd, is_sys_kbd = transport.calls[4]
        self.assertTrue(is_sys_kbd)
        self.assertEqual(spec_kbd.signature, "d")
        self.assertEqual(spec_kbd.args, (0.0,))

        spec_deco, is_sys_deco = transport.calls[5]
        self.assertFalse(is_sys_deco)
        self.assertEqual(spec_deco.service, BRIDGE_SERVICE)
        self.assertEqual(spec_deco.path, BRIDGE_PATH)
        self.assertEqual(spec_deco.interface, BRIDGE_IFACE)

        spec_set_deco, is_sys_set_deco = transport.calls[6]
        self.assertFalse(is_sys_set_deco)
        self.assertEqual(spec_set_deco.args, ("off",))

    def test_decorations_graceful_none_when_bridge_absent(self) -> None:
        transport = MockTransport()
        transport.fail_methods.add("GetMacosDecorations")
        client = HardwareClient(transport)
        self.assertIsNone(client.get_macos_decorations())

    def test_host_power_policy_and_graceful_none(self) -> None:
        transport = MockTransport({"GetPolicy": (True,)})
        client = HardwareClient(transport)
        self.assertTrue(client.get_host_power_policy())
        spec, is_sys = transport.calls[0]
        self.assertTrue(is_sys)
        self.assertEqual(spec.service, HARDWARE_SERVICE)
        self.assertEqual(spec.path, HARDWARE_PATH)
        self.assertEqual(spec.interface, HARDWARE_POWER_IFACE)
        self.assertEqual(spec.method, "GetPolicy")

        transport_false = MockTransport({"GetPolicy": (False,)})
        self.assertFalse(HardwareClient(transport_false).get_host_power_policy())

        transport_err = MockTransport()
        transport_err.fail_methods.add("GetPolicy")
        self.assertIsNone(HardwareClient(transport_err).get_host_power_policy())


class TestLocalizationAndPackagingMetadata(unittest.TestCase):
    def test_i18n_fallbacks_and_rtl(self) -> None:
        i18n_en = I18n(locale="en")
        self.assertEqual(i18n_en.tr("hw.true_tone.title"), "True Tone")
        self.assertFalse(i18n_en.is_rtl)

        i18n_ar = I18n(locale="ar_EG.UTF-8")
        self.assertEqual(i18n_ar.locale, "ar")
        self.assertTrue(i18n_ar.is_rtl)
        # Missing key falls back cleanly to English default rather than raw key
        self.assertEqual(i18n_ar.tr("hw.night_shift.title"), "Night Shift")

    def test_cli_arg_parsing(self) -> None:
        cfg = parse_cli_args(["--backend", "qt6", "--poll-ms", "0"])
        self.assertEqual(cfg.backend, "qt6")
        self.assertEqual(cfg.poll_interval_ms, 0)

    def test_kde_kcm_and_gnome_prefs_assets_valid(self) -> None:
        kcm_desktop = _THIS_DIR / "kcm_waycompose_macos" / "kcm_waycompose_macos.desktop"
        text = kcm_desktop.read_text(encoding="utf-8")
        self.assertIn("X-KDE-System-Settings-Parent-Category=hardware", text)
        self.assertIn("Exec=/usr/bin/waycompose-macos-hw-settings", text)
        self.assertIn("Name=macOS Hardware (Waycompose)", text)

        kcm_meta = json.loads(
            (_THIS_DIR / "kcm_waycompose_macos" / "metadata.json").read_text(encoding="utf-8")
        )
        self.assertEqual(kcm_meta["X-KDE-System-Settings-Parent-Category"], "hardware")
        self.assertEqual(kcm_meta["KPlugin"]["Id"], "kcm_waycompose_macos")

        prefs_js = (_THIS_DIR / "gnome-extension" / "prefs.js").read_text(encoding="utf-8")
        self.assertIn("org.waycompose.Hardware", prefs_js)
        self.assertIn("org.waycompose.Hardware.Display", prefs_js)
        self.assertIn("org.waycompose.Hardware.Power", prefs_js)
        self.assertIn("GetHardwareCapabilities", prefs_js)
        self.assertIn("GetPolicy", prefs_js)
        self.assertIn("SetTrueTone", prefs_js)
        self.assertIn("SetNightShift", prefs_js)
        self.assertIn("SetAutoBrightness", prefs_js)
        self.assertIn("SetKeyboardBacklight", prefs_js)
        self.assertIn("GetMacosDecorations", prefs_js)
        self.assertIn("SetMacosDecorations", prefs_js)
        self.assertIn("waycompose-macos-apps-manager", prefs_js)
        self.assertIn("'--tab', 'permissions'", prefs_js)

        gtk_src = (_THIS_DIR / "ui_gtk.py").read_text(encoding="utf-8")
        self.assertIn('connect("close-request", self._on_close_request)', gtk_src)

    def test_pango_and_qt_escaping_for_section_titles(self) -> None:
        import xml.etree.ElementTree as ET

        session_title = HW_EN_FALLBACKS["hw.section.session"]
        self.assertEqual(session_title, "Session & Integration")
        self.assertEqual(escape_pango_markup(session_title), "Session &amp; Integration")
        self.assertEqual(escape_pango_markup("A < B & C > D"), "A &lt; B &amp; C &gt; D")
        self.assertEqual(escape_qt_mnemonic(session_title), "Session && Integration")

        # Every English fallback string must be valid XML/Pango once escaped.
        for key, value in HW_EN_FALLBACKS.items():
            escaped = escape_pango_markup(value)
            root = ET.fromstring(f"<markup>{escaped}</markup>")
            self.assertEqual(root.text, value, f"roundtrip mismatch for {key}")

        # Verify both GTK4/Adwaita and Qt6 frontends escape hw.section.session.
        gtk_src = (_THIS_DIR / "ui_gtk.py").read_text(encoding="utf-8")
        self.assertIn('escape_pango_markup(i18n.tr("hw.section.session"))', gtk_src)
        qt_src = (_THIS_DIR / "ui_qt.py").read_text(encoding="utf-8")
        self.assertIn('escape_qt_mnemonic(i18n.tr("hw.section.session"))', qt_src)

    def test_portal_app_id_matches_desktop_filename(self) -> None:
        from core import APP_ID

        self.assertEqual(APP_ID, "waycompose-macos-hw-settings")
        gtk_src = (_THIS_DIR / "ui_gtk.py").read_text(encoding="utf-8")
        self.assertIn("GLib.set_prgname(APP_ID)", gtk_src)
        self.assertIn("Gio.Application.id_is_valid(APP_ID)", gtk_src)
        qt_src = (_THIS_DIR / "ui_qt.py").read_text(encoding="utf-8")
        self.assertIn("app.setDesktopFileName(APP_ID)", qt_src)


if __name__ == "__main__":
    unittest.main()
