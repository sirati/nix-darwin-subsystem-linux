"""Headless unit tests for the native Waycompose macOS Apps Manager."""

from __future__ import annotations

import json
import os
from pathlib import Path
import socket
import sys
import tempfile
import threading
import unittest
from typing import Any

HERE = Path(__file__).resolve().parent
REPO_ROOT = HERE.parent.parent.parent.parent
LOCALES_DIR = REPO_ROOT / "locales"

if str(HERE) not in sys.path:
    sys.path.insert(0, str(HERE))

from core import (  # noqa: E402
    CHECKLIST_PERMISSIONS,
    LOCALE_CODES,
    ClosePolicy,
    CpuTracker,
    DesktopEnv,
    I18n,
    ManagerTab,
    PermissionState,
    PermissionsStatus,
    RunningApp,
    SortColumn,
    SortDirection,
    SortState,
    UiBackend,
    choose_ui_backend,
    detect_desktop_env,
    detect_locale_from_env,
    find_synced_app_icon,
    format_bytes_human,
    format_footer_summary,
    format_header_summary,
    format_hover_stats,
    format_template,
    format_window_badge,
    is_protected_system_app,
    normalize_locale,
    parse_cli_args,
    parse_menu_nodes_json,
    parse_permissions_json,
    parse_running_apps_json,
    permission_badge_text,
    permission_description,
    permission_display_name,
    protected_tooltip_text,
    should_use_csd,
    sort_apps,
)
from dbus_client import (  # noqa: E402
    DBUS_INTERFACE,
    DBUS_PATH,
    DBUS_SERVICE,
    BridgeClient,
    BridgeError,
    DbusCallSpec,
    ProtectedSystemAppError,
    spec_activate_app,
    spec_cycle_close_policy,
    spec_get_app_menu,
    spec_get_macos_decorations,
    spec_get_permissions_status,
    spec_get_sole_wm_mode,
    spec_list_running_apps,
    spec_open_permission_settings,
    spec_press_menu_item,
    spec_quit_app,
    spec_reopen_app,
    spec_restart_hardware_helper,
    spec_set_macos_decorations,
    spec_set_sole_wm_mode,
)


class MockDbusTransport:
    def __init__(self, responses: dict[str, Any] | None = None) -> None:
        self.calls: list[tuple[DbusCallSpec, bool]] = []
        self.responses = responses or {}

    def call(self, spec: DbusCallSpec, *, system_bus: bool = False, timeout_ms: int = 3000) -> tuple[Any, ...]:
        self.calls.append((spec, system_bus))
        key = f"{spec.interface}.{spec.method}"
        if key in self.responses:
            val = self.responses[key]
            if isinstance(val, Exception):
                raise val
            return tuple(val)
        if spec.method in self.responses:
            val = self.responses[spec.method]
            if isinstance(val, Exception):
                raise val
            return tuple(val)
        return ()


class TestDesktopDetectionAndBackend(unittest.TestCase):
    def test_detects_gnome_kde_cosmic_and_generic(self) -> None:
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "GNOME"}), DesktopEnv.GNOME)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "ubuntu:GNOME"}), DesktopEnv.GNOME)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "KDE"}), DesktopEnv.KDE)
        self.assertEqual(detect_desktop_env({"XDG_SESSION_DESKTOP": "plasmawayland"}), DesktopEnv.KDE)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": "COSMIC"}), DesktopEnv.COSMIC)
        self.assertEqual(detect_desktop_env({"XDG_CURRENT_DESKTOP": ""}), DesktopEnv.GENERIC)

    def test_chooses_native_backend_per_de(self) -> None:
        self.assertEqual(
            choose_ui_backend(DesktopEnv.GNOME, "auto", has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.ADWAITA,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.KDE, "auto", has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.QT6,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.KDE, "auto", has_adwaita=False, has_gtk4=True, has_qt6=False),
            UiBackend.GTK4,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.COSMIC, "auto", has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.GTK4,
        )
        self.assertEqual(
            choose_ui_backend(DesktopEnv.COSMIC, "qt6", has_adwaita=True, has_gtk4=True, has_qt6=True),
            UiBackend.QT6,
        )
        self.assertTrue(should_use_csd(DesktopEnv.GNOME, UiBackend.ADWAITA))
        self.assertFalse(should_use_csd(DesktopEnv.KDE, UiBackend.QT6))
        self.assertFalse(should_use_csd(DesktopEnv.COSMIC, UiBackend.GTK4))

    def test_raises_when_no_toolkit_available(self) -> None:
        with self.assertRaises(RuntimeError):
            choose_ui_backend(DesktopEnv.GNOME, "auto", has_adwaita=False, has_gtk4=False, has_qt6=False)


class TestLocalization50Languages(unittest.TestCase):
    def test_all_50_locales_load_with_full_parity(self) -> None:
        self.assertEqual(len(LOCALE_CODES), 50)
        self.assertTrue(LOCALES_DIR.is_dir(), f"Expected repo locales dir at {LOCALES_DIR}")

        en_i18n = I18n(locale="en", locales_dir=LOCALES_DIR)
        en_keys = set(json.loads((LOCALES_DIR / "en.json").read_text(encoding="utf-8")).keys())
        self.assertGreater(len(en_keys), 70)

        for code in LOCALE_CODES:
            cat = I18n(locale=code, locales_dir=LOCALES_DIR)
            self.assertEqual(cat.locale, code)
            raw = json.loads((LOCALES_DIR / f"{code}.json").read_text(encoding="utf-8"))
            self.assertEqual(set(raw.keys()), en_keys, f"Key mismatch in locales/{code}.json")
            # Every UI key used by the manager resolves to a non-empty string
            for key in (
                "manager.title",
                "manager.tab.apps",
                "manager.tab.permissions",
                "manager.protected_system_app_tooltip",
                "perm.checklist_title",
                "perm.btn.restart_helper",
                "perm.restart_confirm_title",
                "perm.restart_confirm_msg",
            ):
                val = cat.tr(key)
                self.assertTrue(val.strip(), f"{code}:{key} resolved empty")
                self.assertNotEqual(val, key, f"{code}:{key} fell through to raw key")

        # Spot-check real non-Latin translations + RTL flag
        self.assertEqual(I18n(locale="de", locales_dir=LOCALES_DIR).tr("manager.tab.apps"), "Apps")
        self.assertNotEqual(
            I18n(locale="ja", locales_dir=LOCALES_DIR).tr("manager.title"),
            en_i18n.tr("manager.title"),
        )
        self.assertTrue(I18n(locale="ar", locales_dir=LOCALES_DIR).is_rtl)
        self.assertTrue(I18n(locale="he", locales_dir=LOCALES_DIR).is_rtl)
        self.assertFalse(I18n(locale="en", locales_dir=LOCALES_DIR).is_rtl)

    def test_locale_normalization_and_env_precedence(self) -> None:
        self.assertEqual(normalize_locale("de_DE.UTF-8"), "de")
        self.assertEqual(normalize_locale("de_AT@euro"), "de")
        self.assertEqual(normalize_locale("zh_TW.UTF-8"), "zh-Hant")
        self.assertEqual(normalize_locale("zh_HK.UTF-8"), "zh-Hant")
        self.assertEqual(normalize_locale("zh_CN.UTF-8"), "zh-Hans")
        self.assertEqual(normalize_locale("pt_BR.UTF-8"), "pt-BR")
        self.assertEqual(normalize_locale("pt_PT.UTF-8"), "pt")
        self.assertEqual(normalize_locale("no_NO.UTF-8"), "nb")
        self.assertEqual(normalize_locale("tl_PH.UTF-8"), "fil")
        self.assertEqual(normalize_locale("C"), "en")
        self.assertEqual(normalize_locale("POSIX"), "en")

        self.assertEqual(detect_locale_from_env({"LC_ALL": "fr_CA.UTF-8", "LANG": "de_DE.UTF-8"}), "fr")
        self.assertEqual(detect_locale_from_env({"WC_LANG": "ja", "LC_ALL": "de_DE.UTF-8"}), "ja")
        self.assertEqual(detect_locale_from_env({"LANGUAGE": "xx_YY:ko_KR:en"}), "ko")
        self.assertEqual(detect_locale_from_env({}), "en")

    def test_single_pass_template_formatting_and_fallback(self) -> None:
        self.assertEqual(
            format_template("Hello {a} and {b}", {"a": "{b}", "b": "world"}),
            "Hello {b} and world",
        )
        missing_dir_i18n = I18n(locale="fr", locales_dir=Path("/nonexistent/waycompose/locales"))
        self.assertIn("window manager", protected_tooltip_text(missing_dir_i18n).lower())
        self.assertEqual(permission_display_name("touch_id", missing_dir_i18n), "Touch ID")
        self.assertIn("biometric", permission_description("touch_id", missing_dir_i18n).lower())


class TestModelsSortingAndProtection(unittest.TestCase):
    def test_waycompose_self_protection(self) -> None:
        self.assertTrue(is_protected_system_app("org.waycompose", "Something"))
        self.assertTrue(is_protected_system_app("org.waycompose.hardware-helper", "Helper"))
        self.assertTrue(is_protected_system_app("ORG.WAYCOMPOSE.HL-APP.GNOME", "GNOME"))
        self.assertTrue(is_protected_system_app("", "Waycompose"))
        self.assertTrue(is_protected_system_app("", "Waycompose.app"))
        self.assertTrue(is_protected_system_app("", "WaycomposeHardwareHelper"))
        self.assertTrue(is_protected_system_app("", "wc-hl-face"))
        self.assertTrue(is_protected_system_app("", "sv-guest"))
        self.assertTrue(is_protected_system_app("", "wc-macos-window-bridge"))
        self.assertTrue(is_protected_system_app("", "wc-macos-hw-dbus"))
        self.assertTrue(is_protected_system_app("", "wc-hl-manager"))
        self.assertTrue(is_protected_system_app("", "wc-broker"))
        self.assertFalse(is_protected_system_app("", "wc-webkit-browser"))

        self.assertFalse(is_protected_system_app("com.apple.Safari", "Safari"))
        self.assertFalse(is_protected_system_app("com.apple.finder", "Finder"))
        self.assertFalse(is_protected_system_app("org.mozilla.firefox", "Firefox"))

    def test_json_parsing_apps_permissions_and_menus(self) -> None:
        apps_raw = json.dumps([
            {
                "pid": 420,
                "bundle_id": "com.apple.Safari",
                "name": "Safari",
                "active": True,
                "hidden": False,
                "window_count": 3,
                "phys_footprint_bytes": 512 * 1024 * 1024,
                "resident_bytes": 600 * 1024 * 1024,
                "compressed_swap_bytes": 64 * 1024 * 1024,
                "cpu_time_ns": 1_500_000_000,
                "close_policy": "KeepInBackground",
            },
            {
                "pid": 100,
                "bundle_id": "org.waycompose.hardware-helper",
                "name": "WaycomposeHardwareHelper",
                "active": False,
                "hidden": False,
                "window_count": 0,
                "phys_footprint_bytes": 40 * 1024 * 1024,
                "resident_bytes": 45 * 1024 * 1024,
                "compressed_swap_bytes": 0,
                "cpu_time_ns": 200_000_000,
            },
        ])
        apps = parse_running_apps_json(apps_raw)
        self.assertEqual(len(apps), 2)
        self.assertFalse(apps[0].is_protected)
        self.assertEqual(apps[0].close_policy, ClosePolicy.KEEP_IN_BACKGROUND)
        self.assertEqual(apps[0].status_mode_key, "manager.status.active")
        self.assertTrue(apps[1].is_protected)
        self.assertEqual(apps[1].status_mode_key, "manager.status.background")

        perms_raw = json.dumps({
            "accessibility": "granted",
            "screen_recording": "denied",
            "location": "authorized_always",
            "bluetooth": "unknown",
            "camera": "not_determined",
            "helper_app_path": "/Applications/WaycomposeHardwareHelper.app",
        })
        perms = parse_permissions_json(perms_raw)
        self.assertEqual(perms.accessibility, PermissionState.GRANTED)
        self.assertEqual(perms.screen_recording, PermissionState.DENIED)
        self.assertEqual(perms.location, PermissionState.GRANTED)
        self.assertEqual(perms.missing_permissions(), ["screen_recording", "camera", "bluetooth"])
        self.assertFalse(perms.is_all_granted())

        perms_with_touch = parse_permissions_json(json.dumps({
            "accessibility": "granted",
            "screen_recording": "granted",
            "camera": "granted",
            "bluetooth": "granted",
            "location": "granted",
            "touch_id": "granted",
        }))
        self.assertTrue(perms_with_touch.is_all_granted())
        self.assertEqual(perms_with_touch.state_for("touch_id"), PermissionState.GRANTED)

        menu_raw = json.dumps([
            {
                "id": 1,
                "path": [0],
                "label": "File",
                "enabled": True,
                "children": [
                    {"id": 2, "path": [0, 0], "label": "New Window", "shortcut": "Cmd+N", "enabled": True},
                    {"id": 3, "path": [0, 1], "label": "", "is_separator": True},
                ],
            }
        ])
        menus = parse_menu_nodes_json(menu_raw)
        self.assertEqual(len(menus), 1)
        self.assertEqual(menus[0].children[0].path, (0, 0))
        self.assertTrue(menus[0].children[1].is_separator)

    def test_sorting_all_columns_and_toggling(self) -> None:
        apps = [
            RunningApp(pid=200, bundle_id="b", name="Notes", window_count=0, phys_footprint_bytes=100, compressed_swap_bytes=50, close_policy=ClosePolicy.QUIT_ON_LAST_WINDOW),
            RunningApp(pid=50, bundle_id="a", name="Safari", active=True, window_count=4, phys_footprint_bytes=500, compressed_swap_bytes=10, close_policy=ClosePolicy.ASK),
            RunningApp(pid=150, bundle_id="c", name="Calendar", window_count=1, phys_footprint_bytes=250, compressed_swap_bytes=90, close_policy=ClosePolicy.KEEP_IN_BACKGROUND),
        ]
        cpu_map = {200: 1.5, 50: 42.0, 150: 12.0}

        st = SortState(SortColumn.RAM, SortDirection.DESC)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Safari", "Calendar", "Notes"])
        st.toggle(SortColumn.RAM)
        self.assertEqual(st.direction, SortDirection.ASC)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Notes", "Calendar", "Safari"])

        st.toggle(SortColumn.NAME)
        self.assertEqual(st.direction, SortDirection.ASC)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Calendar", "Notes", "Safari"])

        st.toggle(SortColumn.PID)
        self.assertEqual([a.pid for a in sort_apps(apps, st, cpu_map)], [50, 150, 200])

        st.toggle(SortColumn.WINDOWS)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Safari", "Calendar", "Notes"])

        st.toggle(SortColumn.STATUS)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Safari", "Calendar", "Notes"])

        st.toggle(SortColumn.CPU)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Safari", "Calendar", "Notes"])

        st.toggle(SortColumn.SWAP)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Calendar", "Notes", "Safari"])

        st.toggle(SortColumn.POLICY)
        self.assertEqual([a.name for a in sort_apps(apps, st, cpu_map)], ["Safari", "Calendar", "Notes"])

    def test_cpu_tracker_and_formatting(self) -> None:
        tracker = CpuTracker()
        a1 = RunningApp(pid=10, bundle_id="com.apple.Safari", name="Safari", cpu_time_ns=1_000_000_000)
        tracker.update([a1], 10.0)
        self.assertAlmostEqual(tracker.cpu_percent(10), 0.0)

        a2 = RunningApp(pid=10, bundle_id="com.apple.Safari", name="Safari", cpu_time_ns=1_500_000_000)
        tracker.update([a2], 12.0)
        # 0.5s CPU over 2.0s wall = 25.0%
        self.assertAlmostEqual(tracker.cpu_percent(10), 25.0, places=1)

        # Capped at 999.9%
        a3 = RunningApp(pid=10, bundle_id="com.apple.Safari", name="Safari", cpu_time_ns=50_000_000_000)
        tracker.update([a3], 12.5)
        self.assertAlmostEqual(tracker.cpu_percent(10), 999.9, places=1)

        self.assertEqual(format_bytes_human(512), "512 B")
        self.assertEqual(format_bytes_human(2048), "2 KiB")
        self.assertEqual(format_bytes_human(15 * 1024 * 1024), "15 MiB")
        self.assertEqual(format_bytes_human(2 * 1024 * 1024 * 1024), "2.0 GiB")

        i18n = I18n(locale="en", locales_dir=LOCALES_DIR)
        self.assertEqual(format_window_badge(0, i18n), "0 windows (background)")
        self.assertEqual(format_window_badge(1, i18n), "1 window")
        self.assertEqual(format_window_badge(3, i18n), "3 windows")
        self.assertEqual(permission_badge_text(PermissionState.GRANTED, i18n), "Granted")
        self.assertEqual(permission_badge_text(PermissionState.DENIED, i18n), "Missing")
        l1, l2 = format_hover_stats(a2, 25.0, i18n)
        self.assertIn("25.0%", l1)
        self.assertIn("com.apple.Safari", l2)
        fl1, fl2 = format_footer_summary([a2], i18n)
        self.assertIn("Total footprint", fl1)
        self.assertIn("1 running", fl2)
        self.assertIn("1 running", format_header_summary([a2], i18n))

    def test_icon_discovery_blocks_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            d = Path(td)
            icon = d / "com.apple.Safari.png"
            icon.write_bytes(b"png")
            self.assertEqual(find_synced_app_icon("com.apple.Safari", [d]), icon)
            self.assertIsNone(find_synced_app_icon("../etc/passwd", [d]))


class TestDbusEncodingAndClient(unittest.TestCase):
    def test_dbus_call_specs_match_bridge_signatures(self) -> None:
        specs = [
            (spec_get_permissions_status(), "GetPermissionsStatus", "", (), "s"),
            (spec_open_permission_settings("accessibility"), "OpenPermissionSettings", "s", ("accessibility",), ""),
            (spec_restart_hardware_helper(), "RestartHardwareHelper", "", (), ""),
            (spec_get_macos_decorations(), "GetMacosDecorations", "", (), "b"),
            (spec_set_macos_decorations("off"), "SetMacosDecorations", "s", ("off",), "b"),
            (spec_quit_app(123, False), "QuitApp", "ib", (123, False), ""),
            (spec_quit_app(123, True), "ForceQuitApp", "ib", (123, True), ""),
            (spec_get_app_menu(123), "GetAppMenu", "u", (123,), "s"),
            (spec_press_menu_item(123, [0, 2]), "PressMenuItem", "uau", (123, [0, 2]), ""),
            (spec_list_running_apps(), "ListRunningApps", "", (), "s"),
            (spec_activate_app(123), "ActivateApp", "i", (123,), ""),
            (spec_reopen_app("com.apple.Safari"), "ReopenApp", "s", ("com.apple.Safari",), ""),
            (spec_cycle_close_policy("com.apple.Safari"), "CycleClosePolicy", "s", ("com.apple.Safari",), "s"),
            (spec_get_sole_wm_mode(), "GetSoleWmMode", "", (), "b"),
            (spec_set_sole_wm_mode(True), "SetSoleWmMode", "b", (True,), "b"),
        ]
        for spec, method, sig, args, reply_sig in specs:
            self.assertEqual(spec.service, DBUS_SERVICE)
            self.assertEqual(spec.path, DBUS_PATH)
            self.assertEqual(spec.interface, DBUS_INTERFACE)
            self.assertEqual(spec.method, method)
            self.assertEqual(spec.signature, sig)
            self.assertEqual(spec.args, args)
            self.assertEqual(spec.reply_signature, reply_sig)

        with self.assertRaises(ValueError):
            spec_open_permission_settings("not_a_real_permission")
        with self.assertRaises(ValueError):
            spec_set_macos_decorations("invalid")
        with self.assertRaises(ValueError):
            spec_quit_app(0)

    def test_client_enforces_waycompose_self_protection(self) -> None:
        mock = MockDbusTransport()
        i18n = I18n(locale="en", locales_dir=LOCALES_DIR)
        client = BridgeClient(mock, i18n=i18n, probe_fprintd=False)

        protected = RunningApp(pid=42, bundle_id="org.waycompose.hardware-helper", name="WaycomposeHardwareHelper")
        with self.assertRaises(ProtectedSystemAppError) as ctx:
            client.quit_app(protected, force=False)
        self.assertEqual(str(ctx.exception), protected_tooltip_text(i18n))
        with self.assertRaises(ProtectedSystemAppError):
            client.quit_app(protected, force=True)
        for infra_name in (
            "sv-hostd",
            "sv-gpu-server",
            "wc-net-broker",
            "wc-touchid-keyring",
            "wc-tray-host",
            "wc-proxy",
            "wc-server",
            "wc-arena-host",
            "wc-dsl-launch",
            "wc-macos-session-services",
            "wc-hl-container-runner",
        ):
            infra = RunningApp(pid=43, bundle_id="", name=infra_name)
            self.assertTrue(infra.is_protected, f"{infra_name} must be protected")
            with self.assertRaises(ProtectedSystemAppError):
                client.quit_app(infra, force=True)
        # Must NEVER send any D-Bus call for protected processes!
        self.assertEqual(mock.calls, [])

        normal = RunningApp(pid=99, bundle_id="com.apple.TextEdit", name="TextEdit")
        client.quit_app(normal, force=False)
        client.quit_app(normal, force=True)
        self.assertEqual([c[0].method for c in mock.calls], ["QuitApp", "ForceQuitApp"])

    def test_client_fprintd_touch_id_probe_and_unix_ipc_fallback(self) -> None:
        mock = MockDbusTransport({
            "GetPermissionsStatus": (json.dumps({
                "accessibility": "granted",
                "screen_recording": "granted",
                "camera": "granted",
                "bluetooth": "granted",
                "location": "granted",
            }),),
            "net.reactivated.Fprint.Manager.GetDevices": (["/net/reactivated/Fprint/Device/0"],),
            "GetSoleWmMode": BridgeError("UnknownMethod"),
        })
        with tempfile.TemporaryDirectory() as td:
            sock_path = Path(td) / "bridge.sock"
            srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            srv.bind(str(sock_path))
            srv.listen(2)

            def serve_once() -> None:
                conn, _ = srv.accept()
                with conn:
                    data = conn.recv(4096).decode("utf-8")
                    req = json.loads(data.strip())
                    if req.get("cmd") == "get_sole_wm_mode":
                        conn.sendall(b'{"ok":true,"sole_wm_mode":true}\n')
                srv.close()

            t = threading.Thread(target=serve_once, daemon=True)
            t.start()

            client = BridgeClient(mock, bridge_socket=sock_path, probe_fprintd=True)
            perms = client.get_permissions_status()
            self.assertEqual(perms.touch_id, PermissionState.GRANTED)
            self.assertTrue(perms.touch_id_reported)
            self.assertTrue(client.get_sole_wm_mode())
            t.join(timeout=2.0)


class TestCliArgs(unittest.TestCase):
    def test_cli_flags(self) -> None:
        cfg_default = parse_cli_args([])
        self.assertEqual(cfg_default.initial_tab, ManagerTab.APPS)
        self.assertIsNone(cfg_default.open_setting)
        self.assertEqual(cfg_default.backend, "auto")
        self.assertEqual(cfg_default.poll_interval_ms, 2000)

        cfg_perms = parse_cli_args(["--tab", "permissions", "--backend", "gtk4", "--poll-interval-ms", "1500"])
        self.assertEqual(cfg_perms.initial_tab, ManagerTab.PERMISSIONS)
        self.assertEqual(cfg_perms.backend, "gtk4")
        self.assertEqual(cfg_perms.poll_interval_ms, 1500)

        # `--open-setting` automatically opens on Permissions tab unless `--tab` explicitly given
        cfg_open = parse_cli_args(["--open-setting", "screen_recording"])
        self.assertEqual(cfg_open.initial_tab, ManagerTab.PERMISSIONS)
        self.assertEqual(cfg_open.open_setting, "screen_recording")

        cfg_explicit_apps = parse_cli_args(["--tab", "apps", "--open-setting", "camera"])
        self.assertEqual(cfg_explicit_apps.initial_tab, ManagerTab.APPS)
        self.assertEqual(cfg_explicit_apps.open_setting, "camera")

        self.assertEqual(len(CHECKLIST_PERMISSIONS), 6)

    def test_portal_app_id_matches_desktop_filename(self) -> None:
        from core import APP_ID

        self.assertEqual(APP_ID, "waycompose-macos-apps-manager")
        gtk_src = (HERE / "ui_gtk.py").read_text(encoding="utf-8")
        self.assertIn("GLib.set_prgname(APP_ID)", gtk_src)
        self.assertIn("Gio.Application.id_is_valid(APP_ID)", gtk_src)
        qt_src = (HERE / "ui_qt.py").read_text(encoding="utf-8")
        self.assertIn("app.setDesktopFileName(APP_ID)", qt_src)


if __name__ == "__main__":
    unittest.main()
