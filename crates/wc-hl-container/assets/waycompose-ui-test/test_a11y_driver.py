#!/usr/bin/env python3
"""Unit tests for pure-Python D-Bus wire client, AT-SPI2 driver, and suite."""

from __future__ import annotations

import json
import os
import socket
import stat
import struct
import tempfile
import threading
import time
import unittest
from typing import Any, Callable, Dict, List, Optional, Tuple

import sys

TEST_DIR = os.path.dirname(os.path.abspath(__file__))
if TEST_DIR not in sys.path:
    sys.path.insert(0, TEST_DIR)

from a11y_driver import (
    A11Y_BUS_IFACE,
    A11Y_BUS_NAME,
    A11Y_BUS_PATH,
    A11Y_STATUS_IFACE,
    ATSPI_ACCESSIBLE_IFACE,
    ATSPI_ACTION_IFACE,
    ATSPI_COMPONENT_IFACE,
    ATSPI_REGISTRY_BUS,
    ATSPI_ROOT_PATH,
    ATSPI_TEXT_IFACE,
    BTN_LEFT,
    COORD_TYPE_SCREEN,
    COORD_TYPE_WINDOW,
    AtspiClient,
    DBUS_BUS_IFACE,
    DBUS_PROPS_IFACE,
    DbusMessage,
    DbusReader,
    DbusVariant,
    DbusWriter,
    EVDEV_INJECT_ABS_MOTION,
    EVDEV_INJECT_BUTTON,
    EVDEV_INJECT_KEY,
    EvdevInjector,
    KEY_ESC,
    KEY_LEFTMETA,
    KEY_S,
    MSG_TYPE_ERROR,
    MSG_TYPE_METHOD_CALL,
    MSG_TYPE_METHOD_RETURN,
    OP_EVDEV_INJECT,
    TraceRecorder,
    decode_atspi_states,
    decode_message,
    discover_manager_socket,
    write_failure_bundle,
    encode_message,
    parse_unix_bus_address,
    query_logical_screen_size,
    split_signature,
)
from suite import compute_launch_probe_delta_ms, run_launch_probe, run_startup_bench, run_ui_smoke


class MockDbusServer:
    """Minimal AF_UNIX D-Bus wire server supporting EXTERNAL SASL for tests."""

    def __init__(self, sock_path: str, handler: Callable[[DbusMessage], Tuple[str, Tuple[Any, ...]]]) -> None:
        self.sock_path = sock_path
        self.handler = handler
        self._stop = threading.Event()
        self._srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._srv.bind(sock_path)
        self._srv.listen(8)
        self._srv.settimeout(0.05)
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._conns: List[socket.socket] = []

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        for c in list(self._conns):
            try:
                c.close()
            except OSError:
                pass
        try:
            self._srv.close()
        except OSError:
            pass
        self._thread.join(timeout=2.0)

    def _serve_loop(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            self._conns.append(conn)
            threading.Thread(target=self._handle_client, args=(conn,), daemon=True).start()

    def _handle_client(self, conn: socket.socket) -> None:
        conn.settimeout(0.5)
        buf = bytearray()
        serial = 1
        try:
            # SASL handshake
            while b"\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            idx = buf.find(b"\r\n")
            auth_line = bytes(buf[:idx])
            del buf[: idx + 2]
            if not auth_line.startswith(b"\x00AUTH EXTERNAL"):
                conn.sendall(b"REJECTED EXTERNAL\r\n")
                return
            conn.sendall(b"OK 0123456789abcdef0123456789abcdef\r\n")
            while b"\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf.extend(chunk)
            idx = buf.find(b"\r\n")
            del buf[: idx + 2]

            while not self._stop.is_set():
                while len(buf) < 16:
                    try:
                        chunk = conn.recv(4096)
                    except socket.timeout:
                        if self._stop.is_set():
                            return
                        continue
                    if not chunk:
                        return
                    buf.extend(chunk)
                endian = chr(buf[0])
                prefix = "<" if endian == "l" else ">"
                body_len = struct.unpack(prefix + "I", buf[4:8])[0]
                fields_len = struct.unpack(prefix + "I", buf[12:16])[0]
                hdr_total = 16 + fields_len
                pad = (8 - (hdr_total % 8)) % 8
                total = hdr_total + pad + body_len
                while len(buf) < total:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf.extend(chunk)
                frame = bytes(buf[:total])
                del buf[:total]
                msg = decode_message(frame)
                if msg.msg_type != MSG_TYPE_METHOD_CALL:
                    continue
                if msg.interface == DBUS_BUS_IFACE and msg.member == "Hello":
                    reply = encode_message(
                        MSG_TYPE_METHOD_RETURN,
                        serial,
                        reply_serial=msg.serial,
                        signature="s",
                        body_args=(":1.42",),
                    )
                    serial += 1
                    conn.sendall(reply)
                    continue
                try:
                    result = self.handler(msg)
                    if result is None:
                        continue
                    sig, body = result
                    reply = encode_message(
                        MSG_TYPE_METHOD_RETURN,
                        serial,
                        reply_serial=msg.serial,
                        signature=sig,
                        body_args=body,
                    )
                except KeyError as exc:
                    reply = encode_message(
                        MSG_TYPE_ERROR,
                        serial,
                        reply_serial=msg.serial,
                        error_name="org.freedesktop.DBus.Error.UnknownObject",
                        signature="s",
                        body_args=(str(exc),),
                    )
                serial += 1
                conn.sendall(reply)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


class TestDbusWireProtocol(unittest.TestCase):
    def test_split_signature_and_complex_roundtrip_both_endians(self) -> None:
        self.assertEqual(split_signature("a(so)a{sv}(iiii)yb"), ["a(so)", "a{sv}", "(iiii)", "y", "b"])
        for endian in ("l", "B"):
            w = DbusWriter(endian=endian)
            payload = (
                [("org.a11y", "/root"), ("org.kde", "/panel")],
                {"IsEnabled": DbusVariant("b", True), "Count": DbusVariant("t", 1234567890123)},
                (0, 760, 1280, 40),
                0xAB,
                True,
                [],  # empty array of 8-byte aligned structs tests empty-array alignment!
                -42,
            )
            sig = "a(so)a{sv}(iiii)yba(tu)i"
            w.write_tuple(sig, payload)
            raw = w.finish()
            r = DbusReader(raw, endian=endian)
            decoded = r.read_tuple(sig)
            self.assertEqual(decoded[0], payload[0])
            self.assertEqual(decoded[1], {"IsEnabled": True, "Count": 1234567890123})
            self.assertEqual(decoded[2], (0, 760, 1280, 40))
            self.assertEqual(decoded[3], 0xAB)
            self.assertEqual(decoded[4], True)
            self.assertEqual(decoded[5], [])
            self.assertEqual(decoded[6], -42)

    def test_message_encode_decode_roundtrip(self) -> None:
        for endian in ("l", "B"):
            frame = encode_message(
                MSG_TYPE_METHOD_CALL,
                99,
                destination="org.a11y.Bus",
                path="/org/a11y/bus",
                interface="org.freedesktop.DBus.Properties",
                member="Set",
                signature="ssv",
                body_args=("org.a11y.Status", "IsEnabled", DbusVariant("b", True)),
                endian=endian,
            )
            msg = decode_message(frame)
            self.assertEqual(msg.endian, endian)
            self.assertEqual(msg.serial, 99)
            self.assertEqual(msg.destination, "org.a11y.Bus")
            self.assertEqual(msg.member, "Set")
            self.assertEqual(msg.body, ("org.a11y.Status", "IsEnabled", True))

    def test_parse_unix_bus_address(self) -> None:
        self.assertEqual(parse_unix_bus_address("unix:path=/tmp/foo%20bar/bus,guid=abc"), ("/tmp/foo bar/bus", False))
        self.assertEqual(parse_unix_bus_address("unix:abstract=/tmp/dbus-xyz"), ("/tmp/dbus-xyz", True))

    def test_decode_atspi_states(self) -> None:
        # SHOWING=25, VISIBLE=30, ENABLED=8, HAS_POPUP=42 (word 1 bit 10)
        w0 = (1 << 25) | (1 << 30) | (1 << 8)
        w1 = 1 << (42 - 32)
        states = decode_atspi_states([w0, w1])
        self.assertEqual(states, {"SHOWING", "VISIBLE", "ENABLED", "HAS_POPUP"})


class TestAtspiDriverAndSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.sess_sock = os.path.join(self.tmp.name, "session.sock")
        self.a11y_sock = os.path.join(self.tmp.name, "a11y.sock")
        self.status_props: Dict[str, bool] = {"IsEnabled": False, "ScreenReaderEnabled": False}
        self.wifi_popup_open = False
        self.launcher_triggered = False
        self.launcher_focused = False
        self.include_smoke_apps = True

        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        self.nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.plasma", "/app"): {
                "name": "plasmashell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1280, 800),
                "children": [(":1.plasma", "/panel")],
            },
            (":1.plasma", "/panel"): {
                "name": "Plasma Panel",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 756, 1280, 44),
                "children": [(":1.plasma", "/launcher"), (":1.plasma", "/wifi")],
            },
            (":1.plasma", "/launcher"): {
                "name": "Application Launcher",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (4, 758, 40, 40),
                "actions": [("click", "Open Application Launcher", "")],
                "require_focus_for_action": True,
                "children": [],
            },
            (":1.plasma", "/wifi"): {
                "name": "Networks",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (1180, 758, 32, 40),
                "actions": [("click", "Open Networks Popup", "")],
                "children": [],
            },
            (":1.plasma", "/wifi_popup"): {
                "name": "Wi-Fi Networks: HomeNet-5G",
                "role_id": 30,
                "role_name": "list",
                "states": [showing_word, 0],
                "extents": (920, 320, 340, 420),
                "text": "HomeNet-5G Connected",
                "children": [],
            },
            (":1.apps", "/app"): {
                "name": "macOS Apps Manager",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (100, 100, 640, 480),
                "children": [],
            },
            (":1.hw", "/app"): {
                "name": "macOS Hardware Settings",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (120, 120, 640, 480),
                "children": [],
            },
            (":1.term", "/app"): {
                "name": "konsole",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (140, 140, 720, 460),
                "children": [],
            },
        }

        def session_handler(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={self.a11y_sock}",)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Set":
                iface, prop, val = msg.body
                if iface == A11Y_STATUS_IFACE:
                    self.status_props[prop] = bool(val)
                return "", ()
            raise KeyError(f"unexpected session call: {msg.interface}.{msg.member}")

        def a11y_handler(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                if msg.member == "GetChildren":
                    apps = [(":1.plasma", "/app")]
                    if self.include_smoke_apps:
                        apps.extend([(":1.apps", "/app"), (":1.hw", "/app"), (":1.term", "/app")])
                    return "a(so)", (apps,)
            node = self.nodes.get((msg.destination or "", msg.path or ""))
            if node is None:
                raise KeyError(f"unknown node {msg.destination} {msg.path}")

            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                _iface, prop = msg.body
                if prop == "Name":
                    return "v", (DbusVariant("s", node["name"]),)
                if prop == "Description":
                    return "v", (DbusVariant("s", node.get("description", "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    children = list(node.get("children", []))
                    if msg.path == "/app" and msg.destination == ":1.plasma" and self.wifi_popup_open:
                        children.append((":1.plasma", "/wifi_popup"))
                    return "a(so)", (children,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE]
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    if "text" in node:
                        ifaces.append(ATSPI_TEXT_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    return "(iiii)", (node["extents"],)
                if msg.member == "GrabFocus":
                    if msg.path == "/launcher":
                        self.launcher_focused = True
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/launcher":
                        if node.get("require_focus_for_action") and not self.launcher_focused:
                            return "b", (False,)
                        self.launcher_triggered = True
                        return "b", (True,)
                    if msg.path == "/wifi":
                        self.wifi_popup_open = True
                        return "b", (True,)
                    return "b", (True,)
            if msg.interface == ATSPI_TEXT_IFACE and msg.member == "GetText":
                return "s", (node.get("text", ""),)
            raise KeyError(f"unhandled {msg.interface}.{msg.member} on {msg.path}")

        self.sess_srv = MockDbusServer(self.sess_sock, session_handler)
        self.a11y_srv = MockDbusServer(self.a11y_sock, a11y_handler)
        self.sess_srv.start()
        self.a11y_srv.start()

    def tearDown(self) -> None:
        self.sess_srv.stop()
        self.a11y_srv.stop()
        self.tmp.cleanup()

    def _make_probe_script(self) -> str:
        probe_path = os.path.join(self.tmp.name, "waycompose-launch-probe")
        with open(probe_path, "w", encoding="utf-8") as f:
            f.write(
                f"#!{sys.executable} -S\n"
                "import json, os, sys, time\n"
                "out = os.environ.get('WC_LAUNCH_PROBE_OUT', '/tmp/wc-launch-probe.json')\n"
                "data = {\n"
                "    'clock_monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC),\n"
                "    'epoch_ms': int(time.time() * 1000),\n"
                "    'pid': os.getpid(),\n"
                "    'argv': sys.argv,\n"
                "}\n"
                "tmp = f'{out}.tmp.{os.getpid()}'\n"
                "with open(tmp, 'w', encoding='utf-8') as fp:\n"
                "    json.dump(data, fp)\n"
                "os.replace(tmp, out)\n"
            )
        os.chmod(probe_path, os.stat(probe_path).st_mode | stat.S_IEXEC)
        return probe_path

    def test_startup_bench_and_focus_recovery_and_no_failure_bundle_on_pass(self) -> None:
        probe_bin = self._make_probe_script()
        probe_out = os.path.join(self.tmp.name, "probe.json")
        report_dir = os.path.join(self.tmp.name, "fail-report")
        t0 = time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 125_000_000

        with AtspiClient(session_bus_address=f"unix:path={self.sess_sock}") as client:
            self.assertTrue(self.status_props["IsEnabled"])
            self.assertTrue(self.status_props["ScreenReaderEnabled"])
            scorecard = run_startup_bench(
                client,
                "kde",
                t0_mono_ns=t0,
                timeout=3.0,
                probe_bin=probe_bin,
                probe_out=probe_out,
                report_dir=report_dir,
                capture_screenshot=False,
            )

        self.assertTrue(scorecard["passed"], scorecard)
        self.assertTrue(self.launcher_focused, "DoAction should auto-recover via GrabFocus")
        self.assertTrue(self.launcher_triggered)
        self.assertTrue(scorecard["wifi_popup_visible"])
        self.assertIsNotNone(scorecard["panel_ready_ms"])
        self.assertGreaterEqual(scorecard["panel_ready_ms"], 120.0)
        self.assertEqual(scorecard["panel_extents"], [0, 756, 1280, 44])
        self.assertIsNotNone(scorecard["click_to_exec_ms"])
        self.assertGreaterEqual(scorecard["click_to_exec_ms"], 0.0)
        self.assertFalse(os.path.exists(report_dir), "failure bundle must NOT be written on pass")

    def test_ui_smoke_passes_and_writes_bundle_only_on_failure(self) -> None:
        report_pass = os.path.join(self.tmp.name, "smoke-pass")
        with AtspiClient(session_bus_address=f"unix:path={self.sess_sock}") as client:
            res_ok = run_ui_smoke(client, "kde", timeout=2.0, report_dir=report_pass, capture_screenshot=False)
        self.assertTrue(res_ok["passed"], res_ok)
        self.assertFalse(os.path.exists(report_pass))

        # Now hide the smoke apps and verify failure triggers bug-report bundle!
        self.include_smoke_apps = False
        self.wifi_popup_open = False
        report_fail = os.path.join(self.tmp.name, "smoke-fail")
        with AtspiClient(session_bus_address=f"unix:path={self.sess_sock}") as client:
            res_fail = run_ui_smoke(client, "kde", timeout=0.3, report_dir=report_fail, capture_screenshot=False)
        self.assertFalse(res_fail["passed"])
        self.assertIn("failure_bundle", res_fail)
        self.assertTrue(os.path.isfile(os.path.join(report_fail, "trace.json")))
        self.assertTrue(os.path.isfile(os.path.join(report_fail, "a11y_tree.json")))
        with open(os.path.join(report_fail, "trace.json"), "r", encoding="utf-8") as f:
            trace_doc = json.load(f)
        self.assertGreater(len(trace_doc["events"]), 0)
        with open(os.path.join(report_fail, "a11y_tree.json"), "r", encoding="utf-8") as f:
            tree_doc = json.load(f)
        self.assertGreater(len(tree_doc), 0)

    def test_launch_probe_delta_calculation(self) -> None:
        delta = compute_launch_probe_delta_ms(
            1_000_000_000,
            {"clock_monotonic_ns": 1_042_500_000, "epoch_ms": 1700000000000, "argv": ["/usr/bin/waycompose-launch-probe"]},
        )
        self.assertEqual(delta, 42.5)
        # Negative clock skew clamps cleanly to 0.0
        self.assertEqual(compute_launch_probe_delta_ms(2_000_000_000, {"clock_monotonic_ns": 1_900_000_000}), 0.0)

        probe_bin = self._make_probe_script()
        probe_out = os.path.join(self.tmp.name, "direct-probe.json")
        info = run_launch_probe(probe_bin=probe_bin, probe_out=probe_out, timeout=3.0)
        self.assertGreaterEqual(info["click_to_exec_ms"], 0.0)
        self.assertIn("--from-ui-test", info["argv"])

    def test_gnome_quick_settings_wifi_two_step_and_cosmic_and_stalled_peer_deadline(self) -> None:
        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)

        # 1. GNOME 50: System/Quick Settings -> Wi-Fi toggle -> Wi-Fi list
        gnome_sess = os.path.join(tmp.name, "gnome-sess.sock")
        gnome_a11y = os.path.join(tmp.name, "gnome-a11y.sock")
        qs_open = [False]
        wifi_expanded = [False]
        gnome_nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.gs", "/app"): {
                "name": "gnome-shell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [(":1.gs", "/panel"), (":1.gs", "/overview")],
            },
            (":1.gs", "/panel"): {
                "name": "Top Bar",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 32),
                "children": [(":1.gs", "/system")],
            },
            (":1.gs", "/overview"): {
                "name": "Overview",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [],
            },
            (":1.gs", "/system"): {
                "name": "System",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (1320, 0, 110, 32),
                "actions": [("click", "Open Quick Settings", "")],
                "children": [],
            },
            (":1.gs", "/qs"): {
                "name": "Quick Settings",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (1080, 36, 350, 320),
                "children": [(":1.gs", "/qs_wifi")],
            },
            (":1.gs", "/qs_wifi"): {
                "name": "Wi-Fi",
                "role_id": 62,
                "role_name": "toggle button",
                "states": [showing_word, 0],
                "extents": (1096, 56, 150, 44),
                "actions": [("click", "Expand Wi-Fi", "")],
                "children": [],
            },
            (":1.gs", "/wifi_list"): {
                "name": "HomeNet-5G",
                "role_id": 31,
                "role_name": "list item",
                "states": [showing_word, 0],
                "extents": (1096, 110, 310, 32),
                "children": [],
            },
        }

        def gnome_sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={gnome_a11y}",)
            return "", ()

        def gnome_a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.gs", "/app")],)
            node = gnome_nodes.get((msg.destination or "", msg.path or ""))
            if node is None:
                raise KeyError(msg.path)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    ch = list(node.get("children", []))
                    if msg.path == "/app" and qs_open[0]:
                        ch.append((":1.gs", "/qs"))
                    if msg.path == "/qs" and wifi_expanded[0]:
                        ch.append((":1.gs", "/wifi_list"))
                    return "a(so)", (ch,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE]
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    return "(iiii)", (node["extents"],)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/system":
                        qs_open[0] = True
                    elif msg.path == "/qs_wifi":
                        wifi_expanded[0] = True
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        gs_s = MockDbusServer(gnome_sess, gnome_sess_h)
        gs_a = MockDbusServer(gnome_a11y, gnome_a11y_h)
        gs_s.start()
        gs_a.start()
        self.addCleanup(gs_s.stop)
        self.addCleanup(gs_a.stop)

        probe_bin = self._make_probe_script()
        with AtspiClient(session_bus_address=f"unix:path={gnome_sess}", call_timeout=0.4) as client:
            res_gnome = run_startup_bench(
                client,
                "gnome",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 50_000_000,
                timeout=3.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "gnome-probe.json"),
                report_dir=os.path.join(tmp.name, "gnome-fail"),
                capture_screenshot=False,
            )
        self.assertTrue(res_gnome["passed"], res_gnome)
        self.assertTrue(qs_open[0])
        self.assertTrue(wifi_expanded[0])
        self.assertTrue(res_gnome["wifi_popup_visible"])

        # 2. COSMIC with one stalled peer + live cosmic-panel/network applet:
        #    stalled peer must be skipped after one tight call_timeout and COSMIC must pass!
        cosmic_sess = os.path.join(tmp.name, "cosmic-sess.sock")
        cosmic_a11y = os.path.join(tmp.name, "cosmic-a11y.sock")
        cosmic_net_open = [False]
        cosmic_nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.cpanel", "/app"): {
                "name": "cosmic-panel",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 32),
                "children": [(":1.cpanel", "/bar")],
            },
            (":1.cpanel", "/bar"): {
                "name": "COSMIC Panel",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 32),
                "children": [(":1.cpanel", "/launcher"), (":1.cpanel", "/net")],
            },
            (":1.cpanel", "/launcher"): {
                "name": "Applications",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (4, 2, 80, 28),
                "actions": [("click", "Open Launcher", "")],
                "children": [],
            },
            (":1.cpanel", "/net"): {
                "name": "Network",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (1360, 2, 32, 28),
                "actions": [("click", "Open Network Applet", "")],
                "children": [],
            },
            (":1.cpanel", "/net_popup"): {
                "name": "Wi-Fi Connections",
                "role_id": 30,
                "role_name": "list",
                "states": [showing_word, 0],
                "extents": (1100, 36, 320, 280),
                "children": [],
            },
        }

        def cosmic_sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={cosmic_a11y}",)
            return "", ()

        def cosmic_a11y_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.hung", "/app"), (":1.cpanel", "/app")],)
            if msg.destination == ":1.hung":
                # Simulate an unresponsive AT-SPI2 peer that never replies on the bus.
                return None
            node = cosmic_nodes.get((msg.destination or "", msg.path or ""))
            if node is None:
                raise KeyError(msg.path)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    ch = list(node.get("children", []))
                    if msg.path == "/app" and cosmic_net_open[0]:
                        ch.append((":1.cpanel", "/net_popup"))
                    return "a(so)", (ch,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE]
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    return "(iiii)", (node["extents"],)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/net":
                        cosmic_net_open[0] = True
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        cs_s = MockDbusServer(cosmic_sess, cosmic_sess_h)
        cs_a = MockDbusServer(cosmic_a11y, cosmic_a11y_h)
        cs_s.start()
        cs_a.start()
        self.addCleanup(cs_s.stop)
        self.addCleanup(cs_a.stop)

        t_start = time.monotonic()
        with AtspiClient(session_bus_address=f"unix:path={cosmic_sess}", timeout=2.0, call_timeout=0.15) as client:
            res_cosmic = run_startup_bench(
                client,
                "cosmic",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 40_000_000,
                timeout=3.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "cosmic-probe.json"),
                report_dir=os.path.join(tmp.name, "cosmic-fail"),
                capture_screenshot=False,
            )
        elapsed = time.monotonic() - t_start
        self.assertTrue(res_cosmic["passed"], res_cosmic)
        self.assertTrue(cosmic_net_open[0])
        self.assertLess(elapsed, 2.5, f"stalled peer caused unbounded delay: {elapsed:.2f}s")

    def test_gnome50_depth7_quick_settings_and_failure_diagnostics(self) -> None:
        """Verify depth-7 GNOME 50.4 System menu + depth-9 Wi-Fi toggle and failure bundle app diagnostics."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "g50-sess.sock")
        a11y_sock = os.path.join(tmp.name, "g50-a11y.sock")
        probe_bin = os.path.join(tmp.name, "launch-probe")
        with open(probe_bin, "w", encoding="utf-8") as f:
            f.write(
                f"#!{sys.executable}\n"
                "import json, os, sys, time\n"
                "out = os.environ['WC_LAUNCH_PROBE_OUT']\n"
                "with open(out, 'w') as fp:\n"
                "  json.dump({'clock_monotonic_ns': time.clock_gettime_ns(time.CLOCK_MONOTONIC), 'epoch_ms': 1, 'argv': sys.argv}, fp)\n"
            )
        os.chmod(probe_bin, 0o755)

        showing_word = (1 << 25) | (1 << 30)
        qs_open = [False]
        wifi_open = [False]
        # Mirror real GNOME 50.4 actor depth:
        # 0: gnome-shell -> 1: stage -> 2: uiGroup -> 3: panelBox -> 4: panel ->
        # 5: _rightBox -> 6: container -> 7: System (menu) -> 8: QuickSettings -> 9: Wi-Fi (toggle button)
        nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.gs", "/app"): {
                "name": "gnome-shell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [(":1.gs", "/stage")],
            },
            (":1.gs", "/stage"): {
                "name": "stage",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [(":1.gs", "/uigroup")],
            },
            (":1.gs", "/uigroup"): {
                "name": "uiGroup",
                "role_id": 21,
                "role_name": "filler",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [(":1.gs", "/overview"), (":1.gs", "/panelBox")],
            },
            (":1.gs", "/overview"): {
                "name": "Overview",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 900),
                "children": [],
            },
            (":1.gs", "/panelBox"): {
                "name": "panelBox",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 32),
                "children": [(":1.gs", "/panel")],
            },
            (":1.gs", "/panel"): {
                "name": "Top Bar",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (0, 0, 1440, 32),
                "children": [(":1.gs", "/leftBox"), (":1.gs", "/rightBox")],
            },
            (":1.gs", "/leftBox"): {
                "name": "_leftBox",
                "role_id": 21,
                "role_name": "filler",
                "states": [showing_word, 0],
                "extents": (0, 0, 120, 32),
                "children": [(":1.gs", "/activities")],
            },
            (":1.gs", "/activities"): {
                "name": "Activities",
                "role_id": 62,
                "role_name": "toggle button",
                "states": [showing_word, 0],
                "extents": (0, 0, 88, 32),
                "actions": [("click", "Toggle Overview", "")],
                "children": [],
            },
            (":1.gs", "/rightBox"): {
                "name": "_rightBox",
                "role_id": 21,
                "role_name": "filler",
                "states": [showing_word, 0],
                "extents": (1280, 0, 160, 32),
                "children": [(":1.gs", "/qsContainer")],
            },
            (":1.gs", "/qsContainer"): {
                "name": "container",
                "role_id": 21,
                "role_name": "filler",
                "states": [showing_word, 0],
                "extents": (1320, 0, 120, 32),
                "children": [(":1.gs", "/system")],
            },
            (":1.gs", "/system"): {
                "name": "System",
                "role_id": 32,
                "role_name": "menu",
                "states": [showing_word, 0],
                "extents": (1320, 0, 120, 32),
                "actions": [("click", "Open Quick Settings", "")],
                "children": [],
            },
            (":1.gs", "/qsMenu"): {
                "name": "Quick Settings",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (1080, 36, 340, 360),
                "children": [(":1.gs", "/wifiToggle")],
            },
            (":1.gs", "/wifiToggle"): {
                "name": "Wi-Fi",
                "role_id": 62,
                "role_name": "toggle button",
                "states": [showing_word, 0],
                "extents": (1096, 56, 148, 44),
                "actions": [("click", "Open Wi-Fi menu", "")],
                "children": [],
            },
            (":1.gs", "/wifiList"): {
                "name": "HomeNet-5G",
                "role_id": 34,
                "role_name": "menu item",
                "states": [showing_word, 0],
                "extents": (1096, 112, 300, 32),
                "children": [],
            },
        }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.gs", "/app")],)
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    ch = list(node.get("children", []))
                    if msg.path == "/system" and qs_open[0]:
                        ch.append((":1.gs", "/qsMenu"))
                    if msg.path == "/wifiToggle" and wifi_open[0]:
                        ch.append((":1.gs", "/wifiList"))
                    return "a(so)", (ch,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE]
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    return "(iiii)", (node["extents"],)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/system":
                        qs_open[0] = True
                    elif msg.path == "/wifiToggle":
                        wifi_open[0] = True
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", timeout=2.0) as client:
            res = run_startup_bench(
                client,
                "gnome",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 25_000_000,
                timeout=3.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "g50-probe.json"),
                report_dir=os.path.join(tmp.name, "g50-fail"),
                capture_screenshot=False,
            )
            self.assertTrue(res["passed"], res)
            self.assertEqual(res["launcher"]["name"], "Activities")
            self.assertTrue(res["launcher"]["triggered"])
            self.assertEqual(res["wifi_tray"]["name"], "System")
            self.assertTrue(res["wifi_tray"]["triggered"])
            self.assertTrue(res["wifi_popup_visible"])
            self.assertTrue(wifi_open[0])

            # Verify failure bundle always captures registered_apps + root_children + bus address.
            fail_dir = os.path.join(tmp.name, "diag-fail")
            bundle = write_failure_bundle(
                fail_dir,
                TraceRecorder(),
                client,
                "intentional diagnostic check",
                capture_screenshot=False,
            )
            self.assertEqual(bundle["a11y_bus_address"], f"unix:path={a11y_sock}")
            self.assertEqual(len(bundle["registered_apps"]), 1)
            self.assertEqual(bundle["registered_apps"][0]["name"], "gnome-shell")
            self.assertEqual(bundle["registered_apps"][0]["child_count"], 1)
            self.assertEqual(bundle["registered_apps"][0]["root_children"][0]["name"], "stage")
            with open(bundle["a11y_tree_json"], "r", encoding="utf-8") as fp:
                dumped = json.load(fp)
            self.assertEqual(dumped["a11y_bus_address"], f"unix:path={a11y_sock}")
            self.assertEqual(dumped["registered_apps"][0]["name"], "gnome-shell")
            self.assertTrue(len(dumped["tree"]) >= 1)

    def _start_mock_evdev_manager(
        self, sock_path: str, on_event: Callable[[Tuple[Any, ...]], None]
    ) -> Callable[[], None]:
        stop = threading.Event()
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(sock_path)
        srv.listen(4)
        srv.settimeout(0.05)

        def _serve() -> None:
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break

                def _handle(c: socket.socket) -> None:
                    c.settimeout(0.5)
                    try:
                        while not stop.is_set():
                            hdr = b""
                            while len(hdr) < 4:
                                try:
                                    chunk = c.recv(4 - len(hdr))
                                except socket.timeout:
                                    if stop.is_set():
                                        return
                                    continue
                                if not chunk:
                                    return
                                hdr += chunk
                            plen = struct.unpack("<I", hdr)[0]
                            body = b""
                            while len(body) < plen:
                                chunk = c.recv(plen - len(body))
                                if not chunk:
                                    return
                                body += chunk
                            op = struct.unpack_from("<H", body, 0)[0]
                            if op == OP_EVDEV_INJECT:
                                sub = body[2]
                                if sub == EVDEV_INJECT_KEY:
                                    code, pressed = struct.unpack_from("<HB", body, 3)
                                    on_event(("key", code, bool(pressed)))
                                elif sub == EVDEV_INJECT_ABS_MOTION:
                                    ax, ay = struct.unpack_from("<ii", body, 3)
                                    on_event(("abs", ax, ay))
                                elif sub == EVDEV_INJECT_BUTTON:
                                    code, pressed = struct.unpack_from("<HB", body, 3)
                                    on_event(("btn", code, bool(pressed)))
                                reply = struct.pack("<iI", 0, 0)
                            else:
                                reply = struct.pack("<iI", -38, 0)
                            c.sendall(struct.pack("<I", len(reply)) + reply)
                    except OSError:
                        pass
                    finally:
                        c.close()

                threading.Thread(target=_handle, args=(conn,), daemon=True).start()

        t = threading.Thread(target=_serve, daemon=True)
        t.start()

        def _shutdown() -> None:
            stop.set()
            try:
                srv.close()
            except OSError:
                pass
            t.join(timeout=2.0)

        return _shutdown

    def test_gnome50_actionless_buttons_trigger_via_evdev_click_and_mutter_display_config(self) -> None:
        """Real GNOME 50.4 StButton / PanelMenu.Button exposes actions=[] (no AtkAction);
        verify EvdevInjector clicks exact center coordinates mapped via Mutter.DisplayConfig."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "g50-act-sess.sock")
        a11y_sock = os.path.join(tmp.name, "g50-act-a11y.sock")
        mgr_sock = os.path.join(tmp.name, "mgr.sock")
        probe_bin = self._make_probe_script()

        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        qs_open = [False]
        wifi_open = [False]
        last_abs = [0, 0]
        events: List[Tuple[Any, ...]] = []

        def on_evdev(ev: Tuple[Any, ...]) -> None:
            events.append(ev)
            if ev[0] == "abs":
                last_abs[0], last_abs[1] = ev[1], ev[2]
            elif ev[0] == "btn" and ev[1] == BTN_LEFT and ev[2]:
                # Convert normalized 0..65535 back to 1536x960 logical stage coords
                lx = last_abs[0] * 1536.0 / 65535.0
                ly = last_abs[1] * 960.0 / 65535.0
                if 1404 <= lx <= 1536 and 0 <= ly <= 32:
                    qs_open[0] = True
                elif qs_open[0] and 1100 <= lx <= 1260 and 60 <= ly <= 110:
                    wifi_open[0] = True

        stop_mgr = self._start_mock_evdev_manager(mgr_sock, on_evdev)
        self.addCleanup(stop_mgr)

        # Mirror real Wave 79 GNOME 50.4 bounds at 2560x1600 / scale 5/3 = 1536x960
        nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.0", "/app"): {
                "name": "gnome-shell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1536, 960),
                "children": [(":1.0", "/stage")],
            },
            (":1.0", "/stage"): {
                "name": "Main stage",
                "role_id": 69,
                "role_name": "window",
                "states": [showing_word, 0],
                "extents": (0, 54, 88, 55),
                "children": [(":1.0", "/show_apps"), (":1.0", "/system")],
            },
            (":1.0", "/show_apps"): {
                "name": "Show Apps",
                "role_id": 62,
                "role_name": "toggle button",
                "states": [showing_word, 0],
                "extents": (930, 848, 76, 112),
                "actions": [],
                "children": [],
            },
            (":1.0", "/system"): {
                "name": "System",
                "role_id": 32,
                "role_name": "menu",
                "states": [showing_word, 0],
                "extents": (1404, 0, 132, 32),
                "actions": [],
                "children": [],
            },
            (":1.0", "/qs"): {
                "name": "Quick Settings",
                "role_id": 38,
                "role_name": "panel",
                "states": [showing_word, 0],
                "extents": (1080, 36, 440, 320),
                "actions": [],
                "children": [(":1.0", "/wifi_btn")],
            },
            (":1.0", "/wifi_btn"): {
                "name": "Wi-Fi",
                "role_id": 62,
                "role_name": "toggle button",
                "states": [showing_word, 0],
                "extents": (1100, 60, 160, 50),
                "actions": [],
                "children": [],
            },
            (":1.0", "/wifi_item"): {
                "name": "HomeNet-5G",
                "role_id": 34,
                "role_name": "menu item",
                "states": [showing_word, 0],
                "extents": (1100, 120, 300, 32),
                "actions": [],
                "children": [],
            },
        }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.interface == "org.gnome.Mutter.DisplayConfig" and msg.member == "GetCurrentState":
                # 2560x1600 at scale 5/3 -> 1536x960 logical stage
                monitors = [
                    (
                        ("eDP-1", "WCP", "Waycompose", "1"),
                        [("2560x1600@60", 2560, 1600, 60.0, 1.6666667, [1.0, 1.6666667, 2.0], {"is-current": DbusVariant("b", True)})],
                        {},
                    )
                ]
                logical_monitors = [
                    (0, 0, 2560.0 / 1536.0, 0, True, [("eDP-1", "WCP", "Waycompose", "1")], {})
                ]
                return "ua((ssss)a(siiddada{sv})a{sv})a(iiduba(ssss)a{sv})a{sv}", (1, monitors, logical_monitors, {})
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.0", "/app")],)
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    ch = list(node.get("children", []))
                    if msg.path == "/stage" and qs_open[0]:
                        ch.append((":1.0", "/qs"))
                    if msg.path == "/qs" and wifi_open[0]:
                        ch.append((":1.0", "/wifi_item"))
                    return "a(so)", (ch,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                return "(iiii)", (node["extents"],)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", timeout=2.0) as client, EvdevInjector(mgr_sock) as inj:
            self.assertEqual(query_logical_screen_size(client, "gnome"), (1536, 960))
            res = run_startup_bench(
                client,
                "gnome",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 20_000_000,
                timeout=4.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "g50-act-probe.json"),
                report_dir=os.path.join(tmp.name, "g50-act-fail"),
                capture_screenshot=False,
                injector=inj,
            )
        self.assertTrue(res["passed"], res)
        self.assertTrue(res["launcher"]["triggered"])
        self.assertEqual(res["launcher"]["trigger_method"], "evdev_click")
        self.assertTrue(res["wifi_tray"]["triggered"])
        self.assertEqual(res["wifi_tray"]["trigger_method"], "evdev_click")
        self.assertTrue(qs_open[0])
        self.assertTrue(wifi_open[0])
        self.assertTrue(res["wifi_popup_visible"])

    def test_kde_bfs_avoids_deadline_quarantine_on_large_tree(self) -> None:
        """Verify BFS lightweight search finds KDE panel immediately without walking 200+
        desktop decoys, and deadline expiry never falsely quarantines plasmashell."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "kde-bfs-sess.sock")
        a11y_sock = os.path.join(tmp.name, "kde-bfs-a11y.sock")
        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        decoys = [f"/decoy_{i}" for i in range(120)]
        rpc_count = [0]

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            rpc_count[0] += 1
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.5", "/org/a11y/atspi/accessible/root")],)
            if msg.interface == DBUS_BUS_IFACE and msg.member == "GetConnectionUnixProcessID":
                return "u", (25220,)
            p = msg.path or ""
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                prop = msg.body[1]
                if p == "/org/a11y/atspi/accessible/root":
                    return "v", (DbusVariant("s", "plasmashell" if prop == "Name" else ""),)
                if p == "/desktop":
                    return "v", (DbusVariant("s", "Desktop" if prop == "Name" else ""),)
                if p == "/panel":
                    return "v", (DbusVariant("s", "Plasma Panel" if prop == "Name" else ""),)
                return "v", (DbusVariant("s", "Decoy" if prop == "Name" else ""),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    if p == "/org/a11y/atspi/accessible/root":
                        return "a(so)", ([(":1.5", "/desktop"), (":1.5", "/panel")],)
                    if p == "/desktop":
                        return "a(so)", ([(":1.5", d) for d in decoys],)
                    return "a(so)", ([],)
                if msg.member == "GetRole":
                    if p == "/org/a11y/atspi/accessible/root":
                        return "u", (75,)
                    if p == "/panel":
                        return "u", (38,)
                    if p == "/desktop":
                        return "u", (21,)
                    return "u", (29,)
                if msg.member == "GetState":
                    return "au", ([showing_word, 0],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                if p == "/panel":
                    return "(iiii)", ((0, 756, 1280, 44),)
                return "(iiii)", ((0, 0, 0, 0),)
            raise KeyError(f"{msg.interface}.{msg.member} {p}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", timeout=2.0, call_timeout=0.5) as client:
            panel = client.wait_for_node(
                timeout=2.0,
                app_regex="plasmashell",
                role_regex="panel",
                required_states=("SHOWING",),
                nonzero_extents=True,
                max_depth=4,
                max_matches=1,
            )
            self.assertIsNotNone(panel)
            assert panel is not None
            self.assertEqual(panel.name, "Plasma Panel")
            # BFS finds /panel at depth 1 BEFORE expanding /desktop's 120 decoys!
            self.assertLess(rpc_count[0], 30, f"expected lightweight BFS (<30 RPCs), got {rpc_count[0]}")

            # Tight deadline expiry must NOT quarantine :1.5!
            client.find_nodes(app_regex="plasmashell", name_regex="DoesNotExist", deadline=time.monotonic() + 0.001)
            self.assertNotIn(":1.5", client._dead_peers)
            summary = client.summarize_registered_apps(deadline=time.monotonic() + 2.0)
            self.assertEqual(summary[0]["name"], "plasmashell")
            self.assertEqual(summary[0]["pid"], 25220)
            self.assertFalse(summary[0]["unresponsive"])

    def test_cosmic_accesskit_window_extents_fallback_and_shell_bench(self) -> None:
        """Verify AccessKit (-1,-1,-1,-1) screen extents fall back to COORD_TYPE_WINDOW and
        COSMIC startup-bench cleanly exercises .cosmic-launcher-wrapped + .cosmic-settings-wrapped."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "cosmic-ak-sess.sock")
        a11y_sock = os.path.join(tmp.name, "cosmic-ak-a11y.sock")
        mgr_sock = os.path.join(tmp.name, "cosmic-mgr.sock")
        probe_bin = self._make_probe_script()

        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        launcher_mapped = [False]
        keys_seen: List[int] = []

        def on_evdev(ev: Tuple[Any, ...]) -> None:
            if ev[0] == "key" and ev[2]:
                keys_seen.append(ev[1])
                if ev[1] == KEY_LEFTMETA:
                    launcher_mapped[0] = True

        stop_mgr = self._start_mock_evdev_manager(mgr_sock, on_evdev)
        self.addCleanup(stop_mgr)

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", (
                    [
                        (":1.0", "/app"),
                        (":1.1", "/app"),
                        (":1.2", "/app"),
                    ],
                )
            dst, p = msg.destination or "", msg.path or ""
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                prop = msg.body[1]
                names = {
                    (":1.0", "/app"): ".cosmic-app-library-wrapped",
                    (":1.0", "/frame"): "",
                    (":1.1", "/app"): ".cosmic-launcher-wrapped",
                    (":1.1", "/frame"): "",
                    (":1.1", "/search"): "Search",
                    (":1.2", "/app"): ".cosmic-settings-wrapped",
                    (":1.2", "/frame"): "Network & Wireless",
                }
                return "v", (DbusVariant("s", names.get((dst, p), "") if prop == "Name" else ""),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    if p == "/app":
                        return "a(so)", ([(dst, "/frame")],)
                    if (dst, p) == (":1.1", "/frame") and launcher_mapped[0]:
                        return "a(so)", ([(":1.1", "/search")],)
                    return "a(so)", ([],)
                if msg.member == "GetRole":
                    if p == "/app":
                        return "u", (75,)
                    if p == "/search":
                        return "u", (61,)
                    return "u", (23,)
                if msg.member == "GetState":
                    return "au", ([showing_word, 0],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                coord = msg.body[0]
                if coord == COORD_TYPE_SCREEN:
                    # Wayland AccessKit returns (-1, -1, -1, -1) for COORD_TYPE_SCREEN
                    return "(iiii)", ((-1, -1, -1, -1),)
                if coord == COORD_TYPE_WINDOW and (dst == ":1.1" and launcher_mapped[0]):
                    return "(iiii)", ((0, 0, 560, 420),)
                if coord == COORD_TYPE_WINDOW and dst == ":1.2":
                    return "(iiii)", ((0, 0, 900, 680),)
                return "(iiii)", ((-1, -1, -1, -1),)
            raise KeyError(f"{msg.interface}.{msg.member} {dst} {p}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", timeout=2.0) as client, EvdevInjector(mgr_sock) as inj:
            # Verify COORD_TYPE_WINDOW fallback on .cosmic-settings-wrapped
            self.assertEqual(client.get_extents(":1.2", "/frame"), (0, 0, 900, 680))
            res = run_startup_bench(
                client,
                "cosmic",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 15_000_000,
                timeout=4.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "cosmic-ak-probe.json"),
                report_dir=os.path.join(tmp.name, "cosmic-ak-fail"),
                capture_screenshot=False,
                injector=inj,
            )
        self.assertTrue(res["passed"], res)
        self.assertIn(KEY_LEFTMETA, keys_seen)
        self.assertTrue(launcher_mapped[0])
        self.assertTrue(res["launcher"]["found"])
        self.assertTrue(res["wifi_popup_visible"])

    def test_discover_manager_socket_falls_back_from_host_path_to_guest_bind_mount(self) -> None:
        """Host runners pass host HL_CONTAINER_SOCKET (/Users/...) which does not exist
        inside the guest chroot; verify discover_manager_socket locates the guest bind-mount."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        host_dir = os.path.join(tmp.name, "waycompose-host")
        rt_dir = os.path.join(tmp.name, "run-user-501")
        os.makedirs(host_dir)
        os.makedirs(rt_dir)

        gnome_sock = os.path.join(host_dir, "wc-hl-gnome.mgr.sock")
        cosmic_sock = os.path.join(host_dir, "wc-hl-cosmic.mgr.sock")
        kde_sock = os.path.join(rt_dir, "wc-hl-desktop.mgr.sock")
        srvs = []
        for path in (gnome_sock, cosmic_sock, kde_sock):
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.bind(path)
            s.listen(1)
            srvs.append(s)
            self.addCleanup(s.close)

        env = {"HL_CONTAINER_SOCKET": "/Users/nonexistent/Library/Caches/waycompose/gnome/wc-hl-gnome.mgr.sock"}
        self.assertEqual(
            discover_manager_socket("gnome", env=env, runtime_dir=rt_dir, host_dir=host_dir),
            gnome_sock,
        )
        self.assertEqual(
            discover_manager_socket("cosmic", env=env, runtime_dir=rt_dir, host_dir=host_dir),
            cosmic_sock,
        )
        self.assertEqual(
            discover_manager_socket("kde", env=env, runtime_dir=rt_dir, host_dir=host_dir),
            kde_sock,
        )

    def test_summarize_registered_apps_captures_pid_comm_and_does_not_truncate_on_stalled_peer(self) -> None:
        """Verify stalled peer (:1.5) reports pid+comm and does not truncate :1.6."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "sum-sess.sock")
        a11y_sock = os.path.join(tmp.name, "sum-a11y.sock")
        my_pid = os.getpid()
        status_seen: Dict[str, bool] = {}

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Set":
                _, prop, val = msg.body
                status_seen[prop] = bool(val)
                return "", ()
            return "", ()

        def a11y_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", (
                    [
                        (":1.5", "/org/a11y/atspi/accessible/root"),
                        (":1.6", "/org/a11y/atspi/accessible/root"),
                    ],
                )
            if msg.interface == DBUS_BUS_IFACE and msg.member == "GetConnectionUnixProcessID":
                return "u", (my_pid,)
            if msg.destination == ":1.5":
                return None  # simulate unresponsive peer
            if msg.destination == ":1.6":
                if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                    return "v", (DbusVariant("s", "kded6" if msg.body[1] == "Name" else ""),)
                if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                    if msg.member == "GetChildren":
                        return "a(so)", ([],)
                    if msg.member == "GetRole":
                        return "u", (75,)
                    if msg.member == "GetState":
                        return "au", ([0, 0],)
                    if msg.member == "GetInterfaces":
                        return "as", ([ATSPI_ACCESSIBLE_IFACE],)
            raise KeyError(f"{msg.destination} {msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_sock}",
            enable_screen_reader=False,
            timeout=2.0,
            call_timeout=0.5,
        ) as client:
            self.assertEqual(status_seen, {"ScreenReaderEnabled": False, "IsEnabled": True})
            summary = client.summarize_registered_apps(
                deadline=time.monotonic() + 2.0,
                per_app_timeout=0.15,
            )
        self.assertEqual(len(summary), 2, summary)
        self.assertEqual(summary[0]["bus_name"], ":1.5")
        self.assertEqual(summary[0]["pid"], my_pid)
        self.assertTrue(summary[0]["unresponsive"])
        self.assertTrue(summary[0].get("comm"))
        self.assertIsInstance(summary[0].get("diagnostics"), dict)
        self.assertIn("a11y_peer_ping", summary[0]["diagnostics"])
        self.assertIn("a11y_get_role", summary[0]["diagnostics"])
        self.assertIn("stat_ticks", summary[0]["diagnostics"])
        self.assertIsInstance(summary[0]["diagnostics"]["stat_ticks"].get("utime"), int)
        self.assertEqual(summary[1]["bus_name"], ":1.6")
        self.assertEqual(summary[1]["name"], "kded6")
        self.assertFalse(summary[1]["unresponsive"])

    def test_diagnose_unresponsive_plasmashell_collects_ownership_and_log_tail(self) -> None:
        """Verify _diagnose_unresponsive_peer collects KSplash/Notifications ownership and hl-plasmashell.log tail."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "ps-sess.sock")
        a11y_sock = os.path.join(tmp.name, "ps-a11y.sock")
        log_path = os.path.join(tmp.name, "hl-plasmashell.log")
        with open(log_path, "w", encoding="utf-8") as fp:
            fp.write("line1\nqt.qml: compiling DesktopView\n[icd] SLOW CALL: vkCreateGraphicsPipelines\n")

        def sess_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.destination == "org.kde.plasmashell" and msg.member == "Ping":
                return "", ()
            if msg.destination == "org.kde.plasmashell" and msg.member == "GetAll":
                return None
            if msg.interface == "org.freedesktop.DBus" and msg.member == "NameHasOwner":
                name = str(msg.body[0])
                return "b", (name == "org.kde.KSplash",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([],)
            if msg.member == "Ping":
                return "", ()
            return None

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        old_xdg = os.environ.get("XDG_RUNTIME_DIR")
        os.environ["XDG_RUNTIME_DIR"] = tmp.name
        try:
            with AtspiClient(
                session_bus_address=f"unix:path={sess_sock}",
                enable_screen_reader=False,
                timeout=2.0,
                call_timeout=0.1,
            ) as client:
                diag = client._diagnose_unresponsive_peer(
                    ":1.5",
                    "/org/a11y/atspi/accessible/root",
                    os.getpid(),
                    ".plasmashell-wr",
                    deadline=time.monotonic() + 2.0,
                )
        finally:
            if old_xdg is None:
                os.environ.pop("XDG_RUNTIME_DIR", None)
            else:
                os.environ["XDG_RUNTIME_DIR"] = old_xdg

        self.assertEqual(diag.get("a11y_peer_ping"), "ok:")
        self.assertEqual(diag.get("session_plasmashell_ping"), "ok")
        self.assertIs(diag.get("ksplash_owned"), True)
        self.assertIs(diag.get("notifications_owned"), False)
        self.assertIn("SLOW CALL", diag.get("plasmashell_log_tail", ""))
        self.assertIn("stat_ticks", diag)

    def test_screen_reader_restored_false_on_close(self) -> None:
        """Enabling ScreenReaderEnabled=True for COSMIC must restore it to False on close()
        so shared $HOME/.config/dconf/user is never poisoned for KDE/GNOME."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "sr-sess.sock")
        a11y_sock = os.path.join(tmp.name, "sr-a11y.sock")
        status_history: List[Tuple[str, bool]] = []

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Set":
                _, prop, val = msg.body
                status_history.append((str(prop), bool(val)))
                return "", ()
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([],)
            raise KeyError(f"{msg.destination} {msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_sock}",
            enable_screen_reader=True,
            timeout=2.0,
        ):
            self.assertIn(("IsEnabled", True), status_history)
            self.assertIn(("ScreenReaderEnabled", True), status_history)
        self.assertEqual(status_history[-1], ("ScreenReaderEnabled", False))

    def test_ui_smoke_reaps_daemonized_setsid_child_and_closes_stdout_eof(self) -> None:
        """Verify a daemonized double-forked setsid() child (like cosmic-term) is reaped
        in finally and never holds stdout pipe open past run_ui_smoke exit."""
        import suite as suite_mod

        self.include_smoke_apps = False
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        grandchild_pid_file = os.path.join(tmp.name, "grandchild.pid")
        marker_files: Dict[str, str] = {}
        fake_bins: Dict[str, str] = {}

        # app_manager & hw_settings stay in foreground; terminal double-forks into a new session
        # and exits 0 immediately from the launcher PID (matching cosmic-term daemonization).
        for key in ("app_manager", "hw_settings"):
            mf = os.path.join(tmp.name, f"{key}.started")
            bp = os.path.join(tmp.name, f"fake-{key}")
            with open(bp, "w", encoding="utf-8") as fp:
                fp.write(
                    f"#!{sys.executable} -S\n"
                    f"import os, signal, time\n"
                    f"with open({mf!r}, 'w') as f: f.write(str(os.getpid()))\n"
                    f"signal.signal(signal.SIGTERM, lambda *_: exit(0))\n"
                    f"time.sleep(30)\n"
                )
            os.chmod(bp, 0o755)
            marker_files[key] = mf
            fake_bins[key] = bp

        term_mf = os.path.join(tmp.name, "terminal.started")
        term_bp = os.path.join(tmp.name, "fake-daemon-terminal")
        with open(term_bp, "w", encoding="utf-8") as fp:
            fp.write(
                f"#!{sys.executable} -S\n"
                f"import os, signal, sys, time\n"
                f"pid1 = os.fork()\n"
                f"if pid1 > 0:\n"
                f"    os._exit(0)\n"
                f"os.setsid()\n"
                f"pid2 = os.fork()\n"
                f"if pid2 > 0:\n"
                f"    os._exit(0)\n"
                f"signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
                f"with open({grandchild_pid_file!r}, 'w') as f: f.write(str(os.getpid()))\n"
                f"with open({term_mf!r}, 'w') as f: f.write(str(os.getpid()))\n"
                f"time.sleep(60)\n"
            )
        os.chmod(term_bp, 0o755)
        marker_files["terminal"] = term_mf
        fake_bins["terminal"] = term_bp

        orig_candidates = suite_mod.SMOKE_APP_CANDIDATES["kde"]
        suite_mod.SMOKE_APP_CANDIDATES["kde"] = {k: [v] for k, v in fake_bins.items()}
        self.addCleanup(lambda: suite_mod.SMOKE_APP_CANDIDATES.__setitem__("kde", orig_candidates))

        stop_watch = threading.Event()

        def _watch() -> None:
            while not stop_watch.is_set():
                if all(os.path.isfile(p) for p in marker_files.values()):
                    self.include_smoke_apps = True
                    return
                time.sleep(0.02)

        wt = threading.Thread(target=_watch, daemon=True)
        wt.start()
        self.addCleanup(stop_watch.set)

        with AtspiClient(session_bus_address=f"unix:path={self.sess_sock}", enable_screen_reader=False) as client:
            res = run_ui_smoke(
                client,
                "kde",
                timeout=3.0,
                report_dir=os.path.join(tmp.name, "fail"),
                capture_screenshot=False,
                allow_launch=True,
            )
        stop_watch.set()
        wt.join(timeout=1.0)
        self.assertTrue(res["passed"], res)
        with open(grandchild_pid_file, "r", encoding="utf-8") as fp:
            gc_pid = int(fp.read().strip())
        # Poll briefly for kernel teardown after SIGKILL
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(gc_pid, 0)
                time.sleep(0.02)
            except ProcessLookupError:
                alive = False
                break
        self.assertFalse(alive, f"daemonized setsid grandchild pid {gc_pid} survived cleanup!")

    def test_ui_smoke_auto_launches_missing_apps_and_cleans_up(self) -> None:
        """Verify run_ui_smoke launches missing smoke apps transiently, detects them,
        and terminates every launched process before returning."""
        import suite as suite_mod

        self.include_smoke_apps = False
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        marker_files: Dict[str, str] = {}
        fake_bins: Dict[str, str] = {}
        for key in ("app_manager", "hw_settings", "terminal"):
            mf = os.path.join(tmp.name, f"{key}.started")
            bp = os.path.join(tmp.name, f"fake-{key}")
            with open(bp, "w", encoding="utf-8") as fp:
                fp.write(
                    f"#!{sys.executable} -S\n"
                    f"import os, signal, time\n"
                    f"with open({mf!r}, 'w') as f: f.write(str(os.getpid()))\n"
                    f"signal.signal(signal.SIGTERM, lambda *_: exit(0))\n"
                    f"time.sleep(30)\n"
                )
            os.chmod(bp, 0o755)
            marker_files[key] = mf
            fake_bins[key] = bp

        orig_candidates = suite_mod.SMOKE_APP_CANDIDATES["kde"]
        suite_mod.SMOKE_APP_CANDIDATES["kde"] = {k: [v] for k, v in fake_bins.items()}
        self.addCleanup(lambda: suite_mod.SMOKE_APP_CANDIDATES.__setitem__("kde", orig_candidates))

        # Flip include_smoke_apps once all 3 markers exist (simulating apps registering on AT-SPI2).
        stop_watch = threading.Event()

        def _watch() -> None:
            while not stop_watch.is_set():
                if all(os.path.isfile(p) for p in marker_files.values()):
                    self.include_smoke_apps = True
                    return
                time.sleep(0.02)

        wt = threading.Thread(target=_watch, daemon=True)
        wt.start()
        self.addCleanup(stop_watch.set)

        with AtspiClient(session_bus_address=f"unix:path={self.sess_sock}", enable_screen_reader=False) as client:
            res = run_ui_smoke(
                client,
                "kde",
                timeout=3.0,
                report_dir=os.path.join(tmp.name, "fail"),
                capture_screenshot=False,
                allow_launch=True,
            )
        stop_watch.set()
        wt.join(timeout=1.0)
        self.assertTrue(res["passed"], res)
        for key in ("app_manager", "hw_settings", "terminal"):
            self.assertTrue(res["checks"][key]["ok"])
            self.assertTrue(res["checks"][key].get("launched"))
            with open(marker_files[key], "r", encoding="utf-8") as fp:
                pid = int(fp.read().strip())
            # Launched helper must have been terminated cleanly before return.
            time.sleep(0.05)
            try:
                os.kill(pid, 0)
                alive = True
            except ProcessLookupError:
                alive = False
            self.assertFalse(alive, f"smoke helper {key} (pid {pid}) was not terminated")

    def test_kde_kwin_support_info_screen_size_and_bottom_panel_over_desktop_frame(self) -> None:
        """Verify KDE resolves logical 1766x1103 via KWin supportInformation (and Desktop @ QRect),
        ignores fullscreen Desktop @ QRect + hidden dialogs, and matches bottom panel [0, 1051, 1766, 52]."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "kde6-sess.sock")
        a11y_sock = os.path.join(tmp.name, "kde6-a11y.sock")
        showing_word = (1 << 25) | (1 << 30)
        hidden_word = 0
        launcher_clicked = [False]
        wifi_opened = [False]

        nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.5", "/org/a11y/atspi/accessible/root"): {
                "name": "plasmashell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1766, 1103),
                "children": [
                    (":1.5", "/desktop"),
                    (":1.5", "/hidden_kickoff"),
                    (":1.5", "/panel"),
                    (":1.5", "/hidden_clipboard"),
                ],
            },
            (":1.5", "/desktop"): {
                "name": "Desktop @ QRect(0,0 1766x1103) ",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 0, 1766, 1103),
                "children": [],
            },
            (":1.5", "/hidden_kickoff"): {
                "name": "",
                "role_id": 23,
                "role_name": "frame",
                "states": [hidden_word, 0],
                "extents": (0, 0, 649, 501),
                "children": [(":1.5", "/hidden_wifi_trap")],
            },
            (":1.5", "/hidden_wifi_trap"): {
                "name": "Networks",
                "role_id": 43,
                "role_name": "push button",
                "states": [hidden_word, 0],
                "extents": (0, 0, 0, 0),
                "children": [],
            },
            (":1.5", "/hidden_clipboard"): {
                "name": "Clipboard Popup",
                "role_id": 23,
                "role_name": "frame",
                "states": [hidden_word, 0],
                "extents": (0, 0, 0, 0),
                "children": [],
            },
            (":1.5", "/panel"): {
                "name": "",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 1051, 1766, 52),
                "children": [(":1.5", "/kickoff_btn"), (":1.5", "/net_btn")],
            },
            (":1.5", "/kickoff_btn"): {
                "name": "Application Launcher",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (4, 1055, 44, 44),
                "actions": [("press", "Press", "")],
                "children": [],
            },
            (":1.5", "/net_btn"): {
                "name": "Networks",
                "role_id": 43,
                "role_name": "push button",
                "states": [showing_word, 0],
                "extents": (1620, 1055, 32, 44),
                "actions": [("press", "Press", "")],
                "children": [],
            },
            (":1.5", "/net_popup"): {
                "name": "Wi-Fi Networks",
                "role_id": 30,
                "role_name": "list",
                "states": [showing_word, 0],
                "extents": (1320, 620, 420, 420),
                "children": [],
            },
        }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.destination == "org.kde.KWin" and msg.member == "supportInformation":
                return "s", ("Screens\n=======\nNumber of Screens: 1\n\nScreen 0:\n---------\nName: Virtual-1\nGeometry: 0,0,1766x1103\nScale: 1.45\n",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.5", "/org/a11y/atspi/accessible/root")],)
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    ch = list(node.get("children", []))
                    if msg.path == "/org/a11y/atspi/accessible/root" and wifi_opened[0]:
                        ch.append((":1.5", "/net_popup"))
                    return "a(so)", (ch,)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE]
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    return "(iiii)", (node["extents"],)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/kickoff_btn":
                        launcher_clicked[0] = True
                    elif msg.path == "/net_btn":
                        wifi_opened[0] = True
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        probe_bin = self._make_probe_script()
        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", enable_screen_reader=False) as client:
            self.assertEqual(query_logical_screen_size(client, "kde"), (1766, 1103))
            res = run_startup_bench(
                client,
                "kde",
                t0_mono_ns=time.clock_gettime_ns(time.CLOCK_MONOTONIC) - 50_000_000,
                timeout=3.0,
                probe_bin=probe_bin,
                probe_out=os.path.join(tmp.name, "kde6-probe.json"),
                report_dir=os.path.join(tmp.name, "kde6-fail"),
                capture_screenshot=False,
            )
        self.assertTrue(res["passed"], res)
        self.assertEqual(res["screen_size"], [1766, 1103])
        self.assertEqual(res["panel_extents"], [0, 1051, 1766, 52])
        self.assertTrue(launcher_clicked[0])
        self.assertTrue(wifi_opened[0])

    def test_transient_stalled_peer_recovers_after_short_backoff(self) -> None:
        """A peer that times out during startup init (e.g. plasmashell finishing QML load)
        must be re-probed after short backoff rather than quarantined for 25s."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "rec-sess.sock")
        a11y_sock = os.path.join(tmp.name, "rec-a11y.sock")
        showing_word = (1 << 25) | (1 << 30)
        ready_at = [time.monotonic() + 0.55]

        nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.5", "/app"): {
                "name": "plasmashell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1766, 1103),
                "children": [(":1.5", "/desktop"), (":1.5", "/panel")],
            },
            (":1.5", "/desktop"): {
                "name": "Desktop @ QRect(0,0 1766x1103) ",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 0, 1766, 1103),
                "children": [],
            },
            (":1.5", "/panel"): {
                "name": "",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 1051, 1766, 52),
                "children": [],
            },
        }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.5", "/app")],)
            if time.monotonic() < ready_at[0]:
                # Simulate plasmashell busy on main thread during the first probe.
                return None
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    return "a(so)", (list(node.get("children", [])),)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                return "(iiii)", (node["extents"],)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        import suite as suite_mod
        with AtspiClient(
            session_bus_address=f"unix:path={sess_sock}",
            enable_screen_reader=False,
            timeout=4.0,
            call_timeout=0.35,
        ) as client:
            panel, sz = suite_mod._wait_for_panel_node(
                client,
                "kde",
                suite_mod.DE_PROFILES["kde"],
                timeout=3.5,
                screen_size=(1280, 800),
            )
        self.assertIsNotNone(panel, "plasmashell panel should be found once peer recovers")
        assert panel is not None
        self.assertEqual(panel.extents, (0, 1051, 1766, 52))
        self.assertEqual(sz, (1766, 1103))

    def test_kde_panel_init_grace_handles_delayed_qml_and_fails_fast_when_missing(self) -> None:
        """Delayed plasmashell QML init (past initial poll window) extends cleanly when
        org.kde.plasmashell is owned, while a genuinely missing panel fails fast."""
        import suite as suite_mod

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        showing_word = (1 << 25) | (1 << 30) | (1 << 8)

        # Subtest A: plasmashell is owned on session bus and busy past base timeout (0.45s),
        # then finishes QML init at +0.85s (inside init_grace) and exposes panel [0, 1148, 1128, 52].
        sess_a = os.path.join(tmp.name, "grace-sess.sock")
        a11y_a = os.path.join(tmp.name, "grace-a11y.sock")
        ready_at = [0.0]

        nodes_a: Dict[Tuple[str, str], Dict[str, Any]] = {
            (":1.5", "/org/a11y/atspi/accessible/root"): {
                "name": "plasmashell",
                "role_id": 75,
                "role_name": "application",
                "states": [showing_word, 0],
                "extents": (0, 0, 1128, 1200),
                "children": [(":1.5", "/desktop"), (":1.5", "/panel")],
            },
            (":1.5", "/desktop"): {
                "name": "Desktop @ QRect(0,0 1766x1103) ",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 0, 1128, 1200),
                "children": [],
            },
            (":1.5", "/panel"): {
                "name": "",
                "role_id": 23,
                "role_name": "frame",
                "states": [showing_word, 0],
                "extents": (0, 1148, 1128, 52),
                "children": [],
            },
        }

        def sess_ha(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_a}",)
            if msg.interface == DBUS_BUS_IFACE and msg.member == "NameHasOwner":
                return "b", (str(msg.body[0]) == "org.kde.plasmashell",)
            return "", ()

        def a11y_ha(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.5", "/org/a11y/atspi/accessible/root")],)
            if time.monotonic() < ready_at[0]:
                return None
            node = nodes_a[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    return "a(so)", (list(node.get("children", [])),)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                return "(iiii)", (node["extents"],)
            raise KeyError(f"{msg.interface}.{msg.member}")

        sa1 = MockDbusServer(sess_a, sess_ha)
        sa2 = MockDbusServer(a11y_a, a11y_ha)
        sa1.start()
        sa2.start()
        self.addCleanup(sa1.stop)
        self.addCleanup(sa2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_a}",
            enable_screen_reader=False,
            timeout=4.0,
            call_timeout=0.25,
        ) as client:
            ready_at[0] = time.monotonic() + 0.85
            t0 = time.monotonic()
            panel, sz = suite_mod._wait_for_panel_node(
                client,
                "kde",
                suite_mod.DE_PROFILES["kde"],
                timeout=0.45,
                screen_size=(1280, 800),
                init_grace=2.5,
            )
            elapsed_delayed = time.monotonic() - t0
            self.assertIsNotNone(panel, "delayed plasmashell panel should succeed inside init_grace")
            assert panel is not None
            self.assertEqual(panel.extents, (0, 1148, 1128, 52))
            self.assertEqual(sz, (1128, 1200))
            self.assertLess(elapsed_delayed, 2.2)

            # Fast boot check: now that plasmashell is ready, returns immediately without extra delay.
            t1 = time.monotonic()
            panel_fast, _ = suite_mod._wait_for_panel_node(
                client,
                "kde",
                suite_mod.DE_PROFILES["kde"],
                timeout=0.45,
                screen_size=(1128, 1200),
                init_grace=2.5,
            )
            self.assertIsNotNone(panel_fast)
            self.assertLess(time.monotonic() - t1, 0.3)

        # Subtest B: plasmashell is genuinely missing (not owned, no plasmashell peer) -> fails fast,
        # never consumes init_grace!
        sess_b = os.path.join(tmp.name, "missing-sess.sock")
        a11y_b = os.path.join(tmp.name, "missing-a11y.sock")

        def sess_hb(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_b}",)
            if msg.interface == DBUS_BUS_IFACE and msg.member == "NameHasOwner":
                return "b", (False,)
            return "", ()

        def a11y_hb(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", ([(":1.0", "/root")],)
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", "kwin" if msg.body[1] == "Name" else ""),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE and msg.member == "GetChildren":
                return "a(so)", ([],)
            raise KeyError(f"{msg.interface}.{msg.member}")

        sb1 = MockDbusServer(sess_b, sess_hb)
        sb2 = MockDbusServer(a11y_b, a11y_hb)
        sb1.start()
        sb2.start()
        self.addCleanup(sb1.stop)
        self.addCleanup(sb2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_b}",
            enable_screen_reader=False,
            timeout=3.0,
            call_timeout=0.25,
        ) as client:
            t_miss = time.monotonic()
            panel_miss, _ = suite_mod._wait_for_panel_node(
                client,
                "kde",
                suite_mod.DE_PROFILES["kde"],
                timeout=0.35,
                screen_size=(1280, 800),
                init_grace=2.5,
            )
            elapsed_miss = time.monotonic() - t_miss
            self.assertIsNone(panel_miss)
            self.assertLess(elapsed_miss, 1.0, f"missing panel should not consume init_grace: {elapsed_miss:.2f}s")

    def test_kde_wifi_popup_matches_unnamed_440x440_frame_and_rejects_panel_desktop_false_positives(self) -> None:
        """Mirror exact Wave 86 Plasma 6 AT-SPI2 frames: match unnamed 440x440 Networks popup
        (with or without named children, and even after transient post-click stall), while
        rejecting desktop backdrop, panel bar, panel-embedded labels, and distant Kickoff."""
        import suite as suite_mod

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "kde-w86-sess.sock")
        a11y_sock = os.path.join(tmp.name, "kde-w86-a11y.sock")
        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        hidden_word = 1 << 8

        # Modes controlled by test cases:
        # "none": click does not open any popup (tests false-positive resistance)
        # "unnamed_440": click briefly stalls main thread then shows unnamed 440x440 frame [680, 708, 440, 440]
        # "unnamed_440_children": unnamed 440x440 frame with Airplane Mode + Configure Network Connections
        # "wrong_kickoff": click opens distant unnamed Kickoff frame [8, 647, 649, 501]
        # "reposition_only": frame moves from None to [680, 708, 440, 440] without SHOWING
        # "stale_closed": frame already had [680, 708, 440, 440] hidden before click and stays hidden
        popup_mode = ["none"]
        popup_open = [False]
        stall_until = [0.0]

        def build_nodes() -> Dict[Tuple[str, str], Dict[str, Any]]:
            net_popup_states = [hidden_word, 0]
            net_popup_extents: Optional[Tuple[int, int, int, int]] = None
            net_popup_children: List[Tuple[str, str]] = []
            kickoff_states = [hidden_word, 0]
            kickoff_extents = (8, 647, 649, 501)

            mode = popup_mode[0]
            if mode == "stale_closed":
                net_popup_extents = (680, 708, 440, 440)
            if popup_open[0]:
                if mode == "unnamed_440":
                    net_popup_states = [showing_word, 0]
                    net_popup_extents = (680, 708, 440, 440)
                elif mode == "unnamed_440_children":
                    net_popup_states = [showing_word, 0]
                    net_popup_extents = (680, 708, 440, 440)
                    net_popup_children = [(":1.5", "/nm_airplane"), (":1.5", "/nm_configure")]
                elif mode == "wrong_kickoff":
                    kickoff_states = [showing_word, 0]
                elif mode == "reposition_only":
                    net_popup_states = [hidden_word, 0]
                    net_popup_extents = (680, 708, 440, 440)

            return {
                (":1.5", "/org/a11y/atspi/accessible/root"): {
                    "name": "plasmashell",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1128, 1200),
                    "children": [
                        (":1.5", "/desktop"),
                        (":1.5", "/panel"),
                        (":1.5", "/kickoff"),
                        (":1.5", "/net_popup"),
                        (":1.5", "/clipboard"),
                        (":1.5", "/clock"),
                    ],
                },
                (":1.5", "/desktop"): {
                    "name": "Desktop @ QRect(0,0 1766x1103) ",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1128, 1200),
                    "children": [],
                },
                (":1.5", "/panel"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [showing_word, 0],
                    "extents": (0, 1148, 1128, 52),
                    "children": [
                        (":1.5", "/launcher"),
                        (":1.5", "/net_btn"),
                        (":1.5", "/panel_net_label"),
                    ],
                },
                (":1.5", "/launcher"): {
                    "name": "Application Launcher",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (15, 1160, 28, 28),
                    "actions": [("click", "Open Application Launcher", "")],
                    "children": [],
                },
                (":1.5", "/net_btn"): {
                    "name": "Networks",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (987, 1163, 22, 22),
                    "actions": [("click", "Open Networks", "")],
                    "children": [],
                },
                (":1.5", "/panel_net_label"): {
                    "name": "Networks",
                    "role_id": 29,
                    "role_name": "label",
                    "states": [showing_word, 0],
                    "extents": (987, 1163, 22, 22),
                    "children": [],
                },
                (":1.5", "/kickoff"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": kickoff_states,
                    "extents": kickoff_extents,
                    "children": [],
                },
                (":1.5", "/net_popup"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": net_popup_states,
                    "extents": net_popup_extents,
                    "children": net_popup_children,
                },
                (":1.5", "/nm_airplane"): {
                    "name": "Airplane Mode",
                    "role_id": 7,
                    "role_name": "check box",
                    "states": [showing_word, 0],
                    "extents": (700, 720, 160, 28),
                    "children": [],
                },
                (":1.5", "/nm_configure"): {
                    "name": "Configure Network Connections...",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (1060, 720, 28, 28),
                    "actions": [("click", "Configure", "")],
                    "children": [],
                },
                (":1.5", "/clipboard"): {
                    "name": "Clipboard Popup",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [hidden_word, 0],
                    "extents": None,
                    "children": [],
                },
                (":1.5", "/clock"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [hidden_word, 0],
                    "extents": (0, 0, 463, 459),
                    "children": [],
                },
                (":1.apps", "/app"): {
                    "name": "macOS Apps Manager",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (100, 100, 640, 480),
                    "children": [],
                },
                (":1.hw", "/app"): {
                    "name": "macOS Hardware Settings",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (120, 120, 640, 480),
                    "children": [],
                },
                (":1.term", "/app"): {
                    "name": "konsole",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (140, 140, 720, 460),
                    "children": [],
                },
            }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.destination == "org.kde.KWin" and msg.member == "supportInformation":
                return "s", ("Screen 0:\nGeometry: 0,0,1128x1200\n",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Optional[Tuple[str, Tuple[Any, ...]]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", (
                    [
                        (":1.5", "/org/a11y/atspi/accessible/root"),
                        (":1.apps", "/app"),
                        (":1.hw", "/app"),
                        (":1.term", "/app"),
                    ],
                )
            if msg.destination == ":1.5" and time.monotonic() < stall_until[0]:
                return None
            nodes = build_nodes()
            node = nodes.get((msg.destination or "", msg.path or ""))
            if node is None:
                raise KeyError(f"{msg.destination} {msg.path}")
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    return "a(so)", (list(node.get("children", [])),)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE]
                    if node.get("extents") is not None:
                        ifaces.append(ATSPI_COMPONENT_IFACE)
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    ext = node.get("extents")
                    if ext is None:
                        raise KeyError("no extents")
                    return "(iiii)", (ext,)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/net_btn":
                        popup_open[0] = True
                        if popup_mode[0] == "unnamed_440":
                            stall_until[0] = time.monotonic() + 0.35
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_sock}",
            enable_screen_reader=False,
            timeout=3.0,
            call_timeout=0.2,
        ) as client:
            # Case 1: Nothing opens -> must NOT false-positive on desktop, panel, or panel "Networks" label.
            popup_mode[0] = "none"
            popup_open[0] = False
            tray_info, pop = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                screen_size=(1128, 1200),
                tray_timeout=1.0,
                popup_timeout=0.5,
            )
            self.assertTrue(tray_info["found"])
            self.assertTrue(tray_info["triggered"])
            self.assertIsNone(pop, "must not false-positive on desktop/panel/panel-label when popup stays closed")

            # Case 2: Distant unnamed Kickoff frame [8, 647, 649, 501] -> must NOT match.
            popup_mode[0] = "wrong_kickoff"
            popup_open[0] = False
            _, pop_kickoff = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                screen_size=(1128, 1200),
                tray_timeout=1.0,
                popup_timeout=0.5,
            )
            self.assertIsNone(pop_kickoff, "distant Kickoff frame must not match wifi_popup")

            # Case 3: Stale closed frame already at [680, 708, 440, 440] before click -> must NOT match.
            popup_mode[0] = "stale_closed"
            popup_open[0] = False
            _, pop_stale = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                screen_size=(1128, 1200),
                tray_timeout=1.0,
                popup_timeout=0.7,
            )
            self.assertIsNone(pop_stale, "stale closed popup frame must not false-positive")

            # Case 4: Real Wave 86 unnamed 440x440 popup [680, 708, 440, 440] after transient stall -> full 6/6 ui_smoke PASS!
            popup_mode[0] = "unnamed_440"
            popup_open[0] = False
            smoke_res = run_ui_smoke(
                client,
                "kde",
                timeout=4.0,
                report_dir=os.path.join(tmp.name, "w86-smoke-fail"),
                capture_screenshot=False,
                allow_launch=False,
            )
            self.assertTrue(smoke_res["passed"], smoke_res)
            self.assertTrue(smoke_res["checks"]["panel"]["ok"])
            self.assertEqual(smoke_res["checks"]["panel"]["extents"], [0, 1148, 1128, 52])
            self.assertTrue(smoke_res["checks"]["wifi_popup"]["ok"])
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["popup_name"], "plasmashell:frame(440x440)")
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["popup_bounds"], [680, 708, 440, 440])

            # Case 5: Unnamed 440x440 popup with real child nodes -> matches named child + records popup_frame_bounds!
            popup_mode[0] = "unnamed_440_children"
            popup_open[0] = False
            tray_ch, pop_ch = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                screen_size=(1128, 1200),
                tray_timeout=1.0,
                popup_timeout=1.0,
            )
            self.assertIsNotNone(pop_ch)
            assert pop_ch is not None
            self.assertIn(pop_ch.name, ("Configure Network Connections...", "Airplane Mode"))
            self.assertEqual(tray_ch.get("popup_frame_bounds"), [680, 708, 440, 440])

            # Case 6: Unnamed 440x440 frame repositions from None -> [680, 708, 440, 440] near tray without SHOWING.
            popup_mode[0] = "reposition_only"
            popup_open[0] = False
            _, pop_repo = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                screen_size=(1128, 1200),
                tray_timeout=1.0,
                popup_timeout=1.0,
            )
            self.assertIsNotNone(pop_repo)
            assert pop_repo is not None
            self.assertEqual(pop_repo.extents, (680, 708, 440, 440))

    def test_kde_wifi_popup_handles_lingering_kickoff_cached_geometry_and_idle_retry(self) -> None:
        """Mirror Wave 89 R2 KDE Plasma 6 (1766x1103) failure modes:
        1) Kickoff [8,550,649,501] still SHOWING after start_menu's first ESC is dismissed before Networks click.
        2) Cached [1318,611,440,440] frame lacking SHOWING on outer frame still matches SHOWING inner controls
           while closed inner controls never false-positive.
        3) Dropped atspi:click while plasmashell is responsive retries once via evdev_click at [1606,1077]."""
        import suite as suite_mod

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "kde-w89-sess.sock")
        a11y_sock = os.path.join(tmp.name, "kde-w89-a11y.sock")
        mgr_sock = os.path.join(tmp.name, "kde-w89-mgr.sock")

        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        hidden_word = 1 << 8

        state: Dict[str, Any] = {
            "mode": "lingering_kickoff",
            "kickoff_open": False,
            "esc_seen": 0,
            "net_open": False,
            "last_abs": [0, 0],
        }

        def on_evdev(ev: Tuple[Any, ...]) -> None:
            if ev[0] == "abs":
                state["last_abs"] = [ev[1], ev[2]]
            elif ev[0] == "key" and ev[1] == KEY_ESC and ev[2]:
                state["esc_seen"] += 1
                if state["mode"] == "lingering_kickoff":
                    # First ESC lands before Kickoff finishes mapping; second ESC dismisses Kickoff.
                    if state["esc_seen"] >= 2:
                        state["kickoff_open"] = False
                else:
                    state["kickoff_open"] = False
            elif ev[0] == "btn" and ev[1] == BTN_LEFT and ev[2]:
                lx = state["last_abs"][0] * 1766.0 / 65535.0
                ly = state["last_abs"][1] * 1103.0 / 65535.0
                if 1585 <= lx <= 1625 and 1055 <= ly <= 1095:
                    if not state["kickoff_open"]:
                        state["net_open"] = True

        stop_mgr = self._start_mock_evdev_manager(mgr_sock, on_evdev)
        self.addCleanup(stop_mgr)

        def build_nodes() -> Dict[Tuple[str, str], Dict[str, Any]]:
            mode = state["mode"]
            kickoff_states = [showing_word, 0] if state["kickoff_open"] else [hidden_word, 0]
            if mode == "cached_unflagged_open":
                net_frame_states = [hidden_word, 0]
                net_frame_extents: Optional[Tuple[int, int, int, int]] = (1318, 611, 440, 440)
                child_states = [showing_word, 0] if state["net_open"] else [hidden_word, 0]
                net_children = [(":1.9", "/nm_configure")]
            elif mode == "cached_unflagged_closed":
                net_frame_states = [hidden_word, 0]
                net_frame_extents = (1318, 611, 440, 440)
                child_states = [hidden_word, 0]
                net_children = [(":1.9", "/nm_configure")]
            else:
                net_frame_states = [showing_word, 0] if state["net_open"] else [hidden_word, 0]
                net_frame_extents = (1318, 611, 440, 440) if state["net_open"] else None
                child_states = [showing_word, 0]
                net_children = [(":1.9", "/nm_configure")] if state["net_open"] else []

            return {
                (":1.9", "/org/a11y/atspi/accessible/root"): {
                    "name": "plasmashell",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1766, 1103),
                    "children": [
                        (":1.9", "/desktop"),
                        (":1.9", "/panel"),
                        (":1.9", "/kickoff"),
                        (":1.9", "/net_popup"),
                    ],
                },
                (":1.9", "/desktop"): {
                    "name": "Desktop @ QRect(0,0 1766x1103) ",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1766, 1103),
                    "children": [],
                },
                (":1.9", "/panel"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": [showing_word, 0],
                    "extents": (0, 1051, 1766, 52),
                    "children": [(":1.9", "/launcher"), (":1.9", "/net_btn")],
                },
                (":1.9", "/launcher"): {
                    "name": "Application Launcher",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (15, 1063, 28, 28),
                    "actions": [("click", "Open Application Launcher", "")],
                    "children": [],
                },
                (":1.9", "/net_btn"): {
                    "name": "Networks",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (1595, 1066, 22, 22),
                    "actions": [("click", "Open Networks", "")],
                    "children": [],
                },
                (":1.9", "/kickoff"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": kickoff_states,
                    "extents": (8, 550, 649, 501),
                    "children": [],
                },
                (":1.9", "/net_popup"): {
                    "name": "",
                    "role_id": 23,
                    "role_name": "frame",
                    "states": net_frame_states,
                    "extents": net_frame_extents,
                    "children": net_children,
                },
                (":1.9", "/nm_configure"): {
                    "name": "Configure Network Connections...",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": child_states,
                    "extents": (1689, 615, 30, 30),
                    "actions": [("click", "Configure", "")],
                    "children": [],
                },
                (":1.apps", "/app"): {
                    "name": "macOS Apps Manager",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (100, 100, 640, 480),
                    "children": [],
                },
                (":1.hw", "/app"): {
                    "name": "macOS Hardware Settings",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (120, 120, 640, 480),
                    "children": [],
                },
                (":1.term", "/app"): {
                    "name": "konsole",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (140, 140, 720, 460),
                    "children": [],
                },
            }

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.destination == "org.kde.KWin" and msg.member == "supportInformation":
                return "s", ("Screen 0:\nGeometry: 0,0,1766x1103\n",)
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", (
                    [
                        (":1.9", "/org/a11y/atspi/accessible/root"),
                        (":1.apps", "/app"),
                        (":1.hw", "/app"),
                        (":1.term", "/app"),
                    ],
                )
            nodes = build_nodes()
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    return "a(so)", (list(node.get("children", [])),)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    ifaces = [ATSPI_ACCESSIBLE_IFACE]
                    if node.get("extents") is not None:
                        ifaces.append(ATSPI_COMPONENT_IFACE)
                    if node.get("actions"):
                        ifaces.append(ATSPI_ACTION_IFACE)
                    return "as", (ifaces,)
            if msg.interface == ATSPI_COMPONENT_IFACE:
                if msg.member == "GetExtents":
                    ext = node.get("extents")
                    if ext is None:
                        raise KeyError("no extents")
                    return "(iiii)", (ext,)
                if msg.member == "GrabFocus":
                    return "b", (True,)
            if msg.interface == ATSPI_ACTION_IFACE:
                if msg.member == "GetActions":
                    return "a(sss)", (node.get("actions", []),)
                if msg.member == "DoAction":
                    if msg.path == "/launcher":
                        state["kickoff_open"] = True
                    elif msg.path == "/net_btn":
                        if state["mode"] == "dropped_atspi_click":
                            # Simulate dropped atspi:click; retry via evdev_click opens it.
                            return "b", (True,)
                        if state["kickoff_open"]:
                            # Clicking Networks while Kickoff is open only dismisses Kickoff.
                            state["kickoff_open"] = False
                        elif state["mode"] != "cached_unflagged_closed":
                            state["net_open"] = True
                    return "b", (True,)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(
            session_bus_address=f"unix:path={sess_sock}",
            enable_screen_reader=False,
            timeout=3.0,
            call_timeout=0.25,
        ) as client, EvdevInjector(mgr_sock) as inj:
            # Subtest A: Lingering Kickoff dismissed before clicking Networks -> full ui_smoke PASS.
            state.update({"mode": "lingering_kickoff", "kickoff_open": False, "esc_seen": 0, "net_open": False})
            smoke_res = run_ui_smoke(
                client,
                "kde",
                timeout=5.0,
                report_dir=os.path.join(tmp.name, "w89-kde-fail"),
                capture_screenshot=False,
                injector=inj,
                allow_launch=False,
            )
            self.assertTrue(smoke_res["passed"], smoke_res)
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["tray"]["popup_frame_bounds"], [1318, 611, 440, 440])
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["popup_name"], "Configure Network Connections...")

            # Subtest B1: Cached [1318,611,440,440] frame lacks SHOWING, inner child IS SHOWING -> PASS.
            state.update({"mode": "cached_unflagged_open", "kickoff_open": False, "esc_seen": 0, "net_open": False})
            tray_b1, pop_b1 = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                injector=inj,
                screen_size=(1766, 1103),
                tray_timeout=1.0,
                popup_timeout=1.5,
            )
            self.assertIsNotNone(pop_b1)
            assert pop_b1 is not None
            self.assertEqual(pop_b1.name, "Configure Network Connections...")
            self.assertEqual(tray_b1.get("popup_frame_bounds"), [1318, 611, 440, 440])

            # Subtest B2: Cached [1318,611,440,440] frame with NON-SHOWING inner child -> MUST NOT false-positive.
            state.update({"mode": "cached_unflagged_closed", "kickoff_open": False, "esc_seen": 0, "net_open": False})
            _, pop_b2 = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                injector=inj,
                screen_size=(1766, 1103),
                tray_timeout=1.0,
                popup_timeout=0.7,
            )
            self.assertIsNone(pop_b2, "closed cached frame with non-showing children must not false-positive")

            # Subtest C: Dropped atspi:click while plasmashell stays responsive -> single evdev_click retry opens it.
            state.update({"mode": "dropped_atspi_click", "kickoff_open": False, "esc_seen": 0, "net_open": False})
            tray_c, pop_c = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["kde"],
                de="kde",
                injector=inj,
                screen_size=(1766, 1103),
                tray_timeout=1.0,
                popup_timeout=2.2,
            )
            self.assertIsNotNone(pop_c, f"expected evdev_click retry to open popup: {tray_c}")
            self.assertEqual(tray_c.get("retry_method"), "evdev_click")
            self.assertEqual(tray_c.get("popup_frame_bounds"), [1318, 611, 440, 440])

    def test_gnome50_wifi_popup_overview_dismissal_pruned_bfs_and_super_s_toggle_recovery(self) -> None:
        """Mirror Wave 89 R2 GNOME 50.4 (1536x960, System [1432,0,104,32]) failure modes:
        1) Hidden Overview subtree is pruned by find_nodes(..., required_states=('SHOWING',)).
        2) Overview still CHECKED after start_menu's first ESC is cleanly dismissed before System click.
        3) System already CHECKED/EXPANDED on slow scan never sends Super+S to toggle Quick Settings closed.
        4) When both initial click and Super+S fail (e.g. Overview open), ESC + evdev_click_retry recovers."""
        import suite as suite_mod

        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        sess_sock = os.path.join(tmp.name, "g50-w89-sess.sock")
        a11y_sock = os.path.join(tmp.name, "g50-w89-a11y.sock")
        mgr_sock = os.path.join(tmp.name, "g50-w89-mgr.sock")

        showing_word = (1 << 25) | (1 << 30) | (1 << 8)
        checked_showing_word = showing_word | (1 << 4)
        hidden_word = 1 << 8

        state: Dict[str, Any] = {
            "mode": "overview_dismiss",
            "overview_open": False,
            "qs_open": False,
            "qs_visible_at": 0.0,
            "wifi_open": False,
            "esc_seen": 0,
            "super_held": False,
            "super_s_count": 0,
            "last_abs": [0, 0],
            "hidden_decoy_visits": 0,
        }

        def on_evdev(ev: Tuple[Any, ...]) -> None:
            if ev[0] == "abs":
                state["last_abs"] = [ev[1], ev[2]]
            elif ev[0] == "key":
                code, pressed = ev[1], ev[2]
                if code == KEY_LEFTMETA:
                    state["super_held"] = pressed
                elif code == KEY_S and pressed and state["super_held"]:
                    state["super_s_count"] += 1
                    # Super+S toggles Quick Settings; ignored if Overview is stuck open in retry test.
                    if state["mode"] != "click_retry_after_super_s":
                        state["qs_open"] = not state["qs_open"]
                elif code == KEY_ESC and pressed:
                    state["esc_seen"] += 1
                    if state["mode"] == "overview_dismiss":
                        # First ESC lands during Overview animation; second ESC dismisses Overview.
                        if state["esc_seen"] >= 2:
                            state["overview_open"] = False
                    else:
                        state["overview_open"] = False
                        state["qs_open"] = False
            elif ev[0] == "btn" and ev[1] == BTN_LEFT and ev[2]:
                lx = state["last_abs"][0] * 1536.0 / 65535.0
                ly = state["last_abs"][1] * 960.0 / 65535.0
                if 0 <= lx <= 72 and 0 <= ly <= 32:
                    state["overview_open"] = not state["overview_open"]
                elif 1432 <= lx <= 1536 and 0 <= ly <= 32:
                    if state["mode"] == "click_retry_after_super_s" and state["overview_open"]:
                        # First click absorbed while Overview is still open.
                        return
                    state["qs_open"] = not state["qs_open"]
                    if state["mode"] == "slow_checked_qs" and state["qs_open"]:
                        # System flips CHECKED immediately, Quick Settings actors map after first_wait.
                        state["qs_visible_at"] = time.monotonic() + 0.95
                elif state["qs_open"] and 1475 <= lx <= 1511 and 307 <= ly <= 355:
                    state["wifi_open"] = True

        stop_mgr = self._start_mock_evdev_manager(mgr_sock, on_evdev)
        self.addCleanup(stop_mgr)

        hidden_decoys = [f"/ov_decoy_{i}" for i in range(60)]

        def build_nodes() -> Dict[Tuple[str, str], Dict[str, Any]]:
            ov_states = [showing_word, 0] if state["overview_open"] else [hidden_word, 0]
            act_states = [checked_showing_word, 0] if state["overview_open"] else [showing_word, 0]
            sys_states = [checked_showing_word, 0] if state["qs_open"] else [showing_word, 0]
            qs_mapped = state["qs_open"] and time.monotonic() >= state["qs_visible_at"]
            qs_states = [showing_word, 0] if qs_mapped else [hidden_word, 0]

            nodes: Dict[Tuple[str, str], Dict[str, Any]] = {
                (":1.0", "/app"): {
                    "name": "gnome-shell",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1536, 960),
                    "children": [(":1.0", "/stage")],
                },
                (":1.0", "/stage"): {
                    "name": "Main stage",
                    "role_id": 69,
                    "role_name": "window",
                    "states": [showing_word, 0],
                    "extents": (0, 54, 88, 55),
                    "children": [(":1.0", "/uigroup")],
                },
                (":1.0", "/uigroup"): {
                    "name": "uiGroup",
                    "role_id": 21,
                    "role_name": "filler",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1536, 960),
                    "children": [(":1.0", "/overview"), (":1.0", "/panelBox"), (":1.0", "/qs")],
                },
                (":1.0", "/overview"): {
                    "name": "Overview",
                    "role_id": 38,
                    "role_name": "panel",
                    "states": ov_states,
                    "extents": (0, 0, 1536, 960),
                    "children": [(":1.0", p) for p in hidden_decoys],
                },
                (":1.0", "/panelBox"): {
                    "name": "panelBox",
                    "role_id": 38,
                    "role_name": "panel",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1536, 32),
                    "children": [(":1.0", "/activities"), (":1.0", "/system")],
                },
                (":1.0", "/activities"): {
                    "name": "Activities",
                    "role_id": 62,
                    "role_name": "toggle button",
                    "states": act_states,
                    "extents": (0, 0, 72, 32),
                    "actions": [],
                    "children": [],
                },
                (":1.0", "/system"): {
                    "name": "System",
                    "role_id": 33,
                    "role_name": "menu bar",
                    "states": sys_states,
                    "extents": (1432, 0, 104, 32),
                    "actions": [],
                    "children": [],
                },
                (":1.0", "/qs"): {
                    "name": "Quick Settings",
                    "role_id": 38,
                    "role_name": "panel",
                    "states": qs_states,
                    "extents": (1140, 36, 380, 340),
                    "actions": [],
                    "children": [(":1.0", "/open_menu"), (":1.0", "/airplane")] if qs_mapped else [],
                },
                (":1.0", "/open_menu"): {
                    "name": "Open menu",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [showing_word, 0],
                    "extents": (1475, 307, 36, 48),
                    "actions": [],
                    "children": [],
                },
                (":1.0", "/airplane"): {
                    "name": "Airplane Mode",
                    "role_id": 62,
                    "role_name": "toggle button",
                    "states": [showing_word, 0],
                    "extents": (1187, 321, 104, 19),
                    "actions": [],
                    "children": [],
                },
                (":1.apps", "/app"): {
                    "name": "macOS Apps Manager",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 1094, 600),
                    "children": [],
                },
                (":1.hw", "/app"): {
                    "name": "macOS Hardware Settings",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 620, 560),
                    "children": [],
                },
                (":1.term", "/app"): {
                    "name": "kgx",
                    "role_id": 75,
                    "role_name": "application",
                    "states": [showing_word, 0],
                    "extents": (0, 0, 720, 460),
                    "children": [],
                },
            }
            for p in hidden_decoys:
                nodes[(":1.0", p)] = {
                    "name": "Hidden App Tile",
                    "role_id": 43,
                    "role_name": "push button",
                    "states": [hidden_word, 0],
                    "extents": (0, 0, 64, 64),
                    "actions": [],
                    "children": [],
                }
            return nodes

        def sess_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.interface == A11Y_BUS_IFACE and msg.member == "GetAddress":
                return "s", (f"unix:path={a11y_sock}",)
            if msg.interface == "org.gnome.Mutter.DisplayConfig" and msg.member == "GetCurrentState":
                monitors = [
                    (
                        ("eDP-1", "WCP", "Waycompose", "1"),
                        [("2560x1600@60", 2560, 1600, 60.0, 1.6666667, [1.0, 1.6666667, 2.0], {"is-current": DbusVariant("b", True)})],
                        {},
                    )
                ]
                logical_monitors = [
                    (0, 0, 2560.0 / 1536.0, 0, True, [("eDP-1", "WCP", "Waycompose", "1")], {})
                ]
                return "ua((ssss)a(siiddada{sv})a{sv})a(iiduba(ssss)a{sv})a{sv}", (1, monitors, logical_monitors, {})
            return "", ()

        def a11y_h(msg: DbusMessage) -> Tuple[str, Tuple[Any, ...]]:
            if msg.destination == ATSPI_REGISTRY_BUS and msg.path == ATSPI_ROOT_PATH:
                return "a(so)", (
                    [(":1.0", "/app"), (":1.apps", "/app"), (":1.hw", "/app"), (":1.term", "/app")],
                )
            if msg.path and msg.path.startswith("/ov_decoy_"):
                state["hidden_decoy_visits"] += 1
            nodes = build_nodes()
            node = nodes[(msg.destination or "", msg.path or "")]
            if msg.interface == DBUS_PROPS_IFACE and msg.member == "Get":
                return "v", (DbusVariant("s", node.get(msg.body[1].lower(), "")),)
            if msg.interface == ATSPI_ACCESSIBLE_IFACE:
                if msg.member == "GetChildren":
                    return "a(so)", (list(node.get("children", [])),)
                if msg.member == "GetRole":
                    return "u", (node["role_id"],)
                if msg.member == "GetRoleName":
                    return "s", (node["role_name"],)
                if msg.member == "GetState":
                    return "au", (node["states"],)
                if msg.member == "GetInterfaces":
                    return "as", ([ATSPI_ACCESSIBLE_IFACE, ATSPI_COMPONENT_IFACE],)
            if msg.interface == ATSPI_COMPONENT_IFACE and msg.member == "GetExtents":
                return "(iiii)", (node["extents"],)
            raise KeyError(f"{msg.interface}.{msg.member}")

        s1 = MockDbusServer(sess_sock, sess_h)
        s2 = MockDbusServer(a11y_sock, a11y_h)
        s1.start()
        s2.start()
        self.addCleanup(s1.stop)
        self.addCleanup(s2.stop)

        with AtspiClient(session_bus_address=f"unix:path={sess_sock}", timeout=3.0) as client, EvdevInjector(mgr_sock) as inj:
            # Subtest A: Overview dismissed cleanly + hidden Overview decoys pruned during SHOWING BFS.
            state.update(
                {
                    "mode": "overview_dismiss",
                    "overview_open": False,
                    "qs_open": False,
                    "qs_visible_at": 0.0,
                    "wifi_open": False,
                    "esc_seen": 0,
                    "super_s_count": 0,
                    "hidden_decoy_visits": 0,
                }
            )
            smoke_res = run_ui_smoke(
                client,
                "gnome",
                timeout=5.0,
                report_dir=os.path.join(tmp.name, "g50-w89-fail"),
                capture_screenshot=False,
                injector=inj,
                allow_launch=False,
            )
            self.assertTrue(smoke_res["passed"], smoke_res)
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["tray"]["trigger_method"], "evdev_click")
            self.assertEqual(smoke_res["checks"]["wifi_popup"]["popup_name"], "Airplane Mode")
            self.assertEqual(state["super_s_count"], 0)
            self.assertFalse(state["overview_open"])
            # Hidden Overview subtree (60 decoys) should be pruned when searching SHOWING nodes!
            state["hidden_decoy_visits"] = 0
            client.find_nodes(
                app_regex="gnome-shell",
                role_regex=suite_mod.DE_PROFILES["gnome"]["wifi_popup"]["role"],
                name_regex=suite_mod.DE_PROFILES["gnome"]["wifi_popup"]["name"],
                required_states=("SHOWING",),
                deadline=time.monotonic() + 1.0,
            )
            self.assertEqual(state["hidden_decoy_visits"], 0, "hidden Overview subtree should be pruned")

            # Subtest B: System already CHECKED while Quick Settings finishes mapping -> must NOT send Super+S!
            state.update(
                {
                    "mode": "slow_checked_qs",
                    "overview_open": False,
                    "qs_open": False,
                    "qs_visible_at": 0.0,
                    "wifi_open": False,
                    "esc_seen": 0,
                    "super_s_count": 0,
                }
            )
            tray_b, pop_b = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["gnome"],
                de="gnome",
                injector=inj,
                screen_size=(1536, 960),
                tray_timeout=1.0,
                popup_timeout=1.5,
            )
            self.assertIsNotNone(pop_b, f"expected slow CHECKED Quick Settings to succeed: {tray_b}")
            self.assertEqual(state["super_s_count"], 0, "must not toggle already-CHECKED Quick Settings closed with Super+S")
            self.assertEqual(tray_b.get("trigger_method"), "evdev_click")

            # Subtest C: Overview stuck open blocks click #1 AND Super+S -> ESC + evdev_click_retry recovers!
            state.update(
                {
                    "mode": "click_retry_after_super_s",
                    "overview_open": True,
                    "qs_open": False,
                    "qs_visible_at": 0.0,
                    "wifi_open": False,
                    "esc_seen": 0,
                    "super_s_count": 0,
                }
            )
            tray_c, pop_c = suite_mod._open_wifi_popup(
                client,
                suite_mod.DE_PROFILES["gnome"],
                de="gnome",
                injector=inj,
                screen_size=(1536, 960),
                tray_timeout=1.0,
                popup_timeout=2.4,
            )
            self.assertIsNotNone(pop_c, f"expected ESC + evdev_click_retry recovery: {tray_c}")
            self.assertEqual(tray_c.get("trigger_method"), "evdev_click_retry")
            self.assertFalse(state["overview_open"])


if __name__ == "__main__":
    unittest.main()
