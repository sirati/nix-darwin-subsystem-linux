#!/usr/bin/env python3
"""
End-to-end live Unix-socket protocol self-test for wc-android-ime-bridge.

Tests BOTH:
  1. Native Wayland zwp_text_input_v3 wire protocol (using an in-process minimal
     Wayland wire-format mock server implementing wl_display, wl_registry,
     wl_seat, zwp_text_input_manager_v3, and zwp_text_input_v3!).
  2. Waycompose .holes IME proxy mode (verifying ime_enable / ime_cursor /
     ime_disable + streaming preedit / commit / delete_surrounding / done!).
"""

import json
import os
import select
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


# ---- Minimal Wayland wire-protocol mock compositor ----

def wl_pad(n: int) -> int:
    return (n + 3) & ~3


def wl_pack_str(s: str) -> bytes:
    raw = s.encode("utf-8") + b"\x00"
    pad = wl_pad(len(raw)) - len(raw)
    return struct.pack("<I", len(raw)) + raw + (b"\x00" * pad)


def wl_pack_msg(obj_id: int, opcode: int, payload: bytes = b"") -> bytes:
    size = 8 + len(payload)
    return struct.pack("<II", obj_id, (size << 16) | opcode) + payload


class MockWaylandCompositor:
    """Implements wl_display, wl_registry, wl_seat, zwp_text_input_manager_v3, zwp_text_input_v3."""

    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(sock_path)
        self.srv.listen(2)
        self.srv.setblocking(False)
        self.conn = None
        self.stop_evt = threading.Event()
        self.ti_id = None
        self.ti_ready = threading.Event()
        self.registry_id = None
        self.seat_id = None
        self.mgr_id = None
        self.requests = []
        self.req_cond = threading.Condition()
        self.pending_state = {}
        self.commits = []
        self.commit_serial = 0
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_evt.set()
        self.thread.join(timeout=3)
        if self.conn:
            try:
                self.conn.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass

    def send_event(self, obj_id: int, opcode: int, payload: bytes = b""):
        self.conn.sendall(wl_pack_msg(obj_id, opcode, payload))

    def send_ti_preedit(self, text: str, cbegin: int, cend: int):
        # zwp_text_input_v3::preedit_string (opcode 2)
        payload = wl_pack_str(text) + struct.pack("<ii", cbegin, cend)
        self.send_event(self.ti_id, 2, payload)

    def send_ti_commit(self, text: str):
        # zwp_text_input_v3::commit_string (opcode 3)
        self.send_event(self.ti_id, 3, wl_pack_str(text))

    def send_ti_delete(self, before: int, after: int):
        # zwp_text_input_v3::delete_surrounding_text (opcode 4)
        self.send_event(self.ti_id, 4, struct.pack("<II", before, after))

    def send_ti_done(self, serial: int):
        # zwp_text_input_v3::done (opcode 5)
        self.send_event(self.ti_id, 5, struct.pack("<I", serial))

    def wait_commits(self, count: int, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        with self.req_cond:
            while len(self.commits) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for {count} commits, got {self.commits}")
                self.req_cond.wait(rem)
            return list(self.commits)

    def _run(self):
        buf = bytearray()
        while not self.stop_evt.is_set():
            rlist = [self.srv] if self.conn is None else [self.conn]
            r, _, _ = select.select(rlist, [], [], 0.05)
            if not r:
                continue
            if self.conn is None and self.srv in r:
                self.conn, _ = self.srv.accept()
                self.conn.setblocking(True)
                continue
            if self.conn in r:
                try:
                    data = self.conn.recv(4096)
                except OSError:
                    break
                if not data:
                    break
                buf.extend(data)
                while len(buf) >= 8:
                    obj_id, size_op = struct.unpack_from("<II", buf, 0)
                    size = size_op >> 16
                    opcode = size_op & 0xFFFF
                    if size < 8 or len(buf) < size:
                        break
                    payload = bytes(buf[8:size])
                    del buf[:size]
                    self._handle_req(obj_id, opcode, payload)

    def _handle_req(self, obj_id: int, opcode: int, payload: bytes):
        if obj_id == 1:  # wl_display
            if opcode == 0:  # sync(callback: new_id)
                (cb_id,) = struct.unpack_from("<I", payload, 0)
                # wl_callback.done(serial) = opcode 0
                self.send_event(cb_id, 0, struct.pack("<I", 1))
                # wl_display.delete_id(id) = opcode 1
                self.send_event(1, 1, struct.pack("<I", cb_id))
            elif opcode == 1:  # get_registry(registry: new_id)
                (reg_id,) = struct.unpack_from("<I", payload, 0)
                self.registry_id = reg_id
                # wl_registry.global(name, interface, version) = opcode 0
                self.send_event(reg_id, 0, struct.pack("<I", 1) + wl_pack_str("wl_seat") + struct.pack("<I", 5))
                self.send_event(
                    reg_id,
                    0,
                    struct.pack("<I", 2) + wl_pack_str("zwp_text_input_manager_v3") + struct.pack("<I", 1),
                )
        elif obj_id == self.registry_id and opcode == 0:  # wl_registry.bind
            (name,) = struct.unpack_from("<I", payload, 0)
            (str_len,) = struct.unpack_from("<I", payload, 4)
            iface = payload[8 : 8 + str_len - 1].decode("utf-8")
            off = 8 + wl_pad(str_len)
            _ver, new_id = struct.unpack_from("<II", payload, off)
            if iface == "wl_seat":
                self.seat_id = new_id
            elif iface == "zwp_text_input_manager_v3":
                self.mgr_id = new_id
        elif obj_id == self.mgr_id and opcode == 1:  # get_text_input(id, seat)
            new_id, _seat = struct.unpack_from("<II", payload, 0)
            self.ti_id = new_id
            self.ti_ready.set()
        elif obj_id == self.ti_id:
            # zwp_text_input_v3 requests:
            # 0=destroy, 1=enable, 2=disable, 3=set_surrounding_text,
            # 4=set_text_change_cause, 5=set_content_type, 6=set_cursor_rectangle, 7=commit
            with self.req_cond:
                if opcode == 1:
                    self.pending_state["enabled"] = True
                elif opcode == 2:
                    self.pending_state["enabled"] = False
                elif opcode == 5:
                    hint, purpose = struct.unpack_from("<II", payload, 0)
                    self.pending_state["content_type"] = (hint, purpose)
                elif opcode == 6:
                    x, y, w, h = struct.unpack_from("<iiii", payload, 0)
                    self.pending_state["cursor_rect"] = (x, y, w, h)
                elif opcode == 7:
                    self.commit_serial += 1
                    snap = dict(self.pending_state)
                    snap["serial"] = self.commit_serial
                    self.commits.append(snap)
                    self.pending_state = {}
                    self.req_cond.notify_all()


class MockHolesServer:
    """Simulates Waycompose .holes IME proxy endpoint."""

    def __init__(self, sock_path: str):
        self.sock_path = sock_path
        self.srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.srv.bind(sock_path)
        self.srv.listen(2)
        self.srv.setblocking(False)
        self.conn = None
        self.stop_evt = threading.Event()
        self.received = []
        self.cond = threading.Condition()
        self.thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self.thread.start()

    def stop(self):
        self.stop_evt.set()
        self.thread.join(timeout=3)
        if self.conn:
            try:
                self.conn.close()
            except OSError:
                pass
        try:
            self.srv.close()
        except OSError:
            pass

    def push_event(self, obj: dict):
        self.conn.sendall((json.dumps(obj) + "\n").encode("utf-8"))

    def wait_received(self, count: int, timeout: float = 5.0):
        deadline = time.monotonic() + timeout
        with self.cond:
            while len(self.received) < count:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError(f"Timed out waiting for {count} .holes msgs, got {self.received}")
                self.cond.wait(rem)
            return list(self.received)

    def _run(self):
        buf = b""
        while not self.stop_evt.is_set():
            rlist = [self.srv] if self.conn is None else [self.conn]
            r, _, _ = select.select(rlist, [], [], 0.05)
            if not r:
                continue
            if self.conn is None and self.srv in r:
                self.conn, _ = self.srv.accept()
                self.conn.setblocking(True)
                continue
            if self.conn in r:
                try:
                    chunk = self.conn.recv(4096)
                except OSError:
                    break
                if not chunk:
                    break
                buf += chunk
                while b"\n" in buf:
                    line, buf = buf.split(b"\n", 1)
                    if not line:
                        continue
                    msg = json.loads(line.decode("utf-8"))
                    with self.cond:
                        self.received.append(msg)
                        self.cond.notify_all()
                    self.conn.sendall(b'{"ok":true,"streaming":true}\n')


def read_json_lines(sock: socket.socket, expected: int, timeout: float = 5.0):
    sock.settimeout(timeout)
    buf = b""
    out = []
    while len(out) < expected:
        chunk = sock.recv(4096)
        if not chunk:
            raise EOFError(f"EOF after {len(out)} lines (expected {expected}): {out}")
        buf += chunk
        while b"\n" in buf:
            line, buf = buf.split(b"\n", 1)
            if line:
                out.append(json.loads(line.decode("utf-8")))
    return out


def wait_for_socket(path: str, timeout: float = 5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if os.path.exists(path):
            return
        time.sleep(0.02)
    raise TimeoutError(f"Socket {path} did not appear")


def test_wayland_bridge(bridge_bin: str):
    with tempfile.TemporaryDirectory(prefix="wc-ime-wl-test-") as td:
        wl_sock = os.path.join(td, "wayland-test")
        ime_sock = os.path.join(td, "waycompose-ime")

        comp = MockWaylandCompositor(wl_sock)
        comp.start()
        proc = subprocess.Popen(
            [
                bridge_bin,
                "--socket",
                ime_sock,
                "--wayland-display",
                wl_sock,
                "--scale",
                "2",
                "--verbose",
            ],
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_socket(ime_sock)
            assert comp.ti_ready.wait(timeout=5.0), "Bridge did not bind zwp_text_input_v3"

            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.connect(ime_sock)
            try:
                # 1. Android sends enable (password + multiline flags = 0x20081)
                enable_msg = {
                    "op": "enable",
                    "package": "com.example.chat",
                    "input_type": 0x00020081,
                    "ime_options": 6,
                    "x": 200,
                    "y": 400,
                    "w": 4,
                    "h": 48,
                }
                cli.sendall((json.dumps(enable_msg) + "\n").encode("utf-8"))

                commits = comp.wait_commits(1)
                assert commits[0]["enabled"] is True, commits[0]
                # Scale=2 divides (200,400,4,48) -> (100,200,2,24)
                assert commits[0]["cursor_rect"] == (100, 200, 2, 24), commits[0]
                # Password (purpose=8), hidden(0x40)|sensitive(0x80)|multiline(0x200) = 0x2c0
                assert commits[0]["content_type"] == (0x2C0, 8), commits[0]

                # 2. Android sends cursor update
                cli.sendall(b'{"op":"cursor","x":300,"y":500,"w":2,"h":40}\n')
                commits = comp.wait_commits(2)
                assert commits[1]["cursor_rect"] == (150, 250, 1, 20), commits[1]

                # 3. Wayland compositor sends CJK preedit + done
                preedit_text = "にほんご"
                comp.send_ti_preedit(preedit_text, 6, 12)
                comp.send_ti_done(2)

                msgs = read_json_lines(cli, 2)
                assert msgs[0] == {
                    "op": "preedit",
                    "text": preedit_text,
                    "cursor_begin": 6,
                    "cursor_end": 12,
                }, msgs
                assert msgs[1] == {"op": "done"}, msgs

                # 4. Wayland compositor sends delete_surrounding + commit + done (no preedit -> implicit clear!)
                comp.send_ti_delete(3, 0)
                comp.send_ti_commit("日本語")
                comp.send_ti_done(2)

                msgs = read_json_lines(cli, 4)
                assert msgs[0] == {"op": "delete_surrounding", "before": 3, "after": 0}, msgs
                assert msgs[1] == {"op": "commit", "text": "日本語"}, msgs
                assert msgs[2] == {"op": "preedit", "text": "", "cursor_begin": 0, "cursor_end": 0}, msgs
                assert msgs[3] == {"op": "done"}, msgs

                # 5. Audit #7: oversized >64KiB line is discarded cleanly through its
                #    terminating newline without desynchronizing the following command,
                #    and extreme 64-bit cursor dimensions clamp cleanly instead of wrapping.
                oversized = b'{"op":"enable","package":"' + (b"A" * 70000) + b'"}\n'
                valid_after = b'{"op":"cursor","x":400,"y":600,"w":4294967296,"h":80}\n'
                cli.sendall(oversized + valid_after)
                commits = comp.wait_commits(3)
                # Scale=2 divides (400,600,INT32_MAX,80) -> (200,300,1073741824,40)
                assert commits[2]["cursor_rect"][0] == 200, commits[2]
                assert commits[2]["cursor_rect"][1] == 300, commits[2]
                assert commits[2]["cursor_rect"][2] >= 1, commits[2]
                assert commits[2]["cursor_rect"][3] == 40, commits[2]

                # 6. Android sends disable
                cli.sendall(b'{"op":"disable"}\n')
                commits = comp.wait_commits(4)
                assert commits[3]["enabled"] is False, commits[3]
            finally:
                cli.close()
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
            comp.stop()
            if proc.returncode not in (0, -15):
                raise AssertionError(f"Bridge exited with {proc.returncode}:\n{stderr}")
    print("PASS: Wayland zwp_text_input_v3 bridge round-trip (enable, cursor, CJK preedit, delete+commit, disable)")


def test_holes_proxy(bridge_bin: str):
    with tempfile.TemporaryDirectory(prefix="wc-ime-holes-test-") as td:
        holes_sock = os.path.join(td, "wayland-0.holes")
        ime_sock = os.path.join(td, "waycompose-ime")

        holes = MockHolesServer(holes_sock)
        holes.start()
        proc = subprocess.Popen(
            [
                bridge_bin,
                "--socket",
                ime_sock,
                "--no-wayland",
                "--holes-socket",
                holes_sock,
                "--verbose",
            ],
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            wait_for_socket(ime_sock)
            cli = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            cli.connect(ime_sock)
            try:
                cli.sendall(
                    b'{"op":"enable","package":"org.mozilla.firefox","input_type":17,"ime_options":2,"x":10,"y":20,"w":2,"h":24}\n'
                )
                recvd = holes.wait_received(1)
                assert recvd[0]["cmd"] == "ime_enable", recvd
                assert recvd[0]["package"] == "org.mozilla.firefox", recvd

                cli.sendall(b'{"op":"cursor","x":50,"y":60,"w":2,"h":24}\n')
                recvd = holes.wait_received(2)
                assert recvd[1] == {"cmd": "ime_cursor", "x": 50, "y": 60, "w": 2, "h": 24}, recvd

                # Push IME composition from .holes -> bridge -> Android
                holes.push_event({"op": "preedit", "text": "한글", "cursor_begin": 0, "cursor_end": 6})
                holes.push_event({"op": "done"})
                msgs = read_json_lines(cli, 2)
                assert msgs[0] == {"op": "preedit", "text": "한글", "cursor_begin": 0, "cursor_end": 6}, msgs
                assert msgs[1] == {"op": "done"}, msgs

                holes.push_event({"op": "commit", "text": "한국어"})
                holes.push_event({"op": "done"})
                msgs = read_json_lines(cli, 2)
                assert msgs[0] == {"op": "commit", "text": "한국어"}, msgs
                assert msgs[1] == {"op": "done"}, msgs

                cli.sendall(b'{"op":"disable"}\n')
                recvd = holes.wait_received(3)
                assert recvd[2] == {"cmd": "ime_disable"}, recvd
            finally:
                cli.close()
        finally:
            proc.terminate()
            _, stderr = proc.communicate(timeout=5)
            holes.stop()
            if proc.returncode not in (0, -15):
                raise AssertionError(f"Bridge exited with {proc.returncode}:\n{stderr}")
    print("PASS: Waycompose .holes IME proxy round-trip (ime_enable, ime_cursor, Hangul preedit/commit, ime_disable)")


def main():
    if len(sys.argv) != 2:
        print(f"usage: {sys.argv[0]} /path/to/wc-android-ime-bridge", file=sys.stderr)
        return 2
    bridge_bin = sys.argv[1]
    test_wayland_bridge(bridge_bin)
    test_holes_proxy(bridge_bin)
    return 0


if __name__ == "__main__":
    sys.exit(main())
