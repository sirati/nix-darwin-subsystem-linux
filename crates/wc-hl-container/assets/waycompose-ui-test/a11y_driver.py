#!/usr/bin/env python3
"""Pure-Python stdlib D-Bus wire client and AT-SPI2 UI test driver.

Zero external dependencies: speaks raw AF_UNIX D-Bus wire protocol with
EXTERNAL SASL authentication, full D-Bus marshal/unmarshal (LE & BE),
org.a11y.Bus activation, and org.a11y.atspi.{Accessible,Component,Action,Text}
tree inspection & interaction.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import socket
import stat
import struct
import subprocess
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple

# ---- D-Bus wire constants ----

MSG_TYPE_METHOD_CALL = 1
MSG_TYPE_METHOD_RETURN = 2
MSG_TYPE_ERROR = 3
MSG_TYPE_SIGNAL = 4

HDR_PATH = 1
HDR_INTERFACE = 2
HDR_MEMBER = 3
HDR_ERROR_NAME = 4
HDR_REPLY_SERIAL = 5
HDR_DESTINATION = 6
HDR_SENDER = 7
HDR_SIGNATURE = 8
HDR_UNIX_FDS = 9

HDR_FIELD_SIGS = {
    HDR_PATH: "o",
    HDR_INTERFACE: "s",
    HDR_MEMBER: "s",
    HDR_ERROR_NAME: "s",
    HDR_REPLY_SERIAL: "u",
    HDR_DESTINATION: "s",
    HDR_SENDER: "s",
    HDR_SIGNATURE: "g",
    HDR_UNIX_FDS: "u",
}

DBUS_BUS_NAME = "org.freedesktop.DBus"
DBUS_BUS_PATH = "/org/freedesktop/DBus"
DBUS_BUS_IFACE = "org.freedesktop.DBus"
DBUS_PROPS_IFACE = "org.freedesktop.DBus.Properties"

A11Y_BUS_NAME = "org.a11y.Bus"
A11Y_BUS_PATH = "/org/a11y/bus"
A11Y_BUS_IFACE = "org.a11y.Bus"
A11Y_STATUS_IFACE = "org.a11y.Status"

ATSPI_REGISTRY_BUS = "org.a11y.atspi.Registry"
ATSPI_ROOT_PATH = "/org/a11y/atspi/accessible/root"
ATSPI_ACCESSIBLE_IFACE = "org.a11y.atspi.Accessible"
ATSPI_COMPONENT_IFACE = "org.a11y.atspi.Component"
ATSPI_ACTION_IFACE = "org.a11y.atspi.Action"
ATSPI_TEXT_IFACE = "org.a11y.atspi.Text"

COORD_TYPE_SCREEN = 0
COORD_TYPE_WINDOW = 1

# Standard AT-SPI2 state enum indices (atspi-constants.h)
ATSPI_STATE_NAMES: Dict[int, str] = {
    0: "INVALID",
    1: "ACTIVE",
    2: "ARMED",
    3: "BUSY",
    4: "CHECKED",
    5: "COLLAPSED",
    6: "DEFUNCT",
    7: "EDITABLE",
    8: "ENABLED",
    9: "EXPANDABLE",
    10: "EXPANDED",
    11: "FOCUSABLE",
    12: "FOCUSED",
    13: "HAS_TOOLTIP",
    14: "HORIZONTAL",
    15: "ICONIFIED",
    16: "MODAL",
    17: "MULTI_LINE",
    18: "MULTISELECTABLE",
    19: "OPAQUE",
    20: "PRESSED",
    21: "RESIZABLE",
    22: "SELECTABLE",
    23: "SELECTED",
    24: "SENSITIVE",
    25: "SHOWING",
    26: "SINGLE_LINE",
    27: "STALE",
    28: "TRANSIENT",
    29: "VERTICAL",
    30: "VISIBLE",
    31: "MANAGES_DESCENDANTS",
    32: "INDETERMINATE",
    33: "REQUIRED",
    34: "TRUNCATED",
    35: "ANIMATED",
    36: "INVALID_ENTRY",
    37: "SUPPORTS_AUTOCOMPLETION",
    38: "SELECTABLE_TEXT",
    39: "IS_DEFAULT",
    40: "VISITED",
    41: "CHECKABLE",
    42: "HAS_POPUP",
    43: "READ_ONLY",
}

# Common AT-SPI2 role IDs (atspi-constants.h)
ATSPI_ROLE_NAMES: Dict[int, str] = {
    0: "invalid",
    1: "accelerator label",
    2: "alert",
    3: "animation",
    4: "arrow",
    5: "calendar",
    6: "canvas",
    7: "check box",
    8: "check menu item",
    9: "color chooser",
    10: "column header",
    11: "combo box",
    12: "date editor",
    13: "desktop icon",
    14: "desktop frame",
    15: "dial",
    16: "dialog",
    17: "directory pane",
    18: "drawing area",
    19: "file chooser",
    20: "filler",
    21: "filler",
    22: "font chooser",
    23: "frame",
    24: "glass pane",
    25: "html container",
    26: "icon",
    27: "image",
    28: "internal frame",
    29: "label",
    30: "list",
    31: "list item",
    32: "menu",
    33: "menu bar",
    34: "menu item",
    35: "option pane",
    36: "page tab",
    37: "page tab list",
    38: "panel",
    39: "password text",
    40: "popup menu",
    41: "popup menu",
    42: "progress bar",
    43: "push button",
    44: "radio button",
    45: "radio menu item",
    46: "root pane",
    47: "row header",
    48: "scroll bar",
    49: "scroll pane",
    50: "separator",
    51: "slider",
    52: "spin button",
    53: "split pane",
    54: "status bar",
    55: "table",
    56: "table cell",
    57: "table column header",
    58: "table row header",
    59: "tearoff menu item",
    60: "terminal",
    61: "text",
    62: "toggle button",
    63: "tool bar",
    64: "tool tip",
    65: "tree",
    66: "tree table",
    67: "unknown",
    68: "viewport",
    69: "window",
    70: "extended",
    71: "header",
    72: "footer",
    73: "paragraph",
    74: "ruler",
    75: "application",
    76: "autocomplete",
    77: "editbar",
    78: "embedded",
    79: "entry",
    80: "chart",
    81: "caption",
    82: "document frame",
    83: "heading",
    84: "page",
    85: "section",
    86: "redundant object",
    87: "form",
    88: "link",
    89: "input method window",
    90: "table row",
    91: "tree item",
    92: "document spreadsheet",
    93: "document presentation",
    94: "document text",
    95: "document web",
    96: "document email",
    97: "comment",
    98: "list box",
    99: "grouping",
    100: "image map",
    101: "notification",
    102: "info bar",
    103: "level bar",
    104: "title bar",
    105: "block quote",
    106: "audio",
    107: "video",
    108: "definition",
    109: "article",
    110: "landmark",
    111: "log",
    112: "marquee",
    113: "math",
    114: "rating",
    115: "timer",
    116: "static",
    117: "math fraction",
    118: "math root",
    119: "subscript",
    120: "superscript",
    121: "description list",
    122: "description term",
    123: "description value",
    124: "footnote",
    125: "content deletion",
    126: "content insertion",
    127: "mark",
    128: "suggestion",
    129: "push button menu",
}

# wc-hl-manager OP_EVDEV_INJECT constants (crates/wc-hl-container/src/protocol.rs)
OP_EVDEV_INJECT = 98
EVDEV_INJECT_KEY = 1
EVDEV_INJECT_ABS_MOTION = 2
EVDEV_INJECT_BUTTON = 3
EVDEV_ABS_MAX = 65535

# Linux evdev key / button codes (linux/input-event-codes.h)
KEY_ESC = 1
KEY_ENTER = 28
KEY_A = 30
KEY_S = 31
KEY_SPACE = 57
KEY_LEFTMETA = 125
BTN_LEFT = 0x110


class DbusError(RuntimeError):
    """D-Bus remote or protocol error."""

    def __init__(self, name: str, message: str = "") -> None:
        self.error_name = name
        self.error_message = message
        super().__init__(f"{name}: {message}" if message else name)


@dataclass
class DbusVariant:
    """Explicitly typed D-Bus variant wrapper."""

    signature: str
    value: Any


@dataclass
class DbusMessage:
    """Decoded D-Bus wire message."""

    endian: str
    msg_type: int
    flags: int
    serial: int
    path: Optional[str] = None
    interface: Optional[str] = None
    member: Optional[str] = None
    error_name: Optional[str] = None
    reply_serial: Optional[int] = None
    destination: Optional[str] = None
    sender: Optional[str] = None
    signature: str = ""
    body: Tuple[Any, ...] = ()


# ---- Signature parsing & alignment helpers ----


def split_signature(sig: str) -> List[str]:
    """Split a D-Bus signature into top-level complete type strings."""
    out: List[str] = []
    i = 0
    n = len(sig)
    while i < n:
        start = i
        ch = sig[i]
        if ch == "a":
            i += 1
            if i >= n:
                raise ValueError(f"incomplete array signature: {sig!r}")
            sub = _consume_one_type(sig, i)
            i = sub
            out.append(sig[start:i])
        elif ch in ("(", "{"):
            i = _consume_one_type(sig, i)
            out.append(sig[start:i])
        else:
            i += 1
            out.append(ch)
    return out


def _consume_one_type(sig: str, idx: int) -> int:
    n = len(sig)
    if idx >= n:
        raise ValueError(f"unexpected end of signature: {sig!r}")
    ch = sig[idx]
    if ch == "a":
        return _consume_one_type(sig, idx + 1)
    if ch == "(":
        depth = 1
        idx += 1
        while idx < n and depth > 0:
            if sig[idx] == "(":
                depth += 1
            elif sig[idx] == ")":
                depth -= 1
            idx += 1
        if depth != 0:
            raise ValueError(f"unclosed struct in signature: {sig!r}")
        return idx
    if ch == "{":
        depth = 1
        idx += 1
        while idx < n and depth > 0:
            if sig[idx] == "{":
                depth += 1
            elif sig[idx] == "}":
                depth -= 1
            idx += 1
        if depth != 0:
            raise ValueError(f"unclosed dict entry in signature: {sig!r}")
        return idx
    return idx + 1


def signature_alignment(t: str) -> int:
    """Return D-Bus wire alignment in bytes for a complete type string."""
    ch = t[0]
    if ch in ("y", "g", "v"):
        return 1
    if ch in ("n", "q"):
        return 2
    if ch in ("b", "i", "u", "h", "s", "o", "a"):
        return 4
    if ch in ("x", "t", "d", "(", "{"):
        return 8
    raise ValueError(f"unknown D-Bus type: {t!r}")


# ---- D-Bus binary marshaling / unmarshaling ----


class DbusWriter:
    """D-Bus binary wire encoder supporting little-endian and big-endian."""

    def __init__(self, endian: str = "l") -> None:
        if endian not in ("l", "B"):
            raise ValueError(f"invalid endianness: {endian!r}")
        self.endian = endian
        self._prefix = "<" if endian == "l" else ">"
        self.buf = bytearray()

    def align(self, boundary: int) -> None:
        rem = len(self.buf) % boundary
        if rem:
            self.buf.extend(b"\x00" * (boundary - rem))

    def write_value(self, sig: str, value: Any) -> None:
        ch = sig[0]
        if ch == "y":
            self.buf.append(int(value) & 0xFF)
        elif ch == "b":
            self.align(4)
            self.buf.extend(struct.pack(self._prefix + "I", 1 if value else 0))
        elif ch == "n":
            self.align(2)
            self.buf.extend(struct.pack(self._prefix + "h", int(value)))
        elif ch == "q":
            self.align(2)
            self.buf.extend(struct.pack(self._prefix + "H", int(value)))
        elif ch == "i":
            self.align(4)
            self.buf.extend(struct.pack(self._prefix + "i", int(value)))
        elif ch in ("u", "h"):
            self.align(4)
            self.buf.extend(struct.pack(self._prefix + "I", int(value)))
        elif ch == "x":
            self.align(8)
            self.buf.extend(struct.pack(self._prefix + "q", int(value)))
        elif ch == "t":
            self.align(8)
            self.buf.extend(struct.pack(self._prefix + "Q", int(value)))
        elif ch == "d":
            self.align(8)
            self.buf.extend(struct.pack(self._prefix + "d", float(value)))
        elif ch in ("s", "o"):
            raw = value.encode("utf-8") if isinstance(value, str) else bytes(value)
            self.align(4)
            self.buf.extend(struct.pack(self._prefix + "I", len(raw)))
            self.buf.extend(raw)
            self.buf.append(0)
        elif ch == "g":
            raw = value.encode("ascii") if isinstance(value, str) else bytes(value)
            if len(raw) > 255:
                raise ValueError("D-Bus signature exceeds 255 bytes")
            self.buf.append(len(raw))
            self.buf.extend(raw)
            self.buf.append(0)
        elif ch == "v":
            if not isinstance(value, DbusVariant):
                raise TypeError(f"variant requires DbusVariant, got {type(value).__name__}")
            self.write_value("g", value.signature)
            self.write_value(value.signature, value.value)
        elif ch == "a":
            elem_sig = sig[1:]
            elem_align = signature_alignment(elem_sig)
            self.align(4)
            len_pos = len(self.buf)
            self.buf.extend(b"\x00\x00\x00\x00")
            self.align(elem_align)
            body_start = len(self.buf)
            if elem_sig.startswith("{"):
                items = value.items() if isinstance(value, dict) else value
                for k, v in items:
                    self.write_value(elem_sig, (k, v))
            elif elem_sig == "y" and isinstance(value, (bytes, bytearray)):
                self.buf.extend(value)
            else:
                for item in value:
                    self.write_value(elem_sig, item)
            byte_len = len(self.buf) - body_start
            self.buf[len_pos : len_pos + 4] = struct.pack(self._prefix + "I", byte_len)
        elif ch == "(":
            self.align(8)
            inner_types = split_signature(sig[1:-1])
            if len(value) != len(inner_types):
                raise ValueError(f"struct {sig} expects {len(inner_types)} items, got {len(value)}")
            for sub_t, sub_v in zip(inner_types, value):
                self.write_value(sub_t, sub_v)
        elif ch == "{":
            self.align(8)
            inner_types = split_signature(sig[1:-1])
            if len(inner_types) != 2:
                raise ValueError(f"invalid dict entry signature: {sig}")
            self.write_value(inner_types[0], value[0])
            self.write_value(inner_types[1], value[1])
        else:
            raise ValueError(f"unsupported D-Bus type: {sig!r}")

    def write_tuple(self, sig: str, values: Sequence[Any]) -> None:
        types = split_signature(sig)
        if len(types) != len(values):
            raise ValueError(f"signature {sig!r} expects {len(types)} args, got {len(values)}")
        for t, v in zip(types, values):
            self.write_value(t, v)

    def finish(self) -> bytes:
        return bytes(self.buf)


class DbusReader:
    """D-Bus binary wire decoder supporting little-endian and big-endian."""

    def __init__(self, data: bytes, endian: str = "l", offset: int = 0) -> None:
        if endian not in ("l", "B"):
            raise ValueError(f"invalid endianness: {endian!r}")
        self.endian = endian
        self._prefix = "<" if endian == "l" else ">"
        self.data = data
        self.pos = offset

    def align(self, boundary: int) -> None:
        rem = self.pos % boundary
        if rem:
            self.pos += boundary - rem

    def _take(self, n: int) -> bytes:
        end = self.pos + n
        if end > len(self.data):
            raise ValueError(f"truncated D-Bus message at offset {self.pos} (need {n} bytes)")
        chunk = self.data[self.pos : end]
        self.pos = end
        return chunk

    def read_value(self, sig: str) -> Any:
        ch = sig[0]
        if ch == "y":
            return self._take(1)[0]
        if ch == "b":
            self.align(4)
            return bool(struct.unpack(self._prefix + "I", self._take(4))[0])
        if ch == "n":
            self.align(2)
            return struct.unpack(self._prefix + "h", self._take(2))[0]
        if ch == "q":
            self.align(2)
            return struct.unpack(self._prefix + "H", self._take(2))[0]
        if ch == "i":
            self.align(4)
            return struct.unpack(self._prefix + "i", self._take(4))[0]
        if ch in ("u", "h"):
            self.align(4)
            return struct.unpack(self._prefix + "I", self._take(4))[0]
        if ch == "x":
            self.align(8)
            return struct.unpack(self._prefix + "q", self._take(8))[0]
        if ch == "t":
            self.align(8)
            return struct.unpack(self._prefix + "Q", self._take(8))[0]
        if ch == "d":
            self.align(8)
            return struct.unpack(self._prefix + "d", self._take(8))[0]
        if ch in ("s", "o"):
            self.align(4)
            length = struct.unpack(self._prefix + "I", self._take(4))[0]
            raw = self._take(length)
            nul = self._take(1)
            if nul != b"\x00":
                raise ValueError("missing NUL terminator on D-Bus string")
            return raw.decode("utf-8", errors="replace")
        if ch == "g":
            length = self._take(1)[0]
            raw = self._take(length)
            nul = self._take(1)
            if nul != b"\x00":
                raise ValueError("missing NUL terminator on D-Bus signature")
            return raw.decode("ascii")
        if ch == "v":
            inner_sig = self.read_value("g")
            return self.read_value(inner_sig)
        if ch == "a":
            elem_sig = sig[1:]
            elem_align = signature_alignment(elem_sig)
            self.align(4)
            byte_len = struct.unpack(self._prefix + "I", self._take(4))[0]
            self.align(elem_align)
            end_pos = self.pos + byte_len
            if end_pos > len(self.data):
                raise ValueError(f"array length {byte_len} exceeds message bounds")
            if elem_sig == "y":
                return self._take(byte_len)
            if elem_sig.startswith("{"):
                out_dict: Dict[Any, Any] = {}
                while self.pos < end_pos:
                    k, v = self.read_value(elem_sig)
                    out_dict[k] = v
                return out_dict
            out_list: List[Any] = []
            while self.pos < end_pos:
                out_list.append(self.read_value(elem_sig))
            return out_list
        if ch == "(":
            self.align(8)
            inner_types = split_signature(sig[1:-1])
            return tuple(self.read_value(t) for t in inner_types)
        if ch == "{":
            self.align(8)
            inner_types = split_signature(sig[1:-1])
            return (self.read_value(inner_types[0]), self.read_value(inner_types[1]))
        raise ValueError(f"unsupported D-Bus type: {sig!r}")

    def read_tuple(self, sig: str) -> Tuple[Any, ...]:
        if not sig:
            return ()
        return tuple(self.read_value(t) for t in split_signature(sig))


def encode_message(
    msg_type: int,
    serial: int,
    *,
    flags: int = 0,
    path: Optional[str] = None,
    interface: Optional[str] = None,
    member: Optional[str] = None,
    error_name: Optional[str] = None,
    reply_serial: Optional[int] = None,
    destination: Optional[str] = None,
    sender: Optional[str] = None,
    signature: str = "",
    body_args: Sequence[Any] = (),
    endian: str = "l",
) -> bytes:
    """Encode a complete D-Bus wire frame."""
    body_writer = DbusWriter(endian=endian)
    if signature:
        body_writer.write_tuple(signature, body_args)
    body_bytes = body_writer.finish()

    fields: List[Tuple[int, DbusVariant]] = []
    if path is not None:
        fields.append((HDR_PATH, DbusVariant("o", path)))
    if interface is not None:
        fields.append((HDR_INTERFACE, DbusVariant("s", interface)))
    if member is not None:
        fields.append((HDR_MEMBER, DbusVariant("s", member)))
    if error_name is not None:
        fields.append((HDR_ERROR_NAME, DbusVariant("s", error_name)))
    if reply_serial is not None:
        fields.append((HDR_REPLY_SERIAL, DbusVariant("u", reply_serial)))
    if destination is not None:
        fields.append((HDR_DESTINATION, DbusVariant("s", destination)))
    if sender is not None:
        fields.append((HDR_SENDER, DbusVariant("s", sender)))
    if signature:
        fields.append((HDR_SIGNATURE, DbusVariant("g", signature)))

    hdr = DbusWriter(endian=endian)
    hdr.buf.append(ord(endian))
    hdr.buf.append(msg_type & 0xFF)
    hdr.buf.append(flags & 0xFF)
    hdr.buf.append(1)  # protocol major version
    hdr.write_value("u", len(body_bytes))
    hdr.write_value("u", serial)
    hdr.write_value("a(yv)", fields)
    hdr.align(8)
    hdr.buf.extend(body_bytes)
    return hdr.finish()


def decode_message(frame: bytes) -> DbusMessage:
    """Decode a complete D-Bus wire frame into a DbusMessage."""
    if len(frame) < 16:
        raise ValueError("D-Bus frame shorter than 16-byte header")
    endian = chr(frame[0])
    if endian not in ("l", "B"):
        raise ValueError(f"invalid D-Bus endian byte: {frame[0]!r}")
    msg_type = frame[1]
    flags = frame[2]
    prefix = "<" if endian == "l" else ">"
    body_len, serial = struct.unpack(prefix + "II", frame[4:12])
    r = DbusReader(frame, endian=endian, offset=12)
    raw_fields = r.read_value("a(yv)")
    r.align(8)
    if r.pos + body_len > len(frame):
        raise ValueError("D-Bus frame body length exceeds buffer")

    msg = DbusMessage(endian=endian, msg_type=msg_type, flags=flags, serial=serial)
    for code, val in raw_fields:
        if code == HDR_PATH:
            msg.path = val
        elif code == HDR_INTERFACE:
            msg.interface = val
        elif code == HDR_MEMBER:
            msg.member = val
        elif code == HDR_ERROR_NAME:
            msg.error_name = val
        elif code == HDR_REPLY_SERIAL:
            msg.reply_serial = val
        elif code == HDR_DESTINATION:
            msg.destination = val
        elif code == HDR_SENDER:
            msg.sender = val
        elif code == HDR_SIGNATURE:
            msg.signature = val

    if body_len > 0 and msg.signature:
        body_reader = DbusReader(frame[r.pos : r.pos + body_len], endian=endian, offset=0)
        msg.body = body_reader.read_tuple(msg.signature)
    return msg


def parse_unix_bus_address(address: str) -> Tuple[str, bool]:
    """Parse a D-Bus unix address into (target, is_abstract)."""
    for entry in address.split(";"):
        entry = entry.strip()
        if not entry.startswith("unix:"):
            continue
        kv_part = entry[5:]
        params: Dict[str, str] = {}
        for pair in kv_part.split(","):
            if "=" in pair:
                k, v = pair.split("=", 1)
                params[k] = urllib.parse.unquote(v)
        if "path" in params:
            return params["path"], False
        if "abstract" in params:
            return params["abstract"], True
    raise ValueError(f"unsupported D-Bus address (expected unix:path= or unix:abstract=): {address!r}")


def default_session_bus_address() -> str:
    env_addr = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
    if env_addr:
        return env_addr
    runtime = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    return f"unix:path={runtime}/bus"


class DbusConnection:
    """Synchronous AF_UNIX D-Bus client speaking EXTERNAL SASL."""

    def __init__(self, address: str, timeout: float = 5.0) -> None:
        self.address = address
        self.timeout = timeout
        self._serial = 1
        self.unique_name: Optional[str] = None
        target, is_abstract = parse_unix_bus_address(address)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout)
        sock_addr: Any = ("\0" + target) if is_abstract else target
        self._sock.connect(sock_addr)
        self._rx_buf = bytearray()
        self._authenticate_external()
        self.unique_name = self.call(DBUS_BUS_NAME, DBUS_BUS_PATH, DBUS_BUS_IFACE, "Hello")[0]

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "DbusConnection":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _next_serial(self) -> int:
        s = self._serial
        self._serial += 1
        return s

    def _readline_crlf(self) -> bytes:
        while True:
            idx = self._rx_buf.find(b"\r\n")
            if idx != -1:
                line = bytes(self._rx_buf[:idx])
                del self._rx_buf[: idx + 2]
                return line
            chunk = self._sock.recv(4096)
            if not chunk:
                raise ConnectionError("EOF during D-Bus SASL authentication")
            self._rx_buf.extend(chunk)

    def _authenticate_external(self) -> None:
        uid_hex = str(os.getuid()).encode("ascii").hex()
        self._sock.sendall(b"\x00AUTH EXTERNAL " + uid_hex.encode("ascii") + b"\r\n")
        resp = self._readline_crlf()
        if resp.startswith(b"DATA"):
            self._sock.sendall(b"DATA\r\n")
            resp = self._readline_crlf()
        if not resp.startswith(b"OK"):
            raise DbusError("org.freedesktop.DBus.Error.AuthFailed", resp.decode("utf-8", errors="replace"))
        self._sock.sendall(b"BEGIN\r\n")

    def _fill_at_least(self, n: int) -> None:
        while len(self._rx_buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise ConnectionError("EOF while reading D-Bus message")
            self._rx_buf.extend(chunk)

    def recv_message(self, timeout: Optional[float] = None) -> DbusMessage:
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            self._fill_at_least(16)
            endian = chr(self._rx_buf[0])
            prefix = "<" if endian == "l" else ">"
            body_len = struct.unpack(prefix + "I", self._rx_buf[4:8])[0]
            fields_len = struct.unpack(prefix + "I", self._rx_buf[12:16])[0]
            hdr_total = 16 + fields_len
            pad = (8 - (hdr_total % 8)) % 8
            total = hdr_total + pad + body_len
            self._fill_at_least(total)
            frame = bytes(self._rx_buf[:total])
            del self._rx_buf[:total]
            return decode_message(frame)
        finally:
            if timeout is not None:
                self._sock.settimeout(self.timeout)

    def call(
        self,
        destination: str,
        path: str,
        interface: str,
        member: str,
        signature: str = "",
        args: Sequence[Any] = (),
        timeout: Optional[float] = None,
    ) -> Tuple[Any, ...]:
        serial = self._next_serial()
        frame = encode_message(
            MSG_TYPE_METHOD_CALL,
            serial,
            destination=destination,
            path=path,
            interface=interface,
            member=member,
            signature=signature,
            body_args=args,
        )
        self._sock.sendall(frame)
        eff_timeout = timeout if timeout is not None else self.timeout
        deadline = time.monotonic() + max(0.001, eff_timeout)
        while True:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"D-Bus call timed out: {destination} {path} {interface}.{member}")
            try:
                msg = self.recv_message(timeout=rem)
            except socket.timeout as exc:
                raise TimeoutError(
                    f"D-Bus call timed out: {destination} {path} {interface}.{member}"
                ) from exc
            if msg.reply_serial == serial:
                if msg.msg_type == MSG_TYPE_ERROR:
                    detail = str(msg.body[0]) if msg.body else ""
                    raise DbusError(msg.error_name or "org.freedesktop.DBus.Error.Failed", detail)
                return msg.body

    def get_property(
        self,
        destination: str,
        path: str,
        interface: str,
        prop: str,
        *,
        timeout: Optional[float] = None,
    ) -> Any:
        return self.call(
            destination,
            path,
            DBUS_PROPS_IFACE,
            "Get",
            "ss",
            (interface, prop),
            timeout=timeout,
        )[0]

    def set_property(
        self,
        destination: str,
        path: str,
        interface: str,
        prop: str,
        value_sig: str,
        value: Any,
        *,
        timeout: Optional[float] = None,
    ) -> None:
        self.call(
            destination,
            path,
            DBUS_PROPS_IFACE,
            "Set",
            "ssv",
            (interface, prop, DbusVariant(value_sig, value)),
            timeout=timeout,
        )

    def get_all_properties(
        self,
        destination: str,
        path: str,
        interface: str,
        *,
        timeout: Optional[float] = None,
    ) -> Dict[str, Any]:
        return self.call(
            destination,
            path,
            DBUS_PROPS_IFACE,
            "GetAll",
            "s",
            (interface,),
            timeout=timeout,
        )[0]


# ---- AT-SPI2 domain model & driver ----


def decode_atspi_states(state_words: Sequence[int]) -> Set[str]:
    """Decode AT-SPI2 GetState() `au` bitmask words into state names."""
    names: Set[str] = set()
    for word_idx, word in enumerate(state_words):
        base = word_idx * 32
        for bit in range(32):
            if word & (1 << bit):
                state_id = base + bit
                names.add(ATSPI_STATE_NAMES.get(state_id, f"STATE_{state_id}"))
    return names


@dataclass
class A11yAction:
    index: int
    name: str
    description: str = ""
    keybinding: str = ""


@dataclass
class A11yNode:
    bus_name: str
    path: str
    app_name: str = ""
    name: str = ""
    description: str = ""
    role_id: int = 0
    role_name: str = ""
    states: Set[str] = field(default_factory=set)
    extents: Optional[Tuple[int, int, int, int]] = None
    actions: List[A11yAction] = field(default_factory=list)
    text: Optional[str] = None
    interfaces: List[str] = field(default_factory=list)
    children: List["A11yNode"] = field(default_factory=list)

    @property
    def has_nonzero_extents(self) -> bool:
        return self.extents is not None and self.extents[2] > 0 and self.extents[3] > 0

    @property
    def is_showing(self) -> bool:
        return "SHOWING" in self.states

    @property
    def center(self) -> Optional[Tuple[int, int]]:
        if not self.has_nonzero_extents or self.extents is None:
            return None
        x, y, w, h = self.extents
        return (x + w // 2, y + h // 2)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "bus_name": self.bus_name,
            "path": self.path,
            "app_name": self.app_name,
            "name": self.name,
            "description": self.description,
            "role_id": self.role_id,
            "role_name": self.role_name,
            "states": sorted(self.states),
            "extents": list(self.extents) if self.extents is not None else None,
            "actions": [
                {"index": a.index, "name": a.name, "description": a.description}
                for a in self.actions
            ],
            "text": self.text,
            "interfaces": self.interfaces,
            "children": [c.to_dict() for c in self.children],
        }


class TraceRecorder:
    """Structured monotonic-clock event recorder for UI test runs."""

    def __init__(self, t0_mono_ns: Optional[int] = None) -> None:
        self.t0_mono_ns = t0_mono_ns if t0_mono_ns is not None else time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        self.events: List[Dict[str, Any]] = []

    def record(self, step: str, status: str, **details: Any) -> Dict[str, Any]:
        now_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
        entry = {
            "mono_ns": now_ns,
            "elapsed_ms": round((now_ns - self.t0_mono_ns) / 1_000_000.0, 3),
            "step": step,
            "status": status,
            "details": details,
        }
        self.events.append(entry)
        return entry


class AtspiClient:
    """AT-SPI2 accessibility tree walker and automated UI controller."""

    def __init__(
        self,
        *,
        session_bus_address: Optional[str] = None,
        a11y_bus_address: Optional[str] = None,
        enable_a11y: bool = True,
        enable_screen_reader: bool = True,
        timeout: float = 5.0,
        call_timeout: float = 0.5,
    ) -> None:
        self.timeout = timeout
        self.call_timeout = max(0.05, min(call_timeout, timeout))
        self.session_conn: Optional[DbusConnection] = None
        self._restore_screen_reader_off = False
        if a11y_bus_address is None:
            sess_addr = session_bus_address or default_session_bus_address()
            self.session_conn = DbusConnection(sess_addr, timeout=timeout)
            if enable_a11y:
                self._enable_a11y_status(
                    self.session_conn,
                    timeout=min(timeout, 2.0),
                    enable_screen_reader=enable_screen_reader,
                )
                self._restore_screen_reader_off = enable_screen_reader
            a11y_bus_address = self.session_conn.call(
                A11Y_BUS_NAME,
                A11Y_BUS_PATH,
                A11Y_BUS_IFACE,
                "GetAddress",
                timeout=min(timeout, 3.0),
            )[0]
        self.a11y_bus_address = a11y_bus_address
        self.conn = DbusConnection(a11y_bus_address, timeout=timeout)
        self._dead_peers: Dict[str, float] = {}
        self._peer_timeouts: Dict[str, int] = {}
        self._app_name_cache: Dict[str, str] = {}
        self._peer_comm_cache: Dict[str, Optional[str]] = {}

    def _is_peer_quarantined(self, bus_name: str, extra_dead: Optional[Set[str]] = None) -> bool:
        if extra_dead is not None and bus_name in extra_dead:
            return True
        until = self._dead_peers.get(bus_name)
        if until is None:
            return False
        if time.monotonic() < until:
            return True
        self._dead_peers.pop(bus_name, None)
        return False

    def _mark_peer_dead(self, bus_name: str, extra_dead: Optional[Set[str]] = None) -> None:
        if bus_name == ATSPI_REGISTRY_BUS:
            return
        count = self._peer_timeouts.get(bus_name, 0) + 1
        self._peer_timeouts[bus_name] = count
        # Progressive backoff: short enough (1.0-1.5s) that a peer finishing
        # startup (like KDE plasmashell QML init) is re-probed promptly once
        # responsive, while persistently dead peers back off up to 6.0s so
        # subsequent app checks in the same test run never stall.
        if count == 1:
            backoff = max(1.0, min(self.call_timeout, 1.5)) if self.call_timeout > 0.3 else 1.5
        elif count == 2:
            backoff = 2.5
        else:
            backoff = 6.0
        self._dead_peers[bus_name] = time.monotonic() + backoff
        if extra_dead is not None:
            extra_dead.add(bus_name)

    def _mark_peer_alive(self, bus_name: str) -> None:
        self._peer_timeouts.pop(bus_name, None)
        self._dead_peers.pop(bus_name, None)

    def get_peer_comm(self, bus_name: str, *, deadline: Optional[float] = None) -> Optional[str]:
        """Resolve a D-Bus peer's process comm via the bus daemon + /proc (non-blocking)."""
        if bus_name in self._peer_comm_cache:
            return self._peer_comm_cache[bus_name]
        pid = self.get_bus_peer_pid(bus_name, deadline=deadline)
        if pid is None:
            return None
        comm: Optional[str] = None
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as fp:
                comm = fp.read().strip() or None
        except OSError:
            comm = None
        if not comm:
            try:
                with open(f"/proc/{pid}/cmdline", "rb") as fp:
                    raw = fp.read(1024).split(b"\x00", 1)[0]
                if raw:
                    comm = os.path.basename(raw.decode("utf-8", errors="replace")) or None
            except OSError:
                comm = None
        self._peer_comm_cache[bus_name] = comm
        return comm

    def has_initializing_peer(
        self,
        app_regex: str,
        *,
        session_service: Optional[str] = None,
        deadline: Optional[float] = None,
    ) -> bool:
        """Return True if a matching app is running/registered and still initializing."""
        app_pat = re.compile(app_regex, re.IGNORECASE)
        if session_service:
            t = self._eff_timeout(deadline, cap=0.35)
            if t is not None and self.session_name_has_owner(session_service, timeout=t):
                return True
        for app_bus, _app_path in self.get_desktop_app_refs(deadline=deadline):
            cached_name = self._app_name_cache.get(app_bus)
            if cached_name and app_pat.search(cached_name):
                return True
            comm = self.get_peer_comm(app_bus, deadline=deadline)
            if comm and app_pat.search(comm):
                return True
        return False

    def cap_peer_quarantine(
        self,
        max_remaining: float,
        *,
        bus_name: Optional[str] = None,
        app_regex: Optional[str] = None,
        session_service: Optional[str] = None,
        deadline: Optional[float] = None,
    ) -> None:
        """Cap remaining quarantine duration for an initializing target peer."""
        now = time.monotonic()
        cap_until = now + max(0.0, max_remaining)
        if bus_name is not None:
            until = self._dead_peers.get(bus_name)
            if until is not None and until > cap_until:
                self._dead_peers[bus_name] = cap_until
            return
        if not self._dead_peers or not app_regex:
            return
        app_pat = re.compile(app_regex, re.IGNORECASE)
        matched_any = False
        for peer in list(self._dead_peers):
            until = self._dead_peers.get(peer)
            if until is None or until <= cap_until:
                continue
            cached_name = self._app_name_cache.get(peer)
            comm = self.get_peer_comm(peer, deadline=deadline)
            if (cached_name and app_pat.search(cached_name)) or (comm and app_pat.search(comm)):
                self._dead_peers[peer] = cap_until
                matched_any = True
        if not matched_any and session_service:
            has_responsive_match = any(app_pat.search(name) for name in self._app_name_cache.values())
            if not has_responsive_match:
                t = self._eff_timeout(deadline, cap=0.25)
                if t is not None and self.session_name_has_owner(session_service, timeout=t):
                    for peer in list(self._dead_peers):
                        until = self._dead_peers.get(peer)
                        if until is not None and until > cap_until and peer not in self._app_name_cache:
                            self._dead_peers[peer] = cap_until

    def _eff_timeout_info(
        self, deadline: Optional[float], cap: Optional[float] = None
    ) -> Tuple[Optional[float], bool]:
        limit = self.call_timeout if cap is None else min(cap, self.timeout)
        if deadline is None:
            return limit, False
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None, True
        if rem < limit:
            return rem, True
        return limit, False

    def _eff_timeout(self, deadline: Optional[float], cap: Optional[float] = None) -> Optional[float]:
        t, _ = self._eff_timeout_info(deadline, cap=cap)
        return t

    def get_bus_peer_pid(self, bus_name: str, *, deadline: Optional[float] = None) -> Optional[int]:
        t = self._eff_timeout(deadline, cap=0.5)
        if t is None:
            return None
        try:
            res = self.conn.call(
                DBUS_BUS_NAME,
                DBUS_BUS_PATH,
                DBUS_BUS_IFACE,
                "GetConnectionUnixProcessID",
                "s",
                (bus_name,),
                timeout=t,
            )
            return int(res[0]) if res else None
        except (DbusError, TimeoutError, socket.timeout, OSError):
            return None

    def session_name_has_owner(self, name: str, *, timeout: float = 0.5) -> bool:
        if self.session_conn is None:
            return False
        try:
            res = self.session_conn.call(
                DBUS_BUS_NAME,
                DBUS_BUS_PATH,
                DBUS_BUS_IFACE,
                "NameHasOwner",
                "s",
                (name,),
                timeout=timeout,
            )
            return bool(res[0]) if res else False
        except (DbusError, TimeoutError, socket.timeout, OSError):
            return False

    @staticmethod
    def _enable_a11y_status(
        session_conn: DbusConnection,
        timeout: float = 2.0,
        *,
        enable_screen_reader: bool = True,
    ) -> None:
        # Always set IsEnabled=True. When enable_screen_reader=False (KDE/GNOME),
        # explicitly clear ScreenReaderEnabled=False so a persisted dconf key from
        # another DE session never triggers Plasma kaccess/QtQuick screen-reader storms.
        updates: Tuple[Tuple[str, bool], ...] = (
            (("IsEnabled", True), ("ScreenReaderEnabled", True))
            if enable_screen_reader
            else (("ScreenReaderEnabled", False), ("IsEnabled", True))
        )
        for prop, val in updates:
            try:
                session_conn.set_property(
                    A11Y_BUS_NAME,
                    A11Y_BUS_PATH,
                    A11Y_STATUS_IFACE,
                    prop,
                    "b",
                    val,
                    timeout=timeout,
                )
            except (DbusError, TimeoutError, socket.timeout, OSError):
                pass

    def close(self) -> None:
        if self._restore_screen_reader_off and self.session_conn is not None:
            self._restore_screen_reader_off = False
            try:
                self.session_conn.set_property(
                    A11Y_BUS_NAME,
                    A11Y_BUS_PATH,
                    A11Y_STATUS_IFACE,
                    "ScreenReaderEnabled",
                    "b",
                    False,
                    timeout=0.5,
                )
            except (DbusError, TimeoutError, socket.timeout, OSError):
                pass
        self.conn.close()
        if self.session_conn is not None:
            self.session_conn.close()

    def __enter__(self) -> "AtspiClient":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def get_children_refs(
        self,
        bus_name: str,
        path: str,
        *,
        deadline: Optional[float] = None,
        dead_peers: Optional[Set[str]] = None,
        ignore_quarantine: bool = False,
    ) -> List[Tuple[str, str]]:
        if not ignore_quarantine and self._is_peer_quarantined(bus_name, dead_peers):
            return []
        t, deadline_capped = self._eff_timeout_info(deadline)
        if t is None:
            return []
        try:
            res = self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetChildren", timeout=t)
            children = res[0] if res else []
            out: List[Tuple[str, str]] = []
            for item in children:
                if isinstance(item, tuple) and len(item) == 2 and item[0] and item[1]:
                    out.append((str(item[0]), str(item[1])))
            return out
        except (TimeoutError, socket.timeout):
            if not deadline_capped and not ignore_quarantine:
                self._mark_peer_dead(bus_name, dead_peers)
            return []
        except (DbusError, OSError):
            return []

    def get_desktop_app_refs(self, *, deadline: Optional[float] = None) -> List[Tuple[str, str]]:
        return self.get_children_refs(ATSPI_REGISTRY_BUS, ATSPI_ROOT_PATH, deadline=deadline)

    def get_extents(
        self,
        bus_name: str,
        path: str,
        coord_type: int = COORD_TYPE_SCREEN,
        *,
        deadline: Optional[float] = None,
    ) -> Optional[Tuple[int, int, int, int]]:
        t = self._eff_timeout(deadline)
        if t is None:
            return None
        first: Optional[Tuple[int, int, int, int]] = None
        try:
            res = self.conn.call(bus_name, path, ATSPI_COMPONENT_IFACE, "GetExtents", "u", (coord_type,), timeout=t)
            if res and isinstance(res[0], tuple) and len(res[0]) == 4:
                first = tuple(int(v) for v in res[0])  # type: ignore[assignment]
        except (DbusError, TimeoutError, socket.timeout, OSError):
            first = None
        if first is not None and first[2] > 0 and first[3] > 0:
            return first
        # On Wayland, AccessKit (accesskit_unix) cannot query global screen
        # origin and returns (-1, -1, -1, -1) for COORD_TYPE_SCREEN; fall back
        # to COORD_TYPE_WINDOW when screen extents are absent or non-positive.
        if coord_type == COORD_TYPE_SCREEN:
            t2 = self._eff_timeout(deadline)
            if t2 is not None:
                try:
                    res2 = self.conn.call(
                        bus_name, path, ATSPI_COMPONENT_IFACE, "GetExtents", "u", (COORD_TYPE_WINDOW,), timeout=t2
                    )
                    if res2 and isinstance(res2[0], tuple) and len(res2[0]) == 4:
                        win_ext = tuple(int(v) for v in res2[0])  # type: ignore[assignment]
                        if win_ext[2] > 0 and win_ext[3] > 0:
                            return win_ext
                except (DbusError, TimeoutError, socket.timeout, OSError):
                    pass
        return first

    def get_states(
        self,
        bus_name: str,
        path: str,
        *,
        deadline: Optional[float] = None,
    ) -> Set[str]:
        t = self._eff_timeout(deadline)
        if t is None:
            return set()
        try:
            res = self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetState", timeout=t)
            if res:
                return decode_atspi_states(res[0])
        except (DbusError, TimeoutError, socket.timeout, OSError):
            pass
        return set()

    def get_actions(
        self,
        bus_name: str,
        path: str,
        *,
        deadline: Optional[float] = None,
    ) -> List[A11yAction]:
        t = self._eff_timeout(deadline)
        if t is None:
            return []
        try:
            res = self.conn.call(bus_name, path, ATSPI_ACTION_IFACE, "GetActions", timeout=t)
            raw = res[0] if res else []
            actions: List[A11yAction] = []
            for idx, item in enumerate(raw):
                if isinstance(item, tuple) and len(item) >= 2:
                    actions.append(
                        A11yAction(
                            index=idx,
                            name=str(item[0]),
                            description=str(item[1]),
                            keybinding=str(item[2]) if len(item) >= 3 else "",
                        )
                    )
            return actions
        except (DbusError, TimeoutError, socket.timeout, OSError):
            return []

    def get_text(
        self,
        bus_name: str,
        path: str,
        *,
        deadline: Optional[float] = None,
    ) -> Optional[str]:
        t = self._eff_timeout(deadline)
        if t is None:
            return None
        try:
            res = self.conn.call(bus_name, path, ATSPI_TEXT_IFACE, "GetText", "ii", (0, -1), timeout=t)
            if res:
                return str(res[0])
        except (DbusError, TimeoutError, socket.timeout, OSError):
            pass
        return None

    def grab_focus(self, node: A11yNode, *, deadline: Optional[float] = None) -> bool:
        t = self._eff_timeout(deadline, cap=1.5)
        if t is None:
            return False
        try:
            res = self.conn.call(node.bus_name, node.path, ATSPI_COMPONENT_IFACE, "GrabFocus", timeout=t)
            return bool(res[0]) if res else False
        except (DbusError, TimeoutError, socket.timeout, OSError):
            return False

    def do_action(
        self,
        node: A11yNode,
        action_name: Optional[str] = None,
        index: int = 0,
        *,
        focus_recovery: bool = True,
        deadline: Optional[float] = None,
    ) -> bool:
        """Invoke an AT-SPI2 Action on a node, with automatic GrabFocus recovery."""
        chosen_idx = index
        actions = node.actions or self.get_actions(node.bus_name, node.path, deadline=deadline)
        if action_name is not None and actions:
            low = action_name.lower()
            for act in actions:
                if act.name.lower() == low or low in act.name.lower():
                    chosen_idx = act.index
                    break
        t = self._eff_timeout(deadline, cap=2.0)
        if t is None:
            return False
        try:
            res = self.conn.call(node.bus_name, node.path, ATSPI_ACTION_IFACE, "DoAction", "i", (chosen_idx,), timeout=t)
            ok = bool(res[0]) if res else False
            if ok:
                return True
        except (DbusError, TimeoutError, socket.timeout, OSError):
            ok = False

        if focus_recovery:
            self.grab_focus(node, deadline=deadline)
            t2 = self._eff_timeout(deadline, cap=2.0)
            if t2 is None:
                return False
            try:
                res = self.conn.call(
                    node.bus_name, node.path, ATSPI_ACTION_IFACE, "DoAction", "i", (chosen_idx,), timeout=t2
                )
                return bool(res[0]) if res else False
            except (DbusError, TimeoutError, socket.timeout, OSError):
                return False
        return ok

    def _get_role(
        self,
        bus_name: str,
        path: str,
        *,
        deadline: Optional[float] = None,
        fetch_role_name_always: bool = False,
    ) -> Tuple[int, str]:
        role_id = 0
        t = self._eff_timeout(deadline)
        if t is not None:
            try:
                role_id = int(self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetRole", timeout=t)[0])
            except (DbusError, TimeoutError, socket.timeout, OSError):
                role_id = 0
        role_name = ATSPI_ROLE_NAMES.get(role_id, "")
        if fetch_role_name_always or not role_name:
            t = self._eff_timeout(deadline)
            if t is not None:
                try:
                    role_name = str(self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetRoleName", timeout=t)[0])
                except (DbusError, TimeoutError, socket.timeout, OSError):
                    role_name = role_name or str(role_id)
        return role_id, role_name

    def inspect_node(
        self,
        bus_name: str,
        path: str,
        app_name: str = "",
        *,
        deadline: Optional[float] = None,
        dead_peers: Optional[Set[str]] = None,
        app_pat: Optional[re.Pattern[str]] = None,
        ignore_quarantine: bool = False,
        error_out: Optional[List[str]] = None,
    ) -> Optional[A11yNode]:
        if not ignore_quarantine and self._is_peer_quarantined(bus_name, dead_peers):
            if error_out is not None:
                error_out.append("quarantined")
            return None
        t, deadline_capped = self._eff_timeout_info(deadline)
        if t is None:
            if error_out is not None:
                error_out.append("deadline_expired")
            return None
        try:
            name = str(self.conn.get_property(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "Name", timeout=t))
        except (TimeoutError, socket.timeout) as exc:
            if not deadline_capped and not ignore_quarantine:
                self._mark_peer_dead(bus_name, dead_peers)
            if error_out is not None:
                error_out.append(f"TimeoutError({exc})")
            return None
        except (DbusError, OSError) as exc:
            if error_out is not None:
                error_out.append(f"{type(exc).__name__}({exc})")
            return None

        # Fast-reject unrelated application roots before issuing additional
        # D-Bus calls per app (major speedup on multi-applet desktops).
        if app_pat is not None and not app_pat.search(name):
            return None

        desc = ""
        t, deadline_capped = self._eff_timeout_info(deadline)
        if t is not None:
            try:
                desc = str(self.conn.get_property(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "Description", timeout=t))
            except (TimeoutError, socket.timeout) as exc:
                if not deadline_capped and not ignore_quarantine:
                    self._mark_peer_dead(bus_name, dead_peers)
                if error_out is not None:
                    error_out.append(f"TimeoutError({exc})")
                return None
            except (DbusError, OSError):
                desc = ""

        role_id, role_name = self._get_role(bus_name, path, deadline=deadline)

        ifaces: List[str] = []
        t = self._eff_timeout(deadline)
        if t is not None:
            try:
                ifaces = list(self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetInterfaces", timeout=t)[0])
            except (DbusError, TimeoutError, socket.timeout, OSError):
                ifaces = []

        states = self.get_states(bus_name, path, deadline=deadline)
        extents = (
            self.get_extents(bus_name, path, deadline=deadline)
            if (not ifaces or ATSPI_COMPONENT_IFACE in ifaces)
            else None
        )
        actions = (
            self.get_actions(bus_name, path, deadline=deadline)
            if (not ifaces or ATSPI_ACTION_IFACE in ifaces)
            else []
        )
        text = self.get_text(bus_name, path, deadline=deadline) if ATSPI_TEXT_IFACE in ifaces else None
        return A11yNode(
            bus_name=bus_name,
            path=path,
            app_name=app_name or name,
            name=name,
            description=desc,
            role_id=role_id,
            role_name=role_name,
            states=states,
            extents=extents,
            actions=actions,
            text=text,
            interfaces=ifaces,
        )

    def walk_tree(
        self,
        *,
        max_depth: int = 16,
        max_nodes: int = 2500,
        app_regex: Optional[str] = None,
        deadline: Optional[float] = None,
    ) -> List[A11yNode]:
        """Walk the AT-SPI2 desktop tree starting from Registry root."""
        app_pat = re.compile(app_regex, re.IGNORECASE) if app_regex else None
        counter = [0]
        dead_peers: Set[str] = set()
        roots: List[A11yNode] = []

        def _expired() -> bool:
            return deadline is not None and time.monotonic() >= deadline

        def _walk(bus: str, path: str, depth: int, app_name: str) -> Optional[A11yNode]:
            if counter[0] >= max_nodes or depth > max_depth or _expired() or bus in dead_peers:
                return None
            node = self.inspect_node(
                bus,
                path,
                app_name=app_name,
                deadline=deadline,
                dead_peers=dead_peers,
            )
            if node is None:
                return None
            counter[0] += 1
            eff_app = app_name or node.name
            node.app_name = eff_app
            if depth < max_depth and not _expired():
                for c_bus, c_path in self.get_children_refs(bus, path, deadline=deadline, dead_peers=dead_peers):
                    if counter[0] >= max_nodes or _expired():
                        break
                    child = _walk(c_bus, c_path, depth + 1, eff_app)
                    if child is not None:
                        node.children.append(child)
            return node

        for app_bus, app_path in self.get_desktop_app_refs(deadline=deadline):
            if counter[0] >= max_nodes or _expired():
                break
            if app_bus in dead_peers:
                continue
            app_node = self.inspect_node(
                app_bus,
                app_path,
                deadline=deadline,
                dead_peers=dead_peers,
                app_pat=app_pat,
            )
            if app_node is None:
                continue
            counter[0] += 1
            app_node.app_name = app_node.name
            if max_depth >= 1 and not _expired():
                for c_bus, c_path in self.get_children_refs(
                    app_bus, app_path, deadline=deadline, dead_peers=dead_peers
                ):
                    if counter[0] >= max_nodes or _expired():
                        break
                    child = _walk(c_bus, c_path, 1, app_node.name)
                    if child is not None:
                        app_node.children.append(child)
            roots.append(app_node)
        return roots

    def _diagnose_unresponsive_peer(
        self,
        app_bus: str,
        app_path: str,
        peer_pid: Optional[int],
        peer_comm: Optional[str],
        *,
        deadline: Optional[float] = None,
    ) -> Dict[str, Any]:
        """Collect fast, read-only diagnostics on a timed-out AT-SPI2 peer."""
        diag: Dict[str, Any] = {}
        for label, call_fn in (
            (
                "a11y_peer_ping",
                lambda t: self.conn.call(app_bus, "/", "org.freedesktop.DBus.Peer", "Ping", timeout=t),
            ),
            (
                "a11y_get_role",
                lambda t: self.conn.call(app_bus, app_path, ATSPI_ACCESSIBLE_IFACE, "GetRole", timeout=t),
            ),
            (
                "a11y_get_children",
                lambda t: self.conn.call(app_bus, app_path, ATSPI_ACCESSIBLE_IFACE, "GetChildren", timeout=t),
            ),
        ):
            t = self._eff_timeout(deadline, cap=0.3)
            if t is None:
                break
            try:
                res = call_fn(t)
                diag[label] = f"ok:{len(res[0]) if label == 'a11y_get_children' and res else (res[0] if res else '')}"
            except Exception as exc:
                diag[label] = f"{type(exc).__name__}({exc})"
        if peer_pid is not None:
            try:
                with open(f"/proc/{peer_pid}/wchan", "r", encoding="utf-8") as fp:
                    wchan = fp.read().strip()
                    if wchan:
                        diag["wchan"] = wchan
            except OSError:
                pass
            try:
                with open(f"/proc/{peer_pid}/status", "r", encoding="utf-8") as fp:
                    for line in fp:
                        if line.startswith(("State:", "Threads:")):
                            k, v = line.split(":", 1)
                            diag[k.lower()] = v.strip()
            except OSError:
                pass
            try:
                with open(f"/proc/{peer_pid}/stat", "r", encoding="utf-8") as fp:
                    raw_stat = fp.read().strip()
                rparen = raw_stat.rfind(")")
                if rparen != -1:
                    fields = raw_stat[rparen + 2 :].split()
                    if len(fields) >= 15:
                        diag["stat_ticks"] = {
                            "utime": int(fields[11]),
                            "stime": int(fields[12]),
                            "cutime": int(fields[13]),
                            "cstime": int(fields[14]),
                        }
            except (OSError, ValueError):
                pass
        if peer_comm and "plasmashell" in peer_comm and self.session_conn is not None:
            for label, svc, path, iface, member, sig, args in (
                ("session_plasmashell_ping", "org.kde.plasmashell", "/PlasmaShell", "org.freedesktop.DBus.Peer", "Ping", "", ()),
                (
                    "session_plasmashell_props",
                    "org.kde.plasmashell",
                    "/PlasmaShell",
                    DBUS_PROPS_IFACE,
                    "GetAll",
                    "s",
                    ("org.kde.PlasmaShell",),
                ),
                (
                    "ksplash_owned",
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    ("org.kde.KSplash",),
                ),
                (
                    "notifications_owned",
                    "org.freedesktop.DBus",
                    "/org/freedesktop/DBus",
                    "org.freedesktop.DBus",
                    "NameHasOwner",
                    "s",
                    ("org.freedesktop.Notifications",),
                ),
            ):
                t = self._eff_timeout(deadline, cap=0.35)
                if t is None:
                    break
                try:
                    res = self.session_conn.call(svc, path, iface, member, sig, args, timeout=t)
                    if label.endswith("_owned"):
                        diag[label] = bool(res[0]) if res else False
                    else:
                        diag[label] = "ok"
                except Exception as exc:
                    diag[label] = f"{type(exc).__name__}({exc})"
            runtime_dir = os.environ.get("XDG_RUNTIME_DIR", "")
            if runtime_dir:
                log_path = os.path.join(runtime_dir, "hl-plasmashell.log")
                try:
                    if os.path.isfile(log_path):
                        with open(log_path, "r", encoding="utf-8", errors="replace") as fp:
                            lines = [ln.rstrip("\n") for ln in fp if ln.strip()]
                        if lines:
                            tail = "\n".join(lines[-12:])
                            diag["plasmashell_log_tail"] = tail[-2048:]
                except OSError:
                    pass
        return diag

    def summarize_registered_apps(
        self,
        *,
        deadline: Optional[float] = None,
        max_children_per_app: int = 16,
        per_app_timeout: float = 0.45,
    ) -> List[Dict[str, Any]]:
        """Return a fast, bounded summary of all top-level AT-SPI2 apps and root children.

        Fetches each peer's Unix PID and /proc/<pid>/comm BEFORE inspecting its
        root node and bounds each peer probe so one stalled peer never hides or
        truncates the remaining registered apps.
        """
        apps: List[Dict[str, Any]] = []
        for app_bus, app_path in self.get_desktop_app_refs(deadline=deadline):
            now = time.monotonic()
            if deadline is not None and now >= deadline:
                break
            app_deadline = now + max(0.05, per_app_timeout)
            if deadline is not None:
                app_deadline = min(deadline, app_deadline)

            peer_pid = self.get_bus_peer_pid(app_bus, deadline=app_deadline)
            peer_comm: Optional[str] = None
            if peer_pid is not None:
                try:
                    with open(f"/proc/{peer_pid}/comm", "r", encoding="utf-8") as fp:
                        peer_comm = fp.read().strip() or None
                except OSError:
                    peer_comm = None

            err_list: List[str] = []
            app_node = self.inspect_node(
                app_bus,
                app_path,
                deadline=app_deadline,
                ignore_quarantine=True,
                error_out=err_list,
            )
            child_refs: List[Tuple[str, str]] = []
            root_children: List[Dict[str, Any]] = []
            if app_node is not None and time.monotonic() < app_deadline:
                child_refs = self.get_children_refs(
                    app_bus,
                    app_path,
                    deadline=app_deadline,
                    ignore_quarantine=True,
                )
                for c_bus, c_path in child_refs[:max_children_per_app]:
                    if time.monotonic() >= app_deadline:
                        break
                    c_err: List[str] = []
                    c_node = self.inspect_node(
                        c_bus,
                        c_path,
                        app_name=app_node.name,
                        deadline=app_deadline,
                        ignore_quarantine=True,
                        error_out=c_err,
                    )
                    if c_node is not None:
                        root_children.append(
                            {
                                "path": c_node.path,
                                "name": c_node.name,
                                "role_name": c_node.role_name,
                                "states": sorted(c_node.states),
                                "extents": list(c_node.extents) if c_node.extents is not None else None,
                                "actions": [a.name for a in c_node.actions],
                            }
                        )
                    else:
                        root_children.append(
                            {
                                "bus_name": c_bus,
                                "path": c_path,
                                "unresponsive": True,
                                "error": c_err[0] if c_err else None,
                            }
                        )
            entry: Dict[str, Any] = {
                "bus_name": app_bus,
                "path": app_path,
                "pid": peer_pid,
                "name": app_node.name if app_node is not None else "",
                "role_name": app_node.role_name if app_node is not None else "",
                "unresponsive": app_node is None,
                "child_count": len(child_refs),
                "root_children": root_children,
            }
            if peer_comm is not None:
                entry["comm"] = peer_comm
            if err_list:
                entry["error"] = err_list[0]
            if app_node is None and (deadline is None or time.monotonic() < deadline):
                diag_deadline = time.monotonic() + 1.1
                if deadline is not None:
                    diag_deadline = min(deadline, diag_deadline)
                diag = self._diagnose_unresponsive_peer(
                    app_bus,
                    app_path,
                    peer_pid,
                    peer_comm,
                    deadline=diag_deadline,
                )
                if diag:
                    entry["diagnostics"] = diag
            apps.append(entry)
        return apps

    def list_app_top_level_children(
        self,
        bus_name: str,
        root_path: str,
        app_name: str = "",
        *,
        deadline: Optional[float] = None,
        max_children: int = 32,
    ) -> List[A11yNode]:
        """Lightweight inspection of an application's direct top-level windows/frames."""
        dead_peers: Set[str] = set()
        if self._is_peer_quarantined(bus_name, dead_peers):
            return []
        child_refs = self.get_children_refs(bus_name, root_path, deadline=deadline, dead_peers=dead_peers)
        if not child_refs:
            return []
        nodes: List[A11yNode] = []
        for c_bus, c_path in child_refs[:max_children]:
            if deadline is not None and time.monotonic() >= deadline:
                break
            if self._is_peer_quarantined(c_bus, dead_peers):
                break
            t, deadline_capped = self._eff_timeout_info(deadline)
            if t is None:
                break
            try:
                name = str(self.conn.get_property(c_bus, c_path, ATSPI_ACCESSIBLE_IFACE, "Name", timeout=t))
                self._mark_peer_alive(c_bus)
            except (TimeoutError, socket.timeout):
                if not deadline_capped:
                    self._mark_peer_dead(c_bus, dead_peers)
                break
            except (DbusError, OSError):
                continue
            role_id, role_name = self._get_role(c_bus, c_path, deadline=deadline)
            states = self.get_states(c_bus, c_path, deadline=deadline)
            extents = self.get_extents(c_bus, c_path, deadline=deadline)
            nodes.append(
                A11yNode(
                    bus_name=c_bus,
                    path=c_path,
                    app_name=app_name,
                    name=name,
                    role_id=role_id,
                    role_name=role_name,
                    states=states,
                    extents=extents,
                )
            )
        return nodes

    def find_nodes_under(
        self,
        bus_name: str,
        root_path: str,
        *,
        app_name: str = "",
        name_regex: Optional[str] = None,
        role_regex: Optional[str] = None,
        required_states: Optional[Iterable[str]] = None,
        nonzero_extents: bool = False,
        max_depth: int = 10,
        max_nodes: int = 300,
        max_matches: Optional[int] = None,
        deadline: Optional[float] = None,
        include_root: bool = False,
    ) -> List[A11yNode]:
        """Breadth-first lightweight search scoped strictly to one AT-SPI2 subtree."""
        if include_root:
            refs = [(bus_name, root_path, app_name)]
        else:
            refs = [
                (c_bus, c_path, app_name)
                for c_bus, c_path in self.get_children_refs(bus_name, root_path, deadline=deadline)
            ]
        if not refs:
            return []
        return self.find_nodes(
            name_regex=name_regex,
            role_regex=role_regex,
            required_states=required_states,
            nonzero_extents=nonzero_extents,
            max_depth=max_depth,
            max_nodes=max_nodes,
            max_matches=max_matches,
            deadline=deadline,
            root_refs=refs,
        )

    def find_nodes(
        self,
        *,
        name_regex: Optional[str] = None,
        role_regex: Optional[str] = None,
        app_regex: Optional[str] = None,
        required_states: Optional[Iterable[str]] = None,
        nonzero_extents: bool = False,
        max_depth: int = 16,
        max_nodes: int = 2500,
        max_matches: Optional[int] = None,
        deadline: Optional[float] = None,
        root_refs: Optional[Sequence[Tuple[str, str, str]]] = None,
    ) -> List[A11yNode]:
        """Breadth-first, lightweight AT-SPI2 node search.

        Fetches only Name + Role on visited nodes and defers heavy calls
        (Description, Interfaces, State, Extents, Actions, Text) until a node
        is a match candidate. Avoids multi-second RPC storms on deep QML trees
        such as KDE plasmashell.
        """
        from collections import deque

        name_pat = re.compile(name_regex, re.IGNORECASE) if name_regex else None
        role_pat = re.compile(role_regex, re.IGNORECASE) if role_regex else None
        app_pat = re.compile(app_regex, re.IGNORECASE) if app_regex else None
        req_states = set(required_states) if required_states else set()

        def _expired() -> bool:
            return deadline is not None and time.monotonic() >= deadline

        matches: List[A11yNode] = []
        dead_peers: Set[str] = set()
        visited = 0
        queue: deque[Tuple[str, str, int, str, bool]] = deque()

        if root_refs is not None:
            for r_bus, r_path, r_app in root_refs:
                if _expired() or visited >= max_nodes:
                    break
                if self._is_peer_quarantined(r_bus, dead_peers):
                    continue
                queue.append((r_bus, r_path, 0, r_app, False))
        else:
            for app_bus, app_path in self.get_desktop_app_refs(deadline=deadline):
                if _expired() or visited >= max_nodes:
                    break
                if self._is_peer_quarantined(app_bus, dead_peers):
                    continue
                cached_name = self._app_name_cache.get(app_bus)
                if cached_name is not None:
                    app_name = cached_name
                else:
                    t, deadline_capped = self._eff_timeout_info(deadline)
                    if t is None:
                        break
                    try:
                        app_name = str(
                            self.conn.get_property(app_bus, app_path, ATSPI_ACCESSIBLE_IFACE, "Name", timeout=t)
                        )
                        self._mark_peer_alive(app_bus)
                        if app_name:
                            self._app_name_cache[app_bus] = app_name
                    except (TimeoutError, socket.timeout):
                        if not deadline_capped:
                            self._mark_peer_dead(app_bus, dead_peers)
                        continue
                    except (DbusError, OSError):
                        continue
                if app_pat is not None and not app_pat.search(app_name):
                    continue
                queue.append((app_bus, app_path, 0, app_name, True))

        while queue and visited < max_nodes and not _expired():
            if max_matches is not None and len(matches) >= max_matches:
                break
            bus, path, depth, app_name, is_app_root = queue.popleft()
            if self._is_peer_quarantined(bus, dead_peers):
                continue
            visited += 1

            # 1. Lightweight header: Name (already known for app roots) + Role.
            if is_app_root:
                name = app_name
            else:
                t, deadline_capped = self._eff_timeout_info(deadline)
                if t is None:
                    break
                try:
                    name = str(self.conn.get_property(bus, path, ATSPI_ACCESSIBLE_IFACE, "Name", timeout=t))
                    self._mark_peer_alive(bus)
                except (TimeoutError, socket.timeout):
                    if not deadline_capped:
                        self._mark_peer_dead(bus, dead_peers)
                    continue
                except (DbusError, OSError):
                    continue

            role_id, role_name = self._get_role(bus, path, deadline=deadline)

            # Skip unmapped top-level dialogs/frames (e.g. KDE Plasma's pre-created
            # hidden popup windows) and hidden shallow GNOME Shell containers (e.g.
            # unmapped Overview/DateMenu subtrees) when the caller requires SHOWING.
            cached_states: Optional[Set[str]] = None
            if (
                root_refs is None
                and "SHOWING" in req_states
                and (
                    (depth == 1 and role_name in ("frame", "window", "dialog"))
                    or (
                        2 <= depth <= 4
                        and "gnome-shell" in app_name.lower()
                        and role_name in ("panel", "filler", "menu", "popup menu", "dialog", "frame", "window")
                    )
                )
            ):
                cached_states = self.get_states(bus, path, deadline=deadline)
                if "SHOWING" not in cached_states:
                    continue

            role_ok = role_pat is None or bool(role_pat.search(role_name))
            name_ok = name_pat is None or bool(name_pat.search(name))

            desc = ""
            ifaces: Optional[List[str]] = None
            text: Optional[str] = None

            if role_ok and not name_ok and name_pat is not None:
                t = self._eff_timeout(deadline)
                if t is not None:
                    try:
                        desc = str(
                            self.conn.get_property(bus, path, ATSPI_ACCESSIBLE_IFACE, "Description", timeout=t)
                        )
                    except (DbusError, TimeoutError, socket.timeout, OSError):
                        desc = ""
                if desc and name_pat.search(desc):
                    name_ok = True
                elif role_name not in (
                    "panel",
                    "filler",
                    "frame",
                    "window",
                    "grouping",
                    "scroll pane",
                    "viewport",
                    "split pane",
                    "separator",
                    "scroll bar",
                    "tool bar",
                    "menu bar",
                    "application",
                ):
                    t = self._eff_timeout(deadline)
                    if t is not None:
                        try:
                            ifaces = list(
                                self.conn.call(bus, path, ATSPI_ACCESSIBLE_IFACE, "GetInterfaces", timeout=t)[0]
                            )
                        except (DbusError, TimeoutError, socket.timeout, OSError):
                            ifaces = []
                    if ifaces and ATSPI_TEXT_IFACE in ifaces:
                        text = self.get_text(bus, path, deadline=deadline)
                        if text and name_pat.search(text):
                            name_ok = True

            if role_ok and name_ok:
                if ifaces is None:
                    t = self._eff_timeout(deadline)
                    if t is not None:
                        try:
                            ifaces = list(
                                self.conn.call(bus, path, ATSPI_ACCESSIBLE_IFACE, "GetInterfaces", timeout=t)[0]
                            )
                        except (DbusError, TimeoutError, socket.timeout, OSError):
                            ifaces = []
                    else:
                        ifaces = []
                states = cached_states if cached_states is not None else self.get_states(bus, path, deadline=deadline)
                if not req_states or req_states.issubset(states):
                    extents = (
                        self.get_extents(bus, path, deadline=deadline)
                        if (not ifaces or ATSPI_COMPONENT_IFACE in ifaces)
                        else None
                    )
                    if not nonzero_extents or (extents is not None and extents[2] > 0 and extents[3] > 0):
                        actions = (
                            self.get_actions(bus, path, deadline=deadline)
                            if (not ifaces or ATSPI_ACTION_IFACE in ifaces)
                            else []
                        )
                        if text is None and ATSPI_TEXT_IFACE in ifaces:
                            text = self.get_text(bus, path, deadline=deadline)
                        matches.append(
                            A11yNode(
                                bus_name=bus,
                                path=path,
                                app_name=app_name or name,
                                name=name,
                                description=desc,
                                role_id=role_id,
                                role_name=role_name,
                                states=states,
                                extents=extents,
                                actions=actions,
                                text=text,
                                interfaces=ifaces,
                            )
                        )
                        if max_matches is not None and len(matches) >= max_matches:
                            break

            if depth < max_depth and not _expired():
                for c_bus, c_path in self.get_children_refs(bus, path, deadline=deadline, dead_peers=dead_peers):
                    queue.append((c_bus, c_path, depth + 1, app_name, False))

        return matches

    def wait_for_node(
        self,
        *,
        timeout: float = 10.0,
        poll_interval: float = 0.05,
        name_regex: Optional[str] = None,
        role_regex: Optional[str] = None,
        app_regex: Optional[str] = None,
        required_states: Optional[Iterable[str]] = None,
        nonzero_extents: bool = False,
        max_depth: int = 16,
        max_nodes: int = 2500,
        max_matches: Optional[int] = 1,
    ) -> Optional[A11yNode]:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            found = self.find_nodes(
                name_regex=name_regex,
                role_regex=role_regex,
                app_regex=app_regex,
                required_states=required_states,
                nonzero_extents=nonzero_extents,
                max_depth=max_depth,
                max_nodes=max_nodes,
                max_matches=max_matches,
                deadline=deadline,
            )
            if found:
                return found[0]
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            time.sleep(min(poll_interval, max(0.005, rem)))


def _is_unix_socket(path: str) -> bool:
    try:
        return stat.S_ISSOCK(os.stat(path).st_mode)
    except OSError:
        return False


def discover_manager_socket(
    de: str = "",
    *,
    env: Optional[Dict[str, str]] = None,
    uid: Optional[int] = None,
    runtime_dir: Optional[str] = None,
    host_dir: str = "/run/waycompose-host",
) -> Optional[str]:
    """Locate the live wc-hl-manager AF_UNIX socket inside the Linux guest.

    Host runners (e.g. wc-hl-gnome-runner / wc-hl-cosmic-runner /
    wc-hl-container-runner) keep the host-side path in HL_CONTAINER_SOCKET for
    the host `hl` binary while bind-mounting the manager socket inside the
    guest at `/run/waycompose-host/wc-hl-{gnome,cosmic}.mgr.sock` or
    `/run/user/<uid>/wc-hl-desktop.mgr.sock`.
    """
    src_env = os.environ if env is None else env
    eff_uid = os.getuid() if uid is None else uid
    rt_dir = runtime_dir or src_env.get("XDG_RUNTIME_DIR", "").strip() or f"/run/user/{eff_uid}"

    candidates: List[str] = []
    for key in ("WC_GUEST_MGR_SOCKET", "HL_CONTAINER_SOCKET"):
        val = src_env.get(key, "").strip()
        if val and val not in candidates:
            candidates.append(val)

    de_low = de.lower().strip()
    by_de: Dict[str, List[str]] = {
        "gnome": [
            os.path.join(host_dir, "wc-hl-gnome.mgr.sock"),
            os.path.join(rt_dir, "wc-hl-gnome.mgr.sock"),
        ],
        "cosmic": [
            os.path.join(host_dir, "wc-hl-cosmic.mgr.sock"),
            os.path.join(rt_dir, "wc-hl-cosmic.mgr.sock"),
        ],
        "kde": [
            os.path.join(rt_dir, "wc-hl-desktop.mgr.sock"),
            os.path.join(host_dir, "wc-hl-desktop.mgr.sock"),
        ],
    }
    ordered_des = [de_low] if de_low in by_de else []
    for other in ("gnome", "cosmic", "kde"):
        if other not in ordered_des:
            ordered_des.append(other)
    for d in ordered_des:
        for p in by_de[d]:
            if p not in candidates:
                candidates.append(p)

    for path in candidates:
        if _is_unix_socket(path):
            return path
    return None


class EvdevInjector:
    """Pure-Python client for wc-hl-manager OP_EVDEV_INJECT (opcode 98).

    Injects real Linux evdev keyboard and absolute pointer events into the
    container's virtual /dev/input/event0 and /dev/input/event1 devices over
    the guest-mounted wc-hl-manager socket (same-UID peer-credential
    authenticated).
    """

    def __init__(self, socket_path: Optional[str] = None, timeout: float = 2.0, *, de: str = "") -> None:
        self.socket_path = (socket_path or "").strip() or (discover_manager_socket(de) or "")
        self.timeout = timeout
        if not self.socket_path:
            raise ValueError("wc-hl-manager socket not found")
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.settimeout(timeout)
        self._sock.connect(self.socket_path)

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def __enter__(self) -> "EvdevInjector":
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.close()

    def _recv_exact(self, n: int) -> bytes:
        buf = bytearray()
        while len(buf) < n:
            chunk = self._sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("EOF reading wc-hl-manager reply")
            buf.extend(chunk)
        return bytes(buf)

    def _rpc(self, payload: bytes) -> bytes:
        self._sock.sendall(struct.pack("<I", len(payload)) + payload)
        resp_len = struct.unpack("<I", self._recv_exact(4))[0]
        raw = self._recv_exact(resp_len)
        status, body_len = struct.unpack_from("<iI", raw, 0)
        if status != 0:
            raise OSError(-status, f"OP_EVDEV_INJECT failed with errno {status}")
        return raw[8 : 8 + body_len]

    def send_key(self, code: int, pressed: bool) -> None:
        payload = struct.pack("<HBHB", OP_EVDEV_INJECT, EVDEV_INJECT_KEY, int(code) & 0xFFFF, 1 if pressed else 0)
        self._rpc(payload)

    def tap_key(self, code: int, hold_s: float = 0.02) -> None:
        self.send_key(code, True)
        if hold_s > 0:
            time.sleep(hold_s)
        self.send_key(code, False)

    def tap_combo(self, codes: Sequence[int], hold_s: float = 0.025) -> None:
        for c in codes:
            self.send_key(c, True)
            time.sleep(0.01)
        if hold_s > 0:
            time.sleep(hold_s)
        for c in reversed(codes):
            self.send_key(c, False)
            time.sleep(0.01)

    def move_abs(self, abs_x: int, abs_y: int) -> None:
        x = max(0, min(EVDEV_ABS_MAX, int(abs_x)))
        y = max(0, min(EVDEV_ABS_MAX, int(abs_y)))
        payload = struct.pack("<HBii", OP_EVDEV_INJECT, EVDEV_INJECT_ABS_MOTION, x, y)
        self._rpc(payload)

    def send_button(self, code: int, pressed: bool) -> None:
        payload = struct.pack("<HBHB", OP_EVDEV_INJECT, EVDEV_INJECT_BUTTON, int(code) & 0xFFFF, 1 if pressed else 0)
        self._rpc(payload)

    def click_abs(self, abs_x: int, abs_y: int, button: int = BTN_LEFT, hold_s: float = 0.025) -> None:
        self.move_abs(abs_x, abs_y)
        time.sleep(0.015)
        self.send_button(button, True)
        if hold_s > 0:
            time.sleep(hold_s)
        self.send_button(button, False)

    def click_logical(
        self, x: float, y: float, screen_w: float, screen_h: float, button: int = BTN_LEFT
    ) -> Tuple[int, int]:
        sw = max(1.0, float(screen_w))
        sh = max(1.0, float(screen_h))
        abs_x = int(round((float(x) / sw) * EVDEV_ABS_MAX))
        abs_y = int(round((float(y) / sh) * EVDEV_ABS_MAX))
        self.click_abs(abs_x, abs_y, button=button)
        return (max(0, min(EVDEV_ABS_MAX, abs_x)), max(0, min(EVDEV_ABS_MAX, abs_y)))


def query_logical_screen_size(client: AtspiClient, de: str) -> Tuple[int, int]:
    """Resolve the active logical display dimensions for evdev ABS coordinate mapping."""
    if de == "gnome" and client.session_conn is not None:
        try:
            body = client.session_conn.call(
                "org.gnome.Mutter.DisplayConfig",
                "/org/gnome/Mutter/DisplayConfig",
                "org.gnome.Mutter.DisplayConfig",
                "GetCurrentState",
                timeout=1.0,
            )
            if len(body) >= 3:
                monitors = body[1]
                logical_monitors = body[2]
                cur_phys: Dict[Tuple[str, str, str, str], Tuple[int, int]] = {}
                for mon in monitors:
                    spec, modes = mon[0], mon[1]
                    for m in modes:
                        # mode = (id, width, height, refresh, preferred_scale, supported_scales, props)
                        props = m[6] if len(m) > 6 and isinstance(m[6], dict) else {}
                        if props.get("is-current"):
                            cur_phys[tuple(spec)] = (int(m[1]), int(m[2]))
                            break
                max_x = 0
                max_y = 0
                for lm in logical_monitors:
                    # logical_monitor = (x, y, scale, transform, primary, monitors, props)
                    lx, ly, scale, transform = int(lm[0]), int(lm[1]), float(lm[2]), int(lm[3])
                    lm_mons = lm[5] if len(lm) > 5 else []
                    for mspec in lm_mons:
                        pw, ph = cur_phys.get(tuple(mspec), (0, 0))
                        if pw > 0 and ph > 0 and scale > 0:
                            if transform in (1, 3, 5, 7):
                                pw, ph = ph, pw
                            lw = int(round(pw / scale))
                            lh = int(round(ph / scale))
                            max_x = max(max_x, lx + lw)
                            max_y = max(max_y, ly + lh)
                if max_x > 0 and max_y > 0:
                    return (max_x, max_y)
        except Exception:
            pass

    if de == "kde" and client.session_conn is not None:
        try:
            body = client.session_conn.call(
                "org.kde.KWin",
                "/KWin",
                "org.kde.KWin",
                "supportInformation",
                timeout=1.0,
            )
            info = str(body[0]) if body else ""
            max_x = 0
            max_y = 0
            for m in re.finditer(r"Geometry:\s*(-?\d+)\s*,\s*(-?\d+)\s*,\s*(\d+)x(\d+)", info):
                gx, gy, gw, gh = int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))
                if gw > 0 and gh > 0:
                    max_x = max(max_x, max(0, gx) + gw)
                    max_y = max(max_y, max(0, gy) + gh)
            if max_x > 0 and max_y > 0:
                return (max_x, max_y)
        except Exception:
            pass

    if de == "cosmic":
        randr_bin = shutil.which("cosmic-randr")
        if randr_bin:
            try:
                proc = subprocess.run(
                    [randr_bin, "list"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    timeout=1.5,
                    check=False,
                )
                if proc.returncode == 0:
                    cur_w = cur_h = 0
                    scale_pct = 100.0
                    for line in proc.stdout.splitlines():
                        m_mode = re.search(r"(\d+)x(\d+)\s+@.*\(current\)", line)
                        if m_mode:
                            cur_w, cur_h = int(m_mode.group(1)), int(m_mode.group(2))
                        m_scale = re.search(r"Scale:\s*([0-9]+(?:\.[0-9]+)?)%", line)
                        if m_scale:
                            scale_pct = float(m_scale.group(1))
                    if cur_w > 0 and cur_h > 0 and scale_pct > 0:
                        return (int(round(cur_w * 100.0 / scale_pct)), int(round(cur_h * 100.0 / scale_pct)))
            except Exception:
                pass

    for env_key in (f"HL_{de.upper()}_RES", "HL_KDE_RES", "HL_GNOME_RES", "HL_COSMIC_RES"):
        raw = os.environ.get(env_key, "").strip()
        if "x" in raw.lower():
            parts = raw.lower().split("x", 1)
            try:
                w, h = int(parts[0]), int(parts[1])
                if w > 0 and h > 0:
                    return (w, h)
            except ValueError:
                pass
    if de == "cosmic":
        return (1312, 820)
    return (1280, 800)


def capture_optional_screenshot(dest_path: str, timeout: float = 2.0) -> Optional[str]:
    """Attempt best-effort screenshot capture; returns path if captured, else None."""
    candidates = [
        (["spectacle", "-b", "-n", "-o", dest_path], "spectacle"),
        (["gnome-screenshot", "-f", dest_path], "gnome-screenshot"),
        (["grim", dest_path], "grim"),
    ]
    for cmd, tool in candidates:
        if shutil.which(tool) is None:
            continue
        try:
            proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=timeout, check=False)
            if proc.returncode == 0 and os.path.isfile(dest_path) and os.path.getsize(dest_path) > 0:
                return dest_path
        except Exception:
            continue
    return None


def write_failure_bundle(
    out_dir: str,
    trace: TraceRecorder,
    client: Optional[AtspiClient],
    reason: str,
    *,
    capture_screenshot: bool = True,
    dump_timeout: float = 3.5,
) -> Dict[str, Any]:
    """Write trace.json, a11y_tree.json, and optional screenshot.png ONLY on failure."""
    os.makedirs(out_dir, exist_ok=True)
    trace_path = os.path.join(out_dir, "trace.json")
    tree_path = os.path.join(out_dir, "a11y_tree.json")

    with open(trace_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "reason": reason,
                "t0_mono_ns": trace.t0_mono_ns,
                "events": trace.events,
            },
            f,
            indent=2,
        )

    tree_data: List[Dict[str, Any]] = []
    registered_apps: List[Dict[str, Any]] = []
    a11y_bus_address: Optional[str] = None
    if client is not None:
        a11y_bus_address = client.a11y_bus_address
        dump_deadline = time.monotonic() + max(0.3, dump_timeout)
        summary_deadline = min(dump_deadline, time.monotonic() + max(0.25, dump_timeout * 0.55))
        try:
            registered_apps = client.summarize_registered_apps(deadline=summary_deadline)
        except Exception as exc:
            registered_apps = [{"error": str(exc)}]
        try:
            tree_data = [
                n.to_dict()
                for n in client.walk_tree(max_depth=10, max_nodes=800, deadline=dump_deadline)
            ]
        except Exception as exc:
            tree_data = [{"error": str(exc)}]
    with open(tree_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "a11y_bus_address": a11y_bus_address,
                "registered_apps": registered_apps,
                "tree": tree_data,
            },
            f,
            indent=2,
        )

    screenshot_path: Optional[str] = None
    if capture_screenshot:
        screenshot_path = capture_optional_screenshot(os.path.join(out_dir, "screenshot.png"), timeout=2.0)

    return {
        "dir": out_dir,
        "trace_json": trace_path,
        "a11y_tree_json": tree_path,
        "screenshot_png": screenshot_path,
        "a11y_bus_address": a11y_bus_address,
        "registered_apps": registered_apps,
    }
