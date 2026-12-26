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
    16: "dialog",
    21: "filler",
    23: "frame",
    26: "icon",
    29: "label",
    30: "list",
    31: "list item",
    32: "menu",
    33: "menu bar",
    34: "menu item",
    38: "panel",
    41: "popup menu",
    43: "push button",
    60: "terminal",
    61: "text",
    62: "toggle button",
    63: "tool bar",
    69: "window",
    75: "application",
    81: "desktop frame",
}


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

    def _recv_exact(self, n: int) -> bytes:
        while len(self._rx_buf) < n:
            chunk = self._sock.recv(max(4096, n - len(self._rx_buf)))
            if not chunk:
                raise ConnectionError("EOF while reading D-Bus message")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def recv_message(self, timeout: Optional[float] = None) -> DbusMessage:
        if timeout is not None:
            self._sock.settimeout(timeout)
        try:
            hdr16 = self._recv_exact(16)
            endian = chr(hdr16[0])
            prefix = "<" if endian == "l" else ">"
            body_len = struct.unpack(prefix + "I", hdr16[4:8])[0]
            fields_len = struct.unpack(prefix + "I", hdr16[12:16])[0]
            hdr_total = 16 + fields_len
            pad = (8 - (hdr_total % 8)) % 8
            rest = self._recv_exact(fields_len + pad + body_len)
            return decode_message(hdr16 + rest)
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
        timeout: float = 5.0,
        call_timeout: float = 0.5,
    ) -> None:
        self.timeout = timeout
        self.call_timeout = max(0.05, min(call_timeout, timeout))
        self.session_conn: Optional[DbusConnection] = None
        if a11y_bus_address is None:
            sess_addr = session_bus_address or default_session_bus_address()
            self.session_conn = DbusConnection(sess_addr, timeout=timeout)
            if enable_a11y:
                self._enable_a11y_status(self.session_conn, timeout=min(timeout, 2.0))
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
        self._dead_peers[bus_name] = time.monotonic() + 10.0
        if extra_dead is not None:
            extra_dead.add(bus_name)

    def _eff_timeout(self, deadline: Optional[float], cap: Optional[float] = None) -> Optional[float]:
        limit = self.call_timeout if cap is None else min(cap, self.timeout)
        if deadline is None:
            return limit
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        return min(limit, rem)

    @staticmethod
    def _enable_a11y_status(session_conn: DbusConnection, timeout: float = 2.0) -> None:
        for prop in ("IsEnabled", "ScreenReaderEnabled"):
            try:
                session_conn.set_property(
                    A11Y_BUS_NAME,
                    A11Y_BUS_PATH,
                    A11Y_STATUS_IFACE,
                    prop,
                    "b",
                    True,
                    timeout=timeout,
                )
            except (DbusError, TimeoutError, socket.timeout, OSError):
                pass

    def close(self) -> None:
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
    ) -> List[Tuple[str, str]]:
        if self._is_peer_quarantined(bus_name, dead_peers):
            return []
        t = self._eff_timeout(deadline)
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
        try:
            res = self.conn.call(bus_name, path, ATSPI_COMPONENT_IFACE, "GetExtents", "u", (coord_type,), timeout=t)
            if res and isinstance(res[0], tuple) and len(res[0]) == 4:
                return tuple(int(v) for v in res[0])  # type: ignore[return-value]
        except (DbusError, TimeoutError, socket.timeout, OSError):
            pass
        return None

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

    def inspect_node(
        self,
        bus_name: str,
        path: str,
        app_name: str = "",
        *,
        deadline: Optional[float] = None,
        dead_peers: Optional[Set[str]] = None,
        app_pat: Optional[re.Pattern[str]] = None,
    ) -> Optional[A11yNode]:
        if self._is_peer_quarantined(bus_name, dead_peers):
            return None
        t = self._eff_timeout(deadline)
        if t is None:
            return None
        try:
            name = str(self.conn.get_property(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "Name", timeout=t))
        except (TimeoutError, socket.timeout):
            self._mark_peer_dead(bus_name, dead_peers)
            return None
        except (DbusError, OSError):
            return None

        # Fast-reject unrelated application roots before issuing 7 additional
        # D-Bus calls per app (major speedup on multi-applet desktops like COSMIC).
        if app_pat is not None and not app_pat.search(name):
            return None

        desc = ""
        t = self._eff_timeout(deadline)
        if t is not None:
            try:
                desc = str(self.conn.get_property(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "Description", timeout=t))
            except (TimeoutError, socket.timeout):
                self._mark_peer_dead(bus_name, dead_peers)
                return None
            except (DbusError, OSError):
                desc = ""

        role_id = 0
        t = self._eff_timeout(deadline)
        if t is not None:
            try:
                role_id = int(self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetRole", timeout=t)[0])
            except (DbusError, TimeoutError, socket.timeout, OSError):
                role_id = 0

        role_name = ATSPI_ROLE_NAMES.get(role_id, str(role_id))
        t = self._eff_timeout(deadline)
        if t is not None:
            try:
                role_name = str(self.conn.call(bus_name, path, ATSPI_ACCESSIBLE_IFACE, "GetRoleName", timeout=t)[0])
            except (DbusError, TimeoutError, socket.timeout, OSError):
                pass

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

    def summarize_registered_apps(
        self,
        *,
        deadline: Optional[float] = None,
        max_children_per_app: int = 16,
    ) -> List[Dict[str, Any]]:
        """Return a fast, bounded summary of all top-level AT-SPI2 apps and root children."""
        dead_peers: Set[str] = set()
        apps: List[Dict[str, Any]] = []
        for app_bus, app_path in self.get_desktop_app_refs(deadline=deadline):
            if deadline is not None and time.monotonic() >= deadline:
                break
            app_node = self.inspect_node(
                app_bus,
                app_path,
                deadline=deadline,
                dead_peers=dead_peers,
            )
            child_refs = self.get_children_refs(
                app_bus,
                app_path,
                deadline=deadline,
                dead_peers=dead_peers,
            )
            root_children: List[Dict[str, Any]] = []
            for c_bus, c_path in child_refs[:max_children_per_app]:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                c_node = self.inspect_node(
                    c_bus,
                    c_path,
                    app_name=app_node.name if app_node else "",
                    deadline=deadline,
                    dead_peers=dead_peers,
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
                    root_children.append({"bus_name": c_bus, "path": c_path, "unresponsive": True})
            apps.append(
                {
                    "bus_name": app_bus,
                    "path": app_path,
                    "name": app_node.name if app_node is not None else "",
                    "role_name": app_node.role_name if app_node is not None else "",
                    "unresponsive": app_node is None,
                    "child_count": len(child_refs),
                    "root_children": root_children,
                }
            )
        return apps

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
        deadline: Optional[float] = None,
    ) -> List[A11yNode]:
        name_pat = re.compile(name_regex, re.IGNORECASE) if name_regex else None
        role_pat = re.compile(role_regex, re.IGNORECASE) if role_regex else None
        req_states = set(required_states) if required_states else set()

        matches: List[A11yNode] = []

        def _visit(node: A11yNode) -> None:
            ok = True
            if name_pat is not None and not (
                name_pat.search(node.name)
                or name_pat.search(node.description)
                or (node.text and name_pat.search(node.text))
            ):
                ok = False
            if ok and role_pat is not None and not role_pat.search(node.role_name):
                ok = False
            if ok and req_states and not req_states.issubset(node.states):
                ok = False
            if ok and nonzero_extents and not node.has_nonzero_extents:
                ok = False
            if ok:
                matches.append(node)
            for child in node.children:
                _visit(child)

        for root in self.walk_tree(
            max_depth=max_depth,
            max_nodes=max_nodes,
            app_regex=app_regex,
            deadline=deadline,
        ):
            _visit(root)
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
                deadline=deadline,
            )
            if found:
                return found[0]
            rem = deadline - time.monotonic()
            if rem <= 0:
                return None
            time.sleep(min(poll_interval, max(0.005, rem)))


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
    dump_timeout: float = 2.5,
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
        summary_deadline = min(dump_deadline, time.monotonic() + max(0.2, dump_timeout * 0.4))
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
