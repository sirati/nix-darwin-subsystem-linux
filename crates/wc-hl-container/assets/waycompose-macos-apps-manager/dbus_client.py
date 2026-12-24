"""Session D-Bus client and Unix IPC fallback for `org.waycompose.MacWindowBridge`.

Provides:
- Canonical D-Bus method call specifications (`DbusCallSpec`) matching
  `crates/wc-macos-window-bridge/src/dbus_bridge.rs` and `bridge.rs`.
- Native zero-subprocess transports for both GLib/Gio (`GioDbusTransport`) and
  Qt6 (`QtDbusTransport`), plus a Unix JSON-lines IPC fallback for compositor
  controls (`get_sole_wm_mode` / `set_sole_wm_mode` / `set_macos_decorations`).
- Client-side Waycompose self-protection enforcement before any quit call.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import socket
from typing import Any, Mapping, Protocol, Sequence

from core import (
    ALLOWED_TCC_PERMISSIONS,
    ClosePolicy,
    I18n,
    MenuNode,
    PermissionState,
    PermissionsStatus,
    RunningApp,
    is_protected_system_app,
    parse_menu_nodes_json,
    parse_permissions_json,
    parse_running_apps_json,
    protected_tooltip_text,
)


DBUS_SERVICE = "org.waycompose.MacWindowBridge"
DBUS_PATH = "/org/waycompose/MacWindowBridge"
DBUS_INTERFACE = "org.waycompose.MacWindowBridge"

FPRINTD_SERVICE = "net.reactivated.Fprint"
FPRINTD_PATH = "/net/reactivated/Fprint/Manager"
FPRINTD_INTERFACE = "net.reactivated.Fprint.Manager"


class BridgeError(RuntimeError):
    """Raised when a bridge D-Bus or IPC call fails."""


class ProtectedSystemAppError(BridgeError):
    """Raised when a caller attempts to quit a protected Waycompose process."""


@dataclass(frozen=True)
class DbusCallSpec:
    """Typed D-Bus method call specification for wire-level verification and dispatch."""

    service: str
    path: str
    interface: str
    method: str
    signature: str
    args: tuple[Any, ...] = ()
    reply_signature: str = ""


class DbusTransport(Protocol):
    """Abstract session/system D-Bus call transport (mockable in headless tests)."""

    def call(self, spec: DbusCallSpec, *, system_bus: bool = False, timeout_ms: int = 3000) -> tuple[Any, ...]:
        ...


# --------------------------------------------------- D-Bus Spec Constructors

def spec_get_permissions_status() -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="GetPermissionsStatus",
        signature="",
        args=(),
        reply_signature="s",
    )


def spec_open_permission_settings(permission: str) -> DbusCallSpec:
    perm = permission.strip().lower()
    if perm not in ALLOWED_TCC_PERMISSIONS:
        raise ValueError(f"unsupported permission key: {permission!r}")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="OpenPermissionSettings",
        signature="s",
        args=(perm,),
        reply_signature="",
    )


def spec_restart_hardware_helper() -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="RestartHardwareHelper",
        signature="",
        args=(),
        reply_signature="",
    )


def spec_restart_service(service_id: str) -> DbusCallSpec:
    sid = service_id.strip()
    if not sid:
        raise ValueError("service_id must be non-empty")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="RestartService",
        signature="s",
        args=(sid,),
        reply_signature="",
    )


def spec_get_macos_decorations() -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="GetMacosDecorations",
        signature="",
        args=(),
        reply_signature="b",
    )


def spec_set_macos_decorations(mode: str) -> DbusCallSpec:
    norm = mode.strip().lower()
    if norm not in ("on", "off", "toggle"):
        raise ValueError(f"invalid decorations mode: {mode!r} (expected 'on', 'off', or 'toggle')")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="SetMacosDecorations",
        signature="s",
        args=(norm,),
        reply_signature="b",
    )


def spec_quit_app(pid: int, force: bool = False) -> DbusCallSpec:
    if pid <= 0:
        raise ValueError(f"pid must be positive, got {pid}")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="ForceQuitApp" if force else "QuitApp",
        signature="ib",
        args=(int(pid), bool(force)),
        reply_signature="",
    )


def spec_get_app_menu(pid: int) -> DbusCallSpec:
    if pid <= 0:
        raise ValueError(f"pid must be positive, got {pid}")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="GetAppMenu",
        signature="u",
        args=(int(pid),),
        reply_signature="s",
    )


def spec_press_menu_item(pid: int, path: Sequence[int]) -> DbusCallSpec:
    if pid <= 0:
        raise ValueError(f"pid must be positive, got {pid}")
    clean_path = tuple(int(p) for p in path)
    if not clean_path or any(p < 0 for p in clean_path):
        raise ValueError(f"menu path must contain non-negative indices, got {path!r}")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="PressMenuItem",
        signature="uau",
        args=(int(pid), list(clean_path)),
        reply_signature="",
    )


def spec_list_running_apps() -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="ListRunningApps",
        signature="",
        args=(),
        reply_signature="s",
    )


def spec_activate_app(pid: int) -> DbusCallSpec:
    if pid <= 0:
        raise ValueError(f"pid must be positive, got {pid}")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="ActivateApp",
        signature="i",
        args=(int(pid),),
        reply_signature="",
    )


def spec_reopen_app(bundle_id: str) -> DbusCallSpec:
    bid = bundle_id.strip()
    if not bid:
        raise ValueError("bundle_id must be non-empty")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="ReopenApp",
        signature="s",
        args=(bid,),
        reply_signature="",
    )


def spec_cycle_close_policy(bundle_id: str) -> DbusCallSpec:
    bid = bundle_id.strip()
    if not bid:
        raise ValueError("bundle_id must be non-empty")
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="CycleClosePolicy",
        signature="s",
        args=(bid,),
        reply_signature="s",
    )


def spec_get_sole_wm_mode() -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="GetSoleWmMode",
        signature="",
        args=(),
        reply_signature="b",
    )


def spec_set_sole_wm_mode(enabled: bool) -> DbusCallSpec:
    return DbusCallSpec(
        service=DBUS_SERVICE,
        path=DBUS_PATH,
        interface=DBUS_INTERFACE,
        method="SetSoleWmMode",
        signature="b",
        args=(bool(enabled),),
        reply_signature="b",
    )


def spec_fprintd_list_devices() -> DbusCallSpec:
    return DbusCallSpec(
        service=FPRINTD_SERVICE,
        path=FPRINTD_PATH,
        interface=FPRINTD_INTERFACE,
        method="GetDevices",
        signature="",
        args=(),
        reply_signature="ao",
    )


# --------------------------------------------------------- Native Transports

class GioDbusTransport:
    """Zero-subprocess D-Bus transport using GLib/Gio (`gi.repository.Gio`)."""

    def __init__(self, dbus_address: str | None = None) -> None:
        self._dbus_address = dbus_address
        self._session_bus: Any = None
        self._system_bus: Any = None

    def _get_bus(self, system_bus: bool) -> Any:
        from gi.repository import Gio

        if system_bus:
            if self._system_bus is None:
                self._system_bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
            return self._system_bus
        if self._session_bus is None:
            if self._dbus_address:
                self._session_bus = Gio.DBusConnection.new_for_address_sync(
                    self._dbus_address,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
            else:
                self._session_bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        return self._session_bus

    def call(self, spec: DbusCallSpec, *, system_bus: bool = False, timeout_ms: int = 3000) -> tuple[Any, ...]:
        from gi.repository import Gio, GLib

        try:
            bus = self._get_bus(system_bus)
            params = GLib.Variant(f"({spec.signature})", spec.args) if spec.signature else None
            reply_type = GLib.VariantType(f"({spec.reply_signature})") if spec.reply_signature else None
            result = bus.call_sync(
                spec.service,
                spec.path,
                spec.interface,
                spec.method,
                params,
                reply_type,
                Gio.DBusCallFlags.NONE,
                timeout_ms,
                None,
            )
            if result is None:
                return ()
            unpacked = result.unpack()
            return tuple(unpacked) if isinstance(unpacked, tuple) else (unpacked,)
        except Exception as exc:
            raise BridgeError(f"D-Bus {spec.method} failed: {exc}") from exc


class QtDbusTransport:
    """Zero-subprocess D-Bus transport using PySide6/PyQt6 `QtDBus`."""

    def __init__(self, qt_dbus_module: Any) -> None:
        self._qt_dbus = qt_dbus_module

    def call(self, spec: DbusCallSpec, *, system_bus: bool = False, timeout_ms: int = 3000) -> tuple[Any, ...]:
        qt_dbus = self._qt_dbus
        bus = qt_dbus.QDBusConnection.systemBus() if system_bus else qt_dbus.QDBusConnection.sessionBus()
        if not bus.isConnected():
            raise BridgeError("QtDBus: not connected to bus")
        msg = qt_dbus.QDBusMessage.createMethodCall(
            spec.service,
            spec.path,
            spec.interface,
            spec.method,
        )
        if spec.args:
            msg.setArguments(list(spec.args))
        reply = bus.call(msg, qt_dbus.QDBus.CallMode.Block, timeout_ms)
        if reply.type() == qt_dbus.QDBusMessage.MessageType.ErrorMessage:
            raise BridgeError(f"D-Bus {spec.method} failed: {reply.errorName()}: {reply.errorMessage()}")
        return tuple(reply.arguments())


# ------------------------------------------------------- Unix IPC Fallback

def discover_bridge_socket(explicit: Path | None = None, env: Mapping[str, str] | None = None) -> Path | None:
    source = os.environ if env is None else env
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    if source.get("WC_BRIDGE_SOCKET"):
        candidates.append(Path(source["WC_BRIDGE_SOCKET"]))
    uid = os.getuid()
    runtime_dir = Path(source.get("XDG_RUNTIME_DIR", f"/run/user/{uid}"))
    home = Path(source.get("HOME", "/home/user"))
    for name in ("kwin-window-bridge.sock", "gnome-window-bridge.sock", "cosmic-window-bridge.sock"):
        candidates.append(runtime_dir / name)
    for de, name in (
        ("kde", "kwin-window-bridge.sock"),
        ("gnome", "gnome-window-bridge.sock"),
        ("cosmic", "cosmic-window-bridge.sock"),
    ):
        candidates.append(home / f"Library/Caches/waycompose/session-{uid}/{de}/runtime/{name}")
    for cand in candidates:
        if cand.is_socket():
            return cand
    return None


def discover_control_sockets(explicit: Path | None = None, env: Mapping[str, str] | None = None) -> tuple[Path | None, Path | None]:
    """Return `(control_sock, holes_sock)` if present on disk."""
    source = os.environ if env is None else env
    uid = os.getuid()
    home = Path(source.get("HOME", "/home/user"))
    ctrl_candidates = [
        explicit,
        Path(source["WC_CONTROL_SOCKET"]) if source.get("WC_CONTROL_SOCKET") else None,
        Path("/run/waycompose-host/wayland-0.control"),
        home / f"Library/Caches/waycompose/session-{uid}/wayland-0.control",
    ]
    holes_candidates = [
        Path(source["WC_HOLES_SOCKET"]) if source.get("WC_HOLES_SOCKET") else None,
        Path("/run/waycompose-host/wayland-0.holes"),
        home / f"Library/Caches/waycompose/session-{uid}/wayland-0.holes",
    ]
    ctrl = next((p for p in ctrl_candidates if p is not None and p.is_socket()), None)
    holes = next((p for p in holes_candidates if p is not None and p.is_socket()), None)
    return ctrl, holes


def unix_json_rpc(sock_path: Path, payload: Mapping[str, Any], timeout_s: float = 2.0) -> dict[str, Any]:
    """Send one JSON-line request to a Waycompose Unix socket and parse the JSON-line reply."""
    line = (json.dumps(payload, separators=(",", ":")) + "\n").encode("utf-8")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.settimeout(timeout_s)
        s.connect(str(sock_path))
        s.sendall(line)
        chunks: list[bytes] = []
        while True:
            chunk = s.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
            if b"\n" in chunk:
                break
    raw = b"".join(chunks).decode("utf-8", errors="replace").splitlines()
    if not raw:
        raise BridgeError(f"empty IPC reply from {sock_path}")
    parsed = json.loads(raw[0])
    if not isinstance(parsed, dict):
        raise BridgeError(f"non-object IPC reply from {sock_path}")
    return parsed


# ----------------------------------------------------------- Bridge Client

class BridgeClient:
    """High-level client for `org.waycompose.MacWindowBridge` with Unix IPC fallback."""

    def __init__(
        self,
        transport: DbusTransport,
        i18n: I18n | None = None,
        *,
        bridge_socket: Path | None = None,
        control_socket: Path | None = None,
        probe_fprintd: bool = True,
    ) -> None:
        self._transport = transport
        self._i18n = i18n or I18n()
        self._bridge_socket = bridge_socket
        self._control_socket = control_socket
        self._probe_fprintd = probe_fprintd

    def _ipc_socket(self) -> Path | None:
        return discover_bridge_socket(self._bridge_socket)

    def get_permissions_status(self) -> PermissionsStatus:
        try:
            (status_json,) = self._transport.call(spec_get_permissions_status())
            status = parse_permissions_json(str(status_json))
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                raise
            reply = unix_json_rpc(sock, {"cmd": "get_permissions"})
            if not reply.get("ok"):
                raise BridgeError(str(reply.get("error") or "get_permissions failed"))
            status = PermissionsStatus.from_dict(reply)

        if not status.touch_id_reported and self._probe_fprintd:
            touch_state = self._probe_touch_id_state()
            if touch_state is not None:
                status = PermissionsStatus(
                    accessibility=status.accessibility,
                    screen_recording=status.screen_recording,
                    camera=status.camera,
                    bluetooth=status.bluetooth,
                    location=status.location,
                    touch_id=touch_state,
                    helper_app_path=status.helper_app_path,
                    touch_id_reported=True,
                )
        return status

    def _probe_touch_id_state(self) -> PermissionState | None:
        try:
            res = self._transport.call(spec_fprintd_list_devices(), system_bus=True, timeout_ms=800)
            if res and isinstance(res[0], (list, tuple)) and len(res[0]) > 0:
                return PermissionState.GRANTED
            return PermissionState.NOT_DETERMINED
        except BridgeError:
            return None

    def open_permission_settings(self, permission: str) -> None:
        spec = spec_open_permission_settings(permission)
        self._transport.call(spec)

    def restart_hardware_helper(self) -> None:
        try:
            self._transport.call(spec_restart_hardware_helper(), timeout_ms=8000)
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                raise
            reply = unix_json_rpc(sock, {"cmd": "restart_helper"}, timeout_s=8.0)
            if not reply.get("ok"):
                raise BridgeError(str(reply.get("error") or "restart_helper failed"))

    def restart_service(self, service_id: str) -> None:
        spec = spec_restart_service(service_id)
        try:
            self._transport.call(spec, timeout_ms=8000)
        except BridgeError:
            if service_id.strip() == "WaycomposeHardwareHelper":
                self.restart_hardware_helper()
            else:
                raise

    def get_macos_decorations(self) -> bool:
        try:
            (enabled,) = self._transport.call(spec_get_macos_decorations())
            return bool(enabled)
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                raise
            reply = unix_json_rpc(sock, {"cmd": "get_macos_decorations"})
            if not reply.get("ok"):
                raise BridgeError(str(reply.get("error") or "get_macos_decorations failed"))
            return bool(reply.get("decorations_enabled", True))

    def set_macos_decorations(self, enabled: bool) -> bool:
        mode = "on" if enabled else "off"
        try:
            (effective,) = self._transport.call(spec_set_macos_decorations(mode))
            return bool(effective)
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                raise
            reply = unix_json_rpc(sock, {"cmd": "set_macos_decorations", "mode": mode})
            if not reply.get("ok"):
                raise BridgeError(str(reply.get("error") or "set_macos_decorations failed"))
            return bool(reply.get("decorations_enabled", enabled))

    def get_sole_wm_mode(self) -> bool | None:
        """Return Full Shell Mode state if exposed by the bridge, or None if unsupported."""
        try:
            (enabled,) = self._transport.call(spec_get_sole_wm_mode())
            return bool(enabled)
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                return None
            try:
                reply = unix_json_rpc(sock, {"cmd": "get_sole_wm_mode"})
                if reply.get("ok") and "sole_wm_mode" in reply:
                    return bool(reply["sole_wm_mode"])
            except (BridgeError, OSError, json.JSONDecodeError):
                return None
            return None

    def set_sole_wm_mode(self, enabled: bool) -> bool:
        try:
            (effective,) = self._transport.call(spec_set_sole_wm_mode(enabled))
            return bool(effective)
        except BridgeError:
            sock = self._ipc_socket()
            if sock is not None:
                try:
                    reply = unix_json_rpc(sock, {"cmd": "set_sole_wm_mode", "enabled": bool(enabled)})
                    if reply.get("ok"):
                        return bool(reply.get("sole_wm_mode", enabled))
                except (BridgeError, OSError, json.JSONDecodeError):
                    pass
            ctrl, holes = discover_control_sockets(self._control_socket)
            mode = "on" if enabled else "off"
            if ctrl is not None:
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                    s.settimeout(2.0)
                    s.connect(str(ctrl))
                    s.sendall(f"set-sole-wm {mode}\n".encode("utf-8"))
                return bool(enabled)
            if holes is not None:
                unix_json_rpc(holes, {"cmd": "set_sole_wm", "target": "auto", "mode": mode})
                return bool(enabled)
            raise

    def list_running_apps(self) -> list[RunningApp]:
        try:
            (apps_json,) = self._transport.call(spec_list_running_apps())
            return parse_running_apps_json(str(apps_json))
        except BridgeError:
            sock = self._ipc_socket()
            if sock is None:
                raise
            reply = unix_json_rpc(sock, {"cmd": "list_running_apps"})
            if not reply.get("ok"):
                raise BridgeError(str(reply.get("error") or "list_running_apps failed"))
            apps = reply.get("apps")
            if isinstance(apps, list):
                return [RunningApp.from_dict(a) for a in apps if isinstance(a, Mapping)]
            return []

    def focus_app(self, app: RunningApp) -> None:
        """Focus/activate a running macOS app, or reopen a window if it has 0 windows."""
        if app.window_count == 0 and app.bundle_id:
            try:
                self._transport.call(spec_reopen_app(app.bundle_id))
                return
            except BridgeError:
                pass
        try:
            self._transport.call(spec_activate_app(app.pid))
        except BridgeError:
            if app.bundle_id:
                self._transport.call(spec_reopen_app(app.bundle_id))
            else:
                raise

    def cycle_close_policy(self, bundle_id: str) -> ClosePolicy:
        (raw,) = self._transport.call(spec_cycle_close_policy(bundle_id))
        return ClosePolicy.parse(str(raw))

    def quit_app(self, app: RunningApp, *, force: bool = False) -> None:
        if is_protected_system_app(app.bundle_id, app.name):
            raise ProtectedSystemAppError(protected_tooltip_text(self._i18n))
        self._transport.call(spec_quit_app(app.pid, force=force))

    def get_app_menu(self, pid: int) -> list[MenuNode]:
        (menu_json,) = self._transport.call(spec_get_app_menu(pid))
        return parse_menu_nodes_json(str(menu_json))

    def press_menu_item(self, pid: int, path: Sequence[int]) -> None:
        self._transport.call(spec_press_menu_item(pid, path))
