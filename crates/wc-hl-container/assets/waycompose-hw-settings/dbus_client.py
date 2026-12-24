"""D-Bus client for `org.waycompose.Hardware` and `org.waycompose.MacWindowBridge`.

Provides:
- Canonical typed D-Bus call specifications (`DbusCallSpec`) for:
  - System bus `org.waycompose.Hardware` (`/org/waycompose/Hardware`,
    interface `org.waycompose.Hardware.Display`)
  - Session bus `org.waycompose.MacWindowBridge` (`/org/waycompose/MacWindowBridge`,
    interface `org.waycompose.MacWindowBridge`)
- Native zero-subprocess transports for GLib/Gio (`GioDbusTransport`) and
  Qt6 (`QtDbusTransport`), plus a mockable `DbusTransport` protocol for
  headless unit testing.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol

from core import HardwareCapabilities, clamp_unit, parse_capabilities_json


HARDWARE_SERVICE = "org.waycompose.Hardware"
HARDWARE_PATH = "/org/waycompose/Hardware"
HARDWARE_DISPLAY_IFACE = "org.waycompose.Hardware.Display"
HARDWARE_POWER_IFACE = "org.waycompose.Hardware.Power"

BRIDGE_SERVICE = "org.waycompose.MacWindowBridge"
BRIDGE_PATH = "/org/waycompose/MacWindowBridge"
BRIDGE_IFACE = "org.waycompose.MacWindowBridge"


class HardwareClientError(RuntimeError):
    """Raised when a D-Bus hardware or window-bridge RPC fails."""


@dataclass(frozen=True)
class DbusCallSpec:
    service: str
    path: str
    interface: str
    method: str
    signature: str
    args: tuple[Any, ...] = ()
    reply_signature: str = ""


class DbusTransport(Protocol):
    def call(
        self,
        spec: DbusCallSpec,
        *,
        system_bus: bool = False,
        timeout_ms: int = 3000,
    ) -> tuple[Any, ...]:
        ...


# --------------------------------------------------- D-Bus Spec Constructors

def spec_get_hardware_capabilities() -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_DISPLAY_IFACE,
        method="GetHardwareCapabilities",
        signature="",
        args=(),
        reply_signature="s",
    )


def spec_set_true_tone(enabled: bool) -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_DISPLAY_IFACE,
        method="SetTrueTone",
        signature="b",
        args=(bool(enabled),),
        reply_signature="b",
    )


def spec_set_night_shift(enabled: bool, strength: float) -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_DISPLAY_IFACE,
        method="SetNightShift",
        signature="bd",
        args=(bool(enabled), clamp_unit(strength)),
        reply_signature="b",
    )


def spec_set_auto_brightness(enabled: bool) -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_DISPLAY_IFACE,
        method="SetAutoBrightness",
        signature="b",
        args=(bool(enabled),),
        reply_signature="b",
    )


def spec_set_keyboard_backlight(level: float) -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_DISPLAY_IFACE,
        method="SetKeyboardBacklight",
        signature="d",
        args=(clamp_unit(level),),
        reply_signature="d",
    )


def spec_get_host_power_policy() -> DbusCallSpec:
    return DbusCallSpec(
        service=HARDWARE_SERVICE,
        path=HARDWARE_PATH,
        interface=HARDWARE_POWER_IFACE,
        method="GetPolicy",
        signature="",
        args=(),
        reply_signature="b",
    )


def spec_get_macos_decorations() -> DbusCallSpec:
    return DbusCallSpec(
        service=BRIDGE_SERVICE,
        path=BRIDGE_PATH,
        interface=BRIDGE_IFACE,
        method="GetMacosDecorations",
        signature="",
        args=(),
        reply_signature="b",
    )


def spec_set_macos_decorations(mode: str) -> DbusCallSpec:
    norm = mode.strip().lower()
    if norm not in ("on", "off", "toggle"):
        raise ValueError(f"invalid decorations mode: {mode!r}")
    return DbusCallSpec(
        service=BRIDGE_SERVICE,
        path=BRIDGE_PATH,
        interface=BRIDGE_IFACE,
        method="SetMacosDecorations",
        signature="s",
        args=(norm,),
        reply_signature="b",
    )


# --------------------------------------------------------- Native Transports

class GioDbusTransport:
    """Zero-subprocess D-Bus transport using GLib/Gio (`gi.repository.Gio`)."""

    def __init__(
        self,
        *,
        system_dbus_address: str | None = None,
        session_dbus_address: str | None = None,
    ) -> None:
        self._system_addr = system_dbus_address
        self._session_addr = session_dbus_address
        self._system_bus: Any = None
        self._session_bus: Any = None

    def _get_bus(self, system_bus: bool) -> Any:
        from gi.repository import Gio

        if system_bus:
            if self._system_bus is None:
                if self._system_addr:
                    self._system_bus = Gio.DBusConnection.new_for_address_sync(
                        self._system_addr,
                        Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                        | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                        None,
                        None,
                    )
                else:
                    self._system_bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
            return self._system_bus
        if self._session_bus is None:
            if self._session_addr:
                self._session_bus = Gio.DBusConnection.new_for_address_sync(
                    self._session_addr,
                    Gio.DBusConnectionFlags.AUTHENTICATION_CLIENT
                    | Gio.DBusConnectionFlags.MESSAGE_BUS_CONNECTION,
                    None,
                    None,
                )
            else:
                self._session_bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        return self._session_bus

    def call(
        self,
        spec: DbusCallSpec,
        *,
        system_bus: bool = False,
        timeout_ms: int = 3000,
    ) -> tuple[Any, ...]:
        from gi.repository import Gio, GLib

        try:
            bus = self._get_bus(system_bus)
            params = GLib.Variant(f"({spec.signature})", spec.args) if spec.signature else None
            reply_type = (
                GLib.VariantType(f"({spec.reply_signature})") if spec.reply_signature else None
            )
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
            raise HardwareClientError(f"D-Bus {spec.method} failed: {exc}") from exc


class QtDbusTransport:
    """Zero-subprocess D-Bus transport using PySide6/PyQt6 `QtDBus`."""

    def __init__(self, qt_dbus_module: Any) -> None:
        self._qt_dbus = qt_dbus_module

    def call(
        self,
        spec: DbusCallSpec,
        *,
        system_bus: bool = False,
        timeout_ms: int = 3000,
    ) -> tuple[Any, ...]:
        qt_dbus = self._qt_dbus
        bus = (
            qt_dbus.QDBusConnection.systemBus()
            if system_bus
            else qt_dbus.QDBusConnection.sessionBus()
        )
        if not bus.isConnected():
            raise HardwareClientError("QtDBus: not connected to bus")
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
            raise HardwareClientError(
                f"D-Bus {spec.method} failed: {reply.errorName()}: {reply.errorMessage()}"
            )
        return tuple(reply.arguments())


# ----------------------------------------------------------- High-Level Client

class HardwareClient:
    """High-level client for `org.waycompose.Hardware` and `org.waycompose.MacWindowBridge`."""

    def __init__(self, transport: DbusTransport) -> None:
        self._transport = transport

    def get_capabilities(self) -> HardwareCapabilities:
        (raw_json,) = self._transport.call(spec_get_hardware_capabilities(), system_bus=True)
        return parse_capabilities_json(str(raw_json))

    def set_true_tone(self, enabled: bool) -> bool:
        (effective,) = self._transport.call(spec_set_true_tone(enabled), system_bus=True)
        return bool(effective)

    def set_night_shift(self, enabled: bool, strength: float) -> bool:
        (effective,) = self._transport.call(
            spec_set_night_shift(enabled, strength),
            system_bus=True,
        )
        return bool(effective)

    def set_auto_brightness(self, enabled: bool) -> bool:
        (effective,) = self._transport.call(spec_set_auto_brightness(enabled), system_bus=True)
        return bool(effective)

    def set_keyboard_backlight(self, level: float) -> float:
        (effective,) = self._transport.call(spec_set_keyboard_backlight(level), system_bus=True)
        return clamp_unit(effective)

    def get_host_power_policy(self) -> bool | None:
        try:
            (allowed,) = self._transport.call(
                spec_get_host_power_policy(),
                system_bus=True,
                timeout_ms=1500,
            )
            return bool(allowed)
        except HardwareClientError:
            return None

    def get_macos_decorations(self) -> bool | None:
        try:
            (enabled,) = self._transport.call(
                spec_get_macos_decorations(),
                system_bus=False,
                timeout_ms=1500,
            )
            return bool(enabled)
        except HardwareClientError:
            return None

    def set_macos_decorations(self, enabled: bool) -> bool:
        mode = "on" if enabled else "off"
        (effective,) = self._transport.call(
            spec_set_macos_decorations(mode),
            system_bus=False,
            timeout_ms=1500,
        )
        return bool(effective)
