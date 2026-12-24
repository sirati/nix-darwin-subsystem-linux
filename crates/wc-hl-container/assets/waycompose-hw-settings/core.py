"""Toolkit-agnostic core logic for Waycompose macOS Hardware Settings.

Handles:
- Desktop environment detection (GNOME, KDE Plasma, COSMIC, generic) and native
  UI backend selection (Adwaita/GTK4 on GNOME, Qt6 with KWin Breeze SSD on KDE
  with GTK4 fallback, plain GTK4 following COSMIC theme on COSMIC).
- 50-language localization backed by `locales/*.json` with graceful English
  defaults for hardware settings keys.
- `HardwareCapabilities` model, JSON parsing, value clamping (`[0.0, 1.0]`),
  and display configuration persistence scope formatting.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from enum import Enum
import json
import math
import os
from pathlib import Path
from typing import Any, Mapping, Sequence


APP_ID = "org.waycompose.MacHardwareSettings"
DEFAULT_WIDTH = 620
DEFAULT_HEIGHT = 560
DEFAULT_POLL_INTERVAL_MS = 5000

LOCALE_CODES: tuple[str, ...] = (
    "en", "zh-Hans", "zh-Hant", "es", "hi", "ar", "pt", "pt-BR", "bn", "ru",
    "ja", "de", "fr", "ko", "tr", "vi", "it", "pl", "uk", "nl", "id", "th",
    "sv", "cs", "ro", "el", "hu", "da", "fi", "nb", "sk", "bg", "hr", "sr",
    "sl", "lt", "lv", "et", "he", "fa", "ur", "ta", "te", "mr", "gu", "kn",
    "ml", "ms", "fil", "ca",
)

RTL_LOCALES: frozenset[str] = frozenset({"ar", "he", "fa", "ur"})

HW_EN_FALLBACKS: dict[str, str] = {
    "hw.title": "macOS Hardware Settings",
    "hw.subtitle": "Apple display, keyboard, and session bridge controls",
    "hw.section.display": "Display",
    "hw.section.keyboard": "Keyboard",
    "hw.section.session": "Session & Integration",
    "hw.true_tone.title": "True Tone",
    "hw.true_tone.desc": "Automatically adapt display color balance to ambient lighting",
    "hw.night_shift.title": "Night Shift",
    "hw.night_shift.desc": "Shift display colors toward the warmer end of the spectrum",
    "hw.night_shift.strength": "Color Temperature (Warmth)",
    "hw.auto_brightness.title": "Auto-Brightness",
    "hw.auto_brightness.desc": "Automatically adjust display brightness using the ambient light sensor",
    "hw.kbd_backlight.title": "Keyboard Backlight",
    "hw.kbd_backlight.desc": "Adjust built-in Apple keyboard backlight brightness",
    "hw.display_scope.title": "Display Configuration Persistence",
    "hw.display_scope.permanent": "Permanent (Sole-WM Full Shell)",
    "hw.display_scope.permanent_desc": "Display changes persist across logins (kCGConfigurePermanently)",
    "hw.display_scope.session": "Session-Only (Windowed Mode)",
    "hw.display_scope.session_desc": "Display changes revert when the session ends (kCGConfigureForSession)",
    "hw.host_power.title": "Host Power Control",
    "hw.host_power.allowed": "Enabled (Host Allowed)",
    "hw.host_power.allowed_desc": "Container shutdown, reboot, and sleep actions forward to macOS",
    "hw.host_power.blocked": "Container-Only (Blocked)",
    "hw.host_power.blocked_desc": "Host shutdown, reboot, and sleep forwarding is disabled",
    "hw.host_power.unavailable": "Unavailable",
    "hw.extra_decorations.title": "Extra Window Decorations",
    "hw.extra_decorations.desc": "Show extra Linux compositor window frame around macOS apps",
    "hw.permissions.title": "macOS Permissions Checklist",
    "hw.permissions.desc": "Review Accessibility, Screen Recording, Camera, Bluetooth, Location, and Touch ID",
    "hw.permissions.open": "Open Permissions",
    "hw.unavailable": "Unavailable on this display or macOS version",
    "hw.service_disconnected": "Waiting for org.waycompose.Hardware D-Bus service...",
    "hw.refresh": "Refresh",
    "hw.status.ready": "Connected to Apple CoreBrightness bridge",
    "hw.status.updated": "Hardware setting updated",
}


def escape_pango_markup(text: str) -> str:
    """Escape plain text for GTK4/libadwaita properties that parse Pango markup."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def escape_qt_mnemonic(text: str) -> str:
    """Escape literal ampersands for Qt widgets that interpret `&` as mnemonics."""
    return text.replace("&", "&&")


class DesktopEnv(str, Enum):
    GNOME = "gnome"
    KDE = "kde"
    COSMIC = "cosmic"
    GENERIC = "generic"


class UiBackend(str, Enum):
    ADWAITA = "adwaita"
    GTK4 = "gtk4"
    QT6 = "qt6"


class DisplayConfigScope(str, Enum):
    SESSION = "session"
    PERMANENT = "permanent"

    @classmethod
    def parse(cls, raw: Any, sole_wm_fallback: bool = False) -> "DisplayConfigScope":
        if isinstance(raw, str):
            norm = raw.strip().lower()
            if norm in ("permanent", "permanently", "kcgconfigurepermanently"):
                return cls.PERMANENT
            if norm in ("session", "for_session", "kcgconfigureforsession"):
                return cls.SESSION
        return cls.PERMANENT if sole_wm_fallback else cls.SESSION


def detect_desktop_env(env: Mapping[str, str] | None = None) -> DesktopEnv:
    """Detect the active Linux desktop environment from XDG environment vars."""
    source = os.environ if env is None else env
    raw = ":".join(
        source.get(var, "")
        for var in ("XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP", "DESKTOP_SESSION")
    )
    tokens = {
        part.strip().lower()
        for chunk in raw.split(":")
        for part in chunk.split(";")
        if part.strip()
    }
    if any("cosmic" in t for t in tokens):
        return DesktopEnv.COSMIC
    if any(
        t in {"kde", "plasma", "plasmawayland", "kwin"} or "kde" in t or "plasma" in t
        for t in tokens
    ):
        return DesktopEnv.KDE
    if any("gnome" in t or "ubuntu" in t or "pantheon" in t for t in tokens):
        return DesktopEnv.GNOME
    return DesktopEnv.GENERIC


def choose_ui_backend(
    desktop: DesktopEnv,
    requested: str = "auto",
    *,
    has_adwaita: bool = False,
    has_gtk4: bool = False,
    has_qt6: bool = False,
) -> UiBackend:
    """Select the native UI toolkit matching the active desktop environment."""
    req = requested.strip().lower()
    if req == UiBackend.ADWAITA.value:
        if has_adwaita:
            return UiBackend.ADWAITA
        if has_gtk4:
            return UiBackend.GTK4
        raise RuntimeError("Requested 'adwaita' backend but GTK4/libadwaita is unavailable")
    if req == UiBackend.GTK4.value:
        if has_gtk4:
            return UiBackend.GTK4
        raise RuntimeError("Requested 'gtk4' backend but GTK4 (PyGObject) is unavailable")
    if req == UiBackend.QT6.value:
        if has_qt6:
            return UiBackend.QT6
        raise RuntimeError("Requested 'qt6' backend but PySide6/PyQt6 is unavailable")

    if desktop == DesktopEnv.GNOME:
        order = (UiBackend.ADWAITA, UiBackend.GTK4, UiBackend.QT6)
    elif desktop == DesktopEnv.KDE:
        order = (UiBackend.QT6, UiBackend.GTK4, UiBackend.ADWAITA)
    elif desktop == DesktopEnv.COSMIC:
        order = (UiBackend.GTK4, UiBackend.QT6, UiBackend.ADWAITA)
    else:
        order = (UiBackend.GTK4, UiBackend.QT6, UiBackend.ADWAITA)

    availability = {
        UiBackend.ADWAITA: has_adwaita,
        UiBackend.GTK4: has_gtk4,
        UiBackend.QT6: has_qt6,
    }
    for candidate in order:
        if availability[candidate]:
            return candidate
    raise RuntimeError(
        "No supported native Linux UI toolkit found (install PyGObject+GTK4 or PySide6/PyQt6)"
    )


def should_use_csd(desktop: DesktopEnv, backend: UiBackend) -> bool:
    return desktop == DesktopEnv.GNOME and backend == UiBackend.ADWAITA


def clamp_unit(value: Any) -> float:
    """Clamp a numeric value to `[0.0, 1.0]`, mapping NaN/invalid inputs to `0.0`."""
    try:
        f = float(value)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(f):
        return 0.0
    if f <= 0.0:
        return 0.0
    if f >= 1.0:
        return 1.0
    return f


def unit_to_percent(value: float) -> int:
    return int(round(clamp_unit(value) * 100.0))


def percent_to_unit(percent: float) -> float:
    try:
        p = float(percent)
    except (TypeError, ValueError):
        return 0.0
    if math.isnan(p):
        return 0.0
    return clamp_unit(p / 100.0)


@dataclass(frozen=True)
class HardwareCapabilities:
    true_tone_supported: bool = False
    true_tone_enabled: bool = False
    night_shift_supported: bool = False
    night_shift_enabled: bool = False
    night_shift_strength: float = 0.5
    auto_brightness_supported: bool = False
    auto_brightness_enabled: bool = False
    kbd_backlight_supported: bool = False
    kbd_backlight_level: float = 0.0
    sole_wm_mode: bool = False
    display_config_scope: DisplayConfigScope = DisplayConfigScope.SESSION

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "HardwareCapabilities":
        sole_wm = bool(obj.get("sole_wm_mode", False))
        scope = DisplayConfigScope.parse(obj.get("display_config_scope"), sole_wm_fallback=sole_wm)
        return cls(
            true_tone_supported=bool(obj.get("true_tone_supported", False)),
            true_tone_enabled=bool(obj.get("true_tone_enabled", False)),
            night_shift_supported=bool(obj.get("night_shift_supported", False)),
            night_shift_enabled=bool(obj.get("night_shift_enabled", False)),
            night_shift_strength=clamp_unit(obj.get("night_shift_strength", 0.5)),
            auto_brightness_supported=bool(obj.get("auto_brightness_supported", False)),
            auto_brightness_enabled=bool(obj.get("auto_brightness_enabled", False)),
            kbd_backlight_supported=bool(obj.get("kbd_backlight_supported", False)),
            kbd_backlight_level=clamp_unit(obj.get("kbd_backlight_level", 0.0)),
            sole_wm_mode=sole_wm,
            display_config_scope=scope,
        )


def parse_capabilities_json(raw: str) -> HardwareCapabilities:
    """Parse JSON returned by `org.waycompose.Hardware.Display.GetHardwareCapabilities`."""
    if not raw or not raw.strip():
        return HardwareCapabilities()
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return HardwareCapabilities()
    if not isinstance(data, Mapping):
        return HardwareCapabilities()
    return HardwareCapabilities.from_dict(data)


def normalize_locale(raw: str | None) -> str | None:
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    base = trimmed.split("@", 1)[0].split(".", 1)[0].strip()
    if not base:
        return None
    low = base.lower()
    if low in ("c", "posix"):
        return "en"
    normalized = base.replace("_", "-")
    parts = [p.lower() for p in normalized.split("-") if p]
    if not parts:
        return None
    lang = parts[0]
    if lang == "zh":
        for sub in parts[1:]:
            if sub in ("hant", "tw", "hk", "mo"):
                return "zh-Hant"
            if sub in ("hans", "cn", "sg"):
                return "zh-Hans"
        return "zh-Hans"
    if lang == "pt":
        return "pt-BR" if "br" in parts[1:] else "pt"
    if lang in ("no", "nb", "nn"):
        return "nb"
    if lang == "iw":
        return "he"
    if lang == "in":
        return "id"
    if lang in ("tl", "fil"):
        return "fil"
    norm_lower = normalized.lower()
    for code in LOCALE_CODES:
        if code.lower() == norm_lower:
            return code
    for code in LOCALE_CODES:
        if code.lower() == lang:
            return code
    return None


def detect_locale_from_env(env: Mapping[str, str] | None = None) -> str:
    source = os.environ if env is None else env
    for key in ("WC_LANG", "LC_ALL", "LC_MESSAGES", "LANG"):
        val = source.get(key)
        if not val or not val.strip():
            continue
        base = val.strip().split("@", 1)[0].split(".", 1)[0].strip().lower()
        if base in ("c", "posix"):
            return "en"
        code = normalize_locale(val)
        if code is not None:
            return code
    lang_list = source.get("LANGUAGE")
    if lang_list:
        for entry in lang_list.split(":"):
            code = normalize_locale(entry)
            if code is not None:
                return code
    return "en"


def default_locales_dirs() -> list[Path]:
    dirs: list[Path] = []
    env_dir = os.environ.get("WC_LOCALES_DIR")
    if env_dir:
        dirs.append(Path(env_dir))
    dirs.append(Path("/usr/share/waycompose/locales"))
    here = Path(__file__).resolve().parent
    dirs.append(here.parent.parent.parent.parent / "locales")
    dirs.append(here / "locales")
    return dirs


class I18n:
    """50-language translation catalog backed by `locales/*.json` with English defaults."""

    def __init__(
        self,
        locale: str | None = None,
        locales_dir: Path | str | None = None,
        env: Mapping[str, str] | None = None,
    ) -> None:
        self.locales_dir = self._resolve_dir(locales_dir)
        self.locale = normalize_locale(locale) if locale else detect_locale_from_env(env)
        if not self.locale:
            self.locale = "en"
        self._english = self._load_catalog("en")
        self._active = {} if self.locale == "en" else self._load_catalog(self.locale)

    @staticmethod
    def _resolve_dir(explicit: Path | str | None) -> Path | None:
        if explicit is not None:
            p = Path(explicit)
            return p if p.is_dir() else None
        for cand in default_locales_dirs():
            if cand.is_dir() and (cand / "en.json").is_file():
                return cand
        return None

    def _load_catalog(self, code: str) -> dict[str, str]:
        if self.locales_dir is None:
            return {}
        path = self.locales_dir / f"{code}.json"
        if not path.is_file():
            return {}
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return {}
        if not isinstance(data, dict):
            return {}
        return {str(k): str(v) for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}

    @property
    def is_rtl(self) -> bool:
        return self.locale in RTL_LOCALES

    def tr(self, key: str, fallback: str | None = None) -> str:
        val = self._active.get(key)
        if val:
            return val
        val = self._english.get(key)
        if val:
            return val
        if key in HW_EN_FALLBACKS:
            return HW_EN_FALLBACKS[key]
        return fallback if fallback is not None else key


@dataclass(frozen=True)
class AppConfig:
    backend: str = "auto"
    locales_dir: Path | None = None
    poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
    system_dbus_address: str | None = None
    session_dbus_address: str | None = None


def parse_cli_args(argv: Sequence[str] | None = None) -> AppConfig:
    parser = argparse.ArgumentParser(
        prog="waycompose-macos-hw-settings",
        description="Native Waycompose macOS Hardware Settings (True Tone, Night Shift, Auto-Brightness, Keyboard Backlight)",
    )
    parser.add_argument(
        "--backend",
        choices=("auto", "adwaita", "gtk4", "qt6"),
        default="auto",
        help="UI toolkit backend (default: auto-match active desktop environment)",
    )
    parser.add_argument(
        "--locales-dir",
        type=Path,
        default=None,
        help="Override directory containing locales/*.json",
    )
    parser.add_argument(
        "--poll-ms",
        type=int,
        default=DEFAULT_POLL_INTERVAL_MS,
        help="Optional refresh interval in milliseconds (0 disables periodic refresh)",
    )
    parser.add_argument(
        "--system-dbus-address",
        default=None,
        help="Override system D-Bus address for org.waycompose.Hardware",
    )
    parser.add_argument(
        "--session-dbus-address",
        default=None,
        help="Override session D-Bus address for org.waycompose.MacWindowBridge",
    )
    ns = parser.parse_args(list(argv) if argv is not None else None)
    return AppConfig(
        backend=ns.backend,
        locales_dir=ns.locales_dir,
        poll_interval_ms=max(0, int(ns.poll_ms)),
        system_dbus_address=ns.system_dbus_address,
        session_dbus_address=ns.session_dbus_address,
    )
