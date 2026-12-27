"""Toolkit-agnostic core logic for the native Waycompose macOS Apps Manager.

Handles:
- Desktop environment detection (GNOME, KDE Plasma, COSMIC, generic) and native
  UI backend selection (Adwaita/GTK4 on GNOME, Qt6 with real KWin SSD on KDE
  with GTK4 fallback, GTK4 following COSMIC theme on COSMIC).
- Full 50-language localization using the repository's `locales/*.json` files
  with exact POSIX/BCP-47 normalization and English fallback.
- Task Manager models, CPU % delta tracking, multi-column sorting, and
  human-readable formatting.
- Waycompose self-protection (cannot quit Waycompose / WaycomposeHardwareHelper).
- macOS Permissions Checklist models (Accessibility, Screen Recording, Camera,
  Bluetooth, Location, Touch ID) and Hardware Helper restart state.
- CLI argument parsing (`--tab apps|permissions`, `--open-setting <perm>`, etc.).
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass, field
from enum import Enum
import json
import os
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


# ------------------------------------------------------------------ Constants

APP_ID = "waycompose-macos-apps-manager"
DEFAULT_WIDTH = 920
DEFAULT_HEIGHT = 600
DEFAULT_POLL_INTERVAL_MS = 2000

LOCALE_CODES: tuple[str, ...] = (
    "en", "zh-Hans", "zh-Hant", "es", "hi", "ar", "pt", "pt-BR", "bn", "ru",
    "ja", "de", "fr", "ko", "tr", "vi", "it", "pl", "uk", "nl", "id", "th",
    "sv", "cs", "ro", "el", "hu", "da", "fi", "nb", "sk", "bg", "hr", "sr",
    "sl", "lt", "lv", "et", "he", "fa", "ur", "ta", "te", "mr", "gu", "kn",
    "ml", "ms", "fil", "ca",
)

RTL_LOCALES: frozenset[str] = frozenset({"ar", "he", "fa", "ur"})

CHECKLIST_PERMISSIONS: tuple[str, ...] = (
    "accessibility",
    "screen_recording",
    "camera",
    "bluetooth",
    "location",
    "touch_id",
)

ALLOWED_TCC_PERMISSIONS: frozenset[str] = frozenset(CHECKLIST_PERMISSIONS)

PROTECTED_SYSTEM_APP_TOOLTIP_KEY = "manager.protected_system_app_tooltip"
PROTECTED_SYSTEM_APP_FALLBACK = (
    "This is your window manager, display, and graphics stack. You cannot quit it."
)
PROTECTED_SESSION_SERVICE_TOOLTIP_KEY = "manager.protected_session_service_tooltip"
PROTECTED_SESSION_SERVICE_FALLBACK = (
    "Protected Waycompose session infrastructure service. You cannot quit it; "
    "use Restart to recover it safely."
)

# English fallbacks for keys not yet present in older locales/*.json catalogs.
EXTRA_EN_FALLBACKS: dict[str, str] = {
    "manager.col.pid": "PID",
    "manager.col.status": "Status",
    "manager.status.active": "Active",
    "manager.status.open": "Open",
    "manager.status.hidden": "Hidden",
    "manager.status.background": "Background",
    "manager.extra_window_frame_label": "Show extra compositor window frame around macOS apps",
    "manager.extra_window_frame_on": "Extra Window Frame: ON",
    "manager.extra_window_frame_off": "Extra Window Frame: OFF",
    "manager.full_shell_mode_label": "Full Shell Mode",
    "manager.protected_system_app_tooltip": PROTECTED_SYSTEM_APP_FALLBACK,
    "manager.protected_session_service_tooltip": PROTECTED_SESSION_SERVICE_FALLBACK,
    "manager.btn.restart": "Restart",
    "manager.service_restart_confirm_title": "Restart {service}?",
    "manager.service_restart_confirm_body": (
        "Restart {service}? Restarting this session service may briefly flicker "
        "bridged windows or interrupt active hardware/permission state. Continue?"
    ),
    "manager.bridge_disconnected": "Waiting for macOS window bridge...",
    "manager.apps_rpc_unavailable": (
        "Live process list unavailable (bridge ListRunningApps RPC not yet active)."
    ),
    "perm.name.touch_id": "Touch ID",
    "perm.desc.touch_id": "Touch ID: used for biometric authentication & keyring unlock",
    "perm.badge.granted_clean": "Granted",
    "perm.badge.missing_clean": "Missing",
    "perm.badge.unknown": "Unknown",
    "perm.btn.open_macos_settings": "Open macOS Settings",
    "perm.restart_confirm_body": (
        "Possible restart required after granting permissions. "
        "Restarting may briefly interrupt active capture and hardware bridges. "
        "Restart now?"
    ),
}


# ---------------------------------------------- Desktop Environment Detection

class DesktopEnv(str, Enum):
    GNOME = "gnome"
    KDE = "kde"
    COSMIC = "cosmic"
    GENERIC = "generic"


class UiBackend(str, Enum):
    ADWAITA = "adwaita"
    GTK4 = "gtk4"
    QT6 = "qt6"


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
    if any(t in {"kde", "plasma", "plasmawayland", "kwin"} or "kde" in t or "plasma" in t for t in tokens):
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
    """Select the best native UI toolkit for the active desktop environment.

    - GNOME: prefers libadwaita + GTK4 (native GNOME CSD HeaderBar + ViewSwitcher).
    - KDE Plasma: prefers Qt6 (real KWin Breeze SSD via xdg-decoration + Breeze
      palette/icons), falling back to plain GTK4 (no forced Adwaita chrome).
    - COSMIC: prefers plain GTK4 (picks up COSMIC's `gtk-4.0/gtk.css` + portal
      color-scheme + Cosmic icons), or Qt6 (real cosmic-comp SSD) if GTK4 is absent.
    """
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
    """Return True when GNOME-style HeaderBar CSD should be used."""
    return desktop == DesktopEnv.GNOME and backend == UiBackend.ADWAITA


# ------------------------------------------------ 50-Language Localization

def normalize_locale(raw: str | None) -> str | None:
    """Normalize a POSIX or BCP-47 locale tag to one of the 50 supported codes."""
    if not raw:
        return None
    trimmed = raw.strip()
    if not trimmed:
        return None
    no_mod = trimmed.split("@", 1)[0]
    base = no_mod.split(".", 1)[0].strip()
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
        if "br" in parts[1:]:
            return "pt-BR"
        return "pt"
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
    """Resolve the active locale from `WC_LANG`, `LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`."""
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


def format_template(template: str, args: Mapping[str, Any] | None = None) -> str:
    """Single-pass `{name}` placeholder formatter (immune to double-substitution)."""
    if not args or "{" not in template:
        return template
    out: list[str] = []
    pos = 0
    length = len(template)
    while pos < length:
        open_idx = template.find("{", pos)
        if open_idx == -1:
            out.append(template[pos:])
            break
        out.append(template[pos:open_idx])
        close_idx = template.find("}", open_idx + 1)
        if close_idx != -1:
            name = template[open_idx + 1 : close_idx]
            if "{" not in name and name in args:
                out.append(str(args[name]))
                pos = close_idx + 1
                continue
        out.append("{")
        pos = open_idx + 1
    return "".join(out)


def default_locales_dirs() -> list[Path]:
    """Candidate directories for `locales/*.json` in priority order."""
    dirs: list[Path] = []
    env_dir = os.environ.get("WC_LOCALES_DIR")
    if env_dir:
        dirs.append(Path(env_dir))
    dirs.append(Path("/usr/share/waycompose/locales"))
    here = Path(__file__).resolve().parent
    # Repo layout: crates/wc-hl-container/assets/waycompose-macos-apps-manager -> ../../../../locales
    dirs.append(here.parent.parent.parent.parent / "locales")
    dirs.append(here / "locales")
    return dirs


class I18n:
    """50-language translation catalog backed by `locales/*.json`."""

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
        if key in EXTRA_EN_FALLBACKS:
            return EXTRA_EN_FALLBACKS[key]
        return fallback if fallback is not None else key

    def tr_fmt(self, key: str, args: Mapping[str, Any], fallback: str | None = None) -> str:
        return format_template(self.tr(key, fallback=fallback), args)


# ---------------------------------------------- Waycompose Self-Protection

def is_protected_system_app(bundle_id: str, name: str) -> bool:
    """Return True if `(bundle_id, name)` belongs to Waycompose itself.

    Exact parity with `crates/wc-macos-window-bridge/src/app_lifecycle.rs`.
    Protected processes remain visible in the Task Manager, have Quit and Force
    Quit disabled, and show the localized self-protection hover tooltip.
    """
    norm_bundle = (bundle_id or "").strip().lower()
    if norm_bundle == "org.waycompose" or norm_bundle.startswith("org.waycompose."):
        return True
    norm_name = (name or "").strip().lower()
    if norm_name.endswith(".app"):
        norm_name = norm_name[:-4]
    return norm_name in {
        "waycompose",
        "waycomposehardwarehelper",
        "wc-compositor",
        "wc-hl-face",
        "sv-guest",
        "sv-hostd",
        "sv-gpu-server",
        "wc-macos-window-bridge",
        "wc-macos-hw-dbus",
        "wc-macos-hw-helper",
        "wc-hl-manager",
        "wc-hl-container-runner",
        "wc-dsl-launch",
        "wc-macos-session-services",
        "wc-broker",
        "wc-net-broker",
        "wc-touchid-keyring",
        "wc-tray-host",
        "wc-proxy",
        "wc-server",
        "wc-arena-host",
        "wc-ui-agent",
        "wc-pulseaudio",
        "wc-pipewire",
        "wc-hl-compositor",
    }


def restartable_service_id(bundle_id: str, name: str) -> str | None:
    """Return the canonical restartable session-service ID if `(bundle_id, name)`
    is a protected restartable daemon, or None for the compositor and normal apps."""
    norm_bundle = (bundle_id or "").strip().lower()
    norm_name = (name or "").strip().lower()
    if norm_name.endswith(".app"):
        norm_name = norm_name[:-4]
    if norm_name == "wc-macos-window-bridge" or norm_bundle in {
        "org.waycompose.macos-window-bridge",
        "org.waycompose.window-bridge",
        "org.waycompose.macwindowbridge",
    }:
        return "wc-macos-window-bridge"
    if norm_name in {"waycomposehardwarehelper", "wc-macos-hw-helper"} or norm_bundle in {
        "org.waycompose.hardwarehelper",
        "org.waycompose.hardware-helper",
    }:
        return "WaycomposeHardwareHelper"
    if norm_name == "wc-macos-hw-dbus" or norm_bundle in {
        "org.waycompose.macos-hw-dbus",
        "org.waycompose.hw-dbus",
    }:
        return "wc-macos-hw-dbus"
    return None


def protected_tooltip_text(i18n: I18n, app: "RunningApp | None" = None) -> str:
    if app is not None and app.effective_can_restart:
        return i18n.tr(
            PROTECTED_SESSION_SERVICE_TOOLTIP_KEY,
            fallback=PROTECTED_SESSION_SERVICE_FALLBACK,
        )
    return i18n.tr(PROTECTED_SYSTEM_APP_TOOLTIP_KEY, fallback=PROTECTED_SYSTEM_APP_FALLBACK)


# -------------------------------------------------------------- Data Models

class ClosePolicy(str, Enum):
    ASK = "Ask"
    KEEP_IN_BACKGROUND = "KeepInBackground"
    QUIT_ON_LAST_WINDOW = "QuitOnLastWindow"

    @classmethod
    def parse(cls, raw: str | None) -> "ClosePolicy":
        if not raw:
            return cls.ASK
        key = raw.strip().lower()
        if key in ("keepinbackground", "keep", "keep_in_background"):
            return cls.KEEP_IN_BACKGROUND
        if key in ("quitonlastwindow", "quit", "quit_on_last_window"):
            return cls.QUIT_ON_LAST_WINDOW
        return cls.ASK

    def label_key(self) -> str:
        if self == ClosePolicy.KEEP_IN_BACKGROUND:
            return "policy.keep"
        if self == ClosePolicy.QUIT_ON_LAST_WINDOW:
            return "policy.quit"
        return "policy.ask"

    def next_cycle(self) -> "ClosePolicy":
        if self == ClosePolicy.ASK:
            return ClosePolicy.KEEP_IN_BACKGROUND
        if self == ClosePolicy.KEEP_IN_BACKGROUND:
            return ClosePolicy.QUIT_ON_LAST_WINDOW
        return ClosePolicy.ASK


@dataclass(frozen=True)
class RunningApp:
    pid: int
    bundle_id: str
    name: str
    bundle_path: str | None = None
    active: bool = False
    hidden: bool = False
    window_count: int = 0
    phys_footprint_bytes: int = 0
    resident_bytes: int = 0
    compressed_swap_bytes: int = 0
    cpu_time_ns: int = 0
    close_policy: ClosePolicy = ClosePolicy.ASK
    can_restart: bool = False
    restart_service_id: str | None = None

    @property
    def is_protected(self) -> bool:
        return is_protected_system_app(self.bundle_id, self.name)

    @property
    def effective_restart_service_id(self) -> str | None:
        if not self.is_protected:
            return None
        if self.restart_service_id:
            return self.restart_service_id
        return restartable_service_id(self.bundle_id, self.name)

    @property
    def effective_can_restart(self) -> bool:
        return self.is_protected and (
            self.can_restart or self.effective_restart_service_id is not None
        )

    @property
    def status_mode_key(self) -> str:
        if self.active:
            return "manager.status.active"
        if self.window_count == 0:
            return "manager.status.background"
        if self.hidden:
            return "manager.status.hidden"
        return "manager.status.open"

    @property
    def status_sort_rank(self) -> int:
        if self.active:
            return 0
        if self.window_count > 0 and not self.hidden:
            return 1
        if self.hidden:
            return 2
        return 3

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "RunningApp":
        bundle_id = str(obj.get("bundle_id") or "")
        name = str(obj.get("name") or bundle_id or "")
        raw_svc = obj.get("restart_service_id")
        svc_id = str(raw_svc).strip() if isinstance(raw_svc, str) and raw_svc.strip() else None
        if svc_id is None and "restart_service_id" not in obj:
            svc_id = restartable_service_id(bundle_id, name)
        can_restart = (
            bool(obj["can_restart"])
            if "can_restart" in obj
            else (svc_id is not None)
        )
        return cls(
            pid=int(_safe_int(obj.get("pid"), 0)),
            bundle_id=bundle_id,
            name=name,
            bundle_path=str(obj["bundle_path"]) if obj.get("bundle_path") else None,
            active=bool(obj.get("active", False)),
            hidden=bool(obj.get("hidden", False)),
            window_count=max(0, int(_safe_int(obj.get("window_count"), 0))),
            phys_footprint_bytes=max(0, int(_safe_int(obj.get("phys_footprint_bytes"), 0))),
            resident_bytes=max(0, int(_safe_int(obj.get("resident_bytes"), 0))),
            compressed_swap_bytes=max(0, int(_safe_int(obj.get("compressed_swap_bytes"), 0))),
            cpu_time_ns=max(0, int(_safe_int(obj.get("cpu_time_ns"), 0))),
            close_policy=ClosePolicy.parse(obj.get("close_policy") or obj.get("policy")),
            can_restart=can_restart,
            restart_service_id=svc_id,
        )


def parse_running_apps_json(raw: str) -> list[RunningApp]:
    """Parse a JSON payload returned by `ListRunningApps` or IPC `list_running_apps`."""
    if not raw or not raw.strip():
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        items = data.get("apps")
        if not isinstance(items, list):
            return []
    elif isinstance(data, list):
        items = data
    else:
        return []
    return [RunningApp.from_dict(item) for item in items if isinstance(item, Mapping)]


class PermissionState(str, Enum):
    GRANTED = "granted"
    DENIED = "denied"
    NOT_DETERMINED = "not_determined"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, raw: str | None) -> "PermissionState":
        if not raw:
            return cls.UNKNOWN
        norm = str(raw).strip().lower()
        if norm in ("granted", "authorized", "authorized_always", "authorized_when_in_use", "true", "available"):
            return cls.GRANTED
        if norm in ("denied", "restricted", "false", "unavailable"):
            return cls.DENIED
        if norm == "not_determined":
            return cls.NOT_DETERMINED
        return cls.UNKNOWN

    @property
    def is_granted(self) -> bool:
        return self == PermissionState.GRANTED


@dataclass(frozen=True)
class PermissionsStatus:
    accessibility: PermissionState = PermissionState.UNKNOWN
    screen_recording: PermissionState = PermissionState.UNKNOWN
    camera: PermissionState = PermissionState.NOT_DETERMINED
    bluetooth: PermissionState = PermissionState.UNKNOWN
    location: PermissionState = PermissionState.UNKNOWN
    touch_id: PermissionState = PermissionState.UNKNOWN
    helper_app_path: str = ""
    touch_id_reported: bool = False

    def state_for(self, permission: str) -> PermissionState:
        return {
            "accessibility": self.accessibility,
            "screen_recording": self.screen_recording,
            "camera": self.camera,
            "bluetooth": self.bluetooth,
            "location": self.location,
            "touch_id": self.touch_id,
        }.get(permission, PermissionState.UNKNOWN)

    def missing_permissions(self, include_unreported_touch_id: bool = False) -> list[str]:
        missing: list[str] = []
        for perm in CHECKLIST_PERMISSIONS:
            if perm == "touch_id" and not self.touch_id_reported and not include_unreported_touch_id:
                continue
            if not self.state_for(perm).is_granted:
                missing.append(perm)
        return missing

    def is_all_granted(self) -> bool:
        return len(self.missing_permissions()) == 0

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "PermissionsStatus":
        source = obj.get("permissions") if isinstance(obj.get("permissions"), Mapping) else obj
        touch_raw = source.get("touch_id") if "touch_id" in source else obj.get("touch_id")
        touch_reported = touch_raw is not None
        return cls(
            accessibility=PermissionState.parse(source.get("accessibility")),
            screen_recording=PermissionState.parse(source.get("screen_recording")),
            camera=PermissionState.parse(source.get("camera") if "camera" in source else "not_determined"),
            bluetooth=PermissionState.parse(source.get("bluetooth")),
            location=PermissionState.parse(source.get("location")),
            touch_id=PermissionState.parse(touch_raw) if touch_reported else PermissionState.UNKNOWN,
            helper_app_path=str(source.get("helper_app_path") or obj.get("helper_app_path") or ""),
            touch_id_reported=touch_reported,
        )


def parse_permissions_json(raw: str) -> PermissionsStatus:
    """Parse JSON returned by `GetPermissionsStatus` or IPC `get_permissions`."""
    if not raw or not raw.strip():
        return PermissionsStatus()
    data = json.loads(raw)
    if not isinstance(data, Mapping):
        return PermissionsStatus()
    return PermissionsStatus.from_dict(data)


@dataclass(frozen=True)
class MenuNode:
    id: int
    path: tuple[int, ...]
    label: str
    enabled: bool = True
    checked: bool = False
    is_separator: bool = False
    shortcut: str | None = None
    children: tuple["MenuNode", ...] = field(default_factory=tuple)

    @classmethod
    def from_dict(cls, obj: Mapping[str, Any]) -> "MenuNode":
        raw_path = obj.get("path")
        path = tuple(int(_safe_int(x, 0)) for x in raw_path) if isinstance(raw_path, list) else ()
        raw_children = obj.get("children")
        children = (
            tuple(cls.from_dict(c) for c in raw_children if isinstance(c, Mapping))
            if isinstance(raw_children, list)
            else ()
        )
        return cls(
            id=int(_safe_int(obj.get("id"), 0)),
            path=path,
            label=str(obj.get("label") or ""),
            enabled=bool(obj.get("enabled", True)),
            checked=bool(obj.get("checked", False)),
            is_separator=bool(obj.get("is_separator", False)),
            shortcut=str(obj["shortcut"]) if obj.get("shortcut") else None,
            children=children,
        )


def parse_menu_nodes_json(raw: str) -> list[MenuNode]:
    """Parse JSON returned by `GetAppMenu(pid)`."""
    if not raw or not raw.strip():
        return []
    data = json.loads(raw)
    if isinstance(data, dict):
        items = data.get("items")
        if not isinstance(items, list):
            return []
    elif isinstance(data, list):
        items = data
    else:
        return []
    return [MenuNode.from_dict(item) for item in items if isinstance(item, Mapping)]


class HelperRestartState(str, Enum):
    IDLE = "idle"
    RESTARTING = "restarting"
    RECONNECTED = "reconnected"
    FAILED = "failed"


# --------------------------------------------------- Task Manager Sorting

class SortColumn(str, Enum):
    NAME = "name"
    PID = "pid"
    WINDOWS = "windows"
    STATUS = "status"
    RAM = "ram"
    SWAP = "swap"
    CPU = "cpu"
    POLICY = "policy"

    def default_direction(self) -> "SortDirection":
        if self in (SortColumn.NAME, SortColumn.PID, SortColumn.STATUS, SortColumn.POLICY):
            return SortDirection.ASC
        return SortDirection.DESC

    def label_key(self) -> str:
        return {
            SortColumn.NAME: "manager.col.app",
            SortColumn.PID: "manager.col.pid",
            SortColumn.WINDOWS: "manager.col.windows",
            SortColumn.STATUS: "manager.col.status",
            SortColumn.RAM: "manager.col.ram",
            SortColumn.SWAP: "manager.col.swap",
            SortColumn.CPU: "manager.col.cpu",
            SortColumn.POLICY: "manager.col.policy",
        }[self]


class SortDirection(str, Enum):
    ASC = "asc"
    DESC = "desc"

    def toggle(self) -> "SortDirection":
        return SortDirection.DESC if self == SortDirection.ASC else SortDirection.ASC


@dataclass
class SortState:
    column: SortColumn = SortColumn.RAM
    direction: SortDirection = SortDirection.DESC

    def toggle(self, column: SortColumn) -> None:
        if self.column == column:
            self.direction = self.direction.toggle()
        else:
            self.column = column
            self.direction = column.default_direction()


def sort_apps(
    apps: Sequence[RunningApp],
    sort_state: SortState,
    cpu_pct_by_pid: Mapping[int, float] | None = None,
) -> list[RunningApp]:
    """Return a newly sorted list of running apps with deterministic tie-breakers."""
    cpu_map = cpu_pct_by_pid or {}
    col = sort_state.column
    desc = sort_state.direction == SortDirection.DESC

    def primary_key(app: RunningApp) -> Any:
        if col == SortColumn.NAME:
            return app.name.lower()
        if col == SortColumn.PID:
            return app.pid
        if col == SortColumn.WINDOWS:
            return app.window_count
        if col == SortColumn.STATUS:
            return app.status_sort_rank
        if col == SortColumn.RAM:
            return app.phys_footprint_bytes
        if col == SortColumn.SWAP:
            return app.compressed_swap_bytes
        if col == SortColumn.CPU:
            return float(cpu_map.get(app.pid, 0.0))
        if col == SortColumn.POLICY:
            return app.close_policy.value.lower()
        return app.name.lower()

    # Stable two-pass sort keeps tie-breakers (name asc, pid asc) ascending
    # even when the primary column is sorted descending.
    tie_sorted = sorted(apps, key=lambda a: (a.name.lower(), a.pid))
    return sorted(tie_sorted, key=primary_key, reverse=desc)


# ----------------------------------------------------- CPU Delta Tracking

class CpuTracker:
    """Computes instantaneous CPU % from consecutive `cpu_time_ns` snapshots."""

    def __init__(self) -> None:
        self._prev: dict[int, tuple[int, float]] = {}
        self._pct: dict[int, float] = {}

    def update(self, apps: Iterable[RunningApp], now_monotonic: float) -> dict[int, float]:
        live_pids: set[int] = set()
        for app in apps:
            live_pids.add(app.pid)
            prev = self._prev.get(app.pid)
            if prev is not None:
                prev_ns, prev_t = prev
                dt_ns = (now_monotonic - prev_t) * 1e9
                if dt_ns > 0.0 and app.cpu_time_ns >= prev_ns:
                    pct = min(999.9, ((app.cpu_time_ns - prev_ns) / dt_ns) * 100.0)
                else:
                    pct = 0.0
            else:
                pct = 0.0
            self._pct[app.pid] = pct
            self._prev[app.pid] = (app.cpu_time_ns, now_monotonic)

        for stale in list(self._prev.keys()):
            if stale not in live_pids:
                self._prev.pop(stale, None)
                self._pct.pop(stale, None)
        return dict(self._pct)

    def cpu_percent(self, pid: int) -> float:
        return self._pct.get(pid, 0.0)


# ---------------------------------------------------- Formatting & Metadata

def format_bytes_human(num_bytes: int) -> str:
    """Format a byte count into GiB / MiB / KiB / B (matching `apps_manager.rs`)."""
    b = max(0, int(num_bytes))
    kib = 1024.0
    mib = 1024.0 * 1024.0
    gib = 1024.0 * 1024.0 * 1024.0
    if b >= gib:
        return f"{b / gib:.1f} GiB"
    if b >= mib:
        return f"{round(b / mib)} MiB"
    if b >= kib:
        return f"{round(b / kib)} KiB"
    return f"{b} B"


def format_window_badge(window_count: int, i18n: I18n, *, short: bool = False) -> str:
    if short:
        if window_count == 0:
            return i18n.tr("manager.win.short_zero_bg")
        if window_count == 1:
            return i18n.tr("manager.win.short_one")
        return i18n.tr_fmt("manager.win.short_many", {"count": window_count})
    if window_count == 0:
        return i18n.tr("manager.win.zero_bg")
    if window_count == 1:
        return i18n.tr("manager.win.one")
    return i18n.tr_fmt("manager.win.many", {"count": window_count})


def format_header_summary(apps: Sequence[RunningApp], i18n: I18n) -> str:
    bg_count = sum(1 for app in apps if app.window_count == 0)
    return i18n.tr_fmt("manager.header_summary", {"running": len(apps), "background": bg_count})


def format_hover_stats(app: RunningApp, cpu_pct: float, i18n: I18n) -> tuple[str, str]:
    line1 = i18n.tr_fmt(
        "manager.hover_stats_line1",
        {
            "ram": format_bytes_human(app.phys_footprint_bytes),
            "rss": format_bytes_human(app.resident_bytes),
            "swap": format_bytes_human(app.compressed_swap_bytes),
            "cpu": f"{max(0.0, cpu_pct):.1f}",
        },
    )
    bundle = app.bundle_id if app.bundle_id else i18n.tr("manager.unknown_bundle")
    windows = format_window_badge(app.window_count, i18n, short=False)
    line2 = i18n.tr_fmt(
        "manager.hover_stats_line2",
        {"pid": app.pid, "bundle": bundle, "windows": windows},
    )
    return line1, line2


def format_footer_summary(apps: Sequence[RunningApp], i18n: I18n) -> tuple[str, str]:
    total_ram = sum(app.phys_footprint_bytes for app in apps)
    bg_count = sum(1 for app in apps if app.window_count == 0)
    line1 = i18n.tr_fmt("manager.footer_hover_hint", {"total": format_bytes_human(total_ram)})
    line2 = i18n.tr_fmt("manager.footer_summary", {"running": len(apps), "background": bg_count})
    return line1, line2


def permission_display_name(permission: str, i18n: I18n) -> str:
    key = {
        "accessibility": "perm.name.accessibility",
        "screen_recording": "perm.name.screen_recording",
        "camera": "perm.name.camera",
        "bluetooth": "perm.name.bluetooth",
        "location": "perm.name.location",
        "touch_id": "perm.name.touch_id",
    }.get(permission)
    if key:
        return i18n.tr(key)
    return i18n.tr("perm.desc.generic")


def permission_description(permission: str, i18n: I18n) -> str:
    key = {
        "accessibility": "perm.desc.accessibility",
        "screen_recording": "perm.desc.screen_recording",
        "camera": "perm.desc.camera",
        "bluetooth": "perm.desc.bluetooth",
        "location": "perm.desc.location",
        "touch_id": "perm.desc.touch_id",
    }.get(permission, "perm.desc.generic")
    return i18n.tr(key)


def permission_symbolic_icon(permission: str) -> str:
    """Standard freedesktop symbolic icon name for each permission."""
    return {
        "accessibility": "preferences-desktop-accessibility-symbolic",
        "screen_recording": "video-display-symbolic",
        "camera": "camera-web-symbolic",
        "bluetooth": "bluetooth-active-symbolic",
        "location": "find-location-symbolic",
        "touch_id": "auth-fingerprint-symbolic",
    }.get(permission, "dialog-information-symbolic")


def permission_badge_text(state: PermissionState, i18n: I18n) -> str:
    """Clean badge text (strips ASCII `[OK]`/`[!]` prefixes used by the old bitmap UI)."""
    if state.is_granted:
        raw = i18n.tr("perm.badge.granted")
        cleaned = raw.removeprefix("[OK]").strip()
        return cleaned or i18n.tr("perm.badge.granted_clean")
    raw = i18n.tr("perm.badge.missing")
    cleaned = raw.removeprefix("[!]").strip()
    return cleaned or i18n.tr("perm.badge.missing_clean")


def find_synced_app_icon(bundle_id: str, icon_dirs: Sequence[Path] | None = None) -> Path | None:
    """Find a synced PNG/SVG icon for a macOS bundle ID if present."""
    if not bundle_id:
        return None
    dirs = list(icon_dirs) if icon_dirs is not None else default_icon_search_dirs()
    safe = bundle_id.strip()
    if "/" in safe or "\\" in safe or ".." in safe:
        return None
    for base in dirs:
        if not base.is_dir():
            continue
        for ext in ("png", "svg"):
            cand = base / f"{safe}.{ext}"
            if cand.is_file():
                return cand
    return None


def default_icon_search_dirs() -> list[Path]:
    home = Path(os.environ.get("HOME", "/home/user"))
    xdg_data = Path(os.environ.get("XDG_DATA_HOME", str(home / ".local/share")))
    return [
        xdg_data / "icons/hicolor/128x128/apps",
        xdg_data / "icons/hicolor/64x64/apps",
        xdg_data / "icons/waycompose-macos",
        Path("/usr/share/waycompose/icons"),
        Path("/usr/share/icons/hicolor/128x128/apps"),
    ]


# ----------------------------------------------------------- CLI Parsing

class ManagerTab(str, Enum):
    APPS = "apps"
    PERMISSIONS = "permissions"


@dataclass(frozen=True)
class AppConfig:
    initial_tab: ManagerTab = ManagerTab.APPS
    open_setting: str | None = None
    backend: str = "auto"
    locales_dir: Path | None = None
    poll_interval_ms: int = DEFAULT_POLL_INTERVAL_MS
    bridge_socket: Path | None = None
    control_socket: Path | None = None
    dbus_address: str | None = None


def parse_cli_args(argv: Sequence[str] | None = None) -> AppConfig:
    parser = argparse.ArgumentParser(
        prog="waycompose-macos-apps-manager",
        description="Native Waycompose macOS Apps Manager and Permissions Checklist.",
    )
    parser.add_argument(
        "--tab",
        choices=[t.value for t in ManagerTab],
        default=ManagerTab.APPS.value,
        help="Initial tab to display (apps or permissions).",
    )
    parser.add_argument(
        "--open-setting",
        "--open-pane",
        dest="open_setting",
        choices=list(CHECKLIST_PERMISSIONS),
        default=None,
        help="Immediately request macOS System Settings for the named permission on launch.",
    )
    parser.add_argument(
        "--backend",
        choices=["auto", UiBackend.ADWAITA.value, UiBackend.GTK4.value, UiBackend.QT6.value],
        default="auto",
        help="Native toolkit backend override (default: auto-detect by desktop environment).",
    )
    parser.add_argument(
        "--locales-dir",
        type=Path,
        default=None,
        help="Directory containing Waycompose 50-language locales/*.json files.",
    )
    parser.add_argument(
        "--poll-interval-ms",
        type=int,
        default=DEFAULT_POLL_INTERVAL_MS,
        help="Live refresh interval in milliseconds while visible (default: 2000).",
    )
    parser.add_argument(
        "--bridge-socket",
        type=Path,
        default=None,
        help="Optional Unix JSON-lines bridge socket path fallback.",
    )
    parser.add_argument(
        "--control-socket",
        type=Path,
        default=None,
        help="Optional compositor control/holes socket path for Full Shell Mode.",
    )
    parser.add_argument(
        "--dbus-address",
        default=None,
        help="Optional session D-Bus address override.",
    )
    ns = parser.parse_args(list(argv) if argv is not None else None)
    tab = ManagerTab(ns.tab)
    if ns.open_setting is not None and ns.tab == ManagerTab.APPS.value:
        # When invoked with `--open-setting <perm>` without explicit `--tab`,
        # default to showing the Permissions tab so the user sees live feedback.
        if argv is None or "--tab" not in argv:
            tab = ManagerTab.PERMISSIONS
    poll_ms = max(250, min(60_000, int(ns.poll_interval_ms)))
    return AppConfig(
        initial_tab=tab,
        open_setting=ns.open_setting,
        backend=ns.backend,
        locales_dir=ns.locales_dir,
        poll_interval_ms=poll_ms,
        bridge_socket=ns.bridge_socket,
        control_socket=ns.control_socket,
        dbus_address=ns.dbus_address,
    )


def _safe_int(val: Any, default: int) -> int:
    if isinstance(val, bool):
        return int(val)
    try:
        return int(val)
    except (TypeError, ValueError):
        return default
