#!/usr/bin/env python3
"""Waycompose AT-SPI2 Automated UI Smoke & Startup-Latency Benchmark Suite.

Installed as `/usr/bin/waycompose-ui-test` in KDE, GNOME, and COSMIC containers.
Supports:
  --de kde|gnome|cosmic --mode startup-bench [--t0-mono-ns N]
  --de kde|gnome|cosmic --mode ui-smoke
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

from a11y_driver import (
    ATSPI_ROOT_PATH,
    A11yNode,
    AtspiClient,
    EvdevInjector,
    KEY_ESC,
    KEY_LEFTMETA,
    KEY_S,
    KEY_SPACE,
    TraceRecorder,
    discover_manager_socket,
    query_logical_screen_size,
    write_failure_bundle,
)


DE_PROFILES: Dict[str, Dict[str, Dict[str, str]]] = {
    "kde": {
        "panel": {"app": r"plasmashell", "role": r"panel|frame|window|tool bar|grouping|filler", "name": r".*"},
        "launcher": {
            "app": r"plasmashell",
            "role": r"push button|toggle button|button|menu|panel|icon",
            "name": r"Application Launcher|Kickoff|Start|Application Menu|Launcher",
        },
        "wifi_tray": {
            "app": r"plasmashell",
            "role": r"push button|toggle button|button|panel|icon|menu item|menu",
            "name": r"Networks|Wi-?Fi|Network|Wireless|Ethernet|Wired|Status and Notifications",
        },
        "wifi_popup": {
            "app": r"plasmashell",
            "role": r"list|list item|panel|dialog|menu|text|label|check box|toggle button|push button|check menu item",
            "name": r"Wi-?Fi|Network|HomeNet|Available|Connections|Airplane|SSID|Wired|Ethernet",
        },
        "app_manager": {"app": r"waycompose-macos-apps-manager|python|macOS Apps", "name": r"macOS Apps|Apps Manager|Permissions"},
        "hw_settings": {"app": r"waycompose-macos-hw-settings|systemsettings|python|Hardware", "name": r"macOS Hardware Settings|Hardware Settings|True Tone"},
        "terminal": {"app": r"konsole", "name": r"Konsole|Terminal|bash"},
    },
    "gnome": {
        "panel": {"app": r"gnome-shell", "role": r"panel|frame|window|menu bar", "name": r".*"},
        "launcher": {
            "app": r"gnome-shell",
            "role": r"toggle button|push button|button|panel|label",
            "name": r"Activities|Show Apps|Applications|Overview",
        },
        "wifi_tray": {
            "app": r"gnome-shell",
            "role": r"menu bar|menu|push button|toggle button|button|panel|menu item|filler|icon|label",
            "name": r"^System$|Quick Settings|System Menu|Wi-?Fi|Network|Wireless",
        },
        "wifi_submenu": {
            "app": r"gnome-shell",
            "role": r"toggle button|push button|button|menu|menu item|panel",
            "name": r"Wi-?Fi|Wired|Open menu|Open wired connections menu|Network|Wireless",
        },
        "wifi_popup": {
            "app": r"gnome-shell",
            "role": r"list|list item|panel|dialog|menu|menu item|check menu item|toggle button|push button|label|check box",
            "name": r"Wi-?Fi|Wired|Network|HomeNet|Connections|Airplane|Open menu|Quick Settings",
        },
        "app_manager": {"app": r"waycompose-macos-apps-manager|python|macOS Apps", "name": r"macOS Apps|Apps Manager|Permissions"},
        "hw_settings": {"app": r"waycompose-macos-hw-settings|gnome-control-center|python|Hardware", "name": r"macOS Hardware Settings|Hardware Settings|True Tone"},
        "terminal": {"app": r"gnome-terminal|kgx|gnome-console|console", "name": r"Terminal|Console|bash|kgx"},
    },
    "cosmic": {
        "panel": {
            "app": r"cosmic-panel|cosmic-app-list|cosmic-comp|cosmic-applet|cosmic-notifications|cosmic-launcher|cosmic-app-library",
            "role": r"panel|frame|window|tool bar|grouping|filler|application",
            "name": r".*",
        },
        "launcher": {
            "app": r"cosmic-panel|cosmic-panel-button|cosmic-launcher|cosmic-app-library|cosmic-comp",
            "role": r"push button|toggle button|button|panel|icon|menu item|window|frame|text",
            "name": r"Launcher|Applications|App Library|Start|Workspaces|COSMIC|Search",
        },
        "wifi_tray": {
            "app": r"cosmic-panel|cosmic-applet-network|cosmic-applets|cosmic-settings",
            "role": r"push button|toggle button|button|panel|icon|menu item|menu",
            "name": r"Network|Wi-?Fi|Wireless|Ethernet|Wired",
        },
        "wifi_popup": {
            "app": r"cosmic-applet-network|cosmic-panel|cosmic-applets|cosmic-settings",
            "role": r"list|list item|panel|dialog|menu|menu item|check menu item|toggle button|push button|button|label|text|check box|frame|window",
            "name": r"Wi-?Fi|Network|Wired|Wireless|HomeNet|Connections|Airplane|Ethernet|Settings",
        },
        "app_manager": {"app": r"waycompose-macos-apps-manager|python|macOS Apps", "name": r"macOS Apps|Apps Manager|Permissions"},
        "hw_settings": {"app": r"waycompose-macos-hw-settings|cosmic-settings|python|Hardware", "name": r"macOS Hardware Settings|Hardware Settings|True Tone"},
        "terminal": {"app": r"cosmic-term", "name": r"COSMIC Terminal|Terminal|bash"},
    },
}

SMOKE_APP_CANDIDATES: Dict[str, Dict[str, List[str]]] = {
    "kde": {
        "app_manager": ["/usr/bin/waycompose-macos-apps-manager"],
        "hw_settings": ["/usr/bin/waycompose-macos-hw-settings"],
        "terminal": ["/usr/bin/konsole", "konsole"],
    },
    "gnome": {
        "app_manager": ["/usr/bin/waycompose-macos-apps-manager"],
        "hw_settings": ["/usr/bin/waycompose-macos-hw-settings"],
        "terminal": ["kgx", "gnome-console", "gnome-terminal"],
    },
    "cosmic": {
        "app_manager": ["/usr/bin/waycompose-macos-apps-manager"],
        "hw_settings": ["/usr/bin/waycompose-macos-hw-settings"],
        "terminal": ["cosmic-term"],
    },
}


def detect_de() -> str:
    cur = os.environ.get("XDG_CURRENT_DESKTOP", "").lower()
    if "kde" in cur or "plasma" in cur:
        return "kde"
    if "cosmic" in cur:
        return "cosmic"
    if "gnome" in cur:
        return "gnome"
    return "kde"


def compute_launch_probe_delta_ms(click_mono_ns: int, probe_payload: Dict[str, Any]) -> float:
    """Compute exact click-to-exec latency in milliseconds from launch-probe JSON."""
    probe_mono_ns = int(probe_payload["clock_monotonic_ns"])
    delta_ns = max(0, probe_mono_ns - int(click_mono_ns))
    return round(delta_ns / 1_000_000.0, 3)


def run_launch_probe(
    probe_bin: str = "/usr/bin/waycompose-launch-probe",
    probe_out: str = "/tmp/wc-launch-probe.json",
    timeout: float = 5.0,
) -> Dict[str, Any]:
    """Run waycompose-launch-probe and return click-to-exec timing details."""
    if os.path.exists(probe_out):
        os.unlink(probe_out)
    env = os.environ.copy()
    env["WC_LAUNCH_PROBE_OUT"] = probe_out
    t_click_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    proc = subprocess.Popen(
        [probe_bin, "--from-ui-test"],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        close_fds=True,
        start_new_session=True,
    )
    deadline = time.monotonic() + timeout
    payload: Optional[Dict[str, Any]] = None
    while time.monotonic() < deadline:
        if os.path.isfile(probe_out) and os.path.getsize(probe_out) > 0:
            try:
                with open(probe_out, "r", encoding="utf-8") as f:
                    payload = json.load(f)
                break
            except (json.JSONDecodeError, OSError):
                pass
        time.sleep(0.005)
    try:
        proc.wait(timeout=1.0)
    except subprocess.TimeoutExpired:
        proc.kill()
    if payload is None:
        raise TimeoutError(f"launch probe did not write {probe_out} within {timeout}s")
    delta_ms = compute_launch_probe_delta_ms(t_click_ns, payload)
    return {
        "click_mono_ns": t_click_ns,
        "probe_mono_ns": int(payload["clock_monotonic_ns"]),
        "epoch_ms": int(payload.get("epoch_ms", 0)),
        "click_to_exec_ms": delta_ms,
        "argv": payload.get("argv", []),
    }


def _trigger_or_report(
    client: AtspiClient,
    node: Optional[A11yNode],
    *,
    injector: Optional[EvdevInjector] = None,
    screen_size: Optional[Tuple[int, int]] = None,
    deadline: Optional[float] = None,
) -> Dict[str, Any]:
    if node is None:
        return {"found": False, "triggered": False, "bounds": None}
    triggered = False
    trigger_method: Optional[str] = None
    if node.actions:
        for preferred in ("click", "press", "activate", "open", "toggle"):
            if client.do_action(node, action_name=preferred, deadline=deadline):
                triggered = True
                trigger_method = f"atspi:{preferred}"
                break
        if not triggered:
            if client.do_action(node, index=0, deadline=deadline):
                triggered = True
                trigger_method = "atspi:0"
    # Upstream GNOME Shell StButton / PanelMenu.Button (libst-18.so) does not
    # implement AtkAction (org.a11y.atspi.Action). When Action is absent or
    # declined, fall back to real virtual evdev input through /dev/input/event*.
    if not triggered and injector is not None:
        if node.center is not None and screen_size is not None:
            try:
                injector.click_logical(node.center[0], node.center[1], screen_size[0], screen_size[1])
                triggered = True
                trigger_method = "evdev_click"
            except OSError:
                pass
        if not triggered and client.grab_focus(node, deadline=deadline):
            try:
                injector.tap_key(KEY_SPACE)
                triggered = True
                trigger_method = "evdev_key"
            except OSError:
                pass
    info: Dict[str, Any] = {
        "found": True,
        "name": node.name,
        "role": node.role_name,
        "triggered": triggered,
        "bounds": list(node.extents) if node.extents else None,
        "center": list(node.center) if node.center else None,
    }
    if trigger_method is not None:
        info["trigger_method"] = trigger_method
    return info


def _step_budget(suite_deadline: float, cap: float, floor: float = 0.15) -> float:
    rem = suite_deadline - time.monotonic()
    if rem <= 0:
        return floor
    return max(floor, min(cap, rem))


def _pick_best_candidate(nodes: List[A11yNode]) -> Optional[A11yNode]:
    """Prefer interactive, showing, non-zero-extent nodes over static containers."""
    if not nodes:
        return None

    def _score(n: A11yNode) -> Tuple[int, int, int, int]:
        interactive_role = (
            1
            if n.role_name in ("toggle button", "push button", "button", "menu", "menu bar", "menu item")
            else 0
        )
        return (
            1 if n.actions else 0,
            interactive_role,
            1 if n.is_showing else 0,
            1 if n.has_nonzero_extents else 0,
        )

    return max(nodes, key=_score)


def _wait_for_best_node(
    client: AtspiClient,
    *,
    timeout: float,
    app_regex: str,
    role_regex: Optional[str] = None,
    name_regex: Optional[str] = None,
    required_states: Optional[Sequence[str]] = None,
    nonzero_extents: bool = False,
    max_matches: Optional[int] = 12,
) -> Optional[A11yNode]:
    deadline = time.monotonic() + max(0.0, timeout)
    while True:
        found = client.find_nodes(
            app_regex=app_regex,
            role_regex=role_regex,
            name_regex=name_regex,
            required_states=required_states,
            nonzero_extents=nonzero_extents,
            max_matches=max_matches,
            deadline=deadline,
        )
        best = _pick_best_candidate(found)
        if best is not None:
            return best
        rem = deadline - time.monotonic()
        if rem <= 0:
            return None
        time.sleep(min(0.05, max(0.005, rem)))


def _select_kde_panel_and_screen_size(
    candidates: List[A11yNode],
    screen_size: Optional[Tuple[int, int]],
) -> Tuple[Optional[A11yNode], Optional[Tuple[int, int]]]:
    """Identify Plasma's real taskbar/panel frame and refine logical screen size.

    In Plasma 6, plasmashell exposes both a fullscreen desktop wallpaper frame
    (`Desktop @ QRect(0,0 WxH)`) and the actual bottom/edge panel frame (e.g.
    `[0, 1051, 1766, 52]` with empty accessible name). Exclude the fullscreen
    desktop frame and use its QRect/extents to refine `screen_size` when active.
    """
    refined = screen_size
    for n in candidates:
        if n.extents is not None and n.name.lower().startswith("desktop @"):
            dx, dy, dw, dh = n.extents
            if dw > 0 and dh > 0:
                refined = (max(0, dx) + dw, max(0, dy) + dh)
                break

    sw, sh = refined if refined is not None else (0, 0)
    panels: List[A11yNode] = []
    for n in candidates:
        if not n.has_nonzero_extents or n.extents is None:
            continue
        if n.name.lower().startswith("desktop @"):
            continue
        _x, _y, w, h = n.extents
        # Reject fullscreen backdrop windows (>= 85% of both screen axes).
        if sw > 0 and sh > 0 and w >= int(sw * 0.85) and h >= int(sh * 0.85):
            continue
        is_explicit_bar = n.role_name in ("panel", "tool bar", "menu bar")
        is_edge_strip = (
            (sw > 0 and sh > 0 and ((w >= int(sw * 0.4) and h <= max(120, int(sh * 0.25))) or (h >= int(sh * 0.4) and w <= max(120, int(sw * 0.25)))))
            or (sw == 0 and (h <= 120 or w <= 120))
        )
        if is_explicit_bar or is_edge_strip:
            panels.append(n)

    if not panels:
        return None, refined

    def _panel_score(n: A11yNode) -> Tuple[int, int, int]:
        assert n.extents is not None
        _x, _y, w, h = n.extents
        return (
            1 if n.role_name in ("panel", "tool bar") else 0,
            1 if (h <= 120 or w <= 120) else 0,
            w,
        )

    best = max(panels, key=_panel_score)
    if best.extents is not None and refined is not None:
        bx, by, bw, bh = best.extents
        # Ensure screen_size encompasses the showing panel geometry even if
        # KWin D-Bus was unavailable and Desktop @ QRect was not enumerated.
        if bx + bw > refined[0] or by + bh > refined[1]:
            refined = (max(refined[0], bx + bw), max(refined[1], by + bh))
    return best, refined


def _is_kde_desktop_or_panel_frame(
    node: A11yNode,
    screen_size: Optional[Tuple[int, int]],
    *,
    panel_path: Optional[str] = None,
) -> bool:
    """Return True if a plasmashell top-level node is the desktop backdrop or panel bar."""
    low_name = node.name.lower()
    if low_name.startswith("desktop @"):
        return True
    if panel_path is not None and node.path == panel_path:
        return True
    if node.role_name in ("panel", "tool bar", "menu bar") and low_name in ("plasma panel", "top bar"):
        return True
    if node.extents is None:
        return False
    _x, _y, w, h = node.extents
    sw, sh = screen_size if screen_size is not None else (0, 0)
    # Fullscreen desktop backdrop (>= 85% of both axes).
    if sw > 0 and sh > 0 and w >= int(sw * 0.85) and h >= int(sh * 0.85):
        return True
    # Horizontal or vertical edge panel strip.
    if sw > 0 and sh > 0:
        if (w >= int(sw * 0.5) and h <= 120) or (h >= int(sh * 0.5) and w <= 120):
            return True
    elif (w >= 400 and h <= 100) or (h >= 400 and w <= 100):
        return True
    return False


def _is_kde_popup_near_tray(
    popup_extents: Tuple[int, int, int, int],
    tray_extents: Tuple[int, int, int, int],
    screen_size: Optional[Tuple[int, int]],
) -> bool:
    """Return True if a popup frame is positioned adjacent to the clicked tray button."""
    px, py, pw, ph = popup_extents
    tx, ty, tw, th = tray_extents
    dx = max(0, px - (tx + tw), tx - (px + pw))
    dy = max(0, py - (ty + th), ty - (py + ph))
    sw, sh = screen_size if screen_size is not None else (0, 0)
    max_dx = max(160, int(sw * 0.18)) if sw > 0 else 200
    max_dy = max(160, int(sh * 0.18)) if sh > 0 else 200
    return dx <= max_dx and dy <= max_dy


def _resolve_app_root_path(client: AtspiClient, bus_name: str, deadline: Optional[float]) -> str:
    for b, p in client.get_desktop_app_refs(deadline=deadline):
        if b == bus_name:
            return p
    return ATSPI_ROOT_PATH


def _dismiss_launcher_overlay(
    client: AtspiClient,
    de: str,
    launcher: Optional[A11yNode],
    *,
    injector: EvdevInjector,
    panel_node: Optional[A11yNode] = None,
    screen_size: Optional[Tuple[int, int]] = None,
    timeout: float = 1.0,
) -> None:
    """Dismiss GNOME Overview / KDE Kickoff after triggering start_menu so it
    does not intercept or obscure the subsequent wifi_popup trigger.
    """
    try:
        time.sleep(0.15)
        injector.tap_key(KEY_ESC)
        time.sleep(0.15)
    except OSError:
        return
    if launcher is None or timeout <= 0:
        return
    deadline = time.monotonic() + timeout
    if de == "gnome":
        # GNOME 50's Activities toggle button exposes CHECKED while Overview is open.
        # If ESC landed during the Overview open animation and was ignored, retry ESC
        # (and fall back to toggling Activities directly) until CHECKED clears.
        states = client.get_states(
            launcher.bus_name, launcher.path, deadline=min(deadline, time.monotonic() + 0.35)
        )
        if "CHECKED" not in states:
            return
        try:
            time.sleep(0.15)
            injector.tap_key(KEY_ESC)
        except OSError:
            return
        esc_deadline = min(deadline, time.monotonic() + 0.45)
        while time.monotonic() < esc_deadline:
            time.sleep(0.05)
            states = client.get_states(launcher.bus_name, launcher.path, deadline=esc_deadline)
            if "CHECKED" not in states:
                return
        if launcher.center is not None and screen_size is not None and time.monotonic() < deadline:
            try:
                injector.click_logical(launcher.center[0], launcher.center[1], screen_size[0], screen_size[1])
            except OSError:
                return
            while time.monotonic() < deadline:
                time.sleep(0.05)
                states = client.get_states(launcher.bus_name, launcher.path, deadline=deadline)
                if "CHECKED" not in states:
                    return
    elif de == "kde":
        # Wait briefly if Kickoff (a non-desktop/non-panel top-level frame) is still SHOWING
        # after the first ESC, e.g. when first-open QML finished mapping after 150ms.
        root_path = _resolve_app_root_path(client, launcher.bus_name, min(deadline, time.monotonic() + 0.35))
        panel_path = panel_node.path if panel_node is not None else None
        frames = client.list_app_top_level_children(
            launcher.bus_name,
            root_path,
            app_name=launcher.app_name,
            deadline=min(deadline, time.monotonic() + 0.35),
        )
        has_open_popup = any(
            f.is_showing
            and f.has_nonzero_extents
            and f.path != launcher.path
            and not _is_kde_desktop_or_panel_frame(f, screen_size, panel_path=panel_path)
            for f in frames
        )
        if not has_open_popup:
            return
        try:
            injector.tap_key(KEY_ESC)
        except OSError:
            return
        while time.monotonic() < deadline:
            time.sleep(0.05)
            frames = client.list_app_top_level_children(
                launcher.bus_name,
                root_path,
                app_name=launcher.app_name,
                deadline=deadline,
            )
            if not any(
                f.is_showing
                and f.has_nonzero_extents
                and f.path != launcher.path
                and not _is_kde_desktop_or_panel_frame(f, screen_size, panel_path=panel_path)
                for f in frames
            ):
                return


def _wait_for_kde_wifi_popup(
    client: AtspiClient,
    wifi_tray: A11yNode,
    popup_spec: Dict[str, str],
    *,
    plasma_root_path: str,
    pre_snapshot: Dict[str, Tuple[bool, Optional[Tuple[int, int, int, int]]]],
    screen_size: Optional[Tuple[int, int]],
    panel_path: Optional[str],
    timeout: float,
    injector: Optional[EvdevInjector] = None,
    wifi_tray_info: Optional[Dict[str, Any]] = None,
) -> Tuple[Optional[A11yNode], Optional[A11yNode]]:
    """Verify Plasma 6's newly-opened NetworkManager popup after clicking the tray button.

    Plasma 6's SystemTray applet opens an unnamed 440x440 top-level frame
    (`PopupPlasmaWindow`, role='frame', name='') positioned directly above the
    panel near the clicked 'Networks' button. Match a newly-showing popup frame
    (or its semantic Wi-Fi/Networks children) while rejecting the desktop
    backdrop, panel bar, unrelated popups, and the tray trigger itself.
    """
    deadline = time.monotonic() + max(0.2, timeout)
    reposition_fallback_after = time.monotonic() + min(0.65, max(0.2, timeout * 0.25))
    retry_after = time.monotonic() + min(2.2, max(0.8, timeout * 0.4))
    popup_name_pat = re.compile(popup_spec["name"], re.IGNORECASE)
    cur_screen = screen_size
    last_fallback_scan = 0.0
    last_unflagged_scan = 0.0
    saw_stall = False
    saw_popup_activity = False
    retried = False

    while True:
        client.cap_peer_quarantine(0.25, bus_name=wifi_tray.bus_name)
        cur_frames = client.list_app_top_level_children(
            wifi_tray.bus_name,
            plasma_root_path,
            app_name=wifi_tray.app_name,
            deadline=deadline,
        )
        if not cur_frames or client._is_peer_quarantined(wifi_tray.bus_name):
            saw_stall = True
        if cur_frames:
            _, cur_screen = _select_kde_panel_and_screen_size(cur_frames, cur_screen)

        newly_showing: List[A11yNode] = []
        newly_repositioned: List[A11yNode] = []
        near_tray_unflagged: List[A11yNode] = []
        other_showing: List[A11yNode] = []
        now = time.monotonic()
        for frame in cur_frames:
            if frame.path == wifi_tray.path:
                continue
            if _is_kde_desktop_or_panel_frame(frame, cur_screen, panel_path=panel_path):
                continue
            if not frame.has_nonzero_extents or frame.extents is None:
                continue
            prev = pre_snapshot.get(frame.path)
            was_showing = bool(prev[0]) if prev is not None else False
            near_tray = wifi_tray.extents is None or _is_kde_popup_near_tray(
                frame.extents, wifi_tray.extents, cur_screen
            )
            if frame.is_showing and (not pre_snapshot or not was_showing):
                newly_showing.append(frame)
                if near_tray:
                    saw_popup_activity = True
                else:
                    other_showing.append(frame)
            elif frame.is_showing and not near_tray:
                other_showing.append(frame)
            elif pre_snapshot and not was_showing and now >= reposition_fallback_after:
                fx, fy, fw, fh = frame.extents
                prev_ext = prev[1] if prev is not None else None
                ext_moved = (
                    prev is None
                    or prev_ext is None
                    or (prev_ext[0] == 0 and prev_ext[1] == 0)
                    or prev_ext != frame.extents
                )
                if fw >= 80 and fh >= 80 and (fx > 0 or fy > 0) and near_tray:
                    if ext_moved:
                        newly_repositioned.append(frame)
                        saw_popup_activity = True
                    else:
                        near_tray_unflagged.append(frame)
            elif not frame.is_showing and now >= reposition_fallback_after:
                fx, fy, fw, fh = frame.extents
                if fw >= 80 and fh >= 80 and (fx > 0 or fy > 0) and near_tray:
                    near_tray_unflagged.append(frame)

        # 1. Direct named top-level popup match (e.g. "Wi-Fi Networks").
        for frame in newly_showing:
            if frame.name and popup_name_pat.search(frame.name):
                return frame, frame

        # 2. Scoped child search inside newly-showing popup frames (fast, skips desktop/panel).
        for frame in newly_showing:
            if frame.name and not popup_name_pat.search(frame.name) and "plasma" not in frame.name.lower():
                continue
            sub_matches = client.find_nodes_under(
                frame.bus_name,
                frame.path,
                app_name=frame.app_name or wifi_tray.app_name,
                role_regex=popup_spec["role"],
                name_regex=popup_spec["name"],
                required_states=("SHOWING",),
                max_depth=10,
                max_nodes=300,
                max_matches=8,
                deadline=min(deadline, time.monotonic() + 0.8),
            )
            sub_matches = [n for n in sub_matches if (n.bus_name, n.path) != (wifi_tray.bus_name, wifi_tray.path)]
            best_sub = _pick_best_candidate(sub_matches)
            if best_sub is not None:
                return best_sub, frame

        # 3. Real Plasma 6 unnamed 440x440 popup frame positioned near the clicked Networks button.
        for frame in newly_showing:
            if (
                not frame.name
                and frame.role_name in ("frame", "dialog", "window", "popup menu", "panel")
                and frame.extents is not None
                and frame.extents[2] >= 80
                and frame.extents[3] >= 80
                and (wifi_tray.extents is None or _is_kde_popup_near_tray(frame.extents, wifi_tray.extents, cur_screen))
            ):
                return frame, frame

        # 4. Fallback if Qt6 Wayland AT-SPI2 positioned the popup frame near the tray
        #    immediately after click without setting SHOWING yet.
        for frame in newly_repositioned:
            if frame.name and not popup_name_pat.search(frame.name) and "plasma" not in frame.name.lower():
                continue
            sub_matches = client.find_nodes_under(
                frame.bus_name,
                frame.path,
                app_name=frame.app_name or wifi_tray.app_name,
                role_regex=popup_spec["role"],
                name_regex=popup_spec["name"],
                max_depth=10,
                max_nodes=250,
                max_matches=8,
                deadline=min(deadline, time.monotonic() + 0.6),
            )
            sub_matches = [n for n in sub_matches if (n.bus_name, n.path) != (wifi_tray.bus_name, wifi_tray.path)]
            best_sub = _pick_best_candidate(sub_matches)
            if best_sub is not None:
                return best_sub, frame
            if not frame.name and frame.role_name in ("frame", "dialog", "window", "popup menu", "panel"):
                return frame, frame

        # 4b. Near-tray frame with cached geometry (or empty pre_snapshot) whose outer
        #     Qt6 PopupPlasmaWindow lacks SHOWING, but whose inner Wi-Fi/Network controls
        #     ARE SHOWING. Requiring SHOWING on children prevents false positives on closed frames.
        now = time.monotonic()
        if near_tray_unflagged and now - last_unflagged_scan >= 0.35 and now < deadline:
            last_unflagged_scan = now
            for frame in near_tray_unflagged:
                if frame.name and not popup_name_pat.search(frame.name) and "plasma" not in frame.name.lower():
                    continue
                sub_matches = client.find_nodes_under(
                    frame.bus_name,
                    frame.path,
                    app_name=frame.app_name or wifi_tray.app_name,
                    role_regex=popup_spec["role"],
                    name_regex=popup_spec["name"],
                    required_states=("SHOWING",),
                    max_depth=10,
                    max_nodes=250,
                    max_matches=8,
                    deadline=min(deadline, time.monotonic() + 0.5),
                )
                sub_matches = [n for n in sub_matches if (n.bus_name, n.path) != (wifi_tray.bus_name, wifi_tray.path)]
                best_sub = _pick_best_candidate(sub_matches)
                if best_sub is not None:
                    return best_sub, frame

        # 5. Periodic bounded fallback for nested (non-top-level) popups, excluding
        #    wifi_tray itself and any node inside the panel bar or desktop backdrop.
        now = time.monotonic()
        if now - last_fallback_scan >= 0.5 and now < deadline:
            last_fallback_scan = now
            panel_extents: Optional[Tuple[int, int, int, int]] = None
            if cur_frames:
                detected_panel, _ = _select_kde_panel_and_screen_size(cur_frames, cur_screen)
                if detected_panel is not None:
                    panel_extents = detected_panel.extents
            nested = client.find_nodes(
                app_regex=popup_spec["app"],
                role_regex=popup_spec["role"],
                name_regex=popup_spec["name"],
                required_states=("SHOWING",),
                max_depth=12,
                max_nodes=600,
                max_matches=8,
                deadline=min(deadline, now + 0.45),
            )
            filtered_nested: List[A11yNode] = []
            for n in nested:
                if (n.bus_name, n.path) == (wifi_tray.bus_name, wifi_tray.path):
                    continue
                if _is_kde_desktop_or_panel_frame(n, cur_screen, panel_path=panel_path):
                    continue
                if panel_extents is not None:
                    if n.center is None:
                        continue
                    cx, cy = n.center
                    px, py, pw, ph = panel_extents
                    if px <= cx <= px + pw and py <= cy <= py + ph:
                        continue
                filtered_nested.append(n)
            best_nested = _pick_best_candidate(filtered_nested)
            if best_nested is not None:
                return best_nested, None

        # 6. Single safe retry if plasmashell stayed responsive with zero popup activity
        #    (e.g. first atspi:click was consumed dismissing Kickoff or dropped on focus change).
        #    Never retry if plasmashell stalled (QML compiling), which would toggle it closed.
        now = time.monotonic()
        if (
            not retried
            and not saw_stall
            and not saw_popup_activity
            and cur_frames
            and now >= retry_after
            and (deadline - now) >= 0.8
        ):
            retried = True
            if other_showing and injector is not None:
                try:
                    injector.tap_key(KEY_ESC)
                    time.sleep(0.15)
                except OSError:
                    pass
            refreshed = client.list_app_top_level_children(
                wifi_tray.bus_name,
                plasma_root_path,
                app_name=wifi_tray.app_name,
                deadline=min(deadline, time.monotonic() + 0.5),
            )
            if refreshed:
                pre_snapshot = {f.path: (f.is_showing, f.extents) for f in refreshed}
            retry_ok = False
            retry_method: Optional[str] = None
            if (
                injector is not None
                and wifi_tray.center is not None
                and cur_screen is not None
                and (wifi_tray_info is None or str(wifi_tray_info.get("trigger_method", "")).startswith("atspi:"))
            ):
                try:
                    injector.click_logical(wifi_tray.center[0], wifi_tray.center[1], cur_screen[0], cur_screen[1])
                    retry_ok = True
                    retry_method = "evdev_click"
                except OSError:
                    retry_ok = False
            if not retry_ok:
                if client.do_action(wifi_tray, action_name="click", deadline=min(deadline, time.monotonic() + 1.0)):
                    retry_ok = True
                    retry_method = "atspi:click"
            if retry_ok and wifi_tray_info is not None and retry_method is not None:
                wifi_tray_info["retry_method"] = retry_method

        rem = deadline - time.monotonic()
        if rem <= 0:
            return None, None
        time.sleep(min(0.05, max(0.005, rem)))


def _wait_for_panel_node(
    client: AtspiClient,
    de: str,
    profile: Dict[str, Dict[str, str]],
    *,
    timeout: float,
    screen_size: Optional[Tuple[int, int]],
    init_grace: float = 0.0,
) -> Tuple[Optional[A11yNode], Optional[Tuple[int, int]]]:
    panel_spec = profile["panel"]
    if de != "kde":
        node = client.wait_for_node(
            timeout=timeout,
            app_regex=panel_spec["app"],
            role_regex=panel_spec["role"],
            required_states=("SHOWING",),
            nonzero_extents=True,
            max_depth=4,
            max_matches=1,
        )
        return node, screen_size

    deadline = time.monotonic() + max(0.0, timeout)
    grace_extended = False
    saw_plasmashell = False
    cur_screen = screen_size
    while True:
        found = client.find_nodes(
            app_regex=panel_spec["app"],
            role_regex=panel_spec["role"],
            required_states=("SHOWING",),
            nonzero_extents=True,
            max_depth=4,
            max_matches=16,
            deadline=deadline,
        )
        if any("plasmashell" in (n.app_name or "").lower() for n in found):
            saw_plasmashell = True
        panel, cur_screen = _select_kde_panel_and_screen_size(found, cur_screen)
        if panel is not None:
            return panel, cur_screen

        # Keep re-probe cadence tight while plasmashell finishes QML init instead
        # of sitting idle in multi-second peer quarantine backoff.
        client.cap_peer_quarantine(
            0.35,
            app_regex=panel_spec["app"],
            session_service="org.kde.plasmashell",
            deadline=deadline,
        )

        rem = deadline - time.monotonic()
        if rem <= 0:
            if not grace_extended and init_grace > 0.0:
                is_initializing = saw_plasmashell or client.has_initializing_peer(
                    panel_spec["app"],
                    session_service="org.kde.plasmashell",
                    deadline=time.monotonic() + 0.5,
                )
                if is_initializing:
                    grace_extended = True
                    deadline = time.monotonic() + init_grace
                    client.cap_peer_quarantine(
                        0.25,
                        app_regex=panel_spec["app"],
                        session_service="org.kde.plasmashell",
                        deadline=deadline,
                    )
                    continue
            return None, cur_screen
        time.sleep(min(0.05, max(0.005, rem)))


def _open_wifi_popup(
    client: AtspiClient,
    profile: Dict[str, Dict[str, str]],
    *,
    de: str = "",
    injector: Optional[EvdevInjector] = None,
    screen_size: Optional[Tuple[int, int]] = None,
    tray_timeout: float,
    popup_timeout: float,
    panel_node: Optional[A11yNode] = None,
) -> tuple[Dict[str, Any], Optional[A11yNode]]:
    """Locate and trigger the DE's Wi-Fi / Quick Settings tray and verify the popup.

    In GNOME 50, Wi-Fi lives inside the top-right System / Quick Settings menu
    button (accessible_name='System', accessible_role='menu' at depth 7) which
    does not implement AtkAction; clicking via real virtual evdev pointer input
    (or Super+S fallback) opens Quick Settings and exposes the Wi-Fi/Wired
    QuickMenuToggle at depth 8+.
    """
    wifi_spec = profile["wifi_tray"]
    wifi_tray = _wait_for_best_node(
        client,
        timeout=tray_timeout,
        app_regex=wifi_spec["app"],
        role_regex=wifi_spec["role"],
        name_regex=wifi_spec["name"],
        required_states=("SHOWING",) if de == "kde" else None,
    )
    popup_spec = profile["wifi_popup"]

    if wifi_tray is None:
        wifi_tray_info = _trigger_or_report(client, None)
        # Upstream COSMIC 1.9.0 cosmic-applets does not compile AccessKit,
        # whereas cosmic-settings links accesskit_unix and exposes real AT-SPI2
        # Network & Wireless UI nodes.
        if de == "cosmic":
            return _cosmic_settings_network_check(
                client, popup_spec, timeout=max(popup_timeout, 6.0)
            )
        return wifi_tray_info, None

    kde_root_path = ATSPI_ROOT_PATH
    kde_pre_snapshot: Dict[str, Tuple[bool, Optional[Tuple[int, int, int, int]]]] = {}
    if de == "kde":
        client.cap_peer_quarantine(0.25, bus_name=wifi_tray.bus_name)
        snap_deadline = time.monotonic() + min(2.0, max(0.4, popup_timeout * 0.35))
        kde_root_path = _resolve_app_root_path(client, wifi_tray.bus_name, snap_deadline)
        pre_frames = client.list_app_top_level_children(
            wifi_tray.bus_name,
            kde_root_path,
            app_name=wifi_tray.app_name,
            deadline=snap_deadline,
        )
        if pre_frames:
            _, screen_size = _select_kde_panel_and_screen_size(pre_frames, screen_size)
            panel_path = panel_node.path if panel_node is not None else None
            # If Kickoff or another popup finished mapping after start_menu's ESC,
            # dismiss it before snapshotting and clicking Networks so the click is
            # not swallowed by the lingering popup's Wayland grab.
            lingering = [
                f
                for f in pre_frames
                if f.is_showing
                and f.has_nonzero_extents
                and f.path != wifi_tray.path
                and not _is_kde_desktop_or_panel_frame(f, screen_size, panel_path=panel_path)
            ]
            if lingering and injector is not None:
                try:
                    injector.tap_key(KEY_ESC)
                    dismiss_deadline = time.monotonic() + min(0.8, max(0.2, popup_timeout * 0.2))
                    while time.monotonic() < dismiss_deadline:
                        time.sleep(0.05)
                        refreshed = client.list_app_top_level_children(
                            wifi_tray.bus_name,
                            kde_root_path,
                            app_name=wifi_tray.app_name,
                            deadline=dismiss_deadline,
                        )
                        if refreshed:
                            pre_frames = refreshed
                            still_open = any(
                                f.is_showing
                                and f.has_nonzero_extents
                                and f.path != wifi_tray.path
                                and not _is_kde_desktop_or_panel_frame(f, screen_size, panel_path=panel_path)
                                for f in refreshed
                            )
                            if not still_open:
                                break
                except OSError:
                    pass
            kde_pre_snapshot = {f.path: (f.is_showing, f.extents) for f in pre_frames}

    action_deadline = time.monotonic() + max(0.2, popup_timeout)
    wifi_tray_info = _trigger_or_report(
        client,
        wifi_tray,
        injector=injector,
        screen_size=screen_size,
        deadline=action_deadline,
    )

    if de == "kde":
        wifi_popup_node, popup_frame = _wait_for_kde_wifi_popup(
            client,
            wifi_tray,
            popup_spec,
            plasma_root_path=kde_root_path,
            pre_snapshot=kde_pre_snapshot,
            screen_size=screen_size,
            panel_path=panel_node.path if panel_node is not None else None,
            timeout=popup_timeout,
            injector=injector,
            wifi_tray_info=wifi_tray_info,
        )
        if popup_frame is not None and popup_frame.extents is not None:
            wifi_tray_info["popup_frame_bounds"] = list(popup_frame.extents)
        return wifi_tray_info, wifi_popup_node

    first_wait = (
        min(popup_timeout * 0.55, 3.2) if (de == "gnome" and injector is not None) else popup_timeout
    )
    wifi_popup_node = _wait_for_best_node(
        client,
        timeout=first_wait,
        app_regex=popup_spec["app"],
        role_regex=popup_spec["role"],
        name_regex=popup_spec["name"],
        required_states=("SHOWING",),
    )

    if wifi_popup_node is None and de == "gnome" and injector is not None:
        rem = max(0.3, popup_timeout - first_wait)
        # If System already reports CHECKED/EXPANDED, Quick Settings IS open
        # (first BFS simply hit its timeout); keep scanning rather than toggling
        # Quick Settings closed with Super+S.
        tray_states = client.get_states(
            wifi_tray.bus_name,
            wifi_tray.path,
            deadline=time.monotonic() + min(0.35, rem * 0.25),
        )
        if "CHECKED" in tray_states or "EXPANDED" in tray_states:
            wifi_popup_node = _wait_for_best_node(
                client,
                timeout=rem,
                app_regex=popup_spec["app"],
                role_regex=popup_spec["role"],
                name_regex=popup_spec["name"],
                required_states=("SHOWING",),
            )
        else:
            super_wait = min(rem * 0.55, 2.0) if rem >= 1.0 else rem
            try:
                injector.tap_combo((KEY_LEFTMETA, KEY_S))
                wifi_tray_info["triggered"] = True
                wifi_tray_info["trigger_method"] = "evdev_super_s"
                wifi_popup_node = _wait_for_best_node(
                    client,
                    timeout=super_wait,
                    app_regex=popup_spec["app"],
                    role_regex=popup_spec["role"],
                    name_regex=popup_spec["name"],
                    required_states=("SHOWING",),
                )
            except OSError:
                pass
            # If Super+S still did not show Quick Settings (e.g. Overview was open
            # or Super+S toggled an already-opening menu closed), dismiss with ESC
            # and click the top-bar System menu button directly.
            rem2 = rem - super_wait
            if (
                wifi_popup_node is None
                and rem2 >= 0.4
                and wifi_tray.center is not None
                and screen_size is not None
            ):
                try:
                    injector.tap_key(KEY_ESC)
                    time.sleep(0.2)
                    injector.click_logical(
                        wifi_tray.center[0], wifi_tray.center[1], screen_size[0], screen_size[1]
                    )
                    wifi_tray_info["triggered"] = True
                    wifi_tray_info["trigger_method"] = "evdev_click_retry"
                    wifi_popup_node = _wait_for_best_node(
                        client,
                        timeout=max(0.3, rem2 - 0.25),
                        app_regex=popup_spec["app"],
                        role_regex=popup_spec["role"],
                        name_regex=popup_spec["name"],
                        required_states=("SHOWING",),
                    )
                except OSError:
                    pass

    # GNOME 50 two-step Quick Settings -> Wi-Fi submenu expansion when available.
    if wifi_popup_node is not None and "wifi_submenu" in profile:
        sub_spec = profile["wifi_submenu"]
        needs_submenu = (
            (wifi_popup_node.bus_name == wifi_tray.bus_name and wifi_popup_node.path == wifi_tray.path)
            or ("quick settings" in wifi_popup_node.name.lower() or "system" in wifi_popup_node.name.lower())
            or (
                (bool(wifi_popup_node.actions) or injector is not None)
                and wifi_popup_node.role_name in ("toggle button", "push button", "button", "menu")
            )
        )
        if needs_submenu:
            sub = _wait_for_best_node(
                client,
                timeout=min(popup_timeout, 2.0),
                app_regex=sub_spec["app"],
                role_regex=sub_spec["role"],
                name_regex=sub_spec["name"],
                required_states=("SHOWING",),
            )
            if sub is not None and (sub.bus_name != wifi_tray.bus_name or sub.path != wifi_tray.path):
                sub_info = _trigger_or_report(
                    client,
                    sub,
                    injector=injector,
                    screen_size=screen_size,
                    deadline=time.monotonic() + min(popup_timeout, 2.0),
                )
                wifi_tray_info["submenu"] = sub_info
                expanded_nodes = client.find_nodes(
                    app_regex=popup_spec["app"],
                    role_regex=popup_spec["role"],
                    name_regex=popup_spec["name"],
                    required_states=("SHOWING",),
                    max_matches=12,
                    deadline=time.monotonic() + min(popup_timeout, 2.0),
                )
                non_trigger = [
                    n for n in expanded_nodes
                    if (n.bus_name, n.path) not in ((wifi_tray.bus_name, wifi_tray.path), (sub.bus_name, sub.path))
                ]
                wifi_popup_node = _pick_best_candidate(non_trigger) or sub

    return wifi_tray_info, wifi_popup_node


def _cosmic_accesskit_shell_check(
    client: AtspiClient,
    *,
    injector: Optional[EvdevInjector],
    timeout: float,
) -> Tuple[Optional[A11yNode], Optional[A11yNode], bool]:
    """Exercise upstream COSMIC AccessKit shell apps (.cosmic-launcher-wrapped /
    .cosmic-app-library-wrapped) when cosmic-panel itself has no AT-SPI2 support.
    """
    deadline = time.monotonic() + max(0.3, timeout)
    shell_nodes = client.find_nodes(
        app_regex=r"cosmic-launcher|cosmic-app-library",
        role_regex=r"frame|window|panel|application",
        required_states=("SHOWING",),
        nonzero_extents=False,
        max_depth=3,
        deadline=deadline,
    )
    if not shell_nodes:
        return None, None, False

    launcher_node = next(
        (n for n in shell_nodes if "launcher" in n.app_name.lower() and n.role_name in ("frame", "window")),
        shell_nodes[0],
    )
    triggered = False
    if injector is not None:
        try:
            # Super toggles cosmic-launcher open so its AccessKit frame maps.
            injector.tap_key(KEY_LEFTMETA)
            triggered = True
            time.sleep(0.25)
            mapped = client.find_nodes(
                app_regex=r"cosmic-launcher",
                role_regex=r"frame|window|text|entry|push button|button|panel",
                required_states=("SHOWING",),
                nonzero_extents=False,
                max_depth=6,
                deadline=min(deadline, time.monotonic() + 1.2),
            )
            if mapped:
                with_ext = [n for n in mapped if n.has_nonzero_extents]
                launcher_node = with_ext[0] if with_ext else mapped[0]
            injector.tap_key(KEY_ESC)
            time.sleep(0.1)
        except OSError:
            pass
    return shell_nodes[0], launcher_node, triggered


def _resolve_smoke_app_binary(de: str, key: str) -> Optional[str]:
    for cand in SMOKE_APP_CANDIDATES.get(de, {}).get(key, []):
        if os.path.isabs(cand):
            if os.path.isfile(cand) and os.access(cand, os.X_OK):
                return cand
        else:
            found = shutil.which(cand)
            if found:
                return found
    return None


def _lswt_has_app_id(app_id: str, timeout: float = 1.0) -> bool:
    lswt_bin = shutil.which("lswt")
    if not lswt_bin:
        return False
    try:
        proc = subprocess.run(
            [lswt_bin, "--custom", "a"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=timeout,
            check=False,
        )
        if proc.returncode != 0:
            return False
        return any(line.strip() == app_id for line in proc.stdout.splitlines())
    except Exception:
        return False


def _snapshot_pids_matching(patterns: Sequence[str]) -> Set[int]:
    """Return all live PIDs (excluding self) whose /proc/<pid>/{comm,cmdline} matches any pattern."""
    if not patterns or not os.path.isdir("/proc"):
        return set()
    my_pid = os.getpid()
    low_pats = [p.lower() for p in patterns if p]
    found: Set[int] = set()
    try:
        entries = os.listdir("/proc")
    except OSError:
        return set()
    for name in entries:
        if not name.isdigit():
            continue
        pid = int(name)
        if pid == my_pid:
            continue
        blob = ""
        try:
            with open(f"/proc/{pid}/cmdline", "rb") as fp:
                raw = fp.read(4096)
            blob = raw.replace(b"\x00", b" ").decode("utf-8", errors="replace").lower()
        except OSError:
            pass
        if not blob:
            try:
                with open(f"/proc/{pid}/comm", "r", encoding="utf-8") as fp:
                    blob = fp.read().strip().lower()
            except OSError:
                continue
        if any(pat in blob for pat in low_pats):
            found.add(pid)
    return found


def _reap_new_pids_matching(patterns: Sequence[str], pre_pids: Set[int], grace: float = 0.25) -> None:
    """Terminate and SIGKILL any newly-spawned detached descendants (e.g. daemonized cosmic-term)."""
    new_pids = sorted(_snapshot_pids_matching(patterns) - pre_pids)
    if not new_pids:
        return
    for pid in new_pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
    deadline = time.monotonic() + max(0.05, grace)
    while time.monotonic() < deadline:
        alive = False
        for pid in new_pids:
            try:
                os.kill(pid, 0)
                alive = True
                break
            except OSError:
                pass
        if not alive:
            return
        time.sleep(0.025)
    for pid in new_pids:
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _terminate_proc_group(proc: subprocess.Popen[bytes], grace: float = 0.6) -> None:
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        try:
            proc.terminate()
        except OSError:
            pass
    try:
        proc.wait(timeout=grace)
        return
    except Exception:
        pass
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except OSError:
        try:
            proc.kill()
        except OSError:
            pass
    try:
        proc.wait(timeout=0.5)
    except Exception:
        pass


def _verify_smoke_apps(
    client: AtspiClient,
    de: str,
    profile: Dict[str, Dict[str, str]],
    *,
    suite_deadline: float,
    timeout: float,
    allow_launch: bool,
) -> Dict[str, Dict[str, Any]]:
    """Verify app_manager, hw_settings, and terminal windows for ui-smoke.

    Checks already-open AT-SPI2 trees first. Any missing app whose container
    binary is installed is launched transiently (in parallel) with explicit
    AT-SPI2 environment propagation, verified via AT-SPI2 (or Wayland toplevel
    `lswt` for upstream cosmic-term which does not compile AccessKit), and
    cleanly terminated (including daemonized descendants) before returning so
    zero stray apps remain or hold stdout/stderr FDs open.
    """
    keys = ("app_manager", "hw_settings", "terminal")
    results: Dict[str, Dict[str, Any]] = {}
    missing: List[str] = []

    for key in keys:
        spec = profile[key]
        quick_budget = _step_budget(suite_deadline, min(timeout * 0.12, 0.45), floor=0.08)
        node = client.wait_for_node(
            timeout=quick_budget,
            app_regex=spec["app"],
            name_regex=spec["name"],
            max_depth=5,
        )
        if node is not None:
            results[key] = {
                "ok": True,
                "name": node.name,
                "app": node.app_name,
                "extents": list(node.extents) if node.extents else None,
            }
        else:
            missing.append(key)

    if not missing or not allow_launch:
        for key in missing:
            results[key] = {"ok": False, "name": None, "app": None, "extents": None}
        return results

    launched: Dict[str, subprocess.Popen[bytes]] = {}
    stderr_files: Dict[str, Any] = {}
    reap_patterns: List[str] = []
    resolved_bins: Dict[str, str] = {}
    for key in missing:
        bin_path = _resolve_smoke_app_binary(de, key)
        if bin_path:
            resolved_bins[key] = bin_path
            reap_patterns.append(os.path.basename(bin_path))
            if "cosmic-term" in bin_path:
                reap_patterns.append(".cosmic-term-wrapped")
    pre_pids = _snapshot_pids_matching(reap_patterns)

    spawn_env = os.environ.copy()
    if client.a11y_bus_address:
        spawn_env["AT_SPI_BUS_ADDRESS"] = client.a11y_bus_address
    spawn_env["ACCESSIBILITY_ENABLED"] = "1"
    spawn_env["GTK_A11Y"] = "atspi"
    spawn_env["QT_ACCESSIBILITY"] = "1"
    if de == "kde":
        spawn_env.setdefault("QT_QPA_PLATFORM", "wayland")
    else:
        spawn_env.setdefault("GDK_BACKEND", "wayland,x11")

    try:
        for key in missing:
            bin_path = resolved_bins.get(key)
            if not bin_path:
                results[key] = {"ok": False, "name": None, "app": None, "extents": None}
                continue
            try:
                err_fp = tempfile.TemporaryFile(mode="w+b")
                stderr_files[key] = err_fp
                launched[key] = subprocess.Popen(
                    [bin_path],
                    env=spawn_env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=err_fp,
                    close_fds=True,
                    start_new_session=True,
                )
            except OSError as exc:
                results[key] = {
                    "ok": False,
                    "name": None,
                    "app": None,
                    "extents": None,
                    "launch_error": str(exc),
                }

        pending = [k for k in missing if k in launched]
        # Give freshly launched smoke apps enough budget (up to 9s) to build their
        # Qt6/GTK4 UI and register on AT-SPI2 without exceeding caller timeout.
        poll_deadline = max(suite_deadline, time.monotonic() + min(max(timeout * 0.6, 4.5), 9.0))
        while pending and time.monotonic() < poll_deadline:
            still_pending: List[str] = []
            for key in pending:
                spec = profile[key]
                node = client.wait_for_node(
                    timeout=min(0.4, max(0.05, poll_deadline - time.monotonic())),
                    app_regex=spec["app"],
                    name_regex=spec["name"],
                    max_depth=5,
                )
                if node is not None:
                    results[key] = {
                        "ok": True,
                        "name": node.name,
                        "app": node.app_name,
                        "extents": list(node.extents) if node.extents else None,
                        "launched": True,
                    }
                    continue
                if de == "cosmic" and key == "terminal" and _lswt_has_app_id("com.system76.CosmicTerm"):
                    results[key] = {
                        "ok": True,
                        "name": "COSMIC Terminal",
                        "app": "com.system76.CosmicTerm",
                        "extents": None,
                        "launched": True,
                        "verification_method": "wayland_toplevel_lswt",
                    }
                    continue
                still_pending.append(key)
            pending = still_pending
            if pending and time.monotonic() < poll_deadline:
                time.sleep(0.1)

        for key in pending:
            entry: Dict[str, Any] = {
                "ok": False,
                "name": None,
                "app": None,
                "extents": None,
                "launched": True,
            }
            proc = launched.get(key)
            if proc is not None and proc.poll() is not None:
                entry["launch_rc"] = proc.returncode
            err_fp = stderr_files.get(key)
            if err_fp is not None:
                try:
                    err_fp.seek(0)
                    err_txt = err_fp.read(2048).decode("utf-8", errors="replace").strip()
                    if err_txt:
                        entry["stderr_tail"] = err_txt[-400:]
                except OSError:
                    pass
            results[key] = entry
    finally:
        for proc in launched.values():
            _terminate_proc_group(proc)
        if reap_patterns:
            _reap_new_pids_matching(reap_patterns, pre_pids)
        for err_fp in stderr_files.values():
            try:
                err_fp.close()
            except OSError:
                pass

    return results


def _cosmic_settings_network_check(
    client: AtspiClient,
    popup_spec: Dict[str, str],
    *,
    timeout: float,
) -> Tuple[Dict[str, Any], Optional[A11yNode]]:
    """Verify COSMIC Network/Wi-Fi UI via AccessKit-enabled cosmic-settings."""
    existing = _wait_for_best_node(
        client,
        timeout=min(0.4, timeout),
        app_regex=r"cosmic-settings",
        role_regex=popup_spec["role"],
        required_states=("SHOWING",),
    )
    if existing is not None:
        return (
            {
                "found": True,
                "name": existing.name or "cosmic-settings",
                "role": existing.role_name,
                "triggered": True,
                "trigger_method": "cosmic_settings_accesskit",
                "bounds": list(existing.extents) if existing.extents else None,
            },
            existing,
        )

    settings_bin = shutil.which("cosmic-settings")
    if not settings_bin:
        return {"found": False, "triggered": False, "bounds": None}, None

    proc: Optional[subprocess.Popen[bytes]] = None
    pre_pids = _snapshot_pids_matching(("cosmic-settings", ".cosmic-settings-wrapped"))
    spawn_env = os.environ.copy()
    if client.a11y_bus_address:
        spawn_env["AT_SPI_BUS_ADDRESS"] = client.a11y_bus_address
    spawn_env["ACCESSIBILITY_ENABLED"] = "1"
    try:
        proc = subprocess.Popen(
            [settings_bin, "network"],
            env=spawn_env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            close_fds=True,
            start_new_session=True,
        )
        node = _wait_for_best_node(
            client,
            timeout=max(1.5, timeout),
            app_regex=r"cosmic-settings",
            role_regex=popup_spec["role"],
            required_states=("SHOWING",),
        )
        if node is not None:
            return (
                {
                    "found": True,
                    "name": node.name or "cosmic-settings network",
                    "role": node.role_name,
                    "triggered": True,
                    "trigger_method": "cosmic_settings_launch",
                    "bounds": list(node.extents) if node.extents else None,
                },
                node,
            )
    except OSError:
        pass
    finally:
        if proc is not None:
            _terminate_proc_group(proc, grace=0.8)
        _reap_new_pids_matching(("cosmic-settings", ".cosmic-settings-wrapped"), pre_pids)
    return {"found": False, "triggered": False, "bounds": None}, None


def run_startup_bench(
    client: AtspiClient,
    de: str,
    *,
    t0_mono_ns: int,
    timeout: float = 15.0,
    probe_bin: str = "/usr/bin/waycompose-launch-probe",
    probe_out: str = "/tmp/wc-launch-probe.json",
    report_dir: str = "/tmp/waycompose-ui-test-failure",
    capture_screenshot: bool = True,
    injector: Optional[EvdevInjector] = None,
) -> Dict[str, Any]:
    profile = DE_PROFILES[de]
    trace = TraceRecorder(t0_mono_ns=t0_mono_ns)
    errors: List[str] = []
    suite_deadline = time.monotonic() + max(1.0, timeout)
    screen_size = query_logical_screen_size(client, de)

    panel_start = time.monotonic()
    panel_budget = _step_budget(suite_deadline, min(timeout * (0.55 if de == "kde" else 0.45), 5.0 if de == "cosmic" else 9.5))
    panel_init_grace = min(timeout * 0.7, 10.5) if de == "kde" else 0.0
    panel, screen_size = _wait_for_panel_node(
        client,
        de,
        profile,
        timeout=panel_budget if de != "cosmic" else min(panel_budget, 2.0),
        screen_size=screen_size,
        init_grace=panel_init_grace,
    )
    if panel is not None and de == "kde":
        suite_deadline = max(suite_deadline, time.monotonic() + min(timeout * 0.85, 13.0))
    cosmic_launcher_fallback: Optional[A11yNode] = None
    cosmic_launcher_triggered = False
    if panel is None and de == "cosmic":
        shell_node, cosmic_launcher_fallback, cosmic_launcher_triggered = _cosmic_accesskit_shell_check(
            client,
            injector=injector,
            timeout=_step_budget(suite_deadline, 2.5),
        )
        if shell_node is not None:
            panel = shell_node

    panel_mono_ns = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    panel_ready_ms = round((panel_mono_ns - t0_mono_ns) / 1_000_000.0, 3) if panel else None
    panel_elapsed = time.monotonic() - panel_start
    if panel is None:
        errors.append(f"{de} panel/taskbar not SHOWING with non-zero extents within {max(panel_budget, panel_elapsed):.1f}s")
        trace.record("panel_ready", "fail", timeout=panel_budget, elapsed_s=round(panel_elapsed, 3))
    else:
        trace.record("panel_ready", "ok", name=panel.name, app=panel.app_name, extents=panel.extents, panel_ready_ms=panel_ready_ms)

    launcher_spec = profile["launcher"]
    launcher = _wait_for_best_node(
        client,
        timeout=_step_budget(suite_deadline, min(timeout * 0.25, 3.0)),
        app_regex=launcher_spec["app"],
        role_regex=launcher_spec["role"],
        name_regex=launcher_spec["name"],
        required_states=("SHOWING",) if de == "kde" else None,
    )
    t_launcher_start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    if launcher is not None:
        launcher_info = _trigger_or_report(
            client,
            launcher,
            injector=injector,
            screen_size=screen_size,
            deadline=suite_deadline,
        )
    elif cosmic_launcher_fallback is not None:
        launcher_info = {
            "found": True,
            "name": cosmic_launcher_fallback.name or cosmic_launcher_fallback.app_name,
            "role": cosmic_launcher_fallback.role_name,
            "triggered": cosmic_launcher_triggered,
            "trigger_method": "evdev_super" if cosmic_launcher_triggered else "accesskit_registered",
            "bounds": list(cosmic_launcher_fallback.extents) if cosmic_launcher_fallback.extents else None,
            "center": list(cosmic_launcher_fallback.center) if cosmic_launcher_fallback.center else None,
        }
    else:
        launcher_info = {"found": False, "triggered": False, "bounds": None}
    launcher_ms = round((time.clock_gettime_ns(time.CLOCK_MONOTONIC) - t_launcher_start) / 1_000_000.0, 3)
    if not launcher_info["found"]:
        errors.append(f"{de} Start/Launcher button not found in AT-SPI tree")
        trace.record("launcher", "fail")
    else:
        trace.record("launcher", "ok", latency_ms=launcher_ms, **launcher_info)
        # Dismiss overview/launcher before opening top-bar Quick Settings so it
        # does not intercept or cover the system menu on GNOME/KDE.
        if de in ("gnome", "kde") and launcher_info.get("triggered") and injector is not None:
            _dismiss_launcher_overlay(
                client,
                de,
                launcher,
                injector=injector,
                panel_node=panel,
                screen_size=screen_size,
                timeout=_step_budget(suite_deadline, 1.0, floor=0.25),
            )

    t_wifi_start = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    wifi_tray_info, wifi_popup_node = _open_wifi_popup(
        client,
        profile,
        de=de,
        injector=injector,
        screen_size=screen_size,
        tray_timeout=_step_budget(suite_deadline, min(timeout * 0.2, 2.5)),
        popup_timeout=_step_budget(
            suite_deadline,
            min(timeout * (0.5 if de == "kde" else 0.4), 7.5 if de == "kde" else 6.0),
        ),
        panel_node=panel,
    )
    wifi_popup_ms = round((time.clock_gettime_ns(time.CLOCK_MONOTONIC) - t_wifi_start) / 1_000_000.0, 3)
    if wifi_popup_node is None:
        errors.append(f"{de} Wi-Fi/Network popup list node did not appear")
        trace.record("wifi_popup", "fail", tray=wifi_tray_info)
    else:
        trace.record("wifi_popup", "ok", name=wifi_popup_node.name, latency_ms=wifi_popup_ms)
        if de in ("gnome", "kde") and injector is not None:
            try:
                injector.tap_key(KEY_ESC)
            except OSError:
                pass

    probe_info: Optional[Dict[str, Any]] = None
    if os.path.isfile(probe_bin) and os.access(probe_bin, os.X_OK):
        try:
            probe_info = run_launch_probe(
                probe_bin=probe_bin,
                probe_out=probe_out,
                timeout=_step_budget(suite_deadline, min(timeout, 3.0)),
            )
            trace.record("launch_probe", "ok", **probe_info)
        except Exception as exc:
            errors.append(f"launch-probe failed: {exc}")
            trace.record("launch_probe", "fail", error=str(exc))
    else:
        trace.record("launch_probe", "skip", reason=f"{probe_bin} not executable")

    passed = len(errors) == 0
    scorecard: Dict[str, Any] = {
        "de": de,
        "mode": "startup-bench",
        "t0_mono_ns": t0_mono_ns,
        "evdev_socket": injector.socket_path if injector is not None else None,
        "screen_size": list(screen_size) if screen_size is not None else None,
        "panel_ready_ms": panel_ready_ms,
        "panel_extents": list(panel.extents) if panel and panel.extents else None,
        "launcher": launcher_info,
        "launcher_trigger_ms": launcher_ms,
        "wifi_tray": wifi_tray_info,
        "wifi_popup_visible": wifi_popup_node is not None,
        "wifi_popup_ms": wifi_popup_ms,
        "launch_probe": probe_info,
        "click_to_exec_ms": probe_info["click_to_exec_ms"] if probe_info else None,
        "passed": passed,
        "errors": errors,
    }
    if not passed:
        scorecard["failure_bundle"] = write_failure_bundle(
            report_dir, trace, client, "; ".join(errors), capture_screenshot=capture_screenshot
        )
    return scorecard


def run_ui_smoke(
    client: AtspiClient,
    de: str,
    *,
    timeout: float = 10.0,
    report_dir: str = "/tmp/waycompose-ui-test-failure",
    capture_screenshot: bool = True,
    injector: Optional[EvdevInjector] = None,
    allow_launch: bool = True,
) -> Dict[str, Any]:
    profile = DE_PROFILES[de]
    trace = TraceRecorder()
    checks: Dict[str, Dict[str, Any]] = {}
    errors: List[str] = []
    suite_deadline = time.monotonic() + max(1.0, timeout)
    screen_size = query_logical_screen_size(client, de)

    # 1. Panel
    panel_cap = 2.0 if de == "cosmic" else (6.5 if de == "kde" else 3.5)
    panel_init_grace = min(timeout * 0.75, 11.5) if de == "kde" else 0.0
    panel, screen_size = _wait_for_panel_node(
        client,
        de,
        profile,
        timeout=_step_budget(suite_deadline, min(timeout * (0.5 if de == "kde" else 0.35), panel_cap)),
        screen_size=screen_size,
        init_grace=panel_init_grace,
    )
    if panel is not None and de == "kde":
        suite_deadline = max(suite_deadline, time.monotonic() + min(timeout * 0.85, 13.0))
    cosmic_launcher_fallback: Optional[A11yNode] = None
    cosmic_launcher_triggered = False
    if panel is None and de == "cosmic":
        shell_node, cosmic_launcher_fallback, cosmic_launcher_triggered = _cosmic_accesskit_shell_check(
            client,
            injector=injector,
            timeout=_step_budget(suite_deadline, 2.0),
        )
        if shell_node is not None:
            panel = shell_node
    checks["panel"] = {"ok": panel is not None, "extents": list(panel.extents) if panel and panel.extents else None}
    if panel is None:
        errors.append("panel not visible")
    trace.record("panel", "ok" if panel else "fail", **checks["panel"])

    # 2. Start Menu / Launcher
    launcher_spec = profile["launcher"]
    launcher = _wait_for_best_node(
        client,
        timeout=_step_budget(suite_deadline, min(timeout * 0.2, 2.0)),
        app_regex=launcher_spec["app"],
        role_regex=launcher_spec["role"],
        name_regex=launcher_spec["name"],
        required_states=("SHOWING",) if de == "kde" else None,
    )
    if launcher is not None:
        launcher_info = _trigger_or_report(
            client,
            launcher,
            injector=injector,
            screen_size=screen_size,
            deadline=suite_deadline,
        )
    elif cosmic_launcher_fallback is not None:
        launcher_info = {
            "found": True,
            "name": cosmic_launcher_fallback.name or cosmic_launcher_fallback.app_name,
            "role": cosmic_launcher_fallback.role_name,
            "triggered": cosmic_launcher_triggered,
            "trigger_method": "evdev_super" if cosmic_launcher_triggered else "accesskit_registered",
            "bounds": list(cosmic_launcher_fallback.extents) if cosmic_launcher_fallback.extents else None,
            "center": list(cosmic_launcher_fallback.center) if cosmic_launcher_fallback.center else None,
        }
    else:
        launcher_info = {"found": False, "triggered": False, "bounds": None}
    checks["start_menu"] = {"ok": launcher_info["found"], **launcher_info}
    if not launcher_info["found"]:
        errors.append("start menu / launcher not found")
    elif de in ("gnome", "kde") and launcher_info.get("triggered") and injector is not None:
        _dismiss_launcher_overlay(
            client,
            de,
            launcher,
            injector=injector,
            panel_node=panel,
            screen_size=screen_size,
            timeout=_step_budget(suite_deadline, 1.0, floor=0.25),
        )
    trace.record("start_menu", "ok" if launcher_info["found"] else "fail", **launcher_info)

    # 3. Wi-Fi popup (with GNOME Quick Settings two-step + COSMIC AccessKit support)
    wifi_popup_cap = 7.5 if de == "kde" else (7.0 if de == "cosmic" else 6.0)
    wifi_info, wifi_popup = _open_wifi_popup(
        client,
        profile,
        de=de,
        injector=injector,
        screen_size=screen_size,
        tray_timeout=_step_budget(suite_deadline, min(timeout * 0.2, 2.5)),
        popup_timeout=_step_budget(suite_deadline, min(timeout * 0.5, wifi_popup_cap)),
        panel_node=panel,
    )
    popup_label: Optional[str] = None
    if wifi_popup is not None:
        if wifi_popup.name:
            popup_label = wifi_popup.name
        elif wifi_popup.extents is not None:
            popup_label = f"{wifi_popup.app_name or de}:{wifi_popup.role_name}({wifi_popup.extents[2]}x{wifi_popup.extents[3]})"
        else:
            popup_label = f"{wifi_popup.app_name or de}:{wifi_popup.role_name}"
    checks["wifi_popup"] = {
        "ok": wifi_popup is not None,
        "tray": wifi_info,
        "popup_name": popup_label,
        "popup_bounds": list(wifi_popup.extents) if (wifi_popup is not None and wifi_popup.extents is not None) else None,
    }
    if wifi_popup is None:
        errors.append("wifi popup not verified")
    elif de in ("gnome", "kde") and injector is not None:
        try:
            injector.tap_key(KEY_ESC)
        except OSError:
            pass
    trace.record("wifi_popup", "ok" if wifi_popup else "fail", **checks["wifi_popup"])

    # 4. App Manager, Hardware Settings, Terminal
    eff_allow_launch = allow_launch and not os.environ.get("WC_UI_TEST_NO_AUTO_LAUNCH")
    app_checks = _verify_smoke_apps(
        client,
        de,
        profile,
        suite_deadline=suite_deadline,
        timeout=timeout,
        allow_launch=eff_allow_launch,
    )
    for key in ("app_manager", "hw_settings", "terminal"):
        checks[key] = app_checks[key]
        if not checks[key]["ok"]:
            errors.append(f"{key} not found in AT-SPI tree")
        trace.record(key, "ok" if checks[key]["ok"] else "fail", **checks[key])

    passed = len(errors) == 0
    result: Dict[str, Any] = {
        "de": de,
        "mode": "ui-smoke",
        "evdev_socket": injector.socket_path if injector is not None else None,
        "screen_size": list(screen_size) if screen_size is not None else None,
        "checks": checks,
        "passed": passed,
        "errors": errors,
    }
    if not passed:
        result["failure_bundle"] = write_failure_bundle(
            report_dir, trace, client, "; ".join(errors), capture_screenshot=capture_screenshot
        )
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Waycompose AT-SPI2 UI & Startup-Latency Test Suite")
    parser.add_argument("--de", choices=("kde", "gnome", "cosmic"), default=None)
    parser.add_argument("--mode", choices=("startup-bench", "ui-smoke"), default="startup-bench")
    parser.add_argument("--t0-mono-ns", type=int, default=None)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--probe-bin", default="/usr/bin/waycompose-launch-probe")
    parser.add_argument("--probe-out", default="/tmp/wc-launch-probe.json")
    parser.add_argument("--report-dir", default="/tmp/waycompose-ui-test-failure")
    parser.add_argument("--session-bus", default=None)
    parser.add_argument("--a11y-bus", default=None)
    parser.add_argument("--no-screenshot", action="store_true")
    args = parser.parse_args(argv)

    de = args.de or detect_de()
    t0 = args.t0_mono_ns if args.t0_mono_ns is not None else time.clock_gettime_ns(time.CLOCK_MONOTONIC)

    injector: Optional[EvdevInjector] = None
    evdev_error: Optional[str] = None
    mgr_sock = discover_manager_socket(de)
    if mgr_sock:
        try:
            injector = EvdevInjector(mgr_sock, timeout=1.5, de=de)
        except OSError as exc:
            evdev_error = f"{mgr_sock}: {exc}"
            injector = None
    else:
        evdev_error = "no guest wc-hl-manager socket found"

    try:
        with AtspiClient(
            session_bus_address=args.session_bus,
            a11y_bus_address=args.a11y_bus,
            enable_screen_reader=(de == "cosmic"),
            timeout=min(args.timeout, 4.0),
            call_timeout=1.5,
        ) as client:
            if args.mode == "startup-bench":
                res = run_startup_bench(
                    client,
                    de,
                    t0_mono_ns=t0,
                    timeout=args.timeout,
                    probe_bin=args.probe_bin,
                    probe_out=args.probe_out,
                    report_dir=args.report_dir,
                    capture_screenshot=not args.no_screenshot,
                    injector=injector,
                )
            else:
                res = run_ui_smoke(
                    client,
                    de,
                    timeout=args.timeout,
                    report_dir=args.report_dir,
                    capture_screenshot=not args.no_screenshot,
                    injector=injector,
                )
            if evdev_error is not None:
                res["evdev_error"] = evdev_error
    except Exception as exc:
        res = {
            "de": de,
            "mode": args.mode,
            "passed": False,
            "errors": [f"AT-SPI2 connection failed: {exc}"],
        }
    finally:
        if injector is not None:
            injector.close()

    print(json.dumps(res, indent=2), flush=True)
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
