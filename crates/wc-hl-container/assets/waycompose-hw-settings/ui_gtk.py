"""Native GTK4 and libadwaita UI frontend for Waycompose macOS Hardware Settings.

- On GNOME (`UiBackend.ADWAITA`): uses `Adw.ApplicationWindow`, `Adw.HeaderBar`,
  `Adw.PreferencesPage`, `Adw.PreferencesGroup`, `Adw.SwitchRow`, and `Adw.ActionRow`.
- On COSMIC / generic (`UiBackend.GTK4`): uses plain `Gtk.ApplicationWindow`,
  `Gtk.ListBox`, `Gtk.Switch`, and `Gtk.Scale` following the desktop's native theme.
- Zero custom bitmap drawing and zero hardcoded light/dark colors.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import threading
from typing import Any

from core import (
    APP_ID,
    DEFAULT_HEIGHT,
    DEFAULT_WIDTH,
    AppConfig,
    DesktopEnv,
    DisplayConfigScope,
    HardwareCapabilities,
    I18n,
    UiBackend,
    escape_pango_markup,
    percent_to_unit,
    unit_to_percent,
)
from dbus_client import GioDbusTransport, HardwareClient, HardwareClientError


def probe_gtk_availability() -> tuple[bool, bool]:
    try:
        import gi

        gi.require_version("Gtk", "4.0")
        from gi.repository import Gtk  # noqa: F401
        has_gtk4 = True
    except Exception:
        return False, False

    try:
        import gi

        gi.require_version("Adw", "1")
        from gi.repository import Adw  # noqa: F401
        has_adw = True
    except Exception:
        has_adw = False
    return has_gtk4, has_adw


def _launch_permissions_checklist() -> None:
    exe = shutil.which("waycompose-macos-apps-manager") or "/usr/bin/waycompose-macos-apps-manager"
    try:
        subprocess.Popen(
            [exe, "--tab", "permissions"],
            start_new_session=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except OSError:
        pass


def run_gtk_app(
    config: AppConfig,
    i18n: I18n,
    desktop: DesktopEnv,
    backend: UiBackend,
) -> int:
    if os.environ.get("WAYLAND_DISPLAY") and "GDK_BACKEND" not in os.environ:
        os.environ["GDK_BACKEND"] = "wayland"

    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gio", "2.0")
    gi.require_version("GLib", "2.0")
    from gi.repository import Gio, GLib, Gtk

    use_adw = backend == UiBackend.ADWAITA
    Adw: Any = None
    if use_adw:
        gi.require_version("Adw", "1")
        from gi.repository import Adw as _Adw

        Adw = _Adw

    if i18n.is_rtl:
        Gtk.Widget.set_default_direction(Gtk.TextDirection.RTL)

    transport = GioDbusTransport(
        system_dbus_address=config.system_dbus_address,
        session_dbus_address=config.session_dbus_address,
    )
    client = HardwareClient(transport)
    base_app_cls = Adw.Application if use_adw else Gtk.Application

    GLib.set_prgname(APP_ID)
    gtk_app_id = APP_ID if Gio.Application.id_is_valid(APP_ID) else None

    class HardwareSettingsApp(base_app_cls):  # type: ignore[misc,valid-type]
        def __init__(self) -> None:
            super().__init__(
                application_id=gtk_app_id,
                flags=Gio.ApplicationFlags.NON_UNIQUE,
            )
            self._win: Any = None
            self._syncing = False
            self._caps = HardwareCapabilities()
            self._decorations: bool | None = None
            self._ns_timer_id = 0
            self._kbd_timer_id = 0

        def do_activate(self) -> None:
            if self._win is not None:
                self._win.present()
                return
            self._build_window()
            self._win.present()
            self._refresh_async()

        def _make_switch_row(self, title: str, subtitle: str, on_toggled: Any) -> tuple[Any, Any]:
            if use_adw:
                row = Adw.SwitchRow(
                    title=escape_pango_markup(title),
                    subtitle=escape_pango_markup(subtitle),
                )
                row.connect("notify::active", lambda r, _pspec: on_toggled(r.get_active()))
                return row, row
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.set_margin_top(8)
            row.set_margin_bottom(8)
            row.set_margin_start(12)
            row.set_margin_end(12)
            text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            text_box.set_hexpand(True)
            lbl_title = Gtk.Label(label=title, xalign=0.0)
            lbl_sub = Gtk.Label(label=subtitle, xalign=0.0)
            lbl_sub.add_css_class("dim-label")
            lbl_sub.set_wrap(True)
            text_box.append(lbl_title)
            text_box.append(lbl_sub)
            sw = Gtk.Switch()
            sw.set_valign(Gtk.Align.CENTER)
            sw.connect("state-set", lambda _s, state: (on_toggled(bool(state)), False)[1])
            row.append(text_box)
            row.append(sw)
            row._subtitle_label = lbl_sub
            return row, sw

        def _make_slider_row(self, title: str, subtitle: str, on_changed: Any) -> tuple[Any, Any, Any]:
            scale = Gtk.Scale.new_with_range(Gtk.Orientation.HORIZONTAL, 0.0, 100.0, 1.0)
            scale.set_draw_value(False)
            scale.set_size_request(180, -1)
            scale.set_valign(Gtk.Align.CENTER)
            val_label = Gtk.Label(label="0%")
            val_label.set_width_chars(4)
            val_label.set_xalign(1.0)
            scale.connect("value-changed", lambda s: on_changed(s.get_value()))
            if use_adw:
                row = Adw.ActionRow(
                    title=escape_pango_markup(title),
                    subtitle=escape_pango_markup(subtitle),
                )
                row.add_suffix(scale)
                row.add_suffix(val_label)
                return row, scale, val_label
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row.set_margin_top(8)
            row.set_margin_bottom(8)
            row.set_margin_start(12)
            row.set_margin_end(12)
            text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            text_box.set_hexpand(True)
            lbl_title = Gtk.Label(label=title, xalign=0.0)
            lbl_sub = Gtk.Label(label=subtitle, xalign=0.0)
            lbl_sub.add_css_class("dim-label")
            lbl_sub.set_wrap(True)
            text_box.append(lbl_title)
            text_box.append(lbl_sub)
            row.append(text_box)
            row.append(scale)
            row.append(val_label)
            row._subtitle_label = lbl_sub
            return row, scale, val_label

        def _set_row_subtitle(self, row: Any, text: str) -> None:
            if use_adw:
                row.set_subtitle(escape_pango_markup(text))
            elif hasattr(row, "_subtitle_label"):
                row._subtitle_label.set_text(text)

        def _set_switch_active(self, ctrl: Any, active: bool) -> None:
            ctrl.set_active(bool(active))

        def _build_window(self) -> None:
            self._status_label = Gtk.Label(label=i18n.tr("hw.service_disconnected"), xalign=0.0)
            self._status_label.add_css_class("dim-label")
            self._status_label.set_margin_start(16)
            self._status_label.set_margin_end(16)
            self._status_label.set_margin_bottom(10)

            self._tt_row, self._tt_ctrl = self._make_switch_row(
                i18n.tr("hw.true_tone.title"),
                i18n.tr("hw.true_tone.desc"),
                self._on_true_tone_toggled,
            )
            self._ns_row, self._ns_ctrl = self._make_switch_row(
                i18n.tr("hw.night_shift.title"),
                i18n.tr("hw.night_shift.desc"),
                self._on_night_shift_toggled,
            )
            self._ns_slider_row, self._ns_scale, self._ns_val = self._make_slider_row(
                i18n.tr("hw.night_shift.strength"),
                "",
                self._on_night_shift_strength_changed,
            )
            self._ab_row, self._ab_ctrl = self._make_switch_row(
                i18n.tr("hw.auto_brightness.title"),
                i18n.tr("hw.auto_brightness.desc"),
                self._on_auto_brightness_toggled,
            )
            self._kbd_row, self._kbd_scale, self._kbd_val = self._make_slider_row(
                i18n.tr("hw.kbd_backlight.title"),
                i18n.tr("hw.kbd_backlight.desc"),
                self._on_kbd_backlight_changed,
            )
            self._deco_row, self._deco_ctrl = self._make_switch_row(
                i18n.tr("hw.extra_decorations.title"),
                i18n.tr("hw.extra_decorations.desc"),
                self._on_decorations_toggled,
            )

            self._scope_badge = Gtk.Label(label=i18n.tr("hw.display_scope.session"))
            self._scope_badge.set_valign(Gtk.Align.CENTER)

            self._host_power_badge = Gtk.Label(label=i18n.tr("hw.host_power.unavailable"))
            self._host_power_badge.set_valign(Gtk.Align.CENTER)

            perm_btn = Gtk.Button(label=i18n.tr("hw.permissions.open"))
            perm_btn.set_valign(Gtk.Align.CENTER)
            perm_btn.connect("clicked", lambda _b: _launch_permissions_checklist())

            refresh_btn = Gtk.Button(icon_name="view-refresh-symbolic")
            refresh_btn.set_tooltip_text(i18n.tr("hw.refresh"))
            refresh_btn.connect("clicked", lambda _b: self._refresh_async())

            if use_adw:
                self._win = Adw.ApplicationWindow(application=self)
                self._win.set_title(i18n.tr("hw.title"))
                self._win.set_default_size(DEFAULT_WIDTH, DEFAULT_HEIGHT)

                toolbar = Adw.ToolbarView()
                header = Adw.HeaderBar()
                header.pack_end(refresh_btn)
                toolbar.add_top_bar(header)

                page = Adw.PreferencesPage()

                display_grp = Adw.PreferencesGroup(
                    title=escape_pango_markup(i18n.tr("hw.section.display"))
                )
                display_grp.add(self._tt_row)
                display_grp.add(self._ns_row)
                display_grp.add(self._ns_slider_row)
                display_grp.add(self._ab_row)
                page.add(display_grp)

                kbd_grp = Adw.PreferencesGroup(
                    title=escape_pango_markup(i18n.tr("hw.section.keyboard"))
                )
                kbd_grp.add(self._kbd_row)
                page.add(kbd_grp)

                session_grp = Adw.PreferencesGroup(
                    title=escape_pango_markup(i18n.tr("hw.section.session"))
                )
                self._scope_row = Adw.ActionRow(
                    title=escape_pango_markup(i18n.tr("hw.display_scope.title")),
                    subtitle=escape_pango_markup(i18n.tr("hw.display_scope.session_desc")),
                )
                self._scope_row.add_suffix(self._scope_badge)
                session_grp.add(self._scope_row)
                self._host_power_row = Adw.ActionRow(
                    title=escape_pango_markup(i18n.tr("hw.host_power.title")),
                    subtitle=escape_pango_markup(i18n.tr("hw.host_power.blocked_desc")),
                )
                self._host_power_row.add_suffix(self._host_power_badge)
                session_grp.add(self._host_power_row)
                session_grp.add(self._deco_row)
                perm_row = Adw.ActionRow(
                    title=escape_pango_markup(i18n.tr("hw.permissions.title")),
                    subtitle=escape_pango_markup(i18n.tr("hw.permissions.desc")),
                )
                perm_row.add_suffix(perm_btn)
                session_grp.add(perm_row)
                page.add(session_grp)

                vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
                vbox.append(page)
                vbox.append(self._status_label)
                toolbar.set_content(vbox)
                self._win.set_content(toolbar)
            else:
                self._win = Gtk.ApplicationWindow(application=self)
                self._win.set_title(i18n.tr("hw.title"))
                self._win.set_default_size(DEFAULT_WIDTH, DEFAULT_HEIGHT)

                root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
                root.set_margin_top(14)
                root.set_margin_bottom(14)
                root.set_margin_start(16)
                root.set_margin_end(16)

                top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                title_lbl = Gtk.Label(label=i18n.tr("hw.title"), xalign=0.0)
                title_lbl.add_css_class("title-2")
                title_lbl.set_hexpand(True)
                top_bar.append(title_lbl)
                top_bar.append(refresh_btn)
                root.append(top_bar)

                def _section(heading: str, rows: list[Any]) -> Gtk.Box:
                    sec = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
                    hdr = Gtk.Label(label=heading, xalign=0.0)
                    hdr.add_css_class("heading")
                    sec.append(hdr)
                    lb = Gtk.ListBox()
                    lb.set_selection_mode(Gtk.SelectionMode.NONE)
                    lb.add_css_class("boxed-list")
                    for item in rows:
                        lb.append(item)
                    sec.append(lb)
                    return sec

                self._scope_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                self._scope_row.set_margin_top(8)
                self._scope_row.set_margin_bottom(8)
                self._scope_row.set_margin_start(12)
                self._scope_row.set_margin_end(12)
                scope_txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                scope_txt.set_hexpand(True)
                scope_txt.append(Gtk.Label(label=i18n.tr("hw.display_scope.title"), xalign=0.0))
                scope_sub = Gtk.Label(label=i18n.tr("hw.display_scope.session_desc"), xalign=0.0)
                scope_sub.add_css_class("dim-label")
                scope_txt.append(scope_sub)
                self._scope_row.append(scope_txt)
                self._scope_row.append(self._scope_badge)
                self._scope_row._subtitle_label = scope_sub

                self._host_power_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                self._host_power_row.set_margin_top(8)
                self._host_power_row.set_margin_bottom(8)
                self._host_power_row.set_margin_start(12)
                self._host_power_row.set_margin_end(12)
                hp_txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                hp_txt.set_hexpand(True)
                hp_txt.append(Gtk.Label(label=i18n.tr("hw.host_power.title"), xalign=0.0))
                hp_sub = Gtk.Label(label=i18n.tr("hw.host_power.blocked_desc"), xalign=0.0)
                hp_sub.add_css_class("dim-label")
                hp_txt.append(hp_sub)
                self._host_power_row.append(hp_txt)
                self._host_power_row.append(self._host_power_badge)
                self._host_power_row._subtitle_label = hp_sub

                perm_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
                perm_row.set_margin_top(8)
                perm_row.set_margin_bottom(8)
                perm_row.set_margin_start(12)
                perm_row.set_margin_end(12)
                perm_txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
                perm_txt.set_hexpand(True)
                perm_txt.append(Gtk.Label(label=i18n.tr("hw.permissions.title"), xalign=0.0))
                perm_sub = Gtk.Label(label=i18n.tr("hw.permissions.desc"), xalign=0.0)
                perm_sub.add_css_class("dim-label")
                perm_txt.append(perm_sub)
                perm_row.append(perm_txt)
                perm_row.append(perm_btn)

                scroller = Gtk.ScrolledWindow()
                scroller.set_vexpand(True)
                content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=14)
                content.append(
                    _section(
                        i18n.tr("hw.section.display"),
                        [self._tt_row, self._ns_row, self._ns_slider_row, self._ab_row],
                    )
                )
                content.append(_section(i18n.tr("hw.section.keyboard"), [self._kbd_row]))
                content.append(
                    _section(
                        i18n.tr("hw.section.session"),
                        [self._scope_row, self._host_power_row, self._deco_row, perm_row],
                    )
                )
                scroller.set_child(content)
                root.append(scroller)
                root.append(self._status_label)
                self._win.set_child(root)

            self._win.connect("close-request", self._on_close_request)

        def _on_close_request(self, _win: Any) -> bool:
            if self._ns_timer_id:
                GLib.source_remove(self._ns_timer_id)
                self._ns_timer_id = 0
            if self._kbd_timer_id:
                GLib.source_remove(self._kbd_timer_id)
                self._kbd_timer_id = 0
            return False

        def _refresh_async(self) -> None:
            def worker() -> None:
                caps: HardwareCapabilities | None = None
                err: str | None = None
                try:
                    caps = client.get_capabilities()
                except HardwareClientError as exc:
                    err = str(exc)
                decos = client.get_macos_decorations()
                host_power = client.get_host_power_policy()
                GLib.idle_add(self._apply_snapshot, caps, decos, host_power, err)

            threading.Thread(target=worker, daemon=True).start()

        def _apply_snapshot(
            self,
            caps: HardwareCapabilities | None,
            decos: bool | None,
            host_power: bool | None,
            err: str | None,
        ) -> bool:
            self._syncing = True
            try:
                if caps is not None:
                    self._caps = caps
                    self._status_label.set_text(i18n.tr("hw.status.ready"))
                else:
                    self._status_label.set_text(err or i18n.tr("hw.service_disconnected"))

                c = self._caps
                self._tt_row.set_sensitive(c.true_tone_supported)
                self._set_switch_active(self._tt_ctrl, c.true_tone_enabled)
                self._set_row_subtitle(
                    self._tt_row,
                    i18n.tr("hw.true_tone.desc") if c.true_tone_supported else i18n.tr("hw.unavailable"),
                )

                self._ns_row.set_sensitive(c.night_shift_supported)
                self._set_switch_active(self._ns_ctrl, c.night_shift_enabled)
                self._set_row_subtitle(
                    self._ns_row,
                    i18n.tr("hw.night_shift.desc") if c.night_shift_supported else i18n.tr("hw.unavailable"),
                )
                self._ns_slider_row.set_sensitive(c.night_shift_supported)
                ns_pct = unit_to_percent(c.night_shift_strength)
                self._ns_scale.set_value(float(ns_pct))
                self._ns_val.set_text(f"{ns_pct}%")

                self._ab_row.set_sensitive(c.auto_brightness_supported)
                self._set_switch_active(self._ab_ctrl, c.auto_brightness_enabled)
                self._set_row_subtitle(
                    self._ab_row,
                    i18n.tr("hw.auto_brightness.desc")
                    if c.auto_brightness_supported
                    else i18n.tr("hw.unavailable"),
                )

                self._kbd_row.set_sensitive(c.kbd_backlight_supported)
                kbd_pct = unit_to_percent(c.kbd_backlight_level)
                self._kbd_scale.set_value(float(kbd_pct))
                self._kbd_val.set_text(f"{kbd_pct}%")
                self._set_row_subtitle(
                    self._kbd_row,
                    i18n.tr("hw.kbd_backlight.desc")
                    if c.kbd_backlight_supported
                    else i18n.tr("hw.unavailable"),
                )

                if c.display_config_scope == DisplayConfigScope.PERMANENT:
                    self._scope_badge.set_text(i18n.tr("hw.display_scope.permanent"))
                    self._set_row_subtitle(self._scope_row, i18n.tr("hw.display_scope.permanent_desc"))
                else:
                    self._scope_badge.set_text(i18n.tr("hw.display_scope.session"))
                    self._set_row_subtitle(self._scope_row, i18n.tr("hw.display_scope.session_desc"))

                if host_power is True:
                    self._host_power_badge.set_text(i18n.tr("hw.host_power.allowed"))
                    self._set_row_subtitle(self._host_power_row, i18n.tr("hw.host_power.allowed_desc"))
                elif host_power is False:
                    self._host_power_badge.set_text(i18n.tr("hw.host_power.blocked"))
                    self._set_row_subtitle(self._host_power_row, i18n.tr("hw.host_power.blocked_desc"))
                else:
                    self._host_power_badge.set_text(i18n.tr("hw.host_power.unavailable"))
                    self._set_row_subtitle(self._host_power_row, i18n.tr("hw.host_power.blocked_desc"))

                self._decorations = decos
                self._deco_row.set_sensitive(decos is not None)
                if decos is not None:
                    self._set_switch_active(self._deco_ctrl, decos)
            finally:
                self._syncing = False
            return False

        def _run_mutation(self, fn: Any) -> None:
            def worker() -> None:
                try:
                    fn()
                    msg = i18n.tr("hw.status.updated")
                except HardwareClientError as exc:
                    msg = str(exc)
                GLib.idle_add(self._set_status, msg)

            threading.Thread(target=worker, daemon=True).start()

        def _set_status(self, msg: str) -> bool:
            self._status_label.set_text(msg)
            return False

        def _on_true_tone_toggled(self, active: bool) -> None:
            if self._syncing:
                return
            self._run_mutation(lambda: client.set_true_tone(active))

        def _on_night_shift_toggled(self, active: bool) -> None:
            if self._syncing:
                return
            strength = percent_to_unit(self._ns_scale.get_value())
            self._run_mutation(lambda: client.set_night_shift(active, strength))

        def _on_night_shift_strength_changed(self, value: float) -> None:
            pct = int(round(value))
            self._ns_val.set_text(f"{pct}%")
            if self._syncing:
                return
            if self._ns_timer_id:
                GLib.source_remove(self._ns_timer_id)
            enabled = bool(self._ns_ctrl.get_active())
            strength = percent_to_unit(value)

            def commit() -> bool:
                self._ns_timer_id = 0
                self._run_mutation(lambda: client.set_night_shift(enabled, strength))
                return False

            self._ns_timer_id = GLib.timeout_add(120, commit)

        def _on_auto_brightness_toggled(self, active: bool) -> None:
            if self._syncing:
                return
            self._run_mutation(lambda: client.set_auto_brightness(active))

        def _on_kbd_backlight_changed(self, value: float) -> None:
            pct = int(round(value))
            self._kbd_val.set_text(f"{pct}%")
            if self._syncing:
                return
            if self._kbd_timer_id:
                GLib.source_remove(self._kbd_timer_id)
            level = percent_to_unit(value)

            def commit() -> bool:
                self._kbd_timer_id = 0
                self._run_mutation(lambda: client.set_keyboard_backlight(level))
                return False

            self._kbd_timer_id = GLib.timeout_add(80, commit)

        def _on_decorations_toggled(self, active: bool) -> None:
            if self._syncing:
                return
            self._run_mutation(lambda: client.set_macos_decorations(active))

    app = HardwareSettingsApp()
    return int(app.run([]))
