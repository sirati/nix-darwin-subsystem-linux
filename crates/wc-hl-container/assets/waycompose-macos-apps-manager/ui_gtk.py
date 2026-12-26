"""Native GTK4 and libadwaita UI frontend for Waycompose macOS Apps Manager.

- On GNOME (`UiBackend.ADWAITA`): uses `Adw.ApplicationWindow`, `Adw.HeaderBar`,
  `Adw.ViewSwitcher`, `Adw.ViewStack`, and `Adw.AlertDialog`, following GNOME's
  native light/dark style (`Adw.StyleManager`) and Adwaita icons.
- On COSMIC / KDE fallback / generic (`UiBackend.GTK4`): uses plain
  `Gtk.ApplicationWindow` and `Gtk.StackSwitcher` without forcing GNOME Adwaita
  chrome, so GTK4 inherits the local desktop's `gtk-4.0/gtk.css` (COSMIC theme
  or Breeze-GTK), icon theme, and `org.freedesktop.portal.Settings` color-scheme.
- Zero custom bitmap drawing and zero hardcoded light/dark colors.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any

from core import (
    APP_ID,
    CHECKLIST_PERMISSIONS,
    DEFAULT_HEIGHT,
    DEFAULT_WIDTH,
    AppConfig,
    CpuTracker,
    DesktopEnv,
    HelperRestartState,
    I18n,
    ManagerTab,
    MenuNode,
    PermissionsStatus,
    RunningApp,
    SortColumn,
    SortDirection,
    SortState,
    UiBackend,
    find_synced_app_icon,
    format_bytes_human,
    format_footer_summary,
    format_header_summary,
    format_hover_stats,
    format_window_badge,
    permission_badge_text,
    permission_description,
    permission_display_name,
    permission_symbolic_icon,
    protected_tooltip_text,
    sort_apps,
)
from dbus_client import BridgeClient, BridgeError, GioDbusTransport


STRUCTURAL_CSS = """
.wc-header-row {
    padding: 6px 12px;
}
.wc-col-header {
    padding: 4px 12px;
    border-bottom: 1px solid alpha(currentColor, 0.12);
}
.wc-app-row {
    padding: 8px 12px;
}
.wc-footer-bar {
    padding: 8px 14px;
    border-top: 1px solid alpha(currentColor, 0.12);
}
.wc-perm-card {
    padding: 10px 14px;
}
.wc-badge {
    padding: 2px 8px;
    border-radius: 999px;
    font-weight: 600;
    background-color: alpha(currentColor, 0.12);
}
.wc-banner {
    padding: 8px 12px;
    border-radius: 8px;
    background-color: alpha(currentColor, 0.08);
}
"""


def probe_gtk_availability() -> tuple[bool, bool]:
    """Return `(has_gtk4, has_adwaita)` without failing if PyGObject is absent."""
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


def run_gtk_app(
    config: AppConfig,
    i18n: I18n,
    desktop: DesktopEnv,
    backend: UiBackend,
) -> int:
    """Launch the native GTK4 / libadwaita Wayland application."""
    if os.environ.get("WAYLAND_DISPLAY") and "GDK_BACKEND" not in os.environ:
        os.environ["GDK_BACKEND"] = "wayland"

    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    gi.require_version("Gio", "2.0")
    gi.require_version("GLib", "2.0")
    from gi.repository import Gdk, Gio, GLib, Gtk, Pango

    use_adw = backend == UiBackend.ADWAITA
    Adw: Any = None
    if use_adw:
        gi.require_version("Adw", "1")
        from gi.repository import Adw as _Adw

        Adw = _Adw

    if i18n.is_rtl:
        Gtk.Widget.set_default_direction(Gtk.TextDirection.RTL)

    transport = GioDbusTransport(dbus_address=config.dbus_address)
    client = BridgeClient(
        transport,
        i18n=i18n,
        bridge_socket=config.bridge_socket,
        control_socket=config.control_socket,
    )

    base_app_cls = Adw.Application if use_adw else Gtk.Application

    GLib.set_prgname(APP_ID)
    gtk_app_id = APP_ID if Gio.Application.id_is_valid(APP_ID) else None

    class MacAppsManagerApplication(base_app_cls):  # type: ignore[misc,valid-type]
        def __init__(self) -> None:
            super().__init__(
                application_id=gtk_app_id,
                flags=Gio.ApplicationFlags.NON_UNIQUE,
            )
            self._win: Any = None
            self._css_loaded = False

        def do_activate(self) -> None:
            if not self._css_loaded:
                self._install_css()
                self._css_loaded = True
            if use_adw:
                # Follow GNOME system light/dark color-scheme automatically.
                Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.DEFAULT)
            if self._win is None:
                self._win = MacAppsManagerWindow(
                    app=self,
                    config=config,
                    i18n=i18n,
                    client=client,
                    desktop=desktop,
                    use_adw=use_adw,
                    adw_mod=Adw,
                    gtk_mod=Gtk,
                    gdk_mod=Gdk,
                    glib_mod=GLib,
                    pango_mod=Pango,
                )
            self._win.present()

        def _install_css(self) -> None:
            provider = Gtk.CssProvider()
            provider.load_from_data(STRUCTURAL_CSS.encode("utf-8"))
            display = Gdk.Display.get_default()
            if display is not None:
                Gtk.StyleContext.add_provider_for_display(
                    display,
                    provider,
                    Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
                )

    app = MacAppsManagerApplication()
    return int(app.run([]))


class MacAppsManagerWindow:
    """Native GTK4 / Adwaita window with Apps Task Manager and Permissions Checklist."""

    def __init__(
        self,
        *,
        app: Any,
        config: AppConfig,
        i18n: I18n,
        client: BridgeClient,
        desktop: DesktopEnv,
        use_adw: bool,
        adw_mod: Any,
        gtk_mod: Any,
        gdk_mod: Any,
        glib_mod: Any,
        pango_mod: Any,
    ) -> None:
        self._app = app
        self._config = config
        self._i18n = i18n
        self._client = client
        self._desktop = desktop
        self._use_adw = use_adw
        self._adw = adw_mod
        self._gtk = gtk_mod
        self._gdk = gdk_mod
        self._glib = glib_mod
        self._pango = pango_mod

        self._sort = SortState(SortColumn.RAM, SortDirection.DESC)
        self._cpu_tracker = CpuTracker()
        self._apps: list[RunningApp] = []
        self._permissions = PermissionsStatus()
        self._hovered_pid: int | None = None
        self._restart_state = HelperRestartState.IDLE
        self._restart_error = ""
        self._poll_source_id: int | None = None
        self._refresh_in_flight = False
        self._updating_switches = False
        self._apps_error: str | None = None

        self._col_buttons: dict[SortColumn, Any] = {}
        self._col_icons: dict[SortColumn, Any] = {}
        self._perm_badge_labels: dict[str, Any] = {}
        self._perm_badge_icons: dict[str, Any] = {}
        self._perm_badge_boxes: dict[str, Any] = {}

        if use_adw:
            self._win = adw_mod.ApplicationWindow(application=app)
        else:
            self._win = gtk_mod.ApplicationWindow(application=app)
        self._win.set_title(i18n.tr("manager.title"))
        self._win.set_default_size(DEFAULT_WIDTH, DEFAULT_HEIGHT)
        self._win.set_size_request(680, 420)

        self._build_layout()

        # Run 2s live polling ONLY while the window is mapped/visible (0% idle CPU).
        self._win.connect("map", self._on_map)
        self._win.connect("unmap", self._on_unmap)
        self._win.connect("close-request", self._on_close_request)

        if config.open_setting:
            self._glib.idle_add(self._trigger_initial_open_setting, config.open_setting)

    def present(self) -> None:
        self._win.present()

    def _build_layout(self) -> None:
        Gtk = self._gtk
        Adw = self._adw

        apps_page = self._build_apps_tab()
        perms_page = self._build_permissions_tab()

        if self._use_adw:
            self._stack = Adw.ViewStack()
            self._apps_stack_page = self._stack.add_titled_with_icon(
                apps_page,
                ManagerTab.APPS.value,
                self._i18n.tr("manager.tab.apps"),
                "utilities-system-monitor-symbolic",
            )
            self._perms_stack_page = self._stack.add_titled_with_icon(
                perms_page,
                ManagerTab.PERMISSIONS.value,
                self._i18n.tr("manager.tab.permissions"),
                "security-high-symbolic",
            )

            switcher = Adw.ViewSwitcher()
            switcher.set_stack(self._stack)
            switcher.set_policy(Adw.ViewSwitcherPolicy.WIDE)

            header = Adw.HeaderBar()
            header.set_title_widget(switcher)

            toolbar_view = Adw.ToolbarView()
            toolbar_view.add_top_bar(header)
            toolbar_view.set_content(self._stack)
            self._win.set_content(toolbar_view)
        else:
            self._stack = Gtk.Stack()
            self._stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
            self._apps_stack_page = self._stack.add_titled(
                apps_page,
                ManagerTab.APPS.value,
                self._i18n.tr("manager.tab.apps"),
            )
            self._perms_stack_page = self._stack.add_titled(
                perms_page,
                ManagerTab.PERMISSIONS.value,
                self._i18n.tr("manager.tab.permissions"),
            )

            switcher = Gtk.StackSwitcher()
            switcher.set_stack(self._stack)
            switcher.set_halign(Gtk.Align.CENTER)

            top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            top_bar.add_css_class("toolbar")
            top_bar.add_css_class("wc-header-row")
            top_bar.append(switcher)

            root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            root.append(top_bar)
            root.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
            self._stack.set_vexpand(True)
            root.append(self._stack)
            self._win.set_child(root)

        self._stack.set_visible_child_name(self._config.initial_tab.value)

    def _build_apps_tab(self) -> Any:
        Gtk = self._gtk
        Pango = self._pango

        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        box.set_vexpand(True)

        # Summary + auto-refresh caption + live switches
        top = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        top.add_css_class("wc-header-row")

        self._summary_label = Gtk.Label(label=format_header_summary([], self._i18n))
        self._summary_label.add_css_class("heading")
        self._summary_label.set_halign(Gtk.Align.START)
        self._summary_label.set_hexpand(True)
        self._summary_label.set_ellipsize(Pango.EllipsizeMode.END)
        top.append(self._summary_label)

        self._auto_refresh_label = Gtk.Label(label=self._i18n.tr("manager.auto_refresh"))
        self._auto_refresh_label.add_css_class("dim-label")
        self._auto_refresh_label.add_css_class("caption")
        top.append(self._auto_refresh_label)
        box.append(top)

        # Native compositor switches bar
        switches_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        switches_bar.add_css_class("wc-header-row")

        dec_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        dec_label = Gtk.Label(label=self._i18n.tr("manager.extra_window_frame_label"))
        dec_label.set_halign(Gtk.Align.START)
        self._decorations_switch = Gtk.Switch()
        self._decorations_switch.set_valign(Gtk.Align.CENTER)
        self._decorations_switch.connect("state-set", self._on_decorations_switch)
        dec_box.append(self._decorations_switch)
        dec_box.append(dec_label)
        switches_bar.append(dec_box)

        self._sole_wm_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        sole_label = Gtk.Label(label=self._i18n.tr("manager.full_shell_mode_label"))
        self._sole_wm_switch = Gtk.Switch()
        self._sole_wm_switch.set_valign(Gtk.Align.CENTER)
        self._sole_wm_switch.connect("state-set", self._on_sole_wm_switch)
        self._sole_wm_box.append(self._sole_wm_switch)
        self._sole_wm_box.append(sole_label)
        self._sole_wm_box.set_visible(False)
        switches_bar.append(self._sole_wm_box)
        box.append(switches_bar)

        # Compact live permissions banner inside Apps tab
        self._perms_banner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._perms_banner.add_css_class("wc-banner")
        self._perms_banner.set_margin_start(12)
        self._perms_banner.set_margin_end(12)
        self._perms_banner.set_margin_bottom(6)
        self._perms_banner_icon = Gtk.Image.new_from_icon_name("emblem-ok-symbolic")
        self._perms_banner_label = Gtk.Label(label=self._i18n.tr("perm.all_granted"))
        self._perms_banner_label.set_halign(Gtk.Align.START)
        self._perms_banner_label.set_hexpand(True)
        self._perms_banner_btn = Gtk.Button(label=self._i18n.tr("manager.tab.permissions"))
        self._perms_banner_btn.connect("clicked", lambda _b: self._switch_to_tab(ManagerTab.PERMISSIONS))
        self._perms_banner.append(self._perms_banner_icon)
        self._perms_banner.append(self._perms_banner_label)
        self._perms_banner.append(self._perms_banner_btn)
        self._perms_banner.set_visible(False)
        box.append(self._perms_banner)

        # Clickable sortable column header bar
        col_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        col_bar.add_css_class("wc-col-header")
        columns: list[tuple[SortColumn, int, bool]] = [
            (SortColumn.NAME, 220, True),
            (SortColumn.PID, 68, False),
            (SortColumn.WINDOWS, 92, False),
            (SortColumn.STATUS, 94, False),
            (SortColumn.RAM, 84, False),
            (SortColumn.SWAP, 74, False),
            (SortColumn.CPU, 66, False),
            (SortColumn.POLICY, 76, False),
        ]
        for col, width_px, expand in columns:
            btn = Gtk.Button()
            btn.add_css_class("flat")
            btn.set_size_request(width_px, -1)
            btn.set_hexpand(expand)
            inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            lbl = Gtk.Label(label=self._i18n.tr(col.label_key()))
            lbl.add_css_class("caption")
            lbl.set_halign(Gtk.Align.START)
            icon = Gtk.Image.new_from_icon_name("pan-down-symbolic")
            icon.set_visible(False)
            inner.append(lbl)
            inner.append(icon)
            btn.set_child(inner)
            btn.connect("clicked", self._on_sort_clicked, col)
            self._col_buttons[col] = btn
            self._col_icons[col] = icon
            col_bar.append(btn)

        actions_lbl = Gtk.Label(label=self._i18n.tr("manager.col.actions"))
        actions_lbl.add_css_class("caption")
        actions_lbl.add_css_class("dim-label")
        actions_lbl.set_size_request(248, -1)
        actions_lbl.set_halign(Gtk.Align.END)
        col_bar.append(actions_lbl)
        box.append(col_bar)
        self._update_sort_indicators()

        # Scrollable process rows
        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)

        self._apps_listbox = Gtk.ListBox()
        self._apps_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        self._apps_listbox.add_css_class("navigation-sidebar")
        scroller.set_child(self._apps_listbox)
        box.append(scroller)

        # Live hover / summary footer bar
        footer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        footer.add_css_class("wc-footer-bar")
        self._footer_line1 = Gtk.Label(label="")
        self._footer_line1.set_halign(Gtk.Align.START)
        self._footer_line1.add_css_class("caption")
        self._footer_line1.set_ellipsize(Pango.EllipsizeMode.END)
        self._footer_line2 = Gtk.Label(label="")
        self._footer_line2.set_halign(Gtk.Align.START)
        self._footer_line2.add_css_class("caption")
        self._footer_line2.add_css_class("dim-label")
        self._footer_line2.set_ellipsize(Pango.EllipsizeMode.END)
        footer.append(self._footer_line1)
        footer.append(self._footer_line2)
        box.append(footer)

        self._update_footer()
        return box

    def _build_permissions_tab(self) -> Any:
        Gtk = self._gtk

        scroller = Gtk.ScrolledWindow()
        scroller.set_vexpand(True)
        scroller.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        outer = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        outer.set_margin_top(14)
        outer.set_margin_bottom(14)
        outer.set_margin_start(16)
        outer.set_margin_end(16)

        # Checklist title + overall badge
        title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        title_lbl = Gtk.Label(label=self._i18n.tr("perm.checklist_title"))
        title_lbl.add_css_class("title-3")
        title_lbl.set_halign(Gtk.Align.START)
        title_lbl.set_hexpand(True)
        title_row.append(title_lbl)

        self._checklist_summary_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self._checklist_summary_box.add_css_class("wc-badge")
        self._checklist_summary_icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
        self._checklist_summary_lbl = Gtk.Label(label="")
        self._checklist_summary_box.append(self._checklist_summary_icon)
        self._checklist_summary_box.append(self._checklist_summary_lbl)
        title_row.append(self._checklist_summary_box)
        outer.append(title_row)

        # 6 permission rows in a native boxed list
        perm_list = Gtk.ListBox()
        perm_list.set_selection_mode(Gtk.SelectionMode.NONE)
        perm_list.add_css_class("boxed-list")

        for perm in CHECKLIST_PERMISSIONS:
            row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            row_box.add_css_class("wc-perm-card")

            icon = Gtk.Image.new_from_icon_name(permission_symbolic_icon(perm))
            icon.set_pixel_size(24)
            row_box.append(icon)

            text_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            text_col.set_hexpand(True)
            name_lbl = Gtk.Label(label=permission_display_name(perm, self._i18n))
            name_lbl.add_css_class("heading")
            name_lbl.set_halign(Gtk.Align.START)
            desc_lbl = Gtk.Label(label=permission_description(perm, self._i18n))
            desc_lbl.add_css_class("caption")
            desc_lbl.add_css_class("dim-label")
            desc_lbl.set_halign(Gtk.Align.START)
            desc_lbl.set_wrap(True)
            text_col.append(name_lbl)
            text_col.append(desc_lbl)
            row_box.append(text_col)

            badge_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=5)
            badge_box.set_valign(Gtk.Align.CENTER)
            badge_box.add_css_class("wc-badge")
            badge_icon = Gtk.Image.new_from_icon_name("dialog-warning-symbolic")
            badge_lbl = Gtk.Label(label=self._i18n.tr("perm.badge.missing_clean"))
            badge_box.append(badge_icon)
            badge_box.append(badge_lbl)
            row_box.append(badge_box)

            open_btn = Gtk.Button(label=self._i18n.tr("perm.btn.open_macos_settings"))
            open_btn.set_valign(Gtk.Align.CENTER)
            open_btn.connect("clicked", self._on_open_perm_settings, perm)
            row_box.append(open_btn)

            self._perm_badge_boxes[perm] = badge_box
            self._perm_badge_icons[perm] = badge_icon
            self._perm_badge_labels[perm] = badge_lbl
            perm_list.append(row_box)

        outer.append(perm_list)

        # Hardware Helper restart card
        helper_list = Gtk.ListBox()
        helper_list.set_selection_mode(Gtk.SelectionMode.NONE)
        helper_list.add_css_class("boxed-list")

        helper_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        helper_box.add_css_class("wc-perm-card")

        info_icon = Gtk.Image.new_from_icon_name("dialog-information-symbolic")
        info_icon.set_pixel_size(22)
        helper_box.append(info_icon)

        helper_text = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        helper_text.set_hexpand(True)
        hint_lbl = Gtk.Label(label=self._i18n.tr("perm.restart_hint"))
        hint_lbl.set_halign(Gtk.Align.START)
        hint_lbl.set_wrap(True)
        helper_text.append(hint_lbl)

        status_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self._restart_spinner = Gtk.Spinner()
        self._restart_spinner.set_visible(False)
        self._restart_status_lbl = Gtk.Label(label="")
        self._restart_status_lbl.add_css_class("caption")
        self._restart_status_lbl.add_css_class("dim-label")
        self._restart_status_lbl.set_halign(Gtk.Align.START)
        status_row.append(self._restart_spinner)
        status_row.append(self._restart_status_lbl)
        helper_text.append(status_row)
        helper_box.append(helper_text)

        self._restart_btn = Gtk.Button(label=self._i18n.tr("perm.btn.restart_helper"))
        self._restart_btn.set_valign(Gtk.Align.CENTER)
        self._restart_btn.add_css_class("destructive-action")
        self._restart_btn.connect("clicked", self._on_restart_helper_clicked)
        helper_box.append(self._restart_btn)

        helper_list.append(helper_box)
        outer.append(helper_list)

        scroller.set_child(outer)
        return scroller

    # --------------------------------------------------------- Lifecycle

    def _on_map(self, _widget: Any) -> None:
        self._start_polling()
        self._trigger_refresh()

    def _on_unmap(self, _widget: Any) -> None:
        self._stop_polling()

    def _on_close_request(self, _widget: Any) -> bool:
        self._stop_polling()
        return False

    def _start_polling(self) -> None:
        if self._poll_source_id is None:
            self._poll_source_id = self._glib.timeout_add(
                self._config.poll_interval_ms,
                self._on_poll_tick,
            )

    def _stop_polling(self) -> None:
        if self._poll_source_id is not None:
            self._glib.source_remove(self._poll_source_id)
            self._poll_source_id = None

    def _on_poll_tick(self) -> bool:
        if self._win.get_visible() and self._win.get_mapped():
            self._trigger_refresh()
            return True
        self._poll_source_id = None
        return False

    def _switch_to_tab(self, tab: ManagerTab) -> None:
        self._stack.set_visible_child_name(tab.value)

    # -------------------------------------------------------- Data Refresh

    def _trigger_refresh(self) -> None:
        if self._refresh_in_flight:
            return
        self._refresh_in_flight = True

        def worker() -> None:
            apps: list[RunningApp] | None = None
            apps_err: str | None = None
            perms: PermissionsStatus | None = None
            decorations: bool | None = None
            sole_wm: bool | None = None

            try:
                apps = self._client.list_running_apps()
            except BridgeError as exc:
                apps_err = str(exc)

            try:
                perms = self._client.get_permissions_status()
            except BridgeError:
                perms = None

            try:
                decorations = self._client.get_macos_decorations()
            except BridgeError:
                decorations = None

            try:
                sole_wm = self._client.get_sole_wm_mode()
            except BridgeError:
                sole_wm = None

            self._glib.idle_add(
                self._apply_refresh_result,
                apps,
                apps_err,
                perms,
                decorations,
                sole_wm,
            )

        threading.Thread(target=worker, daemon=True).start()

    def _apply_refresh_result(
        self,
        apps: list[RunningApp] | None,
        apps_err: str | None,
        perms: PermissionsStatus | None,
        decorations: bool | None,
        sole_wm: bool | None,
    ) -> bool:
        self._refresh_in_flight = False
        if apps is not None:
            self._apps_error = None
            self._cpu_tracker.update(apps, time.monotonic())
            self._apps = sort_apps(apps, self._sort, {a.pid: self._cpu_tracker.cpu_percent(a.pid) for a in apps})
            self._rebuild_apps_rows()
        elif apps_err is not None:
            self._apps_error = apps_err
            if not self._apps:
                self._rebuild_apps_rows()

        if perms is not None:
            self._permissions = perms
            if self._restart_state == HelperRestartState.RESTARTING:
                self._restart_state = HelperRestartState.RECONNECTED
                self._update_restart_status_ui()
            self._update_permissions_ui()

        self._updating_switches = True
        try:
            if decorations is not None:
                self._decorations_switch.set_active(decorations)
                self._decorations_switch.set_state(decorations)
            if sole_wm is not None:
                self._sole_wm_box.set_visible(True)
                self._sole_wm_switch.set_active(sole_wm)
                self._sole_wm_switch.set_state(sole_wm)
        finally:
            self._updating_switches = False

        self._summary_label.set_text(format_header_summary(self._apps, self._i18n))
        self._update_footer()
        return False

    # ------------------------------------------------------- Apps Table UI

    def _on_sort_clicked(self, _btn: Any, col: SortColumn) -> None:
        self._sort.toggle(col)
        self._update_sort_indicators()
        cpu_map = {a.pid: self._cpu_tracker.cpu_percent(a.pid) for a in self._apps}
        self._apps = sort_apps(self._apps, self._sort, cpu_map)
        self._rebuild_apps_rows()

    def _update_sort_indicators(self) -> None:
        for col, icon in self._col_icons.items():
            if col == self._sort.column:
                icon.set_from_icon_name(
                    "pan-up-symbolic" if self._sort.direction == SortDirection.ASC else "pan-down-symbolic"
                )
                icon.set_visible(True)
            else:
                icon.set_visible(False)

    def _rebuild_apps_rows(self) -> None:
        Gtk = self._gtk
        Pango = self._pango

        child = self._apps_listbox.get_first_child()
        while child is not None:
            nxt = child.get_next_sibling()
            self._apps_listbox.remove(child)
            child = nxt

        if not self._apps:
            msg = (
                self._i18n.tr("manager.apps_rpc_unavailable")
                if self._apps_error and "UnknownMethod" in self._apps_error
                else (
                    self._i18n.tr("manager.bridge_disconnected")
                    if self._apps_error
                    else self._i18n.tr("manager.empty_state")
                )
            )
            empty_lbl = Gtk.Label(label=msg)
            empty_lbl.add_css_class("dim-label")
            empty_lbl.set_margin_top(24)
            empty_lbl.set_margin_bottom(24)
            empty_lbl.set_wrap(True)
            self._apps_listbox.append(empty_lbl)
            return

        for app in self._apps:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            row.add_css_class("wc-app-row")

            motion = Gtk.EventControllerMotion()
            motion.connect("enter", lambda _c, _x, _y, pid=app.pid: self._set_hovered_pid(pid))
            motion.connect("leave", lambda _c, pid=app.pid: self._clear_hovered_pid(pid))
            row.add_controller(motion)

            # Col 0: Icon + Name + Bundle ID
            app_col = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            app_col.set_size_request(220, -1)
            app_col.set_hexpand(True)

            icon_path = find_synced_app_icon(app.bundle_id)
            if icon_path is not None:
                icon = Gtk.Image.new_from_file(str(icon_path))
            else:
                icon = Gtk.Image.new_from_icon_name("application-x-executable-symbolic")
            icon.set_pixel_size(28)
            app_col.append(icon)

            name_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
            name_box.set_hexpand(True)
            title_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            name_lbl = Gtk.Label(label=app.name or app.bundle_id)
            name_lbl.add_css_class("heading")
            name_lbl.set_halign(Gtk.Align.START)
            name_lbl.set_ellipsize(Pango.EllipsizeMode.END)
            title_row.append(name_lbl)
            if app.is_protected:
                shield = Gtk.Image.new_from_icon_name("security-high-symbolic")
                shield.set_tooltip_text(protected_tooltip_text(self._i18n, app))
                title_row.append(shield)
            name_box.append(title_row)

            if app.bundle_id:
                bid_lbl = Gtk.Label(label=app.bundle_id)
                bid_lbl.add_css_class("caption")
                bid_lbl.add_css_class("dim-label")
                bid_lbl.set_halign(Gtk.Align.START)
                bid_lbl.set_ellipsize(Pango.EllipsizeMode.END)
                name_box.append(bid_lbl)
            app_col.append(name_box)
            row.append(app_col)

            # Col 1: PID
            pid_lbl = Gtk.Label(label=str(app.pid))
            pid_lbl.add_css_class("monospace")
            pid_lbl.add_css_class("numeric")
            pid_lbl.set_size_request(68, -1)
            pid_lbl.set_halign(Gtk.Align.START)
            row.append(pid_lbl)

            # Col 2: Windows
            win_lbl = Gtk.Label(label=format_window_badge(app.window_count, self._i18n, short=True))
            win_lbl.set_size_request(92, -1)
            win_lbl.set_halign(Gtk.Align.START)
            if app.window_count == 0:
                win_lbl.add_css_class("warning")
            else:
                win_lbl.add_css_class("success")
            row.append(win_lbl)

            # Col 3: Status / Mode
            status_lbl = Gtk.Label(label=self._i18n.tr(app.status_mode_key))
            status_lbl.set_size_request(94, -1)
            status_lbl.set_halign(Gtk.Align.START)
            if app.active:
                status_lbl.add_css_class("accent")
            elif app.window_count == 0:
                status_lbl.add_css_class("dim-label")
            row.append(status_lbl)

            # Col 4: Memory (RAM)
            ram_lbl = Gtk.Label(label=format_bytes_human(app.phys_footprint_bytes))
            ram_lbl.add_css_class("numeric")
            ram_lbl.set_size_request(84, -1)
            ram_lbl.set_halign(Gtk.Align.START)
            row.append(ram_lbl)

            # Col 5: Swap
            swap_lbl = Gtk.Label(label=format_bytes_human(app.compressed_swap_bytes))
            swap_lbl.add_css_class("numeric")
            swap_lbl.add_css_class("dim-label")
            swap_lbl.set_size_request(74, -1)
            swap_lbl.set_halign(Gtk.Align.START)
            row.append(swap_lbl)

            # Col 6: CPU %
            cpu_lbl = Gtk.Label(label=f"{self._cpu_tracker.cpu_percent(app.pid):.1f}%")
            cpu_lbl.add_css_class("numeric")
            cpu_lbl.set_size_request(66, -1)
            cpu_lbl.set_halign(Gtk.Align.START)
            row.append(cpu_lbl)

            # Col 7: Close Policy toggle button
            pol_btn = Gtk.Button(label=self._i18n.tr(app.close_policy.label_key()))
            pol_btn.add_css_class("flat")
            pol_btn.set_size_request(76, -1)
            pol_btn.set_valign(Gtk.Align.CENTER)
            pol_btn.set_sensitive(bool(app.bundle_id) and not app.is_protected)
            pol_btn.connect("clicked", self._on_cycle_policy_clicked, app)
            row.append(pol_btn)

            # Actions: Menu, Focus, Quit, Force Quit
            actions = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            actions.set_size_request(248, -1)
            actions.set_halign(Gtk.Align.END)
            actions.set_valign(Gtk.Align.CENTER)

            menu_btn = Gtk.Button(label=self._i18n.tr("manager.btn.menu"))
            menu_btn.connect("clicked", self._on_open_menu_clicked, app)
            actions.append(menu_btn)

            focus_btn = Gtk.Button(label=self._i18n.tr("manager.btn.focus"))
            focus_btn.connect("clicked", self._on_focus_clicked, app)
            actions.append(focus_btn)

            # Wrap Quit + Force Quit in a sensitive Box so hover tooltips still
            # appear on GTK4 when the buttons themselves are disabled for
            # protected Waycompose system apps.
            quit_wrap = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=4)
            quit_btn = Gtk.Button(label=self._i18n.tr("manager.btn.quit"))
            force_btn = Gtk.Button(label=self._i18n.tr("manager.btn.force_quit"))
            force_btn.add_css_class("destructive-action")

            if app.is_protected:
                quit_btn.set_sensitive(False)
                force_btn.set_sensitive(False)
                quit_wrap.set_tooltip_text(protected_tooltip_text(self._i18n, app))
            else:
                quit_btn.connect("clicked", self._on_quit_clicked, app, False)
                force_btn.connect("clicked", self._on_quit_clicked, app, True)

            quit_wrap.append(quit_btn)
            quit_wrap.append(force_btn)
            actions.append(quit_wrap)

            if app.is_protected and app.effective_can_restart:
                svc_id = app.effective_restart_service_id
                if svc_id:
                    restart_svc_btn = Gtk.Button(label=self._i18n.tr("manager.btn.restart"))
                    restart_svc_btn.connect("clicked", self._on_restart_service_clicked, svc_id)
                    actions.append(restart_svc_btn)

            row.append(actions)
            self._apps_listbox.append(row)

    def _set_hovered_pid(self, pid: int) -> None:
        self._hovered_pid = pid
        self._update_footer()

    def _clear_hovered_pid(self, pid: int) -> None:
        if self._hovered_pid == pid:
            self._hovered_pid = None
            self._update_footer()

    def _update_footer(self) -> None:
        if self._hovered_pid is not None:
            hovered = next((a for a in self._apps if a.pid == self._hovered_pid), None)
            if hovered is not None:
                l1, l2 = format_hover_stats(
                    hovered,
                    self._cpu_tracker.cpu_percent(hovered.pid),
                    self._i18n,
                )
                self._footer_line1.set_text(l1)
                self._footer_line2.set_text(l2)
                return
        l1, l2 = format_footer_summary(self._apps, self._i18n)
        self._footer_line1.set_text(l1)
        self._footer_line2.set_text(l2)

    # ---------------------------------------------------- Permissions UI

    def _update_permissions_ui(self) -> None:
        missing = self._permissions.missing_permissions()
        missing_count = len(missing)

        if self._use_adw:
            self._perms_stack_page.set_badge_number(missing_count)
            self._perms_stack_page.set_needs_attention(missing_count > 0)
        else:
            base = self._i18n.tr("manager.tab.permissions")
            self._perms_stack_page.set_title(f"{base} ({missing_count})" if missing_count > 0 else base)

        self._checklist_summary_box.remove_css_class("success")
        self._checklist_summary_box.remove_css_class("warning")
        self._perms_banner.remove_css_class("success")
        self._perms_banner.remove_css_class("warning")
        self._perms_banner.set_visible(True)

        if missing_count == 0:
            self._checklist_summary_box.add_css_class("success")
            self._checklist_summary_icon.set_from_icon_name("emblem-ok-symbolic")
            self._checklist_summary_lbl.set_text(self._i18n.tr("perm.all_granted"))

            self._perms_banner.add_css_class("success")
            self._perms_banner_icon.set_from_icon_name("emblem-ok-symbolic")
            self._perms_banner_label.set_text(self._i18n.tr("perm.all_granted"))
            self._perms_banner_btn.set_visible(False)
        else:
            count_text = self._i18n.tr_fmt("perm.checklist_missing_count", {"count": missing_count})
            self._checklist_summary_box.add_css_class("warning")
            self._checklist_summary_icon.set_from_icon_name("dialog-warning-symbolic")
            self._checklist_summary_lbl.set_text(count_text)

            self._perms_banner.add_css_class("warning")
            self._perms_banner_icon.set_from_icon_name("dialog-warning-symbolic")
            self._perms_banner_label.set_text(
                f"{self._i18n.tr('perm.missing_header')} ({count_text})"
            )
            self._perms_banner_btn.set_visible(True)

        for perm in CHECKLIST_PERMISSIONS:
            state = self._permissions.state_for(perm)
            box = self._perm_badge_boxes[perm]
            icon = self._perm_badge_icons[perm]
            lbl = self._perm_badge_labels[perm]
            box.remove_css_class("success")
            box.remove_css_class("warning")
            if state.is_granted:
                box.add_css_class("success")
                icon.set_from_icon_name("emblem-ok-symbolic")
            else:
                box.add_css_class("warning")
                icon.set_from_icon_name("dialog-warning-symbolic")
            lbl.set_text(permission_badge_text(state, self._i18n))

    def _update_restart_status_ui(self) -> None:
        if self._restart_state == HelperRestartState.RESTARTING:
            self._restart_btn.set_sensitive(False)
            self._restart_spinner.set_visible(True)
            self._restart_spinner.start()
            self._restart_status_lbl.set_text(self._i18n.tr("perm.restarting_status"))
        elif self._restart_state == HelperRestartState.RECONNECTED:
            self._restart_btn.set_sensitive(True)
            self._restart_spinner.stop()
            self._restart_spinner.set_visible(False)
            self._restart_status_lbl.set_text(self._i18n.tr("perm.restarted_status"))
        elif self._restart_state == HelperRestartState.FAILED:
            self._restart_btn.set_sensitive(True)
            self._restart_spinner.stop()
            self._restart_spinner.set_visible(False)
            msg = self._i18n.tr("perm.restart_failed_status")
            if self._restart_error:
                msg = f"{msg}: {self._restart_error}"
            self._restart_status_lbl.set_text(msg)
        else:
            self._restart_btn.set_sensitive(True)
            self._restart_spinner.stop()
            self._restart_spinner.set_visible(False)
            self._restart_status_lbl.set_text("")

    # ------------------------------------------------------------ Actions

    def _trigger_initial_open_setting(self, perm: str) -> bool:
        self._on_open_perm_settings(None, perm)
        return False

    def _on_decorations_switch(self, _switch: Any, state: bool) -> bool:
        if self._updating_switches:
            return False

        def worker() -> None:
            try:
                effective = self._client.set_macos_decorations(state)
            except BridgeError:
                effective = not state
            self._glib.idle_add(self._set_switch_state, self._decorations_switch, effective)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def _on_sole_wm_switch(self, _switch: Any, state: bool) -> bool:
        if self._updating_switches:
            return False

        def worker() -> None:
            try:
                effective = self._client.set_sole_wm_mode(state)
            except BridgeError:
                effective = not state
            self._glib.idle_add(self._set_switch_state, self._sole_wm_switch, effective)

        threading.Thread(target=worker, daemon=True).start()
        return True

    def _set_switch_state(self, switch: Any, value: bool) -> bool:
        self._updating_switches = True
        try:
            switch.set_state(value)
            switch.set_active(value)
        finally:
            self._updating_switches = False
        return False

    def _on_focus_clicked(self, _btn: Any, app: RunningApp) -> None:
        threading.Thread(target=self._safe_call, args=(self._client.focus_app, app), daemon=True).start()

    def _on_cycle_policy_clicked(self, _btn: Any, app: RunningApp) -> None:
        def worker() -> None:
            try:
                self._client.cycle_close_policy(app.bundle_id)
            except BridgeError:
                pass
            self._glib.idle_add(self._trigger_refresh)

        threading.Thread(target=worker, daemon=True).start()

    def _on_quit_clicked(self, _btn: Any, app: RunningApp, force: bool) -> None:
        def worker() -> None:
            try:
                self._client.quit_app(app, force=force)
            except BridgeError:
                pass
            self._glib.idle_add(self._trigger_refresh)

        threading.Thread(target=worker, daemon=True).start()

    def _on_restart_service_clicked(self, _btn: Any, service_id: str) -> None:
        title = self._i18n.tr_fmt("manager.service_restart_confirm_title", {"service": service_id})
        body = self._i18n.tr_fmt("manager.service_restart_confirm_body", {"service": service_id})
        cancel_lbl = self._i18n.tr("perm.btn.cancel")
        confirm_lbl = self._i18n.tr("perm.btn.confirm_restart")

        if self._use_adw:
            dialog = self._adw.AlertDialog.new(title, body)
            dialog.add_response("cancel", cancel_lbl)
            dialog.add_response("restart", confirm_lbl)
            dialog.set_response_appearance("restart", self._adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response("cancel")
            dialog.set_close_response("cancel")
            dialog.connect("response", self._on_adw_restart_service_response, service_id)
            dialog.present(self._win)
        else:
            dialog = self._gtk.AlertDialog()
            dialog.set_message(title)
            dialog.set_detail(body)
            dialog.set_buttons([cancel_lbl, confirm_lbl])
            dialog.set_cancel_button(0)
            dialog.set_default_button(0)
            dialog.choose(
                self._win,
                None,
                lambda dlg, res, sid=service_id: self._on_gtk_restart_service_response(dlg, res, sid),
            )

    def _on_adw_restart_service_response(self, _dlg: Any, response: str, service_id: str) -> None:
        if response == "restart":
            self._perform_service_restart(service_id)

    def _on_gtk_restart_service_response(self, dialog: Any, result: Any, service_id: str) -> None:
        try:
            idx = dialog.choose_finish(result)
        except Exception:
            return
        if idx == 1:
            self._perform_service_restart(service_id)

    def _perform_service_restart(self, service_id: str) -> None:
        if service_id == "WaycomposeHardwareHelper":
            self._restart_state = HelperRestartState.RESTARTING
            self._restart_error = ""
            self._update_restart_status_ui()

        def worker() -> None:
            try:
                self._client.restart_service(service_id)
            except BridgeError as exc:
                if service_id == "WaycomposeHardwareHelper":
                    self._glib.idle_add(self._on_restart_failed, str(exc))
                return
            self._glib.idle_add(self._trigger_refresh)

        threading.Thread(target=worker, daemon=True).start()

    def _on_open_menu_clicked(self, _btn: Any, app: RunningApp) -> None:
        def worker() -> None:
            try:
                nodes = self._client.get_app_menu(app.pid)
            except BridgeError:
                nodes = []
            self._glib.idle_add(self._show_app_menu_dialog, app, nodes)

        threading.Thread(target=worker, daemon=True).start()

    def _show_app_menu_dialog(self, app: RunningApp, menus: list[MenuNode]) -> bool:
        Gtk = self._gtk
        dlg = Gtk.Window(
            transient_for=self._win,
            modal=True,
            title=self._i18n.tr_fmt("manager.menu_bar_title", {"app": app.name}),
        )
        dlg.set_default_size(460, 420)

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        root.set_margin_top(12)
        root.set_margin_bottom(12)
        root.set_margin_start(12)
        root.set_margin_end(12)

        if not menus:
            lbl = Gtk.Label(label=self._i18n.tr("manager.no_menu_items"))
            lbl.add_css_class("dim-label")
            root.append(lbl)
        else:
            notebook = Gtk.Notebook()
            notebook.set_scrollable(True)
            notebook.set_vexpand(True)
            for top_menu in menus:
                scroller = Gtk.ScrolledWindow()
                scroller.set_vexpand(True)
                listbox = Gtk.ListBox()
                listbox.set_selection_mode(Gtk.SelectionMode.NONE)
                self._populate_menu_items(listbox, app.pid, top_menu.children, dlg, depth=0)
                scroller.set_child(listbox)
                notebook.append_page(scroller, Gtk.Label(label=top_menu.label or "Menu"))
            root.append(notebook)

        dlg.set_child(root)
        dlg.present()
        return False

    def _populate_menu_items(
        self,
        listbox: Any,
        pid: int,
        items: tuple[MenuNode, ...],
        dlg: Any,
        *,
        depth: int,
    ) -> None:
        Gtk = self._gtk
        for item in items:
            if item.is_separator:
                listbox.append(Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL))
                continue
            if item.children:
                hdr = Gtk.Label(label=("  " * depth) + item.label)
                hdr.add_css_class("heading")
                hdr.set_halign(Gtk.Align.START)
                hdr.set_margin_top(6)
                hdr.set_margin_start(8)
                listbox.append(hdr)
                self._populate_menu_items(listbox, pid, item.children, dlg, depth=depth + 1)
                continue
            row_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            prefix = "✓ " if item.checked else ""
            lbl = Gtk.Label(label=("  " * depth) + prefix + item.label)
            lbl.set_halign(Gtk.Align.START)
            lbl.set_hexpand(True)
            row_box.append(lbl)
            if item.shortcut:
                sc = Gtk.Label(label=item.shortcut)
                sc.add_css_class("dim-label")
                sc.add_css_class("caption")
                row_box.append(sc)
            btn = Gtk.Button()
            btn.add_css_class("flat")
            btn.set_child(row_box)
            btn.set_sensitive(item.enabled)
            btn.connect("clicked", self._on_press_menu_item, pid, item.path, dlg)
            listbox.append(btn)

    def _on_press_menu_item(self, _btn: Any, pid: int, path: tuple[int, ...], dlg: Any) -> None:
        dlg.close()
        threading.Thread(
            target=self._safe_call,
            args=(self._client.press_menu_item, pid, path),
            daemon=True,
        ).start()

    def _on_open_perm_settings(self, _btn: Any, permission: str) -> None:
        threading.Thread(
            target=self._safe_call,
            args=(self._client.open_permission_settings, permission),
            daemon=True,
        ).start()

    def _on_restart_helper_clicked(self, _btn: Any) -> None:
        title = self._i18n.tr("perm.restart_confirm_title")
        body = self._i18n.tr("perm.restart_confirm_msg")
        cancel_lbl = self._i18n.tr("perm.btn.cancel")
        confirm_lbl = self._i18n.tr("perm.btn.confirm_restart")

        if self._use_adw:
            dialog = self._adw.AlertDialog.new(title, body)
            dialog.add_response("cancel", cancel_lbl)
            dialog.add_response("restart", confirm_lbl)
            dialog.set_response_appearance("restart", self._adw.ResponseAppearance.DESTRUCTIVE)
            dialog.set_default_response("cancel")
            dialog.set_close_response("cancel")
            dialog.connect("response", self._on_adw_restart_response)
            dialog.present(self._win)
        else:
            dialog = self._gtk.AlertDialog()
            dialog.set_message(title)
            dialog.set_detail(body)
            dialog.set_buttons([cancel_lbl, confirm_lbl])
            dialog.set_cancel_button(0)
            dialog.set_default_button(0)
            dialog.choose(self._win, None, self._on_gtk_restart_response)

    def _on_adw_restart_response(self, _dlg: Any, response: str) -> None:
        if response == "restart":
            self._perform_helper_restart()

    def _on_gtk_restart_response(self, dialog: Any, result: Any) -> None:
        try:
            idx = dialog.choose_finish(result)
        except Exception:
            return
        if idx == 1:
            self._perform_helper_restart()

    def _perform_helper_restart(self) -> None:
        self._restart_state = HelperRestartState.RESTARTING
        self._restart_error = ""
        self._update_restart_status_ui()

        def worker() -> None:
            try:
                self._client.restart_hardware_helper()
            except BridgeError as exc:
                self._glib.idle_add(self._on_restart_failed, str(exc))
                return
            self._glib.idle_add(self._trigger_refresh)

        threading.Thread(target=worker, daemon=True).start()

    def _on_restart_failed(self, detail: str) -> bool:
        self._restart_state = HelperRestartState.FAILED
        self._restart_error = detail
        self._update_restart_status_ui()
        return False

    @staticmethod
    def _safe_call(fn: Any, *args: Any) -> None:
        try:
            fn(*args)
        except BridgeError:
            pass
