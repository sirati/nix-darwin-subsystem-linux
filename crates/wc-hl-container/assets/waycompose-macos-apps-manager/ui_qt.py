"""Native Qt6 (PySide6 / PyQt6) UI frontend for KDE Plasma and COSMIC SSD.

Uses real Qt6 widgets (`QMainWindow`, `QTabWidget`, `QTableWidget`, `QHeaderView`,
`QCheckBox`, `QPushButton`, `QMessageBox`, `QMenu`, `QIcon.fromTheme`) with
native Wayland `zxdg_decoration_manager_v1` server-side window decorations:
- On KDE Plasma (KWin): native Breeze titlebar, Breeze style, Breeze light/dark
  palette, and Breeze icon theme.
- On COSMIC (`cosmic-comp` when `--backend qt6` is selected): native COSMIC SSD
  window titlebar and accent border.
- Zero custom bitmap rendering and zero hardcoded light/dark colors.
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
from dbus_client import BridgeClient, BridgeError, QtDbusTransport


def _import_qt6() -> tuple[Any, Any, Any, Any]:
    """Import `(QtCore, QtGui, QtWidgets, QtDBus)` from PySide6 or PyQt6."""
    try:
        from PySide6 import QtCore, QtDBus, QtGui, QtWidgets

        return QtCore, QtGui, QtWidgets, QtDBus
    except ImportError:
        from PyQt6 import QtCore, QtDBus, QtGui, QtWidgets

        return QtCore, QtGui, QtWidgets, QtDBus


def probe_qt6_availability() -> bool:
    """Return True if PySide6 or PyQt6 with QtDBus is importable."""
    try:
        _import_qt6()
        return True
    except Exception:
        return False


def run_qt_app(
    config: AppConfig,
    i18n: I18n,
    desktop: DesktopEnv,
) -> int:
    """Launch the native Qt6 Wayland application."""
    if os.environ.get("WAYLAND_DISPLAY") and "QT_QPA_PLATFORM" not in os.environ:
        os.environ["QT_QPA_PLATFORM"] = "wayland"

    QtCore, QtGui, QtWidgets, QtDBus = _import_qt6()

    app = QtWidgets.QApplication([])
    app.setApplicationName(i18n.tr("manager.title"))
    app.setDesktopFileName(APP_ID)
    if i18n.is_rtl:
        app.setLayoutDirection(QtCore.Qt.LayoutDirection.RightToLeft)

    transport = QtDbusTransport(QtDBus)
    client = BridgeClient(
        transport,
        i18n=i18n,
        bridge_socket=config.bridge_socket,
        control_socket=config.control_socket,
    )

    Signal = getattr(QtCore, "Signal", None) or getattr(QtCore, "pyqtSignal")

    class _Invoker(QtCore.QObject):
        refresh_done = Signal(object, object, object, object, object)
        menu_loaded = Signal(object, object)
        restart_failed = Signal(str)
        trigger_refresh_req = Signal()

    invoker = _Invoker()

    class MacAppsManagerQtWindow(QtWidgets.QMainWindow):  # type: ignore[misc,valid-type]
        _TABLE_COLUMNS: tuple[SortColumn, ...] = (
            SortColumn.NAME,
            SortColumn.PID,
            SortColumn.WINDOWS,
            SortColumn.STATUS,
            SortColumn.RAM,
            SortColumn.SWAP,
            SortColumn.CPU,
            SortColumn.POLICY,
        )

        def __init__(self) -> None:
            super().__init__()
            self._sort = SortState(SortColumn.RAM, SortDirection.DESC)
            self._cpu_tracker = CpuTracker()
            self._apps: list[RunningApp] = []
            self._permissions = PermissionsStatus()
            self._hovered_pid: int | None = None
            self._restart_state = HelperRestartState.IDLE
            self._restart_error = ""
            self._refresh_in_flight = False
            self._updating_switches = False
            self._apps_error: str | None = None
            self._perm_badge_labels: dict[str, Any] = {}
            self._perm_badge_icons: dict[str, Any] = {}

            self.setWindowTitle(i18n.tr("manager.title"))
            self.setWindowIcon(QtGui.QIcon.fromTheme("utilities-system-monitor"))
            self.resize(max(DEFAULT_WIDTH, 1080), DEFAULT_HEIGHT)
            self.setMinimumSize(780, 420)

            self._tabs = QtWidgets.QTabWidget(self)
            self._tabs.addTab(
                self._build_apps_tab(),
                QtGui.QIcon.fromTheme("utilities-system-monitor"),
                i18n.tr("manager.tab.apps"),
            )
            self._tabs.addTab(
                self._build_permissions_tab(),
                QtGui.QIcon.fromTheme("security-high"),
                i18n.tr("manager.tab.permissions"),
            )
            self._tabs.setCurrentIndex(1 if config.initial_tab == ManagerTab.PERMISSIONS else 0)
            self.setCentralWidget(self._tabs)

            self._timer = QtCore.QTimer(self)
            self._timer.setInterval(config.poll_interval_ms)
            self._timer.timeout.connect(self._trigger_refresh)

            invoker.refresh_done.connect(self._apply_refresh_result)
            invoker.menu_loaded.connect(self._show_app_menu)
            invoker.restart_failed.connect(self._on_restart_failed)
            invoker.trigger_refresh_req.connect(self._trigger_refresh)

            if config.open_setting:
                QtCore.QTimer.singleShot(0, lambda p=config.open_setting: self._on_open_perm_settings(p))

        def showEvent(self, event: Any) -> None:
            super().showEvent(event)
            self._trigger_refresh()
            if not self._timer.isActive():
                self._timer.start()

        def hideEvent(self, event: Any) -> None:
            self._timer.stop()
            super().hideEvent(event)

        def _build_apps_tab(self) -> Any:
            page = QtWidgets.QWidget()
            layout = QtWidgets.QVBoxLayout(page)
            layout.setContentsMargins(10, 10, 10, 10)
            layout.setSpacing(8)

            # Summary row (auto-refreshes every 2s; no manual Refresh button)
            header_row = QtWidgets.QHBoxLayout()
            self._summary_label = QtWidgets.QLabel(format_header_summary([], i18n))
            font = self._summary_label.font()
            font.setBold(True)
            self._summary_label.setFont(font)
            header_row.addWidget(self._summary_label, 1)

            auto_lbl = QtWidgets.QLabel(i18n.tr("manager.auto_refresh"))
            auto_lbl.setEnabled(False)
            header_row.addWidget(auto_lbl)
            layout.addLayout(header_row)

            # Native toggles row
            toggles_row = QtWidgets.QHBoxLayout()
            self._decorations_cb = QtWidgets.QCheckBox(i18n.tr("manager.extra_window_frame_label"))
            self._decorations_cb.toggled.connect(self._on_decorations_toggled)
            toggles_row.addWidget(self._decorations_cb)

            self._sole_wm_cb = QtWidgets.QCheckBox(i18n.tr("manager.full_shell_mode_label"))
            self._sole_wm_cb.toggled.connect(self._on_sole_wm_toggled)
            self._sole_wm_cb.setVisible(False)
            toggles_row.addWidget(self._sole_wm_cb)
            toggles_row.addStretch(1)
            layout.addLayout(toggles_row)

            # Compact permissions status banner
            self._perms_banner = QtWidgets.QFrame()
            self._perms_banner.setFrameShape(QtWidgets.QFrame.Shape.StyledPanel)
            banner_lay = QtWidgets.QHBoxLayout(self._perms_banner)
            banner_lay.setContentsMargins(8, 6, 8, 6)
            self._perms_banner_icon = QtWidgets.QLabel()
            self._perms_banner_lbl = QtWidgets.QLabel()
            self._perms_banner_btn = QtWidgets.QPushButton(i18n.tr("manager.tab.permissions"))
            self._perms_banner_btn.clicked.connect(lambda: self._tabs.setCurrentIndex(1))
            banner_lay.addWidget(self._perms_banner_icon)
            banner_lay.addWidget(self._perms_banner_lbl, 1)
            banner_lay.addWidget(self._perms_banner_btn)
            self._perms_banner.setVisible(False)
            layout.addWidget(self._perms_banner)

            # Sortable Task Manager table with native QHeaderView indicators
            headers = [i18n.tr(c.label_key()) for c in self._TABLE_COLUMNS] + [i18n.tr("manager.col.actions")]
            self._table = QtWidgets.QTableWidget(0, len(headers))
            self._table.setHorizontalHeaderLabels(headers)
            self._table.verticalHeader().setVisible(False)
            self._table.setSelectionBehavior(QtWidgets.QAbstractItemView.SelectionBehavior.SelectRows)
            self._table.setSelectionMode(QtWidgets.QAbstractItemView.SelectionMode.SingleSelection)
            self._table.setEditTriggers(QtWidgets.QAbstractItemView.EditTrigger.NoEditTriggers)
            self._table.setAlternatingRowColors(True)
            self._table.setMouseTracking(True)
            self._table.cellEntered.connect(self._on_cell_entered)
            self._table.currentCellChanged.connect(self._on_current_cell_changed)

            hdr = self._table.horizontalHeader()
            hdr.setSectionsClickable(True)
            hdr.setSortIndicatorShown(True)
            hdr.sectionClicked.connect(self._on_header_clicked)
            hdr.setMinimumSectionSize(44)
            hdr.setSectionResizeMode(0, QtWidgets.QHeaderView.ResizeMode.Interactive)
            self._table.setColumnWidth(0, 220)
            for idx in range(1, len(headers) - 1):
                hdr.setSectionResizeMode(idx, QtWidgets.QHeaderView.ResizeMode.ResizeToContents)
            hdr.setSectionResizeMode(len(headers) - 1, QtWidgets.QHeaderView.ResizeMode.Stretch)
            self._sync_sort_indicator()
            layout.addWidget(self._table, 1)

            # Live hover/selection stats footer
            self._footer_line1 = QtWidgets.QLabel()
            self._footer_line2 = QtWidgets.QLabel()
            self._footer_line2.setEnabled(False)
            layout.addWidget(self._footer_line1)
            layout.addWidget(self._footer_line2)
            self._update_footer()
            return page

        def _build_permissions_tab(self) -> Any:
            page = QtWidgets.QWidget()
            layout = QtWidgets.QVBoxLayout(page)
            layout.setContentsMargins(12, 12, 12, 12)
            layout.setSpacing(10)

            top = QtWidgets.QHBoxLayout()
            title = QtWidgets.QLabel(i18n.tr("perm.checklist_title"))
            font = title.font()
            font.setBold(True)
            font.setPointSize(font.pointSize() + 2)
            title.setFont(font)
            top.addWidget(title, 1)

            self._checklist_summary_lbl = QtWidgets.QLabel()
            top.addWidget(self._checklist_summary_lbl)
            layout.addLayout(top)

            scroll = QtWidgets.QScrollArea()
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
            container = QtWidgets.QWidget()
            rows_lay = QtWidgets.QVBoxLayout(container)
            rows_lay.setContentsMargins(0, 0, 0, 0)
            rows_lay.setSpacing(6)

            for perm in CHECKLIST_PERMISSIONS:
                frame = QtWidgets.QFrame()
                frame.setFrameShape(QtWidgets.QFrame.Shape.StyledPanel)
                row_lay = QtWidgets.QHBoxLayout(frame)
                row_lay.setContentsMargins(10, 8, 10, 8)

                icon_lbl = QtWidgets.QLabel()
                icon = QtGui.QIcon.fromTheme(
                    permission_symbolic_icon(perm),
                    QtGui.QIcon.fromTheme("dialog-information"),
                )
                icon_lbl.setPixmap(icon.pixmap(24, 24))
                row_lay.addWidget(icon_lbl)

                text_lay = QtWidgets.QVBoxLayout()
                name_lbl = QtWidgets.QLabel(permission_display_name(perm, i18n))
                nf = name_lbl.font()
                nf.setBold(True)
                name_lbl.setFont(nf)
                desc_lbl = QtWidgets.QLabel(permission_description(perm, i18n))
                desc_lbl.setWordWrap(True)
                desc_lbl.setEnabled(False)
                text_lay.addWidget(name_lbl)
                text_lay.addWidget(desc_lbl)
                row_lay.addLayout(text_lay, 1)

                badge_icon = QtWidgets.QLabel()
                badge_lbl = QtWidgets.QLabel(i18n.tr("perm.badge.missing_clean"))
                row_lay.addWidget(badge_icon)
                row_lay.addWidget(badge_lbl)

                open_btn = QtWidgets.QPushButton(i18n.tr("perm.btn.open_macos_settings"))
                open_btn.clicked.connect(lambda _checked=False, p=perm: self._on_open_perm_settings(p))
                row_lay.addWidget(open_btn)

                self._perm_badge_icons[perm] = badge_icon
                self._perm_badge_labels[perm] = badge_lbl
                rows_lay.addWidget(frame)

            # Hardware Helper restart card
            helper_frame = QtWidgets.QFrame()
            helper_frame.setFrameShape(QtWidgets.QFrame.Shape.StyledPanel)
            helper_lay = QtWidgets.QHBoxLayout(helper_frame)
            helper_lay.setContentsMargins(10, 10, 10, 10)

            info_col = QtWidgets.QVBoxLayout()
            hint_lbl = QtWidgets.QLabel(i18n.tr("perm.restart_hint"))
            hint_lbl.setWordWrap(True)
            self._restart_status_lbl = QtWidgets.QLabel("")
            self._restart_status_lbl.setEnabled(False)
            info_col.addWidget(hint_lbl)
            info_col.addWidget(self._restart_status_lbl)
            helper_lay.addLayout(info_col, 1)

            self._restart_btn = QtWidgets.QPushButton(i18n.tr("perm.btn.restart_helper"))
            self._restart_btn.clicked.connect(self._on_restart_helper_clicked)
            helper_lay.addWidget(self._restart_btn)
            rows_lay.addWidget(helper_frame)
            rows_lay.addStretch(1)

            scroll.setWidget(container)
            layout.addWidget(scroll, 1)
            return page

        # ----------------------------------------------------- Refresh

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
                    apps = client.list_running_apps()
                except BridgeError as exc:
                    apps_err = str(exc)

                try:
                    perms = client.get_permissions_status()
                except BridgeError:
                    perms = None

                try:
                    decorations = client.get_macos_decorations()
                except BridgeError:
                    decorations = None

                try:
                    sole_wm = client.get_sole_wm_mode()
                except BridgeError:
                    sole_wm = None

                invoker.refresh_done.emit(apps, apps_err, perms, decorations, sole_wm)

            threading.Thread(target=worker, daemon=True).start()

        def _apply_refresh_result(
            self,
            apps: list[RunningApp] | None,
            apps_err: str | None,
            perms: PermissionsStatus | None,
            decorations: bool | None,
            sole_wm: bool | None,
        ) -> None:
            self._refresh_in_flight = False
            if apps is not None:
                self._apps_error = None
                self._cpu_tracker.update(apps, time.monotonic())
                cpu_map = {a.pid: self._cpu_tracker.cpu_percent(a.pid) for a in apps}
                self._apps = sort_apps(apps, self._sort, cpu_map)
                self._populate_table()
            elif apps_err is not None:
                self._apps_error = apps_err

            if perms is not None:
                self._permissions = perms
                if self._restart_state == HelperRestartState.RESTARTING:
                    self._restart_state = HelperRestartState.RECONNECTED
                    self._update_restart_status_ui()
                self._update_permissions_ui()

            self._updating_switches = True
            try:
                if decorations is not None:
                    self._decorations_cb.setChecked(decorations)
                if sole_wm is not None:
                    self._sole_wm_cb.setVisible(True)
                    self._sole_wm_cb.setChecked(sole_wm)
            finally:
                self._updating_switches = False

            self._summary_label.setText(format_header_summary(self._apps, i18n))
            self._update_footer()

        # ------------------------------------------------------- Table

        def _on_header_clicked(self, section: int) -> None:
            if section < 0 or section >= len(self._TABLE_COLUMNS):
                return
            self._sort.toggle(self._TABLE_COLUMNS[section])
            self._sync_sort_indicator()
            cpu_map = {a.pid: self._cpu_tracker.cpu_percent(a.pid) for a in self._apps}
            self._apps = sort_apps(self._apps, self._sort, cpu_map)
            self._populate_table()

        def _sync_sort_indicator(self) -> None:
            idx = self._TABLE_COLUMNS.index(self._sort.column)
            order = (
                QtCore.Qt.SortOrder.AscendingOrder
                if self._sort.direction == SortDirection.ASC
                else QtCore.Qt.SortOrder.DescendingOrder
            )
            self._table.horizontalHeader().setSortIndicator(idx, order)

        def _populate_table(self) -> None:
            self._table.setRowCount(len(self._apps))

            for row_idx, app in enumerate(self._apps):
                self._table.setRowHeight(row_idx, 38)

                name_item = QtWidgets.QTableWidgetItem(app.name or app.bundle_id)
                icon_path = find_synced_app_icon(app.bundle_id)
                if icon_path is not None:
                    name_item.setIcon(QtGui.QIcon(str(icon_path)))
                else:
                    name_item.setIcon(QtGui.QIcon.fromTheme("application-x-executable"))
                if app.bundle_id:
                    name_item.setToolTip(app.bundle_id)
                self._table.setItem(row_idx, 0, name_item)

                self._table.setItem(row_idx, 1, QtWidgets.QTableWidgetItem(str(app.pid)))
                self._table.setItem(
                    row_idx,
                    2,
                    QtWidgets.QTableWidgetItem(format_window_badge(app.window_count, i18n, short=True)),
                )
                self._table.setItem(row_idx, 3, QtWidgets.QTableWidgetItem(i18n.tr(app.status_mode_key)))
                self._table.setItem(
                    row_idx,
                    4,
                    QtWidgets.QTableWidgetItem(format_bytes_human(app.phys_footprint_bytes)),
                )
                self._table.setItem(
                    row_idx,
                    5,
                    QtWidgets.QTableWidgetItem(format_bytes_human(app.compressed_swap_bytes)),
                )
                self._table.setItem(
                    row_idx,
                    6,
                    QtWidgets.QTableWidgetItem(f"{self._cpu_tracker.cpu_percent(app.pid):.1f}%"),
                )

                pol_btn = QtWidgets.QPushButton(i18n.tr(app.close_policy.label_key()))
                pol_btn.setFlat(True)
                pol_btn.setEnabled(bool(app.bundle_id) and not app.is_protected)
                pol_btn.clicked.connect(lambda _c=False, a=app: self._on_cycle_policy(a))
                self._table.setCellWidget(row_idx, 7, pol_btn)

                actions_w = QtWidgets.QWidget()
                actions_lay = QtWidgets.QHBoxLayout(actions_w)
                actions_lay.setContentsMargins(4, 2, 4, 2)
                actions_lay.setSpacing(4)

                menu_btn = QtWidgets.QPushButton(i18n.tr("manager.btn.menu"))
                menu_btn.clicked.connect(lambda _c=False, a=app, b=menu_btn: self._on_open_menu(a, b))
                focus_btn = QtWidgets.QPushButton(i18n.tr("manager.btn.focus"))
                focus_btn.clicked.connect(lambda _c=False, a=app: self._on_focus(a))
                quit_btn = QtWidgets.QPushButton(i18n.tr("manager.btn.quit"))
                force_btn = QtWidgets.QPushButton(i18n.tr("manager.btn.force_quit"))

                if app.is_protected:
                    row_tooltip = protected_tooltip_text(i18n, app)
                    quit_btn.setEnabled(False)
                    force_btn.setEnabled(False)
                    quit_btn.setAttribute(QtCore.Qt.WidgetAttribute.WA_AlwaysShowToolTips, True)
                    force_btn.setAttribute(QtCore.Qt.WidgetAttribute.WA_AlwaysShowToolTips, True)
                    quit_btn.setToolTip(row_tooltip)
                    force_btn.setToolTip(row_tooltip)
                else:
                    quit_btn.clicked.connect(lambda _c=False, a=app: self._on_quit(a, False))
                    force_btn.clicked.connect(lambda _c=False, a=app: self._on_quit(a, True))

                actions_lay.addWidget(menu_btn)
                actions_lay.addWidget(focus_btn)
                actions_lay.addWidget(quit_btn)
                actions_lay.addWidget(force_btn)
                if app.is_protected and app.effective_can_restart:
                    svc_id = app.effective_restart_service_id
                    if svc_id:
                        restart_svc_btn = QtWidgets.QPushButton(i18n.tr("manager.btn.restart"))
                        restart_svc_btn.clicked.connect(
                            lambda _c=False, sid=svc_id: self._on_restart_service_clicked(sid)
                        )
                        actions_lay.addWidget(restart_svc_btn)
                self._table.setCellWidget(row_idx, 8, actions_w)

        def _on_cell_entered(self, row: int, _col: int) -> None:
            if 0 <= row < len(self._apps):
                self._hovered_pid = self._apps[row].pid
                self._update_footer()

        def _on_current_cell_changed(self, row: int, _c: int, _pr: int, _pc: int) -> None:
            if 0 <= row < len(self._apps):
                self._hovered_pid = self._apps[row].pid
                self._update_footer()

        def _update_footer(self) -> None:
            if self._hovered_pid is not None:
                hovered = next((a for a in self._apps if a.pid == self._hovered_pid), None)
                if hovered is not None:
                    l1, l2 = format_hover_stats(
                        hovered,
                        self._cpu_tracker.cpu_percent(hovered.pid),
                        i18n,
                    )
                    self._footer_line1.setText(l1)
                    self._footer_line2.setText(l2)
                    return
            l1, l2 = format_footer_summary(self._apps, i18n)
            self._footer_line1.setText(l1)
            self._footer_line2.setText(l2)

        # ------------------------------------------------- Permissions

        def _update_permissions_ui(self) -> None:
            missing = self._permissions.missing_permissions()
            missing_count = len(missing)
            base_tab = i18n.tr("manager.tab.permissions")
            self._tabs.setTabText(1, f"{base_tab} ({missing_count})" if missing_count > 0 else base_tab)

            ok_icon = QtGui.QIcon.fromTheme("emblem-ok-symbolic", QtGui.QIcon.fromTheme("dialog-ok"))
            warn_icon = QtGui.QIcon.fromTheme("dialog-warning-symbolic", QtGui.QIcon.fromTheme("dialog-warning"))

            self._perms_banner.setVisible(True)
            if missing_count == 0:
                self._checklist_summary_lbl.setText(i18n.tr("perm.all_granted"))
                self._perms_banner_icon.setPixmap(ok_icon.pixmap(16, 16))
                self._perms_banner_lbl.setText(i18n.tr("perm.all_granted"))
                self._perms_banner_btn.setVisible(False)
            else:
                count_text = i18n.tr_fmt("perm.checklist_missing_count", {"count": missing_count})
                self._checklist_summary_lbl.setText(count_text)
                self._perms_banner_icon.setPixmap(warn_icon.pixmap(16, 16))
                self._perms_banner_lbl.setText(f"{i18n.tr('perm.missing_header')} ({count_text})")
                self._perms_banner_btn.setVisible(True)

            for perm in CHECKLIST_PERMISSIONS:
                state = self._permissions.state_for(perm)
                self._perm_badge_icons[perm].setPixmap((ok_icon if state.is_granted else warn_icon).pixmap(16, 16))
                self._perm_badge_labels[perm].setText(permission_badge_text(state, i18n))

        def _update_restart_status_ui(self) -> None:
            if self._restart_state == HelperRestartState.RESTARTING:
                self._restart_btn.setEnabled(False)
                self._restart_status_lbl.setText(i18n.tr("perm.restarting_status"))
            elif self._restart_state == HelperRestartState.RECONNECTED:
                self._restart_btn.setEnabled(True)
                self._restart_status_lbl.setText(i18n.tr("perm.restarted_status"))
            elif self._restart_state == HelperRestartState.FAILED:
                self._restart_btn.setEnabled(True)
                msg = i18n.tr("perm.restart_failed_status")
                if self._restart_error:
                    msg = f"{msg}: {self._restart_error}"
                self._restart_status_lbl.setText(msg)
            else:
                self._restart_btn.setEnabled(True)
                self._restart_status_lbl.setText("")

        # ----------------------------------------------------- Actions

        def _on_decorations_toggled(self, checked: bool) -> None:
            if self._updating_switches:
                return
            threading.Thread(
                target=lambda: self._safe_call(client.set_macos_decorations, checked),
                daemon=True,
            ).start()

        def _on_sole_wm_toggled(self, checked: bool) -> None:
            if self._updating_switches:
                return
            threading.Thread(
                target=lambda: self._safe_call(client.set_sole_wm_mode, checked),
                daemon=True,
            ).start()

        def _on_focus(self, app_info: RunningApp) -> None:
            threading.Thread(target=lambda: self._safe_call(client.focus_app, app_info), daemon=True).start()

        def _on_cycle_policy(self, app_info: RunningApp) -> None:
            def worker() -> None:
                self._safe_call(client.cycle_close_policy, app_info.bundle_id)
                invoker.trigger_refresh_req.emit()

            threading.Thread(target=worker, daemon=True).start()

        def _on_quit(self, app_info: RunningApp, force: bool) -> None:
            def worker() -> None:
                try:
                    client.quit_app(app_info, force=force)
                except BridgeError:
                    pass
                invoker.trigger_refresh_req.emit()

            threading.Thread(target=worker, daemon=True).start()

        def _on_restart_service_clicked(self, service_id: str) -> None:
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Icon.Warning)
            box.setWindowTitle(
                i18n.tr_fmt("manager.service_restart_confirm_title", {"service": service_id})
            )
            box.setText(
                i18n.tr_fmt("manager.service_restart_confirm_body", {"service": service_id})
            )
            cancel_btn = box.addButton(
                i18n.tr("perm.btn.cancel"),
                QtWidgets.QMessageBox.ButtonRole.RejectRole,
            )
            confirm_btn = box.addButton(
                i18n.tr("perm.btn.confirm_restart"),
                QtWidgets.QMessageBox.ButtonRole.DestructiveRole,
            )
            box.setDefaultButton(cancel_btn)
            box.exec()
            if box.clickedButton() == confirm_btn:
                if service_id == "WaycomposeHardwareHelper":
                    self._restart_state = HelperRestartState.RESTARTING
                    self._restart_error = ""
                    self._update_restart_status_ui()

                def worker() -> None:
                    try:
                        client.restart_service(service_id)
                    except BridgeError as exc:
                        if service_id == "WaycomposeHardwareHelper":
                            invoker.restart_failed.emit(str(exc))
                        return
                    invoker.trigger_refresh_req.emit()

                threading.Thread(target=worker, daemon=True).start()

        def _on_open_menu(self, app_info: RunningApp, anchor: Any) -> None:
            self._menu_anchor = anchor

            def worker() -> None:
                try:
                    nodes = client.get_app_menu(app_info.pid)
                except BridgeError:
                    nodes = []
                invoker.menu_loaded.emit(app_info, nodes)

            threading.Thread(target=worker, daemon=True).start()

        def _show_app_menu(self, app_info: RunningApp, menus: list[MenuNode]) -> None:
            popup = QtWidgets.QMenu(self)
            if not menus:
                act = popup.addAction(i18n.tr("manager.no_menu_items"))
                act.setEnabled(False)
            else:
                for node in menus:
                    self._add_menu_node(popup, app_info.pid, node)
            anchor = getattr(self, "_menu_anchor", None)
            pos = anchor.mapToGlobal(QtCore.QPoint(0, anchor.height())) if anchor is not None else QtGui.QCursor.pos()
            popup.exec(pos)

        def _add_menu_node(self, qmenu: Any, pid: int, node: MenuNode) -> None:
            if node.is_separator:
                qmenu.addSeparator()
                return
            if node.children:
                sub = qmenu.addMenu(node.label)
                sub.setEnabled(node.enabled)
                for child in node.children:
                    self._add_menu_node(sub, pid, child)
                return
            label = f"{node.label}\t{node.shortcut}" if node.shortcut else node.label
            act = qmenu.addAction(label)
            act.setEnabled(node.enabled)
            if node.checked:
                act.setCheckable(True)
                act.setChecked(True)
            act.triggered.connect(
                lambda _c=False, p=pid, path=node.path: threading.Thread(
                    target=lambda: self._safe_call(client.press_menu_item, p, path),
                    daemon=True,
                ).start()
            )

        def _on_open_perm_settings(self, permission: str) -> None:
            threading.Thread(
                target=lambda: self._safe_call(client.open_permission_settings, permission),
                daemon=True,
            ).start()

        def _on_restart_helper_clicked(self) -> None:
            box = QtWidgets.QMessageBox(self)
            box.setIcon(QtWidgets.QMessageBox.Icon.Warning)
            box.setWindowTitle(i18n.tr("perm.restart_confirm_title"))
            box.setText(i18n.tr("perm.restart_confirm_msg"))
            cancel_btn = box.addButton(i18n.tr("perm.btn.cancel"), QtWidgets.QMessageBox.ButtonRole.RejectRole)
            confirm_btn = box.addButton(i18n.tr("perm.btn.confirm_restart"), QtWidgets.QMessageBox.ButtonRole.DestructiveRole)
            box.setDefaultButton(cancel_btn)
            box.exec()
            if box.clickedButton() == confirm_btn:
                self._restart_state = HelperRestartState.RESTARTING
                self._restart_error = ""
                self._update_restart_status_ui()

                def worker() -> None:
                    try:
                        client.restart_hardware_helper()
                    except BridgeError as exc:
                        invoker.restart_failed.emit(str(exc))
                        return
                    invoker.trigger_refresh_req.emit()

                threading.Thread(target=worker, daemon=True).start()

        def _on_restart_failed(self, detail: str) -> None:
            self._restart_state = HelperRestartState.FAILED
            self._restart_error = detail
            self._update_restart_status_ui()

        @staticmethod
        def _safe_call(fn: Any, *args: Any) -> None:
            try:
                fn(*args)
            except BridgeError:
                pass

    win = MacAppsManagerQtWindow()
    win.show()
    return int(app.exec())
