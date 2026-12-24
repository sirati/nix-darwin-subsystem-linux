"""Native Qt6 (PySide6 / PyQt6) UI frontend for Waycompose macOS Hardware Settings.

Designed for KDE Plasma (Breeze style + real KWin SSD titlebar via
`zxdg_decoration_manager_v1`) and COSMIC SSD (`--backend qt6`).
Zero custom bitmap drawing and zero hardcoded light/dark colors.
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
    escape_qt_mnemonic,
    percent_to_unit,
    unit_to_percent,
)
from dbus_client import HardwareClient, HardwareClientError, QtDbusTransport


def _import_qt6() -> tuple[Any, Any, Any, Any]:
    try:
        from PySide6 import QtCore, QtDBus, QtGui, QtWidgets

        return QtCore, QtGui, QtWidgets, QtDBus
    except ImportError:
        from PyQt6 import QtCore, QtDBus, QtGui, QtWidgets

        return QtCore, QtGui, QtWidgets, QtDBus


def probe_qt6_availability() -> bool:
    try:
        _import_qt6()
        return True
    except Exception:
        return False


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


def run_qt_app(
    config: AppConfig,
    i18n: I18n,
    desktop: DesktopEnv,
) -> int:
    if os.environ.get("WAYLAND_DISPLAY") and "QT_QPA_PLATFORM" not in os.environ:
        os.environ["QT_QPA_PLATFORM"] = "wayland"

    QtCore, QtGui, QtWidgets, QtDBus = _import_qt6()

    app = QtWidgets.QApplication([])
    app.setApplicationName(i18n.tr("hw.title"))
    app.setDesktopFileName(APP_ID)
    if i18n.is_rtl:
        app.setLayoutDirection(QtCore.Qt.LayoutDirection.RightToLeft)

    transport = QtDbusTransport(QtDBus)
    client = HardwareClient(transport)

    Signal = getattr(QtCore, "Signal", None) or getattr(QtCore, "pyqtSignal")

    class _Invoker(QtCore.QObject):
        snapshot_ready = Signal(object, object, object, object)
        status_ready = Signal(str)

    invoker = _Invoker()

    class HardwareSettingsQtWindow(QtWidgets.QMainWindow):  # type: ignore[misc,valid-type]
        def __init__(self) -> None:
            super().__init__()
            self._syncing = False
            self._caps = HardwareCapabilities()

            self.setWindowTitle(i18n.tr("hw.title"))
            self.setWindowIcon(QtGui.QIcon.fromTheme("preferences-desktop-display"))
            self.resize(DEFAULT_WIDTH, DEFAULT_HEIGHT)
            self.setMinimumSize(500, 440)

            central = QtWidgets.QWidget(self)
            root = QtWidgets.QVBoxLayout(central)
            root.setContentsMargins(16, 14, 16, 14)
            root.setSpacing(12)

            # Header row
            hdr = QtWidgets.QHBoxLayout()
            title_lbl = QtWidgets.QLabel(i18n.tr("hw.title"))
            font = title_lbl.font()
            font.setPointSize(font.pointSize() + 3)
            font.setBold(True)
            title_lbl.setFont(font)
            hdr.addWidget(title_lbl, 1)

            refresh_btn = QtWidgets.QPushButton(
                QtGui.QIcon.fromTheme("view-refresh"),
                escape_qt_mnemonic(i18n.tr("hw.refresh")),
            )
            refresh_btn.clicked.connect(self._refresh_async)
            hdr.addWidget(refresh_btn)
            root.addLayout(hdr)

            # Display Hardware group
            disp_group = QtWidgets.QGroupBox(escape_qt_mnemonic(i18n.tr("hw.section.display")))
            disp_form = QtWidgets.QVBoxLayout(disp_group)
            disp_form.setSpacing(10)

            self._tt_check = QtWidgets.QCheckBox(escape_qt_mnemonic(i18n.tr("hw.true_tone.title")))
            self._tt_desc = QtWidgets.QLabel(i18n.tr("hw.true_tone.desc"))
            self._tt_desc.setWordWrap(True)
            self._tt_check.toggled.connect(self._on_true_tone_toggled)
            disp_form.addWidget(self._tt_check)
            disp_form.addWidget(self._tt_desc)

            self._ns_check = QtWidgets.QCheckBox(escape_qt_mnemonic(i18n.tr("hw.night_shift.title")))
            self._ns_desc = QtWidgets.QLabel(i18n.tr("hw.night_shift.desc"))
            self._ns_desc.setWordWrap(True)
            self._ns_check.toggled.connect(self._on_night_shift_toggled)
            disp_form.addWidget(self._ns_check)
            disp_form.addWidget(self._ns_desc)

            ns_row = QtWidgets.QHBoxLayout()
            ns_row.addWidget(QtWidgets.QLabel(i18n.tr("hw.night_shift.strength")))
            self._ns_slider = QtWidgets.QSlider(QtCore.Qt.Orientation.Horizontal)
            self._ns_slider.setRange(0, 100)
            self._ns_slider.setValue(50)
            self._ns_val = QtWidgets.QLabel("50%")
            self._ns_val.setMinimumWidth(40)
            self._ns_slider.valueChanged.connect(self._on_ns_slider_changed)
            ns_row.addWidget(self._ns_slider, 1)
            ns_row.addWidget(self._ns_val)
            disp_form.addLayout(ns_row)

            self._ab_check = QtWidgets.QCheckBox(
                escape_qt_mnemonic(i18n.tr("hw.auto_brightness.title"))
            )
            self._ab_desc = QtWidgets.QLabel(i18n.tr("hw.auto_brightness.desc"))
            self._ab_desc.setWordWrap(True)
            self._ab_check.toggled.connect(self._on_auto_brightness_toggled)
            disp_form.addWidget(self._ab_check)
            disp_form.addWidget(self._ab_desc)
            root.addWidget(disp_group)

            # Keyboard group
            kbd_group = QtWidgets.QGroupBox(escape_qt_mnemonic(i18n.tr("hw.section.keyboard")))
            kbd_layout = QtWidgets.QVBoxLayout(kbd_group)
            self._kbd_desc = QtWidgets.QLabel(i18n.tr("hw.kbd_backlight.desc"))
            self._kbd_desc.setWordWrap(True)
            kbd_row = QtWidgets.QHBoxLayout()
            kbd_row.addWidget(QtWidgets.QLabel(i18n.tr("hw.kbd_backlight.title")))
            self._kbd_slider = QtWidgets.QSlider(QtCore.Qt.Orientation.Horizontal)
            self._kbd_slider.setRange(0, 100)
            self._kbd_slider.setValue(0)
            self._kbd_val = QtWidgets.QLabel("0%")
            self._kbd_val.setMinimumWidth(40)
            self._kbd_slider.valueChanged.connect(self._on_kbd_slider_changed)
            kbd_row.addWidget(self._kbd_slider, 1)
            kbd_row.addWidget(self._kbd_val)
            kbd_layout.addLayout(kbd_row)
            kbd_layout.addWidget(self._kbd_desc)
            root.addWidget(kbd_group)

            # Session & Bridge group
            sess_group = QtWidgets.QGroupBox(escape_qt_mnemonic(i18n.tr("hw.section.session")))
            sess_layout = QtWidgets.QVBoxLayout(sess_group)
            scope_row = QtWidgets.QHBoxLayout()
            scope_row.addWidget(QtWidgets.QLabel(i18n.tr("hw.display_scope.title")), 1)
            self._scope_value = QtWidgets.QLabel(i18n.tr("hw.display_scope.session"))
            scope_row.addWidget(self._scope_value)
            sess_layout.addLayout(scope_row)
            self._scope_desc = QtWidgets.QLabel(i18n.tr("hw.display_scope.session_desc"))
            self._scope_desc.setWordWrap(True)
            sess_layout.addWidget(self._scope_desc)

            hp_row = QtWidgets.QHBoxLayout()
            hp_row.addWidget(QtWidgets.QLabel(i18n.tr("hw.host_power.title")), 1)
            self._host_power_value = QtWidgets.QLabel(i18n.tr("hw.host_power.unavailable"))
            hp_row.addWidget(self._host_power_value)
            sess_layout.addLayout(hp_row)
            self._host_power_desc = QtWidgets.QLabel(i18n.tr("hw.host_power.blocked_desc"))
            self._host_power_desc.setWordWrap(True)
            sess_layout.addWidget(self._host_power_desc)

            self._deco_check = QtWidgets.QCheckBox(
                escape_qt_mnemonic(i18n.tr("hw.extra_decorations.title"))
            )
            self._deco_check.toggled.connect(self._on_decorations_toggled)
            sess_layout.addWidget(self._deco_check)

            perm_row = QtWidgets.QHBoxLayout()
            perm_lbl = QtWidgets.QLabel(i18n.tr("hw.permissions.desc"))
            perm_lbl.setWordWrap(True)
            perm_btn = QtWidgets.QPushButton(
                QtGui.QIcon.fromTheme("security-high"),
                escape_qt_mnemonic(i18n.tr("hw.permissions.open")),
            )
            perm_btn.clicked.connect(_launch_permissions_checklist)
            perm_row.addWidget(perm_lbl, 1)
            perm_row.addWidget(perm_btn)
            sess_layout.addLayout(perm_row)
            root.addWidget(sess_group)

            root.addStretch(1)
            self._status_lbl = QtWidgets.QLabel(i18n.tr("hw.service_disconnected"))
            root.addWidget(self._status_lbl)

            self.setCentralWidget(central)

            self._ns_debounce = QtCore.QTimer(self)
            self._ns_debounce.setSingleShot(True)
            self._ns_debounce.setInterval(120)
            self._ns_debounce.timeout.connect(self._commit_night_shift)

            self._kbd_debounce = QtCore.QTimer(self)
            self._kbd_debounce.setSingleShot(True)
            self._kbd_debounce.setInterval(80)
            self._kbd_debounce.timeout.connect(self._commit_kbd_backlight)

            invoker.snapshot_ready.connect(self._apply_snapshot)
            invoker.status_ready.connect(self._status_lbl.setText)

            self._refresh_async()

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
                invoker.snapshot_ready.emit(caps, decos, host_power, err)

            threading.Thread(target=worker, daemon=True).start()

        def _apply_snapshot(
            self,
            caps: HardwareCapabilities | None,
            decos: bool | None,
            host_power: bool | None,
            err: str | None,
        ) -> None:
            self._syncing = True
            try:
                if caps is not None:
                    self._caps = caps
                    self._status_lbl.setText(i18n.tr("hw.status.ready"))
                else:
                    self._status_lbl.setText(err or i18n.tr("hw.service_disconnected"))

                c = self._caps
                self._tt_check.setEnabled(c.true_tone_supported)
                self._tt_check.setChecked(c.true_tone_enabled)
                self._tt_desc.setText(
                    i18n.tr("hw.true_tone.desc") if c.true_tone_supported else i18n.tr("hw.unavailable")
                )

                self._ns_check.setEnabled(c.night_shift_supported)
                self._ns_check.setChecked(c.night_shift_enabled)
                self._ns_slider.setEnabled(c.night_shift_supported)
                ns_pct = unit_to_percent(c.night_shift_strength)
                self._ns_slider.setValue(ns_pct)
                self._ns_val.setText(f"{ns_pct}%")
                self._ns_desc.setText(
                    i18n.tr("hw.night_shift.desc")
                    if c.night_shift_supported
                    else i18n.tr("hw.unavailable")
                )

                self._ab_check.setEnabled(c.auto_brightness_supported)
                self._ab_check.setChecked(c.auto_brightness_enabled)
                self._ab_desc.setText(
                    i18n.tr("hw.auto_brightness.desc")
                    if c.auto_brightness_supported
                    else i18n.tr("hw.unavailable")
                )

                self._kbd_slider.setEnabled(c.kbd_backlight_supported)
                kbd_pct = unit_to_percent(c.kbd_backlight_level)
                self._kbd_slider.setValue(kbd_pct)
                self._kbd_val.setText(f"{kbd_pct}%")
                self._kbd_desc.setText(
                    i18n.tr("hw.kbd_backlight.desc")
                    if c.kbd_backlight_supported
                    else i18n.tr("hw.unavailable")
                )

                if c.display_config_scope == DisplayConfigScope.PERMANENT:
                    self._scope_value.setText(i18n.tr("hw.display_scope.permanent"))
                    self._scope_desc.setText(i18n.tr("hw.display_scope.permanent_desc"))
                else:
                    self._scope_value.setText(i18n.tr("hw.display_scope.session"))
                    self._scope_desc.setText(i18n.tr("hw.display_scope.session_desc"))

                if host_power is True:
                    self._host_power_value.setText(i18n.tr("hw.host_power.allowed"))
                    self._host_power_desc.setText(i18n.tr("hw.host_power.allowed_desc"))
                elif host_power is False:
                    self._host_power_value.setText(i18n.tr("hw.host_power.blocked"))
                    self._host_power_desc.setText(i18n.tr("hw.host_power.blocked_desc"))
                else:
                    self._host_power_value.setText(i18n.tr("hw.host_power.unavailable"))
                    self._host_power_desc.setText(i18n.tr("hw.host_power.blocked_desc"))

                self._deco_check.setEnabled(decos is not None)
                if decos is not None:
                    self._deco_check.setChecked(decos)
            finally:
                self._syncing = False

        def _run_mutation(self, fn: Any) -> None:
            def worker() -> None:
                try:
                    fn()
                    msg = i18n.tr("hw.status.updated")
                except HardwareClientError as exc:
                    msg = str(exc)
                invoker.status_ready.emit(msg)

            threading.Thread(target=worker, daemon=True).start()

        def _on_true_tone_toggled(self, checked: bool) -> None:
            if not self._syncing:
                self._run_mutation(lambda: client.set_true_tone(checked))

        def _on_night_shift_toggled(self, checked: bool) -> None:
            if not self._syncing:
                strength = percent_to_unit(self._ns_slider.value())
                self._run_mutation(lambda: client.set_night_shift(checked, strength))

        def _on_ns_slider_changed(self, value: int) -> None:
            self._ns_val.setText(f"{value}%")
            if not self._syncing:
                self._ns_debounce.start()

        def _commit_night_shift(self) -> None:
            enabled = self._ns_check.isChecked()
            strength = percent_to_unit(self._ns_slider.value())
            self._run_mutation(lambda: client.set_night_shift(enabled, strength))

        def _on_auto_brightness_toggled(self, checked: bool) -> None:
            if not self._syncing:
                self._run_mutation(lambda: client.set_auto_brightness(checked))

        def _on_kbd_slider_changed(self, value: int) -> None:
            self._kbd_val.setText(f"{value}%")
            if not self._syncing:
                self._kbd_debounce.start()

        def _commit_kbd_backlight(self) -> None:
            level = percent_to_unit(self._kbd_slider.value())
            self._run_mutation(lambda: client.set_keyboard_backlight(level))

        def _on_decorations_toggled(self, checked: bool) -> None:
            if not self._syncing:
                self._run_mutation(lambda: client.set_macos_decorations(checked))

    win = HardwareSettingsQtWindow()
    win.show()
    return int(app.exec())
