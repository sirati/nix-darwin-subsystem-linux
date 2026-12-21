#!/usr/bin/env python3
"""Standalone native Linux UI for the Waycompose macOS Apps Manager.

Automatically matches the active Linux desktop environment's native toolkit,
light/dark color scheme, icon theme, and window decorations:
- GNOME: GTK4 + libadwaita (`Adw.ApplicationWindow`, `Adw.HeaderBar`, `Adw.ViewSwitcher`).
- KDE Plasma: Qt6 (`QMainWindow` + Breeze style + real KWin SSD titlebar),
  falling back cleanly to plain GTK4 when Qt6 bindings are unavailable.
- COSMIC: plain GTK4 (follows COSMIC `gtk-4.0/gtk.css` + portal theme + Cosmic
  icons) or Qt6 (`--backend qt6` for cosmic-comp SSD titlebars).
"""

from __future__ import annotations

from pathlib import Path
import sys
from typing import Sequence

_SELF_DIR = Path(__file__).resolve().parent
if str(_SELF_DIR) not in sys.path:
    sys.path.insert(0, str(_SELF_DIR))

from core import (  # noqa: E402
    I18n,
    UiBackend,
    choose_ui_backend,
    detect_desktop_env,
    parse_cli_args,
)
from ui_gtk import probe_gtk_availability, run_gtk_app  # noqa: E402
from ui_qt import probe_qt6_availability, run_qt_app  # noqa: E402


def main(argv: Sequence[str] | None = None) -> int:
    config = parse_cli_args(argv)
    desktop = detect_desktop_env()
    i18n = I18n(locales_dir=config.locales_dir)

    has_gtk4, has_adwaita = probe_gtk_availability()
    has_qt6 = probe_qt6_availability()

    backend = choose_ui_backend(
        desktop,
        requested=config.backend,
        has_adwaita=has_adwaita,
        has_gtk4=has_gtk4,
        has_qt6=has_qt6,
    )

    if backend == UiBackend.QT6:
        return run_qt_app(config=config, i18n=i18n, desktop=desktop)
    return run_gtk_app(config=config, i18n=i18n, desktop=desktop, backend=backend)


if __name__ == "__main__":
    raise SystemExit(main())
