# Wiring Snippets for Native macOS Apps Manager

All application files live in `crates/wc-hl-container/assets/waycompose-macos-apps-manager/`:
- `waycompose-macos-apps-manager.py` (executable entry point)
- `core.py` (DE detection, 50-language i18n, sorting, Waycompose self-protection, CLI)
- `dbus_client.py` (D-Bus client for `org.waycompose.MacWindowBridge` + Unix IPC fallback)
- `ui_gtk.py` (native GTK4 / libadwaita UI for GNOME and COSMIC/GTK4)
- `ui_qt.py` (native Qt6 UI for KDE Plasma with real KWin Breeze SSD titlebars)

## 1. `nix/hyperlinux/gnome-container.nix` (GNOME: native Adwaita + GTK4)

```nix
# In `gnomePackages` (gtk4 + libadwaita + typelibs are already in gnomePackages/gnomeTypelibPath):
    (guestApps.python3.withPackages (ps: [ ps.pygobject3 ]))

# In `gnomeSysroot` install block:
    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    exec ${guestApps.python3.withPackages (ps: [ ps.pygobject3 ])}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-apps-manager"

# In `waycompose-macos-apps-manager.desktop`:
    Exec=/usr/bin/waycompose-macos-apps-manager
```

## 2. `nix/hyperlinux/desktop-container.nix` (KDE Plasma: native Qt6 + KWin Breeze SSD)

```nix
# In `plasmaDesktopPackages` (Qt6 + Breeze + plasma-integration + breeze-icons are already installed;
# adding pyqt6 gives real KWin Breeze server-side decorations via zxdg_decoration_manager_v1):
    (guestApps.python3.withPackages (ps: [ ps.pyqt6 ]))

# In `desktopSysroot` install block:
    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    exec ${guestApps.python3.withPackages (ps: [ ps.pyqt6 ])}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-apps-manager"

# In `waycompose-macos-apps-manager.desktop`:
    Exec=/usr/bin/waycompose-macos-apps-manager
```

(Optional GTK4 fallback on KDE: `guestApps.gtk4` + `guestApps.kdePackages.breeze-gtk` + `ps.pygobject3`.)

## 3. `nix/hyperlinux/cosmic-container.nix` (COSMIC: native GTK4 following COSMIC theme)

```nix
# In `cosmicPackages` (`guestApps.gtk4` is already referenced in `cosmicSchemaDirs`):
    guestApps.gtk4
    (guestApps.python3.withPackages (ps: [ ps.pygobject3 ]))

# In `cosmicTypelibPath` (add GTK4 typelibs alongside glib + gobject-introspection):
    "${guestApps.gtk4}/lib/girepository-1.0"
    "${guestApps.pango.out}/lib/girepository-1.0"
    "${guestApps.gdk-pixbuf}/lib/girepository-1.0"
    "${guestApps.graphene}/lib/girepository-1.0"
    "${guestApps.harfbuzz}/lib/girepository-1.0"

# In `cosmicSysroot` install block:
    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    exec ${guestApps.python3.withPackages (ps: [ ps.pygobject3 ])}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-apps-manager"

# In `waycompose-macos-apps-manager.desktop`:
    Exec=/usr/bin/waycompose-macos-apps-manager
```

## 4. `crates/wc-macos-window-bridge` (D-Bus RPCs + Native UI Launch)

Add these D-Bus method arms to `bridge.rs` (in `handle_dbus_ext_call` under `org.waycompose.MacWindowBridge`) and `INTROSPECT_XML` in `dbus_bridge.rs`:

```rust
"ListRunningApps" => {
    let apps = self.mac_backend.list_running_apps().unwrap_or_default();
    let json = encode_running_apps_json(&apps, self.lifecycle.policies());
    let mut w = DbusWriter::new_le(); w.put_string(&json);
    return Some(MenuDbusReply::Return { signature: Some("s"), body: w.into_bytes() });
}
"ActivateApp" => { let pid = r.get_i32()?; let _ = self.mac_backend.activate_app(pid); /* empty ok */ }
"ReopenApp" => { let bid = r.get_string()?; let _ = self.mac_backend.reopen_app(&bid); /* empty ok */ }
"CycleClosePolicy" => { let bid = r.get_string()?; let next = self.lifecycle.policies_mut().cycle(&bid)?; /* return next.as_str() */ }
"PressMenuItem" => { let pid = r.get_u32()?; let path = r.get_u32_array()?; let _ = self.mac_backend.press_menu_item(pid as i32, &path); /* empty ok */ }
"GetSoleWmMode" => { let mut w = DbusWriter::new_le(); w.put_bool(self.sole_wm_mode()); /* return b */ }
"SetSoleWmMode" => { let en = r.get_bool()?; let eff = self.set_sole_wm_mode(en); /* return b */ }
```

And in `show_apps_manager` / `open_permissions_checklist`, prefer launching the guest native UI (`/usr/bin/waycompose-macos-apps-manager` or `--tab permissions`) via the container guest-exec channel before falling back to the legacy `wl_shm` canvas.
