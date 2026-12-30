# Full ARM64 Linux System76 COSMIC 1.9.0 desktop container sysroot, product
# launchers (native Virtual DRM/KMS default + nested Wayland winit backend),
# real virtual-root system daemons + unmodified systemd --user + cosmic-session
# + cosmic-comp + PipeWire/WirePlumber + Xwayland, and bounded headless
# verification test for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS.
{ pkgs, guestApps, native, hl, hlContainerTools, gpuFixtureTools,
  kosmickrisp, compositor, sessionServices, guestIcd, guestMesa,
  guestMacosAppLaunch ? null }:
let
  lib = pkgs.lib;

  # Unmodified upstream System76 COSMIC 1.9.0 core desktop, application suite,
  # portals, audio, and system daemon packages (all cached in pinned aarch64-linux
  # guestApps; cosmic-initial-setup and cosmic-greeter are omitted so no
  # first-boot wizard or lockscreen greeter runs inside container sessions).
  cosmicPackages = [
    # Core COSMIC 1.9.0 desktop
    guestApps.cosmic-comp
    guestApps.cosmic-session
    guestApps.cosmic-panel
    guestApps.cosmic-applets
    guestApps.cosmic-app-library
    guestApps.cosmic-bg
    guestApps.cosmic-icons
    guestApps.cosmic-idle
    guestApps.cosmic-launcher
    guestApps.cosmic-notifications
    guestApps.cosmic-osd
    guestApps.cosmic-osk
    guestApps.cosmic-randr
    guestApps.cosmic-screenshot
    guestApps.cosmic-settings
    guestApps.cosmic-settings-daemon
    guestApps.cosmic-sound-theme
    guestApps.cosmic-wallpapers
    guestApps.cosmic-workspaces-epoch
    guestApps.xdg-desktop-portal-cosmic
    # COSMIC 1.9.0 applications
    guestApps.cosmic-files
    guestApps.cosmic-term
    guestApps.cosmic-edit
    guestApps.cosmic-player
    guestApps.cosmic-store
    guestApps.cosmic-monitor
    guestApps.cosmic-viewer
    guestApps.cosmic-reader
    guestApps.cosmic-ext-calculator
    guestApps.cosmic-ext-tweaks
    guestApps.cosmic-ext-ctl
    # Supporting desktop, audio, portal, icon, font, and GStreamer packages
    guestApps.pop-icon-theme
    guestApps.pop-launcher
    guestApps.xwayland
    guestApps.xrdb
    guestApps.adwaita-icon-theme
    guestApps.hicolor-icon-theme
    guestApps.sound-theme-freedesktop
    guestApps.shared-mime-info
    guestApps.desktop-file-utils
    guestApps.xdg-user-dirs
    guestApps.playerctl
    guestApps.alsa-utils
    guestApps.pulseaudio
    guestApps.pipewire
    guestApps.wireplumber
    guestApps.dbus
    guestApps.systemd
    guestApps.accountsservice
    guestApps.upower
    guestApps.polkit.out
    guestApps.polkit.bin
    guestApps.dconf
    guestApps.dconf.lib
    guestApps.gvfs
    guestApps.glib-networking
    guestApps.gsettings-desktop-schemas
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.gcr_4.bin
    guestApps.at-spi2-core
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-gtk
    guestApps.gtk4
    guestApps.python3
    guestApps.python3Packages.pygobject3
    guestApps.python3Packages.pycairo
    guestApps.xkeyboard_config
    pkgs.fira
    guestApps.open-sans
    guestApps.noto-fonts
    guestApps.noto-fonts-cjk-sans
    guestApps.dejavu_fonts
    guestApps.gst_all_1.gstreamer
    guestApps.gst_all_1.gstreamer.out
    guestApps.gst_all_1.gst-plugins-base
    guestApps.gst_all_1.gst-plugins-good
    guestApps.gst_all_1.gst-plugins-bad
    guestApps.gst_all_1.gst-plugins-ugly
    guestApps.gst_all_1.gst-libav
    guestApps.fprintd
    guestApps.socat
    guestApps.lswt
    guestApps.glib
    guestApps.gobject-introspection
    guestApps.gjs
  ];

  cosmicCliPackages = [
    guestApps.glibc
    guestApps.glibcLocales
    guestApps.ncurses
    guestApps.tzdata
    guestApps.coreutils
    guestApps.util-linux
    guestApps.bashInteractive
    guestApps.gnused
    guestApps.gnugrep
    guestApps.findutils
    guestApps.procps
    guestApps.which
    guestApps.curl
    guestApps.gnutar
    guestApps.gzip
    guestApps.xz
    guestApps.bzip2
    guestApps.zstd
    guestApps.zip
    guestApps.unzip
    guestApps.p7zip
    guestApps.libinput.bin
    guestApps.cacert
    guestApps.cacert.hashed
    guestApps.iana-etc
    guestApps.linux-pam
    guestApps.cups
    guestApps.brightnessctl
    guestApps.xdg-utils
    guestApps.fuse3
  ];

  upstreamPackages = cosmicPackages ++ cosmicCliPackages;

  cosmicCorePackages = upstreamPackages ++ [
    guestIcd
    guestMesa
  ] ++ lib.optionals (guestMacosAppLaunch != null) [
    guestMacosAppLaunch
  ];

  closure = pkgs.closureInfo { rootPaths = cosmicCorePackages; };

  upstreamRoots = pkgs.writeText "darwin-subsystem-linux-cosmic-upstream-roots" (
    lib.concatMapStringsSep "\n" (p: "${p}") upstreamPackages + "\n"
  );

  # Packages that ship systemd --user units (checked under lib/systemd/user and share/systemd/user).
  systemdUserUnitPackages = [
    guestApps.cosmic-session
    guestApps.cosmic-applets
    guestApps.cosmic-comp
    guestApps.cosmic-panel
    guestApps.cosmic-settings-daemon
    guestApps.cosmic-notifications
    guestApps.cosmic-osd
    guestApps.cosmic-bg
    guestApps.cosmic-idle
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-cosmic
    guestApps.xdg-desktop-portal-gtk
    guestApps.gtk4
    guestApps.pipewire
    guestApps.wireplumber
    guestApps.dconf
    guestApps.glib-networking
    guestApps.gvfs
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
    guestApps.xdg-user-dirs
  ];

  # Packages that ship session D-Bus activation services (unmodified upstream,
  # including full xdg-desktop-portal with Documents and full gvfs).
  dbusSessionServicePackages = [
    guestApps.cosmic-session
    guestApps.cosmic-applets
    guestApps.cosmic-comp
    guestApps.cosmic-panel
    guestApps.cosmic-settings-daemon
    guestApps.cosmic-notifications
    guestApps.cosmic-osd
    guestApps.cosmic-bg
    guestApps.cosmic-launcher
    guestApps.cosmic-app-library
    guestApps.cosmic-workspaces-epoch
    guestApps.cosmic-files
    guestApps.cosmic-term
    guestApps.cosmic-edit
    guestApps.cosmic-settings
    guestApps.cosmic-store
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-cosmic
    guestApps.xdg-desktop-portal-gtk
    guestApps.gvfs
    guestApps.gtk4
    guestApps.dconf
    guestApps.glib-networking
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
  ];

  # Packages that ship system D-Bus policies and polkit actions.
  dbusSystemServicePackages = [
    guestApps.systemd
    guestApps.accountsservice
    guestApps.upower
    guestApps.polkit.out
  ];

  # Exclude guestApps.systemd from <servicedir> because its system-services/*.service
  # files all use Exec=.../bin/false (systemd-only activation), which would cause
  # dbus-daemon (without --systemd-activation) to fork /bin/false and fail with exit 1
  # on calls to unowned names like org.freedesktop.home1. Its system.d policies and
  # polkit actions remain included via dbusSystemServicePackages.
  dbusSystemActivationPackages = lib.filter (p: p != guestApps.systemd) dbusSystemServicePackages;

  # Minimal compiled GSettings overrides for GTK apps running under COSMIC.
  cosmicGSettingsOverrides = pkgs.runCommand "waycompose-cosmic-gsettings-overrides" { preferLocalBuild = true; } ''
    data_dir="$out/share/gsettings-schemas/waycompose-cosmic-overrides"
    schema_dir="$data_dir/glib-2.0/schemas"
    mkdir -p "$schema_dir"
    for dir in \
      "${guestApps.gsettings-desktop-schemas}/share/gsettings-schemas/${guestApps.gsettings-desktop-schemas.name}/glib-2.0/schemas" \
      "${guestApps.gsettings-desktop-schemas}/share/glib-2.0/schemas"; do
      if [ -d "$dir" ]; then
        cp -f "$dir"/*.xml "$schema_dir/" 2>/dev/null || true
        cp -f "$dir"/*.gschema.override "$schema_dir/" 2>/dev/null || true
      fi
    done
    chmod -R a+w "$data_dir"
    cat > "$schema_dir/zz-waycompose-cosmic.gschema.override" <<'EOF'
    [org.gnome.desktop.screensaver]
    lock-enabled=false

    [org.gnome.desktop.interface]
    icon-theme='Cosmic'
    cursor-theme='Cosmic'
    cursor-size=24
    EOF
    ${pkgs.glib.dev}/bin/glib-compile-schemas --strict "$schema_dir"
  '';

  # COSMIC-specific fontconfig with Fira, Open Sans, Noto, CJK, and DejaVu.
  cosmicFontsConf = pkgs.writeText "waycompose-cosmic-fonts.conf" ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
    <fontconfig>
      <description>Waycompose Hyper Linux COSMIC 1.9.0 fontconfig</description>

      <dir>${pkgs.fira}/share/fonts</dir>
      <dir>${guestApps.open-sans}/share/fonts</dir>
      <dir>${guestApps.noto-fonts}/share/fonts</dir>
      <dir>${guestApps.noto-fonts-cjk-sans}/share/fonts</dir>
      <dir>${pkgs.dejavu_fonts}/share/fonts</dir>
      <dir prefix="xdg">fonts</dir>

      <cachedir prefix="xdg">fontconfig</cachedir>
      <cachedir>/tmp/fontconfig-cache</cachedir>

      <alias>
        <family>sans-serif</family>
        <prefer>
          <family>Fira Sans</family>
          <family>Open Sans</family>
          <family>Noto Sans</family>
          <family>DejaVu Sans</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>system-ui</family>
        <prefer>
          <family>Fira Sans</family>
          <family>Open Sans</family>
          <family>Noto Sans</family>
          <family>DejaVu Sans</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>serif</family>
        <prefer>
          <family>Noto Serif</family>
          <family>DejaVu Serif</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>monospace</family>
        <prefer>
          <family>Fira Mono</family>
          <family>Noto Sans Mono</family>
          <family>DejaVu Sans Mono</family>
          <family>Noto Sans Mono CJK SC</family>
          <family>Noto Sans Mono CJK JP</family>
          <family>Noto Sans Mono CJK KR</family>
          <family>Noto Sans Mono CJK TC</family>
        </prefer>
      </alias>

      <match target="font">
        <edit name="antialias" mode="assign"><bool>true</bool></edit>
        <edit name="hinting" mode="assign"><bool>true</bool></edit>
        <edit name="hintstyle" mode="assign"><const>hintslight</const></edit>
      </match>

      <include ignore_missing="yes">/etc/fonts/conf.d</include>

      <config>
        <rescan><int>30</int></rescan>
      </config>
    </fontconfig>
  '';

  # Standard D-Bus system bus configuration for container root services
  # (systemd-logind, accounts-daemon, upowerd, polkitd, and macOS hw bridge).
  dbusSystemConf = pkgs.writeText "waycompose-cosmic-dbus-system.conf" ''
    <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    <busconfig>
      <type>system</type>
      <auth>EXTERNAL</auth>
      <listen>unix:path=/run/dbus/system_bus_socket</listen>
      <standard_system_servicedirs/>
      ${lib.concatMapStringsSep "\n      " (p: "<servicedir>${p}/share/dbus-1/system-services</servicedir>") dbusSystemActivationPackages}
      <policy context="default">
        <allow user="*"/>
        <deny own="*"/>
        <deny send_type="method_call"/>
        <!-- Native peers map to virtual root, which already has ownership below. -->
        <allow send_destination="org.freedesktop.NetworkManager"/>
        <allow send_destination="org.bluez"/>
        <allow send_destination="org.freedesktop.UPower"/>
        <allow send_destination="org.freedesktop.UPower.PowerProfiles"/>
        <allow send_destination="net.hadess.PowerProfiles"/>
        <allow send_destination="org.freedesktop.UDisks2"/>
        <allow send_destination="net.reactivated.Fprint"/>
        <allow send_destination="org.freedesktop.GeoClue2"/>
        <allow send_destination="org.freedesktop.login1"/>
        <allow send_destination="org.freedesktop.systemd1"/>
        <allow send_destination="org.freedesktop.locale1"/>
        <allow send_destination="org.freedesktop.timedate1"/>
        <allow send_destination="org.waycompose.Hardware"/>
        <allow send_type="signal"/>
        <allow send_requested_reply="true" send_type="method_return"/>
        <allow send_requested_reply="true" send_type="error"/>
        <allow receive_type="method_call"/>
        <allow receive_type="method_return"/>
        <allow receive_type="error"/>
        <allow receive_type="signal"/>
        <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"/>
        <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Introspectable"/>
        <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Properties"/>
        <allow send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Containers1"/>
      </policy>
      <policy user="root">
        <allow own="*"/>
        <allow own="org.freedesktop.UDisks2"/>
        <allow own="org.freedesktop.GeoClue2"/>
        <allow own="org.freedesktop.login1"/>
        <allow own="org.freedesktop.locale1"/>
        <allow own="org.freedesktop.timedate1"/>
        <allow send_type="method_call"/>
      </policy>
      ${lib.concatMapStringsSep "\n      " (p: "<includedir>${p}/share/dbus-1/system.d</includedir>") dbusSystemServicePackages}
      <includedir>/etc/dbus-1/system.d</includedir>
    </busconfig>
  '';

  # D-Bus session bus configuration with COSMIC service directories.
  dbusSessionConf = pkgs.writeText "waycompose-cosmic-dbus-session.conf" ''
    <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    <busconfig>
      <type>session</type>
      <keep_umask/>
      <auth>EXTERNAL</auth>
      <listen>unix:tmpdir=/tmp</listen>
      <servicedir>/usr/share/waycompose/dbus-1/services</servicedir>
      <standard_session_servicedirs/>
      ${lib.concatMapStringsSep "\n      " (p: "<servicedir>${p}/share/dbus-1/services</servicedir>") dbusSessionServicePackages}
      <policy context="default">
        <allow send_destination="*" eavesdrop="true"/>
        <allow eavesdrop="true"/>
        <allow own="*"/>
      </policy>
    </busconfig>
  '';

  # PipeWire daemon config with WirePlumber session manager, portal screencast
  # support, and CoreAudio Pulse tunnel (passive source to prevent idle capture).
  pipewireCosmicConf = pkgs.writeText "waycompose-cosmic-pipewire.conf" ''
    context.properties = {
      core.daemon = true
      core.name = pipewire-0
      support.dbus = true
      default.clock.rate = 48000
      default.clock.quantum = 1024
    }
    context.spa-libs = {
      support.* = support/libspa-support
      audio.convert.* = audioconvert/libspa-audioconvert
      video.convert.* = videoconvert/libspa-videoconvert
    }
    context.modules = [
      { name = libpipewire-module-protocol-native }
      { name = libpipewire-module-profiler
        flags = [ ifexists nofail ]
      }
      { name = libpipewire-module-metadata }
      { name = libpipewire-module-spa-device-factory }
      { name = libpipewire-module-spa-node-factory }
      { name = libpipewire-module-client-node }
      { name = libpipewire-module-client-device }
      { name = libpipewire-module-portal
        flags = [ ifexists nofail ]
      }
      { name = libpipewire-module-access }
      { name = libpipewire-module-adapter }
      { name = libpipewire-module-link-factory }
      { name = libpipewire-module-session-manager }
      {
        name = libpipewire-module-pulse-tunnel
        flags = [ ifexists nofail ]
        args = {
          tunnel.mode = "sink"
          audio.format = F32LE
          audio.channels = 2
          node.name = "macos-coreaudio-sink"
          node.description = "macOS CoreAudio Output"
          stream.props = {
            device.icon-name = "audio-speakers"
            device.form-factor = "speaker"
          }
        }
      }
      {
        name = libpipewire-module-pulse-tunnel
        flags = [ ifexists nofail ]
        args = {
          tunnel.mode = "source"
          audio.format = F32LE
          audio.channels = 2
          node.name = "macos-coreaudio-source"
          node.description = "macOS CoreAudio Input"
          stream.props = {
            node.passive = true
            device.icon-name = "audio-input-microphone"
            device.form-factor = "microphone"
          }
        }
      }
    ]
    context.objects = [
      {
        factory = adapter
        args = {
          factory.name = support.null-audio-sink
          node.name = "waycompose-fallback-sink"
          node.description = "Waycompose Fallback Sink"
          media.class = "Audio/Sink"
          audio.position = [ FL FR ]
        }
      }
    ]
  '';

  cosmicBinPath = lib.makeBinPath (cosmicPackages ++ cosmicCliPackages);
  cosmicPath = "/run/wrappers/bin:${cosmicBinPath}:/bin:/usr/bin";

  cosmicGstPluginPath = lib.concatMapStringsSep ":" (p: "${p}/lib/gstreamer-1.0") [
    guestApps.gst_all_1.gstreamer.out
    guestApps.gst_all_1.gst-plugins-base
    guestApps.gst_all_1.gst-plugins-good
    guestApps.gst_all_1.gst-plugins-bad
    guestApps.gst_all_1.gst-plugins-ugly
    guestApps.gst_all_1.gst-libav
    guestApps.pipewire
  ];

  cosmicSchemaDirs = lib.concatMapStringsSep ":" (p: "${p}/share/gsettings-schemas/${p.name}") [
    guestApps.gsettings-desktop-schemas
    guestApps.gtk4
    guestApps.gtk3
    guestApps.gvfs
    guestApps.gnome-keyring
    guestApps.pipewire
    guestApps.xdg-desktop-portal-gtk
    guestApps.gtk4
  ];

  cosmicIconDirs = lib.concatStringsSep ":" [
    "${guestApps.cosmic-icons}/share/icons"
    "${guestApps.pop-icon-theme}/share/icons"
    "${guestApps.adwaita-icon-theme}/share/icons"
    "${guestApps.hicolor-icon-theme}/share/icons"
  ];

  cosmicRawShareDirs = map (p: "${p}/share") (lib.filter (p: p != guestApps.xdg-desktop-portal) cosmicPackages);

  cosmicRawTypelibDirs = [
    "${guestApps.glib.out}/lib/girepository-1.0"
    "${guestApps.gobject-introspection}/lib/girepository-1.0"
    "${guestApps.gtk4}/lib/girepository-1.0"
    "${guestApps.pango.out}/lib/girepository-1.0"
    "${guestApps.gdk-pixbuf}/lib/girepository-1.0"
    "${guestApps.graphene}/lib/girepository-1.0"
    "${guestApps.harfbuzz}/lib/girepository-1.0"
    "${guestApps.at-spi2-core}/lib/girepository-1.0"
  ];

  # Collapse 50+ COSMIC share/ dirs and 8 girepository-1.0 dirs into single
  # unified symlink trees (with prebuilt mime.cache and strict APFS case-collision
  # checks) so COSMIC/iced/GTK startup does not statx() 50+ directories per lookup.
  cosmicEnv = pkgs.runCommand "waycompose-hl-cosmic-env" { } ''
    OUT="$out" \
    RAW_SHARE="${lib.concatStringsSep ":" cosmicRawShareDirs}" \
    RAW_TYPELIB="${lib.concatStringsSep ":" cosmicRawTypelibDirs}" \
    UPDATE_MIME_DB="${pkgs.shared-mime-info}/bin/update-mime-database" \
    ${pkgs.python3}/bin/python3 - <<'PYEOF'
    import collections
    import os
    import subprocess

    out = os.environ["OUT"]
    raw_share = [p for p in os.environ["RAW_SHARE"].split(":") if p]
    raw_typelib = [p for p in os.environ["RAW_TYPELIB"].split(":") if p]

    def merge_tree(src_dirs, dst_root, *, skip_top=(), dir_symlink_subtrees=None, mime_packages_only=False):
        os.makedirs(dst_root, exist_ok=True)
        seen_ci = {}

        def link_leaf(src_path, rel_path):
            dst_path = os.path.join(dst_root, rel_path)
            if os.path.lexists(dst_path):
                return
            low = rel_path.lower()
            if low in seen_ci and seen_ci[low] != rel_path:
                raise RuntimeError(f"APFS case collision in {dst_root}: {seen_ci[low]} vs {rel_path}")
            seen_ci[low] = rel_path
            os.makedirs(os.path.dirname(dst_path), exist_ok=True)
            os.symlink(src_path, dst_path)

        for src_dir in src_dirs:
            if not os.path.isdir(src_dir):
                continue
            for top in sorted(os.listdir(src_dir)):
                if top in skip_top:
                    continue
                top_src = os.path.join(src_dir, top)
                if mime_packages_only and top == "mime":
                    pkg_dir = os.path.join(top_src, "packages")
                    if os.path.isdir(pkg_dir):
                        for fn in sorted(os.listdir(pkg_dir)):
                            fp = os.path.join(pkg_dir, fn)
                            if os.path.isfile(fp):
                                link_leaf(fp, os.path.join("mime", "packages", fn))
                    continue
                if dir_symlink_subtrees and top in dir_symlink_subtrees and os.path.isdir(top_src):
                    unique_children = dir_symlink_subtrees[top]
                    for child in sorted(os.listdir(top_src)):
                        child_src = os.path.join(top_src, child)
                        if child in unique_children:
                            link_leaf(child_src, os.path.join(top, child))
                        elif os.path.isdir(child_src):
                            for r, _, fs in os.walk(child_src):
                                for fn in sorted(fs):
                                    fp = os.path.join(r, fn)
                                    link_leaf(fp, os.path.relpath(fp, src_dir))
                        else:
                            link_leaf(child_src, os.path.join(top, child))
                    continue
                if os.path.isdir(top_src) and not os.path.islink(top_src):
                    for r, _, fs in os.walk(top_src):
                        for fn in sorted(fs):
                            fp = os.path.join(r, fn)
                            link_leaf(fp, os.path.relpath(fp, src_dir))
                else:
                    link_leaf(top_src, top)

    icon_theme_counts = collections.Counter()
    for d in raw_share:
        ic = os.path.join(d, "icons")
        if os.path.isdir(ic):
            for theme in os.listdir(ic):
                icon_theme_counts[theme] += 1
    unique_icon_themes = {t for t, n in icon_theme_counts.items() if n == 1}

    merged_share = os.path.join(out, "share")
    merge_tree(
        raw_share,
        merged_share,
        skip_top=(
            "doc", "man", "info", "emacs", "locale", "aclocal", "bash-completion",
            "zsh", "fish", "gdb", "cmake", "systemtap", "pkgconfig", "gettext",
            "gettext-1.0", "dbus-1", "glib-2.0", "gsettings-schemas",
        ),
        dir_symlink_subtrees={"icons": unique_icon_themes},
        mime_packages_only=True,
    )
    mime_dir = os.path.join(merged_share, "mime")
    if os.path.isdir(os.path.join(mime_dir, "packages")):
        subprocess.run([os.environ["UPDATE_MIME_DB"], mime_dir], check=True)

    merged_typelib = os.path.join(out, "lib", "girepository-1.0")
    os.makedirs(merged_typelib, exist_ok=True)
    seen_tl = {}
    for d in raw_typelib:
        if not os.path.isdir(d):
            continue
        for fn in sorted(os.listdir(d)):
            if not fn.endswith(".typelib"):
                continue
            dst = os.path.join(merged_typelib, fn)
            if os.path.lexists(dst):
                continue
            low = fn.lower()
            if low in seen_tl and seen_tl[low] != fn:
                raise RuntimeError(f"APFS case collision in {merged_typelib}: {seen_tl[low]} vs {fn}")
            seen_tl[low] = fn
            os.symlink(os.path.join(d, fn), dst)
    PYEOF
  '';

  cosmicDataDirs = lib.concatStringsSep ":" [
    "/home/user/.local/share"
    "/usr/share/waycompose"
    "${cosmicEnv}/share"
    cosmicSchemaDirs
    "/usr/share"
  ];

  # Intentionally omit cosmic-initial-setup/etc/xdg so no first-boot wizard blocks sessions.
  cosmicConfigDirs = lib.concatStringsSep ":" [
    "${guestApps.cosmic-session}/etc/xdg"
    "${guestApps.xdg-user-dirs}/etc/xdg"
    "${guestApps.at-spi2-core}/etc/xdg"
    "/etc/xdg"
  ];

  cosmicGioExtraModules = lib.concatStringsSep ":" [
    "${guestApps.dconf.lib}/lib/gio/modules"
    "${guestApps.glib-networking}/lib/gio/modules"
    "${guestApps.gvfs}/lib/gio/modules"
  ];

  cosmicTypelibPath = "${cosmicEnv}/lib/girepository-1.0";

  cosmicSysroot = pkgs.runCommand "waycompose-hl-cosmic-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share/X11" "$out/usr/share/terminfo" \
      "$out/usr/share/icons" "$out/usr/share/backgrounds" "$out/usr/share/applications" \
      "$out/usr/share/polkit-1/actions" "$out/usr/share/polkit-1/rules.d" \
      "$out/usr/share/accountsservice/interfaces" \
      "$out/usr/share/waycompose/applications" "$out/usr/share/waycompose/dbus-1/services" \
      "$out/usr/share/waycompose/ui-test" \
      "$out/usr/lib/systemd/user" "$out/usr/lib/tmpfiles.d" \
      "$out/home/user" "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/dri/by-path" "$out/dev/input/by-path" \
      "$out/sys/dev/char" "$out/sys/class/drm" "$out/sys/class/input" "$out/sys/class/backlight" "$out/sys/class/misc" "$out/sys/class/rfkill" "$out/sys/fs/cgroup" \
      "$out/sys/bus/pci/devices" "$out/sys/bus/platform/devices" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-Virtual-1" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-eDP-1" \
      "$out/sys/devices/platform/apple-panel-bl/backlight/apple-panel-bl" \
      "$out/sys/devices/virtual/misc/fuse" \
      "$out/sys/devices/virtual/misc/rfkill" \
      "$out/sys/devices/virtual/rfkill/rfkill0" \
      "$out/sys/devices/virtual/rfkill/rfkill1" \
      "$out/sys/devices/system/cpu" \
      "$out/sys/devices/platform/waycompose-input/input/input0/id" \
      "$out/sys/devices/platform/waycompose-input/input/input0/capabilities" \
      "$out/sys/devices/platform/waycompose-input/input/input0/event0" \
      "$out/sys/devices/platform/waycompose-input/input/input1/id" \
      "$out/sys/devices/platform/waycompose-input/input/input1/capabilities" \
      "$out/sys/devices/platform/waycompose-input/input/input1/event1" \
      "$out/etc/fonts" "$out/etc/dbus-1/system.d" "$out/etc/cups" "$out/etc/pipewire" "$out/etc/ssl/certs" "$out/etc/pki/tls/certs" \
      "$out/etc/xdg/xdg-desktop-portal" \
      "$out/etc/systemd/user/sockets.target.wants" \
      "$out/etc/systemd/user/default.target.wants" \
      "$out/etc/systemd/user/pipewire.service.wants" \
      "$out/etc/systemd/user/pipewire.socket.d" \
      "$out/etc/systemd/user/pipewire.service.d" \
      "$out/etc/systemd/user/wireplumber.service.d" \
      "$out/etc/systemd/user/pipewire-pulse.socket.d" \
      "$out/etc/systemd/user/pipewire-pulse.service.d" \
      "$out/etc/polkit-1/rules.d" "$out/etc/UPower" "$out/etc/pam.d" \
      "$out/etc/gdm" "$out/etc/lightdm" "$out/etc/systemd/system" "$out/etc/tcb" \
      "$out/run/opengl-driver/share/glvnd/egl_vendor.d" \
      "$out/run/opengl-driver/share/vulkan/icd.d" \
      "$out/run/opengl-driver/lib/gbm" \
      "$out/run/opengl-driver/lib/dri" \
      "$out/run/dbus" "$out/run/cups" "$out/run/log/journal" "$out/run/udev/data" "$out/run/systemd/system" "$out/run/waycompose-host" \
      "$out/run/current-system/sw/bin" "$out/run/wrappers/bin" \
      "$out/var/lib/AccountsService/users" "$out/var/lib/AccountsService/icons" \
      "$out/var/lib/systemd/linger" \
      "$out/var/lib/upower" "$out/var/lib/polkit-1" "$out/var/log" \
      "$out/tmp" "$out/var/tmp"

    # DRM primary + render nodes, virtual evdev, /dev/fuse, and /dev/rfkill placeholders + by-path links.
    touch "$out/dev/dri/card0" "$out/dev/dri/renderD128" \
          "$out/dev/input/event0" "$out/dev/input/event1" \
          "$out/dev/fuse" "$out/dev/rfkill" \
          "$out/var/log/wtmp"
    ln -s ../card0 "$out/dev/dri/by-path/pci-0000:00:02.0-card"
    ln -s ../renderD128 "$out/dev/dri/by-path/pci-0000:00:02.0-render"
    ln -s ../event0 "$out/dev/input/by-path/platform-waycompose-event-kbd"
    ln -s ../event1 "$out/dev/input/by-path/platform-waycompose-event-mouse"

    # DRM primary (226:0) + render (226:128) PCI sysfs identity for libdrm / Mesa Zink / cosmic-comp / logind.
    pci="$out/sys/devices/pci0000:00/0000:00:02.0"
    printf '0x106b\n' > "$pci/vendor"
    printf '0x0064\n' > "$pci/device"
    printf '0x106b\n' > "$pci/subsystem_vendor"
    printf '0x0064\n' > "$pci/subsystem_device"
    printf '0x030000\n' > "$pci/class"
    printf '0x00\n' > "$pci/revision"
    printf '1\n' > "$pci/boot_vga"
    printf 'DRIVER=svdrm\nPCI_ID=106B:0064\nPCI_SUBSYS_ID=106B:0064\nPCI_SLOT_NAME=0000:00:02.0\n' > "$pci/uevent"
    printf '226:0\n' > "$pci/drm/card0/dev"
    printf 'MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n' > "$pci/drm/card0/uevent"
    for conn in card0-Virtual-1 card0-eDP-1; do
      printf 'connected\n' > "$pci/drm/card0/$conn/status"
      printf 'enabled\n' > "$pci/drm/card0/$conn/enabled"
      printf 'On\n' > "$pci/drm/card0/$conn/dpms"
      ln -s ../../../../../../class/drm "$pci/drm/card0/$conn/subsystem"
    done
    printf '226:128\n' > "$pci/drm/renderD128/dev"
    printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n' > "$pci/drm/renderD128/uevent"
    ln -s ../../../bus/pci "$pci/subsystem"
    ln -s ../.. "$pci/drm/card0/device"
    ln -s ../../../../../class/drm "$pci/drm/card0/subsystem"
    ln -s ../.. "$pci/drm/renderD128/device"
    ln -s ../../../../../class/drm "$pci/drm/renderD128/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/dev/char/226:0"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/class/drm/card0"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0/card0-Virtual-1 "$out/sys/class/drm/card0-Virtual-1"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0/card0-eDP-1 "$out/sys/class/drm/card0-eDP-1"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/dev/char/226:128"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/class/drm/renderD128"
    ln -s ../../../devices/pci0000:00/0000:00:02.0 "$out/sys/bus/pci/devices/0000:00:02.0"

    # Virtual input sysfs for /dev/input/event0 (keyboard 13:64) and /dev/input/event1 (pointer 13:65).
    plat="$out/sys/devices/platform/waycompose-input"
    ln -s ../../../devices/platform/waycompose-input "$out/sys/bus/platform/devices/waycompose-input"
    ln -s ../../../bus/platform "$plat/subsystem"
    printf 'DRIVER=waycompose-input\nMODALIAS=platform:waycompose-input\n' > "$plat/uevent"

    in0="$plat/input/input0"
    printf 'Waycompose Virtual Keyboard\n' > "$in0/name"
    printf 'waycompose/input0\n' > "$in0/phys"
    printf 'wc-kbd-0\n' > "$in0/uniq"
    printf '0006\n' > "$in0/id/bustype"
    printf '1af4\n' > "$in0/id/vendor"
    printf '0001\n' > "$in0/id/product"
    printf '0001\n' > "$in0/id/version"
    printf '100003\n' > "$in0/capabilities/ev"
    printf '1ffffffffffffff ffffffffffffffff ffffffffffffffff fffffffffffffffe\n' > "$in0/capabilities/key"
    for cap in rel abs msc led snd ff sw; do
      printf '0\n' > "$in0/capabilities/$cap"
    done
    printf '0\n' > "$in0/properties"
    ln -s ../../../../../class/input "$in0/subsystem"
    ln -s ../.. "$in0/device"
    printf 'PRODUCT=6/1af4/1/1\nNAME="Waycompose Virtual Keyboard"\nPHYS="waycompose/input0"\nPROP=0\nEV=100003\n' > "$in0/uevent"
    printf '13:64\n' > "$in0/event0/dev"
    printf 'MAJOR=13\nMINOR=64\nDEVNAME=input/event0\n' > "$in0/event0/uevent"
    ln -s .. "$in0/event0/device"
    ln -s ../../../../../../class/input "$in0/event0/subsystem"
    ln -s ../../devices/platform/waycompose-input/input/input0/event0 "$out/sys/dev/char/13:64"
    ln -s ../../devices/platform/waycompose-input/input/input0 "$out/sys/class/input/input0"
    ln -s ../../devices/platform/waycompose-input/input/input0/event0 "$out/sys/class/input/event0"

    in1="$plat/input/input1"
    printf 'Waycompose Virtual Pointer\n' > "$in1/name"
    printf 'waycompose/input1\n' > "$in1/phys"
    printf 'wc-ptr-1\n' > "$in1/uniq"
    printf '0006\n' > "$in1/id/bustype"
    printf '1af4\n' > "$in1/id/vendor"
    printf '0002\n' > "$in1/id/product"
    printf '0001\n' > "$in1/id/version"
    printf 'f\n' > "$in1/capabilities/ev"
    printf '1f0000 0 0 0 0\n' > "$in1/capabilities/key"
    printf '1940\n' > "$in1/capabilities/rel"
    printf '3\n' > "$in1/capabilities/abs"
    for cap in msc led snd ff sw; do
      printf '0\n' > "$in1/capabilities/$cap"
    done
    printf '0\n' > "$in1/properties"
    ln -s ../../../../../class/input "$in1/subsystem"
    ln -s ../.. "$in1/device"
    printf 'PRODUCT=6/1af4/2/1\nNAME="Waycompose Virtual Pointer"\nPHYS="waycompose/input1"\nPROP=0\nEV=f\n' > "$in1/uevent"
    printf '13:65\n' > "$in1/event1/dev"
    printf 'MAJOR=13\nMINOR=65\nDEVNAME=input/event1\n' > "$in1/event1/uevent"
    ln -s .. "$in1/event1/device"
    ln -s ../../../../../../class/input "$in1/event1/subsystem"
    ln -s ../../devices/platform/waycompose-input/input/input1/event1 "$out/sys/dev/char/13:65"
    ln -s ../../devices/platform/waycompose-input/input/input1 "$out/sys/class/input/input1"
    ln -s ../../devices/platform/waycompose-input/input/input1/event1 "$out/sys/class/input/event1"

    # Virtual Apple Silicon display backlight sysfs (live reads/writes intercepted by hl_container.c).
    bl_plat="$out/sys/devices/platform/apple-panel-bl"
    bl="$bl_plat/backlight/apple-panel-bl"
    ln -s ../../../devices/platform/apple-panel-bl "$out/sys/bus/platform/devices/apple-panel-bl"
    ln -s ../../../bus/platform "$bl_plat/subsystem"
    printf 'DRIVER=apple-panel-bl\nMODALIAS=platform:apple-panel-bl\n' > "$bl_plat/uevent"
    printf '750\n' > "$bl/brightness"
    printf '750\n' > "$bl/actual_brightness"
    printf '1000\n' > "$bl/max_brightness"
    printf '0\n' > "$bl/bl_power"
    printf 'raw\n' > "$bl/type"
    printf 'DEVTYPE=backlight\nSUBSYSTEM=backlight\n' > "$bl/uevent"
    ln -s ../.. "$bl/device"
    ln -s ../../../../../class/backlight "$bl/subsystem"
    ln -s ../../devices/platform/apple-panel-bl/backlight/apple-panel-bl "$out/sys/class/backlight/apple-panel-bl"

    # Virtual /dev/fuse misc char device (10:229) sysfs for fusermount3 & xdg-document-portal.
    fuse_misc="$out/sys/devices/virtual/misc/fuse"
    printf '10:229\n' > "$fuse_misc/dev"
    printf 'MAJOR=10\nMINOR=229\nDEVNAME=fuse\n' > "$fuse_misc/uevent"
    ln -s ../../../../class/misc "$fuse_misc/subsystem"
    ln -s ../../devices/virtual/misc/fuse "$out/sys/class/misc/fuse"
    ln -s ../../devices/virtual/misc/fuse "$out/sys/dev/char/10:229"

    # Virtual /dev/rfkill misc char device (10:242) sysfs for Wi-Fi / Bluetooth toggles.
    rfk_misc="$out/sys/devices/virtual/misc/rfkill"
    printf '10:242\n' > "$rfk_misc/dev"
    printf 'MAJOR=10\nMINOR=242\nDEVNAME=rfkill\n' > "$rfk_misc/uevent"
    ln -s ../../../../class/misc "$rfk_misc/subsystem"
    ln -s ../../devices/virtual/misc/rfkill "$out/sys/class/misc/rfkill"
    ln -s ../../devices/virtual/misc/rfkill "$out/sys/dev/char/10:242"

    rfk0="$out/sys/devices/virtual/rfkill/rfkill0"
    printf 'waycompose-wlan\n' > "$rfk0/name"
    printf 'wlan\n' > "$rfk0/type"
    printf '0\n' > "$rfk0/index"
    printf '0\n' > "$rfk0/soft"
    printf '0\n' > "$rfk0/hard"
    printf '1\n' > "$rfk0/state"
    printf 'RFKILL_NAME=waycompose-wlan\nRFKILL_TYPE=wlan\nRFKILL_STATE=1\n' > "$rfk0/uevent"
    ln -s ../../../../class/rfkill "$rfk0/subsystem"
    ln -s ../../devices/virtual/rfkill/rfkill0 "$out/sys/class/rfkill/rfkill0"

    rfk1="$out/sys/devices/virtual/rfkill/rfkill1"
    printf 'waycompose-bluetooth\n' > "$rfk1/name"
    printf 'bluetooth\n' > "$rfk1/type"
    printf '1\n' > "$rfk1/index"
    printf '0\n' > "$rfk1/soft"
    printf '0\n' > "$rfk1/hard"
    printf '1\n' > "$rfk1/state"
    printf 'RFKILL_NAME=waycompose-bluetooth\nRFKILL_TYPE=bluetooth\nRFKILL_STATE=1\n' > "$rfk1/uevent"
    ln -s ../../../../class/rfkill "$rfk1/subsystem"
    ln -s ../../devices/virtual/rfkill/rfkill1 "$out/sys/class/rfkill/rfkill1"

    # Keep complete ARM64 Linux ELF closure referenced in the store.
    cp ${closure}/store-paths "$out/store-paths"
    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
    ln -s /bin/bash "$out/run/current-system/sw/bin/bash"

    # Required NixOS /run/wrappers/bin paths for unmodified upstream cosmic-osd
    # (POLKIT_AGENT_HELPER_1=/run/wrappers/bin/polkit-agent-helper-1) and
    # gnome-keyring D-Bus activation.
    ln -s ${guestApps.polkit.out}/lib/polkit-1/polkit-agent-helper-1 "$out/run/wrappers/bin/polkit-agent-helper-1"
    ln -s ${guestApps.polkit.bin}/bin/pkexec "$out/run/wrappers/bin/pkexec"
    ln -s ${guestApps.gnome-keyring}/bin/gnome-keyring-daemon "$out/run/wrappers/bin/gnome-keyring-daemon"
    ln -s ${guestApps.fuse3}/bin/fusermount3 "$out/run/wrappers/bin/fusermount3"

    ln -s ${guestApps.fprintd}/bin/fprintd-list "$out/usr/bin/fprintd-list"
    ln -s ${guestApps.fprintd}/bin/fprintd-verify "$out/usr/bin/fprintd-verify"
    ln -s ${hlContainerTools}/bin/wc-touchid-keyring "$out/usr/bin/wc-touchid-keyring"
    cat > "$out/usr/bin/wc-gnome-keyring-unlock-touchid" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail
    ${hlContainerTools}/bin/wc-touchid-keyring unlock "$@" | /run/wrappers/bin/gnome-keyring-daemon --unlock --components=secrets,pkcs11,ssh
    EOF
    chmod +x "$out/usr/bin/wc-gnome-keyring-unlock-touchid"

    cat > "$out/usr/bin/waycompose-toggle-full-shell" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail
    mode="''${1:-toggle}"
    case "$mode" in
      on|off|toggle) ;;
      *)
        echo "usage: waycompose-toggle-full-shell [on|off|toggle]" >&2
        exit 2
        ;;
    esac
    uid=$(id -u)
    for holes in "''${WC_HOLES_SOCKET:-}" "/run/waycompose-host/wayland-0.holes" "$HOME/Library/Caches/waycompose/session-$uid/wayland-0.holes"; do
      if [[ -n "$holes" && -S "$holes" ]]; then
        holes_esc="''${holes//\\/\\\\}"
        holes_esc="''${holes_esc//,/\\,}"
        printf '{"cmd":"set_sole_wm","target":"cosmic","mode":"%s"}\n' "$mode" \
          | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$holes_esc"
        exit 0
      fi
    done
    for ctrl in "''${WC_CONTROL_SOCKET:-}" "/run/waycompose-host/wayland-0.control" "$HOME/Library/Caches/waycompose/session-$uid/wayland-0.control"; do
      if [[ -n "$ctrl" && -S "$ctrl" ]]; then
        ctrl_esc="''${ctrl//\\/\\\\}"
        ctrl_esc="''${ctrl_esc//,/\\,}"
        printf 'set-sole-wm %s\n' "$mode" | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$ctrl_esc"
        exit 0
      fi
    done
    echo "waycompose-toggle-full-shell: compositor holes/control socket not found" >&2
    exit 1
    EOF
    chmod +x "$out/usr/bin/waycompose-toggle-full-shell"

    cat > "$out/usr/bin/waycompose-toggle-macos-decorations" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail
    mode="''${1:-toggle}"
    case "$mode" in
      on|off|toggle) ;;
      *)
        echo "usage: waycompose-toggle-macos-decorations [on|off|toggle]" >&2
        exit 2
        ;;
    esac
    uid=$(id -u)
    for sock in \
      "''${WC_BRIDGE_SOCKET:-}" \
      "''${XDG_RUNTIME_DIR:-/run/user/$uid}/cosmic-window-bridge.sock" \
      "$HOME/Library/Caches/waycompose/session-$uid/cosmic/runtime/cosmic-window-bridge.sock"; do
      if [[ -n "$sock" && -S "$sock" ]]; then
        sock_esc="''${sock//\\/\\\\}"
        sock_esc="''${sock_esc//,/\\,}"
        printf '{"cmd":"set_macos_decorations","mode":"%s"}\n' "$mode" \
          | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$sock_esc"
        exit 0
      fi
    done
    echo "waycompose-toggle-macos-decorations: window bridge socket not found" >&2
    exit 1
    EOF
    chmod +x "$out/usr/bin/waycompose-toggle-macos-decorations"

    cat > "$out/usr/bin/wc-webkit-browser" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail
    has_sock=0
    for arg in "$@"; do
      case "$arg" in
        --wayland-socket|--wayland-socket=*) has_sock=1; break ;;
      esac
    done
    if [[ "$has_sock" == "1" ]]; then
      exec ${hlContainerTools}/bin/wc-webkit-browser "$@"
    fi
    uid=$(id -u)
    if [[ -n "''${WC_HOST_COSMIC_SOCKET:-}" ]]; then
      sock_dir="$(dirname "$WC_HOST_COSMIC_SOCKET")"
      if [[ -n "''${WAYLAND_DISPLAY:-}" && "$WAYLAND_DISPLAY" != */* && "$WAYLAND_DISPLAY" != "." && "$WAYLAND_DISPLAY" != ".." ]]; then
        exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$sock_dir/$WAYLAND_DISPLAY" "$@"
      fi
      if [[ -S "$sock_dir/wayland-1" ]]; then
        exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$sock_dir/wayland-1" "$@"
      elif [[ -S "$sock_dir/wayland-0" ]]; then
        exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$sock_dir/wayland-0" "$@"
      fi
      exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$WC_HOST_COSMIC_SOCKET" "$@"
    fi
    exec ${hlContainerTools}/bin/wc-webkit-browser "$@"
    EOF
    chmod +x "$out/usr/bin/wc-webkit-browser"

    cat > "$out/usr/bin/wc-pw-audio-meta-sync" <<'EOF'
    #!${guestApps.python3}/bin/python3
    import json
    import signal
    import subprocess
    import sys
    import time

    PACTL = "${guestApps.pulseaudio}/bin/pactl"
    PW_DUMP = "${guestApps.pipewire}/bin/pw-dump"
    PW_METADATA = "${guestApps.pipewire}/bin/pw-metadata"

    stop_requested = False
    current_proc = None

    def _on_term(_sig, _frame):
        global stop_requested
        stop_requested = True
        p = current_proc
        if p is not None:
            try:
                p.terminate()
            except Exception:
                pass

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)

    def sanitize_meta_str(val):
        if not isinstance(val, str):
            return ""
        return val.replace("\x00", "").replace("\r", " ").replace("\n", " ").strip()

    def run_cmd(args, timeout=5):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
            if r.returncode == 0:
                return r.stdout
        except Exception:
            pass
        return ""

    def infer_meta(kind, props, fallback_desc):
        if not isinstance(props, dict):
            props = {}
        icon = sanitize_meta_str(props.get("device.icon_name") or props.get("device.icon-name") or "")
        ff = sanitize_meta_str(props.get("device.form_factor") or props.get("device.form-factor") or "")
        desc = sanitize_meta_str(props.get("device.description") or fallback_desc or "")
        bus = sanitize_meta_str(props.get("device.bus") or "")
        low = desc.lower()
        if not ff:
            if kind == "source":
                ff = "headset" if ("airpods" in low or "headset" in low) else "microphone"
            elif "airpods" in low or "headset" in low:
                ff = "headset"
            elif "headphone" in low or "beats" in low or "wh-1000" in low:
                ff = "headphone"
            elif "hdmi" in low or "display" in low or "tv" in low:
                ff = "tv"
            else:
                ff = "speaker"
        if not icon or icon in ("audio-card", "audio-card-analog", "audio-card-pci"):
            if kind == "source":
                icon = "audio-headset" if ff == "headset" else "audio-input-microphone"
            elif ff == "headset":
                icon = "audio-headset"
            elif ff == "headphone":
                icon = "audio-headphones"
            elif ff == "tv":
                icon = "video-display"
            else:
                icon = "audio-speakers"
        if not bus:
            bus = "bluetooth" if ("bluetooth" in low or "airpods" in low) else "internal"
        return {
            "device.icon-name": icon,
            "device.form-factor": ff,
            "device.description": desc or ("macOS CoreAudio Output" if kind == "sink" else "macOS CoreAudio Input"),
            "device.bus": bus,
        }

    def read_pulse_defaults():
        info_txt = run_cmd([PACTL, "-f", "json", "info"])
        def_sink = ""
        def_source = ""
        if info_txt:
            try:
                info = json.loads(info_txt)
                if isinstance(info, dict):
                    def_sink = info.get("default_sink_name") or ""
                    def_source = info.get("default_source_name") or ""
            except Exception:
                pass
        if not def_sink and not def_source:
            for line in run_cmd([PACTL, "info"]).splitlines():
                if line.startswith("Default Sink:"):
                    def_sink = line.split(":", 1)[1].strip()
                elif line.startswith("Default Source:"):
                    def_source = line.split(":", 1)[1].strip()
        result = {}
        for kind, list_kind, default_name, node_name in (
            ("sink", "sinks", def_sink, "macos-coreaudio-sink"),
            ("source", "sources", def_source, "macos-coreaudio-source"),
        ):
            raw = run_cmd([PACTL, "-f", "json", "list", list_kind])
            if not raw:
                continue
            try:
                items = json.loads(raw)
            except Exception:
                continue
            if not isinstance(items, list):
                continue
            dict_items = [it for it in items if isinstance(it, dict)]
            chosen = None
            for it in dict_items:
                if it.get("name") == default_name:
                    chosen = it
                    break
            if chosen is None and dict_items:
                chosen = dict_items[0]
            if chosen is not None:
                result[node_name] = infer_meta(kind, chosen.get("properties") or {}, chosen.get("description") or "")
        return result

    def find_pw_node_ids():
        raw = run_cmd([PW_DUMP])
        if not raw:
            return {}
        try:
            objs = json.loads(raw)
        except Exception:
            return {}
        if not isinstance(objs, list):
            return {}
        ids = {}
        for obj in objs:
            if not isinstance(obj, dict) or obj.get("type") != "PipeWire:Interface:Node":
                continue
            info = obj.get("info")
            props = info.get("props") if isinstance(info, dict) else None
            if not isinstance(props, dict):
                continue
            name = props.get("node.name")
            nid = obj.get("id")
            if name in ("macos-coreaudio-sink", "macos-coreaudio-source") and isinstance(nid, int) and not isinstance(nid, bool) and nid >= 0:
                ids[name] = nid
        return ids

    last_applied = {}

    def sync_once():
        meta_map = read_pulse_defaults()
        if not meta_map:
            return
        node_ids = find_pw_node_ids()
        for node_name, meta in meta_map.items():
            nid = node_ids.get(node_name)
            if nid is None:
                continue
            sig = (nid, tuple(sorted(meta.items())))
            if last_applied.get(node_name) == sig:
                continue
            for k, v in meta.items():
                run_cmd([PW_METADATA, "-n", "default", "--", str(nid), k, v])
            last_applied[node_name] = sig

    def main():
        global current_proc
        for _ in range(40):
            if stop_requested:
                return 0
            if find_pw_node_ids() and run_cmd([PACTL, "info"]):
                break
            time.sleep(0.25)
        sync_once()
        while not stop_requested:
            try:
                proc = subprocess.Popen(
                    [PACTL, "subscribe"],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                    text=True,
                    bufsize=1,
                )
            except Exception:
                time.sleep(2.0)
                continue
            current_proc = proc
            try:
                if proc.stdout is not None:
                    for line in proc.stdout:
                        if stop_requested:
                            break
                        if any(tok in line for tok in ("on server", "on sink", "on source")):
                            sync_once()
            finally:
                current_proc = None
                try:
                    proc.terminate()
                    proc.wait(timeout=1)
                except Exception:
                    try:
                        proc.kill()
                    except Exception:
                        pass
            if not stop_requested:
                time.sleep(1.0)
        return 0

    if __name__ == "__main__":
        sys.exit(main())
    EOF
    chmod +x "$out/usr/bin/wc-pw-audio-meta-sync"

    cat > "$out/usr/bin/waycompose-cosmic-logout" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set +e
    mode="''${1:-logout}"
    uid=$(id -u)
    user="''${USER:-$(id -un 2>/dev/null || echo user)}"
    runtime="''${XDG_RUNTIME_DIR:-/run/user/$uid}"

    send_veto_notification() {
      local apps="$1"
      local title="Logout cancelled — unsaved changes"
      local body="Save or close unsaved macOS applications before logging out: $apps"
      if command -v notify-send >/dev/null 2>&1; then
        notify-send -u critical -i dialog-warning -- "$title" "$body" >/dev/null 2>&1 || true
      else
        ${guestApps.dbus}/bin/dbus-send --session --type=method_call \
          --dest=org.freedesktop.Notifications \
          /org/freedesktop/Notifications \
          org.freedesktop.Notifications.Notify \
          string:"Waycompose" uint32:0 string:"dialog-warning" \
          string:"$title" string:"$body" \
          array:string: dict:string:variant: int32:8000 >/dev/null 2>&1 || true
      fi
    }

    for bridge_sock in \
      "''${WC_BRIDGE_SOCKET:-}" \
      "$runtime/cosmic-window-bridge.sock" \
      "$HOME/Library/Caches/waycompose/session-$uid/cosmic/runtime/cosmic-window-bridge.sock"; do
      if [[ -n "$bridge_sock" && -S "$bridge_sock" ]]; then
        if [[ "''${WC_SESSION_ID:-}" =~ ^[A-Za-z0-9._-]+$ ]]; then
          payload=$(printf '{"cmd":"session_logout","session_id":"%s"}\n' "$WC_SESSION_ID")
        else
          payload='{"cmd":"session_logout"}'
        fi
        bridge_esc="''${bridge_sock//\\/\\\\}"
        bridge_esc="''${bridge_esc//,/\\,}"
        reply="$(printf '%s\n' "$payload" | ${guestApps.socat}/bin/socat -T 5 -t 5 - "UNIX-CONNECT:$bridge_esc" 2>/dev/null || true)"
        if [[ -n "$reply" ]]; then
          blocked_apps="$(${guestApps.python3}/bin/python3 -c '
    import json, sys
    raw = sys.stdin.read().strip()
    if not raw:
        sys.exit(0)
    line = raw.splitlines()[0]
    try:
        data = json.loads(line)
    except Exception:
        sys.exit(0)
    if isinstance(data, dict) and data.get("blocked") is True:
        apps = []
        for item in data.get("blocking_apps") or []:
            if isinstance(item, dict):
                label = (item.get("name") or item.get("bundle_id") or "").strip()
                if label:
                    apps.append(label)
        print(", ".join(apps) if apps else "macOS applications")
        sys.exit(42)
    ' <<<"$reply")"
          py_rc=$?
          if [[ "$py_rc" == "42" ]]; then
            echo "waycompose-cosmic-logout: logout vetoed by unsaved macOS apps: $blocked_apps" >&2
            send_veto_notification "$blocked_apps"
            if [[ "$mode" != "--post-exit" ]]; then
              exit 1
            fi
          fi
        fi
        break
      fi
    done

    if [[ "$mode" == "--check-only" ]]; then
      exit 0
    fi

    if [[ -e "/var/lib/systemd/linger/$user" ]]; then
      ${guestApps.systemd}/bin/systemctl --user --no-block stop cosmic-session.target graphical-session.target >/dev/null 2>&1 || true
    else
      ${guestApps.systemd}/bin/systemctl --user --no-block stop cosmic-session.target graphical-session.target >/dev/null 2>&1 || true
      ${guestApps.systemd}/bin/systemctl --user --no-block exit >/dev/null 2>&1 || true
    fi
    exit 0
    EOF
    chmod +x "$out/usr/bin/waycompose-cosmic-logout"

    # Lightweight 0%-idle-CPU COSMIC top-panel StatusNotifierItem quick-launch
    # applet for 1-click access to macOS Hardware Settings, Apps Manager,
    # Full-Shell Mode, and macOS Window Decorations.
    cat > "$out/usr/bin/waycompose-cosmic-hw-tray.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';
    import GLibUnix from 'gi://GLibUnix';

    const SNI_XML = `
    <node>
      <interface name="org.kde.StatusNotifierItem">
        <method name="Activate">
          <arg type="i" name="x" direction="in"/>
          <arg type="i" name="y" direction="in"/>
        </method>
        <method name="SecondaryActivate">
          <arg type="i" name="x" direction="in"/>
          <arg type="i" name="y" direction="in"/>
        </method>
        <method name="ContextMenu">
          <arg type="i" name="x" direction="in"/>
          <arg type="i" name="y" direction="in"/>
        </method>
        <method name="Scroll">
          <arg type="i" name="delta" direction="in"/>
          <arg type="s" name="orientation" direction="in"/>
        </method>
        <property name="Category" type="s" access="read"/>
        <property name="Id" type="s" access="read"/>
        <property name="Title" type="s" access="read"/>
        <property name="Status" type="s" access="read"/>
        <property name="IconName" type="s" access="read"/>
        <property name="Menu" type="o" access="read"/>
        <property name="ItemIsMenu" type="b" access="read"/>
      </interface>
    </node>`;

    const MENU_XML = `
    <node>
      <interface name="com.canonical.dbusmenu">
        <method name="GetLayout">
          <arg type="i" name="parentId" direction="in"/>
          <arg type="i" name="recursionDepth" direction="in"/>
          <arg type="as" name="propertyNames" direction="in"/>
          <arg type="u" name="revision" direction="out"/>
          <arg type="(ia{sv}av)" name="layout" direction="out"/>
        </method>
        <method name="GetGroupProperties">
          <arg type="ai" name="ids" direction="in"/>
          <arg type="as" name="propertyNames" direction="in"/>
          <arg type="a(ia{sv})" name="properties" direction="out"/>
        </method>
        <method name="Event">
          <arg type="i" name="id" direction="in"/>
          <arg type="s" name="eventId" direction="in"/>
          <arg type="v" name="data" direction="in"/>
          <arg type="u" name="timestamp" direction="in"/>
        </method>
        <method name="AboutToShow">
          <arg type="i" name="id" direction="in"/>
          <arg type="b" name="needUpdate" direction="out"/>
        </method>
        <property name="Version" type="u" access="read"/>
        <property name="Status" type="s" access="read"/>
      </interface>
    </node>`;

    const ITEMS = [
      { id: 1, label: "macOS Hardware Settings...", cmd: ["/usr/bin/waycompose-macos-hw-settings"] },
      { id: 2, label: "macOS Apps Manager...", cmd: ["/usr/bin/waycompose-macos-apps-manager"] },
      { id: 3, label: "Toggle Full-Shell Mode", cmd: ["/usr/bin/waycompose-toggle-full-shell", "toggle"] },
      { id: 4, label: "Toggle macOS Window Decorations", cmd: ["/usr/bin/waycompose-toggle-macos-decorations", "toggle"] },
    ];

    function spawnCmd(argv) {
      try {
        GLib.spawn_async(null, argv, null, GLib.SpawnFlags.DEFAULT, null);
      } catch (_e) {}
    }

    const bus = Gio.bus_get_sync(Gio.BusType.SESSION, null);
    const busName = "org.waycompose.CosmicHardwareTray";

    const sniObj = Gio.DBusExportedObject.wrapJSObject(SNI_XML, {
      get Category() { return "Hardware"; },
      get Id() { return "waycompose-macos-hw-settings"; },
      get Title() { return "macOS Hardware Settings"; },
      get Status() { return "Active"; },
      get IconName() { return "preferences-desktop-display"; },
      get Menu() { return "/MenuBar"; },
      get ItemIsMenu() { return false; },
      Activate(_x, _y) { spawnCmd(["/usr/bin/waycompose-macos-hw-settings"]); },
      SecondaryActivate(_x, _y) { spawnCmd(["/usr/bin/waycompose-macos-apps-manager"]); },
      ContextMenu(_x, _y) {},
      Scroll(_delta, _orientation) {},
    });
    sniObj.export(bus, "/StatusNotifierItem");

    function itemVariant(it) {
      return new GLib.Variant("(ia{sv}av)", [
        it.id,
        {
          label: new GLib.Variant("s", it.label),
          enabled: new GLib.Variant("b", true),
          visible: new GLib.Variant("b", true),
        },
        [],
      ]);
    }

    const menuObj = Gio.DBusExportedObject.wrapJSObject(MENU_XML, {
      get Version() { return 3; },
      get Status() { return "normal"; },
      GetLayout(_parentId, _depth, _props) {
        try {
          return [1, [0, { "children-display": new GLib.Variant("s", "submenu") }, ITEMS.map(itemVariant)]];
        } catch (_e) {
          return [1, [0, {}, []]];
        }
      },
      GetGroupProperties(ids, _props) {
        try {
          if (!Array.isArray(ids)) return [];
          const wanted = new Set(ids);
          return ITEMS.filter((it) => wanted.has(it.id)).map((it) => [
            it.id,
            {
              label: new GLib.Variant("s", it.label),
              enabled: new GLib.Variant("b", true),
              visible: new GLib.Variant("b", true),
            },
          ]);
        } catch (_e) {
          return [];
        }
      },
      Event(id, eventId, _data, _ts) {
        try {
          if (eventId !== "clicked") return;
          const found = ITEMS.find((it) => it.id === id);
          if (found) spawnCmd(found.cmd);
        } catch (_e) {}
      },
      AboutToShow(_id) { return false; },
    });
    menuObj.export(bus, "/MenuBar");

    function registerWatcher(dest) {
      try {
        bus.call(
          dest,
          "/StatusNotifierWatcher",
          "org.kde.StatusNotifierWatcher",
          "RegisterStatusNotifierItem",
          new GLib.Variant("(s)", [busName]),
          null,
          Gio.DBusCallFlags.NO_AUTO_START,
          3000,
          null,
          (conn, res) => {
            try {
              conn.call_finish(res);
            } catch (_e) {}
          },
        );
      } catch (_e) {}
    }

    const loop = new GLib.MainLoop(null, false);
    const ownId = Gio.bus_own_name_on_connection(
      bus,
      busName,
      Gio.BusNameOwnerFlags.NONE,
      () => {
        registerWatcher("com.system76.CosmicStatusNotifierWatcher");
        registerWatcher("org.kde.StatusNotifierWatcher");
      },
      () => {},
    );
    const watchId = Gio.bus_watch_name_on_connection(
      bus,
      "com.system76.CosmicStatusNotifierWatcher",
      Gio.BusNameWatcherFlags.NONE,
      () => registerWatcher("com.system76.CosmicStatusNotifierWatcher"),
      () => {},
    );
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 15, () => { loop.quit(); return GLib.SOURCE_REMOVE; });
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 2, () => { loop.quit(); return GLib.SOURCE_REMOVE; });
    loop.run();
    try { Gio.bus_unwatch_name(watchId); } catch (_e) {}
    try { Gio.bus_unown_name(ownId); } catch (_e) {}
    try { menuObj.unexport(); } catch (_e) {}
    try { sniObj.unexport(); } catch (_e) {}
    EOF
    chmod +x "$out/usr/bin/waycompose-cosmic-hw-tray.mjs"

    cat > "$out/usr/bin/waycompose-touchid-demo" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    echo "Waycompose Touch ID Demo (fprintd-verify)"
    echo "Place your finger on the Touch ID sensor when prompted..."
    echo
    /usr/bin/fprintd-verify "$@"
    rc=$?
    echo
    echo "Exit status: $rc"
    read -r -p "Press Enter to close..." _
    exit "$rc"
    EOF
    chmod +x "$out/usr/bin/waycompose-touchid-demo"

    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${guestApps.coreutils}/bin/echo "$out/bin/echo"
    ln -s ${guestApps.coreutils}/bin/true "$out/bin/true"
    ln -s /bin/true "$out/usr/bin/true"
    ln -s ${guestApps.coreutils}/bin/sleep "$out/bin/sleep"

    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    export PYTHONPATH="${guestApps.python3Packages.pygobject3}/${guestApps.python3.sitePackages}:${guestApps.python3Packages.pycairo}/${guestApps.python3.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${guestApps.python3}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-apps-manager"
    # Localized Waycompose utility .desktop entries inside COSMIC App Library & Launcher.
    cat > "$out/usr/share/waycompose/applications/waycompose-macos-apps-manager.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=macOS Apps Manager
    Name[ar]=مدير تطبيقات macOS
    Name[cs]=Správce aplikací macOS
    Name[de]=macOS-App-Manager
    Name[es]=Gestor de apps de macOS
    Name[fr]=Gestionnaire d'apps macOS
    Name[hi]=macOS ऐप प्रबंधक
    Name[it]=Gestore app macOS
    Name[ja]=macOSアプリマネージャー
    Name[ko]=macOS 앱 관리자
    Name[nl]=macOS-appbeheerder
    Name[pl]=Menedżer aplikacji macOS
    Name[pt_BR]=Gerenciador de apps macOS
    Name[ru]=Диспетчер приложений macOS
    Name[sv]=macOS-apphanterare
    Name[th]=ตัวจัดการแอป macOS
    Name[tr]=macOS Uygulama Yöneticisi
    Name[uk]=Диспетчер програм macOS
    Name[vi]=Trình quản lý ứng dụng macOS
    Name[zh_CN]=macOS 应用管理器
    Name[zh_TW]=macOS 應用程式管理員
    Comment=View, manage, and quit running or background macOS applications
    Exec=/usr/bin/waycompose-macos-apps-manager
    Icon=utilities-system-monitor
    Categories=Settings;HardwareSettings;System;X-COSMIC-Settings;Utility;
    Keywords=macos;waycompose;apple;apps;manager;quit;processes;
    EOF

    mkdir -p "$out/usr/share/waycompose/hw-settings"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-hw-settings}/* "$out/usr/share/waycompose/hw-settings/"
    cat > "$out/usr/bin/waycompose-macos-hw-settings" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    export PYTHONPATH="${guestApps.python3Packages.pygobject3}/${guestApps.python3.sitePackages}:${guestApps.python3Packages.pycairo}/${guestApps.python3.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${guestApps.python3}/bin/python3 /usr/share/waycompose/hw-settings/waycompose-macos-hw-settings.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-hw-settings"
    cat > "$out/usr/share/waycompose/applications/waycompose-macos-hw-settings.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=macOS Hardware Settings
    Name[ar]=إعدادات عتاد macOS
    Name[cs]=Nastavení hardwaru macOS
    Name[de]=macOS-Hardwareeinstellungen
    Name[es]=Ajustes de hardware de macOS
    Name[fr]=Paramètres matériel macOS
    Name[hi]=macOS हार्डवेयर सेटिंग्स
    Name[it]=Impostazioni hardware macOS
    Name[ja]=macOS ハードウェア設定
    Name[ko]=macOS 하드웨어 설정
    Name[nl]=macOS-hardware-instellingen
    Name[pl]=Ustawienia sprzętu macOS
    Name[pt_BR]=Configurações de hardware do macOS
    Name[ru]=Настройки оборудования macOS
    Name[sv]=macOS-hårdvaruinställningar
    Name[th]=การตั้งค่าฮาร์ดแวร์ macOS
    Name[tr]=macOS Donanım Ayarları
    Name[uk]=Налаштування обладнання macOS
    Name[vi]=Cài đặt phần cứng macOS
    Name[zh_CN]=macOS 硬件设置
    Name[zh_TW]=macOS 硬體設定
    Comment=Configure Apple True Tone, Night Shift, Auto-Brightness, Keyboard Backlight, Permissions, Full-Shell, and Window Decorations
    Exec=/usr/bin/waycompose-macos-hw-settings
    Icon=preferences-desktop-display
    Categories=Settings;HardwareSettings;System;X-COSMIC-Settings;
    Keywords=macos;waycompose;apple;true tone;night shift;auto-brightness;keyboard backlight;permissions;full shell;decorations;hardware;
    EOF

    # Default COSMIC Dock favorites pinning macOS Hardware Settings & Apps Manager
    # alongside COSMIC core utilities for immediate 1-click access.
    mkdir -p "$out/usr/share/waycompose/cosmic/com.system76.CosmicAppList/v1"
    cat > "$out/usr/share/waycompose/cosmic/com.system76.CosmicAppList/v1/favorites" <<'EOF'
    [
        "com.system76.CosmicFiles",
        "com.system76.CosmicTerm",
        "com.system76.CosmicSettings",
        "waycompose-macos-hw-settings",
        "waycompose-macos-apps-manager",
    ]
    EOF

    cat > "$out/usr/share/waycompose/applications/waycompose-touchid-demo.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=Touch ID Demo
    Name[ar]=تجربة Touch ID
    Name[cs]=Ukázka Touch ID
    Name[de]=Touch ID-Demo
    Name[es]=Demo de Touch ID
    Name[fr]=Démo Touch ID
    Name[hi]=Touch ID डेमो
    Name[it]=Demo Touch ID
    Name[ja]=Touch ID デモ
    Name[ko]=Touch ID 데모
    Name[nl]=Touch ID-demo
    Name[pl]=Demo Touch ID
    Name[pt_BR]=Demonstração do Touch ID
    Name[ru]=Демо Touch ID
    Name[sv]=Touch ID-demo
    Name[th]=สาธิต Touch ID
    Name[tr]=Touch ID Demosu
    Name[uk]=Демо Touch ID
    Name[vi]=Demo Touch ID
    Name[zh_CN]=Touch ID 演示
    Name[zh_TW]=Touch ID 示範
    Comment=Verify your fingerprint with macOS Touch ID via fprintd-verify
    Exec=${guestApps.cosmic-term}/bin/cosmic-term -e /usr/bin/waycompose-touchid-demo
    Icon=fingerprint
    Categories=System;Utility;Security;
    Terminal=false
    EOF

    # Zero-window click-to-launch latency probe + AT-SPI2 automated UI test suite.
    cat > "$out/usr/bin/waycompose-launch-probe" <<'EOF'
    #!${guestApps.python3}/bin/python3 -S
    import json, os, sys, tempfile, time
    out = os.environ.get("WC_LAUNCH_PROBE_OUT") or "/tmp/wc-launch-probe.json"
    payload = {
        "clock_monotonic_ns": time.clock_gettime_ns(time.CLOCK_MONOTONIC),
        "epoch_ms": int(time.time() * 1000),
        "pid": os.getpid(),
        "argv": sys.argv,
    }
    out_dir = os.path.dirname(os.path.abspath(out))
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=out_dir, prefix=".wc-launch-probe.", delete=False) as f:
            tmp = f.name
            json.dump(payload, f)
        os.replace(tmp, out)
        tmp = None
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    EOF
    chmod +x "$out/usr/bin/waycompose-launch-probe"
    cat > "$out/usr/share/applications/waycompose-launch-probe.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=Waycompose Launch Probe
    Comment=Measure click-to-launch latency
    Exec=/usr/bin/waycompose-launch-probe
    Categories=Utility;
    NoDisplay=false
    Terminal=false
    EOF
    cp -r ${../../crates/wc-hl-container/assets/waycompose-ui-test}/* "$out/usr/share/waycompose/ui-test/"
    cat > "$out/usr/bin/waycompose-ui-test" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    exec ${guestApps.python3}/bin/python3 /usr/share/waycompose/ui-test/suite.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-ui-test"

    cat > "$out/usr/share/waycompose/applications/waycompose-toggle-full-shell.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=Toggle Full Shell Mode
    Name[ar]=تبديل وضع الصدفة الكاملة
    Name[cs]=Přepnout celoobrazovkový režim shellu
    Name[de]=Vollbild-Shell-Modus umschalten
    Name[es]=Alternar modo de shell completo
    Name[fr]=Basculer en mode shell plein écran
    Name[hi]=पूर्ण शेल मोड टॉगल करें
    Name[it]=Attiva/disattiva modalità shell completa
    Name[ja]=フルシェルモードを切り替え
    Name[ko]=전체 셸 모드 전환
    Name[nl]=Volledige shell-modus schakelen
    Name[pl]=Przełącz tryb pełnej powłoki
    Name[pt_BR]=Alternar modo shell completo
    Name[ru]=Переключить полноэкранный режим оболочки
    Name[sv]=Växla fullskärmsskal-läge
    Name[th]=สลับโหมดเชลล์เต็มหน้าจอ
    Name[tr]=Tam Kabuk Modunu Değiştir
    Name[uk]=Перемкнути повноекранний режим оболонки
    Name[vi]=Chuyển đổi chế độ toàn màn hình
    Name[zh_CN]=切换全屏桌面模式
    Name[zh_TW]=切換全螢幕桌面模式
    Comment=Toggle borderless full-screen Sole-WM shell mode on the current macOS Desktop Space
    Exec=/usr/bin/waycompose-toggle-full-shell toggle
    Icon=view-fullscreen
    Categories=System;Utility;
    Terminal=false
    EOF

    cat > "$out/usr/share/waycompose/applications/waycompose-toggle-macos-decorations.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=Toggle macOS Window Decorations
    Name[ar]=تبديل إطارات نوافذ macOS
    Name[cs]=Přepnout dekorace oken macOS
    Name[de]=macOS-Fensterdekorationen umschalten
    Name[es]=Alternar decoraciones de ventanas de macOS
    Name[fr]=Basculer les décorations de fenêtres macOS
    Name[hi]=macOS विंडो सजावट टॉगल करें
    Name[it]=Attiva/disattiva decorazioni finestre macOS
    Name[ja]=macOS ウィンドウ装飾を切り替え
    Name[ko]=macOS 창 장식 전환
    Name[nl]=macOS-vensterdecoraties schakelen
    Name[pl]=Przełącz dekoracje okien macOS
    Name[pt_BR]=Alternar decorações de janela do macOS
    Name[ru]=Переключить оформление окон macOS
    Name[sv]=Växla fönsterdekorationer för macOS
    Name[th]=สลับการตกแต่งหน้าต่าง macOS
    Name[tr]=macOS Pencere Süslemelerini Değiştir
    Name[uk]=Перемкнути оформлення вікон macOS
    Name[vi]=Chuyển đổi viền cửa sổ macOS
    Name[zh_CN]=切换 macOS 窗口装饰
    Name[zh_TW]=切換 macOS 視窗裝飾
    Comment=Toggle native macOS titlebars and window decorations on proxied macOS windows
    Exec=/usr/bin/waycompose-toggle-macos-decorations toggle
    Icon=preferences-system-windows
    Categories=System;Utility;
    Terminal=false
    EOF

    cat > "$out/usr/share/waycompose/applications/waycompose-webkit-browser.desktop" <<'EOF'
    [Desktop Entry]
    Type=Application
    Name=Safari WebKit (Native Wayland)
    Name[ar]=Safari WebKit (Wayland أصلي)
    Name[cs]=Safari WebKit (nativní Wayland)
    Name[de]=Safari WebKit (Natives Wayland)
    Name[es]=Safari WebKit (Wayland nativo)
    Name[fr]=Safari WebKit (Wayland natif)
    Name[hi]=Safari WebKit (नेटिव Wayland)
    Name[it]=Safari WebKit (Wayland nativo)
    Name[ja]=Safari WebKit（ネイティブ Wayland）
    Name[ko]=Safari WebKit (네이티브 Wayland)
    Name[nl]=Safari WebKit (Native Wayland)
    Name[pl]=Safari WebKit (natywny Wayland)
    Name[pt_BR]=Safari WebKit (Wayland nativo)
    Name[ru]=Safari WebKit (нативный Wayland)
    Name[sv]=Safari WebKit (inbyggt Wayland)
    Name[th]=Safari WebKit (Wayland เนทีฟ)
    Name[tr]=Safari WebKit (Yerel Wayland)
    Name[uk]=Safari WebKit (нативний Wayland)
    Name[vi]=Safari WebKit (Wayland gốc)
    Name[zh_CN]=Safari WebKit（原生 Wayland）
    Name[zh_TW]=Safari WebKit（原生 Wayland）
    Comment=Native macOS WebKit browser rendering directly into COSMIC Wayland
    Exec=/usr/bin/wc-webkit-browser %u
    Icon=web-browser
    StartupWMClass=org.waycompose.WebKitBrowser
    Categories=Network;WebBrowser;
    MimeType=text/html;x-scheme-handler/http;x-scheme-handler/https;
    Terminal=false
    EOF

    # Portal backend selection for COSMIC (prefer xdg-desktop-portal-cosmic, fallback to gtk).
    if [ -f "${guestApps.xdg-desktop-portal-cosmic}/share/xdg-desktop-portal/cosmic-portals.conf" ]; then
      ln -s "${guestApps.xdg-desktop-portal-cosmic}/share/xdg-desktop-portal/cosmic-portals.conf" \
        "$out/etc/xdg/xdg-desktop-portal/cosmic-portals.conf"
    else
      cat > "$out/etc/xdg/xdg-desktop-portal/cosmic-portals.conf" <<'EOF'
    [preferred]
    default=cosmic;gtk;
    EOF
    fi

    # Install guest macOS app launcher CLI (`/usr/bin/wc-macos-app-launch`).
    ${if guestMacosAppLaunch != null then ''
    ln -s ${guestMacosAppLaunch}/bin/wc-macos-app-launch "$out/usr/bin/wc-macos-app-launch"
    '' else ''
    cat > "$out/usr/bin/wc-macos-app-launch.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';

    let bundleId = "";
    let appPath = "";
    let mode = null;
    let callerVpidOverride = null;
    let socketOverride = null;
    let waylandOverride = null;
    let verbose = false;
    const appArgs = [];
    let positionalOnly = false;
    for (let i = 0; i < ARGV.length; i++) {
      const a = ARGV[i];
      if (positionalOnly) { appArgs.push(a); continue; }
      if (a === "--") positionalOnly = true;
      else if (a === "--bundle-id" && i + 1 < ARGV.length) bundleId = ARGV[++i];
      else if (a === "--app-path" && i + 1 < ARGV.length) appPath = ARGV[++i];
      else if (a === "--mode" && i + 1 < ARGV.length) mode = ARGV[++i];
      else if (a === "--caller-vpid" && i + 1 < ARGV.length) callerVpidOverride = Number.parseInt(ARGV[++i], 10);
      else if (a === "--socket" && i + 1 < ARGV.length) socketOverride = ARGV[++i];
      else if (a === "--wayland-display" && i + 1 < ARGV.length) waylandOverride = ARGV[++i];
      else if (a === "--verbose" || a === "-v") verbose = true;
      else if (!a.startsWith("-")) appArgs.push(a);
    }
    if (!appPath) {
      printerr("wc-macos-app-launch: missing required --app-path");
      imports.system.exit(2);
    }
    if (mode === "passthrough" && appPath.endsWith(".app") && bundleId && !bundleId.startsWith("drm-hole-punch:")) {
      bundleId = "drm-hole-punch:" + bundleId;
    }
    const xdgRuntime = GLib.getenv("XDG_RUNTIME_DIR") || "";
    const rawCandidates = [
      socketOverride,
      GLib.getenv("HL_CONTAINER_SOCKET"),
      "/run/waycompose-host/wc-hl-cosmic.mgr.sock",
      xdgRuntime ? (xdgRuntime + "/wc-hl-cosmic.mgr.sock") : null,
    ].filter(Boolean);
    const candidates = [...new Set(rawCandidates)];
    if (candidates.length === 0) {
      printerr("wc-macos-app-launch: HL_CONTAINER_SOCKET is not set");
      imports.system.exit(1);
    }
    const existingCandidates = candidates.filter(p => GLib.file_test(p, GLib.FileTest.EXISTS));
    const tryPaths = existingCandidates.length > 0 ? existingCandidates : candidates;
    const waylandDisplay = waylandOverride ?? (GLib.getenv("WAYLAND_DISPLAY") || "");
    const envVpid = Number.parseInt(GLib.getenv("HL_CALLER_VPID") || "", 10);
    const selfVpid = new Gio.Credentials().get_unix_pid();
    const isValidVpid = v => Number.isInteger(v) && v >= 0 && v <= 0x7fffffff;
    const callerVpid = isValidVpid(callerVpidOverride)
      ? callerVpidOverride
      : (isValidVpid(envVpid) && envVpid > 0 ? envVpid : (isValidVpid(selfVpid) ? selfVpid : 0));
    const enc = new TextEncoder();
    const parts = [];
    const pushU16 = v => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); parts.push(b); };
    const pushI32 = v => { const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, v, true); parts.push(b); };
    const pushU32 = v => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); parts.push(b); };
    const pushStr = s => { const bytes = enc.encode(s); pushU32(bytes.length); parts.push(bytes); };
    pushU16(64); // OP_MACOS_LAUNCH_APP
    pushI32(callerVpid);
    pushStr(bundleId);
    pushStr(appPath);
    pushStr(waylandDisplay);
    pushU32(appArgs.length);
    for (const arg of appArgs) pushStr(arg);
    const bodyLen = parts.reduce((acc, p) => acc + p.length, 0);
    const frame = new Uint8Array(4 + bodyLen);
    new DataView(frame.buffer).setUint32(0, bodyLen, true);
    let off = 4;
    for (const p of parts) { frame.set(p, off); off += p.length; }
    const MAX_REPLY_BYTES = 1048576;
    function readExact(ins, total) {
      const out = new Uint8Array(total);
      let got = 0;
      while (got < total) {
        const chunk = ins.read_bytes(total - got, null).toArray();
        if (chunk.length === 0) return null;
        out.set(chunk, got);
        got += chunk.length;
      }
      return out;
    }
    const client = new Gio.SocketClient();
    let conn = null;
    let lastErr = null;
    for (const p of tryPaths) {
      try {
        conn = client.connect(Gio.UnixSocketAddress.new(p), null);
        break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!conn) {
      printerr("wc-macos-app-launch: failed to connect to " + tryPaths.join(", ") + ": " + (lastErr ? lastErr.message : "no socket"));
      imports.system.exit(1);
    }
    try {
      conn.get_output_stream().write_all(frame, null);
      const ins = conn.get_input_stream();
      const hdr = readExact(ins, 4);
      if (!hdr) { printerr("wc-macos-app-launch: truncated reply header"); imports.system.exit(1); }
      const replyLen = new DataView(hdr.buffer, hdr.byteOffset, 4).getUint32(0, true);
      if (replyLen < 4 || replyLen > MAX_REPLY_BYTES) {
        printerr("wc-macos-app-launch: invalid reply length " + replyLen);
        imports.system.exit(1);
      }
      const reply = readExact(ins, replyLen);
      if (!reply) { printerr("wc-macos-app-launch: truncated reply body"); imports.system.exit(1); }
      const dv = new DataView(reply.buffer, reply.byteOffset, reply.byteLength);
      const status = dv.getInt32(0, true);
      if (status !== 0) {
        printerr("wc-macos-app-launch: failed to launch " + appPath + ": errno=" + status);
        imports.system.exit(1);
      }
      if (verbose && reply.byteLength >= 12) {
        const hostPid = dv.getInt32(8, true);
        print("launched pid=" + hostPid);
      }
    } catch (e) {
      printerr("wc-macos-app-launch: IPC error: " + (e && e.message ? e.message : e));
      imports.system.exit(1);
    } finally {
      try { conn.close(null); } catch (_e) {}
    }
    EOF
    cat > "$out/usr/bin/wc-macos-app-launch" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    exec ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-macos-app-launch.mjs "$@"
    EOF
    chmod +x "$out/usr/bin/wc-macos-app-launch"
    ''}

    # Graphics driver discovery without environment overrides.
    drivers="$out/run/opengl-driver"
    ln -s ${guestMesa}/share/glvnd/egl_vendor.d/50_mesa.json "$drivers/share/glvnd/egl_vendor.d/"
    ln -s ${guestIcd}/share/vulkan/icd.d/sv_icd.json "$drivers/share/vulkan/icd.d/"
    ln -s ${guestMesa}/lib/gbm/dri_gbm.so "$drivers/lib/gbm/"
    ln -s ${guestMesa}/lib/dri/zink_drv_video.so "$drivers/lib/dri/"
    ln -s ${guestMesa}/lib/dri/zink_drv_video.so "$drivers/lib/dri/svdrm_drv_video.so"
    cat > "$out/etc/drirc" <<'EOF'
    <driconf>
      <device driver="loader" kernel_driver="svdrm">
        <application name="all">
          <option name="dri_driver" value="zink"/>
        </application>
      </device>
    </driconf>
    EOF

    # Fonts, XKB, icons, wallpapers, terminfo, D-Bus (system + session), PipeWire, tmpfiles.d, and distro identity.
    ln -s ${cosmicFontsConf} "$out/etc/fonts/fonts.conf"
    ln -s ${guestApps.xkeyboard_config}/share/X11/xkb "$out/usr/share/X11/xkb"
    if [ -d "${guestApps.cosmic-icons}/share/icons/Cosmic" ]; then
      ln -s "${guestApps.cosmic-icons}/share/icons/Cosmic" "$out/usr/share/icons/Cosmic"
    fi
    if [ -d "${guestApps.pop-icon-theme}/share/icons/Pop" ]; then
      ln -s "${guestApps.pop-icon-theme}/share/icons/Pop" "$out/usr/share/icons/Pop"
    fi
    if [ -d "${guestApps.adwaita-icon-theme}/share/icons/Adwaita" ]; then
      ln -s "${guestApps.adwaita-icon-theme}/share/icons/Adwaita" "$out/usr/share/icons/Adwaita"
    fi
    if [ -d "${guestApps.hicolor-icon-theme}/share/icons/hicolor" ]; then
      ln -s "${guestApps.hicolor-icon-theme}/share/icons/hicolor" "$out/usr/share/icons/hicolor"
    fi
    if [ -d "${guestApps.cosmic-wallpapers}/share/backgrounds" ]; then
      cp -rs --no-preserve=mode "${guestApps.cosmic-wallpapers}/share/backgrounds/." "$out/usr/share/backgrounds/"
    fi
    (
      export LC_ALL=C
      for d in "${guestApps.ncurses}/share/terminfo"/[a-z0-9]; do
        [ -d "$d" ] && cp -rL --no-preserve=mode "$d" "$out/usr/share/terminfo/"
      done
    )
    ln -s ${dbusSystemConf} "$out/etc/dbus-1/system.conf"
    ln -s ${dbusSessionConf} "$out/etc/dbus-1/session.conf"
    # Expose PipeWire client.conf and companion configs under /etc/pipewire so
    # PIPEWIRE_CONFIG_DIR=/etc/pipewire satisfies cosmic-settings-daemon & clients.
    for pw_cfg in "${guestApps.pipewire}/share/pipewire"/*; do
      [ -e "$pw_cfg" ] || continue
      base="$(basename "$pw_cfg")"
      [ "$base" = "pipewire.conf" ] && continue
      ln -s "$pw_cfg" "$out/etc/pipewire/$base"
    done
    ln -s ${pipewireCosmicConf} "$out/etc/pipewire/pipewire.conf"
    ln -s ${guestApps.tzdata}/share/zoneinfo/UTC "$out/etc/localtime"
    ln -s ${guestApps.tzdata}/share/zoneinfo "$out/usr/share/zoneinfo"
    if [ -f "${guestApps.upower}/etc/UPower/UPower.conf" ]; then
      ln -s "${guestApps.upower}/etc/UPower/UPower.conf" "$out/etc/UPower/UPower.conf"
    fi
    if [ -f "${guestApps.polkit.out}/share/polkit-1/polkitd.conf" ]; then
      ln -s "${guestApps.polkit.out}/share/polkit-1/polkitd.conf" "$out/usr/share/polkit-1/polkitd.conf"
      ln -s "${guestApps.polkit.out}/share/polkit-1/polkitd.conf" "$out/etc/polkit-1/polkitd.conf"
    fi
    if [ -d "${guestApps.polkit.out}/share/polkit-1/rules.d" ]; then
      cp -rs --no-preserve=mode "${guestApps.polkit.out}/share/polkit-1/rules.d/." "$out/usr/share/polkit-1/rules.d/"
    fi
    for pkg in ${lib.concatMapStringsSep " " (p: "\"${p}\"") dbusSystemServicePackages}; do
      if [ -d "$pkg/share/polkit-1/actions" ]; then
        cp -rs --no-preserve=mode "$pkg/share/polkit-1/actions/." "$out/usr/share/polkit-1/actions/"
      fi
    done
    if [ -d "${guestApps.fprintd}/share/polkit-1/actions" ]; then
      cp -rs --no-preserve=mode "${guestApps.fprintd}/share/polkit-1/actions/." "$out/usr/share/polkit-1/actions/"
    fi

    # Standard PAM stacks wiring unmodified pam_fprintd.so to host Touch ID
    # via the net.reactivated.Fprint bridge in wc-macos-hw-dbus.
    cat > "$out/etc/pam.d/system-auth" <<'EOF'
    auth       sufficient   ${guestApps.fprintd}/lib/security/pam_fprintd.so
    auth       required     ${guestApps.linux-pam}/lib/security/pam_unix.so try_first_pass nullok
    account    required     ${guestApps.linux-pam}/lib/security/pam_unix.so
    password   required     ${guestApps.linux-pam}/lib/security/pam_unix.so
    session    required     ${guestApps.linux-pam}/lib/security/pam_unix.so
    EOF
    for pam_svc in sudo polkit-1; do
      cat > "$out/etc/pam.d/$pam_svc" <<'EOF'
    auth       include      system-auth
    account    include      system-auth
    password   include      system-auth
    session    include      system-auth
    EOF
    done

    # Upstream systemd tmpfiles.d (including x11.conf for root-owned /tmp/.X11-unix 01777).
    if [ -d "${guestApps.systemd}/example/tmpfiles.d" ]; then
      cp -rs --no-preserve=mode "${guestApps.systemd}/example/tmpfiles.d/." "$out/usr/lib/tmpfiles.d/"
    fi

    printf '0123456789abcdef0123456789abcdef\n' > "$out/etc/machine-id"
    cat > "$out/etc/os-release" <<'EOF'
    NAME="Darwin Subsystem for Linux"
    ID=darwin-subsystem-linux
    PRETTY_NAME="Darwin Subsystem for Linux (ARM64, rootless containerized COSMIC 1.9.0)"
    EOF
    cat > "$out/etc/hosts" <<'EOF'
    127.0.0.1 localhost
    ::1 localhost
    EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    shadow: files
    hosts: files dns
    EOF
    ln -s ${guestApps.cacert.hashed}/etc/ssl/certs/* "$out/etc/ssl/certs/"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-certificates.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-bundle.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/cert.pem"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/pki/tls/certs/ca-bundle.crt"
    ln -s ${guestApps.iana-etc}/etc/services "$out/etc/services"
    ln -s ${guestApps.iana-etc}/etc/protocols "$out/etc/protocols"
    touch "$out/etc/resolv.conf"
    cat > "$out/etc/passwd" <<'EOF'
    root:x:0:0:root:/root:/bin/sh
    messagebus:x:81:81:System message bus:/nonexistent:/bin/sh
    systemd-network:x:980:980:systemd Network Management:/nonexistent:/bin/sh
    systemd-resolve:x:981:981:systemd Resolver:/nonexistent:/bin/sh
    systemd-timesync:x:982:982:systemd Time Synchronization:/nonexistent:/bin/sh
    systemd-oom:x:983:983:systemd Userspace OOM Killer:/nonexistent:/bin/sh
    systemd-coredump:x:984:984:systemd Core Dumper:/nonexistent:/bin/sh
    systemd-journal-remote:x:985:985:systemd Journal Remote:/nonexistent:/bin/sh
    systemd-imds:x:986:986:systemd Instance Metadata:/nonexistent:/bin/sh
    avahi:x:987:987:Avahi mDNS/DNS-SD:/nonexistent:/bin/sh
    accounts:x:988:988:Accounts Service:/nonexistent:/bin/sh
    colord:x:989:989:Color Management:/nonexistent:/bin/sh
    geoclue:x:990:990:Geoclue:/nonexistent:/bin/sh
    polkituser:x:996:996:PolicyKit:/nonexistent:/bin/sh
    polkitd:x:997:997:polkit:/nonexistent:/bin/sh
    nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
    EOF
    cat > "$out/etc/group" <<'EOF'
    root:x:0:
    tty:x:5:
    wheel:x:10:
    audio:x:29:
    video:x:44:
    messagebus:x:81:
    input:x:104:
    render:x:105:
    netdev:x:108:
    systemd-journal:x:979:
    systemd-network:x:980:
    systemd-resolve:x:981:
    systemd-timesync:x:982:
    systemd-oom:x:983:
    systemd-coredump:x:984:
    systemd-journal-remote:x:985:
    systemd-imds:x:986:
    avahi:x:987:
    accounts:x:988:
    colord:x:989:
    geoclue:x:990:
    polkituser:x:996:
    polkitd:x:997:
    nogroup:x:65534:
    EOF
    cat > "$out/etc/shadow" <<'EOF'
    root:!:20000:0:99999:7:::
    messagebus:!:20000::::::
    systemd-network:!:20000::::::
    systemd-resolve:!:20000::::::
    systemd-timesync:!:20000::::::
    systemd-oom:!:20000::::::
    systemd-coredump:!:20000::::::
    systemd-journal-remote:!:20000::::::
    systemd-imds:!:20000::::::
    avahi:!:20000::::::
    accounts:!:20000::::::
    colord:!:20000::::::
    geoclue:!:20000::::::
    polkituser:!:20000::::::
    polkitd:!:20000::::::
    nobody:!:20000::::::
    EOF

    # Wire ALL upstream systemd --user base targets/slices from systemd itself,
    # preserving *.wants/*.requires symlinks (cp -rL turns wants symlinks into
    # regular files that systemd ignores).
    if [ -d "${guestApps.systemd}/example/systemd/user" ]; then
      cp -rfP --no-preserve=mode "${guestApps.systemd}/example/systemd/user/." "$out/usr/lib/systemd/user/"
    fi

    # Wire ALL upstream COSMIC / PipeWire / WirePlumber / portal / dconf / gvfs /
    # gnome-keyring / gcr / at-spi2-core / xdg-user-dirs user units
    # (including cosmic-session.target and com.system76.CosmicStatusNotifierWatcher.service).
    for pkg in ${lib.concatMapStringsSep " " (p: "\"${p}\"") systemdUserUnitPackages}; do
      for subdir in lib/systemd/user share/systemd/user; do
        if [ -d "$pkg/$subdir" ]; then
          cp -rfP --no-preserve=mode "$pkg/$subdir/." "$out/usr/lib/systemd/user/"
        fi
      done
    done

    # Standard dbus.socket + dbus.service user units (Nixpkgs dbus leaves these to NixOS).
    cat > "$out/usr/lib/systemd/user/dbus.socket" <<'EOF'
    [Unit]
    Description=D-Bus User Message Bus Socket
    DefaultDependencies=no
    Conflicts=shutdown.target
    Before=shutdown.target

    [Socket]
    ListenStream=%t/bus
    EOF
    cat > "$out/usr/lib/systemd/user/dbus.service" <<'EOF'
    [Unit]
    Description=D-Bus User Message Bus
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    Type=notify
    NotifyAccess=main
    StandardOutput=inherit
    StandardError=inherit
    Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus
    ExecStart=${guestApps.dbus}/bin/dbus-daemon --address=systemd: --nofork --nopidfile --systemd-activation --config-file=/etc/dbus-1/session.conf
    TimeoutStopSec=2s
    EOF

    # Propagate host macOS audio, dictation, and session variables to systemd --user
    # and D-Bus activation environments before PipeWire and cosmic-session start.
    cat > "$out/usr/lib/systemd/user/waycompose-pulse-env.service" <<'EOF'
    [Unit]
    Description=Propagate macOS Session Audio & Dictation Environment to systemd and D-Bus
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service
    Before=pipewire.service wireplumber.service waycompose-cosmic-session.service cosmic-session.target graphical-session-pre.target
    ConditionEnvironment=!WC_LAUNCHER_ENV_SYNCED=1

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'vars=("DICTATION_API_HOME=%t/dictation-api"); if [ -S "%t/pulse/native" ]; then vars+=("PULSE_SERVER=unix:%t/pulse/native" "PULSE_COOKIE=%t/pulse/cookie"); fi; if [ -S "%t/pipewire-0" ]; then vars+=("PIPEWIRE_RUNTIME_DIR=%t" "PIPEWIRE_REMOTE=pipewire-0"); fi; for k in HL_CONTAINER_SOCKET WC_SESSION_ID WC_HOST_COSMIC_SOCKET WC_HOLES_SOCKET WC_CONTROL_SOCKET WC_BRIDGE_SOCKET WC_RFKILL_STATE_FILE; do if [ -n "''${!k:-}" ]; then vars+=("$k=''${!k}"); fi; done; ${guestApps.systemd}/bin/systemctl --user set-environment "''${vars[@]}" || true; ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd "''${vars[@]}" || true'
    EOF

    cat > "$out/usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service" <<'EOF'
    [Unit]
    Description=Sync macOS CoreAudio Device Icons & Form Factors into PipeWire
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service waycompose-pulse-env.service pipewire.service
    PartOf=pipewire.service
    Conflicts=shutdown.target
    Before=shutdown.target
    ConditionPathExists=!%t/.wc-host-pipewire
    ConditionPathExists=%t/pulse/native

    [Service]
    Type=simple
    ExecStart=/usr/bin/wc-pw-audio-meta-sync
    Restart=on-failure
    RestartSec=2s
    TimeoutStopSec=2s
    EOF

    cat > "$out/usr/lib/systemd/user/waycompose-cosmic-logout-guard.service" <<'EOF'
    [Unit]
    Description=Waycompose COSMIC Pre-Logout Unsaved macOS App Guard
    DefaultDependencies=no
    After=waycompose-cosmic-session.service cosmic-session.target graphical-session.target
    PartOf=cosmic-session.target graphical-session.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=/bin/true
    ExecStop=/usr/bin/waycompose-cosmic-logout --check-only
    TimeoutStopSec=8s
    EOF

    cat > "$out/usr/lib/systemd/user/waycompose-cosmic-hw-tray.service" <<'EOF'
    [Unit]
    Description=Waycompose COSMIC Panel Quick-Launch Tray for macOS Hardware & Apps
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service cosmic-session.target graphical-session.target
    PartOf=graphical-session.target
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    Type=simple
    ExecStart=${guestApps.gjs}/bin/gjs -m /usr/bin/waycompose-cosmic-hw-tray.mjs
    Restart=on-failure
    RestartSec=2s
    TimeoutStopSec=2s
    EOF

    # Launch unmodified upstream cosmic-session directly under systemd --user.
    cat > "$out/usr/lib/systemd/user/waycompose-cosmic-session.service" <<'EOF'
    [Unit]
    Description=Waycompose System76 COSMIC 1.9.0 Session
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service waycompose-pulse-env.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    Type=simple
    StandardOutput=append:%t/hl-cosmic.log
    StandardError=append:%t/hl-cosmic.log
    ExecStart=${guestApps.cosmic-session}/bin/cosmic-session
    ExecStopPost=-/usr/bin/waycompose-cosmic-logout --post-exit
    TimeoutStopSec=2s
    EOF

    # Enable core user session sockets, PulseAudio env propagation, and WirePlumber.
    ln -sf /usr/lib/systemd/user/dbus.socket "$out/etc/systemd/user/sockets.target.wants/dbus.socket"
    ln -sf /usr/lib/systemd/user/dbus.service "$out/etc/systemd/user/default.target.wants/dbus.service"
    ln -sf /usr/lib/systemd/user/waycompose-pulse-env.service "$out/etc/systemd/user/default.target.wants/waycompose-pulse-env.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/pipewire.service.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/default.target.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-cosmic-logout-guard.service "$out/etc/systemd/user/default.target.wants/waycompose-cosmic-logout-guard.service"
    ln -sf /usr/lib/systemd/user/waycompose-cosmic-hw-tray.service "$out/etc/systemd/user/default.target.wants/waycompose-cosmic-hw-tray.service"
    if [ -e "$out/usr/lib/systemd/user/pipewire.socket" ]; then
      ln -sf /usr/lib/systemd/user/pipewire.socket "$out/etc/systemd/user/sockets.target.wants/pipewire.socket"
    fi
    if [ -e "$out/usr/lib/systemd/user/pipewire.service" ]; then
      ln -sf /usr/lib/systemd/user/pipewire.service "$out/etc/systemd/user/default.target.wants/pipewire.service"
    fi
    if [ -e "$out/usr/lib/systemd/user/wireplumber.service" ]; then
      ln -sf /usr/lib/systemd/user/wireplumber.service "$out/etc/systemd/user/pipewire.service.wants/wireplumber.service"
      ln -sf /usr/lib/systemd/user/wireplumber.service "$out/etc/systemd/user/default.target.wants/wireplumber.service"
    fi
    if [ -e "$out/usr/lib/systemd/user/at-spi-dbus-bus.service" ]; then
      ln -sf /usr/lib/systemd/user/at-spi-dbus-bus.service "$out/etc/systemd/user/default.target.wants/at-spi-dbus-bus.service"
    fi

    # Skip container PipeWire/WirePlumber when host native macOS PipeWire
    # (WC_AUDIO_BACKEND=pipewire) is bind-mounted at %t/pipewire-0.
    for unit in pipewire.socket pipewire.service wireplumber.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pipewire-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/.wc-host-pipewire
    EOF
    done

    # Prevent pipewire-pulse from ever binding over host macOS PulseAudio at %t/pulse/native.
    # Use a dedicated sentinel rather than !%t/pulse/native so pipewire-pulse.socket
    # does not block socket activation of pipewire-pulse.service when host pulse is absent.
    for unit in pipewire-pulse.socket pipewire-pulse.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pulse-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/.wc-host-pulse
    EOF
    done

    cat > "$out/usr/bin/wc-logind-session.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';
    import GLibUnix from 'gi://GLibUnix';

    const [uidStr, outPath] = ARGV;
    const uid = Number.parseInt(uidStr || "", 10);
    if (!/^[0-9]+$/.test(uidStr || "") || !Number.isInteger(uid) || uid < 0 || uid > 0xffffffff || !outPath) {
      printerr("wc-logind-session: usage: wc-logind-session.mjs <uid> <out-path>");
      imports.system.exit(2);
    }
    const bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, null);
    const params = new GLib.Variant('(uusssssussbssa(sv))', [
      uid, 0, "waycompose", "wayland", "user", "cosmic", "seat0",
      0, "", "", false, "", "", [],
    ]);
    const [reply, outFdList] = bus.call_with_unix_fd_list_sync(
      'org.freedesktop.login1',
      '/org/freedesktop/login1',
      'org.freedesktop.login1.Manager',
      'CreateSession',
      params,
      new GLib.VariantType('(soshusub)'),
      Gio.DBusCallFlags.NONE,
      10000,
      null,
      null,
    );
    const sessionId = reply.get_child_value(0).get_string()[0];
    GLib.file_set_contents(outPath, sessionId + "\n");
    const loop = new GLib.MainLoop(null, false);
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 15, () => { loop.quit(); return false; });
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 2, () => { loop.quit(); return false; });
    loop.run();
    void outFdList;
    EOF

    cat > "$out/usr/bin/wc-systemd1-shim.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';
    import GLibUnix from 'gi://GLibUnix';

    const readyPath = ARGV[0] || "";
    const login1ReadyPath = ARGV[1] || "/run/dbus/.login1-ready";
    const sessionUidStr = ARGV[2] || "";
    const sessionOutPath = ARGV[3] || "";
    const sessionDesktop = ARGV[4] || "cosmic";
    let sessionFdList = null;

    const MANAGER_XML = `
    <node>
      <interface name="org.freedesktop.systemd1.Manager">
        <method name="Subscribe"/>
        <method name="Unsubscribe"/>
        <method name="StartUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="s" name="mode" direction="in"/>
          <arg type="o" name="job" direction="out"/>
        </method>
        <method name="StartTransientUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="s" name="mode" direction="in"/>
          <arg type="a(sv)" name="properties" direction="in"/>
          <arg type="a(sa(sv))" name="aux" direction="in"/>
          <arg type="o" name="job" direction="out"/>
        </method>
        <method name="StopUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="s" name="mode" direction="in"/>
          <arg type="o" name="job" direction="out"/>
        </method>
        <method name="KillUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="s" name="whom" direction="in"/>
          <arg type="i" name="signal" direction="in"/>
        </method>
        <method name="GetUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="o" name="unit" direction="out"/>
        </method>
        <method name="LoadUnit">
          <arg type="s" name="name" direction="in"/>
          <arg type="o" name="unit" direction="out"/>
        </method>
        <method name="ListUnits">
          <arg type="a(ssssssouso)" name="units" direction="out"/>
        </method>
        <method name="RefUnit">
          <arg type="s" name="name" direction="in"/>
        </method>
        <method name="UnrefUnit">
          <arg type="s" name="name" direction="in"/>
        </method>
        <method name="ResetFailed"/>
        <method name="ResetFailedUnit">
          <arg type="s" name="name" direction="in"/>
        </method>
        <signal name="JobRemoved">
          <arg type="u" name="id"/>
          <arg type="o" name="job"/>
          <arg type="s" name="unit"/>
          <arg type="s" name="result"/>
        </signal>
        <signal name="UnitRemoved">
          <arg type="s" name="unit"/>
          <arg type="o" name="path"/>
        </signal>
        <property name="Version" type="s" access="read"/>
        <property name="SystemState" type="s" access="read"/>
      </interface>
    </node>`;

    const UNIT_XML = `
    <node>
      <interface name="org.freedesktop.systemd1.Unit">
        <property name="Id" type="s" access="read"/>
        <property name="Description" type="s" access="read"/>
        <property name="LoadState" type="s" access="read"/>
        <property name="ActiveState" type="s" access="read"/>
        <property name="SubState" type="s" access="read"/>
      </interface>
    </node>`;

    const SCOPE_XML = `
    <node>
      <interface name="org.freedesktop.systemd1.Scope">
        <method name="Abandon"/>
      </interface>
    </node>`;

    const MAX_UNIT_NAME_LEN = 256;
    const MAX_UNITS = 1024;
    const utf8Enc = new TextEncoder();

    function isValidUnitName(name) {
      return typeof name === "string" && name.length > 0 && name.length <= MAX_UNIT_NAME_LEN && !name.includes("\0");
    }

    function unitPathFromName(name) {
      let out = "/org/freedesktop/systemd1/unit/";
      const bytes = utf8Enc.encode(name);
      for (let i = 0; i < bytes.length; i++) {
        const c = bytes[i];
        const isAlnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
        if (isAlnum) out += String.fromCharCode(c);
        else out += "_" + c.toString(16).padStart(2, "0");
      }
      return out;
    }

    const bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, null);
    let nextJobId = 1;
    function allocJobId() {
      const id = nextJobId;
      nextJobId = nextJobId >= 0xffffffff ? 1 : nextJobId + 1;
      return id;
    }
    const units = new Map();
    const STATIC_UNITS = new Set([
      "poweroff.target",
      "reboot.target",
      "halt.target",
      "kexec.target",
      "soft-reboot.target",
      "suspend.target",
      "hibernate.target",
      "hybrid-sleep.target",
      "suspend-then-hibernate.target",
      "sleep.target",
      "shutdown.target",
      "exit.target",
      "graphical.target",
      "multi-user.target",
    ]);
    let mgrExported = null;

    const HOST_POWER_DISABLED_MSG =
      "Host power control is disabled; enable WC_ALLOW_HOST_POWER=1 or use Waycompose Hardware Settings to opt in";
    const POWER_TARGETS = new Set([
      "poweroff.target",
      "halt.target",
      "reboot.target",
      "kexec.target",
      "soft-reboot.target",
      "suspend.target",
      "hibernate.target",
      "hybrid-sleep.target",
      "suspend-then-hibernate.target",
    ]);

    function parseEnvBool(raw) {
      if (raw === null || raw === undefined) return null;
      const v = String(raw).trim().toLowerCase();
      if (v === "1" || v === "true" || v === "yes" || v === "on") return true;
      if (v === "0" || v === "false" || v === "no" || v === "off") return false;
      return null;
    }

    function fallbackHostPowerAllowed() {
      const explicit = parseEnvBool(GLib.getenv("WC_ALLOW_HOST_POWER"));
      if (explicit !== null) return explicit;
      return parseEnvBool(GLib.getenv("WC_MAC_SOLE_WM")) === true;
    }

    function removeUnit(name) {
      if (STATIC_UNITS.has(name)) return;
      const u = units.get(name);
      if (!u) return;
      units.delete(name);
      for (const exp of u.exports) {
        try { exp.unexport(); } catch (_e) {}
      }
      u.exports.length = 0;
    }

    function ensureUnit(name, active) {
      if (!isValidUnitName(name)) return null;
      let u = units.get(name);
      if (u) {
        u.active = active;
        return u;
      }
      if (units.size >= MAX_UNITS) {
        for (const [k, v] of Array.from(units.entries())) {
          if (!v.active && !STATIC_UNITS.has(k)) {
            removeUnit(k);
            if (units.size < MAX_UNITS) break;
          }
        }
        if (units.size >= MAX_UNITS) return null;
      }
      const path = unitPathFromName(name);
      u = { name, path, active, exports: [] };
      const unitObj = Gio.DBusExportedObject.wrapJSObject(UNIT_XML, {
        get Id() { return u.name; },
        get Description() { return u.name; },
        get LoadState() { return "loaded"; },
        get ActiveState() { return u.active ? "active" : "inactive"; },
        get SubState() { return u.active ? (u.name.endsWith(".target") ? "active" : "running") : "dead"; },
      });
      unitObj.export(bus, path);
      u.exports.push(unitObj);
      if (name.endsWith(".scope")) {
        const scopeObj = Gio.DBusExportedObject.wrapJSObject(SCOPE_XML, {
          Abandon() {},
        });
        scopeObj.export(bus, path);
        u.exports.push(scopeObj);
      }
      units.set(name, u);
      return u;
    }

    function emitJobDone(jobId, jobPath, unitName, removedPath) {
      GLib.idle_add(GLib.PRIORITY_DEFAULT, () => {
        try {
          mgrExported.emit_signal(
            "JobRemoved",
            new GLib.Variant("(uoss)", [jobId, jobPath, unitName, "done"]),
          );
          if (removedPath) {
            mgrExported.emit_signal(
              "UnitRemoved",
              new GLib.Variant("(so)", [unitName, removedPath]),
            );
          }
        } catch (_e) {}
        return GLib.SOURCE_REMOVE;
      });
    }

    const mgrImpl = {
      get Version() { return "258"; },
      get SystemState() { return "running"; },
      Subscribe() {},
      Unsubscribe() {},
      KillUnit(_name, _whom, _signal) {},
      RefUnit(_name) {},
      UnrefUnit(_name) {},
      ResetFailed() {},
      ResetFailedUnit(_name) {},
      StartUnitAsync([name, _mode], invocation) {
        if (!isValidUnitName(name)) {
          invocation.return_dbus_error("org.freedesktop.systemd1.InvalidName", "Invalid unit name.");
          return;
        }
        if (POWER_TARGETS.has(name)) {
          bus.call(
            "org.waycompose.Hardware",
            "/org/waycompose/Hardware",
            "org.waycompose.Hardware.Power",
            "Execute",
            new GLib.Variant("(s)", [name]),
            null,
            Gio.DBusCallFlags.NONE,
            5000,
            null,
            (conn, res) => {
              try {
                conn.call_finish(res);
                ensureUnit(name, true);
                const jobId = allocJobId();
                const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
                invocation.return_value(new GLib.Variant("(o)", [jobPath]));
                emitJobDone(jobId, jobPath, name, null);
              } catch (err) {
                const remote = Gio.DBusError.is_remote_error(err)
                  ? Gio.DBusError.get_remote_error(err)
                  : "";
                const msg = err && err.message ? err.message : HOST_POWER_DISABLED_MSG;
                if (remote === "org.freedesktop.systemd1.AccessDenied") {
                  invocation.return_dbus_error("org.freedesktop.systemd1.AccessDenied", msg);
                } else if (!fallbackHostPowerAllowed()) {
                  invocation.return_dbus_error(
                    "org.freedesktop.systemd1.AccessDenied",
                    HOST_POWER_DISABLED_MSG,
                  );
                } else {
                  invocation.return_dbus_error(
                    remote || "org.freedesktop.systemd1.Failed",
                    msg,
                  );
                }
              }
            },
          );
          return;
        }
        const u = ensureUnit(name, true);
        if (!u) {
          invocation.return_dbus_error("org.freedesktop.systemd1.Failed", "Unit table limit reached.");
          return;
        }
        const jobId = allocJobId();
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, null);
      },
      StartTransientUnitAsync([name, _mode, _props, _aux], invocation) {
        if (!isValidUnitName(name)) {
          invocation.return_dbus_error("org.freedesktop.systemd1.InvalidName", "Invalid unit name.");
          return;
        }
        const u = ensureUnit(name, true);
        if (!u) {
          invocation.return_dbus_error("org.freedesktop.systemd1.Failed", "Unit table limit reached.");
          return;
        }
        const jobId = allocJobId();
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, null);
      },
      StopUnitAsync([name, _mode], invocation) {
        if (!isValidUnitName(name)) {
          invocation.return_dbus_error("org.freedesktop.systemd1.InvalidName", "Invalid unit name.");
          return;
        }
        const u = units.get(name);
        const removedPath = u ? u.path : unitPathFromName(name);
        if (u) {
          u.active = false;
          removeUnit(name);
        }
        const jobId = allocJobId();
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, removedPath);
      },
      GetUnitAsync([name], invocation) {
        if (!isValidUnitName(name)) {
          invocation.return_dbus_error("org.freedesktop.systemd1.InvalidName", "Invalid unit name.");
          return;
        }
        const u = units.get(name);
        if (!u || !u.active) {
          invocation.return_dbus_error(
            "org.freedesktop.systemd1.NoSuchUnit",
            "Unit " + name + " not loaded.",
          );
          return;
        }
        invocation.return_value(new GLib.Variant("(o)", [u.path]));
      },
      LoadUnitAsync([name], invocation) {
        if (!isValidUnitName(name)) {
          invocation.return_dbus_error("org.freedesktop.systemd1.InvalidName", "Invalid unit name.");
          return;
        }
        const u = units.get(name);
        const ensured = ensureUnit(name, u ? u.active : false);
        if (!ensured) {
          invocation.return_dbus_error("org.freedesktop.systemd1.Failed", "Unit table limit reached.");
          return;
        }
        invocation.return_value(new GLib.Variant("(o)", [ensured.path]));
      },
      ListUnitsAsync(_params, invocation) {
        const list = [];
        for (const u of units.values()) {
          const activeState = u.active ? "active" : "inactive";
          const subState = u.active ? (u.name.endsWith(".target") ? "active" : "running") : "dead";
          list.push([u.name, u.name, "loaded", activeState, subState, "", u.path, 0, "", "/"]);
        }
        invocation.return_value(new GLib.Variant("(a(ssssssouso))", [list]));
      },
    };

    mgrExported = Gio.DBusExportedObject.wrapJSObject(MANAGER_XML, mgrImpl);
    mgrExported.export(bus, "/org/freedesktop/systemd1");

    // Pre-export standard systemd power/sleep/boot target units before owning
    // org.freedesktop.systemd1 so systemd-logind's direct Properties.Get calls
    // on /org/freedesktop/systemd1/unit/<escaped> (LoadState / ActiveState)
    // succeed cleanly without "Object does not exist" errors.
    for (const target of [
      "poweroff.target",
      "reboot.target",
      "halt.target",
      "kexec.target",
      "soft-reboot.target",
      "suspend.target",
      "hibernate.target",
      "hybrid-sleep.target",
      "suspend-then-hibernate.target",
      "sleep.target",
      "shutdown.target",
      "exit.target",
    ]) {
      ensureUnit(target, false);
    }
    for (const target of ["graphical.target", "multi-user.target"]) {
      ensureUnit(target, true);
    }

    const loop = new GLib.MainLoop(null, false);
    let login1Marked = false;
    function markLogin1Ready() {
      if (login1Marked) return;
      login1Marked = true;
      if (login1ReadyPath) {
        try {
          GLib.file_set_contents(login1ReadyPath, "ready\n");
        } catch (_e) {}
      }
      if (sessionUidStr && sessionOutPath) {
        const uid = Number.parseInt(sessionUidStr, 10);
        if (!/^[0-9]+$/.test(sessionUidStr) || !Number.isInteger(uid) || uid < 0 || uid > 0xffffffff) {
          printerr("wc-systemd1-shim: invalid session uid: " + sessionUidStr);
          return;
        }
        const params = new GLib.Variant("(uusssssussbssa(sv))", [
          uid, 0, "waycompose", "wayland", "user", sessionDesktop, "seat0",
          0, "", "", false, "", "", [],
        ]);
        bus.call_with_unix_fd_list(
          "org.freedesktop.login1",
          "/org/freedesktop/login1",
          "org.freedesktop.login1.Manager",
          "CreateSession",
          params,
          new GLib.VariantType("(soshusub)"),
          Gio.DBusCallFlags.NONE,
          10000,
          null,
          null,
          (conn, res) => {
            try {
              const [reply, outFdList] = conn.call_with_unix_fd_list_finish(res);
              sessionFdList = outFdList;
              const sessionId = reply.get_child_value(0).get_string()[0];
              GLib.file_set_contents(sessionOutPath, sessionId + "\n");
            } catch (e) {
              printerr("wc-systemd1-shim: CreateSession failed: " + e);
            }
          },
        );
      }
    }
    bus.signal_subscribe(
      "org.freedesktop.DBus",
      "org.freedesktop.DBus",
      "NameOwnerChanged",
      "/org/freedesktop/DBus",
      "org.freedesktop.login1",
      Gio.DBusSignalFlags.NONE,
      (_conn, _sender, _path, _iface, _signal, params) => {
        try {
          const newOwner = params.get_child_value(2).get_string()[0];
          if (newOwner) markLogin1Ready();
        } catch (_e) {}
      },
    );
    bus.call(
      "org.freedesktop.DBus",
      "/org/freedesktop/DBus",
      "org.freedesktop.DBus",
      "NameHasOwner",
      new GLib.Variant("(s)", ["org.freedesktop.login1"]),
      new GLib.VariantType("(b)"),
      Gio.DBusCallFlags.NONE,
      2000,
      null,
      (conn, res) => {
        try {
          const out = conn.call_finish(res);
          if (out.get_child_value(0).get_boolean()) markLogin1Ready();
        } catch (_e) {}
      },
    );
    Gio.bus_own_name_on_connection(
      bus,
      "org.freedesktop.systemd1",
      Gio.BusNameOwnerFlags.NONE,
      () => {
        if (readyPath) GLib.file_set_contents(readyPath, "ready\n");
      },
      () => {
        loop.quit();
      },
    );
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 15, () => { loop.quit(); return false; });
    GLibUnix.signal_add(GLib.PRIORITY_DEFAULT, 2, () => { loop.quit(); return false; });
    loop.run();
    EOF

    # Restore PATH and session variables for all systemd --user units.
    cat > "$out/etc/cups/client.conf" <<'EOF'
    ServerName /run/cups/cups.sock
    EOF
    cat > "$out/etc/systemd/user.conf" <<'EOF'
    [Manager]
    DefaultTimeoutStopSec=2s
    DefaultEnvironment="PATH=${cosmicPath}"
    DefaultEnvironment="SHELL=/bin/bash"
    DefaultEnvironment="LANG=en_US.UTF-8"
    DefaultEnvironment="LOCALE_ARCHIVE=${guestApps.glibcLocales}/lib/locale/locale-archive"
    DefaultEnvironment="XDG_SEAT=seat0"
    DefaultEnvironment="XDG_VTNR=0"
    DefaultEnvironment="XDG_SESSION_CLASS=user"
    DefaultEnvironment="XDG_SESSION_TYPE=wayland"
    DefaultEnvironment="XDG_SESSION_DESKTOP=COSMIC"
    DefaultEnvironment="XDG_CURRENT_DESKTOP=COSMIC"
    DefaultEnvironment="DCONF_PROFILE=${guestApps.cosmic-session}/etc/dconf/profile/cosmic"
    DefaultEnvironment="X11_BASE_RULES_XML=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.xml"
    DefaultEnvironment="X11_EXTRA_RULES_XML=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.extras.xml"
    DefaultEnvironment="X11_BASE_EXTRA_RULES_XML=${guestApps.xkeyboard_config}/share/X11/xkb/rules/extra.xml"
    DefaultEnvironment="GDK_BACKEND=wayland,x11"
    DefaultEnvironment="MOZ_ENABLE_WAYLAND=1"
    DefaultEnvironment="QT_QPA_PLATFORM=wayland;xcb"
    DefaultEnvironment="ACCESSIBILITY_ENABLED=1"
    DefaultEnvironment="GTK_A11Y=atspi"
    DefaultEnvironment="QT_ACCESSIBILITY=1"
    DefaultEnvironment="QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1"
    DefaultEnvironment="_JAVA_AWT_WM_NONREPARENTING=1"
    DefaultEnvironment="DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"
    DefaultEnvironment="CUPS_SERVER=/run/cups/cups.sock"
    DefaultEnvironment="XDG_DATA_DIRS=${cosmicDataDirs}"
    DefaultEnvironment="XDG_CONFIG_DIRS=${cosmicConfigDirs}"
    DefaultEnvironment="GIO_EXTRA_MODULES=${cosmicGioExtraModules}"
    DefaultEnvironment="GI_TYPELIB_PATH=${cosmicTypelibPath}"
    DefaultEnvironment="NIX_GSETTINGS_OVERRIDES_DIR=${cosmicGSettingsOverrides}/share/gsettings-schemas/waycompose-cosmic-overrides/glib-2.0/schemas"
    DefaultEnvironment="XCURSOR_PATH=/home/user/.local/share/icons:${cosmicIconDirs}:/usr/share/icons"
    DefaultEnvironment="XCURSOR_THEME=Cosmic"
    DefaultEnvironment="XCURSOR_SIZE=24"
    DefaultEnvironment="XKB_CONFIG_ROOT=${guestApps.xkeyboard_config}/share/X11/xkb"
    DefaultEnvironment="PIPEWIRE_CONFIG_DIR=/etc/pipewire"
    DefaultEnvironment="SPA_PLUGIN_DIR=${guestApps.pipewire}/lib/spa-0.2"
    DefaultEnvironment="PIPEWIRE_MODULE_DIR=${guestApps.pipewire}/lib/pipewire-0.3"
    DefaultEnvironment="WIREPLUMBER_MODULE_DIR=${guestApps.wireplumber}/lib/wireplumber-0.5"
    DefaultEnvironment="WIREPLUMBER_DATA_DIR=${guestApps.wireplumber}/share/wireplumber"
    DefaultEnvironment="WIREPLUMBER_CONFIG_DIR=${guestApps.wireplumber}/share/wireplumber"
    DefaultEnvironment="SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
    DefaultEnvironment="NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
    DefaultEnvironment="SSL_CERT_DIR=/etc/ssl/certs"
    DefaultEnvironment="TZDIR=/usr/share/zoneinfo"
    DefaultEnvironment="GST_PLUGIN_SYSTEM_PATH_1_0=${cosmicGstPluginPath}"
    EOF
  '';

  # Static configuration consumed by the native Rust `wc-dsl-launch` binary in
  # `wc-hl-cosmic-runner` mode (zero Bash wrapper or PATH collision).
  cosmicContainerConf = pkgs.writeText "cosmic-container.conf" ''
    hl_bin=${hl}/bin/hl
    sysroot=${cosmicSysroot}
    trampoline_bin=${hlContainerTools}/bin/wc-elf-trampoline
    ca_bundle=${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt
    guest_path=${cosmicPath}
    cosmic_data_dirs=${cosmicDataDirs}
    cosmic_config_dirs=${cosmicConfigDirs}
    cosmic_icon_dirs=${cosmicIconDirs}
    dconf_profile=${guestApps.cosmic-session}/etc/dconf/profile/cosmic
    x11_base_rules_xml=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.xml
    x11_extra_rules_xml=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.extras.xml
    xcursor_theme=Cosmic
    xcursor_size=24
    gio_extra_modules=${cosmicGioExtraModules}
    gi_typelib_path=${cosmicTypelibPath}
    gst_plugin_system_path=${cosmicGstPluginPath}
    gsettings_overrides_dir=${cosmicGSettingsOverrides}/share/gsettings-schemas/waycompose-cosmic-overrides/glib-2.0/schemas
    xkb_config_root=${guestApps.xkeyboard_config}/share/X11/xkb
    spa_plugin_dir=${guestApps.pipewire}/lib/spa-0.2
    pipewire_module_dir=${guestApps.pipewire}/lib/pipewire-0.3
    wireplumber_module_dir=${guestApps.wireplumber}/lib/wireplumber-0.5
    wireplumber_data_dir=${guestApps.wireplumber}/share/wireplumber
    wireplumber_config_dir=${guestApps.wireplumber}/share/wireplumber
    native_terminfo_dir=${native.ncurses}/share/terminfo
  '';

  # Container runner for both container-root (HL_VIRTUAL_ROOT=1) and user-UID
  # processes sharing the same container /run, /tmp, /var/lib, and /dev/shm via
  # the native Rust `wc-dsl-launch` binary (preserving Mach-O ad-hoc signature).
  cosmicRunner = pkgs.runCommand "wc-hl-cosmic-runner" { } ''
    mkdir -p "$out/bin" "$out/share/darwin-subsystem-linux" "$out/share/waycompose"
    cp ${hlContainerTools}/bin/wc-dsl-launch "$out/bin/wc-dsl-launch"
    ln -s wc-dsl-launch "$out/bin/wc-hl-cosmic-runner"
    cp ${cosmicContainerConf} "$out/share/darwin-subsystem-linux/cosmic-container.conf"
    ln -s ../darwin-subsystem-linux/cosmic-container.conf "$out/share/waycompose/cosmic-container.conf"
  '';

  # Product interactive launcher for MacBook Neo ARM64:
  # 1. Container root (HL_VIRTUAL_ROOT=1): systemd-tmpfiles (creates root-owned
  #    /tmp/.X11-unix 01777), dbus-daemon --system, wc-macos-hw-dbus --no-login1,
  #    wc-systemd1-shim, systemd-logind, wc-logind-session (desktop="cosmic"),
  #    accounts-daemon, upowerd, polkitd.
  # 2. User session: unmodified systemd --user + waycompose-cosmic-session.service
  #    launching unmodified upstream cosmic-session 1.9.0 (native Virtual DRM/KMS
  #    default via HL_COSMIC_KMS=1, or nested Wayland winit via HL_COSMIC_KMS=0 /
  #    darwin-subsystem-linux-cosmic-wayland).
  cosmicLauncherScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-cosmic-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"

      perl_bin=/usr/bin/perl
      [[ -x "$perl_bin" ]] || perl_bin=$(command -v perl 2>/dev/null || true)

      ere_escape() {
        printf '%s' "$1" | sed 's/[][\.^$*+?{}|()\\]/\\&/g'
      }

      atomic_write_line() {
        local dest="$1" val="$2" dir tmp
        dir=$(dirname -- "$dest")
        tmp=$(mktemp "$dir/.wc-tmp.XXXXXX") || return 1
        if printf '%s\n' "$val" > "$tmp"; then
          mv -f -- "$tmp" "$dest"
        else
          rm -f -- "$tmp"
          return 1
        fi
      }

      probe_unix_sockets() {
        [[ -n "$perl_bin" ]] || return 1
        "$perl_bin" -MIO::Socket::UNIX -e '
          for my $p (@ARGV) {
            -S $p or exit 1;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $p, Timeout => 1) or exit 1;
            close $s;
          }
          exit 0;
        ' "$@" 2>/dev/null
      }

      find_container_env_pids() {
        local target_sock="$1"
        local -a ps_cmd
        if [[ "$(uname -s)" == "Darwin" ]]; then
          ps_cmd=(ps -E -ww -U "$uid" -o pid=,command=)
        else
          ps_cmd=(ps eww -U "$uid" -o pid=,command=)
        fi
        "''${ps_cmd[@]}" 2>/dev/null | awk -v self="$$" -v k="HL_CONTAINER_SOCKET" -v v="$target_sock" '
          BEGIN { needle = k "=" v; nlen = length(needle) }
          $1 != self && $2 !~ /(^|\/)(ps|awk|gawk|mawk)$/ {
            pos = index($0, needle)
            if (pos > 0) {
              ch = substr($0, pos + nlen, 1)
              if (ch == "" || ch == " " || ch == "\t") print $1
            }
          }
        ' || true
      }

      session_svc_pid=
      if [[ "''${HL_COSMIC_HEADLESS:-0}" != "1" ]]; then
        if [[ ! -f "$session/ready" ]] || ! probe_unix_sockets "$session/bus" "$session/pulse/native"; then
          ${sessionServices}/bin/wc-macos-session-services --ensure >/dev/null 2>&1 &
          session_svc_pid=$!
        fi
        if ! [[ -S "$session/sv-gpu" ]] || ! probe_unix_sockets "$session/wayland-0" "$session/wayland-0.prime" "$session/sv-gpu.bell" "$session/sv-gpu.relay"; then
          ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
        fi
        if ! [[ -S "$session/sv-gpu" ]] || ! probe_unix_sockets "$session/wayland-0" "$session/wayland-0.prime" "$session/sv-gpu.bell" "$session/sv-gpu.relay"; then
          echo 'Hyper Linux Wayland/GPU endpoints are not ready' >&2; exit 1;
        fi
      else
        mkdir -p "$session"
        chmod 700 "$session" 2>/dev/null || true
      fi

      # Keep COSMIC's container state isolated under $session/cosmic/{run,tmp,shm,runtime,var/lib,binfmt}
      # so COSMIC, GNOME, and KDE can run simultaneously without colliding on D-Bus, X11,
      # PipeWire, resolv.conf, binfmt, or host $session/bus owned by org.waycompose.session-services.
      user=$(id -un)
      cosmic_root="$session/cosmic"
      cosmic_runtime="$cosmic_root/runtime"
      mgr_sock="$cosmic_root/wc-hl-cosmic.mgr.sock"
      bridge_sock="$cosmic_runtime/cosmic-window-bridge.sock"
      wc_session_id="waycompose-cosmic-$$"
      export WC_SESSION_ID="$wc_session_id"
      # Default to 1312x820 logical (2624x1640 @ 2x Retina): stays strictly inside
      # a 1440x900 macOS titled window content area (<= 838pt height after menu
      # bar + 28pt title bar) so wc-compositor never emits a post-map clamp
      # configure / DisconnectPulse mid-startup, while clearing cosmic-comp's
      # height_px >= 1601 and >= 220 DPI thresholds in scale_from_dpi() so 200%
      # HiDPI scaling is selected natively without overrides.
      cosmic_res="''${HL_COSMIC_RES:-1312x820}"
      if [[ ! "$cosmic_res" =~ ^[1-9][0-9]*x[1-9][0-9]*$ ]]; then
        echo "darwin-subsystem-linux-cosmic: invalid HL_COSMIC_RES='$cosmic_res' (expected WxH)" >&2
        exit 2
      fi
      cosmic_root_re="$(ere_escape "$cosmic_root")"
      mgr_sock_re="$(ere_escape "$mgr_sock")"
      bridge_sock_re="$(ere_escape "$bridge_sock")"
      # Tear down any stale COSMIC-scoped processes left by an interrupted prior run
      # before starting a fresh session (strictly scoped to $cosmic_root).
      if [[ -d "$cosmic_root" && ( -s "$cosmic_root/wc-hl-cosmic.mgr.pid" || -S "$mgr_sock" || -S "$bridge_sock" || -S "$cosmic_root/run/dbus/system_bus_socket" ) ]]; then
        unlink "$cosmic_root/run/hw-sidecar.sock" 2>/dev/null || true
        stale_pids=()
        if [[ -s "$cosmic_root/wc-hl-cosmic.mgr.pid" ]]; then
          old_mgr="$(tr -d '\r\n' < "$cosmic_root/wc-hl-cosmic.mgr.pid" 2>/dev/null || true)"
          [[ "$old_mgr" =~ ^[1-9][0-9]*$ && "$old_mgr" != "1" && "$old_mgr" != "$$" ]] && kill -0 -- "$old_mgr" 2>/dev/null && stale_pids+=("$old_mgr")
        fi
        stale_pat="^/[^ ]*/bin/hl(-c|-rust)? .*''${cosmic_root_re}/|wc-hl-manager.*''${mgr_sock_re}|wc-macos-window-bridge.*''${bridge_sock_re}|wc-macos-hw-dbus.*''${cosmic_root_re}/run/dbus/system_bus_socket|wc-macos-hw-helper.*''${cosmic_root_re}/run/hw-sidecar\\.sock"
        while IFS= read -r spid; do
          [[ "$spid" =~ ^[1-9][0-9]*$ && "$spid" != "1" && "$spid" != "$$" ]] && stale_pids+=("$spid")
        done < <(
          {
            pgrep -u "$uid" -f "$stale_pat" 2>/dev/null || true
            find_container_env_pids "$mgr_sock"
          } | sort -u
        )
        if (( ''${#stale_pids[@]} )); then
          kill -TERM -- "''${stale_pids[@]}" 2>/dev/null || true
          for _ in $(seq 1 15); do
            still=0
            for spid in "''${stale_pids[@]}"; do
              kill -0 -- "$spid" 2>/dev/null && { still=1; break; }
            done
            [[ "$still" == "0" ]] && break
            sleep 0.05
          done
          kill -KILL -- "''${stale_pids[@]}" 2>/dev/null || true
        fi
      fi
      mkdir -p "$HOME/.local/share/applications" "$HOME/.local/share/icons" "$HOME/.config"
      cosmic_fav_dir="$HOME/.config/cosmic/com.system76.CosmicAppList/v1"
      cosmic_fav_file="$cosmic_fav_dir/favorites"
      if [[ ! -f "$cosmic_fav_file" ]]; then
        mkdir -p "$cosmic_fav_dir"
        cat > "$cosmic_fav_file" <<'COSMIC_FAV_EOF'
      [
          "com.system76.CosmicFiles",
          "com.system76.CosmicTerm",
          "com.system76.CosmicSettings",
          "waycompose-macos-hw-settings",
          "waycompose-macos-apps-manager",
      ]
      COSMIC_FAV_EOF
      fi
      mkdir -p "$cosmic_root"/{run/dbus,run/cups,run/log/journal,tmp/.X11-unix,shm,runtime,var/lib,var/log,binfmt} \
               "$cosmic_runtime/dictation-api" \
               "$cosmic_runtime/systemd/user/waycompose-cosmic-session.service.d"
      touch "$cosmic_root/var/log/wtmp"
      chmod 700 "$cosmic_runtime" "$cosmic_runtime/dictation-api" 2>/dev/null || true
      chmod 1777 "$cosmic_root/tmp/.X11-unix" 2>/dev/null || true

      kms_mode=1
      if [[ "''${HL_COSMIC_HEADLESS:-0}" == "1" || "''${HL_COSMIC_KMS:-1}" == "0" ]]; then
        kms_mode=0
      fi
      export HL_COSMIC_KMS="$kms_mode"

      session_dropin_dir="$cosmic_runtime/systemd/user/waycompose-cosmic-session.service.d"
      rm -f "$session_dropin_dir/05-waycompose-session.conf" \
            "$session_dropin_dir/10-waycompose-winit.conf" \
            "$session_dropin_dir/10-waycompose-drm.conf"
      if [[ "$kms_mode" == "0" ]]; then
        cat > "$session_dropin_dir/10-waycompose-winit.conf" <<'EOF'
      [Service]
      UnsetEnvironment=DISPLAY
      Environment=COSMIC_BACKEND=winit
      Environment=WINIT_UNIX_BACKEND=wayland
      Environment=WAYLAND_DISPLAY=/run/waycompose-host/wayland-0
      EOF
      else
        cat > "$session_dropin_dir/10-waycompose-drm.conf" <<'EOF'
      [Service]
      UnsetEnvironment=WAYLAND_DISPLAY DISPLAY COSMIC_BACKEND
      EOF
      fi

      rm -f "$mgr_sock" \
            "$bridge_sock" \
            "$cosmic_root/run/waycompose-session-id" \
            "$cosmic_root/run/waycompose-systemd1-ready" \
            "$cosmic_root/run/dbus/system_bus_socket" \
            "$cosmic_root/run/dbus/.hw-dbus-ready" \
            "$cosmic_root/run/dbus/.login1-ready" \
            "$cosmic_root/run/cups/cups.sock" \
            "$cosmic_root/run/dictation-focus.sock" \
            "$cosmic_root/tmp/.X11-unix/X0" "$cosmic_root/tmp/.X0-lock" \
            "$cosmic_runtime/bus" \
            "$cosmic_runtime/wayland-0" "$cosmic_runtime/wayland-0.lock" \
            "$cosmic_runtime/wayland-1" "$cosmic_runtime/wayland-1.lock" \
            "$cosmic_runtime/.wc-host-pipewire" \
            "$cosmic_runtime/.wc-host-pulse" \
            "$cosmic_runtime/pipewire-0" "$cosmic_runtime/pipewire-0.lock" \
            "$cosmic_runtime/pipewire-0-manager" "$cosmic_runtime/pipewire-0-manager.lock"

      mgr_args=(
        --socket "$mgr_sock"
        --name cosmic
      )
      if [[ "''${HL_DISABLE_MACOS_APPS:-0}" != "1" && "''${HL_COSMIC_HEADLESS:-0}" != "1" ]]; then
        mgr_args+=(
          --sync-macos-apps "$HOME/.local/share"
          --launcher-bin /usr/bin/wc-macos-app-launch
        )
      fi
      if [[ "$kms_mode" == "1" ]]; then
        kms_wl_ready=0
        for _ in $(seq 1 100); do
          if probe_unix_sockets "$session/wayland-0"; then
            kms_wl_ready=1
            break
          fi
          sleep 0.05
        done
        [[ "$kms_wl_ready" == "1" ]] || {
          echo "darwin-subsystem-linux-cosmic: KMS Wayland socket at $session/wayland-0 is not accepting connections" >&2
          exit 1
        }
        mgr_args+=(
          --kms-wayland-socket "$session/wayland-0"
          --kms-size "$cosmic_res"
          --kms-title "Waycompose COSMIC"
          --kms-app-id "org.waycompose.cosmic"
        )
      fi

      export WC_RFKILL_STATE_FILE="$cosmic_root/run/waycompose-rfkill.json"
      ${hlContainerTools}/bin/wc-hl-manager "''${mgr_args[@]}" \
        >"$cosmic_root/hl-cosmic-manager.log" 2>&1 &
      mgr_pid=$!
      echo "$mgr_pid" > "$cosmic_root/wc-hl-cosmic.mgr.pid"

      bridge_pid= hw_dbus_pid= sysdbus_pid= systemd1_pid= logind_pid= session_leader_pid= accounts_pid= upower_pid= polkit_pid= systemd_pid= session_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        unset HL_CONTAINER_SOCKET
        # Notify wc-macos-window-bridge of session logout so session-launched
        # macOS apps tagged with WC_SESSION_ID are cleaned up before teardown.
        if [[ -n "$bridge_pid" ]] && kill -0 "$bridge_pid" 2>/dev/null && [[ -S "$bridge_sock" && -n "$perl_bin" ]]; then
          "$perl_bin" -MIO::Socket::UNIX -e '
            my ($sock, $sid) = @ARGV;
            $sid =~ s/[\r\n]//g;
            $sid =~ s/\\/\\\\/g;
            $sid =~ s/"/\\"/g;
            alarm 1;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $sock, Timeout => 1) or exit 0;
            print $s qq({"cmd":"session_logout","session_id":"$sid"}\n);
            my $_reply = <$s>;
            close $s;
          ' "$bridge_sock" "$wc_session_id" >/dev/null 2>&1 || true
        fi
        # Unlink the session-scoped TCC helper socket early so wc-macos-hw-helper
        # exits immediately via kqueue EVFILT_VNODE.
        unlink "$cosmic_root/run/hw-sidecar.sock" 2>/dev/null || true
        if [[ -n "$session_pid" ]]; then
          kill -TERM -- "-$session_pid" "$session_pid" 2>/dev/null || true
        fi
        if [[ -n "$systemd_pid" ]]; then
          kill -TERM -- "-$systemd_pid" "$systemd_pid" 2>/dev/null || true
        fi
        for p in "$session_svc_pid" "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && kill -TERM "$p" 2>/dev/null || true
        done
        for _ in $(seq 1 10); do
          alive=0
          for p in "$session_svc_pid" "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
            if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
              alive=1
              break
            fi
          done
          [[ "$alive" == "0" ]] && break
          sleep 0.1
        done
        if [[ -n "$session_pid" ]]; then
          kill -KILL -- "-$session_pid" "$session_pid" 2>/dev/null || true
        fi
        if [[ -n "$systemd_pid" ]]; then
          kill -KILL -- "-$systemd_pid" "$systemd_pid" 2>/dev/null || true
        fi
        for p in "$session_svc_pid" "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && kill -KILL "$p" 2>/dev/null || true
        done
        for p in "$session_svc_pid" "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        # Sweep any orphaned COSMIC container processes scoped strictly to $cosmic_root
        # (including cosmic-comp / cosmic-session / cosmic-* hl children even after
        # setsid() or argv[0] renames, plus sidecar helper).
        local -a leftovers=()
        local pat lpid
        while IFS= read -r lpid; do
          [[ "$lpid" =~ ^[1-9][0-9]*$ && "$lpid" != "1" && "$lpid" != "$$" ]] && leftovers+=("$lpid")
        done < <(
          {
            for pat in \
              "^/[^ ]*/bin/hl(-c|-rust)? .*''${cosmic_root_re}/" \
              "wc-hl-manager.*''${mgr_sock_re}" \
              "wc-macos-window-bridge.*''${bridge_sock_re}" \
              "wc-macos-hw-dbus.*''${cosmic_root_re}/run/dbus/system_bus_socket"; do
              pgrep -u "$uid" -f -- "$pat" 2>/dev/null || true
            done
            find_container_env_pids "$mgr_sock"
          } | sort -u
        )
        if (( ''${#leftovers[@]} )); then
          kill -TERM -- "''${leftovers[@]}" 2>/dev/null || true
          sleep 0.2
          kill -KILL -- "''${leftovers[@]}" 2>/dev/null || true
        fi
        if [[ "$(uname -s)" == "Darwin" ]]; then
          for _ in $(seq 1 10); do
            pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${cosmic_root_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1 || break
            sleep 0.05
          done
          if pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${cosmic_root_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1; then
            pkill -u "$uid" -TERM -f -- "wc-macos-hw-helper.*''${cosmic_root_re}/run/hw-sidecar\\.sock" 2>/dev/null || true
            sleep 0.2
            pkill -u "$uid" -KILL -f -- "wc-macos-hw-helper.*''${cosmic_root_re}/run/hw-sidecar\\.sock" 2>/dev/null || true
          fi
        fi
        # Clean ONLY COSMIC's isolated container subdir, leaving host $session, $session/gnome, and $session/kde intact.
        if [[ -d "$cosmic_root" && ! -L "$cosmic_root" ]]; then
          chmod -R u+rwx -- "$cosmic_root" 2>/dev/null || true
          rm -rf -- "$cosmic_root/run" "$cosmic_root/tmp" "$cosmic_root/shm" "$cosmic_root/runtime" "$cosmic_root/binfmt"
          rm -f -- "$cosmic_root/wc-hl-cosmic.mgr.pid" "$mgr_sock" "$bridge_sock"
          if [[ "$status" == "0" ]]; then
            rm -rf -- "$cosmic_root"
          fi
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      for _ in $(seq 1 1600); do
        [[ -S "$mgr_sock" ]] && break
        kill -0 "$mgr_pid" 2>/dev/null || break
        sleep 0.005
      done
      if ! kill -0 "$mgr_pid" 2>/dev/null || [[ ! -S "$mgr_sock" ]]; then
        echo "darwin-subsystem-linux-cosmic: wc-hl-manager failed to open $mgr_sock, see $cosmic_root/hl-cosmic-manager.log" >&2
        tail -n 20 "$cosmic_root/hl-cosmic-manager.log" >&2 2>/dev/null || true
        exit 1
      fi

      unset DISPLAY XAUTHORITY WAYLAND_DISPLAY COSMIC_BACKEND WINIT_UNIX_BACKEND LC_ALL
      cosmic_lang="''${LANG:-}"
      case "$cosmic_lang" in
        ""|C|C.*|POSIX|POSIX.*) cosmic_lang="en_US.UTF-8" ;;
      esac
      export LANG="$cosmic_lang"
      export LOCALE_ARCHIVE="${guestApps.glibcLocales}/lib/locale/locale-archive"
      export HL_CONTAINER_SOCKET="$mgr_sock"
      export WC_RFKILL_STATE_FILE="$cosmic_root/run/waycompose-rfkill.json"
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export CUPS_SERVER="/run/cups/cups.sock"
      export DICTATION_API_HOME="/run/user/$uid/dictation-api"
      export SHELL=/bin/bash
      export USER="$user" LOGNAME="$user"
      export GST_PLUGIN_SYSTEM_PATH_1_0="${cosmicGstPluginPath}"
      if [[ -d "$session/pulse" ]]; then
        printf '1\n' > "$cosmic_runtime/.wc-host-pulse"
        export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
        export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
      else
        rm -f "$cosmic_runtime/.wc-host-pulse"
        unset PULSE_SERVER PULSE_COOKIE
      fi
      if [[ -S "$session/pipewire-0" ]]; then
        printf '1\n' > "$cosmic_runtime/.wc-host-pipewire"
        export PIPEWIRE_RUNTIME_DIR="/run/user/$uid"
        export PIPEWIRE_REMOTE="pipewire-0"
      else
        rm -f "$cosmic_runtime/.wc-host-pipewire"
      fi
      [[ -S "$session/wayland-0.prime" ]] && export WC_HL_PRIME="$session/wayland-0.prime"
      [[ -S "$session/sv-gpu.relay" ]] && export WC_HL_RELAY="$session/sv-gpu.relay"
      [[ -S "$session/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$session/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      # 1. Container root initialization: /tmp/.X11-unix (01777) is already created
      #    on host; run unmodified systemd-tmpfiles in background so it never
      #    blocks compositor startup.
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp \
        >"$cosmic_root/hl-cosmic-tmpfiles.log" 2>&1 &

      # 2. Container root system D-Bus daemon (/run/dbus/system_bus_socket).
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile \
        >"$cosmic_root/hl-cosmic-system-dbus.log" 2>&1 &
      sysdbus_pid=$!

      # Launch wc-macos-hw-dbus in parallel with dbus-daemon/systemd-logind
      # (with cached codesign verification via `.WaycomposeHardwareHelper.verified`).
      hw_log="$cosmic_root/hl-cosmic-hw-dbus.log"
      : > "$hw_log"
      (
        trap - EXIT INT TERM
        hw_dbus_env=(
          "WC_PRINT_BRIDGE_SOCKET=$bridge_sock"
          "WC_RFKILL_STATE_FILE=$cosmic_root/run/waycompose-rfkill.json"
        )
        hw_helper_src="${hlContainerTools}/Applications/WaycomposeHardwareHelper.app"
        if [[ "$(uname -s)" == "Darwin" && -d "$hw_helper_src" ]]; then
          hw_helper_dir="$HOME/Library/Application Support/Waycompose"
          hw_helper_app="$hw_helper_dir/WaycomposeHardwareHelper.app"
          hw_helper_bin="$hw_helper_app/Contents/MacOS/wc-macos-hw-helper"
          hw_helper_plist="$hw_helper_app/Contents/Info.plist"
          hw_helper_pem="$hw_helper_dir/signing.pem"
          hw_helper_rev="hw-helper-v4"
          hw_helper_rev_file="$hw_helper_dir/.WaycomposeHardwareHelper.rev"
          hw_helper_verified_file="$hw_helper_dir/.WaycomposeHardwareHelper.verified"
          mkdir -p "$hw_helper_dir"
          if [[ ! -s "$hw_helper_pem" ]]; then
            hw_helper_tmp_dir=$(mktemp -d "$hw_helper_dir/.signing.XXXXXX")
            trap 'if [[ -n "''${hw_helper_tmp_dir:-}" ]]; then rm -rf -- "$hw_helper_tmp_dir" || true; fi' EXIT
            chmod 700 "$hw_helper_tmp_dir"
            cat > "$hw_helper_tmp_dir/openssl.cnf" <<'OPENSSL_EOF'
      [req]
      distinguished_name = dn
      x509_extensions = v3_codesign
      prompt = no

      [dn]
      CN = Waycompose Local Code Signing

      [v3_codesign]
      basicConstraints = critical,CA:false
      keyUsage = critical,digitalSignature
      extendedKeyUsage = critical,codeSigning
      OPENSSL_EOF
            if /usr/bin/openssl req -x509 -newkey rsa:3072 -nodes -days 36500 \
              -config "$hw_helper_tmp_dir/openssl.cnf" -extensions v3_codesign \
              -keyout "$hw_helper_tmp_dir/key.pem" -out "$hw_helper_tmp_dir/cert.pem" >/dev/null 2>&1; then
              (
                umask 077
                cat "$hw_helper_tmp_dir/key.pem" "$hw_helper_tmp_dir/cert.pem" > "$hw_helper_tmp_dir/signing.pem"
                chmod 600 "$hw_helper_tmp_dir/signing.pem"
                mv -f "$hw_helper_tmp_dir/signing.pem" "$hw_helper_pem"
              )
            else
              echo "darwin-subsystem-linux-cosmic: warning: failed to generate persistent signing certificate at $hw_helper_pem" >&2
            fi
            rm -rf -- "$hw_helper_tmp_dir"
            hw_helper_tmp_dir=""
            trap - EXIT
          fi
          hw_helper_needs_install=0
          if [[ ! -x "$hw_helper_bin" ]]; then
            hw_helper_needs_install=1
          elif [[ "$(cat "$hw_helper_rev_file" 2>/dev/null || true)" != "$hw_helper_rev" ]]; then
            hw_helper_needs_install=1
          else
            hw_helper_mtime="$(stat -f '%m:%z' "$hw_helper_bin" "$hw_helper_plist" 2>/dev/null | tr '\n' ':' || echo 0)"
            hw_helper_stamp="''${hw_helper_rev}:''${hw_helper_mtime}"
            if [[ "$(cat "$hw_helper_verified_file" 2>/dev/null || true)" != "$hw_helper_stamp" ]]; then
              if ! grep -q 'NSCameraUsageDescription' "$hw_helper_plist" 2>/dev/null; then
                hw_helper_needs_install=1
              else
                hw_helper_dr="$(/usr/bin/codesign -dr - "$hw_helper_app" 2>&1 || true)"
                if [[ "$hw_helper_dr" == *"cdhash"* || ( "$hw_helper_dr" != *"certificate leaf"* && "$hw_helper_dr" != *"certificate root"* ) ]]; then
                  hw_helper_needs_install=1
                else
                  atomic_write_line "$hw_helper_verified_file" "$hw_helper_stamp"
                fi
              fi
            fi
          fi
          if [[ "$hw_helper_needs_install" == "1" ]]; then
            if [[ -e "$hw_helper_app" || -L "$hw_helper_app" ]]; then
              [[ ! -L "$hw_helper_app" ]] && chmod -R u+w -- "$hw_helper_app" 2>/dev/null || true
              find "$hw_helper_app" -depth -delete
            fi
            cp -R "$hw_helper_src" "$hw_helper_app"
            chmod -R u+w "$hw_helper_app" 2>/dev/null || true
            if [[ -s "$hw_helper_pem" ]]; then
              ${native.rcodesign}/bin/rcodesign sign --timestamp-url none --pem-file "$hw_helper_pem" "$hw_helper_app"
              hw_helper_dr="$(/usr/bin/codesign -dr - "$hw_helper_app" 2>&1 || true)"
              if [[ "$hw_helper_dr" == *"cdhash"* || ( "$hw_helper_dr" != *"certificate leaf"* && "$hw_helper_dr" != *"certificate root"* ) ]]; then
                echo "darwin-subsystem-linux-cosmic: warning: unexpected designated requirement on $hw_helper_app: $hw_helper_dr" >&2
              else
                atomic_write_line "$hw_helper_rev_file" "$hw_helper_rev"
                hw_helper_mtime="$(stat -f '%m:%z' "$hw_helper_bin" "$hw_helper_plist" 2>/dev/null | tr '\n' ':' || echo 0)"
                atomic_write_line "$hw_helper_verified_file" "''${hw_helper_rev}:''${hw_helper_mtime}"
              fi
            else
              atomic_write_line "$hw_helper_rev_file" "$hw_helper_rev"
            fi
          fi
          hw_dbus_env+=(
            "WC_HW_HELPER_APP=$hw_helper_app"
            "WC_HW_HELPER_SOCKET=$cosmic_root/run/hw-sidecar.sock"
          )
        fi
        for _ in $(seq 1 1000); do
          [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]] && break
          kill -0 "$sysdbus_pid" 2>/dev/null || exit 1
          sleep 0.005
        done
        [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]] || exit 1
        exec env "''${hw_dbus_env[@]}" \
          ${hlContainerTools}/bin/wc-macos-hw-dbus \
          --system-bus "$cosmic_root/run/dbus/system_bus_socket" \
          --cups-socket "$cosmic_root/run/cups/cups.sock" \
          --dictation-endpoint "$cosmic_runtime/dictation-api" \
          --dictation-session-bus "$cosmic_runtime/bus" \
          --dictation-focus-socket "$cosmic_root/run/dictation-focus.sock" \
          --no-login1
      ) >"$hw_log" 2>&1 &
      hw_dbus_pid=$!

      guest_mgr_sock="/run/waycompose-host/wc-hl-cosmic.mgr.sock"
      systemd_env_args=(
        "WC_LAUNCHER_ENV_SYNCED=1"
        "HL_CONTAINER_SOCKET=$guest_mgr_sock"
        "WC_SESSION_ID=$wc_session_id"
        "WC_RFKILL_STATE_FILE=/run/waycompose-rfkill.json"
        "WC_HOST_COSMIC_SOCKET=$cosmic_runtime/wayland-1"
        "WC_HOLES_SOCKET=$session/wayland-0.holes"
        "WC_CONTROL_SOCKET=$session/wayland-0.control"
        "WC_BRIDGE_SOCKET=/run/user/$uid/cosmic-window-bridge.sock"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus"
        "CUPS_SERVER=/run/cups/cups.sock"
        "DICTATION_API_HOME=/run/user/$uid/dictation-api"
        "SHELL=/bin/bash"
        "USER=$user"
        "LOGNAME=$user"
        "LANG=$cosmic_lang"
        "LOCALE_ARCHIVE=${guestApps.glibcLocales}/lib/locale/locale-archive"
        "GST_PLUGIN_SYSTEM_PATH_1_0=${cosmicGstPluginPath}"
        "XDG_CURRENT_DESKTOP=COSMIC"
        "XDG_SESSION_DESKTOP=COSMIC"
        "XDG_SESSION_TYPE=wayland"
        "DCONF_PROFILE=${guestApps.cosmic-session}/etc/dconf/profile/cosmic"
        "X11_BASE_RULES_XML=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.xml"
        "X11_EXTRA_RULES_XML=${guestApps.xkeyboard_config}/share/X11/xkb/rules/base.extras.xml"
        "XCURSOR_THEME=Cosmic"
        "XCURSOR_SIZE=24"
        "GDK_BACKEND=wayland,x11"
        "MOZ_ENABLE_WAYLAND=1"
        "QT_QPA_PLATFORM=wayland;xcb"
        "ACCESSIBILITY_ENABLED=1"
        "GTK_A11Y=atspi"
        "QT_ACCESSIBILITY=1"
        "QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1"
        "_JAVA_AWT_WM_NONREPARENTING=1"
      )
      if [[ -d "$session/pulse" ]]; then
        systemd_env_args+=(
          "PULSE_SERVER=unix:/run/user/$uid/pulse/native"
          "PULSE_COOKIE=/run/user/$uid/pulse/cookie"
        )
      fi
      if [[ -S "$session/pipewire-0" ]]; then
        systemd_env_args+=(
          "PIPEWIRE_RUNTIME_DIR=/run/user/$uid"
          "PIPEWIRE_REMOTE=pipewire-0"
        )
      fi
      systemd_unset_args=(-u LC_ALL)
      if [[ "$kms_mode" == "0" ]]; then
        systemd_unset_args+=(
          -u WAYLAND_DISPLAY
          -u DISPLAY
          -u COSMIC_BACKEND
          -u WINIT_UNIX_BACKEND
        )
      fi

      for _ in $(seq 1 1000); do
        [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]] && break
        kill -0 "$sysdbus_pid" 2>/dev/null || break
        sleep 0.005
      done
      [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]] || {
        echo "darwin-subsystem-linux-cosmic: system dbus-daemon did not create /run/dbus/system_bus_socket" >&2
        exit 1
      }

      # Start systemd --user IMMEDIATELY in parallel with wc-systemd1-shim +
      # system daemons + logind CreateSession.
      set -m
      ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          "''${systemd_unset_args[@]}" \
          "''${systemd_env_args[@]}" \
        ${guestApps.systemd}/lib/systemd/systemd --user \
        --log-level=info --log-target=console \
        >"$cosmic_root/hl-cosmic-systemd-user.log" 2>&1 &
      systemd_pid=$!
      set +m

      # 2b. Lightweight org.freedesktop.systemd1 system-bus responder (with
      #     integrated async login1 CreateSession in KMS mode, avoiding a
      #     second gjs/SpiderMonkey cold boot).
      rm -f "$cosmic_root/run/waycompose-systemd1-ready" "$cosmic_root/run/dbus/.login1-ready" "$cosmic_root/run/waycompose-session-id"
      shim_args=(/run/waycompose-systemd1-ready /run/dbus/.login1-ready)
      if [[ "$kms_mode" == "1" ]]; then
        shim_args+=("$uid" /run/waycompose-session-id cosmic)
      fi
      HL_VIRTUAL_ROOT=1 \
        WC_ALLOW_HOST_POWER="''${WC_ALLOW_HOST_POWER:-}" \
        WC_MAC_SOLE_WM="''${WC_MAC_SOLE_WM:-}" \
        ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        "''${shim_args[@]}" \
        >"$cosmic_root/hl-cosmic-systemd1.log" 2>&1 &
      systemd1_pid=$!

      # accounts-daemon, upowerd, and polkitd only need system_bus_socket,
      # so launch them immediately alongside wc-systemd1-shim.
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.accountsservice}/libexec/accounts-daemon \
        >"$cosmic_root/hl-cosmic-accounts.log" 2>&1 &
      accounts_pid=$!

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.upower}/libexec/upowerd \
        >"$cosmic_root/hl-cosmic-upower.log" 2>&1 &
      upower_pid=$!

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug \
        >"$cosmic_root/hl-cosmic-polkit.log" 2>&1 &
      polkit_pid=$!

      for _ in $(seq 1 800); do
        [[ -f "$cosmic_root/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1_pid" 2>/dev/null || break
        sleep 0.005
      done

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.systemd}/lib/systemd/systemd-logind \
        >"$cosmic_root/hl-cosmic-logind.log" 2>&1 &
      logind_pid=$!

      # Single join point: wait for BOTH systemd --user (bus + private socket)
      # AND logind readiness (+ seat0 session ID in KMS mode).
      for _ in $(seq 1 1500); do
        if [[ -S "$cosmic_runtime/bus" && -S "$cosmic_runtime/systemd/private" && -f "$cosmic_root/run/dbus/.login1-ready" ]]; then
          if [[ "$kms_mode" != "1" || -s "$cosmic_root/run/waycompose-session-id" ]]; then
            break
          fi
        fi
        kill -0 "$systemd_pid" 2>/dev/null || break
        sleep 0.005
      done
      [[ -S "$cosmic_runtime/bus" ]] || {
        echo "darwin-subsystem-linux-cosmic: systemd --user did not open session D-Bus at $cosmic_runtime/bus" >&2
        exit 1
      }
      if [[ -n "$session_svc_pid" ]]; then
        wait "$session_svc_pid" || true
        session_svc_pid=
        if [[ "''${HL_COSMIC_HEADLESS:-0}" != "1" ]]; then
          [[ -d "$session" && -O "$session" && -f "$session/ready" ]] || {
            echo 'Hyper Linux native session services are not ready' >&2; exit 1;
          }
        fi
        if [[ -d "$session/pulse" ]]; then
          printf '1\n' > "$cosmic_runtime/.wc-host-pulse"
          export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
          export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
          systemd_env_args+=(
            "PULSE_SERVER=unix:/run/user/$uid/pulse/native"
            "PULSE_COOKIE=/run/user/$uid/pulse/cookie"
          )
        fi
        if [[ -S "$session/pipewire-0" ]]; then
          printf '1\n' > "$cosmic_runtime/.wc-host-pipewire"
          export PIPEWIRE_RUNTIME_DIR="/run/user/$uid"
          export PIPEWIRE_REMOTE="pipewire-0"
          systemd_env_args+=(
            "PIPEWIRE_RUNTIME_DIR=/run/user/$uid"
            "PIPEWIRE_REMOTE=pipewire-0"
          )
        fi
      fi
      if [[ "$kms_mode" == "1" && -s "$cosmic_root/run/waycompose-session-id" ]]; then
        export XDG_SESSION_ID="$(tr -d '\r\n' < "$cosmic_root/run/waycompose-session-id")"
        export XDG_SEAT=seat0
        export XDG_VTNR=0
      fi

      # Propagate PulseAudio (macOS CoreAudio devices), COSMIC desktop identity,
      # and KMS seat into systemd --user and D-Bus activation environments AND
      # start waycompose-cosmic-session.service inside ONE container invocation
      # (eliminates an extra hl boot and avoids competing background hl spawns
      # during cosmic-comp initialization).
      set_env_args=(
        "''${systemd_env_args[@]}"
      )
      if [[ -n "''${XDG_SESSION_ID:-}" ]]; then
        set_env_args+=(
          "XDG_SESSION_ID=$XDG_SESSION_ID"
          "XDG_SEAT=seat0"
          "XDG_VTNR=0"
        )
      fi

      if [[ "$kms_mode" == "1" ]]; then
        echo "Starting System76 COSMIC 1.9.0 session (native Virtual KMS + systemd-logind seat0)..." >&2
      else
        echo "Starting System76 COSMIC 1.9.0 session (nested Wayland winit + systemd --user)..." >&2
      fi

      # Background macOS window proxy bridge attaches once cosmic-comp exposes
      # $cosmic_runtime/wayland-1 (or wayland-0) and speaks org.waycompose.MacWindowBridge
      # over COSMIC's container session D-Bus ($cosmic_runtime/bus). Also exports
      # WAYLAND_DISPLAY and AT_SPI_BUS_ADDRESS (IsEnabled=true without persisting
      # ScreenReaderEnabled=true into shared dconf) once the compositor is up.
      if [[ "''${HL_COSMIC_HEADLESS:-0}" != "1" ]]; then
        (
          trap - EXIT INT TERM
          wl_sock=""
          wl0_seen=0
          for _ in $(seq 1 500); do
            if [[ -S "$cosmic_runtime/wayland-1" ]]; then
              wl_sock="$cosmic_runtime/wayland-1"
              break
            elif [[ -S "$cosmic_runtime/wayland-0" ]]; then
              # cosmic-comp creates wayland-0 first and its public wayland-1
              # socket right after; give wayland-1 up to 1s before falling back.
              wl0_seen=$((wl0_seen + 1))
              if (( wl0_seen >= 50 )); then
                wl_sock="$cosmic_runtime/wayland-0"
                break
              fi
            fi
            sleep 0.02
          done
          if [[ -z "$wl_sock" && -S "$cosmic_runtime/wayland-0" ]]; then
            wl_sock="$cosmic_runtime/wayland-0"
          fi
          if [[ -n "$wl_sock" && -S "$wl_sock" ]]; then
            wl_name="$(basename "$wl_sock")"
            sync_vars=(
              "WAYLAND_DISPLAY=$wl_name"
              "XDG_CURRENT_DESKTOP=COSMIC"
              "XDG_SESSION_TYPE=wayland"
            )
            [[ -S "$cosmic_root/tmp/.X11-unix/X0" ]] && sync_vars+=("DISPLAY=:0")
            ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
              ${guestApps.bashInteractive}/bin/bash -c '
                kms_flag="$1"; shift
                if [ "$kms_flag" = "0" ]; then
                  ${guestApps.systemd}/bin/systemctl --user unset-environment COSMIC_BACKEND WINIT_UNIX_BACKEND >/dev/null 2>&1 || true
                fi
                a11y_addr="$(${guestApps.dbus}/bin/dbus-send --session --dest=org.a11y.Bus --reply-timeout=2000 --print-reply=literal \
                  /org/a11y/bus org.a11y.Bus.GetAddress 2>/dev/null || true)"
                a11y_addr="''${a11y_addr#"''${a11y_addr%%[![:space:]]*}"}"
                a11y_addr="''${a11y_addr%"''${a11y_addr##*[![:space:]]}"}"
                ${guestApps.dbus}/bin/dbus-send --session --dest=org.a11y.Bus --type=method_call \
                  /org/a11y/bus org.freedesktop.DBus.Properties.Set \
                  string:org.a11y.Status string:IsEnabled variant:boolean:true >/dev/null 2>&1 || true
                extra_a11y=()
                if [ -n "$a11y_addr" ]; then
                  extra_a11y=("AT_SPI_BUS_ADDRESS=$a11y_addr")
                fi
                ${guestApps.systemd}/bin/systemctl --user set-environment "$@" "''${extra_a11y[@]}" >/dev/null 2>&1 || true
                ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd "$@" "''${extra_a11y[@]}" >/dev/null 2>&1 || true
              ' -- "$kms_mode" "''${sync_vars[@]}" || true
            bridge_extra_args=()
            if ${hlContainerTools}/bin/wc-macos-window-bridge --help 2>&1 | grep -q -- '--dictation-focus-socket'; then
              bridge_extra_args+=(--dictation-focus-socket "$cosmic_root/run/dictation-focus.sock")
            fi
            exec env \
              "WC_SESSION_ID=$wc_session_id" \
              "WC_HW_SIDECAR_SOCKET=$cosmic_root/run/hw-sidecar.sock" \
              "WC_DICTATION_FOCUS_SOCKET=$cosmic_root/run/dictation-focus.sock" \
              ${hlContainerTools}/bin/wc-macos-window-bridge \
              --session "$cosmic_runtime" \
              --kwin-socket "$wl_sock" \
              --bridge-socket "$bridge_sock" \
              --dbus-socket "$cosmic_runtime/bus" \
              "''${bridge_extra_args[@]}"
          fi
        ) >"$cosmic_root/hl-cosmic-window-bridge.log" 2>&1 &
        bridge_pid=$!
      fi

      set -m
      ${cosmicRunner}/bin/wc-hl-cosmic-runner "$session" \
        ${guestApps.bashNonInteractive}/bin/bash -c '
          kms_flag="$1"; shift
          if [ "$kms_flag" = "0" ]; then
            ${guestApps.systemd}/bin/systemctl --user unset-environment LC_ALL WAYLAND_DISPLAY DISPLAY COSMIC_BACKEND WINIT_UNIX_BACKEND >/dev/null 2>&1 &
          else
            ${guestApps.systemd}/bin/systemctl --user unset-environment LC_ALL >/dev/null 2>&1 &
          fi
          unset_pid=$!
          ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd "$@" TZ >/dev/null 2>&1 &
          env_pid=$!
          wait "$unset_pid" "$env_pid" 2>/dev/null || true
          exec ${guestApps.systemd}/bin/systemctl --user start --wait waycompose-cosmic-session.service
        ' -- "$kms_mode" "''${set_env_args[@]}" &
      session_pid=$!
      set +m
      rc=0
      wait "$session_pid" || rc=$?
      session_pid=
      # When waycompose-cosmic-logout triggers `systemctl --user exit`, systemd --user
      # disconnects D-Bus before systemctl --wait receives JobRemoved. If systemd --user
      # itself exited cleanly (status 0), treat session logout as clean exit 0.
      if [[ "$rc" != "0" && -n "$systemd_pid" ]]; then
        if ! kill -0 "$systemd_pid" 2>/dev/null; then
          sd_rc=0
          wait "$systemd_pid" || sd_rc=$?
          systemd_pid=
          if [[ "$sd_rc" == "0" ]]; then
            rc=0
          fi
        fi
      fi
      exit "$rc"
    '';
  };

  cosmicLauncher = pkgs.runCommand "darwin-subsystem-linux-cosmic" { } ''
    mkdir -p "$out/bin"
    cp ${cosmicLauncherScript} "$out/bin/darwin-subsystem-linux-cosmic"
    chmod +x "$out/bin/darwin-subsystem-linux-cosmic"
    cat > "$out/bin/darwin-subsystem-linux-cosmic-wayland" <<EOF
    #!${native.bashNonInteractive}/bin/bash
    export HL_COSMIC_KMS=0
    export COSMIC_BACKEND=winit
    exec "$out/bin/darwin-subsystem-linux-cosmic" "\$@"
    EOF
    chmod +x "$out/bin/darwin-subsystem-linux-cosmic-wayland"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';

  liveIdleCpuHelper = ''
    wc_check_live_idle_cpu() {
      local label="''${1:?idle-cpu label}"
      if [[ -n "''${WC_IDLE_CPU_REQUEST_FILE:-}" && -n "''${WC_IDLE_CPU_RESULT_FILE:-}" ]]; then
        local req_dir req_tmp
        req_dir=$(dirname -- "$WC_IDLE_CPU_REQUEST_FILE")
        rm -f -- "$WC_IDLE_CPU_RESULT_FILE"
        req_tmp=$(mktemp "$req_dir/.idle-cpu-req.XXXXXX")
        printf '%s\n' "$label" > "$req_tmp" || { rm -f -- "$req_tmp"; return 1; }
        mv -f -- "$req_tmp" "$WC_IDLE_CPU_REQUEST_FILE"
        local wait_secs="''${WC_IDLE_CPU_WAIT_SECS:-60}"
        if [[ ! "$wait_secs" =~ ^[0-9]+$ ]]; then
          echo "[live-idle-cpu] ERROR: invalid WC_IDLE_CPU_WAIT_SECS='$wait_secs'" >&2
          return 1
        fi
        local deadline=$((SECONDS + wait_secs))
        while [[ ! -f "$WC_IDLE_CPU_RESULT_FILE" ]]; do
          if (( SECONDS >= deadline )); then
            echo "[live-idle-cpu] ERROR: timed out waiting ''${wait_secs}s for $WC_IDLE_CPU_RESULT_FILE ($label)" >&2
            return 1
          fi
          sleep 0.1
        done
        local res
        res=$(cat "$WC_IDLE_CPU_RESULT_FILE")
        echo "[live-idle-cpu] $label: $res"
        return 0
      fi
      local runner_bin="''${WC_NEO_TESTRUNNER_BIN:-}"
      if [[ -z "$runner_bin" || ! -x "$runner_bin" ]]; then
        if [[ -x "${hlContainerTools}/bin/wc-neo-testrunner" ]]; then
          runner_bin="${hlContainerTools}/bin/wc-neo-testrunner"
        elif command -v wc-neo-testrunner >/dev/null 2>&1; then
          runner_bin=$(command -v wc-neo-testrunner)
        fi
      fi
      if [[ -z "$runner_bin" || ! -x "$runner_bin" ]]; then
        echo "[live-idle-cpu] ERROR: wc-neo-testrunner binary not found for standalone idle-cpu check ($label)" >&2
        return 1
      fi
      "$runner_bin" idle-cpu \
        --label "$label" \
        --settle-secs "''${WC_IDLE_CPU_SETTLE_SECS:-3}" \
        --window-secs "''${WC_IDLE_CPU_WINDOW_SECS:-5}" \
        --max-proc-pct "''${WC_IDLE_CPU_MAX_PROC_PCT:-1.0}" \
        --max-total-pct "''${WC_IDLE_CPU_MAX_TOTAL_PCT:-1.0}"
    }
  '';

  # Bounded headless smoke & application test for System76 COSMIC 1.9.0:
  # boots isolated wc-broker + sv-guest wayland + wc-hl-manager (Virtual KMS) +
  # container-root daemons + systemd --user + waycompose-cosmic-session.service,
  # verifies com.system76.CosmicSession and com.system76.CosmicStatusNotifierWatcher,
  # launches cosmic-term, cosmic-files, cosmic-edit, and cosmic-settings and
  # confirms each app_id via lswt --custom a, checks idle CPU, and tears down cleanly.
  testCosmicHeadlessScript = pkgs.writeTextFile {
    name = "hl-test-cosmic-headless-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      T=$(mktemp -d /tmp/hl-cosmic-test.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm,keys}
      chmod 700 "$T/run"
      uid=$(id -u)
      broker= comp= mgr= sysdbus= hw_dbus= systemd1= logind= session_leader= accounts= upower= polkit= systemd_u= csess= app_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        unlink "$T/run/hw-sidecar.sock" 2>/dev/null || true

        stop_pids() {
          local grace_steps="$1"; shift
          local -a pids=("$@")
          local p alive stat
          for p in "''${pids[@]}"; do
            [[ -n "$p" ]] && kill -TERM "$p" 2>/dev/null || true
          done
          for _ in $(seq 1 "$grace_steps"); do
            alive=0
            for p in "''${pids[@]}"; do
              if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
                stat=$(ps -o stat= -p "$p" 2>/dev/null | tr -d ' ')
                if [[ -n "$stat" && "$stat" != Z* && "$stat" != *E* ]]; then
                  alive=1
                  break
                fi
              fi
            done
            [[ "$alive" == "0" ]] && break
            sleep 0.1
          done
          for p in "''${pids[@]}"; do
            [[ -n "$p" ]] && kill -KILL "$p" 2>/dev/null || true
          done
          for p in "''${pids[@]}"; do
            [[ -n "$p" ]] || continue
            for _ in $(seq 1 20); do
              kill -0 "$p" 2>/dev/null || break
              stat=$(ps -o stat= -p "$p" 2>/dev/null | tr -d ' ')
              [[ -z "$stat" || "$stat" == Z* || "$stat" == *E* ]] && break
              sleep 0.05
            done
            stat=$(ps -o stat= -p "$p" 2>/dev/null | tr -d ' ')
            if [[ "$stat" != *E* ]]; then
              wait "$p" 2>/dev/null || true
            fi
          done
        }

        # Stage 1: stop systemd --user, guest apps, container daemons, hw_dbus, and wc-hl-manager
        # BEFORE stopping sv-guest ($comp) and wc-broker ($broker) so no guest holds GPU/Mach handles.
        if [[ -n "$systemd_u" ]]; then
          kill -TERM -- "-$systemd_u" "$systemd_u" 2>/dev/null || true
        fi
        stop_pids 15 "$app_pid" "$csess" "$systemd_u" "$session_leader" "$polkit" "$upower" "$accounts" "$logind" "$systemd1" "$hw_dbus" "$sysdbus" "$mgr"
        if [[ -n "$systemd_u" ]]; then
          kill -KILL -- "-$systemd_u" "$systemd_u" 2>/dev/null || true
        fi
        local -a leftovers=()
        local lpid t_re="''${T//./\\.}"
        while IFS= read -r lpid; do
          [[ "$lpid" =~ ^[1-9][0-9]*$ && "$lpid" != "1" && "$lpid" != "$$" ]] && leftovers+=("$lpid")
        done < <(pgrep -u "$uid" -f -- "^/[^ ]*/bin/hl(-c|-rust)? .*''${t_re}/" 2>/dev/null || true)
        if (( ''${#leftovers[@]} )); then
          kill -TERM -- "''${leftovers[@]}" 2>/dev/null || true
          sleep 0.2
          kill -KILL -- "''${leftovers[@]}" 2>/dev/null || true
        fi

        # Stage 2: stop sv-guest ($comp) only after all container guests & manager have exited.
        stop_pids 15 "$comp"
        # Stage 3: stop wc-broker ($broker) last.
        stop_pids 10 "$broker"

        if [[ "$(uname -s)" == "Darwin" ]]; then
          for _ in $(seq 1 20); do
            pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${t_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1 || break
            sleep 0.05
          done
          if pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${t_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1; then
            echo "WARNING: lingering wc-macos-hw-helper for $T/run/hw-sidecar.sock" >&2
            pkill -u "$uid" -TERM -f -- "wc-macos-hw-helper.*''${t_re}/run/hw-sidecar\\.sock" 2>/dev/null || true
          fi
        fi
        if [[ $status -ne 0 ]]; then
          for f in broker comp mgr tmpfiles sysdbus hw-dbus systemd1 logind accounts session-leader systemd-user csess; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log"; }
          done
          if [[ -f "$T/run/cosmic/runtime/hl-cosmic.log" ]]; then
            echo "--- hl-cosmic.log ---"
            tail -n 80 "$T/run/cosmic/runtime/hl-cosmic.log"
          fi
        fi
        if [[ -n "$T" && "$T" == /tmp/hl-cosmic-test.* && ! -L "$T" ]]; then
          chmod -R u+rwx -- "$T" 2>/dev/null || true
          rm -rf -- "$T"
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      cosmic_root="$T/run/cosmic"
      cosmic_runtime="$cosmic_root/runtime"
      mkdir -p "$cosmic_root"/{run/dbus,run/cups,run/log/journal,tmp,shm,runtime,var/lib,var/log,binfmt} \
               "$cosmic_runtime/dictation-api" \
               "$cosmic_runtime/systemd/user/waycompose-cosmic-session.service.d"
      touch "$cosmic_root/var/log/wtmp"
      chmod 700 "$cosmic_runtime" "$cosmic_runtime/dictation-api"

      # Isolated virtual GPU + Wayland compositor endpoint for Virtual KMS.
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/broker.sock" ]] || { echo "wc-broker did not become ready" >&2; exit 1; }

      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_MAC_ROUTER_NO_EXIT=1 WC_HL_MACOS_APP_SEPARATION=0 WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlcosmic.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlcosmic.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --socket wayland-0 --timeout 240 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/sv-gpu" --bell "$T/run/sv-gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-0" && -S "$T/run/wayland-0.prime" && -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] && break
        kill -0 "$comp" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/wayland-0" && -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] || {
        echo "sv-guest wayland did not create wayland-0 + sv-gpu" >&2
        exit 1
      }

      mgr_sock="$cosmic_root/wc-hl-cosmic.mgr.sock"
      ${hlContainerTools}/bin/wc-hl-manager \
        --socket "$mgr_sock" \
        --name cosmic-test \
        --kms-wayland-socket "$T/run/wayland-0" \
        --kms-size 1312x820 \
        --kms-title "Waycompose COSMIC Test" \
        --kms-app-id "org.waycompose.cosmic" \
        >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; kill -0 "$mgr" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$mgr_sock" ]] || { echo "wc-hl-manager did not create $mgr_sock" >&2; exit 1; }

      unset DISPLAY XAUTHORITY WAYLAND_DISPLAY COSMIC_BACKEND LC_ALL
      real_home="$HOME"
      export HOME="$T/home" HL_CONTAINER_SOCKET="$mgr_sock" HL_COSMIC_KMS=1 HL_TIMEOUT=230
      export LANG="en_US.UTF-8"
      export LOCALE_ARCHIVE="${guestApps.glibcLocales}/lib/locale/locale-archive"
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export CUPS_SERVER="/run/cups/cups.sock"
      export GST_PLUGIN_SYSTEM_PATH_1_0="${cosmicGstPluginPath}"
      [[ -S "$T/run/wayland-0.prime" ]] && export WC_HL_PRIME="$T/run/wayland-0.prime"
      [[ -S "$T/run/sv-gpu.relay" ]] && export WC_HL_RELAY="$T/run/sv-gpu.relay"
      [[ -S "$T/run/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$T/run/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp >"$T/tmpfiles.log" 2>&1

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile >"$T/sysdbus.log" 2>&1 & sysdbus=$!
      for _ in $(seq 1 100); do [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]] && break; kill -0 "$sysdbus" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$cosmic_root/run/dbus/system_bus_socket" ]]

      rm -f "$cosmic_root/run/waycompose-systemd1-ready" "$cosmic_root/run/waycompose-session-id" "$cosmic_root/run/dbus/.login1-ready"
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        /run/waycompose-systemd1-ready /run/dbus/.login1-ready >"$T/systemd1.log" 2>&1 & systemd1=$!
      for _ in $(seq 1 80); do
        [[ -f "$cosmic_root/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1" 2>/dev/null || break
        sleep 0.05
      done
      [[ -f "$cosmic_root/run/waycompose-systemd1-ready" ]] || { echo "wc-systemd1-shim did not become ready" >&2; exit 1; }
      for unit_path in \
        /org/freedesktop/systemd1/unit/poweroff_2etarget \
        /org/freedesktop/systemd1/unit/reboot_2etarget \
        /org/freedesktop/systemd1/unit/suspend_2etarget; do
        HL_TIMEOUT=10 HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --system --print-reply \
          --dest=org.freedesktop.systemd1 "$unit_path" \
          org.freedesktop.DBus.Properties.Get \
          string:org.freedesktop.systemd1.Unit string:LoadState 2>/dev/null \
          | grep -q '"loaded"' \
          || { echo "wc-systemd1-shim missing LoadState=loaded on $unit_path" >&2; exit 1; }
      done

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.systemd}/lib/systemd/systemd-logind >"$T/logind.log" 2>&1 & logind=$!
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.accountsservice}/libexec/accounts-daemon >"$T/accounts.log" 2>&1 & accounts=$!
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.upower}/libexec/upowerd >"$T/upower.log" 2>&1 & upower=$!
      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug >"$T/polkit.log" 2>&1 & polkit=$!

      for _ in $(seq 1 800); do
        [[ -f "$cosmic_root/run/dbus/.login1-ready" ]] && break
        kill -0 "$logind" 2>/dev/null || break
        sleep 0.005
      done

      # Reuse already-installed Application Support TCC sidecar .app if present.
      hw_dbus_env=()
      if [[ "$(uname -s)" == "Darwin" ]]; then
        hw_helper_app="$real_home/Library/Application Support/Waycompose/WaycomposeHardwareHelper.app"
        if [[ -x "$hw_helper_app/Contents/MacOS/wc-macos-hw-helper" ]]; then
          hw_dbus_env=(
            "WC_HW_HELPER_APP=$hw_helper_app"
            "WC_HW_HELPER_SOCKET=$T/run/hw-sidecar.sock"
          )
        fi
      fi
      : > "$T/hw-dbus.log"
      if [[ ''${#hw_dbus_env[@]} -gt 0 ]]; then
        env "''${hw_dbus_env[@]}" \
          ${hlContainerTools}/bin/wc-macos-hw-dbus \
          --system-bus "$cosmic_root/run/dbus/system_bus_socket" \
          --cups-socket "$cosmic_root/run/cups/cups.sock" \
          --no-login1 >"$T/hw-dbus.log" 2>&1 & hw_dbus=$!
      else
        ${hlContainerTools}/bin/wc-macos-hw-dbus \
          --system-bus "$cosmic_root/run/dbus/system_bus_socket" \
          --cups-socket "$cosmic_root/run/cups/cups.sock" \
          --no-login1 >"$T/hw-dbus.log" 2>&1 & hw_dbus=$!
      fi
      for _ in $(seq 1 100); do
        grep -qx ready "$T/hw-dbus.log" && break
        kill -0 "$hw_dbus" 2>/dev/null || break
        sleep 0.05
      done
      grep -qx ready "$T/hw-dbus.log" || { echo "wc-macos-hw-dbus did not become ready" >&2; exit 1; }
      for sys_bus_name in org.freedesktop.locale1 org.freedesktop.timedate1; do
        HL_TIMEOUT=10 HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --system --print-reply \
          --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
          "string:$sys_bus_name" 2>/dev/null | grep -q 'boolean true' \
          || { echo "$sys_bus_name did not register on system bus" >&2; exit 1; }
      done

      HL_VIRTUAL_ROOT=1 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-logind-session.mjs \
        "$uid" /run/waycompose-session-id >"$T/session-leader.log" 2>&1 & session_leader=$!
      for _ in $(seq 1 100); do
        [[ -s "$cosmic_root/run/waycompose-session-id" ]] && break
        kill -0 "$session_leader" 2>/dev/null || break
        sleep 0.05
      done
      [[ -s "$cosmic_root/run/waycompose-session-id" ]] || { echo "wc-logind-session did not register seat0 session" >&2; exit 1; }
      export XDG_SESSION_ID="$(tr -d '\r\n' < "$cosmic_root/run/waycompose-session-id")"
      export XDG_SEAT=seat0
      export XDG_VTNR=0
      cat > "$cosmic_runtime/systemd/user/waycompose-cosmic-session.service.d/05-waycompose-session.conf" <<EOF
      [Service]
      Environment=XDG_SESSION_ID=$XDG_SESSION_ID
      Environment=XDG_SEAT=seat0
      Environment=XDG_VTNR=0
      EOF
      cat > "$cosmic_runtime/systemd/user/waycompose-cosmic-session.service.d/10-waycompose-drm.conf" <<'EOF'
      [Service]
      UnsetEnvironment=WAYLAND_DISPLAY DISPLAY COSMIC_BACKEND
      EOF

      guest_mgr_sock="/run/waycompose-host/wc-hl-cosmic.mgr.sock"
      set -m
      ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.coreutils}/bin/env \
          -u LC_ALL \
          LANG="en_US.UTF-8" \
          LOCALE_ARCHIVE="${guestApps.glibcLocales}/lib/locale/locale-archive" \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
          XDG_SESSION_ID="$XDG_SESSION_ID" \
          XDG_SEAT=seat0 \
          XDG_VTNR=0 \
        ${guestApps.systemd}/lib/systemd/systemd --user --log-level=info --log-target=console \
        >"$T/systemd-user.log" 2>&1 & systemd_u=$!
      set +m
      for _ in $(seq 1 150); do [[ -S "$cosmic_runtime/bus" ]] && break; kill -0 "$systemd_u" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$cosmic_runtime/bus" ]] || { echo "systemd --user did not open $cosmic_runtime/bus" >&2; exit 1; }

      for _ in $(seq 1 40); do
        if HL_TIMEOUT=10 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
            ${guestApps.systemd}/bin/systemctl --user set-environment \
              "LANG=en_US.UTF-8" \
              "LOCALE_ARCHIVE=${guestApps.glibcLocales}/lib/locale/locale-archive" \
              "HL_CONTAINER_SOCKET=$guest_mgr_sock" \
              "XDG_SESSION_ID=$XDG_SESSION_ID" \
              "XDG_SEAT=seat0" \
              "XDG_VTNR=0" \
              "XDG_CURRENT_DESKTOP=COSMIC" \
              "XDG_SESSION_DESKTOP=COSMIC" \
              "XDG_SESSION_TYPE=wayland" >/dev/null 2>&1; then
          break
        fi
        kill -0 "$systemd_u" 2>/dev/null || break
        sleep 0.05
      done
      HL_TIMEOUT=10 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.systemd}/bin/systemctl --user unset-environment LC_ALL >/dev/null 2>&1 || true

      ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
        ${guestApps.systemd}/bin/systemctl --user start --wait waycompose-cosmic-session.service \
        >"$T/csess.log" 2>&1 & csess=$!

      # Wait for com.system76.CosmicSession and com.system76.CosmicStatusNotifierWatcher on session bus.
      wait_bus_name() {
        local name="$1"
        local ok=0
        for _ in $(seq 1 250); do
          if HL_TIMEOUT=10 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
            ${guestApps.dbus}/bin/dbus-send --session --print-reply \
            --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
            "string:$name" 2>/dev/null | grep -q 'boolean true'; then
            ok=1
            break
          fi
          kill -0 "$csess" 2>/dev/null || break
          sleep 0.2
        done
        [[ "$ok" == "1" ]] || { echo "$name did not register on session bus" >&2; return 1; }
      }

      wait_bus_name "com.system76.CosmicSession"
      wait_bus_name "com.system76.CosmicStatusNotifierWatcher"

      wl_disp="wayland-0"
      for _ in $(seq 1 50); do
        if [[ -S "$cosmic_runtime/wayland-0" ]]; then
          wl_disp="wayland-0"
          break
        elif [[ -S "$cosmic_runtime/wayland-1" ]]; then
          wl_disp="wayland-1"
          break
        fi
        sleep 0.1
      done
      [[ -S "$cosmic_runtime/$wl_disp" ]] || { echo "cosmic-comp did not expose Wayland socket in $cosmic_runtime" >&2; exit 1; }

      # Launch COSMIC applications and verify their app_ids appear via lswt --custom a.
      verify_cosmic_app() {
        local bin_path="$1"
        local app_id="$2"
        local label="$3"
        echo "Launching COSMIC app: $label ($app_id)..." >&2
        HL_TIMEOUT=45 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
          ${guestApps.coreutils}/bin/env \
            WAYLAND_DISPLAY="$wl_disp" \
            XDG_CURRENT_DESKTOP=COSMIC \
            XDG_SESSION_TYPE=wayland \
          "$bin_path" >"$T/app-$label.log" 2>&1 &
        app_pid=$!
        local found=0
        local parent_exited=0
        for _ in $(seq 1 120); do
          if HL_TIMEOUT=10 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
            ${guestApps.coreutils}/bin/env WAYLAND_DISPLAY="$wl_disp" \
            ${guestApps.lswt}/bin/lswt --custom a 2>/dev/null | grep -Fxq "$app_id"; then
            found=1
            break
          fi
          if [[ "$parent_exited" == "0" ]] && ! kill -0 "$app_pid" 2>/dev/null; then
            parent_exited=1
            local app_rc=0
            wait "$app_pid" 2>/dev/null || app_rc=$?
            # COSMIC apps like cosmic-term fork/daemonize and exit 0 from the
            # launcher process; only bail early on non-zero crash exit.
            if [[ "$app_rc" -ne 0 ]]; then
              break
            fi
          fi
          sleep 0.25
        done
        if [[ "$parent_exited" == "0" ]]; then
          kill -TERM "$app_pid" 2>/dev/null || true
          for _ in $(seq 1 20); do
            kill -0 "$app_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$app_pid" 2>/dev/null || true
          wait "$app_pid" 2>/dev/null || true
        fi
        local bin_re
        bin_re=$(printf '%s' "$bin_path" | sed 's/[][\.^$*+?{}|()\\]/\\&/g')
        pkill -u "$uid" -TERM -f -- "$bin_re" 2>/dev/null || true
        sleep 0.2
        pkill -u "$uid" -KILL -f -- "$bin_re" 2>/dev/null || true
        app_pid=
        if [[ "$found" != "1" ]]; then
          echo "COSMIC app $label ($app_id) did not appear in lswt --custom a" >&2
          echo "--- lswt --custom a ---" >&2
          HL_TIMEOUT=10 ${cosmicRunner}/bin/wc-hl-cosmic-runner "$T/run" \
            ${guestApps.coreutils}/bin/env WAYLAND_DISPLAY="$wl_disp" \
            ${guestApps.lswt}/bin/lswt --custom a 2>&1 || true
          [[ -f "$T/app-$label.log" ]] && { echo "--- app-$label.log ---"; tail -n 60 "$T/app-$label.log"; }
          return 1
        fi
        echo "Verified COSMIC app: $label ($app_id)" >&2
      }

      verify_cosmic_app "${guestApps.cosmic-term}/bin/cosmic-term" "com.system76.CosmicTerm" "cosmic-term"
      verify_cosmic_app "${guestApps.cosmic-files}/bin/cosmic-files" "com.system76.CosmicFiles" "cosmic-files"
      verify_cosmic_app "${guestApps.cosmic-edit}/bin/cosmic-edit" "com.system76.CosmicEdit" "cosmic-edit"
      verify_cosmic_app "${guestApps.cosmic-settings}/bin/cosmic-settings" "com.system76.CosmicSettings" "cosmic-settings"

      ${liveIdleCpuHelper}
      # Settle 45s so COSMIC 1.9.0 post-boot startup and app teardown reach steady state
      # (~0.55%-0.75% total CPU), avoid straddling the :00 wall-clock minute tick
      # (cosmic-applet-time) across the whole sampling span, and sample up to 3 evenly
      # phase-shifted 5s windows (sleep 1.5s between retries -> ~[0,5], [6.9,1.9], [3.8,8.8]
      # mod 10s, covering 100% of phases) while strictly enforcing <1.00% total and <1.00%
      # per-proc CPU so upstream unmodified cosmic-applet-bluetooth's hardcoded 10.0s
      # listen_bluetooth_power_changes() redraw tick cannot cause false flakes (any
      # continuous idle CPU regression fails all 3).
      idle_settle="''${WC_IDLE_CPU_SETTLE_SECS:-45}"
      if [[ "$idle_settle" != "0" ]]; then
        sleep "$idle_settle"
      fi
      sec=$((10#$(date +%S)))
      if (( sec >= 36 )); then
        sleep $((62 - sec))
      fi
      if [[ -n "''${WC_IDLE_CPU_REQUEST_FILE:-}" && -n "''${WC_IDLE_CPU_RESULT_FILE:-}" ]]; then
        WC_IDLE_CPU_SETTLE_SECS=0 wc_check_live_idle_cpu "hl-cosmic-headless"
      else
        idle_ok=0
        for idle_attempt in 1 2 3; do
          if WC_IDLE_CPU_SETTLE_SECS=0 wc_check_live_idle_cpu "hl-cosmic-headless"; then
            idle_ok=1
            break
          fi
          if (( idle_attempt < 3 )); then
            echo "[live-idle-cpu] hl-cosmic-headless attempt $idle_attempt caught periodic applet redraw tick; sleeping 1.5s for shifted quiet window..." >&2
            sleep 1.5
          fi
        done
        [[ "$idle_ok" == "1" ]] || exit 1
      fi
      echo "HYPERLINUX_COSMIC_SESSION_PASS"
    '';
  };

  testCosmicHeadless = pkgs.runCommand "darwin-subsystem-linux-cosmic-test" { } ''
    mkdir -p "$out/bin"
    cp ${testCosmicHeadlessScript} "$out/bin/darwin-subsystem-linux-cosmic-test"
    chmod +x "$out/bin/darwin-subsystem-linux-cosmic-test"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';
in {
  inherit
    cosmicSysroot
    cosmicRunner
    cosmicLauncher
    testCosmicHeadless
    cosmicGSettingsOverrides
    upstreamRoots;
  cosmicApp = {
    type = "app";
    program = "${cosmicLauncher}/bin/darwin-subsystem-linux-cosmic";
  };
}
