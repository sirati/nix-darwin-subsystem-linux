# Full ARM64 Linux GNOME 50.4 desktop container sysroot, product launcher
# (real virtual-root system daemons + unmodified systemd --user + gnome-session
# + gnome-shell --devkit + mutter-devkit + PipeWire/WirePlumber + Xwayland),
# and bounded headless verification test for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS.
{ pkgs, guestApps, native, hl, hlContainerTools, gpuFixtureTools,
  kosmickrisp, compositor, sessionServices, guestIcd, guestMesa,
  guestMacosAppLaunch ? null }:
let
  lib = pkgs.lib;

  # Unmodified upstream GNOME 50.4 desktop, session, portal, and system daemon packages.
  gnomePackages = [
    guestApps.gnome-shell
    guestApps.mutter
    guestApps.gnome-session
    guestApps.gnome-session.sessions
    guestApps.gnome-settings-daemon
    guestApps.nautilus
    guestApps.gnome-text-editor
    guestApps.gnome-console
    guestApps.gnome-control-center
    guestApps.firefox
    # Full unmodified GNOME 50 Core application suite
    guestApps.gnome-calculator
    guestApps.gnome-calendar
    guestApps.gnome-clocks
    guestApps.gnome-weather
    guestApps.gnome-maps
    guestApps.gnome-contacts
    guestApps.gnome-system-monitor
    guestApps.gnome-logs
    guestApps.gnome-characters
    guestApps.gnome-font-viewer
    guestApps.loupe
    guestApps.papers
    guestApps.showtime
    guestApps.decibels
    guestApps.baobab
    guestApps.epiphany
    guestApps.seahorse
    guestApps.file-roller
    # Runtime providers for Calendar/Contacts, Weather/Maps, GJS/GTK4 apps, CJK fonts, and GStreamer
    guestApps.evolution-data-server
    guestApps.gnome-online-accounts
    guestApps.geoclue2
    guestApps.libgweather
    guestApps.libshumate
    guestApps.geocode-glib_2
    guestApps.libadwaita
    (guestApps.python3.withPackages (ps: [ ps.pygobject3 ]))
    guestApps.gtksourceview5
    guestApps.noto-fonts-cjk-sans
    guestApps.gst_all_1.gstreamer
    guestApps.gst_all_1.gstreamer.out
    guestApps.gst_all_1.gst-plugins-base
    guestApps.gst_all_1.gst-plugins-good
    guestApps.gst_all_1.gst-plugins-bad
    guestApps.gst_all_1.gst-plugins-ugly
    guestApps.gst_all_1.gst-plugins-rs
    guestApps.gst_all_1.gst-libav
    guestApps.gsettings-desktop-schemas
    guestApps.adwaita-icon-theme
    guestApps.adwaita-fonts
    guestApps.dconf
    guestApps.dconf.lib
    guestApps.glib-networking
    guestApps.glycin-loaders
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
    guestApps.gvfs
    guestApps.gnome-backgrounds
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.gcr_4.bin
    guestApps.at-spi2-core
    guestApps.tinysparql
    guestApps.xdg-user-dirs
    guestApps.wireplumber
    guestApps.pipewire
    guestApps.dbus
    guestApps.systemd
    guestApps.accountsservice
    guestApps.upower
    guestApps.networkmanager
    guestApps.gnome-bluetooth
    guestApps.fprintd
    guestApps.polkit.out
    guestApps.polkit.bin
    guestApps.xwayland
    guestApps.xkeyboard_config
    guestApps.shared-mime-info
    guestApps.desktop-file-utils
    guestApps.hicolor-icon-theme
    guestApps.sound-theme-freedesktop
    guestApps.glib
    guestApps.gjs
  ];

  gnomeCliPackages = [
    guestApps.glibc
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
    guestApps.pulseaudio
    guestApps.cacert
    guestApps.cacert.hashed
    guestApps.iana-etc
    guestApps.linux-pam
    guestApps.cups
    guestApps.brightnessctl
    guestApps.socat
    guestApps.inetutils
    guestApps.xdg-utils
  ];

  upstreamPackages = gnomePackages ++ gnomeCliPackages;

  gnomeCorePackages = upstreamPackages ++ [
    guestIcd
    guestMesa
  ] ++ lib.optionals (guestMacosAppLaunch != null) [
    guestMacosAppLaunch
  ];

  closure = pkgs.closureInfo { rootPaths = gnomeCorePackages; };

  upstreamRoots = pkgs.writeText "darwin-subsystem-linux-gnome-upstream-roots" (
    lib.concatMapStringsSep "\n" (p: "${p}") upstreamPackages + "\n"
  );

  # Packages that ship systemd --user units (checked under lib/systemd/user and share/systemd/user).
  systemdUserUnitPackages = [
    guestApps.pipewire
    guestApps.wireplumber
    guestApps.gnome-session
    guestApps.gnome-shell
    guestApps.gnome-settings-daemon
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
    guestApps.dconf
    guestApps.glib-networking
    guestApps.gvfs
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
    guestApps.tinysparql
    guestApps.xdg-user-dirs
    guestApps.evolution-data-server
  ];

  # Packages that ship session D-Bus activation services.
  # Note: xdg-desktop-portal's Desktop and PermissionStore services are linked
  # individually into /usr/share/waycompose/dbus-1/services below, omitting
  # org.freedesktop.portal.Documents.service (which requires /dev/fuse).
  dbusSessionServicePackages = [
    guestApps.dconf
    guestApps.gnome-shell
    guestApps.gnome-session
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
    guestApps.gvfs
    guestApps.nautilus
    guestApps.gnome-text-editor
    guestApps.gnome-console
    guestApps.gnome-control-center
    guestApps.gnome-calculator
    guestApps.gnome-calendar
    guestApps.gnome-clocks
    guestApps.gnome-weather
    guestApps.gnome-maps
    guestApps.gnome-contacts
    guestApps.gnome-system-monitor
    guestApps.gnome-logs
    guestApps.gnome-characters
    guestApps.gnome-font-viewer
    guestApps.loupe
    guestApps.showtime
    guestApps.decibels
    guestApps.baobab
    guestApps.epiphany
    guestApps.seahorse
    guestApps.file-roller
    guestApps.evolution-data-server
    guestApps.gnome-online-accounts
    guestApps.glib-networking
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
    guestApps.tinysparql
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

  # Compiled GSettings overrides: disable lockscreen and welcome tour only.
  # Animations (`org.gnome.desktop.interface enable-animations`) stay at upstream default `true`.
  gnomeGSettingsOverrides = pkgs.runCommand "waycompose-gnome-gsettings-overrides" { preferLocalBuild = true; } ''
    data_dir="$out/share/gsettings-schemas/waycompose-gnome-overrides"
    schema_dir="$data_dir/glib-2.0/schemas"
    mkdir -p "$schema_dir"
    for dir in \
      "${guestApps.gsettings-desktop-schemas}/share/gsettings-schemas/${guestApps.gsettings-desktop-schemas.name}/glib-2.0/schemas" \
      "${guestApps.gsettings-desktop-schemas}/share/glib-2.0/schemas" \
      "${guestApps.gnome-shell}/share/gsettings-schemas/${guestApps.gnome-shell.name}/glib-2.0/schemas" \
      "${guestApps.gnome-shell}/share/glib-2.0/schemas"; do
      if [ -d "$dir" ]; then
        cp -f "$dir"/*.xml "$schema_dir/" 2>/dev/null || true
        cp -f "$dir"/*.gschema.override "$schema_dir/" 2>/dev/null || true
      fi
    done
    chmod -R a+w "$data_dir"
    cat > "$schema_dir/zz-waycompose-gnome.gschema.override" <<'EOF'
    [org.gnome.desktop.screensaver]
    lock-enabled=false

    [org.gnome.desktop.background]
    picture-uri='file://${guestApps.gnome-backgrounds}/share/backgrounds/gnome/adwaita-l.jxl'
    picture-uri-dark='file://${guestApps.gnome-backgrounds}/share/backgrounds/gnome/adwaita-d.jxl'
    picture-options='zoom'
    primary-color='#023c88'

    [org.gnome.shell]
    welcome-dialog-last-shown-version='99.0'
    disable-user-extensions=false
    EOF
    ${pkgs.glib.dev}/bin/glib-compile-schemas --strict "$schema_dir"
  '';

  # GNOME-specific fontconfig including Adwaita Fonts alongside DejaVu.
  gnomeFontsConf = pkgs.writeText "waycompose-gnome-fonts.conf" ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
    <fontconfig>
      <description>Waycompose Hyper Linux GNOME 50 fontconfig</description>

      <dir>${guestApps.adwaita-fonts}/share/fonts</dir>
      <dir>${pkgs.dejavu_fonts}/share/fonts</dir>
      <dir>${guestApps.noto-fonts-cjk-sans}/share/fonts</dir>
      <dir prefix="xdg">fonts</dir>

      <cachedir prefix="xdg">fontconfig</cachedir>
      <cachedir>/tmp/fontconfig-cache</cachedir>

      <alias>
        <family>sans-serif</family>
        <prefer>
          <family>Adwaita Sans</family>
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
          <family>Adwaita Sans</family>
          <family>DejaVu Sans</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>Cantarell</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>serif</family>
        <prefer>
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
          <family>Adwaita Mono</family>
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
  # (systemd-logind, accounts-daemon, upowerd, polkitd).
  dbusSystemConf = pkgs.writeText "waycompose-gnome-dbus-system.conf" ''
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

  # D-Bus session bus configuration with GNOME service directories.
  dbusSessionConf = pkgs.writeText "waycompose-gnome-dbus-session.conf" ''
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

  # PipeWire daemon config with link-factory, metadata, client-device, and
  # session-manager modules so WirePlumber links org.gnome.Mutter.ScreenCast
  # streams directly to mutter-devkit, plus CoreAudio Pulse tunnel.
  pipewireGnomeConf = pkgs.writeText "waycompose-gnome-pipewire.conf" ''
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

  gnomeBinPath = lib.makeBinPath ((lib.filter (p: p != guestApps.firefox) gnomePackages) ++ gnomeCliPackages);
  gnomePath = "${gnomeBinPath}:/bin:/usr/bin";

  gnomeGstPluginPath = lib.concatMapStringsSep ":" (p: "${p}/lib/gstreamer-1.0") [
    guestApps.gst_all_1.gstreamer.out
    guestApps.gst_all_1.gst-plugins-base
    guestApps.gst_all_1.gst-plugins-good
    guestApps.gst_all_1.gst-plugins-bad
    guestApps.gst_all_1.gst-plugins-ugly
    guestApps.gst_all_1.gst-plugins-rs
    guestApps.gst_all_1.gst-libav
    guestApps.pipewire
  ];

  gnomeSchemaDirs = lib.concatMapStringsSep ":" (p: "${p}/share/gsettings-schemas/${p.name}") [
    guestApps.gsettings-desktop-schemas
    guestApps.gtk4
    guestApps.gtk3
    guestApps.gnome-shell
    guestApps.mutter
    guestApps.gnome-session
    guestApps.gnome-settings-daemon
    guestApps.nautilus
    guestApps.gnome-text-editor
    guestApps.gnome-console
    guestApps.gnome-control-center
    guestApps.gnome-calculator
    guestApps.gnome-calendar
    guestApps.gnome-clocks
    guestApps.gnome-weather
    guestApps.gnome-maps
    guestApps.gnome-contacts
    guestApps.gnome-system-monitor
    guestApps.gnome-logs
    guestApps.gnome-characters
    guestApps.loupe
    guestApps.papers
    guestApps.showtime
    guestApps.baobab
    guestApps.epiphany
    guestApps.seahorse
    guestApps.file-roller
    guestApps.evolution-data-server
    guestApps.folks
    guestApps.libgweather
    guestApps.gvfs
    guestApps.gnome-keyring
    guestApps.pipewire
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
  ];

  gnomeDataDirs = lib.concatStringsSep ":" (
    [ "/home/user/.local/share" "/usr/share/waycompose" ]
    ++ map (p: "${p}/share") (lib.filter (p: p != guestApps.xdg-desktop-portal) gnomePackages)
    ++ [ gnomeSchemaDirs "/usr/share" ]
  );

  gnomeConfigDirs = lib.concatStringsSep ":" [
    "${guestApps.gnome-settings-daemon}/etc/xdg"
    "${guestApps.gnome-session}/etc/xdg"
    "${guestApps.xdg-user-dirs}/etc/xdg"
    "${guestApps.at-spi2-core}/etc/xdg"
    "/etc/xdg"
  ];

  gnomeGioExtraModules = lib.concatStringsSep ":" [
    "${guestApps.dconf.lib}/lib/gio/modules"
    "${guestApps.glib-networking}/lib/gio/modules"
    "${guestApps.gvfs}/lib/gio/modules"
  ];

  gnomeTypelibPath = lib.concatStringsSep ":" [
    "${guestApps.mutter}/lib/mutter-18"
    "${guestApps.gnome-shell}/lib/gnome-shell"
    "${guestApps.glib.out}/lib/girepository-1.0"
    "${guestApps.gobject-introspection}/lib/girepository-1.0"
    "${guestApps.gtk4}/lib/girepository-1.0"
    "${guestApps.gdk-pixbuf}/lib/girepository-1.0"
    "${guestApps.graphene}/lib/girepository-1.0"
    "${guestApps.pango.out}/lib/girepository-1.0"
    "${guestApps.harfbuzz}/lib/girepository-1.0"
    "${guestApps.librsvg}/lib/girepository-1.0"
    "${guestApps.gsettings-desktop-schemas}/lib/girepository-1.0"
    "${guestApps.dconf.lib}/lib/girepository-1.0"
    "${guestApps.at-spi2-core}/lib/girepository-1.0"
    "${guestApps.gcr_4}/lib/girepository-1.0"
    "${guestApps.tinysparql}/lib/girepository-1.0"
    "${guestApps.accountsservice}/lib/girepository-1.0"
    "${guestApps.upower}/lib/girepository-1.0"
    "${guestApps.networkmanager}/lib/girepository-1.0"
    "${guestApps.gnome-bluetooth}/lib/girepository-1.0"
    "${guestApps.polkit.out}/lib/girepository-1.0"
    "${guestApps.evolution-data-server}/lib/girepository-1.0"
    "${guestApps.gnome-online-accounts}/lib/girepository-1.0"
    "${guestApps.folks}/lib/girepository-1.0"
    "${guestApps.geoclue2}/lib/girepository-1.0"
    "${guestApps.libgweather}/lib/girepository-1.0"
    "${guestApps.libshumate}/lib/girepository-1.0"
    "${guestApps.geocode-glib_2}/lib/girepository-1.0"
    "${guestApps.librest}/lib/girepository-1.0"
    "${guestApps.libsoup_3}/lib/girepository-1.0"
    "${guestApps.json-glib}/lib/girepository-1.0"
    "${guestApps.libsecret}/lib/girepository-1.0"
    "${guestApps.libportal-gtk4}/lib/girepository-1.0"
    "${guestApps.gnome-desktop}/lib/girepository-1.0"
    "${guestApps.libadwaita}/lib/girepository-1.0"
    "${guestApps.gtksourceview5}/lib/girepository-1.0"
    "${guestApps.libglycin}/lib/girepository-1.0"
    "${guestApps.libglycin-gtk4}/lib/girepository-1.0"
    "${guestApps.gst_all_1.gstreamer.out}/lib/girepository-1.0"
    "${guestApps.gst_all_1.gst-plugins-base}/lib/girepository-1.0"
    "${guestApps.gst_all_1.gst-plugins-bad}/lib/girepository-1.0"
    "${guestApps.nautilus}/lib/girepository-1.0"
    "${guestApps.wireplumber}/lib/girepository-1.0"
    "${guestApps.gnome-calculator}/lib/girepository-1.0"
    "${guestApps.papers}/lib/girepository-1.0"
  ];

  gnomeSysroot = pkgs.runCommand "waycompose-hl-gnome-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share/X11" "$out/usr/share/terminfo" \
      "$out/usr/share/icons" \
      "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org" \
      "$out/usr/share/polkit-1/actions" "$out/usr/share/polkit-1/rules.d" \
      "$out/usr/share/accountsservice/interfaces" \
      "$out/usr/lib/systemd/user" "$out/usr/lib/tmpfiles.d" \
      "$out/home/user" "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/dri/by-path" "$out/dev/input/by-path" \
      "$out/sys/dev/char" "$out/sys/class/drm" "$out/sys/class/input" "$out/sys/class/backlight" "$out/sys/class/misc" "$out/sys/class/rfkill" "$out/sys/fs/cgroup" \
      "$out/sys/bus/pci/devices" "$out/sys/bus/platform/devices" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-eDP-1" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-Virtual-1" \
      "$out/sys/devices/platform/apple-panel-bl/backlight/apple-panel-bl" \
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
      "$out/etc/systemd/user/org.gnome.Shell@.service.d" \
      "$out/etc/systemd/user/org.gnome.Shell@wayland.service.d" \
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

    # DRM primary + render nodes and virtual evdev placeholders + by-path links.
    touch "$out/dev/dri/card0" "$out/dev/dri/renderD128" \
          "$out/dev/input/event0" "$out/dev/input/event1" "$out/dev/rfkill" \
          "$out/var/log/wtmp"
    ln -s ../card0 "$out/dev/dri/by-path/pci-0000:00:02.0-card"
    ln -s ../renderD128 "$out/dev/dri/by-path/pci-0000:00:02.0-render"
    ln -s ../event0 "$out/dev/input/by-path/platform-waycompose-event-kbd"
    ln -s ../event1 "$out/dev/input/by-path/platform-waycompose-event-mouse"

    # DRM primary (226:0) + render (226:128) PCI sysfs identity for libdrm / Mesa Zink / Mutter / logind.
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
    printf 'connected\n' > "$pci/drm/card0/card0-eDP-1/status"
    printf 'enabled\n' > "$pci/drm/card0/card0-eDP-1/enabled"
    printf 'On\n' > "$pci/drm/card0/card0-eDP-1/dpms"
    printf 'DEVTYPE=drm_connector\n' > "$pci/drm/card0/card0-eDP-1/uevent"
    ln -s .. "$pci/drm/card0/card0-eDP-1/device"
    ln -s ../../../../../../class/drm "$pci/drm/card0/card0-eDP-1/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0/card0-eDP-1 "$out/sys/class/drm/card0-eDP-1"
    printf 'connected\n' > "$pci/drm/card0/card0-Virtual-1/status"
    printf 'enabled\n' > "$pci/drm/card0/card0-Virtual-1/enabled"
    printf 'On\n' > "$pci/drm/card0/card0-Virtual-1/dpms"
    printf 'DEVTYPE=drm_connector\n' > "$pci/drm/card0/card0-Virtual-1/uevent"
    ln -s .. "$pci/drm/card0/card0-Virtual-1/device"
    ln -s ../../../../../../class/drm "$pci/drm/card0/card0-Virtual-1/subsystem"
    printf '226:128\n' > "$pci/drm/renderD128/dev"
    printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n' > "$pci/drm/renderD128/uevent"
    ln -s ../../../bus/pci "$pci/subsystem"
    ln -s ../.. "$pci/drm/card0/device"
    ln -s ../../../../../class/drm "$pci/drm/card0/subsystem"
    ln -s ../.. "$pci/drm/renderD128/device"
    ln -s ../../../../../class/drm "$pci/drm/renderD128/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/dev/char/226:0"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/class/drm/card0"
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
    printf 'platform\n' > "$bl/type"
    printf 'DEVTYPE=backlight\nSUBSYSTEM=backlight\n' > "$bl/uevent"
    ln -s ../.. "$bl/device"
    ln -s ../../../../../class/backlight "$bl/subsystem"
    ln -s ../../devices/platform/apple-panel-bl/backlight/apple-panel-bl "$out/sys/class/backlight/apple-panel-bl"

    # Virtual /dev/rfkill misc char device (10:242) sysfs so gsd-rfkill's
    # libgudev query_by_subsystem_and_name("misc", "rfkill") discovers and opens
    # hl's virtual /dev/rfkill device, enabling Bluetooth & Airplane Mode toggles.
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
    # Standard NixOS wrapper path so unmodified upstream gnome-keyring D-Bus
    # service files activate cleanly without overriding any service files.
    ln -s ${guestApps.gnome-keyring}/bin/gnome-keyring-daemon "$out/run/wrappers/bin/gnome-keyring-daemon"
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
        printf '{"cmd":"set_sole_wm","target":"gnome","mode":"%s"}\n' "$mode" \
          | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$holes"
        exit 0
      fi
    done
    for ctrl in "''${WC_CONTROL_SOCKET:-}" "/run/waycompose-host/wayland-0.control" "$HOME/Library/Caches/waycompose/session-$uid/wayland-0.control"; do
      if [[ -n "$ctrl" && -S "$ctrl" ]]; then
        printf 'set-sole-wm %s\n' "$mode" | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$ctrl"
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
      "/run/waycompose-host/gnome-window-bridge.sock" \
      "''${XDG_RUNTIME_DIR:-/run/user/$uid}/gnome-window-bridge.sock" \
      "$HOME/Library/Caches/waycompose/session-$uid/gnome/gnome-window-bridge.sock"; do
      if [[ -n "$sock" && -S "$sock" ]]; then
        printf '{"cmd":"set_macos_decorations","mode":"%s"}\n' "$mode" \
          | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$sock"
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
    if [[ -n "''${WC_HOST_GNOME_SOCKET:-}" ]]; then
      exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$WC_HOST_GNOME_SOCKET" "$@"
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

    def _on_term(_sig, _frame):
        global stop_requested
        stop_requested = True

    signal.signal(signal.SIGTERM, _on_term)
    signal.signal(signal.SIGINT, _on_term)

    def run_cmd(args, timeout=5):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
            if r.returncode == 0:
                return r.stdout
        except Exception:
            pass
        return ""

    def infer_meta(kind, props, fallback_desc):
        icon = (props.get("device.icon_name") or props.get("device.icon-name") or "").strip()
        ff = (props.get("device.form_factor") or props.get("device.form-factor") or "").strip()
        desc = (props.get("device.description") or fallback_desc or "").strip()
        bus = (props.get("device.bus") or "").strip()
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
            chosen = None
            for it in items:
                if it.get("name") == default_name:
                    chosen = it
                    break
            if chosen is None and items:
                chosen = items[0]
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
        ids = {}
        for obj in objs:
            if obj.get("type") != "PipeWire:Interface:Node":
                continue
            props = (obj.get("info") or {}).get("props") or {}
            name = props.get("node.name")
            if name in ("macos-coreaudio-sink", "macos-coreaudio-source"):
                ids[name] = obj.get("id")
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
                run_cmd([PW_METADATA, "-n", "default", str(nid), k, v])
            last_applied[node_name] = sig

    def main():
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
            try:
                assert proc.stdout is not None
                for line in proc.stdout:
                    if stop_requested:
                        break
                    if any(tok in line for tok in ("on server", "on sink", "on source")):
                        sync_once()
            finally:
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
    cat > "$out/usr/bin/waycompose-gnome-logout" <<'EOF'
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
        notify-send -u critical -i dialog-warning "$title" "$body" >/dev/null 2>&1 || true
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
      "/run/waycompose-host/gnome-window-bridge.sock" \
      "$runtime/gnome-window-bridge.sock" \
      "$HOME/Library/Caches/waycompose/session-$uid/gnome/gnome-window-bridge.sock"; do
      if [[ -n "$bridge_sock" && -S "$bridge_sock" ]]; then
        if [[ -n "''${WC_SESSION_ID:-}" ]]; then
          payload=$(printf '{"cmd":"session_logout","session_id":"%s"}\n' "$WC_SESSION_ID")
        else
          payload='{"cmd":"session_logout"}'
        fi
        reply="$(printf '%s\n' "$payload" | ${guestApps.socat}/bin/socat -T 5 -t 5 - "UNIX-CONNECT:$bridge_sock" 2>/dev/null || true)"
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
    if data.get("blocked") is True:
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
            echo "waycompose-gnome-logout: logout vetoed by unsaved macOS apps: $blocked_apps" >&2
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
      ${guestApps.systemd}/bin/systemctl --user --no-block stop graphical-session.target >/dev/null 2>&1 || true
    else
      ${guestApps.systemd}/bin/systemctl --user --no-block stop gnome-session.target >/dev/null 2>&1 || true
      ${guestApps.systemd}/bin/systemctl --user --no-block exit >/dev/null 2>&1 || true
    fi
    exit 0
    EOF
    chmod +x "$out/usr/bin/waycompose-gnome-logout"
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

    # The bridge is part of this session even when Shell's crash recovery
    # has persisted disable-user-extensions=true in the shared dconf profile.
    # Inherit user mode so ordinary user extensions retain their own settings.
    mkdir -p "$out/usr/share/gnome-shell/modes"
    cat > "$out/usr/share/gnome-shell/modes/waycompose.json" <<'EOF'
    {
      "parentMode": "user",
      "enabledExtensions": ["waycompose-macos-bridge@waycompose.org"]
    }
    EOF
    cp ${./gnome-bridge-extension/metadata.json} \
      "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org/metadata.json"
    cp ${../../crates/wc-hl-container/assets/waycompose-hw-settings/gnome-extension/prefs.js} \
      "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org/prefs.js"
    cat > "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org/extension.js" <<'EOF'
    // GNOME Shell 50 ESM extension (`waycompose-macos-bridge@waycompose.org`).
    //
    // 100% signal-driven (0 timers). Watches native macOS Wayland proxy windows
    // (`macos-<sanitized_bundle_id>` or legacy `macos.<bundle_id>`), speaks the
    // `org.waycompose.MacWindowBridge` D-Bus protocol (WindowState, WindowClosed,
    // and ActivateWindow), and exposes native Quick Settings hardware toggles
    // backed by `org.waycompose.Hardware` (True Tone, Night Shift, Auto-Brightness,
    // Keyboard Backlight).

    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';
    import GObject from 'gi://GObject';
    import Meta from 'gi://Meta';
    import * as Main from 'resource:///org/gnome/shell/ui/main.js';
    import * as PopupMenu from 'resource:///org/gnome/shell/ui/popupMenu.js';
    import * as QuickSettings from 'resource:///org/gnome/shell/ui/quickSettings.js';
    import { Extension } from 'resource:///org/gnome/shell/extensions/extension.js';

    const DBUS_SERVICE = 'org.waycompose.MacWindowBridge';
    const DBUS_PATH = '/org/waycompose/MacWindowBridge';
    const DBUS_INTERFACE = 'org.waycompose.MacWindowBridge';

    const HW_DBUS_SERVICE = 'org.waycompose.Hardware';
    const HW_DBUS_PATH = '/org/waycompose/Hardware';
    const HW_DBUS_IFACE = 'org.waycompose.Hardware.Display';

    const WaycomposeHardwareToggle = GObject.registerClass(
    class WaycomposeHardwareToggle extends QuickSettings.QuickMenuToggle {
        _init(openPrefsCb) {
            super._init({
                title: 'macOS Hardware',
                iconName: 'preferences-desktop-display-symbolic',
                toggleMode: false,
            });
            this._syncing = false;
            this._caps = {};
            this.menu.setHeader('preferences-desktop-display-symbolic', 'macOS Hardware');

            this._trueToneItem = new PopupMenu.PopupSwitchMenuItem('True Tone', false);
            this._trueToneItem.connect('toggled', (_item, state) => {
                if (!this._syncing)
                    this._callHw('SetTrueTone', new GLib.Variant('(b)', [!!state]));
            });
            this.menu.addMenuItem(this._trueToneItem);

            this._nightShiftItem = new PopupMenu.PopupSwitchMenuItem('Night Shift', false);
            this._nightShiftItem.connect('toggled', (_item, state) => {
                if (!this._syncing) {
                    const strength = typeof this._caps.night_shift_strength === 'number'
                        ? this._caps.night_shift_strength
                        : 0.5;
                    this._callHw('SetNightShift', new GLib.Variant('(bd)', [!!state, strength]));
                }
            });
            this.menu.addMenuItem(this._nightShiftItem);

            this._autoBrightnessItem = new PopupMenu.PopupSwitchMenuItem('Auto-Brightness', false);
            this._autoBrightnessItem.connect('toggled', (_item, state) => {
                if (!this._syncing)
                    this._callHw('SetAutoBrightness', new GLib.Variant('(b)', [!!state]));
            });
            this.menu.addMenuItem(this._autoBrightnessItem);

            this._kbdSubMenu = new PopupMenu.PopupSubMenuMenuItem('Keyboard Backlight');
            for (const [label, level] of [['Off (0%)', 0.0], ['Low (25%)', 0.25], ['Medium (50%)', 0.5], ['High (75%)', 0.75], ['Max (100%)', 1.0]]) {
                this._kbdSubMenu.menu.addAction(label, () => {
                    this._callHw('SetKeyboardBacklight', new GLib.Variant('(d)', [level]));
                });
            }
            this.menu.addMenuItem(this._kbdSubMenu);

            this.menu.addMenuItem(new PopupMenu.PopupSeparatorMenuItem());
            this.menu.addAction('Hardware Settings…', () => {
                try {
                    Gio.Subprocess.new(['/usr/bin/waycompose-macos-hw-settings'], Gio.SubprocessFlags.NONE);
                } catch (_err) {
                    if (openPrefsCb)
                        openPrefsCb();
                }
            });

            this.connect('clicked', () => this.menu.open());
            this.menu.connect('open-state-changed', (_menu, isOpen) => {
                if (isOpen)
                    this.refresh();
            });
            this.refresh();
        }

        _callHw(method, params, onOk) {
            Gio.DBus.system.call(
                HW_DBUS_SERVICE,
                HW_DBUS_PATH,
                HW_DBUS_IFACE,
                method,
                params,
                null,
                Gio.DBusCallFlags.NONE,
                2000,
                null,
                (conn, res) => {
                    try {
                        const reply = conn.call_finish(res);
                        if (onOk)
                            onOk(reply ? reply.deepUnpack() : []);
                    } catch (_err) {
                        // Service may not be ready yet; keep toggle non-fatal.
                    }
                },
            );
        }

        refresh() {
            this._callHw('GetHardwareCapabilities', null, ([rawJson]) => {
                try {
                    this._caps = JSON.parse(rawJson || '{}');
                } catch (_err) {
                    this._caps = {};
                }
                this._syncing = true;
                try {
                    this._trueToneItem.setSensitive(!!this._caps.true_tone_supported);
                    this._trueToneItem.setToggleState(!!this._caps.true_tone_enabled);
                    this._nightShiftItem.setSensitive(!!this._caps.night_shift_supported);
                    this._nightShiftItem.setToggleState(!!this._caps.night_shift_enabled);
                    this._autoBrightnessItem.setSensitive(!!this._caps.auto_brightness_supported);
                    this._autoBrightnessItem.setToggleState(!!this._caps.auto_brightness_enabled);
                    this._kbdSubMenu.setSensitive(!!this._caps.kbd_backlight_supported);
                    this.checked = !!(this._caps.true_tone_enabled || this._caps.night_shift_enabled);
                } finally {
                    this._syncing = false;
                }
            });
        }
    });

    const WaycomposeHardwareIndicator = GObject.registerClass(
    class WaycomposeHardwareIndicator extends QuickSettings.SystemIndicator {
        _init(openPrefsCb) {
            super._init();
            this._toggle = new WaycomposeHardwareToggle(openPrefsCb);
            this.quickSettingsItems.push(this._toggle);
        }

        destroy() {
            this.quickSettingsItems.forEach(item => item.destroy());
            super.destroy();
        }
    });

    const WM_DBUS_NAME = 'org.waycompose.MacWindowBridge.WM';
    const WM_DBUS_PATH = '/org/waycompose/MacWindowBridge/WM';
    const WM_DBUS_XML = `
    <node>
      <interface name="org.waycompose.MacWindowBridge.WM">
        <method name="ActivateWindow">
          <arg type="s" name="app_id" direction="in"/>
          <arg type="b" name="ok" direction="out"/>
        </method>
      </interface>
    </node>`;

    const PROXY_PREFIXES = ['macos-', 'macos.'];

    function normalizeProxyId(id) {
        if (typeof id !== 'string')
            return "";
        if (id.startsWith('macos.'))
            return 'macos-' + id.slice('macos.'.length);
        return id;
    }

    function resolveProxyAppId(win) {
        if (!win)
            return null;
        const candidates = [
            win.get_gtk_application_id?.(),
            win.get_wm_class?.(),
            win.get_wm_class_instance?.(),
        ];
        for (const id of candidates) {
            if (typeof id !== 'string' || id.length === 0)
                continue;
            for (const prefix of PROXY_PREFIXES) {
                if (id.startsWith(prefix))
                    return id;
            }
        }
        return null;
    }

    function intersectRect(a, b) {
        const x1 = Math.max(a.x, b.x);
        const y1 = Math.max(a.y, b.y);
        const x2 = Math.min(a.x + a.width, b.x + b.width);
        const y2 = Math.min(a.y + a.height, b.y + b.height);
        const w = Math.round(x2 - x1);
        const h = Math.round(y2 - y1);
        if (w <= 0 || h <= 0)
            return null;
        return [Math.round(x1), Math.round(y1), w, h];
    }

    export default class WaycomposeMacWindowBridgeExtension extends Extension {
        enable() {
            this._tracked = new Map(); // Meta.Window -> { appId, signalIds: number[] }
            this._displaySignals = [];
            this._wsSignals = [];
            this._overviewSignals = [];
            this._stageSignals = [];
            this._layoutSignals = [];
            this._stageLayoutIdleId = 0;
            this._dbusSubId = 0;
            this._wmExport = null;
            this._wmNameId = 0;

            this._displaySignals.push(
                global.display.connect('window-created', (_display, win) => {
                    if (resolveProxyAppId(win))
                        this._attachWindow(win);
                    else
                        this._pushAllTracked();
                }),
                global.display.connect('restacked', () => this._pushAllTracked()),
                global.display.connect('grab-op-end', (_display, win) => {
                    const entry = win ? this._tracked.get(win) : null;
                    if (entry)
                        this._sendWindowState(win, entry.appId);
                    else
                        this._pushAllTracked();
                }),
            );

            this._wsSignals.push(
                global.workspace_manager.connect('active-workspace-changed', () => {
                    this._pushAllTracked();
                }),
            );

            this._overviewSignals.push(
                Main.overview.connect('showing', () => this._pushAllTracked()),
                Main.overview.connect('hiding', () => this._pushAllTracked()),
                Main.overview.connect('hidden', () => this._pushAllTracked()),
            );

            // Upstream GNOME Shell 50 marks layoutManager.uiGroup with
            // set_no_layout(true) while UiActor overrides preferred size from
            // global.stage.width/height, so dynamic KMS hotplug resizes leave
            // uiGroup (and #overviewGroup's #222 background bound to it) stuck
            // at the boot resolution unless relayout is queued on stage resize.
            this._stageSignals.push(
                global.stage.connect('notify::width', () => this._syncStageLayout()),
                global.stage.connect('notify::height', () => this._syncStageLayout()),
            );
            this._layoutSignals.push(
                Main.layoutManager.connect('monitors-changed', () => this._syncStageLayout()),
            );
            this._syncStageLayout();

            this._wmExport = Gio.DBusExportedObject.wrapJSObject(WM_DBUS_XML, {
                ActivateWindow: appId => this._activateWindow(appId),
            });
            this._wmExport.export(Gio.DBus.session, WM_DBUS_PATH);
            this._wmNameId = Gio.bus_own_name_on_connection(
                Gio.DBus.session,
                WM_DBUS_NAME,
                Gio.BusNameOwnerFlags.NONE,
                null,
                null,
            );

            this._dbusSubId = Gio.DBus.session.signal_subscribe(
                DBUS_SERVICE,
                DBUS_INTERFACE,
                'ActivateWindow',
                DBUS_PATH,
                null,
                Gio.DBusSignalFlags.NONE,
                (_conn, _sender, _path, _iface, _signal, params) => {
                    const [appId] = params.deepUnpack();
                    this._activateWindow(appId);
                },
            );

            for (const actor of global.get_window_actors()) {
                const win = actor.meta_window;
                if (win)
                    this._attachWindow(win);
            }

            this._hwIndicator = null;
            try {
                if (Main.panel?.statusArea?.quickSettings) {
                    this._hwIndicator = new WaycomposeHardwareIndicator(() => this.openPreferences());
                    Main.panel.statusArea.quickSettings.addExternalIndicator(this._hwIndicator);
                }
            } catch (_err) {
                this._hwIndicator = null;
            }
        }

        disable() {
            if (this._hwIndicator) {
                this._hwIndicator.destroy();
                this._hwIndicator = null;
            }
            for (const [win, entry] of this._tracked.entries()) {
                for (const id of entry.signalIds)
                    win.disconnect(id);
            }
            this._tracked.clear();

            for (const id of this._displaySignals)
                global.display.disconnect(id);
            this._displaySignals = [];

            for (const id of this._wsSignals)
                global.workspace_manager.disconnect(id);
            this._wsSignals = [];

            for (const id of this._overviewSignals)
                Main.overview.disconnect(id);
            this._overviewSignals = [];

            for (const id of this._stageSignals)
                global.stage.disconnect(id);
            this._stageSignals = [];

            for (const id of this._layoutSignals)
                Main.layoutManager.disconnect(id);
            this._layoutSignals = [];

            if (this._stageLayoutIdleId) {
                GLib.source_remove(this._stageLayoutIdleId);
                this._stageLayoutIdleId = 0;
                const uiGroup = Main.layoutManager?.uiGroup;
                if (uiGroup && typeof uiGroup.set_no_layout === 'function')
                    uiGroup.set_no_layout(true);
            }

            if (this._dbusSubId) {
                Gio.DBus.session.signal_unsubscribe(this._dbusSubId);
                this._dbusSubId = 0;
            }
            if (this._wmNameId) {
                Gio.bus_unown_name(this._wmNameId);
                this._wmNameId = 0;
            }
            if (this._wmExport) {
                this._wmExport.unexport();
                this._wmExport = null;
            }
        }

        _attachWindow(win) {
            const appId = resolveProxyAppId(win);
            if (!appId || this._tracked.has(win))
                return;

            const push = () => this._sendWindowState(win, appId);
            const signalIds = [
                win.connect('position-changed', push),
                win.connect('size-changed', push),
                win.connect('notify::minimized', push),
                win.connect('notify::appears-focused', push),
                win.connect('workspace-changed', push),
                win.connect('unmanaged', () => {
                    this._detachWindow(win);
                    this._sendClosed(appId);
                }),
            ];

            this._tracked.set(win, { appId, signalIds });
            push();
        }

        _detachWindow(win) {
            const entry = this._tracked.get(win);
            if (!entry)
                return;
            for (const id of entry.signalIds)
                win.disconnect(id);
            this._tracked.delete(win);
        }

        _isWorkspaceVisible(win) {
            if (!win || win.minimized)
                return false;
            if (win.is_on_all_workspaces())
                return true;
            const activeWs = global.workspace_manager.get_active_workspace();
            return activeWs ? win.located_on_workspace(activeWs) : true;
        }

        _computeOccluders(win, clipRect) {
            const occluders = [];
            const activeWs = global.workspace_manager.get_active_workspace();
            const allWindows = global.display.list_all_windows();
            const ordered = global.display.sort_windows_by_stacking(allWindows);

            let foundSelf = false;
            for (const other of ordered) {
                if (other === win) {
                    foundSelf = true;
                    continue;
                }
                if (!foundSelf || other.minimized || other.is_hidden?.())
                    continue;
                const wt = other.get_window_type();
                if (wt === Meta.WindowType.DESKTOP)
                    continue;
                if (!other.is_on_all_workspaces() && activeWs && !other.located_on_workspace(activeWs))
                    continue;
                const rect = other.get_frame_rect();
                const hit = intersectRect(clipRect, rect);
                if (hit)
                    occluders.push(hit);
            }

            if (Main.panel?.visible) {
                const [px, py] = Main.panel.get_transformed_position();
                const [pw, ph] = Main.panel.get_transformed_size();
                const hit = intersectRect(clipRect, { x: px, y: py, width: pw, height: ph });
                if (hit)
                    occluders.push(hit);
            }

            return occluders;
        }

        _sendWindowState(win, appId) {
            if (!win || !appId)
                return;
            const frame = win.get_frame_rect();
            if (!frame || frame.width <= 0 || frame.height <= 0)
                return;
            const client = typeof win.frame_rect_to_client_rect === 'function'
                ? (win.frame_rect_to_client_rect(frame) || frame)
                : frame;

            const fx = Math.round(frame.x);
            const fy = Math.round(frame.y);
            const fw = Math.max(1, Math.round(frame.width));
            const fh = Math.max(1, Math.round(frame.height));
            const cx = Math.round(client.x);
            const cy = Math.round(client.y);
            const cw = Math.max(1, Math.round(client.width));
            const ch = Math.max(1, Math.round(client.height));
            const active = !!win.appears_focused;
            const minimized = !!win.minimized;
            const workspaceVisible = this._isWorkspaceVisible(win);
            const overviewActive = !!Main.overview.visible;
            const occluders = workspaceVisible && !overviewActive
                ? this._computeOccluders(win, { x: cx, y: cy, width: cw, height: ch })
                : [];

            Gio.DBus.session.call(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                'WindowState',
                new GLib.Variant('(siiiiiiiibbbbs)', [
                    appId,
                    fx, fy, fw, fh,
                    cx, cy, cw, ch,
                    active,
                    minimized,
                    workspaceVisible,
                    overviewActive,
                    JSON.stringify(occluders),
                ]),
                null,
                Gio.DBusCallFlags.NO_AUTO_START,
                -1,
                null,
                null,
            );
        }

        _sendClosed(appId) {
            Gio.DBus.session.call(
                DBUS_SERVICE,
                DBUS_PATH,
                DBUS_INTERFACE,
                'WindowClosed',
                new GLib.Variant('(s)', [appId]),
                null,
                Gio.DBusCallFlags.NO_AUTO_START,
                -1,
                null,
                null,
            );
        }

        _pushAllTracked() {
            for (const [win, entry] of this._tracked.entries())
                this._sendWindowState(win, entry.appId);
        }

        _syncStageLayout() {
            const stage = global.stage;
            const uiGroup = Main.layoutManager?.uiGroup;
            const w = stage?.width ?? 0;
            const h = stage?.height ?? 0;
            if (uiGroup && w > 0 && h > 0) {
                // GNOME Shell 50 marks uiGroup with set_no_layout(true), which
                // causes global.stage to skip reallocating uiGroup on dynamic
                // KMS resizes even after queue_relayout(), leaving #overviewGroup
                // stuck at the boot resolution (dark top-left box + un-cleared
                // overview trails outside it). Temporarily allow layout and set
                // explicit size so global.stage allocates uiGroup & its bound
                // children to the new stage dimensions, then restore no_layout.
                if (typeof uiGroup.set_no_layout === 'function')
                    uiGroup.set_no_layout(false);
                uiGroup.set_position(0, 0);
                uiGroup.set_size(w, h);
                uiGroup.queue_relayout();
                if (this._stageLayoutIdleId)
                    GLib.source_remove(this._stageLayoutIdleId);
                this._stageLayoutIdleId = GLib.idle_add(GLib.PRIORITY_DEFAULT_IDLE, () => {
                    this._stageLayoutIdleId = 0;
                    const curUi = Main.layoutManager?.uiGroup;
                    if (curUi && typeof curUi.set_no_layout === 'function')
                        curUi.set_no_layout(true);
                    return GLib.SOURCE_REMOVE;
                });
            } else if (uiGroup) {
                uiGroup.queue_relayout();
            }
            Main.layoutManager?.overviewGroup?.queue_relayout();
            Main.layoutManager?.screenShieldGroup?.queue_relayout();
            Main.layoutManager?.screenTransition?.queue_relayout();
            stage?.queue_relayout();
            stage?.queue_redraw();
        }

        _activateWindow(appId) {
            if (typeof appId !== 'string' || appId.length === 0)
                return false;
            const targetNorm = normalizeProxyId(appId);
            for (const [win, entry] of this._tracked.entries()) {
                if (entry.appId === appId || normalizeProxyId(entry.appId) === targetNorm) {
                    const now = global.get_current_time();
                    if (win.minimized)
                        win.unminimize();
                    const ws = win.get_workspace();
                    if (ws)
                        ws.activate(now);
                    Main.activateWindow(win, now);
                    this._sendWindowState(win, entry.appId);
                    return true;
                }
            }
            return false;
        }
    }
    EOF

    # Hardware-WebRender Wayland Firefox wrapper with an isolated GNOME profile
    # so Firefox inside GNOME, Firefox inside KDE, and standalone Linux Firefox
    # can all run concurrently without profile lock conflicts.
    mkdir -p "$out/usr/share/waycompose/applications"
    cat > "$out/usr/bin/firefox" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail
    export MOZ_ENABLE_WAYLAND=1
    export EGL_PLATFORM=wayland
    unset VK_ICD_FILENAMES VK_DRIVER_FILES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
      LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH
    has_profile_arg=0
    has_no_remote=0
    for arg in "$@"; do
      case "$arg" in
        -P|--profile|-profile|--profile=*|-profile=*|--ProfileManager|-ProfileManager)
          has_profile_arg=1
          ;;
        --no-remote|-no-remote)
          has_no_remote=1
          ;;
      esac
    done
    extra_args=()
    if [[ "$has_no_remote" == "0" ]]; then
      extra_args+=(--no-remote)
    fi
    if [[ "$has_profile_arg" == "0" ]]; then
      profile_dir="''${XDG_CONFIG_HOME:-$HOME/.config}/mozilla/firefox-gnome"
      mkdir -p "$profile_dir"
      exec ${guestApps.firefox}/bin/firefox "''${extra_args[@]}" --profile "$profile_dir" "$@"
    fi
    exec ${guestApps.firefox}/bin/firefox "''${extra_args[@]}" "$@"
    EOF
    chmod +x "$out/usr/bin/firefox"
    if [ -f "${guestApps.firefox}/share/applications/firefox.desktop" ]; then
      sed 's|^Exec=firefox|Exec=/usr/bin/firefox|g' \
        "${guestApps.firefox}/share/applications/firefox.desktop" \
        > "$out/usr/share/waycompose/applications/firefox.desktop"
    fi
    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    exec ${guestApps.python3.withPackages (ps: [ ps.pygobject3 ])}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-apps-manager"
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
    Categories=System;Utility;
    EOF
    mkdir -p "$out/usr/share/waycompose/hw-settings"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-hw-settings}/* "$out/usr/share/waycompose/hw-settings/"
    cat > "$out/usr/bin/waycompose-macos-hw-settings" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    exec ${guestApps.python3.withPackages (ps: [ ps.pygobject3 ])}/bin/python3 /usr/share/waycompose/hw-settings/waycompose-macos-hw-settings.py "$@"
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
    Comment=Configure Apple True Tone, Night Shift, Auto-Brightness, and Keyboard Backlight
    Exec=/usr/bin/waycompose-macos-hw-settings
    Icon=preferences-desktop-display
    Categories=Settings;HardwareSettings;System;
    Keywords=macos;waycompose;apple;true tone;night shift;auto-brightness;keyboard backlight;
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
    Exec=${guestApps.gnome-console}/bin/kgx -e /usr/bin/waycompose-touchid-demo
    Icon=fingerprint
    Categories=System;Utility;Security;
    Terminal=false
    EOF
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
    Comment=Native macOS WebKit browser rendering directly into GNOME Wayland
    Exec=/usr/bin/wc-webkit-browser %u
    Icon=web-browser
    StartupWMClass=org.waycompose.WebKitBrowser
    Categories=Network;WebBrowser;
    MimeType=text/html;x-scheme-handler/http;x-scheme-handler/https;
    Terminal=false
    EOF

    # gnome-extensions talks to the separate org.gnome.Shell.Extensions
    # service. Starting Adwaita during bus activation requires a working GTK
    # display even for GetExtensionInfo. Defer it to the preferences dialog.
    overlay=/usr/share/waycompose/shell-extensions
    services=/usr/share/waycompose/dbus-1/services
    mkdir -p "$out$overlay" "$out$services"
    helper=${guestApps.gnome-shell}/share/gnome-shell/org.gnome.Shell.Extensions
    resource=/org/gnome/Shell/Extensions/js
    for module in main.js extensionsService.js; do
      ${pkgs.glib.dev}/bin/gresource extract "$helper.src.gresource" "$resource/$module" > "$out$overlay/$module"
    done
    substituteInPlace "$out$overlay/main.js" --replace-fail '    Adw.init();' ""
    substituteInPlace "$out$overlay/extensionsService.js" \
      --replace-fail "import Gio from 'gi://Gio';" "import Adw from 'gi://Adw?version=1';
    import Gio from 'gi://Gio';" \
      --replace-fail 'this._prefsDialog = new ExtensionPrefsDialog(extension);' 'Adw.init();
                this._prefsDialog = new ExtensionPrefsDialog(extension);'
    cat > "$out$services/org.gnome.Shell.Extensions.service" <<EOF
    [D-BUS Service]
    Name=org.gnome.Shell.Extensions
    Exec=$helper
    SystemdService=waycompose-extensions.service
    EOF
    # Direct dbus-daemon activation passes an unusable bus address to GJS.
    # Have the user manager supply the actual guest session socket.
    cat > "$out/usr/lib/systemd/user/waycompose-extensions.service" <<EOF
    [Service]
    Type=dbus
    BusName=org.gnome.Shell.Extensions
    Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus
    Environment=G_RESOURCE_OVERLAYS=$resource=$overlay
    ExecStart=$helper
    EOF
    # Expose unmodified upstream xdg-desktop-portal Desktop and PermissionStore
    # D-Bus activation files while omitting org.freedesktop.portal.Documents
    # (which requires /dev/fuse). When Documents returns ServiceUnknown instead
    # of timing out or failing activation, xdg-desktop-portal starts cleanly and
    # registers all 29 portals without exiting 1.
    ln -s "${guestApps.xdg-desktop-portal}/share/dbus-1/services/org.freedesktop.portal.Desktop.service" \
      "$out$services/org.freedesktop.portal.Desktop.service"
    ln -s "${guestApps.xdg-desktop-portal}/share/dbus-1/services/org.freedesktop.impl.portal.PermissionStore.service" \
      "$out$services/org.freedesktop.impl.portal.PermissionStore.service"

    # Portal backend selection for GNOME (prefer gnome, fallback to gtk, Secret via gnome-keyring).
    if [ -f "${guestApps.gnome-session}/share/xdg-desktop-portal/gnome-portals.conf" ]; then
      ln -s "${guestApps.gnome-session}/share/xdg-desktop-portal/gnome-portals.conf" \
        "$out/etc/xdg/xdg-desktop-portal/gnome-portals.conf"
    else
      cat > "$out/etc/xdg/xdg-desktop-portal/gnome-portals.conf" <<'EOF'
    [preferred]
    default=gnome;gtk;
    org.freedesktop.impl.portal.Secret=gnome-keyring;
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
      "/run/waycompose-host/wc-hl-gnome.mgr.sock",
      xdgRuntime ? (xdgRuntime + "/wc-hl-gnome.mgr.sock") : null,
      xdgRuntime ? (xdgRuntime + "/wc-hl-desktop.mgr.sock") : null,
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
    const callerVpid = Number.isFinite(callerVpidOverride)
      ? callerVpidOverride
      : (Number.isFinite(envVpid) && envVpid > 0 ? envVpid : selfVpid);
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
    const client = new Gio.SocketClient();
    let conn = null;
    let lastErr = null;
    let connectedPath = tryPaths[0];
    for (const p of tryPaths) {
      try {
        conn = client.connect(Gio.UnixSocketAddress.new(p), null);
        connectedPath = p;
        break;
      } catch (e) {
        lastErr = e;
      }
    }
    if (!conn) {
      printerr("wc-macos-app-launch: failed to connect to " + tryPaths.join(", ") + ": " + (lastErr ? lastErr.message : "no socket"));
      imports.system.exit(1);
    }
    void connectedPath;
    conn.get_output_stream().write_all(frame, null);
    const ins = conn.get_input_stream();
    const hdr = ins.read_bytes(4, null).toArray();
    if (hdr.length < 4) { printerr("wc-macos-app-launch: truncated reply"); imports.system.exit(1); }
    const replyLen = new DataView(hdr.buffer, hdr.byteOffset, 4).getUint32(0, true);
    const reply = ins.read_bytes(replyLen, null).toArray();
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
    conn.close(null);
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

    # Fonts, XKB, icons, terminfo, D-Bus (system + session), PipeWire, tmpfiles.d, and distro identity.
    ln -s ${gnomeFontsConf} "$out/etc/fonts/fonts.conf"
    ln -s ${guestApps.xkeyboard_config}/share/X11/xkb "$out/usr/share/X11/xkb"
    ln -s "${guestApps.adwaita-icon-theme}/share/icons/Adwaita" "$out/usr/share/icons/Adwaita"
    if [ -d "${guestApps.hicolor-icon-theme}/share/icons/hicolor" ]; then
      ln -s "${guestApps.hicolor-icon-theme}/share/icons/hicolor" "$out/usr/share/icons/hicolor"
    fi
    (
      export LC_ALL=C
      for d in "${guestApps.ncurses}/share/terminfo"/[a-z0-9]; do
        [ -d "$d" ] && cp -rL --no-preserve=mode "$d" "$out/usr/share/terminfo/"
      done
    )
    ln -s ${dbusSystemConf} "$out/etc/dbus-1/system.conf"
    ln -s ${dbusSessionConf} "$out/etc/dbus-1/session.conf"
    ln -s ${pipewireGnomeConf} "$out/etc/pipewire/pipewire.conf"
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
    PRETTY_NAME="Darwin Subsystem for Linux (ARM64, rootless containerized GNOME 50)"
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
    gdm:x:991:991:GNOME Display Manager:/nonexistent:/bin/sh
    gnome-remote-desktop:x:992:992:GNOME Remote Desktop:/nonexistent:/bin/sh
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
    gdm:x:991:
    gnome-remote-desktop:x:992:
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
    gdm:!:20000::::::
    gnome-remote-desktop:!:20000::::::
    polkituser:!:20000::::::
    polkitd:!:20000::::::
    nobody:!:20000::::::
    EOF

    # Wire ALL upstream systemd --user base targets/slices from systemd itself.
    if [ -d "${guestApps.systemd}/example/systemd/user" ]; then
      cp -rL --no-preserve=mode "${guestApps.systemd}/example/systemd/user/." "$out/usr/lib/systemd/user/"
    fi

    # Wire ALL upstream GNOME / PipeWire / WirePlumber / portal / dconf / gvfs /
    # gnome-keyring / gcr / at-spi2-core / tinysparql / xdg-user-dirs user units.
    for pkg in ${lib.concatMapStringsSep " " (p: "\"${p}\"") systemdUserUnitPackages}; do
      for subdir in lib/systemd/user share/systemd/user; do
        if [ -d "$pkg/$subdir" ]; then
          cp -rL --no-preserve=mode "$pkg/$subdir/." "$out/usr/lib/systemd/user/"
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
    TimeoutStopSec=3s
    EOF

    # Propagate host macOS audio, dictation, and session variables to systemd --user
    # and D-Bus activation environments before PipeWire, GNOME Shell, gsd-sound,
    # and gnome-control-center start.
    cat > "$out/usr/lib/systemd/user/waycompose-pulse-env.service" <<'EOF'
    [Unit]
    Description=Propagate macOS Session Audio & Dictation Environment to systemd and D-Bus
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service
    Before=pipewire.service wireplumber.service gnome-session-pre.target graphical-session-pre.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'vars=("DICTATION_API_HOME=%t/dictation-api"); if [ -S "%t/pulse/native" ]; then vars+=("PULSE_SERVER=unix:%t/pulse/native" "PULSE_COOKIE=%t/pulse/cookie"); fi; if [ -S "%t/pipewire-0" ]; then vars+=("PIPEWIRE_RUNTIME_DIR=%t" "PIPEWIRE_REMOTE=pipewire-0"); fi; for k in HL_CONTAINER_SOCKET WC_SESSION_ID WC_HOST_GNOME_SOCKET WC_HOLES_SOCKET WC_CONTROL_SOCKET WC_BRIDGE_SOCKET WC_RFKILL_STATE_FILE; do if [ -n "''${!k:-}" ]; then vars+=("$k=''${!k}"); fi; done; ${guestApps.systemd}/bin/systemctl --user set-environment "''${vars[@]}" || true; ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd "''${vars[@]}" || true'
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

    cat > "$out/usr/lib/systemd/user/waycompose-gnome-logout-guard.service" <<'EOF'
    [Unit]
    Description=Waycompose GNOME Pre-Logout Unsaved macOS App Guard
    DefaultDependencies=no
    After=org.gnome.Shell@wayland.service graphical-session.target
    PartOf=gnome-session.target graphical-session.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=/bin/true
    ExecStop=/usr/bin/waycompose-gnome-logout --check-only
    TimeoutStopSec=8s
    EOF

    # Enable core user session sockets, PulseAudio env propagation, and WirePlumber.
    ln -sf /usr/lib/systemd/user/dbus.socket "$out/etc/systemd/user/sockets.target.wants/dbus.socket"
    ln -sf /usr/lib/systemd/user/dbus.service "$out/etc/systemd/user/default.target.wants/dbus.service"
    ln -sf /usr/lib/systemd/user/waycompose-pulse-env.service "$out/etc/systemd/user/default.target.wants/waycompose-pulse-env.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/pipewire.service.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/default.target.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-gnome-logout-guard.service "$out/etc/systemd/user/default.target.wants/waycompose-gnome-logout-guard.service"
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

    # Skip container PipeWire/WirePlumber when host native macOS PipeWire
    # (WC_AUDIO_BACKEND=pipewire) is bind-mounted at %t/pipewire-0.
    for unit in pipewire.socket pipewire.service wireplumber.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pipewire-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/.wc-host-pipewire
    EOF
    done

    # Prevent pipewire-pulse from ever binding over host macOS PulseAudio at %t/pulse/native.
    for unit in pipewire-pulse.socket pipewire-pulse.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pulse-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/pulse/native
    EOF
    done

    # Standard upstream Linux gating: skip xdg-document-portal when /dev/fuse
    # is absent so it does not stall/SIGKILL and trigger xdg-desktop-portal ABRT.
    mkdir -p "$out/etc/systemd/user/xdg-document-portal.service.d" \
             "$out/etc/systemd/user/xdg-desktop-portal.service.d"
    cat > "$out/etc/systemd/user/xdg-document-portal.service.d/10-fuse-condition.conf" <<'EOF'
    [Unit]
    ConditionPathExists=/dev/fuse
    EOF
    # Wait for GNOME Shell's Wayland socket and org.gnome.Shell bus name before
    # launching xdg-desktop-portal (prevents 3x early-boot SIGABRT races), auto-
    # recover transient failures, treat clean SIGTERM as success, and inherit stderr.
    cat > "$out/etc/systemd/user/xdg-desktop-portal.service.d/10-waycompose.conf" <<'EOF'
    [Unit]
    After=graphical-session.target org.gnome.Shell@wayland.service xdg-desktop-portal-gnome.service xdg-desktop-portal-gtk.service

    [Service]
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c 'i=0; while [ "$i" -lt 150 ]; do if [ -S "%t/wayland-0" ] && ${guestApps.dbus}/bin/dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.gnome.Shell 2>/dev/null | ${guestApps.gnugrep}/bin/grep -q "boolean true"; then exit 0; fi; ${guestApps.coreutils}/bin/sleep 0.1; i=$((i + 1)); done; exit 0'
    Restart=on-failure
    RestartSec=1s
    StandardOutput=inherit
    StandardError=inherit
    TimeoutStopSec=3s
    SuccessExitStatus=SIGTERM
    EOF

    # Select the bridge mode for the user session only. The runtime drop-ins
    # below replace ExecStart for headless and devkit sessions.
    # Hardware Xwayland Glamor runs enabled by default (Wave 46 fixed directed
    # SIGSETXID interruption of host-blocked worker I/O).
    mkdir -p "$out/etc/systemd/user/org.gnome.Shell@user.service.d"
    cat > "$out/etc/systemd/user/org.gnome.Shell@user.service.d/01-waycompose.conf" <<'EOF'
    [Service]
    ExecStart=
    ExecStart=${guestApps.gnome-shell}/bin/gnome-shell --mode=waycompose
    ExecStopPost=-/usr/bin/waycompose-gnome-logout --post-exit
    EOF
    cat > "$out/etc/systemd/user/org.gnome.Shell@wayland.service.d/01-waycompose-logout.conf" <<'EOF'
    [Service]
    ExecStopPost=-/usr/bin/waycompose-gnome-logout --post-exit
    EOF

    cat > "$out/usr/bin/wc-logind-session.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';
    import GLibUnix from 'gi://GLibUnix';

    const [uidStr, outPath] = ARGV;
    const uid = Number.parseInt(uidStr, 10);
    const bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, null);
    const params = new GLib.Variant('(uusssssussbssa(sv))', [
      uid, 0, "waycompose", "wayland", "user", "gnome", "seat0",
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

    function unitPathFromName(name) {
      let out = "/org/freedesktop/systemd1/unit/";
      for (let i = 0; i < name.length; i++) {
        const c = name.charCodeAt(i);
        const isAlnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
        if (isAlnum) out += name[i];
        else out += "_" + c.toString(16).padStart(2, "0");
      }
      return out;
    }

    const bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, null);
    let nextJobId = 1;
    const units = new Map();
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

    function ensureUnit(name, active) {
      let u = units.get(name);
      if (u) {
        u.active = active;
        return u;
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
                const jobId = nextJobId++;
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
        ensureUnit(name, true);
        const jobId = nextJobId++;
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, null);
      },
      StartTransientUnitAsync([name, _mode, _props, _aux], invocation) {
        ensureUnit(name, true);
        const jobId = nextJobId++;
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, null);
      },
      StopUnitAsync([name, _mode], invocation) {
        const u = ensureUnit(name, false);
        const jobId = nextJobId++;
        const jobPath = "/org/freedesktop/systemd1/job/" + jobId;
        invocation.return_value(new GLib.Variant("(o)", [jobPath]));
        emitJobDone(jobId, jobPath, name, u.path);
      },
      GetUnitAsync([name], invocation) {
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
        const u = units.get(name);
        const ensured = ensureUnit(name, u ? u.active : false);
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
    DefaultEnvironment="PATH=${gnomePath}"
    DefaultEnvironment="SHELL=/bin/bash"
    DefaultEnvironment="XDG_SEAT=seat0"
    DefaultEnvironment="XDG_VTNR=0"
    DefaultEnvironment="XDG_SESSION_CLASS=user"
    DefaultEnvironment="XDG_SESSION_TYPE=wayland"
    DefaultEnvironment="XDG_SESSION_DESKTOP=gnome"
    DefaultEnvironment="XDG_CURRENT_DESKTOP=GNOME"
    DefaultEnvironment="DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"
    DefaultEnvironment="CUPS_SERVER=/run/cups/cups.sock"
    DefaultEnvironment="XDG_DATA_DIRS=${gnomeDataDirs}"
    DefaultEnvironment="XDG_CONFIG_DIRS=${gnomeConfigDirs}"
    DefaultEnvironment="GIO_EXTRA_MODULES=${gnomeGioExtraModules}"
    DefaultEnvironment="GI_TYPELIB_PATH=${gnomeTypelibPath}"
    DefaultEnvironment="NIX_GSETTINGS_OVERRIDES_DIR=${gnomeGSettingsOverrides}/share/gsettings-schemas/waycompose-gnome-overrides/glib-2.0/schemas"
    DefaultEnvironment="XCURSOR_PATH=/home/user/.local/share/icons:${guestApps.adwaita-icon-theme}/share/icons:/usr/share/icons"
    DefaultEnvironment="XCURSOR_THEME=Adwaita"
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
    DefaultEnvironment="GST_PLUGIN_SYSTEM_PATH_1_0=${gnomeGstPluginPath}"
    EOF
  '';

  # Static configuration consumed by the native Rust `wc-dsl-launch` binary in
  # `wc-hl-gnome-runner` mode (zero Bash wrapper or PATH collision).
  gnomeContainerConf = pkgs.writeText "gnome-container.conf" ''
    hl_bin=${hl}/bin/hl
    sysroot=${gnomeSysroot}
    trampoline_bin=${hlContainerTools}/bin/wc-elf-trampoline
    ca_bundle=${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt
    guest_path=${gnomePath}
    gnome_data_dirs=${gnomeDataDirs}
    gnome_config_dirs=${gnomeConfigDirs}
    gnome_icon_dirs=${guestApps.adwaita-icon-theme}/share/icons
    gio_extra_modules=${gnomeGioExtraModules}
    gi_typelib_path=${gnomeTypelibPath}
    gst_plugin_system_path=${gnomeGstPluginPath}
    gsettings_overrides_dir=${gnomeGSettingsOverrides}/share/gsettings-schemas/waycompose-gnome-overrides/glib-2.0/schemas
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
  gnomeRunner = pkgs.runCommand "wc-hl-gnome-runner" { } ''
    mkdir -p "$out/bin" "$out/share/darwin-subsystem-linux"
    cp ${hlContainerTools}/bin/wc-dsl-launch "$out/bin/wc-dsl-launch"
    ln -s wc-dsl-launch "$out/bin/wc-hl-gnome-runner"
    cp ${gnomeContainerConf} "$out/share/darwin-subsystem-linux/gnome-container.conf"
  '';

  # Product interactive launcher for MacBook Neo ARM64:
  # 1. Container root (HL_VIRTUAL_ROOT=1): systemd-tmpfiles (creates root-owned
  #    /tmp/.X11-unix 01777), dbus-daemon --system, systemd-logind,
  #    accounts-daemon, upowerd, polkitd.
  # 2. User session: unmodified systemd --user + unmodified gnome-session
  #    (driving gnome-session@gnome.target -> org.gnome.Shell@user.service
  #    with the Waycompose session mode, animations ON, Xwayland ON, all
  #    upstream GSD/portal/dconf/gvfs/pipewire/wireplumber/keyring/at-spi2 units).
  gnomeLauncherScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-gnome-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"

      if [[ "''${HL_GNOME_HEADLESS:-0}" != "1" ]]; then
        [[ -f "$session/ready" ]] || ${sessionServices}/bin/wc-macos-session-services --ensure
        [[ -d "$session" && -O "$session" && -f "$session/ready" ]] || {
          echo 'Hyper Linux native session services are not ready' >&2; exit 1;
        }
        [[ -S "$session/wayland-0" && -S "$session/wayland-0.prime" && -S "$session/sv-gpu" && -S "$session/sv-gpu.bell" && -S "$session/sv-gpu.relay" ]] || ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
        [[ -S "$session/wayland-0" && -S "$session/sv-gpu" ]] || {
          echo 'Hyper Linux Wayland/GPU endpoints are not ready' >&2; exit 1;
        }
      else
        mkdir -p "$session"
        chmod 700 "$session" 2>/dev/null || true
      fi

      # Keep GNOME's container state isolated under $session/gnome/{run,tmp,shm,runtime,var/lib,binfmt}
      # so GNOME and KDE can run simultaneously without colliding on D-Bus, X11, PipeWire,
      # resolv.conf, binfmt, or host $session/bus owned by org.waycompose.session-services.
      user=$(id -un)
      gnome_root="$session/gnome"
      gnome_runtime="$gnome_root/runtime"
      mgr_sock="$gnome_root/wc-hl-gnome.mgr.sock"
      bridge_sock="$gnome_root/gnome-window-bridge.sock"
      wc_session_id="waycompose-gnome-$$"
      export WC_SESSION_ID="$wc_session_id"
      gnome_res="''${HL_GNOME_RES:-1280x800}"
      mkdir -p "$HOME/.local/share/applications" "$HOME/.local/share/icons" "$HOME/.config"
      mkdir -p "$gnome_root"/{run/dbus,run/cups,run/log/journal,tmp,shm,runtime,var/lib,var/log,binfmt} \
               "$gnome_runtime/dictation-api" \
               "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
               "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"
      touch "$gnome_root/var/log/wtmp"
      chmod 700 "$gnome_runtime" "$gnome_runtime/dictation-api" 2>/dev/null || true

      kms_mode=1
      if [[ "''${HL_GNOME_HEADLESS:-0}" == "1" || "''${HL_GNOME_KMS:-1}" == "0" ]]; then
        kms_mode=0
      fi

      for d in \
        "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
        "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"; do
        rm -f "$d/05-waycompose-session.conf" "$d/10-waycompose-devkit.conf" "$d/20-waycompose-headless.conf"
        if [[ "''${HL_GNOME_HEADLESS:-0}" == "1" ]]; then
          cat > "$d/20-waycompose-headless.conf" <<EOF
      [Service]
      ExecStart=
      ExecStart=${guestApps.gnome-shell}/bin/gnome-shell --mode=waycompose --headless --virtual-monitor $gnome_res
      EOF
        elif [[ "$kms_mode" == "0" ]]; then
          cat > "$d/10-waycompose-devkit.conf" <<EOF
      [Service]
      ExecStart=
      ExecStart=${guestApps.gnome-shell}/bin/gnome-shell --mode=waycompose --devkit
      EOF
        fi
      done

      rm -f "$mgr_sock" \
            "$bridge_sock" \
            "$gnome_root/run/waycompose-session-id" \
            "$gnome_root/run/waycompose-systemd1-ready" \
            "$gnome_root/run/dbus/system_bus_socket" \
            "$gnome_root/run/dbus/.hw-dbus-ready" \
            "$gnome_root/run/cups/cups.sock" \
            "$gnome_root/run/dictation-focus.sock" \
            "$gnome_root/tmp/.X11-unix/X0" "$gnome_root/tmp/.X0-lock" \
            "$gnome_runtime/bus" \
            "$gnome_runtime/wayland-0" "$gnome_runtime/wayland-0.lock" \
            "$gnome_runtime/.wc-host-pipewire" \
            "$gnome_runtime/pipewire-0" "$gnome_runtime/pipewire-0.lock" \
            "$gnome_runtime/pipewire-0-manager" "$gnome_runtime/pipewire-0-manager.lock"

      mgr_args=(
        --socket "$mgr_sock"
        --name gnome
      )
      if [[ "''${HL_DISABLE_MACOS_APPS:-0}" != "1" && "''${HL_GNOME_HEADLESS:-0}" != "1" ]]; then
        mgr_args+=(
          --sync-macos-apps "$HOME/.local/share"
          --launcher-bin /usr/bin/wc-macos-app-launch
        )
      fi
      if [[ "$kms_mode" == "1" && -S "$session/wayland-0" ]]; then
        mgr_args+=(
          --kms-wayland-socket "$session/wayland-0"
          --kms-size "$gnome_res"
          --kms-title "Waycompose GNOME"
          --kms-app-id "org.waycompose.gnome"
        )
      fi

      export WC_RFKILL_STATE_FILE="$gnome_root/run/waycompose-rfkill.json"
      ${hlContainerTools}/bin/wc-hl-manager "''${mgr_args[@]}" \
        >"$gnome_root/hl-gnome-manager.log" 2>&1 &
      mgr_pid=$!
      echo "$mgr_pid" > "$gnome_root/wc-hl-gnome.mgr.pid"

      bridge_pid= hw_dbus_pid= sysdbus_pid= systemd1_pid= logind_pid= session_leader_pid= accounts_pid= upower_pid= polkit_pid= systemd_pid= session_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        # Notify wc-macos-window-bridge of session logout so session-launched
        # macOS apps tagged with WC_SESSION_ID are cleaned up before teardown.
        if [[ -S "$bridge_sock" ]]; then
          /usr/bin/perl -MIO::Socket::UNIX -e '
            my ($sock, $sid) = @ARGV;
            alarm 2;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $sock, Timeout => 2) or exit 0;
            print $s qq({"cmd":"session_logout","session_id":"$sid"}\n);
            my $_reply = <$s>;
            close $s;
          ' "$bridge_sock" "$wc_session_id" >/dev/null 2>&1 || true
        fi
        # Unlink the session-scoped TCC helper socket early so wc-macos-hw-helper
        # exits immediately via kqueue EVFILT_VNODE.
        unlink "$gnome_root/run/hw-sidecar.sock" 2>/dev/null || true
        for p in "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && kill -TERM "$p" 2>/dev/null || true
        done
        for _ in $(seq 1 15); do
          alive=0
          for p in "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
            if [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null; then
              alive=1
              break
            fi
          done
          [[ "$alive" == "0" ]] && break
          sleep 0.1
        done
        for p in "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && kill -KILL "$p" 2>/dev/null || true
        done
        for p in "$session_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$polkit_pid" "$upower_pid" "$accounts_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        # Clean ONLY GNOME's isolated container subdir, leaving host $session and $session/kde intact.
        chmod -R u+rwx -- "$gnome_root" 2>/dev/null || true
        rm -rf -- "$gnome_root/run" "$gnome_root/tmp" "$gnome_root/shm" "$gnome_root/runtime" "$gnome_root/binfmt"
        rm -f "$gnome_root/wc-hl-gnome.mgr.pid" "$mgr_sock" "$bridge_sock"
        if [[ "$status" == "0" ]]; then
          rm -rf -- "$gnome_root"
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; sleep 0.05; done
      [[ -S "$mgr_sock" ]] || { echo "wc-hl-manager failed to open $mgr_sock" >&2; exit 1; }

      unset DISPLAY XAUTHORITY
      export HL_CONTAINER_SOCKET="$mgr_sock"
      export WC_RFKILL_STATE_FILE="$gnome_root/run/waycompose-rfkill.json"
      if [[ "$kms_mode" == "0" && -S "$session/wayland-0" ]]; then
        export WAYLAND_DISPLAY="/run/waycompose-host/wayland-0"
      else
        unset WAYLAND_DISPLAY
      fi
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export CUPS_SERVER="/run/cups/cups.sock"
      export DICTATION_API_HOME="/run/user/$uid/dictation-api"
      export SHELL=/bin/bash
      export USER="$user" LOGNAME="$user"
      export GST_PLUGIN_SYSTEM_PATH_1_0="${gnomeGstPluginPath}"
      if [[ -d "$session/pulse" ]]; then
        export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
        export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
      else
        unset PULSE_SERVER PULSE_COOKIE
      fi
      if [[ -S "$session/pipewire-0" ]]; then
        printf '1\n' > "$gnome_runtime/.wc-host-pipewire"
        export PIPEWIRE_RUNTIME_DIR="/run/user/$uid"
        export PIPEWIRE_REMOTE="pipewire-0"
      else
        rm -f "$gnome_runtime/.wc-host-pipewire"
      fi
      [[ -S "$session/wayland-0.prime" ]] && export WC_HL_PRIME="$session/wayland-0.prime"
      [[ -S "$session/sv-gpu.relay" ]] && export WC_HL_RELAY="$session/sv-gpu.relay"
      [[ -S "$session/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$session/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      # 1. Container root initialization: run unmodified systemd-tmpfiles to
      #    create root-owned /tmp/.X11-unix (01777) and standard tmpfiles.
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp \
        >"$gnome_root/hl-gnome-tmpfiles.log" 2>&1 || true

      # 2. Container root system D-Bus daemon (/run/dbus/system_bus_socket).
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile \
        >"$gnome_root/hl-gnome-system-dbus.log" 2>&1 &
      sysdbus_pid=$!
      for _ in $(seq 1 100); do
        [[ -S "$gnome_root/run/dbus/system_bus_socket" ]] && break
        kill -0 "$sysdbus_pid" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$gnome_root/run/dbus/system_bus_socket" ]] || {
        echo "darwin-subsystem-linux-gnome: system dbus-daemon did not create /run/dbus/system_bus_socket" >&2
        exit 1
      }

      # 2b. Lightweight org.freedesktop.systemd1 system-bus responder so
      #     unmodified systemd-logind's StartUnit / StartTransientUnit calls
      #     (user-runtime-dir@.service, user@.service, session-*.scope) and
      #     power/sleep target LoadState queries succeed cleanly without PID 1 systemd.
      rm -f "$gnome_root/run/waycompose-systemd1-ready"
      HL_VIRTUAL_ROOT=1 \
        WC_ALLOW_HOST_POWER="''${WC_ALLOW_HOST_POWER:-}" \
        WC_MAC_SOLE_WM="''${WC_MAC_SOLE_WM:-}" \
        ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        /run/waycompose-systemd1-ready \
        >"$gnome_root/hl-gnome-systemd1.log" 2>&1 &
      systemd1_pid=$!
      for _ in $(seq 1 80); do
        [[ -f "$gnome_root/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1_pid" 2>/dev/null || break
        sleep 0.05
      done

      # 3. Container root system daemons GNOME talks to on the system bus.
      #    Start systemd-logind BEFORE wc-macos-hw-dbus --no-login1 so
      #    Login1InhibitMirror attaches cleanly without waiting/retrying.
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.systemd}/lib/systemd/systemd-logind \
        >"$gnome_root/hl-gnome-logind.log" 2>&1 &
      logind_pid=$!

      # Scope XDG_DATA_DIRS to /usr/share so accounts-daemon only watches
      # /usr/share/accountsservice/interfaces via inotify instead of falling
      # back to GPollFileMonitor across dozens of Nix store data dirs.
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.coreutils}/bin/env XDG_DATA_DIRS=/usr/share \
        ${guestApps.accountsservice}/libexec/accounts-daemon \
        >"$gnome_root/hl-gnome-accounts.log" 2>&1 &
      accounts_pid=$!

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.upower}/libexec/upowerd \
        >"$gnome_root/hl-gnome-upower.log" 2>&1 &
      upower_pid=$!

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug \
        >"$gnome_root/hl-gnome-polkit.log" 2>&1 &
      polkit_pid=$!

      for _ in $(seq 1 80); do
        if HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
            ${guestApps.systemd}/bin/busctl --system status org.freedesktop.login1 \
            >/dev/null 2>&1; then
          break
        fi
        kill -0 "$logind_pid" 2>/dev/null || break
        sleep 0.05
      done

      # Own bus names (NetworkManager, BlueZ, GeoClue2, locale1, timedate1, etc.)
      # before Shell initializes its proxies.
      # Sync the lightweight TCC sidecar .app into a stable Application Support
      # path on macOS and sign it with a persistent per-user local certificate
      # (`signing.pem`) so designated requirements use `certificate root`/`certificate leaf`
      # instead of ad-hoc `cdhash`, preserving TCC grants permanently across updates.
      hw_dbus_env=(
        "WC_PRINT_BRIDGE_SOCKET=$bridge_sock"
        "WC_RFKILL_STATE_FILE=$gnome_root/run/waycompose-rfkill.json"
      )
      hw_helper_src="${hlContainerTools}/Applications/WaycomposeHardwareHelper.app"
      if [[ "$(uname -s)" == "Darwin" && -d "$hw_helper_src" ]]; then
        hw_helper_dir="$HOME/Library/Application Support/Waycompose"
        hw_helper_app="$hw_helper_dir/WaycomposeHardwareHelper.app"
        hw_helper_pem="$hw_helper_dir/signing.pem"
        hw_helper_rev="hw-helper-v4"
        hw_helper_rev_file="$hw_helper_dir/.WaycomposeHardwareHelper.rev"
        mkdir -p "$hw_helper_dir"
        if [[ ! -s "$hw_helper_pem" ]]; then
          hw_helper_tmp_dir=$(mktemp -d "$hw_helper_dir/.signing.XXXXXX")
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
            echo "darwin-subsystem-linux-gnome: warning: failed to generate persistent signing certificate at $hw_helper_pem" >&2
          fi
          rm -rf "$hw_helper_tmp_dir"
        fi
        hw_helper_needs_install=0
        if [[ ! -x "$hw_helper_app/Contents/MacOS/wc-macos-hw-helper" ]]; then
          hw_helper_needs_install=1
        elif [[ "$(cat "$hw_helper_rev_file" 2>/dev/null || true)" != "$hw_helper_rev" ]]; then
          hw_helper_needs_install=1
        elif ! grep -q 'NSCameraUsageDescription' "$hw_helper_app/Contents/Info.plist" 2>/dev/null; then
          hw_helper_needs_install=1
        else
          hw_helper_dr="$(/usr/bin/codesign -dr - "$hw_helper_app" 2>&1 || true)"
          if [[ "$hw_helper_dr" == *"cdhash"* || ( "$hw_helper_dr" != *"certificate leaf"* && "$hw_helper_dr" != *"certificate root"* ) ]]; then
            hw_helper_needs_install=1
          fi
        fi
        if [[ "$hw_helper_needs_install" == "1" ]]; then
          if [[ -e "$hw_helper_app" || -L "$hw_helper_app" ]]; then
            chmod -R u+w "$hw_helper_app" 2>/dev/null || true
            find "$hw_helper_app" -depth -delete
          fi
          cp -R "$hw_helper_src" "$hw_helper_app"
          chmod -R u+w "$hw_helper_app" 2>/dev/null || true
          if [[ -s "$hw_helper_pem" ]]; then
            ${native.rcodesign}/bin/rcodesign sign --timestamp-url none --pem-file "$hw_helper_pem" "$hw_helper_app"
            hw_helper_dr="$(/usr/bin/codesign -dr - "$hw_helper_app" 2>&1 || true)"
            if [[ "$hw_helper_dr" == *"cdhash"* || ( "$hw_helper_dr" != *"certificate leaf"* && "$hw_helper_dr" != *"certificate root"* ) ]]; then
              echo "darwin-subsystem-linux-gnome: warning: unexpected designated requirement on $hw_helper_app: $hw_helper_dr" >&2
            else
              printf '%s\n' "$hw_helper_rev" > "$hw_helper_rev_file"
            fi
          else
            printf '%s\n' "$hw_helper_rev" > "$hw_helper_rev_file"
          fi
        fi
        hw_dbus_env+=(
          "WC_HW_HELPER_APP=$hw_helper_app"
          "WC_HW_HELPER_SOCKET=$gnome_root/run/hw-sidecar.sock"
        )
      fi
      hw_log="$gnome_root/hl-gnome-hw-dbus.log"
      : > "$hw_log"
      env "''${hw_dbus_env[@]}" \
        ${hlContainerTools}/bin/wc-macos-hw-dbus \
        --system-bus "$gnome_root/run/dbus/system_bus_socket" \
        --cups-socket "$gnome_root/run/cups/cups.sock" \
        --dictation-endpoint "$gnome_runtime/dictation-api" \
        --dictation-session-bus "$gnome_runtime/bus" \
        --dictation-focus-socket "$gnome_root/run/dictation-focus.sock" \
        --no-login1 >"$hw_log" 2>&1 &
      hw_dbus_pid=$!
      for _ in $(seq 1 100); do
        grep -qx ready "$hw_log" && break
        kill -0 "$hw_dbus_pid" 2>/dev/null || break
        sleep 0.05
      done
      if ! grep -qx ready "$hw_log"; then
        echo "darwin-subsystem-linux-gnome: hardware bridge unavailable, see $hw_log" >&2
      fi

      # 3b. Register an active login1.Session on seat0 (CanGraphical=yes, CanTTY=no)
      #     keeping logind's fifo_fd open so gnome-shell can call TakeControl/TakeDevice.
      if [[ "$kms_mode" == "1" ]]; then
        HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
          ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-logind-session.mjs \
          "$uid" /run/waycompose-session-id \
          >"$gnome_root/hl-gnome-session-leader.log" 2>&1 &
        session_leader_pid=$!
        for _ in $(seq 1 100); do
          [[ -s "$gnome_root/run/waycompose-session-id" ]] && break
          kill -0 "$session_leader_pid" 2>/dev/null || break
          sleep 0.05
        done
        if [[ -s "$gnome_root/run/waycompose-session-id" ]]; then
          export XDG_SESSION_ID="$(tr -d '\r\n' < "$gnome_root/run/waycompose-session-id")"
          export XDG_VTNR=0
          for d in \
            "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
            "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"; do
            cat > "$d/05-waycompose-session.conf" <<EOF
      [Service]
      Environment=XDG_SESSION_ID=$XDG_SESSION_ID
      Environment=XDG_SEAT=seat0
      Environment=XDG_VTNR=0
      EOF
          done
        fi
      fi

      # 4. User session: unmodified systemd --user (PID > 1, since system
      #    daemons already claimed vpid 1) + unmodified gnome-session.
      guest_mgr_sock="/run/waycompose-host/wc-hl-gnome.mgr.sock"
      systemd_env_args=(
        "HL_CONTAINER_SOCKET=$guest_mgr_sock"
        "WC_SESSION_ID=$wc_session_id"
        "WC_RFKILL_STATE_FILE=/run/waycompose-rfkill.json"
        "WC_HOST_GNOME_SOCKET=$gnome_runtime/wayland-0"
        "WC_HOLES_SOCKET=$session/wayland-0.holes"
        "WC_CONTROL_SOCKET=$session/wayland-0.control"
        "WC_BRIDGE_SOCKET=/run/waycompose-host/gnome-window-bridge.sock"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus"
        "CUPS_SERVER=/run/cups/cups.sock"
        "DICTATION_API_HOME=/run/user/$uid/dictation-api"
        "SHELL=/bin/bash"
        "USER=$user"
        "LOGNAME=$user"
        "GST_PLUGIN_SYSTEM_PATH_1_0=${gnomeGstPluginPath}"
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
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          "''${systemd_env_args[@]}" \
        ${guestApps.systemd}/lib/systemd/systemd --user \
        --log-level=info --log-target=console \
        >"$gnome_root/hl-gnome-systemd-user.log" 2>&1 &
      systemd_pid=$!

      for _ in $(seq 1 150); do
        [[ -S "$gnome_runtime/bus" ]] && break
        kill -0 "$systemd_pid" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$gnome_runtime/bus" ]] || {
        echo "darwin-subsystem-linux-gnome: systemd --user did not open session D-Bus at $gnome_runtime/bus" >&2
        exit 1
      }

      # Propagate PulseAudio (macOS CoreAudio devices), desktop identity, and KMS seat
      # variables into systemd --user and D-Bus activation environments so gnome-shell,
      # xdg-desktop-portal, and gnome-control-center see consistent session state.
      set_env_args=(
        "''${systemd_env_args[@]}"
        "XDG_CURRENT_DESKTOP=GNOME"
        "XDG_SESSION_DESKTOP=gnome"
        "XDG_SESSION_TYPE=wayland"
      )
      if [[ "$kms_mode" == "1" && -n "''${XDG_SESSION_ID:-}" ]]; then
        set_env_args+=(
          "XDG_SESSION_ID=$XDG_SESSION_ID"
          "XDG_SEAT=seat0"
          "XDG_VTNR=0"
        )
      fi
      for _ in $(seq 1 40); do
        if ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
            ${guestApps.systemd}/bin/systemctl --user set-environment \
              "''${set_env_args[@]}" \
            >/dev/null 2>&1; then
          break
        fi
        kill -0 "$systemd_pid" 2>/dev/null || break
        sleep 0.05
      done
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.systemd}/bin/systemctl --user import-environment TZ \
        >/dev/null 2>&1 || true
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd \
          "''${set_env_args[@]}" TZ \
        >/dev/null 2>&1 || true

      if [[ "$kms_mode" == "1" ]]; then
        echo "Starting GNOME 50.4 session (native Virtual KMS + systemd-logind seat0)..." >&2
      else
        echo "Starting GNOME 50.4 session (gnome-session + systemd --user)..." >&2
      fi

      # Background macOS window proxy bridge attaches once GNOME Shell exposes
      # $gnome_runtime/wayland-0 and speaks org.waycompose.MacWindowBridge over
      # GNOME's container session D-Bus ($gnome_runtime/bus).
      if [[ "''${HL_GNOME_HEADLESS:-0}" != "1" ]]; then
        (
          trap - EXIT INT TERM
          for _ in $(seq 1 200); do [[ -S "$gnome_runtime/wayland-0" ]] && break; sleep 0.1; done
          if [[ -S "$gnome_runtime/wayland-0" ]]; then
            bridge_extra_args=()
            if ${hlContainerTools}/bin/wc-macos-window-bridge --help 2>&1 | grep -q -- '--dictation-focus-socket'; then
              bridge_extra_args+=(--dictation-focus-socket "$gnome_root/run/dictation-focus.sock")
            fi
            exec env \
              "WC_SESSION_ID=$wc_session_id" \
              "WC_HW_SIDECAR_SOCKET=$gnome_root/run/hw-sidecar.sock" \
              "WC_DICTATION_FOCUS_SOCKET=$gnome_root/run/dictation-focus.sock" \
              ${hlContainerTools}/bin/wc-macos-window-bridge \
              --session "$gnome_runtime" \
              --kwin-socket "$gnome_runtime/wayland-0" \
              --bridge-socket "$bridge_sock" \
              --dbus-socket "$gnome_runtime/bus" \
              "''${bridge_extra_args[@]}"
          fi
        ) >"$gnome_root/hl-gnome-window-bridge.log" 2>&1 &
        bridge_pid=$!
      fi

      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          "''${systemd_env_args[@]}" \
        ${guestApps.gnome-session}/bin/gnome-session --session=gnome "$@" &
      session_pid=$!
      rc=0
      wait "$session_pid" || rc=$?
      session_pid=
      exit "$rc"
    '';
  };

  gnomeLauncher = pkgs.runCommand "darwin-subsystem-linux-gnome" { } ''
    mkdir -p "$out/bin"
    cp ${gnomeLauncherScript} "$out/bin/darwin-subsystem-linux-gnome"
    chmod +x "$out/bin/darwin-subsystem-linux-gnome"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';

  liveIdleCpuHelper = ''
    wc_check_live_idle_cpu() {
      local label="''${1:?idle-cpu label}"
      if [[ -n "''${WC_IDLE_CPU_REQUEST_FILE:-}" && -n "''${WC_IDLE_CPU_RESULT_FILE:-}" ]]; then
        local settle_secs="''${WC_IDLE_CPU_SETTLE_SECS:-0}"
        if [[ "$settle_secs" =~ ^[0-9]+$ ]] && (( settle_secs > 3 )); then
          sleep $((settle_secs - 3))
        fi
        local req_tmp="''${WC_IDLE_CPU_REQUEST_FILE}.tmp.$$"
        rm -f "$WC_IDLE_CPU_RESULT_FILE" "$req_tmp"
        printf '%s\n' "$label" > "$req_tmp"
        mv -f "$req_tmp" "$WC_IDLE_CPU_REQUEST_FILE"
        local wait_secs="''${WC_IDLE_CPU_WAIT_SECS:-60}"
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

  # Bounded headless smoke test for GNOME 50.4 container infrastructure:
  # boots container-root system D-Bus + systemd-tmpfiles + systemd-logind +
  # systemd --user + gnome-session (headless virtual monitor), verifies
  # org.freedesktop.login1, session D-Bus, PipeWire/WirePlumber, and
  # gnome-shell startup cleanly within a private temp directory.
  testGnomeHeadlessScript = pkgs.writeTextFile {
    name = "hl-test-gnome-headless-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      T=$(mktemp -d /tmp/hl-gnome-test.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm,keys}
      chmod 700 "$T/run"
      uid=$(id -u)
      broker= comp= mgr= sysdbus= hw_dbus= systemd1= logind= accounts= upower= polkit= systemd_u= gsess=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        # Unlink the test's TCC helper socket early so wc-macos-hw-helper exits
        # immediately via kqueue EVFILT_VNODE before temp directory teardown.
        unlink "$T/run/hw-sidecar.sock" 2>/dev/null || true
        for p in "$gsess" "$systemd_u" "$polkit" "$upower" "$accounts" "$logind" "$systemd1" "$hw_dbus" "$sysdbus" "$mgr" "$comp" "$broker"; do
          [[ -n "$p" ]] && kill -TERM "$p" 2>/dev/null || true
        done
        sleep 0.3
        for p in "$gsess" "$systemd_u" "$polkit" "$upower" "$accounts" "$logind" "$systemd1" "$hw_dbus" "$sysdbus" "$mgr" "$comp" "$broker"; do
          [[ -n "$p" ]] && kill -KILL "$p" 2>/dev/null || true
        done
        for p in "$gsess" "$systemd_u" "$polkit" "$upower" "$accounts" "$logind" "$systemd1" "$hw_dbus" "$sysdbus" "$mgr" "$comp" "$broker"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        # Verify no wc-macos-hw-helper for $T/run/hw-sidecar.sock lingers after unlink.
        if [[ "$(uname -s)" == "Darwin" ]]; then
          for _ in $(seq 1 20); do
            pgrep -f "wc-macos-hw-helper.*$T/run/hw-sidecar.sock" >/dev/null 2>&1 || break
            sleep 0.05
          done
          if pgrep -f "wc-macos-hw-helper.*$T/run/hw-sidecar.sock" >/dev/null 2>&1; then
            echo "WARNING: lingering wc-macos-hw-helper for $T/run/hw-sidecar.sock" >&2
            pkill -TERM -f "wc-macos-hw-helper.*$T/run/hw-sidecar.sock" 2>/dev/null || true
          fi
        fi
        if [[ $status -ne 0 ]]; then
          for f in broker comp mgr tmpfiles sysdbus hw-dbus systemd1 logind accounts systemd-user gsess; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log"; }
          done
        fi
        # systemd --user creates inaccessible/{reg,dir,fifo} inside a 0555 dir
        # (and inaccessible/dir as 0000); restore owner permissions before rm.
        chmod -R u+rwx -- "$T" 2>/dev/null || true
        rm -rf -- "$T"
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      gnome_root="$T/run/gnome"
      gnome_runtime="$gnome_root/runtime"
      mkdir -p "$gnome_root"/{run/dbus,run/cups,run/log/journal,tmp,shm,runtime,var/lib,var/log,binfmt} \
               "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
               "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"
      touch "$gnome_root/var/log/wtmp"
      chmod 700 "$gnome_runtime"
      for d in \
        "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
        "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"; do
        cat > "$d/20-waycompose-headless.conf" <<'EOF'
      [Service]
      StandardOutput=inherit
      StandardError=inherit
      ExecStart=
      ExecStart=${guestApps.gnome-shell}/bin/gnome-shell --mode=waycompose --headless --virtual-monitor 1280x800
      EOF
      done

      # Provide an isolated virtual GPU endpoint (sv-gpu / sv-gpu.relay / sv-gpu.bell)
      # inside $T/run so Mesa Zink + sv-icd match darwin-subsystem-linux-gnome.
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/broker.sock" ]] || { echo "wc-broker did not become ready" >&2; exit 1; }

      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_MAC_ROUTER_NO_EXIT=1 WC_HL_MACOS_APP_SEPARATION=0 WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlgnome.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlgnome.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --socket wayland-0 --timeout 120 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/sv-gpu" --bell "$T/run/sv-gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-0" && -S "$T/run/wayland-0.prime" && -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] && break
        kill -0 "$comp" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] || { echo "sv-guest wayland did not create sv-gpu" >&2; exit 1; }

      mgr_sock="$gnome_root/wc-hl-gnome.mgr.sock"
      ${hlContainerTools}/bin/wc-hl-manager --socket "$mgr_sock" --name gnome-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; sleep 0.05; done
      [[ -S "$mgr_sock" ]]

      unset DISPLAY XAUTHORITY WAYLAND_DISPLAY
      real_home="$HOME"
      export HOME="$T/home" HL_CONTAINER_SOCKET="$mgr_sock" HL_TIMEOUT=110
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export CUPS_SERVER="/run/cups/cups.sock"
      export GST_PLUGIN_SYSTEM_PATH_1_0="${gnomeGstPluginPath}"
      [[ -S "$T/run/wayland-0.prime" ]] && export WC_HL_PRIME="$T/run/wayland-0.prime"
      [[ -S "$T/run/sv-gpu.relay" ]] && export WC_HL_RELAY="$T/run/sv-gpu.relay"
      [[ -S "$T/run/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$T/run/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp >"$T/tmpfiles.log" 2>&1

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile >"$T/sysdbus.log" 2>&1 & sysdbus=$!
      for _ in $(seq 1 100); do [[ -S "$gnome_root/run/dbus/system_bus_socket" ]] && break; kill -0 "$sysdbus" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$gnome_root/run/dbus/system_bus_socket" ]]

      # Own org.freedesktop.systemd1 on the system bus before systemd-logind starts
      # and verify pre-exported power/sleep target LoadState objects exist.
      rm -f "$gnome_root/run/waycompose-systemd1-ready"
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        /run/waycompose-systemd1-ready >"$T/systemd1.log" 2>&1 & systemd1=$!
      for _ in $(seq 1 80); do
        [[ -f "$gnome_root/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1" 2>/dev/null || break
        sleep 0.05
      done
      [[ -f "$gnome_root/run/waycompose-systemd1-ready" ]] || { echo "wc-systemd1-shim did not become ready" >&2; exit 1; }
      for unit_path in \
        /org/freedesktop/systemd1/unit/poweroff_2etarget \
        /org/freedesktop/systemd1/unit/reboot_2etarget \
        /org/freedesktop/systemd1/unit/suspend_2etarget; do
        HL_TIMEOUT=10 HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --system --print-reply \
          --dest=org.freedesktop.systemd1 "$unit_path" \
          org.freedesktop.DBus.Properties.Get \
          string:org.freedesktop.systemd1.Unit string:LoadState 2>/dev/null \
          | grep -q '"loaded"' \
          || { echo "wc-systemd1-shim missing LoadState=loaded on $unit_path" >&2; exit 1; }
      done

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.systemd}/lib/systemd/systemd-logind >"$T/logind.log" 2>&1 & logind=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.coreutils}/bin/env XDG_DATA_DIRS=/usr/share \
        ${guestApps.accountsservice}/libexec/accounts-daemon >"$T/accounts.log" 2>&1 & accounts=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.upower}/libexec/upowerd >"$T/upower.log" 2>&1 & upower=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug >"$T/polkit.log" 2>&1 & polkit=$!

      for _ in $(seq 1 80); do
        if HL_TIMEOUT=10 HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
            ${guestApps.systemd}/bin/busctl --system status org.freedesktop.login1 >/dev/null 2>&1; then
          break
        fi
        kill -0 "$logind" 2>/dev/null || break
        sleep 0.05
      done

      # Own NetworkManager / BlueZ / PowerProfiles / GeoClue2 / locale1 / timedate1 before Shell initializes proxies.
      # Reuse the already-installed Application Support TCC sidecar .app if
      # present; never install or copy an untrusted .app into $T/home during temp tests.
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
          --system-bus "$gnome_root/run/dbus/system_bus_socket" \
          --cups-socket "$gnome_root/run/cups/cups.sock" \
          --no-login1 >"$T/hw-dbus.log" 2>&1 & hw_dbus=$!
      else
        ${hlContainerTools}/bin/wc-macos-hw-dbus \
          --system-bus "$gnome_root/run/dbus/system_bus_socket" \
          --cups-socket "$gnome_root/run/cups/cups.sock" \
          --no-login1 >"$T/hw-dbus.log" 2>&1 & hw_dbus=$!
      fi
      for _ in $(seq 1 100); do
        grep -qx ready "$T/hw-dbus.log" && break
        kill -0 "$hw_dbus" 2>/dev/null || break
        sleep 0.05
      done
      grep -qx ready "$T/hw-dbus.log" || { echo "wc-macos-hw-dbus did not become ready" >&2; exit 1; }
      for sys_bus_name in org.freedesktop.locale1 org.freedesktop.timedate1; do
        HL_TIMEOUT=10 HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --system --print-reply \
          --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
          "string:$sys_bus_name" 2>/dev/null | grep -q 'boolean true' \
          || { echo "$sys_bus_name did not register on system bus" >&2; exit 1; }
      done

      guest_mgr_sock="/run/waycompose-host/wc-hl-gnome.mgr.sock"
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
        ${guestApps.systemd}/lib/systemd/systemd --user --log-level=info --log-target=console \
        >"$T/systemd-user.log" 2>&1 & systemd_u=$!
      for _ in $(seq 1 150); do [[ -S "$gnome_runtime/bus" ]] && break; kill -0 "$systemd_u" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$gnome_runtime/bus" ]]

      ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
        ${guestApps.gnome-session}/bin/gnome-session --session=gnome >"$T/gsess.log" 2>&1 & gsess=$!

      # Wait for org.gnome.Shell to own its D-Bus name on the session bus.
      shell_ok=0
      for _ in $(seq 1 200); do
        if HL_TIMEOUT=10 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --session --print-reply \
          --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
          string:org.gnome.Shell 2>/dev/null | grep -q 'boolean true'; then
          shell_ok=1
          break
        fi
        kill -0 "$gsess" 2>/dev/null || break
        sleep 0.2
      done
      [[ "$shell_ok" == "1" ]] || { echo "org.gnome.Shell did not register on session bus" >&2; exit 1; }
      # Wait for graphical-session.target so gsd-* startup finishes before idle-CPU sampling.
      for _ in $(seq 1 75); do
        if HL_TIMEOUT=10 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
          ${guestApps.systemd}/bin/systemctl --user is-active --quiet graphical-session.target 2>/dev/null; then
          break
        fi
        kill -0 "$gsess" 2>/dev/null || break
        sleep 0.2
      done
      ${liveIdleCpuHelper}
      WC_IDLE_CPU_SETTLE_SECS="''${WC_IDLE_CPU_SETTLE_SECS:-35}" wc_check_live_idle_cpu "hl-gnome50-headless"
      echo "HYPERLINUX_GNOME50_SESSION_PASS"
    '';
  };

  testGnomeHeadless = pkgs.runCommand "darwin-subsystem-linux-gnome-test" { } ''
    mkdir -p "$out/bin"
    cp ${testGnomeHeadlessScript} "$out/bin/darwin-subsystem-linux-gnome-test"
    chmod +x "$out/bin/darwin-subsystem-linux-gnome-test"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';
in {
  inherit
    gnomeSysroot
    gnomeRunner
    gnomeLauncher
    testGnomeHeadless
    gnomeGSettingsOverrides
    upstreamRoots;
  gnomeApp = {
    type = "app";
    program = "${gnomeLauncher}/bin/darwin-subsystem-linux-gnome";
  };
}
