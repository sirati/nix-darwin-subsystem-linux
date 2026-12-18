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
    guestApps.libinput.bin
    guestApps.cacert
    guestApps.iana-etc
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
    guestApps.gvfs
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
    guestApps.tinysparql
    guestApps.xdg-user-dirs
  ];

  # Packages that ship session D-Bus activation services.
  dbusSessionServicePackages = [
    guestApps.dconf
    guestApps.gnome-shell
    guestApps.gnome-session
    guestApps.xdg-desktop-portal
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
    guestApps.gvfs
    guestApps.nautilus
    guestApps.gnome-text-editor
    guestApps.gnome-console
    guestApps.gnome-control-center
    guestApps.gnome-keyring
    guestApps.gcr_4
    guestApps.at-spi2-core
    guestApps.tinysparql
  ];

  # Packages that ship system D-Bus policies and activation services.
  dbusSystemServicePackages = [
    guestApps.systemd
    guestApps.accountsservice
    guestApps.upower
    guestApps.polkit.out
  ];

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
      <dir prefix="xdg">fonts</dir>

      <cachedir prefix="xdg">fontconfig</cachedir>
      <cachedir>/tmp/fontconfig-cache</cachedir>

      <alias>
        <family>sans-serif</family>
        <prefer>
          <family>Adwaita Sans</family>
          <family>DejaVu Sans</family>
        </prefer>
      </alias>
      <alias>
        <family>system-ui</family>
        <prefer>
          <family>Adwaita Sans</family>
          <family>DejaVu Sans</family>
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
        </prefer>
      </alias>
      <alias>
        <family>monospace</family>
        <prefer>
          <family>Adwaita Mono</family>
          <family>DejaVu Sans Mono</family>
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
      ${lib.concatMapStringsSep "\n      " (p: "<servicedir>${p}/share/dbus-1/system-services</servicedir>") dbusSystemServicePackages}
      <policy context="default">
        <allow user="*"/>
        <deny own="*"/>
        <deny send_type="method_call"/>
        <!-- Native peers map to virtual root, which already has ownership below. -->
        <allow send_destination="org.freedesktop.NetworkManager"/>
        <allow send_destination="org.bluez"/>
        <allow send_destination="org.freedesktop.UPower.PowerProfiles"/>
        <allow send_destination="net.hadess.PowerProfiles"/>
        <allow send_destination="net.reactivated.Fprint"/>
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
          audio.format = S16LE
          audio.rate = 48000
          audio.channels = 2
          node.name = "macos-coreaudio-sink"
          node.description = "macOS CoreAudio Output"
        }
      }
      {
        name = libpipewire-module-pulse-tunnel
        flags = [ ifexists nofail ]
        args = {
          tunnel.mode = "source"
          audio.format = S16LE
          audio.rate = 48000
          audio.channels = 2
          node.name = "macos-coreaudio-source"
          node.description = "macOS CoreAudio Input"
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

  gnomeBinPath = lib.makeBinPath (gnomePackages ++ gnomeCliPackages);
  gnomePath = "${gnomeBinPath}:/bin:/usr/bin";

  gnomeSchemaDirs = lib.concatMapStringsSep ":" (p: "${p}/share/gsettings-schemas/${p.name}") [
    guestApps.gsettings-desktop-schemas
    guestApps.gnome-shell
    guestApps.mutter
    guestApps.gnome-session
    guestApps.gnome-settings-daemon
    guestApps.nautilus
    guestApps.gnome-text-editor
    guestApps.gnome-console
    guestApps.gnome-control-center
    guestApps.xdg-desktop-portal-gnome
    guestApps.xdg-desktop-portal-gtk
  ];

  gnomeDataDirs = lib.concatStringsSep ":" (
    [ "/home/user/.local/share" ]
    ++ map (p: "${p}/share") gnomePackages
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
  ];

  gnomeSysroot = pkgs.runCommand "waycompose-hl-gnome-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share/X11" "$out/usr/share/terminfo" \
      "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org" \
      "$out/usr/share/polkit-1/actions" "$out/usr/share/polkit-1/rules.d" \
      "$out/usr/lib/systemd/user" "$out/usr/lib/tmpfiles.d" \
      "$out/home/user" "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/dri/by-path" "$out/dev/input/by-path" \
      "$out/sys/dev/char" "$out/sys/class/drm" "$out/sys/class/input" "$out/sys/fs/cgroup" \
      "$out/sys/bus/pci/devices" "$out/sys/bus/platform/devices" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0/card0-Virtual-1" \
      "$out/sys/devices/system/cpu" \
      "$out/sys/devices/platform/waycompose-input/input/input0/id" \
      "$out/sys/devices/platform/waycompose-input/input/input0/capabilities" \
      "$out/sys/devices/platform/waycompose-input/input/input0/event0" \
      "$out/sys/devices/platform/waycompose-input/input/input1/id" \
      "$out/sys/devices/platform/waycompose-input/input/input1/capabilities" \
      "$out/sys/devices/platform/waycompose-input/input/input1/event1" \
      "$out/etc/fonts" "$out/etc/dbus-1/system.d" "$out/etc/pipewire" "$out/etc/ssl/certs" \
      "$out/etc/systemd/user/sockets.target.wants" \
      "$out/etc/systemd/user/default.target.wants" \
      "$out/etc/systemd/user/pipewire.service.wants" \
      "$out/etc/systemd/user/org.gnome.Shell@.service.d" \
      "$out/etc/systemd/user/org.gnome.Shell@wayland.service.d" \
      "$out/etc/polkit-1/rules.d" "$out/etc/UPower" \
      "$out/run/opengl-driver/share/glvnd/egl_vendor.d" \
      "$out/run/opengl-driver/share/vulkan/icd.d" \
      "$out/run/opengl-driver/lib/gbm" \
      "$out/run/opengl-driver/lib/dri" \
      "$out/run/dbus" "$out/run/udev/data" "$out/run/systemd/system" "$out/run/waycompose-host" \
      "$out/var/lib/AccountsService/users" "$out/var/lib/AccountsService/icons" \
      "$out/var/lib/upower" "$out/var/lib/polkit-1" \
      "$out/tmp" "$out/var/tmp"

    # DRM primary + render nodes and virtual evdev placeholders + by-path links.
    touch "$out/dev/dri/card0" "$out/dev/dri/renderD128" \
          "$out/dev/input/event0" "$out/dev/input/event1"
    ln -s ../card0 "$out/dev/dri/by-path/pci-0000:00:02.0-card"
    ln -s ../renderD128 "$out/dev/dri/by-path/pci-0000:00:02.0-render"
    ln -s ../event0 "$out/dev/input/by-path/platform-waycompose-event-kbd"
    ln -s ../event1 "$out/dev/input/by-path/platform-waycompose-event-mouse"

    # DRM primary (226:0) + render (226:128) PCI sysfs identity for libdrm / Mesa Zink / Mutter / logind.
    pci="$out/sys/devices/pci0000:00/0000:00:02.0"
    printf '0x1af4\n' > "$pci/vendor"
    printf '0x1050\n' > "$pci/device"
    printf '0x1af4\n' > "$pci/subsystem_vendor"
    printf '0x1050\n' > "$pci/subsystem_device"
    printf '0x030000\n' > "$pci/class"
    printf '0x00\n' > "$pci/revision"
    printf '1\n' > "$pci/boot_vga"
    printf 'DRIVER=svdrm\nPCI_ID=1AF4:1050\nPCI_SUBSYS_ID=1AF4:1050\nPCI_SLOT_NAME=0000:00:02.0\n' > "$pci/uevent"
    printf '226:0\n' > "$pci/drm/card0/dev"
    printf 'MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n' > "$pci/drm/card0/uevent"
    printf 'connected\n' > "$pci/drm/card0/card0-Virtual-1/status"
    printf 'enabled\n' > "$pci/drm/card0/card0-Virtual-1/enabled"
    printf 'On\n' > "$pci/drm/card0/card0-Virtual-1/dpms"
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

    # Keep complete ARM64 Linux ELF closure referenced in the store.
    cp ${closure}/store-paths "$out/store-paths"
    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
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
    cp ${./gnome-bridge-extension/extension.js} \
      "$out/usr/share/gnome-shell/extensions/waycompose-macos-bridge@waycompose.org/extension.js"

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

    # Install guest macOS app launcher CLI (`/usr/bin/wc-macos-app-launch`).
    ${if guestMacosAppLaunch != null then ''
    ln -s ${guestMacosAppLaunch}/bin/wc-macos-app-launch "$out/usr/bin/wc-macos-app-launch"
    '' else ''
    cat > "$out/usr/bin/wc-macos-app-launch.mjs" <<'EOF'
    import Gio from 'gi://Gio';
    import GLib from 'gi://GLib';

    let bundleId = "";
    let appPath = "";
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
      else if (a === "--socket" && i + 1 < ARGV.length) socketOverride = ARGV[++i];
      else if (a === "--wayland-display" && i + 1 < ARGV.length) waylandOverride = ARGV[++i];
      else if (a === "--verbose" || a === "-v") verbose = true;
      else if (!a.startsWith("-")) appArgs.push(a);
    }
    if (!appPath) {
      printerr("wc-macos-app-launch: missing required --app-path");
      imports.system.exit(2);
    }
    const candidates = [
      socketOverride,
      GLib.getenv("HL_CONTAINER_SOCKET"),
      "/run/waycompose-host/wc-hl-gnome.mgr.sock",
      GLib.getenv("XDG_RUNTIME_DIR") ? (GLib.getenv("XDG_RUNTIME_DIR") + "/wc-hl-gnome.mgr.sock") : null,
    ].filter(Boolean);
    const sockPath = candidates.find(p => GLib.file_test(p, GLib.FileTest.EXISTS)) || candidates[0];
    if (!sockPath) {
      printerr("wc-macos-app-launch: HL_CONTAINER_SOCKET is not set");
      imports.system.exit(1);
    }
    const waylandDisplay = waylandOverride ?? (GLib.getenv("WAYLAND_DISPLAY") || "");
    const enc = new TextEncoder();
    const parts = [];
    const pushU16 = v => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, v, true); parts.push(b); };
    const pushI32 = v => { const b = new Uint8Array(4); new DataView(b.buffer).setInt32(0, v, true); parts.push(b); };
    const pushU32 = v => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, v, true); parts.push(b); };
    const pushStr = s => { const bytes = enc.encode(s); pushU32(bytes.length); parts.push(bytes); };
    pushU16(64); // OP_MACOS_LAUNCH_APP
    pushI32(Number.parseInt(GLib.getenv("HL_CALLER_VPID") || "0", 10) || 0);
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
    const conn = client.connect(Gio.UnixSocketAddress.new(sockPath), null);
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

    # Fonts, XKB, terminfo, D-Bus (system + session), PipeWire, tmpfiles.d, and distro identity.
    ln -s ${gnomeFontsConf} "$out/etc/fonts/fonts.conf"
    ln -s ${guestApps.xkeyboard_config}/share/X11/xkb "$out/usr/share/X11/xkb"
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
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-certificates.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-bundle.crt"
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
    ExecStart=${guestApps.dbus}/bin/dbus-daemon --address=systemd: --nofork --nopidfile --systemd-activation --config-file=/etc/dbus-1/session.conf
    TimeoutStopSec=3s
    EOF

    # Enable core user session sockets and WirePlumber session manager.
    ln -sf /usr/lib/systemd/user/dbus.socket "$out/etc/systemd/user/sockets.target.wants/dbus.socket"
    ln -sf /usr/lib/systemd/user/dbus.service "$out/etc/systemd/user/default.target.wants/dbus.service"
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

    # Standard upstream Linux gating: skip xdg-document-portal when /dev/fuse
    # is absent so it does not stall/SIGKILL and trigger xdg-desktop-portal ABRT.
    mkdir -p "$out/etc/systemd/user/xdg-document-portal.service.d"
    cat > "$out/etc/systemd/user/xdg-document-portal.service.d/10-fuse-condition.conf" <<'EOF'
    [Unit]
    ConditionPathExists=/dev/fuse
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
        get LoadState() { return "loaded"; },
        get ActiveState() { return u.active ? "active" : "inactive"; },
        get SubState() { return u.active ? "running" : "dead"; },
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
    };

    mgrExported = Gio.DBusExportedObject.wrapJSObject(MANAGER_XML, mgrImpl);
    mgrExported.export(bus, "/org/freedesktop/systemd1");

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
    cat > "$out/etc/systemd/user.conf" <<'EOF'
    [Manager]
    DefaultEnvironment="PATH=${gnomePath}"
    DefaultEnvironment="XDG_SEAT=seat0"
    DefaultEnvironment="XDG_VTNR=0"
    DefaultEnvironment="XDG_SESSION_CLASS=user"
    DefaultEnvironment="XDG_SESSION_TYPE=wayland"
    DefaultEnvironment="XDG_SESSION_DESKTOP=gnome"
    DefaultEnvironment="XDG_CURRENT_DESKTOP=GNOME"
    DefaultEnvironment="DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"
    DefaultEnvironment="XDG_DATA_DIRS=${gnomeDataDirs}"
    DefaultEnvironment="XDG_CONFIG_DIRS=${gnomeConfigDirs}"
    DefaultEnvironment="GIO_EXTRA_MODULES=${gnomeGioExtraModules}"
    DefaultEnvironment="GI_TYPELIB_PATH=${gnomeTypelibPath}"
    DefaultEnvironment="NIX_GSETTINGS_OVERRIDES_DIR=${gnomeGSettingsOverrides}/share/gsettings-schemas/waycompose-gnome-overrides/glib-2.0/schemas"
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
    DefaultEnvironment="HL_MAX_USER_NAMESPACES=0"
    EOF
  '';

  # Container runner for both container-root (HL_VIRTUAL_ROOT=1) and user-UID
  # processes sharing the same container /run, /tmp, /var/lib, and /dev/shm.
  gnomeRunner = pkgs.writeTextFile {
    name = "wc-hl-gnome-runner";
    executable = true;
    destination = "/bin/wc-hl-gnome-runner";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      uid=$(id -u)
      gid=$(id -g)
      user=$(id -un)
      group=$(id -gn)
      [[ -d "$session" && -O "$session" ]]
      gnome_runtime="$session/gnome-runtime"
      mkdir -p "$gnome_runtime" "$session/tmp" "$session/shm" \
        "$session/run/user/$uid" "$session/run/dbus" "$session/run/udev/data" \
        "$session/run/udev/tags/seat" "$session/run/udev/tags/master-of-seat" "$session/run/udev/tags/uaccess" \
        "$session/run/systemd/system" "$session/run/opengl-driver" "$session/run/waycompose-host" \
        "$session/var/lib/AccountsService/users" "$session/var/lib/AccountsService/icons" \
        "$session/var/lib/upower" "$session/var/lib/polkit-1" \
        "$HOME"/{.config,.local/share,.local/state,.cache}
      chmod 700 "$gnome_runtime" 2>/dev/null || true

      # Populate cached Linux /sys/devices/system/cpu topology matching host CPU count.
      sys_cpu="$session/sys-cpu"
      if [[ ! -f "$sys_cpu/.ncpu" || ! -f "$sys_cpu/possible" || ! -f "$sys_cpu/cpu0/online" ]]; then
        ncpu=$(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo 4)
        case "$ncpu" in
          *[!0-9]*|""|0) ncpu=4 ;;
        esac
        (( ncpu > 64 )) && ncpu=64
        sys_cpu_tmp="''${sys_cpu}.tmp.$$"
        mkdir -p "$sys_cpu_tmp"
        range="0"
        if (( ncpu > 1 )); then
          range="0-$((ncpu - 1))"
        fi
        printf '%s\n' "$range" > "$sys_cpu_tmp/present"
        printf '%s\n' "$range" > "$sys_cpu_tmp/online"
        printf '%s\n' "$range" > "$sys_cpu_tmp/possible"
        for (( i = 0; i < ncpu; i++ )); do
          mkdir -p "$sys_cpu_tmp/cpu$i/topology" "$sys_cpu_tmp/cpu$i/regs/identification"
          printf '1\n' > "$sys_cpu_tmp/cpu$i/online"
          printf '0\n' > "$sys_cpu_tmp/cpu$i/topology/physical_package_id"
          printf '%d\n' "$i" > "$sys_cpu_tmp/cpu$i/topology/core_id"
          printf '%d\n' "$i" > "$sys_cpu_tmp/cpu$i/topology/thread_siblings_list"
          printf '%s\n' "$range" > "$sys_cpu_tmp/cpu$i/topology/core_siblings_list"
          if (( i < 32 )); then
            printf '%x\n' $((1 << i)) > "$sys_cpu_tmp/cpu$i/topology/thread_siblings"
          else
            printf '%x,%08x\n' $((1 << (i - 32))) 0 > "$sys_cpu_tmp/cpu$i/topology/thread_siblings"
          fi
          printf '0x00000000610f0000\n' > "$sys_cpu_tmp/cpu$i/regs/identification/midr_el1"
        done
        printf '%s\n' "$ncpu" > "$sys_cpu_tmp/.ncpu"
        if [[ -d "$sys_cpu" ]]; then
          sys_cpu_old="''${sys_cpu}.old.$$"
          mv "$sys_cpu" "$sys_cpu_old" 2>/dev/null || true
          if ! mv "$sys_cpu_tmp" "$sys_cpu" 2>/dev/null; then
            find "$sys_cpu_tmp" -depth -delete 2>/dev/null || true
          fi
          find "$sys_cpu_old" -depth -delete 2>/dev/null || true
        elif ! mv "$sys_cpu_tmp" "$sys_cpu" 2>/dev/null; then
          find "$sys_cpu_tmp" -depth -delete 2>/dev/null || true
        fi
      fi

      # Populate minimal /run/udev/data/* database for sd-device / libudev / logind seat0.
      if [[ ! -f "$session/run/udev/data/c226:0" ]]; then
        cat > "$session/run/udev/data/c226:0.$$" <<'EOF'
      S:dri/by-path/pci-0000:00:02.0-card
      I:1000000
      E:ID_PATH=pci-0000:00:02.0
      E:ID_PATH_TAG=pci-0000_00_02_0
      E:ID_FOR_SEAT=drm-pci-0000_00_02_0
      E:ID_SEAT=seat0
      E:TAGS=:seat:master-of-seat:uaccess:
      E:CURRENT_TAGS=:seat:master-of-seat:uaccess:
      G:seat
      G:master-of-seat
      G:uaccess
      Q:seat
      Q:master-of-seat
      Q:uaccess
      EOF
        mv -f "$session/run/udev/data/c226:0.$$" "$session/run/udev/data/c226:0"
      fi
      if [[ ! -f "$session/run/udev/data/c226:128" ]]; then
        cat > "$session/run/udev/data/c226:128.$$" <<'EOF'
      S:dri/by-path/pci-0000:00:02.0-render
      I:1000001
      E:ID_PATH=pci-0000:00:02.0
      E:ID_PATH_TAG=pci-0000_00_02_0
      E:ID_SEAT=seat0
      E:TAGS=:uaccess:
      E:CURRENT_TAGS=:uaccess:
      G:uaccess
      Q:uaccess
      EOF
        mv -f "$session/run/udev/data/c226:128.$$" "$session/run/udev/data/c226:128"
      fi
      if [[ ! -f "$session/run/udev/data/c13:64" ]]; then
        cat > "$session/run/udev/data/c13:64.$$" <<'EOF'
      S:input/by-path/platform-waycompose-event-kbd
      I:1000002
      E:ID_INPUT=1
      E:ID_INPUT_KEYBOARD=1
      E:ID_PATH=platform-waycompose-input
      E:ID_PATH_TAG=platform-waycompose-input
      E:ID_FOR_SEAT=input-platform-waycompose-input
      E:ID_SEAT=seat0
      E:LIBINPUT_DEVICE_GROUP=6/1af4/1:waycompose/input0
      E:TAGS=:seat:uaccess:
      E:CURRENT_TAGS=:seat:uaccess:
      G:seat
      G:uaccess
      Q:seat
      Q:uaccess
      EOF
        mv -f "$session/run/udev/data/c13:64.$$" "$session/run/udev/data/c13:64"
      fi
      if [[ ! -f "$session/run/udev/data/c13:65" ]]; then
        cat > "$session/run/udev/data/c13:65.$$" <<'EOF'
      S:input/by-path/platform-waycompose-event-mouse
      I:1000003
      E:ID_INPUT=1
      E:ID_INPUT_MOUSE=1
      E:ID_PATH=platform-waycompose-input
      E:ID_PATH_TAG=platform-waycompose-input
      E:ID_FOR_SEAT=input-platform-waycompose-input
      E:ID_SEAT=seat0
      E:LIBINPUT_DEVICE_GROUP=6/1af4/2:waycompose/input1
      E:TAGS=:seat:uaccess:
      E:CURRENT_TAGS=:seat:uaccess:
      G:seat
      G:uaccess
      Q:seat
      Q:uaccess
      EOF
        mv -f "$session/run/udev/data/c13:65.$$" "$session/run/udev/data/c13:65"
      fi
      if [[ ! -f "$session/run/udev/data/+input:input0" ]]; then
        cat > "$session/run/udev/data/+input:input0.$$" <<'EOF'
      I:1000004
      E:ID_INPUT=1
      E:ID_INPUT_KEYBOARD=1
      E:ID_PATH=platform-waycompose-input
      E:ID_PATH_TAG=platform-waycompose-input
      E:ID_FOR_SEAT=input-platform-waycompose-input
      E:ID_SEAT=seat0
      E:TAGS=:seat:
      E:CURRENT_TAGS=:seat:
      G:seat
      Q:seat
      EOF
        mv -f "$session/run/udev/data/+input:input0.$$" "$session/run/udev/data/+input:input0"
      fi
      if [[ ! -f "$session/run/udev/data/+input:input1" ]]; then
        cat > "$session/run/udev/data/+input:input1.$$" <<'EOF'
      I:1000005
      E:ID_INPUT=1
      E:ID_INPUT_MOUSE=1
      E:ID_PATH=platform-waycompose-input
      E:ID_PATH_TAG=platform-waycompose-input
      E:ID_FOR_SEAT=input-platform-waycompose-input
      E:ID_SEAT=seat0
      E:TAGS=:seat:
      E:CURRENT_TAGS=:seat:
      G:seat
      Q:seat
      EOF
        mv -f "$session/run/udev/data/+input:input1.$$" "$session/run/udev/data/+input:input1"
      fi
      touch "$session/run/udev/control" \
        "$session/run/udev/tags/seat/c226:0" \
        "$session/run/udev/tags/seat/c13:64" \
        "$session/run/udev/tags/seat/c13:65" \
        "$session/run/udev/tags/seat/+input:input0" \
        "$session/run/udev/tags/seat/+input:input1" \
        "$session/run/udev/tags/master-of-seat/c226:0" \
        "$session/run/udev/tags/uaccess/c226:0" \
        "$session/run/udev/tags/uaccess/c226:128" \
        "$session/run/udev/tags/uaccess/c13:64" \
        "$session/run/udev/tags/uaccess/c13:65" 2>/dev/null || true

      passwd_tmp="$session/gnome-passwd.$$"
      cat "${gnomeSysroot}/etc/passwd" > "$passwd_tmp"
      if [[ "$uid" != "0" ]]; then
        printf '%s:x:%s:%s:%s:/home/user:/bin/bash\n' \
          "$user" "$uid" "$gid" "$user" >> "$passwd_tmp"
      fi
      mv -f "$passwd_tmp" "$session/gnome-passwd"
      group_tmp="$session/gnome-group.$$"
      cat "${gnomeSysroot}/etc/group" > "$group_tmp"
      if [[ "$gid" != "0" ]]; then
        printf '%s:x:%s:%s\n' \
          "$group" "$gid" "$user" >> "$group_tmp"
      fi
      mv -f "$group_tmp" "$session/gnome-group"
      shadow_tmp="$session/gnome-shadow.$$"
      cat "${gnomeSysroot}/etc/shadow" > "$shadow_tmp"
      if [[ "$uid" != "0" ]]; then
        printf '%s:!:20000:0:99999:7:::\n' "$user" >> "$shadow_tmp"
      fi
      mv -f "$shadow_tmp" "$session/gnome-shadow"

      write_host_resolv_conf() {
        local dest="$1"
        local tmp="$dest.$$"
        : > "$tmp"
        local src=""
        if [[ -r /private/var/run/resolv.conf ]]; then
          src=/private/var/run/resolv.conf
        elif [[ -r /etc/resolv.conf ]]; then
          src=/etc/resolv.conf
        fi
        if [[ -n "$src" ]]; then
          awk '/^[[:space:]]*(nameserver|search|domain|options)[[:space:]]+/ { print }' "$src" > "$tmp" 2>/dev/null || true
        fi
        if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' "$tmp" 2>/dev/null; then
          local scutil_bin=""
          if [[ -x /usr/sbin/scutil ]]; then
            scutil_bin=/usr/sbin/scutil
          elif command -v scutil >/dev/null 2>&1; then
            scutil_bin=$(command -v scutil)
          fi
          if [[ -n "$scutil_bin" ]]; then
            "$scutil_bin" --dns 2>/dev/null | awk '/nameserver\[[0-9]+\][[:space:]]*:[[:space:]]*/ { ns = $NF; if (ns != "" && !seen[ns]++) print "nameserver " ns }' > "$tmp" || true
          fi
        fi
        if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' "$tmp" 2>/dev/null; then
          printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$tmp"
        fi
        chmod 644 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$dest"
      }
      write_host_resolv_conf "$session/resolv.conf"

      guest_runtime="/run/user/$uid"
      export XDG_RUNTIME_DIR="$guest_runtime" TMPDIR=/tmp
      export XDG_CONFIG_HOME=/home/user/.config
      export XDG_DATA_HOME=/home/user/.local/share
      export XDG_STATE_HOME=/home/user/.local/state
      export XDG_CACHE_HOME=/home/user/.cache
      export XDG_DATA_DIRS="${gnomeDataDirs}"
      export XDG_CONFIG_DIRS="${gnomeConfigDirs}"
      export GIO_EXTRA_MODULES="${gnomeGioExtraModules}"
      export GI_TYPELIB_PATH="${gnomeTypelibPath}"
      export NIX_GSETTINGS_OVERRIDES_DIR="${gnomeGSettingsOverrides}/share/gsettings-schemas/waycompose-gnome-overrides/glib-2.0/schemas"
      export XCURSOR_THEME="''${XCURSOR_THEME:-Adwaita}"
      export XCURSOR_SIZE="''${XCURSOR_SIZE:-24}"
      export XKB_CONFIG_ROOT="${guestApps.xkeyboard_config}/share/X11/xkb"
      export XDG_SEAT="''${XDG_SEAT:-seat0}"
      export XDG_VTNR="''${XDG_VTNR:-0}"
      if [[ -n "''${XDG_SESSION_ID:-}" ]]; then
        export XDG_SESSION_ID
      elif [[ -f "$session/run/waycompose-session-id" ]]; then
        export XDG_SESSION_ID="$(tr -d '\r\n' < "$session/run/waycompose-session-id")"
      else
        export XDG_SESSION_ID=1
      fi
      export XDG_SESSION_CLASS="''${XDG_SESSION_CLASS:-user}"
      export XDG_SESSION_TYPE=wayland
      export XDG_SESSION_DESKTOP=gnome
      export XDG_CURRENT_DESKTOP=GNOME
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      # Shell and its CLI must use the guest bus, even from a host D-Bus session.
      export DBUS_SESSION_BUS_ADDRESS="unix:path=$guest_runtime/bus"
      export HL_MAX_USER_NAMESPACES="''${HL_MAX_USER_NAMESPACES:-0}"
      if [[ "''${HL_VIRTUAL_ROOT:-0}" != "1" && "''${WAYLAND_DISPLAY:-}" != "/run/waycompose-host/"* ]]; then
        if [[ -S "$gnome_runtime/wayland-0" ]]; then
          export WAYLAND_DISPLAY=wayland-0
        else
          unset WAYLAND_DISPLAY
        fi
      fi
      if [[ -z "''${HL_CONTAINER_SOCKET:-}" && -S "$session/wc-hl-gnome.mgr.sock" ]]; then
        export HL_CONTAINER_SOCKET="$session/wc-hl-gnome.mgr.sock"
      fi
      if [[ -z "''${WC_HL_PRIME:-}" && -S "$session/wayland-0.prime" ]]; then
        export WC_HL_PRIME="$session/wayland-0.prime"
      fi
      if [[ -z "''${WC_HL_RELAY:-}" && -S "$session/sv-gpu.relay" ]]; then
        export WC_HL_RELAY="$session/sv-gpu.relay"
      fi
      if [[ -z "''${SV_SOCKET:-}" && -S "$session/sv-gpu" ]]; then
        export SV_SOCKET="/run/waycompose-host/sv-gpu"
      fi
      if [[ -z "''${SV_BELL:-}" && -S "$session/sv-gpu.bell" ]]; then
        export SV_BELL="/run/waycompose-host/sv-gpu.bell"
      fi
      export SYSTEMD_UNIT_PATH="$guest_runtime/systemd/user:/etc/systemd/user:/usr/lib/systemd/user"
      export MUTTER_DEBUG_DUMMY_MODE_SPECS="''${HL_GNOME_RES:-1280x800}"
      export PIPEWIRE_CONFIG_DIR=/etc/pipewire
      export SPA_PLUGIN_DIR="${guestApps.pipewire}/lib/spa-0.2"
      export PIPEWIRE_MODULE_DIR="${guestApps.pipewire}/lib/pipewire-0.3"
      export WIREPLUMBER_MODULE_DIR="${guestApps.wireplumber}/lib/wireplumber-0.5"
      export WIREPLUMBER_DATA_DIR="${guestApps.wireplumber}/share/wireplumber"
      export WIREPLUMBER_CONFIG_DIR="${guestApps.wireplumber}/share/wireplumber"
      export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
      export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
      export TERMINFO_DIRS="/usr/share/terminfo:${native.ncurses}/share/terminfo"
      export TERM="''${TERM:-xterm-256color}"
      export LANG="''${LANG:-C.UTF-8}" LC_ALL="''${LC_ALL:-C.UTF-8}"
      # Keep macOS host PATH untouched; pass Linux guest_path only into `hl`
      # via guest coreutils `env` so host tools never resolve Linux aarch64 ELFs.
      export HL_BINFMT_MIRROR_ROOT="$session/binfmt"
      export HL_ELF_TRAMPOLINE="${hlContainerTools}/bin/wc-elf-trampoline"
      export HL_HOST_PATH="''${HL_HOST_PATH:-$PATH}"
      guest_path="${gnomePath}"

      unset DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
      unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
        LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH
      export SV_DRM_NODE=/dev/dri/renderD128

      timeout_args=()
      if [[ -n "''${HL_TIMEOUT:-}" ]]; then
        timeout_args=(--timeout "$HL_TIMEOUT")
      fi

      binds=(
        --bind "${gnomeSysroot}/home:/home:ro"
        --bind "$HOME:/home/user"
        --bind "$session/run:/run"
        --bind "$gnome_runtime:$guest_runtime"
        --bind "$session:/run/waycompose-host:ro"
        --bind "$session/shm:/dev/shm"
        --bind "$session/tmp:/tmp"
        --bind "$session/tmp:/var/tmp"
        --bind "$session/var/lib:/var/lib"
        --bind "${gnomeSysroot}/dev/dri:/dev/dri:ro"
        --bind "${gnomeSysroot}/dev/input:/dev/input:ro"
        --bind "${gnomeSysroot}/sys:/sys:ro"
        --bind "$sys_cpu:/sys/devices/system/cpu:ro"
        --bind "${gnomeSysroot}/run/opengl-driver:/run/opengl-driver:ro"
        --bind "${gnomeSysroot}/etc:/etc:ro"
        --bind "$session/gnome-passwd:/etc/passwd:ro"
        --bind "$session/gnome-group:/etc/group:ro"
        --bind "$session/gnome-shadow:/etc/shadow:ro"
        --bind "$session/resolv.conf:/etc/resolv.conf:ro"
        --bind "${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro"
        --bind "${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-bundle.crt:ro"
        --bind "${gnomeSysroot}/usr:/usr:ro"
        --bind "${gnomeSysroot}/bin:/bin:ro"
        --bind "/nix/store:/nix/store:ro"
      )
      if [[ -d "$session/pulse" ]]; then
        mkdir -p "$gnome_runtime/pulse"
        binds+=(--bind "$session/pulse:$guest_runtime/pulse")
      fi

      exec ${hl}/bin/hl "''${timeout_args[@]}" \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${gnomeSysroot} \
        --guest-home /home/user --guest-cwd /home/user \
        "''${binds[@]}" \
        ${guestApps.coreutils}/bin/env -- PATH="$guest_path" \
        "$@"
    '';
  };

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
        ${sessionServices}/bin/wc-macos-session-services --ensure
        [[ -d "$session" && -O "$session" && -f "$session/ready" ]] || {
          echo 'Hyper Linux native session services are not ready' >&2; exit 1;
        }
        ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
        [[ -S "$session/wayland-0" && -S "$session/sv-gpu" ]] || {
          echo 'Hyper Linux Wayland/GPU endpoints are not ready' >&2; exit 1;
        }
      else
        mkdir -p "$session"
        chmod 700 "$session" 2>/dev/null || true
      fi

      # Keep GNOME's container XDG_RUNTIME_DIR isolated under $session/gnome-runtime
      # so systemd --user's dbus.socket and cleanup never unlink or overwrite the
      # live host $session/bus owned by org.waycompose.session-services.
      gnome_runtime="$session/gnome-runtime"
      mgr_sock="$session/wc-hl-gnome.mgr.sock"
      bridge_sock="$session/gnome-window-bridge.sock"
      gnome_res="''${HL_GNOME_RES:-1280x800}"
      mkdir -p "$HOME/.local/share/applications" "$HOME/.local/share/icons" "$HOME/.config"
      mkdir -p "$gnome_runtime/systemd/user/org.gnome.Shell@.service.d" \
               "$gnome_runtime/systemd/user/org.gnome.Shell@wayland.service.d"
      chmod 700 "$gnome_runtime" 2>/dev/null || true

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
            "$session/run/waycompose-session-id" \
            "$session/run/dbus/system_bus_socket" \
            "$gnome_runtime/bus" \
            "$gnome_runtime/wayland-0" "$gnome_runtime/wayland-0.lock" \
            "$gnome_runtime/pipewire-0" "$gnome_runtime/pipewire-0.lock" \
            "$gnome_runtime/pipewire-0-manager" "$gnome_runtime/pipewire-0-manager.lock"

      mgr_args=(
        --socket "$mgr_sock"
        --name gnome
        --sync-macos-apps "$HOME/.local/share"
        --launcher-bin /usr/bin/wc-macos-app-launch
      )
      if [[ "$kms_mode" == "1" && -S "$session/wayland-0" ]]; then
        mgr_args+=(
          --kms-wayland-socket "$session/wayland-0"
          --kms-size "$gnome_res"
          --kms-title "Waycompose GNOME"
          --kms-app-id "org.waycompose.gnome"
        )
      fi

      ${hlContainerTools}/bin/wc-hl-manager "''${mgr_args[@]}" \
        >"$session/hl-gnome-manager.log" 2>&1 &
      mgr_pid=$!
      echo "$mgr_pid" > "$session/wc-hl-gnome.mgr.pid"

      bridge_pid= hw_dbus_pid= sysdbus_pid= systemd1_pid= logind_pid= session_leader_pid= accounts_pid= upower_pid= polkit_pid= systemd_pid= session_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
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
        rm -f "$session/wc-hl-gnome.mgr.pid" "$mgr_sock" "$bridge_sock" \
              "$session/run/waycompose-session-id" \
              "$session/run/waycompose-systemd1-ready" \
              "$session/run/dbus/system_bus_socket" \
              "$gnome_runtime/bus" \
              "$gnome_runtime/pipewire-0" "$gnome_runtime/pipewire-0.lock" \
              "$gnome_runtime/pipewire-0-manager" "$gnome_runtime/pipewire-0-manager.lock"
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; sleep 0.05; done
      [[ -S "$mgr_sock" ]] || { echo "wc-hl-manager failed to open $mgr_sock" >&2; exit 1; }

      unset DISPLAY XAUTHORITY
      export HL_CONTAINER_SOCKET="$mgr_sock"
      if [[ "$kms_mode" == "0" && -S "$session/wayland-0" ]]; then
        export WAYLAND_DISPLAY="/run/waycompose-host/wayland-0"
      else
        unset WAYLAND_DISPLAY
      fi
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
      export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
      [[ -S "$session/wayland-0.prime" ]] && export WC_HL_PRIME="$session/wayland-0.prime"
      [[ -S "$session/sv-gpu.relay" ]] && export WC_HL_RELAY="$session/sv-gpu.relay"
      [[ -S "$session/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$session/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      # 1. Container root initialization: run unmodified systemd-tmpfiles to
      #    create root-owned /tmp/.X11-unix (01777) and standard tmpfiles.
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp \
        >"$session/hl-gnome-tmpfiles.log" 2>&1 || true

      # 2. Container root system D-Bus daemon (/run/dbus/system_bus_socket).
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile \
        >"$session/hl-gnome-system-dbus.log" 2>&1 &
      sysdbus_pid=$!
      for _ in $(seq 1 100); do
        [[ -S "$session/run/dbus/system_bus_socket" ]] && break
        kill -0 "$sysdbus_pid" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$session/run/dbus/system_bus_socket" ]] || {
        echo "darwin-subsystem-linux-gnome: system dbus-daemon did not create /run/dbus/system_bus_socket" >&2
        exit 1
      }

      # Own both names before Shell initializes its NMClient and BlueZ proxies.
      hw_log="$session/hl-gnome-hw-dbus.log"
      : > "$hw_log"
      ${hlContainerTools}/bin/wc-macos-hw-dbus \
        --system-bus "$session/run/dbus/system_bus_socket" >"$hw_log" 2>&1 &
      hw_dbus_pid=$!
      for _ in $(seq 1 100); do
        grep -qx ready "$hw_log" && break
        kill -0 "$hw_dbus_pid" 2>/dev/null || break
        sleep 0.05
      done
      if ! grep -qx ready "$hw_log"; then
        echo "darwin-subsystem-linux-gnome: hardware bridge unavailable, see $hw_log" >&2
      fi

      # 2b. Lightweight org.freedesktop.systemd1 system-bus responder so
      #     unmodified systemd-logind's StartUnit / StartTransientUnit calls
      #     (user-runtime-dir@.service, user@.service, session-*.scope)
      #     succeed cleanly without a PID 1 systemd.
      rm -f "$session/run/waycompose-systemd1-ready"
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        /run/waycompose-systemd1-ready \
        >"$session/hl-gnome-systemd1.log" 2>&1 &
      systemd1_pid=$!
      for _ in $(seq 1 80); do
        [[ -f "$session/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1_pid" 2>/dev/null || break
        sleep 0.05
      done

      # 3. Container root system daemons GNOME talks to on the system bus.
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.systemd}/lib/systemd/systemd-logind \
        >"$session/hl-gnome-logind.log" 2>&1 &
      logind_pid=$!

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.accountsservice}/libexec/accounts-daemon \
        >"$session/hl-gnome-accounts.log" 2>&1 &
      accounts_pid=$!

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.upower}/libexec/upowerd \
        >"$session/hl-gnome-upower.log" 2>&1 &
      upower_pid=$!

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug \
        >"$session/hl-gnome-polkit.log" 2>&1 &
      polkit_pid=$!

      # 3b. Register an active login1.Session on seat0 (CanGraphical=yes, CanTTY=no)
      #     keeping logind's fifo_fd open so gnome-shell can call TakeControl/TakeDevice.
      if [[ "$kms_mode" == "1" ]]; then
        for _ in $(seq 1 80); do
          if HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
              ${guestApps.systemd}/bin/busctl --system status org.freedesktop.login1 \
              >/dev/null 2>&1; then
            break
          fi
          kill -0 "$logind_pid" 2>/dev/null || break
          sleep 0.05
        done
        HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
          ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-logind-session.mjs \
          "$uid" /run/waycompose-session-id \
          >"$session/hl-gnome-session-leader.log" 2>&1 &
        session_leader_pid=$!
        for _ in $(seq 1 100); do
          [[ -s "$session/run/waycompose-session-id" ]] && break
          kill -0 "$session_leader_pid" 2>/dev/null || break
          sleep 0.05
        done
        if [[ -s "$session/run/waycompose-session-id" ]]; then
          export XDG_SESSION_ID="$(tr -d '\r\n' < "$session/run/waycompose-session-id")"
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
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
        ${guestApps.systemd}/lib/systemd/systemd --user \
        --log-level=info --log-target=console \
        >"$session/hl-gnome-systemd-user.log" 2>&1 &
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

      if [[ "$kms_mode" == "1" && -n "''${XDG_SESSION_ID:-}" ]]; then
        for _ in $(seq 1 40); do
          if ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
              ${guestApps.systemd}/bin/systemctl --user set-environment \
                "XDG_SESSION_ID=$XDG_SESSION_ID" \
                XDG_SEAT=seat0 \
                XDG_VTNR=0 \
              >/dev/null 2>&1; then
            break
          fi
          kill -0 "$systemd_pid" 2>/dev/null || break
          sleep 0.05
        done
      fi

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
          for _ in $(seq 1 200); do [[ -S "$gnome_runtime/wayland-0" ]] && break; sleep 0.1; done
          if [[ -S "$gnome_runtime/wayland-0" ]]; then
            exec ${hlContainerTools}/bin/wc-macos-window-bridge \
              --session "$gnome_runtime" \
              --kwin-socket "$gnome_runtime/wayland-0" \
              --bridge-socket "$bridge_sock" \
              --dbus-socket "$gnome_runtime/bus"
          fi
        ) >"$session/hl-gnome-window-bridge.log" 2>&1 &
        bridge_pid=$!
      fi

      ${gnomeRunner}/bin/wc-hl-gnome-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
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
        if [[ $status -ne 0 ]]; then
          for f in broker comp mgr tmpfiles sysdbus hw-dbus systemd1 logind systemd-user gsess; do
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

      mkdir -p "$T/run/gnome-runtime/systemd/user/org.gnome.Shell@.service.d" \
               "$T/run/gnome-runtime/systemd/user/org.gnome.Shell@wayland.service.d"
      chmod 700 "$T/run/gnome-runtime"
      for d in \
        "$T/run/gnome-runtime/systemd/user/org.gnome.Shell@.service.d" \
        "$T/run/gnome-runtime/systemd/user/org.gnome.Shell@wayland.service.d"; do
        cat > "$d/20-waycompose-headless.conf" <<'EOF'
      [Service]
      StandardOutput=inherit
      StandardError=inherit
      ExecStart=
      ExecStart=${guestApps.gnome-shell}/bin/gnome-shell --mode=waycompose --headless --virtual-monitor 1280x800
      EOF
      done

      ${lib.optionalString (gpuFixtureTools != null && kosmickrisp != null) ''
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
      ''}

      mgr_sock="$T/run/wc-hl-gnome.mgr.sock"
      ${hlContainerTools}/bin/wc-hl-manager --socket "$mgr_sock" --name gnome-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; sleep 0.05; done
      [[ -S "$mgr_sock" ]]

      unset DISPLAY XAUTHORITY WAYLAND_DISPLAY
      export HOME="$T/home" HL_CONTAINER_SOCKET="$mgr_sock" HL_TIMEOUT=110
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      [[ -S "$T/run/wayland-0.prime" ]] && export WC_HL_PRIME="$T/run/wayland-0.prime"
      [[ -S "$T/run/sv-gpu.relay" ]] && export WC_HL_RELAY="$T/run/sv-gpu.relay"
      [[ -S "$T/run/sv-gpu" ]] && export SV_SOCKET="/run/waycompose-host/sv-gpu"
      [[ -S "$T/run/sv-gpu.bell" ]] && export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.systemd}/bin/systemd-tmpfiles --create --prefix=/tmp >"$T/tmpfiles.log" 2>&1

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile >"$T/sysdbus.log" 2>&1 & sysdbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/run/dbus/system_bus_socket" ]] && break; kill -0 "$sysdbus" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$T/run/run/dbus/system_bus_socket" ]]

      # Own NetworkManager / BlueZ / PowerProfiles before Shell initializes proxies.
      : > "$T/hw-dbus.log"
      ${hlContainerTools}/bin/wc-macos-hw-dbus \
        --system-bus "$T/run/run/dbus/system_bus_socket" >"$T/hw-dbus.log" 2>&1 & hw_dbus=$!
      for _ in $(seq 1 100); do
        grep -qx ready "$T/hw-dbus.log" && break
        kill -0 "$hw_dbus" 2>/dev/null || break
        sleep 0.05
      done

      # Own org.freedesktop.systemd1 on the system bus before systemd-logind starts
      # so D-Bus activation does not fall through to /bin/false (exit status 1).
      rm -f "$T/run/run/waycompose-systemd1-ready"
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
        /run/waycompose-systemd1-ready >"$T/systemd1.log" 2>&1 & systemd1=$!
      for _ in $(seq 1 80); do
        [[ -f "$T/run/run/waycompose-systemd1-ready" ]] && break
        kill -0 "$systemd1" 2>/dev/null || break
        sleep 0.05
      done
      [[ -f "$T/run/run/waycompose-systemd1-ready" ]] || { echo "wc-systemd1-shim did not become ready" >&2; exit 1; }

      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.systemd}/lib/systemd/systemd-logind >"$T/logind.log" 2>&1 & logind=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.accountsservice}/libexec/accounts-daemon >"$T/accounts.log" 2>&1 & accounts=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.upower}/libexec/upowerd >"$T/upower.log" 2>&1 & upower=$!
      HL_VIRTUAL_ROOT=1 ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.polkit.out}/lib/polkit-1/polkitd --no-debug >"$T/polkit.log" 2>&1 & polkit=$!

      guest_mgr_sock="/run/waycompose-host/wc-hl-gnome.mgr.sock"
      ${gnomeRunner}/bin/wc-hl-gnome-runner "$T/run" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
        ${guestApps.systemd}/lib/systemd/systemd --user --log-level=info --log-target=console \
        >"$T/systemd-user.log" 2>&1 & systemd_u=$!
      for _ in $(seq 1 150); do [[ -S "$T/run/gnome-runtime/bus" ]] && break; kill -0 "$systemd_u" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/run/gnome-runtime/bus" ]]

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
