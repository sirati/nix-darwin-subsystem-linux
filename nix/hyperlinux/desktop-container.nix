# Full ARM64 Linux container sysroot, product launchers (desktop/KWin/Lepton),
# and bounded end-to-end hardware verification tests for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS.
{ pkgs, guest, guestApps, native, hl, hlContainerTools, gpuFixtureTools,
  kosmickrisp, compositor, sessionServices, guestIcd, guestMesa,
  guestFontsConf, waylandGpuClients, waylandGpuController, guestMacosAppLaunch,
  arm32Qemu ? import ./arm32-exec.nix { inherit pkgs; } }:
let
  lib = pkgs.lib;

  crossEventfdClient = guest.callPackage ./client-probe.nix {
    programName = "hl-cross-eventfd-client";
    source = ./cross-eventfd-client.c;
  };
  binderLeptonClient = guest.callPackage ./client-probe.nix {
    programName = "hl-binder-lepton-client";
    source = ./binder-lepton-client.c;
  };
  iptablesRestoreStub = guest.callPackage ./client-probe.nix {
    programName = "iptables-restore-stub";
    source = ./iptables-restore-stub.c;
    linkFlags = [ "-nostdlib" "-static" "-fno-stack-protector" ];
  };

  plasmaDesktopPackages = [
    guestApps.kdePackages.kwin
    guestApps.kdePackages.plasma-workspace
    guestApps.kdePackages.plasma-desktop
    guestApps.kdePackages.konsole
    guestApps.kdePackages.dolphin
    guestApps.kdePackages.systemsettings
    guestApps.kdePackages.breeze
    guestApps.kdePackages.breeze-icons
    guestApps.kdePackages.qqc2-breeze-style
    guestApps.kdePackages.qqc2-desktop-style
    guestApps.kdePackages.plasma-integration
    guestApps.kdePackages.plasma5support
    guestApps.kdePackages.plasma-pa
    guestApps.kdePackages.plasma-nm
    guestApps.kdePackages.networkmanager-qt
    guestApps.kdePackages.bluedevil
    guestApps.kdePackages.bluez-qt
    guestApps.kdePackages.plasma-activities
    guestApps.kdePackages.plasma-activities-stats
    guestApps.kdePackages.kirigami.unwrapped
    guestApps.kdePackages.kirigami-addons
    guestApps.kdePackages.kdeclarative
    guestApps.kdePackages.kcmutils
    guestApps.kdePackages.kquickcharts
    guestApps.kdePackages.kio-extras
    guestApps.kdePackages.kpipewire
    guestApps.kdePackages.libksysguard
    guestApps.kdePackages.sonnet
    guestApps.kdePackages.kde-cli-tools
    guestApps.kdePackages.kservice
    guestApps.kdePackages.kio
    guestApps.kdePackages.kded
    guestApps.kdePackages.kglobalacceld
    guestApps.kdePackages.milou
    guestApps.kdePackages.libplasma
    guestApps.kdePackages.kactivitymanagerd
    guestApps.shared-mime-info
    guestApps.hicolor-icon-theme
    guestApps.sound-theme-freedesktop
    guestApps.desktop-file-utils
  ];

  # Use direct store paths rather than symlinkJoin (lndir): KF6 KPackage
  # canonicalizes package roots and rejects symlinks escaping the joined dir
  # with "Path traversal attempt detected".
  plasmaDataDirs = lib.concatMapStringsSep ":" (p: "${p}/share") plasmaDesktopPackages;
  plasmaConfigDirs = lib.concatMapStringsSep ":" (p: "${p}/etc/xdg") plasmaDesktopPackages;
  plasmaPluginPaths = lib.concatMapStringsSep ":" (p: "${p}/lib/qt-6/plugins") plasmaDesktopPackages;
  plasmaQmlPaths = lib.concatMapStringsSep ":" (p: "${p}/lib/qt-6/qml") plasmaDesktopPackages;
  plasmaIconDirs = lib.concatMapStringsSep ":" (p: "${p}/share/icons") plasmaDesktopPackages;
  plasmaBinPath = lib.makeBinPath plasmaDesktopPackages;

  guestCliPackages = [
    guestApps.coreutils
    guestApps.util-linux
    guestApps.bashInteractive
    guestApps.gnused
    guestApps.gnugrep
    guestApps.gawk
    guestApps.findutils
    guestApps.procps
    guestApps.inetutils
    guestApps.which
    guestApps.less
    guestApps.diffutils
    guestApps.file
    guestApps.iproute2
    guestApps.htop
    guestApps.btop
  ];
  guestCliBinPath = lib.makeBinPath guestCliPackages;
  guestPath = "${plasmaBinPath}:${guestCliBinPath}:${guestApps.systemd}/bin:${guestApps.dbus}/bin:${guestApps.pipewire}/bin:${guestApps.xwayland-satellite}/bin:${guestApps.xwayland}/bin:${guestApps.xkbcomp}/bin:${guestApps.xdpyinfo}/bin:${guestApps.xhost}/bin:/bin:/usr/bin";

  guestCorePackages = [
    guestApps.glibc
    guestApps.ncurses
    guestApps.systemd
    guestApps.dbus
    guestApps.pipewire
    guestApps.xwayland-satellite
    guestApps.xwayland
    guestApps.xkbcomp
    guestApps.xkeyboard_config
    guestApps.xdpyinfo
    guestApps.xhost
    guestApps.waydroid
    waylandGpuClients
    crossEventfdClient
    binderLeptonClient
    guestMacosAppLaunch
    guestIcd
    guestMesa
  ] ++ guestCliPackages ++ plasmaDesktopPackages;

  closure = pkgs.closureInfo { rootPaths = guestCorePackages; };

  # Minimal PipeWire 1.6.x daemon config for container IPC + null sink.
  pipewireTestConf = pkgs.writeText "waycompose-pipewire-test.conf" ''
    context.properties = {
      core.daemon = true
      core.name = pipewire-0
      support.dbus = false
      default.clock.rate = 48000
      default.clock.quantum = 1024
    }
    context.spa-libs = {
      support.* = support/libspa-support
      audio.convert.* = audioconvert/libspa-audioconvert
    }
    context.modules = [
      { name = libpipewire-module-protocol-native }
      { name = libpipewire-module-access }
      { name = libpipewire-module-client-node }
      { name = libpipewire-module-adapter }
      { name = libpipewire-module-spa-node-factory }
    ]
    context.objects = [
      {
        factory = adapter
        args = {
          factory.name = support.null-audio-sink
          node.name = "waycompose-null-sink"
          node.description = "Waycompose Virtual Audio Sink"
          media.class = "Audio/Sink"
          audio.position = [ FL FR ]
        }
      }
    ]
  '';

  # Product PipeWire config that tunnels Linux audio into macOS CoreAudio PulseAudio.
  pipewireDesktopConf = pkgs.writeText "waycompose-pipewire-desktop.conf" ''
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
    }
    context.modules = [
      { name = libpipewire-module-protocol-native }
      { name = libpipewire-module-access }
      { name = libpipewire-module-client-node }
      { name = libpipewire-module-adapter }
      { name = libpipewire-module-spa-node-factory }
      {
        name = libpipewire-module-pulse-tunnel
        flags = [ ifexists nofail ]
        args = {
          tunnel.mode = sink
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
          tunnel.mode = source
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

  # Native bridge connections authenticate as virtual root via SO_PEERCRED.
  dbusSystemConf = pkgs.writeText "waycompose-desktop-dbus-system.conf" ''
    <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    <busconfig>
      <type>system</type>
      <auth>EXTERNAL</auth>
      <listen>unix:path=/run/dbus/system_bus_socket</listen>
      <policy context="default">
        <allow user="*"/>
        <deny own="*"/>
        <deny send_type="method_call"/>
        <allow send_destination="org.freedesktop.DBus"/>
        <allow send_destination="org.freedesktop.NetworkManager"/>
        <allow send_destination="org.bluez"/>
        <allow send_destination="org.freedesktop.UPower"/>
        <allow send_type="signal"/>
        <allow send_requested_reply="true" send_type="method_return"/>
        <allow send_requested_reply="true" send_type="error"/>
        <allow receive_sender="*"/>
      </policy>
      <policy user="root">
        <allow own="org.freedesktop.NetworkManager"/>
        <allow own="org.bluez"/>
        <allow own="org.freedesktop.UPower"/>
        <allow send_type="method_call"/>
      </policy>
    </busconfig>
  '';

  dbusSessionConf = pkgs.writeText "waycompose-dbus-session.conf" ''
    <!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
     "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
    <busconfig>
      <type>session</type>
      <keep_umask/>
      <auth>EXTERNAL</auth>
      <listen>unix:tmpdir=/tmp</listen>
      <standard_session_servicedirs/>
      <policy context="default">
        <allow send_destination="*" eavesdrop="true"/>
        <allow eavesdrop="true"/>
        <allow own="*"/>
      </policy>
    </busconfig>
  '';

  desktopSysroot = pkgs.runCommand "waycompose-hl-desktop-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share/X11" "$out/usr/share/terminfo" "$out/home/user" \
      "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/dri" "$out/dev/binderfs" \
      "$out/sys/dev/char" "$out/sys/class/drm" "$out/sys/fs/cgroup" \
      "$out/sys/bus/pci/devices" "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128" \
      "$out/sys/devices/system/cpu" \
      "$out/etc/fonts" "$out/etc/dbus-1" "$out/etc/pipewire" "$out/etc/systemd/user" "$out/etc/profiles" "$out/etc/static" \
      "$out/run/opengl-driver/share/glvnd/egl_vendor.d" \
      "$out/run/opengl-driver/share/vulkan/icd.d" \
      "$out/run/opengl-driver/lib/gbm" \
      "$out/run/opengl-driver/lib/dri" \
      "$out/run/systemd/system" \
      "$out/tmp" "$out/var/tmp"

    # DRM render node + PCI sysfs identity for stock libdrm / Mesa Zink.
    touch "$out/dev/dri/renderD128"
    touch "$out/dev/binder" "$out/dev/hwbinder" "$out/dev/vndbinder" "$out/dev/ashmem"
    touch "$out/dev/binderfs/binder" "$out/dev/binderfs/hwbinder" "$out/dev/binderfs/vndbinder"
    pci="$out/sys/devices/pci0000:00/0000:00:02.0"
    printf '0x1af4\n' > "$pci/vendor"
    printf '0x1050\n' > "$pci/device"
    printf '0x1af4\n' > "$pci/subsystem_vendor"
    printf '0x1050\n' > "$pci/subsystem_device"
    printf '0x030000\n' > "$pci/class"
    printf '0x00\n' > "$pci/revision"
    printf 'DRIVER=svdrm\nPCI_ID=1AF4:1050\nPCI_SUBSYS_ID=1AF4:1050\nPCI_SLOT_NAME=0000:00:02.0\n' > "$pci/uevent"
    printf '226:128\n' > "$pci/drm/renderD128/dev"
    printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n' > "$pci/drm/renderD128/uevent"
    ln -s ../../../bus/pci "$pci/subsystem"
    ln -s ../.. "$pci/drm/renderD128/device"
    ln -s ../../../../../class/drm "$pci/drm/renderD128/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/dev/char/226:128"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/class/drm/renderD128"
    ln -s ../../../devices/pci0000:00/0000:00:02.0 "$out/sys/bus/pci/devices/0000:00:02.0"

    # Keep complete ARM64 Linux ELF closure referenced in the store.
    cp ${closure}/store-paths "$out/store-paths"
    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${guestMacosAppLaunch}/bin/wc-macos-app-launch "$out/usr/bin/wc-macos-app-launch"
    ln -s ${guestApps.kdePackages.dolphin}/bin/dolphin "$out/usr/bin/dolphin"
    ln -s ${guestApps.kdePackages.systemsettings}/bin/systemsettings "$out/usr/bin/systemsettings"
    ln -s ${guestApps.kdePackages.konsole}/bin/konsole "$out/usr/bin/konsole"
    ln -s ${guestApps.htop}/bin/htop "$out/usr/bin/htop"
    ln -s ${guestApps.btop}/bin/btop "$out/usr/bin/btop"
    ln -s ${guestApps.coreutils}/bin/echo "$out/bin/echo"
    ln -s ${guestApps.coreutils}/bin/true "$out/bin/true"
    ln -s ${guestApps.coreutils}/bin/sleep "$out/bin/sleep"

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

    # Fonts, XKB, terminfo, D-Bus, PipeWire, and systemd container identity.
    ln -s ${guestFontsConf} "$out/etc/fonts/fonts.conf"
    ln -s ${guestApps.xkeyboard_config}/share/X11/xkb "$out/usr/share/X11/xkb"
    # Copy only lowercase/digit terminfo subdirs (skipping uppercase A/E/L/M/N/P/Q/X)
    # so macOS case-insensitive APFS does not rename x/ via nix-case-hack.
    (
      export LC_ALL=C
      for d in "${guestApps.ncurses}/share/terminfo"/[a-z0-9]; do
        [ -d "$d" ] && cp -rL --no-preserve=mode "$d" "$out/usr/share/terminfo/"
      done
    )
    ln -s ${dbusSystemConf} "$out/etc/dbus-1/system.conf"
    ln -s ${dbusSessionConf} "$out/etc/dbus-1/session.conf"
    ln -s ${pipewireTestConf} "$out/etc/pipewire/pipewire-test.conf"
    ln -s ${pipewireDesktopConf} "$out/etc/pipewire/pipewire.conf"
    ln -s ${guestApps.tzdata}/share/zoneinfo/UTC "$out/etc/localtime"

    printf '0123456789abcdef0123456789abcdef\n' > "$out/etc/machine-id"
    cat > "$out/etc/os-release" <<'EOF'
    NAME="Darwin Subsystem for Linux"
    ID=darwin-subsystem-linux
    PRETTY_NAME="Darwin Subsystem for Linux (ARM64, rootless containerized system)"
    EOF
    cat > "$out/etc/hosts" <<'EOF'
    127.0.0.1 localhost
    ::1 localhost
    EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    hosts: files dns
    EOF
    touch "$out/etc/passwd" "$out/etc/group" "$out/etc/resolv.conf"
    # systemd --user's manager_default_environment() unconditionally overwrites
    # PATH with Nixpkgs' defaultPathNormal (only systemd/bin) and unsets
    # XDG_SEAT/XDG_VTNR/XDG_SESSION_*. Restore them for all user units and
    # transient scopes (e.g. KIO launching dolphin/systemsettings from Plasma).
    cat > "$out/etc/systemd/user.conf" <<'EOF'
    [Manager]
    DefaultEnvironment="DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"
    DefaultEnvironment="PATH=${guestPath}"
    DefaultEnvironment="XDG_SEAT=seat0"
    DefaultEnvironment="XDG_VTNR=1"
    DefaultEnvironment="XDG_SESSION_ID=1"
    DefaultEnvironment="XDG_SESSION_CLASS=user"
    DefaultEnvironment="XDG_SESSION_TYPE=wayland"
    DefaultEnvironment="XDG_SESSION_DESKTOP=KDE"
    EOF
    cat > "$out/etc/systemd/user/basic.target" <<'EOF'
    [Unit]
    Description=Basic System
    DefaultDependencies=no
    EOF
    cat > "$out/etc/systemd/user/shutdown.target" <<'EOF'
    [Unit]
    Description=Shutdown
    DefaultDependencies=no
    RefuseManualStart=yes
    EOF
    cat > "$out/etc/systemd/user/exit.target" <<'EOF'
    [Unit]
    Description=Exit the Session
    DefaultDependencies=no
    Requires=systemd-exit.service
    After=systemd-exit.service
    AllowIsolate=yes
    EOF
    cat > "$out/etc/systemd/user/systemd-exit.service" <<'EOF'
    [Unit]
    Description=Exit the Session
    DefaultDependencies=no
    Requires=shutdown.target
    After=shutdown.target
    SuccessAction=exit-force

    [Service]
    Type=oneshot
    ExecStart=/bin/true
    Slice=-.slice
    EOF
    cat > "$out/etc/systemd/user/sockets.target" <<'EOF'
    [Unit]
    Description=Sockets
    DefaultDependencies=no
    EOF
    cat > "$out/etc/systemd/user/default.target" <<'EOF'
    [Unit]
    Description=Waycompose User Session Target
    DefaultDependencies=no
    Wants=basic.target dbus.socket dbus.service
    EOF
    cat > "$out/etc/systemd/user/dbus.socket" <<'EOF'
    [Unit]
    Description=D-Bus User Message Bus Socket
    DefaultDependencies=no
    Conflicts=shutdown.target
    Before=shutdown.target

    [Socket]
    ListenStream=%t/bus
    EOF
    cat > "$out/etc/systemd/user/dbus.service" <<'EOF'
    [Unit]
    Description=D-Bus User Message Bus
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    ExecStart=${guestApps.dbus}/bin/dbus-daemon --address=systemd: --nofork --nopidfile --config-file=/etc/dbus-1/session.conf
    TimeoutStopSec=3s
    EOF
    # Install unmodified-KWin 6 JavaScript proxy-window bridge plugin.
    mkdir -p "$out/usr/share/kwin/scripts/waycompose-window-bridge/contents/code"
    cp ${./kwin-bridge-script/metadata.json} "$out/usr/share/kwin/scripts/waycompose-window-bridge/metadata.json"
    cp ${./kwin-bridge-script/contents/code/main.js} "$out/usr/share/kwin/scripts/waycompose-window-bridge/contents/code/main.js"

    # Full systemd --user KDE Plasma 6 desktop session units.
    cat > "$out/etc/systemd/user/waycompose-desktop.target" <<'EOF'
    [Unit]
    Description=Waycompose KDE Plasma 6 Desktop Session
    DefaultDependencies=no
    Wants=basic.target pipewire.service xwayland-satellite.service plasma-kwin_wayland.service plasma-kactivitymanagerd.service plasma-kded6.service plasma-plasmashell.service
    EOF
    cat > "$out/etc/systemd/user/pipewire.service" <<'EOF'
    [Unit]
    Description=PipeWire Multimedia Service (CoreAudio Bridge)
    DefaultDependencies=no
    PartOf=plasma-kwin_wayland.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    Environment=PIPEWIRE_RUNTIME_DIR=%t
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c '${guestApps.coreutils}/bin/mkdir -p "%t"; ${guestApps.coreutils}/bin/rm -f "%t/pipewire-0" "%t/pipewire-0.lock" "%t/pipewire-0-manager" "%t/pipewire-0-manager.lock"'
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'exec ${guestApps.pipewire}/bin/pipewire -c /etc/pipewire/pipewire.conf >"%t/hl-pipewire.log" 2>&1'
    Restart=on-failure
    RestartSec=1s
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/xwayland-satellite.service" <<'EOF'
    [Unit]
    Description=Rootless Xwayland Satellite (:0)
    DefaultDependencies=no
    After=plasma-kwin_wayland.service
    PartOf=plasma-kwin_wayland.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    UnsetEnvironment=DISPLAY
    Environment=WAYLAND_DISPLAY=kwin-0
    Environment=RUST_LOG=info
    Environment=RUST_BACKTRACE=1
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c '${guestApps.coreutils}/bin/mkdir -p /tmp/.X11-unix; ${guestApps.coreutils}/bin/rm -f /tmp/.X11-unix/X0 /tmp/.X0-lock; i=0; while [ $i -lt 150 ]; do [ -S "%t/kwin-0" ] && { /bin/sleep 0.5; exit 0; }; /bin/sleep 0.1; i=$((i+1)); done; exit 1'
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'exec ${guestApps.xwayland-satellite}/bin/xwayland-satellite :0 >"%t/hl-xwayland.log" 2>&1'
    Restart=on-failure
    RestartSec=1s
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/plasma-kwin_wayland.service" <<'EOF'
    [Unit]
    Description=KDE KWin Wayland Compositor
    DefaultDependencies=no
    Conflicts=shutdown.target
    Before=shutdown.target
    SuccessAction=exit
    FailureAction=exit

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    Environment=WAYLAND_DISPLAY=wayland-0
    Environment=HL_CONTAINER_SOCKET=%t/wc-hl-desktop.mgr.sock
    Environment=KWIN_RENDER_NODES=/dev/dri/renderD128
    Environment=KWIN_DISABLE_VULKAN=1
    Environment=KWIN_NO_TIMER_QUERY=1
    Environment=XCURSOR_THEME=breeze_cursors
    Environment=XCURSOR_SIZE=24
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'exec ${guestApps.kdePackages.kwin}/bin/kwin_wayland --wayland-display wayland-0 --socket kwin-0 --width 1280 --height 800 --no-lockscreen --no-global-shortcuts 2>"%t/hl-kwin.log"'
    Restart=no
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/plasma-kactivitymanagerd.service" <<'EOF'
    [Unit]
    Description=KDE Activity Manager Daemon
    DefaultDependencies=no
    After=plasma-kwin_wayland.service
    PartOf=plasma-kwin_wayland.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    Environment=WAYLAND_DISPLAY=kwin-0
    Environment=QT_QPA_PLATFORM=wayland
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c 'i=0; while [ $i -lt 150 ]; do [ -S "%t/kwin-0" ] && exit 0; /bin/sleep 0.1; i=$((i+1)); done; exit 1'
    ExecStart=${guestApps.kdePackages.kactivitymanagerd}/libexec/kactivitymanagerd
    Restart=on-failure
    RestartSec=1s
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/plasma-kded6.service" <<'EOF'
    [Unit]
    Description=KDE Daemon 6
    DefaultDependencies=no
    After=plasma-kwin_wayland.service
    PartOf=plasma-kwin_wayland.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    Environment=WAYLAND_DISPLAY=kwin-0
    Environment=HL_CONTAINER_SOCKET=%t/wc-hl-desktop.mgr.sock
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c 'i=0; while [ $i -lt 150 ]; do [ -S "%t/kwin-0" ] && exit 0; /bin/sleep 0.1; i=$((i+1)); done; exit 1'
    ExecStart=${guestApps.kdePackages.kded}/bin/kded6
    Restart=on-failure
    RestartSec=1s
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/plasma-plasmashell.service" <<'EOF'
    [Unit]
    Description=KDE Plasma 6 Desktop Shell
    DefaultDependencies=no
    After=plasma-kwin_wayland.service plasma-kactivitymanagerd.service plasma-kded6.service
    PartOf=plasma-kwin_wayland.service
    Conflicts=shutdown.target
    Before=shutdown.target

    [Service]
    StandardOutput=inherit
    StandardError=inherit
    Environment=WAYLAND_DISPLAY=kwin-0
    Environment=DISPLAY=:0
    Environment=QT_QPA_PLATFORM=wayland
    Environment=XDG_MENU_PREFIX=plasma-
    Environment=QT_WAYLAND_RECONNECT=1
    Environment=XCURSOR_THEME=breeze_cursors
    Environment=XCURSOR_SIZE=24
    Environment=HL_CONTAINER_SOCKET=%t/wc-hl-desktop.mgr.sock
    Environment="PATH=${guestPath}"
    ExecStartPre=${guestApps.bashInteractive}/bin/bash -c 'i=0; while [ $i -lt 200 ]; do [ -S "%t/kwin-0" ] && break; /bin/sleep 0.1; i=$((i+1)); done; ${guestApps.systemd}/bin/systemctl --user set-environment WAYLAND_DISPLAY=kwin-0 DISPLAY=:0 XDG_MENU_PREFIX=plasma- HL_CONTAINER_SOCKET=%t/wc-hl-desktop.mgr.sock PATH=${guestPath} || true; ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd WAYLAND_DISPLAY=kwin-0 DISPLAY=:0 XDG_MENU_PREFIX=plasma- HL_CONTAINER_SOCKET=%t/wc-hl-desktop.mgr.sock PATH=${guestPath} || true; i=0; while [ $i -lt 100 ]; do out=$(${guestApps.dbus}/bin/dbus-send --session --print-reply --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner string:org.kde.ActivityManager 2>/dev/null || true); case "$out" in *"boolean true"*) break;; esac; /bin/sleep 0.1; i=$((i+1)); done; ${guestApps.kdePackages.kservice}/bin/kbuildsycoca6 --noincremental || true'
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'exec ${guestApps.kdePackages.plasma-workspace}/bin/plasmashell --no-respawn 2>"%t/hl-plasmashell.log"'
    Restart=on-failure
    RestartSec=1s
    TimeoutStopSec=3s
    EOF
    cat > "$out/etc/systemd/user/waycompose-probe.service" <<'EOF'
    [Unit]
    Description=Waycompose systemd probe unit

    [Service]
    Type=oneshot
    ExecStart=/bin/true
    EOF
  '';

  # Generate a live /etc/resolv.conf from macOS (/private/var/run/resolv.conf
  # or scutil --dns) with public DNS fallback so container/host Linux apps and
  # Android native tools resolve hostnames cleanly.
  hostResolvConfHelper = ''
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
        if command -v scutil >/dev/null 2>&1; then
          scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\][[:space:]]*:[[:space:]]*/ { ns = $NF; if (ns != "" && !seen[ns]++) print "nameserver " ns }' > "$tmp" || true
        fi
      fi
      if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' "$tmp" 2>/dev/null; then
        printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$tmp"
      fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$dest"
    }
  '';

  # Populate a cached Linux /sys/devices/system/cpu topology directory matching
  # the host macOS logical CPU count so Linux tools like htop, lscpu, and nproc
  # see every Apple Silicon core instead of falling back to 1 core.
  sysCpuHelper = ''
    ensure_sys_cpu() {
      local sys_cpu="$1"
      if [[ -f "$sys_cpu/.ncpu" && -f "$sys_cpu/possible" && -f "$sys_cpu/cpu0/online" ]]; then
        return 0
      fi
      local ncpu
      ncpu=$(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo 4)
      case "$ncpu" in
        *[!0-9]*|""|0) ncpu=4 ;;
      esac
      (( ncpu > 64 )) && ncpu=64
      local sys_cpu_tmp="''${sys_cpu}.tmp.$$"
      mkdir -p "$sys_cpu_tmp"
      local range="0"
      if (( ncpu > 1 )); then
        range="0-$((ncpu - 1))"
      fi
      printf '%s\n' "$range" > "$sys_cpu_tmp/present"
      printf '%s\n' "$range" > "$sys_cpu_tmp/online"
      printf '%s\n' "$range" > "$sys_cpu_tmp/possible"
      local i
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
        local sys_cpu_old="''${sys_cpu}.old.$$"
        mv "$sys_cpu" "$sys_cpu_old" 2>/dev/null || true
        if ! mv "$sys_cpu_tmp" "$sys_cpu" 2>/dev/null; then
          find "$sys_cpu_tmp" -depth -delete 2>/dev/null || true
        fi
        find "$sys_cpu_old" -depth -delete 2>/dev/null || true
      elif ! mv "$sys_cpu_tmp" "$sys_cpu" 2>/dev/null; then
        find "$sys_cpu_tmp" -depth -delete 2>/dev/null || true
      fi
    }
  '';

  # Pre-seed Android 13's EthernetConfigStore binary v3 ipconfig.txt for eth0
  # with the live macOS primary IPv4/prefix/gateway and host IPv4 DNS servers
  # (fallback 10.0.2.15/24 gw 10.0.2.2, DNS 1.1.1.1 / 8.8.8.8). Also populates
  # ANDROID_DNS1 and ANDROID_DNS2 for bpfloader.rc property seeding.
  androidEthernetIpConfigHelper = ''
    seed_android_ethernet_ipconfig() {
      local data_root="$1"
      local resolv_file="$2"
      local perl_bin=/usr/bin/perl
      [[ -x "$perl_bin" ]] || perl_bin=$(command -v perl)
      local def_if="" def_gw="" ip_addr="" mask_hex="" prefix="24"
      local route_bin=/sbin/route
      [[ -x "$route_bin" ]] || route_bin=$(command -v route 2>/dev/null || true)
      if [[ -n "$route_bin" ]]; then
        def_if=$("$route_bin" -n get default 2>/dev/null | awk '/interface:/ { print $2; exit }' || true)
        def_gw=$("$route_bin" -n get default 2>/dev/null | awk '/gateway:/ { print $2; exit }' || true)
      fi
      [[ -n "$def_if" ]] || def_if="en0"
      local ifconfig_bin=/sbin/ifconfig
      [[ -x "$ifconfig_bin" ]] || ifconfig_bin=$(command -v ifconfig 2>/dev/null || true)
      if [[ -n "$ifconfig_bin" ]]; then
        read -r ip_addr mask_hex < <(
          "$ifconfig_bin" "$def_if" 2>/dev/null | awk '$1 == "inet" && $2 !~ /^127\./ { print $2, $4; exit }' || true
        )
        if [[ -z "$ip_addr" && "$def_if" != "en0" ]]; then
          read -r ip_addr mask_hex < <(
            "$ifconfig_bin" en0 2>/dev/null | awk '$1 == "inet" && $2 !~ /^127\./ { print $2, $4; exit }' || true
          )
        fi
      fi
      if [[ ! "$ip_addr" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        ip_addr="10.0.2.15"
        prefix="24"
        def_gw="10.0.2.2"
      else
        if [[ "$mask_hex" =~ ^0[xX][0-9a-fA-F]+$ ]]; then
          prefix=$("$perl_bin" -e 'my $m = hex($ARGV[0]); my $c = 0; while ($m) { $c += $m & 1; $m >>= 1; } print ($c > 0 && $c <= 32 ? $c : 24);' "$mask_hex" 2>/dev/null || echo 24)
        fi
        if [[ ! "$def_gw" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
          def_gw="''${ip_addr%.*}.1"
        fi
      fi

      local dns_list=()
      local cand
      local seen_dns="|"
      add_ipv4_dns() {
        local d="$1"
        [[ "$d" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 0
        [[ "$d" == 127.* || "$d" == 0.* ]] && return 0
        case "$seen_dns" in
          *"|$d|"*) return 0 ;;
        esac
        seen_dns="$seen_dns$d|"
        dns_list+=("$d")
      }
      if [[ -r "$resolv_file" ]]; then
        while IFS= read -r cand; do
          add_ipv4_dns "$cand"
        done < <(awk '/^[[:space:]]*nameserver[[:space:]]+/ { print $2 }' "$resolv_file" 2>/dev/null || true)
      fi
      if command -v scutil >/dev/null 2>&1; then
        while IFS= read -r cand; do
          add_ipv4_dns "$cand"
        done < <(scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\][[:space:]]*:[[:space:]]*/ { print $NF }' || true)
      fi
      add_ipv4_dns "1.1.1.1"
      add_ipv4_dns "8.8.8.8"
      if [[ ''${#dns_list[@]} -gt 4 ]]; then
        dns_list=("''${dns_list[@]:0:4}")
      fi
      ANDROID_DNS1="''${dns_list[0]:-1.1.1.1}"
      ANDROID_DNS2="''${dns_list[1]:-8.8.8.8}"

      local eth_dir="$data_root/misc/apexdata/com.android.tethering/misc/ethernet"
      local ipcfg="$eth_dir/ipconfig.txt"
      local tmp="$ipcfg.$$"
      mkdir -p "$eth_dir"
      chmod 755 "$data_root/misc" "$data_root/misc/apexdata" \
        "$data_root/misc/apexdata/com.android.tethering" \
        "$data_root/misc/apexdata/com.android.tethering/misc" "$eth_dir" 2>/dev/null || true

      # Android 13 AOSP IpConfigStore binary v3 (Java DataOutputStream big-endian):
      #   writeInt(3), writeUTF("ipAssignment"), writeUTF("STATIC"),
      #   writeUTF("linkAddress"), writeUTF(ip), writeInt(prefix),
      #   writeUTF("gateway"), writeInt(0), writeInt(1), writeUTF(gw),
      #   (writeUTF("dns"), writeUTF(dns))*,
      #   writeUTF("proxySettings"), writeUTF("NONE"),
      #   writeUTF("id"), writeUTF("eth0"), writeUTF("eos").
      "$perl_bin" -e '
        use strict;
        use warnings;
        my ($out_path, $ip, $prefix, $gw, @dns) = @ARGV;
        open my $fh, ">", $out_path or die "open $out_path: $!";
        binmode $fh;
        my $wint = sub { print $fh pack("N", $_[0]); };
        my $wutf = sub { print $fh pack("n/a*", $_[0]); };
        $wint->(3);
        $wutf->("ipAssignment"); $wutf->("STATIC");
        $wutf->("linkAddress");  $wutf->($ip); $wint->($prefix + 0);
        $wutf->("gateway");      $wint->(0); $wint->(1); $wutf->($gw);
        for my $d (@dns) {
          $wutf->("dns"); $wutf->($d);
        }
        $wutf->("proxySettings"); $wutf->("NONE");
        $wutf->("id");            $wutf->("eth0");
        $wutf->("eos");
        close $fh or die "close $out_path: $!";
      ' "$tmp" "$ip_addr" "$prefix" "$def_gw" "''${dns_list[@]}"
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f "$tmp" "$ipcfg"
    }
  '';

  # Reusable container box runner: connects each `hl` process to the container's
  # `wc-hl-manager` socket and exposes the full desktop + GPU + IPC sysroot.
  containerRunner = pkgs.writeTextFile {
    name = "wc-hl-container-runner";
    executable = true;
    destination = "/bin/wc-hl-container-runner";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      uid=$(id -u)
      gid=$(id -g)
      [[ -d "$session" && -O "$session" ]]
      mkdir -p "$session/tmp" "$session/shm" "$session/x11" \
        "$session/run/user/$uid" "$session/run/systemd/system" "$session/run/opengl-driver" \
        "$HOME"/{.config,.local/share,.local/state,.cache}
      passwd_tmp="$session/container-passwd.$$"
      printf 'root:x:0:0:root:/root:/bin/sh\nuser:x:%s:%s:user:/home/user:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n' \
        "$uid" "$gid" > "$passwd_tmp"
      mv -f "$passwd_tmp" "$session/container-passwd"
      group_tmp="$session/container-group.$$"
      printf 'root:x:0:\nuser:x:%s:user\nnogroup:x:65534:\n' \
        "$gid" > "$group_tmp"
      mv -f "$group_tmp" "$session/container-group"
      ${hostResolvConfHelper}
      ${sysCpuHelper}
      write_host_resolv_conf "$session/resolv.conf"
      ensure_sys_cpu "$session/sys-cpu"
      guest_runtime="/run/user/$uid"
      export HL_BINFMT_MIRROR_ROOT="$session/binfmt"
      export HL_ELF_TRAMPOLINE="${hlContainerTools}/bin/wc-elf-trampoline"
      export HL_HOST_PATH="''${HL_HOST_PATH:-$PATH}"
      export XDG_RUNTIME_DIR="$guest_runtime" TMPDIR=/tmp
      export XDG_CONFIG_HOME=/home/user/.config
      export XDG_DATA_HOME=/home/user/.local/share
      export XDG_STATE_HOME=/home/user/.local/state
      export XDG_CACHE_HOME=/home/user/.cache
      export XDG_DATA_DIRS="/home/user/.local/share:${plasmaDataDirs}:/usr/share"
      export XDG_CONFIG_DIRS="${plasmaConfigDirs}:/etc/xdg"
      export QT_PLUGIN_PATH="${plasmaPluginPaths}"
      export QML_IMPORT_PATH="${plasmaQmlPaths}"
      export QML2_IMPORT_PATH="${plasmaQmlPaths}"
      export NIXPKGS_QT6_QML_IMPORT_PATH="${plasmaQmlPaths}"
      export XCURSOR_PATH="/home/user/.local/share/icons:${plasmaIconDirs}:/usr/share/icons"
      export XCURSOR_THEME="''${XCURSOR_THEME:-breeze_cursors}"
      export XCURSOR_SIZE="''${XCURSOR_SIZE:-24}"
      export XDG_SEAT="''${XDG_SEAT:-seat0}"
      export XDG_VTNR="''${XDG_VTNR:-1}"
      export XDG_SESSION_ID="''${XDG_SESSION_ID:-1}"
      export XDG_SESSION_CLASS="''${XDG_SESSION_CLASS:-user}"
      export XDG_SESSION_TYPE=wayland XDG_SESSION_DESKTOP=KDE XDG_CURRENT_DESKTOP=KDE
      export XDG_MENU_PREFIX=plasma-
      export KDE_FULL_SESSION=true KDE_SESSION_VERSION=6 KDE_SESSION_UID="$uid"
      export QT_WAYLAND_RECONNECT=1
      export XKB_CONFIG_ROOT="${guestApps.xkeyboard_config}/share/X11/xkb"
      export SPA_PLUGIN_DIR="${guestApps.pipewire}/lib/spa-0.2"
      export PIPEWIRE_MODULE_DIR="${guestApps.pipewire}/lib/pipewire-0.3"
      export TERMINFO_DIRS="/usr/share/terminfo:${native.ncurses}/share/terminfo"
      export TERM="''${TERM:-xterm-256color}"
      export LANG=C.UTF-8 LC_ALL=C.UTF-8
      export PATH="${guestPath}"
      unset DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
      unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
        LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH
      export SV_DRM_NODE=/dev/dri/renderD128
      timeout_args=()
      if [[ -n "''${HL_TIMEOUT:-}" ]]; then
        timeout_args=(--timeout "$HL_TIMEOUT")
      fi
      exec ${hl}/bin/hl "''${timeout_args[@]}" \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${desktopSysroot} \
        --guest-home /home/user --guest-cwd /home/user \
        --bind "${desktopSysroot}/home:/home:ro" \
        --bind "$HOME:/home/user" \
        --bind "$session/run:/run" \
        --bind "$session:$guest_runtime" \
        --bind "$session/shm:/dev/shm" \
        --bind "$session/tmp:/tmp" \
        --bind "$session/tmp:/var/tmp" \
        --bind "${desktopSysroot}/dev/dri:/dev/dri:ro" \
        --bind "${desktopSysroot}/sys:/sys:ro" \
        --bind "$session/sys-cpu:/sys/devices/system/cpu:ro" \
        --bind "${desktopSysroot}/run/opengl-driver:/run/opengl-driver:ro" \
        --bind "${desktopSysroot}/etc:/etc:ro" \
        --bind "$session/container-passwd:/etc/passwd:ro" \
        --bind "$session/container-group:/etc/group:ro" \
        --bind "$session/resolv.conf:/etc/resolv.conf:ro" \
        --bind "${desktopSysroot}/usr:/usr:ro" \
        --bind "${desktopSysroot}/bin:/bin:ro" \
        --bind "/nix/store:/nix/store:ro" \
        "$@"
    '';
  };

  # Fast (<5 ms) Unix domain socket connect liveness probe for macOS/Linux host
  # scripts: returns 0 only if a listener accepts connect(), avoiding false
  # positives from stale dead socket inodes (ECONNREFUSED) left behind on disk.
  liveUnixSocketHelper = ''
    is_live_unix_socket() {
      local sock="$1"
      [[ -S "$sock" ]] || return 1
      if [[ -x /usr/bin/perl ]]; then
        /usr/bin/perl -MSocket -e 'alarm 1; my $s; socket($s, PF_UNIX, SOCK_STREAM, 0) && connect($s, sockaddr_un($ARGV[0])) or exit 1; close($s);' "$sock" 2>/dev/null
      elif command -v python3 >/dev/null 2>&1; then
        python3 -c 'import socket, sys; s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.settimeout(0.2); s.connect(sys.argv[1]); s.close()' "$sock" 2>/dev/null
      else
        return 0
      fi
    }
  '';

  # Shared live in-session idle-CPU gate helper for desktop/container/app tests.
  # Under wc-neo-testrunner ($WC_IDLE_CPU_REQUEST_FILE set): triggers a live
  # in-session sample before teardown so the runner records + enforces < 1.0%.
  # Standalone: runs wc-neo-testrunner idle-cpu directly with the same gate.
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

  # Uncontained host runner for standalone CLI tools (darwin-subsystem-linux-bash, htop, btop):
  # runs as a parallel Linux ELF view of the macOS system with real host PIDs,
  # real $HOME and $PWD, real /Users /Applications /Volumes /tmp, and generated
  # /etc/passwd & /etc/group matching the macOS user.
  hostRunner = pkgs.writeTextFile {
    name = "wc-hl-host-runner";
    executable = true;
    destination = "/bin/wc-hl-host-runner";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      uid="''${UID:-$(id -u)}"
      gid=$(id -g)
      user="''${USER:-$(id -un)}"
      [[ -d "$session" && -O "$session" ]]
      mkdir -p "$session/shm" "$session/run/user/$uid" "$session/run/systemd/system" "$session/run/opengl-driver" "$session/run/current-system"
      passwd_sig="$user:$uid:$gid:$HOME"
      if [[ ! -f "$session/passwd" || ! -f "$session/group" || "$(cat "$session/.id.sig" 2>/dev/null || true)" != "$passwd_sig" ]]; then
        group=$(id -gn)
        passwd_tmp="$session/passwd.$$"
        printf 'root:x:0:0:root:/var/root:/bin/sh\n%s:x:%s:%s:%s:%s:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n' \
          "$user" "$uid" "$gid" "$user" "$HOME" > "$passwd_tmp"
        mv -f "$passwd_tmp" "$session/passwd"
        group_tmp="$session/group.$$"
        printf 'root:x:0:\n%s:x:%s:%s\nnogroup:x:65534:\n' \
          "$group" "$gid" "$user" > "$group_tmp"
        mv -f "$group_tmp" "$session/group"
        printf '%s\n' "$passwd_sig" > "$session/.id.sig.$$"
        mv -f "$session/.id.sig.$$" "$session/.id.sig"
      fi
      ${hostResolvConfHelper}
      ${sysCpuHelper}
      if [[ ! -s "$session/resolv.conf" ]] || { [[ -r /private/var/run/resolv.conf ]] && [[ /private/var/run/resolv.conf -nt "$session/resolv.conf" ]]; }; then
        write_host_resolv_conf "$session/resolv.conf"
      fi
      ensure_sys_cpu "$session/sys-cpu"
      guest_runtime="/run/user/$uid"
      guest_cwd="$PWD"
      if [[ "$guest_cwd" == /private/tmp || "$guest_cwd" == /private/tmp/* ]]; then
        guest_cwd="''${guest_cwd#/private}"
      fi
      case "$guest_cwd" in
        "$HOME"|"$HOME"/*|/Users|/Users/*|/Applications|/Applications/*|/Volumes|/Volumes/*|/tmp|/tmp/*|/nix/store|/nix/store/*|"$session"|"$session"/*|/) ;;
        *) guest_cwd="$HOME" ;;
      esac
      export USER="$user" LOGNAME="$user" SHELL=/bin/bash
      export XDG_RUNTIME_DIR="$guest_runtime" TMPDIR=/tmp
      ${liveUnixSocketHelper}
      if [[ -n "''${WAYLAND_DISPLAY:-}" && "''${WAYLAND_DISPLAY}" != /* ]] && ! is_live_unix_socket "$session/''${WAYLAND_DISPLAY}"; then
        if is_live_unix_socket "$session/wayland-0" || [[ "''${WAYLAND_DISPLAY}" == "kwin-0" ]]; then
          export WAYLAND_DISPLAY=wayland-0
        fi
      fi
      export XDG_CONFIG_HOME="''${XDG_CONFIG_HOME:-$HOME/.config}"
      export XDG_DATA_HOME="''${XDG_DATA_HOME:-$HOME/.local/share}"
      export XDG_STATE_HOME="''${XDG_STATE_HOME:-$HOME/.local/state}"
      export XDG_CACHE_HOME="''${XDG_CACHE_HOME:-$HOME/.cache}"
      export XDG_DATA_DIRS="$HOME/.local/share:${plasmaDataDirs}:/usr/share"
      export XDG_CONFIG_DIRS="${plasmaConfigDirs}:/etc/xdg"
      export QT_PLUGIN_PATH="${plasmaPluginPaths}"
      export QML_IMPORT_PATH="${plasmaQmlPaths}"
      export QML2_IMPORT_PATH="${plasmaQmlPaths}"
      export NIXPKGS_QT6_QML_IMPORT_PATH="${plasmaQmlPaths}"
      export XCURSOR_PATH="$HOME/.local/share/icons:${plasmaIconDirs}:/usr/share/icons"
      export XCURSOR_THEME="''${XCURSOR_THEME:-breeze_cursors}"
      export XCURSOR_SIZE="''${XCURSOR_SIZE:-24}"
      export XKB_CONFIG_ROOT="${guestApps.xkeyboard_config}/share/X11/xkb"
      export SPA_PLUGIN_DIR="${guestApps.pipewire}/lib/spa-0.2"
      export PIPEWIRE_MODULE_DIR="${guestApps.pipewire}/lib/pipewire-0.3"
      export TERMINFO_DIRS="/usr/share/terminfo:${native.ncurses}/share/terminfo"
      export TERM="''${TERM:-xterm-256color}"
      export LANG=C.UTF-8 LC_ALL=C.UTF-8
      export HL_BINFMT_MIRROR_ROOT="$session/binfmt"
      export HL_ELF_TRAMPOLINE="${hlContainerTools}/bin/wc-elf-trampoline"
      export HL_HOST_PATH="''${HL_HOST_PATH:-$PATH}"
      guest_path="${guestCliBinPath}:${plasmaBinPath}:${guestApps.systemd}/bin:${guestApps.dbus}/bin:${guestApps.pipewire}/bin:${guestApps.xwayland-satellite}/bin:${guestApps.xwayland}/bin:${guestApps.xkbcomp}/bin:${guestApps.xdpyinfo}/bin:${guestApps.xhost}/bin:/bin:/usr/bin"
      unset DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
      unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
        LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH
      export SV_DRM_NODE=/dev/dri/renderD128
      timeout_args=()
      if [[ -n "''${HL_TIMEOUT:-}" ]]; then
        timeout_args=(--timeout "$HL_TIMEOUT")
      fi
      binds=(
        --bind "$session/run:/run"
        --bind "$session:$guest_runtime"
        --bind "$session/shm:/dev/shm"
        --bind "/tmp:/tmp"
        --bind "/tmp:/var/tmp"
        --bind "${desktopSysroot}/dev/dri:/dev/dri:ro"
        --bind "${desktopSysroot}/sys:/sys:ro"
        --bind "$session/sys-cpu:/sys/devices/system/cpu:ro"
        --bind "${desktopSysroot}/run/opengl-driver:/run/opengl-driver:ro"
        --bind "${desktopSysroot}/etc:/etc:ro"
        --bind "$session/passwd:/etc/passwd:ro"
        --bind "$session/group:/etc/group:ro"
        --bind "$session/resolv.conf:/etc/resolv.conf:ro"
        --bind "${desktopSysroot}/usr:/usr:ro"
        --bind "${desktopSysroot}/bin:/bin:ro"
        --bind "/nix/store:/nix/store:ro"
      )
      [[ -d /etc/profiles ]] && binds+=(--bind "/etc/profiles:/etc/profiles:ro")
      [[ -d /etc/static ]] && binds+=(--bind "/etc/static:/etc/static:ro")
      [[ -d /run/current-system ]] && binds+=(--bind "/run/current-system:/run/current-system:ro")
      [[ -d /Users ]] && binds+=(--bind "/Users:/Users")
      [[ -d /Applications ]] && binds+=(--bind "/Applications:/Applications:ro")
      [[ -d /Volumes ]] && binds+=(--bind "/Volumes:/Volumes")
      if [[ -d "$HOME" && "$HOME" != /Users/* && "$HOME" != /tmp && "$HOME" != /tmp/* ]]; then
        binds+=(--bind "$HOME:$HOME")
      fi
      cmd_bin="$1"
      if [[ "$cmd_bin" != /* && "$cmd_bin" != *=* ]]; then
        resolved_bin=""
        IFS=: read -r -a _pdirs <<< "$guest_path"
        for _d in "''${_pdirs[@]}"; do
          if [[ "$_d" == /nix/store/* && -x "$_d/$cmd_bin" && ! -d "$_d/$cmd_bin" ]]; then
            resolved_bin="$_d/$cmd_bin"
            break
          fi
        done
        if [[ -n "$resolved_bin" ]]; then
          shift
          set -- "$resolved_bin" "$@"
        else
          set -- ${guestApps.coreutils}/bin/env -- "$@"
        fi
      fi
      export PATH="$guest_path"
      exec ${hl}/bin/hl "''${timeout_args[@]}" \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${desktopSysroot} \
        --guest-home "$HOME" --guest-cwd "$guest_cwd" \
        "''${binds[@]}" \
        "$@"
    '';
  };

  # 1. Cross-box eventfd over SCM_RIGHTS + cgroupfs v2 statfs/readdir/inotify
  testCrossBoxEventfdInotify = pkgs.writeTextFile {
    name = "hl-test-cross-eventfd-inotify";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-xipc.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm}
      chmod 700 "$T/run"
      mgr= srv=
      cleanup() {
        status=$?
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/srv.log" ]] && { echo "--- srv.log ---"; cat "$T/srv.log"; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name xipc-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      [[ -S "$T/mgr.sock" ]]
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=25
      sock="/tmp/xipc.sock"
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${crossEventfdClient}/bin/hl-cross-eventfd-client server "$sock" >"$T/srv.log" 2>&1 & srv=$!
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${crossEventfdClient}/bin/hl-cross-eventfd-client client "$sock"
      wait "$srv"; srv=
      cat "$T/srv.log"
      grep -q 'CROSS_BOX_EVENTFD_INOTIFY_PASS' "$T/srv.log"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-cross-box-eventfd-inotify"
    '';
  };

  # 2. Isolated ARM64 Lepton / Android Binder + Ashmem zero-copy fd passing
  testLeptonBinderAshmem = pkgs.writeTextFile {
    name = "hl-test-lepton-binder-ashmem";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-lepton.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm}
      chmod 700 "$T/run"
      mgr= srv=
      cleanup() {
        status=$?
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/srv.log" ]] && { echo "--- srv.log ---"; cat "$T/srv.log"; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name lepton-arm64 >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      [[ -S "$T/mgr.sock" ]]
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=25
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${binderLeptonClient}/bin/hl-binder-lepton-client server /tmp/binder.ready >"$T/srv.log" 2>&1 & srv=$!
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${binderLeptonClient}/bin/hl-binder-lepton-client client /tmp/binder.ready >"$T/cli.log" 2>&1
      wait "$srv"; srv=
      cat "$T/cli.log"
      grep -q 'LEPTON_ARM64_BINDER_ASHMEM_PASS' "$T/cli.log"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-lepton-binder-ashmem"
    '';
  };

  # 3. Unmodified ARM64 Linux dbus-daemon 1.16.2 across separate Hyper Linux boxes
  testDbusUnmodified = pkgs.writeTextFile {
    name = "hl-test-dbus-unmodified";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-dbus.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm}
      chmod 700 "$T/run"
      uid=$(id -u)
      mgr= dbus=
      cleanup() {
        status=$?
        for p in "$dbus" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$dbus" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/dbus.log" ]] && { echo "--- dbus.log ---"; cat "$T/dbus.log"; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name dbus-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=35
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/bus" ]] && break; kill -0 "$dbus"; sleep 0.05; done
      [[ -S "$T/run/bus" ]]
      out=$(${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-send --session --print-reply \
        --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ListNames)
      echo "$out"
      grep -q 'org.freedesktop.DBus' <<<"$out"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-dbus-unmodified-cross-box"
      echo "DBUS_UNMODIFIED_CROSS_BOX_PASS"
    '';
  };

  # 4. Unmodified ARM64 Linux pipewire 1.6.8 across separate Hyper Linux boxes
  testPipewireUnmodified = pkgs.writeTextFile {
    name = "hl-test-pipewire-unmodified";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-pw.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm}
      chmod 700 "$T/run"
      mgr= pw=
      cleanup() {
        status=$?
        for p in "$pw" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$pw" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/pw.log" ]] && { echo "--- pw.log ---"; tail -n 60 "$T/pw.log"; }
          [[ -f "$T/pwdump.log" ]] && { echo "--- pwdump.log ---"; tail -n 60 "$T/pwdump.log"; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name pw-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=35
      PIPEWIRE_DEBUG=2 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.pipewire}/bin/pipewire -c /etc/pipewire/pipewire-test.conf >"$T/pw.log" 2>&1 & pw=$!
      for _ in $(seq 1 120); do [[ -S "$T/run/pipewire-0" ]] && break; kill -0 "$pw" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$T/run/pipewire-0" ]] || { echo "pipewire-0 socket never appeared"; exit 1; }
      (
        PIPEWIRE_DEBUG=2 HL_TIMEOUT=10 exec ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
          ${guestApps.pipewire}/bin/pw-dump
      ) >"$T/pwdump.log" 2>&1 &
      dpid=$!
      ( sleep 12; kill "$dpid" 2>/dev/null || true ) &
      wdog=$!
      rc=0; wait "$dpid" || rc=$?
      kill "$wdog" 2>/dev/null || true; wait "$wdog" 2>/dev/null || true
      [[ $rc == 0 ]]
      grep -q 'PipeWire:Interface:Core' "$T/pwdump.log"
      grep -q 'waycompose-null-sink' "$T/pwdump.log"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-pipewire-unmodified-cross-box"
      echo "PIPEWIRE_UNMODIFIED_CROSS_BOX_PASS"
    '';
  };

  # 5. Unmodified ARM64 Linux systemd 261.1 (--user) with wc-hl-manager cgroupfs v2 + D-Bus
  testSystemdUnmodified = pkgs.writeTextFile {
    name = "hl-test-systemd-unmodified";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-sd.XXXXXXXX)
      mkdir -p "$T"/{home,run,tmp,shm}
      chmod 700 "$T/run"
      uid=$(id -u)
      mgr= dbus= sd=
      cleanup() {
        status=$?
        for p in "$sd" "$dbus" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$sd" "$dbus" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/sd.log" ]] && { echo "--- sd.log ---"; cat "$T/sd.log"; }
          [[ -f "$T/dbus.log" ]] && { echo "--- dbus.log ---"; cat "$T/dbus.log"; }
        fi
        chmod -R u+rwx "$T" 2>/dev/null || true
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name systemd-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=45
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export SYSTEMD_UNIT_PATH="/etc/systemd/user"
      # Reserve vpid 1 so unmodified systemd --user runs with PID > 1 (required by systemd --user).
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/bin/systemctl --version >/dev/null
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/lib/systemd/systemd --user --log-level=debug --log-target=console \
        >"$T/sd.log" 2>&1 & sd=$!
      # Wait for systemd's private socket and socket-activated user D-Bus.
      ready=0
      for _ in $(seq 1 100); do
        if [[ -S "$T/run/systemd/private" && -S "$T/run/bus" ]]; then ready=1; break; fi
        kill -0 "$sd" 2>/dev/null || break
        sleep 0.1
      done
      [[ $ready == 1 ]] || { echo "systemd --user did not expose private + bus sockets"; exit 1; }
      sleep 0.3
      # Wait for systemd --user to acquire org.freedesktop.systemd1 on the socket-activated user D-Bus.
      for _ in $(seq 1 40); do
        if HL_TIMEOUT=5 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --session --print-reply \
          --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.ListNames 2>/dev/null \
          | grep -q 'org.freedesktop.systemd1'; then
          break
        fi
        sleep 0.1
      done
      # Query unmodified systemctl --user and spawn a transient unit inside wc-hl-manager cgroupfs v2.
      state=$(HL_TIMEOUT=15 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/bin/systemctl --user is-system-running || true)
      echo "systemd state: $state"
      [[ "$state" == "running" || "$state" == "degraded" || "$state" == "starting" ]]
      HL_TIMEOUT=15 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/bin/systemd-run --user --wait --pipe --collect /bin/echo SYSTEMD_UNIT_OK >"$T/run.out"
      cat "$T/run.out"
      grep -q 'SYSTEMD_UNIT_OK' "$T/run.out"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-systemd-unmodified"
      echo "SYSTEMD_UNMODIFIED_PASS"
    '';
  };

  # 6. Unmodified xwayland-satellite 0.8.2 + Xwayland 24.1.13 over native Wayland compositor
  testXwaylandSatellite = pkgs.writeTextFile {
    name = "hl-test-xwayland-satellite";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-xws.XXXXXXXX)
      mkdir -p "$T"/{home,config,data,state,run,keys,shm,tmp}
      chmod 700 "$T/run" "$T/keys"
      uid=$(id -u)
      broker= comp= mgr= xws=
      cleanup() {
        status=$?
        for p in "$xws" "$comp" "$broker" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$xws" "$comp" "$broker" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          for f in broker comp xws; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log"; }
          done
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      mkdir -p "$T/run/tmp/.X11-unix"
      export HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_DATA_HOME="$T/data" XDG_STATE_HOME="$T/state"
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker" 2>/dev/null || break; sleep 0.1; done
      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlxws.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlxws.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --nested-compositor-globals --socket wayland-fx --timeout 50 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/gpu" --bell "$T/run/gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-fx" && -S "$T/run/gpu.relay" ]] && break
        kill -0 "$comp" 2>/dev/null || break; sleep 0.1
      done
      [[ -S "$T/run/wayland-fx" ]]

      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name xws-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done

      export HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=45
      export WAYLAND_DISPLAY=wayland-fx
      export WC_HL_PRIME="$T/run/wayland-fx.prime"
      export WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/user/$uid/gpu"
      export SV_BELL="/run/user/$uid/gpu.bell"

      RUST_LOG=info RUST_BACKTRACE=1 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.xwayland-satellite}/bin/xwayland-satellite :12 >"$T/xws.log" 2>&1 & xws=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/tmp/.X11-unix/X12" ]] && break
        kill -0 "$xws" 2>/dev/null || break; sleep 0.1
      done
      [[ -S "$T/run/tmp/.X11-unix/X12" ]] || { echo "xwayland-satellite did not create X12 socket"; exit 1; }

      dpy=$(DISPLAY=:12 XAUTHORITY=/dev/null HL_TIMEOUT=15 \
        ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.xdpyinfo}/bin/xdpyinfo)
      grep -q 'name of display:    :12' <<<"$dpy"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-xwayland-satellite-x11"
      echo "XWAYLAND_SATELLITE_PASS"
    '';
  };

  # 7. Unmodified KDE kwin_wayland 6.7.4 compositing over zero-copy Metal PRIME IOSurface
  testKwinWayland = pkgs.writeTextFile {
    name = "hl-test-kwin-wayland";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-kwin.XXXXXXXX)
      mkdir -p "$T"/{home,config,data,state,run,keys,shm,tmp}
      chmod 700 "$T/run" "$T/keys"
      uid=$(id -u)
      broker= comp= face= mgr= dbus= pw= kwin= nested=
      cleanup() {
        status=$?
        for p in "$nested" "$kwin" "$pw" "$dbus" "$face" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
        done
        for p in "$nested" "$kwin" "$pw" "$dbus" "$face" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        if [[ $status -ne 0 ]]; then
          for f in comp face nested kwin; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log"; }
          done
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      export HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_DATA_HOME="$T/data" XDG_STATE_HOME="$T/state"
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker"; sleep 0.1; done
      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlkwin.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlkwin.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --nested-compositor-globals --socket wayland-fx --timeout 60 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/gpu" --bell "$T/run/gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-fx" && -S "$T/run/wayland-fx.prime" && -S "$T/run/gpu.relay" ]] && break
        kill -0 "$comp"; sleep 0.1
      done
      [[ -S "$T/run/wayland-fx.prime" ]]

      # Windowless Metal face expecting KWin's GPU-composited IOSurface tree output.
      TMPDIR="$T" XDG_RUNTIME_DIR="$T/run" WC_MAC_MACH_SERVICE="org.waycompose.hlkwin.$$.main" ${gpuFixtureTools}/bin/hl-headless-face org.kde.kwin_wayland,org.kde.kwin,kwin_wayland,org.kde.kwin.wayland 4 4 30 --distinct 4 >"$T/face.log" 2>&1 & face=$!
      sleep 0.5

      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name kwin-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done

      export HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=55
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export WAYLAND_DISPLAY=wayland-fx
      export WC_HL_PRIME="$T/run/wayland-fx.prime"
      export WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/user/$uid/gpu"
      export SV_BELL="/run/user/$uid/gpu.bell"

      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/bus" ]] && break; kill -0 "$dbus"; sleep 0.05; done

      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.pipewire}/bin/pipewire -c /etc/pipewire/pipewire-test.conf >"$T/pw.log" 2>&1 & pw=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/pipewire-0" ]] && break; kill -0 "$pw"; sleep 0.05; done

      KWIN_RENDER_NODES=/dev/dri/renderD128 KWIN_DISABLE_VULKAN=1 KWIN_NO_TIMER_QUERY=1 \
      QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES="kwin_*.warning=true" \
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.kdePackages.kwin}/bin/kwin_wayland \
        --wayland-display wayland-fx --socket kwin-0 --width 320 --height 240 \
        --no-lockscreen --no-global-shortcuts >"$T/kwin.log" 2>&1 & kwin=$!

      for _ in $(seq 1 200); do
        [[ -S "$T/run/kwin-0" ]] && break
        kill -0 "$kwin" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/kwin-0" ]] || { echo "kwin_wayland did not create kwin-0"; exit 1; }
      sleep 0.5

      # Launch a nested ARM64 Linux EGL client inside KWin's own Wayland compositor!
      (
        export WAYLAND_DISPLAY=kwin-0 HL_TIMEOUT=15
        exec ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
          ${waylandGpuClients}/bin/hl-wayland-egl-client kwin-nested-egl 8
      ) >"$T/nested.log" 2>&1 & nested=$!

      wait "$face"; face=
      kill "$nested" 2>/dev/null || true
      wait "$nested" 2>/dev/null || true; nested=
      grep -q 'HEADLESS_FACE_PASS' "$T/face.log"
      grep -q 'HL_WAYLAND_EGL_FIRST_FRAME' "$T/nested.log"
      grep -q 'uses Metal tree composition with no CPU readback' "$T/comp.log"
      grep -q 'shared section ios\..* imported' "$T/comp.log"
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-kwin-wayland-compositor"
      echo "KWIN_WAYLAND_ZERO_COPY_METAL_PASS"
    '';
  };

  # Product interactive launcher for MacBook Neo ARM64:
  # Full KDE Plasma 6 + KWin + PipeWire + xwayland-satellite inside a systemd --user
  # session with XDG_SEAT=seat0, automatic macOS .app -> .desktop sync, and
  # native macOS window proxy bridge for KWin.
  desktopLauncherScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-desktop-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"

      if [[ "''${1:-}" == "--cmd" ]]; then
        shift
        if [[ $# -lt 1 ]]; then
          echo "Usage: darwin-subsystem-linux-desktop --cmd <program> [args...]" >&2
          exit 2
        fi
        mkdir -p "$session"
        chmod 700 "$session" 2>/dev/null || true
        ${liveUnixSocketHelper}
        # Run uncontained by default (inheriting HL_CONTAINER_SOCKET only when
        # explicitly provided or running inside a KWin desktop session).
        if [[ -n "''${WAYLAND_DISPLAY:-}" ]]; then
          if [[ "''${WAYLAND_DISPLAY}" != /* ]] && ! is_live_unix_socket "$session/''${WAYLAND_DISPLAY}"; then
            if is_live_unix_socket "$session/wayland-0" || [[ "''${WAYLAND_DISPLAY}" == "kwin-0" ]]; then
              export WAYLAND_DISPLAY=wayland-0
            fi
          fi
        else
          if is_live_unix_socket "$session/kwin-0"; then
            export WAYLAND_DISPLAY=kwin-0
          elif is_live_unix_socket "$session/wayland-0"; then
            export WAYLAND_DISPLAY=wayland-0
          fi
        fi
        [[ -S "$session/bus" ]] && export DBUS_SESSION_BUS_ADDRESS="''${DBUS_SESSION_BUS_ADDRESS:-unix:path=/run/user/$uid/bus}"
        [[ -S "$session/wayland-0.prime" ]] && export WC_HL_PRIME="''${WC_HL_PRIME:-$session/wayland-0.prime}"
        [[ -S "$session/sv-gpu.relay" ]] && export WC_HL_RELAY="''${WC_HL_RELAY:-$session/sv-gpu.relay}"
        [[ -S "$session/sv-gpu" ]] && export SV_SOCKET="''${SV_SOCKET:-/run/user/$uid/sv-gpu}"
        [[ -S "$session/sv-gpu.bell" ]] && export SV_BELL="''${SV_BELL:-/run/user/$uid/sv-gpu.bell}"
        exec ${hostRunner}/bin/wc-hl-host-runner "$session" "$@"
      fi

      ${sessionServices}/bin/wc-macos-session-services --ensure
      ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
      mgr_sock="$session/wc-hl-desktop.mgr.sock"
      bridge_sock="$session/kwin-window-bridge.sock"
      mkdir -p "$HOME/.local/share/applications" "$HOME/.local/share/icons" "$HOME/.config"
      # Enable the unmodified-KWin waycompose-window-bridge JS script in kwinrc if absent.
      if [[ ! -f "$HOME/.config/kwinrc" ]] || ! grep -q 'waycompose-window-bridgeEnabled' "$HOME/.config/kwinrc" 2>/dev/null; then
        printf '\n[Plugins]\nwaycompose-window-bridgeEnabled=true\n' >> "$HOME/.config/kwinrc"
      fi
      # Auto-heal broken/stale Plasma layout state so loadDefaultLayout() creates
      # the full taskbar panel, Kickoff menu, icon tasks, system tray, and clock.
      appletsrc="$HOME/.config/plasma-org.kde.plasma.desktop-appletsrc"
      shellrc="$HOME/.config/plasmashellrc"
      if { [[ -f "$appletsrc" ]] && ! grep -q 'plugin=org\.kde\.panel' "$appletsrc" 2>/dev/null; } || \
         { [[ -f "$shellrc" ]] && grep -q 'waycompose-plasma6-env' "$shellrc" 2>/dev/null; }; then
        rm -f "$appletsrc" "$shellrc" "$HOME/.cache"/ksycoca6_*
      fi
      rm -f "$mgr_sock" "$bridge_sock" "$session/kwin-0" "$session/kwin-0.lock" \
            "$session/pipewire-0" "$session/pipewire-0.lock" \
            "$session/pipewire-0-manager" "$session/pipewire-0-manager.lock" \
            "$session/tmp/.X11-unix/X0" "$session/tmp/.X0-lock"
      ${hlContainerTools}/bin/wc-hl-manager --socket "$mgr_sock" --name desktop \
        --sync-macos-apps "$HOME/.local/share" \
        --launcher-bin /usr/bin/wc-macos-app-launch >"$session/hl-manager.log" 2>&1 &
      mgr_pid=$!
      echo "$mgr_pid" > "$session/wc-hl-desktop.mgr.pid"
      bridge_pid=
      sysdbus_pid=
      hw_dbus_pid=
      child_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        if [[ -n "$child_pid" ]]; then
          kill -TERM "$child_pid" 2>/dev/null || true
          for _ in $(seq 1 15); do
            kill -0 "$child_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$child_pid" 2>/dev/null || true
        fi
        local p alive
        local services=("$bridge_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid")
        for p in "''${services[@]}"; do
          [[ -n "$p" ]] && kill -TERM "$p" 2>/dev/null
        done
        for _ in $(seq 1 15); do
          alive=
          for p in "''${services[@]}"; do
            [[ -n "$p" ]] && kill -0 "$p" 2>/dev/null && alive=1
          done
          [[ -n "$alive" ]] || break
          sleep 0.1
        done
        for p in "$child_pid" "''${services[@]}"; do
          [[ -n "$p" ]] || continue
          kill -KILL "$p" 2>/dev/null
          wait "$p" 2>/dev/null
        done
        rm -f "$session/run/dbus/system_bus_socket"
        rm -f "$session/wc-hl-desktop.mgr.pid" "$mgr_sock" "$bridge_sock" \
              "$session/kwin-0" "$session/kwin-0.lock" \
              "$session/pipewire-0" "$session/pipewire-0.lock" \
              "$session/pipewire-0-manager" "$session/pipewire-0-manager.lock"
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM
      for _ in $(seq 1 50); do [[ -S "$mgr_sock" ]] && break; sleep 0.05; done
      unset DISPLAY
      export HL_CONTAINER_SOCKET="$mgr_sock"
      export WC_HL_COMPOSITOR_MODE=kwin
      export SYSTEMD_UNIT_PATH="/etc/systemd/user"
      export XDG_SEAT=seat0 XDG_VTNR=1 XDG_SESSION_ID=1
      export XDG_SESSION_CLASS=user XDG_SESSION_TYPE=wayland
      export XDG_SESSION_DESKTOP=KDE XDG_CURRENT_DESKTOP=KDE
      export XDG_MENU_PREFIX=plasma-
      export KDE_FULL_SESSION=true KDE_SESSION_VERSION=6 KDE_SESSION_UID="$uid"
      export QT_WAYLAND_RECONNECT=1
      export XCURSOR_THEME=breeze_cursors XCURSOR_SIZE=24
      export WAYLAND_DISPLAY=wayland-0
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
      export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
      export WC_HL_PRIME="$session/wayland-0.prime"
      export WC_HL_RELAY="$session/sv-gpu.relay"
      export SV_SOCKET="/run/user/$uid/sv-gpu"
      export SV_BELL="/run/user/$uid/sv-gpu.bell"

      # The runner binds the entire session/run tree at /run in every box.
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      mkdir -p "$session/run/dbus"
      rm -f "$session/run/dbus/system_bus_socket"
      HL_VIRTUAL_ROOT=1 ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile >"$session/hl-system-dbus.log" 2>&1 &
      sysdbus_pid=$!
      for _ in $(seq 1 100); do
        [[ -S "$session/run/dbus/system_bus_socket" ]] && break
        kill -0 "$sysdbus_pid" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$session/run/dbus/system_bus_socket" ]] || {
        echo "darwin-subsystem-linux-desktop: system bus unavailable, see $session/hl-system-dbus.log" >&2
        exit 1
      }

      # Wait for both bus names before kded6 and the tray initialize their proxies.
      hw_log="$session/hl-hw-dbus.log"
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
        echo "darwin-subsystem-linux-desktop: hardware bridge unavailable, see $hw_log" >&2
      fi

      # Background macOS window proxy bridge attaches once KWin exposes kwin-0,
      # and connects to the container session D-Bus for KWin's waycompose-window-bridge JS script.
      (
        for _ in $(seq 1 200); do [[ -S "$session/kwin-0" ]] && break; sleep 0.1; done
        if [[ -S "$session/kwin-0" ]]; then
          exec ${hlContainerTools}/bin/wc-macos-window-bridge \
            --session "$session" --kwin-socket kwin-0 \
            --bridge-socket "$bridge_sock" --dbus-socket "$session/bus"
        fi
      ) >"$session/hl-window-bridge.log" 2>&1 &
      bridge_pid=$!

      # Host `hl` and its forked host children read HL_CONTAINER_SOCKET from the
      # host environment to connect to wc-hl-manager, so keep `$mgr_sock` on the
      # host side and pass the bind-mounted guest path inside the container via
      # guest `env` when launching systemd --user.
      guest_mgr_sock="/run/user/$uid/wc-hl-desktop.mgr.sock"
      # Reserve vpid 1 so unmodified systemd --user runs with PID > 1.
      ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.systemd}/bin/systemctl --version >/dev/null
      echo "Starting KDE Plasma 6 + KWin inside systemd --user session (seat0)..." >&2
      ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          HL_CONTAINER_SOCKET="$guest_mgr_sock" \
        ${guestApps.systemd}/lib/systemd/systemd --user \
        --unit=waycompose-desktop.target --log-level=info --log-target=console "$@" &
      child_pid=$!
      rc=0
      wait "$child_pid" || rc=$?
      child_pid=
      exit "$rc"
    '';
  };

  desktopLauncher = pkgs.runCommand "darwin-subsystem-linux-desktop" { } ''
    mkdir -p "$out/bin"
    cp ${desktopLauncherScript} "$out/bin/darwin-subsystem-linux-desktop"
    chmod +x "$out/bin/darwin-subsystem-linux-desktop"
    ln -s darwin-subsystem-linux-desktop "$out/bin/darwin-subsystem-linux-kwin"
    cat > "$out/bin/darwin-subsystem-linux-bash" <<EOF
    #!${native.bashNonInteractive}/bin/bash
    if [[ \$# -eq 0 ]]; then
      if [[ -f "\$HOME/.bashrc" ]]; then
        exec "$out/bin/darwin-subsystem-linux-desktop" --cmd bash --rcfile "\$HOME/.bashrc" -i
      else
        exec "$out/bin/darwin-subsystem-linux-desktop" --cmd bash -i
      fi
    fi
    exec "$out/bin/darwin-subsystem-linux-desktop" --cmd bash "\$@"
    EOF
    chmod +x "$out/bin/darwin-subsystem-linux-bash"
    for tool in htop btop; do
      cat > "$out/bin/darwin-subsystem-linux-$tool" <<EOF
    #!${native.bashNonInteractive}/bin/bash
    exec "$out/bin/darwin-subsystem-linux-desktop" --cmd "$tool" "\$@"
    EOF
      chmod +x "$out/bin/darwin-subsystem-linux-$tool"
    done
  '';

  # 8. Automatic macOS .app -> Linux XDG .desktop discovery + host launch bridge
  testMacosAppsDesktopBridge = pkgs.writeTextFile {
    name = "hl-test-macos-apps-desktop-bridge";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-macapps.XXXXXXXX)
      mkdir -p "$T"/{home/.local/share,run,tmp,shm}
      chmod 700 "$T/run"
      mgr=
      cleanup() {
        status=$?
        [[ -n "$mgr" ]] && { kill "$mgr" 2>/dev/null || true; wait "$mgr" 2>/dev/null || true; }
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/mgr.log" ]] && { echo "--- mgr.log ---"; cat "$T/mgr.log"; }
          [[ -d "$T/macapps" ]] && { echo "--- macapps ---"; find "$T/macapps" -maxdepth 4 -ls 2>/dev/null || true; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name macapps-test \
        --sync-macos-apps "$T/home/.local/share" \
        --launcher-bin /usr/bin/wc-macos-app-launch >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 100); do
        [[ -S "$T/mgr.sock" && -d "$T/home/.local/share/applications" ]] && break
        sleep 0.05
      done
      [[ -S "$T/mgr.sock" ]]
      # Wait up to 5s for the initial macOS app scan to emit .desktop files.
      count=0
      for _ in $(seq 1 100); do
        count=$(find "$T/home/.local/share/applications" -maxdepth 1 -name 'macos-*.desktop' 2>/dev/null | wc -l | tr -d ' ')
        [[ "$count" -gt 0 ]] && break
        sleep 0.05
      done
      echo "Synced $count macOS .desktop entries"
      [[ "$count" -ge 5 ]]
      # Verify real macOS system app (e.g. Calculator or Finder/TextEdit) got a valid .desktop entry.
      sample=$(find "$T/home/.local/share/applications" -maxdepth 1 -name 'macos-com.apple.*.desktop' | head -n 1)
      [[ -n "$sample" ]]
      echo "Sample desktop file: $(basename "$sample")"
      grep -q '^\[Desktop Entry\]' "$sample"
      grep -q '^Exec=/usr/bin/wc-macos-app-launch ' "$sample"
      grep -q '^X-Waycompose-MacOS-App=true' "$sample"
      # Verify guest binary can reach the synced .desktop files inside the Linux container.
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=15
      guest_count=$(${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.bashInteractive}/bin/bash -c 'ls /home/user/.local/share/applications/macos-*.desktop | wc -l' | tr -d ' ')
      echo "Guest visible macOS .desktop entries: $guest_count"
      [[ "$guest_count" -ge 5 ]]
      # Verify wc-macos-app-launch guest CLI is installed and executable inside the container.
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.bashInteractive}/bin/bash -c 'test -x /usr/bin/wc-macos-app-launch'
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-macos-apps-desktop-bridge"
      echo "MACOS_APPS_DESKTOP_BRIDGE_PASS"
    '';
  };

  # 9. Native macOS window proxy registration inside KWin (zero render plane + on-demand recording)
  testMacosWindowProxyKwin = pkgs.writeTextFile {
    name = "hl-test-macos-window-proxy-kwin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-winproxy.XXXXXXXX)
      mkdir -p "$T"/{home,config,data,state,run,keys,shm,tmp}
      chmod 700 "$T/run" "$T/keys"
      uid=$(id -u)
      broker= comp= mgr= dbus= kwin= bridge=
      cleanup() {
        status=$?
        for p in "$bridge" "$kwin" "$dbus" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
        done
        for p in "$bridge" "$kwin" "$dbus" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        if [[ $status -ne 0 ]]; then
          for f in comp kwin bridge; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log"; }
          done
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      export HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_DATA_HOME="$T/data" XDG_STATE_HOME="$T/state"
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; sleep 0.05; done
      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlwp.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlwp.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --nested-compositor-globals --socket wayland-fx --timeout 60 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/gpu" --bell "$T/run/gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-fx" && -S "$T/run/gpu.relay" ]] && break
        sleep 0.1
      done
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name winproxy-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=55
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export WAYLAND_DISPLAY=wayland-fx
      export WC_HL_PRIME="$T/run/wayland-fx.prime" WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/user/$uid/gpu" SV_BELL="/run/user/$uid/gpu.bell"
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/bus" ]] && break; sleep 0.05; done
      KWIN_RENDER_NODES=/dev/dri/renderD128 KWIN_DISABLE_VULKAN=1 KWIN_NO_TIMER_QUERY=1 \
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.kdePackages.kwin}/bin/kwin_wayland \
        --wayland-display wayland-fx --socket kwin-0 --width 800 --height 600 \
        --no-lockscreen --no-global-shortcuts >"$T/kwin.log" 2>&1 & kwin=$!
      for _ in $(seq 1 200); do [[ -S "$T/run/kwin-0" ]] && break; kill -0 "$kwin" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/run/kwin-0" ]]
      sleep 0.5

      # Start wc-macos-window-bridge connected to real KWin Wayland compositor (`kwin-0`)
      # AND the container session D-Bus (`$T/run/bus`) for KWin's main.js callDBus events.
      ${hlContainerTools}/bin/wc-macos-window-bridge \
        --session "$T/run" --kwin-socket kwin-0 --bridge-socket "$T/bridge.sock" \
        --dbus-socket "$T/run/bus" --kwin-origin 100,120 --scale 1 --test-cocoa-window >"$T/bridge.log" 2>&1 & bridge=$!
      for _ in $(seq 1 100); do [[ -S "$T/bridge.sock" ]] && break; kill -0 "$bridge" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$T/bridge.sock" ]]

      # Wait briefly for wc-macos-window-bridge to claim org.waycompose.MacWindowBridge on D-Bus.
      for _ in $(seq 1 60); do
        if HL_TIMEOUT=5 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
          ${guestApps.dbus}/bin/dbus-send --session --print-reply \
          --dest=org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus.NameHasOwner \
          string:org.waycompose.MacWindowBridge 2>/dev/null | grep -q 'boolean true'; then
          break
        fi
        sleep 0.1
      done

      # Drive KWin geometry + recording toggle RPCs over bridge IPC and verify state transitions.
      python3 - "$T/bridge.sock" <<'PY'
import json, socket, sys

def rpc(sock_path, obj):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    s.connect(sock_path)
    s.sendall((json.dumps(obj) + "\n").encode())
    data = b""
    while not data.endswith(b"\n"):
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
    s.close()
    return json.loads(data.decode())

sp = sys.argv[1]
pong = rpc(sp, {"cmd": "ping"})
assert pong.get("ok"), pong
lst = rpc(sp, {"cmd": "list_windows"})
assert lst.get("ok") and len(lst.get("windows", [])) >= 1, lst
app_id = lst["windows"][0]["app_id"]
print("Registered proxy app_id:", app_id, "mode:", lst["windows"][0]["render_mode"])
assert lst["windows"][0]["render_mode"] == "no_render_plane", lst

# Simulate KWin moving and resizing the proxy window -> bridge must position/resize the native macOS window!
mv = rpc(sp, {"event": "geometry", "app_id": app_id, "x": 140, "y": 90, "w": 640, "h": 420, "active": True, "minimized": False})
assert mv.get("ok"), mv
st = rpc(sp, {"cmd": "get_window_state", "app_id": app_id})
print("After KWin geometry:", st)
assert st["window"]["kwin_rect"]["x"] == 140 and st["window"]["kwin_rect"]["w"] == 640, st
assert st["window"]["macos_rect"]["x"] == 240 and st["window"]["macos_rect"]["y"] == 210, st
assert st["window"]["render_mode"] == "no_render_plane", st

# Toggle Linux screen recording ON -> ZeroCopyScreenRecord, then OFF -> NoRenderPlane!
r_on = rpc(sp, {"cmd": "set_recording", "active": True})
assert r_on.get("ok"), r_on
st_on = rpc(sp, {"cmd": "get_window_state", "app_id": app_id})
print("During recording:", st_on["window"]["render_mode"])
assert st_on["window"]["render_mode"] == "zero_copy_screen_record", st_on

r_off = rpc(sp, {"cmd": "set_recording", "active": False})
assert r_off.get("ok"), r_off
st_off = rpc(sp, {"cmd": "get_window_state", "app_id": app_id})
print("After recording:", st_off["window"]["render_mode"])
assert st_off["window"]["render_mode"] == "no_render_plane", st_off
print(app_id)
PY
      app_id=$(python3 - "$T/bridge.sock" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall(b'{"cmd":"list_windows"}\n')
print(json.loads(s.recv(4096).decode())["windows"][0]["app_id"])
PY
      )
      # Also verify unmodified KWin's D-Bus callDBus path from inside the Linux container!
      HL_TIMEOUT=10 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-send --session --print-reply \
        --dest=org.waycompose.MacWindowBridge /org/waycompose/MacWindowBridge \
        org.waycompose.MacWindowBridge.WindowGeometry \
        "string:$app_id" int32:180 int32:110 int32:700 int32:460 boolean:true boolean:false
      python3 - "$T/bridge.sock" "$app_id" <<'PY'
import json, socket, sys
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.connect(sys.argv[1])
s.sendall((json.dumps({"cmd": "get_window_state", "app_id": sys.argv[2]}) + "\n").encode())
st = json.loads(s.recv(4096).decode())
print("After live KWin D-Bus WindowGeometry:", st)
assert st["window"]["kwin_rect"]["x"] == 180 and st["window"]["kwin_rect"]["w"] == 700, st
assert st["window"]["macos_rect"]["x"] == 280 and st["window"]["macos_rect"]["y"] == 230, st
PY
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-macos-window-proxy-kwin"
      echo "MACOS_WINDOW_PROXY_KWIN_PASS"
    '';
  };

  # 10. Reverse Linux .desktop -> slim unsigned macOS .app bundles + dynamic Dock menu
  testLinuxToMacAppsSeparation = pkgs.writeTextFile {
    name = "hl-test-linux-to-mac-apps";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-lin2mac.XXXXXXXX)
      mkdir -p "$T"/{desktops,icons,macapps}
      mgr=
      cleanup() {
        status=$?
        [[ -n "$mgr" ]] && { kill "$mgr" 2>/dev/null || true; wait "$mgr" 2>/dev/null || true; }
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/mgr.log" ]] && { echo "--- mgr.log ---"; cat "$T/mgr.log"; }
          [[ -d "$T/macapps" ]] && { echo "--- macapps ---"; find "$T/macapps" -maxdepth 4 -ls 2>/dev/null || true; }
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      cat > "$T/desktops/firefox.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Firefox
Exec=firefox %u
Icon=firefox
Actions=new-window;new-private-window;

[Desktop Action new-window]
Name=Open a New Window
Exec=firefox --new-window

[Desktop Action new-private-window]
Name=Open a New Private Window
Exec=firefox --private-window
EOF
      cat > "$T/desktops/macos-Calculator.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Calculator
Exec=/usr/bin/wc-macos-app-launch com.apple.calculator
X-Waycompose-MacOS-App=true
EOF
      (
        unset WC_HL_COMPOSITOR_MODE
        export WC_HL_MACOS_APP_SEPARATION=1
        exec ${hlContainerTools}/bin/wc-hl-manager \
          --socket "$T/mgr.sock" --name lin2mac-test \
          --sync-linux-apps "$T/macapps" \
          --face-bin "${gpuFixtureTools}/bin/sv-guest" \
          --linux-desktop-dirs "$T/desktops"
      ) >"$T/mgr.log" 2>&1 & mgr=$!
      # Wait for READY, which wc-hl-manager prints strictly after the initial
      # sync_linux_once finishes writing Info.plist, wc-hl-face, and dock-actions.json.
      for _ in $(seq 1 200); do
        grep -q '^READY lin2mac-test ' "$T/mgr.log" 2>/dev/null && break
        kill -0 "$mgr" 2>/dev/null || break
        sleep 0.05
      done
      grep -q '^READY lin2mac-test ' "$T/mgr.log"
      [[ -d "$T/macapps/Firefox.app" ]]
      [[ ! -d "$T/macapps/Calculator.app" ]]
      [[ -f "$T/macapps/Firefox.app/Contents/Info.plist" ]]
      [[ -x "$T/macapps/Firefox.app/Contents/MacOS/wc-hl-face" ]]
      grep -q '<string>wc-hl-face</string>' "$T/macapps/Firefox.app/Contents/Info.plist"
      grep -q 'Open a New Window' "$T/macapps/Firefox.app/Contents/Resources/dock-actions.json" || \
        grep -q 'Open a New Window' "$T/macapps/Firefox.app/Contents/Info.plist" || \
        find "$T/macapps/Firefox.app" -type f -exec grep -q 'Open a New Window' {} +
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-linux-to-mac-apps-separation"
      echo "LINUX_TO_MAC_APPS_SEPARATION_PASS"
    '';
  };

  # 11. Bounded end-to-end ARM64 Android 13 (Lepton / GAPPS) boot, APK install, and app launch
  testLeptonAndroid13GappsApps = pkgs.writeTextFile {
    name = "hl-test-lepton-android13-gapps-apps";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      export HL_NET_ANDROID_ETH0=1
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true

      # Resolve Android assets before isolating HOME into the private temp dir.
      android_base="''${HL_ANDROID_DIR:-$HOME/Library/Caches/waycompose/android-arm64}"
      rootfs="''${HL_ANDROID_ROOTFS:-$android_base/rootfs}"
      apks="''${HL_ANDROID_APKS:-$android_base/apks}"
      data_dir="''${HL_ANDROID_TEST_DATA_DIR:-$android_base/test-data}"
      if [[ ! -x "$rootfs/system/bin/init" ]]; then
        echo "hl-lepton-android13-gapps-apps: Android ARM64 rootfs not found at $rootfs" >&2
        exit 1
      fi
      for apk in ShatteredPD.apk Telegram.apk; do
        if [[ ! -f "$apks/$apk" ]]; then
          echo "hl-lepton-android13-gapps-apps: APK not found at $apks/$apk" >&2
          exit 1
        fi
      done

      T=$(mktemp -d /tmp/hl-lepton-apps.XXXXXXXX)
      work="$T/runtime"
      mgr_sock="$work/sock/mgr.sock"
      mkdir -p "$T"/{home,config,xdg-data,state,run,keys,shm,tmp}
      mkdir -p "$data_dir/misc/keystore" "$work"/{dev/socket,dev/__properties__,mnt,cache,acct,apex,linkerconfig,storage,metadata,tmp,run,sock,cg}
      chmod 700 "$T/run" "$T/keys" "$data_dir/misc/keystore"

      broker= comp= mgr= init_pid=
      # Bash reaps background jobs asynchronously. Never block in wait on
      # a Darwin process stuck exiting with live HVF or GPU resources.
      stop_stage() {
        local signal attempt pid
        local -a remaining
        for signal in TERM KILL; do
          kill -"$signal" -- "$@" 2>/dev/null || true
          for ((attempt=0; attempt<20; attempt++)); do
            remaining=()
            for pid in "$@"; do
              if kill -0 -- "$pid" 2>/dev/null; then remaining+=("$pid"); fi
            done
            (( ''${#remaining[@]} )) || return 0
            set -- "''${remaining[@]}"
            sleep 0.1
          done
        done
        echo "ERROR: processes still exiting after SIGKILL: $*" >&2
        return 1
      }

      cleanup() {
        local status=$? pid
        trap - EXIT INT TERM
        set +e
        # Forked hl processes use guest argv and can lose the work path.
        # Signal init's private group as well as work-scoped hl helpers.
        local -a guests=()
        if [[ -n "$init_pid" ]]; then guests+=("-$init_pid" "$init_pid"); fi
        while read -r pid; do
          guests+=("$pid")
        done < <(pgrep -f "^/[^ ]*/bin/hl .*''${work}/" 2>/dev/null)
        if (( ''${#guests[@]} )); then
          stop_stage "''${guests[@]}" || { (( status )) || status=1; }
        fi
        for pid in "$mgr" "$comp" "$broker"; do
          [[ -n "$pid" ]] || continue
          stop_stage "$pid" || { (( status )) || status=1; }
        done
        if [[ $status -ne 0 ]]; then
          for f in "$T/broker.log" "$T/comp.log" "$work/mgr.log" "$work/init.log" "$work/android.log"; do
            [[ -f "$f" ]] && { echo "--- $f ---"; tail -n 80 "$f"; }
          done
        fi
        rm -rf -- "$T"
        exit $status
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      export HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_DATA_HOME="$T/xdg-data" XDG_STATE_HOME="$T/state"

      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/broker.sock" ]] || { echo "wc-broker did not become ready" >&2; exit 1; }

      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_MAC_ROUTER_NO_EXIT=1 WC_HL_MACOS_APP_SEPARATION=0 WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hllepton.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hllepton.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --socket wayland-0 --timeout 320 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/sv-gpu" --bell "$T/run/sv-gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/wayland-0" && -S "$T/run/wayland-0.prime" && -S "$T/run/sv-gpu.relay" ]] && break
        kill -0 "$comp" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/wayland-0" ]] || { echo "sv-guest wayland did not create wayland-0" >&2; exit 1; }

      ${hostResolvConfHelper}
      ${androidEthernetIpConfigHelper}
      write_host_resolv_conf "$work/resolv.conf"
      ANDROID_DNS1=1.1.1.1
      ANDROID_DNS2=8.8.8.8
      seed_android_ethernet_ipconfig "$data_dir" "$work/resolv.conf"

      cat > "$work/bpfloader.rc" <<EOF
      on early-init
          setprop waydroid.xdg_runtime_dir /run/user/1000
          setprop waydroid.wayland_display wayland-0
          # hwcomposer.waydroid.so reads persist.waydroid.width/height (logical
          # Wayland units, multiplied by display->scale). Using 800x500 yields
          # 1600x1000 on 2x Retina (~4x fewer SwiftShader pixels than 3274x1924)
          # and 800x500 at 1x, with auto-computed ro.sf.lcd_density = 180 * scale.
          setprop persist.waydroid.width 800
          setprop persist.waydroid.height 500
          setprop waydroid.host.uid 1000
          setprop waydroid.host.gid 1000
          setprop persist.waydroid.multi_windows false
          setprop waydroid.active_apps Waydroid
          setprop waydroid.blacklist_apps ""
          setprop logd.ready true
          setprop persist.sys.waydroid.dns1 $ANDROID_DNS1
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2

      on property:waydroid.blacklist_apps=com.android.launcher3
          setprop waydroid.blacklist_apps ""

      on property:sys.boot_completed=1
          setprop waydroid.blacklist_apps ""
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2

      on load_bpf_programs
          setprop bpf.progs_loaded 1
      EOF

      # Strip dead 32-bit android.hardware.media.omx HIDL HAL from VINTF manifest
      # so hwservicemanager returns NOT_FOUND immediately and MediaCodecList uses
      # 64-bit Codec2 (mediaswcodec) without polling IOmxStore.
      if [[ -f "$rootfs/vendor/etc/vintf/manifest.xml" ]]; then
        awk '
          /<hal[[:space:]>]/ { buf = $0 ORS; in_hal = 1; next }
          in_hal {
            buf = buf $0 ORS
            if (/<\/hal>/) {
              if (buf !~ /<name>android\.hardware\.media\.omx<\/name>/) {
                printf "%s", buf
              }
              buf = ""
              in_hal = 0
            }
            next
          }
          { print }
        ' "$rootfs/vendor/etc/vintf/manifest.xml" > "$work/vintf-manifest.xml"
      fi

      cat > "$work/lmkd.rc" <<'EOF'
      # Masked: /system/bin/lmkd requires Linux PSI/vmpressure or in-kernel LMK.
      EOF

      cat > "$work/adb_root.rc" <<'EOF'
      service adb_root /system_ext/bin/adb_root
          disabled
          oneshot
      EOF

      cat > "$work/mediaserver.rc" <<'EOF'
      # Masked: 32-bit /system/bin/mediaserver is disabled on arm64-only hl.
      EOF

      cat > "$work/logd.rc" <<'EOF'
      service logd /system/bin/toybox sleep 9999
          user logd
          group logd
          oneshot
      EOF

      cat > "$work/surfaceflinger.rc" <<'EOF'
      service surfaceflinger /system/bin/surfaceflinger
          class core animation
          user system
          group graphics drmrpc readproc
          capabilities SYS_NICE
          oneshot
      EOF

      cat > "$work/netd.rc" <<'EOF'
      service netd /system/bin/netd
          class main
          capabilities CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER IPC_LOCK KILL NET_ADMIN NET_BIND_SERVICE NET_RAW SETUID SETGID
          group root net_admin
          socket dnsproxyd stream 0660 root inet
          socket mdns stream 0660 root system
          socket fwmarkd stream 0660 root inet
          updatable
          oneshot
      EOF

      ${hlContainerTools}/bin/wc-hl-manager \
        --socket "$mgr_sock" \
        --name "lepton-test-$$" \
        --android-logdw "$work/dev/socket/logdw" "$work/android.log" \
        --android-lmkd "$work/dev/socket/lmkd" \
        --android-media-stub \
        >"$work/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 100); do
        [[ -S "$mgr_sock" && -S "$work/dev/socket/logdw" && -S "$work/dev/socket/logdr" && -S "$work/dev/socket/lmkd" ]] && break
        kill -0 "$mgr" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$mgr_sock" && -S "$work/dev/socket/logdw" && -S "$work/dev/socket/logdr" && -S "$work/dev/socket/lmkd" ]] || {
        echo "wc-hl-manager did not create required Android sockets" >&2
        exit 1
      }

      common_binds=(
        --sysroot "$rootfs"
        --fs-mode rooted
        --isolated
        --guest-cwd /
        --bind "$rootfs:/:ro"
        --bind "$work/dev:/dev"
        --bind "$work/acct:/acct"
        --bind "$work/apex:/apex"
        --bind "$work/cache:/cache"
        --bind "$data_dir:/data"
        --bind "$work/linkerconfig:/linkerconfig"
        --bind "$work/metadata:/metadata"
        --bind "$work/mnt:/mnt"
        --bind "$work/storage:/storage"
        --bind "$work/tmp:/tmp"
        --bind "$work/run:/run"
        --bind "$T/run:/run/user/1000"
        --bind "$work/cg:/sys/fs/cgroup"
        --bind "$work/bpfloader.rc:/system/etc/init/bpfloader.rc:ro"
        --bind "$work/lmkd.rc:/system/etc/init/lmkd.rc:ro"
        --bind "$work/adb_root.rc:/system_ext/etc/init/adb_root.rc:ro"
        --bind "$work/mediaserver.rc:/system/etc/init/mediaserver.rc:ro"
        --bind "$work/logd.rc:/system/etc/init/logd.rc:ro"
        --bind "$work/surfaceflinger.rc:/system/etc/init/surfaceflinger.rc:ro"
        --bind "$work/netd.rc:/system/etc/init/netd.rc:ro"
        --bind "$work/resolv.conf:/system/etc/resolv.conf:ro"
        --bind "${iptablesRestoreStub}/bin/iptables-restore-stub:/system/bin/iptables-restore:ro"
        --bind "${iptablesRestoreStub}/bin/iptables-restore-stub:/system/bin/ip6tables-restore:ro"
        --bind "${arm32Qemu}/bin/qemu-arm:/system/bin/qemu-arm:ro"
        --bind "$apks:/apks:ro"
      )
      if [[ -f "$work/vintf-manifest.xml" ]]; then
        common_binds+=(--bind "$work/vintf-manifest.xml:/vendor/etc/vintf/manifest.xml:ro")
      fi

      run_android() {
        local t="''${HL_TIMEOUT:-30}"
        env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --timeout "$t" --audio-backend null "''${common_binds[@]}" \
          "$rootfs/system/bin/sh" -c "$*"
      }

      # Give init and its hl descendants a private process group for teardown.
      set -m
      env \
        HL_CONTAINER_SOCKET="$mgr_sock" \
        HL_VIRTUAL_ROOT=1 \
        HL_ANDROID_KMSG=0 \
        HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
        HL_PROC_CMDLINE="androidboot.hardware=waydroid androidboot.selinux=permissive androidboot.container=1" \
        PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
        ${hl}/bin/hl --timeout 320 --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/init" second_stage \
        >"$work/init.log" 2>&1 & init_pid=$!
      set +m

      # Wait for Android init to claim VPID 1 and bind property_service before
      # spawning any run_android helper (otherwise sh can race init for VPID 1).
      prop_deadline=$((SECONDS + 30))
      while (( SECONDS < prop_deadline )); do
        [[ -S "$work/dev/socket/property_service" ]] && break
        kill -0 "$init_pid" 2>/dev/null || { echo "Android init exited before property_service" >&2; exit 1; }
        kill -0 "$mgr" 2>/dev/null || { echo "wc-hl-manager exited before property_service" >&2; exit 1; }
        kill -0 "$comp" 2>/dev/null || { echo "sv-guest wayland exited before property_service" >&2; exit 1; }
        sleep 0.1
      done
      [[ -S "$work/dev/socket/property_service" ]] || {
        echo "Android init did not create $work/dev/socket/property_service within 30s" >&2
        exit 1
      }

      # 1. Wait up to 180s for sys.boot_completed == 1.
      boot_deadline=$((SECONDS + 180))
      boot_done=0
      while (( SECONDS < boot_deadline )); do
        kill -0 "$init_pid" 2>/dev/null || { echo "Android init exited prematurely" >&2; exit 1; }
        kill -0 "$mgr" 2>/dev/null || { echo "wc-hl-manager exited prematurely" >&2; exit 1; }
        kill -0 "$comp" 2>/dev/null || { echo "sv-guest wayland exited prematurely" >&2; exit 1; }
        bc=$(HL_TIMEOUT=10 run_android "getprop sys.boot_completed" 2>/dev/null | tr -d '\r\n' || true)
        if [[ "$bc" == "1" ]]; then
          boot_done=1
          break
        fi
        sleep 2
      done
      [[ "$boot_done" == "1" ]] || { echo "Android did not reach sys.boot_completed=1 within 180s" >&2; exit 1; }

      # 2. Assert GAPPS packages are registered.
      pkgs_out=$(HL_TIMEOUT=30 run_android "pm list packages" | tr -d '\r')
      for pkg in com.google.android.gms com.android.vending com.google.android.gsf; do
        grep -qx "package:$pkg" <<<"$pkgs_out" || {
          echo "Missing GAPPS package: $pkg" >&2
          echo "$pkgs_out" >&2
          exit 1
        }
      done

      # 3. Install ShatteredPD and Telegram APKs (skip if already installed in
      # persistent test-data to avoid triggering ACTION_PACKAGE_REPLACED Play
      # Protect scans on warm runs).
      if grep -qx "package:com.shatteredpixel.shatteredpixeldungeon" <<<"$pkgs_out"; then
        echo "ShatteredPD install: already installed (skipping pm install)"
      else
        spd_inst=$(HL_TIMEOUT=90 run_android "pm install -r -g /apks/ShatteredPD.apk")
        echo "ShatteredPD install: $spd_inst"
        grep -q 'Success' <<<"$spd_inst" || { echo "ShatteredPD install failed" >&2; exit 1; }
      fi

      if grep -qx "package:org.telegram.messenger.web" <<<"$pkgs_out"; then
        echo "Telegram install: already installed (skipping pm install)"
      else
        tg_inst=$(HL_TIMEOUT=90 run_android "pm install -r -g /apks/Telegram.apk")
        echo "Telegram install: $tg_inst"
        grep -q 'Success' <<<"$tg_inst" || { echo "Telegram install failed" >&2; exit 1; }
      fi

      # 4. Launch ShatteredPD and verify process + SurfaceFlinger layer.
      spd_start=$(HL_TIMEOUT=45 run_android "am start -W -n com.shatteredpixel.shatteredpixeldungeon/.android.AndroidLauncher")
      echo "ShatteredPD start: $spd_start"
      grep -q 'Status: ok' <<<"$spd_start" || { echo "ShatteredPD launch did not return Status: ok" >&2; exit 1; }
      sleep 3
      spd_procs=$(HL_TIMEOUT=20 run_android "dumpsys activity processes")
      grep -qE '[1-9][0-9]*:com\.shatteredpixel\.shatteredpixeldungeon/' <<<"$spd_procs" || {
        echo "ShatteredPD not alive in dumpsys activity processes" >&2
        exit 1
      }
      spd_sf=$(HL_TIMEOUT=20 run_android "dumpsys SurfaceFlinger --list")
      grep -q 'com.shatteredpixel.shatteredpixeldungeon' <<<"$spd_sf" || {
        echo "ShatteredPD missing from dumpsys SurfaceFlinger --list" >&2
        echo "$spd_sf" >&2
        exit 1
      }

      # 5. Launch Telegram and verify process + SurfaceFlinger layer.
      tg_start=$(HL_TIMEOUT=45 run_android "am start -W -n org.telegram.messenger.web/org.telegram.messenger.DefaultIcon")
      echo "Telegram start: $tg_start"
      grep -q 'Status: ok' <<<"$tg_start" || { echo "Telegram launch did not return Status: ok" >&2; exit 1; }
      sleep 3
      tg_procs=$(HL_TIMEOUT=20 run_android "dumpsys activity processes")
      grep -qE '[1-9][0-9]*:org\.telegram\.messenger\.web/' <<<"$tg_procs" || {
        echo "Telegram not alive in dumpsys activity processes" >&2
        exit 1
      }
      tg_sf=$(HL_TIMEOUT=20 run_android "dumpsys SurfaceFlinger --list")
      grep -q 'org.telegram.messenger.web' <<<"$tg_sf" || {
        echo "Telegram missing from dumpsys SurfaceFlinger --list" >&2
        echo "$tg_sf" >&2
        exit 1
      }

      # Allow post-boot and package-install work to settle on the live home
      # screen. Keep the strict < 1.0% gate without forcing sleep or Doze.
      HL_TIMEOUT=20 run_android "/system/bin/am force-stop com.shatteredpixel.shatteredpixeldungeon"
      HL_TIMEOUT=20 run_android "/system/bin/am force-stop org.telegram.messenger.web"
      home_start=$(HL_TIMEOUT=20 run_android "/system/bin/am start -W -a android.intent.action.MAIN -c android.intent.category.HOME")
      grep -q 'Status: ok' <<<"$home_start" || { echo "HOME launch failed: $home_start" >&2; exit 1; }
      sleep 30

      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-lepton-android13-gapps-apps"
      echo "LEPTON_ANDROID13_GAPPS_APPS_PASS"
    '';
  };

  leptonLauncherScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-lepton-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      export HL_NET_ANDROID_ETH0=1
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"
      android_base="''${HL_ANDROID_DIR:-$HOME/Library/Caches/waycompose/android-arm64}"
      rootfs="''${HL_ANDROID_ROOTFS:-$android_base/rootfs}"
      apks="''${HL_ANDROID_APKS:-$android_base/apks}"
      work="''${HL_ANDROID_WORK:-$android_base/runtime}"
      data_dir="''${HL_ANDROID_DATA:-$android_base/data}"
      mgr_sock="$work/sock/mgr.sock"

      if [[ ! -x "$rootfs/system/bin/init" ]]; then
        echo "darwin-subsystem-linux-lepton: Android ARM64 rootfs not found at $rootfs" >&2
        exit 1
      fi

      ${hostResolvConfHelper}
      ${androidEthernetIpConfigHelper}

      common_binds=(
        --sysroot "$rootfs"
        --fs-mode rooted
        --isolated
        --guest-cwd /
        --bind "$rootfs:/:ro"
        --bind "$work/dev:/dev"
        --bind "$work/acct:/acct"
        --bind "$work/apex:/apex"
        --bind "$work/cache:/cache"
        --bind "$data_dir:/data"
        --bind "$work/linkerconfig:/linkerconfig"
        --bind "$work/metadata:/metadata"
        --bind "$work/mnt:/mnt"
        --bind "$work/storage:/storage"
        --bind "$work/tmp:/tmp"
        --bind "$work/run:/run"
        --bind "$session:/run/user/1000"
        --bind "$work/cg:/sys/fs/cgroup"
        --bind "$work/bpfloader.rc:/system/etc/init/bpfloader.rc:ro"
        --bind "$work/lmkd.rc:/system/etc/init/lmkd.rc:ro"
        --bind "$work/adb_root.rc:/system_ext/etc/init/adb_root.rc:ro"
        --bind "$work/mediaserver.rc:/system/etc/init/mediaserver.rc:ro"
        --bind "$work/logd.rc:/system/etc/init/logd.rc:ro"
        --bind "$work/surfaceflinger.rc:/system/etc/init/surfaceflinger.rc:ro"
        --bind "$work/netd.rc:/system/etc/init/netd.rc:ro"
        --bind "$work/resolv.conf:/system/etc/resolv.conf:ro"
        --bind "${iptablesRestoreStub}/bin/iptables-restore-stub:/system/bin/iptables-restore:ro"
        --bind "${iptablesRestoreStub}/bin/iptables-restore-stub:/system/bin/ip6tables-restore:ro"
        --bind "${arm32Qemu}/bin/qemu-arm:/system/bin/qemu-arm:ro"
      )
      if [[ -d "$apks" ]]; then
        common_binds+=(--bind "$apks:/apks:ro")
      fi
      if [[ -f "$rootfs/vendor/etc/vintf/manifest.xml" ]]; then
        common_binds+=(--bind "$work/vintf-manifest.xml:/vendor/etc/vintf/manifest.xml:ro")
      fi

      if [[ "''${1:-}" == "shell" ]]; then
        shift
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || {
          echo "darwin-subsystem-linux-lepton: container not ready (missing $mgr_sock or $work/dev/socket/property_service)" >&2
          exit 1
        }
        [[ -f "$work/resolv.conf" ]] || write_host_resolv_conf "$work/resolv.conf"
        export HL_CONTAINER_SOCKET="$mgr_sock"
        export HL_VIRTUAL_ROOT=1
        export HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}"
        export PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
        if [[ $# -eq 0 ]]; then
          exec ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh"
        else
          exec ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c "$*"
        fi
      fi

      ${sessionServices}/bin/wc-macos-session-services --ensure
      ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu

      mkdir -p "$data_dir/misc/keystore" "$work"/{dev/socket,dev/__properties__,mnt,cache,acct,apex,linkerconfig,storage,metadata,tmp,run,sock,cg}
      chmod 700 "$data_dir/misc/keystore"
      rm -rf "$work"/apex/* "$work"/linkerconfig/* "$work"/dev/socket/* "$work"/dev/__properties__/* "$work"/dev/input "$work"/sock/*

      write_host_resolv_conf "$work/resolv.conf"
      ANDROID_DNS1=1.1.1.1
      ANDROID_DNS2=8.8.8.8
      seed_android_ethernet_ipconfig "$data_dir" "$work/resolv.conf"

      cat > "$work/bpfloader.rc" <<EOF
      on early-init
          setprop waydroid.xdg_runtime_dir /run/user/1000
          setprop waydroid.wayland_display wayland-0
          # hwcomposer.waydroid.so reads persist.waydroid.width/height (logical
          # Wayland units, multiplied by display->scale). Using 800x500 yields
          # 1600x1000 on 2x Retina (~4x fewer SwiftShader pixels than 3274x1924)
          # and 800x500 at 1x, with auto-computed ro.sf.lcd_density = 180 * scale.
          setprop persist.waydroid.width 800
          setprop persist.waydroid.height 500
          # Override /vendor/waydroid.prop's waydroid.host.uid=0: Waydroid's
          # libbinder.so IPCThreadState::getCallingUid() rewrites callers with
          # uid == waydroid.host.uid into AID_SYSTEM (1000), which breaks
          # ActivityManagerService.onShellCommand() and Binder.onShellCommand()
          # (both strictly require ROOT_UID=0 or SHELL_UID=2000).
          setprop waydroid.host.uid 1000
          setprop waydroid.host.gid 1000
          # Keep the single full-screen Android desktop window visible even
          # when only Launcher3 is active (/vendor/waydroid.prop blacklists
          # com.android.launcher3 and leaves waydroid.active_apps unset).
          setprop persist.waydroid.multi_windows false
          setprop waydroid.active_apps Waydroid
          setprop waydroid.blacklist_apps ""
          setprop logd.ready true
          setprop persist.sys.waydroid.dns1 $ANDROID_DNS1
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2

      on property:waydroid.blacklist_apps=com.android.launcher3
          setprop waydroid.blacklist_apps ""

      on property:sys.boot_completed=1
          setprop waydroid.blacklist_apps ""
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2

      on load_bpf_programs
          setprop bpf.progs_loaded 1
      EOF

      # Strip dead 32-bit android.hardware.media.omx HIDL HAL from VINTF manifest
      # so hwservicemanager returns NOT_FOUND immediately and MediaCodecList uses
      # 64-bit Codec2 (mediaswcodec) without polling IOmxStore.
      if [[ -f "$rootfs/vendor/etc/vintf/manifest.xml" ]]; then
        awk '
          /<hal[[:space:]>]/ { buf = $0 ORS; in_hal = 1; next }
          in_hal {
            buf = buf $0 ORS
            if (/<\/hal>/) {
              if (buf !~ /<name>android\.hardware\.media\.omx<\/name>/) {
                printf "%s", buf
              }
              buf = ""
              in_hal = 0
            }
            next
          }
          { print }
        ' "$rootfs/vendor/etc/vintf/manifest.xml" > "$work/vintf-manifest.xml"
      fi

      cat > "$work/lmkd.rc" <<'EOF'
      # Masked: /system/bin/lmkd requires Linux PSI/vmpressure or in-kernel LMK.
      # Defining `service lmkd` with `disabled` still allows `init.rc`'s explicit
      # `start lmkd` to launch it without its control socket; masking the unit
      # makes that trigger a harmless no-op.
      EOF

      cat > "$work/adb_root.rc" <<'EOF'
      service adb_root /system_ext/bin/adb_root
          disabled
          oneshot
      EOF

      cat > "$work/mediaserver.rc" <<'EOF'
      # Masked: 32-bit /system/bin/mediaserver is disabled on arm64-only hl.
      # Defining `service media` with `disabled` still allows `start media` /
      # `restart media` triggers in init.rc / zygote to execute it; masking the
      # unit entirely makes those triggers harmless no-ops.
      EOF

      cat > "$work/logd.rc" <<'EOF'
      service logd /system/bin/toybox sleep 9999
          user logd
          group logd
          oneshot
      EOF

      cat > "$work/surfaceflinger.rc" <<'EOF'
      service surfaceflinger /system/bin/surfaceflinger
          class core animation
          user system
          group graphics drmrpc readproc
          capabilities SYS_NICE
          oneshot
      EOF

      cat > "$work/netd.rc" <<'EOF'
      service netd /system/bin/netd
          class main
          capabilities CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER IPC_LOCK KILL NET_ADMIN NET_BIND_SERVICE NET_RAW SETUID SETGID
          group root net_admin
          socket dnsproxyd stream 0660 root inet
          socket mdns stream 0660 root system
          socket fwmarkd stream 0660 root inet
          updatable
          oneshot
      EOF

      ${hlContainerTools}/bin/wc-hl-manager \
        --socket "$mgr_sock" \
        --name lepton-arm64 \
        --android-logdw "$work/dev/socket/logdw" "$work/android.log" \
        --android-lmkd "$work/dev/socket/lmkd" \
        --android-media-stub \
        >"$work/mgr.log" 2>&1 &
      mgr_pid=$!
      init_pid=

      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        if [[ -n "$init_pid" ]]; then
          kill -TERM "$init_pid" 2>/dev/null || true
          for _ in $(seq 1 10); do
            kill -0 "$init_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$init_pid" 2>/dev/null || true
        fi
        [[ -n "$mgr_pid" ]] && kill -TERM "$mgr_pid" 2>/dev/null || true
        if [[ -n "$mgr_pid" ]]; then
          for _ in $(seq 1 15); do
            kill -0 "$mgr_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$mgr_pid" 2>/dev/null || true
        fi
        pkill -9 -f "$rootfs/system/bin/init|/system_ext/bin/|/system/bin/|/vendor/bin/|/apex/com\.android\." 2>/dev/null || true
        for p in "$init_pid" "$mgr_pid"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      for _ in $(seq 1 50); do
        [[ -S "$mgr_sock" && -S "$work/dev/socket/logdw" && -S "$work/dev/socket/logdr" && -S "$work/dev/socket/lmkd" ]] && break
        sleep 0.05
      done

      kmsg="''${HL_ANDROID_KMSG:-0}"
      echo "Starting ARM64 Android 13 (Lepton / GAPPS) on Waycompose..." >&2
      echo "  Logs: $work/android.log" >&2
      echo "  Init log: $work/init.log (set HL_ANDROID_KMSG=1 for live kmsg on stderr)" >&2
      echo "  Shell: darwin-subsystem-linux-lepton shell" >&2
      if [[ "$kmsg" != "0" && -n "$kmsg" ]]; then
        env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_ANDROID_KMSG="$kmsg" \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          HL_PROC_CMDLINE="androidboot.hardware=waydroid androidboot.selinux=permissive androidboot.container=1" \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/init" second_stage "$@" &
      else
        env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_ANDROID_KMSG=0 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          HL_PROC_CMDLINE="androidboot.hardware=waydroid androidboot.selinux=permissive androidboot.container=1" \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/init" second_stage "$@" \
          >"$work/init.log" 2>&1 &
      fi
      init_pid=$!
      rc=0
      wait "$init_pid" || rc=$?
      init_pid=
      exit "$rc"
    '';
  };

  leptonLauncher = pkgs.runCommand "darwin-subsystem-linux-lepton" { } ''
    mkdir -p "$out/bin"
    cp ${leptonLauncherScript} "$out/bin/darwin-subsystem-linux-lepton"
    chmod +x "$out/bin/darwin-subsystem-linux-lepton"
  '';
in {
  inherit
    arm32Qemu
    crossEventfdClient
    binderLeptonClient
    desktopSysroot
    containerRunner
    testCrossBoxEventfdInotify
    testLeptonBinderAshmem
    testDbusUnmodified
    testPipewireUnmodified
    testSystemdUnmodified
    testXwaylandSatellite
    testKwinWayland
    testMacosAppsDesktopBridge
    testMacosWindowProxyKwin
    testLinuxToMacAppsSeparation
    testLeptonAndroid13GappsApps
    desktopLauncher
    leptonLauncher;
}
