# Full ARM64 Linux container sysroot, product launchers (desktop/KWin/Lepton),
# and bounded end-to-end hardware verification tests for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS.
{ pkgs, guest, guestApps, native, hl, hlContainerTools, gpuFixtureTools,
  kosmickrisp, compositor, sessionServices, guestIcd, guestMesa, androidVulkanHal, androidGrallocHal,
  guestFontsConf, waylandGpuClients, waylandGpuController, guestMacosAppLaunch,
  arm32Qemu ? import ./arm32-exec.nix { inherit pkgs; },
  appleGpuKsystemstats ? import ./apple-gpu-ksystemstats { inherit pkgs guest guestApps; },
  kdeHardwareKcm ? import ./kde-hardware-kcm { inherit pkgs guest guestApps; },
  androidIme ? null }:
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

  plasmaDesktopPackages = [
    guestApps.kdePackages.kwin
    guestApps.kdePackages.plasma-workspace
    guestApps.kdePackages.plasma-desktop
    guestApps.kdePackages.konsole
    guestApps.kdePackages.dolphin
    guestApps.kdePackages.systemsettings
    # Full unmodified KDE Plasma 6 / Gear application suite
    guestApps.kdePackages.kate
    guestApps.kdePackages.kcalc
    guestApps.kdePackages.gwenview
    guestApps.kdePackages.okular
    guestApps.kdePackages.ark
    guestApps.kdePackages.spectacle
    guestApps.kdePackages.plasma-systemmonitor
    guestApps.kdePackages.kinfocenter
    guestApps.kdePackages.kclock
    guestApps.kdePackages.kweather
    guestApps.kdePackages.kcharselect
    guestApps.kdePackages.kcolorchooser
    guestApps.kdePackages.kfind
    guestApps.kdePackages.elisa
    guestApps.kdePackages.dragon
    guestApps.kdePackages.filelight
    guestApps.kdePackages.kolourpaint
    guestApps.kdePackages.kwalletmanager
    guestApps.kdePackages.ksystemlog
    # Runtime backends, image/media plugins, and QML providers for KDE apps
    guestApps.kdePackages.ksystemstats
    guestApps.kdePackages.kwallet
    guestApps.kdePackages.kimageformats
    guestApps.kdePackages.qtimageformats
    guestApps.kdePackages.qtmultimedia
    guestApps.kdePackages.qtcharts
    guestApps.kdePackages.kweathercore
    guestApps.kdePackages.kholidays
    guestApps.kdePackages.breeze
    guestApps.kdePackages.breeze-icons
    guestApps.kdePackages.qqc2-breeze-style
    guestApps.kdePackages.qqc2-desktop-style
    guestApps.kdePackages.plasma-integration
    guestApps.kdePackages.plasma5support
    guestApps.kdePackages.plasma-pa
    guestApps.kdePackages.plasma-nm
    guestApps.kdePackages.powerdevil
    guestApps.kdePackages.networkmanager-qt
    guestApps.kdePackages.bluedevil
    guestApps.kdePackages.bluez-qt
    guestApps.kdePackages.plasma-activities
    guestApps.kdePackages.plasma-activities-stats
    guestApps.kdePackages.kirigami.unwrapped
    guestApps.kdePackages.kirigami-addons
    guestApps.kdePackages.kdeclarative
    guestApps.kdePackages.kcmutils
    guestApps.kdePackages.kitemmodels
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
    # Core Qt6 and KF6 QML/plugin providers required by KCMs (kcm_pulseaudio,
    # kcm_networkmanagement, kcm_bluetooth) and kcmshell6 via plasmaQmlPaths
    # and plasmaPluginPaths (already in the plasmashell/systemsettings closure).
    guestApps.kdePackages.qtbase
    guestApps.kdePackages.qtdeclarative
    guestApps.kdePackages.qt5compat
    guestApps.kdePackages.qtsvg
    guestApps.kdePackages.qtwayland
    guestApps.python3
    guestApps.python3Packages.pyqt6
    guestApps.python3Packages.pyqt6-sip
    guestApps.kdePackages.kcoreaddons
    guestApps.kdePackages.kconfig
    guestApps.kdePackages.kguiaddons
    guestApps.kdePackages.ki18n
    guestApps.kdePackages.kiconthemes
    guestApps.kdePackages.knotifications
    guestApps.kdePackages.kwindowsystem
    guestApps.kdePackages.ksvg
    guestApps.kdePackages.prison
    guestApps.kdePackages.layer-shell-qt
    guestApps.kdePackages.knewstuff
    guestApps.kdePackages.xdg-desktop-portal-kde
    guestApps.at-spi2-core
    guestApps.gsettings-desktop-schemas
    guestApps.shared-mime-info
    guestApps.hicolor-icon-theme
    guestApps.sound-theme-freedesktop
    guestApps.desktop-file-utils
    guestApps.firefox
  ];

  # Arch-independent English OCR traineddata assembled locally on the build host
  # (copies only eng.traineddata so no x86_64-linux ELFs enter the guest closure).
  tesseractEng = pkgs.runCommand "waycompose-tessdata-eng" { preferLocalBuild = true; } ''
    mkdir -p "$out/share/tessdata"
    cp -L "${(pkgs.tesseract.override { enableLanguages = [ "eng" ]; })}/share/tessdata/eng.traineddata" \
      "$out/share/tessdata/eng.traineddata"
  '';

  # Build-time pruned & unified KDE search paths shared across systemd --user,
  # kde-container.conf, and host-runner.conf.
  # Use direct store paths rather than symlinkJoin (lndir): KF6 KPackage
  # canonicalizes package roots and rejects symlinks escaping the joined dir
  # with "Path traversal attempt detected".
  plasmaWrapperBins = [
    "${guestApps.kdePackages.plasma-workspace}/bin/startplasma-wayland"
    "${guestApps.kdePackages.kwin}/bin/kwin_wayland_wrapper"
    "${guestApps.kdePackages.kwin}/bin/kwin_wayland"
    "${guestApps.kdePackages.kactivitymanagerd}/libexec/kactivitymanagerd"
    "${guestApps.kdePackages.kded}/bin/kded6"
    "${guestApps.kdePackages.kglobalacceld}/libexec/kglobalacceld"
    "${guestApps.kdePackages.plasma-workspace}/bin/plasmashell"
    "${guestApps.kdePackages.powerdevil}/libexec/org_kde_powerdevil"
    "${guestApps.kdePackages.kservice}/bin/kbuildsycoca6"
    "${guestApps.kdePackages.ksystemstats}/bin/ksystemstats"
  ];

  plasmaEnv = pkgs.runCommand "waycompose-plasma-env" { preferLocalBuild = true; } ''
    set -euo pipefail
    mkdir -p "$out"

    declare -A seen_data=() seen_config=() seen_plugin=() seen_qml=() seen_icon=()
    data_dirs=()
    config_dirs=()
    plugin_paths=()
    qml_paths=()
    icon_dirs=()

    has_runtime_share_data() {
      local d="$1"
      local entry base
      for entry in "$d"/* "$d"/.*; do
        base="''${entry##*/}"
        [ "$base" = "." ] || [ "$base" = ".." ] && continue
        [ -e "$entry" ] || [ -L "$entry" ] || continue
        case "$base" in
          doc|man|info|emacs|locale|qlogging-categories6|aclocal|bash-completion|zsh|fish|gdb|cmake|systemtap|pkgconfig|gettext|gettext-1.0)
            ;;
          *)
            return 0
            ;;
        esac
      done
      return 1
    }

    add_data_dir() {
      local d="$1"
      [ -d "$d" ] || return 0
      [ -z "''${seen_data[$d]+x}" ] || return 0
      case "$d" in
        */share/gsettings-schemas/*)
          seen_data["$d"]=1
          data_dirs+=("$d")
          ;;
        *)
          if has_runtime_share_data "$d"; then
            seen_data["$d"]=1
            data_dirs+=("$d")
          fi
          ;;
      esac
    }

    add_config_dir() {
      local d="$1"
      [ -d "$d" ] || return 0
      [ -z "''${seen_config[$d]+x}" ] || return 0
      seen_config["$d"]=1
      config_dirs+=("$d")
    }

    add_plugin_path() {
      local d="$1"
      [ -d "$d" ] || return 0
      [ -z "''${seen_plugin[$d]+x}" ] || return 0
      seen_plugin["$d"]=1
      plugin_paths+=("$d")
    }

    add_qml_path() {
      local d="$1"
      [ -d "$d" ] || return 0
      [ -z "''${seen_qml[$d]+x}" ] || return 0
      seen_qml["$d"]=1
      qml_paths+=("$d")
    }

    add_icon_dir() {
      local d="$1"
      [ -d "$d" ] || return 0
      [ -z "''${seen_icon[$d]+x}" ] || return 0
      seen_icon["$d"]=1
      icon_dirs+=("$d")
    }

    # 1. Explicit desktop packages (preserve priority order; place generic DRM
    # sysfs GPU ksystemstats plugin first so it registers before upstream gpu).
    ${lib.optionalString (appleGpuKsystemstats != null) ''
    add_plugin_path "${appleGpuKsystemstats}/lib/qt-6/plugins"
    ''}
    ${lib.optionalString (kdeHardwareKcm != null) ''
    add_plugin_path "${kdeHardwareKcm}/lib/qt-6/plugins"
    add_data_dir "${kdeHardwareKcm}/share"
    ''}
    for pkg in ${lib.concatMapStringsSep " " (p: lib.escapeShellArg "${p}") plasmaDesktopPackages}; do
      add_data_dir "$pkg/share"
      add_config_dir "$pkg/etc/xdg"
      add_plugin_path "$pkg/lib/qt-6/plugins"
      add_qml_path "$pkg/lib/qt-6/qml"
      add_icon_dir "$pkg/share/icons"
    done
    add_data_dir "${guestApps.gsettings-desktop-schemas}/share/gsettings-schemas/${guestApps.gsettings-desktop-schemas.name}"

    # 2. Harvest transitive runtime search paths embedded in Nixpkgs'
    # wrapQtAppsHook binary (or shell) wrappers for the core KDE session daemons
    # without executing any aarch64-linux ELF on the x86_64-linux build host.
    sq="'"
    for wrapper in ${lib.concatMapStringsSep " " lib.escapeShellArg plasmaWrapperBins}; do
      [ -r "$wrapper" ] || continue
      while IFS= read -r path; do
        case "$path" in
          */lib/qt-6/plugins)
            add_plugin_path "$path"
            ;;
          */lib/qt-6/qml)
            add_qml_path "$path"
            ;;
          */etc/xdg)
            add_config_dir "$path"
            ;;
          */share/gsettings-schemas/*)
            add_data_dir "$path"
            ;;
          */share)
            add_data_dir "$path"
            add_icon_dir "$path/icons"
            ;;
        esac
      done < <(grep -aoE "/nix/store/[a-z0-9]{32}-[^[:cntrl:][:space:]\":;''${sq}]+" "$wrapper" || true)
    done

    join_colon() {
      local IFS=:
      printf '%s' "$*"
    }

    RAW_DATA_DIRS="$(join_colon ''${data_dirs[@]+"''${data_dirs[@]}"})"
    RAW_CONFIG_DIRS="$(join_colon ''${config_dirs[@]+"''${config_dirs[@]}"})"
    RAW_PLUGIN_PATHS="$(join_colon ''${plugin_paths[@]+"''${plugin_paths[@]}"})"
    RAW_QML_PATHS="$(join_colon ''${qml_paths[@]+"''${qml_paths[@]}"})"

    # 3. Collapse the 80+ Nix store directories into unified symlink trees
    # (matching NixOS /run/current-system/sw) while keeping the 7 KPackage roots
    # (share/plasma, share/kpackage) as direct store paths so KF6 KPackage
    # canonical-path checks never see symlinks escaping a package root.
    # This cuts QStandardPaths/KSvg/KSycoca/QtQml/KPluginMetaData statx storms
    # by 8x-60x across every process in the KDE session.
    OUT="$out" \
    RAW_DATA_DIRS="$RAW_DATA_DIRS" \
    RAW_CONFIG_DIRS="$RAW_CONFIG_DIRS" \
    RAW_PLUGIN_PATHS="$RAW_PLUGIN_PATHS" \
    RAW_QML_PATHS="$RAW_QML_PATHS" \
    UPDATE_MIME_DB="${pkgs.shared-mime-info}/bin/update-mime-database" \
    ${pkgs.python3}/bin/python3 - <<'PYEOF'
    import collections
    import os
    import shlex
    import subprocess

    out = os.environ["OUT"]
    raw_data = [p for p in os.environ["RAW_DATA_DIRS"].split(":") if p]
    raw_cfg = [p for p in os.environ["RAW_CONFIG_DIRS"].split(":") if p]
    raw_plug = [p for p in os.environ["RAW_PLUGIN_PATHS"].split(":") if p]
    raw_qml = [p for p in os.environ["RAW_QML_PATHS"].split(":") if p]

    # Guard against macOS case-insensitive APFS collisions inside any merged tree.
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

    kpkg_data = [
        d for d in raw_data
        if os.path.isdir(os.path.join(d, "plasma")) or os.path.isdir(os.path.join(d, "kpackage"))
    ]
    kpkg_set = set(kpkg_data)
    gset_data = [d for d in raw_data if "/share/gsettings-schemas/" in d and d not in kpkg_set]
    gset_set = set(gset_data)
    merge_data = [d for d in raw_data if d not in kpkg_set and d not in gset_set]

    # Single-package icon themes (breeze, breeze-dark, Breeze_Light, breeze_cursors, oxygen)
    # get one directory symlink instead of ~40k individual icon symlinks.
    icon_theme_counts = collections.Counter()
    for d in merge_data:
        ic = os.path.join(d, "icons")
        if os.path.isdir(ic):
            for theme in os.listdir(ic):
                icon_theme_counts[theme] += 1
    unique_icon_themes = {t for t, n in icon_theme_counts.items() if n == 1}

    merged_share = os.path.join(out, "share")
    merge_tree(
        merge_data,
        merged_share,
        skip_top=(
            "doc", "man", "info", "emacs", "locale", "qlogging-categories6",
            "aclocal", "bash-completion", "zsh", "fish", "gdb", "cmake",
            "systemtap", "pkgconfig", "gettext", "gettext-1.0", "dbus-1",
        ),
        dir_symlink_subtrees={"icons": unique_icon_themes},
        mime_packages_only=True,
    )
    mime_dir = os.path.join(merged_share, "mime")
    if os.path.isdir(os.path.join(mime_dir, "packages")):
        subprocess.run([os.environ["UPDATE_MIME_DB"], mime_dir], check=True)

    merged_plugins = os.path.join(out, "lib", "qt-6", "plugins")
    merge_tree(raw_plug, merged_plugins)

    merged_qml = os.path.join(out, "lib", "qt-6", "qml")
    merge_tree(raw_qml, merged_qml)

    merged_cfg = os.path.join(out, "etc", "xdg")
    merge_tree(raw_cfg, merged_cfg)

    final_data = [*kpkg_data, merged_share, *gset_data]
    final_icons = []
    if os.path.isdir(os.path.join(merged_share, "icons")):
        final_icons.append(os.path.join(merged_share, "icons"))
    for d in kpkg_data:
        ic = os.path.join(d, "icons")
        if os.path.isdir(ic):
            final_icons.append(ic)

    with open(os.path.join(out, "env.sh"), "w", encoding="utf-8") as fp:
        fp.write(f"PLASMA_DATA_DIRS={shlex.quote(':'.join(final_data))}\n")
        fp.write(f"PLASMA_CONFIG_DIRS={shlex.quote(merged_cfg)}\n")
        fp.write(f"PLASMA_PLUGIN_PATHS={shlex.quote(merged_plugins)}\n")
        fp.write(f"PLASMA_QML_PATHS={shlex.quote(merged_qml)}\n")
        fp.write(f"PLASMA_ICON_DIRS={shlex.quote(':'.join(final_icons))}\n")
    PYEOF
  '';

  plasmaBinPath = lib.makeBinPath plasmaDesktopPackages;

  gstPluginPackages = [
    guestApps.gst_all_1.gstreamer.out
    guestApps.gst_all_1.gst-plugins-base
    guestApps.gst_all_1.gst-plugins-good
    guestApps.gst_all_1.gst-plugins-bad
    guestApps.gst_all_1.gst-libav
  ];
  gstPluginPath = lib.concatMapStringsSep ":" (p: "${p}/lib/gstreamer-1.0") gstPluginPackages;

  # Upstream packages that ship systemd --user units (checked under
  # lib/systemd/user and share/systemd/user).
  kdeSystemdUserUnitPackages = [
    guestApps.pipewire
    guestApps.xdg-desktop-portal
    guestApps.at-spi2-core
  ] ++ plasmaDesktopPackages;

  # Unmodified upstream session D-Bus activation service packages (including
  # plasma-workspace with org.kde.KSplash.service and xdg-desktop-portal with
  # org.freedesktop.portal.Documents.service).
  kdeDbusSessionServicePackages = [
    guestApps.kdePackages.plasma-workspace
    guestApps.kdePackages.kactivitymanagerd
    guestApps.kdePackages.kded
    guestApps.kdePackages.kglobalacceld
    guestApps.kdePackages.kio
    guestApps.kdePackages.kio-extras
    guestApps.kdePackages.dolphin
    guestApps.kdePackages.ksystemstats
    guestApps.kdePackages.kwallet
    guestApps.kdePackages.spectacle
    guestApps.kdePackages.kclock
    guestApps.kdePackages.kweather
    guestApps.kdePackages.elisa
    guestApps.kdePackages.kwalletmanager
    guestApps.kdePackages.xdg-desktop-portal-kde
    guestApps.xdg-desktop-portal
    guestApps.at-spi2-core
  ];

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
    guestApps.curl
    guestApps.gnutar
    guestApps.gzip
    guestApps.xz
    guestApps.bzip2
    guestApps.zstd
    guestApps.zip
    guestApps.unzip
    guestApps.p7zip
    guestApps.pulseaudio
    guestApps.fprintd
    guestApps.linux-pam
    guestApps.gnome-keyring
    guestApps.cups
    guestApps.brightnessctl
    guestApps.socat
    guestApps.xdg-utils
    guestApps.fuse3
  ];
  guestCliBinPath = lib.makeBinPath guestCliPackages;
  guestPath = "${plasmaBinPath}:${guestCliBinPath}:${guestApps.systemd}/bin:${guestApps.dbus}/bin:${guestApps.pipewire}/bin:${guestApps.xwayland-satellite}/bin:${guestApps.xwayland}/bin:${guestApps.xkbcomp}/bin:${guestApps.xdpyinfo}/bin:${guestApps.xhost}/bin:/run/wrappers/bin:/bin:/usr/bin";

  guestCorePackages = [
    guestApps.glibc
    guestApps.ncurses
    guestApps.cacert
    guestApps.cacert.hashed
    guestApps.systemd
    guestApps.dbus
    guestApps.pipewire
    guestApps.gst_all_1.gstreamer
    guestApps.noto-fonts-cjk-sans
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
    guestApps.glib
    guestApps.gobject-introspection
    guestApps.gjs
    guestApps.xdg-desktop-portal
    tesseractEng
    guestIcd
    guestMesa
  ] ++ gstPluginPackages ++ guestCliPackages ++ plasmaDesktopPackages;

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
      { name = libpipewire-module-metadata }
      { name = libpipewire-module-access }
      { name = libpipewire-module-client-node }
      { name = libpipewire-module-adapter }
      { name = libpipewire-module-spa-node-factory }
      {
        name = libpipewire-module-pulse-tunnel
        flags = [ ifexists nofail ]
        args = {
          tunnel.mode = sink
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
          tunnel.mode = source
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

  gjsTypelibPath = lib.concatStringsSep ":" [
    "${guestApps.glib.out}/lib/girepository-1.0"
    "${guestApps.gobject-introspection}/lib/girepository-1.0"
  ];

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
        <allow receive_sender="*"/>
      </policy>
      <policy user="root">
        <allow own="org.freedesktop.NetworkManager"/>
        <allow own="org.bluez"/>
        <allow own="org.freedesktop.UPower"/>
        <allow own="org.freedesktop.UDisks2"/>
        <allow own="net.reactivated.Fprint"/>
        <allow own="org.freedesktop.GeoClue2"/>
        <allow own="org.freedesktop.login1"/>
        <allow own="org.freedesktop.systemd1"/>
        <allow own="org.freedesktop.locale1"/>
        <allow own="org.freedesktop.timedate1"/>
        <allow own="org.waycompose.Hardware"/>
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
      <servicedir>/usr/share/waycompose/dbus-1/services</servicedir>
      <standard_session_servicedirs/>
      <servicedir>/usr/share/dbus-1/services</servicedir>
      ${lib.concatMapStringsSep "\n      " (p: "<servicedir>${p}/share/dbus-1/services</servicedir>") kdeDbusSessionServicePackages}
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
      "$out/dev/dri/by-path" "$out/dev/input/by-path" "$out/dev/binderfs" \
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
      "$out/etc/fonts" "$out/etc/dbus-1" "$out/etc/cups" "$out/etc/pipewire" "$out/etc/ssl/certs" "$out/etc/pki/tls/certs" \
      "$out/etc/systemd/user" \
      "$out/etc/systemd/user/sockets.target.wants" \
      "$out/etc/systemd/user/default.target.wants" \
      "$out/etc/systemd/user/pipewire.service.wants" \
      "$out/etc/systemd/user/plasma-workspace.target.wants" \
      "$out/etc/systemd/user/pipewire.socket.d" \
      "$out/etc/systemd/user/pipewire.service.d" \
      "$out/etc/systemd/user/pipewire-pulse.socket.d" \
      "$out/etc/systemd/user/pipewire-pulse.service.d" \
      "$out/etc/systemd/user/plasma-kwin_wayland.service.d" \
      "$out/etc/systemd/user/plasma-plasmashell.service.d" \
      "$out/etc/profiles" "$out/etc/static" "$out/etc/pam.d" "$out/etc/xdg/xdg-desktop-portal" \
      "$out/run/opengl-driver/share/glvnd/egl_vendor.d" \
      "$out/run/opengl-driver/share/vulkan/icd.d" \
      "$out/run/opengl-driver/lib/gbm" \
      "$out/run/opengl-driver/lib/dri" \
      "$out/run/current-system/sw/bin" \
      "$out/run/wrappers/bin" \
      "$out/run/waycompose-host" \
      "$out/run/dbus" \
      "$out/run/cups" \
      "$out/run/log/journal" \
      "$out/run/udev/data" \
      "$out/run/systemd/system" \
      "$out/var/lib/systemd/linger" \
      "$out/var/log" \
      "$out/usr/share/dbus-1/services" \
      "$out/usr/share/applications" \
      "$out/usr/lib/systemd/user" \
      "$out/usr/share/waycompose/dbus-1/services" \
      "$out/usr/share/waycompose/applications" \
      "$out/usr/share/waycompose/ui-test" \
      "$out/tmp" "$out/var/tmp"

    # DRM primary + render nodes, virtual evdev placeholders + by-path links, and Android/rfkill nodes.
    touch "$out/dev/dri/card0" "$out/dev/dri/renderD128" \
          "$out/dev/input/event0" "$out/dev/input/event1"
    ln -s ../card0 "$out/dev/dri/by-path/pci-0000:00:02.0-card"
    ln -s ../renderD128 "$out/dev/dri/by-path/pci-0000:00:02.0-render"
    ln -s ../event0 "$out/dev/input/by-path/platform-waycompose-event-kbd"
    ln -s ../event1 "$out/dev/input/by-path/platform-waycompose-event-mouse"
    touch "$out/dev/binder" "$out/dev/hwbinder" "$out/dev/vndbinder" "$out/dev/ashmem" "$out/dev/rfkill" "$out/dev/fuse"
    touch "$out/dev/binderfs/binder" "$out/dev/binderfs/hwbinder" "$out/dev/binderfs/vndbinder"
    # DRM primary (226:0) + render (226:128) PCI sysfs identity for libdrm / Mesa Zink / KWin / logind.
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
      printf 'DEVTYPE=drm_connector\n' > "$pci/drm/card0/$conn/uevent"
      ln -s .. "$pci/drm/card0/$conn/device"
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

    # Virtual /dev/fuse misc char device (10:229) for xdg-document-portal / FUSE3.
    fuse_misc="$out/sys/devices/virtual/misc/fuse"
    printf '10:229\n' > "$fuse_misc/dev"
    printf 'MAJOR=10\nMINOR=229\nDEVNAME=fuse\n' > "$fuse_misc/uevent"
    ln -s ../../../../class/misc "$fuse_misc/subsystem"
    ln -s ../../devices/virtual/misc/fuse "$out/sys/class/misc/fuse"
    ln -s ../../devices/virtual/misc/fuse "$out/sys/dev/char/10:229"

    # Virtual /dev/rfkill misc char device (10:242) + /sys/class/rfkill sysfs
    # matching hl's ns.rs synthesis so KDE Airplane Mode / Wi-Fi / BT rfkill stay in sync.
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
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${guestMacosAppLaunch}/bin/wc-macos-app-launch "$out/usr/bin/wc-macos-app-launch"
    ln -s ${guestApps.kdePackages.dolphin}/bin/dolphin "$out/usr/bin/dolphin"
    ln -s ${guestApps.kdePackages.systemsettings}/bin/systemsettings "$out/usr/bin/systemsettings"
    ln -s ${guestApps.kdePackages.konsole}/bin/konsole "$out/usr/bin/konsole"
    ln -s ${guestApps.htop}/bin/htop "$out/usr/bin/htop"
    ln -s ${guestApps.btop}/bin/btop "$out/usr/bin/btop"
    ln -s ${guestApps.gnome-keyring}/bin/gnome-keyring-daemon "$out/run/wrappers/bin/gnome-keyring-daemon"
    ln -s ${guestApps.kdePackages.libksysguard}/libexec/ksysguard/ksgrd_network_helper "$out/run/wrappers/bin/ksgrd_network_helper"
    ln -s ${lib.getExe' guestApps.fuse3 "fusermount3"} "$out/run/wrappers/bin/fusermount3"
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
    for ctrl in "''${WC_CONTROL_SOCKET:-}" "/run/waycompose-host/wayland-0.control" "$HOME/Library/Caches/waycompose/session-$uid/wayland-0.control"; do
      if [[ -n "$ctrl" && -S "$ctrl" ]]; then
        ctrl_esc="''${ctrl//\\/\\\\}"
        ctrl_esc="''${ctrl_esc//,/\\,}"
        printf 'set-sole-wm %s\n' "$mode" | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$ctrl_esc"
        exit 0
      fi
    done
    for holes in "''${WC_HOLES_SOCKET:-}" "/run/waycompose-host/wayland-0.holes" "$HOME/Library/Caches/waycompose/session-$uid/wayland-0.holes"; do
      if [[ -n "$holes" && -S "$holes" ]]; then
        holes_esc="''${holes//\\/\\\\}"
        holes_esc="''${holes_esc//,/\\,}"
        printf '{"cmd":"set_sole_wm","target":"auto","mode":"%s"}\n' "$mode" \
          | ${guestApps.socat}/bin/socat -t 2 - "UNIX-CONNECT:$holes_esc"
        exit 0
      fi
    done
    echo "waycompose-toggle-full-shell: compositor control/holes socket not found" >&2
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
      "''${XDG_RUNTIME_DIR:-/run/user/$uid}/kwin-window-bridge.sock" \
      "$HOME/Library/Caches/waycompose/session-$uid/kde/runtime/kwin-window-bridge.sock"; do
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
    if [[ -n "''${WC_HOST_KWIN_SOCKET:-}" ]]; then
      exec ${hlContainerTools}/bin/wc-webkit-browser --wayland-socket "$WC_HOST_KWIN_SOCKET" "$@"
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
        # Wait briefly for PipeWire and PulseAudio sockets on initial session start.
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
    cat > "$out/usr/bin/waycompose-kde-logout" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    set +e
    mode="''${1:-logout}"
    uid=$(id -u)
    user="''${USER:-$(id -un 2>/dev/null || echo user)}"
    runtime="''${XDG_RUNTIME_DIR:-/run/user/$uid}"
    bridge_sock="$runtime/kwin-window-bridge.sock"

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

    if [[ -S "$bridge_sock" ]]; then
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
          echo "waycompose-kde-logout: logout vetoed by unsaved macOS apps: $blocked_apps" >&2
          send_veto_notification "$blocked_apps"
          if [[ "$mode" != "--post-exit" ]]; then
            exit 1
          fi
        fi
      fi
    fi

    if [[ "$mode" == "--check-only" ]]; then
      exit 0
    fi

    if [[ -e "/var/lib/systemd/linger/$user" ]]; then
      ${guestApps.systemd}/bin/systemctl --user --no-block stop graphical-session.target >/dev/null 2>&1 || true
    else
      ${guestApps.systemd}/bin/systemctl --user --no-block stop plasma-workspace-wayland.target graphical-session.target >/dev/null 2>&1 || true
      ${guestApps.systemd}/bin/systemctl --user --no-block exit >/dev/null 2>&1 || true
    fi
    exit 0
    EOF
    chmod +x "$out/usr/bin/waycompose-kde-logout"
    ln -s ${guestApps.coreutils}/bin/echo "$out/bin/echo"
    ln -s ${guestApps.coreutils}/bin/true "$out/bin/true"
    ln -s ${guestApps.coreutils}/bin/sleep "$out/bin/sleep"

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
    mkdir -p "$out/usr/share/waycompose/apps-manager" "$out/usr/share/waycompose/locales"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-macos-apps-manager}/* "$out/usr/share/waycompose/apps-manager/"
    cp -r ${../../locales}/* "$out/usr/share/waycompose/locales/"
    cat > "$out/usr/bin/waycompose-macos-apps-manager" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    export PYTHONPATH="${guestApps.python3Packages.pyqt6}/${guestApps.python3.sitePackages}:${guestApps.python3Packages.pyqt6-sip}/${guestApps.python3.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${guestApps.python3}/bin/python3 /usr/share/waycompose/apps-manager/waycompose-macos-apps-manager.py "$@"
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
    mkdir -p "$out/usr/share/waycompose/hw-settings" \
      "$out/usr/share/waycompose/plasma/systemsettings/externalmodules" \
      "$out/usr/share/plasma/systemsettings/externalmodules"
    cp -r ${../../crates/wc-hl-container/assets/waycompose-hw-settings}/* "$out/usr/share/waycompose/hw-settings/"
    cat > "$out/usr/bin/waycompose-macos-hw-settings" <<'EOF'
    #!${guestApps.bashInteractive}/bin/bash
    export WC_LOCALES_DIR="/usr/share/waycompose/locales"
    export PYTHONPATH="${guestApps.python3Packages.pyqt6}/${guestApps.python3.sitePackages}:${guestApps.python3Packages.pyqt6-sip}/${guestApps.python3.sitePackages}''${PYTHONPATH:+:$PYTHONPATH}"
    exec ${guestApps.python3}/bin/python3 /usr/share/waycompose/hw-settings/waycompose-macos-hw-settings.py "$@"
    EOF
    chmod +x "$out/usr/bin/waycompose-macos-hw-settings"
    # Native inline Plasma 6 KQuickConfigModule (`kcm_waycompose_hardware.so`) is
    # registered via QT_PLUGIN_PATH + XDG_DATA_DIRS (no externalmodules popup).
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
    Exec=${guestApps.kdePackages.konsole}/bin/konsole -e /usr/bin/waycompose-touchid-demo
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
    Comment=Native macOS WebKit browser rendering directly into KWin Wayland
    Exec=/usr/bin/wc-webkit-browser %u
    Icon=web-browser
    StartupWMClass=org.waycompose.WebKitBrowser
    Categories=Network;WebBrowser;
    MimeType=text/html;x-scheme-handler/http;x-scheme-handler/https;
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
    cat > "$out/etc/xdg/xdg-desktop-portal/kde-portals.conf" <<'EOF'
    [preferred]
    default=kde
    EOF
    cat > "$out/etc/cups/client.conf" <<'EOF'
    ServerName /run/cups/cups.sock
    EOF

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
    for pw_cfg in "${guestApps.pipewire}/share/pipewire"/*; do
      [ -e "$pw_cfg" ] || continue
      base="$(basename "$pw_cfg")"
      [ "$base" = "pipewire.conf" ] && continue
      ln -s "$pw_cfg" "$out/etc/pipewire/$base"
    done
    ln -s ${pipewireTestConf} "$out/etc/pipewire/pipewire-test.conf"
    ln -s ${pipewireDesktopConf} "$out/etc/pipewire/pipewire.conf"
    ln -s ${guestApps.tzdata}/share/zoneinfo/UTC "$out/etc/localtime"
    ln -s ${guestApps.tzdata}/share/zoneinfo "$out/usr/share/zoneinfo"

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
    ln -s ${guestApps.cacert.hashed}/etc/ssl/certs/* "$out/etc/ssl/certs/"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-certificates.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-bundle.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/cert.pem"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/pki/tls/certs/ca-bundle.crt"
    touch "$out/etc/passwd" "$out/etc/group" "$out/etc/resolv.conf"
    # systemd --user's manager_default_environment() unconditionally overwrites
    # PATH with Nixpkgs' defaultPathNormal (only systemd/bin) and unsets
    # XDG_SEAT/XDG_VTNR/XDG_SESSION_*. Restore them for all user units and
    # transient scopes (e.g. KIO launching dolphin/systemsettings from Plasma).
    source ${plasmaEnv}/env.sh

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
      uid, 0, "waycompose", "wayland", "user", "KDE", "seat0",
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
    const sessionDesktop = ARGV[4] || "KDE";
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

    printf '%s\n' "${plasmaEnv}" > "$out/etc/waycompose-sysroot-stamp"

    cat > "$out/etc/systemd/user.conf" <<EOF
    [Manager]
    DefaultTimeoutStopSec=5s
    DefaultEnvironment="DBUS_SYSTEM_BUS_ADDRESS=unix:path=/run/dbus/system_bus_socket"
    DefaultEnvironment="CUPS_SERVER=/run/cups/cups.sock"
    DefaultEnvironment="PATH=${guestPath}"
    DefaultEnvironment="SHELL=/bin/bash"
    DefaultEnvironment="XDG_SEAT=seat0"
    DefaultEnvironment="XDG_VTNR=0"
    DefaultEnvironment="XDG_SESSION_CLASS=user"
    DefaultEnvironment="XDG_SESSION_TYPE=wayland"
    DefaultEnvironment="XDG_SESSION_DESKTOP=KDE"
    DefaultEnvironment="XDG_CURRENT_DESKTOP=KDE"
    DefaultEnvironment="XDG_MENU_PREFIX=plasma-"
    DefaultEnvironment="QT_QPA_PLATFORM=wayland"
    DefaultEnvironment="QT_WAYLAND_RECONNECT=1"
    DefaultEnvironment="QT_QPA_PLATFORMTHEME=kde"
    DefaultEnvironment="QT_ACCESSIBILITY=1"
    DefaultEnvironment="ACCESSIBILITY_ENABLED=1"
    DefaultEnvironment="GTK_A11Y=atspi"
    DefaultEnvironment="SV_DRM_NODE=/dev/dri/renderD128"
    DefaultEnvironment="QT_PLUGIN_PATH=$PLASMA_PLUGIN_PATHS"
    DefaultEnvironment="NIXPKGS_QT6_QML_IMPORT_PATH=$PLASMA_QML_PATHS"
    DefaultEnvironment="QML_FORCE_DISK_CACHE=1"
    DefaultEnvironment="XDG_DATA_DIRS=/usr/share/waycompose:$PLASMA_DATA_DIRS:/usr/share"
    DefaultEnvironment="XDG_CONFIG_DIRS=$PLASMA_CONFIG_DIRS:/etc/xdg"
    DefaultEnvironment="SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
    DefaultEnvironment="NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
    DefaultEnvironment="SSL_CERT_DIR=/etc/ssl/certs"
    DefaultEnvironment="TZDIR=/usr/share/zoneinfo"
    DefaultEnvironment="GST_PLUGIN_SYSTEM_PATH_1_0=${gstPluginPath}"
    DefaultEnvironment="TESSDATA_PREFIX=${tesseractEng}/share/tessdata"
    EOF

    # Wire ALL upstream systemd --user base targets/slices from systemd itself,
    # preserving *.wants/*.requires symlinks (cp -rL turns wants symlinks into
    # regular files that systemd ignores).
    if [ -d "${guestApps.systemd}/example/systemd/user" ]; then
      cp -rfP --no-preserve=mode "${guestApps.systemd}/example/systemd/user/." "$out/usr/lib/systemd/user/"
    fi

    # Wire ALL upstream KDE Plasma 6 / PipeWire / xdg-desktop-portal / AT-SPI2
    # systemd --user units unmodified.
    for pkg in ${lib.concatMapStringsSep " " (p: "\"${p}\"") kdeSystemdUserUnitPackages}; do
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
    TimeoutStopSec=3s
    EOF

    # Install unmodified-KWin 6 JavaScript proxy-window bridge plugin.
    # KWin 6's KWin::Script::callDBus accepts at most 9 QJSValue arguments, so
    # use 7-arg WindowGeometry(appId, cx, cy, cw, ch, active, minimized) rather
    # than 14-arg WindowState (which QJSEngine silently truncates to 9 args).
    mkdir -p "$out/usr/share/kwin/scripts/waycompose-window-bridge/contents/code"
    cp ${./kwin-bridge-script/metadata.json} "$out/usr/share/kwin/scripts/waycompose-window-bridge/metadata.json"
    cp ${./kwin-bridge-script/contents/code/main.js} "$out/usr/share/kwin/scripts/waycompose-window-bridge/contents/code/main.js"

    # Legitimate macOS interoperability user units.
    cat > "$out/usr/lib/systemd/user/waycompose-pulse-env.service" <<'EOF'
    [Unit]
    Description=Propagate macOS Session Audio & Dictation Environment to systemd and D-Bus
    DefaultDependencies=no
    Requires=dbus.socket
    After=dbus.socket dbus.service
    Before=pipewire.service graphical-session-pre.target plasma-kwin_wayland.service
    ConditionEnvironment=!WC_LAUNCHER_ENV_SYNCED=1

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=${guestApps.bashInteractive}/bin/bash -c 'vars=("DICTATION_API_HOME=%t/dictation-api"); if [ -S "%t/pulse/native" ]; then vars+=("PULSE_SERVER=unix:%t/pulse/native" "PULSE_COOKIE=%t/pulse/cookie"); fi; if [ -S "%t/pipewire-0" ]; then vars+=("PIPEWIRE_RUNTIME_DIR=%t" "PIPEWIRE_REMOTE=pipewire-0"); fi; if [ -s /run/waycompose-session-id ]; then sid="$(${guestApps.coreutils}/bin/tr -d "\r\n" < /run/waycompose-session-id)"; if [ -n "$sid" ]; then vars+=("XDG_SESSION_ID=$sid" "XDG_SEAT=seat0" "XDG_VTNR=0"); fi; fi; for k in USER LOGNAME TZ HL_CONTAINER_SOCKET WC_SESSION_ID WC_HOST_KWIN_SOCKET WC_HOLES_SOCKET WC_CONTROL_SOCKET WC_RFKILL_STATE_FILE; do if [ -n "''${!k:-}" ]; then vars+=("$k=''${!k}"); fi; done; ${guestApps.systemd}/bin/systemctl --user set-environment "''${vars[@]}" || true; ${guestApps.dbus}/bin/dbus-update-activation-environment --systemd "''${vars[@]}" || true'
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
    cat > "$out/usr/lib/systemd/user/waycompose-kde-logout-guard.service" <<'EOF'
    [Unit]
    Description=Waycompose KDE Pre-Logout Unsaved macOS App Guard
    DefaultDependencies=no
    After=plasma-kwin_wayland.service plasma-plasmashell.service graphical-session.target
    PartOf=plasma-workspace.target graphical-session.target

    [Service]
    Type=oneshot
    RemainAfterExit=yes
    ExecStart=/bin/true
    ExecStop=/usr/bin/waycompose-kde-logout --check-only
    TimeoutStopSec=8s
    EOF
    cat > "$out/usr/lib/systemd/user/waycompose-probe.service" <<'EOF'
    [Unit]
    Description=Waycompose systemd probe unit

    [Service]
    Type=oneshot
    ExecStart=/bin/true
    EOF

    # Enable core user session sockets, PipeWire, and macOS interop units.
    ln -sf /usr/lib/systemd/user/dbus.socket "$out/etc/systemd/user/sockets.target.wants/dbus.socket"
    ln -sf /usr/lib/systemd/user/dbus.service "$out/etc/systemd/user/default.target.wants/dbus.service"
    ln -sf /usr/lib/systemd/user/waycompose-pulse-env.service "$out/etc/systemd/user/default.target.wants/waycompose-pulse-env.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/pipewire.service.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-pw-audio-meta-sync.service "$out/etc/systemd/user/default.target.wants/waycompose-pw-audio-meta-sync.service"
    ln -sf /usr/lib/systemd/user/waycompose-kde-logout-guard.service "$out/etc/systemd/user/plasma-workspace.target.wants/waycompose-kde-logout-guard.service"
    if [ -e "$out/usr/lib/systemd/user/pipewire.socket" ]; then
      ln -sf /usr/lib/systemd/user/pipewire.socket "$out/etc/systemd/user/sockets.target.wants/pipewire.socket"
    fi
    if [ -e "$out/usr/lib/systemd/user/pipewire.service" ]; then
      ln -sf /usr/lib/systemd/user/pipewire.service "$out/etc/systemd/user/default.target.wants/pipewire.service"
    fi
    if [ -e "$out/usr/lib/systemd/user/at-spi-dbus-bus.service" ]; then
      ln -sf /usr/lib/systemd/user/at-spi-dbus-bus.service "$out/etc/systemd/user/default.target.wants/at-spi-dbus-bus.service"
    fi

    # Skip container PipeWire when host native macOS PipeWire
    # (WC_AUDIO_BACKEND=pipewire) is bind-mounted at %t/pipewire-0.
    for unit in pipewire.socket pipewire.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pipewire-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/.wc-host-pipewire
    EOF
    done

    # Prevent pipewire-pulse from binding over host macOS PulseAudio at %t/pulse/native.
    # Use a dedicated sentinel rather than !%t/pulse/native so pipewire-pulse.socket
    # does not block socket activation of pipewire-pulse.service when host pulse is absent.
    for unit in pipewire-pulse.socket pipewire-pulse.service; do
      cat > "$out/etc/systemd/user/$unit.d/10-host-pulse-guard.conf" <<'EOF'
    [Unit]
    ConditionPathExists=!%t/.wc-host-pulse
    EOF
    done

    # Notify macOS window bridge on KWin exit so session-launched macOS apps close cleanly.
    cat > "$out/etc/systemd/user/plasma-kwin_wayland.service.d/01-waycompose-logout.conf" <<'EOF'
    [Service]
    ExecStopPost=-/usr/bin/waycompose-kde-logout --post-exit
    EOF

    # Capture KWin and PlasmaShell stderr into %t/hl-{kwin,plasmashell}.log when
    # systemd-journald is absent so diagnostics remain visible without wrapping binaries.
    cat > "$out/etc/systemd/user/plasma-kwin_wayland.service.d/02-waycompose-log.conf" <<'EOF'
    [Service]
    StandardOutput=append:%t/hl-kwin.log
    StandardError=append:%t/hl-kwin.log
    EOF
    cat > "$out/etc/systemd/user/plasma-plasmashell.service.d/02-waycompose-log.conf" <<'EOF'
    [Service]
    StandardOutput=append:%t/hl-plasmashell.log
    StandardError=append:%t/hl-plasmashell.log
    EOF
  '';

  # Generate a live /etc/resolv.conf from macOS (/private/var/run/resolv.conf
  # or scutil --dns) with public DNS fallback so container/host Linux apps and
  # Android native tools resolve hostnames cleanly.
  hostResolvConfHelper = ''
    write_host_resolv_conf() {
      local dest="$1"
      local dest_dir tmp
      dest_dir=$(dirname -- "$dest")
      tmp=$(mktemp "$dest_dir/.resolv.XXXXXX") || return 1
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
        printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$tmp" || { rm -f -- "$tmp"; return 1; }
      fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f -- "$tmp" "$dest" || { rm -f -- "$tmp"; return 1; }
    }
  '';

  # Pre-seed Android 13's EthernetConfigStore binary v3 ipconfig.txt for eth0
  # with the live macOS primary IPv4/prefix/gateway and host IPv4 DNS servers
  # (fallback 10.0.2.15/24 gw 10.0.2.2, DNS 1.1.1.1 / 8.8.8.8). Also populates
  # ANDROID_DNS1 and ANDROID_DNS2 for waycompose-lepton.rc property seeding.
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
      mkdir -p "$eth_dir"
      local tmp
      tmp=$(mktemp "$eth_dir/.ipconfig.XXXXXX") || return 1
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
      if ! "$perl_bin" -e '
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
      ' "$tmp" "$ip_addr" "$prefix" "$def_gw" "''${dns_list[@]}"; then
        rm -f -- "$tmp"
        return 1
      fi
      chmod 644 "$tmp" 2>/dev/null || true
      mv -f -- "$tmp" "$ipcfg" || { rm -f -- "$tmp"; return 1; }
    }
  '';

  # Static configuration consumed by the native Rust `wc-dsl-launch` binary in
  # `wc-hl-container-runner` mode (zero Bash wrapper or PATH collision).
  kdeContainerConf = pkgs.runCommand "kde-container.conf" { preferLocalBuild = true; } ''
    source ${plasmaEnv}/env.sh
    cat > "$out" <<EOF
    hl_bin=${hl}/bin/hl
    sysroot=${desktopSysroot}
    trampoline_bin=${hlContainerTools}/bin/wc-elf-trampoline
    guest_path=${guestPath}
    plasma_data_dirs=$PLASMA_DATA_DIRS
    plasma_config_dirs=$PLASMA_CONFIG_DIRS
    plasma_plugin_paths=$PLASMA_PLUGIN_PATHS
    plasma_qml_paths=$PLASMA_QML_PATHS
    plasma_icon_dirs=$PLASMA_ICON_DIRS
    xkb_config_root=${guestApps.xkeyboard_config}/share/X11/xkb
    spa_plugin_dir=${guestApps.pipewire}/lib/spa-0.2
    pipewire_module_dir=${guestApps.pipewire}/lib/pipewire-0.3
    native_terminfo_dir=${native.ncurses}/share/terminfo
    EOF
  '';

  # Reusable container box runner: connects each `hl` process to the container's
  # `wc-hl-manager` socket and exposes the full desktop + GPU + IPC sysroot via
  # the native Rust `wc-dsl-launch` binary (preserving Mach-O ad-hoc signature).
  containerRunner = pkgs.runCommand "wc-hl-container-runner" { } ''
    mkdir -p "$out/bin" "$out/share/darwin-subsystem-linux"
    cp ${hlContainerTools}/bin/wc-dsl-launch "$out/bin/wc-dsl-launch"
    ln -s wc-dsl-launch "$out/bin/wc-hl-container-runner"
    cp ${kdeContainerConf} "$out/share/darwin-subsystem-linux/kde-container.conf"
  '';

  # Shared live in-session idle-CPU gate helper for desktop/container/app tests.
  # Under wc-neo-testrunner ($WC_IDLE_CPU_REQUEST_FILE set): triggers a live
  # in-session sample before teardown so the runner records + enforces < 1.0%.
  # Standalone: runs wc-neo-testrunner idle-cpu directly with the same gate.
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

  # Static configuration consumed by the native Rust `wc-dsl-launch` binary so
  # standalone CLI entry points execute directly with zero Bash or Perl scripts.
  hostRunnerConf = pkgs.runCommand "host-runner.conf" { preferLocalBuild = true; } ''
    source ${plasmaEnv}/env.sh
    cat > "$out" <<EOF
    hl_bin=${hl}/bin/hl
    sysroot=${desktopSysroot}
    trampoline_bin=${hlContainerTools}/bin/wc-elf-trampoline
    linux_bash=${guestApps.bashInteractive}/bin/bash
    linux_htop=${guestApps.htop}/bin/htop
    linux_btop=${guestApps.btop}/bin/btop
    guest_coreutils_env=${guestApps.coreutils}/bin/env
    guest_path=${guestCliBinPath}:${plasmaBinPath}:${guestApps.systemd}/bin:${guestApps.dbus}/bin:${guestApps.pipewire}/bin:${guestApps.xwayland-satellite}/bin:${guestApps.xwayland}/bin:${guestApps.xkbcomp}/bin:${guestApps.xdpyinfo}/bin:${guestApps.xhost}/bin:/run/wrappers/bin:/bin:/usr/bin
    plasma_data_dirs=$PLASMA_DATA_DIRS
    plasma_config_dirs=$PLASMA_CONFIG_DIRS
    plasma_plugin_paths=$PLASMA_PLUGIN_PATHS
    plasma_qml_paths=$PLASMA_QML_PATHS
    plasma_icon_dirs=$PLASMA_ICON_DIRS
    xkb_config_root=${guestApps.xkeyboard_config}/share/X11/xkb
    spa_plugin_dir=${guestApps.pipewire}/lib/spa-0.2
    pipewire_module_dir=${guestApps.pipewire}/lib/pipewire-0.3
    native_terminfo_dir=${native.ncurses}/share/terminfo
    EOF
  '';

  # Uncontained host runner for standalone CLI tools (darwin-subsystem-linux-bash, htop, btop):
  # runs as a parallel Linux ELF view of the macOS system via the native Rust
  # `wc-dsl-launch` binary (preserving Mach-O ad-hoc signature).
  hostRunner = pkgs.runCommand "wc-hl-host-runner" { } ''
    mkdir -p "$out/bin" "$out/share/darwin-subsystem-linux"
    cp ${hlContainerTools}/bin/wc-dsl-launch "$out/bin/wc-dsl-launch"
    ln -s wc-dsl-launch "$out/bin/wc-hl-host-runner"
    cp ${hostRunnerConf} "$out/share/darwin-subsystem-linux/host-runner.conf"
  '';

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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/srv.log" ]] && { echo "--- srv.log ---"; cat "$T/srv.log" || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$srv" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/srv.log" ]] && { echo "--- srv.log ---"; cat "$T/srv.log" || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$dbus" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$dbus" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/dbus.log" ]] && { echo "--- dbus.log ---"; cat "$T/dbus.log" || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name dbus-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=35
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/kde/runtime/bus" ]] && break; kill -0 "$dbus"; sleep 0.05; done
      [[ -S "$T/run/kde/runtime/bus" ]]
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$pw" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$pw" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/pw.log" ]] && { echo "--- pw.log ---"; tail -n 60 "$T/pw.log" || true; }
          [[ -f "$T/pwdump.log" ]] && { echo "--- pwdump.log ---"; tail -n 60 "$T/pwdump.log" || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name pw-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=35
      PIPEWIRE_DEBUG=2 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.pipewire}/bin/pipewire -c /etc/pipewire/pipewire-test.conf >"$T/pw.log" 2>&1 & pw=$!
      for _ in $(seq 1 120); do [[ -S "$T/run/kde/runtime/pipewire-0" ]] && break; kill -0 "$pw" 2>/dev/null || break; sleep 0.05; done
      [[ -S "$T/run/kde/runtime/pipewire-0" ]] || { echo "pipewire-0 socket never appeared"; exit 1; }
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$sd" "$dbus" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$sd" "$dbus" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/sd.log" ]] && { echo "--- sd.log ---"; cat "$T/sd.log" || true; }
          [[ -f "$T/dbus.log" ]] && { echo "--- dbus.log ---"; cat "$T/dbus.log" || true; }
        fi
        chmod -R u+rwx "$T" 2>/dev/null || true
        rm -rf -- "$T" || true
        exit "$status"
      }
      trap cleanup EXIT
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name systemd-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done
      export HOME="$T/home" HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=45
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export SYSTEMD_UNIT_PATH="/etc/systemd/user:/usr/lib/systemd/user"
      # Reserve vpid 1 so unmodified systemd --user runs with PID > 1 (required by systemd --user).
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/bin/systemctl --version >/dev/null
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.systemd}/lib/systemd/systemd --user --log-level=debug --log-target=console \
        >"$T/sd.log" 2>&1 & sd=$!
      # Wait for systemd's private socket and socket-activated user D-Bus.
      ready=0
      for _ in $(seq 1 100); do
        if [[ -S "$T/run/kde/runtime/systemd/private" && -S "$T/run/kde/runtime/bus" ]]; then ready=1; break; fi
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$xws" "$comp" "$broker" "$mgr"; do [[ -n "$p" ]] && kill "$p" 2>/dev/null || true; done
        for p in "$xws" "$comp" "$broker" "$mgr"; do [[ -n "$p" ]] && wait "$p" 2>/dev/null || true; done
        if [[ $status -ne 0 ]]; then
          for f in broker comp xws; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log" || true; }
          done
        fi
        rm -rf -- "$T" || true
        exit "$status"
      }
      trap cleanup EXIT
      mkdir -p "$T/run/kde/tmp/.X11-unix"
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
      export WAYLAND_DISPLAY="/run/waycompose-host/wayland-fx"
      export WC_HL_PRIME="$T/run/wayland-fx.prime"
      export WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/waycompose-host/gpu"
      export SV_BELL="/run/waycompose-host/gpu.bell"

      RUST_LOG=info RUST_BACKTRACE=1 ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.xwayland-satellite}/bin/xwayland-satellite :12 >"$T/xws.log" 2>&1 & xws=$!
      for _ in $(seq 1 150); do
        [[ -S "$T/run/kde/tmp/.X11-unix/X12" ]] && break
        kill -0 "$xws" 2>/dev/null || break; sleep 0.1
      done
      [[ -S "$T/run/kde/tmp/.X11-unix/X12" ]] || { echo "xwayland-satellite did not create X12 socket"; exit 1; }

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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$nested" "$kwin" "$pw" "$dbus" "$face" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
        done
        for p in "$nested" "$kwin" "$pw" "$dbus" "$face" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        if [[ $status -ne 0 ]]; then
          for f in comp face nested kwin; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log" || true; }
          done
        fi
        rm -rf -- "$T" || true
        exit "$status"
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

      # Windowless Metal face expecting KWin's GPU-composited IOSurface tree output
      # (require >= 160x120 so a 32x32 cursor/auxiliary surface cannot satisfy the face
      # early and trigger xdg_toplevel.close before the nested EGL client renders).
      TMPDIR="$T" XDG_RUNTIME_DIR="$T/run" WC_MAC_MACH_SERVICE="org.waycompose.hlkwin.$$.main" ${gpuFixtureTools}/bin/hl-headless-face org.kde.kwin_wayland,org.kde.kwin,kwin_wayland,org.kde.kwin.wayland 4 4 30 --distinct 4 --min-size 160x120 >"$T/face.log" 2>&1 & face=$!
      sleep 0.5

      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name kwin-test >"$T/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 50); do [[ -S "$T/mgr.sock" ]] && break; sleep 0.05; done

      export HL_CONTAINER_SOCKET="$T/mgr.sock" HL_TIMEOUT=55
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export WAYLAND_DISPLAY="/run/waycompose-host/wayland-fx"
      export WC_HL_PRIME="$T/run/wayland-fx.prime"
      export WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/waycompose-host/gpu"
      export SV_BELL="/run/waycompose-host/gpu.bell"

      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/kde/runtime/bus" ]] && break; kill -0 "$dbus"; sleep 0.05; done

      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.pipewire}/bin/pipewire -c /etc/pipewire/pipewire-test.conf >"$T/pw.log" 2>&1 & pw=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/kde/runtime/pipewire-0" ]] && break; kill -0 "$pw"; sleep 0.05; done

      QT_FORCE_STDERR_LOGGING=1 QT_LOGGING_RULES="kwin_*.warning=true" \
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.kdePackages.kwin}/bin/kwin_wayland \
        --wayland-display /run/waycompose-host/wayland-fx --socket kwin-0 --width 320 --height 240 \
        >"$T/kwin.log" 2>&1 & kwin=$!

      for _ in $(seq 1 200); do
        [[ -S "$T/run/kde/runtime/kwin-0" ]] && break
        kill -0 "$kwin" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/kde/runtime/kwin-0" ]] || { echo "kwin_wayland did not create kwin-0"; exit 1; }
      sleep 0.5

      # Launch a nested ARM64 Linux EGL client inside KWin's own Wayland compositor!
      (
        export WAYLAND_DISPLAY=kwin-0 HL_TIMEOUT=15
        exec ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
          ${waylandGpuClients}/bin/hl-wayland-egl-client kwin-nested-egl 8
      ) >"$T/nested.log" 2>&1 & nested=$!

      wait "$face"; face=
      for _ in $(seq 1 50); do
        grep -q 'HL_WAYLAND_EGL_FIRST_FRAME' "$T/nested.log" 2>/dev/null && break
        kill -0 "$nested" 2>/dev/null || break
        sleep 0.1
      done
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
        exec ${hostRunner}/bin/wc-dsl-launch --cmd "$@"
      fi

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
      user=$(id -un)
      kwin_backend="''${WC_KWIN_BACKEND:-drm}"
      case "$kwin_backend" in
        drm|DRM) kwin_backend="drm" ;;
        wayland|WAYLAND) kwin_backend="wayland" ;;
        *)
          echo "darwin-subsystem-linux-desktop: invalid WC_KWIN_BACKEND='$kwin_backend' (expected 'drm' or 'wayland')" >&2
          exit 2
          ;;
      esac
      export WC_KWIN_BACKEND="$kwin_backend"
      kde_res="''${HL_KDE_RES:-1280x800}"
      if [[ ! "$kde_res" =~ ^[1-9][0-9]*x[1-9][0-9]*$ ]]; then
        echo "darwin-subsystem-linux-desktop: invalid HL_KDE_RES='$kde_res' (expected WxH)" >&2
        exit 2
      fi
      kde_root="$session/kde"
      kde_runtime="$kde_root/runtime"
      mgr_sock="$kde_runtime/wc-hl-desktop.mgr.sock"
      bridge_sock="$kde_runtime/kwin-window-bridge.sock"
      wc_session_id="waycompose-kde-$$"
      export WC_SESSION_ID="$wc_session_id"
      kde_root_re="$(ere_escape "$kde_root")"
      mgr_sock_re="$(ere_escape "$mgr_sock")"
      bridge_sock_re="$(ere_escape "$bridge_sock")"
      # Tear down any stale KDE-scoped processes left by an interrupted prior run
      # before starting a fresh session (strictly scoped to $kde_root).
      if [[ -d "$kde_root" && ( -s "$kde_root/wc-hl-desktop.mgr.pid" || -S "$mgr_sock" || -S "$bridge_sock" || -S "$kde_root/run/dbus/system_bus_socket" ) ]]; then
        unlink "$kde_root/run/hw-sidecar.sock" 2>/dev/null || true
        stale_pids=()
        if [[ -s "$kde_root/wc-hl-desktop.mgr.pid" ]]; then
          old_mgr="$(tr -d '\r\n' < "$kde_root/wc-hl-desktop.mgr.pid" 2>/dev/null || true)"
          [[ "$old_mgr" =~ ^[1-9][0-9]*$ && "$old_mgr" != "1" && "$old_mgr" != "$$" ]] && kill -0 -- "$old_mgr" 2>/dev/null && stale_pids+=("$old_mgr")
        fi
        stale_pat="^/[^ ]*/bin/hl(-c|-rust)? .*''${kde_root_re}/|wc-hl-manager.*''${mgr_sock_re}|wc-macos-window-bridge.*''${bridge_sock_re}|wc-macos-hw-dbus.*''${kde_root_re}/run/dbus/system_bus_socket|wc-macos-hw-helper.*''${kde_root_re}/run/hw-sidecar\\.sock"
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
      mkdir -p "$kde_root"/{run/dbus,run/cups,tmp/.X11-unix,shm,runtime,var/lib,binfmt} \
               "$kde_runtime/dictation-api" \
               "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d"
      chmod 700 "$kde_runtime" "$kde_runtime/dictation-api" 2>/dev/null || true
      chmod 1777 "$kde_root/tmp/.X11-unix" 2>/dev/null || true
      rm -f "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/05-waycompose-session.conf" \
            "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/10-waycompose-backend.conf" \
            "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/20-waycompose-headless.conf"
      if [[ "''${HL_KWIN_HEADLESS:-0}" == "1" ]]; then
        cat > "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/20-waycompose-headless.conf" <<'EOF'
      [Service]
      UnsetEnvironment=WAYLAND_DISPLAY DISPLAY
      ExecStart=
      ExecStart=${guestApps.kdePackages.kwin}/bin/kwin_wayland_wrapper --xwayland --virtual
      EOF
      elif [[ "$kwin_backend" == "wayland" ]]; then
        cat > "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/10-waycompose-backend.conf" <<'EOF'
      [Service]
      UnsetEnvironment=DISPLAY
      Environment=WAYLAND_DISPLAY=/run/waycompose-host/wayland-0
      EOF
        cat > "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/05-waycompose-session.conf" <<'EOF'
      [Service]
      Environment=XDG_SESSION_ID=1
      Environment=XDG_SEAT=seat0
      Environment=XDG_VTNR=1
      EOF
      else
        cat > "$kde_runtime/systemd/user/plasma-kwin_wayland.service.d/10-waycompose-backend.conf" <<'EOF'
      [Service]
      UnsetEnvironment=WAYLAND_DISPLAY DISPLAY
      EOF
      fi
      # Enable the unmodified-KWin waycompose-window-bridge JS script in kwinrc.
      if [[ ! -f "$HOME/.config/kwinrc" ]]; then
        printf '[Plugins]\nwaycompose-window-bridgeEnabled=true\n' > "$HOME/.config/kwinrc"
      elif grep -qx 'waycompose-window-bridgeEnabled=true' "$HOME/.config/kwinrc" 2>/dev/null; then
        :
      elif grep -q '^waycompose-window-bridgeEnabled=' "$HOME/.config/kwinrc" 2>/dev/null; then
        kwinrc_tmp=$(mktemp "$HOME/.config/.kwinrc.XXXXXX")
        if sed 's/^waycompose-window-bridgeEnabled=.*/waycompose-window-bridgeEnabled=true/' \
          "$HOME/.config/kwinrc" > "$kwinrc_tmp"; then
          mv -f -- "$kwinrc_tmp" "$HOME/.config/kwinrc"
        else
          rm -f -- "$kwinrc_tmp"
        fi
      else
        printf '\n[Plugins]\nwaycompose-window-bridgeEnabled=true\n' >> "$HOME/.config/kwinrc"
      fi
      rm -f "$mgr_sock" "$mgr_sock.fuse" "$bridge_sock" \
            "$kde_root/run/waycompose-session-id" \
            "$kde_root/run/waycompose-systemd1-ready" \
            "$kde_root/run/dbus/system_bus_socket" \
            "$kde_root/run/dbus/.hw-dbus-ready" \
            "$kde_root/run/dbus/.login1-ready" \
            "$kde_root/run/cups/cups.sock" \
            "$kde_root/run/dictation-focus.sock" \
            "$kde_runtime/bus" \
            "$kde_runtime/wayland-0" "$kde_runtime/wayland-0.lock" \
            "$kde_runtime/kwin-0" "$kde_runtime/kwin-0.lock" \
            "$kde_runtime/.wc-host-pipewire" \
            "$kde_runtime/.wc-host-pulse" \
            "$kde_runtime"/hl-*.log \
            "$kde_runtime/pipewire-0" "$kde_runtime/pipewire-0.lock" \
            "$kde_runtime/pipewire-0-manager" "$kde_runtime/pipewire-0-manager.lock" \
            "$kde_root/tmp/.X11-unix/X0" "$kde_root/tmp/.X0-lock"
      mgr_args=(--socket "$mgr_sock" --name desktop --reserve-vpid1)
      if [[ "''${HL_DISABLE_MACOS_APPS:-0}" != "1" ]]; then
        mgr_args+=(
          --sync-macos-apps "$HOME/.local/share"
          --launcher-bin /usr/bin/wc-macos-app-launch
        )
      fi
      if [[ "$kwin_backend" == "drm" && "''${HL_KWIN_HEADLESS:-0}" != "1" ]]; then
        kms_wl_ready=0
        for _ in $(seq 1 100); do
          if probe_unix_sockets "$session/wayland-0"; then
            kms_wl_ready=1
            break
          fi
          sleep 0.05
        done
        [[ "$kms_wl_ready" == "1" ]] || {
          echo "darwin-subsystem-linux-desktop: KMS Wayland socket at $session/wayland-0 is not accepting connections" >&2
          exit 1
        }
        mgr_args+=(
          --kms-wayland-socket "$session/wayland-0"
          --kms-size "$kde_res"
          --kms-title "Waycompose KDE Plasma"
          --kms-app-id "org.waycompose.kwin"
        )
      fi
      export WC_RFKILL_STATE_FILE="$kde_root/run/waycompose-rfkill.json"
      ${hlContainerTools}/bin/wc-hl-manager "''${mgr_args[@]}" >"$kde_root/hl-manager.log" 2>&1 &
      mgr_pid=$!
      echo "$mgr_pid" > "$kde_root/wc-hl-desktop.mgr.pid"
      bridge_pid=
      sysdbus_pid=
      systemd1_pid=
      logind_pid=
      session_leader_pid=
      hw_dbus_pid=
      systemd_pid=
      child_pid=
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM
        unset HL_CONTAINER_SOCKET
        # Notify wc-macos-window-bridge of session logout so session-launched
        # macOS apps tagged with WC_SESSION_ID are cleaned up before teardown.
        if [[ -S "$bridge_sock" && -n "$perl_bin" ]]; then
          "$perl_bin" -MIO::Socket::UNIX -e '
            my ($sock, $sid) = @ARGV;
            $sid =~ s/[\r\n]//g;
            $sid =~ s/\\/\\\\/g;
            $sid =~ s/"/\\"/g;
            alarm 2;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $sock, Timeout => 2) or exit 0;
            print $s qq({"cmd":"session_logout","session_id":"$sid"}\n);
            my $_reply = <$s>;
            close $s;
          ' "$bridge_sock" "$wc_session_id" >/dev/null 2>&1 || true
        fi
        # Unlink the session-scoped TCC helper socket early so wc-macos-hw-helper
        # exits immediately via kqueue EVFILT_VNODE.
        unlink "$kde_root/run/hw-sidecar.sock" 2>/dev/null || true
        if [[ -n "$child_pid" ]]; then
          kill -TERM -- "-$child_pid" "$child_pid" 2>/dev/null || true
          for _ in $(seq 1 20); do
            kill -0 "$child_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL -- "-$child_pid" "$child_pid" 2>/dev/null || true
        fi
        if [[ -n "$systemd_pid" ]]; then
          kill -TERM -- "-$systemd_pid" "$systemd_pid" 2>/dev/null || true
        fi
        local p alive
        local services=("$session_svc_pid" "$bridge_pid" "$systemd_pid" "$session_leader_pid" "$logind_pid" "$systemd1_pid" "$hw_dbus_pid" "$sysdbus_pid" "$mgr_pid")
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
        if [[ -n "$systemd_pid" ]]; then
          kill -KILL -- "-$systemd_pid" "$systemd_pid" 2>/dev/null || true
        fi
        for p in "$child_pid" "''${services[@]}"; do
          [[ -n "$p" ]] || continue
          kill -KILL "$p" 2>/dev/null
          wait "$p" 2>/dev/null
        done
        # Sweep any orphaned KDE container processes scoped strictly to $kde_root
        # (including kwin / plasmashell / hl children even after setsid() or argv[0] renames).
        local -a leftovers=()
        local pat lpid
        while IFS= read -r lpid; do
          [[ "$lpid" =~ ^[1-9][0-9]*$ && "$lpid" != "1" && "$lpid" != "$$" ]] && leftovers+=("$lpid")
        done < <(
          {
            for pat in \
              "^/[^ ]*/bin/hl(-c|-rust)? .*''${kde_root_re}/" \
              "wc-hl-manager.*''${mgr_sock_re}" \
              "wc-macos-window-bridge.*''${bridge_sock_re}" \
              "wc-macos-hw-dbus.*''${kde_root_re}/run/dbus/system_bus_socket"; do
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
          for _ in $(seq 1 20); do
            pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${kde_root_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1 || break
            sleep 0.05
          done
          if pgrep -u "$uid" -f -- "wc-macos-hw-helper.*''${kde_root_re}/run/hw-sidecar\\.sock" >/dev/null 2>&1; then
            pkill -u "$uid" -TERM -f -- "wc-macos-hw-helper.*''${kde_root_re}/run/hw-sidecar\\.sock" 2>/dev/null || true
            sleep 0.2
            pkill -u "$uid" -KILL -f -- "wc-macos-hw-helper.*''${kde_root_re}/run/hw-sidecar\\.sock" 2>/dev/null || true
          fi
        fi
        # Clean ONLY KDE's isolated container subdir, leaving host $session and $session/gnome intact.
        if [[ -d "$kde_root" && ! -L "$kde_root" ]]; then
          chmod -R u+rwx -- "$kde_root" 2>/dev/null || true
          rm -rf -- "$kde_root/run" "$kde_root/tmp" "$kde_root/shm" "$kde_root/runtime" "$kde_root/binfmt"
          rm -f -- "$kde_root/wc-hl-desktop.mgr.pid" "$mgr_sock" "$mgr_sock.fuse" "$bridge_sock"
          if [[ "$status" == "0" ]]; then
            rm -rf -- "$kde_root"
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
        echo "darwin-subsystem-linux-desktop: manager socket unavailable ($mgr_sock), see $kde_root/hl-manager.log" >&2
        tail -n 20 "$kde_root/hl-manager.log" >&2 2>/dev/null || true
        exit 1
      fi
      unset DISPLAY WAYLAND_DISPLAY
      export HL_CONTAINER_SOCKET="$mgr_sock"
      export WC_RFKILL_STATE_FILE="$kde_root/run/waycompose-rfkill.json"
      export WC_HL_COMPOSITOR_MODE=kwin
      export SYSTEMD_UNIT_PATH="/run/user/$uid/systemd/user:/etc/systemd/user:/usr/lib/systemd/user"
      export USER="$user" LOGNAME="$user" SHELL=/bin/bash
      export XDG_SEAT=seat0
      if [[ "$kwin_backend" == "drm" ]]; then
        export XDG_VTNR=0
        unset XDG_SESSION_ID
      else
        export XDG_VTNR=1 XDG_SESSION_ID=1
      fi
      export XDG_SESSION_CLASS=user XDG_SESSION_TYPE=wayland
      export XDG_SESSION_DESKTOP=KDE XDG_CURRENT_DESKTOP=KDE
      export XDG_MENU_PREFIX=plasma-
      export KDE_FULL_SESSION=true KDE_SESSION_VERSION=6 KDE_SESSION_UID="$uid"
      export QT_WAYLAND_RECONNECT=1
      export XCURSOR_THEME=breeze_cursors XCURSOR_SIZE=24
      export GST_PLUGIN_SYSTEM_PATH_1_0="${gstPluginPath}"
      export DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus"
      export DICTATION_API_HOME="/run/user/$uid/dictation-api"
      if [[ -d "$session/pulse" ]]; then
        printf '1\n' > "$kde_runtime/.wc-host-pulse"
        export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
        export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
      else
        rm -f "$kde_runtime/.wc-host-pulse"
        unset PULSE_SERVER PULSE_COOKIE
      fi
      if [[ -S "$session/pipewire-0" ]]; then
        printf '1\n' > "$kde_runtime/.wc-host-pipewire"
        export PIPEWIRE_RUNTIME_DIR="/run/user/$uid"
        export PIPEWIRE_REMOTE="pipewire-0"
      else
        rm -f "$kde_runtime/.wc-host-pipewire"
      fi
      export WC_HL_PRIME="$session/wayland-0.prime"
      export WC_HL_RELAY="$session/sv-gpu.relay"
      export SV_SOCKET="/run/waycompose-host/sv-gpu"
      export SV_BELL="/run/waycompose-host/sv-gpu.bell"

      # KDE's container system bus is isolated under $kde_root/run/dbus.
      # Start system-dbus and wc-macos-hw-dbus in parallel with systemd-logind
      # and systemd --user so kwin_wayland boots immediately while hardware D-Bus
      # connects in parallel.
      export DBUS_SYSTEM_BUS_ADDRESS="unix:path=/run/dbus/system_bus_socket"
      export CUPS_SERVER="/run/cups/cups.sock"
      mkdir -p "$kde_root/run/dbus" "$kde_root/run/cups"
      rm -f "$kde_root/run/dbus/system_bus_socket" "$kde_root/run/dbus/.login1-ready"
      HL_VIRTUAL_ROOT=1 ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.dbus}/bin/dbus-daemon --config-file=/etc/dbus-1/system.conf \
        --nofork --nopidfile >"$kde_root/hl-system-dbus.log" 2>&1 &
      sysdbus_pid=$!

      # Launch wc-macos-hw-dbus in parallel with dbus-daemon/systemd-logind so
      # `.hw-dbus-ready` is already up before plasmashell starts (and codesign
      # verification is cached via `.WaycomposeHardwareHelper.verified`).
      hw_log="$kde_root/hl-hw-dbus.log"
      : > "$hw_log"
      (
        trap - EXIT INT TERM
        hw_dbus_env=(
          "WC_PRINT_BRIDGE_SOCKET=$bridge_sock"
          "WC_RFKILL_STATE_FILE=$kde_root/run/waycompose-rfkill.json"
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
              echo "darwin-subsystem-linux-desktop: warning: failed to generate persistent signing certificate at $hw_helper_pem" >&2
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
                echo "darwin-subsystem-linux-desktop: warning: unexpected designated requirement on $hw_helper_app: $hw_helper_dr" >&2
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
            "WC_HW_HELPER_SOCKET=$kde_root/run/hw-sidecar.sock"
          )
        fi
        for _ in $(seq 1 1000); do
          [[ -S "$kde_root/run/dbus/system_bus_socket" ]] && break
          kill -0 "$sysdbus_pid" 2>/dev/null || exit 1
          sleep 0.005
        done
        [[ -S "$kde_root/run/dbus/system_bus_socket" ]] || {
          echo "darwin-subsystem-linux-desktop: system bus unavailable, see $kde_root/hl-system-dbus.log" >&2
          exit 1
        }
        hw_dbus_args=(
          --system-bus "$kde_root/run/dbus/system_bus_socket"
          --cups-socket "$kde_root/run/cups/cups.sock"
          --dictation-endpoint "$kde_runtime/dictation-api"
          --dictation-session-bus "$kde_runtime/bus"
          --dictation-focus-socket "$kde_root/run/dictation-focus.sock"
          --container-socket "$mgr_sock"
        )
        if [[ "$kwin_backend" == "drm" ]]; then
          hw_dbus_args+=(--no-login1 --upower-stub)
        fi
        exec env "''${hw_dbus_env[@]}" \
          ${hlContainerTools}/bin/wc-macos-hw-dbus \
          "''${hw_dbus_args[@]}"
      ) >"$hw_log" 2>&1 &
      hw_dbus_pid=$!

      # In native DRM/KMS mode, bring up the lightweight org.freedesktop.systemd1
      # responder (with integrated async login1 CreateSession), real systemd-logind,
      # AND unmodified systemd --user IN PARALLEL so systemd --user, system-dbus,
      # logind seat0 registration, AND host session services all overlap.
      # Host `hl` and its forked host children read HL_CONTAINER_SOCKET from the
      # host environment to connect to wc-hl-manager, so keep `$mgr_sock` on the
      # host side and pass the bind-mounted guest path inside the container via
      # guest `env` when launching systemd --user and startplasma-wayland.
      guest_mgr_sock="/run/user/$uid/wc-hl-desktop.mgr.sock"
      systemd_env_args=(
        "WC_LAUNCHER_ENV_SYNCED=1"
        "HL_CONTAINER_SOCKET=$guest_mgr_sock"
        "WC_SESSION_ID=$wc_session_id"
        "WC_RFKILL_STATE_FILE=/run/waycompose-rfkill.json"
        "WC_HOST_KWIN_SOCKET=$kde_runtime/wayland-0"
        "WC_HOLES_SOCKET=$session/wayland-0.holes"
        "WC_CONTROL_SOCKET=$session/wayland-0.control"
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$uid/bus"
        "CUPS_SERVER=/run/cups/cups.sock"
        "SHELL=/bin/bash"
        "USER=$user"
        "LOGNAME=$user"
        "GST_PLUGIN_SYSTEM_PATH_1_0=${gstPluginPath}"
        "DICTATION_API_HOME=/run/user/$uid/dictation-api"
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

      # Launch systemd --user directly in parallel with system-dbus / logind
      # (no bash/cgroup wrapper fork).
      set -m
      ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          "''${systemd_env_args[@]}" \
        ${guestApps.systemd}/lib/systemd/systemd --user \
          --log-level=info --log-target=console \
        >"$kde_root/hl-systemd-user.log" 2>&1 &
      systemd_pid=$!
      set +m

      if [[ "$kwin_backend" == "drm" ]]; then
        for _ in $(seq 1 1000); do
          [[ -S "$kde_root/run/dbus/system_bus_socket" ]] && break
          kill -0 "$sysdbus_pid" 2>/dev/null || break
          sleep 0.005
        done
        [[ -S "$kde_root/run/dbus/system_bus_socket" ]] || {
          echo "darwin-subsystem-linux-desktop: system bus unavailable, see $kde_root/hl-system-dbus.log" >&2
          exit 1
        }

        rm -f "$kde_root/run/waycompose-systemd1-ready" "$kde_root/run/waycompose-session-id" "$kde_root/run/dbus/.login1-ready"
        HL_VIRTUAL_ROOT=1 GI_TYPELIB_PATH="${gjsTypelibPath}" \
          WC_ALLOW_HOST_POWER="''${WC_ALLOW_HOST_POWER:-}" \
          WC_MAC_SOLE_WM="''${WC_MAC_SOLE_WM:-}" \
          ${containerRunner}/bin/wc-hl-container-runner "$session" \
          ${guestApps.gjs}/bin/gjs -m /usr/bin/wc-systemd1-shim.mjs \
          /run/waycompose-systemd1-ready /run/dbus/.login1-ready \
          "$uid" /run/waycompose-session-id KDE \
          >"$kde_root/hl-systemd1.log" 2>&1 &
        systemd1_pid=$!
        for _ in $(seq 1 800); do
          [[ -f "$kde_root/run/waycompose-systemd1-ready" ]] && break
          kill -0 "$systemd1_pid" 2>/dev/null || break
          sleep 0.005
        done

        HL_VIRTUAL_ROOT=1 ${containerRunner}/bin/wc-hl-container-runner "$session" \
          ${guestApps.systemd}/lib/systemd/systemd-logind \
          >"$kde_root/hl-logind.log" 2>&1 &
        logind_pid=$!
      fi

      # Single join point: wait for BOTH systemd --user (bus + private socket)
      # AND logind seat0 CreateSession (written directly by wc-systemd1-shim).
      for _ in $(seq 1 1500); do
        if [[ -S "$kde_runtime/bus" && -S "$kde_runtime/systemd/private" ]]; then
          if [[ "$kwin_backend" != "drm" || -s "$kde_root/run/waycompose-session-id" ]]; then
            break
          fi
        fi
        kill -0 "$systemd_pid" 2>/dev/null || break
        if [[ "$kwin_backend" == "drm" ]]; then
          kill -0 "$logind_pid" 2>/dev/null || break
        fi
        sleep 0.005
      done
      [[ -S "$kde_runtime/bus" ]] || {
        echo "darwin-subsystem-linux-desktop: systemd --user did not open session D-Bus at $kde_runtime/bus" >&2
        exit 1
      }
      if [[ -n "$session_svc_pid" ]]; then
        wait "$session_svc_pid" || true
        session_svc_pid=
        if [[ -d "$session/pulse" ]]; then
          printf '1\n' > "$kde_runtime/.wc-host-pulse"
          export PULSE_SERVER="unix:/run/user/$uid/pulse/native"
          export PULSE_COOKIE="/run/user/$uid/pulse/cookie"
          systemd_env_args+=(
            "PULSE_SERVER=unix:/run/user/$uid/pulse/native"
            "PULSE_COOKIE=/run/user/$uid/pulse/cookie"
          )
        fi
        if [[ -S "$session/pipewire-0" ]]; then
          printf '1\n' > "$kde_runtime/.wc-host-pipewire"
          export PIPEWIRE_RUNTIME_DIR="/run/user/$uid"
          export PIPEWIRE_REMOTE="pipewire-0"
          systemd_env_args+=(
            "PIPEWIRE_RUNTIME_DIR=/run/user/$uid"
            "PIPEWIRE_REMOTE=pipewire-0"
          )
        fi
      fi
      if [[ "$kwin_backend" == "drm" ]]; then
        if [[ -s "$kde_root/run/waycompose-session-id" ]]; then
          export XDG_SESSION_ID="$(tr -d '\r\n' < "$kde_root/run/waycompose-session-id")"
          export XDG_SEAT=seat0
          export XDG_VTNR=0
          systemd_env_args+=(
            "XDG_SESSION_ID=$XDG_SESSION_ID"
            "XDG_SEAT=seat0"
            "XDG_VTNR=0"
          )
        else
          echo "darwin-subsystem-linux-desktop: warning: logind session registration failed, see $kde_root/hl-systemd1.log and $kde_root/hl-logind.log" >&2
        fi
      fi

      # Propagate session audio, container socket, desktop identity, and KMS seat
      # into systemd --user and D-Bus activation environments AND exec
      # startplasma-wayland inside ONE container invocation (saves an extra hl boot).
      # Do NOT force QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1 or ScreenReaderEnabled=true
      # at boot: Qt6 QAtSpiDBusConnection watches org.a11y.Status.IsEnabled on the
      # session bus dynamically without boot-time QtQuick a11y storms.
      set_env_args=(
        "''${systemd_env_args[@]}"
        "XDG_CURRENT_DESKTOP=KDE"
        "XDG_SESSION_DESKTOP=KDE"
        "XDG_SESSION_TYPE=wayland"
        "XDG_MENU_PREFIX=plasma-"
        "KDE_FULL_SESSION=true"
        "KDE_SESSION_VERSION=6"
        "KDE_SESSION_UID=$uid"
        "QT_ACCESSIBILITY=1"
        "ACCESSIBILITY_ENABLED=1"
        "GTK_A11Y=atspi"
      )

      # Background macOS window proxy bridge attaches once KWin exposes wayland-0,
      # and connects to KDE's isolated container session D-Bus for KWin's
      # waycompose-window-bridge JS script.
      if [[ "''${HL_KWIN_HEADLESS:-0}" != "1" ]]; then
        (
          trap - EXIT INT TERM
          for _ in $(seq 1 1000); do [[ -S "$kde_runtime/wayland-0" ]] && break; sleep 0.02; done
          if [[ -S "$kde_runtime/wayland-0" ]]; then
            bridge_extra_args=()
            if ${hlContainerTools}/bin/wc-macos-window-bridge --help 2>&1 | grep -q -- '--dictation-focus-socket'; then
              bridge_extra_args+=(--dictation-focus-socket "$kde_root/run/dictation-focus.sock")
            fi
            exec env \
              "WC_SESSION_ID=$wc_session_id" \
              "WC_HW_SIDECAR_SOCKET=$kde_root/run/hw-sidecar.sock" \
              "WC_DICTATION_FOCUS_SOCKET=$kde_root/run/dictation-focus.sock" \
              ${hlContainerTools}/bin/wc-macos-window-bridge \
              --session "$kde_runtime" --kwin-socket wayland-0 \
              --bridge-socket "$bridge_sock" --dbus-socket "$kde_runtime/bus" \
              "''${bridge_extra_args[@]}"
          fi
        ) >"$kde_root/hl-window-bridge.log" 2>&1 &
        bridge_pid=$!
      fi

      if [[ "''${HL_KWIN_HEADLESS:-0}" == "1" ]]; then
        echo "Starting KDE Plasma 6 via upstream startplasma-wayland (headless virtual backend)..." >&2
      elif [[ "$kwin_backend" == "drm" ]]; then
        echo "Starting KDE Plasma 6 via upstream startplasma-wayland (native Virtual KMS + systemd-logind seat0)..." >&2
      else
        echo "Starting KDE Plasma 6 via upstream startplasma-wayland (nested Wayland backend)..." >&2
      fi
      set -m
      ${containerRunner}/bin/wc-hl-container-runner "$session" \
        ${guestApps.coreutils}/bin/env \
          "''${set_env_args[@]}" \
        ${guestApps.kdePackages.plasma-workspace}/bin/startplasma-wayland "$@" &
      child_pid=$!
      set +m
      rc=0
      wait "$child_pid" || rc=$?
      child_pid=
      exit "$rc"
    '';
  };

  desktopLauncher = pkgs.runCommand "darwin-subsystem-linux-desktop" { } ''
    mkdir -p "$out/bin" "$out/libexec" "$out/share/darwin-subsystem-linux"
    cp ${hlContainerTools}/bin/wc-dsl-launch "$out/bin/wc-dsl-launch"
    cp ${desktopLauncherScript} "$out/libexec/darwin-subsystem-linux-desktop-session"
    chmod +x "$out/libexec/darwin-subsystem-linux-desktop-session"
    cp ${hostRunnerConf} "$out/share/darwin-subsystem-linux/host-runner.conf"
    ln -s wc-dsl-launch "$out/bin/darwin-subsystem-linux-desktop"
    ln -s wc-dsl-launch "$out/bin/darwin-subsystem-linux-kwin"
    cat > "$out/bin/darwin-subsystem-linux-kwin-wayland" <<EOF
    #!${native.bashNonInteractive}/bin/bash
    export WC_KWIN_BACKEND=wayland
    exec "$out/bin/darwin-subsystem-linux-desktop" "\$@"
    EOF
    chmod +x "$out/bin/darwin-subsystem-linux-kwin-wayland"
    ln -s wc-dsl-launch "$out/bin/darwin-subsystem-linux-bash"
    ln -s wc-dsl-launch "$out/bin/darwin-subsystem-linux-htop"
    ln -s wc-dsl-launch "$out/bin/darwin-subsystem-linux-btop"
    ln -s wc-dsl-launch "$out/bin/wc-hl-host-runner"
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        [[ -n "$mgr" ]] && { kill "$mgr" 2>/dev/null || true; wait "$mgr" 2>/dev/null || true; }
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/mgr.log" ]] && { echo "--- mgr.log ---"; cat "$T/mgr.log" || true; }
          [[ -d "$T/macapps" ]] && { echo "--- macapps ---"; find "$T/macapps" -maxdepth 4 -ls 2>/dev/null || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        for p in "$bridge" "$kwin" "$dbus" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && kill "$p" 2>/dev/null || true
        done
        for p in "$bridge" "$kwin" "$dbus" "$comp" "$broker" "$mgr"; do
          [[ -n "$p" ]] && wait "$p" 2>/dev/null || true
        done
        if [[ $status -ne 0 ]]; then
          for f in comp kwin bridge; do
            [[ -f "$T/$f.log" ]] && { echo "--- $f.log ---"; tail -n 60 "$T/$f.log" || true; }
          done
        fi
        rm -rf -- "$T" || true
        exit "$status"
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
      export WAYLAND_DISPLAY="/run/waycompose-host/wayland-fx"
      export WC_HL_PRIME="$T/run/wayland-fx.prime" WC_HL_RELAY="$T/run/gpu.relay"
      export SV_SOCKET="/run/waycompose-host/gpu" SV_BELL="/run/waycompose-host/gpu.bell"
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.dbus}/bin/dbus-daemon --nofork --config-file=/etc/dbus-1/session.conf \
        --address="unix:path=/run/user/$uid/bus" >"$T/dbus.log" 2>&1 & dbus=$!
      for _ in $(seq 1 100); do [[ -S "$T/run/kde/runtime/bus" ]] && break; sleep 0.05; done
      ${containerRunner}/bin/wc-hl-container-runner "$T/run" \
        ${guestApps.kdePackages.kwin}/bin/kwin_wayland \
        --wayland-display /run/waycompose-host/wayland-fx --socket kwin-0 --width 800 --height 600 \
        >"$T/kwin.log" 2>&1 & kwin=$!
      for _ in $(seq 1 200); do [[ -S "$T/run/kde/runtime/kwin-0" ]] && break; kill -0 "$kwin" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/run/kde/runtime/kwin-0" ]]
      sleep 0.5

      # Start wc-macos-window-bridge connected to real KWin Wayland compositor (`kwin-0`)
      # AND the container session D-Bus (`$T/run/kde/runtime/bus`) for KWin's main.js callDBus events.
      ${hlContainerTools}/bin/wc-macos-window-bridge \
        --session "$T/run/kde/runtime" --kwin-socket kwin-0 --bridge-socket "$T/bridge.sock" \
        --dbus-socket "$T/run/kde/runtime/bus" --kwin-origin 100,120 --scale 1 --test-cocoa-window >"$T/bridge.log" 2>&1 & bridge=$!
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
        local status=$?
        set +e
        trap - EXIT INT TERM
        [[ -n "$mgr" ]] && { kill "$mgr" 2>/dev/null || true; wait "$mgr" 2>/dev/null || true; }
        if [[ $status -ne 0 ]]; then
          [[ -f "$T/mgr.log" ]] && { echo "--- mgr.log ---"; cat "$T/mgr.log" || true; }
          [[ -d "$T/macapps" ]] && { echo "--- macapps ---"; find "$T/macapps" -maxdepth 4 -ls 2>/dev/null || true; }
        fi
        rm -rf -- "$T" || true
        exit "$status"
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

  # Both Lepton entry points default to hardware. Pastel keeps the stock vendor property.
  androidVulkanSetup = ''
    export WC_HL_RELAY="$session/sv-gpu.relay" WC_HL_PRIME="$session/wayland-0.prime"
    common_binds+=(--bind "${androidVulkanHal}/lib64/hw/vulkan.hl.so:/vendor/lib64/hw/vulkan.hl.so:ro")
    case "''${HL_ANDROID_GRALLOC:-prime}" in
      default) ;;
      prime)
        if [[ "''${HL_ANDROID_VULKAN:-hl}" != hl ]]; then
          echo "PRIME gralloc requires HL_ANDROID_VULKAN=hl" >&2
          exit 1
        fi
        common_binds+=(--bind "${androidGrallocHal}/lib64/hw/gralloc.gbm.so:/vendor/lib64/hw/gralloc.gbm.so:ro")
        ;;
      *) echo "Invalid HL_ANDROID_GRALLOC (expected default or prime)" >&2; exit 1 ;;
    esac
    if [[ "''${HL_ANDROID_VULKAN:-hl}" == hl ]]; then
      mkdir -p "$work"
      prop=$(mktemp "$work/waydroid.prop.XXXXXX")
      prop_edits=(-e 's/^ro\.hardware\.vulkan=pastel$/ro.hardware.vulkan=hl/')
      if [[ "''${HL_ANDROID_GRALLOC:-prime}" == prime ]]; then
        # Waydroid init rewrites gbm to minigbm_gbm_mesa before publishing
        # read-only properties unless gralloc.gbm.legacy is exactly "true".
        prop_edits+=(-e '/^ro\.hardware\.gralloc=/d' -e '/^gralloc\.gbm\.legacy=/d')
      fi
      sed "''${prop_edits[@]}" "$rootfs/vendor/waydroid.prop" > "$prop"
      if [[ "''${HL_ANDROID_GRALLOC:-prime}" == prime ]]; then
        printf '\n%s\n%s\n' 'ro.hardware.gralloc=gbm' 'gralloc.gbm.legacy=true' >> "$prop"
        # Keep the stock gralloc1.xml (allocator 2.0 + mapper 2.1).
        allocator_rc=/vendor/etc/init/android.hardware.graphics.allocator@4.0-service.minigbm_gbm_mesa.rc
        if [[ -f "$rootfs$allocator_rc" ]]; then
          : > "$work/allocator4-mask.rc"
          chmod 644 "$work/allocator4-mask.rc"
          common_binds+=(--bind "$work/allocator4-mask.rc:$allocator_rc:ro")
        fi
      fi
      chmod 644 "$prop"
      mv "$prop" "$work/waydroid.prop"
      common_binds+=(--bind "$work/waydroid.prop:/vendor/waydroid.prop:ro")
    fi
  '';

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
        local uid_now work_re
        uid_now=$(id -u)
        work_re=$(printf '%s' "$work" | sed 's/[][\.^$*+?{}|()\\]/\\&/g')
        if [[ -n "$init_pid" ]]; then guests+=("-$init_pid" "$init_pid"); fi
        while read -r pid; do
          [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" != "1" && "$pid" != "$$" ]] && guests+=("$pid")
        done < <(pgrep -u "$uid_now" -f -- "^/[^ ]*/bin/hl(-c|-rust)? .*''${work_re}/" 2>/dev/null || true)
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
        if [[ -n "$T" && "$T" == /tmp/hl-lepton-apps.* && ! -L "$T" ]]; then
          rm -rf -- "$T"
        fi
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

      cat > "$work/waycompose-lepton.rc" <<EOF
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
          setprop persist.sys.waydroid.dns1 $ANDROID_DNS1
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2

      on property:waydroid.blacklist_apps=com.android.launcher3
          setprop waydroid.blacklist_apps ""

      on property:sys.boot_completed=1
          setprop waydroid.blacklist_apps ""
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2
      EOF

      HL_ROOTFS="$rootfs" HL_WORK_DIR="$work" \
      ${hlContainerTools}/bin/wc-hl-manager \
        --socket "$mgr_sock" \
        --name "lepton-test-$$" \
        >"$work/mgr.log" 2>&1 & mgr=$!
      for _ in $(seq 1 100); do
        [[ -S "$mgr_sock" ]] && break
        kill -0 "$mgr" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$mgr_sock" ]] || {
        echo "wc-hl-manager did not create $mgr_sock" >&2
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
        --bind "$work/waycompose-lepton.rc:/vendor/etc/init/waycompose-lepton.rc:ro"
        --bind "$work/resolv.conf:/system/etc/resolv.conf:ro"
        --bind "${arm32Qemu}/bin/qemu-arm:/system/bin/qemu-arm:ro"
        --bind "$apks:/apks:ro"
      )

      session="$T/run"
      ${androidVulkanSetup}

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

      if [[ "''${HL_ANDROID_GRALLOC:-prime}" == prime ]]; then
        actual_gralloc=$(HL_TIMEOUT=10 run_android "getprop ro.hardware.gralloc" | tr -d '\r\n')
        [[ "$actual_gralloc" == gbm ]] || { echo "Expected PRIME gralloc gbm, got $actual_gralloc" >&2; exit 1; }
      fi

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

      orig_args=("$@")

      normalize_bool() {
        case "''${1:-0}" in
          1|true|TRUE|yes|YES|on|ON) echo 1 ;;
          0|false|FALSE|no|NO|off|OFF|"") echo 0 ;;
          *)
            echo "darwin-subsystem-linux-lepton: invalid boolean value '$1'" >&2
            exit 2
            ;;
        esac
      }

      validate_positive_int() {
        local name="$1" val="$2"
        if [[ ! "$val" =~ ^[1-9][0-9]*$ ]]; then
          echo "darwin-subsystem-linux-lepton: $name must be a positive integer (got '$val')" >&2
          exit 2
        fi
      }

      print_usage() {
        cat <<'EOF'
      Usage:
        darwin-subsystem-linux-lepton [OPTIONS] [-- INIT_ARGS...]
        darwin-subsystem-linux-lepton-multiwindow [OPTIONS] [-- INIT_ARGS...]
        darwin-subsystem-linux-lepton shell [CMD...]
        darwin-subsystem-linux-lepton apps [--third-party|-3 | --all|-a]
        darwin-subsystem-linux-lepton launch [--freeform|--fullscreen] <package|package/activity>
        darwin-subsystem-linux-lepton rotate [toggle|portrait|landscape|0|1|2|3|auto|free]

      Startup options:
        --multi-windows, --multi-window   Enable per-app multi-window freeform mode (LEPTON_MULTI_WINDOWS=1)
        --single-window                   Use single-window desktop mode (LEPTON_MULTI_WINDOWS=0, default)
        --show-launcher                   Keep Launcher3 visible in multi-window mode (LEPTON_SHOW_LAUNCHER=1)
        --hide-launcher                   Blacklist Launcher3 in multi-window mode (default)
        --show-osk                        Allow Android on-screen touch keyboard with hardware keyboard (LEPTON_SHOW_OSK=1)
        --hide-osk                        Treat laptop keyboard as hardware keyboard and suppress OSK (default)
        --portrait                        Start in portrait orientation (500x800 single-window, 900x1440 multi-window)
        --landscape                       Start in landscape orientation (800x500 single-window, 1440x900 multi-window)
        --rotate <mode>                   Initial orientation or rotation (0|1|2|3|portrait|landscape|auto)
        --width <px>                      Override persist.waydroid.width (LEPTON_WIDTH)
        --height <px>                     Override persist.waydroid.height (LEPTON_HEIGHT)
        -h, --help                        Show this help message
      EOF
      }

      multi_windows=$(normalize_bool "''${LEPTON_MULTI_WINDOWS:-0}")
      show_launcher=$(normalize_bool "''${LEPTON_SHOW_LAUNCHER:-0}")
      show_osk=$(normalize_bool "''${LEPTON_SHOW_OSK:-0}")
      auto_rotate=$(normalize_bool "''${LEPTON_AUTO_ROTATE:-1}")
      orientation="''${LEPTON_ORIENTATION:-}"
      rotate_arg="''${LEPTON_ROTATION:-}"
      width_override="''${LEPTON_WIDTH:-}"
      height_override="''${LEPTON_HEIGHT:-}"

      while [[ $# -gt 0 ]]; do
        case "$1" in
          --multi-windows|--multi-window)
            multi_windows=1
            shift
            ;;
          --single-window)
            multi_windows=0
            shift
            ;;
          --show-launcher)
            show_launcher=1
            shift
            ;;
          --hide-launcher)
            show_launcher=0
            shift
            ;;
          --show-osk)
            show_osk=1
            shift
            ;;
          --hide-osk)
            show_osk=0
            shift
            ;;
          --portrait)
            orientation=portrait
            shift
            ;;
          --landscape)
            orientation=landscape
            shift
            ;;
          --rotate)
            [[ $# -ge 2 ]] || { echo "darwin-subsystem-linux-lepton: --rotate requires an argument" >&2; exit 2; }
            rotate_arg="$2"
            shift 2
            ;;
          --rotate=*)
            rotate_arg="''${1#*=}"
            shift
            ;;
          --width)
            [[ $# -ge 2 ]] || { echo "darwin-subsystem-linux-lepton: --width requires an argument" >&2; exit 2; }
            width_override="$2"
            shift 2
            ;;
          --width=*)
            width_override="''${1#*=}"
            shift
            ;;
          --height)
            [[ $# -ge 2 ]] || { echo "darwin-subsystem-linux-lepton: --height requires an argument" >&2; exit 2; }
            height_override="$2"
            shift 2
            ;;
          --height=*)
            height_override="''${1#*=}"
            shift
            ;;
          -h|--help)
            print_usage
            exit 0
            ;;
          --)
            shift
            break
            ;;
          -*)
            echo "darwin-subsystem-linux-lepton: unknown option '$1' (try --help)" >&2
            exit 2
            ;;
          *)
            break
            ;;
        esac
      done

      if [[ "''${1:-}" == "help" ]]; then
        print_usage
        exit 0
      fi

      init_rotation=""
      case "$rotate_arg" in
        "") ;;
        0|1|2|3)
          init_rotation="$rotate_arg"
          auto_rotate=0
          ;;
        portrait)
          orientation=portrait
          ;;
        landscape)
          orientation=landscape
          ;;
        auto|free)
          init_rotation=""
          auto_rotate=1
          ;;
        *)
          echo "darwin-subsystem-linux-lepton: invalid --rotate value '$rotate_arg' (expected 0|1|2|3|portrait|landscape|auto)" >&2
          exit 2
          ;;
      esac

      if [[ "$multi_windows" == "1" ]]; then
        default_w=1440
        default_h=900
      else
        default_w=800
        default_h=500
      fi
      android_width="''${width_override:-$default_w}"
      android_height="''${height_override:-$default_h}"
      validate_positive_int "width" "$android_width"
      validate_positive_int "height" "$android_height"
      case "$orientation" in
        "") ;;
        portrait)
          if (( android_width > android_height )); then
            tmp_dim="$android_width"
            android_width="$android_height"
            android_height="$tmp_dim"
          fi
          ;;
        landscape)
          if (( android_height > android_width )); then
            tmp_dim="$android_width"
            android_width="$android_height"
            android_height="$tmp_dim"
          fi
          ;;
        *)
          echo "darwin-subsystem-linux-lepton: invalid orientation '$orientation' (expected portrait or landscape)" >&2
          exit 2
          ;;
      esac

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
        --bind "$work/waycompose-lepton.rc:/vendor/etc/init/waycompose-lepton.rc:ro"
        --bind "$work/resolv.conf:/system/etc/resolv.conf:ro"
        --bind "${arm32Qemu}/bin/qemu-arm:/system/bin/qemu-arm:ro"
      )
      if [[ -d "$apks" ]]; then
        common_binds+=(--bind "$apks:/apks:ro")
      fi
      # Do NOT bind /system/etc/hidden_xml/pc.xml into /system/etc/permissions/pc.xml
      # in multi-window mode: pc.xml declares android.hardware.type.pc and forces
      # Android's default display into PC floating-window mode with Android's own
      # DecorCaptionView titlebars (duplicating macOS system decorations) and small
      # centered floating boxes with empty borders. Instead, multi-window mode uses
      # enable_freeform_support=1 + force_resizable_activities=1 with per-task sizing
      # and content-cropped Wayland viewports so apps use ONLY macOS decorations.
      ime_apk_host="''${LEPTON_IME_APK:-${if androidIme != null then "${androidIme.apk}/WaycomposeIME.apk" else ""}}"
      if [[ -n "$ime_apk_host" && -f "$ime_apk_host" ]]; then
        common_binds+=(--bind "$ime_apk_host:/tmp/waycompose-ime.apk:ro")
      fi

      find_perl() {
        if [[ -x /usr/bin/perl ]]; then
          echo /usr/bin/perl
        else
          command -v perl 2>/dev/null || true
        fi
      }

      send_waydroid_transform() {
        local deg="$1" holes="$session/wayland-0.holes" perl_bin
        [[ -S "$holes" ]] || return 0
        [[ "$deg" =~ ^[0-9]+$ ]] || return 0
        perl_bin="$(find_perl)"
        [[ -n "$perl_bin" ]] || return 0
        "$perl_bin" -MIO::Socket::UNIX -e '
          my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $ARGV[0], Timeout => 2) or exit 0;
          print $s "{\"cmd\":\"set-window-transform\",\"app_id\":\"waydroid\",\"degrees\":$ARGV[1]}\n";
          my $_r = <$s>;
          close $s;
        ' "$holes" "$deg" >/dev/null 2>&1 || true
      }

      send_waydroid_crop() {
        local app_id="$1" x="$2" y="$3" w="$4" h="$5" holes="$session/wayland-0.holes" perl_bin
        [[ -S "$holes" ]] || return 0
        [[ "$x" =~ ^[0-9]+$ && "$y" =~ ^[0-9]+$ && "$w" =~ ^[1-9][0-9]*$ && "$h" =~ ^[1-9][0-9]*$ ]] || return 0
        perl_bin="$(find_perl)"
        [[ -n "$perl_bin" ]] || return 0
        "$perl_bin" -MIO::Socket::UNIX -e '
          my ($sock_path, $app, $x, $y, $w, $h) = @ARGV;
          $app =~ s/[\x00-\x1f\x7f]//g;
          $app =~ s/\\/\\\\/g;
          $app =~ s/"/\\"/g;
          my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $sock_path, Timeout => 2) or exit 0;
          print $s "{\"cmd\":\"set-window-crop\",\"app_id\":\"$app\",\"x\":$x,\"y\":$y,\"width\":$w,\"height\":$h}\n";
          my $_r = <$s>;
          close $s;
        ' "$holes" "$app_id" "$x" "$y" "$w" "$h" >/dev/null 2>&1 || true
      }

      send_waydroid_min_size() {
        local win_id="$1" app_id="$2" min_w="$3" min_h="$4" holes="$session/wayland-0.holes" perl_bin
        [[ -S "$holes" ]] || return 0
        [[ "$min_w" =~ ^[0-9]+$ && "$min_h" =~ ^[0-9]+$ ]] || return 0
        perl_bin="$(find_perl)"
        [[ -n "$perl_bin" ]] || return 0
        "$perl_bin" -MIO::Socket::UNIX -e '
          my ($sock_path, $wid, $app, $mw, $mh) = @ARGV;
          $wid = $app if !defined($wid) || $wid eq "";
          for ($wid, $app) {
            s/[\x00-\x1f\x7f]//g;
            s/\\/\\\\/g;
            s/"/\\"/g;
          }
          my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $sock_path, Timeout => 2) or exit 0;
          print $s "{\"cmd\":\"set-window-min-size\",\"id\":\"$wid\",\"app_id\":\"$app\",\"min_width\":$mw,\"min_height\":$mh}\n";
          my $_r = <$s>;
          close $s;
        ' "$holes" "$win_id" "$app_id" "$min_w" "$min_h" >/dev/null 2>&1 || true
      }

      lepton_apply_window_min_size() {
        local win_id="$1" app_id="$2" req_scale="''${3:-0}" pkg="" out="" min_meta=""
        case "$app_id" in
          waydroid.*|lepton.*) pkg="''${app_id#*.}" ;;
          *) return 0 ;;
        esac
        pkg="''${pkg%.desktop}"
        [[ "$pkg" =~ ^[A-Za-z0-9_.-]+$ ]] || return 0
        case "$pkg" in
          InputMethod|*inputmethod*|*latinime*|com.android.systemui) return 0 ;;
        esac
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || return 0

        out="$(env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          ANDROID_ROOT=/system \
          ANDROID_DATA=/data \
          ANDROID_I18N_ROOT=/apex/com.android.i18n \
          ANDROID_TZDATA_ROOT=/apex/com.android.tzdata \
          ANDROID_ART_ROOT=/apex/com.android.art \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
            pkg="$1"
            req_scale="$2"

            dpi=$(wm density 2>/dev/null | tr -d "\r" | sed -n "s/.*density:[[:space:]]*\([0-9][0-9]*\).*/\1/p" | tail -n 1)
            case "$dpi" in *[!0-9]*|""|0) dpi=$(getprop ro.sf.lcd_density 2>/dev/null | tr -d "\r\n") ;; esac
            case "$dpi" in *[!0-9]*|""|0) dpi=320 ;; esac

            wm_sz=$(wm size 2>/dev/null | tr -d "\r" | sed -n "s/.*size:[[:space:]]*\([0-9][0-9]*x[0-9][0-9]*\).*/\1/p" | tail -n 1)
            disp_w=''${wm_sz%x*}
            prop_w=$(getprop persist.waydroid.width 2>/dev/null | tr -d "\r\n")
            case "$disp_w" in *[!0-9]*|""|0) disp_w=2880 ;; esac
            case "$prop_w" in *[!0-9]*|""|0) prop_w=1440 ;; esac

            scale_m=0
            case "$req_scale" in
              ""|0|0.*)
                if [ "$prop_w" -gt 0 ] 2>/dev/null; then
                  scale_m=$(( (disp_w * 1000 + prop_w / 2) / prop_w ))
                fi
                ;;
              *.*)
                s_int=''${req_scale%%.*}
                s_frac=''${req_scale#*.}
                s_frac="''${s_frac}000"
                s_frac=$(printf "%.3s" "$s_frac")
                case "$s_int:$s_frac" in
                  *[!0-9:]*) scale_m=2000 ;;
                  *)
                    s_frac=''${s_frac#0}
                    s_frac=''${s_frac#0}
                    [ -z "$s_frac" ] && s_frac=0
                    scale_m=$(( s_int * 1000 + s_frac ))
                    ;;
                esac
                ;;
              *[!0-9]*) scale_m=2000 ;;
              *) scale_m=$(( req_scale * 1000 )) ;;
            esac
            [ "$scale_m" -lt 500 ] 2>/dev/null && scale_m=1000

            nl=$(printf "\n_")
            nl=''${nl%_}
            old_ifs="$IFS"
            min_w_dp=""
            min_h_dp=""
            def_min_dp=""
            in_pkg=0

            act_dump=$(dumpsys activity activities 2>/dev/null | tr -d "\r" | grep -E "Task\{|ActivityRecord\{|realActivity=|origActivity=|mActivityComponent=|minWidth=|minHeight=|defaultMinSize=|windowLayout=" || true)
            IFS="$nl"
            set -f
            for line in $act_dump; do
              case "$line" in
                *"Task{"*|*"ActivityRecord{"*)
                  case "$line" in
                    *"A=''${pkg} "*|*"A=''${pkg}}"*|*":''${pkg} "*|*":''${pkg}}"*|*" ''${pkg}/"*) in_pkg=1 ;;
                    *) in_pkg=0 ;;
                  esac
                  ;;
                *"realActivity=''${pkg}/"*|*"origActivity=''${pkg}/"*|*"mActivityComponent=''${pkg}/"*)
                  in_pkg=1
                  ;;
              esac
              if [ "$in_pkg" = "1" ]; then
                case "$line" in
                  *minWidth=*)
                    v=''${line#*minWidth=}
                    v=''${v%%[!0-9-]*}
                    case "$v" in ""|*[!0-9-]*) ;; *) [ "$v" -gt 0 ] 2>/dev/null && min_w_dp="$v" ;; esac
                    ;;
                esac
                case "$line" in
                  *minHeight=*)
                    v=''${line#*minHeight=}
                    v=''${v%%[!0-9-]*}
                    case "$v" in ""|*[!0-9-]*) ;; *) [ "$v" -gt 0 ] 2>/dev/null && min_h_dp="$v" ;; esac
                    ;;
                esac
                case "$line" in
                  *defaultMinSize=*)
                    v=''${line#*defaultMinSize=}
                    v=''${v%%[!0-9-]*}
                    case "$v" in ""|*[!0-9-]*) ;; *) [ "$v" -gt 0 ] 2>/dev/null && def_min_dp="$v" ;; esac
                    ;;
                esac
              fi
            done
            set +f
            IFS="$old_ifs"

            # Convert declared dp -> physical px via display density, then -> logical points.
            # Never force an aspect ratio; fall back to a small sensible minimum (180x180)
            # when the Android activity leaves minWidth/minHeight undeclared.
            if [ -n "$min_w_dp" ] && [ "$min_w_dp" -gt 0 ] 2>/dev/null; then
              mw_px=$(( (min_w_dp * dpi + 80) / 160 ))
              min_w=$(( (mw_px * 1000 + scale_m / 2) / scale_m ))
            elif [ -n "$def_min_dp" ] && [ "$def_min_dp" -gt 0 ] 2>/dev/null; then
              mw_px=$(( (def_min_dp * dpi + 80) / 160 ))
              min_w=$(( (mw_px * 1000 + scale_m / 2) / scale_m ))
            else
              min_w=180
            fi
            if [ -n "$min_h_dp" ] && [ "$min_h_dp" -gt 0 ] 2>/dev/null; then
              mh_px=$(( (min_h_dp * dpi + 80) / 160 ))
              min_h=$(( (mh_px * 1000 + scale_m / 2) / scale_m ))
            elif [ -n "$def_min_dp" ] && [ "$def_min_dp" -gt 0 ] 2>/dev/null; then
              mh_px=$(( (def_min_dp * dpi + 80) / 160 ))
              min_h=$(( (mh_px * 1000 + scale_m / 2) / scale_m ))
            else
              min_h=180
            fi
            [ "$min_w" -lt 0 ] && min_w=0
            [ "$min_h" -lt 0 ] && min_h=0
            echo "__WC_MW_MINSIZE__=''${min_w}:''${min_h}"
          ' _ "$pkg" "$req_scale" 2>/dev/null || true)"

        min_meta="$(printf '%s\n' "$out" | sed -n 's/^__WC_MW_MINSIZE__=//p' | tail -n 1)"
        if [[ "$min_meta" =~ ^([0-9]+):([0-9]+)$ ]]; then
          send_waydroid_min_size "$win_id" "$app_id" "''${BASH_REMATCH[1]}" "''${BASH_REMATCH[2]}"
        else
          send_waydroid_min_size "$win_id" "$app_id" 180 180
        fi
      }

      rotation_to_transform_deg() {
        case "$1" in
          1) echo 270 ;;
          2) echo 180 ;;
          3) echo 90 ;;
          *) echo 0 ;;
        esac
      }

      lepton_apply_window_resize() {
        local app_id="$1" req_w="$2" req_h="$3" req_scale="''${4:-0}" pkg="" out="" crop_meta=""
        case "$app_id" in
          waydroid.*|lepton.*) pkg="''${app_id#*.}" ;;
          *) return 0 ;;
        esac
        pkg="''${pkg%.desktop}"
        [[ "$pkg" =~ ^[A-Za-z0-9_.-]+$ ]] || return 0
        case "$pkg" in
          InputMethod|*inputmethod*|*latinime*|com.android.systemui) return 0 ;;
        esac
        [[ "$req_w" =~ ^[1-9][0-9]*$ && "$req_h" =~ ^[1-9][0-9]*$ ]] || return 0
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || return 0

        out="$(env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          ANDROID_ROOT=/system \
          ANDROID_DATA=/data \
          ANDROID_I18N_ROOT=/apex/com.android.i18n \
          ANDROID_TZDATA_ROOT=/apex/com.android.tzdata \
          ANDROID_ART_ROOT=/apex/com.android.art \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
            pkg="$1"
            req_w="$2"
            req_h="$3"
            req_scale="$4"

            wm_sz=$(wm size 2>/dev/null | tr -d "\r" | sed -n "s/.*size:[[:space:]]*\([0-9][0-9]*x[0-9][0-9]*\).*/\1/p" | tail -n 1)
            disp_w=''${wm_sz%x*}
            disp_h=''${wm_sz#*x}
            prop_w=$(getprop persist.waydroid.width 2>/dev/null | tr -d "\r\n")
            prop_h=$(getprop persist.waydroid.height 2>/dev/null | tr -d "\r\n")
            case "$disp_w:$disp_h" in
              *[!0-9:]*|""|:*|*:) disp_w=2880; disp_h=1800 ;;
            esac
            case "$prop_w:$prop_h" in
              *[!0-9:]*|""|:*|*:) prop_w=1440; prop_h=900 ;;
            esac

            scale_m=0
            case "$req_scale" in
              ""|0|0.*)
                if [ "$prop_w" -gt 0 ] 2>/dev/null; then
                  scale_m=$(( (disp_w * 1000 + prop_w / 2) / prop_w ))
                fi
                ;;
              *.*)
                s_int=''${req_scale%%.*}
                s_frac=''${req_scale#*.}
                s_frac="''${s_frac}000"
                s_frac=$(printf "%.3s" "$s_frac")
                case "$s_int:$s_frac" in
                  *[!0-9:]*) scale_m=2000 ;;
                  *)
                    s_frac=''${s_frac#0}
                    s_frac=''${s_frac#0}
                    [ -z "$s_frac" ] && s_frac=0
                    scale_m=$(( s_int * 1000 + s_frac ))
                    ;;
                esac
                ;;
              *[!0-9]*)
                scale_m=2000
                ;;
              *)
                scale_m=$(( req_scale * 1000 ))
                ;;
            esac
            [ "$scale_m" -lt 500 ] 2>/dev/null && scale_m=1000

            nl=$(printf "\n_")
            nl=''${nl%_}
            old_ifs="$IFS"

            tid=""
            tmode=""
            vis_tid=""
            vis_mode=""
            cur_tid=""
            cur_mode=""
            cur_vis=0
            act_dump=$(dumpsys activity activities 2>/dev/null | tr -d "\r" | grep -E "Task\{|realActivity=|origActivity=|mActivityComponent=" || true)
            IFS="$nl"
            set -f
            for line in $act_dump; do
              case "$line" in
                *"Task{"*" #"*)
                  rest=''${line#* \#}
                  cur_tid=''${rest%%[!0-9]*}
                  cur_mode=""
                  cur_vis=0
                  case "$line" in
                    *"mode=freeform"*) cur_mode="freeform" ;;
                    *"mode=fullscreen"*) cur_mode="fullscreen" ;;
                  esac
                  case "$line" in
                    *"visible=true"*) cur_vis=1 ;;
                  esac
                  case "$line" in
                    *"A=''${pkg} "*|*"A=''${pkg}}"*|*":''${pkg} "*|*":''${pkg}}"*|*" ''${pkg}/"*)
                      if [ -n "$cur_tid" ]; then
                        [ -z "$tid" ] && tid="$cur_tid" && tmode="$cur_mode"
                        [ "$cur_vis" = "1" ] && [ -z "$vis_tid" ] && vis_tid="$cur_tid" && vis_mode="$cur_mode"
                      fi
                      ;;
                  esac
                  ;;
                *"realActivity=''${pkg}/"*|*"origActivity=''${pkg}/"*|*"mActivityComponent=''${pkg}/"*)
                  if [ -n "$cur_tid" ]; then
                    [ -z "$tid" ] && tid="$cur_tid" && tmode="$cur_mode"
                    [ "$cur_vis" = "1" ] && [ -z "$vis_tid" ] && vis_tid="$cur_tid" && vis_mode="$cur_mode"
                  fi
                  ;;
              esac
            done
            set +f
            IFS="$old_ifs"
            if [ -n "$vis_tid" ]; then
              tid="$vis_tid"
              tmode="$vis_mode"
            fi

            cap_px=0
            in_pkg=0
            win_dump=$(dumpsys window windows 2>/dev/null | tr -d "\r" | grep -E "Window #[0-9]|ITYPE_CAPTION_BAR" || true)
            IFS="$nl"
            set -f
            for line in $win_dump; do
              case "$line" in
                *"Window #"*)
                  case "$line" in
                    *" ''${pkg}/"*|*" ''${pkg}}"*|*" ''${pkg}:"*) in_pkg=1 ;;
                    *) in_pkg=0 ;;
                  esac
                  ;;
                *"ITYPE_CAPTION_BAR"*"frame=["*"visible=true"*|*"ITYPE_CAPTION_BAR"*"visible=true"*"frame=["*)
                  if [ "$in_pkg" = "1" ]; then
                    frest=''${line#*frame=\[}
                    lt=''${frest%%\]*}
                    ft=''${lt#*,}
                    rb_part=''${frest#*\[}
                    rb=''${rb_part%%\]*}
                    fb=''${rb#*,}
                    case "$ft:$fb" in
                      *[!0-9:]*|""|:*|*:) ;;
                      *)
                        ch=$(( fb - ft ))
                        if [ "$ch" -gt 0 ] && [ "$ch" -le 240 ]; then
                          cap_px="$ch"
                        fi
                        ;;
                    esac
                  fi
                  ;;
              esac
            done
            set +f
            IFS="$old_ifs"

            w_px=$(( (req_w * scale_m + 500) / 1000 ))
            h_px=$(( (req_h * scale_m + 500) / 1000 ))
            [ "$w_px" -lt 64 ] && w_px=64
            [ "$h_px" -lt 64 ] && h_px=64
            [ "$w_px" -gt "$disp_w" ] && w_px="$disp_w"

            bottom_px=$(( h_px + cap_px ))
            if [ "$bottom_px" -gt "$disp_h" ]; then
              bottom_px="$disp_h"
            fi
            if [ "$bottom_px" -le "$cap_px" ]; then
              cap_px=0
              bottom_px="$disp_h"
            fi

            if [ -n "$tid" ]; then
              cmd activity task resizeable "$tid" 3 >/dev/null 2>&1 || true
              if ! cmd activity task resize "$tid" 0 0 "$w_px" "$bottom_px" >/dev/null 2>&1; then
                if ! am task resize "$tid" 0 0 "$w_px" "$bottom_px" >/dev/null 2>&1; then
                  if [ "$tmode" = "fullscreen" ]; then
                    cap_px=0
                    [ "$h_px" -gt "$disp_h" ] && h_px="$disp_h"
                    bottom_px="$h_px"
                    wm size "''${w_px}x''${h_px}" >/dev/null 2>&1 || true
                  fi
                fi
              fi
            fi

            crop_y=$(( (cap_px * 1000 + scale_m - 1) / scale_m ))
            crop_w=$(( (w_px * 1000 + 500) / scale_m ))
            crop_h=$(( ((bottom_px - cap_px) * 1000 + 500) / scale_m ))
            [ "$crop_w" -lt 1 ] && crop_w="$req_w"
            [ "$crop_h" -lt 1 ] && crop_h="$req_h"
            echo "__WC_MW_CROP__=0:''${crop_y}:''${crop_w}:''${crop_h}"
          ' _ "$pkg" "$req_w" "$req_h" "$req_scale" 2>/dev/null || true)"

        crop_meta="$(printf '%s\n' "$out" | sed -n 's/^__WC_MW_CROP__=//p' | tail -n 1)"
        if [[ "$crop_meta" =~ ^([0-9]+):([0-9]+):([1-9][0-9]*):([1-9][0-9]*)$ ]]; then
          send_waydroid_crop "$app_id" "''${BASH_REMATCH[1]}" "''${BASH_REMATCH[2]}" "''${BASH_REMATCH[3]}" "''${BASH_REMATCH[4]}"
        fi
      }

      lepton_apply_ime_crop() {
        local app_id="$1" req_scale="''${2:-0}" out="" crop_meta=""
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || return 0
        out="$(env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          ANDROID_ROOT=/system \
          ANDROID_DATA=/data \
          ANDROID_I18N_ROOT=/apex/com.android.i18n \
          ANDROID_TZDATA_ROOT=/apex/com.android.tzdata \
          ANDROID_ART_ROOT=/apex/com.android.art \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
            req_scale="$1"
            wm_sz=$(wm size 2>/dev/null | tr -d "\r" | sed -n "s/.*size:[[:space:]]*\([0-9][0-9]*x[0-9][0-9]*\).*/\1/p" | tail -n 1)
            disp_w=''${wm_sz%x*}
            prop_w=$(getprop persist.waydroid.width 2>/dev/null | tr -d "\r\n")
            case "$disp_w" in *[!0-9]*|"") disp_w=2880 ;; esac
            case "$prop_w" in *[!0-9]*|"") prop_w=1440 ;; esac

            scale_m=0
            case "$req_scale" in
              ""|0|0.*)
                [ "$prop_w" -gt 0 ] 2>/dev/null && scale_m=$(( (disp_w * 1000 + prop_w / 2) / prop_w ))
                ;;
              *.*)
                s_int=''${req_scale%%.*}
                s_frac="''${req_scale#*.}000"
                s_frac=$(printf "%.3s" "$s_frac")
                case "$s_int:$s_frac" in
                  *[!0-9:]*) scale_m=2000 ;;
                  *)
                    s_frac=''${s_frac#0}; s_frac=''${s_frac#0}; [ -z "$s_frac" ] && s_frac=0
                    scale_m=$(( s_int * 1000 + s_frac ))
                    ;;
                esac
                ;;
              *[!0-9]*) scale_m=2000 ;;
              *) scale_m=$(( req_scale * 1000 )) ;;
            esac
            [ "$scale_m" -lt 500 ] 2>/dev/null && scale_m=1000

            nl=$(printf "\n_")
            nl=''${nl%_}
            old_ifs="$IFS"
            in_ime=0
            win_dump=$(dumpsys window windows 2>/dev/null | tr -d "\r" | grep -E "Window #[0-9]|mFrame=|Frames:" || true)
            IFS="$nl"
            set -f
            for line in $win_dump; do
              case "$line" in
                *"Window #"*)
                  case "$line" in
                    *" InputMethod}"*|*" InputMethod:"*|*" inputmethod"*) in_ime=1 ;;
                    *) in_ime=0 ;;
                  esac
                  ;;
                *"mFrame=["*)
                  if [ "$in_ime" = "1" ]; then
                    frest=''${line#*mFrame=\[}
                    lt=''${frest%%\]*}
                    fl=''${lt%%,*}
                    ft=''${lt#*,}
                    rb_part=''${frest#*\[}
                    rb=''${rb_part%%\]*}
                    fr=''${rb%%,*}
                    fb=''${rb#*,}
                    case "$fl:$ft:$fr:$fb" in
                      *[!0-9:]*|""|:*|*:) ;;
                      *)
                        fw=$(( fr - fl ))
                        fh=$(( fb - ft ))
                        if [ "$fw" -gt 64 ] && [ "$fh" -gt 32 ]; then
                          cx=$(( (fl * 1000 + 500) / scale_m ))
                          cy=$(( (ft * 1000 + 500) / scale_m ))
                          cw=$(( (fw * 1000 + 500) / scale_m ))
                          ch=$(( (fh * 1000 + 500) / scale_m ))
                          echo "__WC_MW_CROP__=''${cx}:''${cy}:''${cw}:''${ch}"
                          break
                        fi
                        ;;
                    esac
                  fi
                  ;;
              esac
            done
            set +f
            IFS="$old_ifs"
          ' _ "$req_scale" 2>/dev/null || true)"

        crop_meta="$(printf '%s\n' "$out" | sed -n 's/^__WC_MW_CROP__=//p' | tail -n 1)"
        if [[ "$crop_meta" =~ ^([0-9]+):([0-9]+):([1-9][0-9]*):([1-9][0-9]*)$ ]]; then
          send_waydroid_crop "$app_id" "''${BASH_REMATCH[1]}" "''${BASH_REMATCH[2]}" "''${BASH_REMATCH[3]}" "''${BASH_REMATCH[4]}"
        fi
      }

      lepton_apply_window_close() {
        local app_id="$1" pkg=""
        case "$app_id" in
          waydroid.*|lepton.*) pkg="''${app_id#*.}" ;;
          *) return 0 ;;
        esac
        pkg="''${pkg%.desktop}"
        [[ "$pkg" =~ ^[A-Za-z0-9_.-]+$ ]] || return 0
        case "$pkg" in
          InputMethod|*inputmethod*|*latinime*|com.android.systemui|com.android.launcher3) return 0 ;;
        esac
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || return 0

        env \
          HL_CONTAINER_SOCKET="$mgr_sock" \
          HL_VIRTUAL_ROOT=1 \
          HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}" \
          ANDROID_ROOT=/system \
          ANDROID_DATA=/data \
          ANDROID_I18N_ROOT=/apex/com.android.i18n \
          ANDROID_TZDATA_ROOT=/apex/com.android.tzdata \
          ANDROID_ART_ROOT=/apex/com.android.art \
          PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin \
          ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
            pkg="$1"
            nl=$(printf "\n_")
            nl=''${nl%_}
            old_ifs="$IFS"
            tids=""
            cur_tid=""
            act_dump=$(dumpsys activity activities 2>/dev/null | tr -d "\r" | grep -E "Task\{|realActivity=|origActivity=|mActivityComponent=" || true)
            IFS="$nl"
            set -f
            for line in $act_dump; do
              case "$line" in
                *"Task{"*" #"*)
                  rest=''${line#* \#}
                  cur_tid=''${rest%%[!0-9]*}
                  case "$line" in
                    *"A=''${pkg} "*|*"A=''${pkg}}"*|*":''${pkg} "*|*":''${pkg}}"*|*" ''${pkg}/"*)
                      [ -n "$cur_tid" ] && tids="$tids $cur_tid"
                      ;;
                  esac
                  ;;
                *"realActivity=''${pkg}/"*|*"origActivity=''${pkg}/"*|*"mActivityComponent=''${pkg}/"*)
                  [ -n "$cur_tid" ] && tids="$tids $cur_tid"
                  ;;
              esac
            done
            set +f
            IFS="$old_ifs"

            removed=0
            for t in $tids; do
              if cmd activity task remove "$t" >/dev/null 2>&1 || am task remove "$t" >/dev/null 2>&1; then
                removed=1
              fi
            done
            if [ "$removed" = "0" ]; then
              am force-stop "$pkg" >/dev/null 2>&1 || true
            fi
          ' _ "$pkg" >/dev/null 2>&1 || true
      }

      ${androidVulkanSetup}

      prepare_running_container_env() {
        [[ -S "$mgr_sock" && -S "$work/dev/socket/property_service" ]] || {
          echo "darwin-subsystem-linux-lepton: container not ready (missing $mgr_sock or $work/dev/socket/property_service)" >&2
          exit 1
        }
        [[ -f "$work/resolv.conf" ]] || write_host_resolv_conf "$work/resolv.conf"
        export HL_CONTAINER_SOCKET="$mgr_sock"
        export HL_VIRTUAL_ROOT=1
        export HL_BINFMT_ARM32="''${HL_BINFMT_ARM32-qemu:${arm32Qemu}/bin/qemu-arm}"
        export ANDROID_ROOT=/system
        export ANDROID_DATA=/data
        export ANDROID_I18N_ROOT=/apex/com.android.i18n
        export ANDROID_TZDATA_ROOT=/apex/com.android.tzdata
        export ANDROID_ART_ROOT=/apex/com.android.art
        export PATH=/product/bin:/apex/com.android.runtime/bin:/apex/com.android.art/bin:/system_ext/bin:/system/bin:/system/xbin:/odm/bin:/vendor/bin:/vendor/xbin
      }

      if [[ "''${1:-}" == "shell" ]]; then
        shift
        prepare_running_container_env
        if [[ $# -eq 0 ]]; then
          exec ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh"
        else
          exec ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c "$*"
        fi
      fi

      if [[ "''${1:-}" == "apps" ]]; then
        shift
        apps_mode="launcher"
        while [[ $# -gt 0 ]]; do
          case "$1" in
            -3|--third-party)
              apps_mode="third-party"
              shift
              ;;
            -a|--all)
              apps_mode="all"
              shift
              ;;
            -h|--help)
              echo "Usage: darwin-subsystem-linux-lepton apps [--third-party|-3 | --all|-a]"
              exit 0
              ;;
            *)
              echo "darwin-subsystem-linux-lepton apps: unknown argument '$1'" >&2
              exit 2
              ;;
          esac
        done
        prepare_running_container_env
        exec ${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
          mode="$1"
          case "$mode" in
            all)
              pm list packages | tr -d "\r" | sed "s/^package://" | sort
              ;;
            third-party)
              for pkg in $(pm list packages -3 | tr -d "\r" | sed "s/^package://" | sort); do
                comp=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$pkg" 2>/dev/null | tr -d "\r" | grep "/" | tail -n 1 || true)
                if [ -n "$comp" ]; then
                  printf "%s\t%s\n" "$pkg" "$comp"
                else
                  printf "%s\n" "$pkg"
                fi
              done
              ;;
            *)
              out=$(cmd package query-activities --components -a android.intent.action.MAIN -c android.intent.category.LAUNCHER 2>/dev/null | tr -d "\r" | grep "/" | sort -u || true)
              if [ -n "$out" ]; then
                printf "%s\n" "$out"
              else
                for pkg in $(pm list packages -3 | tr -d "\r" | sed "s/^package://" | sort); do
                  comp=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$pkg" 2>/dev/null | tr -d "\r" | grep "/" | tail -n 1 || true)
                  [ -n "$comp" ] && printf "%s\n" "$comp" || printf "%s\n" "$pkg"
                done
              fi
              ;;
          esac
        ' _ "$apps_mode"
      fi

      if [[ "''${1:-}" == "launch" ]]; then
        shift
        window_mode="auto"
        while [[ $# -gt 0 ]]; do
          case "$1" in
            --freeform)
              window_mode="freeform"
              shift
              ;;
            --fullscreen)
              window_mode="fullscreen"
              shift
              ;;
            -h|--help)
              echo "Usage: darwin-subsystem-linux-lepton launch [--freeform|--fullscreen] <package|package/activity>"
              exit 0
              ;;
            --)
              shift
              break
              ;;
            -*)
              echo "darwin-subsystem-linux-lepton launch: unknown option '$1'" >&2
              exit 2
              ;;
            *)
              break
              ;;
          esac
        done
        if [[ $# -lt 1 ]]; then
          echo "Usage: darwin-subsystem-linux-lepton launch [--freeform|--fullscreen] <package|package/activity>" >&2
          exit 2
        fi
        target="$1"
        if [[ ! "$target" =~ ^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.$-]+)?$ ]]; then
          echo "darwin-subsystem-linux-lepton launch: invalid target '$target'" >&2
          exit 2
        fi
        host_path="$PATH"
        prepare_running_container_env
        launch_rc=0
        launch_out="$(${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
          target="$1"
          req_mode="$2"
          init_w_req="$3"
          init_h_req="$4"
          pkg="''${target%%/*}"
          mw=$(getprop persist.waydroid.multi_windows 2>/dev/null | tr -d "\r\n")
          use_freeform=0
          case "$req_mode" in
            freeform) use_freeform=1 ;;
            fullscreen) use_freeform=0 ;;
            *)
              [ "$mw" = "true" ] && use_freeform=1
              ;;
          esac
          if [ "$mw" = "true" ]; then
            settings put global enable_freeform_support 1 >/dev/null 2>&1 || true
            settings put global force_resizable_activities 1 >/dev/null 2>&1 || true
            settings put global force_desktop_mode_on_external_displays 0 >/dev/null 2>&1 || true
            setprop waydroid.active_apps "$pkg"
          else
            setprop waydroid.active_apps Waydroid
          fi
          case "$target" in
            */*)
              comp="$target"
              ;;
            *)
              comp=$(cmd package resolve-activity --brief -a android.intent.action.MAIN -c android.intent.category.LAUNCHER "$target" 2>/dev/null | tr -d "\r" | grep "/" | tail -n 1 || true)
              ;;
          esac
          if [ -n "$comp" ]; then
            if [ "$use_freeform" = "1" ]; then
              am start -W --windowingMode 5 -n "$comp" || am start -W -n "$comp"
            else
              am start -W --windowingMode 1 -n "$comp" || am start -W -n "$comp"
            fi
          else
            monkey -p "$target" -c android.intent.category.LAUNCHER 1
          fi
          if [ "$mw" = "true" ]; then
            prop_w=$(getprop persist.waydroid.width 2>/dev/null | tr -d "\r\n")
            prop_h=$(getprop persist.waydroid.height 2>/dev/null | tr -d "\r\n")
            case "$prop_w" in *[!0-9]*|"") prop_w=1440 ;; esac
            case "$prop_h" in *[!0-9]*|"") prop_h=900 ;; esac
            if [ "$use_freeform" = "1" ]; then
              lw="$init_w_req"
              lh="$init_h_req"
              case "$lw" in *[!0-9]*|""|0) lw=$(( prop_w < 1000 ? prop_w : 1000 )) ;; esac
              case "$lh" in *[!0-9]*|""|0) lh=$(( prop_h < 700 ? prop_h : 700 )) ;; esac
              echo "__WC_LAUNCH_RESIZE__=waydroid.''${pkg}:''${lw}:''${lh}"
            else
              echo "__WC_LAUNCH_CROP__=waydroid.''${pkg}:0:0:''${prop_w}:''${prop_h}"
            fi
          fi
        ' _ "$target" "$window_mode" "''${LEPTON_LAUNCH_WIDTH:-}" "''${LEPTON_LAUNCH_HEIGHT:-}")" || launch_rc=$?
        export PATH="$host_path"
        printf '%s\n' "$launch_out" | grep -v -E '^__WC_LAUNCH_(RESIZE|CROP)__=' || true
        if [[ "$launch_rc" -eq 0 ]]; then
          launch_resize="$(printf '%s\n' "$launch_out" | sed -n 's/^__WC_LAUNCH_RESIZE__=//p' | tail -n 1)"
          launch_crop="$(printf '%s\n' "$launch_out" | sed -n 's/^__WC_LAUNCH_CROP__=//p' | tail -n 1)"
          if [[ "$launch_resize" =~ ^([^:]+):([1-9][0-9]*):([1-9][0-9]*)$ ]]; then
            lepton_apply_window_resize "''${BASH_REMATCH[1]}" "''${BASH_REMATCH[2]}" "''${BASH_REMATCH[3]}" 0
          elif [[ "$launch_crop" =~ ^([^:]+):([0-9]+):([0-9]+):([1-9][0-9]*):([1-9][0-9]*)$ ]]; then
            send_waydroid_crop "''${BASH_REMATCH[1]}" "''${BASH_REMATCH[2]}" "''${BASH_REMATCH[3]}" "''${BASH_REMATCH[4]}" "''${BASH_REMATCH[5]}"
          fi
        fi
        exit "$launch_rc"
      fi

      if [[ "''${1:-}" == "rotate" ]]; then
        shift
        rot_req="''${1:-toggle}"
        if [[ "$rot_req" == "-h" || "$rot_req" == "--help" ]]; then
          echo "Usage: darwin-subsystem-linux-lepton rotate [toggle|portrait|landscape|0|1|2|3|auto|free]"
          exit 0
        fi
        case "$rot_req" in
          toggle|portrait|landscape|0|1|2|3|auto|free) ;;
          *)
            echo "darwin-subsystem-linux-lepton rotate: invalid mode '$rot_req' (expected toggle|portrait|landscape|0|1|2|3|auto|free)" >&2
            exit 2
            ;;
        esac
        host_path="$PATH"
        prepare_running_container_env
        rot_rc=0
        rot_out="$(${hl}/bin/hl --audio-backend null "''${common_binds[@]}" "$rootfs/system/bin/sh" -c '
          req="$1"
          mw=$(getprop persist.waydroid.multi_windows 2>/dev/null | tr -d "\r\n")
          w=$(getprop persist.waydroid.width 2>/dev/null | tr -d "\r\n")
          h=$(getprop persist.waydroid.height 2>/dev/null | tr -d "\r\n")
          cur=$(settings get system user_rotation 2>/dev/null | tr -d "\r\n")
          case "$cur" in
            0|1|2|3) ;;
            *) cur=0 ;;
          esac
          natural_landscape=1
          if [ -n "$w" ] && [ -n "$h" ] && [ "$h" -gt "$w" ] 2>/dev/null; then
            natural_landscape=0
          fi
          case "$req" in
            auto|free)
              settings put system accelerometer_rotation 1
              wm user-rotation free >/dev/null 2>&1 || true
              cur_rot=$(dumpsys window displays 2>/dev/null | sed -n \
                -e "s/.*mCurrentRotation=ROTATION_0[^0-9].*/0/p" \
                -e "s/.*mCurrentRotation=ROTATION_0$/0/p" \
                -e "s/.*mCurrentRotation=ROTATION_90.*/1/p" \
                -e "s/.*mCurrentRotation=ROTATION_180.*/2/p" \
                -e "s/.*mCurrentRotation=ROTATION_270.*/3/p" \
                -e "s/.*mRotation=\([0-3]\).*/\1/p" | head -n 1 || true)
              case "$cur_rot" in 0|1|2|3) ;; *) cur_rot=0 ;; esac
              echo "Lepton rotation: auto (app-requested rotation enabled)"
              echo "__WC_ROT_META__=$mw:$cur_rot"
              exit 0
              ;;
            0|1|2|3)
              target="$req"
              ;;
            landscape)
              if [ "$natural_landscape" = "1" ]; then target=0; else target=1; fi
              ;;
            portrait)
              if [ "$natural_landscape" = "1" ]; then target=1; else target=0; fi
              ;;
            toggle)
              if [ "$cur" = "0" ] || [ "$cur" = "2" ]; then target=1; else target=0; fi
              ;;
          esac
          settings put system accelerometer_rotation 0
          settings put system user_rotation "$target"
          wm user-rotation lock "$target" >/dev/null 2>&1 || true
          echo "Lepton rotation: locked to user_rotation=$target (base ''${w:-?}x''${h:-?})"
          echo "__WC_ROT_META__=$mw:$target"
        ' _ "$rot_req")" || rot_rc=$?
        export PATH="$host_path"
        printf '%s\n' "$rot_out" | grep -v '^__WC_ROT_META__=' || true
        rot_meta="$(printf '%s\n' "$rot_out" | sed -n 's/^__WC_ROT_META__=//p' | tail -n 1)"
        rot_mw="''${rot_meta%%:*}"
        rot_val="''${rot_meta#*:}"
        if [[ "$rot_rc" -eq 0 && "$rot_mw" != "true" && "$rot_val" =~ ^[0-3]$ ]]; then
          send_waydroid_transform "$(rotation_to_transform_deg "$rot_val")"
        fi
        exit "$rot_rc"
      fi

      # Non-interactive shells set SIGINT=SIG_IGN on backgrounded commands, which
      # causes POSIX bash to ignore `trap ... INT`. Restore default SIGINT once
      # before launching daemons so both SIGINT and SIGTERM reliably tear down.
      trap 'exit 130' INT
      if [[ -z "''${_WC_LEPTON_SIGINT_RESET:-}" && "$(trap -p INT)" != *"exit 130"* ]]; then
        perl_bin=/usr/bin/perl
        [[ -x "$perl_bin" ]] || perl_bin=$(command -v perl 2>/dev/null || true)
        if [[ -n "$perl_bin" ]]; then
          export _WC_LEPTON_SIGINT_RESET=1
          exec "$perl_bin" -e '$SIG{INT} = "DEFAULT"; exec @ARGV or exit 127;' -- "$0" "''${orig_args[@]}"
        fi
      fi
      trap - INT

      lepton_perl=/usr/bin/perl
      [[ -x "$lepton_perl" ]] || lepton_perl=$(command -v perl 2>/dev/null || true)
      lepton_probe_sockets() {
        [[ -n "$lepton_perl" ]] || return 1
        "$lepton_perl" -MIO::Socket::UNIX -e '
          for my $p (@ARGV) {
            -S $p or exit 1;
            my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $p, Timeout => 1) or exit 1;
            close $s;
          }
          exit 0;
        ' "$@" 2>/dev/null
      }
      if [[ ! -f "$session/ready" ]] || ! lepton_probe_sockets "$session/bus" "$session/pulse/native"; then
        ${sessionServices}/bin/wc-macos-session-services --ensure
      fi
      if ! [[ -S "$session/sv-gpu" ]] || ! lepton_probe_sockets "$session/wayland-0" "$session/wayland-0.prime" "$session/sv-gpu.bell" "$session/sv-gpu.relay"; then
        ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
      fi

      if [[ -z "$work" || "$work" == "/" || -L "$work" ]]; then
        echo "darwin-subsystem-linux-lepton: refusing unsafe HL_ANDROID_WORK='$work'" >&2
        exit 2
      fi
      mkdir -p "$data_dir/misc/keystore" "$work"/{dev/socket,dev/__properties__,mnt,cache,acct,apex,linkerconfig,storage,metadata,tmp,run,sock,cg}
      chmod 700 "$data_dir/misc/keystore"
      rm -rf -- "$work"/apex/* "$work"/linkerconfig/* "$work"/dev/socket/* "$work"/dev/__properties__/* "$work"/dev/input "$work"/sock/*

      write_host_resolv_conf "$work/resolv.conf"
      ANDROID_DNS1=1.1.1.1
      ANDROID_DNS2=8.8.8.8
      seed_android_ethernet_ipconfig "$data_dir" "$work/resolv.conf"

      if [[ "$multi_windows" == "1" ]]; then
        multi_windows_prop="true"
        if [[ "$show_launcher" == "1" ]]; then
          blacklist_prop=""
        else
          blacklist_prop="com.android.launcher3"
        fi
      else
        multi_windows_prop="false"
        blacklist_prop=""
      fi

      lepton_rc_tmp=$(mktemp "$work/.waycompose-lepton.rc.XXXXXX")
      {
        cat <<EOF
      on early-init
          setprop waydroid.xdg_runtime_dir /run/user/1000
          setprop waydroid.wayland_display wayland-0
          # hwcomposer.waydroid.so reads persist.waydroid.width/height (logical
          # Wayland units, multiplied by display->scale). Single-window defaults
          # to 800x500 (1600x1000 on 2x Retina); multi-window defaults to 1440x900
          # so freeform app windows are not clipped to 800x500.
          setprop persist.waydroid.width $android_width
          setprop persist.waydroid.height $android_height
          # Override /vendor/waydroid.prop's waydroid.host.uid=0: Waydroid's
          # libbinder.so IPCThreadState::getCallingUid() rewrites callers with
          # uid == waydroid.host.uid into AID_SYSTEM (1000), which breaks
          # ActivityManagerService.onShellCommand() and Binder.onShellCommand()
          # (both strictly require ROOT_UID=0 or SHELL_UID=2000).
          setprop waydroid.host.uid 1000
          setprop waydroid.host.gid 1000
          setprop persist.waydroid.multi_windows $multi_windows_prop
      EOF
        if [[ "$multi_windows" == "1" ]]; then
          cat <<EOF
          # Per-app multi-window mode: leave waydroid.active_apps dynamic/unset
          # at boot so hwcomposer.waydroid.so creates individual per-app Wayland
          # windows instead of a monolithic "Waydroid" surface. Disable Android
          # shell captions and desktop mode so macOS provides the sole decorations.
          setprop waydroid.blacklist_apps "$blacklist_prop"
          setprop persist.wm.debug.caption_on_shell 0
          setprop persist.wm.debug.desktop_mode 0
      EOF
        else
          cat <<EOF
          # Keep the single full-screen Android desktop window visible even
          # when only Launcher3 is active (/vendor/waydroid.prop blacklists
          # com.android.launcher3 and leaves waydroid.active_apps unset).
          setprop waydroid.active_apps Waydroid
          setprop waydroid.blacklist_apps ""
      EOF
        fi
        cat <<EOF
          setprop persist.sys.waydroid.dns1 $ANDROID_DNS1
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2
      EOF
        cat <<EOF

      # Re-apply persist.waydroid.* right after load_persist_props (before
      # zygote-start / class_start hal / surfaceflinger) so switching modes or
      # orientation overrides values persisted in /data/property/persistent_properties.
      on load_persist_props_action
          setprop persist.waydroid.width $android_width
          setprop persist.waydroid.height $android_height
          setprop persist.waydroid.multi_windows $multi_windows_prop
          setprop waydroid.blacklist_apps "$blacklist_prop"
      EOF
        if [[ "$multi_windows" == "1" ]]; then
          cat <<EOF
          setprop persist.wm.debug.caption_on_shell 0
          setprop persist.wm.debug.desktop_mode 0
      EOF
        else
          cat <<EOF
          setprop waydroid.active_apps Waydroid
      EOF
        fi
        if [[ "$multi_windows" == "0" || "$show_launcher" == "1" ]]; then
          cat <<'EOF'

      on property:waydroid.blacklist_apps=com.android.launcher3
          setprop waydroid.blacklist_apps ""
      EOF
        fi
        cat <<EOF

      on property:sys.boot_completed=1
          setprop net.dns1 $ANDROID_DNS1
          setprop net.dns2 $ANDROID_DNS2
      EOF
        if [[ "$multi_windows" == "1" ]]; then
          if [[ "$show_launcher" == "1" ]]; then
            cat <<'EOF'
          setprop waydroid.blacklist_apps ""
          setprop waydroid.active_apps com.android.launcher3
      EOF
          else
            cat <<'EOF'
          setprop waydroid.blacklist_apps com.android.launcher3
      EOF
          fi
          boot_settings_cmd="/system/bin/settings put global enable_freeform_support 1; /system/bin/settings put global force_resizable_activities 1; /system/bin/settings put global force_desktop_mode_on_external_displays 0"
        else
          cat <<'EOF'
          setprop waydroid.active_apps Waydroid
          setprop waydroid.blacklist_apps ""
      EOF
          boot_settings_cmd="/system/bin/settings put global enable_freeform_support 0; /system/bin/settings put global force_resizable_activities 0; /system/bin/settings put global force_desktop_mode_on_external_displays 0"
        fi
        # Treat the laptop keyboard as a hardware keyboard by default so Android
        # does not pop up its touch on-screen keyboard on text fields (set
        # LEPTON_SHOW_OSK=1 or --show-osk to opt in). When our Waycompose Android
        # IME APK is present, auto-install, enable, and select it as default IME.
        if [[ "$show_osk" == "1" ]]; then
          boot_settings_cmd="$boot_settings_cmd; /system/bin/settings put secure show_ime_with_hard_keyboard 1"
        else
          boot_settings_cmd="$boot_settings_cmd; /system/bin/settings put secure show_ime_with_hard_keyboard 0"
          if [[ "''${LEPTON_DISABLE_WAYCOMPOSE_IME:-0}" != "1" ]]; then
            boot_settings_cmd="$boot_settings_cmd; if [ -f /tmp/waycompose-ime.apk ]; then /system/bin/pm install -r /tmp/waycompose-ime.apk >/dev/null 2>&1 || true; elif [ -f /apks/WaycomposeIME.apk ]; then /system/bin/pm install -r /apks/WaycomposeIME.apk >/dev/null 2>&1 || true; elif [ -f /apks/waycompose-ime.apk ]; then /system/bin/pm install -r /apks/waycompose-ime.apk >/dev/null 2>&1 || true; fi; if /system/bin/ime list -a -s 2>/dev/null | /system/bin/grep -qx org.waycompose.ime/.WaycomposeImeService; then /system/bin/ime enable org.waycompose.ime/.WaycomposeImeService >/dev/null 2>&1 || true; /system/bin/ime set org.waycompose.ime/.WaycomposeImeService >/dev/null 2>&1 || true; fi"
          fi
        fi
        if [[ -n "$init_rotation" ]]; then
          boot_settings_cmd="$boot_settings_cmd; /system/bin/settings put system accelerometer_rotation 0; /system/bin/settings put system user_rotation $init_rotation; /system/bin/wm user-rotation lock $init_rotation 2>/dev/null || true"
        elif [[ "$auto_rotate" == "1" ]]; then
          boot_settings_cmd="$boot_settings_cmd; /system/bin/settings put system accelerometer_rotation 1; /system/bin/wm user-rotation free 2>/dev/null || true"
        fi
        cat <<EOF
          exec_background - root root -- /system/bin/sh -c "$boot_settings_cmd"
      EOF
      } > "$lepton_rc_tmp"
      chmod 644 "$lepton_rc_tmp"
      mv -f -- "$lepton_rc_tmp" "$work/waycompose-lepton.rc"

      HL_ROOTFS="$rootfs" HL_WORK_DIR="$work" \
      ${hlContainerTools}/bin/wc-hl-manager \
        --socket "$mgr_sock" \
        --name lepton-arm64 \
        >"$work/mgr.log" 2>&1 &
      mgr_pid=$!
      init_pid=
      ime_bridge_pid=
      rot_watch_pid=
      mw_watch_pid=
      cleaned=0

      stop_pids() {
        local sig attempt pid
        local -a targets=() remaining
        for pid in "$@"; do
          local probe="''${pid#-}"
          [[ "$probe" =~ ^[1-9][0-9]*$ && "$probe" != "1" && "$probe" != "$$" ]] && targets+=("$pid")
        done
        (( ''${#targets[@]} )) || return 0
        set -- "''${targets[@]}"
        for sig in TERM KILL; do
          kill -"$sig" -- "$@" 2>/dev/null || true
          for ((attempt=0; attempt<20; attempt++)); do
            remaining=()
            for pid in "$@"; do
              local probe="''${pid#-}"
              if [[ -n "$probe" ]] && kill -0 -- "$pid" 2>/dev/null; then
                remaining+=("$pid")
              fi
            done
            (( ''${#remaining[@]} )) || return 0
            set -- "''${remaining[@]}"
            sleep 0.1
          done
        done
      }

      cleanup() {
        local status="''${1:-$?}"
        (( cleaned )) && exit "$status"
        cleaned=1
        set +e
        trap - EXIT INT TERM
        if [[ -n "$mw_watch_pid" ]]; then
          stop_pids "-$mw_watch_pid" "$mw_watch_pid"
        fi
        if [[ -n "$rot_watch_pid" ]]; then
          stop_pids "-$rot_watch_pid" "$rot_watch_pid"
        fi
        if [[ -n "$ime_bridge_pid" ]]; then
          stop_pids "-$ime_bridge_pid" "$ime_bridge_pid"
        fi
        rm -f "$work/dev/socket/waycompose-ime" 2>/dev/null || true
        if [[ "$multi_windows" == "0" ]]; then
          send_waydroid_transform 0
        fi
        if [[ -n "$init_pid" ]]; then
          stop_pids "-$init_pid" "$init_pid"
        fi
        if [[ -n "$mgr_pid" ]]; then
          stop_pids "$mgr_pid"
        fi
        local -a leftovers=()
        local pid work_re mgr_re
        work_re=$(printf '%s' "$work" | sed 's/[][\.^$*+?{}|()\\]/\\&/g')
        mgr_re=$(printf '%s' "$mgr_sock" | sed 's/[][\.^$*+?{}|()\\]/\\&/g')
        while IFS= read -r pid; do
          [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" != "1" && "$pid" != "$$" ]] && leftovers+=("$pid")
        done < <(pgrep -u "$uid" -f -- "^/[^ ]*/bin/hl(-c|-rust)? .*''${work_re}/" 2>/dev/null || true)
        while IFS= read -r pid; do
          [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" != "1" && "$pid" != "$$" ]] && leftovers+=("$pid")
        done < <(pgrep -u "$uid" -f -- "wc-hl-manager.*''${mgr_re}" 2>/dev/null || true)
        if (( ''${#leftovers[@]} )); then
          stop_pids "''${leftovers[@]}"
        fi
        for pid in "$init_pid" "$ime_bridge_pid" "$mgr_pid"; do
          if [[ -n "$pid" ]] && ! kill -0 "$pid" 2>/dev/null; then
            wait "$pid" 2>/dev/null || true
          fi
        done
        exit "$status"
      }
      trap cleanup EXIT
      trap 'cleanup 130' INT
      trap 'cleanup 143' TERM

      for _ in $(seq 1 50); do
        [[ -S "$mgr_sock" ]] && break
        sleep 0.05
      done

      ${lib.optionalString (androidIme != null) ''
      if [[ "''${LEPTON_DISABLE_WAYCOMPOSE_IME:-0}" != "1" ]]; then
        mkdir -p "$work/dev/socket"
        rm -f "$work/dev/socket/waycompose-ime"
        set -m
        env \
          XDG_RUNTIME_DIR="/run/user/1000" \
          WAYLAND_DISPLAY="wayland-0" \
          ${hl}/bin/hl --audio-backend null \
          --sysroot ${desktopSysroot} --fs-mode rooted --isolated \
          --bind "/nix/store:/nix/store:ro" \
          --bind "$work/dev:/dev" \
          --bind "$session:/run/user/1000" \
          ${androidIme.bridge}/bin/wc-android-ime-bridge \
          --socket /dev/socket/waycompose-ime \
          --holes-socket /run/user/1000/wayland-0.holes \
          >"$work/ime-bridge.log" 2>&1 &
        ime_bridge_pid=$!
        set +m
      fi
      ''}

      kmsg="''${HL_ANDROID_KMSG:-0}"
      echo "Starting ARM64 Android 13 (Lepton / GAPPS) on Waycompose..." >&2
      if [[ "$multi_windows" == "1" ]]; then
        if [[ "$show_launcher" == "1" ]]; then
          launcher_state="Launcher3 visible"
        else
          launcher_state="Launcher3 hidden"
        fi
        echo "  Mode: per-app multi-window (''${android_width}x''${android_height} logical, $launcher_state)" >&2
        echo "  Apps: darwin-subsystem-linux-lepton apps" >&2
        echo "  Launch: darwin-subsystem-linux-lepton launch <package|package/activity>" >&2
        echo "    e.g.: darwin-subsystem-linux-lepton launch com.android.settings" >&2
        echo "          darwin-subsystem-linux-lepton launch com.android.vending" >&2
      else
        echo "  Mode: single-window (''${android_width}x''${android_height} logical)" >&2
        echo "  Rotate: darwin-subsystem-linux-lepton rotate [toggle|portrait|landscape|auto]" >&2
      fi
      echo "  Logs: $work/android.log" >&2
      echo "  Init log: $work/init.log (set HL_ANDROID_KMSG=1 for live kmsg on stderr)" >&2
      echo "  Shell: darwin-subsystem-linux-lepton shell" >&2
      # Give Android init and all forked hl descendants a private process group
      # so cleanup() can tear down every guest process even after argv[0] renames.
      set -m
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
      set +m
      if [[ "$multi_windows" == "1" ]]; then
        # Zero-polling host multi-window daemon: subscribe to wc-compositor's
        # wayland-0.holes window-event stream, coalesce rapid drag resizes, resize
        # the matching Android task to (0, 0, W_px, H_px + cap_px), crop out empty
        # borders / Android DecorCaptionView via set-window-crop, and close tasks
        # cleanly on system window close.
        mw_perl="$(find_perl)"
        if [[ -n "$mw_perl" ]]; then
          set -m
          (
            trap 'trap - TERM INT EXIT; exec 2>/dev/null; kill -TERM 0 2>/dev/null || true; exit 0' TERM INT EXIT
            "$mw_perl" -MIO::Socket::UNIX -MIO::Select -MTime::HiRes=time -MErrno -e '
              use strict;
              use warnings;
              $| = 1;
              $SIG{TERM} = $SIG{INT} = sub { exit 0; };
              my ($holes, $mgr, $log_file) = @ARGV;

              sub log_msg {
                my ($msg) = @_;
                if (open my $lf, ">>", $log_file) {
                  print $lf "$msg\n";
                  close $lf;
                }
              }

              sub extract_str {
                my ($line, $key) = @_;
                if ($line =~ /"\Q$key\E"\s*:\s*"((?:[^"\\]|\\.)*)"/) {
                  my $v = $1;
                  $v =~ s/\\(["\\\/])/$1/g;
                  return $v;
                }
                return undef;
              }

              sub extract_num {
                my ($line, $key) = @_;
                if ($line =~ /"\Q$key\E"\s*:\s*(-?\d+(?:\.\d+)?)/) {
                  return $1 + 0;
                }
                return undef;
              }

              my %last_sent;
              my %min_size_sent;
              while (-S $mgr) {
                if (!-S $holes) {
                  select(undef, undef, undef, 0.25);
                  next;
                }
                my $sock = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $holes, Timeout => 5);
                if (!$sock) {
                  select(undef, undef, undef, 0.5);
                  next;
                }
                print $sock "{\"cmd\":\"subscribe-window-events\"}\n" or do {
                  close $sock;
                  select(undef, undef, undef, 0.5);
                  next;
                };
                my $sel = IO::Select->new($sock);
                my %pending_resize;
                my %pending_ime;
                my $buf = "";
                my $unsupported = 0;
                my $last_flush = 0;

                my $flush_pending = sub {
                  for my $app (sort keys %pending_resize) {
                    my ($wi, $hi, $sc) = @{$pending_resize{$app}};
                    my $sig = "$wi:$hi:$sc";
                    if (($last_sent{$app} // "") ne $sig) {
                      $last_sent{$app} = $sig;
                      print "resize\t$app\t$wi\t$hi\t$sc\n";
                    }
                  }
                  %pending_resize = ();
                  for my $app (sort keys %pending_ime) {
                    my $sc = $pending_ime{$app};
                    print "ime_crop\t$app\t$sc\n";
                  }
                  %pending_ime = ();
                  $last_flush = time();
                };

                while (1) {
                  my $has_pending = (%pending_resize || %pending_ime) ? 1 : 0;
                  my $timeout = $has_pending ? 0.06 : undef;
                  my @ready = $sel->can_read($timeout);
                  if (@ready) {
                    my $chunk = "";
                    my $n = sysread($sock, $chunk, 8192);
                    if (!defined($n)) {
                      next if $!{EINTR};
                      last;
                    }
                    last if $n == 0;
                    $buf .= $chunk;
                    if (length($buf) > 1048576) {
                      log_msg("window-events buffer exceeded 1 MiB; reconnecting");
                      last;
                    }
                    while ($buf =~ s/\A([^\n]*)\n//) {
                      my $line = $1;
                      $line =~ s/\r\z//;
                      next if $line eq "";
                      if ($line =~ /"ok"\s*:\s*false/) {
                        my $err = extract_str($line, "error") // "unknown error";
                        log_msg("subscribe-window-events unavailable: $err");
                        if ($err =~ /unknown|unsupported/i) {
                          $unsupported = 1;
                          last;
                        }
                        next;
                      }
                      my $ev = extract_str($line, "event") // extract_str($line, "type") // next;
                      my $app = extract_str($line, "app_id") // extract_str($line, "target") // next;
                      next unless $app =~ /^(?:waydroid|lepton)\./i;

                      if ($ev eq "close" || $ev eq "closed" || $ev eq "destroyed") {
                        delete $pending_resize{$app};
                        delete $pending_ime{$app};
                        delete $last_sent{$app};
                        delete $min_size_sent{$app};
                        print "close\t$app\n";
                        next;
                      }
                      if ($ev eq "resize" || $ev eq "resized" || $ev eq "configure" ||
                          $ev eq "open" || $ev eq "opened" || $ev eq "created" ||
                          $ev eq "mapped" || $ev eq "appear") {
                        my $scale = extract_num($line, "scale") // 0;
                        if ($app =~ /\.(?:InputMethod|.*inputmethod.*|.*latinime.*)$/i) {
                          $pending_ime{$app} = $scale;
                          next;
                        }
                        if (!$min_size_sent{$app}) {
                          if (scalar(keys %min_size_sent) >= 512) {
                            %min_size_sent = ();
                            %last_sent = ();
                          }
                          $min_size_sent{$app} = 1;
                          my $wid = extract_str($line, "id");
                          if (!defined($wid)) {
                            my $num_id = extract_num($line, "id") // extract_num($line, "window_id");
                            $wid = defined($num_id) ? "$num_id" : $app;
                          }
                          print "min_size\t$wid\t$app\t$scale\n";
                        }
                        my $w = extract_num($line, "width") // extract_num($line, "w");
                        my $h = extract_num($line, "height") // extract_num($line, "h");
                        if (defined($w) && defined($h) && $w >= 64 && $h >= 64) {
                          my $wi = int($w + 0.5);
                          my $hi = int($h + 0.5);
                          $pending_resize{$app} = [$wi, $hi, $scale];
                        }
                      }
                    }
                    last if $unsupported;
                    if ((%pending_resize || %pending_ime) && (time() - $last_flush >= 0.12)) {
                      $flush_pending->();
                    }
                  } else {
                    $flush_pending->() if (%pending_resize || %pending_ime);
                  }
                }
                close $sock;
                exit 0 if $unsupported;
                exit 0 unless -S $mgr;
                select(undef, undef, undef, 1.0);
              }
            ' "$session/wayland-0.holes" "$mgr_sock" "$work/mw-watch.log" 2>>"$work/mw-watch.log" \
              | while IFS=$'\t' read -r action a1 a2 a3 a4; do
                case "$action" in
                  min_size)
                    lepton_apply_window_min_size "$a1" "$a2" "$a3"
                    ;;
                  resize)
                    lepton_apply_window_resize "$a1" "$a2" "$a3" "$a4"
                    ;;
                  ime_crop)
                    lepton_apply_ime_crop "$a1" "$a2"
                    ;;
                  close)
                    lepton_apply_window_close "$a1"
                    ;;
                esac
              done
          ) 2>/dev/null &
          mw_watch_pid=$!
          disown "$mw_watch_pid" 2>/dev/null || true
          set +m
        fi
      fi
      if [[ "$multi_windows" == "0" ]]; then
        if [[ "''${init_rotation:-}" =~ ^[0-3]$ ]]; then
          init_deg="$(rotation_to_transform_deg "$init_rotation")"
        else
          init_deg=0
        fi
        send_waydroid_transform "$init_deg"
        # Zero-polling host watcher: listen to wc-hl-manager's android.log for
        # committed Android display rotations (Surface.ROTATION_0..3) and rotate
        # the Wayland window. Never match Configuration.mCurrentOrientation
        # (1=PORTRAIT, 2=LANDSCAPE) or arbitrary WindowManager dump lines.
        touch "$work/android.log"
        set -m
        (
          trap 'trap - TERM INT EXIT; exec 2>/dev/null; kill -TERM 0 2>/dev/null || true; exit 0' TERM INT EXIT
          last_deg="$init_deg"
          tail -n 0 -f "$work/android.log" 2>/dev/null \
            | grep --line-buffered -E 'Setting rotation to [0-3]|DisplayRotation.*(mCurrentRotation=ROTATION_|mRotation=[0-3]|setRotation)' 2>/dev/null \
            | while IFS= read -r line; do
            rot=""
            if [[ "$line" =~ Setting[[:space:]]+rotation[[:space:]]+to[[:space:]]+([0-3])([^0-9]|$) ]]; then
              rot="''${BASH_REMATCH[1]}"
            elif [[ "$line" =~ DisplayRotation.*mCurrentRotation=ROTATION_(0|90|180|270) ]]; then
              case "''${BASH_REMATCH[1]}" in
                0) rot=0 ;; 90) rot=1 ;; 180) rot=2 ;; 270) rot=3 ;;
              esac
            elif [[ "$line" =~ DisplayRotation.*(mRotation=|setRotation.*to[[:space:]]+)([0-3])([^0-9]|$) ]]; then
              rot="''${BASH_REMATCH[2]}"
            fi
            if [[ -n "$rot" ]]; then
              deg="$(rotation_to_transform_deg "$rot")"
              if [[ "$deg" != "$last_deg" ]]; then
                last_deg="$deg"
                send_waydroid_transform "$deg"
              fi
            fi
          done
        ) 2>/dev/null &
        rot_watch_pid=$!
        disown "$rot_watch_pid" 2>/dev/null || true
        set +m
      fi
      rc=0
      wait "$init_pid" || rc=$?
      exit "$rc"
    '';
  };

  leptonLauncher = pkgs.runCommand "darwin-subsystem-linux-lepton" {
    meta.mainProgram = "darwin-subsystem-linux-lepton";
  } ''
    mkdir -p "$out/bin"
    cp ${leptonLauncherScript} "$out/bin/darwin-subsystem-linux-lepton"
    chmod +x "$out/bin/darwin-subsystem-linux-lepton"
    cat > "$out/bin/darwin-subsystem-linux-lepton-multiwindow" <<EOF
    #!${native.bashNonInteractive}/bin/bash
    export LEPTON_MULTI_WINDOWS=1
    exec "$out/bin/darwin-subsystem-linux-lepton" "\$@"
    EOF
    chmod +x "$out/bin/darwin-subsystem-linux-lepton-multiwindow"
  '';

  leptonMultiwindowLauncher = pkgs.runCommand "darwin-subsystem-linux-lepton-multiwindow" {
    meta.mainProgram = "darwin-subsystem-linux-lepton-multiwindow";
  } ''
    mkdir -p "$out/bin"
    ln -s ${leptonLauncher}/bin/darwin-subsystem-linux-lepton-multiwindow "$out/bin/darwin-subsystem-linux-lepton-multiwindow"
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
    leptonLauncher
    leptonMultiwindowLauncher;
}
