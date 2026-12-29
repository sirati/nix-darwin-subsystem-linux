# A complete ARM64 Darwin launcher closure, assembled and cross-built on Linux.
{ inputs, sessionPackage ? null }:
let
  runtimeInputs = import ./runtime-inputs.nix;
  t = import ./cross-toolchain.nix { inherit inputs; };
  pkgs = t.pkgs;
  nativeSource = inputs.nativeNixpkgs or inputs.nixpkgs;
  native = import nativeSource { system = "aarch64-darwin"; config.allowUnfree = true; };
  # Audited runtime package set for aarch64-darwin (ships prismlauncher 11.1.1
  # matching guestApps aarch64-linux 11.1.1, plus jdk21 & jdk25).
  nativeRuntime = import inputs.nixpkgs { system = "aarch64-darwin"; config.allowUnfree = true; };
  guest = import inputs.nixpkgs {
    localSystem = "x86_64-linux";
    crossSystem = "aarch64-linux";
    crossOverlays = [ (_final: prev: {
      # GCC16's target libgomp trips format-truncation under its own -Werror.
      # Keep the target compiler source unchanged and make warnings nonfatal.
      gcc16 = prev.gcc16.override {
        cc = prev.gcc16.cc.overrideAttrs (old: {
          configureFlags = (old.configureFlags or []) ++ [ "--disable-werror" ];
        });
      };
    }) ];
    config.allowUnfree = true;
  };
  # Use the same target libc source/version for stock apps and custom libraries.
  # Both stock ARM64 Firefox and glibc are available from the binary cache.
  guestApps = import inputs.nixpkgs { system = "aarch64-linux"; config.allowUnfree = true; };
  lib = pkgs.lib;
  project = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [ ../../Cargo.toml ../../Cargo.lock ../../crates ../../vendor ../../include ../../locales ../../hypercage/crates/hypercage-fuse ];
  };
  rustEnv = {
    SDKROOT = "${t.sdk}";
    MACOSX_DEPLOYMENT_TARGET = "14.0";
    CC_aarch64_apple_darwin = "${t.compiler}/bin/aarch64-apple-darwin-cc";
    CARGO_TARGET_AARCH64_APPLE_DARWIN_LINKER = "${t.compiler}/bin/aarch64-apple-darwin-cc";
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER = "${pkgs.stdenv.cc}/bin/cc";
    VK_XML = "${pkgs.vulkan-headers}/share/vulkan/registry/vk.xml";
    PKG_CONFIG_ALLOW_CROSS = "1";
    PKG_CONFIG_PATH = "${native.libxkbcommon.dev}/lib/pkgconfig";
    CARGO_TARGET_AARCH64_APPLE_DARWIN_RUSTFLAGS = "-L native=${native.libxkbcommon}/lib";
  };
  backend = t.rustPlatform.buildRustPackage {
    pname = "darwin-subsystem-linux-backend"; version = "0.1.0";
    src = project; cargoLock.lockFile = ../../Cargo.lock;
    cargoBuildFlags = [ "-p" "wc-hyperlinux" "--lib" "--bin" "wc-hl-shared-peer" ];
    env = rustEnv; doCheck = false; dontStrip = true;
    installPhase = ''
      mkdir -p "$out/lib" "$out/bin"
      cp target/aarch64-apple-darwin/release/libwc_hyperlinux.a "$out/lib/"
      cp target/aarch64-apple-darwin/release/wc-hl-shared-peer "$out/bin/"
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/bin/wc-hl-shared-peer"
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/wc-hl-shared-peer"
    '';
  };
  hostTools = t.rustPlatform.buildRustPackage {
    pname = "darwin-subsystem-linux-native"; version = "0.1.0";
    src = project; cargoLock.lockFile = ../../Cargo.lock;
    cargoBuildFlags = [ "-p" "sv-guest" "--bin" "sv-guest" ];
    nativeBuildInputs = [ pkgs.pkg-config ];
    env = rustEnv; doCheck = false; dontStrip = true;
    postFixup = ''
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/bin/sv-guest"
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/sv-guest"
    '';
  };
  # Bounded headless GPU fixtures: the same compositor/GPU binary, a private
  # broker instance and a windowless face that reads back presented frames.
  gpuFixtureTools = t.rustPlatform.buildRustPackage {
    pname = "darwin-subsystem-linux-gpu-fixture"; version = "0.1.0";
    src = project; cargoLock.lockFile = ../../Cargo.lock;
    cargoBuildFlags = [ "-p" "sv-guest" "--bin" "sv-guest" "-p" "wc-broker" "--bin" "wc-broker"
      "-p" "wc-compositor" "--example" "hl-headless-face" ];
    nativeBuildInputs = [ pkgs.pkg-config ];
    env = rustEnv; doCheck = false; dontStrip = true;
    installPhase = ''
      mkdir -p "$out/bin"
      release=target/aarch64-apple-darwin/release
      cp $release/sv-guest $release/wc-broker $release/examples/hl-headless-face "$out/bin/"
      for program in "$out"/bin/*; do
        ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$program"
        ${pkgs.rcodesign}/bin/rcodesign sign "$program"
      done
    '';
  };
  # Shipped native KosmicKrisp (driver/kosmickrisp) with MTLTexture + LINEAR
  # input-attachment + sRGB view + NV12 import support, built from its own
  # pinned inputs. Separate from the unmodified Linux Mesa Zink/VA package.
  kosmickrisp = let
    lock = builtins.fromJSON (builtins.readFile ../../driver/kosmickrisp/flake.lock);
    pinned = name: builtins.fetchTree lock.nodes.${lock.nodes.root.inputs.${name}}.locked;
  in (import ../../driver/kosmickrisp/default.nix {
    inputs = { nixpkgs = pinned "nixpkgs"; rust-overlay = pinned "rust-overlay"; };
  }).kosmickrisp;
  hl = t.stdenv.mkDerivation {
    pname = "darwin-subsystem-linux-runtime"; version = "0.3.0-rc2";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.gnumake pkgs.python3 pkgs.rcodesign ];
    dontConfigure = true; dontStrip = true; dontPatchELF = true; dontPatchShebangs = true;
    postPatch = lib.concatMapStringsSep "\n"
      (source: "cp ${source} src/${builtins.baseNameOf source}") runtimeInputs.sources;
    buildPhase = ''
      runHook preBuild
      mkdir -p _build
      for unit in shim vdso_guest; do
        ${t.compiler}/bin/aarch64-apple-darwin-cc -c src/$unit.S -o _build/$unit.o
        symbol=shim_bin header=shim_blob.h
        if [ "$unit" = vdso_guest ]; then symbol=vdso_guest_bin; header=vdso_guest_bin.h; fi
        ${pkgs.python3}/bin/python3 ${../../scripts/macho-text-blob.py} \
          _build/$unit.o _build/$unit.bin _build/$header "$symbol"
      done
      mkdir -p "$NIX_BUILD_TOP/sign-tools"
      cp ${../../scripts/codesign-hyperlinux.sh} "$NIX_BUILD_TOP/sign-tools/codesign"
      substituteInPlace "$NIX_BUILD_TOP/sign-tools/codesign" \
        --replace-fail '#!/usr/bin/env bash' '#!${pkgs.runtimeShell}'
      chmod +x "$NIX_BUILD_TOP/sign-tools/codesign"
      ln -s ${t.compiler}/bin/aarch64-apple-darwin-cc "$NIX_BUILD_TOP/sign-tools/clang"
      export HL_RCODESIGN=${pkgs.rcodesign}/bin/rcodesign
      export PATH="$NIX_BUILD_TOP/sign-tools:$PATH"
      make hl WC_HYPERLINUX_LIB=${backend}/lib/libwc_hyperlinux.a
      runHook postBuild
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      cp _build/hl "$out/bin/hl"
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/bin/hl"
      ${pkgs.rcodesign}/bin/rcodesign sign --entitlements-xml-file entitlements.plist "$out/bin/hl"
    '';
  };
  macosPipewire = import ../macos-pipewire.nix {
    pkgs = native;
    buildPkgs = pkgs;
    sdk = t.sdk;
  };
  baseSession = if sessionPackage != null then { package = sessionPackage; } else
    import ../macos-session-package.nix {
      pkgs = native; buildPkgs = pkgs; rustToolchain = t.rust; sdk = t.sdk;
      trayProgram = "${hostTools}/bin/sv-guest";
    };
  sessionPackageWithPipewire = pkgs.runCommand "wc-macos-session-services-0.1.0-pw" { } ''
    mkdir -p "$out/bin" "$out/libexec" "$out/share"
    ln -s ${baseSession.package}/libexec/waycompose "$out/libexec/waycompose"
    ln -s ${baseSession.package}/share/xdg-desktop-portal "$out/share/xdg-desktop-portal"
    sed \
      -e "s|^export WC_SESSION_PROGRAM=.*|export WC_PIPEWIRE_BIN=\"\''${WC_PIPEWIRE_BIN:-${macosPipewire}/bin/pipewire}\"\nexport WC_SESSION_PROGRAM=$out/bin/wc-macos-session-services|" \
      ${baseSession.package}/bin/wc-macos-session-services \
      > "$out/bin/wc-macos-session-services"
    chmod +x "$out/bin/wc-macos-session-services"
  '';
  session = baseSession // {
    package = sessionPackageWithPipewire;
    pipewire = macosPipewire;
  };
  compositor = import ./compositor.nix {
    inherit pkgs;
    nativeBash = native.bashNonInteractive;
    nativeHostTools = hostTools;
    nativeBrokerTools = gpuFixtureTools;
    nativeDriverManifest = "${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json";
    nativeVulkanLoader = "${native.vulkan-loader}/lib/libvulkan.1.dylib";
  };
  # Font files and fontconfig XML are architecture independent.
  # Explicit generic aliases and default sans-serif fallback are required
  # because the rooted Hyper Linux sysroot has no /etc/fonts/conf.d rules;
  # without them fontconfig falls back alphabetically to DejaVu Serif / Math.
  guestFontsConf = pkgs.writeText "fonts.conf" ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE fontconfig SYSTEM "urn:fontconfig:fonts.dtd">
    <fontconfig>
      <description>Hyper Linux guest fontconfig</description>

      <dir>${pkgs.dejavu_fonts}/share/fonts</dir>
      <dir>${guestApps.noto-fonts-cjk-sans}/share/fonts</dir>
      <dir prefix="xdg">fonts</dir>

      <cachedir prefix="xdg">fontconfig</cachedir>
      <cachedir>/tmp/fontconfig-cache</cachedir>

      <match target="pattern">
        <test qual="any" name="family"><string>mono</string></test>
        <edit name="family" mode="assign" binding="same"><string>monospace</string></edit>
      </match>
      <match target="pattern">
        <test qual="any" name="family"><string>sans serif</string></test>
        <edit name="family" mode="assign" binding="same"><string>sans-serif</string></edit>
      </match>
      <match target="pattern">
        <test qual="any" name="family"><string>sans</string></test>
        <edit name="family" mode="assign" binding="same"><string>sans-serif</string></edit>
      </match>
      <match target="pattern">
        <test qual="any" name="family"><string>system ui</string></test>
        <edit name="family" mode="assign" binding="same"><string>system-ui</string></edit>
      </match>

      <!-- Common web and desktop UI font aliases (before generic expansion) -->
      <alias>
        <family>Helvetica</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Arial</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Inter</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Cantarell</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Ubuntu</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Noto Sans</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Liberation Sans</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Segoe UI</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>-apple-system</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>BlinkMacSystemFont</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>SF Pro</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>SF Pro Text</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>SF Pro Display</family>
        <default><family>sans-serif</family></default>
      </alias>
      <alias>
        <family>Times</family>
        <default><family>serif</family></default>
      </alias>
      <alias>
        <family>Times New Roman</family>
        <default><family>serif</family></default>
      </alias>
      <alias>
        <family>Georgia</family>
        <default><family>serif</family></default>
      </alias>
      <alias>
        <family>Noto Serif</family>
        <default><family>serif</family></default>
      </alias>
      <alias>
        <family>Liberation Serif</family>
        <default><family>serif</family></default>
      </alias>
      <alias>
        <family>Courier</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>Courier New</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>Consolas</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>Menlo</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>Monaco</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>SF Mono</family>
        <default><family>monospace</family></default>
      </alias>
      <alias>
        <family>Liberation Mono</family>
        <default><family>monospace</family></default>
      </alias>

      <!-- Default generic fallback: prefer sans-serif before serif -->
      <match target="pattern">
        <test qual="all" name="family" compare="not_eq"><string>sans-serif</string></test>
        <test qual="all" name="family" compare="not_eq"><string>serif</string></test>
        <test qual="all" name="family" compare="not_eq"><string>monospace</string></test>
        <test qual="all" name="family" compare="not_eq"><string>system-ui</string></test>
        <test qual="all" name="family" compare="not_eq"><string>ui-sans-serif</string></test>
        <test qual="all" name="family" compare="not_eq"><string>ui-serif</string></test>
        <test qual="all" name="family" compare="not_eq"><string>ui-monospace</string></test>
        <test qual="all" name="family" compare="not_eq"><string>DejaVu Sans</string></test>
        <test qual="all" name="family" compare="not_eq"><string>DejaVu Serif</string></test>
        <test qual="all" name="family" compare="not_eq"><string>DejaVu Sans Mono</string></test>
        <edit name="family" mode="append_last"><string>sans-serif</string></edit>
      </match>

      <!-- Generic family preferences (expanded after alias/fallback assignment) -->
      <alias>
        <family>sans-serif</family>
        <prefer>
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
          <family>DejaVu Sans</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>ui-sans-serif</family>
        <prefer>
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
          <family>DejaVu Serif</family>
          <family>Noto Sans CJK SC</family>
          <family>Noto Sans CJK JP</family>
          <family>Noto Sans CJK KR</family>
          <family>Noto Sans CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>ui-serif</family>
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
          <family>DejaVu Sans Mono</family>
          <family>Noto Sans Mono CJK SC</family>
          <family>Noto Sans Mono CJK JP</family>
          <family>Noto Sans Mono CJK KR</family>
          <family>Noto Sans Mono CJK TC</family>
        </prefer>
      </alias>
      <alias>
        <family>ui-monospace</family>
        <prefer>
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
  guestIcd = guest.callPackage ./icd.nix { };
  androidVulkanHal = pkgs.callPackage ./icd.nix { androidIcd = true; };
  androidGrallocHal = pkgs.callPackage ./android-gralloc.nix { };
  guestMesa = guest.callPackage ./mesa-zink-va.nix { };
  mkApp = import ./mk-app.nix {
    inherit pkgs hl hlContainerTools hostTools compositor;
    fontsConf = guestFontsConf;
    guestPkgs = guestApps;
    inherit guestIcd guestMesa;
    nativeBash = native.bashNonInteractive;
    sessionServices = session.package;
  };
  firefox = mkApp { name = "darwin-subsystem-linux-firefox"; program = guestApps.firefox; };
  chromium = mkApp { name = "darwin-subsystem-linux-chromium"; program = guestApps.chromium; };
  # On Wayland Qt 6.11's generic Unix theme uses QDBusTrayIcon on the
  # session bus supplied by mkApp, including when the watcher starts late.
  copyq = mkApp {
    name = "darwin-subsystem-linux-copyq";
    program = guestApps.copyq;
  };
  # Pure-text Linux wrapper around guestApps.prismlauncher-unwrapped so the
  # aarch64-linux closure builds locally on x86_64-linux without needing an
  # aarch64-linux builder for nixpkgs' preferLocalBuild symlinkJoin wrapper.
  prismLinuxProgram = pkgs.writeTextFile {
    name = "prismlauncher-11.1.1-hl-wrap";
    executable = true;
    destination = "/bin/prismlauncher";
    meta.mainProgram = "prismlauncher";
    text = ''
      #!${guestApps.bashNonInteractive}/bin/bash
      set -euo pipefail
      export QT_PLUGIN_PATH="${pkgs.lib.makeSearchPath "lib/qt-6/plugins" [
        guestApps.qt6.qtbase
        guestApps.qt6.qtimageformats
        guestApps.qt6.qtsvg
        guestApps.qt6.qtwayland
      ]}''${QT_PLUGIN_PATH:+:$QT_PLUGIN_PATH}"
      export LD_LIBRARY_PATH="/run/opengl-driver/lib:${pkgs.lib.makeLibraryPath [
        guestApps.stdenv.cc.cc.lib
        guestApps.openal
        guestApps.alsa-lib
        guestApps.libpulseaudio
        guestApps.pipewire
        guestApps.libglvnd
        guestApps.libx11
        guestApps.libxcursor
        guestApps.libxext
        guestApps.libxrandr
        guestApps.libxxf86vm
        guestApps.wayland
        guestApps.libdecor
        guestApps.libxkbcommon
        guestApps.vulkan-loader
        guestApps.libusb1
      ]}''${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
      export SSL_CERT_FILE="${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt"
      export NIX_SSL_CERT_FILE="${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt"
      export SSL_CERT_DIR="/etc/ssl/certs"
      export PRISM_SYSTEM_GLFW="${guestApps.glfw3-minecraft}/lib/libglfw.so"
      export PRISMLAUNCHER_JAVA_PATHS="${guestApps.jdk25}/bin/java:${guestApps.jdk21}/bin/java''${PRISMLAUNCHER_JAVA_PATHS:+:$PRISMLAUNCHER_JAVA_PATHS}"
      export PATH="${guestApps.jdk25}/bin:${guestApps.jdk21}/bin:${guestApps.xwayland}/bin''${PATH:+:$PATH}"
      exec ${guestApps.prismlauncher-unwrapped}/bin/prismlauncher "$@"
    '';
  };
  prismLinuxInner = mkApp {
    name = "darwin-subsystem-linux-prism-inner";
    program = prismLinuxProgram;
    guestPackages = [
      guestApps.prismlauncher-unwrapped
      guestApps.qt6.qtbase
      guestApps.qt6.qtimageformats
      guestApps.qt6.qtsvg
      guestApps.qt6.qtwayland
      guestApps.jdk21
      guestApps.jdk25
      guestApps.glfw3-minecraft
      guestApps.libdecor
      guestApps.xwayland
      guestApps.openal
      guestApps.alsa-lib
      guestApps.pipewire
      guestApps.vulkan-loader
      guestApps.libglvnd
      guestApps.libpulseaudio
      guestApps.libx11
      guestApps.libxcursor
      guestApps.libxext
      guestApps.libxrandr
      guestApps.libxxf86vm
      guestApps.wayland
      guestApps.libxkbcommon
      guestApps.libusb1
    ];
  };
  prismLinux = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-prism";
    executable = true;
    destination = "/bin/darwin-subsystem-linux-prism";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      shared_dir="$HOME/Library/Application Support/PrismShared"
      data_dir="$HOME/Library/Application Support/PrismLauncher-linux"
      mkdir -p "$shared_dir/instances" "$shared_dir/assets" "$shared_dir/libraries" "$data_dir"
      [[ -e "$data_dir/assets" || -L "$data_dir/assets" ]] || ln -s "$shared_dir/assets" "$data_dir/assets"
      [[ -e "$data_dir/libraries" || -L "$data_dir/libraries" ]] || ln -s "$shared_dir/libraries" "$data_dir/libraries"
      cfg="$data_dir/prismlauncher.cfg"
      if [[ ! -f "$cfg" ]]; then
        cat > "$cfg" <<EOF
      [General]
      InstanceDir=$shared_dir/instances
      AssetsDir=$shared_dir/assets
      LibrariesDir=$shared_dir/libraries
      JavaPath=${guestApps.jdk25}/bin/java
      JvmArgs=-DMC_DEBUG_ENABLED=true -DMC_DEBUG_PREFER_WAYLAND=true
      EOF
      fi
      export PRISM_JDK21="${guestApps.jdk21}"
      export PRISM_JDK25="${guestApps.jdk25}"
      export PRISM_SYSTEM_GLFW="${guestApps.glfw3-minecraft}/lib/libglfw.so"
      export PRISMLAUNCHER_JAVA_PATHS="${guestApps.jdk25}/bin/java:${guestApps.jdk21}/bin/java''${PRISMLAUNCHER_JAVA_PATHS:+:$PRISMLAUNCHER_JAVA_PATHS}"
      export PATH="$PATH:${guestApps.jdk25}/bin:${guestApps.jdk21}/bin"
      has_dir_arg=0
      for arg in "$@"; do
        case "$arg" in
          -d|--dir|--dir=*) has_dir_arg=1; break ;;
        esac
      done
      if [[ "$has_dir_arg" == "1" ]]; then
        exec ${prismLinuxInner.launcher}/bin/darwin-subsystem-linux-prism-inner "$@"
      fi
      exec ${prismLinuxInner.launcher}/bin/darwin-subsystem-linux-prism-inner --dir "$data_dir" "$@"
    '';
  };
  darwinPrism = pkgs.writeTextFile {
    name = "darwin-prism";
    executable = true;
    destination = "/bin/darwin-prism";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      shared_dir="$HOME/Library/Application Support/PrismShared"
      data_dir="$HOME/Library/Application Support/PrismLauncher-macos"
      mkdir -p "$shared_dir/instances" "$shared_dir/assets" "$shared_dir/libraries" "$data_dir"
      [[ -e "$data_dir/assets" || -L "$data_dir/assets" ]] || ln -s "$shared_dir/assets" "$data_dir/assets"
      [[ -e "$data_dir/libraries" || -L "$data_dir/libraries" ]] || ln -s "$shared_dir/libraries" "$data_dir/libraries"
      cfg="$data_dir/prismlauncher.cfg"
      if [[ ! -f "$cfg" ]]; then
        cat > "$cfg" <<EOF
      [General]
      InstanceDir=$shared_dir/instances
      AssetsDir=$shared_dir/assets
      LibrariesDir=$shared_dir/libraries
      JavaPath=${nativeRuntime.jdk25}/bin/java
      EOF
      fi
      export PRISM_JDK21="${nativeRuntime.jdk21}"
      export PRISM_JDK25="${nativeRuntime.jdk25}"
      export PRISMLAUNCHER_JAVA_PATHS="${nativeRuntime.jdk25}/bin/java:${nativeRuntime.jdk21}/bin/java''${PRISMLAUNCHER_JAVA_PATHS:+:$PRISMLAUNCHER_JAVA_PATHS}"
      export PATH="${nativeRuntime.jdk25}/bin:${nativeRuntime.jdk21}/bin:$PATH"
      export VK_DRIVER_FILES="''${VK_DRIVER_FILES:-${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json}"
      export VK_ICD_FILENAMES="''${VK_ICD_FILENAMES:-$VK_DRIVER_FILES}"
      export DYLD_FALLBACK_LIBRARY_PATH="${native.vulkan-loader}/lib:${kosmickrisp}/lib''${DYLD_FALLBACK_LIBRARY_PATH:+:$DYLD_FALLBACK_LIBRARY_PATH}"
      has_dir_arg=0
      for arg in "$@"; do
        case "$arg" in
          -d|--dir|--dir=*) has_dir_arg=1; break ;;
        esac
      done
      if [[ "$has_dir_arg" == "1" ]]; then
        exec ${nativeRuntime.prismlauncher-unwrapped}/Applications/PrismLauncher.app/Contents/MacOS/prismlauncher "$@"
      fi
      exec ${nativeRuntime.prismlauncher-unwrapped}/Applications/PrismLauncher.app/Contents/MacOS/prismlauncher --dir "$data_dir" "$@"
    '';
  };
  # The fixture uses only this sysroot; it starts its own compositor and hl.
  # Stock, unmodified third-party Wayland GPU clients from the same app set.
  stockVkmark = guestApps.vkmark;
  stockGlmark2 = guestApps.glmark2;
  stockLibvaUtils = guestApps.libva-utils;
  waylandGpuFixture = mkApp {
    name = "hl-wayland-gpu-fixture"; program = waylandGpuClients;
    guestPackages = [ stockVkmark stockGlmark2 stockLibvaUtils ];
    waylandSocket = "wayland-fx"; gpuSocket = "gpu"; timeout = 30;
  };
  waylandGpuFixtureRoot = waylandGpuFixture.root;
  waylandGpuFixtureRunner = waylandGpuFixture.runner;
  waylandGpuController = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-gpu-fixture"; executable = true;
    destination = "/bin/darwin-subsystem-linux-gpu-fixture";
    text = lib.replaceStrings
      [ "#!/bin/bash" "@HL@" "@TOOLS@" "@RUNNER@" "@CLIENTS@" "@KK@" "@LOADER@" "@GLMARK2@" "@VKMARK@" "@CHECK@" "Usage: hl-wayland-gpu-fixture" ]
      [ "#!${native.bashNonInteractive}/bin/bash" "${hl}" "${gpuFixtureTools}" "${waylandGpuFixtureRunner}"
        "${waylandGpuClients}" "${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        "${native.vulkan-loader}/lib/libvulkan.1.dylib" "${stockGlmark2}" "${stockVkmark}"
        "${../../scripts/hl-wayland-gpu-check.sh}" "Usage: darwin-subsystem-linux-gpu-fixture" ]
      (builtins.readFile ./wayland-gpu-fixture.sh);
  };
  probeClient = guest.callPackage ./client-probe.nix { };
  renderClient = guest.callPackage ./client-probe.nix {
    programName = "hl-render-client"; source = ./render-client.c;
  };
  nativeFaultClients = t.stdenv.mkDerivation {
    pname = "hl-native-fault-clients"; version = "0.1.0";
    dontUnpack = true; dontStrip = true;
    nativeBuildInputs = [ pkgs.rcodesign ];
    buildPhase = ''
      ${t.compiler}/bin/aarch64-apple-darwin-cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I${./.} \
        ${./copy-fault-check.c} ${./hl_copy.c} -o hl-copy-fault-check
      ${t.compiler}/bin/aarch64-apple-darwin-cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I${./.} \
        ${./atomic-fault-check.c} ${./hl_atomic.c} -o hl-atomic-fault-check
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      for program in hl-copy-fault-check hl-atomic-fault-check; do
        cp "$program" "$out/bin/$program"
        ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/$program"
      done
    '';
  };
  # Stage-2 admission guard (hl_hvmap.c). The classifier table runs here on
  # Linux; the Darwin dry run links no Hypervisor.framework and needs no
  # entitlement, so it cannot reach HVF.
  hvmapClassifyCheck = pkgs.runCommandCC "hl-hvmap-classify-check" { } ''
    cc -std=c11 -O2 -Wall -Wextra -Wpedantic -Werror -I${./.} \
      ${./hvmap-classify-check.c} ${./hl_hvmap.c} -o check
    ./check > "$out"
    cat "$out"
  '';
  forkSafetyCheck = pkgs.stdenv.mkDerivation {
    pname = "hl-safe-fork-portable-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path
      s = Path('src/thread.c').read_text()
      start = s.index('static _Atomic int quiesce_requested;')
      end = s.index('void thread_free_sp_el1', start)
      register_start = s.index('void thread_register_main(')
      register_end = s.index('thread_entry_t *thread_alloc(', register_start)
      alloc_start = s.index('uint64_t thread_alloc_sp_el1(')
      alloc_end = s.index('void thread_for_each_locked(', alloc_start)
      Path('fork-quiesce.inc').write_text(s[start:end] + s[register_start:register_end] + s[alloc_start:alloc_end])
      s = Path('src/guest.c').read_text()
      enum_start = s.index('int guest_get_used_regions(')
      enum_end = s.index('/* ---------- Semantic region tracking', enum_start)
      snap_start = s.index('int guest_fork_snapshot(')
      snap_end = s.index('int guest_init_from_shm(', snap_start)
      Path('fork-state.inc').write_text(s[enum_start:enum_end] + s[snap_start:snap_end])
      s = Path('src/syscall_shm.c').read_text()
      a = s.index('typedef struct {\n    int used;')
      b = s.index('} hl_shm_seg_t;', a) + len('} hl_shm_seg_t;')
      h = Path('src/syscall_shm.h').read_text()
      c = h.index('typedef struct {')
      d = h.index('} hl_shm_fork_rec_t;', c) + len('} hl_shm_fork_rec_t;')
      Path('sysv-types.inc').write_text(s[a:b] + '\n' + h[c:d])
      a = s.index('int\nhl_shm_fork_import(')
      Path('sysv-import.inc').write_text(s[a:])
      h = Path('src/syscall_proc.h').read_text()
      a = h.index('typedef struct {')
      b = h.index('} proc_entry_t;', a) + len('} proc_entry_t;')
      sh = Path('src/syscall_signal.h').read_text()
      c = sh.index('typedef struct {\n    int32_t si_signo;')
      d = sh.index('} linux_siginfo_t;', c) + len('} linux_siginfo_t;')
      Path('notify-types.inc').write_text(h[a:b] + '\n' + sh[c:d])
      s = Path('src/syscall_signal.c').read_text()
      a = s.index('void signal_queue(int signum)')
      b = s.index('void signal_set_fault_info', a)
      c = s.index('void signal_consume(int signum)')
      d = s.index('/* Signals this thread', c)
      Path('notify-signals.inc').write_text(s[a:b] + s[c:d])
      s = Path('src/syscall_proc.c').read_text()
      a = s.index('static int proc_collect_status_unlocked')
      b = s.index('/* VFORK waits', a)
      Path('notify-observer.inc').write_text(s[a:b])
      a = s.index('int proc_register_child_status(')
      b = s.index('int proc_signal_child(', a)
      Path('notify-register.inc').write_text(s[a:b])
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -I${./.} \
        ${./fork-copy-check.c} ${./hl_fork_copy.c} -o fork-copy-check
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. \
        ${./fork-quiesce-check.c} -o fork-quiesce-check
      cc -std=c11 -O2 -Wall -Wextra -Werror -I. -I${./.} \
        ${./fork-state-check.c} ${./hl_fork_copy.c} -o fork-state-check
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. \
        ${./fork-quiesce-io-check.c} -o fork-quiesce-io-check
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. \
        ${./fork-sysv-import-check.c} -o fork-sysv-import-check
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread \
        ${./fork-snapshot-client.c} -o fork-snapshot-client
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. \
        ${./child-notify-check.c} -o child-notify-check
      checkDir="$PWD"
      mkdir -p "$TMPDIR/isolated"
      cd "$TMPDIR/isolated"
      export HOME="$PWD" XDG_CONFIG_HOME="$PWD/config" XDG_DATA_HOME="$PWD/data" XDG_STATE_HOME="$PWD/state"
      "$checkDir/fork-copy-check" > "$TMPDIR/copy-result"
      "$checkDir/fork-quiesce-check" > "$TMPDIR/quiesce-result"
      "$checkDir/fork-state-check" > "$TMPDIR/state-result"
      "$checkDir/fork-snapshot-client" > "$TMPDIR/client-result"
      "$checkDir/fork-quiesce-io-check" > "$TMPDIR/io-result"
      "$checkDir/fork-sysv-import-check" > "$TMPDIR/sysv-result"
      "$checkDir/child-notify-check" > "$TMPDIR/notify-result"
    '';
    installPhase = ''
      cat "$TMPDIR/copy-result" "$TMPDIR/quiesce-result" "$TMPDIR/state-result" "$TMPDIR/client-result" "$TMPDIR/io-result" "$TMPDIR/sysv-result" "$TMPDIR/notify-result" > "$out"
      cat "$out"
    '';
  };
  chromium36bitIpaCheck = pkgs.stdenv.mkDerivation {
    pname = "hl-chromium-36bit-ipa-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path
      s = Path('src/guest.c').read_text()
      a = s.index('/* ---------- Sparse high-VA VMA tracking ---------- */')
      b = s.index('/* ---------- End sparse high-VA VMA tracking ---------- */', a)
      c = s.index('int guest_map_high_va_commit(')
      d = s.index('/* A high-VA unmap must preserve any private nonidentity backing. */', c)
      Path('chromium-sparse-va.inc').write_text(s[a:b] + '\n' + s[c:d])
      sh = Path('src/syscall_signal.h').read_text()
      e = sh.index('typedef struct {\n    int32_t si_signo;')
      f = sh.index('} linux_siginfo_t;', e) + len('} linux_siginfo_t;')
      Path('chromium-seccomp-siginfo.inc').write_text(sh[e:f] + '\n')
      fs = Path('src/syscall_fs.c').read_text()
      g0 = fs.index('static int join_emulated_path(')
      g1 = fs.index('static int emulated_dirfd(', g0)
      p0 = fs.index('static int proc_listing_kind(const char *path) {')
      p1 = fs.index('static void collect_tid(', p0)
      Path('chromium-proc-at.inc').write_text(fs[g0:g1] + '\n' + fs[p0:p1])
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./chromium-36bit-ipa-check.c} -o chromium-36bit-ipa-check
      ./chromium-36bit-ipa-check > "$TMPDIR/chromium-result"
    '';
    installPhase = ''
      cp "$TMPDIR/chromium-result" "$out"
      cat "$out"
    '';
  };
  mremapDontunmapCheck = pkgs.stdenv.mkDerivation {
    pname = "hl-mremap-dontunmap-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path
      g = Path('src/guest.c').read_text()
      r0 = g.index('static int regions_mergeable(')
      r1 = g.index('void guest_region_clear(', r0)
      s0 = g.index('/* ---------- Sparse high-VA VMA tracking ---------- */')
      s1 = g.index('/* ---------- End sparse high-VA VMA tracking ---------- */', s0)
      e0 = g.index('int guest_extend_page_tables(')
      e1 = g.index('static void shared_tlbi(', e0)
      i0 = g.index('int guest_split_block(')
      i1 = g.index('/* ---------- Kernel VA (TTBR1) page table helpers ---------- */', i0)
      u0 = g.index('int guest_update_perms(')
      u1 = g.index('int guest_bind_high_va_l3_slots(', u0)
      c0 = g.index('int guest_map_high_va_commit(')
      c1 = g.index('/* A high-VA unmap must preserve any private nonidentity backing. */', c0)
      Path('mremap-guest.inc').write_text(
          g[r0:r1] + '\n' + g[s0:s1] + '\n' + g[e0:e1] + '\n' +
          g[i0:i1] + '\n' + g[u0:u1] + '\n' + g[c0:c1]
      )
      sc = Path('src/syscall.c').read_text()
      m0 = sc.index('#define LINUX_MREMAP_MAYMOVE')
      m1 = sc.index('/* Linux SYS_syslog (klogctl) emulation', m0)
      Path('mremap-syscall.inc').write_text(sc[m0:m1])
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./mremap-dontunmap-check.c} -o mremap-dontunmap-check
      ./mremap-dontunmap-check > "$TMPDIR/mremap-result"
    '';
    installPhase = ''
      cp "$TMPDIR/mremap-result" "$out"
      cat "$out"
    '';
  };
  fuseOpenat2Check = pkgs.stdenv.mkDerivation {
    pname = "hl-fuse-openat2-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path
      fs = Path('src/syscall_fs.c').read_text()
      o0 = fs.index('/* Linux SYS_openat2 (437):')
      o1 = fs.index('/* A guest slot can refer to unrelated special files', o0)
      Path('wave93-openat2.inc').write_text(fs[o0:o1])

      fu = Path('src/hl_fuse_uring.c').read_text()
      f0 = fu.index('static int fuse_normalize_abs_path(')
      f1 = fu.index('static void hl_fuse_invalidate_mount_cache(', f0)
      Path('wave93-fuse-prefix.inc').write_text(fu[f0:f1])

      # Structural assertions for Wave 93 FUSE hooks across patched C sources.
      assert 'dup2(cloned_rx, host_fd)' in fu
      assert 'FUSE_RPC_VFS_GETXATTR' in fu
      assert 'FUSE_RPC_VFS_LISTXATTR' in fu
      assert 'int hl_fuse_export_exec_fd(' in fu
      assert 'hl_fuse_has_exact_mount(abs_target)' in fu
      ex = Path('src/syscall_exec.c').read_text()
      assert 'exec_try_open_fuse(guest_path, 1' in ex
      assert 'exec_try_open_fuse(interp_start, 1' in ex
      assert 'exec_try_open_fuse(elf_info.interp_path, 0' in ex
      vfs = Path('src/vfs.c').read_text()
      assert 'size_t hl_vfs_best_mount_prefix_len(' in vfs
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./fuse-openat2-check.c} -o fuse-openat2-check
      ./fuse-openat2-check > "$TMPDIR/fuse-openat2-result"
    '';
    installPhase = ''
      cp "$TMPDIR/fuse-openat2-result" "$out"
      cat "$out"
    '';
  };
  fuseGuestPathsCheck = pkgs.stdenv.mkDerivation {
    pname = "hl-fuse-guest-paths-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    postPatch = lib.concatMapStringsSep "\n"
      (source: "cp ${source} src/${builtins.baseNameOf source}") runtimeInputs.sources;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path
      fu = Path('src/hl_fuse_uring.c').read_text()
      f0 = fu.index('static int fuse_normalize_abs_path(')
      f1 = fu.index('static void hl_fuse_invalidate_mount_cache(', f0)
      Path('w932-fuse-prefix.inc').write_text(fu[f0:f1])

      g0 = fu.index('int hl_fuse_canonicalize_guest_path(')
      g1 = fu.index('\nint hl_fuse_stat(', g0)
      Path('w932-fuse-guest-paths.inc').write_text(fu[g0:g1])

      sc = Path('src/syscall.c').read_text()
      m0 = sc.index('static const char *mmap_resolve_region_name(')
      m1 = sc.index('/* Helper: map a host fd via hl_wc_mmap()', m0)
      Path('w932-mmap-name.inc').write_text(sc[m0:m1])

      pe = Path('src/proc_emulation.c').read_text()
      a0 = pe.index('const char *proc_alias_own_pid(')
      a1 = pe.index('/* Linux hides the kernel wait channel', a0)
      Path('w932-proc-alias.inc').write_text(pe[a0:a1])

      e0 = pe.index('int proc_open_exe(void) {')
      e1 = pe.index('/* procfd opens must not turn protocol sockets', e0)
      Path('w932-proc-open-exe.inc').write_text(pe[e0:e1])

      # Structural assertions across all Wave 93.2 patched C sources.
      assert 'of->guest_path_hint = strdup(resolved);' in fu
      assert 'fuse_is_virtual_proc_or_sys(' in fu
      assert 'int hl_fuse_reopen_host_ro_fd(int host_fd)' in fu
      assert 'hl_fuse_reopen_host_ro_fd(host_fd)' in fu
      assert 'if (atomic_load(&of->status_flags) & LINUX_O_PATH) return -LINUX_EBADF;' in fu
      assert 'hl_fuse_fd_guest_path(guest_fd, gpath, sizeof(gpath), 1)' in fu
      assert 'hl_fuse_fd_guest_path((int)n, fdpath, sizeof(fdpath), 1)' in pe
      assert '!(exe[0] == \'/\' && hl_fuse_path_is_mounted(exe))' in pe
      assert 'hl_fuse_reopen_host_ro_fd(exe_fd)' in pe
      fs = Path('src/syscall_fs.c').read_text()
      assert 'hl_fuse_fd_readlink_empty(dirfd, linkbuf, sizeof(linkbuf))' in fs
      assert 'if (!confined && proc_is_self_exe(eff))' in fs
      assert 'hl_fuse_openat(LINUX_AT_FDCWD, exe_path, exe_flags, 0)' in fs
      ex = Path('src/syscall_exec.c').read_text()
      assert 'hl_fuse_canonicalize_guest_path(guest_path, path_out, path_cap, 1)' in ex
      assert 'hl_fuse_fd_guest_path(gfd, path, sizeof(path), 1)' in ex
      sh = Path('src/hl_shared.c').read_text()
      assert 'fdref.kind != FD_REGULAR && fdref.kind != FD_FUSE_FILE' in sh
      assert 'fdref.of->guest_path_hint' in sh
      fk = Path('src/fork_ipc.c').read_text()
      assert 'hl_fuse_fd_fork_export(' in fk
      assert 'hl_fuse_fd_fork_restore(' in fk
      vfs = Path('src/vfs.c').read_text()
      assert 'hl_fuse_resolve_dirfd(guest_fd, ".", ct_dir, sizeof(ct_dir))' in vfs
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./fuse-guest-paths-check.c} -o fuse-guest-paths-check
      ./fuse-guest-paths-check > "$TMPDIR/fuse-guest-paths-result"
    '';
    installPhase = ''
      cp "$TMPDIR/fuse-guest-paths-result" "$out"
      cat "$out"
    '';
  };
  dwslFixesCheck = pkgs.stdenv.mkDerivation {
    pname = "hl-dwsl-fixes-check"; version = "0.1.0";
    src = import ./source.nix;
    patches = runtimeInputs.patches;
    nativeBuildInputs = [ pkgs.python3 ];
    dontConfigure = true;
    postPatch = lib.concatMapStringsSep "\n"
      (source: "cp ${source} src/${builtins.baseNameOf source}") runtimeInputs.sources;
    buildPhase = ''
      python3 - <<'PYCODE'
      from pathlib import Path

      io = Path('src/syscall_io.c').read_text()
      c1_0 = io.index('/* ---------- Linux dma_buf & sync_file ioctls ---------- */')
      c1_1 = io.index('/* ---------- End dma_buf & sync_file ioctls ---------- */', c1_0)
      Path('dwsl-c1-dmabuf-sync.inc').write_text(io[c1_0:c1_1])
      assert 'case LINUX_DMA_BUF_IOCTL_IMPORT_SYNC_FILE:' in io
      assert 'case LINUX_DMA_BUF_IOCTL_EXPORT_SYNC_FILE:' in io
      assert 'case LINUX_SYNC_IOC_FILE_INFO:' in io
      assert 'case LINUX_SYNC_IOC_MERGE:' in io
      assert 'return -LINUX_EIO;' in io

      pe = Path('src/proc_emulation.c').read_text()
      c4_0 = pe.index('/* ---------- /proc/<pid>/oom_score_adj emulation (standalone mode) ---------- */')
      c4_1 = pe.index('int proc_sys_dir(const char *path) {', c4_0)
      Path('dwsl-c4-oom.inc').write_text(pe[c4_0:c4_1])
      assert 'hl_ns_pid_exists(pid)' in pe
      assert 'hl_container_resolve_pid((int32_t)pid) > 0' in pe
      assert 'kill((pid_t)pid, 0)' not in pe[c4_0:c4_1]

      fs = Path('src/syscall_fs.c').read_text()
      assert 'if (!proc_rel && proc_is_oom_score_adj(eff))' in fs
      assert 'hl_stdio_release_host_fd(snap.host_fd);' in fs

      ns = Path('src/hl_ns.c').read_text()
      assert 'int hl_ns_pid_exists(int64_t pid)' in ns
      assert 'pid_ns_is_ancestor_locked(self, p->slot[NS_PID])' in ns
      assert 'void hl_ns_republish_pid(int64_t pid)' in ns
      assert 'void hl_ns_save_mnt_vfs(void)' in ns
      assert 'hl_ns_load_mnt_vfs(loaded_mnt_id)' in ns
      assert 'net_ref_mut_for_tid_locked(' in ns
      assert 'net_slot_for_tid_locked(tid)' in ns
      ns0 = ns.index('static int task_slots(int64_t pid, int *slots) {')
      ns1 = ns.index('static const char *ns_path(', ns0)
      Path('dwsl-c4-ns.inc').write_text(ns[ns0:ns1])
      np0 = ns.index('static const char *ns_path(')
      np1 = ns.index('static ns_bind_t *binding(', np0)
      Path('dwsl-d2-ns-path.inc').write_text(ns[np0:np1])

      thr = Path('src/thread.c').read_text()
      assert 'hl_ns_thread_inherit(current_thread->guest_tid, tid);' in thr
      assert 'hl_ns_thread_exit(deact_tid);' in thr

      fdo = Path('src/fd_object.c').read_text()
      d2_0 = fdo.index('void hl_stdio_release_host_fd(int host_fd) {')
      d2_1 = fdo.index('void hl_descriptor_release(', d2_0)
      Path('dwsl-d2-stdio.inc').write_text(fdo[d2_0:d2_1])

      fk = Path('src/fork_ipc.c').read_text()
      assert 'posix_spawn_file_actions_addopen(&file_actions, s, "/dev/null"' in fk
      assert 'if (!inherited_stdio[s])' in fk

      vfs = Path('src/vfs.c').read_text()
      v0 = vfs.index('static void strip_trailing_slash(')
      v1 = vfs.index('/* Accept "HOST:GUEST"', v0)
      v2 = vfs.index('static int vfs_virtual_mount_staged(', v1)
      v3 = vfs.index('/* The initial root has implicit devices', v2)
      v4 = vfs.index('static const hl_mount_t vfs_synthetic_dir_mount', v3)
      v5 = vfs.index('/* True when the canonicalized host_dir lies inside mount_root.', v4)
      v6 = vfs.index('/* True when guest_abs is "/" or a proper ancestor', v5)
      v7 = vfs.index('/* Map a guest directory fd to its guest absolute path.', v6)
      v8 = vfs.index('/* True when guest_abs traverses through a known emulated', v7)
      v9 = vfs.index('static int vfs_resolve_sysroot_walk(', v8)
      Path('dwsl-d3-vfs.inc').write_text(
          vfs[v0:v1] + '\n' + vfs[v2:v3] + '\n' + vfs[v4:v5] + '\n' + vfs[v6:v7] + '\n' + vfs[v8:v9]
      )
      assert 'int hl_vfs_bind_submounts(' in vfs
      assert 'static int vfs_virtual_mount_staged(' in vfs
      assert 'hl_ns_save_mnt_vfs();' in vfs

      ct = Path('src/hl_container.c').read_text()
      assert 'int proc_target = rooted ? parse_proc_self_fd_path(dst) : -1;' in ct
      assert 'int proc_src = (rooted && src[0] != \'\\0\') ? parse_proc_self_fd_path(src) : -1;' in ct
      assert 'hl_vfs_bind_submounts(rsrc.guest_abs, dst_key, ro_flag)' in ct
      assert 'hl_ns_republish_pid((int64_t)vpid);' in ct
      assert 'hl_pts_slave_ops()' in ct
      assert 'hl_pts_slave_acquire((unsigned)pnum);' in ct

      sfd = Path('src/syscall_fd.c').read_text()
      d6_0 = sfd.index('/* ================================================================\n * signalfd emulation')
      Path('dwsl-d6-signalfd.inc').write_text(sfd[d6_0:])

      dev = Path('src/device.c').read_text()
      assert 'proc_child_exit_seq()' in dev
      assert 'int hl_ptmx_has_readable_data(int host_fd)' in dev
      assert 'int hl_ptmx_has_local_slave(int master_host_fd)' in dev
      assert 'int hl_ptmx_should_mask_hup(int master_host_fd)' in dev
      assert 'int hl_pts_of_should_mask_hup(const hl_open_file_t *of, int host_fd)' in dev
      dv0 = dev.index('static _Atomic uint32_t g_pts_local_open[HL_PTMX_TRACK_MAX];')
      dv1 = dev.index('static int ptmx_host_pty_num(int host_fd) {', dv0)
      Path('dwsl-d6-pty-slave.inc').write_text(dev[dv0:dv1])
      dr0 = dev.index('int hl_ptmx_has_readable_data(int host_fd) {')
      dr1 = dev.index('int hl_ptmx_has_local_slave(int master_host_fd) {', dr0)
      Path('dwsl-d6-pty-readable.inc').write_text(dev[dr0:dr1])
      pr = Path('src/syscall_proc.c').read_text()
      assert 'uint64_t proc_child_exit_seq(void)' in pr
      pl = Path('src/syscall_poll.c').read_text()
      assert 'hl_fd_is_ptmx(guest_fds[i].fd)' in pl
      assert 'hl_ptmx_should_mask_hup(' in pl
      assert 'hl_pts_of_should_mask_hup(' in pl
      assert 'hl_pts_of_has_local_master(' in pl
      assert 'ptmx_mask_post_revoke_revents(' in pl
      # Ensure ptmx POLLHUP writeback does NOT force POLLIN (which broke script)
      assert '/* Linux reports POLLIN | POLLHUP on a ptmx master' not in pl
      pp0 = pl.index('static int ptmx_mask_post_revoke_revents(')
      pp1 = pl.index('static int poll_filter_ptmx_pre_slave(', pp0)
      Path('dwsl-d6-pty-poll.inc').write_text(pl[pp0:pp1])
      sio = Path('src/syscall_io.c').read_text()
      assert 'hl_ptmx_should_mask_hup(host_fd)' in sio
      assert 'hl_ptmx_has_local_slave(host_fd)' in sio
      assert 'ptmx_read_post_revoke_result(' in sio
      assert 'pty_fionread_query(' in sio
      pio0 = sio.index('/* ---------- PTY post-revoke read & FIONREAD helpers ---------- */')
      pio1 = sio.index('/* ---------- End PTY post-revoke read & FIONREAD helpers ---------- */', pio0)
      Path('dwsl-d6-pty-io.inc').write_text(sio[pio0:pio1])
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./dwsl-fixes-check.c} -o dwsl-fixes-check
      ./dwsl-fixes-check > "$TMPDIR/dwsl-fixes-result"
    '';
    installPhase = ''
      cp "$TMPDIR/dwsl-fixes-result" "$out"
      cat "$out"
    '';
  };
  hvmapGuardCheck = t.stdenv.mkDerivation {
    pname = "hl-hvmap-guard-check"; version = "0.1.0";
    dontUnpack = true; dontStrip = true;
    nativeBuildInputs = [ pkgs.rcodesign ];
    buildPhase = ''
      ${t.compiler}/bin/aarch64-apple-darwin-cc -std=c11 -O2 -Wall -Wextra -Werror -I${./.} \
        ${./hvmap-guard-check.c} ${./hl_hvmap.c} -o hl-hvmap-guard-check
      if grep -aq /Frameworks/Hypervisor.framework/ hl-hvmap-guard-check; then
        echo "hl-hvmap-guard-check must not link Hypervisor.framework" >&2; exit 1
      fi
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      cp hl-hvmap-guard-check "$out/bin/"
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/hl-hvmap-guard-check"
    '';
  };
  zinkClient = guest.callPackage ./client-probe.nix {
    programName = "hl-zink-client"; source = ./zink-client.c;
    buildInputs = [ guestApps.libglvnd ];
    linkFlags = [ "-lEGL" "-lGLESv2" ];
  };
  waylandGpuClients = guest.callPackage ./wayland-clients.nix { appPackages = guestApps; };
  accessClient = guest.callPackage ./client-probe.nix {
    programName = "hl-shared-access-client"; source = ./shared-access-client.c;
  };
  fatalBusWaitClient = guest.callPackage ./client-probe.nix {
    programName = "hl-fatal-bus-wait-client"; source = ./fatal-bus-wait-client.c;
  };
  asyncFaultClient = guest.callPackage ./client-probe.nix {
    programName = "hl-async-fault-client"; source = ./async-fault-client.c;
    linkFlags = [ "-pthread" ];
  };
  seqpacketAliasClient = guest.callPackage ./client-probe.nix {
    programName = "hl-seqpacket-alias-client"; source = ./seqpacket-alias-client.c;
  };
  dcZvaClient = guest.callPackage ./client-probe.nix {
    programName = "hl-dc-zva-client"; source = ./dc-zva-client.c;
  };
  primaryOutputClient = guest.callPackage ./client-probe.nix {
    programName = "hl-primary-output-authority-client"; source = ./primary-output-authority-client.c;
  };
  ptracePstateClient = guest.callPackage ./client-probe.nix {
    programName = "hl-ptrace-pstate-client"; source = ./ptrace-pstate-client.c;
    linkFlags = [ "-pthread" ];
  };
  seqpacketCleanupClient = guest.callPackage ./client-probe.nix {
    programName = "hl-seqpacket-cleanup-client"; source = ./seqpacket-cleanup-client.c;
  };
  seqpacketClient = guest.callPackage ./client-probe.nix {
    programName = "hl-seqpacket-client"; source = ./seqpacket-client.c;
    linkFlags = [ "-pthread" ];
  };
  externalFaultClient = guest.callPackage ./client-probe.nix {
    programName = "hl-external-fault-client"; source = ./external-fault-client.c;
  };
  controlLifecycleClient = guest.callPackage ./client-probe.nix {
    programName = "hl-control-lifecycle-client"; source = ./control-lifecycle-client.c;
    linkFlags = [ "-pthread" ];
  };
  controlClient = guest.callPackage ./client-probe.nix {
    programName = "hl-control-access-client"; source = ./control-access-client.c;
  };
  seccompClient = guest.callPackage ./client-probe.nix {
    programName = "hl-seccomp-client"; source = ./seccomp-client.c;
    linkFlags = [ "-pthread" ];
  };
  scmManyClient = guest.callPackage ./client-probe.nix {
    programName = "hl-scm-many-client"; source = ./scm-many-client.c;
  };
  memfdRoClient = guest.callPackage ./client-probe.nix {
    programName = "hl-memfd-ro-client"; source = ./memfd-ro-client.c;
  };
  shmSmallClient = guest.callPackage ./client-probe.nix {
    programName = "hl-shm-small-client"; source = ./shm-small-client.c;
  };
  auxvClient = guest.callPackage ./client-probe.nix {
    programName = "hl-auxv-client"; source = ./auxv-client.c;
  };
  forkSnapshotClient = guest.callPackage ./client-probe.nix {
    programName = "hl-fork-snapshot-client"; source = ./fork-snapshot-client.c;
    linkFlags = [ "-pthread" ];
  };
  namespaceClient = guest.callPackage ./client-probe.nix {
    programName = "hl-namespace-client"; source = ./namespace-client.c;
    linkFlags = [ "-pthread" ];
  };
  socketClient = guest.callPackage ./client-probe.nix {
    programName = "hl-socket-client"; source = ./socket-client.c;
  };
  probeRoot = pkgs.runCommand "darwin-subsystem-linux-probe-sysroot" {} ''
    mkdir -p "$out/lib"
    ln -s ${guest.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
  '';
  probeRunner = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-probe-runner"; executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      fixture="''${HL_NATIVE_FIXTURE:-$(dirname "$2")}"
      mkdir -p "$fixture/tmp"
      export TMPDIR=/tmp
      exec ${hl}/bin/hl --timeout 30 --audio-backend null --fs-mode=rooted --isolated --sysroot ${probeRoot} \
        --guest-home /home/user --guest-cwd /home/user \
        --bind "$HOME:/home/user" --bind "$fixture:$fixture" --bind "$fixture/tmp:/tmp" \
        --bind "/nix/store:/nix/store:ro" "$@"
    '';
  };
  probe = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-shared-probe"; executable = true;
    destination = "/bin/darwin-subsystem-linux-shared-probe";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      export HL_SHARED_PEER=${backend}/bin/wc-hl-shared-peer
      export HL_SHARED_CLIENT=${probeClient}/bin/hl-shared-client
      export HL_RUNNER=${probeRunner}
      export HL_PROBE_ROOT="''${HL_PROBE_ROOT:-/tmp}"
      ${native.bashNonInteractive}/bin/bash ${../../scripts/hl-shared-probe.sh}
      fixture=$(mktemp -d "$HL_PROBE_ROOT/hl-render.XXXXXXXX")
      trap 'rm -rf -- "$fixture"' EXIT
      mkdir -p "$fixture"/{home,config,data,state,runtime}
      chmod 700 "$fixture/runtime"
      export HOME="$fixture/home" XDG_CONFIG_HOME="$fixture/config" XDG_DATA_HOME="$fixture/data"
      export XDG_STATE_HOME="$fixture/state" XDG_RUNTIME_DIR="$fixture/runtime" HL_NATIVE_FIXTURE="$fixture"
      "$HL_RUNNER" ${renderClient}/bin/hl-render-client
      "$HL_RUNNER" ${socketClient}/bin/hl-socket-client
      "$HL_RUNNER" ${seqpacketClient}/bin/hl-seqpacket-client
      ${nativeFaultClients}/bin/hl-copy-fault-check
      ${nativeFaultClients}/bin/hl-atomic-fault-check
      "$HL_RUNNER" ${accessClient}/bin/hl-shared-access-client
      "$HL_RUNNER" ${accessClient}/bin/hl-shared-access-client --guest-map-fault
      "$HL_RUNNER" ${externalFaultClient}/bin/hl-external-fault-client handled
      "$HL_RUNNER" ${externalFaultClient}/bin/hl-external-fault-client pending
      "$HL_RUNNER" ${asyncFaultClient}/bin/hl-async-fault-client
      "$HL_RUNNER" ${accessClient}/bin/hl-shared-access-client --guest-readonly-write
      "$HL_RUNNER" ${accessClient}/bin/hl-shared-access-client --guest-readonly-exec
      for mode in --readonly-shared --readonly-shared-write --readonly-shared-truncate; do
        "$HL_RUNNER" ${accessClient}/bin/hl-shared-access-client "$mode"
      done
      for address in 0x100000 0x3c0000 0x3ff000; do
        for mode in --syscalls --cpu-read --cpu-write --cpu-exec; do
          "$HL_RUNNER" ${controlClient}/bin/hl-control-access-client "$mode" "$address"
        done
      done
      for address in 0xe000 0xf000; do
        "$HL_RUNNER" ${controlClient}/bin/hl-control-access-client --syscalls "$address"
        "$HL_RUNNER" ${controlClient}/bin/hl-control-access-client --cpu-write "$address"
      done
      for mode in --basic --backend-denial --trap --tsync --stacked --tsync-divergent --kill-thread --arguments --wait-status --proc-status; do
        "$HL_RUNNER" ${seccompClient}/bin/hl-seccomp-client "$mode"
      done
    '';
  };
  hlContainerTools = t.rustPlatform.buildRustPackage {
    pname = "wc-hl-container-tools"; version = "0.1.0";
    src = project; cargoLock.lockFile = ../../Cargo.lock;
    cargoBuildFlags = [
      "-p" "wc-hl-container" "--bin" "wc-hl-manager" "--bin" "wc-macos-hw-dbus" "--bin" "wc-macos-hw-helper"
      "--bin" "wc-elf-trampoline" "--bin" "wc-dsl-launch" "--bin" "wc-touchid-keyring" "--bin" "wc-webkit-browser"
      "-p" "wc-macos-window-bridge" "--bin" "wc-macos-window-bridge"
      "-p" "wc-net-broker" "--bin" "wc-net-broker" "--bin" "wc-net-iface"
      "-p" "wc-neo-testrunner" "--bin" "wc-neo-testrunner"
    ];
    env = rustEnv; doCheck = false; dontStrip = true;
    installPhase = ''
      mkdir -p "$out/bin" "$out/Applications/WaycomposeHardwareHelper.app/Contents/MacOS"
      release=target/aarch64-apple-darwin/release
      cp "$release/wc-hl-manager" "$release/wc-elf-trampoline" "$release/wc-dsl-launch" "$release/wc-macos-hw-dbus" "$release/wc-macos-hw-helper" "$release/wc-touchid-keyring" "$release/wc-webkit-browser" "$release/wc-macos-window-bridge" "$release/wc-neo-testrunner" \
        "$release/wc-net-broker" "$release/wc-net-iface" "$out/bin/"
      cp "$release/wc-macos-hw-helper" "$out/Applications/WaycomposeHardwareHelper.app/Contents/MacOS/wc-macos-hw-helper"
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/Applications/WaycomposeHardwareHelper.app/Contents/MacOS/wc-macos-hw-helper"
      cat > "$out/Applications/WaycomposeHardwareHelper.app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>wc-macos-hw-helper</string>
  <key>CFBundleIdentifier</key>
  <string>org.waycompose.hardware-helper</string>
  <key>CFBundleName</key>
  <string>Waycompose Hardware Helper</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSLocationUsageDescription</key>
  <string>Waycompose Hardware Helper provides macOS Location Services to Linux apps (GeoClue2) and reads Wi-Fi network names.</string>
  <key>NSLocationWhenInUseUsageDescription</key>
  <string>Waycompose Hardware Helper provides macOS Location Services to Linux apps (GeoClue2) and reads Wi-Fi network names.</string>
  <key>NSBluetoothAlwaysUsageDescription</key>
  <string>Waycompose Hardware Helper shares macOS Bluetooth devices with Linux apps (BlueZ).</string>
  <key>NSCameraUsageDescription</key>
  <string>Waycompose Hardware Helper shares macOS cameras with Linux apps.</string>
</dict>
</plist>
PLIST
      for program in "$out"/bin/*; do
        ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$program"
        ${pkgs.rcodesign}/bin/rcodesign sign "$program"
      done
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/Applications/WaycomposeHardwareHelper.app"
    '';
  };
  neoTestRunnerUi = t.stdenv.mkDerivation {
    pname = "wc-neo-testrunner-ui"; version = "0.1.0";
    dontUnpack = true; dontConfigure = true; dontStrip = true;
    dontPatchELF = true; dontPatchShebangs = true;
    nativeBuildInputs = [ pkgs.rcodesign ];
    buildPhase = ''
      ${t.compiler}/bin/aarch64-apple-darwin-clang -O2 -Wall -Wextra -fobjc-arc \
        -ObjC ${./neo-testrunner-ui.m} -framework Cocoa -o neo-testrunner-ui
    '';
    installPhase = ''
      mkdir -p "$out/bin" "$out/Applications/NeoTestRunner.app/Contents/MacOS"
      cp neo-testrunner-ui "$out/bin/neo-testrunner-ui"
      cp neo-testrunner-ui "$out/Applications/NeoTestRunner.app/Contents/MacOS/neo-testrunner-ui"
      cat > "$out/Applications/NeoTestRunner.app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>neo-testrunner-ui</string>
  <key>CFBundleIdentifier</key>
  <string>org.waycompose.neo-testrunner</string>
  <key>CFBundleName</key>
  <string>Waycompose Neo Test Runner</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.1.0</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/neo-testrunner-ui"
      ${pkgs.rcodesign}/bin/rcodesign sign "$out/Applications/NeoTestRunner.app"
    '';
  };
  hvEntitlements = pkgs.writeText "hl-hv-entitlements.plist" ''
    <?xml version="1.0" encoding="UTF-8"?>
    <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
    <plist version="1.0">
    <dict>
        <key>com.apple.security.hypervisor</key>
        <true/>
    </dict>
    </plist>
  '';
  vmLimitProbe = t.stdenv.mkDerivation {
    pname = "hl-vm-limit-probe"; version = "0.1.0";
    dontUnpack = true; dontConfigure = true; dontStrip = true;
    dontPatchELF = true; dontPatchShebangs = true;
    nativeBuildInputs = [ pkgs.rcodesign ];
    buildPhase = ''
      ${t.compiler}/bin/aarch64-apple-darwin-cc -O2 -Wall -Wextra \
        ${./hl-vm-limit-probe.c} -framework Hypervisor -o hl-vm-limit-probe
    '';
    installPhase = ''
      mkdir -p "$out/bin"
      cp hl-vm-limit-probe "$out/bin/hl-vm-limit-probe"
      ${pkgs.rcodesign}/bin/rcodesign sign --entitlements-xml-file ${hvEntitlements} "$out/bin/hl-vm-limit-probe"
    '';
  };
  cgroupSystemdClient = guest.callPackage ./client-probe.nix {
    programName = "hl-cgroup-systemd-client"; source = ./cgroup-systemd-client.c;
  };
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
  neoSuiteCgroupWrapper = pkgs.writeTextFile {
    name = "hl-run-cgroup-systemd-test"; executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      fixture=$(mktemp -d /tmp/hl-cg-suite.XXXXXXXX)
      sock="$fixture/mgr.sock"
      mkdir -p "$fixture"/{home,config,data,state,runtime,tmp}
      chmod 700 "$fixture/runtime"
      ${hlContainerTools}/bin/wc-hl-manager --socket "$sock" --name neo-suite >"$fixture/mgr.log" 2>&1 &
      mgr_pid=$!
      trap 'kill "$mgr_pid" 2>/dev/null || true; wait "$mgr_pid" 2>/dev/null || true; rm -rf -- "$fixture"' EXIT
      for _ in $(seq 1 50); do
        [ -S "$sock" ] && break
        sleep 0.05
      done
      [ -S "$sock" ]
      export HOME="$fixture/home" XDG_CONFIG_HOME="$fixture/config" XDG_DATA_HOME="$fixture/data"
      export XDG_STATE_HOME="$fixture/state" XDG_RUNTIME_DIR="$fixture/runtime" HL_NATIVE_FIXTURE="$fixture"
      export HL_CONTAINER_SOCKET="$sock"
      ${probeRunner} ${cgroupSystemdClient}/bin/hl-cgroup-systemd-client
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-cgroup-systemd-test"
    '';
  };
  neoSuiteHlWrap = pkgs.writeTextFile {
    name = "hl-run-isolated-guest"; executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      fixture=$(mktemp -d /tmp/hl-neo-test.XXXXXXXX)
      trap 'rm -rf -- "$fixture"' EXIT
      mkdir -p "$fixture"/{home,config,data,state,runtime,tmp}
      chmod 700 "$fixture/runtime"
      export HOME="$fixture/home" XDG_CONFIG_HOME="$fixture/config" XDG_DATA_HOME="$fixture/data"
      export XDG_STATE_HOME="$fixture/state" XDG_RUNTIME_DIR="$fixture/runtime" HL_NATIVE_FIXTURE="$fixture"
      exec ${probeRunner} "$@"
    '';
  };
  guestMacosAppLaunch = guest.rustPlatform.buildRustPackage {
    pname = "wc-macos-app-launch"; version = "0.1.0";
    src = project; cargoLock.lockFile = ../../Cargo.lock;
    cargoBuildFlags = [ "-p" "wc-hl-container" "--bin" "wc-macos-app-launch" ];
    doCheck = false;
    installPhase = ''
      mkdir -p "$out/bin"
      cp target/${guest.stdenv.hostPlatform.rust.rustcTarget}/release/wc-macos-app-launch "$out/bin/"
    '';
  };
  arm32Qemu = import ./arm32-exec.nix { inherit pkgs; };
  appleGpuKsystemstats = import ./apple-gpu-ksystemstats { inherit pkgs guest guestApps; };
  androidIme = import ./android-ime { inherit pkgs guest guestApps; };
  desktopContainer = import ./desktop-container.nix {
    inherit pkgs guest guestApps native hl hlContainerTools gpuFixtureTools
      kosmickrisp compositor guestIcd guestMesa guestFontsConf androidVulkanHal androidGrallocHal
      waylandGpuClients waylandGpuController guestMacosAppLaunch arm32Qemu
      appleGpuKsystemstats androidIme;
    sessionServices = session.package;
  };
  wineContainer = import ./wine-container.nix {
    inherit pkgs guestApps native hl hlContainerTools gpuFixtureTools
      kosmickrisp compositor guestIcd guestMesa guestFontsConf;
    sessionServices = session.package;
  };
  gnomeContainer = import ./gnome-container.nix {
    inherit pkgs guestApps native hl hlContainerTools gpuFixtureTools
      kosmickrisp compositor guestIcd guestMesa;
    sessionServices = session.package;
  };
  cosmicContainer = import ./cosmic-container.nix {
    inherit pkgs guestApps native hl hlContainerTools gpuFixtureTools
      kosmickrisp compositor guestIcd guestMesa guestMacosAppLaunch;
    sessionServices = session.package;
  };
  podmanContainer = import ./podman-container.nix {
    inherit pkgs guestApps native hl hlContainerTools;
  };
  syscallConformance = import ./syscall-conformance.nix {
    inherit pkgs guest guestApps native hl;
  };
  neoTestManifest = pkgs.writeText "darwin-subsystem-linux-neo-suite.manifest" ''
    # name	timeout_secs	risk	command
    hl-cross-box-eventfd-inotify	35	medium	${desktopContainer.testCrossBoxEventfdInotify}
    hl-lepton-binder-ashmem-arm64	35	medium	${desktopContainer.testLeptonBinderAshmem}
    hl-dbus-unmodified-cross-box	35	medium	${desktopContainer.testDbusUnmodified}
    hl-pipewire-unmodified-cross-box	35	medium	${desktopContainer.testPipewireUnmodified}
    hl-systemd-unmodified	45	medium	${desktopContainer.testSystemdUnmodified}
    hl-zero-copy-gpu-vulkan	45	medium	${waylandGpuController}/bin/darwin-subsystem-linux-gpu-fixture vulkan
    hl-zero-copy-gpu-egl	45	medium	${waylandGpuController}/bin/darwin-subsystem-linux-gpu-fixture egl
    hl-zero-copy-gpu-glmark2	45	medium	${waylandGpuController}/bin/darwin-subsystem-linux-gpu-fixture glmark2
    hl-zero-copy-gpu-vkmark	45	medium	${waylandGpuController}/bin/darwin-subsystem-linux-gpu-fixture vkmark
    hl-xwayland-satellite-x11	45	medium	${desktopContainer.testXwaylandSatellite}
    hl-kwin-wayland-compositor	55	medium	${desktopContainer.testKwinWayland}
    hl-macos-apps-desktop-bridge	35	medium	${desktopContainer.testMacosAppsDesktopBridge}
    hl-macos-window-proxy-kwin	55	medium	${desktopContainer.testMacosWindowProxyKwin}
    hl-linux-to-mac-apps-separation	35	medium	${desktopContainer.testLinuxToMacAppsSeparation}
    hl-lepton-android13-gapps-apps	300	medium	${desktopContainer.testLeptonAndroid13GappsApps}
  '';
  neoTestSuite = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-neo-suite"; executable = true;
    destination = "/bin/darwin-subsystem-linux-neo-suite";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      LOG_PATH="''${HL_NEO_LOG:-/tmp/darwin-subsystem-linux-neo-suite.jsonl}"
      EXTRA_ARGS=("$@")
      exec ${hlContainerTools}/bin/wc-neo-testrunner \
        --manifest ${neoTestManifest} \
        --log "$LOG_PATH" \
        --title "Darwin Subsystem for Linux ARM64 Suite" \
        --ui-app ${neoTestRunnerUi}/Applications/NeoTestRunner.app \
        --shell ${native.bashNonInteractive}/bin/bash \
        "''${EXTRA_ARGS[@]}"
    '';
  };
in {
  inherit socketClient nativeFaultClients waylandGpuFixtureRunner waylandGpuController hvmapClassifyCheck hvmapGuardCheck forkSafetyCheck chromium36bitIpaCheck mremapDontunmapCheck fuseOpenat2Check fuseGuestPathsCheck dwslFixesCheck hlContainerTools neoTestRunnerUi vmLimitProbe cgroupSystemdClient neoTestManifest neoTestSuite desktopContainer wineContainer gnomeContainer cosmicContainer podmanContainer arm32Qemu appleGpuKsystemstats androidIme;
  inherit hl backend hostTools kosmickrisp session macosPipewire compositor firefox chromium copyq probe accessClient zinkClient seccompClient controlClient controlLifecycleClient externalFaultClient seqpacketClient forkSnapshotClient namespaceClient auxvClient shmSmallClient memfdRoClient scmManyClient guestFontsConf seqpacketCleanupClient seqpacketAliasClient dcZvaClient primaryOutputClient ptracePstateClient asyncFaultClient fatalBusWaitClient probeRunner gpuFixtureTools waylandGpuClients waylandGpuFixtureRoot stockVkmark stockGlmark2 stockLibvaUtils guestIcd guestMesa;
  darwinRcodesign = native.rcodesign;
  darwin-subsystem-linux-podman = podmanContainer.podmanLauncher;
  darwin-subsystem-linux-podman-test = podmanContainer.testPodmanNixosDaemon;
  darwin-subsystem-linux-syscall-test = syscallConformance.package;
  inherit syscallConformance;
  darwin-subsystem-linux-prism = prismLinux;
  darwin-subsystem-linux-prism-app = {
    type = "app";
    program = "${prismLinux}/bin/darwin-subsystem-linux-prism";
  };
  darwin-prism = darwinPrism;
  darwin-prism-app = {
    type = "app";
    program = "${darwinPrism}/bin/darwin-prism";
  };
}
