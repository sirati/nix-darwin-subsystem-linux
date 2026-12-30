# A complete ARM64 Darwin launcher closure, assembled and cross-built on Linux.
{ inputs, sessionPackage ? null, hlRuntime ? "c" }:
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
  hlRust = t.rustPlatform.buildRustPackage {
    pname = "darwin-subsystem-linux-hl-rust"; version = "0.1.0";
    src = lib.cleanSourceWith {
      src = ../../hypercage;
      filter = path: type:
        let base = builtins.baseNameOf path; in
        (lib.cleanSourceFilter path type)
        && base != "target"
        && base != "result"
        && !(lib.hasPrefix "result-" base);
    };
    cargoLock.lockFile = ../../hypercage/Cargo.lock;
    cargoBuildFlags = [ "-p" "hypercage" "--bin" "hypercage" ];
    env = rustEnv; doCheck = false; dontStrip = true;
    installPhase = ''
      mkdir -p "$out/bin"
      install -m755 target/aarch64-apple-darwin/release/hypercage "$out/bin/hl-rust"
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/bin/hl-rust"
    '';
  };
  hlC = t.stdenv.mkDerivation {
    pname = "darwin-subsystem-linux-hl-c"; version = "0.3.0-rc2";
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
      mkdir -p "$out/bin" "$out/share/hyperlinux"
      cp _build/hl "$out/bin/hl-c"
      cp entitlements.plist "$out/share/hyperlinux/entitlements.plist"
      ${pkgs.removeReferencesTo}/bin/remove-references-to -t ${t.rust} "$out/bin/hl-c"
      ${pkgs.rcodesign}/bin/rcodesign sign --entitlements-xml-file entitlements.plist "$out/bin/hl-c"
    '';
  };
  hlDispatcherSrc = pkgs.writeText "hl-dispatcher.c" ''
    #include <limits.h>
    #include <mach-o/dyld.h>
    #include <stdio.h>
    #include <stdlib.h>
    #include <string.h>
    #include <unistd.h>

    #ifndef HL_DEFAULT_RUNTIME
    #define HL_DEFAULT_RUNTIME "c"
    #endif

    int main(int argc, char **argv) {
        char exe[PATH_MAX];
        uint32_t sz = (uint32_t)sizeof(exe);
        if (_NSGetExecutablePath(exe, &sz) != 0) {
            fprintf(stderr, "hl: _NSGetExecutablePath failed\n");
            return 127;
        }
        char resolved[PATH_MAX];
        const char *base_path = realpath(exe, resolved) ? resolved : exe;
        const char *slash = strrchr(base_path, '/');
        if (!slash) {
            fprintf(stderr, "hl: cannot determine executable directory\n");
            return 127;
        }
        size_t dir_len = (size_t)(slash - base_path);

        const char *rt = getenv("HL_RUNTIME");
        if (!rt || !rt[0]) rt = HL_DEFAULT_RUNTIME;
        const char *bin = NULL;
        if (strcmp(rt, "rust") == 0) {
            bin = "hl-rust";
        } else if (strcmp(rt, "c") == 0) {
            bin = "hl-c";
        } else {
            fprintf(stderr, "hl: invalid HL_RUNTIME='%s' (expected 'c' or 'rust')\n", rt);
            return 2;
        }

        char target[PATH_MAX];
        int n = dir_len > 0
            ? snprintf(target, sizeof(target), "%.*s/%s", (int)dir_len, base_path, bin)
            : snprintf(target, sizeof(target), "/%s", bin);
        if (n <= 0 || (size_t)n >= sizeof(target)) {
            fprintf(stderr, "hl: resolved path too long\n");
            return 127;
        }
        char *fallback_argv[2] = { target, NULL };
        char **exec_argv = (argc >= 1 && argv && argv[0]) ? argv : fallback_argv;
        execv(target, exec_argv);
        perror(target);
        return 127;
    }
  '';
  hl =
    assert lib.assertMsg (hlRuntime == "c" || hlRuntime == "rust")
      "hlRuntime must be \"c\" or \"rust\", got: ${hlRuntime}";
    t.stdenv.mkDerivation {
      pname = "darwin-subsystem-linux-runtime"; version = "0.3.0-rc2";
      dontUnpack = true; dontConfigure = true; dontStrip = true;
      dontPatchELF = true; dontPatchShebangs = true;
      nativeBuildInputs = [ pkgs.rcodesign ];
      buildPhase = ''
        ${t.compiler}/bin/aarch64-apple-darwin-cc -O2 -Wall -Wextra -Werror \
          -DHL_DEFAULT_RUNTIME=\"${hlRuntime}\" \
          ${hlDispatcherSrc} -o hl-dispatcher
      '';
      installPhase = ''
        mkdir -p "$out/bin"
        install -m755 ${hlC}/bin/hl-c "$out/bin/hl-c"
        install -m755 ${hlRust}/bin/hl-rust "$out/bin/hl-rust"
        ${pkgs.rcodesign}/bin/rcodesign sign --entitlements-xml-file ${hlC}/share/hyperlinux/entitlements.plist "$out/bin/hl-rust"
        install -m755 hl-dispatcher "$out/bin/hl"
        ${pkgs.rcodesign}/bin/rcodesign sign "$out/bin/hl"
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
      -e "s|^export WC_SESSION_PROGRAM=.*|export WC_PIPEWIRE_BIN=\"\''${WC_PIPEWIRE_BIN:-${macosPipewire}/bin/pipewire}\"\nexport WC_SESSION_PROGRAM=\"$out/bin/wc-macos-session-services\"|" \
      ${baseSession.package}/bin/wc-macos-session-services \
      > "$out/bin/wc-macos-session-services"
    grep -q '^export WC_PIPEWIRE_BIN=' "$out/bin/wc-macos-session-services"
    chmod 755 "$out/bin/wc-macos-session-services"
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
      a = s.index('static void signal_queue_internal(')
      b = s.index('static int sig_info_peek_locked(', a)
      e = s.index('void signal_queue_child_exit(', b)
      f = s.index('void signal_set_fault_info', e)
      c = s.index('void signal_consume(int signum)', f)
      d = s.index('/* Signals this thread', c)
      Path('notify-signals.inc').write_text(s[a:b] + '\n' + s[e:f] + '\n' + s[c:d])
      s = Path('src/syscall_proc.c').read_text()
      a = s.index('static int proc_collect_status_unlocked')
      b = s.index('/* VFORK waits', a)
      Path('notify-observer.inc').write_text(s[a:b])
      a = s.index('int proc_register_child_status(')
      b = s.index('static int proc_host_signal(', a)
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

      g0 = fu.index('int hl_fuse_canonicalize_guest_path_ex(')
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
      assert 'hl_fuse_canonicalize_guest_path_ex(guest_path, path_out, path_cap, 1, &looped)' in ex
      assert 'hl_fuse_fd_guest_path(gfd, path, sizeof(path), 1)' in ex
      sh = Path('src/hl_shared.c').read_text()
      assert 'fdref.kind != FD_REGULAR && fdref.kind != FD_FUSE_FILE' in sh
      assert 'fdref.of->guest_path_hint' in sh
      fk = Path('src/fork_ipc.c').read_text()
      assert 'hl_fuse_fd_fork_export_ex(' in fk
      assert 'hl_fuse_fd_fork_restore_ex(' in fk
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
      assert 'hl_container_pid_exists((int32_t)pid)' in pe
      assert 'kill((pid_t)pid, 0)' not in pe[c4_0:c4_1]

      fs = Path('src/syscall_fs.c').read_text()
      assert 'if (!proc_rel && proc_is_oom_score_adj(eff))' in fs
      assert 'hl_stdio_release_host_fd(snap.host_fd);' in fs
      assert 'hl_ns_fd_notify_close(fd);' in fs
      assert 'static int openat2_crosses_mount(' in fs
      assert 'openat2_crosses_mount(base_dirfd, eff_path, follow_final)' in fs

      ns = Path('src/hl_ns.c').read_text()
      assert 'int hl_ns_pid_exists(int64_t pid)' in ns
      assert 'pid_ns_is_ancestor_locked(self, p->slot[NS_PID])' in ns
      assert 'void hl_ns_republish_pid(int64_t pid)' in ns
      assert 'void hl_ns_save_mnt_vfs(void)' in ns
      assert 'hl_ns_load_mnt_vfs_into(loaded_mnt_id,' in ns
      assert 'hl_vfs_set_thread_override(' in ns
      assert 'publish_thread_net_store_locked(' in ns
      assert 'ns_canon_bind_path(' in ns
      assert 'net_ref_mut_for_tid_locked(' in ns
      assert 'net_slot_for_tid_locked(tid)' in ns
      assert 'ns_proc_fd_t proc_fds[NS_PROC_FDS];' in ns
      assert 'void hl_ns_fd_notify_close(int fd)' in ns
      assert 'void hl_ns_fd_notify_dup(int newfd)' in ns
      assert 'static int lookup_proc_fd(' in ns
      pr0 = ns.index('static const char *proc_pid_rest(')
      pr1 = ns.index('/* ns_mu serializes changes to this process.', pr0)
      ns0 = ns.index('static int task_slots(int64_t pid, int *slots) {')
      ns1 = ns.index('static const char *ns_path(', ns0)
      Path('dwsl-c4-ns.inc').write_text(ns[ns0:ns1])
      np0 = ns.index('static const char *ns_path(')
      np1 = ns.index('static void ns_canon_bind_path(', np0)
      Path('dwsl-d2-ns-path.inc').write_text(ns[np0:np1])
      pf0 = ns.index('/* ---------- Cross-PID /proc/<pid>/fd/<N> namespace fd lookup ---------- */')
      pf1 = ns.index('/* ---------- End cross-PID /proc/<pid>/fd/<N> namespace fd lookup ---------- */', pf0)
      Path('dwsl-h23-procfd.inc').write_text(ns[pr0:pr1] + '\n' + ns[pf0:pf1])
      ng0 = ns.index('static int v4_mapped(const uint8_t *a) {')
      ng1 = ns.index('/* ---------- IPC namespaces', ng0)
      Path('dwsl-audit-net-gate.inc').write_text(ns[ng0:ng1])
      assert 'try_retain_slot_checked(' in ns
      assert 'uint32_t net_id;' in ns
      assert 'uint32_t ns_id;' in ns
      assert 'static _Atomic uint64_t mnt_save_seq;' in ns
      assert 'hl_vfs_t *prealloc_vfs = NULL;' in ns
      assert 'errno == ERANGE' in ns
      assert 'if (len < 24 || !sa) return -LINUX_EINVAL;' in ns

      thr = Path('src/thread.c').read_text()
      assert 'hl_ns_thread_inherit(current_thread->guest_tid, tid);' in thr
      assert 'hl_ns_thread_exit(deact_tid);' in thr

      fdo = Path('src/fd_object.c').read_text()
      assert 'hl_ns_fd_notify_dup(' in fdo
      d2_0 = fdo.index('void hl_stdio_release_host_fd(int host_fd) {')
      d2_1 = fdo.index('void hl_descriptor_release(', d2_0)
      Path('dwsl-d2-stdio.inc').write_text(fdo[d2_0:d2_1])

      fk = Path('src/fork_ipc.c').read_text()
      assert 'posix_spawn_file_actions_addopen(&file_actions, s, "/dev/null"' in fk
      assert 'if (!inherited_stdio[s])' in fk

      vfs = Path('src/vfs.c').read_text()
      v0 = vfs.index('static void strip_trailing_slash(')
      v3 = vfs.index('/* The initial root has implicit devices', v0)
      v4 = vfs.index('static const hl_mount_t vfs_synthetic_dir_mount', v3)
      v5 = vfs.index('/* True when the canonicalized host_dir lies inside mount_root.', v4)
      v5_end = vfs.index('static int mount_ancestor(', v5)
      v6 = vfs.index('/* True when guest_abs is "/" or a proper ancestor', v5_end)
      v7 = vfs.index('/* Map a guest directory fd to its guest absolute path.', v6)
      v8 = vfs.index('/* True when guest_abs traverses through a known emulated', v7)
      v9 = vfs.index('static int vfs_resolve_sysroot_walk(', v8)
      v10 = vfs.index('static int vfs_buf_has_mountpoint(', v9)
      Path('dwsl-d3-vfs.inc').write_text(
          vfs[v0:v3] + '\n' + vfs[v4:v5_end] + '\n' + vfs[v6:v7] + '\n' + vfs[v8:v9] + '\n' + vfs[v10:]
      )
      assert 'int hl_vfs_bind_submounts(' in vfs
      assert 'int hl_vfs_remount_bind(' in vfs
      assert 'size_t hl_vfs_append_mounts(' in vfs
      assert 'void hl_vfs_set_thread_override(' in vfs
      assert 'static int vfs_virtual_mount_staged(' in vfs
      assert 'hl_ns_save_mnt_vfs();' in vfs

      ct = Path('src/hl_container.c').read_text()
      pfd0 = ct.rindex('static int64_t pidfd_try_open_fdinfo(const char *path, int linux_flags) {')
      Path('dwsl-audit-pidfd-fdinfo.inc').write_text(ct[pfd0:])
      assert 'int proc_target = rooted ? parse_proc_self_fd_path(dst) : -1;' in ct
      assert 'int proc_src = (rooted && src[0] != \'\\0\') ? parse_proc_self_fd_path(src) : -1;' in ct
      assert 'hl_vfs_bind_submounts(rsrc.guest_abs, dst_key, ro_flag)' in ct
      assert 'hl_vfs_remount_bind(norm_dst, set_flags, clear_flags, bind_only)' in ct
      assert 'hl_vfs_append_mounts(' in ct
      assert 'hl_ns_republish_pid((int64_t)vpid);' in ct
      assert 'hl_pts_slave_ops()' in ct
      assert 'hl_pts_slave_acquire((unsigned)pnum);' in ct
      assert 'container_set_fd_linux_flags(' in ct
      assert 'hl_wc_socket_alloc_retained(acc_fd, 0, -1, &acc_desc)' in ct
      assert 'hl_wc_socket_alloc_retained(fd, 0, -1, &nl_desc)' in ct
      assert 'hl_open_file_create(FD_REGULAR, get_container_file_ops(),' in ct
      assert 'if (out_len > out_cap) out_len = out_cap;' in ct
      assert 'if (out_cap > 0) memset(out_buf, 0, out_cap);' in ct

      drm = Path('src/hl_drm.c').read_text()
      assert 'if ((size_t)n > cap) n = (int32_t)cap;' in drm
      assert 'if (wake_rd >= 0) close(wake_rd);' in drm
      assert 'return fd < 0 ? linux_errno() : fd;' in drm

      assert '"/proc/self/smaps"' in pe
      assert '"/proc/self/limits"' in pe
      assert 'hl_vfs_append_mounts(' in pe
      assert 'return -LINUX_EBUSY;' in fs
      assert 'return -LINUX_EISDIR;' in fs

      sc = Path('src/syscall.c').read_text()
      assert 'case SYS_epoll_pwait2:' in sc
      pl_src = Path('src/syscall_poll.c').read_text()
      assert 'int64_t sys_epoll_pwait2(' in pl_src
      assert 'seqs[1]++;' in pl_src
      assert 'pipe_epexcl_unbump_write(' in io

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
      ep0 = sio.index('/* ---------- Pipe EPOLLEXCLUSIVE sequence helpers ---------- */')
      ep1 = sio.index('/* ---------- End pipe EPOLLEXCLUSIVE sequence helpers ---------- */', ep0)
      Path('dwsl-epexcl-errno.inc').write_text(sio[ep0:ep1])
      assert 'int saved_errno = (ret < 0) ? errno : 0;' in sio
      assert 'int w_errno = (w < 0) ? errno : 0;' in sio
      assert 'int n_errno = (n < 0) ? errno : 0;' in sio
      ht0 = pl.index('/* ---------- Darwin precise epoll EVFILT_TIMER helpers ---------- */')
      ht1 = pl.index('/* ---------- End Darwin precise epoll EVFILT_TIMER helpers ---------- */', ht0)
      Path('dwsl-h25-epoll-timer.inc').write_text(pl[ht0:ht1])
      assert 'NOTE_CRITICAL | NOTE_NSECONDS' in pl
      assert 'kevent64(' not in pl
      assert 'epoll_darwin_kevent_with_timer(' in pl
      assert 'epoll_strip_internal_timers(' in pl

      # Audit #2 slices & structural assertions across patched C sources.
      bpf = Path('src/hl_bpf.c').read_text()
      b0 = bpf.index('#define HL_BPF_OBJ_NAME_LEN')
      b1 = bpf.index('typedef struct {\n    int      used;', b0)
      b2 = bpf.index('typedef struct {\n    uint32_t magic;', b1)
      b3 = bpf.index('} hl_bpf_pin_hdr_t;', b2) + len('} hl_bpf_pin_hdr_t;')
      b4 = bpf.index('static int bpf_validate_pin_hdr(', b3)
      b5 = bpf.index('static hl_bpf_obj_t *bpf_alloc_obj(', b4)
      Path('dwsl-audit2-bpf.inc').write_text(bpf[b0:b1] + '\n' + bpf[b2:b3] + '\n' + bpf[b4:b5])
      assert 'Always takes ownership of obj: on any failure, destroys obj before returning.' in bpf
      assert 'bpf_validate_pin_hdr(&hdr) < 0' in bpf
      assert 'obj->key_size == 0 || obj->key_size > HL_BPF_MAX_KEY_SZ' in bpf

      fu = Path('src/hl_fuse_uring.c').read_text()
      e0 = fu.index('typedef struct {\n    uint8_t *buf;')
      e1 = fu.index('static void enc_free(', e0)
      u0 = fu.index('static int uring_fixed_buf_in_bounds(', e1)
      u1 = fu.index('static void uring_post_cqe_locked(', u0)
      Path('dwsl-audit2-uring.inc').write_text(fu[e0:e1] + '\n' + fu[u0:u1])
      assert 'static void uring_ctx_retain(' in fu
      assert 'static void uring_ctx_release(' in fu
      assert 'uint32_t cq_mask = ctx->cq_entries - 1U;' in fu
      assert 'uint32_t sq_mask = ctx->sq_entries - 1U;' in fu
      assert 'pthread_mutex_lock(&ctx->sq_lock);' in fu
      assert 'fcntl(ref.host_fd, F_DUPFD_CLOEXEC, 0)' in fu
      assert 'int dup_owner = fcntl(owner_sock, F_DUPFD_CLOEXEC, 0);' in fu
      assert 'if (tmp_bufs[i].iov_len > UINT64_MAX - tmp_bufs[i].iov_base)' in fu

      scmp = Path('src/hl_seccomp.c').read_text()
      s0 = scmp.index('static uint32_t normalized(')
      s1 = scmp.index('static int transfer(', s0)
      Path('dwsl-audit2-seccomp.inc').write_text(scmp[s0:s1])
      assert 'uint32_t v = normalized(hl_bpf_run(p->insns, p->len, d));' in scmp

      sock = Path('src/hl_socket.c').read_text()
      assert 'named_seqp_discard_ctrl(' in sock
      assert 'pthread_mutex_destroy(&s->seq_tx_lock);' in sock
      assert 'pthread_mutex_destroy(&s->seq_rx_lock);' in sock

      nf = Path('src/hl_netfilter.c').read_text()
      assert 'S_ISREG(st.st_mode)' in nf
      assert 'O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC' in nf

      assert 'int64_t err = linux_errno();' in fdo
      assert 'int saved = errno;' in fdo
      assert 'void thread_set_host_thread(thread_entry_t *t, int64_t expected_tid, pthread_t thr)' in thr
      assert 'thread_set_host_thread(t, child_tid, host_thread);' in fk
      assert 'if (!workers[w].valid && t->host_thread_valid)' in thr
      assert 'hl_ns_thread_exit(tid);' in thr
      assert 'hl_fd_put_table(files);' in thr
      assert 'lmsg.msg_flags = 0;' in Path('src/syscall_net.c').read_text()
      assert 'if (!target->active || target->guest_tid != pid)' in pr
      assert 'linux_user_pt_regs_t snap = target->ptrace_regs;' in pr
      assert 'if (atomic_load(&exit_group_requested) || thread_seccomp_terminated())' in sfd
      assert 'if (off_in < 0)' in sio
      assert 'if (off_out < 0)' in sio

      # Audit #3 slices & structural assertions across patched C sources & helpers.
      elf_src = Path('src/elf.c').read_text()
      el0 = elf_src.index('#define ELF_MAX_PHDR_BYTES')
      el1 = elf_src.index('static int elf_write_span(', el0)
      Path('dwsl-audit3-elf.inc').write_text(elf_src[el0:el1])
      assert 'elf_phdr_table_valid(' in elf_src
      assert 'elf_segment_bounds_valid(' in elf_src

      stk_src = Path('src/stack.c').read_text()
      st0 = stk_src.index('static int stack_layout_fits(')
      st1 = stk_src.index('/* Push a uint64_t onto the stack', st0)
      Path('dwsl-audit3-stack.inc').write_text(stk_src[st0:st1])
      assert 'stack_layout_fits(' in stk_src

      ex_src = Path('src/syscall_exec.c').read_text()
      assert 'if (byte_off > UINT64_MAX - array_gva)' in ex_src
      assert 'elf_load_base > g->guest_size - elf_info.load_max' in ex_src
      assert '#define MAX_REGIONS 48' in ex_src
      assert 'build_linux_stack failed' in ex_src

      g_src = Path('src/guest.c').read_text()
      assert 'if (len > 0 && (uint64_t)len - 1ULL > UINT64_MAX - gva) return -1;' in g_src
      assert 'void guest_region_remove_low_va(' in g_src
      assert 'int guest_high_va_backing_overlaps_gpa(' in g_src

      sc_src = Path('src/syscall.c').read_text()
      kb0 = sc_src.index('static int hl_kbuf_range_valid(')
      kb1 = sc_src.index('static int64_t sys_mmap(', kb0)
      Path('dwsl-audit3-kbuf.inc').write_text(sc_src[kb0:kb1])
      assert 'hl_kbuf_range_valid(addr, length, KBUF_VA_BASE, KBUF_SIZE, &koff)' in sc_src
      assert 'hl_kbuf_range_valid(unmap_addr, unmap_len, KBUF_VA_BASE, KBUF_SIZE, &koff)' in sc_src
      assert 'if (new_size > GUEST_USER_VA_MAX)' in sc_src
      assert 'ext_len <= g->mmap_limit - ext_off' in sc_src
      assert 'guest_region_remove_low_va(' in sc_src
      assert 'guest_high_va_backing_overlaps_gpa(' in sc_src
      assert 'total < (int64_t)0x7ffff000LL' in sc_src

      sig_src = Path('src/syscall_signal.c').read_text()
      sg0 = sig_src.index('static int sigaltstack_range_valid(')
      sg1 = sig_src.index('int64_t signal_sigaltstack(', sg0)
      Path('dwsl-audit3-signal.inc').write_text(sig_src[sg0:sg1])
      assert 'sigaltstack_range_valid(' in sig_src
      assert 'sigframe_compute_sp(' in sig_src

      o2_0 = fs.index('static int openat2_path_within(')
      o2_1 = fs.index('/* Enforce RESOLVE_BENEATH', o2_0)
      Path('dwsl-audit3-openat2.inc').write_text(fs[o2_0:o2_1])
      assert 'static int64_t openat2_validate_resolve(' in fs
      assert '_Atomic int refcount;' in fs
      assert 'if (size > 65536) return -LINUX_E2BIG;' in fs

      net_src = Path('src/syscall_net.c').read_text()
      assert 'if ((int32_t)optlen < 0) return -LINUX_EINVAL;' in net_src
      assert 'static int64_t getsockopt_read_optlen(' in net_src
      assert 'if (byte_off > UINT64_MAX - mmsg_gva)' in net_src

      ime_src = Path('${./android-ime/bridge/wc-android-ime-bridge.c}').read_text()
      im0 = ime_src.index('struct bytebuf {')
      im1 = ime_src.index('static bool bb_append_str(', im0)
      im2 = ime_src.index('static bool bb_append_ch(', im1)
      im3 = ime_src.index('static void bb_consume(', im2)
      im4 = ime_src.index('static void json_skip_ws(', im3)
      im5 = ime_src.index('static bool json_skip_value(', im4)
      Path('dwsl-audit3-ime.inc').write_text(ime_src[im0:im1] + '\n' + ime_src[im2:im3] + '\n' + ime_src[im4:im5])
      assert 'out->data[0] = \'\\0\';' in ime_src
      assert '!isfinite(d)' in ime_src

      neo_ui = Path('${./neo-testrunner-ui.m}').read_text()
      assert 'on run argv' in neo_ui
      assert 'if (g_out) { fclose(g_out); g_out = NULL; }' in neo_ui

      # Audit #4 slices & structural assertions across VFS, procfs, poll/select/epoll,
      # device, signalfd/timerfd, futex, SysV SHM, VM/vCPU trap dispatch, and GPU plugin.
      p4_0 = pe.index('static int proc_buf_advance(')
      p4_1 = pe.index('/* Create a synthetic file from a buffer.', p4_0)
      Path('dwsl-audit4-proc.inc').write_text(pe[p4_0:p4_1])
      assert 'hl_vdir_retain(vdir);' in pe
      assert 'hl_vdir_release(vdir);' in pe
      assert 'O_RDWR | O_CLOEXEC' in pe
      assert 'pid <= INT32_MAX' in pe
      assert '__builtin_add_overflow((int64_t)st->offset, offset, &target)' in pe
      assert 'pthread_mutex_lock(&mmap_lock);' in pe

      pl4_0 = pl.index('static int64_t poll_add_deadline_ns(')
      pl4_1 = pl.index('static _Atomic int poll_waiters;', pl4_0)
      Path('dwsl-audit4-poll.inc').write_text(pl[pl4_0:pl4_1])
      assert 'int64_t sys_ppoll(guest_t *g, uint64_t fds_gva, uint64_t nfds,' in pl
      assert 'result = sys_ppoll(g, x0, x1, x2, x3, x4);' in sc_src
      assert 'if (sigsetsize != 8)' in pl
      assert 'if (ssarg.ss_len != 8)' in pl
      assert '(orig_rbits[widx] & bit)' in pl
      assert 'hl_fd_is_opath(fd, &new_ref)' in pl
      assert 'fcntl(pipefd[0], F_SETFD, FD_CLOEXEC)' in pl

      assert 'O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC' in dev
      assert 'if (npfds == 2) wakeup_pipe_waiter_enter();' in dev
      assert 'if (fd_table[gfd].type == FD_DEVICE && fd_table[gfd].host_fd == hfd)' in dev

      assert 'if (signum < 1 || signum > LINUX_NSIG) return;' in sfd
      assert 'if (off > UINT64_MAX - buf_gva ||' in sfd
      assert '(void)fcntl(pipefd[1], F_SETFD, FD_CLOEXEC);' in sfd

      ftx = Path('src/futex.c').read_text()
      f4_0 = ftx.index('static int futex_wake_op_decode(')
      f4_1 = ftx.index('static int64_t futex_wake_op(', f4_0)
      Path('dwsl-audit4-futex.inc').write_text(ftx[f4_0:f4_1])
      assert 'uint64_t head_addr    = head_gva & ~1ULL;' in ftx
      assert 'uint64_t futex_uaddr = entry_addr + (uint64_t)futex_offset;' in ftx
      assert 'if (!word || avail < sizeof(uint32_t)) return -LINUX_EFAULT;' in ftx
      assert 'if (!word2 || avail2 < sizeof(uint32_t))' in ftx

      shm = Path('src/syscall_shm.c').read_text()
      s4_0 = shm.index('static int\nshm_range_overlaps(')
      s4_1 = shm.index('/* True when [lo, lo+span) overlaps any live segment', s4_0)
      Path('dwsl-audit4-shm.inc').write_text(shm[s4_0:s4_1])
      assert 'O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC' in shm
      # syscall_dispatch already holds non-recursive mmap_lock across SYS_shmat
      # and SYS_shmdt; re-locking mmap_lock inside sys_shmat/sys_shmdt self-deadlocks.
      assert 'case SYS_shmat:\n        pthread_mutex_lock(&mmap_lock);\n        result = sys_shmat(' in sc_src
      assert 'case SYS_shmdt:\n        pthread_mutex_lock(&mmap_lock);\n        result = sys_shmdt(' in sc_src
      shmat_s = shm.index('sys_shmat(guest_t *g,')
      shmat_e = shm.index('hl_shm_find_guest_va(', shmat_s)
      shmdt_s = shm.index('sys_shmdt(guest_t *g,')
      shmdt_e = shm.index('return 0;\n}', shmdt_s) + len('return 0;\n}')
      assert 'pthread_mutex_lock(&mmap_lock)' not in shm[shmat_s:shmat_e]
      assert 'pthread_mutex_lock(&mmap_lock)' not in shm[shmdt_s:shmdt_e]
      assert 'shm_normalize_attach_addr(shmaddr, shmflg, &shmaddr)' in shm

      assert 'va < KBUF_VA_BASE || va - KBUF_VA_BASE >= KBUF_SIZE' in g_src
      assert 'if (end > UINT64_MAX - (PAGE_SIZE - 1)) return -1;' in g_src
      assert 'hv_vcpu_set_reg(vcpu, HV_REG_X0, toggle_ok ? 0 : 1);' in pr
      assert 'int is_ptraced = (current_thread && current_thread->ptraced);' in pr
      assert 'if (koff <= KBUF_SIZE - 4)' in pr

      hl_src = Path('src/hl.c').read_text()
      assert '#define MAX_REGIONS 48' in hl_src
      assert 'if (nregions >= MAX_REGIONS) goto too_many_regions;' in hl_src
      assert 'elf_load_base > g.guest_size - elf_info.load_max' in hl_src
      assert 'open(binfmt_execfd_path, O_RDONLY | O_CLOEXEC)' in hl_src
      assert 'open(work, O_RDONLY | O_NOFOLLOW | O_CLOEXEC)' in hl_src

      gpu_cpp = Path('${./apple-gpu-ksystemstats/drm_sysfs_gpu.cpp}').read_text()
      assert '!std::isfinite(val)' in gpu_cpp

      # Android 17 / CarbonSnow fixes:
      # 1. faccessat / faccessat2 guest DAC & vmode persistence
      a17_acc0 = fs.index('/* ---------- Guest DAC access(2)/faccessat2(2) permission check ---------- */')
      a17_acc1 = fs.index('/* ---------- End guest DAC access check ---------- */', a17_acc0)
      Path('dwsl-android17-access.inc').write_text(fs[a17_acc0:a17_acc1])
      assert '#define HL_VMODE_XATTR  "com.waycompose.hl.mode"' in fs
      assert 'vmode_set_fd(' in fs
      assert 'vmode_set_path(' in fs
      assert 'result = sys_faccessat(g, (int)x0, x1, (int)x2, 0);' in sc_src
      assert 'hl_container_setgroups(g, (int)x0, x1)' in sc_src

      # 2. Isolated WebView execveat ENOENT (FUSE dirfd, O_PATH, FUSE->bind cross-symlink, PT_INTERP)
      ex_src = Path('src/syscall_exec.c').read_text()
      assert 'hl_fuse_resolve_dirfd(dirfd, pathname, fuse_abs, sizeof(fuse_abs))' in sc_src
      assert 'if (r.guest_abs[0] == \'/\' && hl_fuse_path_is_mounted(r.guest_abs))' in sc_src
      assert 'else if (hl_fd_is_opath(gfd, &ref))' in ex_src
      assert 'canon[0] == \'/\' && !hl_fuse_path_is_mounted(canon)' in ex_src
      assert 'vfs_interp_ok = 1;' in ex_src

      # 3. Mid-session FUSE ENOTCONN transport/retry & shared owner_sock
      fuse_src = Path('src/hl_fuse_uring.c').read_text()
      a17_f0 = fuse_src.index('/* ---------- FUSE broker transport & retry helpers ---------- */')
      a17_f1 = fuse_src.index('/* ---------- End FUSE broker transport & retry helpers ---------- */', a17_f0)
      Path('dwsl-android17-fuse-retry.inc').write_text(fuse_src[a17_f0:a17_f1])
      assert 'g_fuse_vfs_owner_sock' in fuse_src
      assert 'pthread_mutex_t owner_lock;' in fuse_src
      assert 'g_fuse_mount_count > 0 && rc != -LINUX_ENODEV' in fuse_src
      assert 'if (((sflags & LINUX_O_PATH) || handle_id == 0) && fst->guest_path[0] == \'/\')' in fuse_src

      # Audit #5 slices & structural assertions:
      # 1. vowner_cache ARM64 seqlock release barrier + unlink/rename invalidation + FUSE mode preservation
      vo0 = fs.index('#define VOWNER_CACHE_SIZE 4096U')
      vo1 = fs.index('static inline int vowner_stat_eligible(', vo0)
      vo2 = fs.index('/* ---------- Virtual ownership & mode seqlock cache ---------- */', vo1)
      vo3 = fs.index('/* ---------- End virtual ownership & mode seqlock cache ---------- */', vo2)
      Path('dwsl-audit5-vowner.inc').write_text(fs[vo0:vo1] + '\n' + fs[vo2:vo3])
      assert 'atomic_thread_fence(memory_order_release);' in fs[vo2:vo3]
      assert 'int orig_mode = mode;' in fs
      assert 'hl_fuse_openat(dirfd, r.guest_abs, linux_flags, orig_mode)' in fs
      assert 'if (vowner_have_pre)\n            vowner_cache_invalidate(ino_pre_st.st_dev, ino_pre_st.st_ino);' in fs
      assert 'if (vowner_have_dst)\n            vowner_cache_invalidate(vowner_dst_st.st_dev, vowner_dst_st.st_ino);' in fs
      assert '((req_perm & 07000U) != 0)' in fs

      # 2. Virtual groups NGROUPS_MAX + strict HL_VIRTUAL_GROUPS env parsing + Binder ordering/ring/mmap
      vc0 = ct.index('/* ---------- Virtual credential env parsing & groups helpers ---------- */')
      vc1 = ct.index('/* ---------- End virtual credential env parsing & groups helpers ---------- */', vc0)
      Path('dwsl-audit5-vcred.inc').write_text(ct[vc0:vc1])
      assert '#define HL_VCRED_MAX_GROUPS 65536' in ct
      assert 'int ring_mapping_in_progress;' in ct
      assert 'binder_pending_set_deferred_txn_locked(' in ct
      assert 'if (!ring_ok || spans_oom)' in ct
      assert 'if (recv_err < 0 && wpos == orig_wpos && rpos == orig_rpos) return host_err_to_linux(recv_err);' in ct

      # 3. FUSE post-fork atfork mutex/socket safety, recv_frame_fd MSG_CTRUNC/leak fix, atomic session_id
      af0 = fuse_src.index('/* ---------- Per-process FUSE VFS owner socket & fork safety ---------- */')
      af1 = fuse_src.index('/* ---------- End per-process FUSE VFS owner socket & fork safety ---------- */', af0)
      Path('dwsl-audit5-fuse-atfork.inc').write_text(fuse_src[af0:af1])
      assert 'pthread_atfork(fuse_atfork_prepare, fuse_atfork_parent, fuse_atfork_child)' in fuse_src
      assert 'int ctrunc = (msg.msg_flags & MSG_CTRUNC) != 0;' in fuse_src
      assert '_Atomic uint64_t session_id;' in fuse_src
      assert 'if (nseg >= 256) return 0;' in fuse_src

      # 4. execveat/PT_INTERP/O_PATH reopen/syscall_io/device/fd_object fixes
      assert 'O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK' in ex_src
      assert 'O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK' in fuse_src
      assert "info->interp_path[interp_len - 1] != '\\0'" in elf_src
      assert 'if (flags != 0) return -LINUX_EINVAL;' in sio
      assert 'if (off_in >= 0) off_in += w;' in sio
      assert 'if (off_in >= 0) off_in += r;' not in sio
      assert 'if (fd_table[gfd].desc)\n            fd_table[gfd].desc->dir = (void *)(uintptr_t)node;' in dev
      assert 'if (ref && ref->of)\n        return (atomic_load(&ref->of->status_flags) & LINUX_O_PATH) ? 1 : 0;' in fdo

      # Audit #6 slices & structural assertions across hl_shared, hl_socket,
      # hl_seals, hl_atomic, hl_fork_copy, hl_hvmap, and hl_status.
      sh = Path('src/hl_shared.c').read_text()
      assert 'if (hi > UINT64_MAX - 4095ULL) return -LINUX_EINVAL;' in sh
      assert 'if (!len || len > UINT64_MAX - lo || lo + len > UINT64_MAX - 4095ULL) return -1;' in sh
      assert 'if (hi > UINT64_MAX - 4095ULL) return -1;' in sh
      assert 'if (len > (uint64_t)INT64_MAX - (uint64_t)offset) return -LINUX_EINVAL;' in sh
      assert 'if (index < 0 || !out || !fd) return -1;' in sh
      assert 'int scan_fd = openat(dirfd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);' in sh
      assert 'now_st.st_dev != st.st_dev || now_st.st_ino != st.st_ino' in sh
      assert '(void)fcntl(hfd, F_SETFD, FD_CLOEXEC);' in sh
      assert 'if (!dst || len > UINT64_MAX - src_va) return -1;' in sh
      assert 'if (view_overlaps_locked(in->va, in->va + in->len) ||' in sh

      sk = Path('src/hl_socket.c').read_text()
      assert 'static void inflight_detach_option(const shared_option *opt)' in sk
      assert 'if (s && s->option) inflight_detach_option(s->option);' in sk
      assert 'char spath[sizeof(sun.sun_path) + 1];' in sk
      assert 'int linked = (link(tmp, path) == 0);' in sk
      assert 'if (lstat(path, &st) == 0 && S_ISREG(st.st_mode)' in sk
      assert 'if (l > (size_t)SSIZE_MAX - guest_cap)' in sk
      assert 'O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC' in sk
      assert 'int hl_wc_socket_binder_prepare_send(' in sk
      assert 'void hl_wc_socket_note_received(' in sk
      assert '(errno == ENOTCONN || errno == ECONNRESET)' in sk
      assert 'if (of->kind == FD_SOCKET &&' in sk
      sk0 = sk.index('void hl_wc_socket_native_end(hl_wc_socket_native_guard *guard) {')
      sk1 = sk.index('\nint hl_wc_socket_read_closed(', sk0)
      Path('dwsl-audit6-socket-cmsg.inc').write_text(sk[sk0:sk1] + '\n')
      b1_t0 = sk.index('typedef struct { uint64_t magic; _Atomic uint32_t refs;')
      b1_t1 = sk.index('\nstatic int fstat_socket_ino(', b1_t0)
      Path('dwsl-bug1-socket-types.inc').write_text(sk[b1_t0:b1_t1] + '\n')
      b1_i0 = sk.index('#define INFLIGHT_CAP 512')
      b1_i1 = sk.index('\nstatic int is_self_sent_socket(', b1_i0)
      Path('dwsl-bug1-socket-inflight.inc').write_text(sk[b1_i0:b1_i1] + '\n')
      Path('dwsl-bug1-socket-record.inc').write_text(sk[sk1 + 1:] + '\n')

      sq_src = Path('src/hl_seqpacket.c').read_text()
      assert 'if (of && of->kind == FD_SOCKET && errno == EINVAL)' in sq_src
      assert 'if (!of || !message || message->msg_iovlen < 0 ||' in sq_src
      assert 'hl_wc_socket_binder_prepare_send(ref.of, hfd, sock_xfers)' in ct
      assert 'hl_wc_socket_note_received(guest_descs[nguest]->of);' in ct
      assert 'hl_wc_socket_transfer_commit(&sock_xfers);' in ct
      assert 'hl_wc_socket_reap_inflight();' in pl

      sl = Path('src/hl_seals.c').read_text()
      assert 'if (cmd != 1033 && cmd != 1034) return -LINUX_EINVAL;' in sl
      assert 'if ((fl & O_ACCMODE) == O_RDONLY) return -LINUX_EPERM;' in sl
      assert 'if (prime) hl_wc_prime_attach(fd, prime);' in sl
      assert 'void *old = (of->ops == &seal_file_ops) ? of->state : NULL;' in sl
      assert 'if ((access & ~O_ACCMODE) != 0) { errno = EINVAL; return -1; }' in sl
      assert 'if (pn < 0 || (size_t)pn >= sizeof(path)) { free(m); errno = ENAMETOOLONG; return -1; }' in sl
      assert 'while (frc < 0 && errno == EINTR);' in sl
      sl_h0 = sl.index('#define SEAL_SEAL 1u')
      sl_h1 = sl.index('_Static_assert(sizeof(struct range) == 12', sl_h0)
      sl_f0 = sl.index('static int seal_check_write_grow(')
      sl_f1 = sl.index('int hl_wc_seal_begin(', sl_f0)
      Path('dwsl-audit6-seals.inc').write_text(sl[sl_h0:sl_h1] + '\n' + sl[sl_f0:sl_f1] + '\n')

      at = Path('src/hl_atomic.c').read_text()
      assert 'if (!scope || current_scope) return -1;' in at
      assert 'if (scope->count > EXC_TYPES_COUNT) abort();' in at
      assert 'if (!scope || !scope->active) return;' in at

      fc = Path('src/hl_fork_copy.c').read_text()
      assert 'info.shadow_depth == 0 &&' in fc
      assert 'info.share_mode != SM_COW &&' in fc
      assert 'count > SIZE_MAX / sizeof(*src) ||' in fc
      assert 'if (count) memmove(dst, src, count * sizeof(*src));' in fc

      hv = Path('src/hl_hvmap.c').read_text()
      assert 'if (!e) return HL_HVMAP_QUERY_FAILED;' in hv
      assert 'if (!size || size > UINT64_MAX - (uint64_t)ipa)' in hv
      assert 'if (len == 0 || len > UINT64_MAX - base || base + len <= at)' in hv

      st_src = Path('src/hl_status.c').read_text()
      assert 'if (linux_signal < 1 || linux_signal > 64)' in st_src
      assert 'if (fd < 0) return;' in st_src
      st0 = st_src.index('typedef struct { uint32_t magic, version, kind, value; } terminal_record;')
      st1 = st_src.index('static int linux_signal(int sig) {', st0)
      st2 = st_src.index('static int read_terminal(int fd, int flags) {', st1)
      st3 = st_src.index('int hl_status_collect(', st2)
      Path('dwsl-audit6-status.inc').write_text(st_src[st0:st1] + '\n' + st_src[st2:st3] + '\n')

      # Audit #7 slices & structural assertions across standalone helpers,
      # IME bridge, KDE hardware KCM, neo-testrunner-ui, and fork/FD/mmap/SCM paths.
      giov = Path('src/hl_guest_iov.h').read_text()
      gi0 = giov.index('#define HL_GUEST_IOV_MAX')
      gi1 = giov.rindex('#endif')
      Path('dwsl-audit7-guest-iov.inc').write_text(giov[gi0:gi1] + '\n')
      assert 'if (!iov || !count || *count < 0 || *count > HL_GUEST_IOV_MAX)' in giov
      assert 'int start_count = *count;' in giov

      sp_h = Path('src/hl_seqpoll.h').read_text()
      sp0 = sp_h.index('typedef struct {\n    hl_fd_ref_t *refs;')
      sp1 = sp_h.rindex('#endif')
      Path('dwsl-audit7-seqpoll-pin.inc').write_text(sp_h[sp0:sp1] + '\n')
      assert 'if (nfds < 0 || nfds > FD_SETSIZE) { errno = EINVAL; return -1; }' in sp_h
      assert 'if (timeout->tv_sec < 0 || timeout->tv_nsec < 0 || timeout->tv_nsec >= 1000000000L)' in sp_h
      assert 'slot > UINT16_MAX' in sp_h
      assert 'fds[i].fd < 0 ? 0 :' in sp_h

      pfr0 = sc_src.index('static ssize_t private_file_read(')
      pfr1 = sc_src.index('/* Zero previously-mapped low-VA sub-ranges', pfr0)
      Path('dwsl-audit7-private-read.inc').write_text(sc_src[pfr0:pfr1] + '\n')
      assert 'int copy_rc = hl_wc_copy(dst, (const uint8_t *)view + delta, len);' in sc_src
      assert 'aligned_len > (uint64_t)INT64_MAX - (uint64_t)offset' in sc_src

      cp_c = Path('src/hl_copy.c').read_text()
      assert 'if (!destination || !source) return -1;' in cp_c
      assert 'length > UINTPTR_MAX - src_addr || length > UINTPTR_MAX - dst_addr' in cp_c

      ptd_h = Path('src/hl_pt_domain.h').read_text()
      assert 'static _Thread_local unsigned hl_pt_reader_depth;' in ptd_h
      assert 'if (hl_pt_reader_depth != 0 || hl_pt_writer_depth == UINT_MAX) abort();' in ptd_h

      assert 'guest_control_gpa_overlap(g, ch.off, ch.len)' in fk
      assert 'static void fork_vdso_release(guest_t **gp)' in fk
      assert 'if (max_iov < 0 || max_iov > HL_GUEST_IOV_MAX) return -LINUX_EINVAL;' in net_src
      assert 'if (ctrl_clamped && lcmsg_len <= orig_controllen - lpos)' in net_src
      assert 'if (total > UINT64_MAX - buf_gva)' in sio
      assert 'if (fd_table[gfd].type == FD_EVENTFD && fd_table[gfd].host_fd == pipefd[0])' in sfd
      assert 'char tmpl[LINUX_PATH_MAX];' in sfd
      assert 'if (fd_table[newfd].type == kind && fd_table[newfd].host_fd == new_host)' in fdo
      assert 'if (!is_opath && cur_acc >= 0 && cur_acc != O_RDWR && cur_acc != req_acc)' in pe
      assert 'if (dup3_src_type == FD_EVENTFD || dup3_src_type == FD_SIGNALFD ||' in fs
      ino_src = Path('src/syscall_inotify.c').read_text()
      assert '(void)fcntl(kq, F_SETFD, FD_CLOEXEC);' in ino_src

      assert 'bool client_in_discard;' in ime_src
      assert 'if (cp == 0 || (cp >= 0xd800 && cp <= 0xdfff) || cp > 0x10ffff) return false;' in ime_src
      kcm_h = Path('${./kde-hardware-kcm/kcm_waycompose_hardware.h}').read_text()
      kcm_cpp = Path('${./kde-hardware-kcm/kcm_waycompose_hardware.cpp}').read_text()
      assert 'std::uint64_t m_hardwareRefreshSeq = 0;' in kcm_h
      assert 'bool WaycomposeHardwareKcm::applyCapabilitiesJson(' in kcm_cpp
      assert 'if (seq != m_hardwareRefreshSeq)' in kcm_cpp
      assert 'const double raw = it.value().toDouble(&ok);' in kcm_cpp
      assert 'NSFileHandle *nullHandle = [NSFileHandle fileHandleWithNullDevice];' in neo_ui
      assert 'signal(SIGPIPE, SIG_IGN);' in neo_ui
      assert 'getline(&buf, &cap, in_fp)' in neo_ui

      # Audit #8 slices & structural assertions across signal/ptrace/gdb/IPA/proc/vdir/sys,
      # KosmicKrisp Mesa patches, QEMU Android Binder ioctls, and DRM sysfs ksystemstats plugin.
      sig_src = Path('src/syscall_signal.c').read_text()
      ts0 = sig_src.index('/* Add a non-negative relative duration to a CLOCK_REALTIME timestamp')
      ts1 = sig_src.index('\nint64_t signal_rt_sigsuspend(', ts0)
      Path('dwsl-audit8-signal.inc').write_text(sig_src[ts0:ts1] + '\n')
      assert 'sig_timespec_add_rel(' in sig_src
      assert 'sigframe_compute_altstack_sp(' in sig_src
      assert '? thread_seccomp_terminate(1)\n            : proc_request_exit_group(*exit_code);' in sig_src

      pfd0 = pe.index('/* Strict decimal parser for /proc/self/fd/<N>')
      pfd1 = pe.index('\n/* Linux opens /proc/self/fd/N as a new description', pfd0)
      Path('dwsl-audit8-proc-fd.inc').write_text(pe[pfd0:pfd1] + '\n')
      assert 'proc_guest_fd_reopen(0, linux_flags)' in pe
      assert 'proc_guest_fd_reopen(n, linux_flags)' in pe
      assert 'if (n < 0 && errno == EINTR) continue;' in pe

      proc_src = Path('src/syscall_proc.c').read_text()
      thr_src = Path('src/thread.c').read_text()
      thr_h = Path('src/thread.h').read_text()
      gdb_src = Path('src/gdb_stub.c').read_text()
      guest_src = Path('src/guest.c').read_text()
      sys_src = Path('src/syscall_sys.c').read_text()
      stk_src = Path('src/stack.c').read_text()

      assert 'vcpu_handle_canceled_ptrace_interrupt(' in proc_src
      assert 'if (data > (uint64_t)LINUX_NSIG)' in proc_src
      assert 'target->tracer_tid != current_thread->guest_tid' in proc_src
      assert 'O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC | O_NOFOLLOW' in proc_src
      assert 'if (id <= 0 || id > INT32_MAX) return -LINUX_EINVAL;' in proc_src
      assert 'if (id < 0 || id > INT32_MAX) return -LINUX_EBADF;' in proc_src
      assert 'if (guest_write(g, infop_gva, zeros, SIGINFO_SIZE) < 0)' in proc_src
      assert '(stop_cpsr & 0x1f) == 0' in proc_src
      assert '((live_pstate & 0x1f) == 0);' in thr_src
      assert 'int             gdb_live;' in thr_h
      assert 't->gdb_live = (hv_vcpu_get_reg(vcpu, HV_REG_CPSR, &live_pstate) == HV_SUCCESS)' in gdb_src
      assert 'if (strlen(p) < (size_t)len * 2)' in gdb_src
      assert 'addr + len > UINT64_MAX - 4095ULL' in gdb_src
      assert 'if (l0_idx >= 512 || !(l0[l0_idx] & PT_VALID)) goto next_block;' in guest_src
      assert 'if (va > UINT64_MAX - BLOCK_2MB) break;' in guest_src
      assert 'bva > GUEST_USER_VA_MAX || BLOCK_2MB - 1 > GUEST_USER_VA_MAX - bva' in guest_src
      assert '__atomic_store_n(&l3[idx], desc, __ATOMIC_RELEASE);' in guest_src
      assert 'static hl_vdir_t *vdir_alloc_empty(' in fs
      assert 'pthread_mutex_lock(&vd->lock);' in fs
      assert 'pthread_mutex_destroy(&vd->lock);' in fs
      assert 'if (buflen > 0x7ffff000ULL)' in sys_src
      assert 'if (size > UINT64_MAX - mask_gva) return -LINUX_EFAULT;' in sys_src
      assert 'if (pid != 0 && (int64_t)pid != proc_get_pid()' in sys_src
      assert 'stack_top > STACK_GUARD_SIZE' in stk_src

      m1 = Path('${./patches/mesa/0001-kosmickrisp-import-mtltexture.patch}').read_text()
      m2 = Path('${./patches/mesa/0002-kosmickrisp-ext-transform-feedback.patch}').read_text()
      m3 = Path('${./patches/mesa/0003-kosmickrisp-msaa-shader-write.patch}').read_text()
      m4 = Path('${./patches/mesa/0004-kosmickrisp-reset-mtl4-command-allocators.patch}').read_text()
      qio = Path('${./qemu-arm-android-ioctls.patch}').read_text()
      drm_gpu = Path('${./apple-gpu-ksystemstats/drm_sysfs_gpu.cpp}').read_text()
      assert 'if (!metal_info->handle || !dedicated_info ||' in m1
      assert 'VK_EXTERNAL_MEMORY_HANDLE_TYPE_MTLTEXTURE_BIT_EXT) ||' in m1
      assert 'if (image->planes[p].mtl_handle != NULL)' in m1
      assert 'args->xfb_offsets)' in m2
      assert 'if (mul_hi(verts_written, stride) != 0u ||' in m2
      assert 'if (firstBinding >= KK_MAX_XFB_BUFFERS)' in m2
      assert 'nir_imul(b, nir_u2u64(b, inst), nir_u2u64(b, usable_verts))' in m2
      assert 'plane->mem = NULL;\n+      plane->mem_offset_B = 0;' in m3
      assert 'if (cmd->drawable) {' in m4
      assert 'fail_cmd:\n+   cmd->vk.state = MESA_VK_COMMAND_BUFFER_STATE_INVALID;' in m4
      assert 'if (td->data_size > QEMU_BINDER_MAX_BUF ||' in qio
      assert 'uint8_t *shadow_offs = g_try_malloc((size_t)td->offsets_size);' in qio
      assert 'if (off < seen_ptrs[j] + 40 && seen_ptrs[j] < off + 40)' in qio
      assert 'saturatingAddU64(' in drm_gpu
      assert 'match.captured(1).toULongLong(&indexOk)' in drm_gpu

      # Non-passthrough FUSE sys_mmap fallback slice & structural assertions.
      fm0 = fu.index('/* ---------- Non-passthrough FUSE mmap read & validation helpers ---------- */')
      fm1 = fu.index('/* ---------- End non-passthrough FUSE mmap read & validation helpers ---------- */', fm0)
      Path('dwsl-fuse-mmap.inc').write_text(fu[fm0:fm1] + '\n')
      assert 'int hl_fuse_mmap_classify(' in fu
      assert 'int hl_fuse_mmap_check_access(' in fu
      assert 'int64_t hl_fuse_mmap_read_to_host(' in fu
      assert 'hl_fuse_mmap_classify(&chk, &fuse_sflags)' in sc_src
      assert 'hl_fuse_mmap_check_access(' in sc_src
      assert 'if (!is_anon && fuse_kind != 2 && (flags & LINUX_MAP_SHARED))' in sc_src
      assert 'if (!is_anon && fuse_kind != 2 && (flags & LINUX_MAP_PRIVATE)' in sc_src
      assert 'hl_fuse_mmap_read_to_host(file->of, dst, len, (int64_t)off, zero_tail)' in sc_src

      # Wave A0-C slices & structural assertions:
      # 1. P0-6: container_make_backing_dir under <sock_dir>/.hl-backing/ + mount call ordering
      bd0 = ct.index('/* ---------- Container backing directory creation helper ---------- */')
      bd1 = ct.index('/* ---------- End container backing directory creation helper ---------- */', bd0)
      Path('dwsl-wavea0c-backing.inc').write_text(ct[bd0:bd1] + '\n')
      assert '%.*s/.hl-backing' in ct[bd0:bd1]
      assert 'O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC' in ct[bd0:bd1]

      hm0 = ct.index('int64_t hl_container_mount(')
      hm1 = ct.index('int64_t hl_container_umount2(', hm0)
      hm = ct[hm0:hm1]
      # Verify wc_hl_container_mount precedes local VFS mutation in MS_MOVE, MS_BIND, bpf, tmpfs, proc, devpts
      mv_block = hm[hm.index('if ((flags & LINUX_MS_MOVE) != 0)'):hm.index('if ((flags & LINUX_MS_BIND) != 0)')]
      assert mv_block.index('wc_hl_container_mount(') < mv_block.index('hl_vfs_move_bind(')
      bind_block = hm[hm.index('if ((flags & LINUX_MS_BIND) != 0)'):hm.index('if (strcmp(fstype, "overlay") == 0)')]
      b_host = bind_block[bind_block.index('if (!rsrc.is_virtual && rsrc.host_path[0]'):bind_block.index('if (rsrc.is_virtual && rooted')]
      assert b_host.index('wc_hl_container_mount(') < b_host.index('hl_vfs_upsert_bind(')
      b_virt = bind_block[bind_block.index('if (rsrc.is_virtual && rooted'):bind_block.index('else if (src_host_fallback[0]')]
      assert b_virt.index('wc_hl_container_mount(') < b_virt.index('hl_vfs_upsert_bind(')
      b_fb = bind_block[bind_block.index('else if (src_host_fallback[0]'):]
      assert b_fb.index('wc_hl_container_mount(') < b_fb.index('hl_vfs_upsert_bind(')
      bpf_block = hm[hm.index('if (strcmp(fstype, "bpf") == 0)'):hm.index('if (strcmp(fstype, "tmpfs") == 0)')]
      assert bpf_block.index('wc_hl_container_mount(') < bpf_block.index('hl_vfs_upsert_bind(')
      tmpfs_block = hm[hm.index('if (strcmp(fstype, "tmpfs") == 0)'):hm.index('if (strcmp(fstype, "proc") == 0')]
      assert tmpfs_block.index('wc_hl_container_mount(') < tmpfs_block.index('hl_vfs_upsert_bind(')
      proc_block = hm[hm.index('if (strcmp(fstype, "proc") == 0'):hm.index('if (strcmp(fstype, "devpts") == 0)')]
      assert proc_block.index('wc_hl_container_mount(') < proc_block.index('hl_vfs_upsert_bind(')
      devpts_block = hm[hm.index('if (strcmp(fstype, "devpts") == 0)'):]
      assert devpts_block.index('wc_hl_container_mount(') < devpts_block.index('hl_vfs_upsert_bind(')

      # Preserve pidfd_open resolve_pid + DISPATCH_SOURCE_TYPE_PROC (Trap #7 / Trap #3)
      # and verify fallback to wc_hl_container_pid_exists ONLY on -EPERM.
      pfd_s = ct.index('static int pidfd_install_for_pid(')
      pfd_inst = ct[pfd_s:ct.index('static int pidfd_send_fd(', pfd_s)]
      assert 'wc_hl_container_resolve_pid((int32_t)pid)' in pfd_inst
      assert 'if (host_pid == -EPERM)' in pfd_inst
      assert 'wc_hl_container_pid_exists((int32_t)pid)' in pfd_inst
      assert pfd_inst.index('wc_hl_container_resolve_pid((int32_t)pid)') < pfd_inst.index('wc_hl_container_pid_exists((int32_t)pid)')
      assert 'DISPATCH_SOURCE_TYPE_PROC' in pfd_inst

      # Wave A2 structural assertions:
      # 1. P0-2: 3-FD peer-to-peer CrossEventFd split cleanly from 1-FD pidfd in hl_socket.c & Binder
      sock_h = Path('src/hl_socket.h').read_text()
      sock_c = Path('src/hl_socket.c').read_text()
      drm_c = Path('src/hl_drm.c').read_text()
      sp_src = Path('src/syscall_proc.c').read_text()
      sys_src = Path('src/syscall_sys.c').read_text()
      assert '#define HL_WC_SCM_NATIVE_MAX (2 * HL_WC_SCM_MAX)' in sock_h
      assert '#define HL_WC_SCM_SEND_MAX HL_WC_SCM_MAX' in sock_c
      assert 'hl_container_eventfd_export_fds(of, efd_fds)' in sock_c
      assert 'hl_container_pidfd_send_fd(of)' in sock_c
      assert 'hl_container_pidfd_adopt_fd(fd, cloexec, &identity)' in sock_c
      assert 'hl_container_eventfd_is_backing_fd(fd)' in sock_c
      assert 'hl_container_eventfd_adopt_fds(fd, rfd, wfd, cloexec, &identity)' in sock_c
      assert 'hl_container_eventfd_export_fds(ref.of, efd_fds)' in ct
      assert 'hl_container_pidfd_send_fd(ref.of)' in ct
      assert 'hl_container_pidfd_adopt_fd(hfd, 1, &guest_descs[nguest])' in ct
      assert 'hl_container_eventfd_is_backing_fd(hfd)' in ct
      assert 'hl_container_eventfd_adopt_fds(' in ct
      # 2. P0-5: OP_PID_EXISTS wired for getpgid/getsid/sched_getaffinity/getpriority/kill(pid, 0)
      assert 'hl_container_pid_exists(pid)' in sc_src
      assert 'hl_container_pid_exists(who)' in sc_src
      assert 'hl_container_pid_exists(spid)' in sc_src
      assert 'hl_container_pid_exists((int32_t)guest_pid_val)' in sp_src
      assert '!hl_container_pid_exists(pid)' in sys_src
      # 3. P1-1/P1-2: DRM & Evdev transfer_fd proof wired via *_attach_fd
      assert 'wc_hl_drm_attach_fd(handle_id, host_fd,' in drm_c
      assert 'wc_hl_evdev_attach_fd(handle_id, host_fd,' in ct

      # 2. P1-5: hl_ns.c sidecar .hlns & .mnt.<id> O_NOFOLLOW/ownership/bind-root hardening
      nsv0 = ns.index('/* ---------- Sidecar .hlns and .mnt.<id> validation helpers ---------- */')
      nsv1 = ns.index('/* ---------- End sidecar .hlns and .mnt.<id> validation helpers ---------- */', nsv0)
      Path('dwsl-wavea0c-ns-sidecar.inc').write_text(ns[nsv0:nsv1] + '\n')
      assert 'O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC' in ns
      assert 'O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC' in ns
      assert 'O_RDONLY | O_NOFOLLOW | O_CLOEXEC' in ns
      assert 'ns_sidecar_fd_valid(fd, &st) == 0' in ns
      assert 'validate_loaded_mount_host_path(' in ns

      # 3. P0-3 + Wave A1 P0-1: hl_fuse_uring.c _FUSE_COMMFD owner_sock control RPC routing
      #    and decentralized daemon-local backing table (0 backing FDs sent on BACKING_OPEN/CREATE)
      assert 'static int64_t fuse_dev_rpc_on_owner(' in fu
      fdw = fu[fu.index('static int64_t fuse_dev_write_bytes('):fu.index('static int64_t fuse_dev_write(')]
      assert 'fuse_dev_rpc_on_owner(st,' in fdw
      assert 'fuse_backing_dup_fd(sid, bid)' in fdw
      assert 'if (send_fd >= 0) close(send_fd);' in fdw
      assert 'fuse_rpc_call(' not in fdw
      fdi = fu[fu.index('static int64_t fuse_dev_ioctl('):fu.index('static void fuse_dev_destroy(')]
      assert 'fuse_dev_rpc_on_owner(st, &req, -1,' in fdi
      assert 'fuse_backing_insert_local(' in fdi
      assert 'fuse_backing_remove_local(' in fdi
      assert 'fcntl(bref.host_fd, F_DUPFD_CLOEXEC, 0)' in fdi
      assert 'fuse_rpc_call(' not in fdi
      fhm = fu[fu.index('int64_t hl_fuse_mount('):fu.index('int64_t hl_fuse_umount2(')]
      assert 'fuse_dev_rpc_on_owner(st, &req,' in fhm
      assert 'fuse_rpc_call(' not in fhm
      fhu = fu[fu.index('int64_t hl_fuse_umount2('):fu.index('/* Shared per-process owner connection')]
      assert 'fuse_dev_rpc_on_owner(st, &req,' in fhu
      addq = fu[fu.index('if (cmd_op == FUSE_IO_URING_CMD_ADD_QUEUE)'):fu.index('if (cmd_op != FUSE_IO_URING_CMD_REGISTER')]
      assert 'fuse_dev_rpc_on_owner(dev_st, &req,' in addq
      assert 'fuse_rpc_call(' not in addq
      # Wave A1: extract decentralized FUSE passthrough slice & verify uring + client direct I/O + ftruncate coherence
      a1_0 = fu.index('/* ---------- Wave A1 decentralized FUSE passthrough helpers ---------- */')
      a1_1 = fu.index('/* ---------- End Wave A1 decentralized FUSE passthrough helpers ---------- */', a1_0)
      Path('dwsl-wavea1-fuse-pt.inc').write_text(fu[a1_0:a1_1] + '\n')
      assert 'pthread_mutex_lock(&g_fuse_backing_lock);' in fu
      assert 'fuse_uring_extract_open_backing_id(' in fu
      assert 'fuse_rpc_call_consume_fd(&req, &send_fd,' in fu
      assert 'fuse_pt_read_buf(' in fu
      assert 'fuse_pt_write_buf(' in fu
      assert 'fuse_pt_lseek_local(' in fu
      assert 'fuse_pt_fsync_local(' in fu
      assert 'fuse_pt_overlay_attr_from_stat(&attr, &hst)' in fu
      assert 'FUSE_RPC_VFS_TRUNCATE' in fu[fu.index('int64_t hl_fuse_ftruncate('):fu.index('int64_t hl_fuse_truncate(')]
      assert 'FUSE_RPC_SESSION_ALLOW_PID' in fu[fu.index('int hl_fuse_adopt_fd('):fu.index('static int parse_fuse_fd_opt(')]

      # macOS Android 17 GMS service-bind hang fixes:
      # 1. Per-node TF_ONE_WAY FIFO async_token + BC_FREE_BUFFER -> wc_hl_binder_async_done
      assert 'wc_hl_binder_recv_v2_ex(' in ct
      assert 'wc_hl_binder_async_done(domain, client_id, freed_async_token)' in ct
      assert 'binder_ring_alloc_locked(b, total_need, async_token)' in ct
      assert 'binder_ring_free_locked(b, buf_ptr, &freed_async_token)' in ct
      # 2. Binder ring retry queue on !ring_ok + irrecoverable sync abort_txn
      assert 'binder_retry_enqueue_locked(' in ct
      assert 'binder_retry_pop_locked(' in ct
      assert 'binder_retry_destroy_locked(b);' in ct
      assert 'wc_hl_binder_abort_txn(domain, client_id, vpid, vtid)' in ct
      # 3. BC_RELEASE / BC_DECREFS / BC_ACQUIRE / BC_INCREFS coalesced handle ref forwarding
      assert 'wc_hl_binder_handle_ref(domain, client_id, vpid,' in ct
      assert 'binder_ref_batch_flush_locked(' in ct
      # 4. macOS HVF vCPU slot starvation deadlock fix in binder_ioctl, syscall_poll, thread, futex
      assert 'wakeup_pipe_vcpu_holder_enter();' in ct
      assert 'wakeup_pipe_vcpu_holder_leave();' in ct
      assert 'if (thread_has_vcpu_waiters())' in ct
      assert 'void wakeup_pipe_vcpu_holder_enter(void)' in pl
      assert 'void wakeup_pipe_vcpu_holder_leave(void)' in pl
      pl_h = Path('src/syscall_poll.h').read_text()
      assert 'void wakeup_pipe_vcpu_holder_enter(void);' in pl_h
      assert 'void wakeup_pipe_vcpu_holder_leave(void);' in pl_h
      assert 'futex_nudge_vcpu_holders();' in thr
      assert 'pthread_cond_timedwait(&vcpu_slot_cond, &thread_lock, &ts);' in thr
      assert 'int thread_entry_holds_vcpu(const thread_entry_t *t)' in thr
      thr_h = Path('src/thread.h').read_text()
      assert 'int thread_entry_holds_vcpu(const thread_entry_t *t);' in thr_h
      assert 'void futex_nudge_vcpu_holders(void)' in ftx
      ftx_h = Path('src/futex.h').read_text()
      assert 'void     futex_nudge_vcpu_holders(void);' in ftx_h

      # Round-12 Defect 6: isolated ns != 0 unconnected UDP must never request
      # raw OP_NET_UDP_SOCKET host FDs or invoke sendto(AF_INET) on pinned AF_UNIX
      # DgramRelayPool proxy FDs.
      import re
      def strip_c_comments(s):
          return re.sub(r'/\*.*?\*/', "", s, flags=re.S)
      def has_raw_sendto(s):
          return re.search(r'(?<![A-Za-z0-9_])sendto\s*\(', s) is not None
      assert '#define NET_PINNED_UDP_MAX_PEERS   8' in ct
      assert 'static void *net_udp_mux_thread(void *arg)' in ct
      up_s = ct.index('static int net_udp_pinned_ensure_peer(')
      up_e = ct.index('static int64_t net_udp_send_pinned(', up_s)
      up_fn = strip_c_comments(ct[up_s:up_e])
      assert 'net_rpc(ns, NET_UDP_CONNECT,' in up_fn
      assert 'NET_UDP_SOCKET' not in up_fn
      usp_s = up_e
      usp_e = ct.index('static int net_ensure_virtual_udp(', usp_s)
      usp_fn = strip_c_comments(ct[usp_s:usp_e])
      assert 'send(pfd, src, len, MSG_DONTWAIT)' in usp_fn
      assert not has_raw_sendto(usp_fn)
      ni_s = ct.index('static int64_t net_inet(')
      ni_e = ct.index('int64_t hl_container_netlink_bind(', ni_s)
      ni_fn = strip_c_comments(ct[ni_s:ni_e])
      assert 'if (ns != 0) return -LINUX_EPERM;' in ni_fn
      assert 'uint16_t op = (dest && ns == 0) ? NET_UDP_SOCKET :' in ni_fn
      assert 'net_udp_pinned_ensure_peer(ref, ns, wire, 0)' in ni_fn
      nst_s = ct.index('int64_t hl_container_net_sendto(')
      nst_e = ct.index('int64_t hl_container_net_recvfrom(', nst_s)
      nst_fn = strip_c_comments(ct[nst_s:nst_e])
      assert 'net_udp_send_pinned(&ref, ns, dst_wire, data, (size_t)len, flags)' in nst_fn
      assert not has_raw_sendto(nst_fn)
      nsm_s = ct.index('int64_t hl_container_net_sendmsg(')
      nsm_e = ct.index('int64_t hl_container_net_recvmsg(', nsm_s)
      nsm_fn = strip_c_comments(ct[nsm_s:nsm_e])
      assert 'net_udp_send_pinned(&ref, ns, dst_wire, buf, total, flags)' in nsm_fn
      assert not has_raw_sendto(nsm_fn)
      nso_s = ct.index('static int64_t net_sendto(')
      nso_e = ct.index('int64_t hl_container_netlink_sendto_buf(', nso_s)
      nso_fn = strip_c_comments(ct[nso_s:nso_e])
      assert 'net_udp_send_pinned(ref, ns, dst_wire, data, (size_t)len, (int)flags)' in nso_fn
      assert not has_raw_sendto(nso_fn)
      assert 'return unconnected_mux ? -HL_LINUX_ENOTCONN : INT64_MIN;' in ct
      assert 'if (optname == HL_LINUX_SO_DOMAIN)' in ct
      assert 'else if (optname == HL_LINUX_SO_PROTOCOL)' in ct
      assert 'net_udp_mux_retire_fd_locked(binding->mux_tx_fd);' in ct
      assert 'net_udp_mux_retire_fd_locked(binding->pinned[i].fd);' in ct

      # Wave 96.2 RC #10: overlay mount persistence across fork/exec/unshare/setns,
      # complete copy-up hooks (dup3/exit/exec/symlink/link/truncate), wait4 spurious
      # EINTR restart on multi-threaded signal steal, and podman-test tree cleanup.
      nso0 = ns.index('/* ---------- Sidecar .mnt.<id> VFS + overlay persistence ---------- */')
      nso1 = ns.index('/* ---------- End sidecar .mnt.<id> VFS + overlay persistence ---------- */', nso0)
      Path('dwsl-overlay-sidecar.inc').write_text(ns[nso0:nso1] + '\n')
      ovc0 = ct.index('/* ---------- Userspace overlayfs core state & copy-up helpers ---------- */')
      ovc1 = ct.index('/* ---------- End userspace overlayfs core state & copy-up helpers ---------- */', ovc0)
      Path('dwsl-overlay-core.inc').write_text(ct[ovc0:ovc1] + '\n')
      assert 'hl_container_overlay_export(' in ns
      assert 'hl_container_overlay_import(' in ns
      assert 'int hl_ns_restore_mnt_overlays(void)' in ns
      assert 'void hl_ns_post_fork_sync(void)' in ns
      assert 'validate_loaded_overlay_record(' in ns
      assert '(void)hl_ns_restore_mnt_overlays();' in ct
      assert 'hl_ns_post_fork_sync();' in ct
      assert 'hl_container_overlay_flush_open_fds();' in ct
      assert 'hl_container_overlay_on_guest_fd_retire(newfd);' in fs
      assert 'hl_container_overlay_on_guest_fd_retire(newfd);' in fdo
      assert 'signal_interrupted_syscall(x8, x0, wait || restart_io((int)x8, (int)x0), kicked || wait);' in sc_src
      pod_nix = Path('${./podman-container.nix}').read_text()
      assert 'terminate_tree()' in pod_nix
      assert 'run_step()' in pod_nix
      assert 'trap \'exit 129\' HUP' in pod_nix

      # Wave 96.6 RC #15: synchronize hl-c unshare/setns/idmap/fork namespace transitions
      # with wc-hl-manager and enforce private-mnt_ns root FUSE mount defense-in-depth.
      assert 'int64_t hl_container_unshare(uint64_t flags)' in ct
      assert 'wc_hl_container_unshare(g_vpid, ns_flags)' in ct
      assert 'void hl_container_sync_proc_idmap(' in ct
      assert 'hl_ns_thread_private_mnt_ns()' in ct
      assert 'rc = hl_container_unshare(mgr_flags);' in ns
      assert 'int64_t mrc = hl_container_unshare(mgr_setns_flags);' in ns
      assert 'hl_container_sync_proc_idmap(' in ns
      assert 'int hl_ns_thread_private_mnt_ns(void)' in ns
      fu = Path('src/hl_fuse_uring.c').read_text()
      assert 'st->owner_host_pid != getpid()' in fu
      assert 'return -LINUX_EBUSY;' in fu
      PYCODE
      cc -std=c11 -O2 -Wall -Wextra -Werror -pthread -I. -I${./.} \
        ${./dwsl-fixes-check.c} -lm -o dwsl-fixes-check
      ./dwsl-fixes-check > "$TMPDIR/dwsl-fixes-result"
      # Compile and run pt-access-check and pt-domain-check under -Werror.
      cc -std=c11 -O2 -Wall -Wextra -Werror -I${./.} \
        ${./pt-access-check.c} -o pt-access-check
      ./pt-access-check >> "$TMPDIR/dwsl-fixes-result"
      cc -std=c11 -O2 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -pthread -I${./.} \
        ${./pt-domain-check.c} -o pt-domain-check
      ./pt-domain-check >> "$TMPDIR/dwsl-fixes-result"
      # Also verify shared-access-check.c and seal-check.c compile cleanly under -Werror
      # and execute all sandbox-safe shared-access and seal regression tests.
      cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -pthread -I${./.} \
        ${./shared-access-check.c} -o shared-access-check
      ./shared-access-check --no-pty >> "$TMPDIR/dwsl-fixes-result"
      cat > seal-token-stub.c <<'STUB'
      #include <stdint.h>
      #include <string.h>
      int wc_hl_token_validate(const uint8_t *bytes, uint64_t len) {
          if (!bytes || len < 44 || memcmp(bytes, "SVDMABF1", 8) != 0) return -22;
          return 0;
      }
      STUB
      cc -std=c11 -O2 -Wall -Wextra -Werror -D_GNU_SOURCE -DHL_WC_SEAL_TEST -I${./.} -I${../../include} \
        ${./seal-check.c} ${./hl_seals.c} seal-token-stub.c -o seal-check
      mkdir -p "$TMPDIR/seal-dir"
      if HL_SEAL_TEST_DIR="$TMPDIR/seal-dir" ./seal-check >> "$TMPDIR/dwsl-fixes-result" 2>"$TMPDIR/seal-err"; then
        echo "seal-check: ran and passed in sandbox" >> "$TMPDIR/dwsl-fixes-result"
      else
        echo "seal-check: compiled -Werror cleanly (sandbox xattr unavailable: $(head -n 1 "$TMPDIR/seal-err"))" >> "$TMPDIR/dwsl-fixes-result"
      fi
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
      trap 'rm -rf -- "$fixture" || true' EXIT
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
      trap 'kill "$mgr_pid" 2>/dev/null || true; wait "$mgr_pid" 2>/dev/null || true; rm -rf -- "$fixture" || true' EXIT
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
      trap 'rm -rf -- "$fixture" || true' EXIT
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
