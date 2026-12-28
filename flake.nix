{
  description = "DwSL — Darwin Subsystem for Linux";
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    hyperlinux-runtime-nixpkgs.url = "github:NixOS/nixpkgs/7fd4004d0511991fff3a0524856a9be09e28c5f0";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };
  outputs = inputs@{ nixpkgs, rust-overlay, ... }: let
    pkgs = import nixpkgs { system = "x86_64-linux"; overlays = [ rust-overlay.overlays.default ]; };
    runtimeInputs = inputs // {
      nixpkgs = inputs.hyperlinux-runtime-nixpkgs;
      nativeNixpkgs = nixpkgs;
    };
    makeStack = graphics: import ./nix/hyperlinux/stack.nix {
      inputs = runtimeInputs;
      inherit graphics;
    };
    core = makeStack {};
    packages = {
      hl = core.hl;
      darwin-subsystem-linux-runtime = core.hl;
      inherit (core) darwin-subsystem-linux-podman darwin-subsystem-linux-podman-test darwin-subsystem-linux-syscall-test;
      darwin-subsystem-linux-bash = core.podmanContainer.bashLauncher;
      wc-hl-manager = core.hlContainerTools;
      wc-macos-hw-dbus = core.hlContainerTools;
      wc-net-broker = core.hlContainerTools;
      wc-net-iface = core.hlContainerTools;
      wc-neo-testrunner = core.hlContainerTools;
      wc-macos-window-bridge = core.hlContainerTools;
    };
  in {
    packages.aarch64-darwin = packages;
    lib.withWayVulkan = wayvulkan: let
      graphics = import (wayvulkan + "/nix/hyperlinux/stack.nix") { inputs = runtimeInputs; };
      stack = makeStack graphics;
    in packages // {
      darwin-subsystem-linux-desktop = stack.desktopContainer.desktopLauncher;
      darwin-subsystem-linux-gnome = stack.gnomeContainer.gnomeLauncher;
      darwin-subsystem-linux-cosmic = stack.cosmicContainer.cosmicLauncher;
      darwin-subsystem-linux-cosmic-test = stack.cosmicContainer.testCosmicHeadless;
      darwin-subsystem-linux-firefox = stack.firefox.launcher;
      darwin-subsystem-linux-chromium = stack.chromium.launcher;
      darwin-subsystem-linux-copyq = stack.copyq.launcher;
      darwin-subsystem-linux-prism = stack.darwin-subsystem-linux-prism;
      darwin-prism = stack.darwin-prism;
      darwin-subsystem-linux-lepton = stack.desktopContainer.leptonLauncher;
      darwin-subsystem-linux-lepton-multiwindow = stack.desktopContainer.leptonMultiwindowLauncher;
      darwin-subsystem-linux-wine = stack.wineContainer.wineLauncher;
      darwin-subsystem-linux-neo-suite = stack.neoTestSuite;
    };
    devShells.x86_64-linux.default = pkgs.mkShell {
      packages = [ pkgs.rust-bin.stable.latest.default ];
    };
  };
}
