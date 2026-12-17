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
      hyperlinux-runtime = core.hl;
      inherit (core) hyperlinux-podman hyperlinux-podman-test;
      hyperlinux-bash = core.podmanContainer.bashLauncher;
      wc-hl-manager = core.hlContainerTools;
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
      hyperlinux-desktop = stack.desktopContainer.desktopLauncher;
      hyperlinux-gnome = stack.gnomeContainer.gnomeLauncher;
      hyperlinux-firefox = stack.firefox.launcher;
      hyperlinux-lepton = stack.desktopContainer.leptonLauncher;
      hyperlinux-wine = stack.wineContainer.wineLauncher;
      hyperlinux-neo-suite = stack.neoTestSuite;
    };
    devShells.x86_64-linux.default = pkgs.mkShell {
      packages = [ pkgs.rust-bin.stable.latest.default ];
    };
  };
}
