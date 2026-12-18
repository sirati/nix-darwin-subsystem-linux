# DwSL — Darwin Subsystem for Linux

DwSL runs ARM64 Linux programs on Apple Silicon through HyperLinux (`hl`).
The runtime uses Hypervisor.framework to execute guest code and implements
Linux system calls over Darwin. The C patches and runtime sources live in
`nix/hyperlinux`, with the Rust FFI in `wc-hyperlinux` and its header in `include`.

`wc-hl-manager` coordinates namespaces, cgroups, seccomp, eventfd, uevents,
Binder and Ashmem. The network broker delegates each interface to a
Seatbelt-sandboxed worker. The workspace also includes Unix IPC, macOS ABI
bindings, the window and hardware bridges, and the Neo hardware test runner.
`dwsl-drm` contains the virtual DRM/KMS device logic, PRIME and buffer-token
protocols extracted from the shared tree at `252e20f1`. Its Linux relay
fixture is test-only.

## Build and test

On x86_64 Linux with Nix flakes enabled, run

```sh
nix develop --builders "" -c cargo test --workspace
nix build --builders "" .#packages.aarch64-darwin.darwin-subsystem-linux-bash
```

The package names describe the destination. Copy the closure to an ARM64
Mac before running it. The standalone Bash launcher starts in a rooted Linux
environment using the Podman sysroot and virtual root. `darwin-subsystem-linux-podman`
runs Podman with crun and conmon. Set `HL_SYSTEM_VIEW=1` to disable virtual
root and use the network broker with Netavark. `darwin-subsystem-linux-podman-test` exercises a
NixOS OCI image and its multi-user Nix daemon on the Mac. The manager,
network workers, window bridge and test runner share one tools package.

## Desktop integration

A consuming flake can supply a pinned WayVulkan source input that provides
`nix/hyperlinux/stack.nix` with the interface from `252e20f1`. In its outputs use

```nix
packages.aarch64-darwin = dwsl.lib.withWayVulkan wayvulkan;
```

This adds KWin (`darwin-subsystem-linux-desktop`), GNOME, Firefox, CopyQ, Lepton for Android,
Wine and the Neo test suite. WayVulkan supplies the compositor and GPU tools,
guest Vulkan ICD, Metal driver and session services. Android system images
and apps are supplied separately. Benchmark sources live in `scripts/perf-bench`.

Sole-WM mode starts the Linux desktop in a dedicated offline macOS account.
The GNOME extension and KWin script coordinate native windows with the
macOS bridge. With `WC_MAC_SOLE_WM=1`, virtual KMS advertises an internal
panel for desktop power controls. Review `scripts/setup-waycompose-user.sh --escape-info` and use `--dry-run` before provisioning the account.
