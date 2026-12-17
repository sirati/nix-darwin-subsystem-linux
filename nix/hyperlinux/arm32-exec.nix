# Static aarch64-unknown-linux-musl QEMU ARM32 user-mode translator (`qemu-arm`)
# patched with Android 64-bit Binder and Ashmem ioctl passthrough.
#
# Cross-compiled natively on x86_64-linux (`--builders ""`) against the pinned
# hyperlinux-runtime-nixpkgs so the output binary has zero glibc/musl dynamic
# dependencies and executes directly inside Android's Bionic rootfs under `hl`.
{ pkgs }:
let
  lib = pkgs.lib;
  staticAarch64 = pkgs.pkgsCross.aarch64-multiplatform-musl.pkgsStatic;
  baseQemuUser = staticAarch64.qemu-user.override {
    hostCpuTargets = [ "arm-linux-user" ];
  };
in
baseQemuUser.overrideAttrs (old: {
  pname = "qemu-arm-android-static";
  patches = (old.patches or [ ]) ++ [
    ./qemu-arm-android-ioctls.patch
  ];
  # User-mode emulation builds neither system targets nor qemu-img, so gnutls
  # (and its static nettle/gmp/unbound/openssl transitive closure) is unused.
  buildInputs = builtins.filter (
    d: !(lib.hasPrefix "gnutls" (lib.getName d))
  ) (old.buildInputs or [ ]);
  configureFlags =
    map (f: if f == "--enable-gnutls" then "--disable-gnutls" else f)
      (old.configureFlags or [ ])
    ++ [
      # pkgsStatic's cc-wrapper injects -static while QEMU defaults to --enable-pie
      # (-static-pie). In GCC's *startfile spec, `static:` precedes `static-pie:`,
      # so linking with both -static and -static-pie picks crt1.o (no _dlstart_c
      # self-relocator) while ld still emits an ET_DYN PIE with R_AARCH64_RELATIVE
      # relocations — crashing on the first .init_array entry when loaded at
      # non-zero PIE_LOAD_BASE. Build a plain static ET_EXEC instead.
      "--disable-pie"
    ];
  doCheck = false;
  separateDebugInfo = false;
})
