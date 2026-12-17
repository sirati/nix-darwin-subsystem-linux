# ARM64 Linux Wayland GPU fixture clients, cross-built on Linux. They link the
# stock ARM64 libwayland, libglvnd and Vulkan loader of the application set,
# so driver selection is whatever those stock libraries do at run time.
{ stdenv, lib, buildPackages, appPackages }:
assert lib.assertMsg (stdenv.buildPlatform.isLinux && stdenv.hostPlatform.system == "aarch64-linux")
  "Cross-build the ARM64 Linux hl Wayland clients on Linux";
stdenv.mkDerivation {
  pname = "hl-wayland-gpu-clients";
  version = "0.1.0";
  dontUnpack = true;
  nativeBuildInputs = [ buildPackages.wayland-scanner ];
  buildInputs = with appPackages; [ wayland libglvnd vulkan-loader vulkan-headers libgbm libdrm ];
  buildPhase = ''
    xml=${appPackages.wayland-protocols}/share/wayland-protocols/stable/xdg-shell/xdg-shell.xml
    wayland-scanner client-header "$xml" xdg-shell-client-protocol.h
    wayland-scanner private-code "$xml" xdg-shell-protocol.c
    common="-std=c11 -O2 -Wall -Wextra -Werror -D_POSIX_C_SOURCE=200809L -I."
    $CC $common ${./wayland-egl-client.c} xdg-shell-protocol.c -o hl-wayland-egl-client \
      -lwayland-client -lwayland-egl -lEGL -lGLESv2
    $CC $common ${./wayland-vulkan-client.c} xdg-shell-protocol.c -o hl-wayland-vulkan-client \
      -lwayland-client -lvulkan
    $CC $common ${./gbm-client.c} -o hl-gbm-client -lgbm -lEGL -lGLESv2
  '';
  installPhase = ''
    mkdir -p "$out/bin"
    cp hl-wayland-egl-client hl-wayland-vulkan-client hl-gbm-client "$out/bin/"
  '';
  meta.mainProgram = "hl-wayland-egl-client";
}
