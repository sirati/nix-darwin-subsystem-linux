#!/usr/bin/env bash
# Build the two desktop payloads with the toolchains already realized by the stack.
set -euo pipefail
cd "$(dirname "$0")"
darwin=(/nix/store/*-darwin-cross-clang/bin/aarch64-apple-darwin-cc)
linux=(/nix/store/*-aarch64-unknown-linux-gnu-gcc-wrapper-16.*/bin/aarch64-unknown-linux-gnu-cc)
CC="${DARWIN_CC:-${darwin[0]}}" ./build.sh vk_microbench-mac
CC="${LINUX_CC:-${linux[0]}}" ./build.sh vk_microbench-linux
# Match the deployed guest package set rather than requiring the cross compiler's libc.
marks=(/nix/store/*-vkmark-[0-9]*/bin/vkmark)
mark=${GUEST_VKMARK:-${marks[0]}}
file "$mark" | grep -q 'ARM aarch64' || { echo "Set GUEST_VKMARK to the arm64 guest executable" >&2; exit 1; }
patchelf --set-interpreter "$(patchelf --print-interpreter "$mark")" \
  --set-rpath "$(patchelf --print-rpath "$mark")" vk_microbench-linux
file vk_microbench-{mac,linux}
