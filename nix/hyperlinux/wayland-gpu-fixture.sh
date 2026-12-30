#!/bin/bash
# Bounded headless Hyper Linux Wayland GPU fixture on Neo. No window, no Dock
# tile, no launchd job: a private broker, the compositor in its main-process
# role, a windowless face and one ARM64 Linux client under hl.
# Usage: hl-wayland-gpu-fixture egl|vulkan|glmark2|vkmark
set -euo pipefail
HL=@HL@/bin/hl
TOOLS=@TOOLS@/bin
RUNNER=@RUNNER@/bin/hl-wayland-gpu-fixture-runner
CLIENTS=@CLIENTS@/bin
KK=@KK@
LOADER=@LOADER@
case ${1:?choose egl, vulkan, glmark2 or vkmark} in
  egl|vulkan)
    APP=hl-graphics-$1
    command=("$CLIENTS/hl-wayland-$1-client" "$APP" 8)
    check=(2 2 25 ff0000ff 00ff00ff 0000ffff 4080bfff --tolerance 3)
    ;;
  glmark2)
    APP=glmark2
    command=(@GLMARK2@/bin/glmark2-es2-wayland --size 128x96 -b build:duration=6)
    check=(8 8 25 --distinct 3)
    ;;
  vkmark)
    APP=vkmark
    command=(@VKMARK@/bin/vkmark --winsys wayland --size 128x96 -b cube:duration=6)
    check=(8 8 25 --distinct 3)
    ;;
  *) echo 'unknown fixture client' >&2; exit 2 ;;
esac

T=$(mktemp -d /tmp/wc-hl-gfx.XXXXXXXX)
chmod 700 "$T"
broker="" compositor="" face="" client="" watchdog=""
cleanup() {
  local status=$?
  set +e
  trap - EXIT INT TERM
  local p f leftover
  for p in "$watchdog" "$client" "$face" "$compositor" "$broker"; do
    [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -TERM -- "$p" 2>/dev/null || true
  done
  local _i alive
  for (( _i = 0; _i < 15; _i++ )); do
    alive=0
    for p in "$watchdog" "$client" "$face" "$compositor" "$broker"; do
      [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -0 -- "$p" 2>/dev/null && { alive=1; break; }
    done
    (( alive == 0 )) && break
    sleep 0.1
  done
  for p in "$watchdog" "$client" "$face" "$compositor" "$broker"; do
    [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -KILL -- "$p" 2>/dev/null || true
  done
  for p in "$watchdog" "$client" "$face" "$compositor" "$broker"; do
    [[ "$p" =~ ^[1-9][0-9]*$ ]] && wait "$p" 2>/dev/null || true
  done
  for f in broker compositor face client; do
    [[ -f "$T/$f.log" ]] && { echo "BEGIN $f"; cat "$T/$f.log"; echo "END $f"; }
  done
  leftover=$(/bin/ps -axo pid=,command= | awk -v t="$T" '$2 !~ /(^|\/)(ps|awk)$/ && index($0, t) > 0' || true)
  [[ -z "$leftover" ]] || echo "LEFTOVER $leftover"
  if [[ -n "$T" && "$T" == /tmp/wc-hl-gfx.* && ! -L "$T" ]]; then
    rm -rf -- "$T"
  fi
  echo "fixture exit $status"
  exit "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

for b in "$HL" "$TOOLS/sv-guest" "$TOOLS/wc-broker" "$TOOLS/hl-headless-face"; do
  /usr/bin/codesign --verify --strict "$b"
done
# Isolate this fixture's main-process Mach service from any resident launchd
# compositor holding org.waycompose.main.
MACH_SERVICE="org.waycompose.hlgfx.$$.main"
mkdir -p "$T"/{home,config,data,state,run,keys,shm,tmp}
chmod 700 "$T/run" "$T/keys"
export HOME="$T/home" XDG_CONFIG_HOME="$T/config" XDG_DATA_HOME="$T/data" XDG_STATE_HOME="$T/state"
unset DISPLAY XAUTHORITY WAYLAND_DISPLAY DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
  LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH

"$TOOLS/wc-broker" serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices > "$T/broker.log" 2>&1 & broker=$!
for ((i=0;i<50;i++)); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker"; sleep .1; done
[[ -S "$T/broker.sock" ]]

(
  export TMPDIR="$T" WC_MAC_ROLE=main WC_BROKER="$T/broker.sock"
  export WC_MAC_MACH_SERVICE="$MACH_SERVICE"
  export WC_GPU_SECTIONS="org.waycompose.hlgfx.$$.sections" XDG_RUNTIME_DIR="$T/run"
  export SV_VULKAN_LOADER="$LOADER" VK_DRIVER_FILES="$KK" VK_ICD_FILENAMES="$KK"
  exec "$TOOLS/sv-guest" wayland --socket wayland-fx --once --expect-presents 1 --timeout 25 --with-gpu hl-local \
    --runtime "$T/run" --socket "$T/run/gpu" --bell "$T/run/gpu.bell"
) > "$T/compositor.log" 2>&1 & compositor=$!
for ((i=0;i<150;i++)); do
  [[ -S "$T/run/wayland-fx" && -S "$T/run/wayland-fx.prime" && -S "$T/run/gpu" && -S "$T/run/gpu.bell" && -S "$T/run/gpu.relay" ]] && break
  kill -0 "$compositor"; sleep .1
done
[[ -S "$T/run/wayland-fx.prime" && -S "$T/run/gpu.relay" ]]
echo 'compositor endpoints ready'

# The face connects before the toplevel maps; the router routes at map time.
TMPDIR="$T" XDG_RUNTIME_DIR="$T/run" WC_MAC_MACH_SERVICE="$MACH_SERVICE" "$TOOLS/hl-headless-face" "$APP" "${check[@]}" --metal > "$T/face.log" 2>&1 & face=$!
sleep 1

(
  exec "$RUNNER" "$T/run" "${command[@]}"
) > "$T/client.log" 2>&1 & client=$!

face_status=0; wait "$face" || face_status=$?; face=
client_status=0; wait "$client" || client_status=$?
client=
echo "face exit $face_status, client exit $client_status"
# --once acknowledges dispatch through client EOF and all native PRIME work.
# It exits naturally after processing, rather than dropping a final queued frame
# on SIGTERM. A stuck client/producer or shutdown is a bounded failure.
(
  sleep 12 & timer=$!
  trap 'kill "$timer" 2>/dev/null || true; exit' TERM
  wait "$timer"
  echo 'compositor did not settle before the drain limit' >&2
  kill "$compositor" 2>/dev/null || true
) & watchdog=$!
compositor_status=0; wait "$compositor" || compositor_status=$?
compositor=
kill "$watchdog" 2>/dev/null || true
wait "$watchdog" 2>/dev/null || true
watchdog=
echo "compositor exit $compositor_status"
# No compositor writer remains after wait. Check even when an earlier process
# failed, so diagnostics from its final frames are preserved.
check_status=0
/bin/bash @CHECK@ "$T/face.log" "$T/compositor.log" "$T/client.log" || check_status=$?
[[ $face_status == 0 && $client_status == 0 && $compositor_status == 0 && $check_status == 0 ]]
echo "Hyper Linux $APP pixels imported through native PRIME and GPU-composited by Metal"
