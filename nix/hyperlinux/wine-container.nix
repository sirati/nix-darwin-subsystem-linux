# ARM64 Linux Wine 11.19 ARM64EC + WoW64 (staging) with FEX translator DLLs
# container sysroot, product launcher, and bounded headless verification test
# for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS.
{ pkgs, guestApps, native, hl, compositor, sessionServices,
  guestIcd, guestMesa, guestFontsConf,
  hlContainerTools ? null,
  gpuFixtureTools ? null,
  kosmickrisp ? null,
  wineFex ? import ./wine-fex-dlls.nix { inherit pkgs guestApps; },
  winePkg ? wineFex.wineArm64ec,
  fexWineDlls ? wineFex.fexDlls,
  wineTestExes ? wineFex.wineTestExes }:
let
  lib = pkgs.lib;

  # Genuine upstream cache.nixos.org aarch64-linux runtime dependencies only.
  # Never list custom papa-built derivations (wineArm64ec, fexDlls, wineTestExes,
  # guestIcd, guestMesa) here so `nix copy --from https://cache.nixos.org` on
  # tsneo succeeds cleanly.
  wineRuntimeUpstreamLibs = map lib.getLib (with guestApps; [
    freetype
    libunwind
    libcap
    util-linux
    wayland
    libxkbcommon
    libgbm
    libGL
    libGLU
    libdrm
    vulkan-loader
    libx11
    libxcomposite
    libxcursor
    libxext
    libxfixes
    libxi
    libxrandr
    libxrender
    libxxf86vm
    libxinerama
    fontconfig
    libpulseaudio
    alsa-lib
    openssl
    gnutls
    dbus
    udev
    SDL2
    libusb1
    ncurses
    cairo
    cups
    ffmpeg-headless
  ]);

  upstreamPackages = [
    guestApps.xwayland-satellite
    guestApps.xwayland
    guestApps.xkeyboard_config
    guestApps.coreutils
    guestApps.bashInteractive
    guestApps.glibc
    guestApps.tzdata
  ] ++ wineRuntimeUpstreamLibs;

  wineCorePackages = upstreamPackages ++ [
    winePkg
    guestIcd
    guestMesa
  ]
  ++ lib.optional (fexWineDlls != null) fexWineDlls
  ++ lib.optional (wineTestExes != null) wineTestExes;

  closure = pkgs.closureInfo { rootPaths = wineCorePackages; };

  upstreamRoots = pkgs.writeText "darwin-subsystem-linux-wine-upstream-roots" (
    lib.concatMapStringsSep "\n" (p: "${p}") upstreamPackages + "\n"
  );

  winePath = lib.concatStringsSep ":" [
    "${winePkg}/bin"
    "${guestApps.xwayland-satellite}/bin"
    "${guestApps.xwayland}/bin"
    "${guestApps.coreutils}/bin"
    "${guestApps.bashInteractive}/bin"
    "/bin"
    "/usr/bin"
  ];

  wineSysroot = pkgs.runCommand "waycompose-hl-wine-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share/X11" \
      "$out/home/user" "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/dri" \
      "$out/sys/dev/char" "$out/sys/class/drm" \
      "$out/sys/bus/pci/devices" "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128" \
      "$out/sys/devices/system/cpu" \
      "$out/etc/fonts" \
      "$out/run/opengl-driver/share/glvnd/egl_vendor.d" \
      "$out/run/opengl-driver/share/vulkan/icd.d" \
      "$out/run/opengl-driver/lib/gbm" \
      "$out/run/opengl-driver/lib/dri" \
      "$out/tmp" "$out/var/tmp"

    # DRM render node + PCI sysfs identity for stock libdrm / Mesa Zink / Vulkan.
    touch "$out/dev/dri/renderD128"
    pci="$out/sys/devices/pci0000:00/0000:00:02.0"
    printf '0x106b\n' > "$pci/vendor"
    printf '0x0064\n' > "$pci/device"
    printf '0x106b\n' > "$pci/subsystem_vendor"
    printf '0x0064\n' > "$pci/subsystem_device"
    printf '0x030000\n' > "$pci/class"
    printf '0x00\n' > "$pci/revision"
    printf 'DRIVER=svdrm\nPCI_ID=106B:0064\nPCI_SUBSYS_ID=106B:0064\nPCI_SLOT_NAME=0000:00:02.0\n' > "$pci/uevent"
    printf '226:128\n' > "$pci/drm/renderD128/dev"
    printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n' > "$pci/drm/renderD128/uevent"
    ln -s ../../../bus/pci "$pci/subsystem"
    ln -s ../.. "$pci/drm/renderD128/device"
    ln -s ../../../../../class/drm "$pci/drm/renderD128/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/dev/char/226:128"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/class/drm/renderD128"
    ln -s ../../../devices/pci0000:00/0000:00:02.0 "$out/sys/bus/pci/devices/0000:00:02.0"

    # Keep complete ARM64 Linux ELF closure referenced in the store.
    cp ${closure}/store-paths "$out/store-paths"
    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${winePkg}/bin/wine "$out/usr/bin/wine"
    ln -s ${winePkg}/bin/wineserver "$out/usr/bin/wineserver"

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

    ln -s ${guestFontsConf} "$out/etc/fonts/fonts.conf"
    ln -s ${guestApps.xkeyboard_config}/share/X11/xkb "$out/usr/share/X11/xkb"
    ln -s ${guestApps.tzdata}/share/zoneinfo/UTC "$out/etc/localtime"
    ln -s ${guestApps.tzdata}/share/zoneinfo "$out/usr/share/zoneinfo"

    cat > "$out/etc/hosts" <<'EOF'
    127.0.0.1 localhost
    ::1 localhost
    EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    hosts: files dns
    EOF
    touch "$out/etc/passwd" "$out/etc/group"
  '';

  wineRunner = pkgs.writeTextFile {
    name = "wc-hl-wine-runner";
    executable = true;
    destination = "/bin/wc-hl-wine-runner";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      [[ $# -gt 0 ]] || { echo 'usage: wc-hl-wine-runner SESSION CMD [ARGS...]' >&2; exit 2; }
      uid=$(id -u)
      gid=$(id -g)
      user=$(id -un)
      group=$(id -gn)
      [[ -d "$session" && ! -L "$session" && -O "$session" ]]
      [[ ! -L "$session/tmp" && ! -L "$session/shm" && ! -L "$session/run" ]]
      mkdir -p "$session/tmp" "$session/shm" "$session/run/user/$uid" "$session/run/opengl-driver"

      # Populate synthetic Linux /sys/devices/system/cpu topology matching host
      # CPU count so Wine's ntdll create_logical_proc_info() + wineboot populate
      # HKLM\Hardware\Description\System\CentralProcessor\{0..N-1} (including
      # ARM64 ID registers CP 4000..CP 5801 required by libwow64fex/libarm64ecfex).
      ncpu=$(/usr/sbin/sysctl -n hw.ncpu 2>/dev/null || echo 4)
      case "$ncpu" in
        *[!0-9]*|""|0) ncpu=4 ;;
      esac
      (( ncpu > 64 )) && ncpu=64
      sys_cpu="$session/sys-cpu"
      if [[ ! -f "$sys_cpu/.ncpu" || "$(cat "$sys_cpu/.ncpu" 2>/dev/null || true)" != "$ncpu" ]]; then
        sys_cpu_tmp=$(mktemp -d "$session/sys-cpu.tmp.XXXXXX")
        if (( ncpu == 1 )); then
          printf '0\n' > "$sys_cpu_tmp/present"
          printf '0\n' > "$sys_cpu_tmp/online"
        else
          printf '0-%d\n' $((ncpu - 1)) > "$sys_cpu_tmp/present"
          printf '0-%d\n' $((ncpu - 1)) > "$sys_cpu_tmp/online"
        fi
        for (( i = 0; i < ncpu; i++ )); do
          mkdir -p "$sys_cpu_tmp/cpu$i/topology" "$sys_cpu_tmp/cpu$i/regs/identification"
          printf '0\n' > "$sys_cpu_tmp/cpu$i/topology/physical_package_id"
          printf '%d\n' "$i" > "$sys_cpu_tmp/cpu$i/topology/core_id"
          printf '%d\n' "$i" > "$sys_cpu_tmp/cpu$i/topology/thread_siblings_list"
          if (( i < 32 )); then
            printf '%x\n' $((1 << i)) > "$sys_cpu_tmp/cpu$i/topology/thread_siblings"
          else
            printf '%x,%08x\n' $((1 << (i - 32))) 0 > "$sys_cpu_tmp/cpu$i/topology/thread_siblings"
          fi
          printf '0x00000000610f0000\n' > "$sys_cpu_tmp/cpu$i/regs/identification/midr_el1"
        done
        printf '%s\n' "$ncpu" > "$sys_cpu_tmp/.ncpu"
        if [[ -e "$sys_cpu" || -L "$sys_cpu" ]]; then
          sys_cpu_old=$(mktemp -d "$session/sys-cpu.old.XXXXXX")
          mv -- "$sys_cpu" "$sys_cpu_old/old" 2>/dev/null || true
          rm -rf -- "$sys_cpu_old"
        fi
        if [[ ! -e "$sys_cpu" ]]; then
          mv -- "$sys_cpu_tmp" "$sys_cpu" 2>/dev/null || rm -rf -- "$sys_cpu_tmp"
        else
          rm -rf -- "$sys_cpu_tmp"
        fi
      fi
      passwd_tmp=$(mktemp "$session/.wine-passwd.XXXXXX")
      printf 'root:x:0:0:root:/var/root:/bin/sh\n%s:x:%s:%s:%s:%s:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n' \
        "$user" "$uid" "$gid" "$user" "$HOME" > "$passwd_tmp" || { rm -f -- "$passwd_tmp"; exit 1; }
      chmod 644 "$passwd_tmp"
      mv -f -- "$passwd_tmp" "$session/wine-passwd"
      group_tmp=$(mktemp "$session/.wine-group.XXXXXX")
      printf 'root:x:0:\n%s:x:%s:%s\nnogroup:x:65534:\n' \
        "$group" "$gid" "$user" > "$group_tmp" || { rm -f -- "$group_tmp"; exit 1; }
      chmod 644 "$group_tmp"
      mv -f -- "$group_tmp" "$session/wine-group"

      guest_runtime="/run/user/$uid"
      guest_cwd="$PWD"
      if [[ "$guest_cwd" == /private/tmp || "$guest_cwd" == /private/tmp/* ]]; then
        guest_cwd="''${guest_cwd#/private}"
      fi
      case "$guest_cwd" in
        "$HOME"|"$HOME"/*|/Users|/Users/*|/Applications|/Applications/*|/Volumes|/Volumes/*|/tmp|/tmp/*|/nix/store|/nix/store/*|"$session"|"$session"/*|/) ;;
        *) guest_cwd="$HOME" ;;
      esac

      wine_prefix="''${WINEPREFIX:-$HOME/.local/state/waycompose/hl/wine/prefix}"
      mkdir -p "$wine_prefix"

      unset DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
      unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
        LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH

      export USER="$user" LOGNAME="$user"
      export XDG_RUNTIME_DIR="$guest_runtime" TMPDIR=/tmp
      export XDG_CONFIG_HOME="''${XDG_CONFIG_HOME:-$HOME/.config}"
      export XDG_DATA_HOME="''${XDG_DATA_HOME:-$HOME/.local/share}"
      export XDG_STATE_HOME="''${XDG_STATE_HOME:-$HOME/.local/state}"
      export XDG_CACHE_HOME="''${XDG_CACHE_HOME:-$HOME/.cache}"
      export XKB_CONFIG_ROOT="${guestApps.xkeyboard_config}/share/X11/xkb"
      export LANG="''${LANG:-C.UTF-8}" LC_ALL="''${LC_ALL:-C.UTF-8}"
      # Keep macOS host PATH untouched; pass Linux guest_path only into `hl`
      # via guest coreutils `env` so host tools (mkdir, rm, cat, cp, seq, sleep)
      # never resolve Linux aarch64 ELFs (exit 126 Exec format error).
      guest_path="${winePath}"
      export WINEPREFIX="$wine_prefix"
      ${lib.optionalString (fexWineDlls != null) ''
      export WINEDLLPATH="${fexWineDlls}/lib/wine:${fexWineDlls}/lib/wine/aarch64-windows:${fexWineDlls}/lib/wine/aarch64-unix:${fexWineDlls}/lib:${fexWineDlls}''${WINEDLLPATH:+:$WINEDLLPATH}"
      ''}
      export SV_DRM_NODE=/dev/dri/renderD128
      export DBUS_SESSION_BUS_ADDRESS="unix:path=$guest_runtime/bus"
      export PULSE_SERVER="unix:$guest_runtime/pulse/native"
      export PULSE_COOKIE="$guest_runtime/pulse/cookie"

      wl_sock="''${WAYLAND_DISPLAY:-wayland-0}"
      gpu_sock="''${HL_GPU_SOCKET:-sv-gpu}"
      [[ "$wl_sock" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ && "$wl_sock" != "." && "$wl_sock" != ".." ]] || {
        echo "wc-hl-wine-runner: invalid WAYLAND_DISPLAY='$wl_sock'" >&2; exit 2;
      }
      [[ "$gpu_sock" =~ ^[A-Za-z0-9_][A-Za-z0-9._-]*$ && "$gpu_sock" != "." && "$gpu_sock" != ".." ]] || {
        echo "wc-hl-wine-runner: invalid HL_GPU_SOCKET='$gpu_sock'" >&2; exit 2;
      }
      [[ -S "$session/$wl_sock.prime" ]] && export WC_HL_PRIME="$session/$wl_sock.prime"
      [[ -S "$session/$gpu_sock.relay" ]] && export WC_HL_RELAY="$session/$gpu_sock.relay"
      [[ -S "$session/$gpu_sock" ]] && export SV_SOCKET="$guest_runtime/$gpu_sock"
      [[ -S "$session/$gpu_sock.bell" ]] && export SV_BELL="$guest_runtime/$gpu_sock.bell"

      timeout_args=()
      if [[ -n "''${HL_TIMEOUT:-}" ]]; then
        [[ "$HL_TIMEOUT" =~ ^[0-9]+$ ]] || {
          echo "wc-hl-wine-runner: invalid HL_TIMEOUT='$HL_TIMEOUT'" >&2; exit 2;
        }
        timeout_args=(--timeout "$HL_TIMEOUT")
      fi

      binds=(
        --bind "$session/run:/run"
        --bind "$session:$guest_runtime"
        --bind "$session/shm:/dev/shm"
        --bind "/tmp:/tmp"
        --bind "/tmp:/var/tmp"
        --bind "${wineSysroot}/dev/dri:/dev/dri:ro"
        --bind "${wineSysroot}/sys:/sys:ro"
        --bind "$sys_cpu:/sys/devices/system/cpu:ro"
        --bind "${wineSysroot}/run/opengl-driver:/run/opengl-driver:ro"
        --bind "${wineSysroot}/etc:/etc:ro"
        --bind "$session/wine-passwd:/etc/passwd:ro"
        --bind "$session/wine-group:/etc/group:ro"
        --bind "${wineSysroot}/usr:/usr:ro"
        --bind "${wineSysroot}/bin:/bin:ro"
        --bind "/nix/store:/nix/store:ro"
      )
      [[ -d /Users ]] && binds+=(--bind "/Users:/Users")
      [[ -d /Applications ]] && binds+=(--bind "/Applications:/Applications:ro")
      [[ -d /Volumes ]] && binds+=(--bind "/Volumes:/Volumes")
      if [[ -d "$HOME" && "$HOME" != /Users/* && "$HOME" != /tmp && "$HOME" != /tmp/* && "$HOME" != *:* ]]; then
        binds+=(--bind "$HOME:$HOME")
      fi
      case "$wine_prefix" in
        "$HOME"|"$HOME"/*|/Users/*|/tmp|/tmp/*|/Volumes/*) ;;
        *)
          [[ "$wine_prefix" != *:* ]] || {
            echo "wc-hl-wine-runner: WINEPREFIX cannot contain ':' when outside standard mounts" >&2; exit 2;
          }
          binds+=(--bind "$wine_prefix:$wine_prefix")
          ;;
      esac
      host_localtime=""
      host_localtime_link=""
      if [[ -L /etc/localtime ]]; then
        host_localtime_link=$(readlink /etc/localtime 2>/dev/null || true)
      fi
      if [[ -e /etc/localtime ]]; then
        if command -v realpath >/dev/null 2>&1; then
          host_localtime=$(realpath /etc/localtime 2>/dev/null || true)
        fi
        if [[ -z "$host_localtime" ]]; then
          host_localtime=$(readlink -f /etc/localtime 2>/dev/null || echo /etc/localtime)
        fi
      fi
      if [[ -n "$host_localtime" && -f "$host_localtime" && "$host_localtime" != *:* ]]; then
        binds+=(--bind "$host_localtime:/etc/localtime:ro")
        export TZDIR=/usr/share/zoneinfo
        if [[ -z "''${TZ:-}" ]]; then
          if [[ "$host_localtime_link" == *zoneinfo/* ]]; then
            export TZ="''${host_localtime_link##*zoneinfo/}"
          elif [[ "$host_localtime" == *zoneinfo/* ]]; then
            export TZ="''${host_localtime##*zoneinfo/}"
          fi
        fi
      fi

      xws_pid=
      child_pid=
      cleanup() {
        local status=$?
        local _i p
        set +e
        trap - EXIT INT TERM
        if [[ "$child_pid" =~ ^[1-9][0-9]*$ ]]; then
          kill -TERM "$child_pid" 2>/dev/null || true
          for (( _i = 0; _i < 15; _i++ )); do
            kill -0 "$child_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$child_pid" 2>/dev/null || true
        fi
        if [[ "$xws_pid" =~ ^[1-9][0-9]*$ ]]; then
          kill -TERM "$xws_pid" 2>/dev/null || true
          for (( _i = 0; _i < 10; _i++ )); do
            kill -0 "$xws_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$xws_pid" 2>/dev/null || true
        fi
        for p in "$child_pid" "$xws_pid"; do
          [[ "$p" =~ ^[1-9][0-9]*$ ]] && wait "$p" 2>/dev/null || true
        done
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      cmd_base="''${1##*/}"
      is_wineserver=0
      if [[ "$cmd_base" == "wineserver" ]] || [[ "$cmd_base" == "wine" && "''${2:-}" == "wineserver" ]]; then
        is_wineserver=1
      fi
      is_version_only=0
      if [[ "$cmd_base" == "wine" && $# -eq 2 && "$2" == "--version" ]]; then
        is_version_only=1
      fi

      guest_env_args=(PATH="$guest_path")
      if [[ "$is_wineserver" -eq 0 && "''${HL_WINE_DRIVER:-wayland}" == "x11" ]]; then
        xdisp_num="''${HL_WINE_XDISPLAY:-9}"
        if [[ ! "$xdisp_num" =~ ^[0-9]{1,4}$ ]]; then
          echo "darwin-subsystem-linux-wine: invalid HL_WINE_XDISPLAY='$xdisp_num' (expected decimal display number)" >&2
          exit 2
        fi
        xdisp=":$xdisp_num"
        [[ ! -L /tmp/.X11-unix ]] || {
          echo "darwin-subsystem-linux-wine: /tmp/.X11-unix is a symlink" >&2
          exit 1
        }
        mkdir -p /tmp/.X11-unix
        for stale_x in "/tmp/.X11-unix/X$xdisp_num" "/tmp/.X$xdisp_num-lock"; do
          if [[ -e "$stale_x" || -L "$stale_x" ]]; then
            [[ -O "$stale_x" ]] || {
              echo "darwin-subsystem-linux-wine: refusing to remove non-owned $stale_x" >&2
              exit 1
            }
            rm -f -- "$stale_x"
          fi
        done
        env -u DISPLAY -u XAUTHORITY WAYLAND_DISPLAY="$wl_sock" \
          ${hl}/bin/hl --audio-backend null --fs-mode=rooted --isolated --sysroot ${wineSysroot} \
            --guest-home "$HOME" --guest-cwd "$guest_cwd" \
            "''${binds[@]}" \
            ${guestApps.coreutils}/bin/env -- PATH="$guest_path" \
            ${guestApps.xwayland-satellite}/bin/xwayland-satellite "$xdisp" \
            >"$session/hl-wine-xwayland.log" 2>&1 &
        xws_pid=$!
        for (( _i = 0; _i < 100; _i++ )); do
          [[ -S "/tmp/.X11-unix/X$xdisp_num" && ! -L "/tmp/.X11-unix/X$xdisp_num" ]] && break
          kill -0 "$xws_pid" 2>/dev/null || break
          sleep 0.1
        done
        [[ -S "/tmp/.X11-unix/X$xdisp_num" && ! -L "/tmp/.X11-unix/X$xdisp_num" ]] || {
          echo "darwin-subsystem-linux-wine: xwayland-satellite failed to open $xdisp" >&2
          exit 1
        }
        # Prevent libwayland-client from falling back to $XDG_RUNTIME_DIR/wayland-0
        # while keeping $XDG_RUNTIME_DIR mounted for D-Bus, PulseAudio, and GPU sockets.
        # Pass DISPLAY and XAUTHORITY through guest coreutils `env` because standalone
        # `hl` (without HL_CONTAINER_SOCKET) strips host DISPLAY/XAUTHORITY in hl.c.
        export WAYLAND_DISPLAY=__disabled__
        export DISPLAY="$xdisp"
        guest_env_args+=(WAYLAND_DISPLAY=__disabled__ DISPLAY="$xdisp" XAUTHORITY=/dev/null)
      else
        unset DISPLAY XAUTHORITY
        export WAYLAND_DISPLAY="$wl_sock"
      fi

      ${lib.optionalString (fexWineDlls != null) ''
      # Copy FEX translator PE DLLs into system32 (wine.inf in wineArm64ec
      # already registers HKLM\Software\Microsoft\Wow64\{x86,amd64} during
      # wineboot --init, so never run a separate `wine reg add` pre-step).
      if [[ "$is_wineserver" -eq 0 && "$is_version_only" -eq 0 ]]; then
        fex_stamp="$wine_prefix/.hl-fex-dlls"
        if [[ ! -f "$fex_stamp" || "$(cat "$fex_stamp" 2>/dev/null || true)" != "${fexWineDlls}" ]]; then
          mkdir -p "$wine_prefix/drive_c/windows/system32"
          for dll in libwow64fex.dll libarm64ecfex.dll; do
            for candidate in \
              "${fexWineDlls}/lib/wine/aarch64-windows/$dll" \
              "${fexWineDlls}/lib/$dll" \
              "${fexWineDlls}/$dll"; do
              if [[ -f "$candidate" ]]; then
                dll_tmp=$(mktemp "$wine_prefix/drive_c/windows/system32/.$dll.XXXXXX")
                cp -f -- "$candidate" "$dll_tmp" || { rm -f -- "$dll_tmp"; exit 1; }
                chmod 644 "$dll_tmp"
                mv -f -- "$dll_tmp" "$wine_prefix/drive_c/windows/system32/$dll"
                break
              fi
            done
          done
          stamp_tmp=$(mktemp "$wine_prefix/.hl-fex-dlls.XXXXXX")
          printf '%s\n' "${fexWineDlls}" > "$stamp_tmp" || { rm -f -- "$stamp_tmp"; exit 1; }
          chmod 644 "$stamp_tmp"
          mv -f -- "$stamp_tmp" "$fex_stamp"
        fi
      fi
      ''}
      ${hl}/bin/hl "''${timeout_args[@]}" \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${wineSysroot} \
        --guest-home "$HOME" --guest-cwd "$guest_cwd" \
        "''${binds[@]}" \
        ${guestApps.coreutils}/bin/env -- "''${guest_env_args[@]}" \
        "$@" &
      child_pid=$!
      rc=0
      wait "$child_pid" || rc=$?
      child_pid=
      exit "$rc"
    '';
  };

  wineLauncherScript = pkgs.writeTextFile {
    name = "darwin-subsystem-linux-wine-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"
      ${sessionServices}/bin/wc-macos-session-services --ensure
      [[ -d "$session" && ! -L "$session" && -O "$session" && -f "$session/ready" ]] || {
        echo 'Hyper Linux native session services are not ready' >&2; exit 1;
      }

      # Usage:
      #   darwin-subsystem-linux-wine [wine-args...]           # defaults to winecfg
      #   darwin-subsystem-linux-wine wineserver [args...]     # runs wineserver directly
      #   darwin-subsystem-linux-wine --probe-i386 [args...]   # runs share/wine-probes/probe-i386.exe
      #   darwin-subsystem-linux-wine --probe-x86_64 [args...] # runs share/wine-probes/probe-x86_64.exe
      wine_cmd="${winePkg}/bin/wine"
      if [[ $# -eq 0 ]]; then
        set -- winecfg
      elif [[ "$1" == "wineserver" ]]; then
        shift
        wine_cmd="${winePkg}/bin/wineserver"
      ${lib.optionalString (wineTestExes != null) ''
      elif [[ "$1" == "--probe-i386" ]]; then
        shift
        set -- "${wineTestExes}/bin/probe-i386.exe" "$@"
      elif [[ "$1" == "--probe-x86_64" ]]; then
        shift
        set -- "${wineTestExes}/bin/probe-x86_64.exe" "$@"
      ''}
      fi

      if [[ "$wine_cmd" != "${winePkg}/bin/wineserver" ]]; then
        ${compositor}/bin/wc-hl-compositor ensure "$session" wayland-0 sv-gpu
        [[ -S "$session/wayland-0" && -S "$session/sv-gpu" ]] || {
          echo 'Hyper Linux Wayland/GPU endpoints are not ready' >&2; exit 1;
        }
      fi

      child_pid=
      cleanup() {
        local status=$?
        local _i
        set +e
        trap - EXIT INT TERM
        if [[ "$child_pid" =~ ^[1-9][0-9]*$ ]]; then
          kill -TERM "$child_pid" 2>/dev/null || true
          for (( _i = 0; _i < 15; _i++ )); do
            kill -0 "$child_pid" 2>/dev/null || break
            sleep 0.1
          done
          kill -KILL "$child_pid" 2>/dev/null || true
          wait "$child_pid" 2>/dev/null || true
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      ${wineRunner}/bin/wc-hl-wine-runner "$session" \
        "$wine_cmd" "$@" &
      child_pid=$!
      rc=0
      wait "$child_pid" || rc=$?
      child_pid=
      exit "$rc"
    '';
  };

  wineLauncher = pkgs.runCommand "darwin-subsystem-linux-wine" { } ''
    mkdir -p "$out/bin"
    cp ${wineLauncherScript} "$out/bin/darwin-subsystem-linux-wine"
    chmod +x "$out/bin/darwin-subsystem-linux-wine"
    ${lib.optionalString (wineTestExes != null) ''
      mkdir -p "$out/share/wine-probes"
      cp ${wineTestExes}/bin/probe-i386.exe "$out/share/wine-probes/probe-i386.exe"
      cp ${wineTestExes}/bin/probe-x86_64.exe "$out/share/wine-probes/probe-x86_64.exe"
    ''}
    cp ${upstreamRoots} "$out/upstream-roots"
  '';

  defaultTestRunnerBin = lib.optionalString (hlContainerTools != null) "${hlContainerTools}/bin/wc-neo-testrunner";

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
        if [[ -n "${defaultTestRunnerBin}" && -x "${defaultTestRunnerBin}" ]]; then
          runner_bin="${defaultTestRunnerBin}"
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

  # Bounded headless smoke test: verify Wine 11.19 ARM64EC + WoW64 runs
  # `cmd /c ver` and real i386 / x86_64 PE probes via FEX translator DLLs in
  # an isolated temporary prefix without touching user state.
  testWineHeadlessScript = pkgs.writeTextFile {
    name = "hl-test-wine-headless-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      T=$(mktemp -d /tmp/hl-wine-test.XXXXXXXX)
      T_real=$(cd "$T" && pwd -P)
      mkdir -p "$T"/{home,run,prefix,keys}
      chmod 700 "$T/run"
      uid=$(id -u)
      self_pgid=$(ps -o pgid= -p $$ 2>/dev/null | tr -d '[:space:]' || true)
      wine_srv_dir=""
      wine_srv_dir_real=""
      if [[ "$(uname -s)" == "Darwin" ]]; then
        read -r prefix_dev prefix_ino < <(/usr/bin/stat -f '%d %i' "$T_real/prefix" 2>/dev/null || true)
        if [[ -n "''${prefix_dev:-}" && -n "''${prefix_ino:-}" ]]; then
          maj=$(( (prefix_dev >> 24) & 0xff ))
          min=$(( prefix_dev & 0xffffff ))
          linux_dev=$(( (min & 0xff) | (maj << 8) | ((min & ~0xff) << 12) ))
          wine_srv_dir=$(printf '/tmp/.wine-%s/server-%x-%x' "$uid" "$linux_dev" "$prefix_ino")
          wine_srv_dir_real="/private$wine_srv_dir"
        fi
      else
        read -r prefix_dev prefix_ino < <(stat -c '%d %i' "$T_real/prefix" 2>/dev/null || true)
        if [[ -n "''${prefix_dev:-}" && -n "''${prefix_ino:-}" ]]; then
          wine_srv_dir=$(printf '/tmp/.wine-%s/server-%x-%x' "$uid" "$prefix_dev" "$prefix_ino")
          wine_srv_dir_real="$wine_srv_dir"
        fi
      fi
      lsof_bin=""
      for candidate in /usr/sbin/lsof /usr/bin/lsof; do
        if [[ -x "$candidate" ]]; then
          lsof_bin="$candidate"
          break
        fi
      done
      if [[ -z "$lsof_bin" ]]; then
        lsof_bin=$(command -v lsof 2>/dev/null || true)
      fi
      broker=
      comp=
      cleaned=0
      wine_pgids=()

      collect_test_pids() {
        local pid pgid state srv_dir tracked
        local self_pid=$$
        local cur_pid="''${BASHPID:-$$}"
        {
          # Every run_wine invocation executes with host cwd=$T_real/home, and
          # hl never calls host chdir() for Linux guests, so even argv-renamed
          # and setsid-detached Wine daemons (services.exe / wine-preloader /
          # wineserver) keep cwd=$T_real/home and/or open files under $T_real.
          if [[ -n "$lsof_bin" ]]; then
            [[ -d "$T_real/home" ]] && "$lsof_bin" -nP -t "$T_real/home" 2>/dev/null || true
            [[ -d "$T_real" ]] && "$lsof_bin" -nP -t +D "$T_real" 2>/dev/null || true
            for srv_dir in "$wine_srv_dir_real" "$wine_srv_dir"; do
              if [[ -n "$srv_dir" && -d "$srv_dir" ]]; then
                "$lsof_bin" -nP -t +D "$srv_dir" 2>/dev/null || true
                break
              fi
            done
          fi
          # Match any live process still in a test-private run_wine process group.
          if (( ''${#wine_pgids[@]} )); then
            while read -r pid pgid state; do
              [[ -n "$pid" && -n "$pgid" ]] || continue
              [[ "$state" == Z* ]] && continue
              for tracked in "''${wine_pgids[@]}"; do
                if [[ "$pgid" == "$tracked" ]]; then
                  printf '%s\n' "$pid"
                  break
                fi
              done
            done < <(ps -axo pid=,pgid=,state= 2>/dev/null || true)
          fi
          # Match any process whose command line still references this test's $T.
          pgrep -f -- "''${T//./\\.}/" 2>/dev/null || true
          if [[ "$T_real" != "$T" ]]; then
            pgrep -f -- "''${T_real//./\\.}/" 2>/dev/null || true
          fi
        } | while IFS= read -r pid; do
          case "$pid" in
            ""|*[!0-9]*|0|1) continue ;;
          esac
          if [[ "$pid" == "$self_pid" || "$pid" == "$cur_pid" ]]; then
            continue
          fi
          printf '%s\n' "$pid"
        done | sort -u
      }

      run_wine() {
        local pid child_pgid rc=0
        set -m
        (
          cd "$T_real/home"
          exec ${wineRunner}/bin/wc-hl-wine-runner "$T/run" "$@"
        ) &
        pid=$!
        set +m
        child_pgid=$(ps -o pgid= -p "$pid" 2>/dev/null | tr -d '[:space:]' || true)
        if [[ "$child_pgid" =~ ^[1-9][0-9]*$ && "$child_pgid" != "1" && "$child_pgid" != "$self_pgid" ]]; then
          wine_pgids+=("$child_pgid")
        elif [[ "$pid" =~ ^[1-9][0-9]*$ && "$pid" != "1" && "$pid" != "$self_pgid" ]]; then
          wine_pgids+=("$pid")
        fi
        wait "$pid" || rc=$?
        return "$rc"
      }

      cleanup() {
        local status=$?
        (( cleaned )) && exit "$status"
        cleaned=1
        set +e
        trap - EXIT INT TERM
        local pgid p pid srv_dir alive still_alive
        local -a leftovers=()

        # 1. Gracefully stop wineserver for this test's isolated WINEPREFIX and wait
        #    for it to finish tearing down Wine background services (services.exe, etc.).
        if [[ -d "$T/prefix" && -d "$T/run" ]]; then
          if HOME="$T/home" WINEPREFIX="$T/prefix" WINEDEBUG="-all" HL_TIMEOUT=5 \
               WAYLAND_DISPLAY=__disabled__ \
               ${wineRunner}/bin/wc-hl-wine-runner "$T/run" ${winePkg}/bin/wineserver -k </dev/null >/dev/null 2>&1; then
            HOME="$T/home" WINEPREFIX="$T/prefix" WINEDEBUG="-all" HL_TIMEOUT=5 \
              WAYLAND_DISPLAY=__disabled__ \
              ${wineRunner}/bin/wc-hl-wine-runner "$T/run" ${winePkg}/bin/wineserver -w </dev/null >/dev/null 2>&1 || \
            HOME="$T/home" WINEPREFIX="$T/prefix" WINEDEBUG="-all" HL_TIMEOUT=5 \
              WAYLAND_DISPLAY=__disabled__ \
              ${wineRunner}/bin/wc-hl-wine-runner "$T/run" ${winePkg}/bin/wineserver -k9 </dev/null >/dev/null 2>&1 || true
          fi
        fi

        # 2. Terminate tracked process groups, fixture daemons, and any remaining
        #    orphaned Wine/hl processes (such as detached services.exe / wine-preloader)
        #    belonging strictly to this test's temporary $T.
        if (( ''${#wine_pgids[@]} )); then
          for pgid in "''${wine_pgids[@]}"; do
            [[ "$pgid" =~ ^[1-9][0-9]*$ && "$pgid" != "1" && "$pgid" != "$self_pgid" ]] && kill -TERM -- "-$pgid" 2>/dev/null || true
          done
        fi
        for p in "$comp" "$broker"; do
          [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -TERM "$p" 2>/dev/null || true
        done
        while IFS= read -r pid; do
          [[ -n "$pid" ]] && leftovers+=("$pid")
        done < <(collect_test_pids)
        if (( ''${#leftovers[@]} )); then
          kill -TERM -- "''${leftovers[@]}" 2>/dev/null || true
        fi

        local _i
        for (( _i = 0; _i < 20; _i++ )); do
          alive=0
          for p in "$comp" "$broker"; do
            [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -0 "$p" 2>/dev/null && alive=1
          done
          leftovers=()
          while IFS= read -r pid; do
            [[ -n "$pid" ]] && leftovers+=("$pid")
          done < <(collect_test_pids)
          if (( ''${#leftovers[@]} )); then
            alive=1
            kill -TERM -- "''${leftovers[@]}" 2>/dev/null || true
          fi
          (( alive == 0 )) && break
          sleep 0.1
        done

        # 3. Force-kill any stragglers that ignored SIGTERM (e.g. wedged wine-preloader
        #    or services.exe) and re-verify until zero processes for $T remain.
        for (( _i = 0; _i < 5; _i++ )); do
          still_alive=0
          if (( ''${#wine_pgids[@]} )); then
            for pgid in "''${wine_pgids[@]}"; do
              [[ "$pgid" =~ ^[1-9][0-9]*$ && "$pgid" != "1" && "$pgid" != "$self_pgid" ]] && kill -KILL -- "-$pgid" 2>/dev/null || true
            done
          fi
          for p in "$comp" "$broker"; do
            if [[ "$p" =~ ^[1-9][0-9]*$ ]] && kill -0 "$p" 2>/dev/null; then
              kill -KILL "$p" 2>/dev/null || true
              still_alive=1
            fi
          done
          leftovers=()
          while IFS= read -r pid; do
            [[ -n "$pid" ]] && leftovers+=("$pid")
          done < <(collect_test_pids)
          if (( ''${#leftovers[@]} )); then
            kill -KILL -- "''${leftovers[@]}" 2>/dev/null || true
            still_alive=1
          fi
          (( still_alive == 0 )) && break
          sleep 0.1
        done

        for p in "$comp" "$broker"; do
          [[ "$p" =~ ^[1-9][0-9]*$ ]] && wait "$p" 2>/dev/null || true
        done
        if [[ "$status" -ne 0 ]]; then
          for f in broker.log comp.log ver.err probe-i386.err probe-x86_64.err; do
            if [[ -s "$T/$f" ]]; then
              echo "=== $f (tail) ===" >&2
              tail -n 30 "$T/$f" >&2 || true
            fi
          done
        fi
        for srv_dir in "$wine_srv_dir_real" "$wine_srv_dir"; do
          if [[ -n "$srv_dir" && "$srv_dir" == */.wine-*/server-* && -d "$srv_dir" && ! -L "$srv_dir" && -O "$srv_dir" ]]; then
            find "$srv_dir" -depth -delete 2>/dev/null || true
          fi
        done
        if [[ -n "$T" && "$T" == /tmp/hl-wine-test.* && ! -L "$T" ]]; then
          rm -rf -- "$T"
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 130' INT
      trap 'exit 143' TERM

      ${lib.optionalString (gpuFixtureTools != null && kosmickrisp != null) ''
      # Start isolated headless KosmicKrisp sv-gpu so Wine's Mesa Zink / EGL
      # initializes cleanly without opening any macOS window (WAYLAND_DISPLAY=__disabled__).
      ${gpuFixtureTools}/bin/wc-broker serve --socket "$T/broker.sock" --keys "$T/keys" --no-default-devices >"$T/broker.log" 2>&1 & broker=$!
      for _ in $(seq 1 50); do [[ -S "$T/broker.sock" ]] && break; kill -0 "$broker" 2>/dev/null || break; sleep 0.1; done
      [[ -S "$T/broker.sock" ]] || { echo "wc-broker did not become ready" >&2; exit 1; }
      (
        export TMPDIR="$T" WC_MAC_ROLE=main WC_MAC_ROUTER_NO_EXIT=1 WC_HL_MACOS_APP_SEPARATION=0 WC_BROKER="$T/broker.sock"
        export WC_MAC_MACH_SERVICE="org.waycompose.hlwinetest.$$.main"
        export WC_GPU_SECTIONS="org.waycompose.hlwinetest.$$.sections" XDG_RUNTIME_DIR="$T/run"
        export SV_VULKAN_LOADER="${native.vulkan-loader}/lib/libvulkan.1.dylib"
        export VK_DRIVER_FILES="${kosmickrisp}/share/vulkan/icd.d/kosmickrisp_mesa_icd.aarch64.json"
        export VK_ICD_FILENAMES="$VK_DRIVER_FILES"
        exec ${gpuFixtureTools}/bin/sv-guest wayland --socket wayland-0 --timeout 150 --with-gpu hl-local \
          --runtime "$T/run" --socket "$T/run/sv-gpu" --bell "$T/run/sv-gpu.bell"
      ) >"$T/comp.log" 2>&1 & comp=$!
      for _ in $(seq 1 120); do
        [[ -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] && break
        kill -0 "$comp" 2>/dev/null || break
        sleep 0.1
      done
      [[ -S "$T/run/sv-gpu" && -S "$T/run/sv-gpu.relay" ]] || {
        echo "sv-guest did not create sv-gpu + sv-gpu.relay" >&2
        exit 1
      }
      ''}

      export HOME="$T/home" WINEPREFIX="$T/prefix" WINEDEBUG="-all" HL_TIMEOUT=60 WAYLAND_DISPLAY=__disabled__
      export WINEDLLOVERRIDES="''${WINEDLLOVERRIDES:-mscoree,mshtml=}"
      run_wine ${winePkg}/bin/wine --version </dev/null >"$T/version.out"
      ver=$(tr -d '\r' <"$T/version.out")
      echo "Wine version: $ver"
      grep -q 'wine-11' <<<"$ver"
      run_wine ${winePkg}/bin/wine cmd /c ver </dev/null >"$T/ver.out" 2>"$T/ver.err"
      out=$(tr -d '\r' <"$T/ver.out")
      echo "cmd /c ver: $out"
      grep -qi 'Microsoft Windows' <<<"$out"
      ${lib.optionalString (wineTestExes != null) ''
      run_probe() {
        local arch="$1"
        local bits="$2"
        local exe="$3"
        local stdout_log="$T/probe-$arch.out"
        local stderr_log="$T/probe-$arch.err"
        local rc=0
        run_wine \
          ${winePkg}/bin/wine "$exe" --auto-exit-ms 500 \
          </dev/null >"$stdout_log" 2>"$stderr_log" || rc=$?
        local clean_out
        clean_out=$(tr -d '\r' <"$stdout_log")
        echo "probe-$arch (rc=$rc): $clean_out"
        grep -q "HL_WINE_PROBE_START arch=$arch ptr_bits=$bits" <<<"$clean_out"
        if [[ "$rc" -ne 0 ]]; then
          if ! grep -q "HL_WINE_PROBE_ERROR CreateWindowExA failed" "$stderr_log"; then
            cat "$stderr_log" >&2
            return "$rc"
          fi
        fi
      }
      run_probe i386 32 "${wineTestExes}/bin/probe-i386.exe"
      run_probe x86_64 64 "${wineTestExes}/bin/probe-x86_64.exe"
      ''}
      ${liveIdleCpuHelper}
      wc_check_live_idle_cpu "hl-wine-headless"
      echo "HYPERLINUX_WINE_WOW64_PASS"
    '';
  };

  testWineHeadless = pkgs.runCommand "darwin-subsystem-linux-wine-test" { } ''
    mkdir -p "$out/bin"
    cp ${testWineHeadlessScript} "$out/bin/darwin-subsystem-linux-wine-test"
    chmod +x "$out/bin/darwin-subsystem-linux-wine-test"
    ${lib.optionalString (wineTestExes != null) ''
      mkdir -p "$out/share/wine-probes"
      cp ${wineTestExes}/bin/probe-i386.exe "$out/share/wine-probes/probe-i386.exe"
      cp ${wineTestExes}/bin/probe-x86_64.exe "$out/share/wine-probes/probe-x86_64.exe"
    ''}
    cp ${upstreamRoots} "$out/upstream-roots"
  '';
in {
  inherit
    wineFex
    winePkg
    fexWineDlls
    wineTestExes
    wineSysroot
    wineRunner
    wineLauncher
    testWineHeadless
    upstreamRoots;
  wineApp = {
    type = "app";
    program = "${wineLauncher}/bin/darwin-subsystem-linux-wine";
  };
}
