# Build this launcher on Linux. All runtime dependencies marked native* are
# Darwin outputs, guest* are Linux ELF outputs. No package is built on a Mac.
{ pkgs, guestPkgs, nativeBash, hl, hlContainerTools ? null, hostTools ? null, sessionServices, compositor,
  guestIcd,
  guestMesa ? guestPkgs.callPackage ./mesa-zink-va.nix { },
  # A distribution's /etc/fonts/fonts.conf; fontconfig's compiled default path.
  fontsConf ? null }:
{ name, program, guestPackages ? [ ], waylandSocket ? "wayland-0", gpuSocket ? "sv-gpu",
  defaultArgs ? [ ], timeout ? null }:
assert pkgs.lib.assertMsg (builtins.match "[A-Za-z0-9][A-Za-z0-9._-]*" name != null)
  "Hyper Linux app name must be path-safe";
assert pkgs.lib.assertMsg (builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" waylandSocket != null && waylandSocket != "." && waylandSocket != "..")
  "Hyper Linux waylandSocket must be a safe filename";
assert pkgs.lib.assertMsg (builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" gpuSocket != null && gpuSocket != "." && gpuSocket != "..")
  "Hyper Linux gpuSocket must be a safe filename";
assert pkgs.lib.assertMsg (timeout == null || (builtins.isInt timeout && timeout >= 0))
  "Hyper Linux timeout must be null or a non-negative integer";
assert pkgs.lib.assertMsg (guestPkgs.stdenv.hostPlatform.system == "aarch64-linux")
  "Hyper Linux applications require ARM64 Linux packages";
let
  lib = pkgs.lib;
  closure = pkgs.closureInfo {
    rootPaths = [ program guestIcd guestMesa guestPkgs.glibc guestPkgs.cacert guestPkgs.cacert.hashed guestPkgs.iana-etc ] ++ guestPackages;
  };
  root = pkgs.runCommand "${name}-hl-sysroot" { } (''
    mkdir -p "$out/lib" "$out/Users" "$out/Applications" "$out/Volumes" "$out/dev/dri" "$out/sys/dev/char" "$out/sys/class/drm" \
      "$out/sys/bus/pci/devices" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/card0" \
      "$out/sys/devices/pci0000:00/0000:00:02.0/drm/renderD128"
    # The native /dev registry supplies the character-device identity and
    # operations; this directory supplies ordinary libdrm enumeration.
    # Expose both card0 (226:0) and renderD128 (226:128) so Mesa's
    # EGL_DRM_DEVICE_FILE_EXT matches libdrm (silencing Firefox gfxtest's
    # "Cannot find DRM device" warning and populating MESA_VENDOR_ID/DEVICE_ID).
    touch "$out/dev/dri/card0" "$out/dev/dri/renderD128"
    pci="$out/sys/devices/pci0000:00/0000:00:02.0"
    printf '0x106b\n' > "$pci/vendor"
    printf '0x0064\n' > "$pci/device"
    printf '0x106b\n' > "$pci/subsystem_vendor"
    printf '0x0064\n' > "$pci/subsystem_device"
    printf '0x030000\n' > "$pci/class"
    printf '0x00\n' > "$pci/revision"
    printf '1\n' > "$pci/boot_vga"
    printf 'DRIVER=svdrm\nPCI_ID=106B:0064\nPCI_SUBSYS_ID=106B:0064\nPCI_SLOT_NAME=0000:00:02.0\n' > "$pci/uevent"
    printf '226:0\n' > "$pci/drm/card0/dev"
    printf 'MAJOR=226\nMINOR=0\nDEVNAME=dri/card0\nDEVTYPE=drm_minor\n' > "$pci/drm/card0/uevent"
    printf '226:128\n' > "$pci/drm/renderD128/dev"
    printf 'MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n' > "$pci/drm/renderD128/uevent"
    ln -s ../../../bus/pci "$pci/subsystem"
    ln -s ../.. "$pci/drm/card0/device"
    ln -s ../../../../../class/drm "$pci/drm/card0/subsystem"
    ln -s ../.. "$pci/drm/renderD128/device"
    ln -s ../../../../../class/drm "$pci/drm/renderD128/subsystem"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/dev/char/226:0"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/card0 "$out/sys/class/drm/card0"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/dev/char/226:128"
    ln -s ../../devices/pci0000:00/0000:00:02.0/drm/renderD128 "$out/sys/class/drm/renderD128"
    ln -s ../../../devices/pci0000:00/0000:00:02.0 "$out/sys/bus/pci/devices/0000:00:02.0"
    # This reference list keeps the complete ELF closure in the store. The
    # runtime binds /nix/store read-only at its original absolute path, so
    # PT_INTERP and DT_RUNPATH remain valid without flattening or patching ELF.
    cp ${closure}/store-paths "$out/store-paths"
    ln -s ${guestPkgs.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    # Driver discovery the way NixOS provides it, so unchanged applications and
    # their stock loaders find the drivers without environment variables:
    # libglvnd's EGL vendor directory, the Vulkan loader's
    # /run/opengl-driver/share/vulkan/icd.d, libgbm's backend directory and
    # libva's driver directory. libva names the VA driver after the DRM
    # driver (svdrm); that file is Mesa's unchanged VA frontend.
    drivers="$out/run/opengl-driver"
    mkdir -p "$drivers/share/glvnd/egl_vendor.d" "$drivers/share/vulkan/icd.d" \
      "$drivers/lib/gbm" "$drivers/lib/dri" \
      "$out/etc/glvnd/egl_vendor.d" "$out/etc/vulkan/icd.d"
    ln -s ${guestMesa}/share/glvnd/egl_vendor.d/50_mesa.json "$drivers/share/glvnd/egl_vendor.d/"
    ln -s ${guestIcd}/share/vulkan/icd.d/sv_icd.json "$drivers/share/vulkan/icd.d/"
    ln -s ${guestMesa}/share/glvnd/egl_vendor.d/50_mesa.json "$out/etc/glvnd/egl_vendor.d/"
    ln -s ${guestIcd}/share/vulkan/icd.d/sv_icd.json "$out/etc/vulkan/icd.d/"
    ln -s ${guestMesa}/lib/gbm/dri_gbm.so "$drivers/lib/gbm/"
    ln -s ${guestMesa}/lib/dri/zink_drv_video.so "$drivers/lib/dri/"
    ln -s ${guestMesa}/lib/dri/zink_drv_video.so "$drivers/lib/dri/svdrm_drv_video.so"
    # Mesa's loader reads /etc/drirc before its PCI table, which would name
    # virtio_gpu for this device. Gallium's only driver for it is Zink.
    cat > "$out/etc/drirc" <<'EOF'
    <driconf>
      <device driver="loader" kernel_driver="svdrm">
        <application name="all">
          <option name="dri_driver" value="zink"/>
        </application>
      </device>
    </driconf>
    EOF
    cat > "$out/etc/hosts" <<'EOF'
    127.0.0.1 localhost
    ::1 localhost
    EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    hosts: files dns
    EOF
    mkdir -p "$out/etc/ssl/certs" "$out/etc/pki/tls/certs" "$out/etc/cups" "$out/run/cups"
    cat > "$out/etc/cups/client.conf" <<'EOF'
    ServerName /run/cups/cups.sock
    EOF
    ln -s ${guestPkgs.cacert.hashed}/etc/ssl/certs/* "$out/etc/ssl/certs/"
    ln -s ${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-certificates.crt"
    ln -s ${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-bundle.crt"
    ln -s ${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/pki/tls/certs/ca-bundle.crt"
    ln -s ${guestPkgs.iana-etc}/etc/services "$out/etc/services"
    ln -s ${guestPkgs.iana-etc}/etc/protocols "$out/etc/protocols"
    touch "$out/etc/passwd" "$out/etc/group" "$out/etc/resolv.conf"
  '' + lib.optionalString (fontsConf != null) ''
    mkdir -p "$out/etc/fonts"
    ln -s ${fontsConf} "$out/etc/fonts/fonts.conf"
  '');
  # The product and bounded fixtures use the same environment and bind list.
  # The session directory is supplied by the caller; services remain owned by
  # the product launcher, so a fixture can use private endpoints.
  runner = pkgs.writeTextFile {
    name = "${name}-runner";
    executable = true;
    destination = "/bin/${name}-runner";
    text = ''
      #!${nativeBash}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      uid=$(id -u)
      gid=$(id -g)
      user=$(id -un)
      group=$(id -gn)
      [[ -d "$session" && ! -L "$session" && -O "$session" ]]
      [[ ! -L "$session/tmp" && ! -L "$session/shm" ]]
      mkdir -p "$session/tmp" "$session/shm"
      passwd_tmp=$(mktemp "$session/.passwd.XXXXXX")
      printf 'root:x:0:0:root:/var/root:/bin/sh\n%s:x:%s:%s:%s:%s:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n' \
        "$user" "$uid" "$gid" "$user" "$HOME" > "$passwd_tmp" || { rm -f -- "$passwd_tmp"; exit 1; }
      chmod 644 "$passwd_tmp"
      mv -f -- "$passwd_tmp" "$session/passwd"
      group_tmp=$(mktemp "$session/.group.XXXXXX")
      printf 'root:x:0:\n%s:x:%s:%s\nnogroup:x:65534:\n' \
        "$group" "$gid" "$user" > "$group_tmp" || { rm -f -- "$group_tmp"; exit 1; }
      chmod 644 "$group_tmp"
      mv -f -- "$group_tmp" "$session/group"
      guest_runtime="/run/user/$uid"
      guest_cwd="$PWD"
      if [[ "$guest_cwd" == /private/tmp || "$guest_cwd" == /private/tmp/* ]]; then
        guest_cwd="''${guest_cwd#/private}"
      fi
      case "$guest_cwd" in
        "$HOME"|"$HOME"/*|/Users|/Users/*|/Applications|/Applications/*|/Volumes|/Volumes/*|/tmp|/tmp/*|/nix/store|/nix/store/*|"$session"|"$session"/*|/) ;;
        *) guest_cwd="$HOME" ;;
      esac
      unset DISPLAY XAUTHORITY DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES
      export USER="$user" LOGNAME="$user"
      export XDG_RUNTIME_DIR="$guest_runtime" TMPDIR=/tmp
      export WAYLAND_DISPLAY=${lib.escapeShellArg waylandSocket}
      export XDG_SESSION_TYPE=wayland XDG_CURRENT_DESKTOP=waycompose
      export GDK_BACKEND=wayland QT_QPA_PLATFORM=wayland SDL_VIDEODRIVER=wayland MOZ_ENABLE_WAYLAND=1 NIXOS_OZONE_WL=1
      export EGL_PLATFORM=wayland
      # Default to standard Wayland SSD handled by wc-compositor with zero
      # mutation of XDG_CONFIG_HOME or user Firefox profiles. Folded macOS
      # traffic-light tabs are strictly opt-in via WC_MAC_FOLD_BUTTONS=1.
      fold_buttons="''${WC_MAC_FOLD_BUTTONS:-0}"
      fold_buttons="''${fold_buttons#"''${fold_buttons%%[![:space:]]*}"}"
      fold_buttons="''${fold_buttons%"''${fold_buttons##*[![:space:]]}"}"
      fold_buttons="''${fold_buttons,,}"
      mac_tabs_active=0
      case "$fold_buttons" in
        on|1|true|yes) mac_tabs_active=1 ;;
      esac
      if [[ "''${MOZ_GTK_TITLEBAR_DECORATION:-}" == "none" ]]; then
        mac_tabs_active=0
      fi
      if [[ "$mac_tabs_active" == "1" ]]; then
        export MOZ_GTK_TITLEBAR_DECORATION="''${MOZ_GTK_TITLEBAR_DECORATION:-client}"
      fi
      real_xdg_config="''${XDG_CONFIG_HOME:-$HOME/.config}"
      guest_real_xdg_config="$real_xdg_config"
      if [[ "$guest_real_xdg_config" == /private/tmp || "$guest_real_xdg_config" == /private/tmp/* ]]; then
        guest_real_xdg_config="''${guest_real_xdg_config#/private}"
      fi
      is_firefox=0
      if [[ $# -gt 0 ]]; then
        case "''${1##*/}" in
          firefox|firefox-*|.firefox-wrapped) is_firefox=1 ;;
        esac
      fi
      xdg_dir_binds=()
      xdg_dir_bind_count=0
      if [[ "$mac_tabs_active" == "1" ]]; then
        # Session-private XDG_CONFIG_HOME overlay (§91.8 / §103.8): bind-mount
        # real config subdirectories (especially ~/.config/mozilla) directly
        # into $guest_runtime/xdg-config/<dir> so SQLite / mozStorage never
        # traverse cross-mount symlinks (SQLITE_OK_SYMLINK / O_RESOLVE_BENEATH),
        # while overriding only gtk-{3,4}.0's settings.ini and gtk.css
        # (80 pt left reservation for macOS AppKit folded traffic lights).
        xdg_overlay="$session/xdg-config"
        mkdir -p "$xdg_overlay/gtk-3.0" "$xdg_overlay/gtk-4.0"
        if [[ "$real_xdg_config" == "$xdg_overlay" || "$real_xdg_config" == "$guest_runtime/xdg-config" ]]; then
          real_xdg_config="$HOME/.config"
          guest_real_xdg_config="$real_xdg_config"
        fi
        if [[ "$is_firefox" == "1" && ! -d "$HOME/.mozilla" && ! -e "$real_xdg_config/mozilla" ]]; then
          mkdir -p "$real_xdg_config/mozilla" 2>/dev/null || true
        fi
        if [[ -d "$real_xdg_config" ]]; then
          if [[ -d "$real_xdg_config/mozilla" && ! -L "$real_xdg_config/mozilla" && "$real_xdg_config" != *:* ]]; then
            [[ -L "$xdg_overlay/mozilla" ]] && rm -f -- "$xdg_overlay/mozilla"
            mkdir -p -- "$xdg_overlay/mozilla"
            xdg_dir_binds+=(--bind "$real_xdg_config/mozilla:$guest_runtime/xdg-config/mozilla")
            xdg_dir_bind_count=$((xdg_dir_bind_count + 1))
          fi
          for entry in "$real_xdg_config"/* "$real_xdg_config"/.[!.]* "$real_xdg_config"/..?*; do
            [[ -e "$entry" || -L "$entry" ]] || continue
            base="''${entry##*/}"
            case "$base" in
              gtk-3.0|gtk-4.0) continue ;;
              mozilla)
                if [[ -d "$real_xdg_config/mozilla" && ! -L "$real_xdg_config/mozilla" && "$real_xdg_config" != *:* ]]; then
                  continue
                fi
                ;;
            esac
            if [[ -d "$entry" && ! -L "$entry" && "$entry" != *:* && "$base" != *:* && "$xdg_dir_bind_count" -lt 32 ]]; then
              [[ -L "$xdg_overlay/$base" ]] && rm -f -- "$xdg_overlay/$base"
              mkdir -p -- "$xdg_overlay/$base"
              xdg_dir_binds+=(--bind "$entry:$guest_runtime/xdg-config/$base")
              xdg_dir_bind_count=$((xdg_dir_bind_count + 1))
            else
              if [[ -d "$xdg_overlay/$base" && ! -L "$xdg_overlay/$base" ]]; then
                rmdir -- "$xdg_overlay/$base" 2>/dev/null || true
              fi
              if [[ ! -d "$xdg_overlay/$base" || -L "$xdg_overlay/$base" ]]; then
                ln -sfn -- "$guest_real_xdg_config/$base" "$xdg_overlay/$base"
              fi
            fi
          done
        fi
        for gtk_ver in gtk-3.0 gtk-4.0; do
          mkdir -p "$xdg_overlay/$gtk_ver"
          if [[ -d "$real_xdg_config/$gtk_ver" ]]; then
            for entry in "$real_xdg_config/$gtk_ver"/* "$real_xdg_config/$gtk_ver"/.[!.]* "$real_xdg_config/$gtk_ver"/..?*; do
              [[ -e "$entry" || -L "$entry" ]] || continue
              base="''${entry##*/}"
              case "$base" in
                gtk.css|settings.ini) continue ;;
              esac
              ln -sfn -- "$guest_real_xdg_config/$gtk_ver/$base" "$xdg_overlay/$gtk_ver/$base"
            done
          fi
          gtk_css_tmp=$(mktemp "$xdg_overlay/$gtk_ver/.gtk.css.XXXXXX")
          {
            if [[ -f "$real_xdg_config/$gtk_ver/gtk.css" && "$guest_real_xdg_config" != *$'\n'* ]]; then
              css_import_path="$guest_real_xdg_config/$gtk_ver/gtk.css"
              css_import_path="''${css_import_path//\\/\\\\}"
              css_import_path="''${css_import_path//\"/\\\"}"
              printf '@import url("file://%s");\n' "$css_import_path"
            fi
            printf '%s\n' \
              '/* waycompose: mac-tabs folded titlebar reservation (§82 / §103.8).' \
              '   macOS draws close, minimise and zoom in the top-left 80 pt of a folded' \
              '   title bar; GTK header bars leave that corner empty and draw no buttons. */' \
              'headerbar {' \
              '  padding-left: 80px;' \
              '  border-top-left-radius: 0;' \
              '  border-top-right-radius: 0;' \
              '}' \
              'headerbar windowcontrols, headerbar .titlebutton {' \
              '  opacity: 0;' \
              '}'
          } > "$gtk_css_tmp" || { rm -f -- "$gtk_css_tmp"; exit 1; }
          chmod 644 "$gtk_css_tmp"
          mv -f -- "$gtk_css_tmp" "$xdg_overlay/$gtk_ver/gtk.css"

          settings_tmp=$(mktemp "$xdg_overlay/$gtk_ver/.settings.ini.XXXXXX")
          if [[ -f "$real_xdg_config/$gtk_ver/settings.ini" ]]; then
            awk '
              BEGIN { wrote = 0 }
              /^[[:space:]]*gtk-decoration-layout[[:space:]]*=/ { next }
              /^\[Settings\][[:space:]]*$/ {
                print
                if (!wrote) { print "gtk-decoration-layout=:"; wrote = 1 }
                next
              }
              { print }
              END {
                if (!wrote) {
                  print "[Settings]"
                  print "gtk-decoration-layout=:"
                }
              }
            ' "$real_xdg_config/$gtk_ver/settings.ini" > "$settings_tmp" || { rm -f -- "$settings_tmp"; exit 1; }
          else
            printf '[Settings]\ngtk-decoration-layout=:\n' > "$settings_tmp" || { rm -f -- "$settings_tmp"; exit 1; }
          fi
          chmod 644 "$settings_tmp"
          mv -f -- "$settings_tmp" "$xdg_overlay/$gtk_ver/settings.ini"
        done
        export XDG_CONFIG_HOME="$guest_runtime/xdg-config"
      fi
      sync_firefox_profile() {
        local prof="$1"
        local enable="$2"
        local pulse_ok="$3"
        [[ -d "$prof" && -w "$prof" ]] || return 0
        local stage=""
        local need_userjs=0
        if [[ "$enable" == "1" ]]; then
          need_userjs=1
        fi
        if [[ "$need_userjs" == "1" ]] || { [[ -f "$prof/user.js" ]] && grep -qF '// BEGIN waycompose mac-tabs managed preferences' "$prof/user.js"; }; then
          stage=$(mktemp "$prof/.wc-userjs.XXXXXX") || return 0
          if [[ -f "$prof/user.js" ]]; then
            cp -p "$prof/user.js" "$stage" 2>/dev/null || true
            awk '
              { line[NR] = $0 }
              END {
                for (i = 1; i <= NR; i++) {
                  if (line[i] == "// BEGIN waycompose mac-tabs managed preferences") {
                    stop = 0
                    for (j = i + 1; j <= NR; j++) {
                      if (line[j] == "// END waycompose mac-tabs managed preferences") {
                        stop = j
                        break
                      }
                    }
                    if (stop) { i = stop; continue }
                  }
                  print line[i]
                }
              }
            ' "$prof/user.js" > "$stage" || { rm -f "$stage"; return 0; }
          fi
          if [[ "$need_userjs" == "1" ]]; then
            {
              printf '%s\n' '// BEGIN waycompose mac-tabs managed preferences'
              if [[ "$enable" == "1" ]]; then
                printf '%s\n' \
                  'user_pref("browser.tabs.inTitlebar", 1);' \
                  'user_pref("ui.GtkCSDMinimizeButton", 0);' \
                  'user_pref("ui.GtkCSDMaximizeButton", 0);' \
                  'user_pref("ui.GtkCSDCloseButton", 0);' \
                  'user_pref("toolkit.legacyUserProfileCustomizations.stylesheets", true);'
              fi
              printf '%s\n' '// END waycompose mac-tabs managed preferences'
            } >> "$stage"
            mv -f "$stage" "$prof/user.js"
          elif [[ -s "$stage" ]]; then
            mv -f "$stage" "$prof/user.js"
          else
            rm -f "$stage" "$prof/user.js"
          fi
        fi

        if [[ "$enable" == "1" ]] || { [[ -f "$prof/chrome/userChrome.css" ]] && grep -qF '/* BEGIN waycompose mac-tabs */' "$prof/chrome/userChrome.css"; }; then
          mkdir -p "$prof/chrome" 2>/dev/null || return 0
          stage=$(mktemp "$prof/chrome/.wc-userchrome.XXXXXX") || return 0
          if [[ -f "$prof/chrome/userChrome.css" ]]; then
            cp -p "$prof/chrome/userChrome.css" "$stage" 2>/dev/null || true
            awk '
              { line[NR] = $0 }
              END {
                for (i = 1; i <= NR; i++) {
                  if (line[i] == "/* BEGIN waycompose mac-tabs */") {
                    stop = 0
                    for (j = i + 1; j <= NR; j++) {
                      if (line[j] == "/* END waycompose mac-tabs */") {
                        stop = j
                        break
                      }
                    }
                    if (stop) { i = stop; continue }
                  }
                  print line[i]
                }
              }
            ' "$prof/chrome/userChrome.css" > "$stage" || { rm -f "$stage"; return 0; }
          fi
          if [[ "$enable" == "1" ]]; then
            printf '%s\n' \
              '/* BEGIN waycompose mac-tabs */' \
              '/* Reserve top-left 80 pt for macOS AppKit folded traffic lights (§82 / §103.8)' \
              '   and suppress duplicate Linux CSD window buttons. */' \
              ':root {' \
              '  --tab-min-height: 29px !important;' \
              '  --tab-margin-block: 1px !important;' \
              '}' \
              ':root:not([inFullscreen]) #TabsToolbar {' \
              '  padding-inline-start: 80px !important;' \
              '}' \
              ':root:not([inFullscreen]) #TabsToolbar .titlebar-spacer[type="pre-tabs"] {' \
              '  display: none !important;' \
              '}' \
              '#TabsToolbar .titlebar-buttonbox-container {' \
              '  display: none !important;' \
              '}' \
              '/* END waycompose mac-tabs */' >> "$stage"
            mv -f "$stage" "$prof/chrome/userChrome.css"
          elif [[ -s "$stage" ]]; then
            mv -f "$stage" "$prof/chrome/userChrome.css"
          else
            rm -f "$stage" "$prof/chrome/userChrome.css"
          fi
        fi
      }
      has_pulse=0
      if [[ -S "$session/pulse/native" ]]; then
        has_pulse=1
      fi
      if [[ "$is_firefox" == "1" && "$mac_tabs_active" == "1" ]]; then
        ff_profiles=()
        prev_is_profile=0
        for arg in "$@"; do
          if [[ "$prev_is_profile" == "1" ]]; then
            if [[ "$mac_tabs_active" == "1" || "$has_pulse" == "0" ]]; then
              mkdir -p -- "$arg" 2>/dev/null || true
            fi
            ff_profiles+=("$arg")
            prev_is_profile=0
            continue
          fi
          case "$arg" in
            --) break ;;
            -profile|--profile) prev_is_profile=1 ;;
            -profile=*|--profile=*)
              p="''${arg#*=}"
              if [[ "$mac_tabs_active" == "1" || "$has_pulse" == "0" ]]; then
                mkdir -p -- "$p" 2>/dev/null || true
              fi
              ff_profiles+=("$p")
              ;;
          esac
        done
        for ff_root in "$HOME/.mozilla/firefox" "$real_xdg_config/mozilla/firefox"; do
          [[ -d "$ff_root" ]] || continue
          if [[ -f "$ff_root/profiles.ini" ]]; then
            while IFS= read -r p; do
              [[ -n "$p" ]] && ff_profiles+=("$p")
            done < <(FF_ROOT="$ff_root" awk '
              BEGIN { root = ENVIRON["FF_ROOT"] }
              function emit() {
                if (path != "") {
                  if (rel == "0" || substr(path, 1, 1) == "/") print path
                  else print root "/" path
                }
                path = ""; rel = "1"
              }
              /^\[/ { emit(); next }
              /^IsRelative=/ { sub(/^IsRelative=/, ""); sub(/\r$/, ""); rel = $0; next }
              /^Path=/ { sub(/^Path=/, ""); sub(/\r$/, ""); path = $0; next }
              END { emit() }
            ' "$ff_root/profiles.ini")
          fi
          for cand in "$ff_root"/*; do
            [[ -d "$cand" ]] || continue
            if [[ -f "$cand/prefs.js" || -f "$cand/times.json" || -f "$cand/compatibility.ini" || "''${cand##*/}" == *.default* ]]; then
              ff_profiles+=("$cand")
            fi
          done
        done
        seen_profiles="|"
        if [[ ''${#ff_profiles[@]} -gt 0 ]]; then
          for prof in "''${ff_profiles[@]}"; do
            [[ -d "$prof" ]] || continue
            [[ "$seen_profiles" == *"|$prof|"* ]] && continue
            seen_profiles="$seen_profiles$prof|"
            sync_firefox_profile "$prof" "$mac_tabs_active" "$has_pulse"
          done
        fi
      fi
      export DBUS_SESSION_BUS_ADDRESS="unix:path=$guest_runtime/bus"
      if [[ "$has_pulse" == "1" ]]; then
        export PULSE_SERVER="unix:$guest_runtime/pulse/native" PULSE_COOKIE="$guest_runtime/pulse/cookie"
      else
        unset PULSE_SERVER PULSE_COOKIE
      fi
      if [[ -S "$session/pipewire-0" ]]; then
        export PIPEWIRE_RUNTIME_DIR="$guest_runtime" PIPEWIRE_REMOTE="pipewire-0"
      fi
      # Graphics drivers are found through /run/opengl-driver and /etc/drirc
      # in the sysroot. What remains configures our own ICD and runtime.
      unset VK_DRIVER_FILES VK_ICD_FILENAMES MESA_LOADER_DRIVER_OVERRIDE GALLIUM_DRIVER \
        LIBGL_DRIVERS_PATH __EGL_VENDOR_LIBRARY_FILENAMES LIBVA_DRIVER_NAME LIBVA_DRIVERS_PATH LD_LIBRARY_PATH
      export SV_DRM_NODE=/dev/dri/renderD128
      export WC_HL_PRIME="$session/${waylandSocket}.prime"
      export WC_HL_RELAY="$session/${gpuSocket}.relay"
      export SV_SOCKET="$guest_runtime/${gpuSocket}"
      export SV_BELL="$guest_runtime/${gpuSocket}.bell"
      export SSL_CERT_FILE="${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
      export NIX_SSL_CERT_FILE="${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
      export SSL_CERT_DIR="/etc/ssl/certs"
      resolv_host=""
      if [[ -r /private/var/run/resolv.conf && -s /private/var/run/resolv.conf ]]; then
        resolv_host="/private/var/run/resolv.conf"
      else
        resolv_tmp=$(mktemp "$session/.resolv.conf.XXXXXX")
        if [[ -r /etc/resolv.conf && -s /etc/resolv.conf ]]; then
          cp /etc/resolv.conf "$resolv_tmp" 2>/dev/null || : > "$resolv_tmp"
        else
          : > "$resolv_tmp"
        fi
        if ! grep -q '^[[:space:]]*nameserver[[:space:]]' "$resolv_tmp" 2>/dev/null; then
          if command -v scutil >/dev/null 2>&1; then
            scutil --dns 2>/dev/null | awk '/nameserver\[[0-9]+\][[:space:]]*:/ { print "nameserver " $3 }' | awk '!seen[$0]++' > "$resolv_tmp" || true
          fi
        fi
        if ! grep -q '^[[:space:]]*nameserver[[:space:]]' "$resolv_tmp" 2>/dev/null; then
          printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$resolv_tmp" || { rm -f -- "$resolv_tmp"; exit 1; }
        fi
        chmod 644 "$resolv_tmp"
        mv -f -- "$resolv_tmp" "$session/resolv.conf"
        resolv_host="$session/resolv.conf"
      fi
      binds=(
        --bind "$session:$guest_runtime"
        --bind "$session/shm:/dev/shm"
        --bind "/tmp:/tmp"
        --bind "${root}/dev/dri:/dev/dri:ro"
        --bind "${root}/sys:/sys:ro"
        --bind "${root}/run/opengl-driver:/run/opengl-driver:ro"
        --bind "${root}/etc/vulkan:/etc/vulkan:ro"
        --bind "${root}/etc/glvnd:/etc/glvnd:ro"
        --bind "${root}/etc/drirc:/etc/drirc:ro"
        --bind "${root}/etc/hosts:/etc/hosts:ro"
        --bind "${root}/etc/nsswitch.conf:/etc/nsswitch.conf:ro"
        --bind "$resolv_host:/etc/resolv.conf:ro"
        --bind "${root}/etc/ssl:/etc/ssl:ro"
        --bind "${root}/etc/pki:/etc/pki:ro"
        --bind "${root}/etc/cups:/etc/cups:ro"
        --bind "${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro"
        --bind "${guestPkgs.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-bundle.crt:ro"
        --bind "${guestPkgs.iana-etc}/etc/services:/etc/services:ro"
        --bind "${guestPkgs.iana-etc}/etc/protocols:/etc/protocols:ro"
        --bind "$session/passwd:/etc/passwd:ro"
        --bind "$session/group:/etc/group:ro"
        --bind "/nix/store:/nix/store:ro"
      )
      [[ -d /Users ]] && binds+=(--bind "/Users:/Users")
      [[ -d /Applications ]] && binds+=(--bind "/Applications:/Applications:ro")
      [[ -d /Volumes ]] && binds+=(--bind "/Volumes:/Volumes")
      if [[ -d "$HOME" && "$HOME" != /tmp && "$HOME" != /tmp/* && "$HOME" != *:* ]]; then
        binds+=(--bind "$HOME:$HOME")
      fi
      dictation_host_dir="$HOME/Library/Application Support/org.dictationapi.dictation-api"
      if [[ -d "$dictation_host_dir" && "$dictation_host_dir" != *:* && ! -L "$session/dictation-api" ]]; then
        mkdir -p "$session/dictation-api"
        chmod 700 "$session/dictation-api" 2>/dev/null || true
        binds+=(--bind "$dictation_host_dir:$guest_runtime/dictation-api:ro")
        export DICTATION_API_HOME="$guest_runtime/dictation-api"
      fi
      if [[ ''${#xdg_dir_binds[@]} -gt 0 ]]; then
        binds+=("''${xdg_dir_binds[@]}")
      fi
      exec ${hl}/bin/hl ${lib.optionalString (timeout != null) "--timeout ${toString timeout}"} \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${root} \
        --guest-home "$HOME" --guest-cwd "$guest_cwd" \
        "''${binds[@]}" \
        "$@"
    '';
  };
  launcher = pkgs.writeTextFile {
    inherit name;
    executable = true;
    destination = "/bin/${name}";
    text = ''
      #!${nativeBash}/bin/bash
      set -euo pipefail
      uid=$(id -u)
      session="$HOME/Library/Caches/waycompose/session-$uid"
      ${sessionServices}/bin/wc-macos-session-services --ensure
      [[ -d "$session" && ! -L "$session" && -O "$session" && -f "$session/ready" ]] || {
        echo 'Hyper Linux native session services are not ready' >&2; exit 1;
      }
      ${compositor}/bin/wc-hl-compositor ensure "$session" ${lib.escapeShellArg waylandSocket} ${lib.escapeShellArg gpuSocket}
      [[ -S "$session/${waylandSocket}" && -S "$session/${gpuSocket}" ]] || {
        echo 'Hyper Linux Wayland/GPU endpoints are not ready' >&2; exit 1;
      }
      mkdir -p "$HOME/.local/state/waycompose/hl/${name}"
      ${lib.optionalString (hlContainerTools != null && hostTools != null) ''
      if [[ "''${WC_HL_MACOS_APP_SEPARATION:-1}" != "0" && "''${WC_HL_COMPOSITOR_MODE:-}" != "kwin" && -d "${program}/share/applications" ]]; then
        launcher_self="$0"
        case "$launcher_self" in
          /*) ;;
          */*) launcher_self="$(CDPATH= cd -- "$(dirname -- "$launcher_self")" && pwd)/$(basename -- "$launcher_self")" ;;
          *) launcher_self="$(command -v -- "$launcher_self" 2>/dev/null || echo "$launcher_self")" ;;
        esac
        icon_args=()
        [[ -d "${program}/share/icons" ]] && icon_args=(--linux-icon-dirs "${program}/share/icons")
        ${hlContainerTools}/bin/wc-hl-manager \
          --sync-linux-apps-once \
          --face-bin "${hostTools}/bin/sv-guest" \
          --linux-desktop-dirs "${program}/share/applications" \
          "''${icon_args[@]}" \
          --host-launcher "*=$launcher_self" || true
      fi
      ''}
      # Standalone apps run uncontained as a parallel Linux ELF view of macOS
      # (inheriting HL_CONTAINER_SOCKET only if the caller explicitly set it).
      exec ${runner}/bin/${name}-runner "$session" \
        ${lib.getExe program} ${lib.escapeShellArgs defaultArgs} "$@"
    '';
  };
in {
  inherit launcher runner root closure;
  app = { type = "app"; program = "${launcher}/bin/${name}"; };
}
