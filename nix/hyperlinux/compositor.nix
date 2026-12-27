# Native Darwin user service, generated on the Linux build machine.
{ pkgs, nativeBash, nativeHostTools, nativeBrokerTools, nativeDriverManifest, nativeVulkanLoader }:
let
  label = "org.waycompose.hyperlinux";
  brokerLabel = "org.waycompose.hyperlinux-broker";
  compositorRunner = pkgs.writeTextFile {
    name = "wc-hl-compositor-run";
    executable = true;
    destination = "/bin/wc-hl-compositor-run";
    text = ''
      #!${nativeBash}/bin/bash
      set -euo pipefail
      ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      runtime=$1 wayland=$2 gpu=$3
      mkdir -p "$runtime/kosmickrisp-shader-cache"
      chmod 700 "$runtime/kosmickrisp-shader-cache"
      export MESA_SHADER_CACHE_DIR="$runtime/kosmickrisp-shader-cache"
      rm -f "$runtime/$wayland" "$runtime/$wayland.lock" "$runtime/$wayland.prime" \
            "$runtime/$gpu" "$runtime/$gpu.bell" "$runtime/$gpu.relay"
      exec ${nativeHostTools}/bin/sv-guest wayland --nested-compositor-globals \
        --timeout 31536000 --socket "$wayland" --with-gpu hl-local \
        --runtime "$runtime" --socket "$runtime/$gpu" --bell "$runtime/$gpu.bell"
    '';
  };
in pkgs.writeTextFile {
  name = "wc-hl-compositor";
  executable = true;
  destination = "/bin/wc-hl-compositor";
  text = ''
    #!${nativeBash}/bin/bash
    set -euo pipefail
    [[ $# == 4 && "$1" == ensure ]] || { echo 'usage: wc-hl-compositor ensure RUNTIME WAYLAND_NAME GPU_NAME' >&2; exit 2; }
    runtime=$2 wayland=$3 gpu=$4
    uid=$(id -u)
    [[ -d "$runtime" && -O "$runtime" && ! -L "$runtime" ]] || exit 1
    [[ "$wayland" != */* && "$gpu" != */* && -n "$wayland" && -n "$gpu" ]] || exit 2
    label=${label}
    broker_label=${brokerLabel}
    domain="gui/$uid"

    perl_bin=/usr/bin/perl
    [[ -x "$perl_bin" ]] || perl_bin=$(command -v perl 2>/dev/null || true)

    probe_unix_sockets() {
      [[ -n "$perl_bin" ]] || return 1
      "$perl_bin" -MIO::Socket::UNIX -e '
        for my $p (@ARGV) {
          -S $p or exit 1;
          my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM, Peer => $p, Timeout => 1) or exit 1;
          close $s;
        }
        exit 0;
      ' "$@" 2>/dev/null
    }

    compositor_sockets_live() {
      [[ -S "$runtime/$wayland" && -S "$runtime/$wayland.prime" && -S "$runtime/$gpu" && -S "$runtime/$gpu.bell" && -S "$runtime/$gpu.relay" ]] \
        && probe_unix_sockets "$runtime/$wayland" "$runtime/$wayland.prime" "$runtime/$gpu.bell" "$runtime/$gpu.relay"
    }

    # Fast path: if a live Waycompose compositor + GPU server are already serving
    # and accepting connections on these sockets, reuse them immediately so many
    # concurrent Hyper Linux boxes (Firefox, KWin, Plasma, COSMIC, GNOME, Lepton)
    # share the exact same compositor.
    if compositor_sockets_live; then
      exit 0
    fi

    # Ensure a user-owned IOSurface authorization broker when no live system broker is present.
    broker_sock="/var/run/waycompose/broker.sock"
    if ! probe_unix_sockets "$broker_sock"; then
      broker_sock="$runtime/broker.sock"
      mkdir -p "$runtime/keys"
      chmod 700 "$runtime/keys"
      if ! probe_unix_sockets "$broker_sock"; then
        broker_info="$(launchctl print "$domain/$broker_label" 2>/dev/null || true)"
        if [[ -n "$broker_info" && "$broker_info" != *"${nativeBrokerTools}/bin/wc-broker"* ]]; then
          launchctl bootout "$domain/$broker_label" 2>/dev/null || true
          for ((i=0; i<40; i++)); do
            launchctl print "$domain/$broker_label" >/dev/null 2>&1 || break
            sleep .1
          done
          broker_info=""
        fi
        if [[ -z "$broker_info" ]]; then
          for oldb in $(launchctl list 2>/dev/null | awk '/org\.waycompose\.hyperlinux-broker(-[0-9a-f]{12})?$/{print $3}'); do
            [[ "$oldb" == "$broker_label" ]] && continue
            launchctl bootout "$domain/$oldb" 2>/dev/null || true
            sleep 0.5
          done
          rm -f "$broker_sock"
          bplist="$runtime/broker-$broker_label.plist"
          rm -f "$bplist"
          plutil -create xml1 "$bplist"
          plutil -insert Label -string "$broker_label" "$bplist"
          plutil -insert LimitLoadToSessionType -string Aqua "$bplist"
          plutil -insert ProgramArguments -json '[]' "$bplist"
          bargs=( ${nativeBrokerTools}/bin/wc-broker serve --socket "$broker_sock" --keys "$runtime/keys" --no-default-devices )
          for i in "''${!bargs[@]}"; do plutil -insert "ProgramArguments.$i" -string "''${bargs[$i]}" "$bplist"; done
          plutil -insert RunAtLoad -bool YES "$bplist"
          plutil -insert KeepAlive -bool YES "$bplist"
          plutil -insert ThrottleInterval -integer 0 "$bplist"
          plutil -insert StandardOutPath -string "$runtime/broker.log" "$bplist"
          plutil -insert StandardErrorPath -string "$runtime/broker.log" "$bplist"
          chmod 600 "$bplist"
          if ! launchctl bootstrap "$domain" "$bplist"; then
            launchctl print "$domain/$broker_label" >/dev/null
            launchctl kickstart "$domain/$broker_label"
          fi
        else
          rm -f "$broker_sock"
          launchctl kickstart -k "$domain/$broker_label"
        fi
        for ((i=0; i<100; i++)); do
          probe_unix_sockets "$broker_sock" && break
          sleep .1
        done
        probe_unix_sockets "$broker_sock" || { echo 'Native IOSurface broker did not become ready' >&2; exit 1; }
      fi
    fi

    comp_info="$(launchctl print "$domain/$label" 2>/dev/null || true)"
    if [[ -n "$comp_info" && "$comp_info" != *"${compositorRunner}/bin/wc-hl-compositor-run"* ]]; then
      launchctl bootout "$domain/$label" 2>/dev/null || true
      for ((i=0; i<40; i++)); do
        launchctl print "$domain/$label" >/dev/null 2>&1 || break
        sleep .1
      done
      comp_info=""
    fi
    if [[ -z "$comp_info" ]]; then
      for old in $(launchctl list 2>/dev/null | awk '/org\.waycompose\.hyperlinux-[0-9a-f]{12}$/{print $3}'); do
        launchctl bootout "$domain/$old" 2>/dev/null || true
        sleep 0.5
      done
      rm -f "$runtime/$wayland" "$runtime/$wayland.lock" "$runtime/$wayland.prime" \
            "$runtime/$gpu" "$runtime/$gpu.bell" "$runtime/$gpu.relay"
      plist="$runtime/compositor-$label.plist"
      rm -f "$plist"
      plutil -create xml1 "$plist"
      plutil -insert Label -string "$label" "$plist"
      plutil -insert LimitLoadToSessionType -string Aqua "$plist"
      plutil -insert ProcessType -string Interactive "$plist"
      plutil -insert ProgramArguments -json '[]' "$plist"
      args=( ${compositorRunner}/bin/wc-hl-compositor-run "$runtime" "$wayland" "$gpu" )
      for i in "''${!args[@]}"; do plutil -insert "ProgramArguments.$i" -string "''${args[$i]}" "$plist"; done
      if [[ "''${WC_HL_MACOS_APP_SEPARATION:-1}" != "0" && "''${WC_HL_COMPOSITOR_MODE:-}" != "kwin" ]]; then
        plutil -insert MachServices -json ${pkgs.lib.escapeShellArg (builtins.toJSON { "${label}.sections" = true; "org.waycompose.main" = true; })} "$plist"
      else
        plutil -insert MachServices -json ${pkgs.lib.escapeShellArg (builtins.toJSON { "${label}.sections" = true; })} "$plist"
      fi
      plutil -insert EnvironmentVariables -json '{}' "$plist"
      plutil -insert EnvironmentVariables.HOME -string "$HOME" "$plist"
      plutil -insert EnvironmentVariables.WC_BROKER -string "$broker_sock" "$plist"
      plutil -insert EnvironmentVariables.WC_GPU_SECTIONS -string "$label.sections" "$plist"
      plutil -insert EnvironmentVariables.SV_VULKAN_LOADER -string ${pkgs.lib.escapeShellArg (toString nativeVulkanLoader)} "$plist"
      plutil -insert EnvironmentVariables.XDG_RUNTIME_DIR -string "$runtime" "$plist"
      plutil -insert EnvironmentVariables.VK_DRIVER_FILES -string ${pkgs.lib.escapeShellArg (toString nativeDriverManifest)} "$plist"
      plutil -insert EnvironmentVariables.VK_ICD_FILENAMES -string ${pkgs.lib.escapeShellArg (toString nativeDriverManifest)} "$plist"
      if [[ "''${WC_HL_MACOS_APP_SEPARATION:-1}" != "0" && "''${WC_HL_COMPOSITOR_MODE:-}" != "kwin" ]]; then
        plutil -insert EnvironmentVariables.WC_MAC_ROLE -string "main" "$plist"
        plutil -insert EnvironmentVariables.WC_MAC_ROUTER_NO_EXIT -string "1" "$plist"
        plutil -insert EnvironmentVariables.WC_HL_MACOS_APP_SEPARATION -string "1" "$plist"
      fi
      plutil -insert SoftResourceLimits -json '{}' "$plist"
      plutil -insert SoftResourceLimits.NumberOfFiles -integer 8192 "$plist"
      plutil -insert HardResourceLimits -json '{}' "$plist"
      plutil -insert HardResourceLimits.NumberOfFiles -integer 8192 "$plist"
      plutil -insert RunAtLoad -bool YES "$plist"
      plutil -insert KeepAlive -bool YES "$plist"
      plutil -insert ThrottleInterval -integer 0 "$plist"
      plutil -insert StandardOutPath -string "$runtime/compositor.log" "$plist"
      plutil -insert StandardErrorPath -string "$runtime/compositor.log" "$plist"
      chmod 600 "$plist"
      if ! launchctl bootstrap "$domain" "$plist"; then
        launchctl print "$domain/$label" >/dev/null
        launchctl kickstart "$domain/$label"
      fi
    else
      # Unlink stale unconnectable sockets before restarting the registered job
      # so no caller observes dead socket inodes during compositor startup.
      rm -f "$runtime/$wayland" "$runtime/$wayland.lock" "$runtime/$wayland.prime" \
            "$runtime/$gpu" "$runtime/$gpu.bell" "$runtime/$gpu.relay"
      launchctl kickstart -k "$domain/$label"
    fi
    for ((i=0; i<300; i++)); do
      compositor_sockets_live && exit 0
      sleep .1
    done
    echo 'Native Wayland/GPU service did not become ready' >&2
    exit 1
  '';
}
