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

    # Fast path: if a live Waycompose compositor + GPU server are already serving
    # these sockets, reuse them immediately so many concurrent Hyper Linux boxes
    # (Firefox, KWin, Plasma, Lepton, etc.) share the exact same compositor.
    if [[ -S "$runtime/$wayland" && -S "$runtime/$wayland.prime" && -S "$runtime/$gpu" && -S "$runtime/$gpu.bell" && -S "$runtime/$gpu.relay" ]]; then
      if launchctl list 2>/dev/null | awk '$1 ~ /^[0-9]+$/ && $3 ~ /^org\.waycompose\.hyperlinux(-[0-9a-f]{12})?$/ { found=1 } END { exit !found }'; then
        exit 0
      fi
    fi

    # Ensure a user-owned IOSurface authorization broker when no system broker is present.
    broker_sock="/var/run/waycompose/broker.sock"
    if [[ ! -S "$broker_sock" ]]; then
      broker_sock="$runtime/broker.sock"
      mkdir -p "$runtime/keys"
      chmod 700 "$runtime/keys"
      if ! launchctl print "$domain/$broker_label" >/dev/null 2>&1; then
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
        plutil -insert StandardOutPath -string "$runtime/broker.log" "$bplist"
        plutil -insert StandardErrorPath -string "$runtime/broker.log" "$bplist"
        chmod 600 "$bplist"
        launchctl bootstrap "$domain" "$bplist" || launchctl print "$domain/$broker_label" >/dev/null
      fi
      launchctl kickstart "$domain/$broker_label"
      for ((i=0; i<100; i++)); do
        [[ -S "$broker_sock" ]] && break
        sleep .1
      done
      [[ -S "$broker_sock" ]] || { echo 'Native IOSurface broker did not become ready' >&2; exit 1; }
    fi

    if ! launchctl print "$domain/$label" >/dev/null 2>&1; then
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
      plutil -insert StandardOutPath -string "$runtime/compositor.log" "$plist"
      plutil -insert StandardErrorPath -string "$runtime/compositor.log" "$plist"
      chmod 600 "$plist"
      launchctl bootstrap "$domain" "$plist" || launchctl print "$domain/$label" >/dev/null
    fi
    launchctl kickstart "$domain/$label"
    for ((i=0; i<300; i++)); do
      [[ -S "$runtime/$wayland" && -S "$runtime/$wayland.prime" && -S "$runtime/$gpu" && -S "$runtime/$gpu.bell" && -S "$runtime/$gpu.relay" ]] && exit 0
      sleep .1
    done
    echo 'Native Wayland/GPU service did not become ready' >&2
    exit 1
  '';
}
