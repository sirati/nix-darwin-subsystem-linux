# Full ARM64 Linux Podman + crun + conmon container sysroot, hermetic
# multi-user NixOS OCI test image (nix-daemon + nixbld1..4 + setpriv),
# product launcher (`darwin-subsystem-linux-podman`), and bounded verification test
# for MacBook Neo (arm64).
# Cross-assembled on Linux; zero compilation on macOS, zero Linux VM.
{ pkgs, guestApps, native, hl, hlContainerTools }:
let
  lib = pkgs.lib;

  podmanPackages = [
    guestApps.podman
    guestApps.netavark
    guestApps.aardvark-dns
    guestApps.iproute2
    guestApps.crun
    guestApps.conmon
    guestApps.coreutils
    guestApps.bashInteractive
    guestApps.util-linux
    guestApps.gnutar
    guestApps.gzip
    guestApps.shadow
    guestApps.cacert
    guestApps.iana-etc
    guestApps.glibc
    guestApps.tzdata
  ];

  nixosImagePackages = [
    guestApps.nix
    guestApps.bashInteractive
    guestApps.coreutils
    guestApps.util-linux
    guestApps.shadow
    guestApps.glibc
    guestApps.cacert
  ];

  upstreamPackages = lib.unique (podmanPackages ++ nixosImagePackages);

  podmanClosure = pkgs.closureInfo { rootPaths = podmanPackages; };
  nixosImageClosure = pkgs.closureInfo { rootPaths = nixosImagePackages; };

  upstreamRoots = pkgs.writeText "darwin-subsystem-linux-podman-upstream-roots" (
    lib.concatMapStringsSep "\n" (p: "${p}") upstreamPackages + "\n"
  );

  podmanBinPath = lib.makeBinPath podmanPackages;
  podmanPath = "${podmanBinPath}:${guestApps.podman}/libexec/podman:/usr/libexec/podman:/bin:/usr/bin";

  nixosImageBinPath = lib.makeBinPath nixosImagePackages;
  nixosImagePath = "${nixosImageBinPath}:/bin:/usr/bin";

  storageConf = pkgs.writeText "waycompose-podman-storage.conf" ''
    [storage]
    driver = "overlay"
    runroot = "/run/containers/storage"
    graphroot = "/var/lib/containers/storage"
  '';

  containersConf = pkgs.writeText "waycompose-podman-containers.conf" ''
    [containers]
    log_driver = "k8s-file"

    [engine]
    cgroup_manager = "cgroupfs"
    events_logger = "file"
    runtime = "crun"
    helper_binaries_dir = [
      "${guestApps.podman}/libexec/podman",
      "${guestApps.crun}/bin",
      "${guestApps.conmon}/bin",
      "${guestApps.shadow}/bin",
      "${guestApps.util-linux}/bin",
      "/usr/libexec/podman",
      "/usr/bin",
      "/bin"
    ]
    conmon_path = [
      "${guestApps.conmon}/bin/conmon",
      "${guestApps.podman}/libexec/podman/conmon"
    ]
    init_path = "${guestApps.podman}/libexec/podman/catatonit"

    [engine.runtimes]
    crun = [
      "${guestApps.crun}/bin/crun",
      "${guestApps.podman}/libexec/podman/crun"
    ]
  '';

  # Loaded only by the broker-enabled runner. The broker owns egress
  # policy and the guest has no host nftables/iptables authority.
  networkConf = pkgs.writeText "waycompose-podman-network.conf" ''
    [containers]
    netns = "bridge"

    [network]
    network_backend = "netavark"
    network_config_dir = "/var/lib/containers/networks"
    default_network = "podman"
    default_subnet = "10.88.0.0/16"
    firewall_driver = "none"

    [engine]
    helper_binaries_dir = [
      "${guestApps.netavark}/bin",
      "${guestApps.aardvark-dns}/bin",
      "${guestApps.podman}/libexec/podman",
      "${guestApps.crun}/bin",
      "${guestApps.conmon}/bin",
      "${guestApps.shadow}/bin",
      "${guestApps.util-linux}/bin",
      "/usr/libexec/podman", "/usr/bin", "/bin"
    ]
  '';

  policyJson = pkgs.writeText "waycompose-podman-policy.json" ''
    {
      "default": [
        {
          "type": "insecureAcceptAnything"
        }
      ],
      "transports": {
        "docker-daemon": {
          "": [
            {
              "type": "insecureAcceptAnything"
            }
          ]
        }
      }
    }
  '';

  registriesConf = pkgs.writeText "waycompose-podman-registries.conf" ''
    unqualified-search-registries = ["docker.io"]
  '';

  podmanSysroot = pkgs.runCommand "waycompose-hl-podman-sysroot" { } ''
    mkdir -p "$out/lib" "$out/bin" "$out/usr/bin" "$out/usr/share" "$out/usr/libexec/podman" \
      "$out/root" "$out/home/user" "$out/Users" "$out/Applications" "$out/Volumes" \
      "$out/dev/shm" "$out/proc" "$out/sys/fs/cgroup" \
      "$out/etc/containers" "$out/etc/ssl/certs" \
      "$out/run/containers/storage" "$out/run/crun" "$out/run/libpod" "$out/run/user/0" \
      "$out/var/cache" "$out/var/lib/cni" "$out/var/lib/containers" "$out/var/tmp" "$out/tmp"

    # Keep complete ARM64 Linux ELF closure referenced in the store.
    cp ${podmanClosure}/store-paths "$out/store-paths"

    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"
    ln -s ${guestApps.coreutils}/bin/echo "$out/bin/echo"
    ln -s ${guestApps.coreutils}/bin/true "$out/bin/true"
    ln -s /bin/true "$out/usr/bin/true"
    ln -s ${guestApps.coreutils}/bin/sleep "$out/bin/sleep"
    ln -s ${guestApps.podman}/bin/podman "$out/usr/bin/podman"
    ln -s ${guestApps.crun}/bin/crun "$out/usr/bin/crun"
    ln -s ${guestApps.conmon}/bin/conmon "$out/usr/bin/conmon"
    ln -s ${guestApps.conmon}/bin/conmon "$out/usr/libexec/podman/conmon"
    ln -s ${guestApps.crun}/bin/crun "$out/usr/libexec/podman/crun"
    ln -s /run "$out/var/run"

    # Podman / OCI runtime configuration.
    ln -s ${storageConf} "$out/etc/containers/storage.conf"
    ln -s ${containersConf} "$out/etc/containers/containers.conf"
    ln -s ${policyJson} "$out/etc/containers/policy.json"
    ln -s ${registriesConf} "$out/etc/containers/registries.conf"

    # Standard Linux identity, networking, TLS, and NSS files.
    ln -s ${guestApps.tzdata}/share/zoneinfo/UTC "$out/etc/localtime"
    ln -s ${guestApps.tzdata}/share/zoneinfo "$out/usr/share/zoneinfo"
    ln -s /proc/self/mounts "$out/etc/mtab"
    printf '0123456789abcdef0123456789abcdef\n' > "$out/etc/machine-id"
    cat > "$out/etc/os-release" <<'EOF'
    NAME="Darwin Subsystem for Linux"
    ID=darwin-subsystem-linux
    PRETTY_NAME="Darwin Subsystem for Linux (ARM64, rootless containerized Podman host)"
    EOF
    cat > "$out/etc/hosts" <<'EOF'
    127.0.0.1 localhost
    ::1 localhost
    EOF
    cat > "$out/etc/nsswitch.conf" <<'EOF'
    passwd: files
    group: files
    shadow: files
    hosts: files dns
    EOF
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-certificates.crt"
    ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt "$out/etc/ssl/certs/ca-bundle.crt"
    ln -s ${guestApps.iana-etc}/etc/services "$out/etc/services"
    ln -s ${guestApps.iana-etc}/etc/protocols "$out/etc/protocols"
    touch "$out/etc/resolv.conf"
    cat > "$out/etc/passwd" <<'EOF'
    root:x:0:0:root:/root:/bin/bash
    nobody:x:65534:65534:nobody:/nonexistent:/bin/sh
    EOF
    cat > "$out/etc/group" <<'EOF'
    root:x:0:
    nogroup:x:65534:
    EOF
    cat > "$out/etc/shadow" <<'EOF'
    root:!:20000:0:99999:7:::
    nobody:!:20000::::::
    EOF
    cat > "$out/etc/subuid" <<'EOF'
    root:100000:65536
    EOF
    cat > "$out/etc/subgid" <<'EOF'
    root:100000:65536
    EOF
  '';

  verifyNixDaemonScript = pkgs.writeText "verify-nix-daemon.sh" ''
    #!${guestApps.bashInteractive}/bin/bash
    set -euo pipefail

    export PATH="${nixosImagePath}"
    export HOME=/root
    export USER=root
    export TMPDIR=/tmp
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
    export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt

    # 1. Verify container rootfs: NixOS /etc/os-release, container hostname, /nix/store.
    if [[ ! -r /etc/os-release ]]; then
      echo "ERROR: /etc/os-release missing" >&2
      exit 1
    fi
    os_release=$(cat /etc/os-release)
    case "$os_release" in
      *"ID=nixos"*) ;;
      *)
        echo "ERROR: /etc/os-release does not identify NixOS:" >&2
        echo "$os_release" >&2
        exit 1
        ;;
    esac

    container_host=$(hostname 2>/dev/null || cat /proc/sys/kernel/hostname 2>/dev/null || true)
    if [[ -z "$container_host" ]]; then
      echo "ERROR: container hostname is empty" >&2
      exit 1
    fi
    if [[ ! -d /nix/store || ! -x "${guestApps.nix}/bin/nix-daemon" ]]; then
      echo "ERROR: /nix/store or nix-daemon binary missing inside container rootfs" >&2
      exit 1
    fi
    echo "Verified container rootfs: host=$container_host nix=${guestApps.nix}"

    # 2. Ensure /nix/var/nix/db/db.sqlite is initialized and /nix/store has multi-user perms.
    mkdir -p /nix/var/nix/db /nix/var/nix/daemon-socket \
      /nix/var/nix/profiles /nix/var/nix/gcroots /nix/var/nix/temproots \
      /tmp /var/tmp /var/empty /home/testuser
    chmod 1777 /tmp /var/tmp
    chmod 0555 /var/empty
    chown 1000:100 /home/testuser
    chown 0:30000 /nix/store
    chmod 1775 /nix/store

    if [[ ! -s /nix/var/nix/db/db.sqlite ]]; then
      if [[ -r /registration ]]; then
        nix-store --load-db < /registration
      else
        nix-store --init
      fi
    fi

    # 3. Start unmodified nix-daemon and wait up to 15s for its Unix socket.
    rm -f /nix/var/nix/daemon-socket/socket
    daemon_log="/tmp/nix-daemon.log"
    daemon_pid=""
    cleanup() {
      local status=$?
      set +e
      trap - EXIT INT TERM
      if [[ -n "$daemon_pid" ]]; then
        kill -TERM "$daemon_pid" 2>/dev/null || true
        for _ in $(seq 1 30); do
          kill -0 "$daemon_pid" 2>/dev/null || break
          sleep 0.1
        done
        kill -KILL "$daemon_pid" 2>/dev/null || true
        wait "$daemon_pid" 2>/dev/null || true
      fi
      if [[ "$status" -ne 0 && -f "$daemon_log" ]]; then
        echo "--- nix-daemon.log ---" >&2
        cat "$daemon_log" >&2 || true
      fi
      exit "$status"
    }
    trap cleanup EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    nix-daemon >"$daemon_log" 2>&1 &
    daemon_pid=$!

    socket_ready=0
    for _ in $(seq 1 150); do
      if [[ -S /nix/var/nix/daemon-socket/socket ]]; then
        socket_ready=1
        break
      fi
      if ! kill -0 "$daemon_pid" 2>/dev/null; then
        break
      fi
      sleep 0.1
    done
    if [[ "$socket_ready" != "1" ]]; then
      echo "ERROR: nix-daemon did not create /nix/var/nix/daemon-socket/socket within 15s" >&2
      exit 1
    fi
    echo "nix-daemon listening at /nix/var/nix/daemon-socket/socket (pid=$daemon_pid)"

    # 4. Drop privileges to unprivileged testuser (uid=1000, gid=100) via setpriv.
    setpriv --reuid=1000 --regid=100 --clear-groups \
      env \
        HOME=/home/testuser \
        USER=testuser \
        LOGNAME=testuser \
        TMPDIR=/tmp \
        XDG_CACHE_HOME=/home/testuser/.cache \
        XDG_CONFIG_HOME=/home/testuser/.config \
        XDG_STATE_HOME=/home/testuser/.local/state \
        PATH="${nixosImagePath}" \
        NIX_REMOTE=daemon \
        SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
        NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt \
      /bin/bash -euo pipefail <<'EOF_TESTUSER'
    uid_now=$(id -u)
    gid_now=$(id -g)
    if [[ "$uid_now" != "1000" || "$gid_now" != "100" ]]; then
      echo "ERROR: expected uid=1000 gid=100, got uid=$uid_now gid=$gid_now" >&2
      exit 1
    fi
    echo "Dropped privileges to testuser: uid=$uid_now gid=$gid_now"

    ping_out=$(NIX_REMOTE=daemon nix store ping 2>&1)
    echo "$ping_out"
    case "$ping_out" in
      *"Trusted: 0"*) ;;
      *)
        echo "ERROR: expected untrusted multi-user handshake (Trusted: 0)" >&2
        exit 1
        ;;
    esac

    out_path=$(NIX_REMOTE=daemon nix-build --no-out-link --option substitute false -E 'derivation { name = "hl-podman-nix-test"; builder = "/bin/sh"; args = ["-c" "echo ok > $out"]; system = "aarch64-linux"; }')
    echo "Built store path via nix-daemon: $out_path"
    if [[ ! -f "$out_path" ]]; then
      echo "ERROR: built store path missing: $out_path" >&2
      exit 1
    fi
    content=$(cat "$out_path")
    if [[ "$content" != "ok" ]]; then
      echo "ERROR: expected build output 'ok', got '$content'" >&2
      exit 1
    fi
    EOF_TESTUSER

    # 5. Stop nix-daemon cleanly and report pass.
    kill -TERM "$daemon_pid" 2>/dev/null || true
    for _ in $(seq 1 30); do
      kill -0 "$daemon_pid" 2>/dev/null || break
      sleep 0.1
    done
    kill -KILL "$daemon_pid" 2>/dev/null || true
    wait "$daemon_pid" 2>/dev/null || true
    daemon_pid=""

    echo "HYPERLINUX_PODMAN_NIX_DAEMON_PASS"
  '';

  # Seed derivation for the ARM64 NixOS multi-user OCI image. Keeping /etc
  # materialized in `extraCommands` (not symlinked to a read-only store dir)
  # ensures crun can bind-mount /etc/resolv.conf, /etc/hosts, and /etc/hostname.
  nixosImageRootfs = pkgs.runCommand "waycompose-hl-nixos-multiuser-rootfs" { } ''
    mkdir -p "$out/bin" "$out/usr/bin" "$out/lib"

    cp ${nixosImageClosure}/store-paths "$out/store-paths"
    cp ${nixosImageClosure}/registration "$out/registration"

    ln -s ${guestApps.glibc}/lib/ld-linux-aarch64.so.1 "$out/lib/ld-linux-aarch64.so.1"
    ln -s ${guestApps.bashInteractive}/bin/sh "$out/bin/sh"
    ln -s ${guestApps.bashInteractive}/bin/bash "$out/bin/bash"
    ln -s ${guestApps.coreutils}/bin/env "$out/usr/bin/env"

    cp ${verifyNixDaemonScript} "$out/bin/verify-nix-daemon.sh"
    chmod 0755 "$out/bin/verify-nix-daemon.sh"

    for pkg in \
      "${guestApps.nix}" \
      "${guestApps.coreutils}" \
      "${guestApps.util-linux}" \
      "${guestApps.shadow}"; do
      if [ -d "$pkg/bin" ]; then
        for exe in "$pkg/bin"/*; do
          [ -e "$exe" ] || continue
          base=$(basename "$exe")
          if [ ! -e "$out/usr/bin/$base" ]; then
            ln -s "$exe" "$out/usr/bin/$base"
          fi
        done
      fi
    done
  '';

  # Hermetic ARM64 Linux multi-user NixOS OCI image built 100% natively on
  # x86_64-linux via `pkgs.dockerTools.buildLayeredImage` with zero guest-arch
  # execution at build time (`architecture = "arm64"`, host-native `nix-store --load-db`
  # + `/registration` fallback inside `/bin/verify-nix-daemon.sh`).
  nixosMultiUserImage = pkgs.dockerTools.buildLayeredImage {
    name = "nixos-multiuser";
    tag = "test";
    architecture = "arm64";
    maxLayers = 2;
    includeNixDB = true;
    contents = [ nixosImageRootfs ];

    extraCommands = ''
      mkdir -p etc/nix etc/ssl/certs
      cat > etc/os-release <<'EOF'
      NAME="NixOS"
      ID=nixos
      VERSION_ID="26.05"
      PRETTY_NAME="NixOS (Hyper Linux Multi-User Container)"
      EOF
      cat > etc/passwd <<'EOF'
      root:x:0:0:System administrator:/root:/bin/bash
      nixbld1:x:30001:30000:Nix build user 1:/var/empty:/bin/sh
      nixbld2:x:30002:30000:Nix build user 2:/var/empty:/bin/sh
      nixbld3:x:30003:30000:Nix build user 3:/var/empty:/bin/sh
      nixbld4:x:30004:30000:Nix build user 4:/var/empty:/bin/sh
      testuser:x:1000:100:Unprivileged test user:/home/testuser:/bin/bash
      nobody:x:65534:65534:Unprivileged account:/var/empty:/bin/sh
      EOF
      cat > etc/group <<'EOF'
      root:x:0:
      users:x:100:testuser
      nixbld:x:30000:nixbld1,nixbld2,nixbld3,nixbld4
      nogroup:x:65534:
      EOF
      cat > etc/shadow <<'EOF'
      root:!:20000:0:99999:7:::
      nixbld1:!:20000::::::
      nixbld2:!:20000::::::
      nixbld3:!:20000::::::
      nixbld4:!:20000::::::
      testuser:!:20000:0:99999:7:::
      nobody:!:20000::::::
      EOF
      cat > etc/nsswitch.conf <<'EOF'
      passwd: files
      group: files
      shadow: files
      hosts: files dns
      EOF
      cat > etc/hosts <<'EOF'
      127.0.0.1 localhost
      ::1 localhost
      EOF
      cat > etc/nix/nix.conf <<'EOF'
      sandbox = true
      build-users-group = nixbld
      experimental-features = nix-command flakes
      trusted-users = root
      allowed-users = *
      EOF
      ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-certificates.crt
      ln -s ${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt etc/ssl/certs/ca-bundle.crt
      ln -s /proc/self/mounts etc/mtab
      touch etc/resolv.conf etc/hostname
    '';

    fakeRootCommands = ''
      mkdir -p ./nix/store ./nix/var/nix/db ./nix/var/nix/daemon-socket \
        ./nix/var/nix/profiles ./nix/var/nix/gcroots ./nix/var/nix/temproots \
        ./tmp ./var/tmp ./var/empty ./run ./root ./home/testuser ./dev ./proc ./sys
      chown 0:30000 ./nix/store
      chmod 1775 ./nix/store
      chmod 1777 ./tmp ./var/tmp
      chmod 0555 ./var/empty
      chmod 0755 ./nix ./nix/var ./nix/var/nix ./nix/var/nix/db ./nix/var/nix/daemon-socket ./run ./home
      chmod 0700 ./root
      chown 1000:100 ./home/testuser
      chmod 0755 ./home/testuser
    '';

    config = {
      Cmd = [ "/bin/bash" ];
      WorkingDir = "/root";
      Env = [
        "PATH=${nixosImagePath}"
        "HOME=/root"
        "TMPDIR=/tmp"
        "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
        "NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"
      ];
    };
  };

  # Reusable container runner for Podman under `hl` + `wc-hl-manager` + `HL_VIRTUAL_ROOT=1`.
  podmanRunner = pkgs.writeTextFile {
    name = "wc-hl-podman-runner";
    executable = true;
    destination = "/bin/wc-hl-podman-runner";
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      session=''${1:?native session directory}
      shift
      [[ -d "$session" && ! -L "$session" && -O "$session" ]]
      [[ ! -L "$session/tmp" && ! -L "$session/run" && ! -L "$session/shm" ]]
      host_home="''${HOME:-$session/home}"
      storage_dir="''${HL_PODMAN_STORAGE:-$session/var/lib/containers}"
      if [[ "$session" == *:* || "$host_home" == *:* || "$storage_dir" == *:* ]]; then
        echo "wc-hl-podman-runner: paths containing ':' are unsupported in bind specs" >&2
        exit 2
      fi
      mkdir -p "$host_home" "$session/tmp" "$session/var/tmp" "$session/shm" \
        "$session/var/cache" "$session/var/lib/cni" \
        "$session/root/.config" "$session/root/.local/share" "$session/root/.cache" \
        "$session/run/containers/storage" "$session/run/crun" "$session/run/libpod" "$session/run/user/0" \
        "$storage_dir/storage"
      chmod 700 "$session/run/user/0" "$session/root" 2>/dev/null || true

      write_host_resolv_conf() {
        local dest="$1"
        local dest_dir tmp
        dest_dir=$(dirname -- "$dest")
        tmp=$(mktemp "$dest_dir/.resolv.XXXXXX") || return 1
        local src=""
        if [[ -r /private/var/run/resolv.conf ]]; then
          src=/private/var/run/resolv.conf
        elif [[ -r /etc/resolv.conf ]]; then
          src=/etc/resolv.conf
        fi
        if [[ -n "$src" ]]; then
          awk '/^[[:space:]]*(nameserver|search|domain|options)[[:space:]]+/ { print }' "$src" > "$tmp" 2>/dev/null || true
        fi
        if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' "$tmp" 2>/dev/null; then
          local scutil_bin=""
          if [[ -x /usr/sbin/scutil ]]; then
            scutil_bin=/usr/sbin/scutil
          elif command -v scutil >/dev/null 2>&1; then
            scutil_bin=$(command -v scutil)
          fi
          if [[ -n "$scutil_bin" ]]; then
            "$scutil_bin" --dns 2>/dev/null | awk '/nameserver\[[0-9]+\][[:space:]]*:[[:space:]]*/ { ns = $NF; if (ns != "" && !seen[ns]++) print "nameserver " ns }' > "$tmp" || true
          fi
        fi
        if ! grep -qE '^[[:space:]]*nameserver[[:space:]]+' "$tmp" 2>/dev/null; then
          printf 'nameserver 1.1.1.1\nnameserver 8.8.8.8\n' > "$tmp" || { rm -f -- "$tmp"; return 1; }
        fi
        chmod 644 "$tmp" 2>/dev/null || true
        mv -f -- "$tmp" "$dest" || { rm -f -- "$tmp"; return 1; }
      }
      write_host_resolv_conf "$session/resolv.conf"

      if [[ "''${HL_SYSTEM_VIEW:-}" == 1 ]]; then
        export HL_VIRTUAL_ROOT=0
      else
        export HL_VIRTUAL_ROOT="''${HL_VIRTUAL_ROOT:-1}"
      fi
      export HOME=/root
      export USER=root
      export LOGNAME=root
      export TMPDIR=/tmp
      export XDG_RUNTIME_DIR=/run/user/0
      export XDG_CONFIG_HOME=/root/.config
      export XDG_DATA_HOME=/root/.local/share
      export XDG_CACHE_HOME=/root/.cache
      export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
      export NIX_SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt
      export LANG="''${LANG:-C.UTF-8}"
      export LC_ALL="''${LC_ALL:-C.UTF-8}"
      export TERM="''${TERM:-xterm-256color}"

      if [[ -z "''${HL_CONTAINER_SOCKET:-}" && -S "$session/wc-hl-podman.mgr.sock" ]]; then
        export HL_CONTAINER_SOCKET="$session/wc-hl-podman.mgr.sock"
      fi

      if [[ "''${HL_SYSTEM_VIEW:-}" == 1 && -z "''${WC_NET_BROKER_SOCK:-}" ]]; then
        export WC_NET_BROKER_SOCK="''${HL_CONTAINER_SOCKET:?missing manager socket}.net"
      elif [[ -z "''${WC_NET_BROKER_SOCK:-}" && -n "''${HL_CONTAINER_SOCKET:-}" && -S "''${HL_CONTAINER_SOCKET}.net" ]]; then
        export WC_NET_BROKER_SOCK="''${HL_CONTAINER_SOCKET}.net"
      fi
      # Keep the control socket on the host side of hl. Podman persists
      # network definitions on create and invokes Netavark later, on run.
      network_env=()
      if [[ -n "''${WC_NET_BROKER_SOCK:-}" ]]; then
        [[ -S "$WC_NET_BROKER_SOCK" ]] || { echo "missing network broker socket" >&2; exit 1; }
        network_env=(CONTAINERS_CONF_OVERRIDE=${networkConf})
        mkdir -p "$storage_dir/networks"
        for config in "$storage_dir/networks/"*.json; do
          [[ -f "$config" && ! -L "$config" ]] || continue
          bridge=$(${native.jq}/bin/jq -er 'if .driver == "bridge" then (.network_interface // "-") else "-" end' "$config" 2>/dev/null) || continue
          [[ "$bridge" != - ]] || continue
          [[ "$bridge" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$ ]] || continue
          internal=$(${native.jq}/bin/jq -r 'if (.internal | type) == "boolean" then .internal else false end' "$config" 2>/dev/null) || continue
          [[ "$internal" == "true" || "$internal" == "false" ]] || continue
          ${hlContainerTools}/bin/wc-net-broker --bridge-policy "$bridge" "$internal"
        done
      fi

      # Keep macOS host PATH untouched; pass Linux guest_path only into `hl`
      # via guest coreutils `env` so host tools never resolve Linux aarch64 ELFs.
      guest_path="${podmanPath}"

      unset DYLD_LIBRARY_PATH DYLD_INSERT_LIBRARIES LD_LIBRARY_PATH

      timeout_args=()
      if [[ -n "''${HL_TIMEOUT:-}" ]]; then
        timeout_args=(--timeout "$HL_TIMEOUT")
      fi

      binds=(
        --bind "${podmanSysroot}/home:/home:ro"
        --bind "$host_home:/home/user"
        --bind "$session/root:/root"
        --bind "$session/run:/run"
        --bind "$session/shm:/dev/shm"
        --bind "$session/tmp:/tmp"
        # SQLite resolves each parent of db.sql. Keep macOS's /var -> /private/var
        # symlink out of that walk while retaining the writable child binds.
        --bind "${podmanSysroot}/var:/var:ro"
        --bind "$session/var/cache:/var/cache"
        --bind "$session/var/lib/cni:/var/lib/cni"
        --bind "$session/var/tmp:/var/tmp"
        --bind "$storage_dir:/var/lib/containers"
        --bind "${podmanSysroot}/sys:/sys:ro"
        --bind "${podmanSysroot}/etc:/etc:ro"
        --bind "$session/resolv.conf:/etc/resolv.conf:ro"
        --bind "${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:ro"
        --bind "${guestApps.cacert}/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-bundle.crt:ro"
        --bind "${podmanSysroot}/usr:/usr:ro"
        --bind "${podmanSysroot}/bin:/bin:ro"
        --bind "/nix/store:/nix/store:ro"
      )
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
      if [[ -n "$host_localtime" && -f "$host_localtime" ]]; then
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

      exec ${hl}/bin/hl "''${timeout_args[@]}" \
        --audio-backend null --fs-mode=rooted --isolated --sysroot ${podmanSysroot} \
        --guest-home /root --guest-cwd /root \
        "''${binds[@]}" \
        ${guestApps.coreutils}/bin/env -- PATH="$guest_path" "''${network_env[@]}" \
        "$@"
    '';
  };

  # Product launcher wrapper: runs arbitrary `podman` commands natively under
  # `hl` + `wc-hl-manager` + `HL_VIRTUAL_ROOT=1` with live `/etc/resolv.conf`.
  mkLauncher = program: pkgs.writeTextFile {
    name = "darwin-subsystem-linux-podman-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true
      uid=$(id -u)
      session="''${HL_PODMAN_SESSION:-$HOME/Library/Caches/waycompose/podman-$uid}"
      storage_dir="''${HL_PODMAN_STORAGE:-$HOME/.local/share/hyperlinux-podman/containers}"
      mkdir -p "$session" "$storage_dir/storage"
      [[ -d "$session" && ! -L "$session" && -O "$session" ]] || {
        echo "darwin-subsystem-linux-podman: unsafe session directory '$session'" >&2
        exit 1
      }
      chmod 700 "$session" 2>/dev/null || true
      export HL_PODMAN_STORAGE="$storage_dir"

      if [[ "''${HL_SYSTEM_VIEW:-}" == 1 ]]; then
        export HL_VIRTUAL_ROOT=0
      else
        export HL_VIRTUAL_ROOT=1
      fi
      mgr_sock=""
      if [[ -z "''${HL_CONTAINER_SOCKET:-}" || ! -S "''${HL_CONTAINER_SOCKET:-}" ]]; then
        # Share a persistent per-session wc-hl-manager socket so detached
        # containers (`podman run -d` -> daemonized `conmon`) stay live and
        # visible to subsequent `podman exec` / `podman ps` / `podman stop`
        # invocations without holding the caller's stdio pipes open.
        mgr_sock="$session/wc-hl-podman.mgr.sock"
        mgr_pid_file="$session/wc-hl-podman.mgr.pid"
        if [[ -z "''${WC_NET_BROKER_SOCK:-}" ]]; then
          export WC_NET_BROKER_SOCK="$mgr_sock.net"
        fi
        need_mgr=1
        if [[ -f "$mgr_pid_file" ]]; then
          old_pid=$(cat "$mgr_pid_file" 2>/dev/null || true)
          if [[ "$old_pid" =~ ^[1-9][0-9]*$ && "$old_pid" != "1" && "$old_pid" != "$$" ]] && \
             kill -0 -- "$old_pid" 2>/dev/null && \
             [[ -S "$mgr_sock" && -S "$WC_NET_BROKER_SOCK" ]]; then
            need_mgr=0
          fi
        fi
        if [[ "$need_mgr" == 1 ]]; then
          rm -f "$mgr_sock" "$WC_NET_BROKER_SOCK" "$mgr_pid_file"
          ${hlContainerTools}/bin/wc-hl-manager --socket "$mgr_sock" --name podman \
            </dev/null >"$session/hl-podman-manager.log" 2>&1 &
          mgr_pid=$!
          pid_tmp=$(mktemp "$session/.mgr-pid.XXXXXX")
          printf '%s\n' "$mgr_pid" > "$pid_tmp" && mv -f -- "$pid_tmp" "$mgr_pid_file" || rm -f -- "$pid_tmp"
          for _ in $(seq 1 50); do
            [[ -S "$mgr_sock" && -S "$WC_NET_BROKER_SOCK" ]] && break
            kill -0 "$mgr_pid" 2>/dev/null || break
            sleep 0.05
          done
          if [[ ! -S "$mgr_sock" ]]; then
            kill "$mgr_pid" 2>/dev/null || true
            echo "darwin-subsystem-linux-podman: wc-hl-manager failed to open $mgr_sock" >&2
            cat "$session/hl-podman-manager.log" >&2 || true
            exit 1
          fi
          if [[ ! -S "$WC_NET_BROKER_SOCK" ]]; then
            kill "$mgr_pid" 2>/dev/null || true
            echo "darwin-subsystem-linux-podman: wc-net-broker failed to open $WC_NET_BROKER_SOCK" >&2
            cat "$session/hl-podman-manager.log" >&2 || true
            exit 1
          fi
        fi
        export HL_CONTAINER_SOCKET="$mgr_sock"
      fi

      rc=0
      ${podmanRunner}/bin/wc-hl-podman-runner "$session" \
        ${program} "$@" || rc=$?
      exit "$rc"
    '';
  };

  podmanLauncherScript = mkLauncher "${guestApps.podman}/bin/podman";
  bashLauncher = pkgs.runCommand "darwin-subsystem-linux-bash" { } ''
    install -Dm755 ${mkLauncher "${guestApps.bashInteractive}/bin/bash"} "$out/bin/darwin-subsystem-linux-bash"
  '';
  podmanLauncher = pkgs.runCommand "darwin-subsystem-linux-podman" { } ''
    mkdir -p "$out/bin"
    cp ${podmanLauncherScript} "$out/bin/darwin-subsystem-linux-podman"
    chmod +x "$out/bin/darwin-subsystem-linux-podman"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';

  # Bounded end-to-end verification test: loads hermetic ARM64 NixOS multi-user
  # OCI image into an isolated temporary storage directory and runs
  # `/bin/verify-nix-daemon.sh` inside `podman run`.
  testPodmanNixosDaemonScript = pkgs.writeTextFile {
    name = "hl-test-podman-nixos-daemon-bin";
    executable = true;
    text = ''
      #!${native.bashNonInteractive}/bin/bash
      set -euo pipefail
      ulimit -n 10240 2>/dev/null || ulimit -n 8192 2>/dev/null || ulimit -n 4096 2>/dev/null || true

      T=$(mktemp -d /tmp/hl-podman-test.XXXXXXXX)
      mkdir -p "$T"/{home,session,storage}
      chmod 700 "$T/session"

      mgr_pid=""
      step_pid=""
      kill_tree() {
        local sig="$1"
        local root="$2"
        [[ -n "$root" ]] || return 0
        local kids
        kids=$(ps -eo pid=,ppid= 2>/dev/null | awk -v p="$root" '$2 == p { print $1 }') || true
        for k in $kids; do
          kill_tree "$sig" "$k"
        done
        kill -"$sig" "$root" 2>/dev/null || true
      }
      terminate_tree() {
        local root="$1"
        [[ -n "$root" ]] || return 0
        kill_tree TERM "$root"
        for _ in $(seq 1 15); do
          kill -0 "$root" 2>/dev/null || break
          sleep 0.1
        done
        kill_tree KILL "$root"
        wait "$root" 2>/dev/null || true
      }
      cleanup() {
        local status=$?
        set +e
        trap - EXIT INT TERM HUP
        if [[ -n "$step_pid" ]]; then
          terminate_tree "$step_pid"
          step_pid=""
        fi
        if [[ -n "$mgr_pid" ]]; then
          terminate_tree "$mgr_pid"
          mgr_pid=""
        fi
        if [[ "$status" -ne 0 ]]; then
          for f in mgr load verify; do
            if [[ -f "$T/$f.log" ]]; then
              echo "--- $f.log ---" >&2
              tail -n 80 "$T/$f.log" >&2 || true
            fi
          done
        fi
        if [[ -n "$T" && "$T" == /tmp/hl-podman-test.* && ! -L "$T" ]]; then
          rm -rf -- "$T"
        fi
        exit "$status"
      }
      trap cleanup EXIT
      trap 'exit 129' HUP
      trap 'exit 130' INT
      trap 'exit 143' TERM

      run_step() {
        local log_file="$1"
        shift
        "$@" </dev/null >"$log_file" 2>&1 &
        step_pid=$!
        local rc=0
        wait "$step_pid" || rc=$?
        step_pid=""
        cat "$log_file" || true
        return "$rc"
      }

      export HOME="$T/home"
      export HL_PODMAN_STORAGE="$T/storage"
      export WC_NET_BROKER_SOCK="$T/mgr.sock.net"
      ${hlContainerTools}/bin/wc-hl-manager --socket "$T/mgr.sock" --name podman-test \
        </dev/null >"$T/mgr.log" 2>&1 &
      mgr_pid=$!
      for _ in $(seq 1 50); do
        [[ -S "$T/mgr.sock" && -S "$WC_NET_BROKER_SOCK" ]] && break
        kill -0 "$mgr_pid" 2>/dev/null || break
        sleep 0.05
      done
      [[ -S "$T/mgr.sock" && -S "$WC_NET_BROKER_SOCK" ]] || {
        echo "testPodmanNixosDaemon: wc-hl-manager / wc-net-broker failed to open sockets" >&2
        exit 1
      }

      export HL_CONTAINER_SOCKET="$T/mgr.sock"
      export HL_VIRTUAL_ROOT=1
      export HL_TIMEOUT="''${HL_TIMEOUT:-120}"

      echo "Loading hermetic ARM64 NixOS multi-user OCI image (${nixosMultiUserImage})..."
      run_step "$T/load.log" \
        ${podmanRunner}/bin/wc-hl-podman-runner "$T/session" \
          ${guestApps.podman}/bin/podman \
            --root /var/lib/containers/storage \
            --runroot /run/containers/storage \
            load -i "${nixosMultiUserImage}"

      echo "Running nixos-multiuser:test /bin/verify-nix-daemon.sh via podman + crun..."
      run_step "$T/verify.log" \
        ${podmanRunner}/bin/wc-hl-podman-runner "$T/session" \
          ${guestApps.podman}/bin/podman \
            --root /var/lib/containers/storage \
            --runroot /run/containers/storage \
            run --rm --security-opt seccomp=unconfined \
            nixos-multiuser:test /bin/verify-nix-daemon.sh

      grep -q 'HYPERLINUX_PODMAN_NIX_DAEMON_PASS' "$T/verify.log"
    '';
  };

  testPodmanNixosDaemon = pkgs.runCommand "darwin-subsystem-linux-podman-test" { } ''
    mkdir -p "$out/bin"
    cp ${testPodmanNixosDaemonScript} "$out/bin/darwin-subsystem-linux-podman-test"
    chmod +x "$out/bin/darwin-subsystem-linux-podman-test"
    cp ${upstreamRoots} "$out/upstream-roots"
  '';
in {
  inherit
    podmanSysroot
    bashLauncher
    podmanRunner
    podmanLauncher
    nixosMultiUserImage
    testPodmanNixosDaemon
    testPodmanNixosDaemonScript
    upstreamRoots;
  "darwin-subsystem-linux-podman" = podmanLauncher;
  podmanApp = {
    type = "app";
    program = "${podmanLauncher}/bin/darwin-subsystem-linux-podman";
  };
}
