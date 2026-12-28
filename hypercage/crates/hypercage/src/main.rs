#![forbid(unsafe_code)]

//! HyperCage CLI:
//! `hypercage run [--daemon] [--socket <path>] [--root <dir> | --sandbox <dir>] [--ro-root] [--ro-bind <host:guest>] [--no-net] [--drop-caps] [--allow-vulkan-unsafe] [--allow-audio] [--allow-wayland] [--allow-dbus] [--seccomp-vmm] [--ram-mb <N>] [--stats] -- <elf-binary> [args...]`
//! `hypercage daemon [--socket <path>] [--pool-size <N>] [--ram-mb <N>]`

use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;

use hypercage::{
    default_daemon_socket_path, hl_usage, parse_hl_args, run_elf_live, run_macho_host_passthrough,
    should_auto_activate_hl_mode, DaemonClient, DaemonConfig, DaemonRunRequest, HlInvocation,
    HlRunOptions, HyperCageDaemon, SandboxConfig,
};
use hypercage_abi::syscall::syscall_name;
use hypercage_kernel::{detect_macho, HostExecDecision, MountSpec, VirtNetContext};

fn usage() -> &'static str {
    "Usage:
  hypercage run [OPTIONS] -- <elf-binary> [args...]
  hypercage daemon [DAEMON OPTIONS]
  hypercage hl [HL OPTIONS] [--] <command> [args...]
  hl [HL OPTIONS] [--] <command> [args...]

Run options:
  --daemon                Execute via running `hypercage daemon` warm-VM pool (<1 ms one-shot)
  --socket <path>         Unix socket path for `--daemon` (default: $XDG_RUNTIME_DIR/hypercaged.sock)
  --root <dir>            Jail sandbox / to host directory (default: transparent host / with safe-Rust syscall interpretation)
  --rootfs <dir>          Alias for --root <dir> (OCI/container rootfs isolation)
  --sandbox <dir>         Strict sandbox rooted at <dir> (default-deny host portals, --drop-caps, and initial host Landlock)
  --ro-root               Mount sandbox / read-only
  --ro-bind <host:guest>  Add a read-only bind mount (repeatable)
  --tmpfs <guest-path>    Mount an in-memory writable tmpfs at <guest-path> (repeatable)
  --env <KEY=VAL>         Pass an environment variable into the guest (repeatable)
  --no-net                Deny networking syscalls (enabled by default)
  --virt-net              Enable isolated pure-Rust virtual loopback network namespace
  --drop-caps             Drop PR_SET_NO_NEW_PRIVS + all capabilities on guest and outer host VMM before entry
  --allow-io-uring        Enable pure-Rust guest io_uring engine (io_uring_setup/enter/register)
  --allow-vulkan-unsafe   Opt-in non-security-boundary Vulkan forwarding (/dev/dri/renderD* + Vulkan sockets; NOT a security boundary)
  --allow-audio           Grant PipeWire (pipewire-0) and PulseAudio (pulse/native) runtime socket paths
  --allow-wayland         Grant $WAYLAND_DISPLAY runtime socket path
  --allow-dbus            Grant $DBUS_SESSION_BUS_ADDRESS and /run/dbus/system_bus_socket paths
  --allow-jit             Enable Hardware W^X Page-Flipping for JIT runtimes (e.g. V8)
  --seccomp-vmm           Lock outer host VMM process to its minimal seccomp-bpf allowlist
  --landlock-root         Apply initial host Landlock confinement to --root before guest entry
  --ram-mb <N>            Guest RAM size in MiB (default: 64)
  --fast-exit             Skip explicit KVM VM drop on process exit (reclaimed by OS)
  --stats                 Print boot latency, syscall audit summary, and co-permission drops to stderr
  -h, --help              Show this help message

Daemon options:
  --socket <path>         Unix socket path to bind (default: $XDG_RUNTIME_DIR/hypercaged.sock)
  --pool-size <N>         Number of pre-warmed VMs to maintain (default: 2)
  --ram-mb <N>            Default guest RAM size in MiB (default: 64)"
}

fn main() -> ExitCode {
    hypercage_sys::raise_nofile_limit(4096);
    let raw_args: Vec<String> = std::env::args().collect();
    let argv0 = raw_args.first().map(String::as_str).unwrap_or("hypercage");
    let args = if raw_args.len() > 1 {
        &raw_args[1..]
    } else {
        &[]
    };

    if should_auto_activate_hl_mode(argv0, args, |k| std::env::var(k).ok()) {
        return run_hl_subcommand(args);
    }

    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        eprintln!("{}", usage());
        return ExitCode::SUCCESS;
    }
    match args[0].as_str() {
        "daemon" => run_daemon_subcommand(&args[1..]),
        "run" => run_exec_subcommand(&args[1..]),
        "hl" => run_hl_subcommand(&args[1..]),
        other => {
            eprintln!("hypercage: unknown subcommand '{other}'\n\n{}", usage());
            ExitCode::from(2)
        }
    }
}

fn run_hl_subcommand(args: &[String]) -> ExitCode {
    let inv = match parse_hl_args(args, |k| std::env::var(k).ok()) {
        Ok(i) => i,
        Err(msg) => {
            eprintln!("{msg}\n\n{}", hl_usage());
            return ExitCode::from(2);
        }
    };
    match inv {
        HlInvocation::Help => {
            eprintln!("{}", hl_usage());
            ExitCode::SUCCESS
        }
        HlInvocation::Version => {
            println!("hl-rust (hypercage {})", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        HlInvocation::ForkChild { bootstrap_fd, .. } => {
            match hypercage::run_hvf_fork_child(bootstrap_fd) {
                Ok(code) => ExitCode::from((code & 0xFF) as u8),
                Err(e) => {
                    eprintln!("hl --fork-child {bootstrap_fd}: {e}");
                    ExitCode::from(1)
                }
            }
        }
        HlInvocation::Run(opts) => execute_hl_options(opts),
    }
}

/// Resolve a guest path inside `root` while keeping absolute symlinks anchored
/// to `root` (e.g. Nix rootfs `/bin/python3 -> /nix/store/.../bin/python3`).
fn resolve_guest_path_in_root(root: &std::path::Path, guest_path: &std::path::Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut stack: Vec<std::ffi::OsString> = Vec::new();
    let mut pending: Vec<std::ffi::OsString> = Vec::new();
    let push_path = |p: &std::path::Path, out: &mut Vec<std::ffi::OsString>| {
        let mut items = Vec::new();
        for c in p.components() {
            match c {
                Component::RootDir | Component::CurDir => {}
                Component::ParentDir => items.push(std::ffi::OsString::from("..")),
                Component::Normal(s) => items.push(s.to_os_string()),
                Component::Prefix(_) => {}
            }
        }
        items.reverse();
        out.extend(items);
    };
    push_path(guest_path, &mut pending);
    let mut hops = 0u32;
    while let Some(comp) = pending.pop() {
        if comp == ".." {
            stack.pop();
            continue;
        }
        stack.push(comp);
        let mut candidate = root.to_path_buf();
        for s in &stack {
            candidate.push(s);
        }
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_symlink() => {
                hops += 1;
                if hops > 40 {
                    return None;
                }
                let target = std::fs::read_link(&candidate).ok()?;
                stack.pop();
                if target.is_absolute() {
                    stack.clear();
                }
                push_path(&target, &mut pending);
            }
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    let mut final_path = root.to_path_buf();
    for s in &stack {
        final_path.push(s);
    }
    if final_path.is_file() {
        Some(final_path)
    } else {
        None
    }
}

fn resolve_guest_path_in_binds(
    binds: &[hypercage::HlBindSpec],
    guest_path: &std::path::Path,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for bind in binds {
        if let Ok(rel) = guest_path.strip_prefix(&bind.guest_path) {
            let prefix_len = bind.guest_path.as_os_str().len();
            let candidate = if rel.as_os_str().is_empty() {
                bind.host_path.clone()
            } else {
                resolve_guest_path_in_root(&bind.host_path, rel)
                    .unwrap_or_else(|| bind.host_path.join(rel))
            };
            if candidate.is_file() && best.as_ref().is_none_or(|(len, _)| prefix_len > *len) {
                best = Some((prefix_len, candidate));
            }
        }
    }
    best.map(|(_, path)| path)
}

fn execute_hl_options(opts: HlRunOptions) -> ExitCode {
    let mut cfg = opts.to_sandbox_config();
    let cmd_path = PathBuf::from(&opts.guest_cmd[0]);
    let host_bin = if !cfg.transparent_root && cmd_path.is_absolute() {
        resolve_guest_path_in_binds(&opts.binds, &cmd_path)
            .or_else(|| resolve_guest_path_in_root(&cfg.root_dir, &cmd_path))
            .unwrap_or_else(|| {
                cfg.root_dir
                    .join(cmd_path.strip_prefix("/").unwrap_or(&cmd_path))
            })
    } else if cmd_path.is_absolute() {
        resolve_guest_path_in_binds(&opts.binds, &cmd_path)
            .or_else(|| {
                opts.sysroot
                    .as_deref()
                    .and_then(|sr| resolve_guest_path_in_root(sr, &cmd_path))
            })
            .unwrap_or_else(|| cmd_path.clone())
    } else {
        cmd_path.clone()
    };
    let bin_bytes = match std::fs::read(&host_bin) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("hl: failed to read '{}': {e}", host_bin.display());
            return ExitCode::from(1);
        }
    };

    let mut envp: Vec<String> = if cfg.transparent_root {
        std::env::vars().map(|(k, v)| format!("{k}={v}")).collect()
    } else {
        let home = opts
            .guest_home
            .as_ref()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| "/".to_string());
        vec!["PATH=/bin:/usr/bin".to_string(), format!("HOME={home}")]
    };
    for entry in &opts.extra_env {
        if let Some((key, _)) = entry.split_once('=') {
            if let Some(pos) = envp
                .iter()
                .position(|existing| existing.split_once('=').is_some_and(|(k, _)| k == key))
            {
                envp[pos] = entry.clone();
                continue;
            }
        }
        envp.push(entry.clone());
    }

    // Direct Mach-O host execution passthrough (wrapped in Seatbelt SBPL unless denied).
    if detect_macho(&bin_bytes).is_some() {
        match cfg.host_exec_policy.evaluate(cfg.drop_caps, cfg.seccomp_vmm) {
            HostExecDecision::Deny(reason) => {
                eprintln!("hl: {reason}: '{}'", host_bin.display());
                return ExitCode::from(126);
            }
            HostExecDecision::Allow { sandboxed } => {
                return match run_macho_host_passthrough(
                    &cfg,
                    &host_bin,
                    &opts.guest_cmd,
                    &envp,
                    sandboxed,
                    Some(cfg.initial_cwd.as_path()),
                ) {
                    Ok(code) => ExitCode::from((code & 0xFF) as u8),
                    Err(e) => {
                        eprintln!("hl: Mach-O host passthrough failed (errno {e})");
                        ExitCode::from(126)
                    }
                };
            }
        }
    }

    if cfg.transparent_root {
        let canonical_elf = std::fs::canonicalize(&host_bin).unwrap_or(host_bin);
        cfg.exe_path = Some(canonical_elf.to_string_lossy().into_owned());
    } else {
        cfg.exe_path = Some(cmd_path.to_string_lossy().into_owned());
    }
    match run_elf_live(&bin_bytes, &opts.guest_cmd, &envp, &cfg) {
        Ok(report) => {
            if opts.show_stats || opts.verbose {
                eprintln!(
                    "[hl-rust] exit_code={} setup={:.3} ms exec={:.3} ms syscalls={} denied={}",
                    report.exit_code,
                    report.setup_duration.as_secs_f64() * 1000.0,
                    report.exec_duration.as_secs_f64() * 1000.0,
                    report.stats.total_syscalls,
                    report.stats.total_denied(),
                );
                if !report.stats.denied_syscalls.is_empty() {
                    let list: Vec<String> = report
                        .stats
                        .denied_syscalls
                        .iter()
                        .map(|(nr, cnt)| {
                            format!("{}({nr})={cnt}", hypercage_abi::syscall::syscall_name(*nr))
                        })
                        .collect();
                    eprintln!("[hl-rust] denied_syscalls: {}", list.join(", "));
                }
            }
            ExitCode::from((report.exit_code & 0xFF) as u8)
        }
        Err(e) => {
            eprintln!("hl: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_daemon_subcommand(args: &[String]) -> ExitCode {
    let mut cfg = DaemonConfig::default();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage daemon: --socket requires a path");
                    return ExitCode::from(2);
                }
                cfg.socket_path = PathBuf::from(&args[i]);
            }
            "--pool-size" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage daemon: --pool-size requires an integer");
                    return ExitCode::from(2);
                }
                match args[i].parse::<usize>() {
                    Ok(n) if (1..=32).contains(&n) => cfg.pool_size = n,
                    _ => {
                        eprintln!("hypercage daemon: --pool-size must be between 1 and 32");
                        return ExitCode::from(2);
                    }
                }
            }
            "--ram-mb" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage daemon: --ram-mb requires an integer");
                    return ExitCode::from(2);
                }
                match args[i].parse::<u64>() {
                    Ok(n) if (8..=16384).contains(&n) => cfg.default_ram_size = n * 1024 * 1024,
                    _ => {
                        eprintln!("hypercage daemon: --ram-mb must be between 8 and 16384");
                        return ExitCode::from(2);
                    }
                }
            }
            "-h" | "--help" => {
                eprintln!("{}", usage());
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("hypercage daemon: unknown flag '{other}'");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    match HyperCageDaemon::run_foreground(cfg) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hypercage daemon: {e}");
            ExitCode::from(1)
        }
    }
}

fn run_exec_subcommand(args: &[String]) -> ExitCode {
    let mut use_daemon = false;
    let mut socket_path: Option<PathBuf> = None;
    let mut root_dir: Option<PathBuf> = None;
    let mut root_writable = true;
    let mut ro_binds: Vec<MountSpec> = Vec::new();
    let mut tmpfs_mounts: Vec<PathBuf> = Vec::new();
    let mut extra_env: Vec<String> = Vec::new();
    let mut no_net = true;
    let mut virt_net = false;
    let mut drop_caps = false;
    let mut allow_io_uring = false;
    let mut allow_vulkan_unsafe = false;
    let mut allow_audio = false;
    let mut allow_wayland = false;
    let mut allow_dbus = false;
    let mut allow_jit = false;
    let mut seccomp_vmm = false;
    let mut landlock_root = false;
    let mut strict_sandbox = false;
    let mut ram_mb: u64 = 64;
    let mut fast_exit = false;
    let mut show_stats = false;

    let mut i = 0;
    let mut guest_cmd: Vec<String> = Vec::new();

    while i < args.len() {
        match args[i].as_str() {
            "--" => {
                guest_cmd.extend_from_slice(&args[i + 1..]);
                break;
            }
            "--daemon" => use_daemon = true,
            "--socket" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --socket requires a path");
                    return ExitCode::from(2);
                }
                socket_path = Some(PathBuf::from(&args[i]));
            }
            "--root" | "--rootfs" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --root/--rootfs requires a path");
                    return ExitCode::from(2);
                }
                root_dir = Some(PathBuf::from(&args[i]));
            }
            "--sandbox" => {
                // Support both `--sandbox <dir>` and `--rootfs <dir> --sandbox`.
                if root_dir.is_none()
                    && i + 1 < args.len()
                    && !args[i + 1].starts_with('-')
                {
                    i += 1;
                    root_dir = Some(PathBuf::from(&args[i]));
                } else if root_dir.is_none() {
                    eprintln!("hypercage: --sandbox requires a path (or combine with --rootfs <dir>)");
                    return ExitCode::from(2);
                }
                landlock_root = true;
                drop_caps = true;
                strict_sandbox = true;
            }
            "--ro-root" => root_writable = false,
            "--tmpfs" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --tmpfs requires a guest path");
                    return ExitCode::from(2);
                }
                tmpfs_mounts.push(PathBuf::from(&args[i]));
            }
            "--ro-bind" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --ro-bind requires <host:guest>");
                    return ExitCode::from(2);
                }
                let Some((host, guest)) = args[i].split_once(':') else {
                    eprintln!("hypercage: --ro-bind must be formatted as <host:guest>");
                    return ExitCode::from(2);
                };
                ro_binds.push(MountSpec {
                    host_path: PathBuf::from(host),
                    guest_path: PathBuf::from(guest),
                });
            }
            "--env" => {
                i += 1;
                if i >= args.len() || !args[i].contains('=') {
                    eprintln!("hypercage: --env requires <KEY=VAL>");
                    return ExitCode::from(2);
                }
                extra_env.push(args[i].clone());
            }
            "--no-net" => {
                no_net = true;
                virt_net = false;
            }
            "--virt-net" => {
                no_net = false;
                virt_net = true;
            }
            "--drop-caps" => drop_caps = true,
            "--allow-io-uring" => allow_io_uring = true,
            "--allow-vulkan-unsafe" => allow_vulkan_unsafe = true,
            "--allow-audio" => allow_audio = true,
            "--allow-wayland" => allow_wayland = true,
            "--allow-dbus" => allow_dbus = true,
            "--allow-jit" => allow_jit = true,
            "--seccomp-vmm" => seccomp_vmm = true,
            "--landlock-root" => landlock_root = true,
            "--ram-mb" => {
                i += 1;
                if i >= args.len() {
                    eprintln!("hypercage: --ram-mb requires an integer");
                    return ExitCode::from(2);
                }
                match args[i].parse::<u64>() {
                    Ok(n) if (8..=16384).contains(&n) => ram_mb = n,
                    _ => {
                        eprintln!("hypercage: --ram-mb must be between 8 and 16384");
                        return ExitCode::from(2);
                    }
                }
            }
            "--fast-exit" => fast_exit = true,
            "--stats" => show_stats = true,
            "-h" | "--help" => {
                eprintln!("{}", usage());
                return ExitCode::SUCCESS;
            }
            other if other.starts_with('-') => {
                eprintln!("hypercage: unknown flag '{other}'");
                return ExitCode::from(2);
            }
            _ => {
                guest_cmd.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if guest_cmd.is_empty() {
        eprintln!("hypercage: missing <elf-binary>\n\n{}", usage());
        return ExitCode::from(2);
    }

    let elf_path = PathBuf::from(&guest_cmd[0]);
    let canonical_elf = std::fs::canonicalize(&elf_path).unwrap_or_else(|_| elf_path.clone());
    let transparent_root = root_dir.is_none();
    let resolved_root = root_dir.unwrap_or_else(|| PathBuf::from("/"));
    let initial_cwd = if transparent_root {
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"))
    } else {
        PathBuf::from("/")
    };
    let envp: Vec<String> = if transparent_root {
        let mut vars: Vec<String> = std::env::vars()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        for entry in extra_env {
            if let Some((key, _)) = entry.split_once('=') {
                if let Some(pos) = vars
                    .iter()
                    .position(|existing| existing.split_once('=').is_some_and(|(k, _)| k == key))
                {
                    vars[pos] = entry;
                    continue;
                }
            }
            vars.push(entry);
        }
        vars
    } else {
        let mut vars = vec!["PATH=/bin:/usr/bin".to_string(), "HOME=/".to_string()];
        let mut forward_if_unset = |key: &str| {
            if !extra_env
                .iter()
                .any(|e| e.split_once('=').is_some_and(|(k, _)| k == key))
                && !vars
                    .iter()
                    .any(|e| e.split_once('=').is_some_and(|(k, _)| k == key))
            {
                if let Ok(val) = std::env::var(key) {
                    vars.push(format!("{key}={val}"));
                }
            }
        };
        if allow_vulkan_unsafe {
            for key in [
                "SV_SOCKET",
                "VK_ICD_FILENAMES",
                "VK_DRIVER_FILES",
                "LD_LIBRARY_PATH",
            ] {
                forward_if_unset(key);
            }
        }
        if allow_wayland {
            forward_if_unset("XDG_RUNTIME_DIR");
            forward_if_unset("WAYLAND_DISPLAY");
        }
        if allow_audio {
            forward_if_unset("XDG_RUNTIME_DIR");
            forward_if_unset("PIPEWIRE_REMOTE");
            forward_if_unset("PULSE_SERVER");
        }
        if allow_dbus {
            forward_if_unset("XDG_RUNTIME_DIR");
            forward_if_unset("DBUS_SESSION_BUS_ADDRESS");
        }
        for entry in extra_env {
            if let Some((key, _)) = entry.split_once('=') {
                if let Some(pos) = vars
                    .iter()
                    .position(|existing| existing.split_once('=').is_some_and(|(k, _)| k == key))
                {
                    vars[pos] = entry;
                    continue;
                }
            }
            vars.push(entry);
        }
        vars
    };

    if allow_vulkan_unsafe {
        eprintln!(
            "[hypercage] WARNING: --allow-vulkan-unsafe enabled; Vulkan/GPU passthrough is NOT a security boundary"
        );
    }

    if use_daemon {
        let sock = socket_path.unwrap_or_else(default_daemon_socket_path);
        let req = DaemonRunRequest {
            root_dir: resolved_root,
            transparent_root,
            initial_cwd,
            root_writable,
            ro_binds,
            no_net,
            allow_vulkan_unsafe,
            allow_audio,
            allow_wayland,
            allow_dbus,
            drop_caps,
            seccomp_vmm,
            apply_initial_host_landlock: landlock_root,
            ram_size: ram_mb * 1024 * 1024,
            exe_path: canonical_elf.to_string_lossy().into_owned(),
            elf_path: Some(canonical_elf),
            elf_bytes: Vec::new(),
            argv: guest_cmd,
            envp,
            timeout: None,
        };
        return match DaemonClient::run(&sock, &req) {
            Ok(resp) => {
                if !resp.stdout.is_empty() {
                    let _ = std::io::stdout().write_all(&resp.stdout);
                }
                if !resp.stderr.is_empty() {
                    let _ = std::io::stderr().write_all(&resp.stderr);
                }
                if show_stats {
                    eprintln!(
                        "[hypercage-daemon] exit_code={} vm_setup={:.3} ms  exec={:.3} ms  syscalls={}  denied={}",
                        resp.exit_code,
                        resp.setup_duration.as_secs_f64() * 1000.0,
                        resp.exec_duration.as_secs_f64() * 1000.0,
                        resp.total_syscalls,
                        resp.total_denied,
                    );
                }
                ExitCode::from((resp.exit_code & 0xFF) as u8)
            }
            Err(e) => {
                eprintln!("hypercage --daemon: {e}");
                ExitCode::from(1)
            }
        };
    }

    let resolved_elf_path = if !transparent_root && elf_path.is_absolute() {
        resolve_guest_path_in_root(&resolved_root, &elf_path).unwrap_or_else(|| elf_path.clone())
    } else {
        elf_path.clone()
    };
    let elf_bytes = match std::fs::read(&resolved_elf_path) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("hypercage: failed to read '{}': {e}", resolved_elf_path.display());
            return ExitCode::from(1);
        }
    };

    let mut cfg = if transparent_root {
        SandboxConfig::transparent()
    } else {
        SandboxConfig::new(resolved_root)
    };
    cfg.initial_cwd = initial_cwd;
    cfg.root_writable = root_writable;
    cfg.ro_binds = ro_binds;
    cfg.tmpfs_mounts = tmpfs_mounts;
    cfg.no_net = no_net;
    if virt_net {
        cfg.virt_net = Some(VirtNetContext::default_isolated());
    }
    cfg.drop_caps = drop_caps;
    cfg.allow_io_uring = allow_io_uring;
    cfg.allow_container_bpf_keyring = !strict_sandbox;
    cfg.allow_vulkan_unsafe = allow_vulkan_unsafe;
    cfg.allow_audio = allow_audio;
    cfg.allow_wayland = allow_wayland;
    cfg.allow_dbus = allow_dbus;
    cfg.allow_jit_wx = allow_jit;
    cfg.seccomp_vmm = seccomp_vmm;
    cfg.apply_initial_host_landlock = landlock_root;
    cfg.ram_size = ram_mb * 1024 * 1024;
    cfg.leak_vm_for_fast_exit = fast_exit;
    cfg.exe_path = Some(canonical_elf.to_string_lossy().into_owned());

    match run_elf_live(&elf_bytes, &guest_cmd, &envp, &cfg) {
        Ok(report) => {
            if show_stats {
                let mode = if report.transparent_root {
                    "transparent"
                } else {
                    "jailed"
                };
                eprintln!(
                    "[hypercage] exit_code={} mode={mode} allow_vulkan_unsafe={} allow_audio={} allow_wayland={} allow_dbus={}",
                    report.exit_code,
                    report.allow_vulkan_unsafe,
                    allow_audio,
                    allow_wayland,
                    allow_dbus
                );
                eprintln!(
                    "[hypercage] vm_setup={:.3} ms  exec={:.3} ms  syscalls={}  denied={}",
                    report.setup_duration.as_secs_f64() * 1000.0,
                    report.exec_duration.as_secs_f64() * 1000.0,
                    report.stats.total_syscalls,
                    report.stats.total_denied(),
                );
                eprintln!(
                    "[hypercage] host_ratchet: no_new_privs={} landlock_domains={} seccomp_filters={} cap_drops={}",
                    report.ratchet.no_new_privs,
                    report.ratchet.landlock_domains_applied,
                    report.ratchet.seccomp_filters_applied,
                    report.ratchet.cap_drops_applied,
                );
                if !report.stats.denied_syscalls.is_empty() {
                    let list: Vec<String> = report
                        .stats
                        .denied_syscalls
                        .iter()
                        .map(|(&nr, &cnt)| format!("{}({nr})={cnt}", syscall_name(nr)))
                        .collect();
                    eprintln!("[hypercage] denied_syscalls: {}", list.join(", "));
                }
            }
            ExitCode::from((report.exit_code & 0xFF) as u8)
        }
        Err(e) => {
            eprintln!("hypercage: {e}");
            ExitCode::from(1)
        }
    }
}
