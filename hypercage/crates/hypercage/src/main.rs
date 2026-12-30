#![forbid(unsafe_code)]

//! HyperCage CLI:
//! `hypercage run [--daemon] [--socket <path>] [--root <dir> | --sandbox <dir>] [--ro-root] [--ro-bind <host:guest>] [--rw-bind <host:guest>] [--cwd <guest-path>] [--no-net] [--virt-net] [--tcp-unix-proxy <guest-ip:guest-port=host-unix-path>] [--drop-caps] [--allow-vulkan-unsafe] [--allow-audio] [--allow-wayland] [--allow-dbus] [--allow-jit] [--seccomp-vmm] [--ram-mb <N>] [--stats] -- <elf-binary> [args...]`
//! `hypercage daemon [--socket <path>] [--pool-size <N>] [--ram-mb <N>]`

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use hypercage::{
    default_daemon_socket_path, hl_usage, parse_hl_args, parse_tcp_unix_proxy_spec,
    run_daemon_worker, run_elf_live, run_macho_host_passthrough, should_auto_activate_hl_mode,
    DaemonClient, DaemonConfig, DaemonRunRequest, HlInvocation, HlRunOptions, HyperCageDaemon,
    SandboxConfig, TcpUnixProxySpec,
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
  --rw-bind <host:guest>  Add a writable bind mount (repeatable)
  --cwd <guest-path>      Set the initial guest working directory (must be an absolute path)
  --tmpfs <guest-path>    Mount an in-memory writable tmpfs at <guest-path> (repeatable)
  --env <KEY=VAL>         Pass an environment variable into the guest (repeatable)
  --no-net                Deny networking syscalls (enabled by default)
  --virt-net              Enable isolated pure-Rust virtual loopback network namespace
  --tcp-unix-proxy <guest-ip:guest-port=host-unix-path>
                          Proxy an allowlisted guest TCP endpoint to a host AF_UNIX stream socket (repeatable, composable with --virt-net)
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
    let _ = hypercage_sys::raise_nofile_limit(65_536);
    let raw_args: Vec<String> = std::env::args().collect();
    let argv0 = raw_args.first().map(String::as_str).unwrap_or("hypercage");
    let args = if raw_args.len() > 1 {
        &raw_args[1..]
    } else {
        &[]
    };

    if args.first().map(String::as_str) == Some("__daemon-worker") {
        return run_daemon_worker_subcommand(&args[1..]);
    }

    if should_auto_activate_hl_mode(argv0, args, |k| std::env::var(k).ok()) {
        return run_hl_subcommand(args);
    }

    if args.is_empty() || args[0] == "-h" || args[0] == "--help" {
        println!("{}", usage());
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

fn run_daemon_worker_subcommand(args: &[String]) -> ExitCode {
    let mut ram_bytes: u64 = 64 * 1024 * 1024;
    let mut i = 0usize;
    while i < args.len() {
        if args[i] == "--ram-bytes" {
            if let Some(val) = args.get(i + 1) {
                if let Ok(parsed) = val.parse::<u64>() {
                    ram_bytes = parsed;
                }
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    match run_daemon_worker(ram_bytes) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("hypercage __daemon-worker: {e}");
            ExitCode::from(1)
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
            println!("{}", hl_usage());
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

    let mut envp = opts.build_envp(std::env::vars());
    // In rooted `--sysroot` mode, if `HOME` was inherited from the host (not set via
    // `--guest-home` or `--env HOME=...`) and points to a directory absent from the
    // sysroot and binds (e.g. macOS `/Users/<name>`), fall back to `/tmp` when `/tmp`
    // is writable-bound so apps like Firefox (`--profile`) and Chromium Crashpad do not
    // fail trying to create `$HOME/.config` inside a read-only Nix store sysroot.
    if !cfg.transparent_root
        && !opts.isolated
        && opts.guest_home.is_none()
        && !opts
            .extra_env
            .iter()
            .any(|e| e.starts_with("HOME="))
    {
        let has_writable_tmp = cfg
            .rw_binds
            .iter()
            .any(|b| b.guest_path == Path::new("/tmp"));
        if has_writable_tmp {
            if let Some(pos) = envp.iter().position(|e| e.starts_with("HOME=")) {
                let home_val = &envp[pos]["HOME=".len()..];
                let home_path = Path::new(home_val);
                let exists_in_bind = cfg
                    .rw_binds
                    .iter()
                    .chain(cfg.ro_binds.iter())
                    .any(|b| {
                        if let Ok(rel) = home_path.strip_prefix(&b.guest_path) {
                            let cand = if rel.as_os_str().is_empty() {
                                b.host_path.clone()
                            } else {
                                b.host_path.join(rel)
                            };
                            cand.is_dir()
                        } else {
                            false
                        }
                    });
                let exists_in_root = home_path
                    .strip_prefix("/")
                    .ok()
                    .is_some_and(|rel| !rel.as_os_str().is_empty() && cfg.root_dir.join(rel).is_dir());
                if !exists_in_bind && !exists_in_root {
                    envp[pos] = "HOME=/tmp".to_string();
                }
            }
        }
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
                    let is_arm64 = report.stats.guest_arch_aarch64;
                    let list: Vec<String> = report
                        .stats
                        .denied_syscalls
                        .iter()
                        .map(|(nr, cnt)| {
                            let name = if is_arm64 {
                                hypercage_abi::syscall::aarch64_to_x86_64(*nr)
                                    .map(hypercage_abi::syscall::syscall_name)
                                    .unwrap_or_else(|| hypercage_abi::syscall::syscall_name(*nr))
                            } else {
                                hypercage_abi::syscall::syscall_name(*nr)
                            };
                            format!("{name}({nr})={cnt}")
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
                println!("{}", usage());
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

#[derive(Debug, Clone)]
struct RunCliArgs {
    use_daemon: bool,
    socket_path: Option<PathBuf>,
    root_dir: Option<PathBuf>,
    root_writable: bool,
    ro_binds: Vec<MountSpec>,
    rw_binds: Vec<MountSpec>,
    cwd: Option<PathBuf>,
    tmpfs_mounts: Vec<PathBuf>,
    extra_env: Vec<String>,
    no_net: bool,
    virt_net: bool,
    tcp_unix_proxies: Vec<TcpUnixProxySpec>,
    drop_caps: bool,
    allow_io_uring: bool,
    allow_vulkan_unsafe: bool,
    allow_audio: bool,
    allow_wayland: bool,
    allow_dbus: bool,
    allow_jit: bool,
    seccomp_vmm: bool,
    landlock_root: bool,
    strict_sandbox: bool,
    ram_mb: u64,
    fast_exit: bool,
    show_stats: bool,
    guest_cmd: Vec<String>,
}

#[derive(Debug, Clone)]
enum RunCliAction {
    Help,
    Run(RunCliArgs),
}

fn parse_mount_bind_flag(flag: &str, raw: &str) -> Result<MountSpec, String> {
    let Some((host, guest)) = raw.split_once(':') else {
        return Err(format!("hypercage: {flag} must be formatted as <host:guest>"));
    };
    if host.is_empty() || guest.is_empty() {
        return Err(format!(
            "hypercage: {flag} requires non-empty <host:guest> paths"
        ));
    }
    if host.contains('\0') || guest.contains('\0') {
        return Err(format!("hypercage: {flag} paths must not contain NUL bytes"));
    }
    if !guest.starts_with('/') {
        return Err(format!(
            "hypercage: {flag} guest path '{guest}' must be absolute"
        ));
    }
    Ok(MountSpec {
        host_path: PathBuf::from(host),
        guest_path: PathBuf::from(guest),
    })
}

fn parse_run_args(args: &[String]) -> Result<RunCliAction, String> {
    let mut use_daemon = false;
    let mut socket_path: Option<PathBuf> = None;
    let mut root_dir: Option<PathBuf> = None;
    let mut root_writable = true;
    let mut ro_binds: Vec<MountSpec> = Vec::new();
    let mut rw_binds: Vec<MountSpec> = Vec::new();
    let mut cwd: Option<PathBuf> = None;
    let mut tmpfs_mounts: Vec<PathBuf> = Vec::new();
    let mut extra_env: Vec<String> = Vec::new();
    let mut no_net = true;
    let mut virt_net = false;
    let mut tcp_unix_proxies: Vec<TcpUnixProxySpec> = Vec::new();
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
                    return Err("hypercage: --socket requires a path".to_string());
                }
                socket_path = Some(PathBuf::from(&args[i]));
            }
            "--root" | "--rootfs" => {
                i += 1;
                if i >= args.len() {
                    return Err("hypercage: --root/--rootfs requires a path".to_string());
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
                    return Err(
                        "hypercage: --sandbox requires a path (or combine with --rootfs <dir>)"
                            .to_string(),
                    );
                }
                landlock_root = true;
                drop_caps = true;
                strict_sandbox = true;
            }
            "--ro-root" => root_writable = false,
            "--tmpfs" => {
                i += 1;
                if i >= args.len() {
                    return Err("hypercage: --tmpfs requires a guest path".to_string());
                }
                tmpfs_mounts.push(PathBuf::from(&args[i]));
            }
            "--ro-bind" => {
                i += 1;
                if i >= args.len() {
                    return Err("hypercage: --ro-bind requires <host:guest>".to_string());
                }
                ro_binds.push(parse_mount_bind_flag("--ro-bind", &args[i])?);
            }
            "--rw-bind" => {
                i += 1;
                if i >= args.len() {
                    return Err("hypercage: --rw-bind requires <host:guest>".to_string());
                }
                rw_binds.push(parse_mount_bind_flag("--rw-bind", &args[i])?);
            }
            "--cwd" => {
                i += 1;
                if i >= args.len() {
                    return Err("hypercage: --cwd requires <guest-path>".to_string());
                }
                let raw = &args[i];
                if raw.is_empty() || !raw.starts_with('/') || raw.contains('\0') {
                    return Err(format!(
                        "hypercage: --cwd '{raw}' must be a non-empty absolute guest path"
                    ));
                }
                cwd = Some(PathBuf::from(raw));
            }
            "--env" => {
                i += 1;
                if i >= args.len() || !args[i].contains('=') {
                    return Err("hypercage: --env requires <KEY=VAL>".to_string());
                }
                extra_env.push(args[i].clone());
            }
            "--no-net" => {
                no_net = true;
                virt_net = false;
                tcp_unix_proxies.clear();
            }
            "--virt-net" => {
                no_net = false;
                virt_net = true;
            }
            "--tcp-unix-proxy" => {
                i += 1;
                if i >= args.len() {
                    return Err(
                        "hypercage: --tcp-unix-proxy requires <guest-ip:guest-port=host-unix-path>"
                            .to_string(),
                    );
                }
                let spec = parse_tcp_unix_proxy_spec(&args[i])
                    .map_err(|e| format!("hypercage: {e}"))?;
                if tcp_unix_proxies
                    .iter()
                    .any(|existing| existing.guest_addr == spec.guest_addr)
                {
                    return Err(format!(
                        "hypercage: duplicate --tcp-unix-proxy mapping for {}",
                        spec.guest_addr
                    ));
                }
                tcp_unix_proxies.push(spec);
                no_net = false;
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
                    return Err("hypercage: --ram-mb requires an integer".to_string());
                }
                match args[i].parse::<u64>() {
                    Ok(n) if (8..=16384).contains(&n) => ram_mb = n,
                    _ => {
                        return Err(
                            "hypercage: --ram-mb must be between 8 and 16384".to_string(),
                        );
                    }
                }
            }
            "--fast-exit" => fast_exit = true,
            "--stats" => show_stats = true,
            "-h" | "--help" => {
                return Ok(RunCliAction::Help);
            }
            other if other.starts_with('-') => {
                return Err(format!("hypercage: unknown flag '{other}'"));
            }
            _ => {
                guest_cmd.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if guest_cmd.is_empty() {
        return Err(format!("hypercage: missing <elf-binary>\n\n{}", usage()));
    }

    Ok(RunCliAction::Run(RunCliArgs {
        use_daemon,
        socket_path,
        root_dir,
        root_writable,
        ro_binds,
        rw_binds,
        cwd,
        tmpfs_mounts,
        extra_env,
        no_net,
        virt_net,
        tcp_unix_proxies,
        drop_caps,
        allow_io_uring,
        allow_vulkan_unsafe,
        allow_audio,
        allow_wayland,
        allow_dbus,
        allow_jit,
        seccomp_vmm,
        landlock_root,
        strict_sandbox,
        ram_mb,
        fast_exit,
        show_stats,
        guest_cmd,
    }))
}

fn resolve_guest_path_in_mounts(
    ro_binds: &[MountSpec],
    rw_binds: &[MountSpec],
    guest_path: &Path,
) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for bind in ro_binds.iter().chain(rw_binds.iter()) {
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

fn run_exec_subcommand(args: &[String]) -> ExitCode {
    let cli = match parse_run_args(args) {
        Ok(RunCliAction::Help) => {
            println!("{}", usage());
            return ExitCode::SUCCESS;
        }
        Ok(RunCliAction::Run(parsed)) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    let RunCliArgs {
        use_daemon,
        socket_path,
        root_dir,
        root_writable,
        ro_binds,
        rw_binds,
        cwd,
        tmpfs_mounts,
        extra_env,
        no_net,
        virt_net,
        tcp_unix_proxies,
        drop_caps,
        allow_io_uring,
        allow_vulkan_unsafe,
        allow_audio,
        allow_wayland,
        allow_dbus,
        allow_jit,
        seccomp_vmm,
        landlock_root,
        strict_sandbox,
        ram_mb,
        fast_exit,
        show_stats,
        guest_cmd,
    } = cli;

    let elf_path = PathBuf::from(&guest_cmd[0]);
    let canonical_elf = std::fs::canonicalize(&elf_path).unwrap_or_else(|_| elf_path.clone());
    let transparent_root = root_dir.is_none();
    let resolved_root = root_dir.unwrap_or_else(|| PathBuf::from("/"));
    let initial_cwd = if let Some(explicit_cwd) = cwd {
        explicit_cwd
    } else if transparent_root {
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
        if !rw_binds.is_empty() || !tcp_unix_proxies.is_empty() {
            eprintln!(
                "hypercage: --daemon does not yet support --rw-bind or --tcp-unix-proxy; run directly without --daemon"
            );
            return ExitCode::from(2);
        }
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
        resolve_guest_path_in_mounts(&ro_binds, &rw_binds, &elf_path)
            .or_else(|| resolve_guest_path_in_root(&resolved_root, &elf_path))
            .unwrap_or_else(|| elf_path.clone())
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
    cfg.rw_binds = rw_binds;
    cfg.tmpfs_mounts = tmpfs_mounts;
    cfg.no_net = no_net;
    if !tcp_unix_proxies.is_empty() {
        cfg.virt_net = Some(VirtNetContext::isolated_with_tcp_unix_proxies(
            &tcp_unix_proxies,
        ));
        cfg.tcp_unix_proxies = tcp_unix_proxies;
        cfg.no_net = false;
    } else if virt_net {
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
                    let is_arm64 = report.stats.guest_arch_aarch64;
                    let list: Vec<String> = report
                        .stats
                        .denied_syscalls
                        .iter()
                        .map(|(&nr, &cnt)| {
                            let name = if is_arm64 {
                                hypercage_abi::syscall::aarch64_to_x86_64(nr)
                                    .map(syscall_name)
                                    .unwrap_or_else(|| syscall_name(nr))
                            } else {
                                syscall_name(nr)
                            };
                            format!("{name}({nr})={cnt}")
                        })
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;

    fn strs(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_string()).collect()
    }

    #[test]
    fn parse_run_args_rw_bind_and_cwd() {
        let parsed = parse_run_args(&strs(&[
            "--sandbox",
            "/tmp/root",
            "--ro-root",
            "--ro-bind",
            "/nix/store:/nix/store",
            "--rw-bind",
            "/tmp/work:/work",
            "--rw-bind",
            "/tmp/cache:/cache",
            "--cwd",
            "/work",
            "--",
            "/bin/app",
            "--flag",
        ]))
        .unwrap();
        let RunCliAction::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert_eq!(cli.root_dir, Some(PathBuf::from("/tmp/root")));
        assert!(!cli.root_writable);
        assert_eq!(cli.ro_binds.len(), 1);
        assert_eq!(cli.rw_binds.len(), 2);
        assert_eq!(cli.rw_binds[0].host_path, PathBuf::from("/tmp/work"));
        assert_eq!(cli.rw_binds[0].guest_path, PathBuf::from("/work"));
        assert_eq!(cli.rw_binds[1].host_path, PathBuf::from("/tmp/cache"));
        assert_eq!(cli.rw_binds[1].guest_path, PathBuf::from("/cache"));
        assert_eq!(cli.cwd, Some(PathBuf::from("/work")));
        assert_eq!(cli.guest_cmd, strs(&["/bin/app", "--flag"]));
    }

    #[test]
    fn parse_run_args_rw_bind_and_cwd_validation_errors() {
        // Missing value or malformed --rw-bind
        assert!(parse_run_args(&strs(&["--rw-bind"])).is_err());
        assert!(parse_run_args(&strs(&["--rw-bind", "/tmp/work", "--", "/bin/a"])).is_err());
        assert!(parse_run_args(&strs(&["--rw-bind", ":/work", "--", "/bin/a"])).is_err());
        assert!(parse_run_args(&strs(&["--rw-bind", "/tmp/work:", "--", "/bin/a"])).is_err());
        assert!(parse_run_args(&strs(&["--rw-bind", "/tmp/work:rel/work", "--", "/bin/a"])).is_err());

        // Missing value or relative --cwd
        assert!(parse_run_args(&strs(&["--cwd"])).is_err());
        assert!(parse_run_args(&strs(&["--cwd", "", "--", "/bin/a"])).is_err());
        assert!(parse_run_args(&strs(&["--cwd", "work", "--", "/bin/a"])).is_err());
    }

    #[test]
    fn parse_run_args_tcp_unix_proxy_repeatable_and_composable_with_virt_net() {
        let parsed = parse_run_args(&strs(&[
            "--sandbox",
            "/tmp/root",
            "--virt-net",
            "--tcp-unix-proxy",
            "169.254.1.1:8080=/run/t3/api.sock",
            "--tcp-unix-proxy",
            "169.254.1.2:9090=/run/t3/mcp.sock",
            "--seccomp-vmm",
            "--",
            "/bin/claude",
        ]))
        .unwrap();
        let RunCliAction::Run(cli) = parsed else {
            panic!("expected Run");
        };
        assert!(!cli.no_net);
        assert!(cli.virt_net);
        assert!(cli.seccomp_vmm);
        assert_eq!(cli.tcp_unix_proxies.len(), 2);
        assert_eq!(
            cli.tcp_unix_proxies[0].guest_addr,
            "169.254.1.1:8080".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            cli.tcp_unix_proxies[0].host_unix_path,
            PathBuf::from("/run/t3/api.sock")
        );
        assert_eq!(
            cli.tcp_unix_proxies[1].guest_addr,
            "169.254.1.2:9090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            cli.tcp_unix_proxies[1].host_unix_path,
            PathBuf::from("/run/t3/mcp.sock")
        );

        // Flag order independence: --tcp-unix-proxy before --virt-net.
        let parsed2 = parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "169.254.1.1:8080=/run/t3/api.sock",
            "--virt-net",
            "--",
            "/bin/claude",
        ]))
        .unwrap();
        let RunCliAction::Run(cli2) = parsed2 else {
            panic!("expected Run");
        };
        assert!(!cli2.no_net);
        assert!(cli2.virt_net);
        assert_eq!(cli2.tcp_unix_proxies.len(), 1);

        // Duplicate guest endpoint rejected.
        assert!(parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "169.254.1.1:8080=/run/t3/a.sock",
            "--tcp-unix-proxy",
            "169.254.1.1:8080=/run/t3/b.sock",
            "--",
            "/bin/claude",
        ]))
        .is_err());

        // Loopback, port 0, relative host socket path rejected.
        assert!(parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "127.0.0.1:8080=/run/t3/a.sock",
            "--",
            "/bin/claude",
        ]))
        .is_err());
        assert!(parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "169.254.1.1:0=/run/t3/a.sock",
            "--",
            "/bin/claude",
        ]))
        .is_err());
        assert!(parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "169.254.1.1:8080=relative.sock",
            "--",
            "/bin/claude",
        ]))
        .is_err());

        // Explicit --no-net after --tcp-unix-proxy clears proxies and restores no_net.
        let parsed3 = parse_run_args(&strs(&[
            "--tcp-unix-proxy",
            "169.254.1.1:8080=/run/t3/api.sock",
            "--no-net",
            "--",
            "/bin/claude",
        ]))
        .unwrap();
        let RunCliAction::Run(cli3) = parsed3 else {
            panic!("expected Run");
        };
        assert!(cli3.no_net);
        assert!(cli3.tcp_unix_proxies.is_empty());
    }

    #[test]
    fn help_usage_preserves_t3_code_run_options_contract() {
        let text = usage();
        assert!(text.contains("Run options:"));
        for flag in [
            "--sandbox",
            "--ro-root",
            "--ro-bind",
            "--rw-bind",
            "--tmpfs",
            "--cwd",
            "--env",
            "--no-net",
            "--virt-net",
            "--tcp-unix-proxy",
            "--allow-jit",
            "--seccomp-vmm",
            "--ram-mb",
        ] {
            assert!(
                text.contains(flag),
                "usage() missing required T3 Code flag {flag}"
            );
        }
        assert!(matches!(
            parse_run_args(&strs(&["--help"])).unwrap(),
            RunCliAction::Help
        ));
    }
}
