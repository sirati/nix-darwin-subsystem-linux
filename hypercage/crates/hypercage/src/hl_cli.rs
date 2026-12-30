//! Pure-safe (`#![forbid(unsafe_code)]`) drop-in HyperLinux (`hl`) CLI parser
//! and environment-variable adapter.
//!
//! Activated automatically when `argv[0]` ends in `hl` or `hl-rust`, or when
//! invoked explicitly as `hypercage hl [OPTIONS] -- <cmd> [args...]`, while
//! keeping 100% compatibility with existing `hypercage run` and `hypercage daemon`.

use std::path::{Path, PathBuf};
use std::time::Duration;

use hypercage_kernel::{HostExecPolicy, MountSpec, VirtNetContext};

use crate::SandboxConfig;

/// Filesystem mode supported by C `hl` (`--fs-mode legacy|rooted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HlFsMode {
    /// Transparent host root (`/`), optionally overlaid with `--sysroot`.
    Legacy,
    /// Strict jailed root filesystem (`--root` / `--sysroot`).
    Rooted,
}

/// Bind mount specification parsed from `--bind <host:guest[:ro]>` or `--bind <guest=host>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlBindSpec {
    pub host_path: PathBuf,
    pub guest_path: PathBuf,
    pub read_only: bool,
}

/// Parsed options for a drop-in `hl` invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HlRunOptions {
    pub sysroot: Option<PathBuf>,
    pub root_dir: Option<PathBuf>,
    pub fs_mode: HlFsMode,
    pub binds: Vec<HlBindSpec>,
    pub container_socket: Option<PathBuf>,
    pub no_host_exec: bool,
    pub uid: Option<u32>,
    pub gid: Option<u32>,
    pub guest_home: Option<PathBuf>,
    pub guest_cwd: Option<PathBuf>,
    pub timeout_secs: Option<u64>,
    pub verbose: bool,
    pub isolated: bool,
    pub app_profile: bool,
    pub trace: Option<String>,
    pub audio_backend: Option<String>,
    pub gdb_port: Option<u16>,
    pub gdb_stop_on_entry: bool,
    pub allow_wayland: bool,
    pub ram_mb: u64,
    pub show_stats: bool,
    pub extra_env: Vec<String>,
    pub guest_cmd: Vec<String>,
}

impl Default for HlRunOptions {
    fn default() -> Self {
        Self {
            sysroot: None,
            root_dir: None,
            fs_mode: HlFsMode::Legacy,
            binds: Vec::new(),
            container_socket: None,
            no_host_exec: false,
            uid: None,
            gid: None,
            guest_home: None,
            guest_cwd: None,
            timeout_secs: None,
            verbose: false,
            isolated: false,
            app_profile: false,
            trace: None,
            audio_backend: None,
            gdb_port: None,
            gdb_stop_on_entry: false,
            allow_wayland: false,
            ram_mb: 2048,
            show_stats: false,
            extra_env: Vec::new(),
            guest_cmd: Vec::new(),
        }
    }
}

/// Top-level parsed `hl` CLI action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HlInvocation {
    Run(HlRunOptions),
    ForkChild {
        bootstrap_fd: i32,
        opts: HlRunOptions,
    },
    Help,
    Version,
}

/// Return `true` when `argv[0]` basename indicates drop-in `hl` invocation
/// (`hl`, `hl-rust`, `hl-linux`, etc.).
pub fn is_hl_argv0(argv0: &str) -> bool {
    let base = Path::new(argv0)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(argv0);
    matches!(base, "hl" | "hl-rust" | "hl-linux")
}

/// Return `true` when `argv[0]`, leading flags, or `HL_*` environment variables
/// indicate that drop-in HyperLinux (`hl`) CLI mode should auto-activate.
pub fn should_auto_activate_hl_mode(
    argv0: &str,
    args: &[String],
    env_lookup: impl Fn(&str) -> Option<String>,
) -> bool {
    if is_hl_argv0(argv0) {
        return true;
    }
    let first = args.first().map(String::as_str).unwrap_or("");
    if matches!(first, "" | "run" | "daemon" | "hl" | "-h" | "--help") {
        return false;
    }
    if matches!(
        first.split_once('=').map(|(k, _)| k).unwrap_or(first),
        "--sysroot"
            | "--fs-mode"
            | "--fork-child"
            | "--container-socket"
            | "--no-host-exec"
            | "--guest-home"
            | "--guest-cwd"
            | "--isolated"
            | "--app-profile"
            | "--audio-backend"
    ) {
        return true;
    }
    for key in [
        "HL_ROOT",
        "HL_CONTAINER_SOCKET",
        "HL_VIRTUAL_ROOT",
        "HL_VFS_MOUNTS",
    ] {
        if env_lookup(key).is_some_and(|v| !v.is_empty()) {
            return true;
        }
    }
    false
}

/// Parse a `--bind` argument supporting both `<host:guest[:ro|:rw]>` and C `hl`'s
/// `<guest=host>` form.
pub fn parse_bind_spec(raw: &str) -> Result<HlBindSpec, String> {
    if let Some((guest, host)) = raw.split_once('=') {
        if guest.is_empty() || host.is_empty() {
            return Err(format!("invalid --bind '{raw}': expected <guest=host>"));
        }
        return Ok(HlBindSpec {
            host_path: PathBuf::from(host),
            guest_path: PathBuf::from(guest),
            read_only: false,
        });
    }
    let parts: Vec<&str> = raw.split(':').collect();
    match parts.as_slice() {
        [host, guest] if !host.is_empty() && !guest.is_empty() => Ok(HlBindSpec {
            host_path: PathBuf::from(host),
            guest_path: PathBuf::from(guest),
            read_only: false,
        }),
        [host, guest, mode] if !host.is_empty() && !guest.is_empty() => {
            let read_only = match *mode {
                "ro" => true,
                "rw" => false,
                other => {
                    return Err(format!(
                        "invalid --bind mode '{other}' in '{raw}': expected 'ro' or 'rw'"
                    ));
                }
            };
            Ok(HlBindSpec {
                host_path: PathBuf::from(host),
                guest_path: PathBuf::from(guest),
                read_only,
            })
        }
        _ => Err(format!(
            "invalid --bind '{raw}': expected <host:guest[:ro|rw]> or <guest=host>"
        )),
    }
}

/// Parse drop-in `hl` CLI arguments combined with `HL_*` environment variables.
pub fn parse_hl_args(
    args: &[String],
    env_lookup: impl Fn(&str) -> Option<String>,
) -> Result<HlInvocation, String> {
    let mut opts = HlRunOptions::default();
    let mut fork_child_fd: Option<i32> = None;
    let mut explicit_fs_mode = false;

    // Inherit standard C `hl` environment variables (CLI flags override).
    if let Some(root) = env_lookup("HL_ROOT") {
        if !root.is_empty() {
            opts.root_dir = Some(PathBuf::from(root));
            opts.fs_mode = HlFsMode::Rooted;
        }
    }
    if let Some(mounts) = env_lookup("HL_VFS_MOUNTS") {
        for spec in mounts.split([';', ',']) {
            let trimmed = spec.trim();
            if !trimmed.is_empty() {
                if let Ok(b) = parse_bind_spec(trimmed) {
                    opts.binds.push(b);
                }
            }
        }
    }
    if let Some(sock) = env_lookup("HL_CONTAINER_SOCKET") {
        if !sock.is_empty() {
            opts.container_socket = Some(PathBuf::from(sock));
        }
    }
    if env_lookup("HL_VIRTUAL_ROOT").as_deref() == Some("1") {
        opts.uid = Some(0);
        opts.gid = Some(0);
    }
    if let Some(uid_s) = env_lookup("HL_VIRTUAL_UID") {
        if let Ok(u) = uid_s.parse::<u32>() {
            opts.uid = Some(u);
        }
    }
    if let Some(gid_s) = env_lookup("HL_VIRTUAL_GID") {
        if let Ok(g) = gid_s.parse::<u32>() {
            opts.gid = Some(g);
        }
    }
    if let Some(tr) = env_lookup("HL_TRACE") {
        if !tr.is_empty() {
            opts.trace = Some(tr);
        }
    }
    if let Some(ab) = env_lookup("HL_AUDIO_BACKEND") {
        if !ab.is_empty() {
            opts.audio_backend = Some(ab);
        }
    }

    let mut i = 0;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            opts.guest_cmd.extend_from_slice(&args[i + 1..]);
            break;
        }
        // Handle `--flag=value` syntax cleanly.
        let (flag, inline_val) = if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (arg, None),
            }
        } else {
            (arg, None)
        };

        let take_val = |i: &mut usize, name: &str| -> Result<String, String> {
            if let Some(v) = inline_val {
                return Ok(v.to_string());
            }
            *i += 1;
            if *i >= args.len() {
                return Err(format!("hl: {name} requires a value"));
            }
            Ok(args[*i].clone())
        };

        match flag {
            "-h" | "--help" => return Ok(HlInvocation::Help),
            "-V" | "--version" => return Ok(HlInvocation::Version),
            "-v" | "--verbose" => opts.verbose = true,
            "--isolated" => {
                opts.isolated = true;
                opts.no_host_exec = true;
            }
            "--app-profile" => opts.app_profile = true,
            "--no-host-exec" => opts.no_host_exec = true,
            "--gdb-stop-on-entry" => opts.gdb_stop_on_entry = true,
            "--allow-wayland" => opts.allow_wayland = true,
            "--stats" => opts.show_stats = true,
            "--sysroot" => {
                let v = take_val(&mut i, "--sysroot")?;
                opts.sysroot = Some(PathBuf::from(v));
                if !explicit_fs_mode {
                    opts.fs_mode = HlFsMode::Rooted;
                }
            }
            "--root" | "--rootfs" => {
                let v = take_val(&mut i, "--root")?;
                opts.root_dir = Some(PathBuf::from(v));
                if !explicit_fs_mode {
                    opts.fs_mode = HlFsMode::Rooted;
                }
            }
            "--fs-mode" => {
                let v = take_val(&mut i, "--fs-mode")?;
                explicit_fs_mode = true;
                opts.fs_mode = match v.as_str() {
                    "legacy" => HlFsMode::Legacy,
                    "rooted" => HlFsMode::Rooted,
                    other => {
                        return Err(format!(
                            "hl: invalid --fs-mode '{other}' (expected 'legacy' or 'rooted')"
                        ));
                    }
                };
            }
            "--bind" => {
                let v = take_val(&mut i, "--bind")?;
                opts.binds.push(parse_bind_spec(&v)?);
            }
            "--fork-child" => {
                let v = take_val(&mut i, "--fork-child")?;
                let fd: i32 = v
                    .parse()
                    .map_err(|_| format!("hl: invalid --fork-child fd '{v}'"))?;
                if fd < 0 {
                    return Err(format!("hl: --fork-child fd must be >= 0, got {fd}"));
                }
                fork_child_fd = Some(fd);
            }
            "--container-socket" => {
                let v = take_val(&mut i, "--container-socket")?;
                opts.container_socket = Some(PathBuf::from(v));
            }
            "--uid" => {
                let v = take_val(&mut i, "--uid")?;
                opts.uid = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("hl: invalid --uid '{v}'"))?,
                );
            }
            "--gid" => {
                let v = take_val(&mut i, "--gid")?;
                opts.gid = Some(
                    v.parse::<u32>()
                        .map_err(|_| format!("hl: invalid --gid '{v}'"))?,
                );
            }
            "--guest-home" => {
                let v = take_val(&mut i, "--guest-home")?;
                opts.guest_home = Some(PathBuf::from(v));
            }
            "--guest-cwd" => {
                let v = take_val(&mut i, "--guest-cwd")?;
                opts.guest_cwd = Some(PathBuf::from(v));
            }
            "-t" | "--timeout" => {
                let v = take_val(&mut i, "--timeout")?;
                opts.timeout_secs = Some(
                    v.parse::<u64>()
                        .map_err(|_| format!("hl: invalid --timeout '{v}'"))?,
                );
            }
            "--trace" => {
                let v = take_val(&mut i, "--trace")?;
                opts.trace = Some(v);
            }
            "--audio-backend" => {
                let v = take_val(&mut i, "--audio-backend")?;
                opts.audio_backend = Some(v);
            }
            "--gdb" => {
                let v = take_val(&mut i, "--gdb")?;
                opts.gdb_port = Some(
                    v.parse::<u16>()
                        .map_err(|_| format!("hl: invalid --gdb port '{v}'"))?,
                );
            }
            "--ram-mb" => {
                let v = take_val(&mut i, "--ram-mb")?;
                let n: u64 = v
                    .parse()
                    .map_err(|_| format!("hl: invalid --ram-mb '{v}'"))?;
                if !(8..=16384).contains(&n) {
                    return Err("hl: --ram-mb must be between 8 and 16384".to_string());
                }
                opts.ram_mb = n;
            }
            "--env" => {
                let v = take_val(&mut i, "--env")?;
                if !v.contains('=') {
                    return Err("hl: --env requires <KEY=VAL>".to_string());
                }
                opts.extra_env.push(v);
            }
            other if other.starts_with('-') => {
                return Err(format!("hl: unknown flag '{other}'"));
            }
            _ => {
                opts.guest_cmd.extend_from_slice(&args[i..]);
                break;
            }
        }
        i += 1;
    }

    if let Some(fd) = fork_child_fd {
        return Ok(HlInvocation::ForkChild {
            bootstrap_fd: fd,
            opts,
        });
    }
    if opts.guest_cmd.is_empty() {
        return Err("hl: missing <command>".to_string());
    }
    Ok(HlInvocation::Run(opts))
}

impl HlRunOptions {
    /// Convert parsed `hl` CLI options into a [`SandboxConfig`].
    pub fn to_sandbox_config(&self) -> SandboxConfig {
        let chosen_root = self.root_dir.clone().or_else(|| self.sysroot.clone());
        let mut cfg = match (self.fs_mode, chosen_root) {
            (HlFsMode::Rooted, Some(dir)) => {
                if self.isolated {
                    SandboxConfig::sandbox(dir)
                } else {
                    SandboxConfig::new(dir)
                }
            }
            (HlFsMode::Rooted, None) => SandboxConfig::new(PathBuf::from("/")),
            (HlFsMode::Legacy, Some(sysroot)) => {
                let mut c = SandboxConfig::transparent();
                c.ro_binds.push(MountSpec {
                    host_path: sysroot,
                    guest_path: PathBuf::from("/"),
                });
                c
            }
            (HlFsMode::Legacy, None) => SandboxConfig::transparent(),
        };

        for bind in &self.binds {
            let spec = MountSpec {
                host_path: bind.host_path.clone(),
                guest_path: bind.guest_path.clone(),
            };
            if bind.read_only {
                cfg.ro_binds.push(spec);
            } else {
                cfg.rw_binds.push(spec);
            }
        }
        if !self.isolated {
            cfg.allow_io_uring = true;
            cfg.allow_container_bpf_keyring = true;
            cfg.no_net = false;
            cfg.virt_net = Some(VirtNetContext::default_isolated());
            cfg.fuse_broker = Some(std::sync::Arc::new(crate::FuseBroker::new()));
            let has_wayland_env = std::env::var_os("WAYLAND_DISPLAY")
                .is_some_and(|v| !v.is_empty())
                || self
                    .extra_env
                    .iter()
                    .any(|e| e.starts_with("WAYLAND_DISPLAY=") && e.len() > "WAYLAND_DISPLAY=".len());
            let xdg_rt = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from);
            let has_wayland_bind = self.binds.iter().any(|b| {
                let g = b.guest_path.to_string_lossy();
                if g == "/run/waycompose-host"
                    || g.starts_with("/run/waycompose-host/")
                    || g.starts_with("/run/user/")
                    || xdg_rt.as_ref().is_some_and(|rt| b.guest_path == *rt)
                {
                    return true;
                }
                if let Ok(rd) = std::fs::read_dir(&b.host_path) {
                    for entry in rd.flatten() {
                        if entry.file_name().to_string_lossy().starts_with("wayland-") {
                            return true;
                        }
                    }
                }
                false
            });
            if self.allow_wayland || has_wayland_env || has_wayland_bind {
                cfg.allow_wayland = true;
            }
            if let Ok(prime_sock) = std::env::var("WC_HL_PRIME") {
                if !prime_sock.is_empty() {
                    cfg.allow_drm_virtual = true;
                    cfg.wc_hl_prime_socket = Some(PathBuf::from(prime_sock));
                }
            }
            if std::env::var_os("WC_HL_DRM").is_some() || self.container_socket.is_some() {
                cfg.allow_drm_virtual = true;
            }
        }
        if let Some(ref cwd) = self.guest_cwd {
            cfg.initial_cwd = cwd.clone();
        }
        if let Some(secs) = self.timeout_secs {
            cfg.timeout = Some(Duration::from_secs(secs));
        }
        cfg.ram_size = self.ram_mb * 1024 * 1024;
        if self.isolated {
            cfg.guest_uid = self.uid;
            cfg.guest_gid = self.gid;
        } else {
            let (host_uid, host_gid) = hypercage_sys::host_euid_egid();
            cfg.guest_uid = Some(self.uid.unwrap_or(host_uid));
            cfg.guest_gid = Some(self.gid.unwrap_or(host_gid));
        }
        cfg.container_socket = self.container_socket.clone();
        cfg.host_exec_policy =
            if self.no_host_exec || self.isolated || self.fs_mode == HlFsMode::Rooted {
                HostExecPolicy::Denied
            } else {
                HostExecPolicy::Sandboxed
            };
        cfg
    }

    /// Build the guest `envp` vector for `hl` execution.
    ///
    /// In normal `hl` / `--sysroot` mode, inherits the caller's environment (matching C `hl`
    /// parity so `PATH`, `TMPDIR`, etc. are preserved), fills in default `PATH`/`HOME` only
    /// when unset, and applies `--guest-home` / `--env` overrides.
    /// In `--isolated` strict-sandbox mode, starts from a minimal clean environment.
    pub fn build_envp<I>(&self, host_env: I) -> Vec<String>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut envp: Vec<String> = if self.isolated {
            let home = self
                .guest_home
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|| "/".to_string());
            vec!["PATH=/bin:/usr/bin".to_string(), format!("HOME={home}")]
        } else {
            let mut vars: Vec<String> = host_env
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect();
            let set_or_insert = |list: &mut Vec<String>, key: &str, val: String, overwrite: bool| {
                if let Some(pos) = list
                    .iter()
                    .position(|existing| existing.split_once('=').is_some_and(|(k, _)| k == key))
                {
                    if overwrite {
                        list[pos] = format!("{key}={val}");
                    }
                } else {
                    list.push(format!("{key}={val}"));
                }
            };
            if let Some(ref gh) = self.guest_home {
                set_or_insert(&mut vars, "HOME", gh.to_string_lossy().into_owned(), true);
            } else {
                set_or_insert(&mut vars, "HOME", "/".to_string(), false);
            }
            set_or_insert(&mut vars, "PATH", "/bin:/usr/bin".to_string(), false);
            vars
        };

        for entry in &self.extra_env {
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
        envp
    }
}

pub fn hl_usage() -> &'static str {
    "Usage:
  hl [OPTIONS] [--] <command> [args...]
  hypercage hl [OPTIONS] [--] <command> [args...]

HyperLinux drop-in options:
  --sysroot <dir>             Sysroot directory (implies --fs-mode rooted unless --fs-mode is set)
  --fs-mode <legacy|rooted>   Filesystem isolation mode (default: rooted with --sysroot/--root, else legacy)
  --bind <host:guest[:ro]>    Bind mount (also accepts <guest=host>)
  --root <dir>                Jail sandbox / to <dir> (implies --fs-mode rooted)
  --fork-child <fd>           Internal Darwin posix_spawn fork-child bootstrap FD
  --container-socket <path>   Container manager IPC socket (or HL_CONTAINER_SOCKET)
  --no-host-exec              Disable Mach-O Seatbelt passthrough in execve
  --uid <N> / --gid <N>       Virtual guest UID/GID (or HL_VIRTUAL_UID / HL_VIRTUAL_GID)
  --guest-home <path>         Guest HOME directory
  --guest-cwd <path>          Initial guest working directory
  -t, --timeout <secs>        Wall-clock timeout in seconds
  --isolated                  Enable strict sandbox + --no-host-exec
  --allow-wayland             Allow Wayland socket access inside hl mode
  --ram-mb <N>                Guest RAM size in MiB (default: 2048)
  --stats                     Print telemetry to stderr
  -v, --verbose               Verbose diagnostics
  -V, --version               Print version
  -h, --help                  Show this help"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hl_argv0_detection_and_full_flag_parsing() {
        assert!(is_hl_argv0("hl"));
        assert!(is_hl_argv0("/nix/store/xxx-hl/bin/hl"));
        assert!(is_hl_argv0("/usr/local/bin/hl-rust"));
        assert!(!is_hl_argv0("/usr/bin/hypercage"));

        let args: Vec<String> = [
            "--sysroot=/nix/sysroot",
            "--fs-mode=rooted",
            "--bind",
            "/host/data:/data:ro",
            "--bind",
            "/work=/host/work",
            "--container-socket",
            "/run/hl.sock",
            "--no-host-exec",
            "--uid",
            "0",
            "--gid",
            "0",
            "--timeout",
            "30",
            "--ram-mb",
            "128",
            "--",
            "/bin/sh",
            "-c",
            "echo hi",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(opts.sysroot, Some(PathBuf::from("/nix/sysroot")));
        assert_eq!(opts.fs_mode, HlFsMode::Rooted);
        assert_eq!(opts.binds.len(), 2);
        assert!(opts.binds[0].read_only);
        assert_eq!(opts.binds[0].host_path, PathBuf::from("/host/data"));
        assert_eq!(opts.binds[0].guest_path, PathBuf::from("/data"));
        assert!(!opts.binds[1].read_only);
        assert_eq!(opts.binds[1].host_path, PathBuf::from("/host/work"));
        assert_eq!(opts.binds[1].guest_path, PathBuf::from("/work"));
        assert_eq!(opts.container_socket, Some(PathBuf::from("/run/hl.sock")));
        assert!(opts.no_host_exec);
        assert_eq!(opts.uid, Some(0));
        assert_eq!(opts.gid, Some(0));
        assert_eq!(opts.timeout_secs, Some(30));
        assert_eq!(opts.ram_mb, 128);
        assert_eq!(opts.guest_cmd, vec!["/bin/sh", "-c", "echo hi"]);

        let cfg = opts.to_sandbox_config();
        assert_eq!(cfg.root_dir, PathBuf::from("/nix/sysroot"));
        assert!(!cfg.transparent_root);
        assert_eq!(cfg.host_exec_policy, HostExecPolicy::Denied);
        assert_eq!(cfg.guest_uid, Some(0));
        assert_eq!(cfg.guest_gid, Some(0));
        assert_eq!(cfg.ram_size, 128 * 1024 * 1024);
    }

    #[test]
    fn hl_fork_child_and_env_var_inheritance() {
        let args: Vec<String> = ["--fork-child", "7"].iter().map(|s| s.to_string()).collect();
        let inv = parse_hl_args(&args, |k| match k {
            "HL_CONTAINER_SOCKET" => Some("/tmp/mgr.sock".into()),
            "HL_VIRTUAL_ROOT" => Some("1".into()),
            _ => None,
        })
        .unwrap();
        let HlInvocation::ForkChild { bootstrap_fd, opts } = inv else {
            panic!("expected ForkChild");
        };
        assert_eq!(bootstrap_fd, 7);
        assert_eq!(opts.container_socket, Some(PathBuf::from("/tmp/mgr.sock")));
        assert_eq!(opts.uid, Some(0));
        assert_eq!(opts.gid, Some(0));
    }

    #[test]
    fn hl_sysroot_defaults_to_rooted_and_denies_host_exec_unless_legacy_explicit() {
        // 1. `--sysroot <dir>` without `--fs-mode` defaults to rooted + denied host exec
        //    so `/bin/sh` resolves inside `<dir>` instead of macOS host `/bin/sh`.
        let args: Vec<String> = ["--sysroot", "/nix/rootfs", "/bin/sh", "-c", "uname -s"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(opts.sysroot, Some(PathBuf::from("/nix/rootfs")));
        assert_eq!(opts.fs_mode, HlFsMode::Rooted);
        let cfg = opts.to_sandbox_config();
        assert!(!cfg.transparent_root);
        assert_eq!(cfg.root_dir, PathBuf::from("/nix/rootfs"));
        assert_eq!(cfg.host_exec_policy, HostExecPolicy::Denied);

        // 2. Explicit `--fs-mode legacy` overrides `--sysroot` default regardless of flag order.
        for raw in [
            vec!["--sysroot", "/nix/rootfs", "--fs-mode", "legacy", "/bin/sh"],
            vec!["--fs-mode=legacy", "--sysroot=/nix/rootfs", "/bin/sh"],
        ] {
            let a: Vec<String> = raw.into_iter().map(String::from).collect();
            let HlInvocation::Run(legacy_opts) = parse_hl_args(&a, |_| None).unwrap() else {
                panic!("expected Run");
            };
            assert_eq!(legacy_opts.fs_mode, HlFsMode::Legacy);
            let lcfg = legacy_opts.to_sandbox_config();
            assert!(lcfg.transparent_root);
            assert_eq!(lcfg.host_exec_policy, HostExecPolicy::Sandboxed);
            assert!(lcfg
                .ro_binds
                .iter()
                .any(|m| m.host_path == PathBuf::from("/nix/rootfs") && m.guest_path == PathBuf::from("/")));
        }

        // 3. Bare `hl /bin/sh` without `--sysroot` or `--root` keeps legacy transparent mode.
        let bare: Vec<String> = ["/bin/sh"].iter().map(|s| s.to_string()).collect();
        let HlInvocation::Run(bare_opts) = parse_hl_args(&bare, |_| None).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(bare_opts.fs_mode, HlFsMode::Legacy);
        let bcfg = bare_opts.to_sandbox_config();
        assert!(bcfg.transparent_root);
        assert_eq!(bcfg.host_exec_policy, HostExecPolicy::Sandboxed);
    }

    #[test]
    fn hl_sysroot_preserves_caller_path_and_tmpdir_while_isolated_stays_minimal() {
        let args: Vec<String> = ["--sysroot", "/nix/rootfs", "/bin/sh", "-c", "env"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        let envp = opts.build_envp([
            ("PATH".to_string(), "/nix/store/abc/bin:/usr/bin".to_string()),
            ("TMPDIR".to_string(), "/tmp/custom-work".to_string()),
            ("HOME".to_string(), "/Users/tester".to_string()),
        ]);
        assert!(envp.contains(&"PATH=/nix/store/abc/bin:/usr/bin".to_string()));
        assert!(envp.contains(&"TMPDIR=/tmp/custom-work".to_string()));
        assert!(envp.contains(&"HOME=/Users/tester".to_string()));

        // Missing PATH/HOME fall back cleanly to defaults.
        let fallback_envp = opts.build_envp([("TMPDIR".to_string(), "/var/tmp/hl".to_string())]);
        assert!(fallback_envp.contains(&"TMPDIR=/var/tmp/hl".to_string()));
        assert!(fallback_envp.contains(&"PATH=/bin:/usr/bin".to_string()));
        assert!(fallback_envp.contains(&"HOME=/".to_string()));

        // `--isolated` drops caller env and keeps minimal sandbox env.
        let iso_args: Vec<String> = [
            "--isolated",
            "--sysroot",
            "/nix/rootfs",
            "/bin/sh",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let HlInvocation::Run(iso_opts) = parse_hl_args(&iso_args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        let iso_envp = iso_opts.build_envp([
            ("PATH".to_string(), "/host/secret/bin".to_string()),
            ("TMPDIR".to_string(), "/tmp/host-secret".to_string()),
        ]);
        assert_eq!(
            iso_envp,
            vec!["PATH=/bin:/usr/bin".to_string(), "HOME=/".to_string()]
        );
    }

    #[test]
    fn hl_defaults_guest_uid_gid_to_host_euid_egid_unless_explicit_or_isolated() {
        let (host_uid, host_gid) = hypercage_sys::host_euid_egid();

        let args: Vec<String> = ["--sysroot", "/nix/rootfs", "/bin/id"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        let cfg = opts.to_sandbox_config();
        assert_eq!(cfg.guest_uid, Some(host_uid));
        assert_eq!(cfg.guest_gid, Some(host_gid));

        // Explicit --uid/--gid overrides host euid/egid.
        let explicit_args: Vec<String> = [
            "--sysroot",
            "/nix/rootfs",
            "--uid",
            "0",
            "--gid",
            "0",
            "/bin/id",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let HlInvocation::Run(exp_opts) = parse_hl_args(&explicit_args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        let exp_cfg = exp_opts.to_sandbox_config();
        assert_eq!(exp_cfg.guest_uid, Some(0));
        assert_eq!(exp_cfg.guest_gid, Some(0));

        // `--isolated` preserves strict sandbox default (`None` -> 1000) unless explicitly set.
        let iso_args: Vec<String> = ["--isolated", "--sysroot", "/nix/rootfs", "/bin/id"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let HlInvocation::Run(iso_opts) = parse_hl_args(&iso_args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        let iso_cfg = iso_opts.to_sandbox_config();
        assert_eq!(iso_cfg.guest_uid, None);
        assert_eq!(iso_cfg.guest_gid, None);
        assert!(iso_cfg.fuse_broker.is_none());
        assert!(!iso_cfg.allow_wayland);
    }

    #[test]
    fn hl_milestone5r_default_ram_fuse_broker_and_wayland_bind_policy() {
        // H2-10: Default hl RAM size is 2048 MiB (1024 MiB low window + 1024 MiB sparse pool)
        // so large PIE binaries like Chromium 155 load without StackCollision.
        let args: Vec<String> = [
            "--sysroot",
            "/nix/rootfs",
            "--bind",
            "/tmp/wl:/run/waycompose-host:rw",
            "/bin/wayland-info",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();
        let HlInvocation::Run(opts) = parse_hl_args(&args, |_| None).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(opts.ram_mb, 2048);
        let cfg = opts.to_sandbox_config();
        assert_eq!(cfg.ram_size, 2048 * 1024 * 1024);
        // H2-13: Non-isolated hl mode attaches the in-VMM FUSE broker and allows bound Wayland sockets.
        assert!(cfg.fuse_broker.is_some());
        assert!(cfg.allow_wayland);

        // Strict `--isolated` and `SandboxConfig::sandbox` keep default-deny untouched.
        let strict = SandboxConfig::sandbox(PathBuf::from("/nix/rootfs"));
        assert!(!strict.allow_wayland);
        assert!(strict.fuse_broker.is_none());
    }
}
