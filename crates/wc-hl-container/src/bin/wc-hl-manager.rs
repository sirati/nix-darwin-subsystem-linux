#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Standalone native container manager daemon for Hyper Linux.
//!
//! Usage:
//! `wc-hl-manager --socket <path> [--name <container-id>] [--reserve-vpid1] [--sync-macos-apps <xdg_data_dir>] [--launcher-bin <path>] [--sync-linux-apps <mac_apps_dir>] [--face-bin <path>] [--linux-desktop-dirs <colon-separated-dirs>] [--linux-icon-dirs <colon-separated-dirs>] [--host-launcher <app-id>=<path>]`
//! `wc-hl-manager --sync-linux-apps-once [<mac_apps_dir>] [--face-bin <path>] [--linux-desktop-dirs <colon-separated-dirs>] [--linux-icon-dirs <colon-separated-dirs>] [--host-launcher <app-id>=<path>]`
//!
//! One daemon instance per isolated container.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread;
use std::time::Duration;

use wc_hl_container::android_lmkd::AndroidLmkdListener;
use wc_hl_container::android_logdw::AndroidLogdwListener;
use wc_hl_container::daemon::{ContainerDaemon, ContainerProcAuth};
use wc_hl_container::fuse_manager::FuseBrokerServer;
use wc_hl_container::host_exec::{HostExecConfig, HostExecPolicy, HostExecRlimits};
use wc_hl_container::hw_display::{full_shell_mode_from_env, sole_wm_mode_from_env};
use wc_hl_container::kms_presenter::{
    DEFAULT_KMS_APP_ID, DEFAULT_KMS_HEIGHT, DEFAULT_KMS_TITLE, DEFAULT_KMS_WIDTH,
    KMS_WAYLAND_CONNECT_RETRY_INTERVAL, KMS_WAYLAND_CONNECT_TIMEOUT, KmsPresenter,
    KmsPresenterConfig, connect_wayland_socket_with_retry_until, parse_kms_size,
};
use wc_hl_container::linux_to_mac_apps::{
    AppSeparationConfig, default_linux_desktop_dirs, default_linux_icon_dirs, default_mac_apps_dir,
    parse_linux_desktop_dirs, sync_linux_desktop_to_mac_apps,
};
use wc_hl_container::macos_apps::{MacAppSyncer, default_macos_app_dirs, spawn_dir_watcher};

static STOP: AtomicBool = AtomicBool::new(false);
static SIG_WAKE_WR: AtomicI32 = AtomicI32::new(-1);

const USAGE: &str = "usage: wc-hl-manager --socket <path> [--name <container-id>] [--reserve-vpid1] \
    [--allow-bind-root <path>] \
    [--sync-macos-apps <xdg_data_dir>] [--launcher-bin <path>] \
    [--host-exec-policy <denied|sandboxed|unrestricted>] \
    [--host-exec-rlimit-nofile <N>] [--host-exec-rlimit-nproc <N>] \
    [--host-exec-rlimit-as <bytes>] [--host-exec-rlimit-fsize <bytes>] \
    [--host-exec-rlimit-cpu <secs>] [--host-exec-rlimit-core <bytes>] \
    [--sync-linux-apps <mac_apps_dir>] [--sync-linux-apps-once [<mac_apps_dir>]] \
    [--face-bin <path>] [--linux-desktop-dirs <colon-separated-dirs>] \
    [--linux-icon-dirs <colon-separated-dirs>] [--host-launcher <app-id>=<path>] \
    [--android-logdw <sock_path> <log_path>] [--android-lmkd <sock_path>] \
    [--android-media-stub] \
    [--kms-wayland-socket <path>] [--kms-prime-socket <path>] \
    [--kms-size <WxH>] [--kms-title <title>] [--kms-app-id <app_id>] \
    [--kms-full-shell] [--kms-sole-wm]";

#[derive(Debug, PartialEq, Eq)]
struct ManagerArgs {
    socket: Option<PathBuf>,
    name: String,
    reserve_vpid1: bool,
    allow_bind_roots: Vec<PathBuf>,
    sync_macos_apps: Option<PathBuf>,
    launcher_bin: String,
    host_exec_policy: Option<HostExecPolicy>,
    host_exec_rlimits: HostExecRlimits,
    sync_linux_apps: Option<PathBuf>,
    sync_linux_apps_once: Option<PathBuf>,
    face_bin: Option<String>,
    linux_desktop_dirs: Option<Vec<PathBuf>>,
    linux_icon_dirs: Option<Vec<PathBuf>>,
    host_launchers: BTreeMap<String, String>,
    android_logdw: Option<(PathBuf, PathBuf)>,
    android_lmkd: Option<PathBuf>,
    android_media_stub: bool,
    kms_wayland_socket: Option<PathBuf>,
    kms_prime_socket: Option<PathBuf>,
    kms_size: (u32, u32),
    kms_title: String,
    kms_app_id: String,
    kms_full_shell: bool,
    kms_sole_wm: bool,
}

fn parse_host_exec_policy(raw: &str) -> Result<HostExecPolicy, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "denied" => Ok(HostExecPolicy::Denied),
        "sandboxed" => Ok(HostExecPolicy::Sandboxed),
        "unrestricted" => Ok(HostExecPolicy::Unrestricted),
        other => Err(format!(
            "--host-exec-policy expects denied, sandboxed, or unrestricted, got {other:?}"
        )),
    }
}

fn resolve_host_exec_config(parsed: &ManagerArgs) -> HostExecConfig {
    let policy = parsed.host_exec_policy.unwrap_or_else(|| {
        if parsed.sync_macos_apps.is_some() {
            HostExecPolicy::Unrestricted
        } else {
            HostExecPolicy::Denied
        }
    });
    match policy {
        HostExecPolicy::Denied => HostExecConfig::default(),
        HostExecPolicy::Sandboxed => HostExecConfig {
            policy: HostExecPolicy::Sandboxed,
            allow_host_exec: true,
            network_isolated: false,
            rlimits: parsed.host_exec_rlimits,
            ..HostExecConfig::default()
        },
        HostExecPolicy::Unrestricted => HostExecConfig {
            policy: HostExecPolicy::Unrestricted,
            allow_host_exec: true,
            network_isolated: false,
            ..HostExecConfig::default()
        },
    }
}

fn parse_args<I>(args: I) -> Result<ManagerArgs, String>
where
    I: Iterator<Item = String>,
{
    let mut args = args.peekable();
    let mut socket: Option<PathBuf> = None;
    let mut name = String::from("default");
    let mut reserve_vpid1 = false;
    let mut allow_bind_roots: Vec<PathBuf> = Vec::new();
    let mut sync_macos_apps: Option<PathBuf> = None;
    let mut launcher_bin = String::from("wc-macos-app-launch");
    let mut host_exec_policy: Option<HostExecPolicy> = None;
    let mut host_exec_rlimits = HostExecRlimits::default();
    let mut sync_linux_apps: Option<PathBuf> = None;
    let mut sync_linux_apps_once: Option<PathBuf> = None;
    let mut face_bin: Option<String> = None;
    let mut linux_desktop_dirs: Option<Vec<PathBuf>> = None;
    let mut linux_icon_dirs: Option<Vec<PathBuf>> = None;
    let mut host_launchers: BTreeMap<String, String> = BTreeMap::new();
    let mut android_logdw: Option<(PathBuf, PathBuf)> = None;
    let mut android_lmkd: Option<PathBuf> = None;
    let mut android_media_stub = false;
    let mut kms_wayland_socket: Option<PathBuf> = None;
    let mut kms_prime_socket: Option<PathBuf> = None;
    let mut kms_size: (u32, u32) = (DEFAULT_KMS_WIDTH, DEFAULT_KMS_HEIGHT);
    let mut kms_title = String::from(DEFAULT_KMS_TITLE);
    let mut kms_app_id = String::from(DEFAULT_KMS_APP_ID);
    let mut kms_full_shell = false;
    let mut kms_sole_wm = false;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--socket" => socket = args.next().map(PathBuf::from),
            "--name" => {
                if let Some(n) = args.next() {
                    name = n;
                }
            }
            "--reserve-vpid1" => {
                reserve_vpid1 = true;
            }
            "--allow-bind-root" => {
                let Some(root) = args.next() else {
                    return Err("--allow-bind-root requires a <path> argument".into());
                };
                if root.trim().is_empty() {
                    return Err("--allow-bind-root requires a non-empty <path> argument".into());
                }
                allow_bind_roots.push(PathBuf::from(root));
            }
            "--sync-macos-apps" => sync_macos_apps = args.next().map(PathBuf::from),
            "--launcher-bin" => {
                if let Some(b) = args.next() {
                    launcher_bin = b;
                }
            }
            "--host-exec-policy" => {
                let Some(raw) = args.next() else {
                    return Err(
                        "--host-exec-policy requires a <denied|sandboxed|unrestricted> argument"
                            .into(),
                    );
                };
                host_exec_policy = Some(parse_host_exec_policy(&raw)?);
            }
            "--host-exec-rlimit-nofile" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-nofile requires a numeric argument")?;
                host_exec_rlimits.max_open_files = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-nofile value {raw:?}"))?,
                );
            }
            "--host-exec-rlimit-nproc" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-nproc requires a numeric argument")?;
                host_exec_rlimits.max_processes = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-nproc value {raw:?}"))?,
                );
            }
            "--host-exec-rlimit-as" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-as requires a numeric argument")?;
                host_exec_rlimits.max_address_space = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-as value {raw:?}"))?,
                );
            }
            "--host-exec-rlimit-fsize" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-fsize requires a numeric argument")?;
                host_exec_rlimits.max_file_size = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-fsize value {raw:?}"))?,
                );
            }
            "--host-exec-rlimit-cpu" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-cpu requires a numeric argument")?;
                host_exec_rlimits.max_cpu_seconds = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-cpu value {raw:?}"))?,
                );
            }
            "--host-exec-rlimit-core" => {
                let raw = args
                    .next()
                    .ok_or("--host-exec-rlimit-core requires a numeric argument")?;
                host_exec_rlimits.max_core_size = Some(
                    raw.parse::<u64>()
                        .map_err(|_| format!("invalid --host-exec-rlimit-core value {raw:?}"))?,
                );
            }
            "--sync-linux-apps" => {
                let Some(dir) = args.next() else {
                    return Err("--sync-linux-apps requires a <mac_apps_dir> argument".into());
                };
                sync_linux_apps = Some(PathBuf::from(dir));
            }
            "--sync-linux-apps-once" => {
                let dir = match args.peek() {
                    Some(next) if !next.starts_with("--") && !next.trim().is_empty() => {
                        PathBuf::from(args.next().ok_or("missing app directory")?)
                    }
                    _ => default_mac_apps_dir(),
                };
                sync_linux_apps_once = Some(dir);
            }
            "--face-bin" => {
                let Some(bin) = args.next() else {
                    return Err("--face-bin requires a <path> argument".into());
                };
                face_bin = Some(bin);
            }
            "--linux-desktop-dirs" => {
                let Some(dirs) = args.next() else {
                    return Err(
                        "--linux-desktop-dirs requires a <colon-separated-dirs> argument".into(),
                    );
                };
                linux_desktop_dirs = Some(parse_linux_desktop_dirs(&dirs));
            }
            "--linux-icon-dirs" => {
                let Some(dirs) = args.next() else {
                    return Err(
                        "--linux-icon-dirs requires a <colon-separated-dirs> argument".into(),
                    );
                };
                linux_icon_dirs = Some(parse_linux_desktop_dirs(&dirs));
            }
            "--host-launcher" => {
                let Some(spec) = args.next() else {
                    return Err("--host-launcher requires an <app-id>=<path> argument".into());
                };
                let Some((app_id, launcher_path)) = spec.split_once('=') else {
                    return Err(format!(
                        "--host-launcher expects <app-id>=<path>, got {spec:?}"
                    ));
                };
                let app_id = app_id.trim();
                let launcher_path = launcher_path.trim();
                if app_id.is_empty() || launcher_path.is_empty() {
                    return Err(format!(
                        "--host-launcher requires non-empty <app-id>=<path>, got {spec:?}"
                    ));
                }
                host_launchers.insert(app_id.to_string(), launcher_path.to_string());
            }
            "--android-logdw" => {
                let (Some(sock), Some(log)) = (args.next(), args.next()) else {
                    return Err("--android-logdw requires <sock_path> <log_path>".into());
                };
                android_logdw = Some((PathBuf::from(sock), PathBuf::from(log)));
            }
            "--android-lmkd" => {
                let Some(sock) = args.next() else {
                    return Err("--android-lmkd requires a <sock_path> argument".into());
                };
                android_lmkd = Some(PathBuf::from(sock));
            }
            "--android-media-stub" => {
                android_media_stub = true;
            }
            "--kms-wayland-socket" => {
                let Some(sock) = args.next() else {
                    return Err("--kms-wayland-socket requires a <path> argument".into());
                };
                kms_wayland_socket = Some(PathBuf::from(sock));
            }
            "--kms-prime-socket" => {
                let Some(sock) = args.next() else {
                    return Err("--kms-prime-socket requires a <path> argument".into());
                };
                kms_prime_socket = Some(PathBuf::from(sock));
            }
            "--kms-size" => {
                let Some(raw) = args.next() else {
                    return Err("--kms-size requires a <WxH> argument".into());
                };
                kms_size = parse_kms_size(&raw)?;
            }
            "--kms-title" => {
                let Some(title) = args.next() else {
                    return Err("--kms-title requires a <title> argument".into());
                };
                kms_title = title;
            }
            "--kms-app-id" => {
                let Some(app_id) = args.next() else {
                    return Err("--kms-app-id requires an <app_id> argument".into());
                };
                kms_app_id = app_id;
            }
            "--kms-full-shell" => {
                kms_full_shell = true;
            }
            "--kms-sole-wm" => {
                kms_sole_wm = true;
                kms_full_shell = true;
            }
            other => {
                return Err(format!("unknown argument: {other}"));
            }
        }
    }

    if socket.is_none() && sync_linux_apps_once.is_none() {
        return Err(USAGE.into());
    }

    Ok(ManagerArgs {
        socket,
        name,
        reserve_vpid1,
        allow_bind_roots,
        sync_macos_apps,
        launcher_bin,
        host_exec_policy,
        host_exec_rlimits,
        sync_linux_apps,
        sync_linux_apps_once,
        face_bin,
        linux_desktop_dirs,
        linux_icon_dirs,
        host_launchers,
        android_logdw,
        android_lmkd,
        android_media_stub,
        kms_wayland_socket,
        kms_prime_socket,
        kms_size,
        kms_title,
        kms_app_id,
        kms_full_shell,
        kms_sole_wm,
    })
}

extern "C" fn on_signal(_sig: libc::c_int) {
    STOP.store(true, Ordering::Release);
    let fd = SIG_WAKE_WR.load(Ordering::Acquire);
    if fd >= 0 {
        let b: u8 = 1;
        // SAFETY: The source buffer is readable for the supplied byte count.
        unsafe {
            libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

fn sync_macos_if_changed(syncer: &mut MacAppSyncer) {
    if let Err(e) = syncer.sync_if_changed() {
        eprintln!(
            "wc-hl-manager: macOS app sync into {} failed: {e}",
            syncer.xdg_data_dir().display()
        );
    }
}

fn sync_linux_once(desktop_dirs: &[PathBuf], mac_apps_dir: &Path, cfg: &AppSeparationConfig) {
    if let Err(e) = sync_linux_desktop_to_mac_apps(desktop_dirs, mac_apps_dir, cfg) {
        eprintln!(
            "wc-hl-manager: Linux app sync into {} failed: {e}",
            mac_apps_dir.display()
        );
    }
}

fn build_separation_config(
    mut base: AppSeparationConfig,
    face_bin_override: Option<&str>,
    icon_dirs_override: Option<&[PathBuf]>,
    host_launchers: &BTreeMap<String, String>,
) -> AppSeparationConfig {
    if let Some(bin) = face_bin_override
        && !bin.trim().is_empty()
    {
        base.face_bin = bin.trim().to_string();
    }
    if let Some(icon_dirs) = icon_dirs_override {
        let mut combined = icon_dirs.to_vec();
        for d in default_linux_icon_dirs() {
            if !combined.contains(&d) {
                combined.push(d);
            }
        }
        base.icon_search_dirs = combined;
    }
    if !host_launchers.is_empty() {
        base.host_launchers.extend(
            host_launchers
                .iter()
                .map(|(k, v)| (k.clone(), v.clone())),
        );
    }
    base
}

fn kms_connect_timeout_from_env() -> Duration {
    std::env::var("WC_KMS_CONNECT_TIMEOUT_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&ms| ms > 0)
        .map(Duration::from_millis)
        .unwrap_or(KMS_WAYLAND_CONNECT_TIMEOUT)
}

fn prepare_kms_presenter_connection(
    parsed: &ManagerArgs,
    timeout: Duration,
    retry_interval: Duration,
) -> Result<Option<(PathBuf, std::os::unix::net::UnixStream, KmsPresenterConfig)>, String> {
    let Some(wl_sock) = parsed.kms_wayland_socket.as_ref() else {
        return Ok(None);
    };
    let sole_wm_mode = parsed.kms_sole_wm || sole_wm_mode_from_env();
    let full_shell_mode = parsed.kms_full_shell || sole_wm_mode || full_shell_mode_from_env();
    let cfg = KmsPresenterConfig {
        prime_socket: parsed.kms_prime_socket.clone(),
        initial_width: parsed.kms_size.0,
        initial_height: parsed.kms_size.1,
        title: parsed.kms_title.clone(),
        app_id: parsed.kms_app_id.clone(),
        full_shell_mode,
        sole_wm_mode,
        ..KmsPresenterConfig::default()
    };
    let stream = connect_wayland_socket_with_retry_until(wl_sock, timeout, retry_interval, || {
        STOP.load(Ordering::Acquire)
    })
    .map_err(|e| {
        format!(
            "wc-hl-manager: failed to start KMS presenter on {}: {e}",
            wl_sock.display()
        )
    })?;
    Ok(Some((wl_sock.clone(), stream, cfg)))
}

fn main() {
    let parsed = match parse_args(std::env::args().skip(1)) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(2);
        }
    };

    if let Some(ref mac_apps_dir) = parsed.sync_linux_apps_once {
        let sep_cfg = build_separation_config(
            AppSeparationConfig::from_env_one_shot(),
            parsed.face_bin.as_deref(),
            parsed.linux_icon_dirs.as_deref(),
            &parsed.host_launchers,
        );
        let desktop_dirs = parsed
            .linux_desktop_dirs
            .unwrap_or_else(default_linux_desktop_dirs);
        match sync_linux_desktop_to_mac_apps(&desktop_dirs, mac_apps_dir, &sep_cfg) {
            Ok(_) => std::process::exit(0),
            Err(e) => {
                eprintln!(
                    "wc-hl-manager: Linux app sync into {} failed: {e}",
                    mac_apps_dir.display()
                );
                std::process::exit(1);
            }
        }
    }

    let host_exec_cfg = resolve_host_exec_config(&parsed);
    let Some(socket_path) = parsed.socket.clone() else {
        eprintln!("socket required when not running --sync-linux-apps-once");
        std::process::exit(2);
    };

    use std::os::fd::{AsFd, AsRawFd};
    let sig_pipe = std::io::pipe().ok().and_then(|(reader, writer)| {
        wc_unix_ipc::set_nonblocking(reader.as_fd(), true).ok()?;
        wc_unix_ipc::set_nonblocking(writer.as_fd(), true).ok()?;
        SIG_WAKE_WR.store(writer.as_raw_fd(), Ordering::Release);
        Some((reader, writer))
    });

    // SAFETY: rlimit points to initialized storage. Both signal handlers have
    // the C signal ABI and limit their work to atomics and write(2).
    unsafe {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
            // Backing FDs live in each FUSE daemon process rather than wc-hl-manager,
            // so only raise the soft limit to a modest 4096 floor for sockets/pipes.
            let mut want = 4096 as libc::rlim_t;
            if rl.rlim_max != libc::RLIM_INFINITY && rl.rlim_max < want {
                want = rl.rlim_max;
            }
            if rl.rlim_cur < want {
                let next = libc::rlimit {
                    rlim_cur: want,
                    rlim_max: rl.rlim_max,
                };
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &next);
            }
        }
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }

    // Connect to --kms-wayland-socket BEFORE binding $mgr_sock (with bounded
    // retry/backoff on ENOENT/ECONNREFUSED) so callers waiting on $mgr_sock
    // never boot a desktop session against a dead compositor socket, and a
    // failed KMS connect exits non-zero cleanly without leaking $mgr_sock.
    let kms_pending = match prepare_kms_presenter_connection(
        &parsed,
        kms_connect_timeout_from_env(),
        KMS_WAYLAND_CONNECT_RETRY_INTERVAL,
    ) {
        Ok(pending) => pending,
        Err(e) => {
            eprintln!("{e}");
            std::process::exit(1);
        }
    };

    // Construct shared ContainerProcAuth BEFORE starting the network and FUSE
    // brokers so `$mgr_sock.net` and `$mgr_sock.fuse` still bind before
    // `$mgr_sock` (preserving launcher readiness ordering) while sharing live
    // container credential and namespace state.
    let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
    let _network =
        wc_hl_container::net::start_with_auth(&socket_path, Some(Arc::clone(&proc_auth)))
            .unwrap_or_else(|e| {
                eprintln!("wc-hl-manager: network broker startup failed: {e}");
                std::process::exit(1);
            });
    let fuse_broker =
        FuseBrokerServer::start_with_auth(&socket_path, Some(Arc::clone(&proc_auth)))
            .unwrap_or_else(|e| {
                eprintln!("wc-hl-manager: FUSE broker startup failed: {e}");
                std::process::exit(1);
            });
    let daemon = match ContainerDaemon::spawn_with_options_and_auth(
        parsed.name.clone(),
        socket_path.clone(),
        host_exec_cfg,
        parsed.reserve_vpid1,
        parsed.allow_bind_roots.clone(),
        proc_auth,
    ) {
        Ok(d) => d,
        Err(e) => {
            eprintln!(
                "wc-hl-manager: failed to bind {}: {e}",
                socket_path.display()
            );
            fuse_broker.stop();
            std::process::exit(1);
        }
    };

    if parsed.android_media_stub {
        daemon.enable_android_media_stub();
    }

    let logdw_listener = match parsed.android_logdw {
        Some((sock_path, log_path)) => {
            match AndroidLogdwListener::spawn(sock_path.clone(), log_path.clone()) {
                Ok(l) => Some(l),
                Err(e) => {
                    eprintln!(
                        "wc-hl-manager: failed to bind android logdw {}: {e}",
                        sock_path.display()
                    );
                    fuse_broker.stop();
                    daemon.stop();
                    std::process::exit(1);
                }
            }
        }
        None => None,
    };

    let lmkd_listener = match parsed.android_lmkd {
        Some(sock_path) => match AndroidLmkdListener::spawn(sock_path.clone()) {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!(
                    "wc-hl-manager: failed to bind android lmkd {}: {e}",
                    sock_path.display()
                );
                if let Some(logdw) = logdw_listener {
                    logdw.stop();
                }
                fuse_broker.stop();
                daemon.stop();
                std::process::exit(1);
            }
        },
        None => None,
    };

    let kms_presenter = match kms_pending {
        Some((wl_sock, stream, cfg)) => match KmsPresenter::spawn_on_connected_socket(
            &wl_sock,
            stream,
            cfg,
            daemon.drm(),
            daemon.evdev(),
            daemon.uevent(),
        ) {
            Ok(p) => Some(p),
            Err(e) => {
                eprintln!(
                    "wc-hl-manager: failed to start KMS presenter on {}: {e}",
                    wl_sock.display()
                );
                if let Some(lmkd) = lmkd_listener {
                    lmkd.stop();
                }
                if let Some(logdw) = logdw_listener {
                    logdw.stop();
                }
                fuse_broker.stop();
                daemon.stop();
                std::process::exit(1);
            }
        },
        None => None,
    };

    let (sync_handle, macos_init_sync_thread) = match parsed.sync_macos_apps {
        Some(xdg_dir) => {
            let app_dirs = default_macos_app_dirs();
            let syncer = Arc::new(Mutex::new(MacAppSyncer::new(
                app_dirs.clone(),
                xdg_dir,
                parsed.launcher_bin.clone(),
            )));
            let watcher_syncer = Arc::clone(&syncer);
            let handle = spawn_dir_watcher("wc-macos-app-sync", app_dirs, true, move || {
                if !STOP.load(Ordering::Acquire) {
                    let mut guard = watcher_syncer.lock().unwrap_or_else(|e| e.into_inner());
                    sync_macos_if_changed(&mut guard);
                }
            })
            .ok();
            let init_thread = thread::Builder::new()
                .name("wc-macos-app-sync-init".into())
                .spawn(move || {
                    if !STOP.load(Ordering::Acquire) {
                        let mut guard = syncer.lock().unwrap_or_else(|e| e.into_inner());
                        sync_macos_if_changed(&mut guard);
                    }
                })
                .ok();
            (handle, init_thread)
        }
        None => (None, None),
    };

    let linux_sync_handle = parsed.sync_linux_apps.and_then(|mac_apps_dir| {
        let sep_cfg = build_separation_config(
            AppSeparationConfig::from_env(),
            parsed.face_bin.as_deref(),
            parsed.linux_icon_dirs.as_deref(),
            &parsed.host_launchers,
        );
        let desktop_dirs = parsed
            .linux_desktop_dirs
            .unwrap_or_else(default_linux_desktop_dirs);
        if sep_cfg.enabled {
            sync_linux_once(&desktop_dirs, &mac_apps_dir, &sep_cfg);
            let watch_dirs = desktop_dirs.clone();
            spawn_dir_watcher("wc-linux-app-sync", watch_dirs, false, move || {
                sync_linux_once(&desktop_dirs, &mac_apps_dir, &sep_cfg);
            })
            .ok()
        } else {
            if sep_cfg.prune_when_disabled {
                sync_linux_once(&desktop_dirs, &mac_apps_dir, &sep_cfg);
            }
            None
        }
    });

    println!("READY {} {}", parsed.name, daemon.socket_path().display());

    // Block with 0 wakeups/sec until SIGINT/SIGTERM arrives on the self-pipe.
    while !STOP.load(Ordering::Acquire) {
        if let Some((reader, _)) = &sig_pipe {
            let mut entries = [wc_unix_ipc::PollEntry::new(reader.as_fd(), libc::POLLIN)];
            let _ = wc_unix_ipc::poll_fds(&mut entries, -1);
        } else {
            thread::sleep(Duration::from_secs(1));
        }
    }
    SIG_WAKE_WR.store(-1, Ordering::Release);
    if let Some(handle) = sync_handle {
        handle.stop();
    }
    if let Some(init_thread) = macos_init_sync_thread {
        let _ = init_thread.join();
    }
    if let Some(handle) = linux_sync_handle {
        handle.stop();
    }
    if let Some(presenter) = kms_presenter {
        presenter.stop();
    }
    if let Some(lmkd) = lmkd_listener {
        lmkd.stop();
    }
    if let Some(logdw) = logdw_listener {
        logdw.stop();
    }
    fuse_broker.stop();
    daemon.terminate_container_processes();
    daemon.stop();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_accepts_linux_app_sync_flags() {
        let argv = vec![
            "--socket",
            "/tmp/hl.sock",
            "--name",
            "desktop",
            "--sync-linux-apps",
            "/Users/test/Applications/Waycompose Apps",
            "--face-bin",
            "/opt/waycompose/sv-guest",
            "--linux-desktop-dirs",
            "/usr/local/share/applications:/usr/share/applications",
            "--linux-icon-dirs",
            "/nix/store/firefox/share/icons:/usr/share/icons",
            "--host-launcher",
            "firefox=/Users/test/.local/bin/hyperlinux-firefox",
        ]
        .into_iter()
        .map(String::from);

        let parsed = parse_args(argv).unwrap();
        assert_eq!(parsed.socket, Some(PathBuf::from("/tmp/hl.sock")));
        assert_eq!(parsed.name, "desktop");
        assert_eq!(
            parsed.sync_linux_apps,
            Some(PathBuf::from("/Users/test/Applications/Waycompose Apps"))
        );
        assert_eq!(parsed.face_bin.as_deref(), Some("/opt/waycompose/sv-guest"));
        assert_eq!(
            parsed.linux_desktop_dirs,
            Some(vec![
                PathBuf::from("/usr/local/share/applications"),
                PathBuf::from("/usr/share/applications"),
            ])
        );
        assert_eq!(
            parsed.linux_icon_dirs,
            Some(vec![
                PathBuf::from("/nix/store/firefox/share/icons"),
                PathBuf::from("/usr/share/icons"),
            ])
        );
        assert_eq!(
            parsed.host_launchers.get("firefox").map(String::as_str),
            Some("/Users/test/.local/bin/hyperlinux-firefox")
        );

        let cfg = build_separation_config(
            AppSeparationConfig {
                enabled: true,
                ..AppSeparationConfig::default()
            },
            parsed.face_bin.as_deref(),
            parsed.linux_icon_dirs.as_deref(),
            &parsed.host_launchers,
        );
        assert!(cfg.enabled);
        assert_eq!(cfg.face_bin, "/opt/waycompose/sv-guest");
        assert_eq!(
            cfg.icon_search_dirs[0],
            PathBuf::from("/nix/store/firefox/share/icons")
        );
        assert_eq!(
            cfg.host_launchers.get("firefox").map(String::as_str),
            Some("/Users/test/.local/bin/hyperlinux-firefox")
        );
    }

    #[test]
    fn parse_args_accepts_sync_linux_apps_once_without_socket() {
        let explicit = parse_args(
            vec![
                "--sync-linux-apps-once",
                "/tmp/out-apps",
                "--face-bin",
                "/opt/sv-guest",
                "--linux-desktop-dirs",
                "/nix/store/ff/share/applications",
                "--host-launcher",
                "firefox=/Users/test/.local/bin/hyperlinux-firefox",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(explicit.socket, None);
        assert_eq!(
            explicit.sync_linux_apps_once,
            Some(PathBuf::from("/tmp/out-apps"))
        );

        let defaulted = parse_args(
            vec![
                "--sync-linux-apps-once",
                "--face-bin",
                "/opt/sv-guest",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(defaulted.socket, None);
        assert_eq!(defaulted.sync_linux_apps_once, Some(default_mac_apps_dir()));
        assert!(
            defaulted
                .sync_linux_apps_once
                .unwrap()
                .ends_with("Waycompose Apps")
        );
    }

    #[test]
    fn parse_args_rejects_missing_values() {
        for bad in [
            vec!["--socket", "/tmp/hl.sock", "--sync-linux-apps"],
            vec!["--socket", "/tmp/hl.sock", "--face-bin"],
            vec!["--socket", "/tmp/hl.sock", "--linux-desktop-dirs"],
            vec!["--socket", "/tmp/hl.sock", "--linux-icon-dirs"],
            vec!["--socket", "/tmp/hl.sock", "--host-launcher"],
            vec!["--socket", "/tmp/hl.sock", "--host-launcher", "missing-equals"],
            vec!["--socket", "/tmp/hl.sock", "--host-launcher", "=empty-id"],
            vec!["--socket", "/tmp/hl.sock", "--host-launcher", "empty-path="],
            vec!["--socket", "/tmp/hl.sock", "--android-logdw", "/tmp/logdw"],
            vec!["--socket", "/tmp/hl.sock", "--android-lmkd"],
            vec!["--socket", "/tmp/hl.sock", "--host-exec-policy"],
            vec!["--socket", "/tmp/hl.sock", "--host-exec-policy", "bogus"],
        ] {
            let err = parse_args(bad.into_iter().map(String::from)).unwrap_err();
            assert!(
                err.contains("requires") || err.contains("expects"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn parse_args_accepts_android_socket_flags() {
        let parsed = parse_args(
            vec![
                "--socket",
                "/tmp/hl.sock",
                "--android-logdw",
                "/tmp/dev/socket/logdw",
                "/tmp/android.log",
                "--android-lmkd",
                "/tmp/dev/socket/lmkd",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            parsed.android_logdw,
            Some((
                PathBuf::from("/tmp/dev/socket/logdw"),
                PathBuf::from("/tmp/android.log"),
            ))
        );
        assert_eq!(
            parsed.android_lmkd,
            Some(PathBuf::from("/tmp/dev/socket/lmkd"))
        );
    }

    #[test]
    fn host_exec_policy_defaults_and_overrides() {
        let plain = parse_args(["--socket", "/tmp/hl.sock"].into_iter().map(String::from)).unwrap();
        let plain_cfg = resolve_host_exec_config(&plain);
        assert_eq!(plain_cfg.policy, HostExecPolicy::Denied);
        assert!(!plain_cfg.allow_host_exec);

        let desktop = parse_args(
            [
                "--socket",
                "/tmp/hl.sock",
                "--sync-macos-apps",
                "/home/user/.local/share",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let desktop_cfg = resolve_host_exec_config(&desktop);
        assert_eq!(desktop_cfg.policy, HostExecPolicy::Unrestricted);
        assert!(desktop_cfg.allow_host_exec);
        assert!(!desktop_cfg.network_isolated);

        let forced_denied = parse_args(
            [
                "--socket",
                "/tmp/hl.sock",
                "--sync-macos-apps",
                "/home/user/.local/share",
                "--host-exec-policy",
                "denied",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let denied_cfg = resolve_host_exec_config(&forced_denied);
        assert_eq!(denied_cfg.policy, HostExecPolicy::Denied);
        assert!(!denied_cfg.allow_host_exec);

        let forced_sandboxed = parse_args(
            [
                "--socket",
                "/tmp/hl.sock",
                "--host-exec-policy",
                "sandboxed",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let sandboxed_cfg = resolve_host_exec_config(&forced_sandboxed);
        assert_eq!(sandboxed_cfg.policy, HostExecPolicy::Sandboxed);
        assert!(sandboxed_cfg.allow_host_exec);
    }

    #[test]
    fn sync_macos_apps_daemon_allows_app_launch_and_enforces_cap_drop() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use wc_hl_container::client::ContainerClient;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock = std::env::temp_dir().join(format!(
            "wc-hl-mgr-macapps-{}-{nanos}.sock",
            std::process::id()
        ));

        let desktop = parse_args(
            [
                "--socket",
                sock.to_str().unwrap(),
                "--name",
                "desktop",
                "--sync-macos-apps",
                "/home/user/.local/share",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        let daemon = ContainerDaemon::spawn_with_host_exec(
            desktop.name.clone(),
            sock.clone(),
            resolve_host_exec_config(&desktop),
        )
        .unwrap();

        let mut client = ContainerClient::connect(&sock).unwrap();
        let p1 = client
            .register_process(1200, None, 0, "plasmashell", "/usr/bin/plasmashell", &[])
            .unwrap();
        let p2 = client
            .register_process(
                1201,
                Some(p1),
                0,
                "wc-macos-app-launch",
                "/usr/bin/wc-macos-app-launch",
                &[],
            )
            .unwrap();

        // With --sync-macos-apps, launching TextEdit.app succeeds instead of returning -EPERM.
        let (host_pid, reg_vpid) = client
            .macos_launch_app(
                p2,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "kwin-0",
                &[],
            )
            .unwrap();
        assert!(host_pid > 0);
        assert!(reg_vpid > p2);

        // Dropping WC_HL_CAP_MACOS_EXEC still denies launch with -EPERM.
        client.drop_host_exec_cap(p2).unwrap();
        assert_eq!(
            client.macos_launch_app(
                p2,
                "com.apple.TextEdit",
                "/System/Applications/TextEdit.app",
                "kwin-0",
                &[],
            ),
            Err(-libc::EPERM)
        );

        daemon.stop();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn parse_args_accepts_android_media_stub() {
        let parsed = parse_args(
            [
                "--socket",
                "/tmp/hl.sock",
                "--name",
                "lepton",
                "--android-media-stub",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(parsed.android_media_stub);
    }

    #[test]
    fn parse_args_accepts_kms_presenter_flags() {
        let parsed = parse_args(
            [
                "--socket",
                "/tmp/hl.sock",
                "--kms-wayland-socket",
                "/tmp/wayland-0",
                "--kms-prime-socket",
                "/tmp/wayland-0.prime",
                "--kms-size",
                "1600x900",
                "--kms-title",
                "GNOME Virtual KMS",
                "--kms-app-id",
                "org.waycompose.gnome",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            parsed.kms_wayland_socket,
            Some(PathBuf::from("/tmp/wayland-0"))
        );
        assert_eq!(
            parsed.kms_prime_socket,
            Some(PathBuf::from("/tmp/wayland-0.prime"))
        );
        assert_eq!(parsed.kms_size, (1600, 900));
        assert_eq!(parsed.kms_title, "GNOME Virtual KMS");
        assert_eq!(parsed.kms_app_id, "org.waycompose.gnome");
        assert!(!parsed.kms_full_shell);
        assert!(!parsed.kms_sole_wm);

        let full_shell = parse_args(
            ["--socket", "/tmp/hl.sock", "--kms-full-shell"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(full_shell.kms_full_shell);
        assert!(!full_shell.kms_sole_wm);

        let sole_wm = parse_args(
            ["--socket", "/tmp/hl.sock", "--kms-sole-wm"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();
        assert!(sole_wm.kms_full_shell);
        assert!(sole_wm.kms_sole_wm);

        for bad in [
            vec!["--socket", "/tmp/hl.sock", "--kms-wayland-socket"],
            vec!["--socket", "/tmp/hl.sock", "--kms-prime-socket"],
            vec!["--socket", "/tmp/hl.sock", "--kms-size"],
            vec!["--socket", "/tmp/hl.sock", "--kms-size", "not-a-size"],
            vec!["--socket", "/tmp/hl.sock", "--kms-size", "0x800"],
            vec!["--socket", "/tmp/hl.sock", "--kms-title"],
            vec!["--socket", "/tmp/hl.sock", "--kms-app-id"],
        ] {
            assert!(parse_args(bad.into_iter().map(String::from)).is_err());
        }
    }

    #[test]
    fn parse_args_accepts_reserve_vpid1_and_daemon_skips_vpid_1() {
        use std::time::{SystemTime, UNIX_EPOCH};
        use wc_hl_container::client::ContainerClient;

        let plain = parse_args(["--socket", "/tmp/hl.sock"].into_iter().map(String::from)).unwrap();
        assert!(!plain.reserve_vpid1);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock = std::env::temp_dir().join(format!(
            "wc-hl-mgr-vpid1-{}-{nanos}.sock",
            std::process::id()
        ));

        let parsed = parse_args(
            [
                "--socket",
                sock.to_str().unwrap(),
                "--name",
                "desktop",
                "--reserve-vpid1",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(parsed.reserve_vpid1);

        let daemon = ContainerDaemon::spawn_with_options(
            parsed.name.clone(),
            sock.clone(),
            resolve_host_exec_config(&parsed),
            parsed.reserve_vpid1,
        )
        .unwrap();

        let mut client = ContainerClient::connect(&sock).unwrap();
        let first_vpid = client
            .register_process(1500, None, 0, "systemd", "/usr/lib/systemd/systemd", &[])
            .unwrap();
        assert!(
            first_vpid >= 2,
            "first guest vpid must be >= 2 when --reserve-vpid1 is set, got {first_vpid}"
        );

        daemon.stop();
        let _ = std::fs::remove_file(&sock);
    }

    #[test]
    fn kms_wayland_socket_preflight_retries_then_fails_fast_on_stale_econnrefused() {
        use std::os::unix::net::UnixListener;
        use std::time::{Instant, SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wc-hl-mgr-kms-stale-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mgr_sock = dir.join("mgr.sock");
        let wl_sock = dir.join("wayland-0");

        // Create a stale socket inode returning ECONNREFUSED.
        let stale = UnixListener::bind(&wl_sock).unwrap();
        drop(stale);

        let parsed = parse_args(
            [
                "--socket",
                mgr_sock.to_str().unwrap(),
                "--name",
                "cosmic",
                "--kms-wayland-socket",
                wl_sock.to_str().unwrap(),
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        let started = Instant::now();
        let err = prepare_kms_presenter_connection(
            &parsed,
            Duration::from_millis(200),
            Duration::from_millis(25),
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert!(
            err.contains("failed to start KMS presenter") && err.contains("wayland-0"),
            "unexpected error: {err}"
        );
        assert!(
            elapsed >= Duration::from_millis(150),
            "must retry before failing fast, elapsed={elapsed:?}"
        );
        assert!(
            !mgr_sock.exists(),
            "manager socket must not be created before KMS presenter connects"
        );

        let _ = std::fs::remove_file(&wl_sock);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn kms_wayland_socket_preflight_succeeds_when_stale_socket_recovers_during_retry() {
        use std::os::unix::net::UnixListener;
        use std::time::{SystemTime, UNIX_EPOCH};

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wc-hl-mgr-kms-recover-{}-{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let mgr_sock = dir.join("mgr.sock");
        let wl_sock = dir.join("wayland-0");

        let stale = UnixListener::bind(&wl_sock).unwrap();
        drop(stale);

        let parsed = parse_args(
            [
                "--socket",
                mgr_sock.to_str().unwrap(),
                "--name",
                "cosmic",
                "--kms-wayland-socket",
                wl_sock.to_str().unwrap(),
                "--kms-size",
                "1312x820",
                "--kms-title",
                "Waycompose COSMIC",
                "--kms-app-id",
                "org.waycompose.cosmic",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        let rebind_path = wl_sock.clone();
        let rebinder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            let _ = std::fs::remove_file(&rebind_path);
            let listener = UnixListener::bind(&rebind_path).unwrap();
            let (_conn, _) = listener.accept().unwrap();
        });

        let (sock, stream, cfg) = prepare_kms_presenter_connection(
            &parsed,
            Duration::from_secs(2),
            Duration::from_millis(25),
        )
        .expect("preflight must succeed once compositor rebinds wayland-0")
        .expect("KMS config must be present");

        assert_eq!(sock, wl_sock);
        assert_eq!(cfg.initial_width, 1312);
        assert_eq!(cfg.initial_height, 820);
        assert_eq!(cfg.title, "Waycompose COSMIC");
        assert_eq!(cfg.app_id, "org.waycompose.cosmic");

        drop(stream);
        rebinder.join().unwrap();
        let _ = std::fs::remove_file(&wl_sock);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn parse_args_accepts_repeatable_allow_bind_root() {
        let parsed = parse_args(
            [
                "--socket",
                "/tmp/test.mgr.sock",
                "--allow-bind-root",
                "/nix/store",
                "--allow-bind-root",
                "/var/lib/containers",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(
            parsed.allow_bind_roots,
            vec![
                PathBuf::from("/nix/store"),
                PathBuf::from("/var/lib/containers"),
            ]
        );
        assert!(
            parse_args(
                ["--socket", "/tmp/test.mgr.sock", "--allow-bind-root"]
                    .into_iter()
                    .map(String::from),
            )
            .is_err()
        );
    }
}
