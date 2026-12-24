#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! Lightweight Linux guest CLI binary that asks `wc-hl-manager` to launch a
//! macOS `.app` bundle on the host via `OP_MACOS_LAUNCH_APP`.
//!
//! Usage:
//! `wc-macos-app-launch --bundle-id <id> --app-path <path> [--mode passthrough|webkit] [--verbose] [--] [args...]`

use std::path::{Path, PathBuf};

use wc_hl_container::client::ContainerClient;

const DEFAULT_DESKTOP_MGR_SOCKET_NAME: &str = "wc-hl-desktop.mgr.sock";
const WC_SESSION_ID_ENV: &str = "WC_SESSION_ID";

fn usage() -> ! {
    eprintln!(
        "usage: wc-macos-app-launch --bundle-id <id> --app-path <path> [--mode passthrough|webkit] [--session-id <id>] [--direct] [--verbose] [--] [args...]"
    );
    std::process::exit(2);
}

/// Resolve a validated non-empty `WC_SESSION_ID` from CLI override or environment.
fn resolve_session_id(override_id: Option<&str>, env_id: Option<&str>) -> Option<String> {
    override_id
        .or(env_id)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.as_bytes().contains(&0))
        .map(str::to_string)
}

/// Returns `true` when `arg` begins with an RFC 3986 URI scheme (`<scheme>:`)
/// other than `file:` (e.g. `mailto:`, `tel:`, `sms:`, `https:`, `http:`,
/// `facetime:`, `webcal:`, `geo:`, `maps:`).
fn is_non_file_uri(arg: &str) -> bool {
    let Some((scheme, _rest)) = arg.split_once(':') else {
        return false;
    };
    if scheme.is_empty() || scheme.len() > 64 || scheme.eq_ignore_ascii_case("file") {
        return false;
    }
    let mut chars = scheme.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    first.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

fn percent_decode_utf8(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            let b = ((hi << 4) | lo) as u8;
            if b == 0 {
                return None;
            }
            out.push(b);
            i += 3;
        } else {
            if bytes[i] == 0 {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

/// Translate a local `file://` URI (`file:///path` or `file://localhost/path`)
/// into a POSIX path, percent-decoding UTF-8 bytes. Returns `None` for non-file
/// URIs or non-local hostnames.
fn decode_local_file_uri(arg: &str) -> Option<String> {
    let prefix = arg.get(..7)?;
    if !prefix.eq_ignore_ascii_case("file://") {
        return None;
    }
    let after_scheme = &arg[7..];
    let raw_path = if after_scheme.starts_with('/') {
        after_scheme
    } else if after_scheme
        .get(..10)
        .is_some_and(|p| p.eq_ignore_ascii_case("localhost/"))
    {
        &after_scheme[9..]
    } else {
        return None;
    };
    percent_decode_utf8(raw_path).filter(|p| p.starts_with('/'))
}

fn lexical_clean_path(path: &Path) -> PathBuf {
    use std::path::Component;
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Normalize arguments passed after `--` / `%U` before forwarding to macOS:
/// - Drops empty/whitespace-only placeholders and unexpanded `%u`/`%U`/`%f`/`%F`.
/// - Preserves non-file URIs (`mailto:`, `tel:`, `sms:`, `https:`, `webcal:`,
///   `geo:`, etc.) verbatim without touching them as filesystem paths.
/// - Converts local `file://` URIs into decoded POSIX paths.
/// - Resolves existing relative filesystem paths against `cwd` when available,
///   while leaving flags (`-...`) and non-existent opaque arguments untouched.
fn normalize_launch_args(raw_args: Vec<String>, cwd: Option<&Path>) -> Vec<String> {
    let mut out = Vec::with_capacity(raw_args.len());
    for arg in raw_args {
        let trimmed = arg.trim();
        if trimmed.is_empty() || matches!(trimmed, "%u" | "%U" | "%f" | "%F") {
            continue;
        }
        if is_non_file_uri(&arg) {
            out.push(arg);
            continue;
        }
        if let Some(decoded) = decode_local_file_uri(&arg) {
            out.push(decoded);
            continue;
        }
        if !arg.starts_with('-')
            && !arg.starts_with('/')
            && let Some(base) = cwd
        {
            let candidate = base.join(&arg);
            if candidate.exists() {
                let resolved = std::fs::canonicalize(&candidate)
                    .unwrap_or_else(|_| lexical_clean_path(&candidate));
                out.push(resolved.to_string_lossy().into_owned());
                continue;
            }
        }
        out.push(arg);
    }
    out
}

/// Build `/usr/bin/open` arguments for launching a macOS `.app` bundle,
/// propagating `WC_SESSION_ID` via `--env WC_SESSION_ID=<id>` when present.
///
/// URIs (`mailto:`, `tel:`, `https:`, etc.) and absolute paths are passed via
/// `-- <targets...>` so LaunchServices delivers them through `application:openURLs:`;
/// legacy relative/opaque arguments continue using `--args`.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn build_macos_open_args(
    app_path: &str,
    session_id: Option<&str>,
    app_args: &[String],
) -> Vec<String> {
    build_macos_open_args_with_bundle("", app_path, session_id, app_args)
}

#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
fn build_macos_open_args_with_bundle(
    bundle_id: &str,
    app_path: &str,
    session_id: Option<&str>,
    app_args: &[String],
) -> Vec<String> {
    let mut out = Vec::with_capacity(app_args.len() + 5);
    if let Some(sid) = resolve_session_id(session_id, None) {
        out.push("--env".to_string());
        out.push(format!("{WC_SESSION_ID_ENV}={sid}"));
    }
    if !app_path.is_empty() {
        out.push("-a".to_string());
        out.push(app_path.to_string());
    } else if !bundle_id.is_empty() {
        out.push("-b".to_string());
        out.push(bundle_id.to_string());
    }
    if !app_args.is_empty() {
        let pass_as_open_targets = app_args
            .iter()
            .any(|a| is_non_file_uri(a) || a.starts_with('/') || decode_local_file_uri(a).is_some());
        if pass_as_open_targets {
            out.push("--".to_string());
        } else {
            out.push("--args".to_string());
        }
        out.extend(app_args.iter().cloned());
    }
    out
}

#[cfg(target_os = "macos")]
fn launch_via_macos_open(
    bundle_id: &str,
    app_path: &str,
    session_id: Option<&str>,
    wayland_display: &str,
    app_args: &[String],
) -> std::io::Result<i32> {
    let mut cmd = std::process::Command::new("/usr/bin/open");
    cmd.args(build_macos_open_args_with_bundle(
        bundle_id,
        app_path,
        session_id,
        app_args,
    ))
    .stdin(std::process::Stdio::null())
    .stdout(std::process::Stdio::null())
    .stderr(std::process::Stdio::inherit());
    if !wayland_display.is_empty() {
        cmd.env("WAYLAND_DISPLAY", wayland_display);
    }
    if let Some(sid) = resolve_session_id(session_id, None) {
        cmd.env(WC_SESSION_ID_ENV, sid);
    }
    let child = cmd.spawn()?;
    Ok(child.id() as i32)
}

const GNOME_SOCKET: &str = "/run/waycompose-host/wc-hl-gnome.mgr.sock";

/// Resolve the container manager socket path for `wc-macos-app-launch`.
///
/// Order of precedence:
/// 1. Explicit `--socket <path>` CLI override.
/// 2. `HL_CONTAINER_SOCKET` if non-empty and the path exists inside the guest.
/// 3. The GNOME host mount, when present.
/// 4. If `HL_CONTAINER_SOCKET` is unset, empty, or points to a nonexistent path
///    (for example a macOS host path inherited into a rooted Linux container),
///    fall back inside `XDG_RUNTIME_DIR`:
///    - `$XDG_RUNTIME_DIR/<basename(HL_CONTAINER_SOCKET)>` if it exists,
///    - `$XDG_RUNTIME_DIR/wc-hl-desktop.mgr.sock` if it exists.
/// 5. If none of the existing candidates match, preserve a non-empty
///    `HL_CONTAINER_SOCKET` or `$XDG_RUNTIME_DIR/wc-hl-desktop.mgr.sock` so
///    `connect()` reports the expected path; fail if neither env var is set.
fn resolve_socket_path(
    socket_override: Option<PathBuf>,
    env_socket: Option<&str>,
    xdg_runtime_dir: Option<&str>,
    gnome: &Path,
) -> Result<PathBuf, String> {
    if let Some(p) = socket_override {
        return Ok(p);
    }

    let env_socket = env_socket.filter(|v| !v.is_empty());
    if let Some(v) = env_socket {
        let p = PathBuf::from(v);
        if p.exists() {
            return Ok(p);
        }
    }

    if gnome.exists() {
        return Ok(gnome.to_owned());
    }
    let runtime_dir = xdg_runtime_dir.filter(|v| !v.is_empty()).map(Path::new);
    if let Some(rt) = runtime_dir {
        if let Some(v) = env_socket
            && let Some(name) = Path::new(v).file_name()
        {
            let candidate = rt.join(name);
            if candidate.exists() {
                return Ok(candidate);
            }
        }
        let default_candidate = rt.join(DEFAULT_DESKTOP_MGR_SOCKET_NAME);
        if default_candidate.exists() {
            return Ok(default_candidate);
        }
        if env_socket.is_none() {
            return Ok(default_candidate);
        }
    }

    if let Some(v) = env_socket {
        return Ok(PathBuf::from(v));
    }

    Err("HL_CONTAINER_SOCKET is not set and XDG_RUNTIME_DIR is unavailable".to_string())
}

struct Launch {
    bundle_id: String,
    app_path: String,
    socket_override: Option<PathBuf>,
    caller_vpid_override: Option<i32>,
    wayland_override: Option<String>,
    session_id_override: Option<String>,
    direct: bool,
    verbose: bool,
    app_args: Vec<String>,
}

fn parse_launch(mut args: impl Iterator<Item = String>) -> Result<Launch, &'static str> {
    let mut mode = None;
    let mut bundle_id: Option<String> = None;
    let mut app_path: Option<String> = None;
    let mut socket_override: Option<PathBuf> = None;
    let mut caller_vpid_override: Option<i32> = None;
    let mut wayland_override: Option<String> = None;
    let mut session_id_override: Option<String> = None;
    let mut direct = false;
    let mut verbose = false;
    let mut app_args: Vec<String> = Vec::new();
    let mut positional_only = false;

    while let Some(arg) = args.next() {
        if positional_only {
            app_args.push(arg);
            continue;
        }
        match arg.as_str() {
            "--" => positional_only = true,
            "--bundle-id" => {
                bundle_id = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--app-path" => {
                app_path = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--mode" => {
                if mode.is_some() {
                    return Err("duplicate --mode");
                }
                mode = Some(args.next().ok_or("missing --mode value")?);
            }
            "--socket" => {
                socket_override = Some(PathBuf::from(args.next().unwrap_or_else(|| usage())));
            }
            "--caller-vpid" => {
                let raw = args.next().unwrap_or_else(|| usage());
                caller_vpid_override = Some(raw.parse::<i32>().unwrap_or_else(|_| usage()));
            }
            "--wayland-display" => {
                wayland_override = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--session-id" => {
                session_id_override = Some(args.next().unwrap_or_else(|| usage()));
            }
            "--direct" => direct = true,
            "--verbose" | "-v" => verbose = true,
            "--help" | "-h" => usage(),
            other if other.starts_with('-') => {
                eprintln!("wc-macos-app-launch: unknown option: {other}");
                usage();
            }
            positional => app_args.push(positional.to_string()),
        }
    }

    let app_path = match app_path {
        Some(p) => p,
        None if direct && bundle_id.as_deref().is_some_and(|b| !b.is_empty()) => String::new(),
        None => {
            eprintln!("wc-macos-app-launch: missing required --app-path");
            usage();
        }
    };
    let mut bundle_id = bundle_id.unwrap_or_default();
    let cwd = std::env::current_dir().ok();
    let app_args = normalize_launch_args(app_args, cwd.as_deref());

    // The existing protocol already carries both fields. Keep legacy
    // arguments opaque, including anything after the -- separator.
    match mode.as_deref() {
        None => (),
        Some("passthrough") if app_path.ends_with(".app") => {
            if !bundle_id.is_empty() && !bundle_id.starts_with("drm-hole-punch:") {
                bundle_id = format!("drm-hole-punch:{bundle_id}");
            }
        }
        Some("webkit")
            if app_path == "waycompose://webkit"
                && bundle_id == "org.waycompose.safari-webkit" =>
        {
            if app_args.len() > 1 {
                return Err("invalid --mode or incompatible launch target");
            }
        }
        _ => return Err("invalid --mode or incompatible launch target"),
    }
    Ok(Launch {
        bundle_id,
        app_path,
        socket_override,
        caller_vpid_override,
        wayland_override,
        session_id_override,
        direct,
        verbose,
        app_args,
    })
}

#[cfg(unix)]
extern "C" fn handle_termination_signal(_sig: libc::c_int) {
    // SAFETY: `_exit` is POSIX async-signal-safe. Exiting 0 immediately lets
    // `systemd --user` stop transient `app-macos-*.service` units cleanly
    // without blocking teardown or killing the launched macOS host app.
    unsafe {
        libc::_exit(0);
    }
}

#[cfg(unix)]
fn install_signal_handlers() {
    // SAFETY: All libc calls operate on stack-initialized `sigset_t` and
    // `sigaction` structs, and `handle_termination_signal` uses the C ABI and
    // only invokes async-signal-safe `_exit(0)`.
    unsafe {
        let mut unblock: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut unblock);
        libc::sigaddset(&mut unblock, libc::SIGTERM);
        libc::sigaddset(&mut unblock, libc::SIGINT);
        libc::sigprocmask(libc::SIG_UNBLOCK, &unblock, std::ptr::null_mut());

        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = handle_termination_signal as *const () as libc::sighandler_t;
        libc::sigemptyset(&mut sa.sa_mask);
        // Leave SA_RESTART clear so blocking socket IPC is interrupted immediately.
        sa.sa_flags = 0;
        libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
    }
}

fn main() {
    #[cfg(unix)]
    install_signal_handlers();

    let Launch {
        bundle_id,
        app_path,
        socket_override,
        caller_vpid_override,
        wayland_override,
        session_id_override,
        direct,
        verbose,
        app_args,
    } = parse_launch(std::env::args().skip(1)).unwrap_or_else(|err| {
        eprintln!("wc-macos-app-launch: {err}");
        usage()
    });
    let env_session_id = std::env::var(WC_SESSION_ID_ENV).ok();
    let session_id = resolve_session_id(session_id_override.as_deref(), env_session_id.as_deref());
    let wayland_display = wayland_override
        .or_else(|| std::env::var("WAYLAND_DISPLAY").ok())
        .unwrap_or_default();

    if direct {
        #[cfg(target_os = "macos")]
        {
            match launch_via_macos_open(
                &bundle_id,
                &app_path,
                session_id.as_deref(),
                &wayland_display,
                &app_args,
            ) {
                Ok(host_pid) => {
                    if verbose {
                        println!("launched pid={host_pid}");
                    }
                    return;
                }
                Err(err) => {
                    let target = if app_path.is_empty() {
                        bundle_id.as_str()
                    } else {
                        app_path.as_str()
                    };
                    eprintln!("wc-macos-app-launch: failed to launch {target} via open: {err}");
                    std::process::exit(1);
                }
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = &session_id;
            eprintln!("wc-macos-app-launch: --direct requires macOS");
            std::process::exit(1);
        }
    }

    let _ = &session_id;
    let env_socket = std::env::var("HL_CONTAINER_SOCKET").ok();
    let xdg_runtime_dir = std::env::var("XDG_RUNTIME_DIR").ok();
    let socket_path = match resolve_socket_path(
        socket_override,
        env_socket.as_deref(),
        xdg_runtime_dir.as_deref(),
        Path::new(GNOME_SOCKET),
    ) {
        Ok(p) => p,
        Err(msg) => {
            eprintln!("wc-macos-app-launch: {msg}");
            std::process::exit(1);
        }
    };

    let caller_vpid = caller_vpid_override.unwrap_or_else(|| {
        std::env::var("HL_CALLER_VPID")
            .ok()
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or_else(|| std::process::id() as i32)
    });

    let mut client = match ContainerClient::connect(&socket_path) {
        Ok(c) => c,
        Err(e) => {
            eprintln!(
                "wc-macos-app-launch: failed to connect to {}: {e}",
                socket_path.display()
            );
            std::process::exit(1);
        }
    };

    match client.macos_launch_app(
        caller_vpid,
        &bundle_id,
        &app_path,
        &wayland_display,
        &app_args,
    ) {
        Ok((host_pid, _vpid)) => {
            if verbose {
                println!("launched pid={host_pid}");
            }
        }
        Err(errno) => {
            let os_err = std::io::Error::from_raw_os_error(-errno);
            eprintln!("wc-macos-app-launch: failed to launch {app_path}: {os_err} ({errno})");
            std::process::exit(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn resolve_socket_path(
        explicit: Option<PathBuf>,
        env: Option<&str>,
        rt: Option<&str>,
    ) -> Result<PathBuf, String> {
        super::resolve_socket_path(explicit, env, rt, Path::new("/nonexistent/gnome.sock"))
    }

    #[test]
    fn modes_and_gnome_mount() {
        let dir = make_temp_dir("gnome");
        let sock = dir.join("wc-hl-gnome.mgr.sock");
        fs::write(&sock, b"").unwrap();
        assert_eq!(
            super::resolve_socket_path(None, None, None, &sock).unwrap(),
            sock
        );
        fs::remove_dir_all(dir).unwrap();
        let parse = |mode: &str, path: &str| {
            parse_launch(
                [
                    "--mode",
                    mode,
                    "--bundle-id",
                    if mode == "passthrough" {
                        "com.apple.Safari"
                    } else {
                        "org.waycompose.safari-webkit"
                    },
                    "--app-path",
                    path,
                    "--",
                    "https://example.org",
                ]
                .into_iter()
                .map(String::from),
            )
        };
        assert_eq!(
            parse("webkit", "waycompose://webkit").unwrap().app_args,
            ["https://example.org"]
        );
        let passthrough = parse("passthrough", "/Applications/Safari.app").unwrap();
        assert_eq!(passthrough.bundle_id, "drm-hole-punch:com.apple.Safari");
        assert!(parse("webkit", "/Applications/Safari.app").is_err());
        assert!(parse("unknown", "waycompose://webkit").is_err());
        let legacy = parse_launch(
            [
                "--app-path",
                "/Applications/Safari.app",
                "--",
                "--mode",
                "other",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(legacy.app_args, ["--mode", "other"]);
    }

    fn make_temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "wc-macos-app-launch-{tag}-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn explicit_socket_override_wins() {
        let override_path = PathBuf::from("/nonexistent/explicit.sock");
        let resolved = resolve_socket_path(
            Some(override_path.clone()),
            Some("/also/nonexistent.sock"),
            Some("/run/user/501"),
        )
        .unwrap();
        assert_eq!(resolved, override_path);
    }

    #[test]
    fn uses_existing_env_socket() {
        let dir = make_temp_dir("existing");
        let sock = dir.join("custom.mgr.sock");
        fs::write(&sock, b"").unwrap();

        let resolved =
            resolve_socket_path(None, sock.to_str(), Some("/nonexistent/runtime")).unwrap();
        assert_eq!(resolved, sock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_xdg_runtime_dir_when_env_socket_is_host_path() {
        let dir = make_temp_dir("fallback-host");
        let guest_sock = dir.join(DEFAULT_DESKTOP_MGR_SOCKET_NAME);
        fs::write(&guest_sock, b"").unwrap();

        let host_path =
            "/Users/example/Library/Caches/waycompose/session-501/wc-hl-desktop.mgr.sock";
        let resolved = resolve_socket_path(None, Some(host_path), dir.to_str()).unwrap();
        assert_eq!(resolved, guest_sock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_xdg_runtime_dir_when_env_socket_unset_or_empty() {
        let dir = make_temp_dir("fallback-unset");
        let guest_sock = dir.join(DEFAULT_DESKTOP_MGR_SOCKET_NAME);
        fs::write(&guest_sock, b"").unwrap();

        assert_eq!(
            resolve_socket_path(None, None, dir.to_str()).unwrap(),
            guest_sock
        );
        assert_eq!(
            resolve_socket_path(None, Some(""), dir.to_str()).unwrap(),
            guest_sock
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn falls_back_to_matching_basename_in_xdg_runtime_dir() {
        let dir = make_temp_dir("fallback-basename");
        let guest_custom = dir.join("alt-desktop.mgr.sock");
        fs::write(&guest_custom, b"").unwrap();

        let host_custom =
            "/Users/example/Library/Caches/waycompose/session-501/alt-desktop.mgr.sock";
        let resolved = resolve_socket_path(None, Some(host_custom), dir.to_str()).unwrap();
        assert_eq!(resolved, guest_custom);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn errors_when_no_env_vars_set() {
        let err = resolve_socket_path(None, None, None).unwrap_err();
        assert!(err.contains("HL_CONTAINER_SOCKET"));
    }

    #[test]
    fn session_id_propagation_into_macos_open_args() {
        assert_eq!(resolve_session_id(None, None), None);
        assert_eq!(resolve_session_id(Some("  "), Some("sess-env")), None);
        assert_eq!(
            resolve_session_id(None, Some("sess-env")),
            Some("sess-env".to_string())
        );
        assert_eq!(
            resolve_session_id(Some("sess-cli"), Some("sess-env")),
            Some("sess-cli".to_string())
        );
        assert_eq!(resolve_session_id(Some("bad\0id"), None), None);

        // With WC_SESSION_ID set -> passes --env WC_SESSION_ID=<id> before -a <app_path>.
        assert_eq!(
            build_macos_open_args(
                "/Applications/TextEdit.app",
                Some("sess-42"),
                &["notes.txt".to_string()],
            ),
            vec![
                "--env",
                "WC_SESSION_ID=sess-42",
                "-a",
                "/Applications/TextEdit.app",
                "--args",
                "notes.txt",
            ]
        );

        // Without WC_SESSION_ID -> omits --env cleanly.
        assert_eq!(
            build_macos_open_args("/Applications/TextEdit.app", None, &[]),
            vec!["-a", "/Applications/TextEdit.app"]
        );

        // CLI flag --session-id and --direct parse cleanly.
        let parsed = parse_launch(
            [
                "--app-path",
                "/Applications/Safari.app",
                "--session-id",
                "sess-99",
                "--direct",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(parsed.session_id_override.as_deref(), Some("sess-99"));
        assert!(parsed.direct);
    }

    #[test]
    fn webkit_mode_strips_empty_desktop_url_arg() {
        let parsed = parse_launch(
            [
                "--bundle-id",
                "org.waycompose.safari-webkit",
                "--app-path",
                "waycompose://webkit",
                "--mode",
                "webkit",
                "--",
                "",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert!(parsed.app_args.is_empty());
    }

    #[test]
    fn preserves_url_schemes_verbatim_and_normalizes_file_uris_and_paths() {
        let dir = make_temp_dir("uri-args");
        let local_file = dir.join("notes.txt");
        fs::write(&local_file, b"hello").unwrap();

        let normalized = normalize_launch_args(
            vec![
                "".to_string(),
                "   ".to_string(),
                "%u".to_string(),
                "%U".to_string(),
                "mailto:user@example.com?subject=Hello%20World".to_string(),
                "tel:+491234567".to_string(),
                "sms:+15551234567".to_string(),
                "facetime:alice@icloud.com".to_string(),
                "https://example.com/path?a=1&b=2#top".to_string(),
                "webcal://calendar.example.com/feed.ics".to_string(),
                "geo:52.5200,13.4050".to_string(),
                "file:///Users/alice/My%20Report%20%C3%BC.pdf".to_string(),
                "file://localhost/tmp/test%20file.txt".to_string(),
                "notes.txt".to_string(),
            ],
            Some(&dir),
        );

        let expected_local = fs::canonicalize(&local_file)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert_eq!(
            normalized,
            vec![
                "mailto:user@example.com?subject=Hello%20World",
                "tel:+491234567",
                "sms:+15551234567",
                "facetime:alice@icloud.com",
                "https://example.com/path?a=1&b=2#top",
                "webcal://calendar.example.com/feed.ics",
                "geo:52.5200,13.4050",
                "/Users/alice/My Report ü.pdf",
                "/tmp/test file.txt",
                expected_local.as_str(),
            ]
        );

        // Parse through CLI entrypoint and verify URIs survive intact.
        let mail = parse_launch(
            [
                "--bundle-id",
                "com.apple.mail",
                "--app-path",
                "/System/Applications/Mail.app",
                "--",
                "mailto:user@example.com",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(mail.app_args, vec!["mailto:user@example.com"]);

        let phone = parse_launch(
            [
                "--bundle-id",
                "com.apple.FaceTime",
                "--app-path",
                "/System/Applications/FaceTime.app",
                "--",
                "tel:+491234567",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();
        assert_eq!(phone.app_args, vec!["tel:+491234567"]);

        // Direct macOS /usr/bin/open passes URIs after `--` (never `--args`) and supports `-b`.
        assert_eq!(
            build_macos_open_args(
                "/System/Applications/Mail.app",
                None,
                &["mailto:user@example.com".to_string()],
            ),
            vec![
                "-a",
                "/System/Applications/Mail.app",
                "--",
                "mailto:user@example.com",
            ]
        );
        assert_eq!(
            build_macos_open_args_with_bundle(
                "com.apple.FaceTime",
                "",
                Some("sess-7"),
                &["tel:+491234567".to_string()],
            ),
            vec![
                "--env",
                "WC_SESSION_ID=sess-7",
                "-b",
                "com.apple.FaceTime",
                "--",
                "tel:+491234567",
            ]
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn sigterm_and_sigint_exit_cleanly_with_status_zero() {
        for (sig, preblock) in [
            (libc::SIGTERM, false),
            (libc::SIGINT, false),
            (libc::SIGTERM, true),
        ] {
            // SAFETY: In the forked child we only invoke POSIX async-signal-safe
            // libc functions (`sigemptyset`, `sigaddset`, `sigprocmask`,
            // `sigaction`, `raise`, `_exit`) without touching Rust locks/heap.
            let pid = unsafe { libc::fork() };
            assert!(pid >= 0, "fork failed");
            if pid == 0 {
                // SAFETY: The child only calls POSIX async-signal-safe libc routines
                // (`sigemptyset`, `sigaddset`, `sigprocmask`, `sigaction`, `raise`, `_exit`).
                unsafe {
                    if preblock {
                        let mut mask: libc::sigset_t = std::mem::zeroed();
                        libc::sigemptyset(&mut mask);
                        libc::sigaddset(&mut mask, sig);
                        libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut());
                    }
                    install_signal_handlers();
                    libc::raise(sig);
                    libc::_exit(99);
                }
            }
            let mut status: libc::c_int = 0;
            // SAFETY: `pid` is our direct child process and `status` is valid writable storage.
            let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
            assert_eq!(waited, pid);
            assert!(
                libc::WIFEXITED(status),
                "expected clean exit for signal {sig} (preblock={preblock}), raw status={status}"
            );
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "expected exit code 0 for signal {sig} (preblock={preblock})"
            );
        }
    }
}
