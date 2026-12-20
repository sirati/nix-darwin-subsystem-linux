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

fn usage() -> ! {
    eprintln!(
        "usage: wc-macos-app-launch --bundle-id <id> --app-path <path> [--mode passthrough|webkit] [--verbose] [--] [args...]"
    );
    std::process::exit(2);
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
            "--verbose" | "-v" => verbose = true,
            "--help" | "-h" => usage(),
            other if other.starts_with('-') => {
                eprintln!("wc-macos-app-launch: unknown option: {other}");
                usage();
            }
            positional => app_args.push(positional.to_string()),
        }
    }

    let Some(app_path) = app_path else {
        eprintln!("wc-macos-app-launch: missing required --app-path");
        usage();
    };
    let mut bundle_id = bundle_id.unwrap_or_default();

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
                && bundle_id == "org.waycompose.safari-webkit"
                && app_args.len() <= 1 => {}
        _ => return Err("invalid --mode or incompatible launch target"),
    }
    Ok(Launch {
        bundle_id,
        app_path,
        socket_override,
        caller_vpid_override,
        wayland_override,
        verbose,
        app_args,
    })
}

fn main() {
    let Launch {
        bundle_id,
        app_path,
        socket_override,
        caller_vpid_override,
        wayland_override,
        verbose,
        app_args,
    } = parse_launch(std::env::args().skip(1)).unwrap_or_else(|err| {
        eprintln!("wc-macos-app-launch: {err}");
        usage()
    });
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

    let wayland_display = wayland_override
        .or_else(|| std::env::var("WAYLAND_DISPLAY").ok())
        .unwrap_or_default();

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
}
