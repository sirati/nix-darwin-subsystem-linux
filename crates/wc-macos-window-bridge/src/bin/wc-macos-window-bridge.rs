#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)
)]
//! CLI daemon for `wc-macos-window-bridge`.
//!
//! Bridges native macOS windows into KWin as zero-overhead `xdg_toplevel`
//! proxies (`RenderMode::NoRenderPlane` by default) and attaches zero-copy
//! ScreenCaptureKit / `IOSurface` frames strictly on demand while Linux screen
//! recording is active.

#[cfg(not(unix))]
fn main() {
    eprintln!("wc-macos-window-bridge is only supported on Unix/macOS hosts");
    std::process::exit(1);
}

#[cfg(unix)]
mod unix_main {
use std::os::fd::{AsFd, BorrowedFd, IntoRawFd, RawFd};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use wc_macos_window_bridge::bridge::WindowBridge;
use wc_macos_window_bridge::dbus_bridge::{DbusBridge, DbusIncoming};
use wc_macos_window_bridge::geometry::{DisplayGeometry, WindowReconciler};
use wc_macos_window_bridge::kwin_ipc::{CompositorHolesClient, HostOriginInfo, KwinIpcServer};
use wc_macos_window_bridge::macos_ax::MacWindowBackend;
use wc_macos_window_bridge::screencapture::WindowCaptureBackend;
use wc_macos_window_bridge::wayland_proxy::WaylandProxyClient;

struct CliArgs {
    session: PathBuf,
    kwin_socket: PathBuf,
    bridge_socket: PathBuf,
    dbus_socket: PathBuf,
    holes_socket: Option<PathBuf>,
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    sidecar_socket: Option<PathBuf>,
    dictation_focus_socket: Option<PathBuf>,
    kwin_origin_x: f64,
    kwin_origin_y: f64,
    kwin_origin_explicit: bool,
    scale: f64,
    scale_explicit: bool,
    screen_height: Option<f64>,
    watch_bundles: Vec<String>,
    watch_pids: Vec<i32>,
    drm_bundles: Vec<String>,
    test_cocoa_window: bool,
    no_wayland: bool,
}

fn print_usage() {
    eprintln!(
        "Usage: wc-macos-window-bridge [OPTIONS]\n\
         \n\
         Options:\n\
           --session <dir>          Session directory (default: $XDG_RUNTIME_DIR or /tmp)\n\
           --kwin-socket <path>     KWin Wayland socket name or path (default: <session>/kwin-0)\n\
           --bridge-socket <path>   Bridge JSON-lines Unix socket (default: <session>/kwin-window-bridge.sock)\n\
           --dbus-socket <path>     Session D-Bus Unix socket (default: <session>/bus; retries in background)\n\
           --holes-socket <path>    wc-compositor <wayland>.holes Unix socket override\n\
           --sidecar-socket <path>  WaycomposeHardwareHelper.app hw-sidecar.sock override\n\
           --dictation-focus-socket <path>  dictation-api focus control Unix socket (or $WC_DICTATION_FOCUS_SOCKET)\n\
           --kwin-origin <x,y>      KWin outer window origin in macOS Quartz points (default: 0,0)\n\
           --scale <f64>            KWin units per macOS point (default: 1.0)\n\
           --screen-height <f64>    Primary macOS display height in points\n\
           --watch-bundle <id>      Track windows of macOS bundle ID (repeatable)\n\
           --watch-pid <pid>        Track windows of macOS host PID (repeatable)\n\
           --drm-safari             Opt com.apple.Safari into DRM hole-cutout mode\n\
           --drm-bundle <id>        Opt macOS bundle ID into DRM hole-cutout mode (repeatable)\n\
           --test-cocoa-window      (macOS) Open a self-owned native NSWindow controlled by KWin\n\
           --no-wayland             Run IPC bridge without connecting to KWin Wayland socket\n\
           -h, --help               Show this help text"
    );
}

fn parse_args() -> Result<CliArgs, String> {
    let default_session = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/tmp"));

    let mut session = default_session;
    let mut kwin_socket_arg: Option<PathBuf> = None;
    let mut bridge_socket_arg: Option<PathBuf> = None;
    let mut dbus_socket_arg: Option<PathBuf> = None;
    let mut holes_socket_arg: Option<PathBuf> = None;
    let mut sidecar_socket_arg: Option<PathBuf> = None;
    let mut dictation_focus_socket_arg: Option<PathBuf> = None;
    let mut kwin_origin_x = 0.0f64;
    let mut kwin_origin_y = 0.0f64;
    let mut kwin_origin_explicit = false;
    let mut scale = 1.0f64;
    let mut scale_explicit = false;
    let mut screen_height: Option<f64> = None;
    let mut watch_bundles = Vec::new();
    let mut watch_pids = Vec::new();
    let mut drm_bundles = Vec::new();
    let mut test_cocoa_window = false;
    let mut no_wayland = false;

    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                std::process::exit(0);
            }
            "--session" => {
                let v = it.next().ok_or("--session requires a directory")?;
                session = PathBuf::from(v);
            }
            "--kwin-socket" => {
                let v = it.next().ok_or("--kwin-socket requires a path")?;
                kwin_socket_arg = Some(PathBuf::from(v));
            }
            "--bridge-socket" => {
                let v = it.next().ok_or("--bridge-socket requires a path")?;
                bridge_socket_arg = Some(PathBuf::from(v));
            }
            "--dbus-socket" => {
                let v = it.next().ok_or("--dbus-socket requires a path")?;
                dbus_socket_arg = Some(PathBuf::from(v));
            }
            "--holes-socket" => {
                let v = it.next().ok_or("--holes-socket requires a path")?;
                holes_socket_arg = Some(PathBuf::from(v));
            }
            "--sidecar-socket" => {
                let v = it.next().ok_or("--sidecar-socket requires a path")?;
                sidecar_socket_arg = Some(PathBuf::from(v));
            }
            "--dictation-focus-socket" => {
                let v = it.next().ok_or("--dictation-focus-socket requires a path")?;
                dictation_focus_socket_arg = Some(PathBuf::from(v));
            }
            "--kwin-origin" => {
                let v = it.next().ok_or("--kwin-origin requires x,y")?;
                let (xs, ys) = v
                    .split_once(',')
                    .ok_or("--kwin-origin must be formatted as x,y")?;
                kwin_origin_x = xs.parse().map_err(|_| "invalid kwin-origin x")?;
                kwin_origin_y = ys.parse().map_err(|_| "invalid kwin-origin y")?;
                kwin_origin_explicit = true;
            }
            "--scale" => {
                let v = it.next().ok_or("--scale requires a number")?;
                scale = v.parse().map_err(|_| "invalid --scale value")?;
                scale_explicit = true;
            }
            "--screen-height" => {
                let v = it.next().ok_or("--screen-height requires a number")?;
                screen_height = Some(v.parse().map_err(|_| "invalid --screen-height value")?);
            }
            "--watch-bundle" => {
                let v = it.next().ok_or("--watch-bundle requires a bundle ID")?;
                watch_bundles.push(v);
            }
            "--watch-pid" => {
                let v = it.next().ok_or("--watch-pid requires a PID")?;
                let pid: i32 = v.parse().map_err(|_| "invalid --watch-pid value")?;
                watch_pids.push(pid);
            }
            "--drm-safari" => {
                drm_bundles.push("com.apple.Safari".to_string());
            }
            "--drm-bundle" => {
                let v = it.next().ok_or("--drm-bundle requires a bundle ID")?;
                drm_bundles.push(v);
            }
            "--test-cocoa-window" => test_cocoa_window = true,
            "--no-wayland" => no_wayland = true,
            other => return Err(format!("unknown argument {other:?}")),
        }
    }

    let kwin_socket = match kwin_socket_arg {
        Some(p) if p.is_absolute() => p,
        Some(p) => session.join(p),
        None => session.join("kwin-0"),
    };
    let bridge_socket = match bridge_socket_arg {
        Some(p) if p.is_absolute() => p,
        Some(p) => session.join(p),
        None => session.join("kwin-window-bridge.sock"),
    };
    let dbus_socket = match dbus_socket_arg {
        Some(p) if p.is_absolute() => p,
        Some(p) => session.join(p),
        None => session.join("bus"),
    };
    let dictation_focus_socket = dictation_focus_socket_arg
        .or_else(|| {
            std::env::var_os("WC_DICTATION_FOCUS_SOCKET")
                .filter(|v| !v.is_empty())
                .map(PathBuf::from)
        })
        .map(|p| if p.is_absolute() { p } else { session.join(p) });

    Ok(CliArgs {
        session,
        kwin_socket,
        bridge_socket,
        dbus_socket,
        holes_socket: holes_socket_arg,
        sidecar_socket: sidecar_socket_arg,
        dictation_focus_socket,
        kwin_origin_x,
        kwin_origin_y,
        kwin_origin_explicit,
        scale,
        scale_explicit,
        screen_height,
        watch_bundles,
        watch_pids,
        drm_bundles,
        test_cocoa_window,
        no_wayland,
    })
}

pub(super) fn infer_desktop_target_from(
    bridge_name: &str,
    bridge_path: &str,
    wayland_path: &str,
    xdg_current_desktop: &str,
) -> &'static str {
    if bridge_name.contains("cosmic")
        || bridge_path.contains("cosmic")
        || wayland_path.contains("cosmic")
    {
        "cosmic"
    } else if bridge_name.contains("gnome")
        || bridge_path.contains("gnome")
        || wayland_path.contains("gnome")
    {
        "gnome"
    } else if bridge_name.contains("kwin") || wayland_path.contains("kwin") {
        "kwin"
    } else if xdg_current_desktop
        .split(':')
        .any(|p| p.trim().eq_ignore_ascii_case("cosmic"))
    {
        "cosmic"
    } else if xdg_current_desktop
        .split(':')
        .any(|p| p.trim().eq_ignore_ascii_case("gnome"))
    {
        "gnome"
    } else if xdg_current_desktop
        .split(':')
        .any(|p| p.trim().eq_ignore_ascii_case("kde"))
    {
        "kwin"
    } else {
        "auto"
    }
}

fn infer_desktop_target(args: &CliArgs) -> &'static str {
    let bridge_name = args
        .bridge_socket
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let bridge_path = args.bridge_socket.to_string_lossy().to_ascii_lowercase();
    let wayland_str = args.kwin_socket.to_string_lossy().to_ascii_lowercase();
    let xdg_desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default();
    infer_desktop_target_from(&bridge_name, &bridge_path, &wayland_str, &xdg_desktop)
}

fn build_holes_client(args: &CliArgs) -> CompositorHolesClient {
    let mut candidates = Vec::new();
    if let Some(p) = &args.holes_socket {
        candidates.push(p.clone());
    }
    if let Some(env_p) = std::env::var_os("WC_COMPOSITOR_HOLES_SOCKET")
        && !env_p.is_empty()
    {
        candidates.push(PathBuf::from(env_p));
    }
    if let Some(prime_p) = std::env::var_os("WC_HL_PRIME")
        && !prime_p.is_empty()
        && let Some(parent) = PathBuf::from(prime_p).parent()
    {
        candidates.push(parent.join("wayland-0.holes"));
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR")
        && !xdg.is_empty()
    {
        candidates.push(PathBuf::from(xdg).join("wayland-0.holes"));
    }
    // Session layout in Hyper Linux is `$outer_session/{kde,gnome,cosmic}/runtime`, so
    // walk up to 2 ancestor levels to reliably locate `$outer_session/wayland-0.holes`.
    for base in [
        args.bridge_socket.parent(),
        Some(args.session.as_path()),
    ]
    .into_iter()
    .flatten()
    {
        candidates.push(base.join("wayland-0.holes"));
        if let Some(parent) = base.parent() {
            candidates.push(parent.join("wayland-0.holes"));
            if let Some(grandparent) = parent.parent() {
                candidates.push(grandparent.join("wayland-0.holes"));
            }
        }
    }
    let mut dedup = Vec::new();
    for p in candidates {
        if !dedup.contains(&p) {
            dedup.push(p);
        }
    }
    CompositorHolesClient::new(dedup, infer_desktop_target(args))
}

fn apply_host_origin_info<M: MacWindowBackend, C: WindowCaptureBackend>(
    bridge: &mut WindowBridge<M, C>,
    info: HostOriginInfo,
    explicit_origin: bool,
    explicit_scale: bool,
    now: Instant,
) {
    if let Some(pid) = info.host_pid {
        bridge.set_host_compositor_pid(pid);
    }
    if explicit_origin && explicit_scale {
        return;
    }
    let cur = bridge.display();
    let next_x = if explicit_origin { cur.kwin_origin_x } else { info.x };
    let next_y = if explicit_origin { cur.kwin_origin_y } else { info.y };
    let next_scale = if explicit_scale {
        cur.scale
    } else {
        let output_logical = bridge.proxy().and_then(|p| p.primary_output_logical_size());
        let output_scale = bridge.proxy().and_then(|p| p.primary_output_scale());
        wc_macos_window_bridge::geometry::compute_effective_display_scale(
            info.width,
            info.height,
            info.scale,
            output_logical,
            output_scale,
            cur.scale,
        )
    };
    let next = DisplayGeometry::new(
        next_x,
        next_y,
        next_scale,
        if !explicit_origin && info.screen_height > 0.0 {
            info.screen_height
        } else {
            cur.primary_screen_height
        },
    );
    let _ = bridge.update_display_origin(next, now);
}

fn refresh_host_origin<M: MacWindowBackend, C: WindowCaptureBackend>(
    bridge: &mut WindowBridge<M, C>,
    holes_client: &mut CompositorHolesClient,
    explicit_origin: bool,
    explicit_scale: bool,
    now: Instant,
) {
    if explicit_origin && explicit_scale {
        return;
    }
    if let Some(info) = holes_client.query_host_rect() {
        apply_host_origin_info(bridge, info, explicit_origin, explicit_scale, now);
        return;
    }
    if explicit_origin {
        return;
    }
    let target = holes_client.target().to_string();
    if let Some((x, y, screen_h, host_pid)) = bridge.mac_backend().query_host_desktop_origin(&target) {
        if let Some(pid) = host_pid {
            bridge.set_host_compositor_pid(pid);
        }
        let cur = bridge.display();
        let next = DisplayGeometry::new(x, y, cur.scale, screen_h);
        let _ = bridge.update_display_origin(next, now);
    }
}

fn sync_holes_to_compositor<M: MacWindowBackend, C: WindowCaptureBackend>(
    bridge: &mut WindowBridge<M, C>,
    holes_client: &mut CompositorHolesClient,
    explicit_origin: bool,
    explicit_scale: bool,
    force: bool,
    now: Instant,
) {
    let drained = bridge.drain_hole_updates();
    if !force && drained.is_empty() {
        return;
    }
    let current = bridge.current_holes();
    let hosted = bridge.hosted_pids();
    let scale = bridge.display().scale;
    if let Some(info) = holes_client.push_holes_scaled(&current, &hosted, scale) {
        apply_host_origin_info(bridge, info, explicit_origin, explicit_scale, now);
    }
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

fn wake_signal_pipe() {
    let fd = SIG_WAKE_WR.load(Ordering::Acquire);
    if fd >= 0 {
        let b: u8 = 1;
        // SAFETY: The source buffer is readable for the supplied byte count.
        unsafe {
            libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

#[cfg(unix)]
extern "C" fn handle_signal(_sig: libc::c_int) {
    STOP_FLAG.store(true, Ordering::SeqCst);
    wake_signal_pipe();
}

static SIG_WAKE_RD: AtomicI32 = AtomicI32::new(-1);
static SIG_WAKE_WR: AtomicI32 = AtomicI32::new(-1);

#[cfg(unix)]
fn install_signal_handlers() {
    // The signal handler must use async-signal-safe write(2) directly.
    // These descriptors live until process exit, including during shutdown.
    if let Ok((reader, writer)) = std::io::pipe()
        && wc_unix_ipc::set_nonblocking(reader.as_fd(), true).is_ok()
        && wc_unix_ipc::set_nonblocking(writer.as_fd(), true).is_ok()
    {
        SIG_WAKE_RD.store(reader.into_raw_fd(), Ordering::Release);
        SIG_WAKE_WR.store(writer.into_raw_fd(), Ordering::Release);
    }
    // SAFETY: handle_signal has the C signal ABI and uses only atomics and write.
    unsafe {
        libc::signal(
            libc::SIGINT,
            handle_signal as *const () as libc::sighandler_t,
        );
        libc::signal(
            libc::SIGTERM,
            handle_signal as *const () as libc::sighandler_t,
        );
    }
}

/// Block event-driven on all IPC, D-Bus, Wayland, `AXObserver`/`NSWorkspace`,
/// and signal self-pipe FDs.
///
/// Capture callbacks and AX have independent pipes. Only a disconnected
/// D-Bus socket needs a deadline, including during recording.
fn wait_for_bridge_events(
    ipc: &KwinIpcServer,
    dbus: &DbusBridge,
    wayland_fd: Option<RawFd>,
    mac_event_fd: Option<RawFd>,
    capture_fd: Option<RawFd>,
    manager_refresh_in: Option<Duration>,
) -> std::io::Result<()> {
    let mut raw_fds: Vec<RawFd> = Vec::with_capacity(10);
    ipc.collect_poll_fds(&mut raw_fds);
    raw_fds.extend(wayland_fd);
    raw_fds.extend(mac_event_fd);
    raw_fds.extend(capture_fd);
    raw_fds.push(SIG_WAKE_RD.load(Ordering::Acquire));
    let mut pfds: Vec<_> = raw_fds
        .into_iter()
        .filter(|&fd| fd >= 0)
        .map(|fd| {
            // SAFETY: the single-threaded bridge holds these event sources open
            // through poll. The signal pipe lives for the process lifetime.
            wc_unix_ipc::PollEntry::new(unsafe { BorrowedFd::borrow_raw(fd) }, libc::POLLIN)
        })
        .collect();
    if let Some(fd) = dbus.raw_fd() {
        let events = if dbus.has_pending_tx() {
            libc::POLLIN | libc::POLLOUT
        } else {
            libc::POLLIN
        };
        // SAFETY: dbus owns this socket and remains borrowed through poll.
        pfds.push(wc_unix_ipc::PollEntry::new(
            unsafe { BorrowedFd::borrow_raw(fd) },
            events,
        ));
    }
    let next_deadline = match (dbus.time_until_retry(Instant::now()), manager_refresh_in) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let timeout_ms = next_deadline.map_or(-1, |d| {
        d.as_nanos().div_ceil(1_000_000).min(i32::MAX as u128) as i32
    });
    wc_unix_ipc::poll_fds(&mut pfds, timeout_ms)?;
    if pfds.iter().any(|entry| entry.revents & libc::POLLNVAL != 0) {
        return Err(std::io::Error::other("invalid bridge event descriptor"));
    }
    Ok(())
}

fn connect_kwin_proxy(args: &CliArgs) -> Result<Option<WaylandProxyClient>, String> {
    if args.no_wayland {
        return Ok(None);
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let proxy = loop {
        match WaylandProxyClient::connect(&args.kwin_socket) {
            Ok(p) => break p,
            Err(e) => {
                if Instant::now() >= deadline {
                    return Err(format!(
                        "failed to connect to KWin Wayland socket {}: {e}",
                        args.kwin_socket.display()
                    ));
                }
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    };
    eprintln!(
        "wc-macos-window-bridge: connected to Wayland {} (single_pixel={}, viewporter={}, dmabuf={}, xdg_decoration={}, data_control={}, cosmic_toplevel={})",
        args.kwin_socket.display(),
        proxy.uses_single_pixel_no_render_plane(),
        proxy.globals().viewporter_id.is_some(),
        proxy.globals().dmabuf_id.is_some(),
        proxy.globals().xdg_decoration_manager_id.is_some(),
        proxy.has_clipboard_bridge(),
        proxy.supports_cosmic_toplevel(),
    );
    Ok(Some(proxy))
}

#[cfg(target_os = "macos")]
mod macos_app_stop {
    use std::ffi::c_void;

    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::{ClassType, MainThreadMarker, msg_send};
    use objc2_app_kit::{NSApplication, NSEvent, NSEventModifierFlags, NSEventType};
    use objc2_foundation::NSPoint;

    #[repr(C)]
    struct DispatchQueue {
        _private: [u8; 0],
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _dispatch_main_q: DispatchQueue;
        fn dispatch_async_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    extern "C" fn stop_app_trampoline(_: *mut c_void) {
        if let Some(mtm) = MainThreadMarker::new() {
            let app = NSApplication::sharedApplication(mtm);
            // Post a synthetic event so `nextEventMatchingMask:untilDate:distantFuture`
            // wakes up immediately and observes `STOP_FLAG`.
            // SAFETY: the main queue invokes this trampoline with AppKit initialized.
            unsafe {
                let ev: Option<Retained<NSEvent>> = msg_send![
                    NSEvent::class(),
                    otherEventWithType: NSEventType::ApplicationDefined,
                    location: NSPoint::new(0.0, 0.0),
                    modifierFlags: NSEventModifierFlags(0),
                    timestamp: 0.0f64,
                    windowNumber: 0isize,
                    context: std::ptr::null::<AnyObject>(),
                    subtype: 0i16,
                    data1: 0isize,
                    data2: 0isize
                ];
                if let Some(ev) = ev {
                    app.postEvent_atStart(&ev, true);
                }
            }
        }
    }

    pub fn request_stop_on_main() {
        // SAFETY: `_dispatch_main_q` is a process-lifetime GCD queue.
        unsafe {
            dispatch_async_f(
                &raw const _dispatch_main_q,
                std::ptr::null_mut(),
                stop_app_trampoline,
            );
        }
    }
}

#[cfg(target_os = "macos")]
fn run_daemon(args: CliArgs) -> Result<(), String> {
    use objc2::MainThreadMarker;
    use objc2_app_kit::NSApplication;
    use wc_macos_window_bridge::geometry::{MacRect, Rect};
    use wc_macos_window_bridge::macos_ax::{
        HybridMacBackend, MacWindowBackend, OwnedTestCocoaWindow, primary_display_geometry,
    };
    use wc_macos_window_bridge::screencapture::MacOsScreenCaptureBackend;

    let mut display = primary_display_geometry(args.kwin_origin_x, args.kwin_origin_y);
    display.scale = args.scale;
    if let Some(h) = args.screen_height {
        display.primary_screen_height = h;
    }

    // WebKit can be requested at any time. Initialize AppKit on main
    // before the AX worker starts using NSWorkspace.
    let mtm = MainThreadMarker::new().ok_or("event loop requires the macOS main thread")?;
    let app = NSApplication::sharedApplication(mtm);
    let mut owned_window: Option<OwnedTestCocoaWindow> = None;
    let mut initial_test_info: Option<(u32, i32)> = None;

    if args.test_cocoa_window {
        let win = OwnedTestCocoaWindow::create_on_main_thread(
            mtm,
            "Waycompose Test Window",
            "org.waycompose.test-cocoa-window",
            MacRect::new(args.kwin_origin_x + 80.0, args.kwin_origin_y + 80.0, 480.0, 320.0),
            display,
        );
        initial_test_info = Some((win.cg_window_id(), win.host_pid()));
        owned_window = Some(win);
    }

    let mut sidecar_candidates = wc_macos_window_bridge::screencapture::resolve_sidecar_socket_candidates(
        Some(&args.session),
        Some(&args.bridge_socket),
    );
    if let Some(explicit_sidecar) = &args.sidecar_socket {
        sidecar_candidates.insert(0, explicit_sidecar.clone());
    }

    let mac_backend = HybridMacBackend::with_sidecar_candidates(
        display.primary_screen_height,
        owned_window,
        sidecar_candidates.clone(),
    );
    let ax_status = mac_backend.accessibility_status();
    eprintln!(
        "wc-macos-window-bridge: accessibility trusted={} ({})",
        ax_status.trusted, ax_status.detail
    );

    let mut capture_backend =
        MacOsScreenCaptureBackend::with_sidecar_candidates(sidecar_candidates);
    if let Some((wid, _)) = initial_test_info {
        capture_backend.register_in_process_test_window(wid);
    }

    let proxy = connect_kwin_proxy(&args)?;
    let mut ipc = KwinIpcServer::bind(&args.bridge_socket).map_err(|e| {
        format!(
            "failed to bind IPC socket {}: {e}",
            args.bridge_socket.display()
        )
    })?;
    eprintln!(
        "wc-macos-window-bridge: listening on {} (session={})",
        ipc.path().display(),
        args.session.display()
    );

    let mut bridge = WindowBridge::new(
        display,
        WindowReconciler::default(),
        proxy,
        mac_backend,
        capture_backend,
    );
    bridge.set_dictation_focus_socket(args.dictation_focus_socket.clone());
    bridge.set_desktop_target(infer_desktop_target(&args));

    if let Some((wid, pid)) = initial_test_info {
        bridge
            .register_window(
                wid,
                pid,
                "org.waycompose.test-cocoa-window",
                "Waycompose Test Window",
                Some("macos-org.waycompose.test-cocoa-window"),
                Rect::new(80, 80, 480, 320),
            )
            .map_err(|e| format!("failed to register test cocoa window: {e}"))?;
        eprintln!(
            "wc-macos-window-bridge: registered --test-cocoa-window cg_window_id={wid} pid={pid}"
        );
    }

    for &pid in &args.watch_pids {
        let _ = bridge.mac_backend_mut().watch_pid(pid);
    }
    for bundle in &args.drm_bundles {
        let _ = bridge.set_drm_hole_punch_bundle(bundle, true);
    }

    let watch_pids = args.watch_pids.clone();
    let watch_bundles = args.watch_bundles.clone();
    for bundle in &args.drm_bundles {
        let _ = bridge.set_drm_hole_punch_bundle(bundle, true);
    }

    let explicit_origin = args.kwin_origin_explicit;
    let explicit_scale = args.scale_explicit;
    let mut holes_client = build_holes_client(&args);
    bridge.set_holes_available(holes_client.has_live_socket());
    let mut dbus = DbusBridge::new(args.dbus_socket.clone());
    dbus.set_auto_register_session_services(true);

    // Run the bridge event loop on a worker thread while AppKit runs a true
    // blocking loop on the main thread (0 Hz idle wakeups).
    let finished = Arc::new(AtomicBool::new(false));
    let worker_finished = finished.clone();
    let handle = std::thread::spawn(move || {
        refresh_host_origin(
            &mut bridge,
            &mut holes_client,
            explicit_origin,
            explicit_scale,
            Instant::now(),
        );
        sync_holes_to_compositor(
            &mut bridge,
            &mut holes_client,
            explicit_origin,
            explicit_scale,
            true,
            Instant::now(),
        );
        while !STOP_FLAG.load(Ordering::Relaxed) {
            let now = Instant::now();
            let mut had_activity = false;
            let ipc_n = ipc
                .poll(|msg| {
                    // Refresh live host KDE/GNOME origin right before opening
                    // WebKit or applying geometry so windows appear inside the
                    // host desktop window immediately.
                    if matches!(
                        msg,
                        Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::OpenWebKit { .. })
                            | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::GeometryEvent { .. })
                            | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::WatchBundle { .. })
                            | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::SetDrmHolePunch { .. })
                    ) {
                        refresh_host_origin(
                            &mut bridge,
                            &mut holes_client,
                            explicit_origin,
                            explicit_scale,
                            now,
                        );
                    }
                    bridge.handle_ipc(msg, now)
                })
                .unwrap_or(0);
            if ipc_n > 0 {
                had_activity = true;
            }
            let dbus_n = dbus.poll_dispatch(now, |inc| match inc {
                DbusIncoming::BridgeEvent(ev) => {
                    if !matches!(
                        ev,
                        wc_macos_window_bridge::dbus_bridge::DbusBridgeEvent::ActiveWindowChanged { .. }
                    ) {
                        refresh_host_origin(
                            &mut bridge,
                            &mut holes_client,
                            explicit_origin,
                            explicit_scale,
                            now,
                        );
                    }
                    let _ = bridge.handle_dbus_event(ev, now);
                    None
                }
                DbusIncoming::ExtMethodCall(msg) => bridge.handle_dbus_ext_call(msg, now),
                DbusIncoming::MethodReturn { reply_serial, msg } => {
                    bridge.handle_dbus_method_return(reply_serial, msg);
                    None
                }
                DbusIncoming::Signal(msg) => {
                    bridge.handle_dbus_signal(msg);
                    None
                }
            });
            if let Some(unique) = dbus.unique_name() {
                bridge.set_dbus_unique_name(unique);
            }
            if dbus_n > 0 {
                had_activity = true;
            }
            let _ = bridge.drain_macos_events(&watch_pids, &watch_bundles, now);
            if bridge.take_host_origin_dirty() {
                refresh_host_origin(
                    &mut bridge,
                    &mut holes_client,
                    explicit_origin,
                    explicit_scale,
                    now,
                );
            }
            for app_id in bridge.drain_wm_activations() {
                dbus.send_activate_window(&app_id);
            }
            for (pid, bundle_id, app_name) in bridge.drain_pending_notify_asks() {
                if dbus.is_ready() {
                    let serial = dbus.next_serial();
                    let msg = bridge
                        .lifecycle_mut()
                        .create_ask_notification_call(serial, pid, &bundle_id, &app_name);
                    let _ = dbus.send_message(&msg);
                }
            }
            if let Err(e) = bridge.step(now) {
                eprintln!("wc-macos-window-bridge: step error: {e}");
                if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) {
                    STOP_FLAG.store(true, Ordering::SeqCst);
                    break;
                }
            }
            if bridge
                .proxy_mut()
                .is_some_and(WaylandProxyClient::take_output_metrics_changed)
            {
                refresh_host_origin(
                    &mut bridge,
                    &mut holes_client,
                    explicit_origin,
                    explicit_scale,
                    now,
                );
            }
            for (pid, bundle_id, app_name) in bridge.drain_pending_notify_asks() {
                if dbus.is_ready() {
                    let serial = dbus.next_serial();
                    let msg = bridge
                        .lifecycle_mut()
                        .create_ask_notification_call(serial, pid, &bundle_id, &app_name);
                    let _ = dbus.send_message(&msg);
                }
            }
            let force_holes = had_activity && bridge.tracked_window_count() > 0;
            sync_holes_to_compositor(
                &mut bridge,
                &mut holes_client,
                explicit_origin,
                explicit_scale,
                force_holes,
                now,
            );
            if let Err(e) = wait_for_bridge_events(
                &ipc,
                &dbus,
                bridge.wayland_raw_fd(),
                bridge.mac_event_fd(),
                bridge.capture_backend().event_fd(),
                bridge.time_until_manager_refresh(Instant::now()),
            ) {
                eprintln!("wc-macos-window-bridge: poll failed: {e}");
                break;
            }
        }
        holes_client.clear_holes();
        let _ = bridge.stop_all_captures();
        worker_finished.store(true, Ordering::Release);
        macos_app_stop::request_stop_on_main();
    });

    // Block indefinitely on `[NSDate distantFuture]` inside an autorelease
    // pool (0 Hz idle wakeups) without invoking `app.run()` /
    // `finishLaunching` App Nap side effects; `request_stop_on_main()` posts
    // a synthetic `ApplicationDefined` event to wake this loop immediately.
    // A shutdown signal can race synchronous WebKit creation. Keep serving
    // main-queue requests until the worker has finished its last dispatch.
    while !finished.load(Ordering::Acquire) {
        // SAFETY: the main thread owns the event loop and the pool bounds autoreleased events.
        objc2::rc::autoreleasepool(|_| unsafe {
            let date: *mut objc2::runtime::AnyObject =
                objc2::msg_send![objc2::class!(NSDate), distantFuture];
            let mode = objc2_foundation::NSString::from_str("kCFRunLoopDefaultMode");
            let ev: *mut objc2::runtime::AnyObject = objc2::msg_send![
                &*app,
                nextEventMatchingMask: u64::MAX,
                untilDate: date,
                inMode: &*mode,
                dequeue: true
            ];
            if !ev.is_null() {
                let _: () = objc2::msg_send![&*app, sendEvent: ev];
            }
        });
    }
    let _ = handle.join();
    Ok(())
}

#[cfg(not(target_os = "macos"))]
fn run_daemon(args: CliArgs) -> Result<(), String> {
    use wc_macos_window_bridge::macos_ax::MockMacWindowBackend;
    use wc_macos_window_bridge::screencapture::MockCaptureBackend;

    if args.test_cocoa_window {
        return Err("--test-cocoa-window requires macOS AppKit".into());
    }

    let display = DisplayGeometry::new(
        args.kwin_origin_x,
        args.kwin_origin_y,
        args.scale,
        args.screen_height.unwrap_or(900.0),
    );
    let proxy = connect_kwin_proxy(&args)?;
    let mut ipc = KwinIpcServer::bind(&args.bridge_socket).map_err(|e| {
        format!(
            "failed to bind IPC socket {}: {e}",
            args.bridge_socket.display()
        )
    })?;
    eprintln!(
        "wc-macos-window-bridge (mock host backend): listening on {} (session={})",
        ipc.path().display(),
        args.session.display()
    );

    let mut bridge = WindowBridge::new(
        display,
        WindowReconciler::default(),
        proxy,
        MockMacWindowBackend::new(),
        MockCaptureBackend::new(),
    );
    bridge.set_dictation_focus_socket(args.dictation_focus_socket.clone());
    bridge.set_desktop_target(infer_desktop_target(&args));

    for bundle in &args.drm_bundles {
        let _ = bridge.set_drm_hole_punch_bundle(bundle, true);
    }

    let explicit_origin = args.kwin_origin_explicit;
    let explicit_scale = args.scale_explicit;
    let mut holes_client = build_holes_client(&args);
    bridge.set_holes_available(holes_client.has_live_socket());
    let mut dbus = DbusBridge::new(args.dbus_socket.clone());
    dbus.set_auto_register_session_services(true);
    let _keep_arc = Arc::new(());
    refresh_host_origin(
        &mut bridge,
        &mut holes_client,
        explicit_origin,
        explicit_scale,
        Instant::now(),
    );
    while !STOP_FLAG.load(Ordering::Relaxed) {
        let now = Instant::now();
        let ipc_n = ipc
            .poll(|msg| {
                if matches!(
                    msg,
                    Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::OpenWebKit { .. })
                        | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::GeometryEvent { .. })
                        | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::WatchBundle { .. })
                        | Ok(wc_macos_window_bridge::kwin_ipc::IpcMessage::SetDrmHolePunch { .. })
                ) {
                    refresh_host_origin(
                        &mut bridge,
                        &mut holes_client,
                        explicit_origin,
                        explicit_scale,
                        now,
                    );
                }
                bridge.handle_ipc(msg, now)
            })
            .unwrap_or(0);
        let dbus_n = dbus.poll_dispatch(now, |inc| match inc {
            DbusIncoming::BridgeEvent(ev) => {
                if !matches!(
                    ev,
                    wc_macos_window_bridge::dbus_bridge::DbusBridgeEvent::ActiveWindowChanged { .. }
                ) {
                    refresh_host_origin(
                        &mut bridge,
                        &mut holes_client,
                        explicit_origin,
                        explicit_scale,
                        now,
                    );
                }
                let _ = bridge.handle_dbus_event(ev, now);
                None
            }
            DbusIncoming::ExtMethodCall(msg) => bridge.handle_dbus_ext_call(msg, now),
            DbusIncoming::MethodReturn { reply_serial, msg } => {
                bridge.handle_dbus_method_return(reply_serial, msg);
                None
            }
            DbusIncoming::Signal(msg) => {
                bridge.handle_dbus_signal(msg);
                None
            }
        });
        if let Some(unique) = dbus.unique_name() {
            bridge.set_dbus_unique_name(unique);
        }
        let _ = bridge.drain_macos_events(&args.watch_pids, &args.watch_bundles, now);
        if bridge.take_host_origin_dirty() {
            refresh_host_origin(
                &mut bridge,
                &mut holes_client,
                explicit_origin,
                explicit_scale,
                now,
            );
        }
        for app_id in bridge.drain_wm_activations() {
            dbus.send_activate_window(&app_id);
        }
        for (pid, bundle_id, app_name) in bridge.drain_pending_notify_asks() {
            if dbus.is_ready() {
                let serial = dbus.next_serial();
                let msg = bridge
                    .lifecycle_mut()
                    .create_ask_notification_call(serial, pid, &bundle_id, &app_name);
                let _ = dbus.send_message(&msg);
            }
        }
        if let Err(e) = bridge.step(now) {
            eprintln!("wc-macos-window-bridge: step error: {e}");
            if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) {
                break;
            }
        }
        if bridge
            .proxy_mut()
            .is_some_and(WaylandProxyClient::take_output_metrics_changed)
        {
            refresh_host_origin(
                &mut bridge,
                &mut holes_client,
                explicit_origin,
                explicit_scale,
                now,
            );
        }
        for (pid, bundle_id, app_name) in bridge.drain_pending_notify_asks() {
            if dbus.is_ready() {
                let serial = dbus.next_serial();
                let msg = bridge
                    .lifecycle_mut()
                    .create_ask_notification_call(serial, pid, &bundle_id, &app_name);
                let _ = dbus.send_message(&msg);
            }
        }
        let force_holes = (ipc_n > 0 || dbus_n > 0) && bridge.tracked_window_count() > 0;
        sync_holes_to_compositor(
            &mut bridge,
            &mut holes_client,
            explicit_origin,
            explicit_scale,
            force_holes,
            now,
        );
        if let Err(e) = wait_for_bridge_events(
            &ipc,
            &dbus,
            bridge.wayland_raw_fd(),
            bridge.mac_event_fd(),
            bridge.capture_backend().event_fd(),
            bridge.time_until_manager_refresh(Instant::now()),
        ) {
            eprintln!("wc-macos-window-bridge: poll failed: {e}");
            break;
        }
    }
    holes_client.clear_holes();
    let _ = bridge.stop_all_captures();
    Ok(())
}

pub fn run_main() {
    install_signal_handlers();

    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("wc-macos-window-bridge: {e}");
            print_usage();
            std::process::exit(2);
        }
    };

    if let Err(e) = run_daemon(args) {
        eprintln!("wc-macos-window-bridge: {e}");
        std::process::exit(1);
    }
}
}

#[cfg(unix)]
fn main() {
    unix_main::run_main();
}

#[cfg(all(test, unix))]
mod target_tests {
    use super::unix_main::infer_desktop_target_from;

    #[test]
    fn infers_cosmic_gnome_kwin_and_auto_targets() {
        assert_eq!(
            infer_desktop_target_from(
                "cosmic-window-bridge.sock",
                "/tmp/session/cosmic/runtime/cosmic-window-bridge.sock",
                "/tmp/session/cosmic/runtime/wayland-0",
                "",
            ),
            "cosmic"
        );
        assert_eq!(
            infer_desktop_target_from(
                "window-bridge.sock",
                "/tmp/session/cosmic/runtime/window-bridge.sock",
                "/tmp/session/wayland-0",
                "",
            ),
            "cosmic"
        );
        assert_eq!(
            infer_desktop_target_from(
                "window-bridge.sock",
                "/tmp/session/window-bridge.sock",
                "/tmp/session/wayland-0",
                "COSMIC",
            ),
            "cosmic"
        );
        assert_eq!(
            infer_desktop_target_from(
                "gnome-window-bridge.sock",
                "/tmp/session/gnome/runtime/gnome-window-bridge.sock",
                "/tmp/session/gnome/runtime/wayland-0",
                "",
            ),
            "gnome"
        );
        assert_eq!(
            infer_desktop_target_from(
                "kwin-window-bridge.sock",
                "/tmp/session/kwin-window-bridge.sock",
                "/tmp/session/kwin-0",
                "",
            ),
            "kwin"
        );
        assert_eq!(
            infer_desktop_target_from(
                "window-bridge.sock",
                "/tmp/session/window-bridge.sock",
                "/tmp/session/wayland-0",
                "",
            ),
            "auto"
        );
    }
}
