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
use std::os::fd::RawFd;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};

use wc_macos_window_bridge::bridge::WindowBridge;
use wc_macos_window_bridge::dbus_bridge::DbusBridge;
#[cfg(not(target_os = "macos"))]
use wc_macos_window_bridge::geometry::DisplayGeometry;
use wc_macos_window_bridge::geometry::WindowReconciler;
use wc_macos_window_bridge::kwin_ipc::KwinIpcServer;
use wc_macos_window_bridge::wayland_proxy::WaylandProxyClient;

struct CliArgs {
    session: PathBuf,
    kwin_socket: PathBuf,
    bridge_socket: PathBuf,
    dbus_socket: PathBuf,
    kwin_origin_x: f64,
    kwin_origin_y: f64,
    scale: f64,
    screen_height: Option<f64>,
    watch_bundles: Vec<String>,
    watch_pids: Vec<i32>,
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
           --kwin-origin <x,y>      KWin outer window origin in macOS Quartz points (default: 0,0)\n\
           --scale <f64>            KWin units per macOS point (default: 1.0)\n\
           --screen-height <f64>    Primary macOS display height in points\n\
           --watch-bundle <id>      Track windows of macOS bundle ID (repeatable)\n\
           --watch-pid <pid>        Track windows of macOS host PID (repeatable)\n\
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
    let mut kwin_origin_x = 0.0f64;
    let mut kwin_origin_y = 0.0f64;
    let mut scale = 1.0f64;
    let mut screen_height: Option<f64> = None;
    let mut watch_bundles = Vec::new();
    let mut watch_pids = Vec::new();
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
            "--kwin-origin" => {
                let v = it.next().ok_or("--kwin-origin requires x,y")?;
                let (xs, ys) = v
                    .split_once(',')
                    .ok_or("--kwin-origin must be formatted as x,y")?;
                kwin_origin_x = xs.parse().map_err(|_| "invalid kwin-origin x")?;
                kwin_origin_y = ys.parse().map_err(|_| "invalid kwin-origin y")?;
            }
            "--scale" => {
                let v = it.next().ok_or("--scale requires a number")?;
                scale = v.parse().map_err(|_| "invalid --scale value")?;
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

    Ok(CliArgs {
        session,
        kwin_socket,
        bridge_socket,
        dbus_socket,
        kwin_origin_x,
        kwin_origin_y,
        scale,
        screen_height,
        watch_bundles,
        watch_pids,
        test_cocoa_window,
        no_wayland,
    })
}

static STOP_FLAG: AtomicBool = AtomicBool::new(false);

fn wake_signal_pipe() {
    let fd = SIG_WAKE_WR.load(Ordering::Acquire);
    if fd >= 0 {
        let b: u8 = 1;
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
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } == 0 {
        for &fd in &fds {
            unsafe {
                let fl = libc::fcntl(fd, libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
                libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            }
        }
        SIG_WAKE_RD.store(fds[0], Ordering::Release);
        SIG_WAKE_WR.store(fds[1], Ordering::Release);
    }
    unsafe {
        libc::signal(libc::SIGINT, handle_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, handle_signal as *const () as libc::sighandler_t);
    }
}

/// Block event-driven on all IPC, D-Bus, Wayland, `AXObserver`/`NSWorkspace`,
/// and signal self-pipe FDs.
///
/// Uses 0 wakeups/sec (`timeout = -1`) whenever D-Bus is connected & ready and
/// screen recording is not active (0.0% idle CPU); wakes immediately on any
/// socket or native macOS `AXObserver`/`NSWorkspace` activity, or at 16ms
/// exclusively while screen recording is active.
fn wait_for_bridge_events(
    ipc: &KwinIpcServer,
    dbus: &DbusBridge,
    wayland_fd: Option<RawFd>,
    mac_event_fd: Option<RawFd>,
    recording_active: bool,
) {
    let mut raw_fds: Vec<RawFd> = Vec::with_capacity(10);
    ipc.collect_poll_fds(&mut raw_fds);
    let mut pfds: Vec<libc::pollfd> = raw_fds
        .into_iter()
        .map(|fd| libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        })
        .collect();
    if let Some(fd) = dbus.raw_fd() {
        let mut events = libc::POLLIN;
        if dbus.has_pending_tx() {
            events |= libc::POLLOUT;
        }
        pfds.push(libc::pollfd {
            fd,
            events,
            revents: 0,
        });
    }
    if let Some(fd) = wayland_fd {
        pfds.push(libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    if let Some(fd) = mac_event_fd {
        pfds.push(libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let sig_rd = SIG_WAKE_RD.load(Ordering::Acquire);
    if sig_rd >= 0 {
        pfds.push(libc::pollfd {
            fd: sig_rd,
            events: libc::POLLIN,
            revents: 0,
        });
    }
    let timeout_ms: libc::c_int = if recording_active {
        16
    } else if !dbus.is_connected() {
        dbus.time_until_retry(Instant::now())
            .map(|d| d.as_millis().clamp(1, 500) as libc::c_int)
            .unwrap_or(500)
    } else if !dbus.is_ready() {
        250
    } else {
        -1
    };
    if !pfds.is_empty() {
        unsafe {
            libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms);
        }
    } else if timeout_ms > 0 {
        std::thread::sleep(Duration::from_millis(timeout_ms as u64));
    }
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
        "wc-macos-window-bridge: connected to Wayland {} (single_pixel={}, viewporter={}, dmabuf={}, xdg_decoration={}, data_control={})",
        args.kwin_socket.display(),
        proxy.uses_single_pixel_no_render_plane(),
        proxy.globals().viewporter_id.is_some(),
        proxy.globals().dmabuf_id.is_some(),
        proxy.globals().xdg_decoration_manager_id.is_some(),
        proxy.has_clipboard_bridge(),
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

    let mut owned_window: Option<OwnedTestCocoaWindow> = None;
    let mut initial_test_info: Option<(u32, i32)> = None;

    if args.test_cocoa_window {
        let mtm = MainThreadMarker::new()
            .ok_or("--test-cocoa-window must be invoked on the macOS main thread")?;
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

    let mac_backend = HybridMacBackend::new(display.primary_screen_height, owned_window);
    let ax_status = mac_backend.accessibility_status();
    eprintln!(
        "wc-macos-window-bridge: accessibility trusted={} ({})",
        ax_status.trusted, ax_status.detail
    );

    let mut capture_backend = MacOsScreenCaptureBackend::new();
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

    let watch_pids = args.watch_pids.clone();
    let watch_bundles = args.watch_bundles.clone();
    let mut dbus = DbusBridge::new(args.dbus_socket.clone());

    if args.test_cocoa_window {
        // Run the bridge event loop on a worker thread while AppKit runs a true
        // blocking loop on the main thread (0 Hz idle wakeups).
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handle = std::thread::spawn(move || {
            while !STOP_FLAG.load(Ordering::Relaxed) && !stop_bg.load(Ordering::Relaxed) {
                let now = Instant::now();
                let _ = ipc.poll(|msg| bridge.handle_ipc(msg, now));
                dbus.poll(now, |ev| {
                    let _ = bridge.handle_dbus_event(ev, now);
                });
                let _ = bridge.drain_macos_events(&watch_pids, &watch_bundles, now);
                for app_id in bridge.drain_wm_activations() {
                    dbus.send_activate_window(&app_id);
                }
                if let Err(e) = bridge.step(now) {
                    eprintln!("wc-macos-window-bridge: step error: {e}");
                    if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) {
                        stop_bg.store(true, Ordering::SeqCst);
                        STOP_FLAG.store(true, Ordering::SeqCst);
                        break;
                    }
                }
                wait_for_bridge_events(
                    &ipc,
                    &dbus,
                    bridge.wayland_raw_fd(),
                    bridge.mac_event_fd(),
                    bridge.is_recording_active(),
                );
            }
            let _ = bridge.set_recording_active(false);
            macos_app_stop::request_stop_on_main();
        });

        let mtm = MainThreadMarker::new().unwrap();
        let app = NSApplication::sharedApplication(mtm);
        // Block indefinitely on `[NSDate distantFuture]` inside an autorelease
        // pool (0 Hz idle wakeups) without invoking `app.run()` /
        // `finishLaunching` App Nap side effects; `request_stop_on_main()` posts
        // a synthetic `ApplicationDefined` event to wake this loop immediately.
        while !STOP_FLAG.load(Ordering::Acquire) {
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
        stop.store(true, Ordering::SeqCst);
        wake_signal_pipe();
        let _ = handle.join();
        Ok(())
    } else {
        while !STOP_FLAG.load(Ordering::Relaxed) {
            let now = Instant::now();
            let _ = ipc.poll(|msg| bridge.handle_ipc(msg, now));
            dbus.poll(now, |ev| {
                let _ = bridge.handle_dbus_event(ev, now);
            });
            let _ = bridge.drain_macos_events(&watch_pids, &watch_bundles, now);
            for app_id in bridge.drain_wm_activations() {
                dbus.send_activate_window(&app_id);
            }
            if let Err(e) = bridge.step(now) {
                eprintln!("wc-macos-window-bridge: step error: {e}");
                if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) {
                    break;
                }
            }
            wait_for_bridge_events(
                &ipc,
                &dbus,
                bridge.wayland_raw_fd(),
                bridge.mac_event_fd(),
                bridge.is_recording_active(),
            );
        }
        let _ = bridge.set_recording_active(false);
        Ok(())
    }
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

    let mut dbus = DbusBridge::new(args.dbus_socket.clone());
    let _keep_arc = Arc::new(());
    while !STOP_FLAG.load(Ordering::Relaxed) {
        let now = Instant::now();
        let _ = ipc.poll(|msg| bridge.handle_ipc(msg, now));
        dbus.poll(now, |ev| {
            let _ = bridge.handle_dbus_event(ev, now);
        });
        let _ = bridge.drain_macos_events(&args.watch_pids, &args.watch_bundles, now);
        for app_id in bridge.drain_wm_activations() {
            dbus.send_activate_window(&app_id);
        }
        if let Err(e) = bridge.step(now) {
            eprintln!("wc-macos-window-bridge: step error: {e}");
            if matches!(e.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset) {
                break;
            }
        }
        wait_for_bridge_events(
            &ipc,
            &dbus,
            bridge.wayland_raw_fd(),
            bridge.mac_event_fd(),
            bridge.is_recording_active(),
        );
    }
    let _ = bridge.set_recording_active(false);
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
