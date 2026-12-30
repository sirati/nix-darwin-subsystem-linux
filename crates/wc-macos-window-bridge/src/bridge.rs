//! Core window bridge coordinator combining KWin/GNOME Wayland proxy surfaces,
//! JSON-lines IPC & D-Bus events, loop-free geometry reconciliation, zero-polling
//! `AXObserver`/`NSWorkspace` native macOS observation, Mode A `HoleGeometryUpdate`
//! emission, and on-demand zero-copy ScreenCaptureKit.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::os::fd::RawFd;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crate::app_lifecycle::{
    AppLifecycleManager, LastWindowDecision, NotificationResolution, PERMISSIONS_NOTIFY_SENTINEL,
    PRINT_FALLBACK_NOTIFY_SENTINEL, PROTECTED_SYSTEM_APP_ERR, SessionLogoutCleanup,
    SessionLogoutOutcome, decode_action_invoked_signal, decode_notification_closed_signal,
    is_macos_permission_or_settings_app, is_macos_tcc_or_auth_agent, is_protected_system_app,
    merge_session_infra_processes, normalize_restart_service_id, restartable_service_id,
};
use crate::appmenu::{
    MenuActionRequest, MenuDbusReply, MenuTreeCache, STATUS_NOTIFIER_MENU_PATH,
    dispatch_menu_dbus_call, encode_menu_nodes_json, parse_menubar_pid,
};
use crate::apps_manager::{
    AppsManagerUi, HelperRestartState, ManagerUiAction, SNI_OBJECT_PATH, SniAction, TrayMenuAction,
    build_tray_menu, dispatch_sni_dbus_call,
};
use crate::csd::{CSD_CORNER_RADIUS, CSD_HEADER_HEIGHT};
use crate::dbus_bridge::{
    DBUS_INTERFACE, DBUS_OBJECT_PATH, DbusBridgeEvent, DbusMessage, DbusReader, DbusWriter,
    call_systemd_start_transient_unit,
};
use crate::geometry::{
    DisplayGeometry, HoleGeometryUpdate, MacRect, ReconcileAction, Rect, RenderMode as ProxyMode,
    TrackedMacWindow, WindowReconciler, apply_crop_top_to_quartz, normalize_proxy_app_id,
    strip_crop_top_from_quartz,
};
use crate::kwin_ipc::{
    IpcMessage, JsonValue, format_err_reply, format_ok_reply, format_window_json, json_escape,
    parse_json,
};
use crate::macos_ax::{
    GlassBackdropParams, HostBackdropPixels, MacOsEvent, MacWindowBackend, MenuNode,
    TccPermissionState, TccPermissionsStatus, VirtualStageBounds, WindowSizeConstraints,
    current_wc_session_id, is_valid_tcc_permission, sanitize_session_id,
};
use crate::screencapture::{CaptureStatus, WindowCaptureBackend};
use crate::wayland_proxy::{ProxyEvent, ProxySizeConstraints, WaylandProxyClient};

/// Presentation policy is independent of the legacy proxy backing enum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderMode {
    HolePunchDirect,
    EmbeddedWebView,
    ZeroCopyScreenCapture,
}

impl RenderMode {
    /// Route a macOS bundle ID to its presentation mode.
    ///
    /// ZERO hole-punching by default: ALL macOS apps (including normal Safari)
    /// default to [`Self::ZeroCopyScreenCapture`]. Only explicitly opted-in DRM
    /// sessions (`drm_opt_in == true`) enter [`Self::HolePunchDirect`].
    pub fn route(bundle: &str, drm_opt_in: bool) -> Self {
        if bundle == "org.waycompose.EmbeddedWebView" || bundle == crate::macos_ax::WEBKIT_ID {
            Self::EmbeddedWebView
        } else if drm_opt_in {
            Self::HolePunchDirect
        } else {
            Self::ZeroCopyScreenCapture
        }
    }
}

/// Callback invoked whenever a proxied macOS window's hole-punching geometry,
/// occluders, or visibility changes — ready to forward straight to
/// `wc-compositor`'s `ToFace::SetHoles`.
pub type HoleUpdateCallback = Box<dyn FnMut(HoleGeometryUpdate) + Send>;

/// Bounded grace-period discovery entry for a newly launched or watched app
/// whose first window may appear 50-500ms after `watch_bundle` / `AppLaunched`.
#[derive(Debug, Clone)]
struct PendingWindowDiscovery {
    bundle_id: Option<String>,
    host_pid: Option<i32>,
    next_check: Instant,
    step_index: usize,
}

const DISCOVERY_GRACE_DELAYS_MS: &[u64] = &[75, 150, 250, 400, 600, 900, 1200, 1500, 2000, 3000];
const CAPTURE_RETRY_DELAYS_MS: &[u64] = &[150, 400, 1000, 2000, 4000];
const WAYLAND_RECONNECT_BASE_MS: u64 = 200;
const WAYLAND_RECONNECT_MAX_MS: u64 = 2000;
const GLASS_BACKDROP_MIN_INTERVAL_MS: u64 = 33;
const MAX_RESTAGE_ATTEMPTS: u8 = 3;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BackdropSource {
    shm_path: Option<String>,
    iosurface_id: u32,
    pw: i32,
    ph: i32,
    stride: i32,
}

#[derive(Debug, Clone, Default)]
struct WindowBackdropState {
    active: bool,
    last_stage_rect: Option<MacRect>,
    last_kwin_rect: Option<Rect>,
    last_pushed_at: Option<Instant>,
    explicit_source: Option<BackdropSource>,
    owned_shm_path: Option<PathBuf>,
}

/// Environment variable overriding the `wc-webkit-browser` binary path when no
/// sibling binary sits next to `std::env::current_exe()`.
pub const WC_WEBKIT_BROWSER_BIN_ENV: &str = "WC_WEBKIT_BROWSER_BIN";

/// Resolve the `wc-webkit-browser` binary path:
/// 1. Sibling `wc-webkit-browser` next to `current_exe` (when present on disk).
/// 2. Explicit `env_override` (`WC_WEBKIT_BROWSER_BIN`).
/// 3. Bare `"wc-webkit-browser"` (resolved via `PATH`).
pub fn resolve_webkit_browser_binary_with(
    current_exe: Option<&Path>,
    env_override: Option<&Path>,
) -> PathBuf {
    if let Some(exe) = current_exe
        && let Some(dir) = exe.parent()
    {
        let sibling = dir.join("wc-webkit-browser");
        if sibling.is_file() {
            return sibling;
        }
    }
    if let Some(override_path) = env_override
        && !override_path.as_os_str().is_empty()
    {
        return override_path.to_path_buf();
    }
    PathBuf::from("wc-webkit-browser")
}

/// Resolve the host `wc-webkit-browser` binary using the live process executable
/// path and `WC_WEBKIT_BROWSER_BIN`.
pub fn resolve_webkit_browser_binary() -> PathBuf {
    let exe = std::env::current_exe().ok();
    let env_bin = std::env::var_os(WC_WEBKIT_BROWSER_BIN_ENV)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_webkit_browser_binary_with(exe.as_deref(), env_bin.as_deref())
}

/// Returns `true` for invisible, tiny, or placeholder auxiliary AppKit/Safari
/// helper windows that MUST NOT be proxied into KWin/GNOME/COSMIC (for example
/// Safari's internal ~100x100 `"Window"` helper that otherwise spawns a stray
/// black `W...w` window inside KDE Plasma).
pub fn should_ignore_aux_window(info: &crate::macos_ax::NativeWindowInfo) -> bool {
    let w = info.quartz_rect.width;
    let h = info.quartz_rect.height;
    if !w.is_finite() || !h.is_finite() || w < 32.0 || h < 32.0 {
        return true;
    }
    let trimmed_title = info.title.trim();
    if info.bundle_id.eq_ignore_ascii_case("com.apple.Safari") && trimmed_title == "Window" {
        return true;
    }
    if (trimmed_title.is_empty() || trimmed_title == "Window") && w <= 200.0 && h <= 200.0 {
        return true;
    }
    false
}

/// Filter a parent environment down to clean host macOS GUI variables so spawned
/// native macOS helpers (`wc-webkit-browser`) never inherit Linux container vars
/// (`WAYLAND_DISPLAY`, `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`, `LD_*`, etc.).
pub fn build_clean_macos_gui_env<I, K, V>(vars: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (K, V)>,
    K: Into<String>,
    V: Into<String>,
{
    const ALLOWED: &[&str] = &[
        "HOME",
        "USER",
        "LOGNAME",
        "TMPDIR",
        "PATH",
        "SHELL",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "__CF_USER_TEXT_ENCODING",
        "Apple_PubSub_Socket_Render",
        "SSH_AUTH_SOCK",
        "WC_SESSION_ID",
    ];
    vars.into_iter()
        .map(|(k, v)| (k.into(), v.into()))
        .filter(|(k, v)| !v.is_empty() && ALLOWED.contains(&k.as_str()))
        .collect()
}

/// Orchestrates proxied macOS windows inside KWin 6 and GNOME 50.
pub struct WindowBridge<M: MacWindowBackend, C: WindowCaptureBackend> {
    display: DisplayGeometry,
    reconciler: WindowReconciler,
    windows: HashMap<u32, TrackedMacWindow>,
    window_constraints: HashMap<u32, WindowSizeConstraints>,
    app_id_index: HashMap<String, u32>,
    launched: HashSet<String>,
    watched_pids: HashSet<i32>,
    print_dialog_pids: HashSet<i32>,
    drm_hole_punch_bundles: HashSet<String>,
    drm_hole_punch_windows: HashSet<u32>,
    drm_hole_punch_pids: HashSet<i32>,
    capture_paused_errors: HashSet<u32>,
    pending_capture_retries: HashMap<u32, (usize, Instant)>,
    capturing: HashMap<u32, (i32, i32)>,
    holes_available: bool,
    recording_active: bool,
    overview_active: bool,
    proxy: Option<WaylandProxyClient>,
    wayland_socket_path: Option<PathBuf>,
    wayland_reconnect_at: Option<Instant>,
    wayland_reconnect_attempts: u32,
    cached_dbus_unique_name: Option<String>,
    mac_backend: M,
    capture_backend: C,
    hole_callback: Option<HoleUpdateCallback>,
    pending_hole_updates: Vec<HoleGeometryUpdate>,
    last_emitted_holes: HashMap<u32, HoleGeometryUpdate>,
    pending_wm_activations: Vec<String>,
    pending_initial_wm_activations: HashSet<u32>,
    host_compositor_pid: Option<i32>,
    host_origin_dirty: bool,
    menu_cache: MenuTreeCache,
    lifecycle: AppLifecycleManager,
    apps_manager: AppsManagerUi,
    tray_menu_items: Vec<MenuNode>,
    tray_menu_actions: HashMap<u32, TrayMenuAction>,
    tray_menu_rev: u32,
    pending_notify_asks: Vec<(i32, String, String)>,
    startup_permissions_notified: bool,
    dictation_focus_socket: Option<PathBuf>,
    last_host_focus: Option<bool>,
    session_id: Option<String>,
    logout_cleanup: SessionLogoutCleanup,
    session_logout_on_drop: bool,
    session_logout_ran: bool,
    macos_decorations_enabled: bool,
    desktop_target: String,
    sole_wm_mode: bool,
    virtual_stage: Option<VirtualStageBounds>,
    virtual_stage_probed: bool,
    staged_windows: HashMap<u32, MacRect>,
    pre_stage_origins: HashMap<u32, (f64, f64)>,
    restage_attempts: HashMap<u32, u8>,
    glass_backdrop_disabled: bool,
    glass_backdrops: HashMap<u32, WindowBackdropState>,
    desktop_backdrop: Option<BackdropSource>,
    last_focused_hosted_pid: Option<i32>,
    last_focused_hosted_wid: Option<u32>,
    last_pointer_activated_hosted: Option<(u32, i32, Instant)>,
    holes_focus_socket: Option<PathBuf>,
    last_sent_hosted_focus: Option<bool>,
    pending_helper_reconnect: Option<Instant>,
    helper_reconnect_earliest: Option<Instant>,
    last_reconnect_probe: Option<Instant>,
    user_initiated_restart: bool,
    pending_window_discoveries: Vec<PendingWindowDiscovery>,
    spawned_browsers: Vec<std::process::Child>,
    dbus_socket_path: Option<PathBuf>,
    #[cfg(test)]
    webkit_browser_bin_override: Option<PathBuf>,
    #[cfg(test)]
    native_apps_manager_bin_override: Option<PathBuf>,
    #[cfg(test)]
    restarted_services: Vec<String>,
    #[cfg(test)]
    extra_infra_apps: Vec<crate::macos_ax::RunningAppInfo>,
}

/// Grace window after a pointer click activates a hosted macOS window during
/// which a delayed `AppActivated(host_compositor_pid)` notification caused by
/// clicking inside the compositor's hole region is suppressed instead of
/// ping-ponging focus back and clearing hosted-focus state.
const HOSTED_FOCUS_PINGPONG_GRACE: Duration = Duration::from_millis(350);

fn is_macos_permission_or_settings_active_for<M: MacWindowBackend>(mac_backend: &M) -> bool {
    let frontmost_pid = mac_backend.frontmost_app_pid();
    if let Ok(running) = mac_backend.list_running_apps() {
        for app in &running {
            let is_front = app.active || frontmost_pid == Some(app.pid);
            if is_front && is_macos_permission_or_settings_app(&app.bundle_id, &app.name) {
                return true;
            }
            if app.window_count > 0 && is_macos_tcc_or_auth_agent(&app.bundle_id, &app.name) {
                return true;
            }
        }
    }
    #[cfg(all(target_os = "macos", not(test)))]
    {
        if macos_has_visible_permission_or_settings_window() {
            return true;
        }
    }
    false
}

fn resolve_holes_focus_socket_path(
    explicit: &Option<PathBuf>,
    wayland_socket_path: &Option<PathBuf>,
) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return p.exists().then(|| p.clone());
    }
    if let Some(raw) = std::env::var_os("WC_HOLES_SOCKET") {
        let p = PathBuf::from(raw);
        if p.exists() {
            return Some(p);
        }
    }
    if let Some(wl) = wayland_socket_path {
        let mut os = wl.as_os_str().to_os_string();
        os.push(".holes");
        let direct = PathBuf::from(os);
        if direct.exists() {
            return Some(direct);
        }
        if let Some(parent) = wl.parent() {
            let sibling = parent.join("wayland-0.holes");
            if sibling.exists() {
                return Some(sibling);
            }
            if let Some(grand) = parent.parent() {
                let outer = grand.join("wayland-0.holes");
                if outer.exists() {
                    return Some(outer);
                }
            }
        }
    }
    if let Some(xdg) = std::env::var_os("XDG_RUNTIME_DIR") {
        let candidate = PathBuf::from(xdg).join("wayland-0.holes");
        if candidate.exists() {
            return Some(candidate);
        }
    }
    None
}

fn send_compositor_hosted_focus(
    explicit_socket: &Option<PathBuf>,
    wayland_socket_path: &Option<PathBuf>,
    last_sent: &mut Option<bool>,
    active: bool,
) {
    if *last_sent == Some(active) {
        return;
    }
    *last_sent = Some(active);
    let Some(path) = resolve_holes_focus_socket_path(explicit_socket, wayland_socket_path) else {
        return;
    };
    let Ok(mut stream) = std::os::unix::net::UnixStream::connect(&path) else {
        return;
    };
    let timeout = Some(Duration::from_millis(100));
    let _ = stream.set_read_timeout(timeout);
    let _ = stream.set_write_timeout(timeout);
    let payload = format!("{{\"cmd\":\"set_hosted_focus\",\"active\":{active}}}\n");
    if std::io::Write::write_all(&mut stream, payload.as_bytes()).is_ok() {
        let _ = std::io::Write::flush(&mut stream);
        let mut reply = String::new();
        let mut reader = std::io::BufReader::new(stream);
        let _ = std::io::BufRead::read_line(&mut reader, &mut reply);
    }
}

#[allow(clippy::too_many_arguments)]
fn activate_and_raise_for_pointer_inner<M: MacWindowBackend>(
    mac_backend: &mut M,
    desktop_target: &str,
    last_focused_pid: &mut Option<i32>,
    last_focused_wid: &mut Option<u32>,
    last_pointer_activated: &mut Option<(u32, i32, Instant)>,
    holes_focus_socket: &Option<PathBuf>,
    wayland_socket_path: &Option<PathBuf>,
    last_sent_hosted_focus: &mut Option<bool>,
    cg_window_id: u32,
    host_pid: i32,
    now: Instant,
) -> bool {
    if host_pid <= 0 || is_macos_permission_or_settings_active_for(mac_backend) {
        return false;
    }
    let already_frontmost = mac_backend
        .frontmost_app_pid()
        .is_none_or(|front| front == host_pid);
    *last_pointer_activated = Some((cg_window_id, host_pid, now));
    if *last_focused_pid == Some(host_pid)
        && *last_focused_wid == Some(cg_window_id)
        && already_frontmost
    {
        send_compositor_hosted_focus(
            holes_focus_socket,
            wayland_socket_path,
            last_sent_hosted_focus,
            true,
        );
        return false;
    }
    if *last_focused_pid != Some(host_pid) || !already_frontmost {
        let _ = mac_backend.activate_app(host_pid);
        mac_backend.set_focus_sync_hosted_pid(host_pid, desktop_target);
    }
    let _ = mac_backend.raise_and_focus(cg_window_id, host_pid);
    *last_focused_pid = Some(host_pid);
    *last_focused_wid = Some(cg_window_id);
    send_compositor_hosted_focus(
        holes_focus_socket,
        wayland_socket_path,
        last_sent_hosted_focus,
        true,
    );
    true
}

fn env_flag_enabled(key: &str) -> bool {
    std::env::var(key).ok().is_some_and(|raw| {
        matches!(
            raw.trim().to_ascii_lowercase().as_str(),
            "1" | "true" | "yes" | "on"
        )
    })
}

/// Resolve a decoration toggle mode (`"on"`, `"off"`, `"toggle"`, or boolean
/// aliases) against the current state.
pub fn parse_decoration_toggle_mode(mode: &str, current: bool) -> Result<bool, String> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "on" | "true" | "1" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "0" | "disable" | "disabled" => Ok(false),
        "toggle" | "" => Ok(!current),
        _ => Err(format!(
            "invalid decoration mode {mode:?}; expected \"on\", \"off\", or \"toggle\""
        )),
    }
}

impl<M: MacWindowBackend, C: WindowCaptureBackend> WindowBridge<M, C> {
    pub fn new(
        display: DisplayGeometry,
        reconciler: WindowReconciler,
        mut proxy: Option<WaylandProxyClient>,
        mac_backend: M,
        capture_backend: C,
    ) -> Self {
        let sole_wm_mode = env_flag_enabled("WC_MAC_SOLE_WM");
        if let Some(p) = proxy.as_mut() {
            p.set_sole_wm_mode(sole_wm_mode);
        }
        let macos_decorations_enabled = proxy.as_ref().map_or_else(
            crate::wayland_proxy::default_decorations_enabled_from_env,
            WaylandProxyClient::decorations_enabled,
        );
        let wayland_socket_path = proxy
            .as_ref()
            .and_then(|p| p.socket_path().map(Path::to_path_buf));
        let mut apps_manager = AppsManagerUi::new();
        apps_manager.set_macos_decorations_enabled(macos_decorations_enabled);
        Self {
            display,
            reconciler,
            windows: HashMap::new(),
            window_constraints: HashMap::new(),
            app_id_index: HashMap::new(),
            launched: Default::default(),
            watched_pids: Default::default(),
            print_dialog_pids: Default::default(),
            drm_hole_punch_bundles: Default::default(),
            drm_hole_punch_windows: Default::default(),
            drm_hole_punch_pids: Default::default(),
            capture_paused_errors: Default::default(),
            pending_capture_retries: HashMap::new(),
            capturing: Default::default(),
            holes_available: true,
            recording_active: false,
            overview_active: false,
            proxy,
            wayland_socket_path,
            wayland_reconnect_at: None,
            wayland_reconnect_attempts: 0,
            cached_dbus_unique_name: None,
            mac_backend,
            capture_backend,
            hole_callback: None,
            pending_hole_updates: Vec::new(),
            last_emitted_holes: HashMap::new(),
            pending_wm_activations: Vec::new(),
            pending_initial_wm_activations: HashSet::new(),
            host_compositor_pid: None,
            host_origin_dirty: false,
            menu_cache: MenuTreeCache::default(),
            lifecycle: AppLifecycleManager::load_default(),
            apps_manager,
            tray_menu_items: Vec::new(),
            tray_menu_actions: HashMap::new(),
            tray_menu_rev: 1,
            pending_notify_asks: Vec::new(),
            startup_permissions_notified: false,
            dictation_focus_socket: None,
            last_host_focus: None,
            session_id: current_wc_session_id(),
            logout_cleanup: SessionLogoutCleanup::default(),
            session_logout_on_drop: env_flag_enabled("WC_SESSION_LOGOUT_CLEANUP"),
            session_logout_ran: false,
            macos_decorations_enabled,
            desktop_target: "auto".to_string(),
            sole_wm_mode,
            virtual_stage: None,
            virtual_stage_probed: false,
            staged_windows: HashMap::new(),
            pre_stage_origins: HashMap::new(),
            restage_attempts: HashMap::new(),
            glass_backdrop_disabled: env_flag_enabled("WC_DISABLE_GLASS_BACKDROP"),
            glass_backdrops: HashMap::new(),
            desktop_backdrop: None,
            last_focused_hosted_pid: None,
            last_focused_hosted_wid: None,
            last_pointer_activated_hosted: None,
            holes_focus_socket: None,
            last_sent_hosted_focus: None,
            pending_helper_reconnect: None,
            helper_reconnect_earliest: None,
            last_reconnect_probe: None,
            user_initiated_restart: false,
            pending_window_discoveries: Vec::new(),
            spawned_browsers: Vec::new(),
            dbus_socket_path: None,
            #[cfg(test)]
            webkit_browser_bin_override: None,
            #[cfg(test)]
            native_apps_manager_bin_override: None,
            #[cfg(test)]
            restarted_services: Vec::new(),
            #[cfg(test)]
            extra_infra_apps: Vec::new(),
        }
    }

    /// Set the active desktop compositor target (`"kwin"`, `"gnome"`, or `"auto"`)
    /// used when handing macOS app activation back to the Waycompose face.
    pub fn set_desktop_target(&mut self, target: impl Into<String>) {
        let t = target.into();
        let trimmed = t.trim();
        self.desktop_target = if trimmed.is_empty() {
            "auto".to_string()
        } else {
            trimmed.to_string()
        };
    }

    pub fn desktop_target(&self) -> &str {
        &self.desktop_target
    }

    /// Record whether a compositor `.holes` Unix socket is reachable.
    ///
    /// When `false`, windows that would otherwise use DRM hole-punching or an
    /// embedded hole-punched `WKWebView` automatically render via
    /// [`RenderMode::ZeroCopyScreenCapture`] so they remain visible inside the
    /// Wayland desktop instead of showing an opaque black placeholder.
    pub fn set_holes_available(&mut self, available: bool) {
        if self.holes_available == available {
            return;
        }
        self.holes_available = available;
        let _ = self.reapply_presentation_for_all();
    }

    pub fn holes_available(&self) -> bool {
        self.holes_available
    }

    fn is_launched_bundle(&self, bundle_id: &str) -> bool {
        !bundle_id.is_empty()
            && self
                .launched
                .iter()
                .any(|b| b.eq_ignore_ascii_case(bundle_id))
    }

    /// Override or inspect the active Wayland compositor socket path used for
    /// Wayland reconnect resilience and host-side `wc-webkit-browser` spawning.
    pub fn set_wayland_socket_path(&mut self, path: Option<PathBuf>) {
        self.wayland_socket_path = path;
    }

    /// Record the active session D-Bus socket path so the bridge can launch
    /// native Linux guest apps (such as `/usr/bin/waycompose-macos-apps-manager`)
    /// inside the desktop session via `org.freedesktop.systemd1`.
    pub fn set_dbus_socket_path(&mut self, path: Option<PathBuf>) {
        self.dbus_socket_path = path;
    }

    pub fn wayland_socket_path(&self) -> Option<&Path> {
        self.wayland_socket_path.as_deref()
    }

    pub fn is_wayland_reconnecting(&self) -> bool {
        self.proxy.is_none() && self.wayland_reconnect_at.is_some()
    }

    pub fn window_size_constraints(&self, cg_window_id: u32) -> WindowSizeConstraints {
        self.window_constraints
            .get(&cg_window_id)
            .copied()
            .unwrap_or_default()
    }

    fn logical_constraints(&self, c: WindowSizeConstraints) -> ProxySizeConstraints {
        let s = if self.display.scale.is_finite() && self.display.scale > 0.0 {
            self.display.scale
        } else {
            1.0
        };
        let scale_pair = |pair: Option<(f64, f64)>| {
            pair.and_then(|(w, h)| {
                let lw = if w > 0.0 { (w * s).round().max(1.0) as i32 } else { 0 };
                let lh = if h > 0.0 { (h * s).round().max(1.0) as i32 } else { 0 };
                (lw > 0 || lh > 0).then_some((lw, lh))
            })
        };
        ProxySizeConstraints {
            resizable: c.resizable,
            min_size: scale_pair(c.min_size),
            max_size: scale_pair(c.max_size),
        }
    }

    /// True when Full Shell Mode (`WC_MAC_SOLE_WM=1`) is enabled.
    pub fn sole_wm_mode(&self) -> bool {
        self.sole_wm_mode
    }

    /// Enable or disable Full Shell Mode at runtime, synchronizing the gate
    /// with the Wayland proxy client so hidden macOS cursor mirroring is ONLY
    /// ever active when `sole_wm_mode == true`.
    pub fn set_sole_wm_mode(&mut self, enabled: bool) -> bool {
        self.sole_wm_mode = enabled;
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_sole_wm_mode(enabled);
        }
        enabled
    }

    /// Mirror the hidden macOS cursor to the clamped virtual-stage coordinates
    /// for surface-local `(sx, sy)` over a hosted staged window.
    ///
    /// STRICTLY gated: returns `None` and NEVER invokes cursor warping in
    /// windowed mode (`sole_wm_mode == false`), when no virtual stage is active,
    /// when a macOS TCC/System Settings prompt is active, or when `cg_window_id`
    /// is not staged on the virtual display.
    pub fn warp_cursor_if_sole_wm(
        &self,
        cg_window_id: u32,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        if !self.sole_wm_mode || self.is_macos_permission_or_settings_active() {
            return None;
        }
        let stage = self.virtual_stage?;
        let &staged_rect = self.staged_windows.get(&cg_window_id)?;
        let win = self.windows.get(&cg_window_id)?;
        let target = crate::wayland_proxy::input_map::InputTarget {
            host_pid: win.host_pid,
            quartz_rect: staged_rect,
            csd_inset_y: self.csd_header_height_for(cg_window_id),
            scale: self.display.scale,
        };
        let surface_size = self
            .proxy
            .as_ref()
            .filter(|p| p.render_mode(cg_window_id) == Some(ProxyMode::ZeroCopyScreenRecord))
            .and_then(|p| p.surface_logical_size(cg_window_id));
        let (wx, wy) = crate::wayland_proxy::input_map::compute_staged_cursor_point_for_surface(
            Some(stage),
            target,
            surface_size,
            sx,
            sy,
        )?;
        self.mac_backend
            .warp_cursor_if_sole_wm(self.sole_wm_mode, wx, wy);
        Some((wx, wy))
    }

    /// Mirror the macOS cursor onto the hidden virtual stage when `cg_window_id`
    /// is staged on the virtual display AND actively focused (or in Full Shell Mode),
    /// clamping strictly inside the virtual stage bounds so the cursor NEVER jumps
    /// onto the user's real monitor.
    ///
    /// Returns `None` with zero warp when unstaged, unfocused (in windowed mode),
    /// or when a macOS TCC/auth/System Settings prompt is active.
    pub fn warp_cursor_if_staged(
        &self,
        cg_window_id: u32,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        if self.is_macos_permission_or_settings_active() {
            return None;
        }
        let stage = self.virtual_stage?;
        let &staged_rect = self.staged_windows.get(&cg_window_id)?;
        let win = self.windows.get(&cg_window_id)?;
        let actively_focused = self.last_focused_hosted_wid == Some(cg_window_id)
            && win.active
            && !win.minimized;
        if !self.sole_wm_mode && !actively_focused {
            return None;
        }
        let target = crate::wayland_proxy::input_map::InputTarget {
            host_pid: win.host_pid,
            quartz_rect: staged_rect,
            csd_inset_y: self.csd_header_height_for(cg_window_id),
            scale: self.display.scale,
        };
        let surface_size = self
            .proxy
            .as_ref()
            .filter(|p| p.render_mode(cg_window_id) == Some(ProxyMode::ZeroCopyScreenRecord))
            .and_then(|p| p.surface_logical_size(cg_window_id));
        let (wx, wy) = crate::wayland_proxy::input_map::compute_staged_cursor_point_for_surface(
            Some(stage),
            target,
            surface_size,
            sx,
            sy,
        )?;
        self.mac_backend.warp_cursor_if_staged(true, wx, wy);
        Some((wx, wy))
    }

    /// Override the `<wayland>.holes` Unix socket path used for `set_hosted_focus`
    /// notifications to `wc-compositor` (falls back to auto-discovery from
    /// `WC_HOLES_SOCKET`, `wayland_socket_path`, and `XDG_RUNTIME_DIR`).
    pub fn set_holes_focus_socket(&mut self, path: Option<PathBuf>) {
        self.holes_focus_socket = path;
        self.last_sent_hosted_focus = None;
    }

    /// Whether a hosted native macOS window is currently reported as focused to
    /// `wc-compositor`.
    pub fn hosted_focus_active(&self) -> bool {
        self.last_sent_hosted_focus.unwrap_or(false)
    }

    pub fn virtual_stage(&self) -> Option<VirtualStageBounds> {
        self.virtual_stage
    }

    pub fn is_window_staged(&self, cg_window_id: u32) -> bool {
        self.staged_windows.contains_key(&cg_window_id)
    }

    pub fn is_glass_backdrop_disabled(&self) -> bool {
        self.glass_backdrop_disabled || env_flag_enabled("WC_DISABLE_GLASS_BACKDROP")
    }

    /// Enable or disable the macOS Liquid Glass backdrop pipeline at runtime
    /// (mirrors `WC_DISABLE_GLASS_BACKDROP=1`).
    pub fn set_glass_backdrop_disabled(&mut self, disabled: bool) {
        self.glass_backdrop_disabled = disabled;
        if disabled {
            let ids: Vec<u32> = self.glass_backdrops.keys().copied().collect();
            for id in ids {
                self.clear_glass_backdrop_for(id);
            }
        }
    }

    pub fn has_active_glass_backdrop(&self, cg_window_id: u32) -> bool {
        self.glass_backdrops
            .get(&cg_window_id)
            .is_some_and(|s| s.active)
    }

    fn write_backdrop_shm_file(
        existing: Option<&Path>,
        cg_window_id: u32,
        bgra: &[u8],
    ) -> io::Result<PathBuf> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = match existing {
            Some(p) => p.to_path_buf(),
            None => std::env::temp_dir().join(format!(
                "wc-glass-backdrop-{}-{cg_window_id}.bgra",
                std::process::id()
            )),
        };
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)?;
        file.write_all(bgra)?;
        file.flush()?;
        Ok(path)
    }

    fn crop_desktop_backdrop_region(
        src: &BackdropSource,
        kwin_rect: Rect,
        scale: f64,
    ) -> Option<HostBackdropPixels> {
        use std::io::Read as _;
        use std::os::unix::fs::MetadataExt;
        const MAX_BACKDROP_SRC_BYTES: usize = 128 * 1024 * 1024;
        let path = src.shm_path.as_deref()?;
        let min_stride = src.pw.checked_mul(4)?;
        if src.pw <= 0 || src.ph <= 0 || src.stride < min_stride {
            return None;
        }
        let file = std::fs::File::open(path).ok()?;
        let meta = file.metadata().ok()?;
        // SAFETY: `geteuid()` is always safe and side-effect free.
        let self_uid = unsafe { libc::geteuid() };
        if !meta.is_file() || meta.uid() != self_uid {
            return None;
        }
        let needed = (src.stride as usize).checked_mul(src.ph as usize)?;
        if needed > MAX_BACKDROP_SRC_BYTES || meta.len() < needed as u64 {
            return None;
        }
        let mut full = vec![0u8; needed];
        let mut reader = file;
        reader.read_exact(&mut full).ok()?;

        let s = if scale.is_finite() && scale > 0.0 {
            scale
        } else {
            1.0
        };
        let x0 = ((f64::from(kwin_rect.x) * s).round() as i32).clamp(0, src.pw - 1);
        let y0 = ((f64::from(kwin_rect.y) * s).round() as i32).clamp(0, src.ph - 1);
        let rw = ((f64::from(kwin_rect.width.max(1)) * s).round() as i32).max(1);
        let rh = ((f64::from(kwin_rect.height.max(1)) * s).round() as i32).max(1);
        let x1 = x0.saturating_add(rw).clamp(x0 + 1, src.pw);
        let y1 = y0.saturating_add(rh).clamp(y0 + 1, src.ph);
        let crop_w = (x1 - x0) as usize;
        let crop_h = (y1 - y0) as usize;
        // Downsample large crops cleanly (<=192px) so Liquid Glass blur upload is tiny & fast.
        let max_dim = 192usize;
        let scale_down = (max_dim as f64 / (crop_w.max(crop_h) as f64)).min(1.0);
        let dst_w = ((crop_w as f64 * scale_down).round() as usize).clamp(1, max_dim);
        let dst_h = ((crop_h as f64 * scale_down).round() as usize).clamp(1, max_dim);
        let dst_stride = dst_w.saturating_mul(4);
        let mut out = vec![0u8; dst_stride.saturating_mul(dst_h)];
        let src_stride = src.stride as usize;
        for dy in 0..dst_h {
            let sy = (y0 as usize) + (dy * crop_h) / dst_h;
            let src_row = sy * src_stride;
            let dst_row = dy * dst_stride;
            for dx in 0..dst_w {
                let sx = (x0 as usize) + (dx * crop_w) / dst_w;
                let soff = src_row + sx * 4;
                let doff = dst_row + dx * 4;
                if soff + 4 <= full.len() && doff + 4 <= out.len() {
                    out[doff..doff + 4].copy_from_slice(&full[soff..soff + 4]);
                }
            }
        }
        Some(HostBackdropPixels {
            pw: dst_w as i32,
            ph: dst_h as i32,
            stride: dst_stride as i32,
            bgra: out,
        })
    }

    fn clear_glass_backdrop_for(&mut self, cg_window_id: u32) {
        let should_notify = self
            .glass_backdrops
            .get(&cg_window_id)
            .is_some_and(|s| s.active);
        if let Some(state) = self.glass_backdrops.remove(&cg_window_id)
            && let Some(path) = state.owned_shm_path
        {
            let _ = std::fs::remove_file(path);
        }
        if should_notify {
            self.mac_backend.clear_glass_backdrop(cg_window_id);
        }
    }

    fn refresh_glass_backdrop(&mut self, id: u32, now: Instant, force: bool) {
        if self.is_glass_backdrop_disabled() || self.virtual_stage.is_none() {
            self.clear_glass_backdrop_for(id);
            return;
        }
        if self.render_mode(id) != Some(RenderMode::ZeroCopyScreenCapture) {
            self.clear_glass_backdrop_for(id);
            return;
        }
        let Some(&stage_rect) = self.staged_windows.get(&id) else {
            self.clear_glass_backdrop_for(id);
            return;
        };
        let Some((kwin_rect, minimized, workspace_visible)) = self
            .windows
            .get(&id)
            .map(|w| (w.kwin_rect, w.minimized, w.workspace_visible))
        else {
            self.clear_glass_backdrop_for(id);
            return;
        };
        if minimized || !workspace_visible {
            self.clear_glass_backdrop_for(id);
            return;
        }

        // Event-driven rate limiting: only push when staged geometry or Linux
        // desktop position changed (or explicit backdrop damage arrived).
        if !force
            && let Some(st) = self.glass_backdrops.get(&id)
        {
            let same_stage = st.last_stage_rect.is_some_and(|r| {
                r.approx_eq(
                    &stage_rect,
                    self.reconciler.config.position_epsilon_pts,
                    self.reconciler.config.size_epsilon_pts,
                )
            });
            let same_kwin = st.last_kwin_rect == Some(kwin_rect);
            if st.active && same_stage && same_kwin {
                return;
            }
            if st.active
                && st.last_pushed_at.is_some_and(|prev| {
                    now.saturating_duration_since(prev)
                        < Duration::from_millis(GLASS_BACKDROP_MIN_INTERVAL_MS)
                })
                && same_stage
            {
                return;
            }
        }

        let explicit_source = self
            .glass_backdrops
            .get(&id)
            .and_then(|s| s.explicit_source.clone());
        let existing_owned = self
            .glass_backdrops
            .get(&id)
            .and_then(|s| s.owned_shm_path.clone());
        let already_capturing = self.capturing.contains_key(&id);

        let (shm_path, iosurface_id, pw, ph, stride, owned_shm_path) =
            if let Some(src) = explicit_source {
                (
                    src.shm_path.unwrap_or_default(),
                    src.iosurface_id,
                    src.pw,
                    src.ph,
                    src.stride,
                    existing_owned,
                )
            } else if let Some(ref desk) = self.desktop_backdrop
                && let Some(cropped) =
                    Self::crop_desktop_backdrop_region(desk, kwin_rect, self.display.scale)
            {
                match Self::write_backdrop_shm_file(existing_owned.as_deref(), id, &cropped.bgra) {
                    Ok(path) => (
                        path.to_string_lossy().into_owned(),
                        0,
                        cropped.pw,
                        cropped.ph,
                        cropped.stride,
                        Some(path),
                    ),
                    Err(_) => (String::new(), 0, 0, 0, 0, existing_owned),
                }
            } else {
                let host_quartz = self.display.kwin_to_quartz(kwin_rect);
                if let Some(captured) = self.mac_backend.capture_host_backdrop_region(
                    &self.desktop_target,
                    host_quartz,
                    already_capturing,
                ) {
                    match Self::write_backdrop_shm_file(
                        existing_owned.as_deref(),
                        id,
                        &captured.bgra,
                    ) {
                        Ok(path) => (
                            path.to_string_lossy().into_owned(),
                            0,
                            captured.pw,
                            captured.ph,
                            captured.stride,
                            Some(path),
                        ),
                        Err(_) => (String::new(), 0, 0, 0, 0, existing_owned),
                    }
                } else {
                    (String::new(), 0, 0, 0, 0, existing_owned)
                }
            };

        let params = GlassBackdropParams {
            cg_window_id: id,
            quartz_rect: stage_rect,
            shm_path,
            iosurface_id,
            pw,
            ph,
            stride,
            visible: true,
        };
        let _ = self.mac_backend.update_glass_backdrop(&params);
        let entry = self.glass_backdrops.entry(id).or_default();
        entry.active = true;
        entry.last_stage_rect = Some(stage_rect);
        entry.last_kwin_rect = Some(kwin_rect);
        entry.last_pushed_at = Some(now);
        entry.owned_shm_path = owned_shm_path;
    }

    fn ensure_virtual_stage_cached(&mut self) -> Option<VirtualStageBounds> {
        if env_flag_enabled("WC_DISABLE_VIRTUAL_DISPLAY") {
            return None;
        }
        if let Some(stage) = self.virtual_stage {
            return Some(stage);
        }
        if !self.virtual_stage_probed {
            self.virtual_stage_probed = true;
            self.virtual_stage = self.mac_backend.ensure_virtual_stage();
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.set_virtual_stage(self.virtual_stage);
            }
        }
        self.virtual_stage
    }

    fn compute_stage_rect(
        &self,
        stage: VirtualStageBounds,
        cg_window_id: u32,
        logical_w: i32,
        logical_h: i32,
    ) -> MacRect {
        let s = if self.display.scale.is_finite() && self.display.scale > 0.0 {
            self.display.scale
        } else {
            1.0
        };
        let max_w = stage.w.max(1.0);
        let max_h = stage.h.max(1.0);
        let (w, h) = if !self.window_size_constraints(cg_window_id).resizable
            && let Some(win) = self.windows.get(&cg_window_id)
            && win.macos_rect.width >= 1.0
            && win.macos_rect.height >= 1.0
        {
            (
                win.macos_rect.width.clamp(1.0, max_w),
                win.macos_rect.height.clamp(1.0, max_h),
            )
        } else {
            let csd_h = self.csd_header_height_for(cg_window_id);
            let content_h = (logical_h - csd_h).max(1);
            (
                ((logical_w.max(1) as f64) / s).clamp(1.0, max_w),
                ((content_h as f64) / s).clamp(1.0, max_h),
            )
        };
        let slot = f64::from(cg_window_id % 8);
        let dx = (slot * 24.0).min((max_w - w).max(0.0));
        let dy = (slot * 24.0).min((max_h - h).max(0.0));
        MacRect::new(stage.x + dx, stage.y + dy, w, h)
    }

    fn window_eligible_for_focus_sync(&self, cg_window_id: u32) -> bool {
        let Some(win) = self.windows.get(&cg_window_id) else {
            return false;
        };
        if win.host_pid <= 0 || self.mac_backend.is_in_process_window(cg_window_id) {
            return false;
        }
        let is_drm = self.render_mode(cg_window_id) == Some(RenderMode::HolePunchDirect);
        let is_staged = self.staged_windows.contains_key(&cg_window_id);
        is_drm || is_staged || self.sole_wm_mode
    }

    /// True when a macOS TCC permission dialog, Security/LocalAuthentication
    /// prompt, or System Settings window is currently active or visible on
    /// screen so the bridge MUST NOT steal macOS focus back to a hosted app.
    pub fn is_macos_permission_or_settings_active(&self) -> bool {
        is_macos_permission_or_settings_active_for(&self.mac_backend)
    }

    fn notify_compositor_hosted_focus(&mut self, active: bool) {
        send_compositor_hosted_focus(
            &self.holes_focus_socket,
            &self.wayland_socket_path,
            &mut self.last_sent_hosted_focus,
            active,
        );
    }

    /// Synchronously activate & raise a hosted macOS window BEFORE dispatching
    /// `mouseDown` (`CGEventPostToPid`), skipping whenever a macOS TCC/auth or
    /// System Settings prompt is active.
    pub fn activate_and_raise_for_pointer(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        now: Instant,
    ) -> bool {
        let eligible = self.window_eligible_for_focus_sync(cg_window_id);
        let not_minimized = self
            .windows
            .get(&cg_window_id)
            .is_some_and(|w| !w.minimized);
        if host_pid <= 0 || !eligible || !not_minimized {
            return false;
        }
        let activated = activate_and_raise_for_pointer_inner(
            &mut self.mac_backend,
            &self.desktop_target,
            &mut self.last_focused_hosted_pid,
            &mut self.last_focused_hosted_wid,
            &mut self.last_pointer_activated_hosted,
            &self.holes_focus_socket,
            &self.wayland_socket_path,
            &mut self.last_sent_hosted_focus,
            cg_window_id,
            host_pid,
            now,
        );
        if activated {
            for (&wid, win) in &mut self.windows {
                win.active = wid == cg_window_id;
            }
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.set_focused_staged_window(
                    self.staged_windows
                        .contains_key(&cg_window_id)
                        .then_some(cg_window_id),
                );
            }
        }
        activated
    }

    fn sync_focus_to_hosted_window(&mut self, cg_window_id: u32, host_pid: i32) {
        if host_pid <= 0 || !self.window_eligible_for_focus_sync(cg_window_id) {
            return;
        }
        if self.is_macos_permission_or_settings_active() {
            return;
        }
        let already_frontmost = self
            .mac_backend
            .frontmost_app_pid()
            .is_none_or(|front| front == host_pid);
        if self.last_focused_hosted_pid == Some(host_pid)
            && self.last_focused_hosted_wid == Some(cg_window_id)
            && already_frontmost
        {
            self.notify_compositor_hosted_focus(true);
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.set_focused_staged_window(
                    self.staged_windows
                        .contains_key(&cg_window_id)
                        .then_some(cg_window_id),
                );
            }
            return;
        }
        if self.last_focused_hosted_pid != Some(host_pid) || !already_frontmost {
            let _ = self.mac_backend.activate_app(host_pid);
            self.mac_backend
                .set_focus_sync_hosted_pid(host_pid, &self.desktop_target);
        }
        let _ = self.mac_backend.raise_and_focus(cg_window_id, host_pid);
        self.last_focused_hosted_pid = Some(host_pid);
        self.last_focused_hosted_wid = Some(cg_window_id);
        self.notify_compositor_hosted_focus(true);
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_focused_staged_window(
                self.staged_windows
                    .contains_key(&cg_window_id)
                    .then_some(cg_window_id),
            );
        }
    }

    fn hand_back_focus_to_compositor_if_safe(&mut self) {
        let Some(prev_pid) = self.last_focused_hosted_pid.take() else {
            return;
        };
        self.last_focused_hosted_wid = None;
        self.last_pointer_activated_hosted = None;
        self.notify_compositor_hosted_focus(false);
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_focused_staged_window(None);
        }
        self.mac_backend
            .set_focus_sync_hosted_pid(0, &self.desktop_target);
        if self.is_macos_permission_or_settings_active() {
            return;
        }
        let Some(frontmost_pid) = self.mac_backend.frontmost_app_pid() else {
            return;
        };
        let is_hosted = frontmost_pid == prev_pid
            || self.windows.values().any(|w| {
                w.host_pid == frontmost_pid && !self.mac_backend.is_in_process_window(w.cg_window_id)
            });
        if is_hosted {
            let _ = self
                .mac_backend
                .activate_compositor_face(&self.desktop_target);
        }
    }

    fn point_on_virtual_stage(&self, x: f64, y: f64) -> bool {
        self.virtual_stage.is_some_and(|stage| {
            x >= stage.x && x < stage.x + stage.w && y >= stage.y && y < stage.y + stage.h
        })
    }

    /// Resolve a safe primary-display Quartz origin for restoring a staged
    /// window so it lands behind KWin/GNOME's opaque host window (zero flash)
    /// and never lets an app persist vanished virtual-display coordinates on
    /// close or quit.
    fn resolve_primary_restore_origin(&self, cg_window_id: u32) -> (f64, f64) {
        if let Some(&(ox, oy)) = self.pre_stage_origins.get(&cg_window_id)
            && ox.is_finite()
            && oy.is_finite()
            && !self.point_on_virtual_stage(ox, oy)
        {
            return (ox, oy);
        }
        if self.display.kwin_origin_x.is_finite()
            && self.display.kwin_origin_y.is_finite()
            && (self.display.kwin_origin_x > 0.0 || self.display.kwin_origin_y > 0.0)
        {
            let hx = self.display.kwin_origin_x + 24.0;
            let hy = self.display.kwin_origin_y + 24.0;
            if !self.point_on_virtual_stage(hx, hy) {
                return (hx, hy);
            }
        }
        self.mac_backend.primary_display_visible_origin()
    }

    fn restore_staged_window_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        staged_rect: MacRect,
    ) {
        self.clear_glass_backdrop_for(cg_window_id);
        self.restage_attempts.remove(&cg_window_id);
        if host_pid <= 0 {
            return;
        }
        let (ox, oy) = self.resolve_primary_restore_origin(cg_window_id);
        let restored = MacRect::new(
            ox,
            oy,
            staged_rect.width.max(1.0),
            staged_rect.height.max(1.0),
        );
        let _ = self.mac_backend.set_geometry(cg_window_id, host_pid, restored);
        if let Some(win) = self.windows.get_mut(&cg_window_id) {
            win.macos_rect = restored;
        }
    }

    /// Move a staged window back to primary-display coordinates right BEFORE
    /// closing it (`AXClose`) so `windowWillClose:` persists a valid
    /// primary-display frame instead of a vanished virtual-display coordinate.
    fn restore_staged_window_before_close(&mut self, cg_window_id: u32) {
        if let Some(&staged_rect) = self.staged_windows.get(&cg_window_id)
            && let Some(host_pid) = self.windows.get(&cg_window_id).map(|w| w.host_pid)
        {
            self.restore_staged_window_geometry(cg_window_id, host_pid, staged_rect);
        }
    }

    /// Move all staged windows belonging to `pid` back to primary-display
    /// coordinates right BEFORE terminating the app (`quit_app`).
    fn restore_staged_windows_for_pid(&mut self, pid: i32) {
        if pid <= 0 {
            return;
        }
        let mut to_restore: Vec<(u32, MacRect)> = self
            .staged_windows
            .iter()
            .filter_map(|(&wid, &rect)| {
                self.windows
                    .get(&wid)
                    .filter(|w| w.host_pid == pid)
                    .map(|_| (wid, rect))
            })
            .collect();
        to_restore.sort_by_key(|(wid, _)| *wid);
        for (wid, rect) in to_restore {
            self.restore_staged_window_geometry(wid, pid, rect);
        }
    }

    /// Move every currently staged window back to primary-display coordinates
    /// before tearing down or re-execing the bridge so no window is ever left
    /// stranded on the virtual display.
    fn restore_all_staged_windows(&mut self) {
        let mut to_restore: Vec<(u32, i32, MacRect)> = self
            .staged_windows
            .iter()
            .filter_map(|(&wid, &rect)| {
                let win = self.windows.get(&wid)?;
                Some((wid, win.host_pid, rect))
            })
            .collect();
        to_restore.sort_by_key(|(wid, _, _)| *wid);
        for (wid, pid, rect) in to_restore {
            self.restore_staged_window_geometry(wid, pid, rect);
        }
    }

    /// Move all staged windows of session-terminating apps back to primary-display
    /// coordinates right BEFORE `session_logout` invokes `quit_app`.
    fn restore_staged_windows_before_logout(&mut self, keep_bundles: &HashSet<String>) {
        let mut to_restore: Vec<(u32, i32, MacRect)> = self
            .staged_windows
            .iter()
            .filter_map(|(&wid, &rect)| {
                let win = self.windows.get(&wid)?;
                if keep_bundles.contains(&win.bundle_id)
                    || is_protected_system_app(&win.bundle_id, &win.title)
                {
                    return None;
                }
                Some((wid, win.host_pid, rect))
            })
            .collect();
        to_restore.sort_by_key(|(wid, _, _)| *wid);
        for (wid, pid, rect) in to_restore {
            self.restore_staged_window_geometry(wid, pid, rect);
        }
    }

    /// Returns `true` if `pid` belongs to Waycompose itself (the bridge process,
    /// the host compositor face, or any running/tracked protected Waycompose
    /// system app or session infrastructure daemon).
    pub fn is_protected_pid(&self, pid: i32) -> bool {
        if pid <= 0 {
            return false;
        }
        if pid == std::process::id() as i32 || self.host_compositor_pid == Some(pid) {
            return true;
        }
        if self
            .list_running_apps_with_infra()
            .iter()
            .any(|app| app.pid == pid && is_protected_system_app(&app.bundle_id, &app.name))
        {
            return true;
        }
        if self
            .apps_manager
            .apps()
            .iter()
            .any(|app| app.pid == pid && is_protected_system_app(&app.bundle_id, &app.name))
        {
            return true;
        }
        self.windows
            .values()
            .any(|w| w.host_pid == pid && is_protected_system_app(&w.bundle_id, &w.title))
    }

    /// Terminate (or force-terminate) a macOS app by PID after enforcing
    /// Waycompose system-app protection.
    ///
    /// Refuses cleanly with [`PROTECTED_SYSTEM_APP_ERR`] and NEVER calls
    /// `mac_backend.quit_app` when `pid` belongs to a protected Waycompose
    /// process.
    pub fn quit_app(&mut self, pid: i32, force: bool) -> Result<(), String> {
        if pid <= 0 {
            return Err("quit_app requires a positive pid".to_string());
        }
        if self.is_protected_pid(pid) {
            return Err(PROTECTED_SYSTEM_APP_ERR.to_string());
        }
        self.restore_staged_windows_for_pid(pid);
        self.mac_backend
            .quit_app(pid, force)
            .map_err(|e| e.to_string())
    }

    /// Terminate (or force-terminate) a macOS app by bundle ID after enforcing
    /// Waycompose system-app protection.
    pub fn quit_app_by_bundle(&mut self, bundle_id: &str, force: bool) -> Result<i32, String> {
        let trimmed = bundle_id.trim();
        if trimmed.is_empty() {
            return Err("quit_app requires a non-empty bundle_id".to_string());
        }
        if is_protected_system_app(trimmed, "") {
            return Err(PROTECTED_SYSTEM_APP_ERR.to_string());
        }
        let running = self
            .mac_backend
            .list_running_apps()
            .map_err(|e| e.to_string())?;
        let Some(app) = running
            .into_iter()
            .find(|a| a.bundle_id.eq_ignore_ascii_case(trimmed))
        else {
            return Err(format!("running app not found for bundle {trimmed:?}"));
        };
        if is_protected_system_app(&app.bundle_id, &app.name) {
            return Err(PROTECTED_SYSTEM_APP_ERR.to_string());
        }
        self.quit_app(app.pid, force)?;
        Ok(app.pid)
    }

    /// Move all still-tracked staged windows back onto the primary display BEFORE
    /// releasing the hidden `CGVirtualDisplay` stage so no user window is ever
    /// stranded offscreen on shutdown.
    pub fn teardown_virtual_stage(&mut self) {
        if self.last_focused_hosted_pid.take().is_some() {
            self.last_focused_hosted_wid = None;
            self.last_pointer_activated_hosted = None;
            self.notify_compositor_hosted_focus(false);
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.set_focused_staged_window(None);
            }
            self.mac_backend
                .set_focus_sync_hosted_pid(0, &self.desktop_target);
        }
        let backdrop_ids: Vec<u32> = self.glass_backdrops.keys().copied().collect();
        for wid in backdrop_ids {
            self.clear_glass_backdrop_for(wid);
        }
        let mut staged_ids: Vec<(u32, MacRect)> = self.staged_windows.drain().collect();
        staged_ids.sort_by_key(|(id, _)| *id);
        for (wid, rect) in staged_ids {
            if let Some(host_pid) = self.windows.get(&wid).map(|w| w.host_pid) {
                self.restore_staged_window_geometry(wid, host_pid, rect);
            }
        }
        self.pre_stage_origins.clear();
        self.restage_attempts.clear();
        if self.virtual_stage.take().is_some() {
            self.mac_backend.release_virtual_stage();
            self.virtual_stage_probed = false;
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.set_virtual_stage(None);
            }
        }
    }

    fn sync_window_stage_placement(&mut self, id: u32) {
        let Some((host_pid, kwin_rect, client_rect, crop_top, minimized)) = self
            .windows
            .get(&id)
            .map(|w| (w.host_pid, w.kwin_rect, w.client_rect, w.crop_top, w.minimized))
        else {
            return;
        };
        if self.mac_backend.is_in_process_window(id) || host_pid <= 0 {
            return;
        }
        let mode = self.render_mode(id);
        if mode == Some(RenderMode::ZeroCopyScreenCapture) {
            if let Some(stage) = self.ensure_virtual_stage_cached() {
                let target_size = if client_rect.has_positive_size() {
                    client_rect
                } else {
                    kwin_rect
                };
                let stage_rect =
                    self.compute_stage_rect(stage, id, target_size.width, target_size.height);
                let prev = self.staged_windows.get(&id).copied();
                let needs_move = !minimized
                    && prev.is_none_or(|p| {
                        !p.approx_eq(
                            &stage_rect,
                            self.reconciler.config.position_epsilon_pts,
                            self.reconciler.config.size_epsilon_pts,
                        )
                    });
                if needs_move
                    && let Err(err) = self.mac_backend.set_geometry(id, host_pid, stage_rect)
                {
                    eprintln!(
                        "wc-macos-window-bridge: staging window {id} (pid={host_pid}) onto Waycompose Stage failed: {err}"
                    );
                    return;
                }
                self.staged_windows.insert(id, stage_rect);
                self.restage_attempts.remove(&id);
                if let Some(win) = self.windows.get_mut(&id) {
                    win.macos_rect = stage_rect;
                }
                self.refresh_glass_backdrop(id, Instant::now(), false);
            }
        } else if self.staged_windows.remove(&id).is_some() {
            self.clear_glass_backdrop_for(id);
            self.pre_stage_origins.remove(&id);
            self.restage_attempts.remove(&id);
            // Window transitioned from zero-copy stage to DRM hole-punch cutout:
            // move it onto its exact physical cutout coordinates on the primary display.
            let csd_h = self.csd_header_height_for(id);
            let effective = self
                .windows
                .get(&id)
                .map(|w| w.hole_geometry_update(false, csd_h).content_rect)
                .unwrap_or(kwin_rect);
            let content_quartz = self.display.kwin_to_quartz(effective);
            if let Some(win) = self.windows.get_mut(&id) {
                win.macos_rect = content_quartz;
            }
            if !minimized {
                let adjusted = apply_crop_top_to_quartz(content_quartz, crop_top);
                let _ = self.mac_backend.set_geometry(id, host_pid, adjusted);
            }
        }
    }

    /// Override the `WC_SESSION_ID` used by [`Self::session_logout`].
    pub fn set_session_id(&mut self, session_id: Option<String>) {
        self.session_id = sanitize_session_id(session_id.as_deref());
    }

    pub fn session_id(&self) -> Option<&str> {
        self.session_id.as_deref()
    }

    /// Configure grace/poll timeouts used during session logout teardown.
    pub fn set_logout_cleanup(&mut self, cleanup: SessionLogoutCleanup) {
        self.logout_cleanup = cleanup;
    }

    /// Enable or disable running graceful session logout cleanup automatically
    /// when the bridge drops on clean `SIGTERM` shutdown (`WC_SESSION_LOGOUT_CLEANUP=1`).
    pub fn set_session_logout_on_drop(&mut self, enabled: bool) {
        self.session_logout_on_drop = enabled;
    }

    /// Perform session-scoped macOS app cleanup for the active `WC_SESSION_ID`.
    ///
    /// - Respects user `KeepInBackground` ("KeepRunning") policies.
    /// - Never touches pre-existing macOS apps lacking `WC_SESSION_ID`.
    /// - When `force == false` and any session-launched `.app` declines graceful
    ///   `terminate()` (unsaved changes), focuses/activates the blocking app
    ///   window and returns [`SessionLogoutOutcome::Blocked`] without sending
    ///   `SIGTERM` or `SIGKILL`.
    pub fn session_logout(&mut self, force: bool) -> SessionLogoutOutcome {
        self.perform_session_logout(None, force, None)
    }

    fn perform_session_logout(
        &mut self,
        session_id_override: Option<&str>,
        force: bool,
        grace_override: Option<Duration>,
    ) -> SessionLogoutOutcome {
        let sid = sanitize_session_id(session_id_override).or_else(|| self.session_id.clone());
        let Some(session_id) = sid else {
            return SessionLogoutOutcome::Completed(Default::default());
        };
        let keep_bundles = self.lifecycle.policies().keep_in_background_bundles();
        self.restore_staged_windows_before_logout(&keep_bundles);
        let mut protected_pids: HashSet<i32> = self
            .list_running_apps_with_infra()
            .into_iter()
            .filter(|a| a.pid > 0 && is_protected_system_app(&a.bundle_id, &a.name))
            .map(|a| a.pid)
            .collect();
        if let Some(comp_pid) = self.host_compositor_pid
            && comp_pid > 0
        {
            protected_pids.insert(comp_pid);
        }
        let mut cleanup = self.logout_cleanup;
        if let Some(grace) = grace_override {
            cleanup.grace_wait = grace;
        }
        let outcome = cleanup.logout_session_with_protected_pids(
            &mut self.mac_backend,
            &session_id,
            &keep_bundles,
            &protected_pids,
            force,
        );
        match &outcome {
            SessionLogoutOutcome::Completed(_) => {
                self.session_logout_ran = true;
            }
            SessionLogoutOutcome::Blocked { blocking_apps, .. } => {
                for app in blocking_apps {
                    if let Some((wid, app_id)) = self
                        .windows
                        .values()
                        .find(|w| w.host_pid == app.pid)
                        .map(|w| (w.cg_window_id, w.app_id.clone()))
                    {
                        let _ = self.mac_backend.raise_and_focus(wid, app.pid);
                        self.enqueue_wm_activation(app_id);
                    }
                }
            }
        }
        outcome
    }

    /// Configure the optional `dictation-api` focus Unix domain socket path.
    pub fn set_dictation_focus_socket(&mut self, path: Option<PathBuf>) {
        self.dictation_focus_socket = path;
    }

    pub fn dictation_focus_socket(&self) -> Option<&Path> {
        self.dictation_focus_socket.as_deref()
    }

    fn send_dictation_focus_line(&self, line: &str) {
        let Some(ref path) = self.dictation_focus_socket else {
            return;
        };
        if !path.exists() {
            return;
        }
        if let Ok(mut stream) = UnixStream::connect(path) {
            let timeout = Some(Duration::from_millis(50));
            let _ = stream.set_write_timeout(timeout);
            let _ = stream.set_read_timeout(timeout);
            let _ = stream.write_all(line.as_bytes());
        }
    }

    /// Forward a KWin `ActiveWindowChanged` focus transition to the `dictation-api`
    /// focus socket as JSON-lines without blocking the bridge loop.
    pub fn forward_window_focus(
        &self,
        pid: u32,
        app_id: &str,
        caption: &str,
        is_mac_proxy: bool,
    ) {
        let line = format!(
            "{{\"op\":\"window_focus\",\"pid\":{pid},\"app_id\":{},\"caption\":{},\"is_mac_proxy\":{is_mac_proxy}}}\n",
            json_escape(app_id),
            json_escape(caption),
        );
        self.send_dictation_focus_line(&line);
    }

    /// Forward a host KWin/GNOME window active-state transition to the
    /// `dictation-api` focus socket when its state changes.
    pub fn forward_host_focus(&mut self, active: bool) {
        if self.last_host_focus == Some(active) {
            return;
        }
        self.last_host_focus = Some(active);
        let line = format!("{{\"op\":\"host_focus\",\"active\":{active}}}\n");
        self.send_dictation_focus_line(&line);
    }

    pub fn lifecycle(&self) -> &AppLifecycleManager {
        &self.lifecycle
    }

    pub fn lifecycle_mut(&mut self) -> &mut AppLifecycleManager {
        &mut self.lifecycle
    }

    pub fn apps_manager(&self) -> &AppsManagerUi {
        &self.apps_manager
    }

    /// Return whether extra compositor decorations (titlebars/borders) are
    /// enabled around proxied macOS windows.
    pub fn macos_decorations_enabled(&self) -> bool {
        self.proxy.as_ref().map_or(
            self.macos_decorations_enabled,
            WaylandProxyClient::decorations_enabled,
        )
    }

    /// Enable or disable extra compositor decorations around proxied macOS
    /// windows live at runtime, returning the resulting state.
    pub fn set_macos_decorations(&mut self, enabled: bool) -> bool {
        let effective = if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_decorations_enabled(enabled)
        } else {
            enabled
        };
        self.macos_decorations_enabled = effective;
        self.apps_manager.set_macos_decorations_enabled(effective);
        let ids: Vec<u32> = self.windows.keys().copied().collect();
        for id in ids {
            let csd_h = self.csd_header_height_for(id);
            if let Some(win) = self.windows.get_mut(&id) {
                win.corner_radius = if csd_h > 0 {
                    CSD_CORNER_RADIUS as f32
                } else {
                    0.0
                };
                if let Some(proxy) = self.proxy.as_mut() {
                    proxy.set_input_target(
                        id,
                        win.host_pid,
                        win.macos_rect,
                        csd_h,
                        self.display.scale,
                    );
                }
            }
        }
        self.emit_all_hole_updates_if_changed();
        self.repaint_manager_if_dirty();
        effective
    }

    /// Toggle extra compositor decorations around proxied macOS windows live.
    pub fn toggle_macos_decorations(&mut self) -> bool {
        let next = !self.macos_decorations_enabled();
        self.set_macos_decorations(next)
    }

    /// Notify the Wayland proxy of the bridge's session D-Bus unique name so
    /// KWin's `org_kde_kwin_appmenu` surfaces immediately advertise `/MenuBar/<pid>`,
    /// and perform the one-shot startup macOS TCC permissions check.
    pub fn set_dbus_unique_name(&mut self, unique_name: &str) {
        if !unique_name.is_empty() {
            self.cached_dbus_unique_name = Some(unique_name.to_string());
        }
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.set_dbus_unique_name(unique_name);
        }
        self.check_startup_permissions();
    }

    /// Perform a one-shot macOS TCC permissions check on session startup and
    /// queue a single `org.freedesktop.Notifications.Notify` prompt if
    /// Accessibility or Screen Recording is missing.
    pub fn check_startup_permissions(&mut self) {
        if self.startup_permissions_notified {
            return;
        }
        self.startup_permissions_notified = true;
        if let Ok(status) = self.mac_backend.tcc_permissions_status() {
            self.apps_manager.update_permissions(status.clone());
            if status.missing_critical() {
                let helper_label = if status.helper_app_path.is_empty() {
                    "WaycomposeHardwareHelper.app".to_string()
                } else {
                    status.helper_app_path.clone()
                };
                self.lifecycle.stash_startup_permissions_status(status);
                self.pending_notify_asks.push((
                    0,
                    PERMISSIONS_NOTIFY_SENTINEL.to_string(),
                    helper_label,
                ));
            }
        }
    }

    /// Time until the next lazy refresh of the Apps Manager window, active
    /// Hardware Helper / Wayland reconnection probe, or bounded post-launch
    /// window discovery grace check, or `None` when idle (0% idle CPU).
    pub fn time_until_manager_refresh(&self, now: Instant) -> Option<Duration> {
        let mut earliest = self.apps_manager.time_until_refresh(now);
        let mut merge = |cand: Duration| {
            earliest = Some(match earliest {
                Some(prev) => prev.min(cand),
                None => cand,
            });
        };
        if self.pending_helper_reconnect.is_some() {
            merge(Duration::from_millis(200));
        }
        if let Some(at) = self.wayland_reconnect_at {
            merge(at.saturating_duration_since(now));
        }
        for pending in &self.pending_window_discoveries {
            merge(pending.next_check.saturating_duration_since(now));
        }
        for &(_, retry_at) in self.pending_capture_retries.values() {
            merge(retry_at.saturating_duration_since(now));
        }
        earliest
    }

    fn schedule_wayland_reconnect(&mut self, now: Instant, reason: &io::Error) {
        let attempt = self.wayland_reconnect_attempts.saturating_add(1);
        self.wayland_reconnect_attempts = attempt;
        let shift = attempt.saturating_sub(1).min(4);
        let backoff_ms = (WAYLAND_RECONNECT_BASE_MS << shift).min(WAYLAND_RECONNECT_MAX_MS);
        self.proxy = None;
        let _ = self.capture_backend.stop_all();
        self.capturing.clear();
        for w in self.windows.values_mut() {
            w.render_mode = ProxyMode::NoRenderPlane;
        }
        self.wayland_reconnect_at = Some(now + Duration::from_millis(backoff_ms));
        if let Some(ref path) = self.wayland_socket_path {
            eprintln!(
                "wc-macos-window-bridge: Wayland connection lost ({reason}); scheduling reconnect attempt {attempt} to {} in {backoff_ms}ms",
                path.display()
            );
        }
    }

    fn poll_wayland_reconnect(&mut self, now: Instant) {
        if self.proxy.is_some() {
            return;
        }
        let Some(due) = self.wayland_reconnect_at else {
            return;
        };
        if now < due {
            return;
        }
        let Some(path) = self.wayland_socket_path.clone() else {
            self.wayland_reconnect_at = None;
            return;
        };
        match WaylandProxyClient::connect(&path) {
            Ok(mut new_proxy) => {
                new_proxy.set_sole_wm_mode(self.sole_wm_mode);
                new_proxy.set_virtual_stage(self.virtual_stage);
                let _ = new_proxy.set_decorations_enabled(self.macos_decorations_enabled);
                if let Some(ref unique) = self.cached_dbus_unique_name {
                    let _ = new_proxy.set_dbus_unique_name(unique);
                }
                let mut ids: Vec<u32> = self.windows.keys().copied().collect();
                ids.sort_unstable();
                for id in ids {
                    let constraints = self.logical_constraints(self.window_size_constraints(id));
                    if let Some(win) = self.windows.get(&id) {
                        let _ = new_proxy.create_window_with_constraints(
                            win.cg_window_id,
                            &win.app_id,
                            &win.title,
                            win.kwin_rect.width,
                            win.kwin_rect.height,
                            constraints,
                        );
                        if win.host_pid > 0 {
                            let _ = new_proxy.set_window_appmenu(win.cg_window_id, win.host_pid);
                        }
                    }
                }
                if self.apps_manager.is_open() {
                    let _ = new_proxy.open_manager_window(
                        self.apps_manager.width(),
                        self.apps_manager.height(),
                    );
                    self.apps_manager.mark_dirty();
                }
                self.proxy = Some(new_proxy);
                self.wayland_reconnect_at = None;
                self.wayland_reconnect_attempts = 0;
                self.capture_paused_errors.clear();
                let _ = self.reapply_presentation_for_all();
                eprintln!(
                    "wc-macos-window-bridge: reconnected to Wayland {} ({} windows restored)",
                    path.display(),
                    self.windows.len()
                );
            }
            Err(err) => {
                let attempt = self.wayland_reconnect_attempts.saturating_add(1);
                self.wayland_reconnect_attempts = attempt;
                let shift = attempt.saturating_sub(1).min(4);
                let backoff_ms = (WAYLAND_RECONNECT_BASE_MS << shift).min(WAYLAND_RECONNECT_MAX_MS);
                self.wayland_reconnect_at = Some(now + Duration::from_millis(backoff_ms));
                if attempt == 1 || attempt.is_multiple_of(5) {
                    eprintln!(
                        "wc-macos-window-bridge: Wayland reconnect attempt {attempt} to {} failed ({err}); retrying in {backoff_ms}ms",
                        path.display()
                    );
                }
            }
        }
    }

    fn has_tracked_window_for(&self, bundle_id: Option<&str>, host_pid: Option<i32>) -> bool {
        self.windows.values().any(|w| {
            host_pid.is_some_and(|p| p > 0 && w.host_pid == p)
                || bundle_id.is_some_and(|b| !b.is_empty() && w.bundle_id.eq_ignore_ascii_case(b))
        })
    }

    fn schedule_window_discovery(
        &mut self,
        bundle_id: Option<String>,
        host_pid: Option<i32>,
        now: Instant,
    ) {
        let bundle_id = bundle_id.filter(|b| !b.is_empty());
        let host_pid = host_pid.filter(|&p| p > 0);
        if bundle_id.is_none() && host_pid.is_none() {
            return;
        }
        if self.has_tracked_window_for(bundle_id.as_deref(), host_pid) {
            return;
        }
        if let Some(existing) = self.pending_window_discoveries.iter_mut().find(|p| {
            p.host_pid == host_pid
                && match (&p.bundle_id, &bundle_id) {
                    (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
                    (None, None) => true,
                    _ => false,
                }
        }) {
            existing.step_index = 0;
            existing.next_check = now + Duration::from_millis(DISCOVERY_GRACE_DELAYS_MS[0]);
            return;
        }
        self.pending_window_discoveries.push(PendingWindowDiscovery {
            bundle_id,
            host_pid,
            next_check: now + Duration::from_millis(DISCOVERY_GRACE_DELAYS_MS[0]),
            step_index: 0,
        });
    }

    fn clear_pending_discovery_for(&mut self, bundle_id: &str, host_pid: i32) {
        self.pending_window_discoveries.retain(|p| {
            let pid_match = p.host_pid.is_some_and(|pid| pid > 0 && pid == host_pid);
            let bundle_match = p
                .bundle_id
                .as_deref()
                .is_some_and(|b| !b.is_empty() && b.eq_ignore_ascii_case(bundle_id));
            !(pid_match || bundle_match)
        });
    }

    fn schedule_capture_retry(&mut self, cg_window_id: u32, now: Instant) {
        let next_step = self
            .pending_capture_retries
            .get(&cg_window_id)
            .map_or(0, |(step, _)| step.saturating_add(1));
        if let Some(&delay_ms) = CAPTURE_RETRY_DELAYS_MS.get(next_step) {
            self.pending_capture_retries
                .insert(cg_window_id, (next_step, now + Duration::from_millis(delay_ms)));
        } else {
            self.pending_capture_retries.remove(&cg_window_id);
        }
    }

    fn poll_pending_capture_retries(&mut self, now: Instant) {
        if self.pending_capture_retries.is_empty() {
            return;
        }
        let due: Vec<u32> = self
            .pending_capture_retries
            .iter()
            .filter_map(|(&id, &(_, at))| (now >= at).then_some(id))
            .collect();
        for id in due {
            if !self.windows.contains_key(&id) {
                self.pending_capture_retries.remove(&id);
                continue;
            }
            if self.capture_backend.status(id) == CaptureStatus::PermissionDenied {
                self.pending_capture_retries.remove(&id);
                continue;
            }
            let can_retry = self.windows.get(&id).is_some_and(|w| !w.minimized && w.workspace_visible)
                && self.render_mode(id) == Some(RenderMode::ZeroCopyScreenCapture);
            if !can_retry {
                self.pending_capture_retries.remove(&id);
                continue;
            }
            // Keep the current step index until the first frame actually attaches
            // (or another error advances it), pushing the deadline far out while active.
            if let Some(entry) = self.pending_capture_retries.get_mut(&id) {
                entry.1 = now + Duration::from_secs(3600);
            }
            self.capture_paused_errors.remove(&id);
            let _ = self.refresh_capture(id);
            if !self.capturing.contains_key(&id) {
                self.schedule_capture_retry(id, now);
            }
        }
    }

    fn poll_pending_window_discoveries(&mut self, now: Instant) {
        if self.pending_window_discoveries.is_empty() {
            return;
        }
        let pending = std::mem::take(&mut self.pending_window_discoveries);
        let mut keep = Vec::with_capacity(pending.len());
        for mut entry in pending {
            if now < entry.next_check {
                keep.push(entry);
                continue;
            }
            if let Some(pid) = entry.host_pid {
                let _ = self.discover_pid(pid, now);
            }
            if let Some(ref bundle) = entry.bundle_id {
                let _ = self.discover_bundle(bundle, now);
            }
            if self.has_tracked_window_for(entry.bundle_id.as_deref(), entry.host_pid) {
                continue;
            }
            let next_step = entry.step_index + 1;
            if let Some(&delay_ms) = DISCOVERY_GRACE_DELAYS_MS.get(next_step) {
                entry.step_index = next_step;
                entry.next_check = now + Duration::from_millis(delay_ms);
                keep.push(entry);
            }
        }
        // Preserve any new entries scheduled while discovering above.
        if !self.pending_window_discoveries.is_empty() {
            keep.append(&mut self.pending_window_discoveries);
        }
        self.pending_window_discoveries = keep;
    }

    fn reap_spawned_browsers(&mut self) {
        self.spawned_browsers
            .retain_mut(|child| matches!(child.try_wait(), Ok(None)));
    }

    /// Spawn the host-side `wc-webkit-browser` binary detached against the active
    /// Wayland compositor socket with a clean macOS GUI environment.
    pub fn launch_webkit_browser(&mut self, url: Option<&str>) -> Result<u32, String> {
        use std::os::unix::process::CommandExt;
        use std::process::{Command, Stdio};

        self.reap_spawned_browsers();
        let socket_path = self
            .wayland_socket_path
            .clone()
            .or_else(|| {
                let display = std::env::var("WAYLAND_DISPLAY").ok()?;
                if display.is_empty() {
                    return None;
                }
                let p = PathBuf::from(&display);
                if p.is_absolute() {
                    Some(p)
                } else {
                    let rt = std::env::var_os("XDG_RUNTIME_DIR")
                        .filter(|v| !v.is_empty())
                        .map(PathBuf::from)
                        .unwrap_or_else(|| PathBuf::from("/tmp"));
                    Some(rt.join(p))
                }
            })
            .ok_or_else(|| "active Wayland socket path unavailable".to_string())?;

        if let Some(u) = url {
            let trimmed = u.trim();
            if !trimmed.is_empty() && !crate::kwin_ipc::valid_web_url(trimmed) {
                return Err("expected HTTP(S) URL or about:blank".to_string());
            }
        }

        #[cfg(test)]
        let bin = self
            .webkit_browser_bin_override
            .clone()
            .unwrap_or_else(resolve_webkit_browser_binary);
        #[cfg(not(test))]
        let bin = resolve_webkit_browser_binary();
        let mut cmd = Command::new(&bin);
        cmd.env_clear()
            .envs(build_clean_macos_gui_env(std::env::vars()))
            .arg("--wayland-socket")
            .arg(&socket_path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        if let Some(u) = url.map(str::trim).filter(|s| !s.is_empty()) {
            cmd.arg(u);
        }
        let child = cmd.spawn().map_err(|e| {
            format!(
                "failed to spawn {} (--wayland-socket {}): {e}",
                bin.display(),
                socket_path.display()
            )
        })?;
        let pid = child.id();
        self.spawned_browsers.push(child);
        Ok(pid)
    }

    /// Drain pending `(pid, bundle_id, app_name)` background-app confirmation
    /// notifications to send via `org.freedesktop.Notifications.Notify`.
    pub fn drain_pending_notify_asks(&mut self) -> Vec<(i32, String, String)> {
        std::mem::take(&mut self.pending_notify_asks)
    }

    /// Open (or focus/refresh) the shared Wayland "macOS Apps Manager" window.
    pub fn show_apps_manager(&mut self, now: Instant) {
        self.apps_manager
            .set_macos_decorations_enabled(self.macos_decorations_enabled());
        self.apps_manager.open();
        if let Ok(status) = self.mac_backend.tcc_permissions_status() {
            self.apps_manager.update_permissions(status);
        }
        let apps = self.list_running_apps_with_infra();
        self.apps_manager.update_apps(apps, now);
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.open_manager_window(
                self.apps_manager.width(),
                self.apps_manager.height(),
            );
        }
        self.repaint_manager_if_dirty();
    }

    /// Open (or focus/refresh) the shared Wayland window switched directly to
    /// the interactive macOS Permissions Checklist tab.
    pub fn open_permissions_checklist(&mut self, now: Instant) {
        self.apps_manager
            .set_macos_decorations_enabled(self.macos_decorations_enabled());
        self.apps_manager.open_permissions();
        if let Ok(status) = self.mac_backend.tcc_permissions_status() {
            self.apps_manager.update_permissions(status);
        }
        let apps = self.list_running_apps_with_infra();
        self.apps_manager.update_apps(apps, now);
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.open_manager_window(
                self.apps_manager.width(),
                self.apps_manager.height(),
            );
        }
        self.repaint_manager_if_dirty();
    }

    fn resolve_session_dbus_socket(&self) -> Option<PathBuf> {
        if let Some(ref p) = self.dbus_socket_path
            && p.exists()
        {
            return Some(p.clone());
        }
        #[cfg(not(test))]
        if let Ok(addr) = std::env::var("DBUS_SESSION_BUS_ADDRESS")
            && let Some(path) = parse_dbus_unix_socket_path(&addr)
            && path.exists()
        {
            return Some(path);
        }
        if let Some(ref wl) = self.wayland_socket_path
            && let Some(dir) = wl.parent()
        {
            let bus = dir.join("bus");
            if bus.exists() {
                return Some(bus);
            }
        }
        None
    }

    /// Attempt to launch the native DE-styled `/usr/bin/waycompose-macos-apps-manager`
    /// binary (KDE Qt6 / GNOME Adw / COSMIC GTK4) with `--tab <tab>` and
    /// optional `--open-pane <pane>`.
    ///
    /// Returns `true` if launched cleanly (either directly on Linux / test
    /// override or inside the HyperLinux guest session via `systemd --user`
    /// `StartTransientUnit`), or `false` so callers can fall back to the
    /// in-bridge bitmap `AppsManagerUi`.
    pub fn try_launch_native_apps_manager(&mut self, tab: &str, open_pane: Option<&str>) -> bool {
        let mut args: Vec<String> = vec!["--tab".to_string(), tab.to_string()];
        if let Some(pane) = open_pane
            && is_valid_tcc_permission(pane)
        {
            args.push("--open-pane".to_string());
            args.push(pane.to_string());
        }

        // 1. Direct native binary path (test override, env override, or Linux host).
        let direct_candidate: Option<PathBuf> = {
            #[cfg(test)]
            {
                self.native_apps_manager_bin_override.clone()
            }
            #[cfg(not(test))]
            {
                std::env::var_os("WC_NATIVE_APPS_MANAGER_BIN")
                    .filter(|v| !v.is_empty())
                    .map(PathBuf::from)
                    .or_else(|| {
                        let p = PathBuf::from("/usr/bin/waycompose-macos-apps-manager");
                        p.is_file().then_some(p)
                    })
            }
        };
        if let Some(bin) = direct_candidate {
            let mut cmd = std::process::Command::new(&bin);
            cmd.args(&args)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if let Ok(child) = cmd.spawn() {
                self.spawned_browsers.push(child);
                return true;
            }
        }

        // 2. HyperLinux container session on macOS host: ask guest `systemd --user`
        //    on the session D-Bus to launch `/usr/bin/waycompose-macos-apps-manager`
        //    with the desktop session's native Wayland / theme environment.
        if let Some(dbus_sock) = self.resolve_session_dbus_socket() {
            let exe = "/usr/bin/waycompose-macos-apps-manager";
            let mut argv_owned: Vec<String> = Vec::with_capacity(1 + args.len());
            argv_owned.push(exe.to_string());
            argv_owned.extend(args.iter().cloned());
            let argv_refs: Vec<&str> = argv_owned.iter().map(String::as_str).collect();
            let stamp = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_millis())
                .unwrap_or(0);
            let unit_name = format!(
                "waycompose-apps-manager-{}-{}.service",
                std::process::id(),
                stamp
            );
            if call_systemd_start_transient_unit(
                &dbus_sock,
                &unit_name,
                exe,
                &argv_refs,
                Duration::from_millis(1500),
            )
            .is_ok()
            {
                return true;
            }
        }
        false
    }

    /// Safely restart a protected Waycompose session infrastructure service
    /// (`"wc-macos-window-bridge"`, `"WaycomposeHardwareHelper"`, or
    /// `"wc-macos-hw-dbus"`). Strictly refuses the compositor/WM itself and
    /// arbitrary apps.
    pub fn restart_service(&mut self, service_id: &str, now: Instant) -> Result<(), String> {
        let Some(canonical) = normalize_restart_service_id(service_id) else {
            return Err(format!(
                "service {service_id:?} cannot be restarted (only protected session infrastructure daemons are restartable)"
            ));
        };
        match canonical {
            "WaycomposeHardwareHelper" => {
                #[cfg(test)]
                self.restarted_services.push(canonical.to_string());
                self.restart_hardware_helper(now)
            }
            "wc-macos-window-bridge" => {
                // Gracefully restore every staged window to the real primary display
                // and tear down all active captures BEFORE re-execing with the same
                // argv/env so bridged windows reconnect cleanly without breaking the compositor.
                self.restore_all_staged_windows();
                let _ = self.stop_all_captures();
                self.mac_backend
                    .set_focus_sync_hosted_pid(0, &self.desktop_target);
                self.last_focused_hosted_pid = None;
                self.last_focused_hosted_wid = None;
                #[cfg(test)]
                {
                    self.restarted_services.push(canonical.to_string());
                    Ok(())
                }
                #[cfg(all(unix, not(test)))]
                {
                    schedule_self_reexec()
                }
                #[cfg(all(not(unix), not(test)))]
                {
                    Err("self re-exec is only supported on Unix hosts".to_string())
                }
            }
            "wc-macos-hw-dbus" => {
                #[cfg(test)]
                {
                    self.restarted_services.push(canonical.to_string());
                    Ok(())
                }
                #[cfg(not(test))]
                {
                    restart_hw_dbus_daemon()
                }
            }
            _ => Err(format!("unsupported service {canonical:?}")),
        }
    }

    /// Safely restore staged windows, stop active captures, ask
    /// `WaycomposeHardwareHelper.app` to perform a clean self-restart, and
    /// schedule automatic reconnection + permissions refresh + capture resume.
    pub fn restart_hardware_helper(&mut self, now: Instant) -> Result<(), String> {
        let _ = self.stop_all_captures();
        self.apps_manager
            .set_restart_state(HelperRestartState::Restarting);
        self.repaint_manager_if_dirty();

        if let Err(err) = self.mac_backend.restart_helper() {
            let msg = err.to_string();
            self.apps_manager
                .set_restart_state(HelperRestartState::Failed(msg.clone()));
            let _ = self.reapply_presentation_for_all();
            self.repaint_manager_if_dirty();
            return Err(msg);
        }

        self.user_initiated_restart = true;
        let delay = self.mac_backend.helper_restart_wait_delay();
        self.pending_helper_reconnect = Some(now);
        self.helper_reconnect_earliest = Some(now + delay);
        self.last_reconnect_probe = None;

        if delay.is_zero() && self.mac_backend.is_sidecar_connected() {
            self.complete_helper_reconnect(now);
        }
        Ok(())
    }

    fn complete_helper_reconnect(&mut self, now: Instant) {
        self.pending_helper_reconnect = None;
        self.helper_reconnect_earliest = None;
        self.last_reconnect_probe = None;

        if let Ok(status) = self.mac_backend.tcc_permissions_status() {
            self.apps_manager.update_permissions(status);
        }
        if self.apps_manager.is_open() {
            let apps = self.list_running_apps_with_infra();
            self.apps_manager.update_apps(apps, now);
        }

        // Re-ensure virtual display stage and restart any active captures on the fresh helper.
        self.virtual_stage = None;
        self.virtual_stage_probed = false;
        self.capture_paused_errors.clear();
        let _ = self.reapply_presentation_for_all();

        if let Some(pid) = self.last_focused_hosted_pid {
            self.mac_backend
                .set_focus_sync_hosted_pid(pid, &self.desktop_target);
        }
        if std::mem::take(&mut self.user_initiated_restart) {
            self.apps_manager
                .set_restart_state(HelperRestartState::Reconnected);
        }
        self.repaint_manager_if_dirty();
    }

    fn poll_helper_reconnect(&mut self, now: Instant) {
        if let Some(started_at) = self.pending_helper_reconnect {
            if now.saturating_duration_since(started_at) > Duration::from_secs(15) {
                self.pending_helper_reconnect = None;
                self.helper_reconnect_earliest = None;
                self.last_reconnect_probe = None;
                if std::mem::take(&mut self.user_initiated_restart) {
                    self.apps_manager.set_restart_state(HelperRestartState::Failed(
                        "timed out waiting for Hardware Helper".to_string(),
                    ));
                    self.repaint_manager_if_dirty();
                }
                return;
            }
            if self.helper_reconnect_earliest.is_some_and(|t| now < t) {
                return;
            }
            if self
                .last_reconnect_probe
                .is_some_and(|prev| now.saturating_duration_since(prev) < Duration::from_millis(200))
            {
                return;
            }
            self.last_reconnect_probe = Some(now);
            if self.mac_backend.poll_sidecar_reconnect()
                || (self.mac_backend.is_sidecar_connected()
                    && self.mac_backend.tcc_permissions_status().is_ok())
            {
                self.complete_helper_reconnect(now);
            }
        } else if !self.mac_backend.is_sidecar_connected() {
            // Unexpected helper exit (e.g. macOS "Quit & Reopen"): reconnect cleanly.
            self.pending_helper_reconnect = Some(now);
            self.helper_reconnect_earliest = Some(now);
            self.last_reconnect_probe = Some(now);
            if self.mac_backend.poll_sidecar_reconnect() {
                self.complete_helper_reconnect(now);
            }
        }
    }

    /// Toggle the shared Wayland "macOS Apps Manager" window (invoked by
    /// clicking the `StatusNotifierItem` tray icon).
    pub fn toggle_apps_manager(&mut self, now: Instant) {
        if self.apps_manager.is_open() {
            self.close_apps_manager();
        } else {
            self.show_apps_manager(now);
        }
    }

    pub fn close_apps_manager(&mut self) {
        self.apps_manager.close();
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.close_manager_window();
        }
    }

    /// Open the Apps Manager window directly onto `host_pid`'s live `AXMenuBar`
    /// inline menu popup (usable from both GNOME and KDE).
    pub fn open_app_menu_ui(&mut self, host_pid: i32, now: Instant) {
        self.show_apps_manager(now);
        let app_name = self
            .apps_manager
            .apps()
            .iter()
            .find(|a| a.pid == host_pid)
            .map(|a| a.name.clone())
            .or_else(|| {
                self.windows
                    .values()
                    .find(|w| w.host_pid == host_pid)
                    .map(|w| w.title.clone())
            })
            .unwrap_or_else(|| format!("PID {host_pid}"));
        let backend = &self.mac_backend;
        let (items, _, _) = self
            .menu_cache
            .get_or_refresh(host_pid, now, true, |pid| backend.get_menubar(pid));
        let menus = items.to_vec();
        self.apps_manager.open_menu_popup(host_pid, app_name, menus);
        self.repaint_manager_if_dirty();
    }

    fn repaint_manager_if_dirty(&mut self) {
        if !self.apps_manager.is_open() || !self.apps_manager.is_dirty() {
            return;
        }
        let Some(proxy) = self.proxy.as_mut() else {
            return;
        };
        if !proxy.is_manager_configured() {
            return;
        }
        let csd = proxy.manager_uses_csd();
        let w = self.apps_manager.width();
        let h = self.apps_manager.height();
        let bytes = self.apps_manager.render_argb8888(self.lifecycle.policies(), csd);
        if proxy.commit_manager_frame(w, h, &bytes).is_ok() {
            self.apps_manager.clear_dirty();
        }
    }

    /// Return running macOS apps merged with live Waycompose session
    /// infrastructure processes (`wc-macos-window-bridge`, `sv-guest`,
    /// `wc-compositor`, `wc-macos-hw-dbus`, `WaycomposeHardwareHelper`).
    pub fn list_running_apps_with_infra(&self) -> Vec<crate::macos_ax::RunningAppInfo> {
        let base = self.mac_backend.list_running_apps().unwrap_or_default();
        let mut infra = Vec::new();
        infra.push(collect_self_bridge_app_info());
        #[cfg(all(target_os = "macos", not(test)))]
        {
            let sidecar_sock = std::env::var("WC_HW_SIDECAR_SOCKET")
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty());
            infra.extend(collect_macos_infra_processes(
                std::process::id() as i32,
                self.session_id.as_deref(),
                sidecar_sock.as_deref(),
            ));
        }
        #[cfg(test)]
        {
            infra.extend(self.extra_infra_apps.iter().cloned());
        }
        merge_session_infra_processes(base, infra)
    }

    fn refresh_tray_menu(&mut self) {
        let apps = self.list_running_apps_with_infra();
        let perms = self.mac_backend.tcc_permissions_status().ok();
        if let Some(ref st) = perms {
            self.apps_manager.update_permissions(st.clone());
        }
        let (items, actions) = build_tray_menu(&apps, self.lifecycle.policies(), perms.as_ref());
        if items != self.tray_menu_items {
            self.tray_menu_rev = self.tray_menu_rev.wrapping_add(1).max(1);
        }
        self.tray_menu_items = items;
        self.tray_menu_actions = actions;
    }

    /// Dispatch extended D-Bus calls targeting `/MenuBar/<pid>`,
    /// `/StatusNotifierItem`, `/StatusNotifierMenu`, or
    /// `org.waycompose.MacWindowBridge.{OpenAppMenu, GetAppMenu, ShowAppsManager}`.
    pub fn handle_dbus_ext_call(&mut self, msg: &DbusMessage, now: Instant) -> Option<MenuDbusReply> {
        let path = msg.path.as_deref().unwrap_or("");
        let iface = msg.interface.as_deref().unwrap_or("");
        let member = msg.member.as_deref().unwrap_or("");

        // 1. `/MenuBar/<pid>` -> com.canonical.dbusmenu + org.gtk.Menus + org.gtk.Actions
        if let Some(host_pid) = parse_menubar_pid(path) {
            let force_refresh = member == "AboutToShow";
            let (items, rev, changed) = {
                let backend = &self.mac_backend;
                let (it, r, c) = self
                    .menu_cache
                    .get_or_refresh(host_pid, now, force_refresh, |pid| backend.get_menubar(pid));
                (it.to_vec(), r, c)
            };
            let (reply, actions) = dispatch_menu_dbus_call(msg, &items, rev, changed);
            for act in actions {
                let MenuActionRequest::PressItem { id } = act;
                if let Some(ax_path) = self.menu_cache.lookup_path(host_pid, id) {
                    let _ = self.mac_backend.press_menu_item(host_pid, &ax_path);
                    self.menu_cache.invalidate(host_pid);
                }
            }
            return Some(reply);
        }

        // 2. `/StatusNotifierItem` -> org.kde.StatusNotifierItem
        if path == SNI_OBJECT_PATH {
            let app_count = self
                .mac_backend
                .list_running_apps()
                .map(|a| a.len())
                .unwrap_or(self.apps_manager.apps().len());
            let needs_attention = match self.mac_backend.tcc_permissions_status() {
                Ok(st) => {
                    let missing = st.missing_critical();
                    self.apps_manager.update_permissions(st);
                    missing
                }
                Err(_) => self
                    .apps_manager
                    .permissions()
                    .is_some_and(|p| p.missing_critical()),
            };
            let (reply, action) = dispatch_sni_dbus_call(msg, app_count, needs_attention);
            if let Some(act) = action {
                match act {
                    SniAction::ToggleManager => self.toggle_apps_manager(now),
                    SniAction::OpenManager => self.show_apps_manager(now),
                }
            }
            return Some(reply);
        }

        // 3. `/StatusNotifierMenu` -> com.canonical.dbusmenu for the tray icon
        if path == STATUS_NOTIFIER_MENU_PATH {
            if member == "AboutToShow" || self.tray_menu_items.is_empty() {
                self.refresh_tray_menu();
            }
            let items = self.tray_menu_items.clone();
            let rev = self.tray_menu_rev;
            let (reply, actions) = dispatch_menu_dbus_call(msg, &items, rev, true);
            for act in actions {
                let MenuActionRequest::PressItem { id } = act;
                if let Some(tray_act) = self.tray_menu_actions.get(&id).cloned() {
                    match tray_act {
                        TrayMenuAction::OpenManager => self.show_apps_manager(now),
                        TrayMenuAction::OpenPermissionSettings { permission } => {
                            let _ = self.mac_backend.open_permission_settings(&permission);
                        }
                        TrayMenuAction::OpenAppMenu { pid } => self.open_app_menu_ui(pid, now),
                        TrayMenuAction::ReopenApp { bundle_id } => {
                            let _ = self.mac_backend.reopen_app(&bundle_id);
                            self.launched.insert(bundle_id.clone());
                            self.schedule_window_discovery(Some(bundle_id), None, now);
                        }
                        TrayMenuAction::CyclePolicy { bundle_id } => {
                            let _ = self.lifecycle.policies_mut().cycle(&bundle_id);
                            self.refresh_tray_menu();
                            self.apps_manager.mark_dirty();
                            self.repaint_manager_if_dirty();
                        }
                        TrayMenuAction::QuitApp { pid, force } => {
                            let _ = self.quit_app(pid, force);
                            self.refresh_tray_menu();
                        }
                    }
                }
            }
            return Some(reply);
        }

        // 4. Bridge convenience D-Bus methods on `/org/waycompose/MacWindowBridge`
        if path == DBUS_OBJECT_PATH && (iface == DBUS_INTERFACE || iface.is_empty()) {
            match member {
                "ShowAppsManager" => {
                    self.show_apps_manager(now);
                    return Some(MenuDbusReply::Return {
                        signature: None,
                        body: Vec::new(),
                    });
                }
                "OpenPermissionsChecklist" => {
                    self.open_permissions_checklist(now);
                    return Some(MenuDbusReply::Return {
                        signature: None,
                        body: Vec::new(),
                    });
                }
                "RestartHardwareHelper" => {
                    return match self.restart_hardware_helper(now) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(message) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message,
                        }),
                    };
                }
                "RestartService" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(service_id) = r.get_string() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "RestartService expects string service_id".to_string(),
                        });
                    };
                    return match self.restart_service(&service_id, now) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(message) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message,
                        }),
                    };
                }
                "OpenAppMenu" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(pid) = r.get_u32() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "OpenAppMenu expects u32 pid".to_string(),
                        });
                    };
                    self.open_app_menu_ui(pid as i32, now);
                    return Some(MenuDbusReply::Return {
                        signature: None,
                        body: Vec::new(),
                    });
                }
                "GetAppMenu" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(pid) = r.get_u32() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "GetAppMenu expects u32 pid".to_string(),
                        });
                    };
                    let backend = &self.mac_backend;
                    let (items, _, _) = self
                        .menu_cache
                        .get_or_refresh(pid as i32, now, false, |p| backend.get_menubar(p));
                    let json = encode_menu_nodes_json(items);
                    let mut w = DbusWriter::new_le();
                    w.put_string(&json);
                    return Some(MenuDbusReply::Return {
                        signature: Some("s"),
                        body: w.into_bytes(),
                    });
                }
                "GetPermissionsStatus" => {
                    return match self.mac_backend.tcc_permissions_status() {
                        Ok(status) => {
                            let json = status.to_json();
                            self.apps_manager.update_permissions(status);
                            let mut w = DbusWriter::new_le();
                            w.put_string(&json);
                            Some(MenuDbusReply::Return {
                                signature: Some("s"),
                                body: w.into_bytes(),
                            })
                        }
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("GetPermissionsStatus failed: {e}"),
                        }),
                    };
                }
                "OpenPermissionSettings" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(permission) = r.get_string() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "OpenPermissionSettings expects string permission".to_string(),
                        });
                    };
                    if !is_valid_tcc_permission(&permission) {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: format!("unknown tcc permission: {permission}"),
                        });
                    }
                    return match self.mac_backend.open_permission_settings(&permission) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("OpenPermissionSettings failed: {e}"),
                        }),
                    };
                }
                "SessionLogout" => {
                    let force = if msg.body.is_empty() {
                        false
                    } else {
                        let mut r = DbusReader::new(&msg.body, msg.endian);
                        match r.get_bool() {
                            Ok(v) => v,
                            Err(_) => {
                                return Some(MenuDbusReply::Error {
                                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                                    message: "SessionLogout expects optional boolean force"
                                        .to_string(),
                                });
                            }
                        }
                    };
                    let outcome = self.session_logout(force);
                    let json = outcome.to_json_reply();
                    let mut w = DbusWriter::new_le();
                    w.put_string(json.trim_end());
                    return Some(MenuDbusReply::Return {
                        signature: Some("s"),
                        body: w.into_bytes(),
                    });
                }
                "GetMacosDecorations" => {
                    let mut w = DbusWriter::new_le();
                    w.put_bool(self.macos_decorations_enabled());
                    return Some(MenuDbusReply::Return {
                        signature: Some("b"),
                        body: w.into_bytes(),
                    });
                }
                "SetMacosDecorations" => {
                    let mode = if msg.body.is_empty() {
                        "toggle".to_string()
                    } else {
                        let mut r = DbusReader::new(&msg.body, msg.endian);
                        match r.get_string() {
                            Ok(s) => s,
                            Err(_) => {
                                return Some(MenuDbusReply::Error {
                                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                                    message: "SetMacosDecorations expects string mode (\"on\", \"off\", or \"toggle\")"
                                        .to_string(),
                                });
                            }
                        }
                    };
                    let next = match parse_decoration_toggle_mode(
                        &mode,
                        self.macos_decorations_enabled(),
                    ) {
                        Ok(v) => v,
                        Err(err) => {
                            return Some(MenuDbusReply::Error {
                                name: "org.freedesktop.DBus.Error.InvalidArgs",
                                message: err,
                            });
                        }
                    };
                    let enabled = self.set_macos_decorations(next);
                    let mut w = DbusWriter::new_le();
                    w.put_bool(enabled);
                    return Some(MenuDbusReply::Return {
                        signature: Some("b"),
                        body: w.into_bytes(),
                    });
                }
                "LaunchWebKitBrowser" => {
                    let url = if msg.body.is_empty() {
                        None
                    } else {
                        let mut r = DbusReader::new(&msg.body, msg.endian);
                        match r.get_string() {
                            Ok(s) => {
                                let trimmed = s.trim();
                                if trimmed.is_empty() {
                                    None
                                } else {
                                    Some(trimmed.to_string())
                                }
                            }
                            Err(_) => {
                                return Some(MenuDbusReply::Error {
                                    name: "org.freedesktop.DBus.Error.InvalidArgs",
                                    message: "LaunchWebKitBrowser expects string url".to_string(),
                                });
                            }
                        }
                    };
                    return match self.launch_webkit_browser(url.as_deref()) {
                        Ok(_pid) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(message) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message,
                        }),
                    };
                }
                "ListRunningApps" => {
                    let apps = self.list_running_apps_with_infra();
                    let policies = self.lifecycle.policies();
                    let mut json = String::from("{\"apps\":[");
                    for (idx, app) in apps.iter().enumerate() {
                        if idx > 0 {
                            json.push(',');
                        }
                        let policy = policies.get(&app.bundle_id).as_str();
                        let is_prot = is_protected_system_app(&app.bundle_id, &app.name);
                        let restart_id = restartable_service_id(&app.bundle_id, &app.name);
                        let can_restart = restart_id.is_some();
                        json.push_str(&format!(
                            "{{\"pid\":{},\"bundle_id\":{},\"name\":{},\"bundle_path\":{},\"active\":{},\"hidden\":{},\"window_count\":{},\"phys_footprint_bytes\":{},\"resident_bytes\":{},\"compressed_swap_bytes\":{},\"cpu_time_ns\":{},\"close_policy\":\"{}\",\"is_protected\":{},\"can_restart\":{},\"restart_service_id\":{}}}",
                            app.pid,
                            json_escape(&app.bundle_id),
                            json_escape(&app.name),
                            match app.bundle_path.as_deref() {
                                Some(p) => json_escape(p),
                                None => "null".to_string(),
                            },
                            app.active,
                            app.hidden,
                            app.window_count,
                            app.phys_footprint_bytes,
                            app.resident_bytes,
                            app.compressed_swap_bytes,
                            app.cpu_time_ns,
                            policy,
                            is_prot,
                            can_restart,
                            match restart_id {
                                Some(sid) => json_escape(sid),
                                None => "null".to_string(),
                            },
                        ));
                    }
                    json.push_str("]}");
                    let mut w = DbusWriter::new_le();
                    w.put_string(&json);
                    return Some(MenuDbusReply::Return {
                        signature: Some("s"),
                        body: w.into_bytes(),
                    });
                }
                "ActivateApp" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(pid) = r.get_i32() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "ActivateApp expects i32 pid".to_string(),
                        });
                    };
                    return match self.mac_backend.activate_app(pid) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("ActivateApp failed: {e}"),
                        }),
                    };
                }
                "ReopenApp" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(bundle_id) = r.get_string() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "ReopenApp expects string bundle_id".to_string(),
                        });
                    };
                    return match self.mac_backend.reopen_app(&bundle_id) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("ReopenApp failed: {e}"),
                        }),
                    };
                }
                "CycleClosePolicy" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(bundle_id) = r.get_string() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "CycleClosePolicy expects string bundle_id".to_string(),
                        });
                    };
                    return match self.lifecycle.policies_mut().cycle(&bundle_id) {
                        Ok(next) => {
                            let mut w = DbusWriter::new_le();
                            w.put_string(next.as_str());
                            Some(MenuDbusReply::Return {
                                signature: Some("s"),
                                body: w.into_bytes(),
                            })
                        }
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("CycleClosePolicy failed: {e}"),
                        }),
                    };
                }
                "PressMenuItem" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(pid) = r.get_u32() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "PressMenuItem expects u32 pid".to_string(),
                        });
                    };
                    let Ok(path) = r.get_u32_array() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "PressMenuItem expects u32[] path".to_string(),
                        });
                    };
                    return match self.mac_backend.press_menu_item(pid as i32, &path) {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(e) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message: format!("PressMenuItem failed: {e}"),
                        }),
                    };
                }
                "GetSoleWmMode" => {
                    let mut w = DbusWriter::new_le();
                    w.put_bool(self.sole_wm_mode());
                    return Some(MenuDbusReply::Return {
                        signature: Some("b"),
                        body: w.into_bytes(),
                    });
                }
                "SetSoleWmMode" => {
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let Ok(enabled) = r.get_bool() else {
                        return Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.InvalidArgs",
                            message: "SetSoleWmMode expects bool enabled".to_string(),
                        });
                    };
                    let eff = self.set_sole_wm_mode(enabled);
                    let mut w = DbusWriter::new_le();
                    w.put_bool(eff);
                    return Some(MenuDbusReply::Return {
                        signature: Some("b"),
                        body: w.into_bytes(),
                    });
                }
                "QuitApp" | "ForceQuitApp" => {
                    let default_force = member == "ForceQuitApp";
                    let mut r = DbusReader::new(&msg.body, msg.endian);
                    let res = if msg
                        .signature
                        .as_deref()
                        .is_some_and(|sig| sig.starts_with('s'))
                    {
                        let Ok(bundle_id) = r.get_string() else {
                            return Some(MenuDbusReply::Error {
                                name: "org.freedesktop.DBus.Error.InvalidArgs",
                                message: format!("{member} expects string bundle_id"),
                            });
                        };
                        let force = if r.position() < msg.body.len() {
                            match r.get_bool() {
                                Ok(v) => v,
                                Err(_) => {
                                    return Some(MenuDbusReply::Error {
                                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                                        message: format!("{member} expects optional boolean force"),
                                    });
                                }
                            }
                        } else {
                            default_force
                        };
                        self.quit_app_by_bundle(&bundle_id, force).map(|_| ())
                    } else {
                        let Ok(pid) = r.get_i32() else {
                            return Some(MenuDbusReply::Error {
                                name: "org.freedesktop.DBus.Error.InvalidArgs",
                                message: format!("{member} expects pid (i32/u32)"),
                            });
                        };
                        let force = if r.position() < msg.body.len() {
                            match r.get_bool() {
                                Ok(v) => v,
                                Err(_) => {
                                    return Some(MenuDbusReply::Error {
                                        name: "org.freedesktop.DBus.Error.InvalidArgs",
                                        message: format!("{member} expects optional boolean force"),
                                    });
                                }
                            }
                        } else {
                            default_force
                        };
                        self.quit_app(pid, force)
                    };
                    return match res {
                        Ok(()) => Some(MenuDbusReply::Return {
                            signature: None,
                            body: Vec::new(),
                        }),
                        Err(message) => Some(MenuDbusReply::Error {
                            name: "org.freedesktop.DBus.Error.Failed",
                            message,
                        }),
                    };
                }
                _ => {}
            }
        }
        None
    }

    /// Correlate a `METHOD_RETURN` from `org.freedesktop.Notifications.Notify`.
    pub fn handle_dbus_method_return(&mut self, reply_serial: u32, msg: &DbusMessage) {
        let mut r = DbusReader::new(&msg.body, msg.endian);
        if let Ok(notif_id) = r.get_u32() {
            self.lifecycle.on_notify_reply(reply_serial, notif_id);
        }
    }

    /// Handle incoming D-Bus signals (`org.freedesktop.Notifications.ActionInvoked`
    /// and `NotificationClosed`) for background-app close prompts and startup
    /// missing-permissions notifications.
    pub fn handle_dbus_signal(&mut self, msg: &DbusMessage) {
        if let Some((notif_id, action_key)) = decode_action_invoked_signal(msg) {
            if let Some(resolution) = self.lifecycle.handle_action_invoked(notif_id, &action_key) {
                match resolution {
                    NotificationResolution::QuitApp { pid } => {
                        let _ = self.quit_app(pid, false);
                    }
                    NotificationResolution::KeepRunning => {}
                    NotificationResolution::OpenPermissionSettings { permission } => {
                        if !self.try_launch_native_apps_manager("permissions", Some(&permission)) {
                            self.open_permissions_checklist(Instant::now());
                            let _ = self.mac_backend.open_permission_settings(&permission);
                        }
                    }
                    NotificationResolution::OpenAppsManager => {
                        if !self.try_launch_native_apps_manager("permissions", None) {
                            self.open_permissions_checklist(Instant::now());
                        }
                    }
                }
            }
            self.apps_manager.mark_dirty();
            self.repaint_manager_if_dirty();
        } else if let Some((notif_id, _reason)) = decode_notification_closed_signal(msg) {
            self.lifecycle.handle_notification_closed(notif_id);
        }
    }

    pub fn display(&self) -> DisplayGeometry {
        self.display
    }

    pub fn set_display(&mut self, display: DisplayGeometry) {
        self.display = display;
        self.mac_backend.set_display_geometry(display);
    }

    /// Track the host KDE/GNOME compositor process PID so `AXMoved`/`AXResized`
    /// events on the host desktop `NSWindow` trigger live origin refresh (0 Hz polling).
    pub fn set_host_compositor_pid(&mut self, pid: i32) {
        if pid <= 0 || self.host_compositor_pid == Some(pid) {
            return;
        }
        self.host_compositor_pid = Some(pid);
        let _ = self.mac_backend.watch_pid(pid);
    }

    /// Returns `true` if the watched host compositor window emitted an AX
    /// move/resize event since the last check.
    pub fn take_host_origin_dirty(&mut self) -> bool {
        std::mem::replace(&mut self.host_origin_dirty, false)
    }

    /// Update the live host desktop content origin and immediately re-position
    /// all tracked visible macOS windows so embedded WebKit and pass-through
    /// apps stay locked to the KDE/GNOME window when it moves on macOS.
    pub fn update_display_origin(
        &mut self,
        display: DisplayGeometry,
        now: Instant,
    ) -> io::Result<bool> {
        let scale_changed = (self.display.scale - display.scale).abs() > 0.001;
        let changed = (self.display.kwin_origin_x - display.kwin_origin_x).abs() > 0.25
            || (self.display.kwin_origin_y - display.kwin_origin_y).abs() > 0.25
            || scale_changed
            || (self.display.primary_screen_height - display.primary_screen_height).abs() > 0.25;
        if !changed {
            return Ok(false);
        }
        self.display = display;
        self.mac_backend.set_display_geometry(display);

        let ids: Vec<u32> = self.windows.keys().copied().collect();
        for id in ids {
            let csd_h = self.csd_header_height_for(id);
            if let Some(&stage_rect) = self.staged_windows.get(&id) {
                if let Some(win) = self.windows.get_mut(&id) {
                    win.macos_rect = stage_rect;
                    if let Some(proxy) = self.proxy.as_mut() {
                        proxy.set_input_target(
                            id,
                            win.host_pid,
                            stage_rect,
                            csd_h,
                            self.display.scale,
                        );
                    }
                }
                continue;
            }
            let uses_hole = self.window_uses_hole(id);
            let update_info = self.windows.get_mut(&id).and_then(|win| {
                if win.minimized {
                    return None;
                }
                let effective = if uses_hole {
                    win.hole_geometry_update(false, csd_h).content_rect
                } else {
                    win.kwin_rect
                };
                let target_quartz = self.display.kwin_to_quartz(effective);
                win.macos_rect = target_quartz;
                win.last_kwin_push = Some(crate::geometry::SyncStamp {
                    at: now,
                    kwin_rect: effective,
                    macos_rect: target_quartz,
                    active: win.active,
                    minimized: win.minimized,
                });
                Some((win.host_pid, win.crop_top, target_quartz))
            });
            if let Some((host_pid, crop_top, target_quartz)) = update_info {
                let adjusted = if uses_hole {
                    apply_crop_top_to_quartz(target_quartz, crop_top)
                } else {
                    target_quartz
                };
                let _ = self.mac_backend.set_geometry(id, host_pid, adjusted);
                if let Some(proxy) = self.proxy.as_mut() {
                    proxy.set_input_target(id, host_pid, target_quartz, csd_h, self.display.scale);
                }
            }
        }
        if scale_changed {
            // Force SetHoles re-emission with the newly scaled host-window coordinates.
            self.last_emitted_holes.clear();
            self.emit_all_hole_updates_if_changed();
        }
        Ok(true)
    }

    /// Return the deduplicated, sorted list of native macOS PIDs currently
    /// hosted inside visible DRM hole-punch or embedded WebView windows
    /// (forwarded to `wc-compositor` so the hole-punched desktop canvas stays
    /// elevated only while a cutout window is active).
    pub fn hosted_pids(&self) -> Vec<i32> {
        let mut pids: Vec<i32> = self
            .windows
            .values()
            .filter(|w| {
                !w.minimized
                    && w.workspace_visible
                    && w.host_pid > 0
                    && self.window_uses_hole(w.cg_window_id)
            })
            .map(|w| w.host_pid)
            .collect();
        pids.sort_unstable();
        pids.dedup();
        pids
    }

    pub fn wayland_raw_fd(&self) -> Option<RawFd> {
        self.proxy.as_ref().map(|p| p.raw_fd())
    }

    /// Event-driven `AXObserver` + `NSWorkspace` wake pipe descriptor for
    /// zero-polling `libc::poll(timeout = -1)`.
    pub fn mac_event_fd(&self) -> Option<RawFd> {
        self.mac_backend.event_fd()
    }

    pub fn tracked_window_count(&self) -> usize {
        self.windows.len()
    }

    pub fn overview_active(&self) -> bool {
        self.overview_active
    }

    /// True iff at least one tracked window belongs to an external macOS
    /// process (not an in-process `--test-cocoa-window`).
    pub fn has_external_tracked_windows(&self) -> bool {
        self.windows
            .keys()
            .any(|&id| !self.mac_backend.is_in_process_window(id))
    }

    pub fn is_recording_active(&self) -> bool {
        self.recording_active
    }

    pub fn mac_backend(&self) -> &M {
        &self.mac_backend
    }

    pub fn mac_backend_mut(&mut self) -> &mut M {
        &mut self.mac_backend
    }

    pub fn capture_backend(&self) -> &C {
        &self.capture_backend
    }

    pub fn capture_backend_mut(&mut self) -> &mut C {
        &mut self.capture_backend
    }

    pub fn proxy(&self) -> Option<&WaylandProxyClient> {
        self.proxy.as_ref()
    }

    pub fn proxy_mut(&mut self) -> Option<&mut WaylandProxyClient> {
        self.proxy.as_mut()
    }

    /// Install a callback invoked on every [`HoleGeometryUpdate`] (e.g. to
    /// forward straight into `wc-compositor`'s `ToFace::SetHoles`).
    pub fn set_hole_callback<F>(&mut self, cb: F)
    where
        F: FnMut(HoleGeometryUpdate) + Send + 'static,
    {
        self.hole_callback = Some(Box::new(cb));
    }

    /// Drain all queued [`HoleGeometryUpdate`] messages produced since the last call.
    pub fn drain_hole_updates(&mut self) -> Vec<HoleGeometryUpdate> {
        std::mem::take(&mut self.pending_hole_updates)
    }

    /// Snapshot current hole geometry updates for all tracked windows (sorted by
    /// `cg_window_id` for deterministic forwarding to `ToFace::SetHoles`).
    pub fn current_holes(&self) -> Vec<HoleGeometryUpdate> {
        let mut ids: Vec<u32> = self.windows.keys().copied().collect();
        ids.sort_unstable_by_key(|id| {
            (
                self.windows
                    .get(id)
                    .is_none_or(|w| w.bundle_id != "org.waycompose.EmbeddedWebView"),
                *id,
            )
        });
        ids.into_iter()
            .filter_map(|id| {
                let win = self.windows.get(&id)?;
                let csd_h = self.csd_header_height_for(id);
                let hide_hole = self.overview_active || !self.window_uses_hole(id);
                Some(win.hole_geometry_update(hide_hole, csd_h))
            })
            .collect()
    }

    /// Drain pending `app_id`s that should be activated inside KWin/GNOME/COSMIC
    /// in response to native macOS focus transitions.
    pub fn drain_wm_activations(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_wm_activations)
    }

    fn enqueue_wm_activation(&mut self, app_id: String) {
        if self.pending_wm_activations.contains(&app_id) {
            return;
        }
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.cosmic_activate_app_id(&app_id);
        }
        self.pending_wm_activations.push(app_id);
    }

    pub fn window(&self, cg_window_id: u32) -> Option<&TrackedMacWindow> {
        self.windows.get(&cg_window_id)
    }

    pub fn window_by_app_id(&self, app_id: &str) -> Option<&TrackedMacWindow> {
        let id = self.resolve_id(None, Some(app_id))?;
        self.windows.get(&id)
    }

    pub fn windows(&self) -> impl Iterator<Item = &TrackedMacWindow> {
        self.windows.values()
    }

    fn resolve_id(&self, cg_window_id: Option<u32>, app_id: Option<&str>) -> Option<u32> {
        if let Some(id) = cg_window_id
            && self.windows.contains_key(&id)
        {
            return Some(id);
        }
        if let Some(app) = app_id {
            if let Some(&id) = self.app_id_index.get(app) {
                return Some(id);
            }
            let normalized = normalize_proxy_app_id(app);
            if let Some(&id) = self.app_id_index.get(&normalized) {
                return Some(id);
            }
            for (&id, win) in &self.windows {
                if normalize_proxy_app_id(&win.app_id) == normalized {
                    return Some(id);
                }
            }
        }
        None
    }

    fn csd_header_height_for(&self, cg_window_id: u32) -> i32 {
        self.proxy
            .as_ref()
            .map_or(0, |p| p.csd_header_height(cg_window_id))
    }

    fn emit_hole_update_if_changed(&mut self, cg_window_id: u32) {
        let csd_h = self.csd_header_height_for(cg_window_id);
        let hide_hole = self.overview_active || !self.window_uses_hole(cg_window_id);
        let Some(win) = self.windows.get(&cg_window_id) else {
            return;
        };
        let update = win.hole_geometry_update(hide_hole, csd_h);
        if self.last_emitted_holes.get(&cg_window_id) == Some(&update) {
            return;
        }
        self.last_emitted_holes.insert(cg_window_id, update.clone());
        if let Some(cb) = self.hole_callback.as_mut() {
            cb(update.clone());
        }
        self.pending_hole_updates.push(update);
    }

    fn emit_all_hole_updates_if_changed(&mut self) {
        let ids: Vec<u32> = self.windows.keys().copied().collect();
        for id in ids {
            self.emit_hole_update_if_changed(id);
        }
    }

    /// Register a native macOS window, attach an event-driven `AXObserver` for
    /// its `host_pid`, and create its Wayland `xdg_toplevel` proxy.
    ///
    /// Select presentation before publishing the initial hole.
    pub fn register_window(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: impl Into<String>,
        title: impl Into<String>,
        explicit_app_id: Option<&str>,
        initial_kwin_rect: Rect,
    ) -> io::Result<()> {
        let constraints = self
            .mac_backend
            .window_size_constraints(cg_window_id, host_pid)
            .unwrap_or_default();
        self.register_window_with_constraints(
            cg_window_id,
            host_pid,
            bundle_id,
            title,
            explicit_app_id,
            initial_kwin_rect,
            constraints,
        )
    }

    /// Register a native macOS window with explicit resizability / min / max size
    /// constraints, forwarding them immediately via `xdg_toplevel.set_min_size`
    /// and `xdg_toplevel.set_max_size`.
    #[allow(clippy::too_many_arguments)]
    pub fn register_window_with_constraints(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: impl Into<String>,
        title: impl Into<String>,
        explicit_app_id: Option<&str>,
        initial_kwin_rect: Rect,
        constraints: WindowSizeConstraints,
    ) -> io::Result<()> {
        if self.windows.contains_key(&cg_window_id) {
            self.unregister_window(cg_window_id)?;
        }
        let mut tracked = TrackedMacWindow::new(
            cg_window_id,
            host_pid,
            bundle_id,
            title,
            explicit_app_id,
            initial_kwin_rect,
            &self.display,
        );

        let will_use_hole = matches!(
            RenderMode::route(
                &tracked.bundle_id,
                self.drm_hole_punch_windows.contains(&cg_window_id)
                    || (host_pid > 0 && self.drm_hole_punch_pids.contains(&host_pid))
                    || self
                        .drm_hole_punch_bundles
                        .contains(&tracked.bundle_id.to_ascii_lowercase()),
            ),
            RenderMode::HolePunchDirect | RenderMode::EmbeddedWebView
        );
        tracked.crop_top = if will_use_hole {
            self.mac_backend.window_crop_top(cg_window_id, host_pid)
        } else {
            0.0
        };

        let proxy_constraints = self.logical_constraints(constraints);
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.create_window_with_constraints(
                tracked.cg_window_id,
                &tracked.app_id,
                &tracked.title,
                tracked.kwin_rect.width,
                tracked.kwin_rect.height,
                proxy_constraints,
            )?;
            if host_pid > 0 {
                let _ = proxy.set_window_appmenu(tracked.cg_window_id, host_pid);
            }
            let csd_h = proxy.csd_header_height(tracked.cg_window_id);
            if csd_h > 0 {
                tracked.corner_radius = CSD_CORNER_RADIUS as f32;
                let content_rect = Rect::new(
                    tracked.kwin_rect.x,
                    tracked.kwin_rect.y,
                    tracked.kwin_rect.width,
                    (tracked.kwin_rect.height - csd_h).max(1),
                );
                tracked.macos_rect = self.display.kwin_to_quartz(content_rect);
            }
        }

        if host_pid > 0 && !self.mac_backend.is_in_process_window(cg_window_id) {
            let _ = self.mac_backend.watch_pid(host_pid);
        }

        self.app_id_index
            .insert(tracked.app_id.clone(), tracked.cg_window_id);
        let id = tracked.cg_window_id;
        let tracked_bundle = tracked.bundle_id.clone();
        self.window_constraints.insert(id, constraints);
        self.windows.insert(id, tracked);
        self.clear_pending_discovery_for(&tracked_bundle, host_pid);
        self.sync_window_stage_placement(id);
        self.refresh_capture(id)?;
        self.emit_hole_update_if_changed(id);
        Ok(())
    }

    /// Unregister a window, restoring it onto the primary display if it was
    /// parked on the hidden virtual stage, stopping any capture, detaching its
    /// `AXObserver` if no sibling windows remain for that PID, emitting a hidden
    /// hole update, and destroying its Wayland proxy surface.
    pub fn unregister_window(&mut self, cg_window_id: u32) -> io::Result<()> {
        self.unregister_window_internal(cg_window_id, true)
    }

    fn unregister_window_internal(
        &mut self,
        cg_window_id: u32,
        restore_staged_if_alive: bool,
    ) -> io::Result<()> {
        let Some(removed) = self.windows.remove(&cg_window_id) else {
            return Ok(());
        };
        self.clear_glass_backdrop_for(cg_window_id);
        self.restage_attempts.remove(&cg_window_id);
        if let Some(staged_rect) = self.staged_windows.remove(&cg_window_id) {
            if restore_staged_if_alive {
                self.restore_staged_window_geometry(cg_window_id, removed.host_pid, staged_rect);
            }
            if self.staged_windows.is_empty() && self.virtual_stage.take().is_some() {
                self.mac_backend.release_virtual_stage();
                self.virtual_stage_probed = false;
                if let Some(proxy) = self.proxy.as_mut() {
                    proxy.set_virtual_stage(None);
                }
            }
        }
        self.pre_stage_origins.remove(&cg_window_id);
        if self.last_focused_hosted_wid == Some(cg_window_id)
            && !self.windows.values().any(|w| w.active && !w.minimized)
        {
            self.hand_back_focus_to_compositor_if_safe();
        }
        if self.app_id_index.get(&removed.app_id) == Some(&cg_window_id) {
            self.app_id_index.remove(&removed.app_id);
            if let Some(other) = self.windows.values().find(|w| w.app_id == removed.app_id) {
                self.app_id_index
                    .insert(other.app_id.clone(), other.cg_window_id);
            }
        }
        self.last_emitted_holes.remove(&cg_window_id);
        self.pending_initial_wm_activations.remove(&cg_window_id);
        self.window_constraints.remove(&cg_window_id);
        self.drm_hole_punch_windows.remove(&cg_window_id);
        self.capture_paused_errors.remove(&cg_window_id);
        self.pending_capture_retries.remove(&cg_window_id);
        self.capturing.remove(&cg_window_id);

        // Emit a final hidden hole update so `wc-compositor` immediately punches
        // back the closed region.
        let hidden = HoleGeometryUpdate {
            app_id: removed.app_id.clone(),
            content_rect: Rect::default(),
            corner_radius: 0.0,
            occluders: Vec::new(),
            visible: false,
        };
        if let Some(cb) = self.hole_callback.as_mut() {
            cb(hidden.clone());
        }
        self.pending_hole_updates.push(hidden);

        let pid_still_tracked = self
            .windows
            .values()
            .any(|w| w.host_pid == removed.host_pid);
        if !pid_still_tracked && removed.host_pid > 0 {
            let _ = self.mac_backend.unwatch_pid(removed.host_pid);
        }

        let _ = self.capture_backend.stop_capture(cg_window_id);
        if let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.destroy_window(cg_window_id);
        }
        Ok(())
    }

    /// Explicitly opt a bundle ID (e.g. `"com.apple.Safari"` for DRM playback)
    /// into or out of hole-punch cutout mode.
    pub fn set_drm_hole_punch_bundle(&mut self, bundle_id: &str, enabled: bool) -> io::Result<()> {
        let key = bundle_id.trim().to_ascii_lowercase();
        if key.is_empty() {
            return Ok(());
        }
        if enabled {
            self.drm_hole_punch_bundles.insert(key);
        } else {
            self.drm_hole_punch_bundles.remove(&key);
        }
        self.reapply_presentation_for_all()
    }

    /// Explicitly opt a single `CGWindowID` into or out of DRM hole-punch mode.
    pub fn set_drm_hole_punch_window(&mut self, cg_window_id: u32, enabled: bool) -> io::Result<()> {
        if enabled {
            self.drm_hole_punch_windows.insert(cg_window_id);
        } else {
            self.drm_hole_punch_windows.remove(&cg_window_id);
        }
        self.capture_paused_errors.remove(&cg_window_id);
        if self.windows.contains_key(&cg_window_id) {
            self.sync_window_stage_placement(cg_window_id);
            self.refresh_capture(cg_window_id)?;
            self.emit_hole_update_if_changed(cg_window_id);
        }
        Ok(())
    }

    /// Explicitly opt all windows of a native macOS PID into or out of DRM hole-punch mode.
    pub fn set_drm_hole_punch_pid(&mut self, host_pid: i32, enabled: bool) -> io::Result<()> {
        if host_pid <= 0 {
            return Ok(());
        }
        if enabled {
            self.drm_hole_punch_pids.insert(host_pid);
        } else {
            self.drm_hole_punch_pids.remove(&host_pid);
        }
        self.reapply_presentation_for_all()
    }

    /// True iff `cg_window_id` has been explicitly opted into DRM hole-punch cutout mode.
    pub fn is_drm_hole_punch(&self, cg_window_id: u32) -> bool {
        let Some(w) = self.windows.get(&cg_window_id) else {
            return false;
        };
        self.drm_hole_punch_windows.contains(&cg_window_id)
            || (w.host_pid > 0 && self.drm_hole_punch_pids.contains(&w.host_pid))
            || self
                .drm_hole_punch_bundles
                .contains(&w.bundle_id.to_ascii_lowercase())
    }

    fn window_uses_hole(&self, id: u32) -> bool {
        matches!(
            self.render_mode(id),
            Some(RenderMode::HolePunchDirect | RenderMode::EmbeddedWebView)
        )
    }

    fn reapply_presentation_for_all(&mut self) -> io::Result<()> {
        self.capture_paused_errors.clear();
        self.pending_capture_retries.clear();
        for id in self.windows.keys().copied().collect::<Vec<_>>() {
            self.sync_window_stage_placement(id);
            self.refresh_capture(id)?;
            self.emit_hole_update_if_changed(id);
        }
        Ok(())
    }

    /// Stop all active ScreenCaptureKit streams and restore any staged windows
    /// before releasing the virtual display (used during daemon shutdown).
    pub fn stop_all_captures(&mut self) -> io::Result<()> {
        self.capture_backend.stop_all()?;
        self.pending_capture_retries.clear();
        let ids: Vec<u32> = self.capturing.drain().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(w) = self.windows.get_mut(&id) {
                w.render_mode = ProxyMode::NoRenderPlane;
            }
            if let Some(proxy) = self.proxy.as_mut() {
                let _ = proxy.revert_to_no_render_plane(id);
            }
        }
        self.teardown_virtual_stage();
        Ok(())
    }

    pub fn render_mode(&self, id: u32) -> Option<RenderMode> {
        let w = self.windows.get(&id)?;
        let routed = RenderMode::route(&w.bundle_id, self.is_drm_hole_punch(id));
        if !self.holes_available
            && matches!(
                routed,
                RenderMode::HolePunchDirect | RenderMode::EmbeddedWebView
            )
        {
            Some(RenderMode::ZeroCopyScreenCapture)
        } else {
            Some(routed)
        }
    }

    fn effective_mode_label(&self, id: u32) -> Option<&'static str> {
        match self.render_mode(id)? {
            RenderMode::EmbeddedWebView => Some("embedded_webview"),
            RenderMode::HolePunchDirect => Some("hole_punch_drm"),
            RenderMode::ZeroCopyScreenCapture => None,
        }
    }

    fn refresh_capture(&mut self, id: u32) -> io::Result<()> {
        let csd_h = self.csd_header_height_for(id);
        let Some(w) = self.windows.get(&id) else {
            return Ok(());
        };
        // Capture only the native macOS window content (exclude both KWin's
        // outer SSD frame titlebar via `client_rect` and any 38px GNOME proxy
        // CSD headerbar so ScreenCaptureKit never letterboxes or restarts on
        // KWin SSD frame updates).
        let content_bounds = if w.client_rect.has_positive_size() {
            w.client_rect
        } else {
            w.kwin_rect
        };
        let size = (
            content_bounds.width.max(1),
            (content_bounds.height - csd_h).max(1),
        );
        let host_pid = w.host_pid;
        let macos_rect = w.macos_rect;
        let visible_for_capture = !w.minimized && w.workspace_visible;
        let mode = self.render_mode(id);
        let wanted = mode == Some(RenderMode::ZeroCopyScreenCapture)
            && visible_for_capture
            && !self.capture_paused_errors.contains(&id);
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_input_target(id, host_pid, macos_rect, csd_h, self.display.scale);
        }
        if self
            .capturing
            .get(&id)
            .is_some_and(|current| !wanted || *current != size)
        {
            self.capture_backend.stop_capture(id)?;
            self.capturing.remove(&id);
            self.windows
                .get_mut(&id)
                .ok_or(io::ErrorKind::NotFound)?
                .render_mode = ProxyMode::NoRenderPlane;
            if let Some(proxy) = self.proxy.as_mut() {
                proxy.revert_to_no_render_plane(id)?;
            }
        }
        if wanted && !self.capturing.contains_key(&id) {
            match self.capture_backend.start_capture(id, size.0, size.1) {
                Ok(CaptureStatus::Active) => {
                    self.capturing.insert(id, size);
                    self.windows
                        .get_mut(&id)
                        .ok_or(io::ErrorKind::NotFound)?
                        .render_mode = ProxyMode::ZeroCopyScreenRecord;
                }
                Ok(CaptureStatus::PermissionDenied | CaptureStatus::Unavailable | CaptureStatus::Idle)
                | Err(_) => {
                    // NEVER silently fall back to HolePunchDirect: keep the window
                    // in ZeroCopyScreenCapture with permission/unavailable status
                    // until Screen Recording permission is granted.
                }
            }
        }
        Ok(())
    }

    pub fn set_recording_active(&mut self, active: bool) -> io::Result<()> {
        self.recording_active = active;
        self.capture_paused_errors.clear();
        for id in self.windows.keys().copied().collect::<Vec<_>>() {
            self.refresh_capture(id)?;
            self.emit_hole_update_if_changed(id);
        }
        Ok(())
    }

    /// Apply a geometry/state update received from KWin or GNOME Shell.
    pub fn apply_kwin_geometry(
        &mut self,
        cg_window_id: u32,
        kwin_rect: Rect,
        active: bool,
        minimized: bool,
        now: Instant,
    ) -> io::Result<ReconcileAction> {
        self.apply_wm_window_state(
            cg_window_id,
            kwin_rect,
            None,
            None,
            None,
            None,
            active,
            minimized,
            now,
        )
    }

    /// Apply a full WM window state update (frame rect, optional inner client rect,
    /// occluders, workspace visibility, overview state, focus, minimized).
    #[allow(clippy::too_many_arguments)]
    pub fn apply_wm_window_state(
        &mut self,
        cg_window_id: u32,
        kwin_rect: Rect,
        client_rect: Option<Rect>,
        occluders: Option<Vec<Rect>>,
        workspace_visible: Option<bool>,
        overview_active: Option<bool>,
        active: bool,
        minimized: bool,
        now: Instant,
    ) -> io::Result<ReconcileAction> {
        if let Some(ov) = overview_active
            && self.overview_active != ov
        {
            self.overview_active = ov;
            self.emit_all_hole_updates_if_changed();
        }

        let csd_h = self.csd_header_height_for(cg_window_id);
        let uses_hole = self.window_uses_hole(cg_window_id);
        let resizable = self.window_size_constraints(cg_window_id).resizable;
        let (effective_kwin_rect, effective_client_rect) = if !resizable
            && let Some(existing) = self.windows.get(&cg_window_id)
        {
            // Never allow a compositor-proposed resize to alter a non-resizable
            // macOS window's dimensions; preserve position/state updates only.
            let locked_kwin = Rect::new(
                kwin_rect.x,
                kwin_rect.y,
                existing.kwin_rect.width,
                existing.kwin_rect.height,
            );
            let locked_client = client_rect.map(|cr| {
                Rect::new(
                    cr.x,
                    cr.y,
                    existing.client_rect.width,
                    existing.client_rect.height,
                )
            });
            (locked_kwin, locked_client)
        } else {
            (kwin_rect, client_rect)
        };
        let stage_opt = if !uses_hole
            && self.windows.contains_key(&cg_window_id)
            && !self.mac_backend.is_in_process_window(cg_window_id)
        {
            self.ensure_virtual_stage_cached()
        } else {
            None
        };
        let stage_target_rect = stage_opt.map(|stage| {
            let stage_size = effective_client_rect
                .filter(Rect::has_positive_size)
                .unwrap_or(effective_kwin_rect);
            self.compute_stage_rect(
                stage,
                cg_window_id,
                stage_size.width,
                stage_size.height,
            )
        });
        let (host_pid, crop_top, action, focus_changed, prev_macos_rect) = {
            let Some(win) = self.windows.get_mut(&cg_window_id) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown window id {cg_window_id}"),
                ));
            };
            let prev_active = win.active;
            let prev_macos_rect = win.macos_rect;
            if let Some(cr) = effective_client_rect {
                win.client_rect = cr.clamped_min_size(1, 1);
            } else {
                win.client_rect = effective_kwin_rect.clamped_min_size(1, 1);
            }
            if let Some(occ) = occluders {
                win.occluders = occ;
            }
            if let Some(vis) = workspace_visible {
                win.workspace_visible = vis;
            }
            let host_pid = win.host_pid;
            let crop_top = win.crop_top;
            let action = if let Some(stage_rect) = stage_target_rect {
                let new_kwin = effective_kwin_rect.clamped_min_size(1, 1);
                let already_staged = self.staged_windows.contains_key(&cg_window_id);
                let geometry_changed = !already_staged
                    || !stage_rect.approx_eq(
                        &win.macos_rect,
                        self.reconciler.config.position_epsilon_pts,
                        self.reconciler.config.size_epsilon_pts,
                    );
                let minimized_changed = minimized != win.minimized;
                let raise_focus = active && !win.active && !minimized;
                win.kwin_rect = new_kwin;
                win.macos_rect = stage_rect;
                win.active = active;
                win.minimized = minimized;
                if geometry_changed || minimized_changed || raise_focus {
                    win.last_kwin_push = Some(crate::geometry::SyncStamp {
                        at: now,
                        kwin_rect: new_kwin,
                        macos_rect: stage_rect,
                        active,
                        minimized,
                    });
                    ReconcileAction::ApplyToMacOs {
                        quartz: stage_rect,
                        geometry_changed,
                        minimized_changed,
                        minimized,
                        raise_focus,
                    }
                } else {
                    ReconcileAction::None
                }
            } else {
                // Align hole-punched / embedded WebKit windows directly to the
                // inner cutout rect below KWin's Breeze SSD titlebar or GNOME's
                // Adwaita CSD headerbar.
                let target_rect = if uses_hole {
                    win.hole_geometry_update(false, csd_h).content_rect
                } else if csd_h > 0 {
                    Rect::new(
                        effective_kwin_rect.x,
                        effective_kwin_rect.y + csd_h,
                        effective_kwin_rect.width,
                        (effective_kwin_rect.height - csd_h).max(1),
                    )
                } else {
                    effective_kwin_rect
                };
                let act = self.reconciler.on_kwin_update(
                    win,
                    target_rect,
                    active,
                    minimized,
                    &self.display,
                    now,
                );
                // Keep outer frame coordinates tracked alongside inner client_rect.
                if matches!(act, ReconcileAction::ApplyToMacOs { .. }) {
                    win.kwin_rect = effective_kwin_rect.clamped_min_size(1, 1);
                }
                act
            };
            (host_pid, crop_top, action, prev_active != active, prev_macos_rect)
        };

        if let ReconcileAction::ApplyToMacOs {
            quartz,
            geometry_changed,
            minimized_changed,
            minimized,
            raise_focus,
        } = action
        {
            if geometry_changed {
                let target_quartz = if uses_hole {
                    apply_crop_top_to_quartz(quartz, crop_top)
                } else {
                    quartz
                };
                if let Err(err) = self
                    .mac_backend
                    .set_geometry(cg_window_id, host_pid, target_quartz)
                {
                    if stage_target_rect.is_some()
                        && let Some(win) = self.windows.get_mut(&cg_window_id)
                    {
                        win.macos_rect = prev_macos_rect;
                    }
                    return Err(err);
                }
                // Runtime non-resizable / min-size / max-size detection: if the
                // compositor proposed a size change > 4pt on a window without prior
                // AX constraints, check macOS's actual post-resize bounds and publish
                // any enforced fixed/min/max constraints back via xdg_toplevel.
                let req_dw = target_quartz.width - prev_macos_rect.width;
                let req_dh = target_quartz.height - prev_macos_rect.height;
                if resizable
                    && prev_macos_rect.width >= 1.0
                    && prev_macos_rect.height >= 1.0
                    && (req_dw.abs() > 4.0 || req_dh.abs() > 4.0)
                    && let Ok(observed) =
                        self.mac_backend
                            .query_tracked_windows(&[cg_window_id], &[], &[])
                    && let Some(actual_info) = observed
                        .into_iter()
                        .find(|w| w.cg_window_id == cg_window_id)
                {
                    let actual = actual_info.quartz_rect;
                    if actual.width >= 1.0 && actual.height >= 1.0 {
                        let stayed_fixed = (actual.width - prev_macos_rect.width).abs() <= 2.0
                            && (actual.height - prev_macos_rect.height).abs() <= 2.0;
                        let mut updated_constraints = self.window_size_constraints(cg_window_id);
                        let mut constraints_changed = false;
                        if stayed_fixed {
                            updated_constraints.resizable = false;
                            constraints_changed = true;
                        } else {
                            if req_dw < -4.0 && actual.width > target_quartz.width + 2.0 {
                                let prev_min = updated_constraints.min_size.unwrap_or((0.0, 0.0));
                                updated_constraints.min_size =
                                    Some((prev_min.0.max(actual.width), prev_min.1));
                                constraints_changed = true;
                            }
                            if req_dh < -4.0 && actual.height > target_quartz.height + 2.0 {
                                let prev_min = updated_constraints.min_size.unwrap_or((0.0, 0.0));
                                updated_constraints.min_size =
                                    Some((prev_min.0, prev_min.1.max(actual.height)));
                                constraints_changed = true;
                            }
                            if req_dw > 4.0 && actual.width < target_quartz.width - 2.0 {
                                let prev_max = updated_constraints.max_size.unwrap_or((0.0, 0.0));
                                let mw = if prev_max.0 > 0.0 {
                                    prev_max.0.min(actual.width)
                                } else {
                                    actual.width
                                };
                                updated_constraints.max_size = Some((mw, prev_max.1));
                                constraints_changed = true;
                            }
                            if req_dh > 4.0 && actual.height < target_quartz.height - 2.0 {
                                let prev_max = updated_constraints.max_size.unwrap_or((0.0, 0.0));
                                let mh = if prev_max.1 > 0.0 {
                                    prev_max.1.min(actual.height)
                                } else {
                                    actual.height
                                };
                                updated_constraints.max_size = Some((prev_max.0, mh));
                                constraints_changed = true;
                            }
                        }
                        if constraints_changed {
                            self.window_constraints.insert(cg_window_id, updated_constraints);
                            let s = if self.display.scale.is_finite() && self.display.scale > 0.0 {
                                self.display.scale
                            } else {
                                1.0
                            };
                            let logical_w = (actual.width * s).round().max(1.0) as i32;
                            let logical_h = (actual.height * s).round().max(1.0) as i32;
                            let proxy_constraints = self.logical_constraints(updated_constraints);
                            if let Some(proxy) = self.proxy.as_mut() {
                                let _ = proxy.update_size_constraints(
                                    cg_window_id,
                                    proxy_constraints,
                                    logical_w,
                                    logical_h,
                                );
                            }
                            let eff_csd = self.csd_header_height_for(cg_window_id);
                            if let Some(win) = self.windows.get_mut(&cg_window_id) {
                                win.macos_rect = actual;
                                win.client_rect.width = logical_w;
                                win.client_rect.height = logical_h.saturating_add(eff_csd);
                                win.kwin_rect.width = logical_w;
                                win.kwin_rect.height = logical_h.saturating_add(eff_csd);
                            }
                        }
                    }
                }
            }
            if minimized_changed {
                self.mac_backend
                    .set_minimized(cg_window_id, host_pid, minimized)?;
            }
            if let Some(stage_rect) = stage_target_rect {
                self.staged_windows.insert(cg_window_id, stage_rect);
                self.restage_attempts.remove(&cg_window_id);
            } else if uses_hole {
                self.staged_windows.remove(&cg_window_id);
                self.clear_glass_backdrop_for(cg_window_id);
            }
            let focus_sync_eligible = self.window_eligible_for_focus_sync(cg_window_id);
            if raise_focus && !focus_sync_eligible {
                self.mac_backend.raise_and_focus(cg_window_id, host_pid)?;
            }
        } else if let Some(stage_rect) = stage_target_rect {
            self.staged_windows.insert(cg_window_id, stage_rect);
        } else if uses_hole {
            self.staged_windows.remove(&cg_window_id);
            self.clear_glass_backdrop_for(cg_window_id);
        }

        let focus_sync_eligible = self.window_eligible_for_focus_sync(cg_window_id);

        // Update or hide Liquid Glass compositor backdrop whenever a staged
        // window moves, resizes, minimizes, or changes workspace visibility.
        if stage_target_rect.is_some() {
            self.refresh_glass_backdrop(cg_window_id, now, false);
        }

        // Focus-synced macOS app activation (both DRM cutouts and staged zero-copy windows).
        if active && !minimized {
            if focus_sync_eligible {
                self.sync_focus_to_hosted_window(cg_window_id, host_pid);
            }
        } else if (self.last_focused_hosted_wid == Some(cg_window_id)
            || self.last_focused_hosted_pid == Some(host_pid))
            && !self.windows.values().any(|w| w.active && !w.minimized)
        {
            self.hand_back_focus_to_compositor_if_safe();
        }

        // Zero-polling clipboard check on focus transition.
        if focus_changed && let Some(proxy) = self.proxy.as_mut() {
            let _ = proxy.sync_host_clipboard_to_wayland();
        }

        // Clear any prior transient capture pause on resize/unminimize/focus.
        if !minimized {
            self.capture_paused_errors.remove(&cg_window_id);
        }

        self.refresh_capture(cg_window_id)?;
        self.emit_hole_update_if_changed(cg_window_id);
        Ok(action)
    }

    /// Close ONLY the requested proxied macOS window in response to KWin/GNOME
    /// closing it, then evaluate the per-bundle last-window-closed policy if no
    /// sibling windows remain tracked for that app.
    pub fn handle_kwin_close(&mut self, cg_window_id: u32) -> io::Result<()> {
        let (host_pid, bundle_id) = self
            .windows
            .get(&cg_window_id)
            .map(|w| (w.host_pid, w.bundle_id.clone()))
            .unwrap_or((0, String::new()));
        self.restore_staged_window_before_close(cg_window_id);
        let _ = self.mac_backend.close_window(cg_window_id, host_pid);
        self.unregister_window_internal(cg_window_id, false)?;

        if host_pid > 0 && !bundle_id.is_empty() {
            let remaining = self
                .windows
                .values()
                .filter(|w| w.host_pid == host_pid || w.bundle_id == bundle_id)
                .count();
            if remaining == 0
                && let Ok(running) = self.mac_backend.list_running_apps()
                && let Some(decision) =
                    self.lifecycle
                        .evaluate_last_window_closed(&bundle_id, host_pid, remaining, &running)
            {
                match decision {
                    LastWindowDecision::Quit { pid } => {
                        let _ = self.quit_app(pid, false);
                    }
                    LastWindowDecision::Keep => {}
                    LastWindowDecision::NotifyAsk {
                        pid,
                        bundle_id,
                        app_name,
                    } => {
                        self.pending_notify_asks.push((pid, bundle_id, app_name));
                    }
                }
            }
        }
        Ok(())
    }

    /// Handle one decoded D-Bus event by dispatching it into the bridge command handler.
    pub fn handle_dbus_event(&mut self, event: DbusBridgeEvent, now: Instant) -> String {
        self.handle_ipc(Ok(event.into()), now)
    }

    fn discover_bundle(&mut self, bundle: &str, now: Instant) -> io::Result<()> {
        self.mac_backend.watch_bundle(bundle);
        let mut matching_pids = Vec::new();
        if let Ok(apps) = self.mac_backend.list_running_apps() {
            for app in apps {
                if app.pid > 0 && app.bundle_id.eq_ignore_ascii_case(bundle) {
                    let _ = self.mac_backend.watch_pid(app.pid);
                    matching_pids.push(app.pid);
                }
            }
        }
        let filter = [bundle.to_owned()];
        for info in self.mac_backend.list_windows(&matching_pids, &filter)? {
            let matches = info.bundle_id.eq_ignore_ascii_case(bundle)
                || matching_pids.contains(&info.host_pid);
            if matches && info.on_screen && !should_ignore_aux_window(&info) {
                self.handle_macos_event(
                    MacOsEvent::WindowCreated { info },
                    &matching_pids,
                    &filter,
                    now,
                )?;
            }
        }
        Ok(())
    }

    fn discover_pid(&mut self, host_pid: i32, now: Instant) -> io::Result<()> {
        if host_pid <= 0 {
            return Ok(());
        }
        let pids = [host_pid];
        for info in self.mac_backend.list_windows(&pids, &[])? {
            if info.host_pid == host_pid && info.on_screen && !should_ignore_aux_window(&info) {
                self.handle_macos_event(MacOsEvent::WindowCreated { info }, &pids, &[], now)?;
            }
        }
        Ok(())
    }

    fn open_webkit(&mut self, url: &str) -> io::Result<(u32, i32)> {
        let rect = Rect::new(80, 80, 1024, 720);
        let id = self.mac_backend.open_webkit(url, self.display, rect)?;
        let pid = std::process::id() as i32;
        if let Err(err) = self.register_window(
            id,
            pid,
            crate::macos_ax::WEBKIT_ID,
            "Safari WebKit (Embedded)",
            None,
            rect,
        ) {
            let _ = self.handle_kwin_close(id);
            return Err(err);
        }
        Ok((id, pid))
    }

    /// Handle one raw JSON-lines IPC line, supporting `{"cmd":"session_logout"}`
    /// (with optional `"force"`, `"session_id"`, and `"grace_ms"` fields),
    /// `{"cmd":"set_macos_decorations"}`, and `{"cmd":"get_macos_decorations"}`
    /// before delegating standard messages to [`Self::handle_ipc`].
    pub fn handle_ipc_line(&mut self, line: &str, now: Instant) -> String {
        if let Ok(JsonValue::Object(obj)) = parse_json(line.trim())
            && let Some(cmd) = obj.get("cmd").and_then(JsonValue::as_str)
        {
            match cmd {
                "session_logout" | "session_logout_force" => {
                    let force = if cmd == "session_logout_force" {
                        true
                    } else {
                        obj.get("force")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false)
                    };
                    let session_id = obj.get("session_id").and_then(JsonValue::as_str);
                    let grace = obj
                        .get("grace_ms")
                        .and_then(JsonValue::as_u32)
                        .map(|ms| Duration::from_millis(u64::from(ms)));
                    return self
                        .perform_session_logout(session_id, force, grace)
                        .to_json_reply();
                }
                "get_macos_decorations" => {
                    return format_ok_reply(&format!(
                        "\"decorations_enabled\":{}",
                        self.macos_decorations_enabled()
                    ));
                }
                "get_sole_wm_mode" => {
                    return format_ok_reply(&format!("\"sole_wm_mode\":{}", self.sole_wm_mode()));
                }
                "set_sole_wm_mode" => {
                    let Some(enabled) = obj.get("enabled").and_then(JsonValue::as_bool) else {
                        return format_err_reply(
                            "set_sole_wm_mode 'enabled' must be a boolean",
                        );
                    };
                    let effective = self.set_sole_wm_mode(enabled);
                    return format_ok_reply(&format!("\"sole_wm_mode\":{effective}"));
                }
                "set_macos_decorations" => {
                    let current = self.macos_decorations_enabled();
                    let next = if let Some(mode_val) = obj.get("mode") {
                        let Some(mode_str) = mode_val.as_str() else {
                            return format_err_reply(
                                "set_macos_decorations 'mode' must be a string",
                            );
                        };
                        match parse_decoration_toggle_mode(mode_str, current) {
                            Ok(v) => v,
                            Err(err) => return format_err_reply(&err),
                        }
                    } else if let Some(enabled_val) = obj.get("enabled") {
                        let Some(flag) = enabled_val.as_bool() else {
                            return format_err_reply(
                                "set_macos_decorations 'enabled' must be a boolean",
                            );
                        };
                        flag
                    } else {
                        !current
                    };
                    let enabled = self.set_macos_decorations(next);
                    return format_ok_reply(&format!("\"decorations_enabled\":{enabled}"));
                }
                "quit_app" | "force_quit_app" => {
                    let force = if cmd == "force_quit_app" {
                        true
                    } else {
                        obj.get("force")
                            .and_then(JsonValue::as_bool)
                            .unwrap_or(false)
                    };
                    let bundle_id = obj
                        .get("bundle_id")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("");
                    let name = obj.get("name").and_then(JsonValue::as_str).unwrap_or("");
                    if is_protected_system_app(bundle_id, name) {
                        return format_err_reply(PROTECTED_SYSTEM_APP_ERR);
                    }
                    let pid_opt = obj
                        .get("pid")
                        .or_else(|| obj.get("host_pid"))
                        .and_then(JsonValue::as_i32);
                    if let Some(pid) = pid_opt {
                        return match self.quit_app(pid, force) {
                            Ok(()) => format_ok_reply(&format!("\"pid\":{pid},\"force\":{force}")),
                            Err(err) => format_err_reply(&err),
                        };
                    }
                    if !bundle_id.trim().is_empty() {
                        return match self.quit_app_by_bundle(bundle_id, force) {
                            Ok(pid) => format_ok_reply(&format!("\"pid\":{pid},\"force\":{force}")),
                            Err(err) => format_err_reply(&err),
                        };
                    }
                    return format_err_reply("quit_app requires 'pid' or 'bundle_id'");
                }
                _ => {}
            }
        }
        self.handle_ipc(IpcMessage::parse_line(line), now)
    }

    /// Handle one parsed JSON-lines IPC message and return the JSON reply line.
    pub fn handle_ipc(&mut self, msg: Result<IpcMessage, String>, now: Instant) -> String {
        let msg = match msg {
            Ok(m) => m,
            Err(e) if e == "unknown IPC cmd \"session_logout\"" => {
                return self
                    .perform_session_logout(None, false, None)
                    .to_json_reply();
            }
            Err(e) if e == "unknown IPC cmd \"session_logout_force\"" => {
                return self
                    .perform_session_logout(None, true, None)
                    .to_json_reply();
            }
            Err(e) => return format_err_reply(&e),
        };
        match msg {
            IpcMessage::WatchBundle {
                bundle_id,
                drm_hole_punch,
            } => {
                if drm_hole_punch {
                    let _ = self.set_drm_hole_punch_bundle(&bundle_id, true);
                }
                self.launched.insert(bundle_id.clone());
                self.mac_backend.watch_bundle(&bundle_id);
                let res = self.discover_bundle(&bundle_id, now);
                if !self.has_tracked_window_for(Some(&bundle_id), None) {
                    self.schedule_window_discovery(Some(bundle_id), None, now);
                } else if let Some(app_id) = self
                    .windows
                    .values()
                    .find(|w| w.bundle_id.eq_ignore_ascii_case(&bundle_id))
                    .map(|w| w.app_id.clone())
                {
                    self.enqueue_wm_activation(app_id);
                }
                match res {
                    Ok(()) => format_ok_reply(""),
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::SetDrmHolePunch {
                bundle_id,
                cg_window_id,
                host_pid,
                enabled,
            } => {
                if let Some(bundle) = bundle_id.as_deref()
                    && let Err(e) = self.set_drm_hole_punch_bundle(bundle, enabled)
                {
                    return format_err_reply(&e.to_string());
                }
                if let Some(wid) = cg_window_id
                    && let Err(e) = self.set_drm_hole_punch_window(wid, enabled)
                {
                    return format_err_reply(&e.to_string());
                }
                if let Some(pid) = host_pid
                    && let Err(e) = self.set_drm_hole_punch_pid(pid, enabled)
                {
                    return format_err_reply(&e.to_string());
                }
                format_ok_reply(&format!("\"enabled\":{enabled}"))
            }
            IpcMessage::OpenWebKit { url } => match self.open_webkit(&url) {
                Ok((id, pid)) => {
                    format_ok_reply(&format!("\"host_pid\":{pid},\"cg_window_id\":{id}"))
                }
                Err(e) => format_err_reply(&e.to_string()),
            },
            IpcMessage::LaunchWebKitBrowser { url } => {
                match self.launch_webkit_browser(url.as_deref()) {
                    Ok(pid) => format_ok_reply(&format!("\"pid\":{pid}")),
                    Err(e) => format_err_reply(&e),
                }
            }
            IpcMessage::ShowAppsManager => {
                self.show_apps_manager(now);
                format_ok_reply("\"open\":true")
            }
            IpcMessage::OpenPermissionsChecklist => {
                self.open_permissions_checklist(now);
                format_ok_reply("\"open\":true,\"tab\":\"permissions\"")
            }
            IpcMessage::RestartHelper => match self.restart_hardware_helper(now) {
                Ok(()) => format_ok_reply("\"restarting\":true"),
                Err(e) => format_err_reply(&e),
            },
            IpcMessage::OpenAppMenu { host_pid } => {
                self.open_app_menu_ui(host_pid, now);
                format_ok_reply(&format!("\"host_pid\":{host_pid}"))
            }
            IpcMessage::GetAppMenu { host_pid } => {
                let backend = &self.mac_backend;
                let (items, _, _) = self
                    .menu_cache
                    .get_or_refresh(host_pid, now, false, |pid| backend.get_menubar(pid));
                let json = encode_menu_nodes_json(items);
                format_ok_reply(&format!("\"items\":{json}"))
            }
            IpcMessage::GetPermissions => match self.mac_backend.tcc_permissions_status() {
                Ok(status) => {
                    let perms_json = status.to_json();
                    let extra = format!(
                        "\"accessibility\":{},\"screen_recording\":{},\"location\":{},\"bluetooth\":{},\"camera\":{},\"permissions\":{perms_json}",
                        json_escape(status.accessibility.as_str()),
                        json_escape(status.screen_recording.as_str()),
                        json_escape(status.location.as_str()),
                        json_escape(status.bluetooth.as_str()),
                        json_escape(status.camera.as_str()),
                    );
                    self.apps_manager.update_permissions(status);
                    format_ok_reply(&extra)
                }
                Err(e) => format_err_reply(&e.to_string()),
            },
            IpcMessage::WatchPid {
                host_pid,
                is_print_dialog,
            } => {
                self.watched_pids.insert(host_pid);
                if is_print_dialog {
                    self.print_dialog_pids.insert(host_pid);
                }
                let _ = self.mac_backend.watch_pid(host_pid);
                let res = self.discover_pid(host_pid, now);
                if !self.has_tracked_window_for(None, Some(host_pid)) {
                    self.schedule_window_discovery(None, Some(host_pid), now);
                }
                match res {
                    Ok(()) => format_ok_reply(&format!("\"host_pid\":{host_pid}")),
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::NotifyPrintFallback { missing } => {
                let status = self
                    .mac_backend
                    .tcc_permissions_status()
                    .unwrap_or_else(|_| {
                        let has = |key: &str| missing.iter().any(|m| m == key);
                        let acc_missing = missing.is_empty() || has("accessibility");
                        let scr_missing = missing.is_empty() || has("screen_recording");
                        TccPermissionsStatus {
                            accessibility: if acc_missing {
                                TccPermissionState::Denied
                            } else {
                                TccPermissionState::Granted
                            },
                            screen_recording: if scr_missing {
                                TccPermissionState::Denied
                            } else {
                                TccPermissionState::Granted
                            },
                            location: TccPermissionState::Granted,
                            bluetooth: TccPermissionState::Granted,
                            camera: TccPermissionState::Granted,
                            helper_app_path: "WaycomposeHardwareHelper.app".to_string(),
                        }
                    });
                let helper_label = if status.helper_app_path.is_empty() {
                    "WaycomposeHardwareHelper.app".to_string()
                } else {
                    status.helper_app_path.clone()
                };
                self.apps_manager.update_permissions(status.clone());
                self.lifecycle.stash_startup_permissions_status(status);
                self.pending_notify_asks.push((
                    0,
                    PRINT_FALLBACK_NOTIFY_SENTINEL.to_string(),
                    helper_label,
                ));
                format_ok_reply("\"notified\":true")
            }
            IpcMessage::ActiveWindowChanged {
                pid,
                app_id,
                caption,
                is_mac_proxy,
            } => {
                self.forward_window_focus(pid, &app_id, &caption, is_mac_proxy);
                if is_mac_proxy {
                    if let Some(id) = self.resolve_id(None, Some(&app_id)) {
                        let target_info = self
                            .windows
                            .get(&id)
                            .filter(|w| !w.minimized)
                            .map(|w| w.host_pid);
                        if let Some(host_pid) = target_info {
                            for (&wid, win) in &mut self.windows {
                                win.active = wid == id;
                            }
                            if self.window_eligible_for_focus_sync(id) {
                                self.sync_focus_to_hosted_window(id, host_pid);
                            }
                        }
                    }
                } else {
                    for win in self.windows.values_mut() {
                        win.active = false;
                    }
                    self.hand_back_focus_to_compositor_if_safe();
                }
                format_ok_reply("")
            }
            IpcMessage::HostFocus { active } => {
                self.forward_host_focus(active);
                format_ok_reply(&format!("\"active\":{active}"))
            }
            IpcMessage::GetMacosDecorations => format_ok_reply(&format!(
                "\"decorations_enabled\":{}",
                self.macos_decorations_enabled()
            )),
            IpcMessage::SetMacosDecorations { mode } => {
                let current = self.macos_decorations_enabled();
                let next = match parse_decoration_toggle_mode(&mode, current) {
                    Ok(v) => v,
                    Err(err) => return format_err_reply(&err),
                };
                let enabled = self.set_macos_decorations(next);
                format_ok_reply(&format!("\"decorations_enabled\":{enabled}"))
            }
            IpcMessage::UpdateBackdrop {
                cg_window_id,
                app_id,
                shm_path,
                iosurface_id,
                pw,
                ph,
                stride,
                clear,
            } => {
                let target_id = if cg_window_id.is_some() || app_id.is_some() {
                    match self.resolve_id(cg_window_id, app_id.as_deref()) {
                        Some(id) => Some(id),
                        None => return format_err_reply("window not tracked"),
                    }
                } else {
                    None
                };
                if clear {
                    if let Some(id) = target_id {
                        if let Some(st) = self.glass_backdrops.get_mut(&id) {
                            st.explicit_source = None;
                        }
                        self.clear_glass_backdrop_for(id);
                    } else {
                        self.desktop_backdrop = None;
                        let ids: Vec<u32> = self.staged_windows.keys().copied().collect();
                        for id in ids {
                            self.clear_glass_backdrop_for(id);
                        }
                    }
                    return format_ok_reply("\"cleared\":true");
                }
                let src = BackdropSource {
                    shm_path,
                    iosurface_id,
                    pw,
                    ph,
                    stride,
                };
                if let Some(id) = target_id {
                    self.glass_backdrops
                        .entry(id)
                        .or_default()
                        .explicit_source = Some(src);
                    self.refresh_glass_backdrop(id, now, true);
                    format_ok_reply(&format!("\"cg_window_id\":{id},\"updated\":true"))
                } else {
                    self.desktop_backdrop = Some(src);
                    let mut ids: Vec<u32> = self.staged_windows.keys().copied().collect();
                    ids.sort_unstable();
                    for id in &ids {
                        self.refresh_glass_backdrop(*id, now, true);
                    }
                    format_ok_reply(&format!("\"updated_windows\":{}", ids.len()))
                }
            }
            IpcMessage::Ping => format_ok_reply("\"pong\":true"),
            IpcMessage::SetKwinOrigin {
                x,
                y,
                scale,
                screen_height,
            } => {
                let next = DisplayGeometry::new(
                    x,
                    y,
                    scale.unwrap_or(self.display.scale),
                    screen_height.unwrap_or(self.display.primary_screen_height),
                );
                let _ = self.update_display_origin(next, now);
                format_ok_reply(&format!(
                    "\"origin\":{{\"x\":{:.2},\"y\":{:.2},\"scale\":{:.2},\"screen_height\":{:.2}}}",
                    self.display.kwin_origin_x,
                    self.display.kwin_origin_y,
                    self.display.scale,
                    self.display.primary_screen_height
                ))
            }
            IpcMessage::RegisterWindow {
                cg_window_id,
                host_pid,
                bundle_id,
                title,
                app_id,
                rect,
                drm_hole_punch,
            } => {
                if drm_hole_punch {
                    self.drm_hole_punch_windows.insert(cg_window_id);
                }
                match self.register_window(
                    cg_window_id,
                    host_pid,
                    bundle_id,
                    title,
                    app_id.as_deref(),
                    rect,
                ) {
                    Ok(()) => {
                        let st = self.capture_backend.status(cg_window_id).as_str();
                        let mode_label = self.effective_mode_label(cg_window_id);
                        let Some(window) = self.windows.get(&cg_window_id) else {
                            return format_err_reply("window not found");
                        };
                        let wjson = format_window_json(window, mode_label, st);
                        format_ok_reply(&format!("\"window\":{wjson}"))
                    }
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::UnregisterWindow { cg_window_id } => {
                match self.unregister_window(cg_window_id) {
                    Ok(()) => format_ok_reply(""),
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::GeometryEvent {
                app_id,
                cg_window_id,
                rect,
                client_rect,
                occluders,
                workspace_visible,
                overview_active,
                active,
                minimized,
            } => {
                let Some(id) = self.resolve_id(cg_window_id, app_id.as_deref()) else {
                    return format_err_reply("window not tracked");
                };
                let occ_opt = if occluders.is_empty() && client_rect.is_none() {
                    None
                } else {
                    Some(occluders)
                };
                match self.apply_wm_window_state(
                    id,
                    rect,
                    client_rect,
                    occ_opt,
                    workspace_visible,
                    overview_active,
                    active,
                    minimized,
                    now,
                ) {
                    Ok(action) => {
                        let applied = matches!(action, ReconcileAction::ApplyToMacOs { .. });
                        format_ok_reply(&format!("\"cg_window_id\":{id},\"applied\":{applied}"))
                    }
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::ClosedEvent {
                app_id,
                cg_window_id,
            } => {
                let Some(id) = self.resolve_id(cg_window_id, app_id.as_deref()) else {
                    return format_err_reply("window not tracked");
                };
                match self.handle_kwin_close(id) {
                    Ok(()) => format_ok_reply(&format!("\"closed\":{id}")),
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::ActivateWindow {
                app_id,
                cg_window_id,
            } => {
                let Some(id) = self.resolve_id(cg_window_id, app_id.as_deref()) else {
                    return format_err_reply("window not tracked");
                };
                let (host_pid, canonical) = match self.windows.get_mut(&id) {
                    Some(w) => {
                        w.active = true;
                        w.minimized = false;
                        (w.host_pid, w.app_id.clone())
                    }
                    None => return format_err_reply("window not tracked"),
                };
                if self.window_eligible_for_focus_sync(id) {
                    self.sync_focus_to_hosted_window(id, host_pid);
                } else if let Err(e) = self.mac_backend.raise_and_focus(id, host_pid) {
                    return format_err_reply(&e.to_string());
                }
                let _ = self.refresh_capture(id);
                self.enqueue_wm_activation(canonical);
                self.emit_hole_update_if_changed(id);
                format_ok_reply(&format!("\"activated\":{id}"))
            }
            IpcMessage::RecordingEvent { active } | IpcMessage::SetRecording { active } => {
                match self.set_recording_active(active) {
                    Ok(()) => format_ok_reply(&format!(
                        "\"recording\":{},\"active_captures\":{}",
                        self.recording_active,
                        self.capture_backend.active_capture_count()
                    )),
                    Err(e) => format_err_reply(&e.to_string()),
                }
            }
            IpcMessage::ListWindows => {
                let mut ids: Vec<u32> = self.windows.keys().copied().collect();
                ids.sort_unstable();
                let items: Vec<String> = ids
                    .into_iter()
                    .filter_map(|id| {
                        let st = self.capture_backend.status(id).as_str();
                        let mode_label = self.effective_mode_label(id);
                        Some(format_window_json(self.windows.get(&id)?, mode_label, st))
                    })
                    .collect();
                format_ok_reply(&format!(
                    "\"recording\":{},\"windows\":[{}]",
                    self.recording_active,
                    items.join(",")
                ))
            }
            IpcMessage::GetWindowState {
                cg_window_id,
                app_id,
            } => {
                let Some(id) = self.resolve_id(cg_window_id, app_id.as_deref()) else {
                    return format_err_reply("window not found");
                };
                let st = self.capture_backend.status(id).as_str();
                let mode_label = self.effective_mode_label(id);
                let Some(window) = self.windows.get(&id) else {
                    return format_err_reply("window not found");
                };
                let wjson = format_window_json(window, mode_label, st);
                format_ok_reply(&format!("\"window\":{wjson}"))
            }
        }
    }

    /// Execute an action emitted by [`AppsManagerUi::on_click`], enforcing
    /// Waycompose system-app protection on [`ManagerUiAction::QuitApp`].
    pub fn handle_manager_action(
        &mut self,
        action: ManagerUiAction,
        serial: u32,
        now: Instant,
    ) -> Result<(), String> {
        match action {
            ManagerUiAction::ToggleMacosDecorations => {
                self.toggle_macos_decorations();
                Ok(())
            }
            ManagerUiAction::OpenPermissionSettings { permission } => {
                let _ = self.mac_backend.open_permission_settings(&permission);
                Ok(())
            }
            ManagerUiAction::RestartHelper => self.restart_hardware_helper(now),
            ManagerUiAction::RestartService { service_id } => {
                self.restart_service(&service_id, now)
            }
            ManagerUiAction::OpenAppMenu { pid, app_name } => {
                let backend = &self.mac_backend;
                let (items, _, _) = self
                    .menu_cache
                    .get_or_refresh(pid, now, true, |p| backend.get_menubar(p));
                let menus = items.to_vec();
                self.apps_manager.open_menu_popup(pid, app_name, menus);
                Ok(())
            }
            ManagerUiAction::PressMenuItem { pid, path } => {
                let _ = self.mac_backend.press_menu_item(pid, &path);
                self.menu_cache.invalidate(pid);
                Ok(())
            }
            ManagerUiAction::ReopenApp { bundle_id } => {
                let _ = self.mac_backend.reopen_app(&bundle_id);
                self.launched.insert(bundle_id.clone());
                self.schedule_window_discovery(Some(bundle_id), None, now);
                Ok(())
            }
            ManagerUiAction::CyclePolicy { bundle_id } => {
                let _ = self.lifecycle.policies_mut().cycle(&bundle_id);
                self.apps_manager.sync_policies(self.lifecycle.policies());
                self.apps_manager.mark_dirty();
                Ok(())
            }
            ManagerUiAction::QuitApp { pid, force } => {
                self.quit_app(pid, force)?;
                let apps = self.list_running_apps_with_infra();
                self.apps_manager.update_apps(apps, now);
                Ok(())
            }
            ManagerUiAction::CloseWindow => {
                self.close_apps_manager();
                Ok(())
            }
            ManagerUiAction::TitlebarDrag => {
                if let Some(proxy) = self.proxy.as_mut() {
                    let _ = proxy.start_manager_move(serial);
                }
                Ok(())
            }
        }
    }

    /// Drain Wayland events and the latest complete sample per active stream.
    pub fn step(&mut self, now: Instant) -> io::Result<()> {
        self.reap_spawned_browsers();
        self.poll_wayland_reconnect(now);
        self.poll_pending_window_discoveries(now);
        self.poll_pending_capture_retries(now);

        let tcc_active = is_macos_permission_or_settings_active_for(&self.mac_backend);
        if let Some(proxy) = self.proxy.as_mut() {
            proxy.set_tcc_prompt_active(tcc_active);
        }
        struct BridgePollHooks<'a, M: MacWindowBackend> {
            mac_backend: &'a mut M,
            windows: &'a mut HashMap<u32, TrackedMacWindow>,
            staged_windows: &'a HashMap<u32, MacRect>,
            drm_windows: &'a std::collections::HashSet<u32>,
            drm_bundles: &'a std::collections::HashSet<String>,
            drm_pids: &'a std::collections::HashSet<i32>,
            sole_wm_mode: bool,
            desktop_target: &'a str,
            last_focused_pid: &'a mut Option<i32>,
            last_focused_wid: &'a mut Option<u32>,
            last_pointer_activated: &'a mut Option<(u32, i32, Instant)>,
            holes_focus_socket: &'a Option<PathBuf>,
            wayland_socket_path: &'a Option<PathBuf>,
            last_sent_hosted_focus: &'a mut Option<bool>,
            now: Instant,
            newly_focused_staged: Option<Option<u32>>,
        }
        impl<M: MacWindowBackend> crate::wayland_proxy::ProxyPollHooks for BridgePollHooks<'_, M> {
            fn is_draggable_titlebar(
                &mut self,
                cg_id: u32,
                host_pid: i32,
                local_x: f64,
                local_y: f64,
            ) -> bool {
                self.mac_backend
                    .is_draggable_titlebar_point(cg_id, host_pid, local_x, local_y)
            }

            fn on_pointer_activate(&mut self, cg_id: u32, host_pid: i32) {
                let _ = self.on_pointer_activate_staged(cg_id, host_pid);
            }

            fn on_pointer_activate_staged(&mut self, cg_id: u32, host_pid: i32) -> bool {
                let Some(win) = self.windows.get(&cg_id) else {
                    return false;
                };
                if win.minimized || self.mac_backend.is_in_process_window(cg_id) {
                    return false;
                }
                let is_drm = self.drm_windows.contains(&cg_id)
                    || self.drm_pids.contains(&win.host_pid)
                    || (!win.bundle_id.is_empty()
                        && self.drm_bundles.contains(&win.bundle_id.to_ascii_lowercase()));
                let is_staged = self.staged_windows.contains_key(&cg_id);
                if !(is_drm || is_staged || self.sole_wm_mode) {
                    return false;
                }
                if is_macos_permission_or_settings_active_for(self.mac_backend) {
                    return false;
                }
                let activated = activate_and_raise_for_pointer_inner(
                    self.mac_backend,
                    self.desktop_target,
                    self.last_focused_pid,
                    self.last_focused_wid,
                    self.last_pointer_activated,
                    self.holes_focus_socket,
                    self.wayland_socket_path,
                    self.last_sent_hosted_focus,
                    cg_id,
                    host_pid,
                    self.now,
                );
                if activated {
                    for (&wid, w) in self.windows.iter_mut() {
                        w.active = wid == cg_id;
                    }
                    self.newly_focused_staged = Some(is_staged.then_some(cg_id));
                    return is_staged;
                }
                // Even if `activate_and_raise_for_pointer_inner` returned false
                // because the window was already frontmost, keep staged cursor
                // warping enabled for this click.
                if is_staged && *self.last_focused_wid == Some(cg_id) {
                    self.newly_focused_staged = Some(Some(cg_id));
                    return true;
                }
                false
            }
        }
        let mut poll_hooks = BridgePollHooks {
            mac_backend: &mut self.mac_backend,
            windows: &mut self.windows,
            staged_windows: &self.staged_windows,
            drm_windows: &self.drm_hole_punch_windows,
            drm_bundles: &self.drm_hole_punch_bundles,
            drm_pids: &self.drm_hole_punch_pids,
            sole_wm_mode: self.sole_wm_mode,
            desktop_target: &self.desktop_target,
            last_focused_pid: &mut self.last_focused_hosted_pid,
            last_focused_wid: &mut self.last_focused_hosted_wid,
            last_pointer_activated: &mut self.last_pointer_activated_hosted,
            holes_focus_socket: &self.holes_focus_socket,
            wayland_socket_path: &self.wayland_socket_path,
            last_sent_hosted_focus: &mut self.last_sent_hosted_focus,
            now,
            newly_focused_staged: None,
        };
        let events = match self.proxy.as_mut() {
            Some(proxy) => match proxy.poll_events_with_hook_handler(&mut poll_hooks) {
                Ok(evs) => evs,
                Err(e) => {
                    if self.wayland_socket_path.is_some() {
                        self.schedule_wayland_reconnect(now, &e);
                        return Ok(());
                    }
                    return Err(e);
                }
            },
            None => Vec::new(),
        };
        if let Some(staged_id) = poll_hooks.newly_focused_staged
            && let Some(proxy) = self.proxy.as_mut()
        {
            proxy.set_focused_staged_window(staged_id);
        }
        for ev in events {
            match ev {
                ProxyEvent::Configured {
                    cg_window_id,
                    width,
                    height,
                    activated,
                    maximized,
                    fullscreen,
                    ..
                } => {
                    let is_csd = self.proxy.as_ref().is_some_and(|p| {
                        p.csd_header_height(cg_window_id) > 0
                    });
                    let resizable = self.window_size_constraints(cg_window_id).resizable;
                    if let Some(win) = self.windows.get_mut(&cg_window_id) {
                        win.corner_radius = if is_csd && !maximized && !fullscreen {
                            CSD_CORNER_RADIUS as f32
                        } else {
                            0.0
                        };
                    }
                    if let Some(win) = self.windows.get(&cg_window_id) {
                        // Preserve any KWin SSD frame-to-client offset (e.g. Breeze
                        // titlebar height) when Wayland xdg_toplevel.configure
                        // updates the inner surface dimensions without a position.
                        // Never push a compositor-proposed resize back to a `!resizable`
                        // macOS window.
                        let (eff_w, eff_h) = if resizable {
                            (width, height)
                        } else {
                            (win.client_rect.width, win.client_rect.height)
                        };
                        let dx = win.client_rect.x - win.kwin_rect.x;
                        let dy = win.client_rect.y - win.kwin_rect.y;
                        let extra_w = (win.kwin_rect.width - win.client_rect.width).max(0);
                        let extra_h = (win.kwin_rect.height - win.client_rect.height).max(0);
                        let new_client = Rect::new(
                            win.kwin_rect.x + dx,
                            win.kwin_rect.y + dy,
                            eff_w,
                            eff_h,
                        );
                        let new_frame = Rect::new(
                            win.kwin_rect.x,
                            win.kwin_rect.y,
                            eff_w + extra_w,
                            eff_h + extra_h,
                        );
                        let minimized = win.minimized;
                        let _ = self.apply_wm_window_state(
                            cg_window_id,
                            new_frame,
                            Some(new_client),
                            None,
                            None,
                            None,
                            activated,
                            minimized,
                            now,
                        );
                        // Re-emit WM activation once the proxy surface finishes its
                        // initial configure/map if the compositor did not activate it
                        // yet (handles ActivateWindow calls sent before map).
                        if self.pending_initial_wm_activations.remove(&cg_window_id)
                            && !activated
                            && let Some(app_id) =
                                self.windows.get(&cg_window_id).map(|w| w.app_id.clone())
                        {
                            self.enqueue_wm_activation(app_id);
                        }
                    }
                }
                ProxyEvent::CloseRequested { cg_window_id } => {
                    self.handle_kwin_close(cg_window_id)?;
                }
                ProxyEvent::ManagerConfigured { width, height } => {
                    self.apps_manager.set_size(width, height);
                    self.apps_manager.mark_dirty();
                }
                ProxyEvent::ManagerCloseRequested => {
                    self.close_apps_manager();
                }
                ProxyEvent::ManagerPointerMove { x, y } => {
                    let csd = self.proxy.as_ref().is_none_or(|p| p.manager_uses_csd());
                    self.apps_manager.on_pointer_move(x, y, csd);
                }
                ProxyEvent::ManagerPointerLeave => {
                    self.apps_manager.on_pointer_leave();
                }
                ProxyEvent::ManagerScroll { delta } => {
                    let csd = self.proxy.as_ref().is_none_or(|p| p.manager_uses_csd());
                    self.apps_manager.on_scroll(delta, csd);
                }
                ProxyEvent::ManagerPointerClick { x, y, serial } => {
                    let csd = self.proxy.as_ref().is_none_or(|p| p.manager_uses_csd());
                    if let Some(action) = self.apps_manager.on_click(x, y, csd) {
                        let _ = self.handle_manager_action(action, serial, now);
                    }
                }
                ProxyEvent::ForeignToplevelState {
                    app_id,
                    x,
                    y,
                    width,
                    height,
                    has_geometry,
                    activated,
                    minimized,
                    ..
                } => {
                    if let Some(cg_window_id) = self.resolve_id(None, Some(&app_id)) {
                        let target_rect = if has_geometry && width > 0 && height > 0 {
                            Rect::new(x, y, width, height)
                        } else {
                            self.windows
                                .get(&cg_window_id)
                                .map(|w| w.kwin_rect)
                                .unwrap_or_default()
                        };
                        let _ = self.apply_wm_window_state(
                            cg_window_id,
                            target_rect,
                            Some(target_rect),
                            None,
                            None,
                            None,
                            activated,
                            minimized,
                            now,
                        );
                    }
                }
                ProxyEvent::ForeignActiveWindowChanged { app_id, title } => {
                    let resolved = self.resolve_id(None, Some(&app_id));
                    let is_mac_proxy =
                        resolved.is_some() || crate::geometry::is_macos_proxy_app_id(&app_id);
                    self.forward_window_focus(0, &app_id, &title, is_mac_proxy);
                    if is_mac_proxy {
                        if let Some(id) = resolved {
                            let target_info = self
                                .windows
                                .get(&id)
                                .filter(|w| !w.minimized)
                                .map(|w| w.host_pid);
                            if let Some(host_pid) = target_info {
                                for (&wid, win) in &mut self.windows {
                                    win.active = wid == id;
                                }
                                if self.window_eligible_for_focus_sync(id) {
                                    self.sync_focus_to_hosted_window(id, host_pid);
                                }
                            }
                        }
                    } else {
                        for win in self.windows.values_mut() {
                            win.active = false;
                        }
                        self.hand_back_focus_to_compositor_if_safe();
                    }
                }
                ProxyEvent::ForeignToplevelClosed { app_id } => {
                    if let Some(cg_window_id) = self.resolve_id(None, Some(&app_id)) {
                        let _ = self.handle_kwin_close(cg_window_id);
                    }
                }
                ProxyEvent::NativePointerActivated { cg_window_id } => {
                    if let Some(host_pid) = self
                        .windows
                        .get(&cg_window_id)
                        .filter(|w| !w.minimized)
                        .map(|w| w.host_pid)
                    {
                        for (&wid, win) in &mut self.windows {
                            win.active = wid == cg_window_id;
                        }
                        if self.window_eligible_for_focus_sync(cg_window_id) {
                            self.sync_focus_to_hosted_window(cg_window_id, host_pid);
                        }
                    }
                }
            }
        }

        // Reconnect seamlessly if WaycomposeHardwareHelper.app restarted or exited.
        self.poll_helper_reconnect(now);

        // Lazily refresh running apps & TCC permissions (~2s) ONLY while the Manager window is open (0% idle CPU when closed).
        if self.apps_manager.needs_refresh(now) {
            if let Ok(status) = self.mac_backend.tcc_permissions_status() {
                self.apps_manager.update_permissions(status);
            }
            let apps = self.list_running_apps_with_infra();
            self.apps_manager.update_apps(apps, now);
        }
        self.repaint_manager_if_dirty();

        self.capture_backend.drain_wake();
        for id in self.capturing.keys().copied().collect::<Vec<_>>() {
            // Leave an early sample in the single-slot mailbox until the first
            // configure. A static window may never deliver a second sample.
            if self
                .proxy
                .as_ref()
                .is_some_and(|proxy| !proxy.ready_for_capture(id))
            {
                continue;
            }
            let frame = self.capture_backend.poll_frame(id);
            let mut sidecar_disconnected = false;
            let fail = match frame {
                Err(ref err) => {
                    if crate::screencapture::is_sidecar_disconnect_error(err) {
                        sidecar_disconnected = true;
                    }
                    true
                }
                Ok(None) => self.capture_backend.status(id) != CaptureStatus::Active,
                Ok(Some(frame)) => {
                    if let Some(proxy) = self.proxy.as_mut() {
                        match proxy.attach_capture_frame(frame) {
                            Ok(()) => {
                                self.pending_capture_retries.remove(&id);
                                if let Some((sw, sh)) = proxy.surface_logical_size(id)
                                    && let Some(win) = self.windows.get_mut(&id)
                                {
                                    let csd_h = proxy.csd_header_height(id);
                                    let extra_w = (win.kwin_rect.width - win.client_rect.width).max(0);
                                    let extra_h = (win.kwin_rect.height - win.client_rect.height).max(0);
                                    if win.client_rect.width != sw || win.client_rect.height != sh {
                                        win.client_rect.width = sw;
                                        win.client_rect.height = sh;
                                        win.kwin_rect.width = sw.saturating_add(extra_w);
                                        win.kwin_rect.height = sh.saturating_add(extra_h);
                                    }
                                    proxy.set_input_target(
                                        id,
                                        win.host_pid,
                                        win.macos_rect,
                                        csd_h,
                                        self.display.scale,
                                    );
                                }
                                false
                            }
                            Err(e) if e.kind() == io::ErrorKind::Unsupported => true,
                            Err(e) => {
                                if self.wayland_socket_path.is_some() {
                                    self.schedule_wayland_reconnect(now, &e);
                                    return Ok(());
                                }
                                return Err(e);
                            }
                        }
                    } else {
                        self.pending_capture_retries.remove(&id);
                        false
                    }
                }
            };
            if fail {
                // Stop the broken capture stream cleanly without ever turning on
                // hole-punching for a ZeroCopyScreenCapture window, and schedule a
                // bounded backoff retry so transient blank/startup frames recover
                // automatically instead of leaving the Wayland window permanently black.
                let perm_denied =
                    self.capture_backend.status(id) == CaptureStatus::PermissionDenied;
                self.capture_paused_errors.insert(id);
                self.refresh_capture(id)?;
                self.emit_hole_update_if_changed(id);
                if sidecar_disconnected {
                    self.pending_helper_reconnect.get_or_insert(now);
                    self.helper_reconnect_earliest
                        .get_or_insert(now + Duration::from_millis(200));
                } else if !perm_denied {
                    self.schedule_capture_retry(id, now);
                }
            }
        }
        Ok(())
    }

    /// Drain all event-driven `AXObserver` and `NSWorkspace` notifications and
    /// reconcile them cleanly without any periodic polling.
    pub fn drain_macos_events(
        &mut self,
        watch_pids: &[i32],
        watch_bundles: &[String],
        now: Instant,
    ) -> io::Result<Vec<(u32, ReconcileAction)>> {
        let events = self.mac_backend.drain_events();
        let mut actions = Vec::new();
        for ev in events {
            if let Some(pair) = self.handle_macos_event(ev, watch_pids, watch_bundles, now)? {
                actions.push(pair);
            }
        }
        Ok(actions)
    }

    /// Reconcile a single event-driven [`MacOsEvent`] from `AXObserver` / `NSWorkspace`.
    pub fn handle_macos_event(
        &mut self,
        event: MacOsEvent,
        watch_pids: &[i32],
        watch_bundles: &[String],
        now: Instant,
    ) -> io::Result<Option<(u32, ReconcileAction)>> {
        match event {
            MacOsEvent::WindowMoved {
                cg_window_id,
                host_pid,
                quartz_rect,
            } => {
                if self.host_compositor_pid == Some(host_pid)
                    && !self.windows.contains_key(&cg_window_id)
                {
                    self.host_origin_dirty = true;
                    return Ok(None);
                }
                if self.staged_windows.contains_key(&cg_window_id)
                    || (self.virtual_stage.is_some()
                        && self.render_mode(cg_window_id)
                            == Some(RenderMode::ZeroCopyScreenCapture)
                        && !self.mac_backend.is_in_process_window(cg_window_id))
                {
                    if self.point_on_virtual_stage(quartz_rect.x, quartz_rect.y) {
                        self.staged_windows.insert(cg_window_id, quartz_rect);
                        self.restage_attempts.remove(&cg_window_id);
                        if let Some(win) = self.windows.get_mut(&cg_window_id) {
                            win.macos_rect = quartz_rect;
                        }
                        self.refresh_glass_backdrop(cg_window_id, now, false);
                    } else if let Some(stage) = self.virtual_stage {
                        let minimized = self
                            .windows
                            .get(&cg_window_id)
                            .is_some_and(|w| w.minimized);
                        let attempts = self.restage_attempts.entry(cg_window_id).or_insert(0);
                        if !minimized && *attempts < MAX_RESTAGE_ATTEMPTS && host_pid > 0 {
                            *attempts += 1;
                            let slot = f64::from(cg_window_id % 8);
                            let w = quartz_rect.width.clamp(1.0, stage.w.max(1.0));
                            let h = quartz_rect.height.clamp(1.0, stage.h.max(1.0));
                            let dx = (slot * 24.0).min((stage.w.max(1.0) - w).max(0.0));
                            let dy = (slot * 24.0).min((stage.h.max(1.0) - h).max(0.0));
                            let restaged = MacRect::new(stage.x + dx, stage.y + dy, w, h);
                            if self
                                .mac_backend
                                .set_geometry(cg_window_id, host_pid, restaged)
                                .is_ok()
                            {
                                self.staged_windows.insert(cg_window_id, restaged);
                                if let Some(win) = self.windows.get_mut(&cg_window_id) {
                                    win.macos_rect = restaged;
                                }
                                self.refresh_glass_backdrop(cg_window_id, now, false);
                            }
                        }
                    }
                    self.refresh_capture(cg_window_id)?;
                    return Ok(None);
                }
                let uses_hole = self.window_uses_hole(cg_window_id);
                let Some(win) = self.windows.get_mut(&cg_window_id) else {
                    return Ok(None);
                };
                let content_quartz = if uses_hole {
                    strip_crop_top_from_quartz(quartz_rect, win.crop_top)
                } else {
                    quartz_rect
                };
                let active = win.active;
                let minimized = win.minimized;
                let action = self.reconciler.on_macos_observed(
                    win,
                    content_quartz,
                    active,
                    minimized,
                    &self.display,
                    now,
                );
                if let ReconcileAction::ApplyToKwin { kwin, .. } = action {
                    win.client_rect = kwin;
                    self.refresh_capture(cg_window_id)?;
                    self.emit_hole_update_if_changed(cg_window_id);
                    return Ok(Some((cg_window_id, action)));
                }
                Ok(None)
            }
            MacOsEvent::WindowResized {
                cg_window_id,
                host_pid,
                quartz_rect,
                crop_top,
            } => {
                if self.host_compositor_pid == Some(host_pid)
                    && !self.windows.contains_key(&cg_window_id)
                {
                    self.host_origin_dirty = true;
                    return Ok(None);
                }
                if self.staged_windows.contains_key(&cg_window_id)
                    || (self.virtual_stage.is_some()
                        && self.render_mode(cg_window_id)
                            == Some(RenderMode::ZeroCopyScreenCapture)
                        && !self.mac_backend.is_in_process_window(cg_window_id))
                {
                    if self.point_on_virtual_stage(quartz_rect.x, quartz_rect.y) {
                        self.staged_windows.insert(cg_window_id, quartz_rect);
                        self.restage_attempts.remove(&cg_window_id);
                        if let Some(win) = self.windows.get_mut(&cg_window_id) {
                            win.macos_rect = quartz_rect;
                        }
                        self.refresh_glass_backdrop(cg_window_id, now, false);
                    } else if let Some(stage) = self.virtual_stage {
                        let minimized = self
                            .windows
                            .get(&cg_window_id)
                            .is_some_and(|w| w.minimized);
                        let attempts = self.restage_attempts.entry(cg_window_id).or_insert(0);
                        if !minimized && *attempts < MAX_RESTAGE_ATTEMPTS && host_pid > 0 {
                            *attempts += 1;
                            let slot = f64::from(cg_window_id % 8);
                            let w = quartz_rect.width.clamp(1.0, stage.w.max(1.0));
                            let h = quartz_rect.height.clamp(1.0, stage.h.max(1.0));
                            let dx = (slot * 24.0).min((stage.w.max(1.0) - w).max(0.0));
                            let dy = (slot * 24.0).min((stage.h.max(1.0) - h).max(0.0));
                            let restaged = MacRect::new(stage.x + dx, stage.y + dy, w, h);
                            if self
                                .mac_backend
                                .set_geometry(cg_window_id, host_pid, restaged)
                                .is_ok()
                            {
                                self.staged_windows.insert(cg_window_id, restaged);
                                if let Some(win) = self.windows.get_mut(&cg_window_id) {
                                    win.macos_rect = restaged;
                                }
                                self.refresh_glass_backdrop(cg_window_id, now, false);
                            }
                        }
                    }
                    self.refresh_capture(cg_window_id)?;
                    return Ok(None);
                }
                let uses_hole = self.window_uses_hole(cg_window_id);
                let Some(win) = self.windows.get_mut(&cg_window_id) else {
                    return Ok(None);
                };
                if crop_top > 0.0 {
                    win.crop_top = crop_top;
                }
                let content_quartz = if uses_hole {
                    strip_crop_top_from_quartz(quartz_rect, win.crop_top)
                } else {
                    quartz_rect
                };
                let active = win.active;
                let minimized = win.minimized;
                let action = self.reconciler.on_macos_observed(
                    win,
                    content_quartz,
                    active,
                    minimized,
                    &self.display,
                    now,
                );
                if let ReconcileAction::ApplyToKwin { kwin, .. } = action {
                    win.client_rect = kwin;
                    self.refresh_capture(cg_window_id)?;
                    self.emit_hole_update_if_changed(cg_window_id);
                    return Ok(Some((cg_window_id, action)));
                }
                Ok(None)
            }
            MacOsEvent::WindowMiniaturized {
                cg_window_id,
                minimized,
                ..
            } => {
                let Some(win) = self.windows.get_mut(&cg_window_id) else {
                    return Ok(None);
                };
                let obs_rect = win.macos_rect;
                let active = if minimized { false } else { win.active };
                let action = self.reconciler.on_macos_observed(
                    win,
                    obs_rect,
                    active,
                    minimized,
                    &self.display,
                    now,
                );
                if let ReconcileAction::ApplyToKwin {
                    minimized_changed,
                    minimized,
                    ..
                } = action
                {
                    if minimized_changed && let Some(proxy) = self.proxy.as_mut() {
                        if minimized {
                            let _ = proxy.set_minimized(cg_window_id);
                        } else if let Some(app_id) =
                            self.windows.get(&cg_window_id).map(|w| w.app_id.clone())
                        {
                            let _ = proxy.cosmic_set_minimized_app_id(&app_id, false);
                        }
                    }
                    self.refresh_capture(cg_window_id)?;
                    self.emit_hole_update_if_changed(cg_window_id);
                    return Ok(Some((cg_window_id, action)));
                }
                Ok(None)
            }
            MacOsEvent::WindowTitleChanged {
                cg_window_id,
                title,
                ..
            } => {
                if let Some(win) = self.windows.get_mut(&cg_window_id)
                    && win.title != title
                {
                    win.title = title.clone();
                    if let Some(proxy) = self.proxy.as_mut() {
                        let _ = proxy.update_title(cg_window_id, &title);
                    }
                }
                Ok(None)
            }
            MacOsEvent::FocusedWindowChanged {
                cg_window_id,
                host_pid,
            } => {
                if self.host_compositor_pid == Some(host_pid) {
                    self.forward_host_focus(true);
                }
                let target_id = cg_window_id.or_else(|| {
                    self.windows
                        .values()
                        .find(|w| w.host_pid == host_pid)
                        .map(|w| w.cg_window_id)
                });
                let Some(id) = target_id else {
                    return Ok(None);
                };
                let Some(win) = self.windows.get_mut(&id) else {
                    return Ok(None);
                };
                let app_id = win.app_id.clone();
                let obs_rect = win.macos_rect;
                let minimized = win.minimized;
                let action = self.reconciler.on_macos_observed(
                    win,
                    obs_rect,
                    true,
                    minimized,
                    &self.display,
                    now,
                );
                if matches!(action, ReconcileAction::ApplyToKwin { .. }) {
                    self.enqueue_wm_activation(app_id);
                    if let Some(proxy) = self.proxy.as_mut() {
                        let _ = proxy.sync_host_clipboard_to_wayland();
                    }
                    return Ok(Some((id, action)));
                }
                Ok(None)
            }
            MacOsEvent::WindowCreated { mut info } => {
                if should_ignore_aux_window(&info) {
                    return Ok(None);
                }
                let matches_watch = self.is_launched_bundle(&info.bundle_id)
                    || self.watched_pids.contains(&info.host_pid)
                    || watch_pids.contains(&info.host_pid)
                    || (!watch_bundles.is_empty()
                        && watch_bundles
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&info.bundle_id)))
                    || self.windows.values().any(|w| w.host_pid == info.host_pid);
                if matches_watch && !self.windows.contains_key(&info.cg_window_id) {
                    let is_print_dialog = self.print_dialog_pids.contains(&info.host_pid);
                    if is_print_dialog {
                        if info.bundle_id.is_empty() {
                            info.bundle_id = "org.waycompose.print-dialog".to_string();
                        }
                        if info.title.is_empty() {
                            info.title = "Print via macOS".to_string();
                        }
                    }
                    let was_launched = self.is_launched_bundle(&info.bundle_id);
                    let will_use_hole = matches!(
                        RenderMode::route(
                            &info.bundle_id,
                            self.drm_hole_punch_windows.contains(&info.cg_window_id)
                                || (info.host_pid > 0
                                    && self.drm_hole_punch_pids.contains(&info.host_pid))
                                || self
                                    .drm_hole_punch_bundles
                                    .contains(&info.bundle_id.to_ascii_lowercase()),
                        ),
                        RenderMode::HolePunchDirect | RenderMode::EmbeddedWebView
                    );
                    let content_quartz = if will_use_hole {
                        strip_crop_top_from_quartz(info.quartz_rect, info.crop_top)
                    } else {
                        info.quartz_rect
                    };
                    let mut kwin_rect = self.display.quartz_to_kwin(content_quartz);
                    let proxy_csd_h = self.proxy.as_ref().map_or(0, |p| {
                        if p.will_draw_proxy_csd() {
                            CSD_HEADER_HEIGHT
                        } else {
                            0
                        }
                    });
                    kwin_rect.height = kwin_rect.height.saturating_add(proxy_csd_h);
                    let mut constraints = info.size_constraints();
                    if constraints.resizable
                        && constraints.min_size.is_none()
                        && constraints.max_size.is_none()
                        && let Some(queried) = self
                            .mac_backend
                            .window_size_constraints(info.cg_window_id, info.host_pid)
                    {
                        constraints = queried;
                    }
                    let wid = info.cg_window_id;
                    let pid = info.host_pid;
                    if info.quartz_rect.x.is_finite()
                        && info.quartz_rect.y.is_finite()
                        && !self.point_on_virtual_stage(info.quartz_rect.x, info.quartz_rect.y)
                    {
                        self.pre_stage_origins
                            .insert(wid, (info.quartz_rect.x, info.quartz_rect.y));
                    }
                    self.register_window_with_constraints(
                        wid,
                        pid,
                        info.bundle_id,
                        info.title,
                        None,
                        kwin_rect,
                        constraints,
                    )?;
                    if will_use_hole
                        && let Some(win) = self.windows.get_mut(&wid)
                        && info.crop_top > 0.0
                    {
                        win.crop_top = info.crop_top;
                    }
                    if !self.is_macos_permission_or_settings_active() {
                        if !will_use_hole && self.is_window_staged(wid) {
                            // Newly discovered ZeroCopyScreenCapture window is already moved
                            // onto the hidden virtual stage and capturing. Return macOS
                            // frontmost activation to the host compositor face if the new app
                            // stole focus on top of KDE/GNOME, and activate its WM proxy
                            // immediately (plus on initial configure once mapped) so the user
                            // never has to click back-and-forth.
                            if self.mac_backend.frontmost_app_pid() == Some(pid) {
                                let _ = self
                                    .mac_backend
                                    .activate_compositor_face(&self.desktop_target);
                            }
                            if was_launched || is_print_dialog {
                                if let Some(app_id) =
                                    self.windows.get(&wid).map(|w| w.app_id.clone())
                                {
                                    self.enqueue_wm_activation(app_id);
                                }
                                if self
                                    .proxy
                                    .as_ref()
                                    .is_some_and(|p| !p.ready_for_capture(wid))
                                {
                                    self.pending_initial_wm_activations.insert(wid);
                                }
                            }
                        } else if was_launched || is_print_dialog {
                            let _ = self.mac_backend.raise_and_focus(wid, pid);
                        }
                    }
                }
                Ok(None)
            }
            MacOsEvent::WindowDestroyed { cg_window_id, .. } => {
                if self.windows.contains_key(&cg_window_id) {
                    self.unregister_window_internal(cg_window_id, false)?;
                }
                Ok(None)
            }
            MacOsEvent::AppLaunched {
                host_pid,
                bundle_id,
            } => {
                let matches_watch = (!watch_pids.is_empty() && watch_pids.contains(&host_pid))
                    || self.watched_pids.contains(&host_pid)
                    || (!watch_bundles.is_empty()
                        && watch_bundles
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&bundle_id)));
                if (matches_watch || self.is_launched_bundle(&bundle_id)) && host_pid > 0 {
                    let _ = self.mac_backend.watch_pid(host_pid);
                    self.discover_pid(host_pid, now)?;
                    if !bundle_id.is_empty() {
                        self.discover_bundle(&bundle_id, now)?;
                    }
                    if !self.has_tracked_window_for(
                        (!bundle_id.is_empty()).then_some(bundle_id.as_str()),
                        Some(host_pid),
                    ) {
                        self.schedule_window_discovery(
                            (!bundle_id.is_empty()).then_some(bundle_id),
                            Some(host_pid),
                            now,
                        );
                    }
                }
                Ok(None)
            }
            MacOsEvent::AppActivated {
                host_pid,
                bundle_id,
            } => {
                let mut suppressed_hole_ping_pong = false;
                if let Some(host_comp_pid) = self.host_compositor_pid {
                    let is_compositor = host_pid == host_comp_pid;
                    if is_compositor {
                        let within_grace = self.last_pointer_activated_hosted.is_some_and(
                            |(wid, hpid, at)| {
                                now.saturating_duration_since(at) <= HOSTED_FOCUS_PINGPONG_GRACE
                                    && self.last_focused_hosted_wid == Some(wid)
                                    && self.last_focused_hosted_pid == Some(hpid)
                                    && self
                                        .windows
                                        .get(&wid)
                                        .is_some_and(|w| w.active && !w.minimized)
                                    && !self.is_macos_permission_or_settings_active()
                            },
                        );
                        if within_grace {
                            suppressed_hole_ping_pong = true;
                        } else {
                            self.forward_host_focus(true);
                            // Clicking inside the host KDE/GNOME window activates wc-compositor on
                            // macOS and deactivates the previously focused hosted macOS app; clear
                            // the cached focus-sync PID so clicking or focusing a hosted window
                            // re-activates it cleanly instead of leaving it visually inactive.
                            self.last_focused_hosted_pid = None;
                            self.last_focused_hosted_wid = None;
                            self.last_pointer_activated_hosted = None;
                            self.notify_compositor_hosted_focus(false);
                            if let Some(proxy) = self.proxy.as_mut() {
                                proxy.set_focused_staged_window(None);
                            }
                        }
                    } else {
                        self.forward_host_focus(false);
                    }
                }
                let matches_watch = self.is_launched_bundle(&bundle_id)
                    || self.watched_pids.contains(&host_pid)
                    || (!watch_pids.is_empty() && watch_pids.contains(&host_pid))
                    || (!watch_bundles.is_empty()
                        && watch_bundles
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&bundle_id)));
                if matches_watch {
                    if host_pid > 0 {
                        let _ = self.mac_backend.watch_pid(host_pid);
                        self.discover_pid(host_pid, now)?;
                    }
                    if !bundle_id.is_empty() {
                        self.discover_bundle(&bundle_id, now)?;
                    }
                }
                if !suppressed_hole_ping_pong {
                    if let Some(win) = self.windows.values().find(|w| {
                        w.host_pid == host_pid
                            || (!bundle_id.is_empty()
                                && w.bundle_id.eq_ignore_ascii_case(&bundle_id))
                    }) {
                        let already_synced_active =
                            self.last_focused_hosted_pid == Some(host_pid) && win.active;
                        if !already_synced_active {
                            let app_id = win.app_id.clone();
                            self.enqueue_wm_activation(app_id);
                        }
                    } else if self.host_compositor_pid != Some(host_pid) {
                        // Focus moved to an unrelated native macOS app (e.g. Finder or System
                        // Settings): clear hosted focus so global WM hotkeys pass straight through.
                        self.last_focused_hosted_pid = None;
                        self.last_focused_hosted_wid = None;
                        self.last_pointer_activated_hosted = None;
                        self.notify_compositor_hosted_focus(false);
                        if let Some(proxy) = self.proxy.as_mut() {
                            proxy.set_focused_staged_window(None);
                        }
                    }
                }
                if let Some(proxy) = self.proxy.as_mut() {
                    let _ = proxy.sync_host_clipboard_to_wayland();
                }
                Ok(None)
            }
            MacOsEvent::AppTerminated {
                host_pid,
                bundle_id,
            } => {
                self.watched_pids.remove(&host_pid);
                self.print_dialog_pids.remove(&host_pid);
                self.clear_pending_discovery_for(&bundle_id, host_pid);
                let dead_ids: Vec<u32> = self
                    .windows
                    .values()
                    .filter(|w| w.host_pid == host_pid)
                    .map(|w| w.cg_window_id)
                    .collect();
                for id in dead_ids {
                    self.unregister_window_internal(id, false)?;
                }
                let _ = self.mac_backend.unwatch_pid(host_pid);
                Ok(None)
            }
            MacOsEvent::SidecarDisconnected => {
                self.pending_helper_reconnect.get_or_insert(now);
                self.helper_reconnect_earliest
                    .get_or_insert(now + Duration::from_millis(200));
                Ok(None)
            }
        }
    }

    /// Explicit on-demand macOS CoreGraphics sync (not used on a periodic timer;
    /// steady-state synchronization is driven by [`Self::drain_macos_events`]).
    pub fn sync_from_macos(
        &mut self,
        filter_pids: &[i32],
        filter_bundles: &[String],
        now: Instant,
    ) -> io::Result<Vec<(u32, ReconcileAction)>> {
        if self.windows.is_empty() {
            return Ok(Vec::new());
        }
        let tracked_ids: Vec<u32> = self.windows.keys().copied().collect();
        let native_list =
            self.mac_backend
                .query_tracked_windows(&tracked_ids, filter_pids, filter_bundles)?;
        let mut actions = Vec::new();
        for info in native_list {
            if let Some(win) = self.windows.get_mut(&info.cg_window_id) {
                let action = self.reconciler.on_macos_observed(
                    win,
                    info.quartz_rect,
                    info.active,
                    info.minimized,
                    &self.display,
                    now,
                );
                if let ReconcileAction::ApplyToKwin {
                    minimized_changed,
                    minimized,
                    ..
                } = action
                {
                    if minimized_changed
                        && minimized
                        && let Some(proxy) = self.proxy.as_mut()
                    {
                        let _ = proxy.set_minimized(info.cg_window_id);
                    }
                    self.refresh_capture(info.cg_window_id)?;
                    self.emit_hole_update_if_changed(info.cg_window_id);
                    actions.push((info.cg_window_id, action));
                }
            }
        }
        Ok(actions)
    }
}

impl<M: MacWindowBackend, C: WindowCaptureBackend> Drop for WindowBridge<M, C> {
    fn drop(&mut self) {
        self.teardown_virtual_stage();
        if self.session_logout_on_drop && !self.session_logout_ran {
            let _ = self.perform_session_logout(None, false, None);
        }
    }
}

/// Extract a Unix socket path from a `DBUS_SESSION_BUS_ADDRESS` string such as
/// `unix:path=/run/user/501/bus` or `unix:path=/tmp/bus,guid=...`.
#[cfg(not(test))]
fn parse_dbus_unix_socket_path(addr: &str) -> Option<PathBuf> {
    for part in addr.split(';') {
        let Some(rest) = part.trim().strip_prefix("unix:") else {
            continue;
        };
        for kv in rest.split(',') {
            if let Some(raw_path) = kv.trim().strip_prefix("path=")
                && !raw_path.is_empty()
            {
                return Some(PathBuf::from(raw_path));
            }
        }
    }
    None
}

/// Schedule a clean in-place re-exec of `wc-macos-window-bridge` with the exact
/// same executable, argv, and environment after a short delay so the D-Bus
/// `RestartService` `METHOD_RETURN` flushes before `exec` replaces the image.
#[cfg(all(unix, not(test)))]
fn schedule_self_reexec() -> Result<(), String> {
    use std::os::unix::process::CommandExt;

    let exe = std::env::current_exe().map_err(|e| format!("resolve current_exe: {e}"))?;
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::thread::Builder::new()
        .name("wc-bridge-reexec".to_string())
        .spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            let err = std::process::Command::new(&exe).args(&args).exec();
            eprintln!("wc-macos-window-bridge: re-exec {} failed: {err}", exe.display());
        })
        .map_err(|e| format!("spawn re-exec helper thread: {e}"))?;
    Ok(())
}

/// Cleanly restart `wc-macos-hw-dbus` via launchd (if supervised) or by
/// capturing its exact `argv` + `envp`, terminating the running instance, and
/// respawning it detached with identical arguments and environment.
#[cfg(not(test))]
fn restart_hw_dbus_daemon() -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        // 1. If supervised under a user launchd agent, kickstart it cleanly.
        // SAFETY: `getuid()` has no preconditions.
        let uid = unsafe { libc::getuid() };
        let launchd_target = format!("gui/{uid}/org.waycompose.macos-hw-dbus");
        if let Ok(status) = std::process::Command::new("/bin/launchctl")
            .args(["kickstart", "-k", &launchd_target])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            && status.success()
        {
            return Ok(());
        }

        // 2. Otherwise inspect live `wc-macos-hw-dbus` process argv + env via
        //    Darwin `KERN_PROCARGS2`, send SIGTERM, wait briefly, and respawn.
        let Some((pid, exe, argv, envs)) = find_macos_hw_dbus_process() else {
            return Err("wc-macos-hw-dbus is not currently running".to_string());
        };
        // SAFETY: `pid` is a validated positive same-UID process ID.
        unsafe {
            let _ = libc::kill(pid, libc::SIGTERM);
        }
        for _ in 0..30 {
            // SAFETY: `kill(pid, 0)` probes liveness without sending a signal.
            let alive = unsafe { libc::kill(pid, 0) } == 0;
            if !alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let mut cmd = std::process::Command::new(&exe);
        if argv.len() > 1 {
            cmd.args(&argv[1..]);
        }
        cmd.env_clear();
        for (k, v) in envs {
            cmd.env(k, v);
        }
        cmd.stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        cmd.spawn()
            .map_err(|e| format!("failed to respawn wc-macos-hw-dbus ({exe}): {e}"))?;
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err("wc-macos-hw-dbus restart is only supported on macOS hosts".to_string())
    }
}

#[cfg(all(target_os = "macos", not(test)))]
fn parse_kern_procargs2(buf: &[u8]) -> Option<(String, Vec<String>, Vec<(String, String)>)> {
    if buf.len() < 4 {
        return None;
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc <= 0 || argc > 4096 {
        return None;
    }
    let mut pos = 4usize;
    let exe_end = buf[pos..].iter().position(|&b| b == 0)?;
    let exe = String::from_utf8_lossy(&buf[pos..pos + exe_end]).into_owned();
    pos += exe_end;
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }
    let mut argv = Vec::with_capacity(argc as usize);
    for _ in 0..argc {
        if pos >= buf.len() {
            break;
        }
        let rel = buf[pos..].iter().position(|&b| b == 0).unwrap_or(buf.len() - pos);
        argv.push(String::from_utf8_lossy(&buf[pos..pos + rel]).into_owned());
        pos = (pos + rel + 1).min(buf.len());
    }
    let mut envs = Vec::new();
    while pos < buf.len() {
        if buf[pos] == 0 {
            pos += 1;
            continue;
        }
        let rel = buf[pos..].iter().position(|&b| b == 0).unwrap_or(buf.len() - pos);
        let entry = String::from_utf8_lossy(&buf[pos..pos + rel]);
        if let Some((k, v)) = entry.split_once('=')
            && !k.is_empty()
        {
            envs.push((k.to_string(), v.to_string()));
        }
        pos = (pos + rel + 1).min(buf.len());
    }
    Some((exe, argv, envs))
}

/// Build a [`crate::macos_ax::RunningAppInfo`] entry for this running
/// `wc-macos-window-bridge` process itself (`std::process::id()`).
fn collect_self_bridge_app_info() -> crate::macos_ax::RunningAppInfo {
    let pid = std::process::id() as i32;
    let bundle_path = std::env::current_exe()
        .ok()
        .map(|p| p.to_string_lossy().into_owned());
    let (phys_footprint_bytes, resident_bytes, compressed_swap_bytes, cpu_time_ns) =
        query_process_resource_stats(pid);
    crate::macos_ax::RunningAppInfo {
        pid,
        bundle_id: "org.waycompose.macos-window-bridge".to_string(),
        name: "wc-macos-window-bridge".to_string(),
        bundle_path,
        active: false,
        hidden: false,
        window_count: 0,
        phys_footprint_bytes,
        resident_bytes,
        compressed_swap_bytes,
        cpu_time_ns,
    }
}

#[cfg(target_os = "macos")]
fn query_process_resource_stats(pid: i32) -> (u64, u64, u64, u64) {
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct MachTimebaseInfo {
        numer: u32,
        denom: u32,
    }

    #[link(name = "System")]
    unsafe extern "C" {
        fn proc_pid_rusage(
            pid: libc::c_int,
            flavor: libc::c_int,
            buffer: *mut libc::rusage_info_v4,
        ) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut std::ffi::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn mach_timebase_info(info: *mut MachTimebaseInfo) -> libc::c_int;
    }

    const RUSAGE_INFO_V4: libc::c_int = 4;
    const PROC_PIDTASKINFO: libc::c_int = 4;

    let mach_ticks_to_ns = |ticks: u64| -> u64 {
        let mut info = MachTimebaseInfo::default();
        // SAFETY: `info` is a valid writable MachTimebaseInfo struct.
        let rc = unsafe { mach_timebase_info(&mut info) };
        if rc != 0 || info.denom == 0 {
            return ticks;
        }
        ((u128::from(ticks) * u128::from(info.numer)) / u128::from(info.denom)) as u64
    };

    // SAFETY: `rusage_info_v4` is a plain C struct safe to zero-initialize.
    let mut ri: libc::rusage_info_v4 = unsafe { std::mem::zeroed() };
    // SAFETY: Valid pid and buffer matching RUSAGE_INFO_V4.
    if unsafe { proc_pid_rusage(pid, RUSAGE_INFO_V4, &mut ri) } == 0 {
        let cpu_ticks = ri.ri_user_time.saturating_add(ri.ri_system_time);
        return (
            ri.ri_phys_footprint,
            ri.ri_resident_size,
            ri.ri_wired_size,
            mach_ticks_to_ns(cpu_ticks),
        );
    }

    // Fallback to PROC_PIDTASKINFO when proc_pid_rusage is unavailable.
    // SAFETY: `proc_taskinfo` is a plain C struct safe to zero-initialize.
    let mut ti: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let expected = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: Valid pid and properly sized proc_taskinfo buffer.
    let got = unsafe {
        proc_pidinfo(
            pid,
            PROC_PIDTASKINFO,
            0,
            (&mut ti as *mut libc::proc_taskinfo).cast(),
            expected,
        )
    };
    if got >= expected {
        let cpu_ticks = ti.pti_total_user.saturating_add(ti.pti_total_system);
        return (
            ti.pti_resident_size,
            ti.pti_resident_size,
            0,
            mach_ticks_to_ns(cpu_ticks),
        );
    }
    (0, 0, 0, 0)
}

#[cfg(not(target_os = "macos"))]
fn query_process_resource_stats(pid: i32) -> (u64, u64, u64, u64) {
    let mut rss_bytes = 0u64;
    if let Ok(statm) = std::fs::read_to_string(format!("/proc/{pid}/statm"))
        && let Some(pages_str) = statm.split_whitespace().nth(1)
        && let Ok(pages) = pages_str.parse::<u64>()
    {
        // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions.
        let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_bytes = u64::try_from(page_size).unwrap_or(4096).max(4096);
        rss_bytes = pages.saturating_mul(page_bytes);
    }
    (rss_bytes, rss_bytes, 0, 0)
}

/// Discover live Waycompose session infrastructure processes (`sv-guest`,
/// `wc-compositor`, `wc-macos-hw-dbus`, `WaycomposeHardwareHelper`) belonging
/// to the current macOS UID/session via Darwin `libproc` (`proc_listallpids`,
/// `proc_pidinfo`, `proc_pidpath`, `proc_pid_rusage`).
#[cfg(all(target_os = "macos", not(test)))]
fn collect_macos_infra_processes(
    self_pid: i32,
    my_session: Option<&str>,
    my_sidecar_sock: Option<&str>,
) -> Vec<crate::macos_ax::RunningAppInfo> {
    use crate::app_lifecycle::classify_waycompose_infra_binary;

    #[link(name = "System")]
    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut std::ffi::c_void, buffersize: libc::c_int) -> libc::c_int;
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut std::ffi::c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
        fn proc_pidpath(
            pid: libc::c_int,
            buffer: *mut std::ffi::c_void,
            buffersize: u32,
        ) -> libc::c_int;
    }

    const PROC_PIDTBSDINFO: libc::c_int = 3;
    const PROC_PIDPATHINFO_MAXSIZE: u32 = 4096;

    // SAFETY: `getuid()` has no preconditions.
    let my_uid = unsafe { libc::getuid() };
    // SAFETY: NULL/0 queries the current process count.
    let estimated = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if estimated <= 0 {
        return Vec::new();
    }
    let mut pids = vec![0i32; (estimated as usize).saturating_add(64)];
    let cap =
        i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>())).unwrap_or(i32::MAX);
    // SAFETY: `pids` is writable storage of `cap` bytes.
    let filled = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), cap) };
    if filled <= 0 {
        return Vec::new();
    }
    let count = (filled as usize).min(pids.len());
    let mut path_buf = [0u8; PROC_PIDPATHINFO_MAXSIZE as usize];
    let mut procargs_buf = vec![0u8; 262_144];
    let mut out = Vec::new();

    for &pid in &pids[..count] {
        if pid <= 1 || pid == self_pid {
            continue;
        }
        // Verify process belongs to the current UID before inspecting path/stats.
        // SAFETY: `proc_bsdinfo` is a plain C struct safe to zero-initialize.
        let mut bsd: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let bsd_sz = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // SAFETY: Valid pid and writable proc_bsdinfo buffer.
        let bsd_got = unsafe {
            proc_pidinfo(
                pid,
                PROC_PIDTBSDINFO,
                0,
                (&mut bsd as *mut libc::proc_bsdinfo).cast(),
                bsd_sz,
            )
        };
        if bsd_got < bsd_sz || bsd.pbi_uid != my_uid {
            continue;
        }

        // SAFETY: `path_buf` is writable for `PROC_PIDPATHINFO_MAXSIZE` bytes.
        let path_len = unsafe {
            proc_pidpath(pid, path_buf.as_mut_ptr().cast(), PROC_PIDPATHINFO_MAXSIZE)
        };
        if path_len <= 0 {
            continue;
        }
        let exe_path =
            String::from_utf8_lossy(&path_buf[..(path_len as usize).min(path_buf.len())])
                .into_owned();
        let Some((canon_name, canon_bundle_id)) = classify_waycompose_infra_binary(&exe_path) else {
            continue;
        };
        // Avoid listing unrelated wc-macos-window-bridge instances from other desktop sessions.
        if canon_name == "wc-macos-window-bridge" {
            continue;
        }

        // Scope per-session daemons (wc-macos-hw-dbus, WaycomposeHardwareHelper)
        // to the active session when session metadata is available.
        if matches!(canon_name, "wc-macos-hw-dbus" | "WaycomposeHardwareHelper") {
            let mut size = procargs_buf.len();
            let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
            // SAFETY: Valid MIB and writable buffer.
            let rc = unsafe {
                libc::sysctl(
                    mib.as_mut_ptr(),
                    3,
                    procargs_buf.as_mut_ptr().cast(),
                    &mut size,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc == 0
                && size > 4
                && let Some((_exe, argv, envs)) = parse_kern_procargs2(&procargs_buf[..size])
            {
                if canon_name == "wc-macos-hw-dbus"
                    && let Some(sid) = my_session
                    && let Some((_, other_sid)) = envs.iter().find(|(k, _)| k == "WC_SESSION_ID")
                    && !other_sid.is_empty()
                    && other_sid != sid
                {
                    continue;
                }
                if canon_name == "WaycomposeHardwareHelper"
                    && let Some(my_sock) = my_sidecar_sock
                    && let Some(idx) = argv.iter().position(|a| a == "--socket")
                    && let Some(other_sock) = argv.get(idx + 1)
                    && !other_sock.is_empty()
                    && other_sock != my_sock
                {
                    continue;
                }
            }
        }

        let (phys_footprint_bytes, resident_bytes, compressed_swap_bytes, cpu_time_ns) =
            query_process_resource_stats(pid);
        out.push(crate::macos_ax::RunningAppInfo {
            pid,
            bundle_id: canon_bundle_id.to_string(),
            name: canon_name.to_string(),
            bundle_path: Some(exe_path),
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes,
            resident_bytes,
            compressed_swap_bytes,
            cpu_time_ns,
        });
    }
    out
}

#[cfg(all(target_os = "macos", not(test)))]
fn find_macos_hw_dbus_process() -> Option<(i32, String, Vec<String>, Vec<(String, String)>)> {
    #[link(name = "System")]
    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut std::ffi::c_void, buffersize: libc::c_int) -> libc::c_int;
    }

    let self_pid = std::process::id() as i32;
    let my_session = current_wc_session_id();
    // SAFETY: NULL/0 queries the current process count.
    let estimated = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if estimated <= 0 {
        return None;
    }
    let mut pids = vec![0i32; (estimated as usize).saturating_add(64)];
    let cap = i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>())).unwrap_or(i32::MAX);
    // SAFETY: `pids` is writable storage of `cap` bytes.
    let filled = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), cap) };
    if filled <= 0 {
        return None;
    }
    let count = (filled as usize).min(pids.len());
    let mut buf = vec![0u8; 262_144];
    let mut fallback_match = None;

    for &pid in &pids[..count] {
        if pid <= 1 || pid == self_pid {
            continue;
        }
        let mut size = buf.len();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        // SAFETY: valid MIB + writable buffer.
        let rc = unsafe {
            libc::sysctl(
                mib.as_mut_ptr(),
                3,
                buf.as_mut_ptr().cast(),
                &mut size,
                std::ptr::null_mut(),
                0,
            )
        };
        if rc != 0 || size <= 4 {
            continue;
        }
        let Some((exe, argv, envs)) = parse_kern_procargs2(&buf[..size]) else {
            continue;
        };
        let is_hw_dbus = Path::new(&exe)
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n == "wc-macos-hw-dbus");
        if !is_hw_dbus {
            continue;
        }
        if let Some(ref sid) = my_session {
            if envs.iter().any(|(k, v)| k == "WC_SESSION_ID" && v == sid) {
                return Some((pid, exe, argv, envs));
            }
        }
        if fallback_match.is_none() {
            fallback_match = Some((pid, exe, argv, envs));
        }
    }
    fallback_match
}

/// Returns `true` when an on-screen macOS window belongs to a transient TCC,
/// Security, or LocalAuthentication authorization overlay that must never have
/// focus stolen from it.
///
/// Intentionally excludes long-lived apps such as `System Settings` and
/// `ControlCenter` (those are only treated as active when actually frontmost in
/// [`is_macos_permission_or_settings_active_for`]) so leaving System Settings
/// open in the background or staged as a proxied window never disables focus
/// sync and cursor warping for other macOS apps.
pub fn is_blocking_permission_overlay_window(
    owner: &str,
    alpha: f64,
    layer: i32,
    width: f64,
    height: f64,
) -> bool {
    if !is_macos_tcc_or_auth_agent("", owner) {
        return false;
    }
    if !alpha.is_finite() || alpha <= 0.01 || layer < 0 {
        return false;
    }
    width.is_finite() && height.is_finite() && width >= 32.0 && height >= 32.0
}

/// On-screen macOS window scan via `CGWindowListCopyWindowInfo` so the bridge
/// detects visible TCC sheets and Security/LocalAuthentication dialogs even if
/// they opened behind the compositor without becoming `NSWorkspace.frontmostApplication` first.
#[cfg(all(target_os = "macos", not(test)))]
fn macos_has_visible_permission_or_settings_window() -> bool {
    use objc2::msg_send;
    use objc2::rc::Retained;
    use objc2::runtime::AnyObject;
    use objc2::sel;
    use objc2_foundation::NSString;

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to: u32) -> *const std::ffi::c_void;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFRelease(cf: *const std::ffi::c_void);
    }

    const K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY: u32 = 1 << 0;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;

    // SAFETY: returns a +1 CFArrayRef or NULL; released unconditionally by CfGuard.
    let raw = unsafe {
        CGWindowListCopyWindowInfo(
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
            0,
        )
    };
    if raw.is_null() {
        return false;
    }
    struct CfGuard(*const std::ffi::c_void);
    impl Drop for CfGuard {
        fn drop(&mut self) {
            // SAFETY: balances the +1 retain from CGWindowListCopyWindowInfo.
            unsafe { CFRelease(self.0) };
        }
    }
    let _guard = CfGuard(raw);

    // SAFETY: non-null CFArrayRef is toll-free bridged to NSArray.
    let array: &AnyObject = unsafe { &*raw.cast::<AnyObject>() };
    let k_owner = NSString::from_str("kCGWindowOwnerName");
    let k_alpha = NSString::from_str("kCGWindowAlpha");
    let k_layer = NSString::from_str("kCGWindowLayer");
    let k_bounds = NSString::from_str("kCGWindowBounds");
    let k_width = NSString::from_str("Width");
    let k_height = NSString::from_str("Height");

    // SAFETY: standard NSDictionary/NSNumber accessors with selector checks.
    unsafe {
        let count: usize = msg_send![array, count];
        for idx in 0..count {
            let dict: Option<Retained<AnyObject>> = msg_send![array, objectAtIndex: idx];
            let Some(dict) = dict else { continue };
            let owner_obj: Option<Retained<AnyObject>> =
                msg_send![&*dict, objectForKey: &*k_owner];
            let Some(owner_obj) = owner_obj else { continue };
            let Ok(owner_str) = owner_obj.downcast::<NSString>() else {
                continue;
            };
            let owner = owner_str.to_string();
            if !is_macos_tcc_or_auth_agent("", &owner) {
                continue;
            }
            let alpha: f64 = match msg_send![&*dict, objectForKey: &*k_alpha] {
                Some(n) => {
                    let n: Retained<AnyObject> = n;
                    let ok: bool = msg_send![&*n, respondsToSelector: sel!(doubleValue)];
                    if ok {
                        msg_send![&*n, doubleValue]
                    } else {
                        1.0
                    }
                }
                None => 1.0,
            };
            let layer: i32 = match msg_send![&*dict, objectForKey: &*k_layer] {
                Some(n) => {
                    let n: Retained<AnyObject> = n;
                    let ok: bool = msg_send![&*n, respondsToSelector: sel!(intValue)];
                    if ok {
                        msg_send![&*n, intValue]
                    } else {
                        0
                    }
                }
                None => 0,
            };
            let (width, height): (f64, f64) = match msg_send![&*dict, objectForKey: &*k_bounds] {
                Some(b) => {
                    let b: Retained<AnyObject> = b;
                    let is_dict: bool = msg_send![&*b, respondsToSelector: sel!(objectForKey:)];
                    if is_dict {
                        let w: f64 = match msg_send![&*b, objectForKey: &*k_width] {
                            Some(n) => {
                                let n: Retained<AnyObject> = n;
                                let ok: bool =
                                    msg_send![&*n, respondsToSelector: sel!(doubleValue)];
                                if ok {
                                    msg_send![&*n, doubleValue]
                                } else {
                                    0.0
                                }
                            }
                            None => 0.0,
                        };
                        let h: f64 = match msg_send![&*b, objectForKey: &*k_height] {
                            Some(n) => {
                                let n: Retained<AnyObject> = n;
                                let ok: bool =
                                    msg_send![&*n, respondsToSelector: sel!(doubleValue)];
                                if ok {
                                    msg_send![&*n, doubleValue]
                                } else {
                                    0.0
                                }
                            }
                            None => 0.0,
                        };
                        (w, h)
                    } else {
                        (0.0, 0.0)
                    }
                }
                None => (0.0, 0.0),
            };
            if is_blocking_permission_overlay_window(&owner, alpha, layer, width, height) {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    use crate::{macos_ax::MockMacWindowBackend, screencapture::MockCaptureBackend};
    fn bridge(granted: bool) -> WindowBridge<MockMacWindowBackend, MockCaptureBackend> {
        let mut c = MockCaptureBackend::new();
        c.permission = Some(granted);
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            c,
        );
        b.register_window(
            7,
            42,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(0, 0, 500, 300),
        )
        .unwrap();
        b
    }
    #[test]
    fn webkit_rpc_lifecycle_and_idle() {
        let mut b = bridge(true);
        let now = Instant::now();
        assert!(
            IpcMessage::parse_line(r#"{"cmd":"open_webkit","url":"javascript:alert(1)"}"#).is_err()
        );
        let reply = b.handle_ipc(IpcMessage::parse_line(r#"{"cmd":"open_webkit"}"#), now);
        assert!(reply.contains("\"ok\":true"));
        let id = b
            .window_by_app_id("macos-org.waycompose.safari-webkit")
            .unwrap()
            .cg_window_id;
        assert_eq!(b.render_mode(id), Some(RenderMode::EmbeddedWebView));
        assert_eq!(
            b.mac_backend().window(id).unwrap().title,
            "https://www.apple.com"
        );
        let rect = Rect::new(220, 180, 640, 480);
        b.apply_kwin_geometry(id, rect, true, false, now).unwrap();
        let host = b.mac_backend().window(id).unwrap();
        assert_eq!(host.quartz_rect, b.display().kwin_to_quartz(rect));
        assert!(host.active);
        assert!(b.mac_backend().commands.iter().any(|cmd| matches!(cmd,
            crate::macos_ax::MockMacCommand::RaiseAndFocus { cg_window_id, .. } if *cg_window_id == id)));
        let commands = b.mac_backend().commands.len();
        b.drain_hole_updates();
        b.step(now + std::time::Duration::from_secs(60)).unwrap();
        assert_eq!(b.mac_backend().commands.len(), commands);
        assert!(b.drain_hole_updates().is_empty());
        assert!(b.mac_backend_mut().drain_events().is_empty());
        b.handle_kwin_close(id).unwrap();
        assert!(b.window(id).is_none());
        assert!(b.mac_backend().window(id).is_none());
    }

    #[test]
    fn watch_bundle_discovers_existing_and_late_safari_windows_zero_copy_by_default() {
        let now = Instant::now();
        let mut b = bridge(true);
        let mut info = crate::macos_ax::NativeWindowInfo {
            cg_window_id: 43,
            host_pid: 123,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: crate::geometry::MacRect::new(0., 0., 800., 600.),
            crop_top: 0.,
            on_screen: true,
            active: true,
            minimized: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        };
        b.mac_backend_mut().insert_window(info.clone());
        let reply = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"watch_bundle","bundle_id":"com.apple.Safari"}"#),
            now,
        );
        assert!(reply.contains("\"ok\":true"));
        // Normal Safari MUST default to ZeroCopyScreenCapture, NEVER HolePunchDirect!
        assert_eq!(b.render_mode(43), Some(RenderMode::ZeroCopyScreenCapture));
        assert!(b.capture_backend().is_capturing(43));
        assert!(b.current_holes().iter().all(|h| !h.visible));
        assert!(b.hosted_pids().is_empty());

        b.handle_kwin_close(43).unwrap();
        info.cg_window_id = 44;
        b.handle_macos_event(MacOsEvent::WindowCreated { info }, &[], &[], now)
            .unwrap();
        assert_eq!(b.window(44).unwrap().app_id, "macos-com.apple.Safari");
        assert_eq!(b.render_mode(44), Some(RenderMode::ZeroCopyScreenCapture));
    }

    #[test]
    fn all_macos_apps_including_safari_default_to_zero_copy_never_hole_punch() {
        for bundle in [
            "com.apple.Safari",
            "com.apple.calculator",
            "com.apple.TextEdit",
            "com.apple.finder",
            "com.apple.TV",
            "com.apple.Music",
            "com.apple.QuickTimePlayerX",
        ] {
            assert_eq!(
                RenderMode::route(bundle, false),
                RenderMode::ZeroCopyScreenCapture,
                "{bundle} must default to ZeroCopyScreenCapture"
            );
            assert_eq!(
                RenderMode::route(bundle, true),
                RenderMode::HolePunchDirect,
                "{bundle} enters HolePunchDirect only when explicitly opted in"
            );
        }
        assert_eq!(
            RenderMode::route("org.waycompose.EmbeddedWebView", false),
            RenderMode::EmbeddedWebView
        );
    }

    #[test]
    fn denied_permission_never_falls_back_to_hole_punch() {
        let mut b = bridge(false);
        b.register_window(
            8,
            43,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(0, 0, 800, 600),
        )
        .unwrap();
        assert_eq!(b.render_mode(7), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(b.render_mode(8), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(b.capture_backend().active_capture_count(), 0);
        assert_eq!(b.capture_backend().status(8), CaptureStatus::PermissionDenied);
        assert!(
            b.current_holes().iter().all(|h| !h.visible),
            "denied Screen Recording permission must NEVER punch a hole"
        );
        assert!(b.hosted_pids().is_empty());
        let state = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"get_window_state","cg_window_id":8}"#),
            Instant::now(),
        );
        assert!(state.contains(r#""capture_status":"permission_denied""#), "{state}");
        assert!(!state.contains("hole_punch_drm"), "{state}");
    }

    #[test]
    fn blank_capture_error_never_falls_back_to_hole_punch() {
        let mut b = bridge(true);
        assert_eq!(b.render_mode(7), Some(RenderMode::ZeroCopyScreenCapture));
        assert!(b.capture_backend().is_capturing(7));
        assert!(!b.current_holes()[0].visible);

        b.capture_backend_mut().blank = true;
        b.step(Instant::now()).unwrap();
        assert_eq!(
            b.render_mode(7),
            Some(RenderMode::ZeroCopyScreenCapture),
            "capture errors must NEVER silently enable hole-punching"
        );
        assert_eq!(b.capture_backend().active_capture_count(), 0);
        assert!(!b.current_holes()[0].visible);
        assert!(b.hosted_pids().is_empty());
    }

    #[test]
    fn explicit_opt_in_drm_safari_enables_hole_punch_and_coexists_with_zero_copy_apps() {
        let now = Instant::now();
        let mut b = bridge(true);
        b.register_window(
            8,
            43,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(50, 60, 800, 600),
        )
        .unwrap();
        // Before opt-in: both Notes (7) and Safari (8) use ZeroCopyScreenCapture!
        assert_eq!(b.render_mode(7), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(b.render_mode(8), Some(RenderMode::ZeroCopyScreenCapture));
        assert!(b.capture_backend().is_capturing(7));
        assert!(b.capture_backend().is_capturing(8));
        assert!(b.current_holes().iter().all(|h| !h.visible));
        assert!(b.hosted_pids().is_empty());

        // Explicit IPC opt-in for DRM Safari hole-cutout mode.
        let reply = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"set_drm_hole_punch","bundle_id":"com.apple.Safari","enabled":true}"#,
            ),
            now,
        );
        assert!(reply.contains("\"ok\":true"), "{reply}");
        assert_eq!(b.render_mode(7), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(b.render_mode(8), Some(RenderMode::HolePunchDirect));
        assert!(b.capture_backend().is_capturing(7));
        assert!(!b.capture_backend().is_capturing(8));

        let holes = b.current_holes();
        assert!(!holes[0].visible, "Notes must remain non-hole-punched");
        assert!(holes[1].visible, "DRM Safari must emit visible hole cutout");
        assert_eq!(holes[1].content_rect, Rect::new(50, 60, 800, 600));
        assert_eq!(b.hosted_pids(), vec![43]);

        let state = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"get_window_state","cg_window_id":8}"#),
            now,
        );
        assert!(state.contains(r#""render_mode":"hole_punch_drm""#), "{state}");

        // Opt back out -> Safari seamlessly returns to ZeroCopyScreenCapture and heals hole.
        let reply_off = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"set_drm_hole_punch","bundle_id":"com.apple.Safari","enabled":false}"#,
            ),
            now,
        );
        assert!(reply_off.contains("\"ok\":true"), "{reply_off}");
        assert_eq!(b.render_mode(8), Some(RenderMode::ZeroCopyScreenCapture));
        assert!(b.capture_backend().is_capturing(8));
        assert!(b.current_holes().iter().all(|h| !h.visible));
        assert!(b.hosted_pids().is_empty());
    }

    #[test]
    fn overview_hides_and_restores_opt_in_drm_hole() {
        let mut b = bridge(true);
        b.set_drm_hole_punch_window(7, true).unwrap();
        assert!(b.current_holes()[0].visible);
        for overview in [true, false] {
            b.apply_wm_window_state(
                7,
                Rect::new(0, 0, 500, 300),
                None,
                None,
                None,
                Some(overview),
                false,
                false,
                Instant::now(),
            )
            .unwrap();
            assert_eq!(b.current_holes()[0].visible, !overview);
        }
    }

    #[test]
    fn pause_off_workspace_or_minimized() {
        let mut b = bridge(true);
        for (visible, minimized) in [(false, false), (true, false), (true, true), (true, false)] {
            b.apply_wm_window_state(
                7,
                Rect::new(0, 0, 500, 300),
                None,
                None,
                Some(visible),
                None,
                false,
                minimized,
                Instant::now(),
            )
            .unwrap();
            assert_eq!(b.capture_backend().is_capturing(7), visible && !minimized);
        }
    }

    #[test]
    fn drm_safari_alignment_applies_crop_top_and_host_origin_and_occluders() {
        let mut mac = MockMacWindowBackend::new();
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 99,
            host_pid: 4321,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari DRM".into(),
            quartz_rect: crate::geometry::MacRect::new(0.0, 0.0, 900.0, 628.0),
            crop_top: 28.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut capture = MockCaptureBackend::new();
        capture.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::new(200.0, 60.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            capture,
        );
        b.set_drm_hole_punch_bundle("com.apple.Safari", true).unwrap();
        b.register_window(
            99,
            4321,
            "com.apple.Safari",
            "Safari DRM",
            None,
            Rect::new(100, 100, 900, 600),
        )
        .unwrap();
        let t0 = Instant::now();
        b.apply_wm_window_state(
            99,
            Rect::new(120, 80, 900, 630),
            Some(Rect::new(120, 110, 900, 600)),
            Some(vec![Rect::new(500, 300, 200, 150)]),
            Some(true),
            Some(false),
            true,
            false,
            t0 + std::time::Duration::from_millis(20),
        )
        .unwrap();
        // Content cutout is (120, 110, 900, 600) inside host at (200, 60) ->
        // content Quartz = (320, 170, 900, 600), shifted up by crop_top=28 -> (320, 142, 900, 628).
        assert_eq!(
            b.mac_backend().window(99).unwrap().quartz_rect,
            crate::geometry::MacRect::new(320.0, 142.0, 900.0, 628.0)
        );
        let holes = b.current_holes();
        assert_eq!(holes.len(), 1);
        assert!(holes[0].visible);
        assert_eq!(holes[0].content_rect, Rect::new(120, 110, 900, 600));
        assert_eq!(holes[0].occluders, vec![Rect::new(500, 300, 200, 150)]);
    }

    #[test]
    fn windowed_host_origin_translates_webkit_move_and_resize_and_tracks_host_drag() {
        let mac = MockMacWindowBackend::new();
        let mut capture = MockCaptureBackend::new();
        capture.permission = Some(false);
        // Host KDE window sits on the right half of a 1440x900 display with a 28pt macOS titlebar.
        let mut b = WindowBridge::new(
            DisplayGeometry::new(720.0, 78.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            capture,
        );
        let t0 = Instant::now();
        let reply = b.handle_ipc(IpcMessage::parse_line(r#"{"cmd":"open_webkit"}"#), t0);
        assert!(reply.contains("\"ok\":true"), "{reply}");
        let id = b
            .window_by_app_id("macos-org.waycompose.safari-webkit")
            .unwrap()
            .cg_window_id;

        // Initial placement uses host origin (720 + 80 = 800, 78 + 80 = 158).
        let host0 = b.mac_backend().window(id).unwrap().quartz_rect;
        assert_eq!(host0, crate::geometry::MacRect::new(800.0, 158.0, 1024.0, 720.0));

        // KWin drags AND resizes the window with a 30px Breeze SSD titlebar (frame y=120, client y=150).
        b.apply_wm_window_state(
            id,
            Rect::new(200, 120, 640, 510),
            Some(Rect::new(200, 150, 640, 480)),
            Some(vec![Rect::new(0, 760, 1280, 40)]),
            Some(true),
            Some(false),
            true,
            false,
            t0 + std::time::Duration::from_millis(20),
        )
        .unwrap();
        // Borderless WKWebView aligns to client_rect (720+200=920, 78+150=228, 640x480),
        // and Cocoa bottom-left Y = 900 - (228 + 480) = 192.
        let host1 = b.mac_backend().window(id).unwrap().quartz_rect;
        assert_eq!(host1, crate::geometry::MacRect::new(920.0, 228.0, 640.0, 480.0));
        assert_eq!(
            b.display().quartz_to_cocoa(host1),
            crate::geometry::MacRect::new(920.0, 192.0, 640.0, 480.0)
        );
        let holes = b.current_holes();
        assert_eq!(holes.len(), 1);
        assert_eq!(holes[0].content_rect, Rect::new(200, 150, 640, 480));
        assert!(holes[0].visible);
        assert_eq!(b.hosted_pids(), vec![std::process::id() as i32]);

        // Now drag ONLY position inside KDE (same size 640x480 -> moved to x=350, y=240).
        b.apply_wm_window_state(
            id,
            Rect::new(350, 210, 640, 510),
            Some(Rect::new(350, 240, 640, 480)),
            None,
            Some(true),
            Some(false),
            true,
            false,
            t0 + std::time::Duration::from_millis(40),
        )
        .unwrap();
        assert_eq!(
            b.mac_backend().window(id).unwrap().quartz_rect,
            crate::geometry::MacRect::new(1070.0, 318.0, 640.0, 480.0)
        );

        // Now drag the host KDE macOS window itself from (720, 78) to (100, 50).
        b.set_host_compositor_pid(9999);
        assert!(b.mac_backend().watched_pids.contains(&9999));
        b.handle_macos_event(
            MacOsEvent::WindowMoved {
                cg_window_id: 55555,
                host_pid: 9999,
                quartz_rect: crate::geometry::MacRect::new(100.0, 22.0, 1280.0, 828.0),
            },
            &[],
            &[],
            t0 + std::time::Duration::from_millis(60),
        )
        .unwrap();
        assert!(b.take_host_origin_dirty());
        let moved_host = b
            .update_display_origin(
                DisplayGeometry::new(100.0, 50.0, 1.0, 900.0),
                t0 + std::time::Duration::from_millis(65),
            )
            .unwrap();
        assert!(moved_host);
        // Embedded WKWebView immediately translates to (100+350=450, 50+240=290, 640x480).
        assert_eq!(
            b.mac_backend().window(id).unwrap().quartz_rect,
            crate::geometry::MacRect::new(450.0, 290.0, 640.0, 480.0)
        );
    }

    #[test]
    fn compositor_holes_client_forwards_holes_and_reads_live_host_origin() {
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use crate::kwin_ipc::CompositorHolesClient;

        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "wc-bhc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("wayland-0.holes");
        let listener = UnixListener::bind(&sock).unwrap();

        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert!(line.contains("\"cmd\":\"set_holes\""), "{line}");
            assert!(line.contains("\"target\":\"kwin\""), "{line}");
            assert!(line.contains("\"x\":120,\"y\":150,\"w\":640,\"h\":480"), "{line}");
            assert!(line.contains("\"hosted_pids\":[4242]"), "{line}");
            writeln!(
                stream,
                "{{\"ok\":true,\"window_id\":3,\"x\":720.00,\"y\":78.00,\"w\":1280.00,\"h\":800.00,\"scale\":2.00,\"screen_height\":900.00,\"host_pid\":8888}}"
            )
            .unwrap();
            stream.flush().unwrap();
        });

        let mut client = CompositorHolesClient::new(vec![sock], "kwin");
        let hole = HoleGeometryUpdate {
            app_id: "macos-org.waycompose.safari-webkit".into(),
            content_rect: Rect::new(120, 150, 640, 480),
            corner_radius: 0.0,
            occluders: vec![Rect::new(0, 760, 1280, 40)],
            visible: true,
        };
        let origin = client.push_holes(&[hole], &[4242]).unwrap();
        assert_eq!(origin.window_id, 3);
        assert_eq!(origin.x, 720.0);
        assert_eq!(origin.y, 78.0);
        assert_eq!(origin.screen_height, 900.0);
        assert_eq!(origin.host_pid, Some(8888));

        server.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dbus_permissions_methods_and_startup_notification_routing() {
        use crate::app_lifecycle::{
            ACTION_OPEN_ACCESSIBILITY, ACTION_OPEN_MANAGER, NOTIFICATIONS_IFACE,
            NOTIFICATIONS_PATH,
        };
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, Endian};
        use crate::macos_ax::{TccPermissionState, TccPermissionsStatus};

        let mut mac = MockMacWindowBackend::new();
        mac.tcc_permissions = Some(TccPermissionsStatus {
            accessibility: TccPermissionState::Denied,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::NotDetermined,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let now = Instant::now();

        // 1. D-Bus GetPermissionsStatus() returns live JSON status.
        let get_msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "GetPermissionsStatus",
            None,
            Vec::new(),
        );
        let MenuDbusReply::Return {
            signature, body, ..
        } = bridge
            .handle_dbus_ext_call(&get_msg, now)
            .expect("GetPermissionsStatus handled")
        else {
            panic!("expected Return reply");
        };
        assert_eq!(signature, Some("s"));
        let mut r = DbusReader::new(&body, Endian::Little);
        let json = r.get_string().unwrap();
        assert!(json.contains("\"accessibility\":\"denied\""), "{json}");
        assert!(json.contains("\"screen_recording\":\"granted\""), "{json}");
        assert!(json.contains("\"location\":\"not_determined\""), "{json}");

        // 2. D-Bus OpenPermissionSettings(s) delegates allowlisted key and rejects unknown key.
        let mut open_w = DbusWriter::new_le();
        open_w.put_string("screen_recording");
        let open_msg = DbusMessage::method_call(
            2,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "OpenPermissionSettings",
            Some("s"),
            open_w.into_bytes(),
        );
        assert!(matches!(
            bridge.handle_dbus_ext_call(&open_msg, now),
            Some(MenuDbusReply::Return { .. })
        ));
        assert_eq!(
            bridge.mac_backend().opened_permission_settings(),
            vec!["screen_recording".to_string()]
        );

        let mut bad_w = DbusWriter::new_le();
        bad_w.put_string("invalid_key");
        let bad_msg = DbusMessage::method_call(
            3,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "OpenPermissionSettings",
            Some("s"),
            bad_w.into_bytes(),
        );
        assert!(matches!(
            bridge.handle_dbus_ext_call(&bad_msg, now),
            Some(MenuDbusReply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            })
        ));

        // 3. One-shot startup notification fires once on set_dbus_unique_name() and routes ActionInvoked.
        bridge.set_dbus_unique_name(":1.50");
        bridge.set_dbus_unique_name(":1.50");
        let asks = bridge.drain_pending_notify_asks();
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].1, PERMISSIONS_NOTIFY_SENTINEL);

        let notify_msg = bridge
            .lifecycle_mut()
            .create_ask_notification_call(20, asks[0].0, &asks[0].1, &asks[0].2);
        assert_eq!(notify_msg.member.as_deref(), Some("Notify"));
        let mut ret_w = DbusWriter::new_le();
        ret_w.put_u32(801);
        let ret_msg = DbusMessage::method_return(21, 20, Some(":1.50"), Some("u"), ret_w.into_bytes());
        bridge.handle_dbus_method_return(20, &ret_msg);

        let mut sig_w = DbusWriter::new_le();
        sig_w.put_u32(801);
        sig_w.put_string(ACTION_OPEN_ACCESSIBILITY);
        let sig_msg = DbusMessage::signal(
            22,
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig_w.into_bytes(),
        );
        bridge.handle_dbus_signal(&sig_msg);
        assert!(
            bridge.apps_manager().is_open(),
            "clicking ANY missing-permissions notification action must open the Permissions Checklist"
        );
        assert_eq!(
            bridge.apps_manager().active_tab(),
            crate::apps_manager::ManagerTab::Permissions
        );
        assert_eq!(
            bridge.mac_backend().opened_permission_settings(),
            vec!["screen_recording".to_string(), "accessibility".to_string()]
        );

        // 4. ActionInvoked("open_manager") also opens the Permissions Checklist window.
        bridge.close_apps_manager();
        let status = bridge.mac_backend().tcc_permissions_status().unwrap();
        let _ = bridge
            .lifecycle_mut()
            .create_permissions_notification_call(30, &status)
            .unwrap();
        let mut ret2_w = DbusWriter::new_le();
        ret2_w.put_u32(802);
        let ret2_msg = DbusMessage::method_return(31, 30, Some(":1.50"), Some("u"), ret2_w.into_bytes());
        bridge.handle_dbus_method_return(30, &ret2_msg);

        let mut sig2_w = DbusWriter::new_le();
        sig2_w.put_u32(802);
        sig2_w.put_string(ACTION_OPEN_MANAGER);
        let sig2_msg = DbusMessage::signal(
            32,
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig2_w.into_bytes(),
        );
        assert!(!bridge.apps_manager().is_open());
        bridge.handle_dbus_signal(&sig2_msg);
        assert!(bridge.apps_manager().is_open());
        assert_eq!(
            bridge.apps_manager().active_tab(),
            crate::apps_manager::ManagerTab::Permissions
        );
    }

    #[test]
    fn default_zero_copy_window_keeps_crop_top_zero_for_full_window() {
        let mut mac = MockMacWindowBackend::new();
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 105,
            host_pid: 5500,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: crate::geometry::MacRect::new(100.0, 80.0, 1000.0, 700.0),
            crop_top: 52.0,
            on_screen: true,
            minimized: false,
            active: true,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut capture = MockCaptureBackend::new();
        capture.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            capture,
        );
        let t0 = Instant::now();
        b.register_window(
            105,
            5500,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(100, 80, 1000, 700),
        )
        .unwrap();
        assert_eq!(b.window(105).unwrap().crop_top, 0.0);

        b.apply_wm_window_state(
            105,
            Rect::new(120, 90, 960, 640),
            Some(Rect::new(120, 120, 960, 610)),
            None,
            Some(true),
            Some(false),
            true,
            false,
            t0 + Duration::from_millis(20),
        )
        .unwrap();
        // Full macOS window (including unified Safari tab bar) preserved with crop_top = 0.
        assert_eq!(
            b.mac_backend().window(105).unwrap().quartz_rect,
            crate::geometry::MacRect::new(120.0, 90.0, 960.0, 640.0)
        );
    }

    #[test]
    fn active_window_changed_dbus_and_host_focus_forward_to_dictation_socket() {
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, Endian, decode_bridge_method_call};

        let dir = std::path::PathBuf::from("/tmp").join(format!(
            "wc-dict-focus-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .subsec_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("dictation-focus.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let received = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recv_srv = std::sync::Arc::clone(&received);
        let srv = std::thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) > 0 {
                    recv_srv.lock().unwrap().push(line);
                }
            }
        });

        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );
        b.set_dictation_focus_socket(Some(sock.clone()));
        b.set_host_compositor_pid(7777);

        let now = Instant::now();
        // 1. Incoming D-Bus ActiveWindowChanged(pid, app_id, caption, is_mac_proxy)
        let mut w = DbusWriter::new_le();
        w.put_u32(4242);
        w.put_string("org.t3code.T3");
        w.put_string("T3 Code");
        w.put_bool(false);
        let msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "ActiveWindowChanged",
            Some("ussb"),
            w.into_bytes(),
        );
        let (wire_dec, _) = DbusMessage::try_decode(&msg.encode()).unwrap().unwrap();
        assert_eq!(wire_dec.endian, Endian::Little);
        let ev = decode_bridge_method_call(&wire_dec).unwrap();
        let reply = b.handle_dbus_event(ev, now);
        assert!(reply.contains("\"ok\":true"), "{reply}");

        // 2. Host KWin macOS window becomes active -> host_focus true
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 7777,
                bundle_id: "org.waycompose.kwin".into(),
            },
            &[],
            &[],
            now,
        )
        .unwrap();

        // 3. Another native macOS app becomes active -> host_focus false
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 8888,
                bundle_id: "com.apple.Finder".into(),
            },
            &[],
            &[],
            now,
        )
        .unwrap();

        srv.join().unwrap();
        let lines = received.lock().unwrap().clone();
        assert_eq!(
            lines,
            vec![
                "{\"op\":\"window_focus\",\"pid\":4242,\"app_id\":\"org.t3code.T3\",\"caption\":\"T3 Code\",\"is_mac_proxy\":false}\n",
                "{\"op\":\"host_focus\",\"active\":true}\n",
                "{\"op\":\"host_focus\",\"active\":false}\n",
            ]
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ipc_print_dialog_permissions_registration_and_fallback_notification() {
        use crate::app_lifecycle::{
            ACTION_OPEN_SCREEN_RECORDING, NOTIFICATIONS_IFACE, NOTIFICATIONS_PATH,
        };
        use crate::dbus_bridge::Endian;

        let mut mac = MockMacWindowBackend::new();
        mac.tcc_permissions = Some(TccPermissionsStatus {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Denied,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::Granted,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        });
        let mut capture = MockCaptureBackend::new();
        capture.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            capture,
        );
        let now = Instant::now();

        // 1. get_permissions returns live TCC states
        let perm_reply = b.handle_ipc(IpcMessage::parse_line(r#"{"cmd":"get_permissions"}"#), now);
        assert!(perm_reply.contains("\"ok\":true"), "{perm_reply}");
        assert!(perm_reply.contains("\"accessibility\":\"granted\""), "{perm_reply}");
        assert!(perm_reply.contains("\"screen_recording\":\"denied\""), "{perm_reply}");
        assert!(perm_reply.contains("\"camera\":\"granted\""), "{perm_reply}");

        // 2. notify_print_fallback queues localized notification with Open Settings button
        let fb_reply = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"notify_print_fallback","missing":["screen_recording"]}"#),
            now,
        );
        assert!(fb_reply.contains("\"ok\":true"), "{fb_reply}");
        let asks = b.drain_pending_notify_asks();
        assert_eq!(asks.len(), 1);
        assert_eq!(asks[0].1, PRINT_FALLBACK_NOTIFY_SENTINEL);
        let notify_msg = b
            .lifecycle_mut()
            .create_ask_notification_call(50, asks[0].0, &asks[0].1, &asks[0].2);
        let mut r = DbusReader::new(&notify_msg.body, Endian::Little);
        assert_eq!(r.get_string().unwrap(), "Waycompose");
        assert_eq!(r.get_u32().unwrap(), 0);
        let _icon = r.get_string().unwrap();
        let summary = r.get_string().unwrap();
        let body = r.get_string().unwrap();
        let actions = r.get_string_array().unwrap();
        assert!(summary.contains("Print via macOS"), "{summary}");
        assert!(body.contains("Screen Recording"), "{body}");
        assert!(actions.iter().any(|a| a == ACTION_OPEN_SCREEN_RECORDING), "{actions:?}");

        // Clicking [Open Screen Recording Settings] routes to open_permission_settings
        let mut ret_w = DbusWriter::new_le();
        ret_w.put_u32(950);
        let ret_msg = DbusMessage::method_return(51, 50, Some(":1.50"), Some("u"), ret_w.into_bytes());
        b.handle_dbus_method_return(50, &ret_msg);
        let mut sig_w = DbusWriter::new_le();
        sig_w.put_u32(950);
        sig_w.put_string(ACTION_OPEN_SCREEN_RECORDING);
        let sig_msg = DbusMessage::signal(
            52,
            NOTIFICATIONS_PATH,
            NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig_w.into_bytes(),
        );
        b.handle_dbus_signal(&sig_msg);
        assert_eq!(
            b.mac_backend().opened_permission_settings(),
            vec!["screen_recording".to_string()]
        );

        // 3. register_print_dialog watches PID and proxies late-created Print dialog window
        let reg_reply = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"register_print_dialog","host_pid":6123}"#),
            now,
        );
        assert!(reg_reply.contains("\"ok\":true"), "{reg_reply}");
        assert!(b.mac_backend().watched_pids.contains(&6123));

        b.handle_macos_event(
            MacOsEvent::WindowCreated {
                info: crate::macos_ax::NativeWindowInfo {
                    cg_window_id: 9123,
                    host_pid: 6123,
                    bundle_id: String::new(),
                    title: "Print".into(),
                    quartz_rect: crate::geometry::MacRect::new(100.0, 100.0, 620.0, 520.0),
                    crop_top: 0.0,
                    on_screen: true,
                    minimized: false,
                    active: true,
                    ..crate::macos_ax::NativeWindowInfo::default()
                },
            },
            &[],
            &[],
            now,
        )
        .unwrap();
        let tracked = b.window(9123).expect("print dialog window must be tracked");
        assert_eq!(tracked.app_id, "macos-org.waycompose.print-dialog");
        assert_eq!(tracked.title, "Print");
    }

    #[test]
    fn ipc_session_logout_handles_unsaved_block_force_and_drop_cleanup() {
        use crate::app_lifecycle::{AppClosePolicy, SessionLogoutCleanup};
        use crate::macos_ax::{MockMacCommand, NativeWindowInfo, RunningAppInfo};
        use std::sync::{Arc, Mutex};

        let mut mac = MockMacWindowBackend::new();
        // Pre-existing Finder app (no WC_SESSION_ID) -> never touched.
        mac.running_apps.push(RunningAppInfo {
            pid: 1100,
            bundle_id: "com.apple.Finder".into(),
            name: "Finder".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.alive_pids.insert(1100);

        // Session-launched Notes configured with KeepInBackground -> never killed.
        mac.running_apps.push(RunningAppInfo {
            pid: 1200,
            bundle_id: "com.apple.Notes".into(),
            name: "Notes".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.alive_pids.insert(1200);
        mac.session_tagged_pids.insert(1200, "sess-bridge".into());

        // Session-launched TextEdit with unsaved changes -> blocks graceful logout.
        mac.running_apps.push(RunningAppInfo {
            pid: 1300,
            bundle_id: "com.apple.TextEdit".into(),
            name: "TextEdit".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.alive_pids.insert(1300);
        mac.session_tagged_pids.insert(1300, "sess-bridge".into());
        mac.stubborn_apps.insert(1300);
        mac.insert_window(NativeWindowInfo {
            cg_window_id: 700,
            host_pid: 1300,
            bundle_id: "com.apple.TextEdit".into(),
            title: "Untitled.rtf — Edited".into(),
            quartz_rect: crate::geometry::MacRect::new(50.0, 50.0, 600.0, 400.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        // Session-tagged helper descendant.
        mac.alive_pids.insert(1301);
        mac.session_tagged_pids.insert(1301, "sess-bridge".into());

        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let policy_path = std::env::temp_dir().join(format!(
            "wc-bridge-logout-policy-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&policy_path);
        *b.lifecycle_mut() =
            AppLifecycleManager::new(crate::app_lifecycle::AppClosePolicyStore::load(
                policy_path.clone(),
            ));
        b.lifecycle_mut()
            .policies_mut()
            .set("com.apple.Notes", AppClosePolicy::KeepInBackground)
            .unwrap();
        b.set_session_id(Some("sess-bridge".into()));
        b.set_logout_cleanup(SessionLogoutCleanup::new(
            Duration::from_millis(15),
            Duration::from_millis(5),
            Duration::from_millis(10),
        ));
        b.register_window(
            700,
            1300,
            "com.apple.TextEdit",
            "Untitled.rtf — Edited",
            None,
            Rect::new(50, 50, 600, 400),
        )
        .unwrap();

        let now = Instant::now();
        // 1. Graceful session_logout (force=false) -> Blocked by TextEdit, focuses it, NEVER signals!
        let blocked_reply =
            b.handle_ipc_line(r#"{"cmd":"session_logout","force":false}"#, now);
        assert!(blocked_reply.contains("\"ok\":false"), "{blocked_reply}");
        assert!(blocked_reply.contains("\"blocked\":true"), "{blocked_reply}");
        assert!(
            blocked_reply.contains("\"bundle_id\":\"com.apple.TextEdit\""),
            "{blocked_reply}"
        );
        assert!(b.mac_backend().commands.contains(&MockMacCommand::ActivateApp { pid: 1300 }));
        assert!(b
            .mac_backend()
            .commands
            .contains(&MockMacCommand::RaiseAndFocus {
                cg_window_id: 700,
                host_pid: 1300,
            }));
        assert_eq!(b.drain_wm_activations(), vec!["macos-com.apple.TextEdit"]);
        assert!(
            !b.mac_backend()
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::SignalPid { .. }))
        );
        assert!(b.mac_backend().is_pid_alive(1300));
        assert!(b.mac_backend().is_pid_alive(1301));

        // 2. Forced session_logout (force=true) -> terminates TextEdit + helper, skips Finder & Notes!
        let forced_reply =
            b.handle_ipc_line(r#"{"cmd":"session_logout","force":true}"#, now);
        assert!(forced_reply.contains("\"ok\":true"), "{forced_reply}");
        assert!(forced_reply.contains("\"blocked\":false"), "{forced_reply}");
        assert!(forced_reply.contains("\"quit_pids\":[1300]"), "{forced_reply}");
        assert!(
            forced_reply.contains("\"sigtermed_pids\":[1301]"),
            "{forced_reply}"
        );
        assert!(
            forced_reply.contains("\"skipped_keep_running_pids\":[1200]"),
            "{forced_reply}"
        );
        assert!(b.mac_backend().is_pid_alive(1100));
        assert!(b.mac_backend().is_pid_alive(1200));
        assert!(!b.mac_backend().is_pid_alive(1300));
        assert!(!b.mac_backend().is_pid_alive(1301));

        // 3. Verify Drop triggers session logout cleanup when session_logout_on_drop=true.
        struct SharedMock(Arc<Mutex<MockMacWindowBackend>>);
        impl MacWindowBackend for SharedMock {
            fn accessibility_status(&self) -> crate::macos_ax::AccessibilityStatus {
                self.0.lock().unwrap().accessibility_status()
            }
            fn list_windows(
                &self,
                p: &[i32],
                b: &[String],
            ) -> io::Result<Vec<crate::macos_ax::NativeWindowInfo>> {
                self.0.lock().unwrap().list_windows(p, b)
            }
            fn set_geometry(&mut self, id: u32, p: i32, r: crate::geometry::MacRect) -> io::Result<()> {
                self.0.lock().unwrap().set_geometry(id, p, r)
            }
            fn set_minimized(&mut self, id: u32, p: i32, m: bool) -> io::Result<()> {
                self.0.lock().unwrap().set_minimized(id, p, m)
            }
            fn raise_and_focus(&mut self, id: u32, p: i32) -> io::Result<()> {
                self.0.lock().unwrap().raise_and_focus(id, p)
            }
            fn close_window(&mut self, id: u32, p: i32) -> io::Result<()> {
                self.0.lock().unwrap().close_window(id, p)
            }
            fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
                self.0.lock().unwrap().list_running_apps()
            }
            fn quit_app(&mut self, pid: i32, force: bool) -> io::Result<()> {
                self.0.lock().unwrap().quit_app(pid, force)
            }
            fn find_session_pids(&self, sid: &str) -> Vec<i32> {
                self.0.lock().unwrap().find_session_pids(sid)
            }
            fn is_pid_alive(&self, pid: i32) -> bool {
                self.0.lock().unwrap().is_pid_alive(pid)
            }
            fn signal_pid(&mut self, pid: i32, sig: i32) -> io::Result<()> {
                self.0.lock().unwrap().signal_pid(pid, sig)
            }
        }

        let shared = Arc::new(Mutex::new(MockMacWindowBackend::new()));
        {
            let mut g = shared.lock().unwrap();
            g.alive_pids.insert(5500);
            g.session_tagged_pids.insert(5500, "sess-drop".into());
        }
        {
            let mut drop_bridge = WindowBridge::new(
                DisplayGeometry::default(),
                WindowReconciler::default(),
                None,
                SharedMock(Arc::clone(&shared)),
                MockCaptureBackend::new(),
            );
            drop_bridge.set_session_id(Some("sess-drop".into()));
            drop_bridge.set_session_logout_on_drop(true);
            drop_bridge.set_logout_cleanup(SessionLogoutCleanup::new(
                Duration::from_millis(10),
                Duration::from_millis(5),
                Duration::from_millis(10),
            ));
        }
        assert!(
            !shared.lock().unwrap().is_pid_alive(5500),
            "Drop with WC_SESSION_LOGOUT_CLEANUP=1 must clean up session-tagged PIDs"
        );

        let _ = std::fs::remove_file(&policy_path);
    }

    #[test]
    fn ipc_and_dbus_macos_decorations_roundtrip_and_crop_top_zero() {
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, Endian};

        let mut b = bridge(true);
        let now = Instant::now();

        // Default is enabled (true), and crop_top remains 0.
        assert!(b.macos_decorations_enabled());
        assert!(b.apps_manager().macos_decorations_enabled());
        assert_eq!(b.window(7).unwrap().crop_top, 0.0);

        let r_get0 = b.handle_ipc_line(r#"{"cmd":"get_macos_decorations"}"#, now);
        assert_eq!(r_get0, "{\"ok\":true,\"decorations_enabled\":true}\n");

        // IPC mode: "off" -> false
        let r_off = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","mode":"off"}"#, now);
        assert_eq!(r_off, "{\"ok\":true,\"decorations_enabled\":false}\n");
        assert!(!b.macos_decorations_enabled());
        assert!(!b.apps_manager().macos_decorations_enabled());
        assert_eq!(b.window(7).unwrap().crop_top, 0.0);

        // IPC mode: "on" -> true
        let r_on = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","mode":"on"}"#, now);
        assert_eq!(r_on, "{\"ok\":true,\"decorations_enabled\":true}\n");
        assert!(b.macos_decorations_enabled());
        assert!(b.apps_manager().macos_decorations_enabled());

        // IPC mode: "toggle" -> false, then omitted mode defaults to "toggle" -> true
        let r_tog1 = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","mode":"toggle"}"#, now);
        assert_eq!(r_tog1, "{\"ok\":true,\"decorations_enabled\":false}\n");
        let r_tog2 = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations"}"#, now);
        assert_eq!(r_tog2, "{\"ok\":true,\"decorations_enabled\":true}\n");

        // IPC convenience boolean "enabled": false / true
        let r_en_false =
            b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","enabled":false}"#, now);
        assert_eq!(r_en_false, "{\"ok\":true,\"decorations_enabled\":false}\n");
        let r_en_true = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","enabled":true}"#, now);
        assert_eq!(r_en_true, "{\"ok\":true,\"decorations_enabled\":true}\n");

        // Invalid mode returns error without changing state
        let r_bad = b.handle_ipc_line(r#"{"cmd":"set_macos_decorations","mode":"bogus"}"#, now);
        assert!(r_bad.contains("\"ok\":false"), "{r_bad}");
        assert!(b.macos_decorations_enabled());

        // handle_ipc fallback also works for get/toggle/explicit aliases
        let r_fb_tog = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations"}"#),
            now,
        );
        assert_eq!(r_fb_tog, "{\"ok\":true,\"decorations_enabled\":false}\n");
        let r_fb_get = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"get_macos_decorations"}"#),
            now,
        );
        assert_eq!(r_fb_get, "{\"ok\":true,\"decorations_enabled\":false}\n");
        let r_fb_on = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations_on"}"#),
            now,
        );
        assert_eq!(r_fb_on, "{\"ok\":true,\"decorations_enabled\":true}\n");
        let r_fb_off = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations_off"}"#),
            now,
        );
        assert_eq!(r_fb_off, "{\"ok\":true,\"decorations_enabled\":false}\n");

        // D-Bus GetMacosDecorations() -> false
        let get_msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "GetMacosDecorations",
            None,
            Vec::new(),
        );
        let MenuDbusReply::Return { signature, body } = b
            .handle_dbus_ext_call(&get_msg, now)
            .expect("GetMacosDecorations handled")
        else {
            panic!("expected Return reply");
        };
        assert_eq!(signature, Some("b"));
        assert!(!DbusReader::new(&body, Endian::Little).get_bool().unwrap());

        // D-Bus SetMacosDecorations("on") -> true, then "toggle" -> false, then invalid -> InvalidArgs
        for (mode, expected) in [("on", true), ("toggle", false), ("off", false), ("toggle", true)] {
            let mut w = DbusWriter::new_le();
            w.put_string(mode);
            let set_msg = DbusMessage::method_call(
                2,
                DBUS_SERVICE_NAME,
                DBUS_OBJECT_PATH,
                DBUS_INTERFACE,
                "SetMacosDecorations",
                Some("s"),
                w.into_bytes(),
            );
            let MenuDbusReply::Return { signature, body } = b
                .handle_dbus_ext_call(&set_msg, now)
                .expect("SetMacosDecorations handled")
            else {
                panic!("expected Return reply for mode {mode}");
            };
            assert_eq!(signature, Some("b"));
            assert_eq!(
                DbusReader::new(&body, Endian::Little).get_bool().unwrap(),
                expected
            );
            assert_eq!(b.macos_decorations_enabled(), expected);
            assert_eq!(b.apps_manager().macos_decorations_enabled(), expected);
        }

        let mut bad_w = DbusWriter::new_le();
        bad_w.put_string("nonsense");
        let bad_dbus = DbusMessage::method_call(
            3,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "SetMacosDecorations",
            Some("s"),
            bad_w.into_bytes(),
        );
        assert!(matches!(
            b.handle_dbus_ext_call(&bad_dbus, now),
            Some(MenuDbusReply::Error {
                name: "org.freedesktop.DBus.Error.InvalidArgs",
                ..
            })
        ));
    }

    #[test]
    fn kwin_ipc_parses_macos_decorations_modes_and_enabled_boolean_and_roundtrips() {
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"get_macos_decorations"}"#).unwrap(),
            IpcMessage::GetMacosDecorations
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"on"}"#).unwrap(),
            IpcMessage::SetMacosDecorations { mode: "on".into() }
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"off"}"#).unwrap(),
            IpcMessage::SetMacosDecorations { mode: "off".into() }
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"toggle"}"#).unwrap(),
            IpcMessage::SetMacosDecorations {
                mode: "toggle".into()
            }
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","enabled":false}"#).unwrap(),
            IpcMessage::SetMacosDecorations { mode: "off".into() }
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","enabled":true}"#).unwrap(),
            IpcMessage::SetMacosDecorations { mode: "on".into() }
        );
        assert_eq!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations"}"#).unwrap(),
            IpcMessage::SetMacosDecorations {
                mode: "toggle".into()
            }
        );
        assert!(IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":123}"#).is_err());
        assert!(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","enabled":"yes"}"#).is_err()
        );

        let mut b = bridge(true);
        let now = Instant::now();
        assert_eq!(
            b.handle_ipc(
                IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"off"}"#),
                now
            ),
            "{\"ok\":true,\"decorations_enabled\":false}\n"
        );
        assert_eq!(
            b.handle_ipc(IpcMessage::parse_line(r#"{"cmd":"get_macos_decorations"}"#), now),
            "{\"ok\":true,\"decorations_enabled\":false}\n"
        );
        assert_eq!(
            b.handle_ipc(
                IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"toggle"}"#),
                now
            ),
            "{\"ok\":true,\"decorations_enabled\":true}\n"
        );
        assert_eq!(
            b.handle_ipc(
                IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","enabled":false}"#),
                now
            ),
            "{\"ok\":true,\"decorations_enabled\":false}\n"
        );
        assert_eq!(
            b.handle_ipc(
                IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"on"}"#),
                now
            ),
            "{\"ok\":true,\"decorations_enabled\":true}\n"
        );
        let err = b.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"set_macos_decorations","mode":"invalid"}"#),
            now,
        );
        assert!(err.contains("\"ok\":false"), "{err}");
    }

    #[test]
    fn zero_copy_windows_stage_on_virtual_display_while_drm_cutout_stays_on_primary() {
        let stage = VirtualStageBounds {
            display_id: 9001,
            x: 1728.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 101,
            host_pid: 4100,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(40.0, 40.0, 800.0, 600.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 202,
            host_pid: 4200,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari DRM".into(),
            quartz_rect: MacRect::new(80.0, 80.0, 900.0, 600.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut b = WindowBridge::new(
            DisplayGeometry::new(100.0, 50.0, 1.0, 1117.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.set_drm_hole_punch_bundle("com.apple.Safari", true).unwrap();

        // Register zero-copy Notes -> immediately moved onto virtual stage!
        b.register_window(
            101,
            4100,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(60, 70, 800, 600),
        )
        .unwrap();
        assert!(b.is_window_staged(101));
        let notes_rect = b.mac_backend().window(101).unwrap().quartz_rect;
        assert!(
            notes_rect.x >= stage.x && notes_rect.x + notes_rect.width <= stage.x + stage.w,
            "Notes must sit inside virtual stage X range: {notes_rect:?}"
        );
        assert!(
            notes_rect.y >= stage.y && notes_rect.y + notes_rect.height <= stage.y + stage.h,
            "Notes must sit inside virtual stage Y range: {notes_rect:?}"
        );
        assert_eq!(notes_rect.width, 800.0);
        assert_eq!(notes_rect.height, 600.0);
        assert_eq!(
            b.window(101).unwrap().macos_rect,
            notes_rect,
            "tracked macos_rect (used for InputTarget) must match virtual stage origin"
        );

        // Register DRM Safari -> stays off virtual stage, positioned at primary cutout!
        b.register_window(
            202,
            4200,
            "com.apple.Safari",
            "Safari DRM",
            None,
            Rect::new(120, 90, 900, 600),
        )
        .unwrap();
        assert!(!b.is_window_staged(202));

        let t0 = Instant::now();
        // Move/resize both windows in KWin:
        // - Notes moves to (300, 200) and resizes to 1024x700 -> stays on virtual stage with 1024x700!
        b.apply_wm_window_state(
            101,
            Rect::new(300, 200, 1024, 700),
            None,
            None,
            Some(true),
            Some(false),
            false,
            false,
            t0,
        )
        .unwrap();
        let notes_after = b.mac_backend().window(101).unwrap().quartz_rect;
        assert!(notes_after.x >= stage.x);
        assert_eq!(notes_after.width, 1024.0);
        assert_eq!(notes_after.height, 700.0);
        assert_eq!(b.window(101).unwrap().macos_rect, notes_after);

        // - DRM Safari moves to (150, 110, 900, 600) -> primary display at (100+150=250, 50+110=160)!
        b.apply_wm_window_state(
            202,
            Rect::new(150, 80, 900, 630),
            Some(Rect::new(150, 110, 900, 600)),
            None,
            Some(true),
            Some(false),
            false,
            false,
            t0 + Duration::from_millis(10),
        )
        .unwrap();
        assert_eq!(
            b.mac_backend().window(202).unwrap().quartz_rect,
            MacRect::new(250.0, 160.0, 900.0, 600.0)
        );

        // Dragging host KDE window moves DRM Safari, NEVER pulls staged Notes off virtual display!
        b.update_display_origin(
            DisplayGeometry::new(220.0, 90.0, 1.0, 1117.0),
            t0 + Duration::from_millis(20),
        )
        .unwrap();
        assert_eq!(b.mac_backend().window(101).unwrap().quartz_rect, notes_after);
        assert_eq!(
            b.mac_backend().window(202).unwrap().quartz_rect,
            MacRect::new(370.0, 200.0, 900.0, 600.0)
        );
    }

    #[test]
    fn focus_sync_activates_hosted_apps_once_and_respects_non_stealing_guard() {
        use crate::macos_ax::MockMacCommand;

        let stage = VirtualStageBounds {
            display_id: 9002,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.compositor_face_pid = Some(5000);
        mac.set_frontmost_pid(Some(5000));
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 301,
            host_pid: 6100,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(10.0, 10.0, 700.0, 500.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 302,
            host_pid: 6200,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari DRM".into(),
            quartz_rect: MacRect::new(20.0, 20.0, 900.0, 600.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.set_desktop_target("kwin");
        b.set_drm_hole_punch_bundle("com.apple.Safari", true).unwrap();
        b.register_window(
            301,
            6100,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(20, 20, 700, 500),
        )
        .unwrap();
        b.register_window(
            302,
            6200,
            "com.apple.Safari",
            "Safari DRM",
            None,
            Rect::new(40, 40, 900, 600),
        )
        .unwrap();

        let t0 = Instant::now();
        // 1. Focus staged zero-copy Notes -> activates PID 6100 + raises 301 ONCE (no per-tick spam).
        for step in 0..3 {
            b.apply_kwin_geometry(
                301,
                Rect::new(20 + step * 10, 20, 700, 500),
                true,
                false,
                t0 + Duration::from_millis(step as u64 * 16),
            )
            .unwrap();
        }
        let act_6100_count = b
            .mac_backend()
            .commands
            .iter()
            .filter(|c| matches!(c, MockMacCommand::ActivateApp { pid: 6100 }))
            .count();
        let raise_301_count = b
            .mac_backend()
            .commands
            .iter()
            .filter(|c| {
                matches!(
                    c,
                    MockMacCommand::RaiseAndFocus {
                        cg_window_id: 301,
                        host_pid: 6100
                    }
                )
            })
            .count();
        assert_eq!(act_6100_count, 1, "must activate Notes exactly once without spam");
        assert_eq!(raise_301_count, 1, "must raise Notes window once without spam");
        assert_eq!(b.mac_backend().frontmost_app_pid(), Some(6100));

        // 2. Focus moves to Linux window while macOS frontmost is Notes (6100) -> hands back to kwin face!
        let _ = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"event":"active_window","pid":7000,"app_id":"org.kde.konsole","caption":"Konsole","is_mac_proxy":false}"#,
            ),
            t0 + Duration::from_millis(60),
        );
        assert_eq!(b.mac_backend().activated_faces(), vec!["kwin"]);
        assert_eq!(b.mac_backend().frontmost_app_pid(), Some(5000));

        // 3. Focus DRM Safari cutout (302, PID 6200) -> activates Safari once!
        b.apply_kwin_geometry(
            302,
            Rect::new(40, 40, 900, 600),
            true,
            false,
            t0 + Duration::from_millis(80),
        )
        .unwrap();
        b.apply_kwin_geometry(
            302,
            Rect::new(50, 40, 900, 600),
            true,
            false,
            t0 + Duration::from_millis(96),
        )
        .unwrap();
        let act_6200_count = b
            .mac_backend()
            .commands
            .iter()
            .filter(|c| matches!(c, MockMacCommand::ActivateApp { pid: 6200 }))
            .count();
        assert_eq!(act_6200_count, 1, "must activate DRM Safari once");
        assert_eq!(b.mac_backend().frontmost_app_pid(), Some(6200));

        // 4. CRITICAL NON-STEALING GUARD: user Cmd+Tabs to an unrelated macOS app (Terminal PID 9999).
        // When KWin later focuses a Linux window, bridge MUST NOT steal macOS focus back!
        b.mac_backend().set_frontmost_pid(Some(9999));
        let _ = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"event":"active_window","pid":7001,"app_id":"org.kde.dolphin","caption":"Dolphin","is_mac_proxy":false}"#,
            ),
            t0 + Duration::from_millis(120),
        );
        assert_eq!(
            b.mac_backend().activated_faces(),
            vec!["kwin"],
            "must NOT steal focus when frontmost macOS app is an unrelated external app"
        );
        assert_eq!(b.mac_backend().frontmost_app_pid(), Some(9999));
    }

    #[test]
    fn teardown_and_window_removal_restore_staged_windows_before_releasing_stage() {
        use std::sync::{Arc, Mutex};

        let stage = VirtualStageBounds {
            display_id: 9003,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };

        // 1. Removing the sole staged window restores it to primary display visible origin, then releases stage.
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.primary_visible_origin = (140.0, 120.0);
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 401,
            host_pid: 7100,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(10.0, 10.0, 720.0, 480.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.register_window(
            401,
            7100,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(0, 0, 720, 480),
        )
        .unwrap();
        assert!(b.mac_backend().window(401).unwrap().quartz_rect.x >= stage.x);
        assert!(!b.mac_backend().is_virtual_stage_released());

        b.unregister_window(401).unwrap();
        assert_eq!(
            b.mac_backend().window(401).unwrap().quartz_rect,
            MacRect::new(140.0, 120.0, 720.0, 480.0)
        );
        assert!(b.mac_backend().is_virtual_stage_released());

        // 2. Bridge Drop restores all staged windows STRICTLY BEFORE releasing the virtual display.
        struct OrderedStageBackend {
            events: Arc<Mutex<Vec<String>>>,
            stage: VirtualStageBounds,
        }
        impl MacWindowBackend for OrderedStageBackend {
            fn accessibility_status(&self) -> crate::macos_ax::AccessibilityStatus {
                crate::macos_ax::AccessibilityStatus {
                    trusted: true,
                    detail: String::new(),
                }
            }
            fn list_windows(
                &self,
                _: &[i32],
                _: &[String],
            ) -> io::Result<Vec<crate::macos_ax::NativeWindowInfo>> {
                Ok(Vec::new())
            }
            fn set_geometry(&mut self, id: u32, _pid: i32, r: MacRect) -> io::Result<()> {
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("set_geometry:{id}:{:.0},{:.0}", r.x, r.y));
                Ok(())
            }
            fn set_minimized(&mut self, _: u32, _: i32, _: bool) -> io::Result<()> {
                Ok(())
            }
            fn raise_and_focus(&mut self, _: u32, _: i32) -> io::Result<()> {
                Ok(())
            }
            fn close_window(&mut self, _: u32, _: i32) -> io::Result<()> {
                Ok(())
            }
            fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
                self.events.lock().unwrap().push("ensure_stage".into());
                Some(self.stage)
            }
            fn release_virtual_stage(&self) {
                self.events.lock().unwrap().push("release_stage".into());
            }
            fn primary_display_visible_origin(&self) -> (f64, f64) {
                (100.0, 100.0)
            }
        }

        let events = Arc::new(Mutex::new(Vec::<String>::new()));
        {
            let mut cap2 = MockCaptureBackend::new();
            cap2.permission = Some(true);
            let mut drop_b = WindowBridge::new(
                DisplayGeometry::default(),
                WindowReconciler::default(),
                None,
                OrderedStageBackend {
                    events: Arc::clone(&events),
                    stage,
                },
                cap2,
            );
            drop_b
                .register_window(
                    501,
                    8100,
                    "com.apple.TextEdit",
                    "Doc",
                    None,
                    Rect::new(0, 0, 640, 480),
                )
                .unwrap();
        }
        let log = events.lock().unwrap().clone();
        let restore_idx = log
            .iter()
            .position(|e| e == "set_geometry:501:100,100")
            .expect("staged window must be restored to primary origin on Drop");
        let release_idx = log
            .iter()
            .position(|e| e == "release_stage")
            .expect("virtual stage must be released on Drop");
        assert!(
            restore_idx < release_idx,
            "staged window MUST be restored BEFORE releasing virtual stage: {log:?}"
        );
    }

    #[test]
    fn sole_wm_mode_ipc_and_cursor_warp_gating() {
        let stage = VirtualStageBounds {
            display_id: 9010,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 601,
            host_pid: 9100,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(40.0, 40.0, 800.0, 600.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 602,
            host_pid: 9200,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari DRM".into(),
            quartz_rect: MacRect::new(60.0, 60.0, 900.0, 600.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut b = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 1080.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.set_drm_hole_punch_bundle("com.apple.Safari", true)
            .unwrap();
        b.register_window(
            601,
            9100,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(20, 20, 800, 600),
        )
        .unwrap();
        b.register_window(
            602,
            9200,
            "com.apple.Safari",
            "Safari DRM",
            None,
            Rect::new(40, 40, 900, 600),
        )
        .unwrap();
        assert!(b.is_window_staged(601));
        assert!(!b.is_window_staged(602));

        let now = Instant::now();
        // Windowed mode (`sole_wm_mode == false`): IPC reports false and cursor warp is NEVER invoked.
        b.set_sole_wm_mode(false);
        assert_eq!(
            b.handle_ipc_line(r#"{"cmd":"get_sole_wm_mode"}"#, now),
            "{\"ok\":true,\"sole_wm_mode\":false}\n"
        );
        assert_eq!(b.warp_cursor_if_sole_wm(601, 100.0, 50.0), None);
        assert!(b.mac_backend().warped_cursors().is_empty());

        // Invalid `set_sole_wm_mode` payload rejected cleanly.
        assert!(
            b.handle_ipc_line(r#"{"cmd":"set_sole_wm_mode","enabled":"yes"}"#, now)
                .contains("\"ok\":false")
        );

        // Enable Full Shell Mode via IPC -> staged window hover warps to exact clamped stage coords!
        assert_eq!(
            b.handle_ipc_line(r#"{"cmd":"set_sole_wm_mode","enabled":true}"#, now),
            "{\"ok\":true,\"sole_wm_mode\":true}\n"
        );
        assert!(b.sole_wm_mode());
        let staged_rect = b.window(601).unwrap().macos_rect;
        assert_eq!(
            b.warp_cursor_if_sole_wm(601, 120.0, 80.0),
            Some((staged_rect.x + 120.0, staged_rect.y + 80.0))
        );
        // Out-of-bounds hover is clamped strictly inside the staged window on the virtual stage.
        assert_eq!(
            b.warp_cursor_if_sole_wm(601, 5000.0, -40.0),
            Some((staged_rect.x + staged_rect.width - 1.0, staged_rect.y))
        );
        // Primary-display DRM window MUST NOT warp onto the virtual stage.
        assert_eq!(b.warp_cursor_if_sole_wm(602, 100.0, 50.0), None);
        assert_eq!(
            b.mac_backend().warped_cursors(),
            vec![
                (staged_rect.x + 120.0, staged_rect.y + 80.0),
                (staged_rect.x + staged_rect.width - 1.0, staged_rect.y),
            ]
        );

        // Disable via IPC -> warping stops immediately.
        assert_eq!(
            b.handle_ipc_line(r#"{"cmd":"set_sole_wm_mode","enabled":false}"#, now),
            "{\"ok\":true,\"sole_wm_mode\":false}\n"
        );
        assert_eq!(b.warp_cursor_if_sole_wm(601, 10.0, 10.0), None);
        assert_eq!(b.mac_backend().warped_cursors().len(), 2);
    }

    #[test]
    fn staged_window_restores_to_primary_before_close_and_session_logout() {
        use crate::macos_ax::{MockMacCommand, NativeWindowInfo, RunningAppInfo};

        let stage = VirtualStageBounds {
            display_id: 9011,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.primary_visible_origin = (110.0, 90.0);
        // Window 701 arrives via WindowCreated with pre-stage primary origin (260, 180).
        mac.insert_window(NativeWindowInfo {
            cg_window_id: 701,
            host_pid: 9301,
            bundle_id: "com.apple.Notes".into(),
            title: "Notes".into(),
            quartz_rect: MacRect::new(260.0, 180.0, 760.0, 520.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });
        // Window 702 is registered directly (no pre_stage_origin) under a live KWin host origin (120, 80)
        // -> must fall back to (host_x + 24, host_y + 24) = (144, 104) behind KWin's opaque window!
        mac.insert_window(NativeWindowInfo {
            cg_window_id: 702,
            host_pid: 9302,
            bundle_id: "com.apple.TextEdit".into(),
            title: "TextEdit".into(),
            quartz_rect: MacRect::new(20.0, 20.0, 680.0, 480.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });
        mac.running_apps.push(RunningAppInfo {
            pid: 9302,
            bundle_id: "com.apple.TextEdit".into(),
            name: "TextEdit".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.session_tagged_pids
            .insert(9302, "sess-568y-test".into());
        mac.alive_pids.insert(9302);

        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut b = WindowBridge::new(
            DisplayGeometry::new(120.0, 80.0, 1.0, 1080.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.set_session_id(Some("sess-568y-test".into()));

        let now = Instant::now();
        // 1. Discover window 701 via WindowCreated -> pre_stage_origin (260, 180) recorded, then moved to stage.
        b.handle_macos_event(
            MacOsEvent::WindowCreated {
                info: NativeWindowInfo {
                    cg_window_id: 701,
                    host_pid: 9301,
                    bundle_id: "com.apple.Notes".into(),
                    title: "Notes".into(),
                    quartz_rect: MacRect::new(260.0, 180.0, 760.0, 520.0),
                    crop_top: 0.0,
                    on_screen: true,
                    minimized: false,
                    active: false,
                    ..NativeWindowInfo::default()
                },
            },
            &[9301],
            &[],
            now,
        )
        .unwrap();
        assert!(b.is_window_staged(701));
        assert!(b.mac_backend().window(701).unwrap().quartz_rect.x >= stage.x);

        // Register window 702 directly -> staged on virtual display.
        b.register_window(
            702,
            9302,
            "com.apple.TextEdit",
            "TextEdit",
            None,
            Rect::new(40, 40, 680, 480),
        )
        .unwrap();
        assert!(b.is_window_staged(702));
        assert!(b.mac_backend().window(702).unwrap().quartz_rect.x >= stage.x);

        // 2. Closing window 701 MUST restore it to pre_stage_origin (260, 180) STRICTLY BEFORE CloseWindow!
        b.handle_kwin_close(701).unwrap();
        let restore_701_idx = b
            .mac_backend()
            .commands
            .iter()
            .position(|c| {
                matches!(
                    c,
                    MockMacCommand::SetGeometry {
                        cg_window_id: 701,
                        host_pid: 9301,
                        quartz_rect,
                    } if (quartz_rect.x - 260.0).abs() < 0.01 && (quartz_rect.y - 180.0).abs() < 0.01
                )
            })
            .expect("window 701 must be moved back to pre_stage_origin before close");
        let close_701_idx = b
            .mac_backend()
            .commands
            .iter()
            .position(|c| {
                matches!(
                    c,
                    MockMacCommand::CloseWindow {
                        cg_window_id: 701,
                        host_pid: 9301,
                    }
                )
            })
            .expect("window 701 must receive CloseWindow");
        assert!(
            restore_701_idx < close_701_idx,
            "staged window 701 MUST restore to primary display BEFORE CloseWindow: {:?}",
            b.mac_backend().commands
        );

        // 3. Running session_logout MUST restore staged window 702 to (host_x + 24, host_y + 24) = (144, 104)
        //    STRICTLY BEFORE QuitApp!
        let outcome = b.session_logout(false);
        assert!(matches!(outcome, SessionLogoutOutcome::Completed(_)));
        let restore_702_idx = b
            .mac_backend()
            .commands
            .iter()
            .position(|c| {
                matches!(
                    c,
                    MockMacCommand::SetGeometry {
                        cg_window_id: 702,
                        host_pid: 9302,
                        quartz_rect,
                    } if (quartz_rect.x - 144.0).abs() < 0.01 && (quartz_rect.y - 104.0).abs() < 0.01
                )
            })
            .expect("window 702 must restore behind KWin host origin (144, 104) before session_logout quit");
        let quit_702_idx = b
            .mac_backend()
            .commands
            .iter()
            .position(|c| matches!(c, MockMacCommand::QuitApp { pid: 9302, .. }))
            .expect("session_logout must quit PID 9302");
        assert!(
            restore_702_idx < quit_702_idx,
            "staged window 702 MUST restore to primary display BEFORE QuitApp: {:?}",
            b.mac_backend().commands
        );
    }

    #[test]
    fn bridge_refuses_quit_and_force_quit_on_protected_waycompose_apps() {
        use crate::dbus_bridge::DBUS_SERVICE_NAME;
        use crate::macos_ax::{MockMacCommand, RunningAppInfo};

        let mut mac = MockMacWindowBackend::new();
        mac.running_apps.push(RunningAppInfo {
            pid: 8101,
            bundle_id: "org.waycompose.hl-app.kwin".to_string(),
            name: "KDE Plasma".to_string(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 380 * 1024 * 1024,
            resident_bytes: 420 * 1024 * 1024,
            compressed_swap_bytes: 16 * 1024 * 1024,
            cpu_time_ns: 2_000_000_000,
        });
        mac.alive_pids.insert(8101);
        mac.running_apps.push(RunningAppInfo {
            pid: 8102,
            bundle_id: "org.waycompose.hardware-helper".to_string(),
            name: "WaycomposeHardwareHelper".to_string(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 60 * 1024 * 1024,
            resident_bytes: 70 * 1024 * 1024,
            compressed_swap_bytes: 0,
            cpu_time_ns: 100_000_000,
        });
        mac.alive_pids.insert(8102);
        mac.running_apps.push(RunningAppInfo {
            pid: 8103,
            bundle_id: "com.apple.Safari".to_string(),
            name: "Safari".to_string(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 200 * 1024 * 1024,
            resident_bytes: 220 * 1024 * 1024,
            compressed_swap_bytes: 8 * 1024 * 1024,
            cpu_time_ns: 500_000_000,
        });
        mac.alive_pids.insert(8103);

        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let now = Instant::now();

        // 1. Direct quit_app refuses both graceful and forced quit for protected PIDs.
        assert_eq!(
            b.quit_app(8101, false).unwrap_err(),
            PROTECTED_SYSTEM_APP_ERR
        );
        assert_eq!(
            b.quit_app(8101, true).unwrap_err(),
            PROTECTED_SYSTEM_APP_ERR
        );
        assert_eq!(
            b.quit_app(8102, true).unwrap_err(),
            PROTECTED_SYSTEM_APP_ERR
        );

        // 2. IPC quit_app / force_quit_app refuses protected PIDs and bundles.
        let ipc_pid = b.handle_ipc_line(r#"{"cmd":"quit_app","pid":8101}"#, now);
        assert!(ipc_pid.contains("\"ok\":false"), "{ipc_pid}");
        assert!(ipc_pid.contains(PROTECTED_SYSTEM_APP_ERR), "{ipc_pid}");

        let ipc_force = b.handle_ipc_line(r#"{"cmd":"force_quit_app","pid":8102}"#, now);
        assert!(ipc_force.contains("\"ok\":false"), "{ipc_force}");
        assert!(ipc_force.contains(PROTECTED_SYSTEM_APP_ERR), "{ipc_force}");

        let ipc_bundle = b.handle_ipc_line(
            r#"{"cmd":"force_quit_app","bundle_id":"org.waycompose.hl-app.gnome"}"#,
            now,
        );
        assert!(ipc_bundle.contains("\"ok\":false"), "{ipc_bundle}");
        assert!(ipc_bundle.contains(PROTECTED_SYSTEM_APP_ERR), "{ipc_bundle}");

        // 3. D-Bus QuitApp refuses protected PIDs and bundles.
        let mut w_pid = DbusWriter::new_le();
        w_pid.put_u32(8101);
        w_pid.put_bool(true);
        let dbus_pid = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "QuitApp",
            Some("ub"),
            w_pid.into_bytes(),
        );
        match b.handle_dbus_ext_call(&dbus_pid, now) {
            Some(MenuDbusReply::Error { message, .. }) => {
                assert_eq!(message, PROTECTED_SYSTEM_APP_ERR);
            }
            other => panic!("expected D-Bus error for protected QuitApp, got {other:?}"),
        }

        let mut w_bundle = DbusWriter::new_le();
        w_bundle.put_string("org.waycompose.hardware-helper");
        w_bundle.put_bool(false);
        let dbus_bundle = DbusMessage::method_call(
            2,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "QuitApp",
            Some("sb"),
            w_bundle.into_bytes(),
        );
        match b.handle_dbus_ext_call(&dbus_bundle, now) {
            Some(MenuDbusReply::Error { message, .. }) => {
                assert_eq!(message, PROTECTED_SYSTEM_APP_ERR);
            }
            other => panic!("expected D-Bus error for protected bundle QuitApp, got {other:?}"),
        }

        // 4. ManagerUiAction::QuitApp refuses protected apps (both Quit and Force Quit).
        assert_eq!(
            b.handle_manager_action(
                ManagerUiAction::QuitApp {
                    pid: 8101,
                    force: false,
                },
                0,
                now
            )
            .unwrap_err(),
            PROTECTED_SYSTEM_APP_ERR
        );
        assert_eq!(
            b.handle_manager_action(
                ManagerUiAction::QuitApp {
                    pid: 8102,
                    force: true,
                },
                0,
                now
            )
            .unwrap_err(),
            PROTECTED_SYSTEM_APP_ERR
        );

        // Verify backend.quit_app was NEVER called for either protected PID.
        assert!(
            !b.mac_backend().commands.iter().any(|c| matches!(
                c,
                MockMacCommand::QuitApp { pid, .. } if *pid == 8101 || *pid == 8102
            )),
            "backend.quit_app must NEVER be called on protected PIDs: {:?}",
            b.mac_backend().commands
        );
        assert!(b.mac_backend().is_pid_alive(8101));
        assert!(b.mac_backend().is_pid_alive(8102));

        // 5. Normal non-protected apps (Safari) can still be quit cleanly via IPC/backend.
        let ipc_safari = b.handle_ipc_line(r#"{"cmd":"quit_app","pid":8103}"#, now);
        assert!(ipc_safari.contains("\"ok\":true"), "{ipc_safari}");
        assert!(b.mac_backend().commands.contains(&MockMacCommand::QuitApp {
            pid: 8103,
            force: false,
        }));
    }

    #[test]
    fn cosmic_foreign_toplevel_drives_bridge_geometry_dictation_focus_and_activation() {
        use crate::wayland_proxy::cosmic_opcodes;
        use crate::wayland_wire::{
            WL_DISPLAY_ID, WireReader, WireWriter, encode_frame, opcodes, recv_with_fds,
            send_with_fds,
        };
        use std::collections::VecDeque;
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct ServerState {
            list_id: Option<u32>,
            info_id: Option<u32>,
            output_id: Option<u32>,
            seat_id: Option<u32>,
            cosmic_handles: Vec<(u32, u32)>,
            activations: Vec<(u32, u32)>,
        }

        struct MiniCosmicServer {
            stream: UnixStream,
            rx_buf: Vec<u8>,
            rx_fds: VecDeque<OwnedFd>,
            types: HashMap<u32, &'static str>,
            state: Arc<Mutex<ServerState>>,
        }

        impl MiniCosmicServer {
            fn new(stream: UnixStream) -> (Self, Arc<Mutex<ServerState>>) {
                let state = Arc::new(Mutex::new(ServerState::default()));
                let mut types = HashMap::new();
                types.insert(WL_DISPLAY_ID, "wl_display");
                (
                    Self {
                        stream,
                        rx_buf: Vec::new(),
                        rx_fds: VecDeque::new(),
                        types,
                        state: Arc::clone(&state),
                    },
                    state,
                )
            }

            fn send_event(&self, obj: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
                let frame = encode_frame(obj, opcode, payload)?;
                send_with_fds(self.stream.as_raw_fd(), &frame, &[])
            }

            fn send_global(&self, reg: u32, name: u32, iface: &str, ver: u32) -> io::Result<()> {
                let mut w = WireWriter::new();
                w.put_u32(name);
                w.put_string(iface);
                w.put_u32(ver);
                self.send_event(reg, opcodes::WL_REGISTRY_EVT_GLOBAL, &w.into_bytes())
            }

            fn pump(&mut self) -> io::Result<()> {
                self.stream.set_nonblocking(true)?;
                let mut chunk = [0u8; 4096];
                loop {
                    match recv_with_fds(self.stream.as_raw_fd(), &mut chunk, &mut self.rx_fds) {
                        Ok(0) => break,
                        Ok(n) => self.rx_buf.extend_from_slice(&chunk[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
                while self.rx_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(self.rx_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(self.rx_buf[4..8].try_into().unwrap());
                    let size = (w1 >> 16) as usize;
                    let opcode = (w1 & 0xffff) as u16;
                    if self.rx_buf.len() < size {
                        break;
                    }
                    let payload = self.rx_buf[8..size].to_vec();
                    self.rx_buf.drain(..size);
                    let kind = *self.types.get(&obj).unwrap_or(&"unknown");
                    let mut r = WireReader::new(&payload);
                    match (kind, opcode) {
                        ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                            let cb = r.get_u32()?;
                            let mut w = WireWriter::new();
                            w.put_u32(1);
                            self.send_event(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                        }
                        ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                            let reg = r.get_u32()?;
                            self.types.insert(reg, "wl_registry");
                            self.send_global(reg, 1, "wl_compositor", 4)?;
                            self.send_global(reg, 2, "wl_shm", 1)?;
                            self.send_global(reg, 3, "xdg_wm_base", 2)?;
                            self.send_global(reg, 4, "wl_seat", 7)?;
                            self.send_global(reg, 5, "wl_output", 4)?;
                            self.send_global(reg, 6, "ext_foreign_toplevel_list_v1", 1)?;
                            self.send_global(reg, 7, "zcosmic_toplevel_info_v1", 3)?;
                            self.send_global(reg, 8, "zcosmic_toplevel_manager_v1", 4)?;
                        }
                        ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                            let _name = r.get_u32()?;
                            let iface = r.get_string()?;
                            let _ver = r.get_u32()?;
                            let id = r.get_u32()?;
                            let tag = match iface.as_str() {
                                "wl_seat" => "wl_seat",
                                "wl_output" => "wl_output",
                                "ext_foreign_toplevel_list_v1" => "ext_list",
                                "zcosmic_toplevel_info_v1" => "cosmic_info",
                                "zcosmic_toplevel_manager_v1" => "cosmic_mgr",
                                _ => "other",
                            };
                            self.types.insert(id, tag);
                            let mut st = self.state.lock().unwrap();
                            match tag {
                                "wl_seat" => st.seat_id = Some(id),
                                "wl_output" => st.output_id = Some(id),
                                "ext_list" => st.list_id = Some(id),
                                "cosmic_info" => st.info_id = Some(id),
                                _ => {}
                            }
                        }
                        ("cosmic_info", cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_GET_COSMIC_TOPLEVEL) => {
                            let cid = r.get_u32()?;
                            let fid = r.get_u32()?;
                            self.state.lock().unwrap().cosmic_handles.push((cid, fid));
                        }
                        ("cosmic_mgr", cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_ACTIVATE) => {
                            let cid = r.get_u32()?;
                            let sid = r.get_u32()?;
                            self.state.lock().unwrap().activations.push((cid, sid));
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let (srv, srv_state) = MiniCosmicServer::new(server_sock);
        let srv = Arc::new(Mutex::new(srv));
        let srv_bg = Arc::clone(&srv);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let jh = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = srv_bg.lock().unwrap().pump();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let proxy = WaylandProxyClient::from_stream(client_sock).unwrap();
        stop.store(true, Ordering::Relaxed);
        jh.join().unwrap();

        let focus_sock = std::env::temp_dir().join(format!(
            "wc-cosmic-focus-{}.sock",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&focus_sock);
        let focus_listener = UnixListener::bind(&focus_sock).unwrap();
        let focus_lines = Arc::new(Mutex::new(Vec::<String>::new()));
        let focus_lines_bg = Arc::clone(&focus_lines);
        let focus_stop = Arc::new(AtomicBool::new(false));
        let focus_stop_bg = Arc::clone(&focus_stop);
        focus_listener.set_nonblocking(true).unwrap();
        let focus_thread = std::thread::spawn(move || {
            use std::io::Read as _;
            while !focus_stop_bg.load(Ordering::Relaxed) {
                if let Ok((mut s, _)) = focus_listener.accept() {
                    let mut buf = String::new();
                    let _ = s.read_to_string(&mut buf);
                    if !buf.is_empty() {
                        focus_lines_bg.lock().unwrap().push(buf);
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
        });

        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            Some(proxy),
            MockMacWindowBackend::new(),
            cap,
        );
        b.set_desktop_target("cosmic");
        b.set_dictation_focus_socket(Some(focus_sock.clone()));
        b.register_window(
            77,
            4242,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(0, 0, 500, 300),
        )
        .unwrap();
        srv.lock().unwrap().pump().unwrap();

        let (list_id, info_id, output_id, seat_id) = {
            let st = srv_state.lock().unwrap();
            (
                st.list_id.unwrap(),
                st.info_id.unwrap(),
                st.output_id.unwrap(),
                st.seat_id.unwrap(),
            )
        };

        // 1. COSMIC advertises macos-com.apple.Notes + native firefox foreign handles.
        let mac_fid = 0xff00_0010u32;
        let linux_fid = 0xff00_0011u32;
        {
            let s = srv.lock().unwrap();
            for (fid, app_id, title) in [
                (mac_fid, "macos-com.apple.Notes", "Notes"),
                (linux_fid, "firefox", "Mozilla Firefox"),
            ] {
                let mut w = WireWriter::new();
                w.put_u32(fid);
                s.send_event(
                    list_id,
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_EVT_TOPLEVEL,
                    &w.into_bytes(),
                )
                .unwrap();
                let mut aw = WireWriter::new();
                aw.put_string(app_id);
                s.send_event(
                    fid,
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_APP_ID,
                    &aw.into_bytes(),
                )
                .unwrap();
                let mut tw = WireWriter::new();
                tw.put_string(title);
                s.send_event(
                    fid,
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_TITLE,
                    &tw.into_bytes(),
                )
                .unwrap();
                s.send_event(fid, cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_DONE, &[])
                    .unwrap();
            }
        }
        let now = Instant::now();
        b.step(now).unwrap();
        srv.lock().unwrap().pump().unwrap();
        let (mac_cid, linux_cid) = {
            let st = srv_state.lock().unwrap();
            assert_eq!(st.cosmic_handles.len(), 2);
            (st.cosmic_handles[0].0, st.cosmic_handles[1].0)
        };

        // 2. COSMIC moves/resizes and activates macos-com.apple.Notes -> bridge reconciles rect & forwards focus!
        {
            let s = srv.lock().unwrap();
            let mut gw = WireWriter::new();
            gw.put_u32(output_id);
            gw.put_i32(200);
            gw.put_i32(120);
            gw.put_i32(820);
            gw.put_i32(540);
            s.send_event(
                mac_cid,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_GEOMETRY,
                &gw.into_bytes(),
            )
            .unwrap();
            let mut sw = WireWriter::new();
            sw.put_array(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
            s.send_event(
                mac_cid,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE,
                &sw.into_bytes(),
            )
            .unwrap();
            s.send_event(info_id, cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_DONE, &[])
                .unwrap();
        }
        b.step(now + Duration::from_millis(50)).unwrap();
        let w = b.window(77).expect("window still tracked");
        assert_eq!(w.kwin_rect, Rect::new(200, 120, 820, 540));
        assert!(w.active);

        // 3. COSMIC switches focus to native Linux Firefox -> bridge deactivates Notes & forwards is_mac_proxy=false!
        {
            let s = srv.lock().unwrap();
            let mut empty = WireWriter::new();
            empty.put_array(&[]);
            s.send_event(
                mac_cid,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE,
                &empty.into_bytes(),
            )
            .unwrap();
            let mut act = WireWriter::new();
            act.put_array(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
            s.send_event(
                linux_cid,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE,
                &act.into_bytes(),
            )
            .unwrap();
            s.send_event(info_id, cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_DONE, &[])
                .unwrap();
        }
        b.step(now + Duration::from_millis(100)).unwrap();
        assert!(!b.window(77).unwrap().active);

        // 4. Native macOS AppActivated for Notes -> sends zcosmic_toplevel_manager_v1.activate(mac_cid, seat_id)!
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 4242,
                bundle_id: "com.apple.Notes".into(),
            },
            &[],
            &[],
            now + Duration::from_millis(150),
        )
        .unwrap();
        srv.lock().unwrap().pump().unwrap();
        assert_eq!(srv_state.lock().unwrap().activations, vec![(mac_cid, seat_id)]);

        // 5. COSMIC closes macos-com.apple.Notes -> bridge closes & unregisters window 77!
        srv.lock()
            .unwrap()
            .send_event(
                mac_fid,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_CLOSED,
                &[],
            )
            .unwrap();
        b.step(now + Duration::from_millis(200)).unwrap();
        assert!(b.window(77).is_none());

        // Verify dictation focus socket received both mac proxy and Linux window focus transitions.
        for _ in 0..40 {
            if focus_lines.lock().unwrap().len() >= 2 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        focus_stop.store(true, Ordering::Relaxed);
        let _ = focus_thread.join();
        let _ = std::fs::remove_file(&focus_sock);

        let lines = focus_lines.lock().unwrap();
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"app_id\":\"macos-com.apple.Notes\"") && l.contains("\"is_mac_proxy\":true")),
            "expected mac proxy dictation focus line, got {lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("\"app_id\":\"firefox\"") && l.contains("\"is_mac_proxy\":false")),
            "expected Linux firefox dictation focus line, got {lines:?}"
        );
    }

    #[test]
    fn confirming_helper_restart_restores_stage_re_polls_permissions_and_resumes_captures() {
        use crate::apps_manager::{HelperRestartState, ManagerTab};
        use crate::dbus_bridge::{DBUS_INTERFACE, DBUS_OBJECT_PATH, DBUS_SERVICE_NAME};

        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(VirtualStageBounds {
            display_id: 9001,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        });
        mac.tcc_permissions = Some(TccPermissionsStatus {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Denied,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        });
        mac.post_restart_permissions = Some(TccPermissionsStatus::all_granted());
        mac.async_restart = true;
        mac.insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 501,
            host_pid: 7700,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: MacRect::new(120.0, 90.0, 900.0, 640.0),
            crop_top: 0.0,
            on_screen: true,
            active: true,
            minimized: false,
            ..crate::macos_ax::NativeWindowInfo::default()
        });

        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        let now = Instant::now();

        // Register a zero-copy window so it is staged on the virtual display and actively capturing.
        bridge
            .register_window(
                501,
                7700,
                "com.apple.Safari",
                "Safari",
                None,
                Rect::new(100, 100, 900, 640),
            )
            .unwrap();
        assert!(bridge.is_window_staged(501));
        assert!(bridge.capture_backend().is_capturing(501));

        // 1. Open Permissions Checklist via IPC command {"cmd":"open_permissions_checklist"}.
        let ipc_reply = bridge.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"open_permissions_checklist"}"#),
            now,
        );
        assert!(ipc_reply.contains("\"ok\":true"), "{ipc_reply}");
        assert!(bridge.apps_manager().is_open());
        assert_eq!(bridge.apps_manager().active_tab(), ManagerTab::Permissions);
        assert_eq!(
            bridge.apps_manager().permissions().unwrap().missing_permissions(),
            vec!["screen_recording", "camera"]
        );

        // 2. Also verify D-Bus OpenPermissionsChecklist() opens the Permissions Checklist.
        bridge.close_apps_manager();
        let dbus_msg = DbusMessage::method_call(
            5,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "OpenPermissionsChecklist",
            None,
            Vec::new(),
        );
        assert!(matches!(
            bridge.handle_dbus_ext_call(&dbus_msg, now),
            Some(MenuDbusReply::Return { .. })
        ));
        assert!(bridge.apps_manager().is_open());
        assert_eq!(bridge.apps_manager().active_tab(), ManagerTab::Permissions);

        // 3. Confirming [Restart Hardware Helper] restores staged window, stops captures, calls restart_helper,
        //    and enters Restarting state until the helper reconnects.
        bridge
            .handle_manager_action(ManagerUiAction::RestartHelper, 1, now)
            .unwrap();
        assert_eq!(bridge.mac_backend().restart_helper_calls, 1);
        assert!(
            !bridge.is_window_staged(501),
            "staged window must be safely restored before restarting helper"
        );
        assert!(bridge.mac_backend().is_virtual_stage_released());
        assert_eq!(bridge.capture_backend().active_capture_count(), 0);
        assert_eq!(
            bridge.apps_manager().restart_state(),
            &HelperRestartState::Restarting
        );
        assert!(bridge.time_until_manager_refresh(now).is_some());

        // 4. Helper comes back online after handoff delay -> step() reconnects, re-polls permissions (now all granted!),
        //    re-ensures virtual stage, and resumes active captures cleanly!
        bridge.mac_backend_mut().pending_reconnect_ready = true;
        bridge.step(now + Duration::from_millis(350)).unwrap();

        assert_eq!(
            bridge.apps_manager().restart_state(),
            &HelperRestartState::Reconnected
        );
        assert!(
            bridge
                .apps_manager()
                .permissions()
                .unwrap()
                .missing_permissions()
                .is_empty(),
            "newly granted permissions must turn green right after helper reconnects"
        );
        assert!(
            bridge.is_window_staged(501),
            "virtual stage must be re-ensured after reconnect"
        );
        assert!(
            bridge.capture_backend().is_capturing(501),
            "interrupted ScreenCaptureKit capture must automatically resume after reconnect"
        );

        // 5. Unexpected sidecar disconnect (e.g. macOS "Quit & Reopen") also recovers cleanly!
        bridge.mac_backend_mut().sidecar_connected = false;
        bridge
            .handle_macos_event(
                MacOsEvent::SidecarDisconnected,
                &[],
                &[],
                now + Duration::from_secs(1),
            )
            .unwrap();
        bridge.mac_backend_mut().pending_reconnect_ready = true;
        bridge.step(now + Duration::from_millis(1350)).unwrap();
        assert!(bridge.mac_backend().is_sidecar_connected());
        assert!(bridge.capture_backend().is_capturing(501));
    }

    #[test]
    fn delayed_macos_window_discovery_after_app_launch_without_focus_switch() {
        let mac = MockMacWindowBackend::new();
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        let t0 = Instant::now();

        // Simulate launching Bluetooth File Exchange: watch_bundle + AppLaunched arrives
        // BEFORE its first NSWindow exists (so AXWindowCreated did not fire yet).
        let reply = bridge.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"watch_bundle","bundle_id":"com.apple.BluetoothFileExchange"}"#,
            ),
            t0,
        );
        assert!(reply.contains("\"ok\":true"), "{reply}");
        bridge
            .handle_macos_event(
                MacOsEvent::AppLaunched {
                    host_pid: 8400,
                    bundle_id: "com.apple.BluetoothFileExchange".into(),
                },
                &[],
                &[],
                t0,
            )
            .unwrap();
        assert_eq!(bridge.tracked_window_count(), 0);
        // Bounded post-launch grace check must be scheduled (no busy polling, finite wakeup).
        let wakeup = bridge
            .time_until_manager_refresh(t0)
            .expect("post-launch grace wakeup must be scheduled");
        assert!(wakeup <= Duration::from_millis(100), "got {wakeup:?}");

        // 100ms later, Bluetooth File Exchange opens its initial non-resizable window
        // WITHOUT any AppActivated / focus switch event.
        bridge
            .mac_backend_mut()
            .insert_window(crate::macos_ax::NativeWindowInfo {
            cg_window_id: 9401,
            host_pid: 8400,
            bundle_id: "com.apple.BluetoothFileExchange".into(),
            title: "Bluetooth File Exchange".into(),
            quartz_rect: MacRect::new(150.0, 120.0, 440.0, 280.0),
            crop_top: 0.0,
            on_screen: true,
            minimized: false,
            active: false,
            resizable: false,
            min_size: None,
            max_size: None,
        });

        bridge.step(t0 + Duration::from_millis(100)).unwrap();
        let win = bridge
            .window(9401)
            .expect("Bluetooth File Exchange window must auto-appear without focus switch");
        assert_eq!(win.kwin_rect.width, 440);
        assert_eq!(win.kwin_rect.height, 280);
        assert!(!bridge.window_size_constraints(9401).resizable);

        // Once discovered, the pending grace timer is cleared -> 0% idle CPU.
        assert!(bridge.time_until_manager_refresh(t0 + Duration::from_millis(100)).is_none());

        // Unwatched macOS background daemons must NOT schedule discovery timers.
        bridge
            .handle_macos_event(
                MacOsEvent::AppLaunched {
                    host_pid: 8498,
                    bundle_id: "com.apple.UnwatchedDaemon".into(),
                },
                &[],
                &[],
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        assert!(
            bridge
                .time_until_manager_refresh(t0 + Duration::from_secs(1))
                .is_none()
        );

        // Also verify bounded expiration when a watched app launches but never opens any window.
        let reply2 = bridge.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"watch_bundle","bundle_id":"com.apple.BackgroundHelper"}"#,
            ),
            t0 + Duration::from_secs(1),
        );
        assert!(reply2.contains("\"ok\":true"), "{reply2}");
        bridge
            .handle_macos_event(
                MacOsEvent::AppLaunched {
                    host_pid: 8499,
                    bundle_id: "com.apple.BackgroundHelper".into(),
                },
                &[],
                &[],
                t0 + Duration::from_secs(1),
            )
            .unwrap();
        assert!(
            bridge
                .time_until_manager_refresh(t0 + Duration::from_secs(1))
                .is_some()
        );
        let mut elapsed_ms = 1000u64;
        for &delay_ms in DISCOVERY_GRACE_DELAYS_MS {
            elapsed_ms += delay_ms + 50;
            bridge.step(t0 + Duration::from_millis(elapsed_ms)).unwrap();
        }
        assert!(
            bridge
                .time_until_manager_refresh(t0 + Duration::from_millis(elapsed_ms))
                .is_none(),
            "post-launch discovery grace checks must expire cleanly with zero idle polling"
        );
    }

    #[test]
    fn slow_cold_launch_discovers_bluetooth_exchange_at_2500ms_and_recovers_blank_capture() {
        let mut capture = MockCaptureBackend::new();
        capture.blank = true;

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            capture,
        );
        let t0 = Instant::now();

        // Watch bundle (case-insensitive) before the app spawns its window.
        let reply = bridge.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"watch_bundle","bundle_id":"com.apple.BluetoothFileExchange"}"#,
            ),
            t0,
        );
        assert!(reply.contains("\"ok\":true"), "{reply}");
        assert_eq!(bridge.tracked_window_count(), 0);

        // Advance past the old 875ms cutoff (~2.5s cold start).
        let mut elapsed = 0u64;
        for &delay_ms in &DISCOVERY_GRACE_DELAYS_MS[..6] {
            elapsed += delay_ms + 10;
            bridge.step(t0 + Duration::from_millis(elapsed)).unwrap();
        }
        assert!(elapsed >= 2000, "elapsed={elapsed}ms");
        assert_eq!(bridge.tracked_window_count(), 0);

        // Bluetooth File Exchange maps its window at ~2.5s (with lowercase bundle variant).
        bridge.mac_backend_mut().windows.insert(
            707,
            crate::macos_ax::NativeWindowInfo {
                cg_window_id: 707,
                host_pid: 9912,
                bundle_id: "com.apple.bluetoothfileexchange".into(),
                title: "Select File to Send".into(),
                quartz_rect: MacRect::new(100.0, 120.0, 540.0, 400.0),
                crop_top: 28.0,
                on_screen: true,
                minimized: false,
                active: true,
                resizable: false,
                min_size: None,
                max_size: None,
            },
        );

        // Next grace step discovers the window automatically with zero focus cycling.
        elapsed += DISCOVERY_GRACE_DELAYS_MS[6] + 10;
        let t_disc = t0 + Duration::from_millis(elapsed);
        bridge.step(t_disc).unwrap();
        assert!(
            bridge.window(707).is_some(),
            "slow cold-launch macOS window must be discovered automatically"
        );
        assert!(!bridge.window_size_constraints(707).resizable);

        // First poll encounters SCFrameStatusBlank -> pauses capture and schedules bounded retry.
        assert!(bridge.time_until_manager_refresh(t_disc).is_some());
        assert_eq!(bridge.capture_backend().active_capture_count(), 0);

        // Clear transient blank condition; retry restores live capture automatically!
        bridge.capture_backend_mut().blank = false;
        bridge
            .step(t_disc + Duration::from_millis(CAPTURE_RETRY_DELAYS_MS[0] + 10))
            .unwrap();
        assert_eq!(
            bridge.capture_backend().active_capture_count(),
            1,
            "transient SCFrameStatusBlank must recover automatically instead of staying black"
        );
    }

    #[test]
    fn missing_holes_socket_routes_drm_and_webkit_to_zero_copy_capture() {
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );
        bridge.set_holes_available(false);
        bridge
            .set_drm_hole_punch_bundle("com.apple.Safari", true)
            .unwrap();
        bridge
            .register_window(
                810,
                9100,
                "com.apple.Safari",
                "Safari Pass-Through",
                None,
                Rect::new(40, 40, 1024, 700),
            )
            .unwrap();
        bridge
            .register_window(
                811,
                9101,
                crate::macos_ax::WEBKIT_ID,
                "Safari WebKit (Embedded)",
                None,
                Rect::new(60, 60, 1024, 720),
            )
            .unwrap();
        assert_eq!(bridge.render_mode(810), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(bridge.render_mode(811), Some(RenderMode::ZeroCopyScreenCapture));
        assert_eq!(bridge.capture_backend().active_capture_count(), 2);
    }

    #[test]
    fn webkit_browser_binary_resolution_clean_env_and_ipc_dbus_launch() {
        use crate::dbus_bridge::{
            DBUS_INTERFACE, DBUS_OBJECT_PATH, DBUS_SERVICE_NAME, DbusWriter,
        };
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wc-webkit-launch-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);

        // 1. Binary resolution precedence: sibling > WC_WEBKIT_BROWSER_BIN > PATH.
        let fake_exe = dir.join("wc-macos-window-bridge");
        let sibling_bin = dir.join("wc-webkit-browser");
        let env_bin = dir.join("env-webkit-browser");
        std::fs::write(&env_bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_webkit_browser_binary_with(Some(&fake_exe), Some(env_bin.as_path())),
            env_bin
        );
        std::fs::write(&sibling_bin, b"#!/bin/sh\n").unwrap();
        assert_eq!(
            resolve_webkit_browser_binary_with(Some(&fake_exe), Some(env_bin.as_path())),
            sibling_bin
        );
        assert_eq!(
            resolve_webkit_browser_binary_with(None, None),
            PathBuf::from("wc-webkit-browser")
        );

        // 2. Clean macOS GUI env strips Linux container vars and keeps host vars.
        let cleaned = build_clean_macos_gui_env([
            ("HOME", "/Users/alice"),
            ("USER", "alice"),
            ("PATH", "/usr/bin:/bin"),
            ("WAYLAND_DISPLAY", "wayland-0"),
            ("XDG_RUNTIME_DIR", "/run/user/1000"),
            ("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1000/bus"),
            ("LD_LIBRARY_PATH", "/linux/lib"),
            ("LD_PRELOAD", "/linux/preload.so"),
            ("DISPLAY", ":0"),
            ("QT_QPA_PLATFORM", "wayland"),
            ("GDK_BACKEND", "wayland"),
            ("LANG", "en_US.UTF-8"),
        ]);
        let keys: std::collections::HashSet<&str> = cleaned.iter().map(|(k, _)| k.as_str()).collect();
        assert!(keys.contains("HOME"));
        assert!(keys.contains("USER"));
        assert!(keys.contains("PATH"));
        assert!(keys.contains("LANG"));
        for forbidden in [
            "WAYLAND_DISPLAY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "LD_LIBRARY_PATH",
            "LD_PRELOAD",
            "DISPLAY",
            "QT_QPA_PLATFORM",
            "GDK_BACKEND",
        ] {
            assert!(!keys.contains(forbidden), "must strip container env {forbidden}");
        }

        // 3. End-to-end IPC + D-Bus LaunchWebKitBrowser spawns detached with --wayland-socket + [url].
        let log_file = dir.join("invocations.log");
        let stub = dir.join("stub-wc-webkit-browser.sh");
        std::fs::write(
            &stub,
            format!(
                "#!/bin/sh\nprintf '%s|%s|%s|%s\\n' \"$1\" \"$2\" \"$3\" \"${{WAYLAND_DISPLAY:-UNSET}}\" >> \"{}\"\n",
                log_file.display()
            ),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&stub).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&stub, perms).unwrap();

        let fake_sock = dir.join("wayland-0");
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            MockMacWindowBackend::new(),
            MockCaptureBackend::new(),
        );
        bridge.set_wayland_socket_path(Some(fake_sock.clone()));
        bridge.webkit_browser_bin_override = Some(stub.clone());

        let now = Instant::now();
        // IPC with URL
        let ipc_reply = bridge.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"launch_webkit_browser","url":"https://webkit.org/blog"}"#,
            ),
            now,
        );
        assert!(ipc_reply.contains("\"ok\":true"), "{ipc_reply}");
        assert!(ipc_reply.contains("\"pid\":"), "{ipc_reply}");

        // IPC rejects non-HTTP(S) URL
        let bad_reply = bridge.handle_ipc(
            IpcMessage::parse_line(r#"{"cmd":"launch_webkit_browser","url":"file:///etc/passwd"}"#),
            now,
        );
        assert!(bad_reply.contains("\"ok\":false"), "{bad_reply}");

        // D-Bus LaunchWebKitBrowser("") launches without URL arg
        let mut body = DbusWriter::new_le();
        body.put_string("");
        let dbus_msg = DbusMessage::method_call(
            12,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "LaunchWebKitBrowser",
            Some("s"),
            body.into_bytes(),
        );
        assert!(matches!(
            bridge.handle_dbus_ext_call(&dbus_msg, now),
            Some(MenuDbusReply::Return { .. })
        ));

        // Wait briefly for the tiny shell script to finish writing both lines.
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut contents = String::new();
        while Instant::now() < deadline {
            if let Ok(s) = std::fs::read_to_string(&log_file) {
                contents = s;
                if contents.lines().count() >= 2 {
                    break;
                }
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let lines: Vec<&str> = contents.lines().collect();
        assert_eq!(lines.len(), 2, "expected 2 invocations, got: {contents:?}");
        let expected_with_url = format!(
            "--wayland-socket|{}|https://webkit.org/blog|UNSET",
            fake_sock.display()
        );
        let expected_no_url = format!("--wayland-socket|{}||UNSET", fake_sock.display());
        assert!(
            lines.contains(&expected_with_url.as_str()),
            "missing URL launch line in {lines:?}"
        );
        assert!(
            lines.contains(&expected_no_url.as_str()),
            "missing bare launch line in {lines:?}"
        );

        bridge.reap_spawned_browsers();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn bridge_step_routes_native_macos_titlebar_drag_via_backend_hit_test() {
        use crate::macos_ax::{MockMacWindowBackend, NativeWindowInfo, classify_ax_titlebar_hit};
        use crate::screencapture::MockCaptureBackend;
        use crate::wayland_wire::{
            WL_DISPLAY_ID, WireReader, WireWriter, encode_frame, opcodes, recv_with_fds,
            send_with_fds,
        };
        use std::collections::VecDeque;
        use std::os::fd::{AsRawFd, OwnedFd};
        use std::sync::{Arc, Mutex};
        use std::sync::atomic::{AtomicBool, Ordering};

        #[derive(Default)]
        struct WireLog {
            wl_surfaces: Vec<u32>,
            pointer_id: Option<u32>,
            toplevel_moves: Vec<(u32, u32, u32)>,
        }
        struct SimpleComp {
            stream: UnixStream,
            rx_buf: Vec<u8>,
            rx_fds: VecDeque<OwnedFd>,
            types: HashMap<u32, &'static str>,
            log: Arc<Mutex<WireLog>>,
            serial: u32,
        }
        impl SimpleComp {
            fn send_evt(&self, obj: u32, op: u16, payload: &[u8]) -> io::Result<()> {
                let frame = encode_frame(obj, op, payload)?;
                send_with_fds(self.stream.as_raw_fd(), &frame, &[])
            }
            fn pump(&mut self) -> io::Result<()> {
                self.stream.set_nonblocking(true)?;
                let mut chunk = [0u8; 4096];
                loop {
                    match recv_with_fds(self.stream.as_raw_fd(), &mut chunk, &mut self.rx_fds) {
                        Ok(0) => break,
                        Ok(n) => self.rx_buf.extend_from_slice(&chunk[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
                while self.rx_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(self.rx_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(self.rx_buf[4..8].try_into().unwrap());
                    let size = (w1 >> 16) as usize;
                    let op = (w1 & 0xffff) as u16;
                    if self.rx_buf.len() < size {
                        break;
                    }
                    let payload = self.rx_buf[8..size].to_vec();
                    self.rx_buf.drain(..size);
                    let kind = *self.types.get(&obj).unwrap_or(&"unknown");
                    let mut r = WireReader::new(&payload);
                    match (kind, op) {
                        ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                            let cb = r.get_u32()?;
                            let mut w = WireWriter::new();
                            w.put_u32(1);
                            self.send_evt(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                        }
                        ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                            let reg = r.get_u32()?;
                            self.types.insert(reg, "wl_registry");
                            for (n, iface, ver) in [
                                (1u32, "wl_compositor", 4u32),
                                (2, "wl_shm", 1),
                                (3, "xdg_wm_base", 2),
                                (4, "wp_viewporter", 1),
                                (5, "wp_single_pixel_buffer_manager_v1", 1),
                                (6, "zxdg_decoration_manager_v1", 1),
                                (7, "wl_seat", 7),
                            ] {
                                let mut w = WireWriter::new();
                                w.put_u32(n);
                                w.put_string(iface);
                                w.put_u32(ver);
                                self.send_evt(reg, opcodes::WL_REGISTRY_EVT_GLOBAL, &w.into_bytes())?;
                            }
                        }
                        ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                            let _ = r.get_u32()?;
                            let iface = r.get_string()?;
                            let _ = r.get_u32()?;
                            let id = r.get_u32()?;
                            let tag = match iface.as_str() {
                                "wl_compositor" => "wl_compositor",
                                "xdg_wm_base" => "xdg_wm_base",
                                "wl_seat" => "wl_seat",
                                _ => "other",
                            };
                            self.types.insert(id, tag);
                            if tag == "wl_seat" {
                                let mut w = WireWriter::new();
                                w.put_u32(opcodes::WL_SEAT_CAPABILITY_POINTER);
                                self.send_evt(
                                    id,
                                    opcodes::WL_SEAT_EVT_CAPABILITIES,
                                    &w.into_bytes(),
                                )?;
                            }
                        }
                        ("wl_seat", opcodes::WL_SEAT_GET_POINTER) => {
                            let pid = r.get_u32()?;
                            self.log.lock().unwrap().pointer_id = Some(pid);
                        }
                        ("wl_compositor", opcodes::WL_COMPOSITOR_CREATE_SURFACE) => {
                            let id = r.get_u32()?;
                            self.log.lock().unwrap().wl_surfaces.push(id);
                        }
                        ("xdg_wm_base", opcodes::XDG_WM_BASE_GET_XDG_SURFACE) => {
                            let id = r.get_u32()?;
                            self.types.insert(id, "xdg_surface");
                        }
                        ("xdg_surface", opcodes::XDG_SURFACE_GET_TOPLEVEL) => {
                            let id = r.get_u32()?;
                            self.types.insert(id, "xdg_toplevel");
                            let mut tw = WireWriter::new();
                            tw.put_i32(0);
                            tw.put_i32(0);
                            tw.put_array(&[]);
                            self.send_evt(id, opcodes::XDG_TOPLEVEL_EVT_CONFIGURE, &tw.into_bytes())?;
                            self.serial += 1;
                            let mut sw = WireWriter::new();
                            sw.put_u32(self.serial);
                            self.send_evt(obj, opcodes::XDG_SURFACE_EVT_CONFIGURE, &sw.into_bytes())?;
                        }
                        ("xdg_toplevel", opcodes::XDG_TOPLEVEL_MOVE) => {
                            let seat = r.get_u32()?;
                            let serial = r.get_u32()?;
                            self.log.lock().unwrap().toplevel_moves.push((obj, seat, serial));
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let log = Arc::new(Mutex::new(WireLog::default()));
        let mut types = HashMap::new();
        types.insert(WL_DISPLAY_ID, "wl_display");
        let comp = Arc::new(Mutex::new(SimpleComp {
            stream: server_sock,
            rx_buf: Vec::new(),
            rx_fds: VecDeque::new(),
            types,
            log: Arc::clone(&log),
            serial: 1,
        }));
        let comp_bg = Arc::clone(&comp);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let jh = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = comp_bg.lock().unwrap().pump();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let proxy = WaylandProxyClient::from_stream(client_sock).unwrap();
        stop.store(true, Ordering::Relaxed);
        jh.join().unwrap();

        let mut mac = MockMacWindowBackend::new();
        mac.insert_window(NativeWindowInfo {
            cg_window_id: 77,
            host_pid: 9001,
            bundle_id: "com.apple.Safari".into(),
            title: "Safari".into(),
            quartz_rect: MacRect::new(0.0, 0.0, 900.0, 650.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        });
        mac.draggable_titlebar_checker = Some(Arc::new(|_wid, _pid, lx, ly| {
            if lx < 72.0 {
                classify_ax_titlebar_hit("AXButton", Some("AXCloseButton"), true, ly)
            } else {
                classify_ax_titlebar_hit("AXToolbar", None, false, ly)
            }
        }));

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 1080.0),
            WindowReconciler::default(),
            Some(proxy),
            mac,
            MockCaptureBackend::default(),
        );
        let now = Instant::now();
        bridge.set_macos_decorations(false);
        bridge.discover_pid(9001, now).unwrap();
        comp.lock().unwrap().pump().unwrap();
        bridge.step(now).unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf_id, ptr_id) = {
            let l = log.lock().unwrap();
            (l.wl_surfaces[0], l.pointer_id.unwrap())
        };

        // Click on draggable titlebar via WindowBridge::step -> emits xdg_toplevel.move!
        let mut ew = WireWriter::new();
        ew.put_u32(1);
        ew.put_u32(surf_id);
        ew.put_fixed(250.0);
        ew.put_fixed(18.0);
        comp.lock()
            .unwrap()
            .send_evt(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &ew.into_bytes())
            .unwrap();
        let mut bw = WireWriter::new();
        bw.put_u32(555);
        bw.put_u32(1000);
        bw.put_u32(opcodes::WL_POINTER_BUTTON_LEFT);
        bw.put_u32(opcodes::WL_POINTER_BUTTON_STATE_PRESSED);
        comp.lock()
            .unwrap()
            .send_evt(ptr_id, opcodes::WL_POINTER_EVT_BUTTON, &bw.into_bytes())
            .unwrap();

        bridge.step(now).unwrap();
        comp.lock().unwrap().pump().unwrap();
        let moves = log.lock().unwrap().toplevel_moves.clone();
        assert_eq!(moves.len(), 1);
        assert_eq!(moves[0].2, 555);
    }

    #[test]
    fn dbus_list_running_apps_returns_valid_json_without_double_quotes() {
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, DbusReader, Endian};
        use crate::kwin_ipc::JsonValue;
        use crate::macos_ax::RunningAppInfo;

        let mut mac = MockMacWindowBackend::new();
        mac.running_apps.push(RunningAppInfo {
            pid: 711,
            bundle_id: "com.apple.Terminal".to_string(),
            name: r#"Terminal "Pro" \ Main"#.to_string(),
            bundle_path: Some(r#"/System/Applications/Utilities/My "Term"\App.app"#.to_string()),
            active: true,
            hidden: false,
            window_count: 2,
            phys_footprint_bytes: 64 * 1024 * 1024,
            resident_bytes: 72 * 1024 * 1024,
            compressed_swap_bytes: 4 * 1024 * 1024,
            cpu_time_ns: 1_234_567,
        });
        mac.running_apps.push(RunningAppInfo {
            pid: 712,
            bundle_id: "com.apple.calculator".to_string(),
            name: "Calculator".to_string(),
            bundle_path: None,
            active: false,
            hidden: true,
            window_count: 1,
            phys_footprint_bytes: 20 * 1024 * 1024,
            resident_bytes: 24 * 1024 * 1024,
            compressed_swap_bytes: 0,
            cpu_time_ns: 55_000,
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "ListRunningApps",
            None,
            Vec::new(),
        );
        let reply_body = match bridge.handle_dbus_ext_call(&msg, Instant::now()) {
            Some(MenuDbusReply::Return {
                signature: Some("s"),
                body,
            }) => body,
            other => panic!("expected ListRunningApps string reply, got {other:?}"),
        };
        let mut reader = DbusReader::new(&reply_body, Endian::Little);
        let raw_json = reader.get_string().expect("D-Bus string payload");
        assert!(
            !raw_json.contains("\"\"com.apple.Terminal\"\""),
            "must not double-quote JSON strings: {raw_json}"
        );

        let parsed = parse_json(&raw_json)
            .unwrap_or_else(|e| panic!("ListRunningApps returned invalid JSON ({e}): {raw_json}"));
        let apps = match parsed {
            JsonValue::Object(mut root) => match root.remove("apps") {
                Some(JsonValue::Array(arr)) => arr,
                other => panic!("expected apps array, got {other:?}"),
            },
            other => panic!("expected root JSON object, got {other:?}"),
        };
        assert_eq!(apps.len(), 3);

        let JsonValue::Object(app0) = &apps[0] else {
            panic!("expected first app object");
        };
        assert_eq!(
            app0.get("bundle_id"),
            Some(&JsonValue::String("com.apple.Terminal".to_string()))
        );
        assert_eq!(
            app0.get("name"),
            Some(&JsonValue::String(r#"Terminal "Pro" \ Main"#.to_string()))
        );
        assert_eq!(
            app0.get("bundle_path"),
            Some(&JsonValue::String(
                r#"/System/Applications/Utilities/My "Term"\App.app"#.to_string()
            ))
        );

        let JsonValue::Object(app1) = &apps[1] else {
            panic!("expected second app object");
        };
        assert_eq!(
            app1.get("bundle_id"),
            Some(&JsonValue::String("com.apple.calculator".to_string()))
        );
        let JsonValue::Object(app2) = &apps[2] else {
            panic!("expected self wc-macos-window-bridge app object");
        };
        assert_eq!(
            app2.get("name"),
            Some(&JsonValue::String("wc-macos-window-bridge".to_string()))
        );
        assert_eq!(app2.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(app2.get("can_restart"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            app2.get("restart_service_id"),
            Some(&JsonValue::String("wc-macos-window-bridge".to_string()))
        );
        assert_eq!(
            app1.get("name"),
            Some(&JsonValue::String("Calculator".to_string()))
        );
        assert_eq!(app1.get("bundle_path"), Some(&JsonValue::Null));
    }

    #[test]
    fn gnome_proxy_csd_non_resizable_capture_uses_content_height_without_black_strip() {
        use crate::macos_ax::NativeWindowInfo;
        use crate::wayland_wire::{
            WL_DISPLAY_ID, WireReader, WireWriter, encode_frame, opcodes, recv_with_fds,
            send_with_fds,
        };
        use std::collections::{HashMap, VecDeque};
        use std::os::fd::AsRawFd;
        use std::os::unix::net::UnixStream;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::{Arc, Mutex};

        #[derive(Default)]
        struct GnomeWireLog {
            viewport_dests: Vec<(i32, i32)>,
            window_geometries: Vec<(i32, i32, i32, i32)>,
            min_sizes: Vec<(i32, i32)>,
            max_sizes: Vec<(i32, i32)>,
        }

        struct GnomeComp {
            stream: UnixStream,
            rx_buf: Vec<u8>,
            rx_fds: VecDeque<std::os::unix::io::OwnedFd>,
            types: HashMap<u32, &'static str>,
            log: Arc<Mutex<GnomeWireLog>>,
            serial: u32,
        }

        impl GnomeComp {
            fn send_evt(&self, obj: u32, op: u16, payload: &[u8]) -> io::Result<()> {
                let frame = encode_frame(obj, op, payload)?;
                send_with_fds(self.stream.as_raw_fd(), &frame, &[])
            }

            fn pump(&mut self) -> io::Result<()> {
                self.stream.set_nonblocking(true)?;
                let mut chunk = [0u8; 4096];
                loop {
                    match recv_with_fds(self.stream.as_raw_fd(), &mut chunk, &mut self.rx_fds) {
                        Ok(0) => break,
                        Ok(n) => self.rx_buf.extend_from_slice(&chunk[..n]),
                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                        Err(e) => return Err(e),
                    }
                }
                while self.rx_buf.len() >= 8 {
                    let obj = u32::from_le_bytes(self.rx_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_le_bytes(self.rx_buf[4..8].try_into().unwrap());
                    let size = (w1 >> 16) as usize;
                    let op = (w1 & 0xffff) as u16;
                    if self.rx_buf.len() < size {
                        break;
                    }
                    let payload = self.rx_buf[8..size].to_vec();
                    self.rx_buf.drain(..size);
                    let ty = self.types.get(&obj).copied().unwrap_or("");
                    let mut r = WireReader::new(&payload);
                    match (ty, op) {
                        ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                            let reg = r.get_u32()?;
                            self.types.insert(reg, "wl_registry");
                            // Advertise GNOME/Mutter globals (NO zxdg_decoration_manager_v1).
                            for (name, iface, ver) in [
                                (1u32, "wl_compositor", 4u32),
                                (2, "wl_shm", 1),
                                (3, "xdg_wm_base", 3),
                                (4, "wp_viewporter", 1),
                            ] {
                                let mut w = WireWriter::new();
                                w.put_u32(name);
                                w.put_string(iface);
                                w.put_u32(ver);
                                self.send_evt(reg, opcodes::WL_REGISTRY_EVT_GLOBAL, &w.into_bytes())?;
                            }
                        }
                        ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                            let cb = r.get_u32()?;
                            let mut w = WireWriter::new();
                            w.put_u32(1);
                            self.send_evt(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                        }
                        ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                            let _name = r.get_u32()?;
                            let iface = r.get_string()?;
                            let _ver = r.get_u32()?;
                            let id = r.get_u32()?;
                            let tag = match iface.as_str() {
                                "wl_compositor" => "wl_compositor",
                                "wl_shm" => "wl_shm",
                                "xdg_wm_base" => "xdg_wm_base",
                                "wp_viewporter" => "wp_viewporter",
                                _ => "other",
                            };
                            self.types.insert(id, tag);
                        }
                        ("wl_compositor", opcodes::WL_COMPOSITOR_CREATE_SURFACE) => {
                            let id = r.get_u32()?;
                            self.types.insert(id, "wl_surface");
                        }
                        ("wp_viewporter", opcodes::WP_VIEWPORTER_GET_VIEWPORT) => {
                            let id = r.get_u32()?;
                            let _surf = r.get_u32()?;
                            self.types.insert(id, "wp_viewport");
                        }
                        ("wp_viewport", opcodes::WP_VIEWPORT_SET_DESTINATION) => {
                            let w = r.get_i32()?;
                            let h = r.get_i32()?;
                            self.log.lock().unwrap().viewport_dests.push((w, h));
                        }
                        ("xdg_wm_base", opcodes::XDG_WM_BASE_GET_XDG_SURFACE) => {
                            let id = r.get_u32()?;
                            let _surf = r.get_u32()?;
                            self.types.insert(id, "xdg_surface");
                        }
                        ("xdg_surface", opcodes::XDG_SURFACE_GET_TOPLEVEL) => {
                            let id = r.get_u32()?;
                            self.types.insert(id, "xdg_toplevel");
                            let mut tw = WireWriter::new();
                            tw.put_i32(0);
                            tw.put_i32(0);
                            tw.put_array(&[]);
                            self.send_evt(
                                id,
                                opcodes::XDG_TOPLEVEL_EVT_CONFIGURE,
                                &tw.into_bytes(),
                            )?;
                            self.serial += 1;
                            let mut sw = WireWriter::new();
                            sw.put_u32(self.serial);
                            self.send_evt(
                                obj,
                                opcodes::XDG_SURFACE_EVT_CONFIGURE,
                                &sw.into_bytes(),
                            )?;
                        }
                        ("xdg_surface", opcodes::XDG_SURFACE_SET_WINDOW_GEOMETRY) => {
                            let x = r.get_i32()?;
                            let y = r.get_i32()?;
                            let w = r.get_i32()?;
                            let h = r.get_i32()?;
                            self.log
                                .lock()
                                .unwrap()
                                .window_geometries
                                .push((x, y, w, h));
                        }
                        ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MIN_SIZE) => {
                            let w = r.get_i32()?;
                            let h = r.get_i32()?;
                            self.log.lock().unwrap().min_sizes.push((w, h));
                        }
                        ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MAX_SIZE) => {
                            let w = r.get_i32()?;
                            let h = r.get_i32()?;
                            self.log.lock().unwrap().max_sizes.push((w, h));
                        }
                        _ => {}
                    }
                }
                Ok(())
            }
        }

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let log = Arc::new(Mutex::new(GnomeWireLog::default()));
        let mut types = HashMap::new();
        types.insert(WL_DISPLAY_ID, "wl_display");
        let comp = Arc::new(Mutex::new(GnomeComp {
            stream: server_sock,
            rx_buf: Vec::new(),
            rx_fds: VecDeque::new(),
            types,
            log: Arc::clone(&log),
            serial: 1,
        }));
        let comp_bg = Arc::clone(&comp);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let jh = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = comp_bg.lock().unwrap().pump();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let proxy = WaylandProxyClient::from_stream(client_sock).unwrap();
        stop.store(true, Ordering::Relaxed);
        jh.join().unwrap();
        assert!(proxy.will_draw_proxy_csd());

        let mut mac = MockMacWindowBackend::new();
        let calc = NativeWindowInfo {
            cg_window_id: 404,
            host_pid: 9404,
            bundle_id: "com.apple.calculator".to_string(),
            title: "Calculator".to_string(),
            quartz_rect: MacRect::new(100.0, 100.0, 232.0, 322.0),
            on_screen: true,
            resizable: false,
            ..NativeWindowInfo::default()
        };
        mac.insert_window(calc.clone());

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 1080.0),
            WindowReconciler::default(),
            Some(proxy),
            mac,
            MockCaptureBackend::new(),
        );
        let t0 = Instant::now();
        bridge
            .handle_macos_event(
                MacOsEvent::WindowCreated { info: calc },
                &[9404],
                &[],
                t0,
            )
            .unwrap();
        comp.lock().unwrap().pump().unwrap();

        // Capture backend MUST be asked for Calculator's content height (322), NOT 322 + 38 (360).
        assert_eq!(bridge.capture_backend().capture_size(404), Some((232, 322)));

        // Step twice so two consecutive zero-copy capture frames are attached.
        bridge.step(t0 + Duration::from_millis(16)).unwrap();
        comp.lock().unwrap().pump().unwrap();
        bridge.step(t0 + Duration::from_millis(32)).unwrap();
        comp.lock().unwrap().pump().unwrap();

        assert_eq!(bridge.proxy().unwrap().attached_capture_frames(404), 2);
        let l = log.lock().unwrap();
        // Both capture commits must target exact content height (322), with no vertical stretch
        // and no cumulative shrinking across frames, and min/max constraints tightened to (232, 322).
        assert_eq!(l.viewport_dests.last().copied(), Some((232, 322)));
        assert_eq!(l.window_geometries.last().copied(), Some((0, 0, 232, 322)));
        assert_eq!(l.min_sizes.last().copied(), Some((232, 322)));
        assert_eq!(l.max_sizes.last().copied(), Some((232, 322)));
    }

    #[test]
    fn non_resizable_calculator_stages_recovers_from_bounce_and_restores_before_close() {
        let mut mac = MockMacWindowBackend::new();
        let stage = VirtualStageBounds {
            display_id: 3,
            x: 1637.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        mac.virtual_stage = Some(stage);
        // Simulate transient AX failure on the very first staging attempt during WindowCreated.
        mac.fail_set_geometry_remaining = 1;
        let calc = crate::macos_ax::NativeWindowInfo {
            cg_window_id: 707,
            host_pid: 9707,
            bundle_id: "com.apple.calculator".to_string(),
            title: "Calculator".to_string(),
            quartz_rect: MacRect::new(1075.0, 335.0, 232.0, 322.0),
            on_screen: true,
            resizable: false,
            min_size: Some((232.0, 322.0)),
            max_size: Some((232.0, 322.0)),
            ..crate::macos_ax::NativeWindowInfo::default()
        };
        mac.insert_window(calc.clone());

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 1080.0),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let t0 = Instant::now();
        bridge
            .handle_macos_event(MacOsEvent::WindowCreated { info: calc }, &[9707], &[], t0)
            .unwrap();

        // First set_geometry failed transiently: window MUST NOT be falsely marked staged!
        assert!(!bridge.is_window_staged(707));

        // Next KWin/GNOME configure retries staging and succeeds onto "Waycompose Stage".
        bridge
            .apply_wm_window_state(
                707,
                Rect::new(120, 90, 232, 322),
                None,
                None,
                Some(true),
                None,
                true,
                false,
                t0 + Duration::from_millis(50),
            )
            .unwrap();
        assert!(bridge.is_window_staged(707));
        let staged_pos = bridge.window(707).unwrap().macos_rect;
        assert!(staged_pos.x >= stage.x && staged_pos.x < stage.x + stage.w);
        assert_eq!((staged_pos.width, staged_pos.height), (232.0, 322.0));

        // Simulate a stale/AppKit AXMoved reporting primary display (1075, 335):
        // bridge MUST push Calculator right back onto "Waycompose Stage".
        bridge
            .handle_macos_event(
                MacOsEvent::WindowMoved {
                    cg_window_id: 707,
                    host_pid: 9707,
                    quartz_rect: MacRect::new(1075.0, 335.0, 232.0, 322.0),
                },
                &[9707],
                &[],
                t0 + Duration::from_millis(100),
            )
            .unwrap();
        let after_bounce = bridge.window(707).unwrap().macos_rect;
        assert!(after_bounce.x >= stage.x && after_bounce.x < stage.x + stage.w);

        // Close window: MUST clear backdrop and restore to original primary origin (1075, 335)
        // BEFORE sending AXClose so zero-flash restore works cleanly.
        bridge.handle_kwin_close(707).unwrap();
        let cmds = &bridge.mac_backend().commands;
        let restore_idx = cmds
            .iter()
            .rposition(|c| {
                matches!(
                    c,
                    crate::macos_ax::MockMacCommand::SetGeometry {
                        cg_window_id: 707,
                        quartz_rect,
                        ..
                    } if (quartz_rect.x - 1075.0).abs() < 1.0 && (quartz_rect.y - 335.0).abs() < 1.0
                )
            })
            .expect("restore SetGeometry before close");
        let close_idx = cmds
            .iter()
            .rposition(|c| {
                matches!(
                    c,
                    crate::macos_ax::MockMacCommand::CloseWindow {
                        cg_window_id: 707,
                        ..
                    }
                )
            })
            .expect("CloseWindow command");
        assert!(restore_idx < close_idx);
        assert!(bridge.mac_backend().glass_backdrop_clears.contains(&707));
    }

    #[test]
    fn liquid_glass_backdrop_lifecycle_updates_crops_clears_and_honors_disable() {
        use std::os::unix::fs::OpenOptionsExt;

        let stage = VirtualStageBounds {
            display_id: 9,
            x: 1637.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        mac.mock_host_backdrop = Some(crate::macos_ax::HostBackdropPixels {
            pw: 8,
            ph: 8,
            stride: 32,
            bgra: vec![0x44; 8 * 32],
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 1080.0),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let t0 = Instant::now();
        bridge
            .register_window(
                501,
                8501,
                "com.apple.TextEdit",
                "Notes.txt",
                None,
                Rect::new(40, 50, 400, 300),
            )
            .unwrap();

        // Created when staged onto "Waycompose Stage".
        assert!(bridge.is_window_staged(501));
        assert!(bridge.has_active_glass_backdrop(501));
        assert_eq!(bridge.mac_backend().glass_backdrop_updates.len(), 1);
        let first = bridge.mac_backend().glass_backdrop_updates[0].clone();
        assert_eq!(first.cg_window_id, 501);
        assert!(first.quartz_rect.x >= stage.x);
        assert!(first.visible);
        assert!(!first.shm_path.is_empty());

        // Move & resize on Linux desktop updates backdrop geometry and pixels.
        bridge
            .apply_wm_window_state(
                501,
                Rect::new(200, 160, 520, 380),
                None,
                None,
                Some(true),
                None,
                true,
                false,
                t0 + Duration::from_millis(80),
            )
            .unwrap();
        assert!(bridge.mac_backend().glass_backdrop_updates.len() >= 2);
        let moved = bridge.mac_backend().glass_backdrop_updates.last().unwrap();
        assert_eq!(
            (moved.quartz_rect.width, moved.quartz_rect.height),
            (520.0, 380.0)
        );

        // Desktop-wide IPC update_backdrop crops the exact region behind window 501.
        let desk_path = std::env::temp_dir().join(format!(
            "wc-test-desktop-bg-{}.bgra",
            std::process::id()
        ));
        {
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&desk_path)
                .unwrap();
            let mut pixels = vec![0u8; 800 * 600 * 4];
            // Paint a distinct BGRA tint inside (200..720, 160..540).
            for y in 160..540 {
                for x in 200..720 {
                    let off = (y * 800 + x) * 4;
                    pixels[off] = 0xAA;
                    pixels[off + 1] = 0x55;
                    pixels[off + 2] = 0x11;
                    pixels[off + 3] = 0xFF;
                }
            }
            f.write_all(&pixels).unwrap();
        }
        let ipc_reply = bridge.handle_ipc_line(
            &format!(
                r#"{{"cmd":"update_backdrop","shm_path":{},"pw":800,"ph":600,"stride":3200}}"#,
                json_escape(&desk_path.to_string_lossy())
            ),
            t0 + Duration::from_millis(140),
        );
        assert!(ipc_reply.contains("\"ok\":true"));
        assert!(ipc_reply.contains("\"updated_windows\":1"));
        let cropped_upd = bridge.mac_backend().glass_backdrop_updates.last().unwrap();
        let cropped_bytes = std::fs::read(&cropped_upd.shm_path).unwrap();
        assert_eq!(&cropped_bytes[..4], &[0xAA, 0x55, 0x11, 0xFF]);
        let _ = std::fs::remove_file(&desk_path);

        // Transitioning to DRM hole-punch cutout clears the backdrop immediately.
        bridge.set_drm_hole_punch_window(501, true).unwrap();
        assert!(!bridge.has_active_glass_backdrop(501));
        assert!(bridge.mac_backend().glass_backdrop_clears.contains(&501));

        // Transitioning back to zero-copy re-creates it; disabling clears and blocks new ones.
        bridge.set_drm_hole_punch_window(501, false).unwrap();
        assert!(bridge.has_active_glass_backdrop(501));

        let updates_before_disable = bridge.mac_backend().glass_backdrop_updates.len();
        bridge.set_glass_backdrop_disabled(true);
        assert!(!bridge.has_active_glass_backdrop(501));
        bridge
            .apply_wm_window_state(
                501,
                Rect::new(240, 180, 520, 380),
                None,
                None,
                Some(true),
                None,
                true,
                false,
                t0 + Duration::from_millis(220),
            )
            .unwrap();
        assert_eq!(
            bridge.mac_backend().glass_backdrop_updates.len(),
            updates_before_disable
        );

        // Re-enable for session_logout clear verification.
        bridge.set_glass_backdrop_disabled(false);
        bridge.set_session_id(Some("sess-glass-test".to_string()));
        bridge
            .mac_backend_mut()
            .session_tagged_pids
            .insert(8501, "sess-glass-test".to_string());
        bridge.mac_backend_mut().alive_pids.insert(8501);
        bridge
            .apply_wm_window_state(
                501,
                Rect::new(260, 190, 520, 380),
                None,
                None,
                Some(true),
                None,
                true,
                false,
                t0 + Duration::from_millis(300),
            )
            .unwrap();
        assert!(bridge.has_active_glass_backdrop(501));
        let clears_before_logout = bridge.mac_backend().glass_backdrop_clears.len();
        let _ = bridge.session_logout(false);
        assert!(!bridge.has_active_glass_backdrop(501));
        assert!(bridge.mac_backend().glass_backdrop_clears.len() > clears_before_logout);
    }

    #[test]
    fn filters_stray_safari_and_tiny_aux_windows_while_keeping_real_windows() {
        use crate::macos_ax::NativeWindowInfo;

        let safari_ghost = NativeWindowInfo {
            cg_window_id: 901,
            host_pid: 4001,
            bundle_id: "com.apple.Safari".into(),
            title: "Window".into(),
            quartz_rect: MacRect::new(200.0, 200.0, 100.0, 100.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        };
        assert!(should_ignore_aux_window(&safari_ghost));

        let tiny_tracker = NativeWindowInfo {
            cg_window_id: 902,
            host_pid: 4002,
            bundle_id: "com.apple.BluetoothFileExchange".into(),
            title: "Tracker".into(),
            quartz_rect: MacRect::new(0.0, 0.0, 16.0, 16.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        };
        assert!(should_ignore_aux_window(&tiny_tracker));

        let safari_real = NativeWindowInfo {
            cg_window_id: 903,
            host_pid: 4001,
            bundle_id: "com.apple.Safari".into(),
            title: "Start Page".into(),
            quartz_rect: MacRect::new(100.0, 100.0, 1024.0, 720.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        };
        assert!(!should_ignore_aux_window(&safari_real));

        let bt_dialog = NativeWindowInfo {
            cg_window_id: 904,
            host_pid: 4002,
            bundle_id: "com.apple.BluetoothFileExchange".into(),
            title: "Select File to Send".into(),
            quartz_rect: MacRect::new(120.0, 120.0, 760.0, 520.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        };
        assert!(!should_ignore_aux_window(&bt_dialog));

        // Verify WindowCreated drops Safari's stray `"Window"` and keeps `"Start Page"`.
        let mut mac = MockMacWindowBackend::new();
        mac.insert_window(safari_ghost.clone());
        mac.insert_window(safari_real.clone());
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 2.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        let t0 = Instant::now();
        let _ = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"watch_bundle","bundle_id":"com.apple.Safari","drm_hole_punch":true}"#,
            ),
            t0,
        );
        assert!(b.window(901).is_none(), "stray Safari Window helper must be ignored");
        let real = b.window(903).expect("real Safari Start Page must be tracked");
        assert_eq!(real.title, "Start Page");
        // Verify 2x Retina scale maps Safari's 1024x720pt to 2048x1440 KWin logical units.
        assert_eq!(real.kwin_rect, Rect::new(200, 200, 2048, 1440));
    }

    #[test]
    fn launched_staged_window_hands_focus_back_and_reactivates_after_compositor_click() {
        use crate::macos_ax::{MockMacCommand, NativeWindowInfo};

        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(VirtualStageBounds {
            display_id: 77,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        });
        mac.set_frontmost_pid(Some(9100));
        let bt_win = NativeWindowInfo {
            cg_window_id: 777,
            host_pid: 9100,
            bundle_id: "com.apple.BluetoothFileExchange".into(),
            title: "Select File to Send".into(),
            quartz_rect: MacRect::new(140.0, 120.0, 760.0, 520.0),
            on_screen: true,
            ..NativeWindowInfo::default()
        };
        mac.insert_window(bt_win.clone());

        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);
        let mut b = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        b.set_host_compositor_pid(5555);
        b.set_desktop_target("kwin");
        let t0 = Instant::now();

        let _ = b.handle_ipc(
            IpcMessage::parse_line(
                r#"{"cmd":"watch_bundle","bundle_id":"com.apple.BluetoothFileExchange"}"#,
            ),
            t0,
        );
        // Immediately staged on virtual display, capturing, and focus handed back to KDE!
        assert!(b.is_window_staged(777));
        assert!(b.capture_backend().status(777) == CaptureStatus::Active);
        assert!(
            b.mac_backend().activated_faces().contains(&"kwin".to_string()),
            "newly launched staged app that stole macOS focus must hand focus back to compositor face"
        );
        let wm_acts = b.drain_wm_activations();
        assert!(wm_acts.iter().any(|id| id == "macos-com.apple.BluetoothFileExchange"));

        // Focusing in KWin activates the hosted macOS app so it renders active/selected.
        b.mac_backend_mut().set_frontmost_pid(Some(5555));
        b.apply_wm_window_state(
            777,
            Rect::new(200, 150, 760, 520),
            None,
            None,
            Some(true),
            None,
            true,
            false,
            t0 + Duration::from_millis(50),
        )
        .unwrap();
        let activate_count_1 = b
            .mac_backend()
            .commands
            .iter()
            .filter(|c| matches!(c, MockMacCommand::ActivateApp { pid: 9100 }))
            .count();
        assert_eq!(activate_count_1, 1);

        // User clicks inside KDE Plasma window -> macOS activates wc-compositor (pid 5555).
        b.mac_backend_mut().set_frontmost_pid(Some(5555));
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 5555,
                bundle_id: "org.waycompose.kde".into(),
            },
            &[],
            &[],
            t0 + Duration::from_millis(100),
        )
        .unwrap();

        // Next KWin active/focus event MUST re-activate pid 9100 (not short-circuit!) so
        // the window never stays visually unselected/inactive.
        b.apply_wm_window_state(
            777,
            Rect::new(200, 150, 760, 520),
            None,
            None,
            Some(true),
            None,
            true,
            false,
            t0 + Duration::from_millis(150),
        )
        .unwrap();
        let activate_count_2 = b
            .mac_backend()
            .commands
            .iter()
            .filter(|c| matches!(c, MockMacCommand::ActivateApp { pid: 9100 }))
            .count();
        assert_eq!(
            activate_count_2, 2,
            "hosted macOS app must re-activate after compositor temporarily became frontmost"
        );
    }

    #[test]
    fn sync_focus_skips_stealing_focus_when_tcc_or_system_settings_is_active() {
        use crate::macos_ax::MockMacCommand;
        let t0 = Instant::now();
        let mut mac = MockMacWindowBackend::new();
        mac.set_frontmost_pid(Some(4242));
        mac.running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 4242,
            bundle_id: "com.apple.systempreferences".into(),
            name: "System Settings".into(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });

        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        b.set_sole_wm_mode(true);
        b.register_window(
            778,
            9101,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(100, 100, 800, 600),
        )
        .unwrap();

        b.apply_wm_window_state(
            778,
            Rect::new(100, 100, 800, 600),
            None,
            None,
            Some(true),
            None,
            true,
            false,
            t0 + Duration::from_millis(50),
        )
        .unwrap();

        assert!(
            !b.mac_backend()
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::ActivateApp { pid: 9101 })),
            "must NOT steal macOS focus from active System Settings: {:?}",
            b.mac_backend().commands
        );

        // Also block focus stealing when a TCC agent window is visible even if not frontmost.
        b.mac_backend_mut().running_apps.clear();
        b.mac_backend_mut().set_frontmost_pid(Some(5555));
        b.mac_backend_mut().running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 4243,
            bundle_id: "com.apple.UserNotificationCenter".into(),
            name: "UserNotificationCenter".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        b.apply_wm_window_state(
            778,
            Rect::new(100, 100, 800, 600),
            None,
            None,
            Some(true),
            None,
            true,
            false,
            t0 + Duration::from_millis(100),
        )
        .unwrap();
        assert!(
            !b.mac_backend()
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::ActivateApp { pid: 9101 })),
            "must NOT steal macOS focus while TCC UserNotificationCenter prompt is visible"
        );
    }

    #[test]
    fn list_running_apps_exposes_can_restart_and_restart_service_dbus_method_works() {
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, Endian};
        let mut mac = MockMacWindowBackend::new();
        mac.running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 1001,
            bundle_id: "org.waycompose.hl-app.kwin".into(),
            name: "sv-guest".into(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 100,
            resident_bytes: 100,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 1002,
            bundle_id: "org.waycompose.hardware-helper".into(),
            name: "WaycomposeHardwareHelper".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 50,
            resident_bytes: 50,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 1003,
            bundle_id: String::new(),
            name: "wc-macos-window-bridge".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 40,
            resident_bytes: 40,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.running_apps.push(crate::macos_ax::RunningAppInfo {
            pid: 1004,
            bundle_id: String::new(),
            name: "wc-macos-hw-dbus".into(),
            bundle_path: None,
            active: false,
            hidden: false,
            window_count: 0,
            phys_footprint_bytes: 30,
            resident_bytes: 30,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        let msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "ListRunningApps",
            None,
            Vec::new(),
        );
        let reply_body = match bridge.handle_dbus_ext_call(&msg, Instant::now()) {
            Some(MenuDbusReply::Return {
                signature: Some("s"),
                body,
            }) => body,
            other => panic!("expected ListRunningApps reply, got {other:?}"),
        };
        let mut reader = DbusReader::new(&reply_body, Endian::Little);
        let raw_json = reader.get_string().unwrap();
        let JsonValue::Object(mut root) = parse_json(&raw_json).unwrap() else {
            panic!("expected root object");
        };
        let Some(JsonValue::Array(apps)) = root.remove("apps") else {
            panic!("expected apps array");
        };
        // sv-guest (compositor): protected, NOT restartable.
        let JsonValue::Object(comp) = &apps[0] else { panic!() };
        assert_eq!(comp.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(comp.get("can_restart"), Some(&JsonValue::Bool(false)));
        assert_eq!(comp.get("restart_service_id"), Some(&JsonValue::Null));

        // HardwareHelper, window-bridge, hw-dbus: protected AND restartable.
        for (idx, expected_id) in [
            (1, "WaycomposeHardwareHelper"),
            (2, "wc-macos-window-bridge"),
            (3, "wc-macos-hw-dbus"),
        ] {
            let JsonValue::Object(svc) = &apps[idx] else { panic!() };
            assert_eq!(svc.get("is_protected"), Some(&JsonValue::Bool(true)));
            assert_eq!(svc.get("can_restart"), Some(&JsonValue::Bool(true)));
            assert_eq!(
                svc.get("restart_service_id"),
                Some(&JsonValue::String(expected_id.to_string()))
            );
        }

        // D-Bus RestartService succeeds for all 3 protected services and rejects compositor.
        for svc in ["WaycomposeHardwareHelper", "wc-macos-window-bridge", "wc-macos-hw-dbus"] {
            let mut w = DbusWriter::new_le();
            w.put_string(svc);
            let call = DbusMessage::method_call(
                2,
                DBUS_SERVICE_NAME,
                DBUS_OBJECT_PATH,
                DBUS_INTERFACE,
                "RestartService",
                Some("s"),
                w.into_bytes(),
            );
            assert!(
                matches!(
                    bridge.handle_dbus_ext_call(&call, Instant::now()),
                    Some(MenuDbusReply::Return { .. })
                ),
                "RestartService({svc}) should succeed"
            );
        }
        assert_eq!(
            bridge.restarted_services,
            vec![
                "WaycomposeHardwareHelper".to_string(),
                "wc-macos-window-bridge".to_string(),
                "wc-macos-hw-dbus".to_string(),
            ]
        );
        assert_eq!(bridge.mac_backend().restart_helper_calls, 1);

        let mut bad_w = DbusWriter::new_le();
        bad_w.put_string("sv-guest");
        let bad_call = DbusMessage::method_call(
            3,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "RestartService",
            Some("s"),
            bad_w.into_bytes(),
        );
        assert!(matches!(
            bridge.handle_dbus_ext_call(&bad_call, Instant::now()),
            Some(MenuDbusReply::Error { .. })
        ));
    }

    #[test]
    fn dbus_list_running_apps_includes_self_bridge_and_session_infra_daemons() {
        use crate::dbus_bridge::{DBUS_SERVICE_NAME, Endian};
        use crate::macos_ax::RunningAppInfo;

        let mut mac = MockMacWindowBackend::new();
        // NSWorkspace only returns GUI .app bundles (e.g. Safari), omitting
        // wc-macos-window-bridge, sv-guest, wc-compositor, wc-macos-hw-dbus,
        // and WaycomposeHardwareHelper.
        mac.running_apps.push(RunningAppInfo {
            pid: 4001,
            bundle_id: "com.apple.Safari".into(),
            name: "Safari".into(),
            bundle_path: Some("/Applications/Safari.app".into()),
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 128 * 1024 * 1024,
            resident_bytes: 128 * 1024 * 1024,
            compressed_swap_bytes: 0,
            cpu_time_ns: 1000,
        });

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        bridge.extra_infra_apps = vec![
            RunningAppInfo {
                pid: 4002,
                bundle_id: "org.waycompose.sv-guest".into(),
                name: "sv-guest".into(),
                bundle_path: Some("/usr/local/bin/sv-guest".into()),
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 64 * 1024 * 1024,
                resident_bytes: 64 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 500,
            },
            RunningAppInfo {
                pid: 4003,
                bundle_id: "org.waycompose.compositor".into(),
                name: "wc-compositor".into(),
                bundle_path: Some("/usr/local/bin/wc-compositor".into()),
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 48 * 1024 * 1024,
                resident_bytes: 48 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 400,
            },
            RunningAppInfo {
                pid: 4004,
                bundle_id: "org.waycompose.macos-hw-dbus".into(),
                name: "wc-macos-hw-dbus".into(),
                bundle_path: Some("/usr/local/bin/wc-macos-hw-dbus".into()),
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 16 * 1024 * 1024,
                resident_bytes: 16 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 200,
            },
            RunningAppInfo {
                pid: 4005,
                bundle_id: "org.waycompose.hardware-helper".into(),
                name: "WaycomposeHardwareHelper".into(),
                bundle_path: Some("/Applications/WaycomposeHardwareHelper.app".into()),
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 24 * 1024 * 1024,
                resident_bytes: 24 * 1024 * 1024,
                compressed_swap_bytes: 0,
                cpu_time_ns: 300,
            },
        ];

        let msg = DbusMessage::method_call(
            1,
            DBUS_SERVICE_NAME,
            DBUS_OBJECT_PATH,
            DBUS_INTERFACE,
            "ListRunningApps",
            None,
            Vec::new(),
        );
        let reply_body = match bridge.handle_dbus_ext_call(&msg, Instant::now()) {
            Some(MenuDbusReply::Return {
                signature: Some("s"),
                body,
            }) => body,
            other => panic!("expected ListRunningApps reply, got {other:?}"),
        };
        let mut reader = DbusReader::new(&reply_body, Endian::Little);
        let raw_json = reader.get_string().unwrap();
        let JsonValue::Object(mut root) = parse_json(&raw_json).unwrap() else {
            panic!("expected root JSON object");
        };
        let Some(JsonValue::Array(apps)) = root.remove("apps") else {
            panic!("expected apps array");
        };

        let find_by_name = |name: &str| {
            apps.iter()
                .find_map(|v| match v {
                    JsonValue::Object(map)
                        if map.get("name") == Some(&JsonValue::String(name.to_string())) =>
                    {
                        Some(map)
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("missing {name} in ListRunningApps JSON: {raw_json}"))
        };

        let self_bridge = find_by_name("wc-macos-window-bridge");
        assert_eq!(
            self_bridge.get("pid").and_then(JsonValue::as_i32),
            Some(std::process::id() as i32)
        );
        assert_eq!(self_bridge.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(self_bridge.get("can_restart"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            self_bridge.get("restart_service_id"),
            Some(&JsonValue::String("wc-macos-window-bridge".to_string()))
        );

        let sv = find_by_name("sv-guest");
        assert_eq!(sv.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(sv.get("can_restart"), Some(&JsonValue::Bool(false)));
        assert_eq!(sv.get("restart_service_id"), Some(&JsonValue::Null));

        let comp = find_by_name("wc-compositor");
        assert_eq!(comp.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(comp.get("can_restart"), Some(&JsonValue::Bool(false)));
        assert_eq!(comp.get("restart_service_id"), Some(&JsonValue::Null));

        let hw_dbus = find_by_name("wc-macos-hw-dbus");
        assert_eq!(hw_dbus.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(hw_dbus.get("can_restart"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            hw_dbus.get("restart_service_id"),
            Some(&JsonValue::String("wc-macos-hw-dbus".to_string()))
        );

        let helper = find_by_name("WaycomposeHardwareHelper");
        assert_eq!(helper.get("is_protected"), Some(&JsonValue::Bool(true)));
        assert_eq!(helper.get("can_restart"), Some(&JsonValue::Bool(true)));
        assert_eq!(
            helper.get("restart_service_id"),
            Some(&JsonValue::String("WaycomposeHardwareHelper".to_string()))
        );
    }

    #[test]
    fn missing_permissions_notification_launches_native_apps_manager_with_open_pane_before_fallback() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "wc-native-apps-mgr-test-{}",
            std::process::id()
        ));
        let _ = std::fs::create_dir_all(&dir);
        let args_log = dir.join("invoked.args");
        let fake_bin = dir.join("fake-waycompose-macos-apps-manager.sh");
        std::fs::write(
            &fake_bin,
            format!("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\n", args_log.display()),
        )
        .unwrap();
        let mut perms = std::fs::metadata(&fake_bin).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&fake_bin, perms).unwrap();

        let mut mac = MockMacWindowBackend::new();
        mac.tcc_permissions = Some(TccPermissionsStatus {
            screen_recording: TccPermissionState::Denied,
            ..TccPermissionsStatus::all_granted()
        });
        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        bridge.native_apps_manager_bin_override = Some(fake_bin.clone());

        let status = bridge.mac_backend().tcc_permissions_status().unwrap();
        let _ = bridge
            .lifecycle_mut()
            .create_permissions_notification_call(40, &status)
            .unwrap();
        let mut ret_w = DbusWriter::new_le();
        ret_w.put_u32(991);
        let ret_msg =
            DbusMessage::method_return(41, 40, Some(":1.50"), Some("u"), ret_w.into_bytes());
        bridge.handle_dbus_method_return(40, &ret_msg);

        let mut sig_w = DbusWriter::new_le();
        sig_w.put_u32(991);
        sig_w.put_string(crate::app_lifecycle::ACTION_OPEN_SCREEN_RECORDING);
        let sig_msg = DbusMessage::signal(
            42,
            crate::app_lifecycle::NOTIFICATIONS_PATH,
            crate::app_lifecycle::NOTIFICATIONS_IFACE,
            "ActionInvoked",
            Some("us"),
            sig_w.into_bytes(),
        );
        bridge.handle_dbus_signal(&sig_msg);

        // Because the native apps manager launched, the legacy bitmap fallback stays closed!
        assert!(
            !bridge.apps_manager().is_open(),
            "native apps manager launch should avoid opening legacy bitmap fallback"
        );
        for _ in 0..40 {
            if args_log.is_file() {
                break;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        let logged = std::fs::read_to_string(&args_log).unwrap_or_default();
        let argv: Vec<&str> = logged.lines().collect();
        assert_eq!(
            argv,
            vec!["--tab", "permissions", "--open-pane", "screen_recording"]
        );
        bridge.reap_spawned_browsers();
        let _ = std::fs::remove_file(&args_log);
        let _ = std::fs::remove_file(&fake_bin);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn pointer_click_activates_synchronously_suppresses_hole_ping_pong_and_notifies_hosted_focus() {
        use crate::macos_ax::{MacOsEvent, MockMacCommand, RunningAppInfo};
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        use std::sync::Arc;

        let dir = std::env::temp_dir().join(format!(
            "wc-hosted-focus-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let holes_sock = dir.join("wayland-0.holes");
        let listener = UnixListener::bind(&holes_sock).unwrap();
        let received = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let recv_srv = Arc::clone(&received);
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut line = String::new();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                reader.read_line(&mut line).unwrap();
                recv_srv.lock().unwrap().push(line);
                let _ = stream.write_all(b"{\"ok\":true,\"hosted_focus\":true}\n");
                let _ = stream.flush();
            }
        });

        let t0 = Instant::now();
        let mut mac = MockMacWindowBackend::new();
        mac.set_frontmost_pid(Some(5555)); // Compositor is initially frontmost.
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        b.set_host_compositor_pid(5555);
        b.set_holes_focus_socket(Some(holes_sock.clone()));
        b.set_drm_hole_punch_bundle("com.apple.Safari", true).unwrap();
        b.register_window(
            801,
            9100,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(100, 100, 900, 650),
        )
        .unwrap();

        // 1. Synchronous pointer activation activates & raises Safari and sends set_hosted_focus=true.
        assert!(b.activate_and_raise_for_pointer(801, 9100, t0));
        assert!(b.hosted_focus_active());
        assert!(
            b.mac_backend()
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::ActivateApp { pid: 9100 }))
        );
        assert!(
            b.mac_backend()
                .commands
                .iter()
                .any(|c| matches!(c, MockMacCommand::RaiseAndFocus { cg_window_id: 801, host_pid: 9100 }))
        );

        // 2. Spurious AppActivated(compositor) within grace window after clicking inside the hole
        //    is suppressed -> hosted focus stays true and cached focus-sync PID is NOT cleared!
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 5555,
                bundle_id: "org.waycompose.kwin".into(),
            },
            &[],
            &[],
            t0 + Duration::from_millis(80),
        )
        .unwrap();
        assert!(
            b.hosted_focus_active(),
            "spurious hole-click AppActivated must not clear hosted focus"
        );

        // 3. Real switch to compositor after grace window expires clears hosted focus & notifies false.
        b.handle_macos_event(
            MacOsEvent::AppActivated {
                host_pid: 5555,
                bundle_id: "org.waycompose.kwin".into(),
            },
            &[],
            &[],
            t0 + Duration::from_millis(500),
        )
        .unwrap();
        assert!(!b.hosted_focus_active());

        // 4. When System Settings / TCC prompt is active, pointer activation MUST skip stealing focus!
        b.mac_backend_mut().set_frontmost_pid(Some(4242));
        b.mac_backend_mut().running_apps.push(RunningAppInfo {
            pid: 4242,
            bundle_id: "com.apple.systempreferences".into(),
            name: "System Settings".into(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        assert!(!b.activate_and_raise_for_pointer(801, 9100, t0 + Duration::from_millis(600)));
        assert!(!b.hosted_focus_active());

        srv.join().unwrap();
        let msgs = received.lock().unwrap().clone();
        assert_eq!(
            msgs,
            vec![
                "{\"cmd\":\"set_hosted_focus\",\"active\":true}\n",
                "{\"cmd\":\"set_hosted_focus\",\"active\":false}\n",
            ]
        );
        let _ = std::fs::remove_file(&holes_sock);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn warp_cursor_if_staged_clamps_to_virtual_stage_and_blocks_unstaged_unfocused_and_tcc() {
        use crate::macos_ax::{RunningAppInfo, VirtualStageBounds};

        let stage = VirtualStageBounds {
            display_id: 9012,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        let mut b = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        b.set_sole_wm_mode(false);
        b.set_drm_hole_punch_bundle("com.apple.Safari", true).unwrap();

        // Staged Notes window (901) + primary-display DRM Safari window (902).
        b.register_window(
            901,
            9500,
            "com.apple.Notes",
            "Notes",
            None,
            Rect::new(100, 100, 800, 600),
        )
        .unwrap();
        b.register_window(
            902,
            9501,
            "com.apple.Safari",
            "Safari DRM",
            None,
            Rect::new(40, 40, 900, 600),
        )
        .unwrap();
        assert!(b.is_window_staged(901));
        assert!(!b.is_window_staged(902));

        let now = Instant::now();
        // Windowed mode + NOT focused -> zero warp.
        assert_eq!(b.warp_cursor_if_staged(901, 100.0, 50.0), None);
        assert!(b.mac_backend().warped_cursors().is_empty());

        // Focus staged window 901 -> warps strictly inside virtual stage bounds even in windowed mode!
        assert!(b.activate_and_raise_for_pointer(901, 9500, now));
        let staged_rect = b.window(901).unwrap().macos_rect;
        assert_eq!(
            b.warp_cursor_if_staged(901, 120.0, 80.0),
            Some((staged_rect.x + 120.0, staged_rect.y + 80.0))
        );
        // Out-of-bounds coordinates clamp strictly inside virtual stage & never jump to real monitor!
        let clamped = b.warp_cursor_if_staged(901, -5000.0, 99999.0).unwrap();
        assert!(clamped.0 >= stage.x && clamped.0 < stage.x + stage.w);
        assert!(clamped.1 >= stage.y && clamped.1 < stage.y + stage.h);
        assert_eq!(clamped, (staged_rect.x, staged_rect.y + staged_rect.height - 1.0));

        // Primary-display unstaged window 902 -> NEVER warps!
        assert_eq!(b.warp_cursor_if_staged(902, 100.0, 50.0), None);

        // Active macOS TCC prompt -> ZERO warp even while staged window is focused!
        b.mac_backend_mut().running_apps.push(RunningAppInfo {
            pid: 7070,
            bundle_id: "com.apple.UserNotificationCenter".into(),
            name: "UserNotificationCenter".into(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        assert_eq!(b.warp_cursor_if_staged(901, 120.0, 80.0), None);
        assert_eq!(b.mac_backend().warped_cursors().len(), 2);
    }

    #[test]
    fn is_protected_pid_and_session_logout_protect_cli_infra_daemons() {
        use crate::macos_ax::{MockMacCommand, RunningAppInfo};

        let mut mac = MockMacWindowBackend::new();
        // NSWorkspace only reports Safari, NOT CLI infra daemons.
        mac.running_apps.push(RunningAppInfo {
            pid: 5100,
            bundle_id: "com.apple.Safari".into(),
            name: "Safari".into(),
            bundle_path: None,
            active: true,
            hidden: false,
            window_count: 1,
            phys_footprint_bytes: 0,
            resident_bytes: 0,
            compressed_swap_bytes: 0,
            cpu_time_ns: 0,
        });
        mac.alive_pids.extend([5100, 5101, 5102, 5103, 5104]);
        mac.session_tagged_pids.insert(5100, "sess-infra".into());
        mac.session_tagged_pids.insert(5101, "sess-infra".into());
        mac.session_tagged_pids.insert(5102, "sess-infra".into());
        mac.session_tagged_pids.insert(5103, "sess-infra".into());

        let mut bridge = WindowBridge::new(
            DisplayGeometry::default(),
            WindowReconciler::default(),
            None,
            mac,
            MockCaptureBackend::new(),
        );
        bridge.set_session_id(Some("sess-infra".into()));
        bridge.set_logout_cleanup(SessionLogoutCleanup::new(
            Duration::from_millis(10),
            Duration::from_millis(2),
            Duration::from_millis(10),
        ));
        bridge.extra_infra_apps = vec![
            RunningAppInfo {
                pid: 5101,
                bundle_id: "org.waycompose.macos-hw-dbus".into(),
                name: "wc-macos-hw-dbus".into(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 0,
                resident_bytes: 0,
                compressed_swap_bytes: 0,
                cpu_time_ns: 0,
            },
            RunningAppInfo {
                pid: 5102,
                bundle_id: "org.waycompose.sv-guest".into(),
                name: "sv-guest".into(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 0,
                resident_bytes: 0,
                compressed_swap_bytes: 0,
                cpu_time_ns: 0,
            },
            RunningAppInfo {
                pid: 5103,
                bundle_id: "org.waycompose.hardware-helper".into(),
                name: "WaycomposeHardwareHelper".into(),
                bundle_path: None,
                active: false,
                hidden: false,
                window_count: 0,
                phys_footprint_bytes: 0,
                resident_bytes: 0,
                compressed_swap_bytes: 0,
                cpu_time_ns: 0,
            },
        ];

        // Even with apps_manager closed (empty), is_protected_pid and quit_app MUST protect all infra daemons!
        for pid in [5101, 5102, 5103, std::process::id() as i32] {
            assert!(
                bridge.is_protected_pid(pid),
                "infra daemon pid {pid} must be protected"
            );
            assert_eq!(
                bridge.quit_app(pid, false).unwrap_err(),
                PROTECTED_SYSTEM_APP_ERR
            );
            assert_eq!(
                bridge.quit_app(pid, true).unwrap_err(),
                PROTECTED_SYSTEM_APP_ERR
            );
        }

        // Session logout terminates Safari (5100) but NEVER signals protected infra daemons (5101-5103)!
        let outcome = bridge.session_logout(true);
        assert!(!outcome.is_blocked());
        assert!(!bridge.mac_backend().is_pid_alive(5100));
        for pid in [5101, 5102, 5103] {
            assert!(
                bridge.mac_backend().is_pid_alive(pid),
                "session logout must NEVER kill protected infra daemon pid {pid}"
            );
            assert!(!bridge.mac_backend().commands.iter().any(|c| matches!(
                c,
                MockMacCommand::QuitApp { pid: p, .. } | MockMacCommand::SignalPid { pid: p, .. }
                    if *p == pid
            )));
        }
    }

    #[test]
    fn blocking_permission_overlay_matches_tcc_agents_not_background_system_settings() {
        assert!(is_blocking_permission_overlay_window(
            "UserNotificationCenter",
            1.0,
            0,
            400.0,
            200.0
        ));
        assert!(is_blocking_permission_overlay_window(
            "SecurityAgent",
            1.0,
            10,
            420.0,
            260.0
        ));
        assert!(is_blocking_permission_overlay_window(
            "LocalAuthenticationUIAgent",
            1.0,
            10,
            320.0,
            220.0
        ));
        // Background System Settings / ControlCenter must NOT permanently disable focus sync.
        assert!(!is_blocking_permission_overlay_window(
            "System Settings",
            1.0,
            0,
            715.0,
            640.0
        ));
        assert!(!is_blocking_permission_overlay_window(
            "System Preferences",
            1.0,
            0,
            715.0,
            640.0
        ));
        assert!(!is_blocking_permission_overlay_window(
            "ControlCenter",
            1.0,
            25,
            300.0,
            200.0
        ));
        // Invisible/tiny TCC windows are ignored.
        assert!(!is_blocking_permission_overlay_window(
            "UserNotificationCenter",
            0.0,
            0,
            400.0,
            200.0
        ));
        assert!(!is_blocking_permission_overlay_window(
            "UserNotificationCenter",
            1.0,
            0,
            10.0,
            10.0
        ));
    }

    #[test]
    fn kwin_ssd_client_rect_avoids_stage_squish_and_capture_restart_thrashing() {
        use crate::macos_ax::VirtualStageBounds;

        let stage = VirtualStageBounds {
            display_id: 9030,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let mut mac = MockMacWindowBackend::new();
        mac.virtual_stage = Some(stage);
        let mut cap = MockCaptureBackend::new();
        cap.permission = Some(true);

        let mut b = WindowBridge::new(
            DisplayGeometry::new(0.0, 0.0, 1.0, 900.0),
            WindowReconciler::default(),
            None,
            mac,
            cap,
        );
        let t0 = Instant::now();
        b.register_window(
            920,
            9600,
            "com.apple.Safari",
            "Safari",
            None,
            Rect::new(100, 100, 800, 600),
        )
        .unwrap();
        let initial_starts = b.capture_backend().start_calls;
        let initial_stops = b.capture_backend().stop_calls;

        // KWin SSD sends outer frame (800x628 with 28px Breeze titlebar) + inner client_rect (800x600).
        b.apply_wm_window_state(
            920,
            Rect::new(100, 72, 800, 628),
            Some(Rect::new(100, 100, 800, 600)),
            None,
            Some(true),
            Some(false),
            true,
            false,
            t0 + Duration::from_millis(50),
        )
        .unwrap();

        // Staged macOS window and capture dimensions MUST match inner client_rect (800x600),
        // NOT outer SSD frame (800x628), avoiding vertical squish and capture stop/restart thrashing!
        let staged = b.window(920).unwrap().macos_rect;
        assert_eq!((staged.width, staged.height), (800.0, 600.0));
        assert_eq!(b.capture_backend().capture_size(920), Some((800, 600)));
        assert_eq!(b.capture_backend().start_calls, initial_starts);
        assert_eq!(b.capture_backend().stop_calls, initial_stops);
    }
}
