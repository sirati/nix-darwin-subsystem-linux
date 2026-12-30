//! Native macOS window discovery (CoreGraphics), event-driven Accessibility
//! observation (`AXObserver` on `CFRunLoop` + `NSWorkspace` notifications with
//! 0.0% idle CPU), and hole-punch-safe window control (Accessibility API +
//! direct in-process `NSWindow` support for `--test-cocoa-window`), behind a
//! cross-platform [`MacWindowBackend`] trait so full tests run on Linux.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::fd::{AsFd, AsRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use crate::geometry::MacRect;
use crate::kwin_ipc::{JsonValue, parse_json};

pub(crate) const WEBKIT_ID: &str = "org.waycompose.safari-webkit";

/// Environment variable name used to tag macOS apps and descendant processes
/// launched from a Waycompose desktop session.
pub const WC_SESSION_ID_ENV: &str = "WC_SESSION_ID";

/// Validate and trim an optional session ID string, rejecting empty or
/// NUL-containing values.
pub fn sanitize_session_id(raw: Option<&str>) -> Option<String> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() || trimmed.as_bytes().contains(&0) {
        return None;
    }
    Some(trimmed.to_string())
}

/// Return the current non-empty `WC_SESSION_ID` from the process environment.
pub fn current_wc_session_id() -> Option<String> {
    sanitize_session_id(std::env::var(WC_SESSION_ID_ENV).ok().as_deref())
}

/// Build `/usr/bin/open` `--env WC_SESSION_ID=<id>` arguments when `session_id`
/// is non-empty and valid.
pub fn build_open_env_args(session_id: Option<&str>) -> Vec<String> {
    match sanitize_session_id(session_id) {
        Some(id) => vec!["--env".to_string(), format!("{WC_SESSION_ID_ENV}={id}")],
        None => Vec::new(),
    }
}

/// Parse the `envp` block of a Darwin `sysctl([CTL_KERN, KERN_PROCARGS2, pid])`
/// binary buffer into `(key, value)` pairs.
///
/// Binary layout of Darwin `KERN_PROCARGS2`:
/// - `i32` (`argc`, native endian)
/// - `exec_path` (NUL-terminated) followed by NUL alignment padding
/// - `argc` NUL-terminated `argv` strings
/// - optional NUL alignment padding
/// - NUL-terminated `KEY=VALUE` `envp` entries until an empty entry or end of buffer
pub fn parse_kern_procargs2_env(buf: &[u8]) -> Vec<(String, String)> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let argc = i32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]);
    if argc < 0 {
        return Vec::new();
    }
    let mut pos = 4usize;

    // 1. Skip saved exec_path up to its terminating NUL.
    let Some(rel_nul) = buf[pos..].iter().position(|&b| b == 0) else {
        return Vec::new();
    };
    pos += rel_nul + 1;

    // 2. Skip NUL alignment padding between exec_path and argv[0].
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    // 3. Skip `argc` NUL-terminated argv strings.
    for _ in 0..argc {
        if pos >= buf.len() {
            return Vec::new();
        }
        let Some(arg_nul) = buf[pos..].iter().position(|&b| b == 0) else {
            return Vec::new();
        };
        pos += arg_nul + 1;
    }

    // 4. Skip any NUL alignment padding between argv and envp[0].
    while pos < buf.len() && buf[pos] == 0 {
        pos += 1;
    }

    // 5. Parse NUL-terminated `KEY=VALUE` envp entries until NUL sentinel or EOF.
    let mut envs = Vec::new();
    while pos < buf.len() && buf[pos] != 0 {
        let end = match buf[pos..].iter().position(|&b| b == 0) {
            Some(rel) => pos + rel,
            None => buf.len(),
        };
        let entry = &buf[pos..end];
        if let Some(eq) = entry.iter().position(|&b| b == b'=')
            && eq > 0
        {
            let k = String::from_utf8_lossy(&entry[..eq]).into_owned();
            let v = String::from_utf8_lossy(&entry[eq + 1..]).into_owned();
            envs.push((k, v));
        }
        pos = end.saturating_add(1);
    }
    envs
}

/// Return `true` iff `buf` is a `KERN_PROCARGS2` buffer whose `envp` block
/// contains an exact `key=value` entry (rejecting empty `key` or `value`).
pub fn kern_procargs2_env_matches(buf: &[u8], key: &str, value: &str) -> bool {
    if key.is_empty() || value.is_empty() {
        return false;
    }
    parse_kern_procargs2_env(buf)
        .into_iter()
        .any(|(k, v)| k == key && v == value)
}

/// Find all host PIDs whose process environment (`envp`) contains an exact
/// `key=value` match, using Darwin `proc_listallpids` +
/// `sysctl([CTL_KERN, KERN_PROCARGS2, pid])` without spawning any shell.
///
/// Safety invariants:
/// - NEVER matches empty `key` or empty `value`.
/// - NEVER includes PID `0`, `1`, negative PIDs, or `std::process::id()`.
pub fn find_pids_with_env_var(key: &str, value: &str) -> Vec<i32> {
    if key.is_empty() || value.is_empty() {
        return Vec::new();
    }
    #[cfg(target_os = "macos")]
    {
        macos_find_pids_with_env_var(key, value)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (key, value);
        Vec::new()
    }
}

#[cfg(target_os = "macos")]
fn macos_find_pids_with_env_var(key: &str, value: &str) -> Vec<i32> {
    #[link(name = "System")]
    unsafe extern "C" {
        fn proc_listallpids(buffer: *mut std::ffi::c_void, buffersize: libc::c_int) -> libc::c_int;
    }

    let self_pid = std::process::id() as i32;

    // SAFETY: Passing NULL/0 queries the current process count.
    let estimated = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if estimated <= 0 {
        return Vec::new();
    }
    let mut pids = vec![0i32; (estimated as usize).saturating_add(64)];
    let byte_cap = i32::try_from(pids.len().saturating_mul(std::mem::size_of::<i32>()))
        .unwrap_or(i32::MAX);
    // SAFETY: `pids` is writable storage of `byte_cap` bytes.
    let filled = unsafe { proc_listallpids(pids.as_mut_ptr().cast(), byte_cap) };
    if filled <= 0 {
        return Vec::new();
    }
    let count = (filled as usize).min(pids.len());

    let mut argmax: libc::c_int = 262_144;
    let mut argmax_len = std::mem::size_of::<libc::c_int>();
    let mut mib_argmax = [libc::CTL_KERN, libc::KERN_ARGMAX];
    // SAFETY: `mib_argmax` has length 2 and `argmax` is valid writable storage.
    unsafe {
        let _ = libc::sysctl(
            mib_argmax.as_mut_ptr(),
            2,
            (&mut argmax as *mut libc::c_int).cast(),
            &mut argmax_len,
            std::ptr::null_mut(),
            0,
        );
    }
    let buf_cap = usize::try_from(argmax)
        .unwrap_or(262_144)
        .clamp(4096, 1024 * 1024);

    let mut buf = vec![0u8; buf_cap];
    let mut matched = Vec::new();
    for &pid in &pids[..count] {
        if pid <= 1 || pid == self_pid {
            continue;
        }
        let mut size = buf.len();
        let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
        // SAFETY: `mib` has length 3 and `buf` has `size` writable bytes.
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
        if rc == 0 && size > 4 && kern_procargs2_env_matches(&buf[..size], key, value) {
            matched.push(pid);
        }
    }
    matched.sort_unstable();
    matched.dedup();
    matched
}

/// Accessibility notifications registered on every watched PID's `AXObserver`.
pub const AX_OBSERVED_NOTIFICATIONS: &[&str] = &[
    "AXMoved",
    "AXResized",
    "AXWindowMiniaturized",
    "AXWindowDeminiaturized",
    "AXTitleChanged",
    "AXFocusedWindowChanged",
    "AXWindowCreated",
    "AXUIElementDestroyed",
];

/// `NSWorkspace` notifications registered on macOS for zero-polling app lifecycle tracking.
pub const NS_WORKSPACE_NOTIFICATIONS: &[&str] = &[
    "NSWorkspaceDidLaunchApplicationNotification",
    "NSWorkspaceDidActivateApplicationNotification",
    "NSWorkspaceDidTerminateApplicationNotification",
];

/// Native macOS window resizability and min/max size constraints in Quartz points.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct WindowSizeConstraints {
    pub resizable: bool,
    pub min_size: Option<(f64, f64)>,
    pub max_size: Option<(f64, f64)>,
}

impl Default for WindowSizeConstraints {
    fn default() -> Self {
        Self {
            resizable: true,
            min_size: None,
            max_size: None,
        }
    }
}

/// Sanitize a raw macOS `AXMinimumSize` / `AXMaximumSize` pair in Quartz points.
///
/// Filters non-finite, negative, or huge AppKit sentinel values (e.g. `1e7` / `FLT_MAX`
/// returned for unbounded axes) down to `0.0` (unbounded per xdg-shell), returning
/// `None` when neither axis carries a finite positive bound.
pub fn sanitize_ax_size_bound(raw: Option<(f64, f64)>) -> Option<(f64, f64)> {
    const MAX_REASONABLE_PT: f64 = 100_000.0;
    let (rw, rh) = raw?;
    let w = if rw.is_finite() && rw > 0.0 && rw < MAX_REASONABLE_PT {
        rw
    } else {
        0.0
    };
    let h = if rh.is_finite() && rh > 0.0 && rh < MAX_REASONABLE_PT {
        rh
    } else {
        0.0
    };
    if w > 0.0 || h > 0.0 {
        Some((w, h))
    } else {
        None
    }
}

/// Snapshot of a native macOS window discovered via CoreGraphics / AppKit / AX.
#[derive(Debug, Clone, PartialEq)]
pub struct NativeWindowInfo {
    pub cg_window_id: u32,
    pub host_pid: i32,
    pub bundle_id: String,
    pub title: String,
    /// Quartz top-left display points.
    pub quartz_rect: MacRect,
    /// Height in Quartz points of the native macOS titlebar/toolbar to crop for
    /// Mode A hole-punching (`0.0` when borderless or unknown).
    pub crop_top: f64,
    pub on_screen: bool,
    pub minimized: bool,
    pub active: bool,
    /// Whether macOS Accessibility reports `kAXSizeAttribute` as settable
    /// (`true` by default when unavailable/mocked).
    pub resizable: bool,
    /// Optional `AXMinimumSize` in Quartz points (`0.0` per unbounded axis).
    pub min_size: Option<(f64, f64)>,
    /// Optional `AXMaximumSize` in Quartz points (`0.0` per unbounded axis).
    pub max_size: Option<(f64, f64)>,
}

impl Default for NativeWindowInfo {
    fn default() -> Self {
        Self {
            cg_window_id: 0,
            host_pid: 0,
            bundle_id: String::new(),
            title: String::new(),
            quartz_rect: MacRect::default(),
            crop_top: 0.0,
            on_screen: false,
            minimized: false,
            active: false,
            resizable: true,
            min_size: None,
            max_size: None,
        }
    }
}

impl NativeWindowInfo {
    pub fn size_constraints(&self) -> WindowSizeConstraints {
        let min_size = sanitize_ax_size_bound(self.min_size);
        let max_size = sanitize_ax_size_bound(self.max_size);
        let fixed_by_bounds = matches!(
            (min_size, max_size),
            (Some((min_w, min_h)), Some((max_w, max_h)))
                if min_w > 0.0
                    && min_h > 0.0
                    && (max_w - min_w).abs() <= 1.0
                    && (max_h - min_h).abs() <= 1.0
        );
        WindowSizeConstraints {
            resizable: self.resizable && !fixed_by_bounds,
            min_size,
            max_size,
        }
    }
}

/// Event-driven native macOS window / application notification delivered via
/// `AXObserver` (`CFRunLoop`) and `NSWorkspace` without polling.
#[derive(Debug, Clone, PartialEq)]
pub enum MacOsEvent {
    WindowMoved {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    },
    WindowResized {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
        crop_top: f64,
    },
    WindowMiniaturized {
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    },
    WindowTitleChanged {
        cg_window_id: u32,
        host_pid: i32,
        title: String,
    },
    FocusedWindowChanged {
        cg_window_id: Option<u32>,
        host_pid: i32,
    },
    WindowCreated {
        info: NativeWindowInfo,
    },
    WindowDestroyed {
        cg_window_id: u32,
        host_pid: i32,
    },
    AppLaunched {
        host_pid: i32,
        bundle_id: String,
    },
    AppActivated {
        host_pid: i32,
        bundle_id: String,
    },
    AppTerminated {
        host_pid: i32,
        bundle_id: String,
    },
    /// Emitted when the `hw-sidecar.sock` event stream disconnects (e.g.
    /// `WaycomposeHardwareHelper.app` restarted or macOS triggered "Quit & Reopen").
    SidecarDisconnected,
}

use wc_unix_ipc::WakePipe;

/// Cloneable, thread-safe sender half of [`MacEventChannel`] that pushes
/// [`MacOsEvent`] items and wakes the bridge's `poll()` loop via self-pipe.
#[derive(Clone)]
pub struct MacEventSender {
    pipe: Arc<WakePipe>,
    queue: Arc<Mutex<VecDeque<MacOsEvent>>>,
}

impl MacEventSender {
    pub fn push(&self, event: MacOsEvent) {
        if let Ok(mut q) = self.queue.lock() {
            q.push_back(event);
        }
        let _ = self.pipe.wake();
    }
}

/// Self-pipe-backed event queue bridging macOS `CFRunLoop`/`AXObserver` and
/// `NSWorkspace` callbacks into the main `libc::poll()` loop with 0 Hz idle polling.
pub struct MacEventChannel {
    pipe: Arc<WakePipe>,
    queue: Arc<Mutex<VecDeque<MacOsEvent>>>,
}

impl MacEventChannel {
    pub fn new() -> io::Result<Self> {
        Ok(Self {
            pipe: Arc::new(WakePipe::new()?),
            queue: Arc::new(Mutex::new(VecDeque::new())),
        })
    }

    pub fn sender(&self) -> MacEventSender {
        MacEventSender {
            pipe: Arc::clone(&self.pipe),
            queue: Arc::clone(&self.queue),
        }
    }

    pub fn raw_fd(&self) -> RawFd {
        self.pipe.read_fd().as_raw_fd()
    }

    pub fn drain(&self) -> Vec<MacOsEvent> {
        let _ = self.pipe.drain();
        match self.queue.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => Vec::new(),
        }
    }
}

/// Reports whether macOS Accessibility (AX) permission is granted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessibilityStatus {
    pub trusted: bool,
    pub detail: String,
}

/// Allowlisted macOS TCC permission keys accepted by `OpenPermissionSettings`.
pub const ALLOWED_TCC_PERMISSIONS: &[&str] = &[
    "accessibility",
    "screen_recording",
    "location",
    "bluetooth",
    "camera",
];

/// Validate a macOS TCC permission key against [`ALLOWED_TCC_PERMISSIONS`].
pub fn is_valid_tcc_permission(permission: &str) -> bool {
    ALLOWED_TCC_PERMISSIONS.contains(&permission)
}

/// Authorization state of one macOS TCC permission for `WaycomposeHardwareHelper.app`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TccPermissionState {
    Granted,
    Denied,
    NotDetermined,
    Unknown,
}

impl TccPermissionState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Denied => "denied",
            Self::NotDetermined => "not_determined",
            Self::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim() {
            "granted" | "authorized" | "authorized_always" | "authorized_when_in_use" => {
                Self::Granted
            }
            "denied" | "restricted" => Self::Denied,
            "not_determined" => Self::NotDetermined,
            _ => Self::Unknown,
        }
    }

    pub const fn is_granted(self) -> bool {
        matches!(self, Self::Granted)
    }
}

/// Live macOS TCC permissions status for `WaycomposeHardwareHelper.app`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TccPermissionsStatus {
    pub accessibility: TccPermissionState,
    pub screen_recording: TccPermissionState,
    pub location: TccPermissionState,
    pub bluetooth: TccPermissionState,
    pub camera: TccPermissionState,
    pub helper_app_path: String,
}

impl TccPermissionsStatus {
    pub fn all_granted() -> Self {
        Self {
            accessibility: TccPermissionState::Granted,
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::Granted,
            helper_app_path: String::new(),
        }
    }

    pub fn is_all_granted(&self) -> bool {
        self.accessibility.is_granted()
            && self.screen_recording.is_granted()
            && self.location.is_granted()
            && self.bluetooth.is_granted()
            && self.camera.is_granted()
    }

    /// True when either Accessibility or Screen Recording is missing.
    pub fn missing_critical(&self) -> bool {
        !self.accessibility.is_granted() || !self.screen_recording.is_granted()
    }

    /// Ordered list of allowlisted permission keys whose state is not `Granted`.
    pub fn missing_permissions(&self) -> Vec<&'static str> {
        let mut out = Vec::with_capacity(5);
        if !self.accessibility.is_granted() {
            out.push("accessibility");
        }
        if !self.screen_recording.is_granted() {
            out.push("screen_recording");
        }
        if !self.location.is_granted() {
            out.push("location");
        }
        if !self.bluetooth.is_granted() {
            out.push("bluetooth");
        }
        if !self.camera.is_granted() {
            out.push("camera");
        }
        out
    }

    pub fn to_json(&self) -> String {
        format!(
            "{{\"accessibility\":{},\"screen_recording\":{},\"location\":{},\"bluetooth\":{},\"camera\":{},\"helper_app_path\":{}}}",
            ax_json_escape(self.accessibility.as_str()),
            ax_json_escape(self.screen_recording.as_str()),
            ax_json_escape(self.location.as_str()),
            ax_json_escape(self.bluetooth.as_str()),
            ax_json_escape(self.camera.as_str()),
            ax_json_escape(&self.helper_app_path),
        )
    }

    pub fn from_json_obj(obj: &BTreeMap<String, JsonValue>) -> Self {
        Self {
            accessibility: obj
                .get("accessibility")
                .and_then(JsonValue::as_str)
                .map(TccPermissionState::parse)
                .unwrap_or(TccPermissionState::Unknown),
            screen_recording: obj
                .get("screen_recording")
                .and_then(JsonValue::as_str)
                .map(TccPermissionState::parse)
                .unwrap_or(TccPermissionState::Unknown),
            location: obj
                .get("location")
                .and_then(JsonValue::as_str)
                .map(TccPermissionState::parse)
                .unwrap_or(TccPermissionState::Unknown),
            bluetooth: obj
                .get("bluetooth")
                .and_then(JsonValue::as_str)
                .map(TccPermissionState::parse)
                .unwrap_or(TccPermissionState::Unknown),
            camera: obj
                .get("camera")
                .and_then(JsonValue::as_str)
                .map(TccPermissionState::parse)
                .unwrap_or(TccPermissionState::NotDetermined),
            helper_app_path: obj
                .get("helper_app_path")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }
    }
}

/// One node in a macOS application's native `AXMenuBar` tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MenuNode {
    pub id: u32,
    pub path: Vec<u32>,
    pub label: String,
    pub enabled: bool,
    pub checked: bool,
    pub is_separator: bool,
    pub shortcut: Option<String>,
    pub children: Vec<MenuNode>,
}

/// Snapshot of one running macOS application (with Darwin `proc_pid_rusage` stats).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunningAppInfo {
    pub pid: i32,
    pub bundle_id: String,
    pub name: String,
    pub bundle_path: Option<String>,
    pub active: bool,
    pub hidden: bool,
    pub window_count: u32,
    pub phys_footprint_bytes: u64,
    pub resident_bytes: u64,
    pub compressed_swap_bytes: u64,
    pub cpu_time_ns: u64,
}

/// Bounds and Retina backing scale of the hidden `CGVirtualDisplay` stage where
/// zero-copy `ScreenCaptureKit` macOS windows stay off the user's real monitor.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct VirtualStageBounds {
    pub display_id: u32,
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub scale: f64,
}

/// Parameters for updating a per-staged-window macOS Liquid Glass live
/// compositor backdrop positioned behind `cg_window_id` on `"Waycompose Stage"`.
#[derive(Debug, Clone, PartialEq)]
pub struct GlassBackdropParams {
    pub cg_window_id: u32,
    pub quartz_rect: MacRect,
    pub shm_path: String,
    pub iosurface_id: u32,
    pub pw: i32,
    pub ph: i32,
    pub stride: i32,
    pub visible: bool,
}

/// Captured BGRA8888 host compositor backdrop pixel buffer returned on demand
/// (on stage / move / resize events, never polled at idle).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostBackdropPixels {
    pub pw: i32,
    pub ph: i32,
    pub stride: i32,
    pub bgra: Vec<u8>,
}

/// Bilinearly reconstruct the interior of a padded BGRA8888 backdrop buffer
/// from its 1-pixel outer border ring so live host-compositor sampling never
/// recursively feeds a mapped proxy window back into its own Liquid Glass blur.
pub fn fill_backdrop_interior_from_border(bgra: &mut [u8], width: usize, height: usize, stride: usize) {
    if width < 3 || height < 3 || stride < width.saturating_mul(4) {
        return;
    }
    let needed = stride.saturating_mul(height);
    if bgra.len() < needed {
        return;
    }
    let top_row: Vec<[u8; 4]> = (0..width)
        .map(|x| {
            let off = x * 4;
            [bgra[off], bgra[off + 1], bgra[off + 2], 0xFF]
        })
        .collect();
    let bot_row: Vec<[u8; 4]> = (0..width)
        .map(|x| {
            let off = (height - 1) * stride + x * 4;
            [bgra[off], bgra[off + 1], bgra[off + 2], 0xFF]
        })
        .collect();
    let left_col: Vec<[u8; 4]> = (0..height)
        .map(|y| {
            let off = y * stride;
            [bgra[off], bgra[off + 1], bgra[off + 2], 0xFF]
        })
        .collect();
    let right_col: Vec<[u8; 4]> = (0..height)
        .map(|y| {
            let off = y * stride + (width - 1) * 4;
            [bgra[off], bgra[off + 1], bgra[off + 2], 0xFF]
        })
        .collect();

    let denom_x = (width - 1) as f32;
    let denom_y = (height - 1) as f32;
    for y in 1..(height - 1) {
        let ty = (y as f32) / denom_y;
        let row_off = y * stride;
        let l = left_col[y];
        let r = right_col[y];
        for x in 1..(width - 1) {
            let tx = (x as f32) / denom_x;
            let t = top_row[x];
            let b = bot_row[x];
            let off = row_off + x * 4;
            for c in 0..3 {
                let horiz = f32::from(l[c]) * (1.0 - tx) + f32::from(r[c]) * tx;
                let vert = f32::from(t[c]) * (1.0 - ty) + f32::from(b[c]) * ty;
                bgra[off + c] = ((horiz + vert) * 0.5).round().clamp(0.0, 255.0) as u8;
            }
            bgra[off + 3] = 0xFF;
        }
    }
}

/// Classify whether a CoreGraphics window `(owner, title)` is a Waycompose host
/// desktop candidate and whether it is an exact match for `target`
/// (`"kwin"`, `"gnome"`, `"cosmic"`, or `"auto"`).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn classify_host_desktop_window(target: &str, owner: &str, title: &str) -> (bool, bool) {
    let target_lc = target.trim().to_ascii_lowercase();
    let owner_lc = owner.to_ascii_lowercase();
    let title_lc = title.to_ascii_lowercase();
    let is_wc_owner = owner_lc.contains("waycompose")
        || owner_lc.contains("sv-guest")
        || owner_lc.contains("wc-compositor")
        || owner_lc.contains("wc-hl-face");
    let is_kwin_win = title_lc.contains("kde")
        || title_lc.contains("kwin")
        || title_lc.contains("wayland compositor")
        || owner_lc.contains("kwin");
    let is_gnome_win = title_lc.contains("gnome")
        || title_lc.contains("mutter")
        || owner_lc.contains("gnome");
    let is_cosmic_win = title_lc.contains("cosmic") || owner_lc.contains("cosmic");
    let is_candidate = is_wc_owner || is_kwin_win || is_gnome_win || is_cosmic_win;
    let exact_match = (target_lc == "kwin" && is_kwin_win)
        || (target_lc == "gnome" && is_gnome_win)
        || (target_lc == "cosmic" && is_cosmic_win);
    (is_candidate, exact_match)
}

/// Rank a running macOS application bundle ID for `activate_compositor_face(target)`
/// (`Some(0)` = exact target face, `Some(1)` = Waycompose fallback face,
/// `Some(2)` = any other Waycompose face, `None` = non-face / hardware helper).
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub(crate) fn compositor_face_bundle_rank(target: &str, bundle_id: &str) -> Option<u8> {
    let target_lc = target.trim().to_ascii_lowercase();
    let b_lc = bundle_id.trim().to_ascii_lowercase();
    if b_lc == "org.waycompose.hardware-helper" {
        return None;
    }
    let is_exact_target = (target_lc == "kwin"
        && matches!(
            b_lc.as_str(),
            "org.waycompose.hl-app.kwin" | "org.waycompose.hl-app.kde" | "org.waycompose.kwin"
        ))
        || (target_lc == "gnome"
            && matches!(
                b_lc.as_str(),
                "org.waycompose.hl-app.gnome" | "org.waycompose.gnome"
            ))
        || (target_lc == "cosmic"
            && matches!(
                b_lc.as_str(),
                "org.waycompose.hl-app.cosmic" | "org.waycompose.cosmic" | "com.system76.cosmic"
            ));
    if is_exact_target {
        Some(0)
    } else if matches!(
        b_lc.as_str(),
        "org.waycompose.hl-app.waycompose"
            | "org.waycompose.waycompose"
            | "org.waycompose.compositor"
    ) {
        Some(1)
    } else if b_lc.starts_with("org.waycompose.hl-app.") {
        Some(2)
    } else {
        None
    }
}

/// Resolve the top titlebar inset (in Quartz points) for a host Waycompose
/// desktop window from its CoreGraphics rect, its display bounds, and optional
/// Accessibility `raw_window_crop_top` measurement.
///
/// - Recognizes fullscreen windows on both standard and notched MacBook displays
///   (where the fullscreen content starts below the 24-44pt menu-bar/notch band
///   and extends to the bottom edge of the display) as well as secondary monitors.
/// - Respects `ax_crop_top == Some(0.0)` for borderless/fullscreen host windows
///   instead of overriding `0.0` with `DEFAULT_MACOS_TITLEBAR_PT` (28pt).
pub fn resolve_host_desktop_titlebar_inset(
    cg_rect: MacRect,
    display_bounds: MacRect,
    ax_crop_top: Option<f64>,
) -> f64 {
    let display_valid = display_bounds.width.is_finite()
        && display_bounds.height.is_finite()
        && display_bounds.width > 0.0
        && display_bounds.height > 0.0;
    if display_valid {
        let near_left = (cg_rect.x - display_bounds.x).abs() <= 2.0;
        let full_width = cg_rect.width >= display_bounds.width - 2.0;
        let at_top_or_notch =
            cg_rect.y >= display_bounds.y - 2.0 && cg_rect.y <= display_bounds.y + 44.0;
        let reaches_bottom =
            (cg_rect.y + cg_rect.height) >= (display_bounds.y + display_bounds.height - 2.0);
        if near_left && full_width && at_top_or_notch && reaches_bottom {
            return 0.0;
        }
    }
    match ax_crop_top {
        Some(crop) if crop.is_finite() && crop >= 0.0 => crop,
        _ => crate::geometry::DEFAULT_MACOS_TITLEBAR_PT,
    }
}

/// Maximum height in Quartz points of the native macOS titlebar / unified
/// toolbar band inspected for draggable-region hit-testing.
pub const MACOS_TITLEBAR_BAND_MAX_PT: f64 = 64.0;

/// Classify an Accessibility (`AXUIElementCopyElementAtPosition`) hit inside a
/// native macOS window at window-local `local_y` (in Quartz points).
///
/// Returns `true` only when the point lies in `0.0..=64.0` pt and hits a
/// draggable native macOS chrome element (`AXWindow`, `AXToolbar`, non-clickable
/// title `AXStaticText`, or empty `AXGroup` with no `AXPress` action).
/// Interactive controls (traffic-light buttons, toolbar buttons, URL fields,
/// tabs, web content) and points outside the titlebar band return `false` so
/// clicks pass directly to the macOS app.
pub fn classify_ax_titlebar_hit(
    role: &str,
    subrole: Option<&str>,
    has_press_action: bool,
    local_y: f64,
) -> bool {
    if !local_y.is_finite() || !(0.0..=MACOS_TITLEBAR_BAND_MAX_PT).contains(&local_y) {
        return false;
    }
    if let Some(sr) = subrole
        && matches!(
            sr,
            "AXCloseButton"
                | "AXMinimizeButton"
                | "AXFullScreenButton"
                | "AXZoomButton"
                | "AXToolbarButton"
                | "AXSearchField"
                | "AXTabButton"
                | "AXDocumentIcon"
        )
    {
        return false;
    }
    match role {
        "AXWindow" | "AXToolbar" => true,
        "AXStaticText" | "AXGroup" => !has_press_action,
        "AXButton"
        | "AXTextField"
        | "AXTextArea"
        | "AXComboBox"
        | "AXPopUpButton"
        | "AXMenuButton"
        | "AXCheckBox"
        | "AXRadioButton"
        | "AXSlider"
        | "AXSegmentedControl"
        | "AXTabGroup"
        | "AXLink"
        | "AXWebArea"
        | "AXScrollArea"
        | "AXList"
        | "AXOutline"
        | "AXTable"
        | "AXImage" => false,
        _ => false,
    }
}

/// Platform-independent interface for listing, observing, and driving native macOS windows.
pub trait MacWindowBackend: Send {
    /// Attach to an already-running application even if it has no visible windows.
    fn watch_bundle(&mut self, _bundle: &str) {}

    fn open_webkit(
        &mut self,
        _url: &str,
        _display: crate::geometry::DisplayGeometry,
        _rect: crate::geometry::Rect,
    ) -> io::Result<u32> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn accessibility_status(&self) -> AccessibilityStatus;

    fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>>;

    fn set_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()>;

    fn set_minimized(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()>;

    /// Focus the native macOS app/window cleanly within level 0 WITHOUT raising
    /// it above Waycompose's level-3 floating desktop overlay.
    fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()>;

    fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()>;

    /// Compute or return the native macOS titlebar crop offset (`crop_top` in
    /// Quartz points) for Mode A hole-punching.
    fn window_crop_top(&self, _cg_window_id: u32, _host_pid: i32) -> f64 {
        0.0
    }

    /// Query native macOS window resizability (`AXUIElementIsAttributeSettable` on `AXSize`)
    /// and optional `AXMinimumSize` / `AXMaximumSize` bounds in Quartz points.
    fn window_size_constraints(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
    ) -> Option<WindowSizeConstraints> {
        None
    }

    /// Return `true` when window-local `(local_x, local_y)` (in Quartz points
    /// relative to the native macOS window's top-left corner) hits a draggable
    /// native macOS titlebar/toolbar region rather than an interactive control.
    fn is_draggable_titlebar_point(
        &self,
        _cg_window_id: u32,
        _host_pid: i32,
        _local_x: f64,
        _local_y: f64,
    ) -> bool {
        false
    }

    /// Attach an event-driven `AXObserver` for `host_pid` on the backend's
    /// `CFRunLoop` (idempotent).
    fn watch_pid(&mut self, _host_pid: i32) -> io::Result<()> {
        Ok(())
    }

    /// Detach the `AXObserver` for `host_pid` once no windows remain for it.
    fn unwatch_pid(&mut self, _host_pid: i32) -> io::Result<()> {
        Ok(())
    }

    /// Pollable readiness file descriptor woken whenever a [`MacOsEvent`] arrives
    /// from `AXObserver` or `NSWorkspace`.
    fn event_fd(&self) -> Option<RawFd> {
        None
    }

    /// Drain all pending event-driven [`MacOsEvent`] notifications.
    fn drain_events(&mut self) -> Vec<MacOsEvent> {
        Vec::new()
    }

    /// True when `cg_window_id` is an in-process window whose state is owned
    /// directly by this backend (so external observation is unnecessary).
    fn is_in_process_window(&self, _cg_window_id: u32) -> bool {
        false
    }

    /// Query only the specified already-tracked `cg_window_id`s without
    /// scanning unrelated windows on the desktop or doing LaunchServices XPC
    /// lookups. Defaults to [`Self::list_windows`].
    fn query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let _ = tracked_ids;
        self.list_windows(filter_pids, filter_bundles)
    }

    /// Update the cached display geometry (e.g. primary screen height or live
    /// host KDE/GNOME window origin) on any owned in-process windows.
    fn set_display_geometry(&mut self, _display: crate::geometry::DisplayGeometry) {}

    /// Fallback query for the host KDE/GNOME compositor window's content-area
    /// origin in macOS Quartz top-left points: `(origin_x, origin_y,
    /// primary_screen_height, owner_pid)`.
    fn query_host_desktop_origin(&self, _target: &str) -> Option<(f64, f64, f64, Option<i32>)> {
        None
    }

    /// Read a native macOS application's `AXMenuBar` tree via `WaycomposeHardwareHelper.app`.
    fn get_menubar(&self, _host_pid: i32) -> io::Result<Vec<MenuNode>> {
        Ok(Vec::new())
    }

    /// Trigger `AXPress` on a macOS menu item identified by its `AXMenuBar` child-index `path`.
    fn press_menu_item(&mut self, _host_pid: i32, _path: &[u32]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// List running regular/tracked macOS apps and their live Darwin memory/CPU stats.
    fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
        Ok(Vec::new())
    }

    /// Ask a running macOS application to terminate (`!force`) or force-terminate (`force`).
    fn quit_app(&mut self, _pid: i32, _force: bool) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Reopen / launch a window for a macOS bundle ID via `/usr/bin/open -b <bundle_id>`.
    fn reopen_app(&mut self, _bundle_id: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Bring a running macOS application (and any open modal sheet such as a
    /// Save/Cancel unsaved-changes dialog) to the foreground.
    fn activate_app(&mut self, _pid: i32) -> io::Result<()> {
        Ok(())
    }

    /// Return sorted host PIDs whose `envp` carries `WC_SESSION_ID=<session_id>`,
    /// excluding PIDs `<= 1` and the current process.
    fn find_session_pids(&self, session_id: &str) -> Vec<i32> {
        find_pids_with_env_var(WC_SESSION_ID_ENV, session_id)
    }

    /// Return `true` if `pid` is currently alive on the host.
    fn is_pid_alive(&self, pid: i32) -> bool {
        if pid <= 1 {
            return false;
        }
        #[cfg(unix)]
        {
            // SAFETY: `kill(pid, 0)` only checks process existence without delivering a signal.
            let rc = unsafe { libc::kill(pid, 0) };
            rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            false
        }
    }

    /// Send a POSIX signal (`SIGTERM` / `SIGKILL`) to a host PID (never `<= 1`
    /// or `std::process::id()`).
    fn signal_pid(&mut self, pid: i32, sig: i32) -> io::Result<()> {
        let self_pid = std::process::id() as i32;
        if pid <= 1 || pid == self_pid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to signal protected pid {pid}"),
            ));
        }
        #[cfg(unix)]
        {
            // SAFETY: `pid` is validated (> 1 and != self_pid) before calling libc::kill.
            let rc = unsafe { libc::kill(pid, sig) };
            if rc == 0 {
                Ok(())
            } else {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ESRCH) {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
        #[cfg(not(unix))]
        {
            let _ = sig;
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    /// Query live macOS TCC permissions status from `WaycomposeHardwareHelper.app`.
    fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
        let ax = self.accessibility_status();
        Ok(TccPermissionsStatus {
            accessibility: if ax.trusted {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            },
            screen_recording: TccPermissionState::Unknown,
            location: TccPermissionState::Unknown,
            bluetooth: TccPermissionState::Unknown,
            camera: TccPermissionState::NotDetermined,
            helper_app_path: String::new(),
        })
    }

    /// Trigger the macOS TCC prompt (when applicable) and open the matching System Settings pane.
    fn open_permission_settings(&self, _permission: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Ensure the hidden Retina `CGVirtualDisplay` stage exists and return its
    /// WindowServer bounds, or `None` when unavailable or disabled.
    fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
        None
    }

    /// Release the hidden Retina `CGVirtualDisplay` stage when no longer needed.
    fn release_virtual_stage(&self) {}

    /// Update or show the macOS Liquid Glass live compositor backdrop window
    /// behind a staged macOS window on `"Waycompose Stage"`.
    fn update_glass_backdrop(&mut self, _params: &GlassBackdropParams) -> io::Result<()> {
        Ok(())
    }

    /// Hide and destroy the macOS Liquid Glass backdrop window behind
    /// `cg_window_id` (`0` clears all active backdrops).
    fn clear_glass_backdrop(&mut self, _cg_window_id: u32) {}

    /// On-demand snapshot of the host Linux compositor window behind a staged
    /// macOS window at `quartz_rect` (rate-limited to stage/move/resize events,
    /// NEVER polled at idle). When `sample_ring_only` is true, samples the border
    /// around `quartz_rect` to avoid self-capturing the already-mapped proxy window.
    fn capture_host_backdrop_region(
        &self,
        _target: &str,
        _quartz_rect: MacRect,
        _sample_ring_only: bool,
    ) -> Option<HostBackdropPixels> {
        None
    }

    /// Return the PID of macOS's currently frontmost application.
    fn frontmost_app_pid(&self) -> Option<i32> {
        None
    }

    /// Activate Waycompose's host compositor face (`kwin`, `gnome`, `cosmic`, or `waycompose`)
    /// so focus returns cleanly to Linux windows.
    fn activate_compositor_face(&self, _target: &str) -> bool {
        false
    }

    /// Update the active focus-synced hosted macOS PID for optional WM-chord
    /// handback in `WaycomposeHardwareHelper.app` (`0` disables monitoring).
    fn set_focus_sync_hosted_pid(&self, _pid: i32, _target: &str) {}

    /// Visible Quartz top-left origin on the primary display used to restore
    /// staged windows cleanly on teardown so no window is ever stranded offscreen.
    fn primary_display_visible_origin(&self) -> (f64, f64) {
        (100.0, 100.0)
    }

    /// Mirror the hidden macOS cursor to `(x, y)` on the virtual stage ONLY
    /// when Full Shell Mode (`sole_wm_mode == true`) is active. Strictly a
    /// no-op when `sole_wm_mode == false` or under `cfg!(test)`.
    fn warp_cursor_if_sole_wm(&self, _sole_wm_mode: bool, _x: f64, _y: f64) {}

    /// Mirror the macOS cursor to strictly clamped virtual-stage coordinates
    /// `(x, y)` when a hosted window is staged on the virtual display and
    /// actively focused (or in Full Shell Mode). Strictly a no-op when
    /// `allowed == false` or under `cfg!(test)`.
    fn warp_cursor_if_staged(&self, allowed: bool, x: f64, y: f64) {
        self.warp_cursor_if_sole_wm(allowed, x, y);
    }

    /// Request a graceful self-restart of `WaycomposeHardwareHelper.app`.
    fn restart_helper(&mut self) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    /// Attempt to re-establish a disconnected sidecar event stream. Returns
    /// `true` on the transition from disconnected to connected.
    fn poll_sidecar_reconnect(&mut self) -> bool {
        false
    }

    /// True when the backend is currently connected (or does not depend on a
    /// sidecar socket).
    fn is_sidecar_connected(&self) -> bool {
        true
    }

    /// Minimum handoff delay after `restart_helper()` before probing for the
    /// newly spawned helper instance.
    fn helper_restart_wait_delay(&self) -> Duration {
        Duration::ZERO
    }
}

// ------------------------------------------------------------ Mock backend ---

#[derive(Debug, Clone, PartialEq)]
pub enum MockMacCommand {
    SetGeometry {
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    },
    SetMinimized {
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    },
    RaiseAndFocus {
        cg_window_id: u32,
        host_pid: i32,
    },
    CloseWindow {
        cg_window_id: u32,
        host_pid: i32,
    },
    PressMenuItem {
        host_pid: i32,
        path: Vec<u32>,
    },
    QuitApp {
        pid: i32,
        force: bool,
    },
    ReopenApp {
        bundle_id: String,
    },
    ActivateApp {
        pid: i32,
    },
    SignalPid {
        pid: i32,
        sig: i32,
    },
}

/// Mock hit-test predicate for [`MacWindowBackend::is_draggable_titlebar_point`].
pub type DraggableTitlebarChecker = Arc<dyn Fn(u32, i32, f64, f64) -> bool + Send + Sync>;

/// In-memory mock backend for Linux unit and integration tests.
pub struct MockMacWindowBackend {
    pub windows: HashMap<u32, NativeWindowInfo>,
    pub in_process_ids: HashSet<u32>,
    pub watched_pids: HashSet<i32>,
    pub menus: HashMap<i32, Vec<MenuNode>>,
    pub running_apps: Vec<RunningAppInfo>,
    /// Optional mapping `pid -> WC_SESSION_ID` for deterministic session-logout tests.
    pub session_tagged_pids: HashMap<i32, String>,
    /// Extra non-GUI alive PIDs (e.g. session-tagged helper / child processes).
    pub alive_pids: HashSet<i32>,
    /// App PIDs that decline graceful `quit_app(pid, false)` (e.g. unsaved changes sheet).
    pub stubborn_apps: HashSet<i32>,
    /// PIDs that ignore `SIGTERM` and require `SIGKILL`.
    pub stubborn_sigterm_pids: HashSet<i32>,
    pub commands: Vec<MockMacCommand>,
    pub trusted: bool,
    pub tcc_permissions: Option<TccPermissionsStatus>,
    pub virtual_stage: Option<VirtualStageBounds>,
    pub primary_visible_origin: (f64, f64),
    pub compositor_face_pid: Option<i32>,
    frontmost_pid: Mutex<Option<i32>>,
    virtual_stage_released: AtomicBool,
    activated_faces: Mutex<Vec<String>>,
    focus_sync_pids: Mutex<Vec<(i32, String)>>,
    opened_permission_settings: Mutex<Vec<String>>,
    warped_cursors: Mutex<Vec<(f64, f64)>>,
    events: Option<MacEventChannel>,
    pub restart_helper_calls: usize,
    pub restart_helper_error: Option<String>,
    pub post_restart_permissions: Option<TccPermissionsStatus>,
    pub async_restart: bool,
    pub sidecar_connected: bool,
    pub pending_reconnect_ready: bool,
    /// Optional mock hit-tester for [`MacWindowBackend::is_draggable_titlebar_point`].
    pub draggable_titlebar_checker: Option<DraggableTitlebarChecker>,
    /// Recorded Liquid Glass backdrop updates (for Linux integration tests).
    pub glass_backdrop_updates: Vec<GlassBackdropParams>,
    /// Recorded Liquid Glass backdrop clears (for Linux integration tests).
    pub glass_backdrop_clears: Vec<u32>,
    /// Optional canned host compositor backdrop snapshot returned by
    /// [`MacWindowBackend::capture_host_backdrop_region`].
    pub mock_host_backdrop: Option<HostBackdropPixels>,
    /// Optional countdown of transient `set_geometry` failures to simulate
    /// initial AX race conditions during staging.
    pub fail_set_geometry_remaining: usize,
}

impl Default for MockMacWindowBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockMacWindowBackend {
    pub fn new() -> Self {
        Self {
            windows: HashMap::new(),
            in_process_ids: HashSet::new(),
            watched_pids: HashSet::new(),
            menus: HashMap::new(),
            running_apps: Vec::new(),
            session_tagged_pids: HashMap::new(),
            alive_pids: HashSet::new(),
            stubborn_apps: HashSet::new(),
            stubborn_sigterm_pids: HashSet::new(),
            commands: Vec::new(),
            trusted: true,
            tcc_permissions: None,
            virtual_stage: None,
            primary_visible_origin: (100.0, 100.0),
            compositor_face_pid: None,
            frontmost_pid: Mutex::new(None),
            virtual_stage_released: AtomicBool::new(false),
            activated_faces: Mutex::new(Vec::new()),
            focus_sync_pids: Mutex::new(Vec::new()),
            opened_permission_settings: Mutex::new(Vec::new()),
            warped_cursors: Mutex::new(Vec::new()),
            events: MacEventChannel::new().ok(),
            restart_helper_calls: 0,
            restart_helper_error: None,
            post_restart_permissions: None,
            async_restart: false,
            sidecar_connected: true,
            pending_reconnect_ready: false,
            draggable_titlebar_checker: None,
            glass_backdrop_updates: Vec::new(),
            glass_backdrop_clears: Vec::new(),
            mock_host_backdrop: None,
            fail_set_geometry_remaining: 0,
        }
    }

    pub fn set_frontmost_pid(&self, pid: Option<i32>) {
        if let Ok(mut g) = self.frontmost_pid.lock() {
            *g = pid;
        }
    }

    pub fn is_virtual_stage_released(&self) -> bool {
        self.virtual_stage_released.load(Ordering::Acquire)
    }

    pub fn activated_faces(&self) -> Vec<String> {
        self.activated_faces
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn focus_sync_pids(&self) -> Vec<(i32, String)> {
        self.focus_sync_pids
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn opened_permission_settings(&self) -> Vec<String> {
        self.opened_permission_settings
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn warped_cursors(&self) -> Vec<(f64, f64)> {
        self.warped_cursors
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn insert_window(&mut self, info: NativeWindowInfo) {
        self.windows.insert(info.cg_window_id, info);
    }

    pub fn mark_in_process(&mut self, cg_window_id: u32) {
        self.in_process_ids.insert(cg_window_id);
    }

    pub fn window(&self, cg_window_id: u32) -> Option<&NativeWindowInfo> {
        self.windows.get(&cg_window_id)
    }

    /// Obtain a thread-safe sender to inject synthetic `AXObserver` / `NSWorkspace`
    /// events into the mock backend (waking `event_fd()` immediately).
    pub fn event_sender(&self) -> Option<MacEventSender> {
        self.events.as_ref().map(MacEventChannel::sender)
    }

    pub fn push_event(&self, event: MacOsEvent) {
        if let Some(ch) = &self.events {
            ch.sender().push(event);
        }
    }
}

impl MacWindowBackend for MockMacWindowBackend {
    fn open_webkit(
        &mut self,
        url: &str,
        display: crate::geometry::DisplayGeometry,
        rect: crate::geometry::Rect,
    ) -> io::Result<u32> {
        let id = self
            .windows
            .keys()
            .max()
            .copied()
            .unwrap_or(0)
            .saturating_add(1);
        self.insert_window(NativeWindowInfo {
            cg_window_id: id,
            host_pid: std::process::id() as i32,
            bundle_id: WEBKIT_ID.into(),
            title: url.into(),
            quartz_rect: display.kwin_to_quartz(rect),
            crop_top: 0.0,
            on_screen: true,
            active: true,
            minimized: false,
            ..NativeWindowInfo::default()
        });
        self.mark_in_process(id);
        Ok(id)
    }

    fn accessibility_status(&self) -> AccessibilityStatus {
        AccessibilityStatus {
            trusted: self.trusted,
            detail: if self.trusted {
                "mock accessibility trusted".into()
            } else {
                "mock accessibility denied".into()
            },
        }
    }

    fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let mut out: Vec<NativeWindowInfo> = self
            .windows
            .values()
            .filter(|w| {
                let pid_ok = filter_pids.is_empty() || filter_pids.contains(&w.host_pid);
                let bundle_ok =
                    filter_bundles.is_empty()
                        || filter_bundles
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&w.bundle_id));
                if filter_pids.is_empty() && filter_bundles.is_empty() {
                    true
                } else if !filter_pids.is_empty() && !filter_bundles.is_empty() {
                    pid_ok || bundle_ok
                } else {
                    pid_ok && bundle_ok
                }
            })
            .cloned()
            .collect();
        out.sort_by_key(|w| w.cg_window_id);
        Ok(out)
    }

    fn set_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()> {
        if self.fail_set_geometry_remaining > 0 {
            self.fail_set_geometry_remaining -= 1;
            return Err(io::Error::other("simulated transient AX set_geometry failure"));
        }
        self.commands.push(MockMacCommand::SetGeometry {
            cg_window_id,
            host_pid,
            quartz_rect,
        });
        if let Some(w) = self.windows.get_mut(&cg_window_id) {
            w.quartz_rect = quartz_rect;
        }
        Ok(())
    }

    fn set_minimized(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()> {
        self.commands.push(MockMacCommand::SetMinimized {
            cg_window_id,
            host_pid,
            minimized,
        });
        if let Some(w) = self.windows.get_mut(&cg_window_id) {
            w.minimized = minimized;
            w.on_screen = !minimized;
        }
        Ok(())
    }

    fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        self.commands.push(MockMacCommand::RaiseAndFocus {
            cg_window_id,
            host_pid,
        });
        for (id, w) in &mut self.windows {
            w.active = *id == cg_window_id;
        }
        Ok(())
    }

    fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        self.commands.push(MockMacCommand::CloseWindow {
            cg_window_id,
            host_pid,
        });
        self.windows.remove(&cg_window_id);
        Ok(())
    }

    fn window_crop_top(&self, cg_window_id: u32, _host_pid: i32) -> f64 {
        self.windows
            .get(&cg_window_id)
            .map_or(0.0, |w| w.crop_top)
    }

    fn window_size_constraints(
        &self,
        cg_window_id: u32,
        _host_pid: i32,
    ) -> Option<WindowSizeConstraints> {
        self.windows
            .get(&cg_window_id)
            .map(NativeWindowInfo::size_constraints)
    }

    fn is_draggable_titlebar_point(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        local_x: f64,
        local_y: f64,
    ) -> bool {
        if !local_x.is_finite()
            || !local_y.is_finite()
            || local_x < 0.0
            || !(0.0..=MACOS_TITLEBAR_BAND_MAX_PT).contains(&local_y)
        {
            return false;
        }
        if let Some(ref checker) = self.draggable_titlebar_checker {
            return checker(cg_window_id, host_pid, local_x, local_y);
        }
        false
    }

    fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        if host_pid > 0 {
            self.watched_pids.insert(host_pid);
        }
        Ok(())
    }

    fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        self.watched_pids.remove(&host_pid);
        Ok(())
    }

    fn event_fd(&self) -> Option<RawFd> {
        self.events.as_ref().map(MacEventChannel::raw_fd)
    }

    fn drain_events(&mut self) -> Vec<MacOsEvent> {
        self.events
            .as_ref()
            .map(MacEventChannel::drain)
            .unwrap_or_default()
    }

    fn is_in_process_window(&self, cg_window_id: u32) -> bool {
        self.in_process_ids.contains(&cg_window_id)
    }

    fn get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
        Ok(self.menus.get(&host_pid).cloned().unwrap_or_default())
    }

    fn press_menu_item(&mut self, host_pid: i32, path: &[u32]) -> io::Result<()> {
        self.commands.push(MockMacCommand::PressMenuItem {
            host_pid,
            path: path.to_vec(),
        });
        Ok(())
    }

    fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
        Ok(self.running_apps.clone())
    }

    fn quit_app(&mut self, pid: i32, force: bool) -> io::Result<()> {
        self.commands.push(MockMacCommand::QuitApp { pid, force });
        if force || !self.stubborn_apps.contains(&pid) {
            self.running_apps.retain(|a| a.pid != pid);
            self.alive_pids.remove(&pid);
            self.session_tagged_pids.remove(&pid);
        }
        Ok(())
    }

    fn reopen_app(&mut self, bundle_id: &str) -> io::Result<()> {
        self.commands.push(MockMacCommand::ReopenApp {
            bundle_id: bundle_id.to_string(),
        });
        Ok(())
    }

    fn activate_app(&mut self, pid: i32) -> io::Result<()> {
        self.commands.push(MockMacCommand::ActivateApp { pid });
        if let Ok(mut g) = self.frontmost_pid.lock() {
            *g = Some(pid);
        }
        Ok(())
    }

    fn find_session_pids(&self, session_id: &str) -> Vec<i32> {
        if session_id.is_empty() {
            return Vec::new();
        }
        let self_pid = std::process::id() as i32;
        let mut out: Vec<i32> = self
            .session_tagged_pids
            .iter()
            .filter(|&(&pid, sid)| {
                pid > 1
                    && pid != self_pid
                    && sid == session_id
                    && (self.alive_pids.contains(&pid)
                        || self.running_apps.iter().any(|a| a.pid == pid))
            })
            .map(|(&pid, _)| pid)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    }

    fn is_pid_alive(&self, pid: i32) -> bool {
        if pid <= 1 {
            return false;
        }
        self.alive_pids.contains(&pid) || self.running_apps.iter().any(|a| a.pid == pid)
    }

    fn signal_pid(&mut self, pid: i32, sig: i32) -> io::Result<()> {
        let self_pid = std::process::id() as i32;
        if pid <= 1 || pid == self_pid {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("refusing to signal protected pid {pid}"),
            ));
        }
        self.commands.push(MockMacCommand::SignalPid { pid, sig });
        if sig == libc::SIGKILL
            || (sig == libc::SIGTERM && !self.stubborn_sigterm_pids.contains(&pid))
        {
            self.alive_pids.remove(&pid);
            self.running_apps.retain(|a| a.pid != pid);
            self.session_tagged_pids.remove(&pid);
        }
        Ok(())
    }

    fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
        if let Some(ref st) = self.tcc_permissions {
            return Ok(st.clone());
        }
        Ok(TccPermissionsStatus {
            accessibility: if self.trusted {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            },
            screen_recording: TccPermissionState::Granted,
            location: TccPermissionState::Granted,
            bluetooth: TccPermissionState::Granted,
            camera: TccPermissionState::Granted,
            helper_app_path: "/Applications/WaycomposeHardwareHelper.app".to_string(),
        })
    }

    fn open_permission_settings(&self, permission: &str) -> io::Result<()> {
        if !is_valid_tcc_permission(permission) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown tcc permission: {permission}"),
            ));
        }
        if let Ok(mut guard) = self.opened_permission_settings.lock() {
            guard.push(permission.to_string());
        }
        Ok(())
    }

    fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
        if self.virtual_stage.is_some() {
            self.virtual_stage_released.store(false, Ordering::Release);
        }
        self.virtual_stage
    }

    fn release_virtual_stage(&self) {
        self.virtual_stage_released.store(true, Ordering::Release);
    }

    fn update_glass_backdrop(&mut self, params: &GlassBackdropParams) -> io::Result<()> {
        self.glass_backdrop_updates.push(params.clone());
        Ok(())
    }

    fn clear_glass_backdrop(&mut self, cg_window_id: u32) {
        self.glass_backdrop_clears.push(cg_window_id);
    }

    fn capture_host_backdrop_region(
        &self,
        _target: &str,
        _quartz_rect: MacRect,
        _sample_ring_only: bool,
    ) -> Option<HostBackdropPixels> {
        self.mock_host_backdrop.clone()
    }

    fn frontmost_app_pid(&self) -> Option<i32> {
        self.frontmost_pid.lock().ok().and_then(|g| *g)
    }

    fn activate_compositor_face(&self, target: &str) -> bool {
        if let Ok(mut guard) = self.activated_faces.lock() {
            guard.push(target.to_string());
        }
        if let Some(face_pid) = self.compositor_face_pid
            && let Ok(mut g) = self.frontmost_pid.lock()
        {
            *g = Some(face_pid);
        }
        true
    }

    fn set_focus_sync_hosted_pid(&self, pid: i32, target: &str) {
        if let Ok(mut guard) = self.focus_sync_pids.lock() {
            guard.push((pid, target.to_string()));
        }
    }

    fn restart_helper(&mut self) -> io::Result<()> {
        if let Some(ref err) = self.restart_helper_error {
            return Err(io::Error::other(err.clone()));
        }
        self.restart_helper_calls += 1;
        if let Some(next_perms) = self.post_restart_permissions.take() {
            self.tcc_permissions = Some(next_perms);
        }
        if self.async_restart {
            self.sidecar_connected = false;
            self.pending_reconnect_ready = false;
        }
        Ok(())
    }

    fn poll_sidecar_reconnect(&mut self) -> bool {
        if !self.sidecar_connected && self.pending_reconnect_ready {
            self.sidecar_connected = true;
            self.pending_reconnect_ready = false;
            return true;
        }
        false
    }

    fn is_sidecar_connected(&self) -> bool {
        self.sidecar_connected
    }

    fn helper_restart_wait_delay(&self) -> Duration {
        if self.async_restart {
            Duration::from_millis(250)
        } else {
            Duration::ZERO
        }
    }

    fn primary_display_visible_origin(&self) -> (f64, f64) {
        self.primary_visible_origin
    }

    fn warp_cursor_if_sole_wm(&self, sole_wm_mode: bool, x: f64, y: f64) {
        if sole_wm_mode
            && x.is_finite()
            && y.is_finite()
            && let Ok(mut guard) = self.warped_cursors.lock()
        {
            guard.push((x, y));
        }
    }
}

// -------------------------------------------------- Sidecar AX client ---

const SIDECAR_AX_RPC_TIMEOUT: Duration = Duration::from_secs(2);

fn ax_json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn ax_json_f64(v: f64, fallback: f64) -> String {
    let clean = if v.is_finite() { v } else { fallback };
    format!("{clean}")
}

fn ax_encode_i32_array(values: &[i32]) -> String {
    let mut out = String::from("[");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{v}");
    }
    out.push(']');
    out
}

fn ax_encode_u32_array(values: &[u32]) -> String {
    let mut out = String::from("[");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        let _ = write!(out, "{v}");
    }
    out.push(']');
    out
}

fn ax_encode_str_array(values: &[String]) -> String {
    let mut out = String::from("[");
    for (idx, v) in values.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str(&ax_json_escape(v));
    }
    out.push(']');
    out
}

fn parse_optional_size_pair(
    obj: &BTreeMap<String, JsonValue>,
    pair_key: &str,
    w_key: &str,
    h_key: &str,
) -> Option<(f64, f64)> {
    if let Some(arr) = obj.get(pair_key).and_then(JsonValue::as_array)
        && arr.len() >= 2
    {
        let w = arr[0].as_f64().unwrap_or(0.0);
        let h = arr[1].as_f64().unwrap_or(0.0);
        return sanitize_ax_size_bound(Some((w, h)));
    }
    if let Some(sub) = obj.get(pair_key).and_then(JsonValue::as_object) {
        let w = sub.get("width").or_else(|| sub.get("w")).and_then(JsonValue::as_f64).unwrap_or(0.0);
        let h = sub.get("height").or_else(|| sub.get("h")).and_then(JsonValue::as_f64).unwrap_or(0.0);
        return sanitize_ax_size_bound(Some((w, h)));
    }
    let w = obj.get(w_key).and_then(JsonValue::as_f64);
    let h = obj.get(h_key).and_then(JsonValue::as_f64);
    if w.is_some() || h.is_some() {
        sanitize_ax_size_bound(Some((w.unwrap_or(0.0), h.unwrap_or(0.0))))
    } else {
        None
    }
}

fn parse_sidecar_window(obj: &BTreeMap<String, JsonValue>) -> Option<NativeWindowInfo> {
    let cg_window_id = obj.get("cg_window_id").and_then(JsonValue::as_u32)?;
    let host_pid = obj.get("host_pid").and_then(JsonValue::as_i32)?;
    let bundle_id = obj
        .get("bundle_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let title = obj
        .get("title")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let x = obj.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let y = obj.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let width = obj.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let height = obj.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let raw_crop_top = obj.get("crop_top").and_then(JsonValue::as_f64).unwrap_or(0.0);
    let crop_top =
        crate::geometry::effective_crop_top(raw_crop_top, crate::geometry::mac_crop_titlebar_enabled());
    let on_screen = obj
        .get("on_screen")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let minimized = obj
        .get("minimized")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let active = obj
        .get("active")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let resizable = obj
        .get("resizable")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let min_size = parse_optional_size_pair(obj, "min_size", "min_width", "min_height");
    let max_size = parse_optional_size_pair(obj, "max_size", "max_width", "max_height");
    Some(NativeWindowInfo {
        cg_window_id,
        host_pid,
        bundle_id,
        title,
        quartz_rect: MacRect::new(x, y, width, height),
        crop_top,
        on_screen,
        minimized,
        active,
        resizable,
        min_size,
        max_size,
    })
}

fn parse_u64_json(obj: &BTreeMap<String, JsonValue>, key: &str) -> u64 {
    obj.get(key)
        .and_then(JsonValue::as_f64)
        .filter(|v| v.is_finite() && *v >= 0.0)
        .map(|v| v.round() as u64)
        .unwrap_or(0)
}

fn parse_sidecar_menu_node(obj: &BTreeMap<String, JsonValue>) -> Option<MenuNode> {
    let id = obj.get("id").and_then(JsonValue::as_u32)?;
    let path = obj
        .get("path")
        .and_then(JsonValue::as_array)
        .map(|arr| arr.iter().filter_map(JsonValue::as_u32).collect())
        .unwrap_or_default();
    let label = obj
        .get("label")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let enabled = obj
        .get("enabled")
        .and_then(JsonValue::as_bool)
        .unwrap_or(true);
    let checked = obj
        .get("checked")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let is_separator = obj
        .get("is_separator")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let shortcut = obj
        .get("shortcut")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let mut children = Vec::new();
    if let Some(arr) = obj.get("children").and_then(JsonValue::as_array) {
        for item in arr {
            if let Some(c_obj) = item.as_object()
                && let Some(child) = parse_sidecar_menu_node(c_obj)
            {
                children.push(child);
            }
        }
    }
    Some(MenuNode {
        id,
        path,
        label,
        enabled,
        checked,
        is_separator,
        shortcut,
        children,
    })
}

fn parse_sidecar_running_app(obj: &BTreeMap<String, JsonValue>) -> Option<RunningAppInfo> {
    let pid = obj.get("pid").and_then(JsonValue::as_i32)?;
    let bundle_id = obj
        .get("bundle_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let name = obj
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let bundle_path = obj
        .get("bundle_path")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let active = obj
        .get("active")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let hidden = obj
        .get("hidden")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let window_count = obj
        .get("window_count")
        .and_then(JsonValue::as_u32)
        .unwrap_or(0);
    Some(RunningAppInfo {
        pid,
        bundle_id,
        name,
        bundle_path,
        active,
        hidden,
        window_count,
        phys_footprint_bytes: parse_u64_json(obj, "phys_footprint_bytes"),
        resident_bytes: parse_u64_json(obj, "resident_bytes"),
        compressed_swap_bytes: parse_u64_json(obj, "compressed_swap_bytes"),
        cpu_time_ns: parse_u64_json(obj, "cpu_time_ns"),
    })
}

fn parse_sidecar_ax_event(obj: &BTreeMap<String, JsonValue>) -> Option<MacOsEvent> {
    if obj.get("event").and_then(JsonValue::as_str) != Some("ax_event") {
        return None;
    }
    let kind = obj.get("kind").and_then(JsonValue::as_str)?;
    match kind {
        "WindowMoved" => Some(MacOsEvent::WindowMoved {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32)?,
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            quartz_rect: MacRect::new(
                obj.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0),
            ),
        }),
        "WindowResized" => Some(MacOsEvent::WindowResized {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32)?,
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            quartz_rect: MacRect::new(
                obj.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("width").and_then(JsonValue::as_f64).unwrap_or(0.0),
                obj.get("height").and_then(JsonValue::as_f64).unwrap_or(0.0),
            ),
            crop_top: crate::geometry::effective_crop_top(
                obj.get("crop_top").and_then(JsonValue::as_f64).unwrap_or(0.0),
                crate::geometry::mac_crop_titlebar_enabled(),
            ),
        }),
        "WindowMiniaturized" => Some(MacOsEvent::WindowMiniaturized {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32)?,
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            minimized: obj
                .get("minimized")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false),
        }),
        "WindowTitleChanged" => Some(MacOsEvent::WindowTitleChanged {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32)?,
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            title: obj
                .get("title")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "FocusedWindowChanged" => Some(MacOsEvent::FocusedWindowChanged {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32),
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
        }),
        "WindowCreated" => Some(MacOsEvent::WindowCreated {
            info: obj
                .get("info")
                .and_then(JsonValue::as_object)
                .and_then(parse_sidecar_window)?,
        }),
        "WindowDestroyed" => Some(MacOsEvent::WindowDestroyed {
            cg_window_id: obj.get("cg_window_id").and_then(JsonValue::as_u32)?,
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
        }),
        "AppLaunched" => Some(MacOsEvent::AppLaunched {
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            bundle_id: obj
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "AppActivated" => Some(MacOsEvent::AppActivated {
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            bundle_id: obj
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        "AppTerminated" => Some(MacOsEvent::AppTerminated {
            host_pid: obj.get("host_pid").and_then(JsonValue::as_i32)?,
            bundle_id: obj
                .get("bundle_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string(),
        }),
        _ => None,
    }
}

fn is_sidecar_transport_error(err: &io::Error) -> bool {
    matches!(
        err.kind(),
        io::ErrorKind::NotFound
            | io::ErrorKind::ConnectionRefused
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::ConnectionAborted
            | io::ErrorKind::NotConnected
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::TimedOut
    )
}

/// Peer-UID-verified Unix socket client talking JSON-lines Accessibility RPCs
/// and 0%-idle-CPU `ax_subscribe` event streaming to the single
/// `WaycomposeHardwareHelper.app` TCC sidecar (`hw-sidecar.sock`).
pub struct SidecarAxClient {
    candidates: Vec<PathBuf>,
    sender: MacEventSender,
    sub_stream: Option<UnixStream>,
    sub_alive: Arc<AtomicBool>,
    sub_thread: Option<thread::JoinHandle<()>>,
    watched_pids: HashSet<i32>,
}

impl SidecarAxClient {
    pub fn with_sender(candidates: Vec<PathBuf>, sender: MacEventSender) -> Self {
        Self {
            candidates,
            sender,
            sub_stream: None,
            sub_alive: Arc::new(AtomicBool::new(false)),
            sub_thread: None,
            watched_pids: HashSet::new(),
        }
    }

    pub fn resolve_socket(&self) -> Option<&Path> {
        self.candidates
            .iter()
            .find(|p| p.exists())
            .map(PathBuf::as_path)
    }

    pub fn has_live_socket(&self) -> bool {
        self.resolve_socket().is_some()
    }

    fn connect_verified(&self, timeout: Option<Duration>) -> io::Result<UnixStream> {
        let mut last_err: Option<io::Error> = None;
        for path in &self.candidates {
            if !path.exists() {
                continue;
            }
            match UnixStream::connect(path) {
                Ok(stream) => {
                    if wc_unix_ipc::verify_same_uid(stream.as_fd()).is_err() {
                        last_err = Some(io::Error::new(
                            io::ErrorKind::PermissionDenied,
                            "sidecar peer UID mismatch",
                        ));
                        continue;
                    }
                    stream.set_read_timeout(timeout)?;
                    stream.set_write_timeout(timeout)?;
                    return Ok(stream);
                }
                Err(err) => {
                    last_err = Some(err);
                }
            }
        }
        Err(last_err
            .unwrap_or_else(|| io::Error::new(io::ErrorKind::NotFound, "hw-sidecar.sock not found")))
    }

    fn rpc_line(&self, req_line: &str) -> io::Result<BTreeMap<String, JsonValue>> {
        let mut stream = self.connect_verified(Some(SIDECAR_AX_RPC_TIMEOUT))?;
        stream.write_all(req_line.as_bytes())?;
        if !req_line.ends_with('\n') {
            stream.write_all(b"\n")?;
        }
        stream.flush()?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader.read_line(&mut line)?;
        if n == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "sidecar closed connection",
            ));
        }
        let val = parse_json(line.trim())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let obj = match val {
            JsonValue::Object(map) => map,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid sidecar reply object",
                ));
            }
        };
        if obj.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            let msg = obj
                .get("error")
                .and_then(JsonValue::as_str)
                .unwrap_or("sidecar AX request failed");
            return Err(io::Error::other(msg.to_string()));
        }
        Ok(obj)
    }

    pub fn ensure_subscribed(&mut self) -> bool {
        if self.sub_alive.load(Ordering::Acquire) {
            return true;
        }
        self.stop_subscription();

        let Ok(mut stream) = self.connect_verified(Some(SIDECAR_AX_RPC_TIMEOUT)) else {
            return false;
        };
        if stream.write_all(b"{\"op\":\"ax_subscribe\"}\n").is_err() || stream.flush().is_err() {
            return false;
        }
        let Ok(read_stream) = stream.try_clone() else {
            return false;
        };
        let mut reader = BufReader::new(read_stream);
        let mut ack_line = String::new();
        if reader.read_line(&mut ack_line).unwrap_or(0) == 0 {
            return false;
        }
        let Ok(JsonValue::Object(ack)) = parse_json(ack_line.trim()) else {
            return false;
        };
        if ack.get("ok").and_then(JsonValue::as_bool) != Some(true) {
            return false;
        }
        if reader.get_ref().set_read_timeout(None).is_err() {
            return false;
        }
        let _ = stream.set_write_timeout(Some(SIDECAR_AX_RPC_TIMEOUT));

        let alive = Arc::new(AtomicBool::new(true));
        let alive_rx = Arc::clone(&alive);
        let sender = self.sender.clone();
        let Ok(handle) = thread::Builder::new()
            .name("wc-bridge-sidecar-ax-rx".to_string())
            .spawn(move || {
                let mut line = String::new();
                loop {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {
                            if let Ok(JsonValue::Object(obj)) = parse_json(line.trim())
                                && let Some(ev) = parse_sidecar_ax_event(&obj)
                            {
                                sender.push(ev);
                            }
                        }
                    }
                }
                if alive_rx.swap(false, Ordering::AcqRel) {
                    sender.push(MacOsEvent::SidecarDisconnected);
                }
            })
        else {
            return false;
        };

        self.sub_stream = Some(stream);
        self.sub_alive = alive;
        self.sub_thread = Some(handle);

        let pids: Vec<i32> = self.watched_pids.iter().copied().collect();
        for pid in pids {
            let _ = self.rpc_line(&format!("{{\"op\":\"ax_watch_pid\",\"host_pid\":{pid}}}\n"));
        }
        true
    }

    fn stop_subscription(&mut self) {
        self.sub_alive.store(false, Ordering::Release);
        if let Some(mut stream) = self.sub_stream.take() {
            let _ = stream.write_all(b"{\"op\":\"ax_unsubscribe\"}\n");
            let _ = stream.shutdown(Shutdown::Both);
        }
        if let Some(handle) = self.sub_thread.take() {
            let _ = handle.join();
        }
    }

    pub fn ax_status(&self) -> io::Result<AccessibilityStatus> {
        let obj = self.rpc_line("{\"op\":\"ax_status\"}\n")?;
        let trusted = obj
            .get("trusted")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let detail = obj
            .get("detail")
            .and_then(JsonValue::as_str)
            .unwrap_or("")
            .to_string();
        Ok(AccessibilityStatus { trusted, detail })
    }

    pub fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let req = format!(
            "{{\"op\":\"ax_list_windows\",\"filter_pids\":{},\"filter_bundles\":{}}}\n",
            ax_encode_i32_array(filter_pids),
            ax_encode_str_array(filter_bundles),
        );
        let obj = self.rpc_line(&req)?;
        let mut out = Vec::new();
        if let Some(arr) = obj.get("windows").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(w_obj) = item.as_object()
                    && let Some(w) = parse_sidecar_window(w_obj)
                {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    pub fn query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        let req = format!(
            "{{\"op\":\"ax_query_tracked_windows\",\"tracked_ids\":{},\"filter_pids\":{},\"filter_bundles\":{}}}\n",
            ax_encode_u32_array(tracked_ids),
            ax_encode_i32_array(filter_pids),
            ax_encode_str_array(filter_bundles),
        );
        let obj = self.rpc_line(&req)?;
        let mut out = Vec::new();
        if let Some(arr) = obj.get("windows").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(w_obj) = item.as_object()
                    && let Some(w) = parse_sidecar_window(w_obj)
                {
                    out.push(w);
                }
            }
        }
        Ok(out)
    }

    pub fn set_geometry(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_set_geometry\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"x\":{},\"y\":{},\"width\":{},\"height\":{}}}\n",
            ax_json_f64(quartz_rect.x, 0.0),
            ax_json_f64(quartz_rect.y, 0.0),
            ax_json_f64(quartz_rect.width, 1.0),
            ax_json_f64(quartz_rect.height, 1.0),
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn set_minimized(
        &self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_set_minimized\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid},\"minimized\":{minimized}}}\n"
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn raise_and_focus(&self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_raise_and_focus\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn close_window(&self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_close_window\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn raw_window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> io::Result<f64> {
        let req = format!(
            "{{\"op\":\"ax_window_crop_top\",\"cg_window_id\":{cg_window_id},\"host_pid\":{host_pid}}}\n"
        );
        let obj = self.rpc_line(&req)?;
        Ok(obj
            .get("crop_top")
            .and_then(JsonValue::as_f64)
            .filter(|v| v.is_finite() && *v >= 0.0)
            .unwrap_or(0.0))
    }

    pub fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> io::Result<f64> {
        if !crate::geometry::mac_crop_titlebar_enabled() {
            return Ok(0.0);
        }
        self.raw_window_crop_top(cg_window_id, host_pid)
    }

    pub fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        if host_pid > 0 {
            self.watched_pids.insert(host_pid);
        }
        let _ = self.ensure_subscribed();
        let req = format!("{{\"op\":\"ax_watch_pid\",\"host_pid\":{host_pid}}}\n");
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        self.watched_pids.remove(&host_pid);
        let req = format!("{{\"op\":\"ax_unwatch_pid\",\"host_pid\":{host_pid}}}\n");
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
        let req = format!("{{\"op\":\"ax_get_menubar\",\"host_pid\":{host_pid}}}\n");
        let obj = self.rpc_line(&req)?;
        let mut out = Vec::new();
        if let Some(arr) = obj.get("items").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(m_obj) = item.as_object()
                    && let Some(node) = parse_sidecar_menu_node(m_obj)
                {
                    out.push(node);
                }
            }
        }
        Ok(out)
    }

    pub fn press_menu_item(&self, host_pid: i32, path: &[u32]) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"ax_press_menu_item\",\"host_pid\":{host_pid},\"path\":{}}}\n",
            ax_encode_u32_array(path),
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
        let obj = self.rpc_line("{\"op\":\"ax_list_running_apps\"}\n")?;
        let mut out = Vec::new();
        if let Some(arr) = obj.get("apps").and_then(JsonValue::as_array) {
            for item in arr {
                if let Some(a_obj) = item.as_object()
                    && let Some(app) = parse_sidecar_running_app(a_obj)
                {
                    out.push(app);
                }
            }
        }
        Ok(out)
    }

    pub fn quit_app(&self, pid: i32, force: bool) -> io::Result<()> {
        let req = format!("{{\"op\":\"ax_quit_app\",\"pid\":{pid},\"force\":{force}}}\n");
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn reopen_app(&self, bundle_id: &str) -> io::Result<()> {
        let req = if let Some(sid) = current_wc_session_id() {
            format!(
                "{{\"op\":\"ax_reopen_app\",\"bundle_id\":{},\"session_id\":{}}}\n",
                ax_json_escape(bundle_id),
                ax_json_escape(&sid),
            )
        } else {
            format!(
                "{{\"op\":\"ax_reopen_app\",\"bundle_id\":{}}}\n",
                ax_json_escape(bundle_id),
            )
        };
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
        let obj = self.rpc_line("{\"op\":\"tcc_permissions_status\"}\n")?;
        Ok(TccPermissionsStatus::from_json_obj(&obj))
    }

    pub fn open_permission_settings(&self, permission: &str) -> io::Result<()> {
        if !is_valid_tcc_permission(permission) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("unknown tcc permission: {permission}"),
            ));
        }
        let req = format!(
            "{{\"op\":\"tcc_open_settings\",\"permission\":{}}}\n",
            ax_json_escape(permission),
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn virtual_display_ensure(&self) -> io::Result<Option<VirtualStageBounds>> {
        let obj = self.rpc_line("{\"op\":\"virtual_display_ensure\"}\n")?;
        if obj.get("available").and_then(JsonValue::as_bool) != Some(true) {
            return Ok(None);
        }
        let Some(display_id) = obj.get("display_id").and_then(JsonValue::as_u32) else {
            return Ok(None);
        };
        if display_id == 0 {
            return Ok(None);
        }
        let x = obj.get("x").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let y = obj.get("y").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let w = obj.get("w").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let h = obj.get("h").and_then(JsonValue::as_f64).unwrap_or(0.0);
        let scale = obj.get("scale").and_then(JsonValue::as_f64).unwrap_or(2.0);
        if !x.is_finite()
            || !y.is_finite()
            || !w.is_finite()
            || !h.is_finite()
            || !scale.is_finite()
            || w <= 0.0
            || h <= 0.0
            || scale <= 0.0
        {
            return Ok(None);
        }
        Ok(Some(VirtualStageBounds {
            display_id,
            x,
            y,
            w,
            h,
            scale,
        }))
    }

    pub fn virtual_display_release(&self) -> io::Result<()> {
        let _ = self.rpc_line("{\"op\":\"virtual_display_release\"}\n")?;
        Ok(())
    }

    pub fn update_glass_backdrop(&self, params: &GlassBackdropParams) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"update_glass_backdrop\",\"window_id\":{},\"x\":{},\"y\":{},\"width\":{},\"height\":{},\"shm_path\":{},\"iosurface_id\":{},\"pw\":{},\"ph\":{},\"stride\":{},\"visible\":{}}}\n",
            params.cg_window_id,
            ax_json_f64(params.quartz_rect.x, 0.0),
            ax_json_f64(params.quartz_rect.y, 0.0),
            ax_json_f64(params.quartz_rect.width, 1.0),
            ax_json_f64(params.quartz_rect.height, 1.0),
            ax_json_escape(&params.shm_path),
            params.iosurface_id,
            params.pw,
            params.ph,
            params.stride,
            params.visible,
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn clear_glass_backdrop(&self, cg_window_id: u32) -> io::Result<()> {
        let req = format!("{{\"op\":\"clear_glass_backdrop\",\"window_id\":{cg_window_id}}}\n");
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn frontmost_app_pid(&self) -> io::Result<Option<i32>> {
        let obj = self.rpc_line("{\"op\":\"frontmost_app\"}\n")?;
        Ok(obj
            .get("pid")
            .and_then(JsonValue::as_i32)
            .filter(|&p| p > 0))
    }

    pub fn activate_face_for_target(&self, target: &str) -> io::Result<bool> {
        let req = format!(
            "{{\"op\":\"activate_face_for_target\",\"target\":{}}}\n",
            ax_json_escape(target),
        );
        let obj = self.rpc_line(&req)?;
        Ok(obj
            .get("activated")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false))
    }

    pub fn activate_app(&self, pid: i32) -> io::Result<bool> {
        if pid <= 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
        }
        let req = format!("{{\"op\":\"activate_app\",\"pid\":{pid}}}\n");
        let obj = self.rpc_line(&req)?;
        Ok(obj
            .get("activated")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false))
    }

    pub fn set_focus_sync_hosted_pid(&self, pid: i32, target: &str) -> io::Result<()> {
        let req = format!(
            "{{\"op\":\"set_focus_sync_hosted_pid\",\"pid\":{pid},\"target\":{}}}\n",
            ax_json_escape(target),
        );
        let _ = self.rpc_line(&req)?;
        Ok(())
    }

    pub fn restart_helper(&mut self) -> io::Result<()> {
        let obj = self.rpc_line("{\"cmd\":\"restart_helper\"}\n")?;
        if obj.get("restarting").and_then(JsonValue::as_bool) != Some(true) {
            return Err(io::Error::other("sidecar did not confirm helper restart"));
        }
        self.stop_subscription();
        Ok(())
    }

    pub fn is_connected(&self) -> bool {
        self.sub_alive.load(Ordering::Acquire)
    }

    /// Re-establish `ax_subscribe` after a sidecar disconnect/restart.
    /// Returns `true` only on a fresh transition into the connected state.
    pub fn poll_reconnect(&mut self) -> bool {
        if self.sub_alive.load(Ordering::Acquire) {
            return false;
        }
        self.ensure_subscribed()
    }
}

impl Drop for SidecarAxClient {
    fn drop(&mut self) {
        self.stop_subscription();
    }
}

/// Cross-platform [`MacWindowBackend`] wrapper delegating Accessibility RPCs
/// and streaming `ax_subscribe` events to `WaycomposeHardwareHelper.app` when
/// reachable, falling back cleanly to `fallback` when the sidecar socket is
/// absent or unreachable.
pub struct SidecarMacWindowBackend<F: MacWindowBackend> {
    fallback: F,
    events: MacEventChannel,
    sidecar: SidecarAxClient,
}

impl<F: MacWindowBackend> SidecarMacWindowBackend<F> {
    pub fn new(fallback: F, candidates: Vec<PathBuf>) -> io::Result<Self> {
        let events = MacEventChannel::new()?;
        let mut sidecar = SidecarAxClient::with_sender(candidates, events.sender());
        let _ = sidecar.ensure_subscribed();
        Ok(Self {
            fallback,
            events,
            sidecar,
        })
    }

    pub fn fallback(&self) -> &F {
        &self.fallback
    }

    pub fn fallback_mut(&mut self) -> &mut F {
        &mut self.fallback
    }

    pub fn is_sidecar_subscribed(&self) -> bool {
        self.sidecar.sub_alive.load(Ordering::Acquire)
    }
}

impl<F: MacWindowBackend> MacWindowBackend for SidecarMacWindowBackend<F> {
    fn watch_bundle(&mut self, bundle: &str) {
        if let Ok(apps) = self.sidecar.list_running_apps() {
            for app in apps {
                if app.pid > 0 && app.bundle_id.eq_ignore_ascii_case(bundle) {
                    let _ = self.sidecar.watch_pid(app.pid);
                }
            }
        }
        self.fallback.watch_bundle(bundle);
    }

    fn open_webkit(
        &mut self,
        url: &str,
        display: crate::geometry::DisplayGeometry,
        rect: crate::geometry::Rect,
    ) -> io::Result<u32> {
        self.fallback.open_webkit(url, display, rect)
    }

    fn accessibility_status(&self) -> AccessibilityStatus {
        match self.sidecar.ax_status() {
            Ok(st) => st,
            Err(_) => self.fallback.accessibility_status(),
        }
    }

    fn list_windows(
        &self,
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        match self.sidecar.list_windows(filter_pids, filter_bundles) {
            Ok(wins) => Ok(wins),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.list_windows(filter_pids, filter_bundles)
            }
            Err(_) => self.fallback.list_windows(filter_pids, filter_bundles),
        }
    }

    fn query_tracked_windows(
        &self,
        tracked_ids: &[u32],
        filter_pids: &[i32],
        filter_bundles: &[String],
    ) -> io::Result<Vec<NativeWindowInfo>> {
        match self
            .sidecar
            .query_tracked_windows(tracked_ids, filter_pids, filter_bundles)
        {
            Ok(wins) => Ok(wins),
            Err(_) => self
                .fallback
                .query_tracked_windows(tracked_ids, filter_pids, filter_bundles),
        }
    }

    fn set_geometry(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        quartz_rect: MacRect,
    ) -> io::Result<()> {
        match self
            .sidecar
            .set_geometry(cg_window_id, host_pid, quartz_rect)
        {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.set_geometry(cg_window_id, host_pid, quartz_rect)
            }
            Err(e) => Err(e),
        }
    }

    fn set_minimized(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        minimized: bool,
    ) -> io::Result<()> {
        match self
            .sidecar
            .set_minimized(cg_window_id, host_pid, minimized)
        {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.set_minimized(cg_window_id, host_pid, minimized)
            }
            Err(e) => Err(e),
        }
    }

    fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        match self.sidecar.raise_and_focus(cg_window_id, host_pid) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.raise_and_focus(cg_window_id, host_pid)
            }
            Err(e) => Err(e),
        }
    }

    fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        match self.sidecar.close_window(cg_window_id, host_pid) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.close_window(cg_window_id, host_pid)
            }
            Err(e) => Err(e),
        }
    }

    fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> f64 {
        if !crate::geometry::mac_crop_titlebar_enabled() {
            return 0.0;
        }
        match self.sidecar.window_crop_top(cg_window_id, host_pid) {
            Ok(crop) => crop,
            Err(_) => self.fallback.window_crop_top(cg_window_id, host_pid),
        }
    }

    fn window_size_constraints(
        &self,
        cg_window_id: u32,
        host_pid: i32,
    ) -> Option<WindowSizeConstraints> {
        self.fallback.window_size_constraints(cg_window_id, host_pid)
    }

    fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        match self.sidecar.watch_pid(host_pid) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.watch_pid(host_pid),
            Err(e) => Err(e),
        }
    }

    fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
        match self.sidecar.unwatch_pid(host_pid) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.unwatch_pid(host_pid),
            Err(e) => Err(e),
        }
    }

    fn event_fd(&self) -> Option<RawFd> {
        if self.sidecar.sub_alive.load(Ordering::Acquire) || self.sidecar.has_live_socket() {
            Some(self.events.raw_fd())
        } else {
            self.fallback.event_fd().or(Some(self.events.raw_fd()))
        }
    }

    fn drain_events(&mut self) -> Vec<MacOsEvent> {
        let mut out = self.events.drain();
        out.extend(self.fallback.drain_events());
        out
    }

    fn get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
        match self.sidecar.get_menubar(host_pid) {
            Ok(items) => Ok(items),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.get_menubar(host_pid),
            Err(e) => Err(e),
        }
    }

    fn press_menu_item(&mut self, host_pid: i32, path: &[u32]) -> io::Result<()> {
        match self.sidecar.press_menu_item(host_pid, path) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.press_menu_item(host_pid, path)
            }
            Err(e) => Err(e),
        }
    }

    fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
        match self.sidecar.list_running_apps() {
            Ok(apps) => Ok(apps),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.list_running_apps(),
            Err(e) => Err(e),
        }
    }

    fn quit_app(&mut self, pid: i32, force: bool) -> io::Result<()> {
        match self.sidecar.quit_app(pid, force) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.quit_app(pid, force),
            Err(e) => Err(e),
        }
    }

    fn reopen_app(&mut self, bundle_id: &str) -> io::Result<()> {
        match self.sidecar.reopen_app(bundle_id) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.reopen_app(bundle_id),
            Err(e) => Err(e),
        }
    }

    fn activate_app(&mut self, pid: i32) -> io::Result<()> {
        match self.sidecar.activate_app(pid) {
            Ok(true) => Ok(()),
            Ok(false) => self.fallback.activate_app(pid),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.activate_app(pid),
            Err(e) => Err(e),
        }
    }

    fn find_session_pids(&self, session_id: &str) -> Vec<i32> {
        self.fallback.find_session_pids(session_id)
    }

    fn is_pid_alive(&self, pid: i32) -> bool {
        self.fallback.is_pid_alive(pid)
    }

    fn signal_pid(&mut self, pid: i32, sig: i32) -> io::Result<()> {
        self.fallback.signal_pid(pid, sig)
    }

    fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
        match self.sidecar.tcc_permissions_status() {
            Ok(st) => Ok(st),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.tcc_permissions_status(),
            Err(e) => Err(e),
        }
    }

    fn open_permission_settings(&self, permission: &str) -> io::Result<()> {
        match self.sidecar.open_permission_settings(permission) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.open_permission_settings(permission)
            }
            Err(e) => Err(e),
        }
    }

    fn is_in_process_window(&self, cg_window_id: u32) -> bool {
        self.fallback.is_in_process_window(cg_window_id)
    }

    fn set_display_geometry(&mut self, display: crate::geometry::DisplayGeometry) {
        self.fallback.set_display_geometry(display);
    }

    fn query_host_desktop_origin(&self, target: &str) -> Option<(f64, f64, f64, Option<i32>)> {
        self.fallback.query_host_desktop_origin(target)
    }

    fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
        match self.sidecar.virtual_display_ensure() {
            Ok(Some(stage)) => Some(stage),
            Ok(None) => None,
            Err(_) => self.fallback.ensure_virtual_stage(),
        }
    }

    fn release_virtual_stage(&self) {
        let _ = self.sidecar.virtual_display_release();
        self.fallback.release_virtual_stage();
    }

    fn update_glass_backdrop(&mut self, params: &GlassBackdropParams) -> io::Result<()> {
        match self.sidecar.update_glass_backdrop(params) {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => {
                self.fallback.update_glass_backdrop(params)
            }
            Err(_) => self.fallback.update_glass_backdrop(params),
        }
    }

    fn clear_glass_backdrop(&mut self, cg_window_id: u32) {
        let _ = self.sidecar.clear_glass_backdrop(cg_window_id);
        self.fallback.clear_glass_backdrop(cg_window_id);
    }

    fn capture_host_backdrop_region(
        &self,
        target: &str,
        quartz_rect: MacRect,
        sample_ring_only: bool,
    ) -> Option<HostBackdropPixels> {
        self.fallback
            .capture_host_backdrop_region(target, quartz_rect, sample_ring_only)
    }

    fn frontmost_app_pid(&self) -> Option<i32> {
        match self.sidecar.frontmost_app_pid() {
            Ok(pid) => pid,
            Err(_) => self.fallback.frontmost_app_pid(),
        }
    }

    fn activate_compositor_face(&self, target: &str) -> bool {
        match self.sidecar.activate_face_for_target(target) {
            Ok(ok) => ok,
            Err(_) => self.fallback.activate_compositor_face(target),
        }
    }

    fn set_focus_sync_hosted_pid(&self, pid: i32, target: &str) {
        if self.sidecar.set_focus_sync_hosted_pid(pid, target).is_err() {
            self.fallback.set_focus_sync_hosted_pid(pid, target);
        }
    }

    fn primary_display_visible_origin(&self) -> (f64, f64) {
        self.fallback.primary_display_visible_origin()
    }

    fn warp_cursor_if_sole_wm(&self, sole_wm_mode: bool, x: f64, y: f64) {
        self.fallback.warp_cursor_if_sole_wm(sole_wm_mode, x, y);
    }

    fn restart_helper(&mut self) -> io::Result<()> {
        match self.sidecar.restart_helper() {
            Ok(()) => Ok(()),
            Err(e) if is_sidecar_transport_error(&e) => self.fallback.restart_helper(),
            Err(e) => Err(e),
        }
    }

    fn poll_sidecar_reconnect(&mut self) -> bool {
        self.sidecar.poll_reconnect()
    }

    fn is_sidecar_connected(&self) -> bool {
        self.sidecar.is_connected()
    }

    fn helper_restart_wait_delay(&self) -> Duration {
        Duration::from_millis(250)
    }
}

// --------------------------------------------------------- macOS backend ---

#[cfg(target_os = "macos")]
mod macos_impl {
    use super::*;
    use crate::geometry::{DisplayGeometry, compute_crop_top_from_rects};
    use std::ffi::c_void;
    use std::ptr::NonNull;
    use std::sync::{Arc, Condvar, Mutex};
    use std::thread::JoinHandle;
    use wc_macos_abi::{
        ax::{self, AxElement},
        cf::{CfDict, CfRef, CfString},
        display,
    };

    use block2::RcBlock;
    use objc2::rc::{Allocated, Retained};
    use objc2::runtime::{AnyClass, AnyObject};
    use objc2::{MainThreadMarker, MainThreadOnly, class, msg_send, sel};
    use objc2_app_kit::{
        NSApplication, NSApplicationActivationPolicy, NSBackingStoreType, NSRunningApplication,
        NSScreen, NSWindow, NSWindowStyleMask,
    };
    use objc2_foundation::{NSPoint, NSRect, NSSize, NSString};

    type CFTypeRef = *const c_void;
    type CFArrayRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFRunLoopRef = *mut c_void;
    type CFRunLoopSourceRef = *mut c_void;
    type AXUIElementRef = *mut c_void;
    type AXValueRef = *mut c_void;
    type AXObserverRef = *mut c_void;
    type AXError = i32;

    type AXObserverCallback = unsafe extern "C" fn(
        observer: AXObserverRef,
        element: AXUIElementRef,
        notification: CFStringRef,
        refcon: *mut c_void,
    );

    const K_AX_ERROR_SUCCESS: AXError = 0;
    const K_AX_VALUE_TYPE_CGPOINT: u32 = 1;
    const K_AX_VALUE_TYPE_CGSIZE: u32 = 2;
    const K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW: u32 = 1 << 3;
    const K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS: u32 = 1 << 4;
    const K_CG_WINDOW_LIST_OPTION_ALL: u32 = 0;

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Debug, Clone, Copy, Default)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    #[repr(C)]
    struct CFRunLoopSourceContext {
        version: isize,
        info: *mut c_void,
        retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
        release: Option<unsafe extern "C" fn(*const c_void)>,
        copy_description: Option<unsafe extern "C" fn(*const c_void) -> CFStringRef>,
        equal: Option<unsafe extern "C" fn(*const c_void, *const c_void) -> u8>,
        hash: Option<unsafe extern "C" fn(*const c_void) -> usize>,
        schedule: Option<unsafe extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        cancel: Option<unsafe extern "C" fn(*mut c_void, CFRunLoopRef, CFStringRef)>,
        perform: Option<unsafe extern "C" fn(*mut c_void)>,
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetTypeID() -> usize;
        fn CFArrayGetCount(array: CFArrayRef) -> isize;
        fn CFArrayGetValueAtIndex(array: CFArrayRef, idx: isize) -> CFTypeRef;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFBooleanGetTypeID() -> usize;
        fn CFBooleanGetValue(boolean: CFTypeRef) -> bool;
        fn CFGetTypeID(cf: CFTypeRef) -> usize;
        fn CFNumberGetTypeID() -> usize;
        fn CFNumberGetValue(number: CFTypeRef, the_type: isize, value_ptr: *mut c_void) -> u8;
        fn CFRunLoopGetCurrent() -> CFRunLoopRef;
        fn CFRunLoopRun();
        fn CFRunLoopStop(rl: CFRunLoopRef);
        fn CFRunLoopWakeUp(rl: CFRunLoopRef);
        fn CFRunLoopAddSource(
            rl: CFRunLoopRef,
            source: CFRunLoopSourceRef,
            mode: CFStringRef,
        );
        fn CFRunLoopRemoveSource(
            rl: CFRunLoopRef,
            source: CFRunLoopSourceRef,
            mode: CFStringRef,
        );
        fn CFRunLoopSourceCreate(
            allocator: CFTypeRef,
            order: isize,
            context: *mut CFRunLoopSourceContext,
        ) -> CFRunLoopSourceRef;
        fn CFRunLoopSourceSignal(source: CFRunLoopSourceRef);
        fn CFRunLoopSourceInvalidate(source: CFRunLoopSourceRef);
        static kCFRunLoopDefaultMode: CFStringRef;
        static kCFBooleanTrue: CFTypeRef;
        static kCFBooleanFalse: CFTypeRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGWindowListCopyWindowInfo(option: u32, relative_to_window: u32) -> CFArrayRef;
        fn CGWindowListCreateImage(
            screen_bounds: CGRect,
            list_option: u32,
            window_id: u32,
            image_option: u32,
        ) -> *mut c_void;
        fn CGImageGetWidth(image: *mut c_void) -> usize;
        fn CGImageGetHeight(image: *mut c_void) -> usize;
        fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
        fn CGBitmapContextCreate(
            data: *mut c_void,
            width: usize,
            height: usize,
            bits_per_component: usize,
            bytes_per_row: usize,
            space: *mut c_void,
            bitmap_info: u32,
        ) -> *mut c_void;
        fn CGContextDrawImage(ctx: *mut c_void, rect: CGRect, image: *mut c_void);
        fn CGRectMakeWithDictionaryRepresentation(dict: CFDictionaryRef, rect: *mut CGRect)
        -> bool;
        fn CGDisplayBounds(display: u32) -> CGRect;
        fn CGDisplayCopyDisplayMode(display: u32) -> *mut c_void;
        fn CGDisplayModeGetWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeRelease(mode: *mut c_void);
        fn CGPreflightScreenCaptureAccess() -> bool;
        #[cfg(not(test))]
        fn CGWarpMouseCursorPosition(new_cursor_position: CGPoint) -> i32;
        static kCGWindowBounds: CFStringRef;
    }

    unsafe extern "C" {
        fn dispatch_queue_create(
            label: *const libc::c_char,
            attr: *const c_void,
        ) -> *mut AnyObject;
        fn dispatch_release(queue: *mut AnyObject);
    }

    #[link(name = "ApplicationServices", kind = "framework")]
    unsafe extern "C" {
        fn AXUIElementGetPid(element: AXUIElementRef, pid: *mut i32) -> AXError;
        fn AXUIElementCopyAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: *mut CFTypeRef,
        ) -> AXError;
        fn AXUIElementSetAttributeValue(
            element: AXUIElementRef,
            attribute: CFStringRef,
            value: CFTypeRef,
        ) -> AXError;
        fn AXUIElementIsAttributeSettable(
            element: AXUIElementRef,
            attribute: CFStringRef,
            settable: *mut u8,
        ) -> AXError;
        fn AXUIElementPerformAction(element: AXUIElementRef, action: CFStringRef) -> AXError;
        fn AXUIElementCopyActionNames(element: AXUIElementRef, names: *mut CFArrayRef) -> AXError;
        fn AXUIElementCopyElementAtPosition(
            application: AXUIElementRef,
            x: f32,
            y: f32,
            element: *mut AXUIElementRef,
        ) -> AXError;
        fn AXValueCreate(the_type: u32, value_ptr: *const c_void) -> AXValueRef;
        fn AXValueGetValue(
            value: AXValueRef,
            the_type: u32,
            value_ptr: *mut c_void,
        ) -> bool;
        fn AXObserverCreate(
            application: i32,
            callback: AXObserverCallback,
            out_observer: *mut AXObserverRef,
        ) -> AXError;
        fn AXObserverAddNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
            refcon: *mut c_void,
        ) -> AXError;
        fn AXObserverRemoveNotification(
            observer: AXObserverRef,
            element: AXUIElementRef,
            notification: CFStringRef,
        ) -> AXError;
        fn AXObserverGetRunLoopSource(observer: AXObserverRef) -> CFRunLoopSourceRef;
    }

    #[repr(C)]
    struct DispatchQueue {
        _private: [u8; 0],
    }

    #[link(name = "System")]
    unsafe extern "C" {
        static _dispatch_main_q: DispatchQueue;
        fn dispatch_sync_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
        fn dispatch_async_f(
            queue: *const DispatchQueue,
            context: *mut c_void,
            work: extern "C" fn(*mut c_void),
        );
    }

    fn cf_str(name: &str) -> io::Result<CfString> {
        CfString::new(name).ok_or_else(|| io::ErrorKind::OutOfMemory.into())
    }

    fn cf_string_to_rust(s: CFStringRef) -> Option<String> {
        // SAFETY: AX supplies a borrowed notification or string attribute.
        unsafe { CfString::from_borrowed(s.cast_mut()) }?.to_utf8()
    }

    // The bridge needs minimized windows, bounds, and per-ID queries, which
    // are absent from the on-screen-only AX metadata snapshot.
    fn window_dictionaries(options: u32, relative: u32) -> impl Iterator<Item = CfDict> {
        // SAFETY: Copy returns a +1 array of CF dictionaries or null.
        let list = unsafe {
            CfRef::<()>::from_owned(CGWindowListCopyWindowInfo(options, relative).cast_mut())
        };
        list.into_iter().flat_map(|list| {
            // SAFETY: the iterator owns the array until the final indexed read.
            let count = unsafe { CFArrayGetCount(list.as_ptr()) };
            (0..count).filter_map(move |i| {
                // SAFETY: i is in bounds. Retain the dictionary before yielding it.
                unsafe {
                    CfDict::from_borrowed(CFArrayGetValueAtIndex(list.as_ptr(), i).cast_mut())
                }
            })
        })
    }

    fn dict_i32(dict: &CfDict, key: &str) -> Option<i32> {
        dict.integer(key)?.try_into().ok()
    }

    fn dict_f64(dict: &CfDict, key: &str) -> Option<f64> {
        let k = cf_str(key).ok()?;
        // SAFETY: `dict` is a live CFDictionary and `k` is a live CFString.
        unsafe {
            let v = CFDictionaryGetValue(dict.as_ptr(), k.as_ptr());
            if v.is_null() || CFGetTypeID(v) != CFNumberGetTypeID() {
                return None;
            }
            let mut out = 0.0f64;
            // kCFNumberFloat64Type = 6
            (CFNumberGetValue(v, 6, (&raw mut out).cast::<c_void>()) != 0).then_some(out)
        }
    }

    fn bundle_id_for_pid(pid: i32) -> Option<String> {
        let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid)?;
        app.bundleIdentifier().map(|s| s.to_string())
    }

    /// Resolve an `AXUIElementRef`'s `CGWindowID` via `_AXUIElementGetWindow` when available.
    fn ax_window_id(elem: AXUIElementRef) -> Option<u32> {
        type GetWindowFn = unsafe extern "C" fn(AXUIElementRef, *mut u32) -> AXError;
        use wc_macos_abi::dylib::DynamicLibrary;
        static LIB: std::sync::OnceLock<Option<DynamicLibrary>> = std::sync::OnceLock::new();
        // SAFETY: trusted Apple umbrella framework, retained for process lifetime.
        let lib = LIB
            .get_or_init(|| unsafe {
                DynamicLibrary::open(
                    "/System/Library/Frameworks/ApplicationServices.framework/ApplicationServices",
                )
                .ok()
            })
            .as_ref()?;
        // SAFETY: the optional export takes an AX element and a writable CGWindowID.
        let func = unsafe { lib.symbol::<GetWindowFn>("_AXUIElementGetWindow") }.ok()?;
        let mut wid: u32 = 0;
        // SAFETY: The AX element is borrowed from a live array and wid is writable.
        let err = unsafe { func(elem, &mut wid) };
        (err == K_AX_ERROR_SUCCESS && wid != 0).then_some(wid)
    }

    fn ax_attribute(elem: AXUIElementRef, name: &str) -> Result<CfRef<()>, AXError> {
        let key = cf_str(name).map_err(|_| -25200)?;
        let mut val: CFTypeRef = std::ptr::null();
        // SAFETY: elem is live through the call, key is a CFString, and Copy
        // writes a +1 reference on success.
        unsafe {
            let err = AXUIElementCopyAttributeValue(elem, key.as_ptr(), &mut val);
            if err != K_AX_ERROR_SUCCESS {
                return Err(err);
            }
            CfRef::from_owned(val.cast_mut()).ok_or(err)
        }
    }

    fn ax_copy_attr(elem: AXUIElementRef, name: &str) -> Option<CfRef<()>> {
        ax_attribute(elem, name).ok()
    }

    fn ax_copy_point(elem: AXUIElementRef, attr: &str) -> Option<CGPoint> {
        let val = ax_copy_attr(elem, attr)?;
        let mut pt = CGPoint::default();
        // SAFETY: The output struct matches the requested AXValue type and val is retained.
        let ok = unsafe {
            AXValueGetValue(
                val.as_ptr(),
                K_AX_VALUE_TYPE_CGPOINT,
                (&mut pt as *mut CGPoint).cast(),
            )
        };
        ok.then_some(pt)
    }

    fn ax_copy_size(elem: AXUIElementRef, attr: &str) -> Option<CGSize> {
        let val = ax_copy_attr(elem, attr)?;
        let mut sz = CGSize::default();
        // SAFETY: The output struct matches the requested AXValue type and val is retained.
        let ok = unsafe {
            AXValueGetValue(
                val.as_ptr(),
                K_AX_VALUE_TYPE_CGSIZE,
                (&mut sz as *mut CGSize).cast(),
            )
        };
        ok.then_some(sz)
    }

    fn ax_copy_string(elem: AXUIElementRef, attr: &str) -> Option<String> {
        let val = ax_copy_attr(elem, attr)?;
        cf_string_to_rust(val.as_ptr())
    }

    fn cf_array_len(val: &CfRef<()>) -> Option<isize> {
        // SAFETY: `val` is a retained non-null CFTypeRef; verify its runtime type
        // before calling CFArrayGetCount so malformed/non-array AX attributes cannot UB.
        let is_array = unsafe { CFGetTypeID(val.as_ptr()) == CFArrayGetTypeID() };
        if !is_array {
            return None;
        }
        // SAFETY: `val` was just verified to have CFArray type ID.
        let count = unsafe { CFArrayGetCount(val.as_ptr()) };
        (count >= 0).then_some(count)
    }

    fn ax_copy_bool(elem: AXUIElementRef, attr: &str) -> Option<bool> {
        let val = ax_copy_attr(elem, attr)?;
        // SAFETY: Verify runtime CFBoolean type ID before calling CFBooleanGetValue.
        let is_bool = unsafe { CFGetTypeID(val.as_ptr()) == CFBooleanGetTypeID() };
        if !is_bool {
            return None;
        }
        // SAFETY: `val` was just verified to be a retained CFBoolean.
        let b = unsafe { CFBooleanGetValue(val.as_ptr()) };
        Some(b)
    }

    fn ax_copy_rect(elem: AXUIElementRef) -> Option<MacRect> {
        let pos = ax_copy_point(elem, "AXPosition")?;
        let sz = ax_copy_size(elem, "AXSize")?;
        Some(MacRect::new(pos.x, pos.y, sz.width, sz.height))
    }

    fn ax_has_action(elem: AXUIElementRef, target: &str) -> bool {
        let mut arr_raw: CFArrayRef = std::ptr::null();
        // SAFETY: `elem` is live through the call and CopyActionNames writes a +1 CFArray on success.
        let err = unsafe { AXUIElementCopyActionNames(elem, &mut arr_raw) };
        if err != K_AX_ERROR_SUCCESS {
            return false;
        }
        // SAFETY: `arr_raw` is an owned CFArrayRef returned by AXUIElementCopyActionNames.
        let Some(arr) = (unsafe { CfRef::<()>::from_owned(arr_raw.cast_mut()) }) else {
            return false;
        };
        let Some(count) = cf_array_len(&arr) else {
            return false;
        };
        for i in 0..count {
            // SAFETY: `i` is in bounds and the element stays borrowed for this iteration.
            let item = unsafe { CFArrayGetValueAtIndex(arr.as_ptr(), i) };
            if cf_string_to_rust(item).as_deref() == Some(target) {
                return true;
            }
        }
        false
    }

    fn cg_window_bounds(cg_window_id: u32) -> Option<MacRect> {
        let dict = window_dictionaries(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, cg_window_id).next()?;
        // SAFETY: The retained window dictionary owns the borrowed bounds value.
        let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
        let mut cg_rect = CGRect::default();
        if bounds_dict.is_null()
            // SAFETY: The bounds dictionary is non-null and `cg_rect` is writable.
            || !unsafe { CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect) }
        {
            return None;
        }
        Some(MacRect::new(
            cg_rect.origin.x,
            cg_rect.origin.y,
            cg_rect.size.width,
            cg_rect.size.height,
        ))
    }

    fn ax_is_size_settable(elem: AXUIElementRef) -> Option<bool> {
        let key = cf_str("AXSize").ok()?;
        let mut settable: u8 = 0;
        // SAFETY: `elem` is live through the call, `key` is a CFString, and `settable` is writable.
        let err = unsafe { AXUIElementIsAttributeSettable(elem, key.as_ptr(), &mut settable) };
        (err == K_AX_ERROR_SUCCESS).then_some(settable != 0)
    }

    fn ax_query_size_constraints(elem: AXUIElementRef) -> WindowSizeConstraints {
        let resizable = ax_is_size_settable(elem).unwrap_or(true);
        let min_size = sanitize_ax_size_bound(
            ax_copy_size(elem, "AXMinimumSize").map(|s| (s.width, s.height)),
        );
        let max_size = sanitize_ax_size_bound(
            ax_copy_size(elem, "AXMaximumSize").map(|s| (s.width, s.height)),
        );
        let fixed_by_bounds = matches!(
            (min_size, max_size),
            (Some((min_w, min_h)), Some((max_w, max_h)))
                if min_w > 0.0
                    && min_h > 0.0
                    && (max_w - min_w).abs() <= 1.0
                    && (max_h - min_h).abs() <= 1.0
        );
        WindowSizeConstraints {
            resizable: resizable && !fixed_by_bounds,
            min_size,
            max_size,
        }
    }

    fn emit_existing_ax_windows(pid: i32, app_elem: AXUIElementRef, sender: &MacEventSender) {
        let Some(windows) = ax_copy_attr(app_elem, "AXWindows") else {
            return;
        };
        let bundle_id = bundle_id_for_pid(pid).unwrap_or_default();
        let Some(count) = cf_array_len(&windows) else {
            return;
        };
        for i in 0..count {
            // SAFETY: `i` is in bounds and element stays borrowed for this iteration.
            let win = unsafe { CFArrayGetValueAtIndex(windows.as_ptr(), i) as AXUIElementRef };
            if win.is_null() {
                continue;
            }
            let (Some(cg_window_id), Some(quartz_rect)) = (ax_window_id(win), ax_copy_rect(win))
            else {
                continue;
            };
            if quartz_rect.width < 1.0 || quartz_rect.height < 1.0 {
                continue;
            }
            let title = ax_copy_string(win, "AXTitle")
                .filter(|t| !t.is_empty())
                .unwrap_or_else(|| bundle_id.clone());
            let minimized = ax_copy_bool(win, "AXMinimized").unwrap_or(false);
            let crop_top = compute_ax_crop_top(win);
            let constraints = ax_query_size_constraints(win);
            sender.push(MacOsEvent::WindowCreated {
                info: NativeWindowInfo {
                    cg_window_id,
                    host_pid: pid,
                    bundle_id: bundle_id.clone(),
                    title,
                    quartz_rect,
                    crop_top,
                    on_screen: !minimized,
                    minimized,
                    active: false,
                    resizable: constraints.resizable,
                    min_size: constraints.min_size,
                    max_size: constraints.max_size,
                },
            });
        }
    }

    /// Compute the raw native macOS titlebar/toolbar height (`crop_top` in
    /// Quartz points) from an `AXWindow` element.
    fn compute_ax_crop_top_raw(win: AXUIElementRef) -> f64 {
        let Some(win_rect) = ax_copy_rect(win) else {
            return 0.0;
        };

        let close_rect = ax_copy_attr(win, "AXCloseButton").and_then(|btn| {
            let r = ax_copy_rect(btn.as_ptr());
            r.map(|r| (r.y, r.height))
        });

        let toolbar_bottom_y = ax_copy_attr(win, "AXToolbar").and_then(|tb| {
            let r = ax_copy_rect(tb.as_ptr());
            r.map(|r| r.y + r.height)
        });

        let mut content_y: Option<f64> = None;
        if let Some(children) = ax_copy_attr(win, "AXChildren")
            && let Some(count) = cf_array_len(&children)
        {
            for i in 0..count {
                // SAFETY: The index is below the retained array’s count and the element stays borrowed.
                let child =
                    unsafe { CFArrayGetValueAtIndex(children.as_ptr(), i) as AXUIElementRef };
                if child.is_null() {
                    continue;
                }
                let role = ax_copy_string(child, "AXRole").unwrap_or_default();
                let is_content_role = matches!(
                    role.as_str(),
                    "AXScrollArea"
                        | "AXWebArea"
                        | "AXSplitGroup"
                        | "AXTabGroup"
                        | "AXGroup"
                        | "AXTextArea"
                );
                if !is_content_role {
                    continue;
                }
                if let Some(cr) = ax_copy_rect(child)
                    && cr.y > win_rect.y + 1.0
                    && cr.height >= win_rect.height * 0.35
                {
                    content_y = Some(match content_y {
                        Some(prev) => prev.min(cr.y),
                        None => cr.y,
                    });
                }
            }
        }

        compute_crop_top_from_rects(
            win_rect.y,
            win_rect.height,
            content_y,
            toolbar_bottom_y,
            close_rect,
            close_rect.is_some(),
        )
    }

    /// Compute the effective native macOS titlebar/toolbar crop offset for a
    /// proxied window (`0.0` by default unless `WC_MAC_CROP_TITLEBAR=1`).
    fn compute_ax_crop_top(win: AXUIElementRef) -> f64 {
        if !crate::geometry::mac_crop_titlebar_enabled() {
            return 0.0;
        }
        compute_ax_crop_top_raw(win)
    }

    // ----------------------------- Zero-polling AXObserver + NSWorkspace ---

    enum ObserverCmd {
        WatchPid(i32),
        UnwatchPid(i32),
        Stop,
    }

    struct ObservedApp {
        observer: CfRef<()>,
        app_elem: AxElement,
        refcon: *mut AxCallbackContext,
    }

    struct AxCallbackContext {
        pid: i32,
        sender: MacEventSender,
    }

    struct RunLoopControl {
        commands: Mutex<VecDeque<ObserverCmd>>,
        sender: MacEventSender,
        run_loop: Mutex<Option<(usize, usize)>>, // (CFRunLoopRef, CFRunLoopSourceRef)
        ready_cv: Condvar,
        observed_apps: Mutex<HashMap<i32, ObservedApp>>,
    }

    // SAFETY: `CFRunLoopRef` / `CFRunLoopSourceRef` are thread-safe to signal/wake
    // across threads per Apple CoreFoundation documentation; `observed_apps` is
    // mutated exclusively on the dedicated observer CFRunLoop thread.
    unsafe impl Send for ObservedApp {}

    unsafe extern "C" fn ax_observer_callback(
        _observer: AXObserverRef,
        element: AXUIElementRef,
        notification: CFStringRef,
        refcon: *mut c_void,
    ) {
        if refcon.is_null() {
            return;
        }
        // SAFETY: The observer retains its boxed callback context until deregistration.
        let ctx = unsafe { &*(refcon as *const AxCallbackContext) };
        let Some(notif) = cf_string_to_rust(notification) else {
            return;
        };

        let mut pid = ctx.pid;
        if !element.is_null() {
            let mut elem_pid: i32 = 0;
            // SAFETY: The callback lends a live element and elem_pid is writable.
            if unsafe { AXUIElementGetPid(element, &mut elem_pid) } == K_AX_ERROR_SUCCESS
                && elem_pid > 0
            {
                pid = elem_pid;
            }
        }
        let wid = if !element.is_null() {
            ax_window_id(element)
        } else {
            None
        };

        match notif.as_str() {
            "AXMoved" => {
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    ctx.sender.push(MacOsEvent::WindowMoved {
                        cg_window_id,
                        host_pid: pid,
                        quartz_rect,
                    });
                }
            }
            "AXResized" => {
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    let crop_top = compute_ax_crop_top(element);
                    ctx.sender.push(MacOsEvent::WindowResized {
                        cg_window_id,
                        host_pid: pid,
                        quartz_rect,
                        crop_top,
                    });
                }
            }
            "AXWindowMiniaturized" => {
                if let Some(cg_window_id) = wid {
                    ctx.sender.push(MacOsEvent::WindowMiniaturized {
                        cg_window_id,
                        host_pid: pid,
                        minimized: true,
                    });
                }
            }
            "AXWindowDeminiaturized" => {
                if let Some(cg_window_id) = wid {
                    ctx.sender.push(MacOsEvent::WindowMiniaturized {
                        cg_window_id,
                        host_pid: pid,
                        minimized: false,
                    });
                }
            }
            "AXTitleChanged" => {
                if let (Some(cg_window_id), Some(title)) =
                    (wid, ax_copy_string(element, "AXTitle"))
                {
                    ctx.sender.push(MacOsEvent::WindowTitleChanged {
                        cg_window_id,
                        host_pid: pid,
                        title,
                    });
                }
            }
            "AXFocusedWindowChanged" => {
                ctx.sender.push(MacOsEvent::FocusedWindowChanged {
                    cg_window_id: wid,
                    host_pid: pid,
                });
            }
            "AXWindowCreated" => {
                // Skip non-window auxiliary subroles (popovers, tooltips, Safari's internal
                // AXUnknown helper windows) so they never spawn stray ghost proxy windows.
                if let Some(subrole) = ax_copy_string(element, "AXSubrole")
                    && !matches!(
                        subrole.as_str(),
                        "AXStandardWindow" | "AXDialog" | "AXSystemDialog" | "AXFloatingWindow"
                    )
                {
                    return;
                }
                if let (Some(cg_window_id), Some(quartz_rect)) = (wid, ax_copy_rect(element)) {
                    let bundle_id = bundle_id_for_pid(pid).unwrap_or_default();
                    let title = ax_copy_string(element, "AXTitle")
                        .filter(|t| !t.is_empty())
                        .unwrap_or_else(|| bundle_id.clone());
                    let minimized = ax_copy_bool(element, "AXMinimized").unwrap_or(false);
                    let crop_top = compute_ax_crop_top(element);
                    let constraints = ax_query_size_constraints(element);
                    ctx.sender.push(MacOsEvent::WindowCreated {
                        info: NativeWindowInfo {
                            cg_window_id,
                            host_pid: pid,
                            bundle_id,
                            title,
                            quartz_rect,
                            crop_top,
                            on_screen: !minimized,
                            minimized,
                            active: false,
                            resizable: constraints.resizable,
                            min_size: constraints.min_size,
                            max_size: constraints.max_size,
                        },
                    });
                }
            }
            "AXUIElementDestroyed" => {
                if let Some(cg_window_id) = wid {
                    ctx.sender.push(MacOsEvent::WindowDestroyed {
                        cg_window_id,
                        host_pid: pid,
                    });
                }
            }
            _ => {}
        }
    }

    unsafe extern "C" fn runloop_source_perform(info: *mut c_void) {
        if info.is_null() {
            return;
        }
        // SAFETY: The observer thread holds ctrl for the source’s entire lifetime.
        let ctrl = unsafe { &*(info as *const RunLoopControl) };
        let cmds: Vec<ObserverCmd> = match ctrl.commands.lock() {
            Ok(mut q) => q.drain(..).collect(),
            Err(_) => return,
        };
        // SAFETY: The returned loop belongs to the calling thread.
        let current_rl = unsafe { CFRunLoopGetCurrent() };

        for cmd in cmds {
            match cmd {
                ObserverCmd::WatchPid(pid) => {
                    if pid <= 0 || !ax::is_process_trusted() {
                        continue;
                    }
                    let Ok(mut map) = ctrl.observed_apps.lock() else {
                        continue;
                    };
                    if map.contains_key(&pid) {
                        continue;
                    }
                    let mut observer: AXObserverRef = std::ptr::null_mut();
                    // SAFETY: The callback matches AXObserverCallback and observer is writable.
                    let err = unsafe { AXObserverCreate(pid, ax_observer_callback, &mut observer) };
                    if err != K_AX_ERROR_SUCCESS || observer.is_null() {
                        continue;
                    }
                    // SAFETY: successful AXObserverCreate transfers one reference.
                    let Some(observer) = (unsafe { CfRef::<()>::from_owned(observer) }) else {
                        continue;
                    };
                    let Some(app_elem) = AxElement::application(pid) else {
                        continue;
                    };
                    let refcon = Box::into_raw(Box::new(AxCallbackContext {
                        pid,
                        sender: ctrl.sender.clone(),
                    }));
                    for notif in AX_OBSERVED_NOTIFICATIONS {
                        let Ok(cf_notif) = cf_str(notif) else {
                            continue;
                        };
                        // SAFETY: The app, observer and callback context survive until notification removal.
                        let _ = unsafe {
                            AXObserverAddNotification(
                                observer.as_ptr(),
                                app_elem.as_ptr(),
                                cf_notif.as_ptr(),
                                refcon.cast::<c_void>(),
                            )
                        };
                    }
                    // SAFETY: The observer owns this borrowed source while registered.
                    let src = unsafe { AXObserverGetRunLoopSource(observer.as_ptr()) };
                    if !src.is_null() {
                        // SAFETY: The source and run loop are live and the default mode is a CF constant.
                        unsafe { CFRunLoopAddSource(current_rl, src, kCFRunLoopDefaultMode) };
                    }
                    // Immediately enumerate existing AXWindows so windows created
                    // right before AXObserver attached are never missed.
                    emit_existing_ax_windows(pid, app_elem.as_ptr(), &ctrl.sender);
                    map.insert(
                        pid,
                        ObservedApp {
                            observer,
                            app_elem,
                            refcon,
                        },
                    );
                }
                ObserverCmd::UnwatchPid(pid) => {
                    let removed = ctrl.observed_apps.lock().ok().and_then(|mut m| m.remove(&pid));
                    if let Some(app) = removed {
                        detach_observed_app(current_rl, app);
                    }
                }
                ObserverCmd::Stop => {
                    if let Ok(mut map) = ctrl.observed_apps.lock() {
                        let drained: Vec<ObservedApp> = map.drain().map(|(_, v)| v).collect();
                        for app in drained {
                            detach_observed_app(current_rl, app);
                        }
                    }
                    // SAFETY: The callback is executing on this live run loop.
                    unsafe { CFRunLoopStop(current_rl) };
                }
            }
        }
    }

    fn detach_observed_app(rl: CFRunLoopRef, app: ObservedApp) {
        // SAFETY: Detach runs once on the observer thread before freeing the boxed context.
        unsafe {
            for notif in AX_OBSERVED_NOTIFICATIONS {
                let Ok(cf_notif) = cf_str(notif) else {
                    continue;
                };
                let _ = AXObserverRemoveNotification(
                    app.observer.as_ptr(),
                    app.app_elem.as_ptr(),
                    cf_notif.as_ptr(),
                );
            }
            let src = AXObserverGetRunLoopSource(app.observer.as_ptr());
            if !src.is_null() {
                CFRunLoopRemoveSource(rl, src, kCFRunLoopDefaultMode);
            }
            drop(Box::from_raw(app.refcon));
        }
    }

    fn extract_workspace_app(note: *mut AnyObject) -> Option<(i32, String)> {
        if note.is_null() {
            return None;
        }
        // SAFETY: The notification lends its userInfo and NSRunningApplication for the callback.
        unsafe {
            let user_info: *mut AnyObject = msg_send![note, userInfo];
            if user_info.is_null() {
                return None;
            }
            let key = NSString::from_str("NSWorkspaceApplicationKey");
            let app: *mut AnyObject = msg_send![user_info, objectForKey: &*key];
            if app.is_null() {
                return None;
            }
            let pid: i32 = msg_send![app, processIdentifier];
            let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
            let bundle_id = if bundle_obj.is_null() {
                String::new()
            } else {
                (*bundle_obj).to_string()
            };
            Some((pid, bundle_id))
        }
    }

    /// Event-driven `AXObserver` + `NSWorkspace` observer running on a dedicated
    /// `CFRunLoop` thread (0.0% idle CPU, wakes the bridge `poll()` fd via self-pipe).
    pub struct MacOsAxObserver {
        ctrl: Arc<RunLoopControl>,
        thread: Option<JoinHandle<()>>,
    }

    impl MacOsAxObserver {
        pub fn spawn_with_sender(sender: MacEventSender) -> io::Result<Self> {
            let ctrl = Arc::new(RunLoopControl {
                commands: Mutex::new(VecDeque::new()),
                sender,
                run_loop: Mutex::new(None),
                ready_cv: Condvar::new(),
                observed_apps: Mutex::new(HashMap::new()),
            });
            let thread_ctrl = Arc::clone(&ctrl);

            let thread = std::thread::Builder::new()
                .name("wc-ax-observer".to_string())
                .spawn(move || {
                    run_ax_observer_thread(thread_ctrl);
                })?;

            // Wait until the CFRunLoop & wakeup source are registered.
            if let Ok(mut guard) = ctrl.run_loop.lock() {
                while guard.is_none() {
                    guard = match ctrl.ready_cv.wait(guard) {
                        Ok(g) => g,
                        Err(_) => break,
                    };
                }
            }

            Ok(Self {
                ctrl,
                thread: Some(thread),
            })
        }

        fn send_cmd(&self, cmd: ObserverCmd) {
            if let Ok(mut q) = self.ctrl.commands.lock() {
                q.push_back(cmd);
            }
            if let Ok(guard) = self.ctrl.run_loop.lock()
                && let Some((rl_ptr, src_ptr)) = *guard
                && rl_ptr != 0
                && src_ptr != 0
            {
                // SAFETY: The run-loop mutex prevents teardown while the source and loop are signalled.
                unsafe {
                    CFRunLoopSourceSignal(src_ptr as CFRunLoopSourceRef);
                    CFRunLoopWakeUp(rl_ptr as CFRunLoopRef);
                }
            }
        }

        pub fn watch_pid(&self, pid: i32) {
            self.send_cmd(ObserverCmd::WatchPid(pid));
        }

        pub fn unwatch_pid(&self, pid: i32) {
            self.send_cmd(ObserverCmd::UnwatchPid(pid));
        }
    }

    impl Drop for MacOsAxObserver {
        fn drop(&mut self) {
            self.send_cmd(ObserverCmd::Stop);
            if let Some(jh) = self.thread.take() {
                let _ = jh.join();
            }
        }
    }

    fn run_ax_observer_thread(ctrl: Arc<RunLoopControl>) {
        // SAFETY: The returned loop belongs to the calling thread.
        let rl = unsafe { CFRunLoopGetCurrent() };
        // SAFETY: the current thread owns the run loop for this function.
        let _loop_ref = unsafe { CfRef::<()>::from_borrowed(rl) };

        let mut ctx = CFRunLoopSourceContext {
            version: 0,
            info: Arc::as_ptr(&ctrl) as *mut c_void,
            retain: None,
            release: None,
            copy_description: None,
            equal: None,
            hash: None,
            schedule: None,
            cancel: None,
            perform: Some(runloop_source_perform),
        };
        // SAFETY: The context points to ctrl, held until the source is invalidated.
        let source = unsafe { CFRunLoopSourceCreate(std::ptr::null(), 0, &mut ctx) };
        // SAFETY: Create transfers a single reference or returns null.
        let _source_ref = unsafe { CfRef::<()>::from_owned(source) };
        if !source.is_null() {
            // SAFETY: The source and run loop are live and the default mode is a CF constant.
            unsafe { CFRunLoopAddSource(rl, source, kCFRunLoopDefaultMode) };
        }

        // Register NSWorkspace launch / activate / terminate notifications (0 Hz idle polling).
        let mut ws_tokens: Vec<*mut AnyObject> = Vec::new();
        let mut ws_blocks: Vec<RcBlock<dyn Fn(NonNull<AnyObject>)>> = Vec::new();
        // SAFETY: The shared workspace owns its notification center.
        let ws_center: *mut AnyObject = unsafe {
            let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
            if ws.is_null() {
                std::ptr::null_mut()
            } else {
                msg_send![ws, notificationCenter]
            }
        };
        if !ws_center.is_null() {
            for &notif_name in NS_WORKSPACE_NOTIFICATIONS {
                let sender = ctrl.sender.clone();
                let kind = notif_name;
                let block = RcBlock::new(move |note: NonNull<AnyObject>| {
                    if let Some((host_pid, bundle_id)) = extract_workspace_app(note.as_ptr()) {
                        let ev = match kind {
                            "NSWorkspaceDidLaunchApplicationNotification" => {
                                MacOsEvent::AppLaunched {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            "NSWorkspaceDidActivateApplicationNotification" => {
                                MacOsEvent::AppActivated {
                                    host_pid,
                                    bundle_id,
                                }
                            }
                            _ => MacOsEvent::AppTerminated {
                                host_pid,
                                bundle_id,
                            },
                        };
                        sender.push(ev);
                    }
                });
                let ns_name = NSString::from_str(notif_name);
                // SAFETY: The notification center copies the block and the token is kept until removal.
                let token: *mut AnyObject = unsafe {
                    msg_send![
                        ws_center,
                        addObserverForName: &*ns_name,
                        object: std::ptr::null::<AnyObject>(),
                        queue: std::ptr::null::<AnyObject>(),
                        usingBlock: &*block
                    ]
                };
                if !token.is_null() {
                    ws_tokens.push(token);
                }
                ws_blocks.push(block);
            }
        }

        if let Ok(mut guard) = ctrl.run_loop.lock() {
            *guard = Some((rl as usize, source as usize));
            ctrl.ready_cv.notify_all();
        }

        // Process any commands queued before the runloop became ready.
        if !source.is_null() {
            // SAFETY: this thread retains both the source and run loop.
            unsafe {
                CFRunLoopSourceSignal(source);
                CFRunLoopWakeUp(rl);
            }
        }

        // Block indefinitely inside CoreFoundation RunLoop (0.0% idle CPU).
        // SAFETY: Sources and callback contexts remain live until the loop stops.
        unsafe { CFRunLoopRun() };

        // Clean up NSWorkspace observers, CFRunLoopSource, and retained CFRunLoop.
        if !ws_center.is_null() {
            for token in ws_tokens {
                // SAFETY: The workspace center owns each token until this single removal.
                unsafe {
                    let _: () = msg_send![ws_center, removeObserver: token];
                }
            }
        }
        drop(ws_blocks);
        if let Ok(mut guard) = ctrl.run_loop.lock() {
            *guard = Some((0, 0));
        }
        if !source.is_null() {
            // SAFETY: The source is still retained here and has been unpublished.
            unsafe {
                CFRunLoopSourceInvalidate(source);
            }
        }
    }

    /// Query primary macOS display height and scale factor.
    pub fn primary_display_geometry(kwin_origin_x: f64, kwin_origin_y: f64) -> DisplayGeometry {
        // SAFETY: The display ID was obtained from CoreGraphics.
        let bounds = unsafe { CGDisplayBounds(display::main_display_id()) };
        let height = if bounds.size.height > 0.0 {
            bounds.size.height
        } else {
            900.0
        };
        DisplayGeometry::new(kwin_origin_x, kwin_origin_y, 1.0, height)
    }

    struct ActiveLocalVirtualDisplay {
        display: Option<Retained<AnyObject>>,
        queue: *mut AnyObject,
        bounds: VirtualStageBounds,
    }

    // SAFETY: Protected by `LocalVirtualDisplayManager`'s `Mutex` and released once on drop.
    unsafe impl Send for ActiveLocalVirtualDisplay {}

    impl Drop for ActiveLocalVirtualDisplay {
        fn drop(&mut self) {
            self.display = None;
            if !self.queue.is_null() {
                // SAFETY: Matches `dispatch_queue_create` in `LocalVirtualDisplayManager::create_stage`.
                unsafe { dispatch_release(self.queue) };
                self.queue = std::ptr::null_mut();
            }
        }
    }

    /// In-process Retina 2x `"Waycompose Stage"` `CGVirtualDisplay` fallback used
    /// whenever `WaycomposeHardwareHelper.app` is unreachable or predates the
    /// `virtual_display_ensure` sidecar op (`CGVirtualDisplay` requires no TCC grant).
    struct LocalVirtualDisplayManager {
        active: Mutex<Option<ActiveLocalVirtualDisplay>>,
    }

    impl LocalVirtualDisplayManager {
        const STAGE_LOGICAL_W: u32 = 1920;
        const STAGE_LOGICAL_H: u32 = 1200;
        const STAGE_PHYSICAL_W: u32 = 3840;
        const STAGE_PHYSICAL_H: u32 = 2400;
        const STAGE_REFRESH_HZ: f64 = 60.0;
        const STAGE_MM_W: f64 = 443.3;
        const STAGE_MM_H: f64 = 277.1;

        fn new() -> Self {
            Self {
                active: Mutex::new(None),
            }
        }

        fn query_display_bounds(display_id: u32) -> Option<VirtualStageBounds> {
            if display_id == 0 {
                return None;
            }
            // SAFETY: Standard CoreGraphics display bounds & mode queries.
            let bounds = unsafe { CGDisplayBounds(display_id) };
            if !bounds.size.width.is_finite()
                || !bounds.size.height.is_finite()
                || bounds.size.width <= 0.0
                || bounds.size.height <= 0.0
            {
                return None;
            }
            // SAFETY: `CGDisplayCopyDisplayMode` returns a +1 mode ref or null.
            let scale = unsafe {
                let mode = CGDisplayCopyDisplayMode(display_id);
                if mode.is_null() {
                    2.0
                } else {
                    let logical_w = CGDisplayModeGetWidth(mode);
                    let pixel_w = CGDisplayModeGetPixelWidth(mode);
                    CGDisplayModeRelease(mode);
                    if logical_w > 0 && pixel_w >= logical_w {
                        (pixel_w as f64) / (logical_w as f64)
                    } else {
                        2.0
                    }
                }
            };
            Some(VirtualStageBounds {
                display_id,
                x: bounds.origin.x,
                y: bounds.origin.y,
                w: bounds.size.width,
                h: bounds.size.height,
                scale,
            })
        }

        fn create_stage() -> Option<ActiveLocalVirtualDisplay> {
            objc2::rc::autoreleasepool(|_| {
                let cls_display = AnyClass::get(c"CGVirtualDisplay")?;
                let cls_desc = AnyClass::get(c"CGVirtualDisplayDescriptor")?;
                let cls_settings = AnyClass::get(c"CGVirtualDisplaySettings")?;
                let cls_mode = AnyClass::get(c"CGVirtualDisplayMode")?;
                let cls_array = AnyClass::get(c"NSArray")?;

                // SAFETY: All four CoreGraphics classes are resolved via `AnyClass::get`
                // and checked for non-null before sending ObjC messages.
                unsafe {
                    let queue = dispatch_queue_create(
                        c"org.waycompose.bridge.vdisplay".as_ptr(),
                        std::ptr::null(),
                    );
                    if queue.is_null() {
                        return None;
                    }

                    let desc_alloc: Allocated<AnyObject> = msg_send![cls_desc, alloc];
                    let Some(desc): Option<Retained<AnyObject>> = msg_send![desc_alloc, init]
                    else {
                        dispatch_release(queue);
                        return None;
                    };

                    let name = NSString::from_str("Waycompose Stage");
                    let _: () = msg_send![&*desc, setName: &*name];
                    let _: () = msg_send![&*desc, setMaxPixelsWide: Self::STAGE_PHYSICAL_W];
                    let _: () = msg_send![&*desc, setMaxPixelsHigh: Self::STAGE_PHYSICAL_H];
                    let _: () = msg_send![
                        &*desc,
                        setSizeInMillimeters: NSSize::new(Self::STAGE_MM_W, Self::STAGE_MM_H)
                    ];
                    let _: () = msg_send![&*desc, setProductID: 0x5743u32];
                    let _: () = msg_send![&*desc, setVendorID: 0x1E6Du32];
                    let _: () = msg_send![&*desc, setSerialNum: 1u32];
                    let _: () = msg_send![&*desc, setQueue: queue];

                    let disp_alloc: Allocated<AnyObject> = msg_send![cls_display, alloc];
                    let Some(display): Option<Retained<AnyObject>> =
                        msg_send![disp_alloc, initWithDescriptor: &*desc]
                    else {
                        dispatch_release(queue);
                        return None;
                    };

                    let mode_alloc: Allocated<AnyObject> = msg_send![cls_mode, alloc];
                    let Some(mode): Option<Retained<AnyObject>> = msg_send![
                        mode_alloc,
                        initWithWidth: Self::STAGE_LOGICAL_W,
                        height: Self::STAGE_LOGICAL_H,
                        refreshRate: Self::STAGE_REFRESH_HZ
                    ] else {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    };

                    let modes_arr: *mut AnyObject = msg_send![cls_array, arrayWithObject: &*mode];
                    if modes_arr.is_null() {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    }

                    let settings_alloc: Allocated<AnyObject> = msg_send![cls_settings, alloc];
                    let Some(settings): Option<Retained<AnyObject>> =
                        msg_send![settings_alloc, init]
                    else {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    };

                    let has_hidpi: bool =
                        msg_send![&*settings, respondsToSelector: sel!(setHiDPI:)];
                    if has_hidpi {
                        let _: () = msg_send![&*settings, setHiDPI: 1u32];
                    }
                    let _: () = msg_send![&*settings, setModes: modes_arr];

                    let applied: bool = msg_send![&*display, applySettings: &*settings];
                    if !applied {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    }

                    let display_id: u32 = msg_send![&*display, displayID];
                    if display_id == 0 {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    }

                    let mut bounds = None;
                    for _ in 0..10 {
                        if let Some(live) = Self::query_display_bounds(display_id) {
                            bounds = Some(live);
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    let Some(bounds) = bounds else {
                        drop(display);
                        dispatch_release(queue);
                        return None;
                    };

                    Some(ActiveLocalVirtualDisplay {
                        display: Some(display),
                        queue,
                        bounds,
                    })
                }
            })
        }

        fn ensure(&self) -> Option<VirtualStageBounds> {
            let Ok(mut guard) = self.active.lock() else {
                return None;
            };
            if let Some(existing) = guard.as_mut() {
                if let Some(live) = Self::query_display_bounds(existing.bounds.display_id) {
                    existing.bounds = live;
                    return Some(live);
                }
                *guard = None;
            }
            let created = Self::create_stage()?;
            let bounds = created.bounds;
            *guard = Some(created);
            Some(bounds)
        }

        fn release(&self) {
            let dropped = self.active.lock().ok().and_then(|mut g| g.take());
            drop(dropped);
        }
    }

    impl Drop for LocalVirtualDisplayManager {
        fn drop(&mut self) {
            self.release();
        }
    }

    /// Real macOS CoreGraphics + Accessibility API backend with zero-polling
    /// `AXObserver` + `NSWorkspace` event delivery.
    ///
    /// Routes Accessibility operations, window listing (unredacted titles), and
    /// `ax_subscribe` events through the single `WaycomposeHardwareHelper.app`
    /// TCC sidecar whenever `hw-sidecar.sock` is reachable, falling back to
    /// direct in-process AX/CoreGraphics when no sidecar is present.
    pub struct MacOsAxBackend {
        primary_screen_height: f64,
        events: Option<MacEventChannel>,
        sidecar: Option<SidecarAxClient>,
        observer: Option<MacOsAxObserver>,
        local_virtual_display: LocalVirtualDisplayManager,
    }

    impl MacOsAxBackend {
        pub fn new(primary_screen_height: f64) -> Self {
            Self::with_sidecar_candidates(
                primary_screen_height,
                crate::screencapture::resolve_sidecar_socket_candidates(None, None),
            )
        }

        pub fn with_sidecar_candidates(
            primary_screen_height: f64,
            sidecar_candidates: Vec<PathBuf>,
        ) -> Self {
            let events = MacEventChannel::new().ok();
            let mut sidecar = events.as_ref().and_then(|ch| {
                if sidecar_candidates.is_empty() {
                    None
                } else {
                    Some(SidecarAxClient::with_sender(
                        sidecar_candidates,
                        ch.sender(),
                    ))
                }
            });
            let sidecar_subscribed = sidecar
                .as_mut()
                .is_some_and(SidecarAxClient::ensure_subscribed);
            let observer = if sidecar_subscribed {
                None
            } else {
                events
                    .as_ref()
                    .and_then(|ch| MacOsAxObserver::spawn_with_sender(ch.sender()).ok())
            };
            Self {
                primary_screen_height: if primary_screen_height > 0.0 {
                    primary_screen_height
                } else {
                    primary_display_geometry(0.0, 0.0).primary_screen_height
                },
                events,
                sidecar,
                observer,
                local_virtual_display: LocalVirtualDisplayManager::new(),
            }
        }

        fn with_ax_window<F>(&self, host_pid: i32, cg_window_id: u32, f: F) -> io::Result<()>
        where
            F: FnOnce(AXUIElementRef) -> io::Result<()>,
        {
            if !ax::is_process_trusted() {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "macOS Accessibility permission (AXIsProcessTrusted) is not granted",
                ));
            }
            let app = AxElement::application(host_pid).ok_or_else(|| {
                io::Error::other(format!(
                    "AXUIElementCreateApplication failed for pid {host_pid}"
                ))
            })?;
            let value = ax_attribute(app.as_ptr(), "AXWindows").map_err(|err| io::Error::other(format!(
                "AXUIElementCopyAttributeValue(AXWindows) failed for pid {host_pid} (AXError={err})"
            )))?;
            let count = cf_array_len(&value).ok_or_else(|| {
                io::Error::other(format!(
                    "AXWindows attribute for pid {host_pid} is not a CFArray"
                ))
            })?;
            let mut matched: Option<AXUIElementRef> = None;
            let mut first: Option<AXUIElementRef> = None;
            for i in 0..count {
                // SAFETY: The index is below the retained array’s count and the element stays borrowed.
                let elem = unsafe { CFArrayGetValueAtIndex(value.as_ptr(), i) as AXUIElementRef };
                if elem.is_null() {
                    continue;
                }
                if first.is_none() {
                    first = Some(elem);
                }
                if ax_window_id(elem) == Some(cg_window_id) {
                    matched = Some(elem);
                    break;
                }
            }

            match matched.or(first) {
                Some(win_elem) => f(win_elem),
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no AXWindow found for pid {host_pid} cg_window_id {cg_window_id}"),
                )),
            }
        }
    }

    impl MacWindowBackend for MacOsAxBackend {
        fn watch_bundle(&mut self, bundle: &str) {
            if let Ok(running) = self.list_running_apps() {
                for app in running {
                    if app.pid > 0 && app.bundle_id.eq_ignore_ascii_case(bundle) {
                        let _ = self.watch_pid(app.pid);
                    }
                }
            }
            let apps = NSRunningApplication::runningApplicationsWithBundleIdentifier(
                &NSString::from_str(bundle),
            );
            for app in apps.iter() {
                let pid = app.processIdentifier();
                if pid > 0 {
                    let _ = self.watch_pid(pid);
                }
            }
        }

        fn accessibility_status(&self) -> AccessibilityStatus {
            if let Some(sidecar) = &self.sidecar
                && let Ok(status) = sidecar.ax_status()
            {
                return status;
            }
            let trusted = ax::is_process_trusted();
            AccessibilityStatus {
                trusted,
                detail: if trusted {
                    "AXIsProcessTrusted() == true".into()
                } else {
                    "AXIsProcessTrusted() == false (grant Accessibility or use --test-cocoa-window)"
                        .into()
                },
            }
        }

        fn list_windows(
            &self,
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            if let Some(sidecar) = &self.sidecar
                && let Ok(wins) = sidecar.list_windows(filter_pids, filter_bundles)
            {
                return Ok(wins);
            }
            let _ = self.primary_screen_height;
            let mut out = Vec::new();
            let mut bundle_cache: HashMap<i32, Option<String>> = HashMap::new();
            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                // Only standard application windows (layer == 0).
                let layer = dict_i32(&dict, "kCGWindowLayer").unwrap_or(-1);
                if layer != 0 {
                    continue;
                }
                let Some(wid) = dict_i32(&dict, "kCGWindowNumber")
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0)
                else {
                    continue;
                };
                let Some(pid) = dict_i32(&dict, "kCGWindowOwnerPID") else {
                    continue;
                };

                let pid_match = !filter_pids.is_empty() && filter_pids.contains(&pid);
                // When filtering strictly by PID (no bundle filter), reject non-matching
                // PIDs before touching NSRunningApplication / LaunchServices.
                if !filter_pids.is_empty() && filter_bundles.is_empty() && !pid_match {
                    continue;
                }

                let bundle_id = bundle_cache
                    .entry(pid)
                    .or_insert_with(|| bundle_id_for_pid(pid))
                    .clone()
                    .unwrap_or_else(|| dict.string("kCGWindowOwnerName").unwrap_or_default());

                let bundle_match =
                    !filter_bundles.is_empty()
                        && filter_bundles
                            .iter()
                            .any(|b| b.eq_ignore_ascii_case(&bundle_id));
                if (!filter_pids.is_empty() || !filter_bundles.is_empty())
                    && !pid_match
                    && !bundle_match
                {
                    continue;
                }

                // Skip completely transparent (alpha == 0.0) auxiliary AppKit/Safari
                // helper windows so they never spawn stray black proxy windows in KWin.
                if let Some(alpha) = dict_f64(&dict, "kCGWindowAlpha")
                    && alpha <= 0.0
                {
                    continue;
                }

                // SAFETY: The retained window dictionary owns the borrowed bounds value.
                let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                let mut cg_rect = CGRect::default();
                if bounds_dict.is_null()
                    // SAFETY: The bounds dictionary is non-null and cg_rect is writable.
                    || !unsafe { CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect) }
                {
                    continue;
                }

                let title = dict
                    .string("kCGWindowName")
                    .filter(|t| !t.is_empty())
                    .or_else(|| dict.string("kCGWindowOwnerName"))
                    .unwrap_or_default();
                let on_screen = dict.boolean("kCGWindowIsOnscreen").unwrap_or(false);

                let constraints = self.window_size_constraints(wid, pid).unwrap_or_default();

                out.push(NativeWindowInfo {
                    cg_window_id: wid,
                    host_pid: pid,
                    bundle_id,
                    title,
                    quartz_rect: MacRect::new(
                        cg_rect.origin.x,
                        cg_rect.origin.y,
                        cg_rect.size.width,
                        cg_rect.size.height,
                    ),
                    crop_top: 0.0,
                    on_screen,
                    minimized: !on_screen,
                    active: false,
                    resizable: constraints.resizable,
                    min_size: constraints.min_size,
                    max_size: constraints.max_size,
                });
            }
            Ok(out)
        }

        fn query_tracked_windows(
            &self,
            tracked_ids: &[u32],
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            if let Some(sidecar) = &self.sidecar
                && let Ok(wins) =
                    sidecar.query_tracked_windows(tracked_ids, filter_pids, filter_bundles)
            {
                return Ok(wins);
            }
            let mut out = Vec::with_capacity(tracked_ids.len());
            for &wid in tracked_ids {
                // O(1) per tracked CGWindowID: avoids serializing every window on
                // macOS and avoids per-window NSRunningApplication LaunchServices XPC.
                if let Some(dict) =
                    window_dictionaries(K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW, wid).next()
                {
                    let pid = dict_i32(&dict, "kCGWindowOwnerPID").unwrap_or(0);
                    // SAFETY: The retained window dictionary owns the borrowed bounds value.
                    let bounds_dict =
                        unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                    let mut cg_rect = CGRect::default();
                    if !bounds_dict.is_null()
                            // SAFETY: The bounds dictionary is non-null and cg_rect is writable.
                            && unsafe {
                                CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect)
                            }
                    {
                        let owner_name = dict.string("kCGWindowOwnerName").unwrap_or_default();
                        let title = dict
                            .string("kCGWindowName")
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| owner_name.clone());
                        let on_screen = dict.boolean("kCGWindowIsOnscreen").unwrap_or(false);
                        out.push(NativeWindowInfo {
                            cg_window_id: wid,
                            host_pid: pid,
                            bundle_id: owner_name,
                            title,
                            quartz_rect: MacRect::new(
                                cg_rect.origin.x,
                                cg_rect.origin.y,
                                cg_rect.size.width,
                                cg_rect.size.height,
                            ),
                            crop_top: 0.0,
                            on_screen,
                            minimized: !on_screen,
                            active: false,
                            ..NativeWindowInfo::default()
                        });
                    }
                }
            }
            Ok(out)
        }

        fn set_geometry(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            quartz_rect: MacRect,
        ) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.set_geometry(cg_window_id, host_pid, quartz_rect) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let pt = CGPoint {
                    x: quartz_rect.x,
                    y: quartz_rect.y,
                };
                let sz = CGSize {
                    width: quartz_rect.width.max(1.0),
                    height: quartz_rect.height.max(1.0),
                };
                let k_pos = cf_str("AXPosition")?;
                let k_size = cf_str("AXSize")?;
                let size_settable = ax_is_size_settable(win);
                let size_unchanged = ax_copy_rect(win).is_some_and(|cur| {
                    (cur.width - sz.width).abs() <= 1.0 && (cur.height - sz.height).abs() <= 1.0
                });
                let should_set_size = size_settable.unwrap_or(true) && !size_unchanged;
                // Apply position -> size -> position: many macOS apps clamp or
                // nudge their window origin while resizing (for example near a
                // display edge), so a second AXPosition write guarantees the
                // final (x, y) lands accurately on every drag/resize. Skip AXSize
                // on non-resizable windows or position-only staging moves so
                // moving fixed-size windows (like Calculator) onto "Waycompose
                // Stage" never fails with an AXSize error.
                // SAFETY: each type tag matches its input struct. AXValueCreate
                // copies the value and returns a +1 CF object.
                let (e1, e2, e3) = unsafe {
                    let pos = CfRef::<()>::from_owned(AXValueCreate(
                        K_AX_VALUE_TYPE_CGPOINT,
                        (&raw const pt).cast(),
                    ))
                    .ok_or(io::ErrorKind::OutOfMemory)?;
                    let r1 = AXUIElementSetAttributeValue(win, k_pos.as_ptr(), pos.as_ptr());
                    let r2 = if should_set_size {
                        let size = CfRef::<()>::from_owned(AXValueCreate(
                            K_AX_VALUE_TYPE_CGSIZE,
                            (&raw const sz).cast(),
                        ))
                        .ok_or(io::ErrorKind::OutOfMemory)?;
                        AXUIElementSetAttributeValue(win, k_size.as_ptr(), size.as_ptr())
                    } else {
                        K_AX_ERROR_SUCCESS
                    };
                    let r3 = if should_set_size || r1 != K_AX_ERROR_SUCCESS {
                        AXUIElementSetAttributeValue(win, k_pos.as_ptr(), pos.as_ptr())
                    } else {
                        r1
                    };
                    (r1, r2, r3)
                };
                let pos_ok = e1 == K_AX_ERROR_SUCCESS || e3 == K_AX_ERROR_SUCCESS;
                let size_ok = e2 == K_AX_ERROR_SUCCESS
                    || (pos_ok
                        && (size_settable != Some(true)
                            || matches!(e2, -25200 | -25201 | -25204 | -25205 | -25206 | -25208)));
                if !pos_ok || !size_ok {
                    return Err(io::Error::other(format!(
                        "AX set_geometry failed (pos1_err={e1}, size_err={e2}, pos2_err={e3})"
                    )));
                }
                Ok(())
            })
        }

        fn set_minimized(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            minimized: bool,
        ) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.set_minimized(cg_window_id, host_pid, minimized) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let k_min = cf_str("AXMinimized")?;
                // SAFETY: Both CFBoolean constants have process lifetime.
                let v = unsafe {
                    if minimized {
                        kCFBooleanTrue
                    } else {
                        kCFBooleanFalse
                    }
                };
                // SAFETY: The window is borrowed by with_ax_window and the key and boolean are live.
                let err = unsafe { AXUIElementSetAttributeValue(win, k_min.as_ptr(), v) };
                if err != K_AX_ERROR_SUCCESS {
                    return Err(io::Error::other(format!(
                        "AX set_minimized({minimized}) failed (err={err})"
                    )));
                }
                Ok(())
            })
        }

        fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.raise_and_focus(cg_window_id, host_pid) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            // Raise the target window to the top of its level-0 stack (`AXMain` +
            // `AXRaise`) WITHOUT calling `activateWithOptions:` on the external app.
            // KWin/GNOME MUST stay the active/focused macOS window so Safari never
            // steals macOS focus while mouse/keyboard input is routed via
            // `CGEventPostToPid`.
            let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                let k_main = cf_str("AXMain")?;
                let k_raise = cf_str("AXRaise")?;
                // SAFETY: The window is borrowed by with_ax_window and keys/boolean are live.
                unsafe {
                    let _ = AXUIElementSetAttributeValue(win, k_main.as_ptr(), kCFBooleanTrue);
                    let _ = AXUIElementPerformAction(win, k_raise.as_ptr());
                }
                Ok(())
            });
            Ok(())
        }

        fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> f64 {
            if !crate::geometry::mac_crop_titlebar_enabled() {
                return 0.0;
            }
            if let Some(sidecar) = &self.sidecar
                && let Ok(crop) = sidecar.window_crop_top(cg_window_id, host_pid)
            {
                return crop;
            }
            let mut crop = 0.0;
            let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                crop = compute_ax_crop_top(win);
                Ok(())
            });
            crop
        }

        fn window_size_constraints(
            &self,
            cg_window_id: u32,
            host_pid: i32,
        ) -> Option<WindowSizeConstraints> {
            if let Some(sidecar) = &self.sidecar
                && host_pid > 0
                && let Ok(wins) = sidecar.list_windows(&[host_pid], &[])
                && let Some(info) = wins.into_iter().find(|w| w.cg_window_id == cg_window_id)
            {
                let c = info.size_constraints();
                if !c.resizable || c.min_size.is_some() || c.max_size.is_some() {
                    return Some(c);
                }
            }
            let mut out = None;
            let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                out = Some(ax_query_size_constraints(win));
                Ok(())
            });
            out
        }

        fn is_draggable_titlebar_point(
            &self,
            cg_window_id: u32,
            host_pid: i32,
            local_x: f64,
            local_y: f64,
        ) -> bool {
            // Fast reject outside the native macOS titlebar/toolbar band with zero AX calls.
            if host_pid <= 0
                || !local_x.is_finite()
                || !local_y.is_finite()
                || local_x < 0.0
                || !(0.0..=MACOS_TITLEBAR_BAND_MAX_PT).contains(&local_y)
            {
                return false;
            }
            if !ax::is_process_trusted() {
                // When Accessibility TCC is held exclusively by WaycomposeHardwareHelper.app,
                // fall back to safe geometric titlebar band hit-testing strictly right of the
                // three macOS traffic-light buttons (0..72pt).
                let within_width = cg_window_bounds(cg_window_id)
                    .map_or(true, |r| local_x <= (r.width - 8.0).max(72.0));
                return local_y <= crate::geometry::DEFAULT_MACOS_TITLEBAR_PT
                    && local_x >= 72.0
                    && within_width;
            }
            let win_rect = cg_window_bounds(cg_window_id).or_else(|| {
                let mut found = None;
                let _ = self.with_ax_window(host_pid, cg_window_id, |win| {
                    found = ax_copy_rect(win);
                    Ok(())
                });
                found
            });
            let Some(rect) = win_rect else {
                return false;
            };
            if local_x > rect.width || local_y > rect.height {
                return false;
            }
            let Some(app) = AxElement::application(host_pid) else {
                return false;
            };
            let qx = (rect.x + local_x) as f32;
            let qy = (rect.y + local_y) as f32;
            let mut hit_raw: AXUIElementRef = std::ptr::null_mut();
            // SAFETY: `app` is a live AXUIElementRef and `hit_raw` receives a +1 reference on success.
            let err = unsafe {
                AXUIElementCopyElementAtPosition(app.as_ptr(), qx, qy, &mut hit_raw)
            };
            if err != K_AX_ERROR_SUCCESS {
                return false;
            }
            // SAFETY: `hit_raw` is an owned AXUIElementRef returned by CopyElementAtPosition.
            let Some(hit) = (unsafe { CfRef::<()>::from_owned(hit_raw.cast()) }) else {
                return false;
            };
            let hit_elem = hit.as_ptr() as AXUIElementRef;
            let Some(role) = ax_copy_string(hit_elem, "AXRole") else {
                return false;
            };
            let subrole = ax_copy_string(hit_elem, "AXSubrole");
            let has_press_action = ax_has_action(hit_elem, "AXPress");
            classify_ax_titlebar_hit(&role, subrole.as_deref(), has_press_action, local_y)
        }

        fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            if let Some(sidecar) = &mut self.sidecar {
                match sidecar.watch_pid(host_pid) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            if let Some(obs) = &self.observer {
                obs.watch_pid(host_pid);
            }
            Ok(())
        }

        fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            if let Some(sidecar) = &mut self.sidecar {
                match sidecar.unwatch_pid(host_pid) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            if let Some(obs) = &self.observer {
                obs.unwatch_pid(host_pid);
            }
            Ok(())
        }

        fn event_fd(&self) -> Option<RawFd> {
            self.events.as_ref().map(MacEventChannel::raw_fd)
        }

        fn drain_events(&mut self) -> Vec<MacOsEvent> {
            self.events
                .as_ref()
                .map(MacEventChannel::drain)
                .unwrap_or_default()
        }

        fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.close_window(cg_window_id, host_pid) {
                    Ok(()) => return Ok(()),
                    Err(e) if is_sidecar_transport_error(&e) => {}
                    Err(e) => return Err(e),
                }
            }
            self.with_ax_window(host_pid, cg_window_id, |win| {
                let btn = ax_attribute(win, "AXCloseButton").map_err(|err| {
                    io::Error::other(format!("AXCloseButton lookup failed (err={err})"))
                })?;
                let k_press = cf_str("AXPress")?;
                // SAFETY: the retained close button and action name outlive the call.
                let perr = unsafe { AXUIElementPerformAction(btn.as_ptr(), k_press.as_ptr()) };
                if perr != K_AX_ERROR_SUCCESS {
                    return Err(io::Error::other(format!(
                        "AXCloseButton AXPress failed (err={perr})"
                    )));
                }
                Ok(())
            })
        }

        fn query_host_desktop_origin(&self, target: &str) -> Option<(f64, f64, f64, Option<i32>)> {
            let own_pid = std::process::id() as i32;
            // SAFETY: CoreGraphics main display bounds query.
            let display_bounds = unsafe { CGDisplayBounds(display::main_display_id()) };
            let screen_h = if display_bounds.size.height > 0.0 {
                display_bounds.size.height
            } else {
                self.primary_screen_height
            };
            let mut fallback: Option<(f64, f64, f64, i32, u32, bool)> = None;

            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                let layer = dict_i32(&dict, "kCGWindowLayer").unwrap_or(-1);
                // Desktop host windows run at level 0 (normal) or level 3 (floating with holes).
                if layer != 0 && layer != 3 {
                    continue;
                }
                if !dict.boolean("kCGWindowIsOnscreen").unwrap_or(false) {
                    continue;
                }
                let Some(pid) = dict_i32(&dict, "kCGWindowOwnerPID") else {
                    continue;
                };
                if pid <= 0 || pid == own_pid {
                    continue;
                }
                let Some(wid) = dict_i32(&dict, "kCGWindowNumber")
                    .and_then(|v| u32::try_from(v).ok())
                    .filter(|&v| v > 0)
                else {
                    continue;
                };
                let owner = dict.string("kCGWindowOwnerName").unwrap_or_default();
                let title = dict.string("kCGWindowName").unwrap_or_default();
                let (is_candidate, exact_match) =
                    classify_host_desktop_window(target, &owner, &title);
                if !is_candidate {
                    continue;
                }
                // Skip completely transparent (alpha == 0.0) auxiliary AppKit/Safari
                // helper windows so they never spawn stray black proxy windows in KWin.
                if let Some(alpha) = dict_f64(&dict, "kCGWindowAlpha")
                    && alpha <= 0.0
                {
                    continue;
                }

                // SAFETY: The retained window dictionary owns the borrowed bounds value.
                let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                let mut cg_rect = CGRect::default();
                if bounds_dict.is_null()
                    // SAFETY: The bounds dictionary is non-null and cg_rect is writable.
                    || !unsafe { CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut cg_rect) }
                {
                    continue;
                }
                if cg_rect.size.width < 200.0 || cg_rect.size.height < 150.0 {
                    continue;
                }
                let area = cg_rect.size.width * cg_rect.size.height;
                let replace = match fallback {
                    None => true,
                    Some((_, _, prev_area, _, _, prev_exact)) => {
                        (exact_match && !prev_exact) || (exact_match == prev_exact && area > prev_area)
                    }
                };
                if replace {
                    let ax_crop = if let Some(sidecar) = &self.sidecar
                        && let Ok(crop) = sidecar.raw_window_crop_top(wid, pid)
                    {
                        Some(crop)
                    } else {
                        let mut crop = None;
                        let _ = self.with_ax_window(pid, wid, |win| {
                            crop = Some(compute_ax_crop_top_raw(win));
                            Ok(())
                        });
                        crop
                    };
                    let titlebar = resolve_host_desktop_titlebar_inset(
                        MacRect::new(
                            cg_rect.origin.x,
                            cg_rect.origin.y,
                            cg_rect.size.width,
                            cg_rect.size.height,
                        ),
                        MacRect::new(
                            display_bounds.origin.x,
                            display_bounds.origin.y,
                            display_bounds.size.width,
                            screen_h,
                        ),
                        ax_crop,
                    );
                    fallback = Some((
                        cg_rect.origin.x,
                        cg_rect.origin.y + titlebar,
                        area,
                        pid,
                        wid,
                        exact_match,
                    ));
                }
            }

            fallback.map(|(x, y, _, pid, _, _)| (x, y, screen_h, Some(pid)))
        }

        fn get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
            if let Some(sidecar) = &self.sidecar {
                return sidecar.get_menubar(host_pid);
            }
            Ok(Vec::new())
        }

        fn press_menu_item(&mut self, host_pid: i32, path: &[u32]) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                return sidecar.press_menu_item(host_pid, path);
            }
            Err(io::ErrorKind::Unsupported.into())
        }

        fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.list_running_apps() {
                    Ok(apps) => return Ok(apps),
                    Err(e) if !is_sidecar_transport_error(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            Ok(Vec::new())
        }

        fn quit_app(&mut self, pid: i32, force: bool) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.quit_app(pid, force) {
                    Ok(()) => return Ok(()),
                    Err(e) if !is_sidecar_transport_error(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            if pid <= 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
            }
            let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "app not found"))?;
            let ok = if force {
                app.forceTerminate()
            } else {
                app.terminate()
            };
            if ok {
                Ok(())
            } else {
                Err(io::Error::other("NSRunningApplication terminate returned false"))
            }
        }

        fn reopen_app(&mut self, bundle_id: &str) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.reopen_app(bundle_id) {
                    Ok(()) => return Ok(()),
                    Err(e) if !is_sidecar_transport_error(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            if bundle_id.trim().is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty bundle_id"));
            }
            let session_id = current_wc_session_id();
            let mut cmd = std::process::Command::new("/usr/bin/open");
            cmd.args(build_open_env_args(session_id.as_deref()))
                .arg("-b")
                .arg(bundle_id)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null());
            if let Some(sid) = session_id {
                cmd.env(WC_SESSION_ID_ENV, sid);
            }
            cmd.spawn().map(|_| ())
        }

        fn activate_app(&mut self, pid: i32) -> io::Result<()> {
            if pid <= 0 {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid pid"));
            }
            if let Some(sidecar) = &self.sidecar
                && matches!(sidecar.activate_app(pid), Ok(true))
            {
                return Ok(());
            }
            let app = NSRunningApplication::runningApplicationWithProcessIdentifier(pid)
                .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "app not found"))?;
            let _ = app.unhide();
            // SAFETY: `activateWithOptions:` takes NSApplicationActivationOptions (NSUInteger).
            // Value 2 (1 << 1 = ActivateIgnoringOtherApps) brings the app and any Save/Cancel
            // sheet in front so the user can respond to unsaved-changes prompts.
            let ok: bool = unsafe { msg_send![&*app, activateWithOptions: 2usize] };
            if ok {
                Ok(())
            } else {
                Err(io::Error::other(
                    "NSRunningApplication activateWithOptions returned false",
                ))
            }
        }

        fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
            if let Some(sidecar) = &self.sidecar {
                match sidecar.tcc_permissions_status() {
                    Ok(st) => return Ok(st),
                    Err(e) if !is_sidecar_transport_error(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            let accessibility = if ax::is_process_trusted() {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            };
            // SAFETY: Non-prompting Screen Recording TCC preflight query.
            let screen_recording = if unsafe { CGPreflightScreenCaptureAccess() } {
                TccPermissionState::Granted
            } else {
                TccPermissionState::Denied
            };
            Ok(TccPermissionsStatus {
                accessibility,
                screen_recording,
                location: TccPermissionState::Unknown,
                bluetooth: TccPermissionState::Unknown,
                camera: TccPermissionState::NotDetermined,
                helper_app_path: String::new(),
            })
        }

        fn open_permission_settings(&self, permission: &str) -> io::Result<()> {
            if !is_valid_tcc_permission(permission) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("unknown tcc permission: {permission}"),
                ));
            }
            if let Some(sidecar) = &self.sidecar {
                match sidecar.open_permission_settings(permission) {
                    Ok(()) => return Ok(()),
                    Err(e) if !is_sidecar_transport_error(&e) => return Err(e),
                    Err(_) => {}
                }
            }
            let url = match permission {
                "accessibility" => {
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Accessibility"
                }
                "screen_recording" => {
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_ScreenCapture"
                }
                "location" => {
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_LocationServices"
                }
                "bluetooth" => {
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth"
                }
                "camera" => {
                    "x-apple.systempreferences:com.apple.preference.security?Privacy_Camera"
                }
                _ => {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("unknown tcc permission: {permission}"),
                    ));
                }
            };
            std::process::Command::new("/usr/bin/open")
                .arg(url)
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .map(|_| ())
        }

        fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
            let disabled = std::env::var("WC_DISABLE_VIRTUAL_DISPLAY")
                .ok()
                .is_some_and(|raw| {
                    matches!(
                        raw.trim().to_ascii_lowercase().as_str(),
                        "1" | "true" | "yes" | "on"
                    )
                });
            if disabled {
                return None;
            }
            if let Some(sidecar) = &self.sidecar
                && let Ok(Some(stage)) = sidecar.virtual_display_ensure()
            {
                // Sidecar owns "Waycompose Stage"; release any local fallback.
                self.local_virtual_display.release();
                return Some(stage);
            }
            // Fallback: create "Waycompose Stage" directly in-process via
            // CGVirtualDisplay (requires no TCC grant) when the sidecar is
            // absent, disconnected, or predates `virtual_display_ensure`.
            self.local_virtual_display.ensure()
        }

        fn release_virtual_stage(&self) {
            if let Some(sidecar) = &self.sidecar {
                let _ = sidecar.virtual_display_release();
            }
            self.local_virtual_display.release();
        }

        fn update_glass_backdrop(&mut self, params: &GlassBackdropParams) -> io::Result<()> {
            if let Some(sidecar) = &self.sidecar {
                let _ = sidecar.update_glass_backdrop(params);
            }
            Ok(())
        }

        fn clear_glass_backdrop(&mut self, cg_window_id: u32) {
            if let Some(sidecar) = &self.sidecar {
                let _ = sidecar.clear_glass_backdrop(cg_window_id);
            }
        }

        fn capture_host_backdrop_region(
            &self,
            target: &str,
            quartz_rect: MacRect,
            sample_ring_only: bool,
        ) -> Option<HostBackdropPixels> {
            const K_CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING: u32 = 1 << 0;
            const K_CG_IMAGE_ALPHA_PREMULTIPLIED_FIRST: u32 = 2;
            const K_CG_BITMAP_BYTE_ORDER_32_LITTLE: u32 = 2 << 12;
            const MAX_BACKDROP_DIM: usize = 192;

            if !quartz_rect.width.is_finite()
                || !quartz_rect.height.is_finite()
                || quartz_rect.width < 1.0
                || quartz_rect.height < 1.0
            {
                return None;
            }
            // Locate the host Waycompose compositor NSWindow CGWindowID.
            let mut best_wid: Option<(bool, f64, u32)> = None;
            for dict in window_dictionaries(
                K_CG_WINDOW_LIST_OPTION_ALL | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                0,
            ) {
                let owner = dict.string("kCGWindowOwnerName").unwrap_or_default();
                let title = dict.string("kCGWindowName").unwrap_or_default();
                let (is_candidate, exact_match) =
                    classify_host_desktop_window(target, &owner, &title);
                if !is_candidate {
                    continue;
                }
                let Some(wid) = dict_i32(&dict, "kCGWindowNumber").and_then(|v| u32::try_from(v).ok()) else {
                    continue;
                };
                if !dict.boolean("kCGWindowIsOnscreen").unwrap_or(false) {
                    continue;
                }
                // SAFETY: Borrowed bounds dictionary stays valid for `dict`'s lifetime.
                let bounds_dict = unsafe { CFDictionaryGetValue(dict.as_ptr(), kCGWindowBounds) };
                let mut r = CGRect::default();
                if bounds_dict.is_null()
                    // SAFETY: `bounds_dict` is non-null and `r` is writable.
                    || !unsafe { CGRectMakeWithDictionaryRepresentation(bounds_dict, &mut r) }
                {
                    continue;
                }
                let area = r.size.width * r.size.height;
                if area < 10_000.0 {
                    continue;
                }
                let replace = match best_wid {
                    None => true,
                    Some((prev_exact, prev_area, _)) => {
                        (exact_match && !prev_exact) || (exact_match == prev_exact && area > prev_area)
                    }
                };
                if replace {
                    best_wid = Some((exact_match, area, wid));
                }
            }
            let (_, _, host_wid) = best_wid?;

            let pad = if sample_ring_only { 16.0 } else { 0.0 };
            let cap_rect = CGRect {
                origin: CGPoint {
                    x: (quartz_rect.x - pad).max(0.0),
                    y: (quartz_rect.y - pad).max(0.0),
                },
                size: CGSize {
                    width: (quartz_rect.width + pad * 2.0).max(1.0),
                    height: (quartz_rect.height + pad * 2.0).max(1.0),
                },
            };

            // SAFETY: Standard CoreGraphics single-window image capture and BGRA8888 bitmap draw.
            unsafe {
                let img = CfRef::<()>::from_owned(CGWindowListCreateImage(
                    cap_rect,
                    K_CG_WINDOW_LIST_OPTION_INCLUDING_WINDOW,
                    host_wid,
                    K_CG_WINDOW_IMAGE_BOUNDS_IGNORE_FRAMING,
                ))?;
                let src_w = CGImageGetWidth(img.as_ptr());
                let src_h = CGImageGetHeight(img.as_ptr());
                if src_w == 0 || src_h == 0 {
                    return None;
                }
                let scale_down =
                    (MAX_BACKDROP_DIM as f64 / (src_w.max(src_h) as f64)).min(1.0);
                let dst_w = ((src_w as f64 * scale_down).round() as usize).clamp(4, MAX_BACKDROP_DIM);
                let dst_h = ((src_h as f64 * scale_down).round() as usize).clamp(4, MAX_BACKDROP_DIM);
                let stride = dst_w.saturating_mul(4);
                let mut bgra = vec![0u8; stride.saturating_mul(dst_h)];
                let cs = CfRef::<()>::from_owned(CGColorSpaceCreateDeviceRGB())?;
                let ctx = CfRef::<()>::from_owned(CGBitmapContextCreate(
                    bgra.as_mut_ptr().cast::<c_void>(),
                    dst_w,
                    dst_h,
                    8,
                    stride,
                    cs.as_ptr(),
                    K_CG_IMAGE_ALPHA_PREMULTIPLIED_FIRST | K_CG_BITMAP_BYTE_ORDER_32_LITTLE,
                ))?;
                CGContextDrawImage(
                    ctx.as_ptr(),
                    CGRect {
                        origin: CGPoint { x: 0.0, y: 0.0 },
                        size: CGSize {
                            width: dst_w as f64,
                            height: dst_h as f64,
                        },
                    },
                    img.as_ptr(),
                );
                if sample_ring_only && dst_w >= 6 && dst_h >= 6 {
                    fill_backdrop_interior_from_border(&mut bgra, dst_w, dst_h, stride);
                }
                Some(HostBackdropPixels {
                    pw: dst_w as i32,
                    ph: dst_h as i32,
                    stride: stride as i32,
                    bgra,
                })
            }
        }

        fn frontmost_app_pid(&self) -> Option<i32> {
            if let Some(sidecar) = &self.sidecar
                && let Ok(pid) = sidecar.frontmost_app_pid()
            {
                return pid;
            }
            objc2::rc::autoreleasepool(|_| {
                // SAFETY: `NSWorkspace.sharedWorkspace.frontmostApplication` returns an
                // autoreleased `NSRunningApplication` or null.
                unsafe {
                    let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                    if ws.is_null() {
                        return None;
                    }
                    let app: *mut AnyObject = msg_send![ws, frontmostApplication];
                    if app.is_null() {
                        return None;
                    }
                    let pid: i32 = msg_send![app, processIdentifier];
                    (pid > 0).then_some(pid)
                }
            })
        }

        fn activate_compositor_face(&self, target: &str) -> bool {
            if let Some(sidecar) = &self.sidecar
                && let Ok(ok) = sidecar.activate_face_for_target(target)
            {
                return ok;
            }
            let self_pid = std::process::id() as i32;
            objc2::rc::autoreleasepool(|_| {
                // SAFETY: Scans `NSWorkspace.sharedWorkspace.runningApplications` for Waycompose face.
                unsafe {
                    let ws: *mut AnyObject = msg_send![class!(NSWorkspace), sharedWorkspace];
                    if ws.is_null() {
                        return false;
                    }
                    let apps: *mut AnyObject = msg_send![ws, runningApplications];
                    if apps.is_null() {
                        return false;
                    }
                    let count: usize = msg_send![apps, count];
                    let mut best: Option<(u8, *mut AnyObject)> = None;
                    for i in 0..count {
                        let app: *mut AnyObject = msg_send![apps, objectAtIndex: i];
                        if app.is_null() {
                            continue;
                        }
                        let pid: i32 = msg_send![app, processIdentifier];
                        if pid <= 0 || pid == self_pid {
                            continue;
                        }
                        let bundle_obj: *mut NSString = msg_send![app, bundleIdentifier];
                        if bundle_obj.is_null() {
                            continue;
                        }
                        let bundle_id = (*bundle_obj).to_string();
                        let rank = compositor_face_bundle_rank(target, &bundle_id);
                        if let Some(r) = rank
                            && best.is_none_or(|(prev_r, _)| r < prev_r)
                        {
                            best = Some((r, app));
                            if r == 0 {
                                break;
                            }
                        }
                    }
                    if let Some((_, app)) = best {
                        let _: bool = msg_send![app, unhide];
                        let ok: bool = msg_send![app, activateWithOptions: 2usize];
                        return ok;
                    }
                    false
                }
            })
        }

        fn set_focus_sync_hosted_pid(&self, pid: i32, target: &str) {
            if let Some(sidecar) = &self.sidecar {
                let _ = sidecar.set_focus_sync_hosted_pid(pid, target);
            }
        }

        fn restart_helper(&mut self) -> io::Result<()> {
            if let Some(sidecar) = &mut self.sidecar {
                sidecar.restart_helper()
            } else {
                Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "hardware helper sidecar unavailable",
                ))
            }
        }

        fn poll_sidecar_reconnect(&mut self) -> bool {
            self.sidecar
                .as_mut()
                .is_some_and(SidecarAxClient::poll_reconnect)
        }

        fn is_sidecar_connected(&self) -> bool {
            self.sidecar
                .as_ref()
                .is_none_or(SidecarAxClient::is_connected)
        }

        fn helper_restart_wait_delay(&self) -> Duration {
            if self.sidecar.is_some() {
                Duration::from_millis(250)
            } else {
                Duration::ZERO
            }
        }

        fn primary_display_visible_origin(&self) -> (f64, f64) {
            // SAFETY: CoreGraphics main display bounds query.
            let bounds = unsafe { CGDisplayBounds(display::main_display_id()) };
            if bounds.size.width > 200.0 && bounds.size.height > 200.0 {
                (bounds.origin.x + 100.0, bounds.origin.y + 100.0)
            } else {
                (100.0, 100.0)
            }
        }

        fn warp_cursor_if_sole_wm(&self, sole_wm_mode: bool, x: f64, y: f64) {
            if !sole_wm_mode || !x.is_finite() || !y.is_finite() {
                return;
            }
            #[cfg(not(test))]
            // SAFETY: Strictly gated on Full Shell Mode (`sole_wm_mode == true`) and `not(test)`.
            unsafe {
                let _ = CGWarpMouseCursorPosition(CGPoint { x, y });
            }
        }
    }

    // ----------------------------------------- In-process NSWindow control ---

    #[link(name = "WebKit", kind = "framework")]
    unsafe extern "C" {}

    use objc2::DefinedClass;
    use objc2_app_kit::{NSAutoresizingMaskOptions as Mask, NSTextField, NSView};
    use objc2_foundation::{NSURL, NSURLRequest};

    objc2::define_class!(
        // SAFETY: NSWindow subclass overriding canBecomeKeyWindow/canBecomeMainWindow
        // so borderless embedded WKWebView windows accept keyboard input in the
        // URL bar and web content without rendering a duplicate macOS titlebar.
        #[unsafe(super(NSWindow))]
        #[thread_kind = MainThreadOnly]
        #[name = "WaycomposeWebKitWindow"]
        struct BorderlessWebKitWindow;

        impl BorderlessWebKitWindow {
            #[unsafe(method(canBecomeKeyWindow))]
            fn can_become_key_window(&self) -> bool {
                true
            }

            #[unsafe(method(canBecomeMainWindow))]
            fn can_become_main_window(&self) -> bool {
                true
            }
        }
    );

    objc2::define_class!(
        // SAFETY: NSView supports subclassing and the action uses the
        // standard AppKit sender signature on the main thread.
        #[unsafe(super(NSView))]
        #[thread_kind = MainThreadOnly]
        #[name = "WaycomposeBrowserView"]
        #[ivars = Retained<NSView>]
        struct BrowserView;

        impl BrowserView {
            #[unsafe(method(navigate:))]
            fn navigate(&self, sender: &NSTextField) {
                let _ = self.load(&sender.stringValue().to_string());
            }
        }
    );

    impl BrowserView {
        fn load(&self, value: &str) -> io::Result<()> {
            if !crate::kwin_ipc::valid_web_url(value) {
                return Err(io::ErrorKind::InvalidInput.into());
            }
            let url = NSURL::URLWithString(&NSString::from_str(value))
                .ok_or(io::ErrorKind::InvalidInput)?;
            let request = NSURLRequest::requestWithURL(&url);
            // SAFETY: The ivar always owns a WKWebView on the AppKit thread.
            let nav: *mut AnyObject = unsafe { msg_send![&**self.ivars(), loadRequest: &*request] };
            if nav.is_null() {
                return Err(io::Error::other("WebKit rejected navigation"));
            }
            Ok(())
        }

        fn install(mtm: MainThreadMarker, window: &NSWindow, url: &str) -> io::Result<()> {
            let frame = window
                .contentView()
                .ok_or(io::ErrorKind::NotFound)?
                .bounds();
            let mut page = frame;
            page.size.height = (page.size.height - 32.0).max(1.0);
            // SAFETY: WKWebView inherits NSView. The main thread initializes
            // it with WebKit's default media and content protection policy.
            let view: Retained<Self> = unsafe {
                let config: Retained<AnyObject> = msg_send![class!(WKWebViewConfiguration), new];
                let alloc: objc2::rc::Allocated<NSView> = msg_send![class!(WKWebView), alloc];
                let web: Retained<NSView> =
                    msg_send![alloc, initWithFrame: page, configuration: &*config];
                let this = Self::alloc(mtm).set_ivars(web);
                msg_send![super(this), initWithFrame: frame]
            };
            let field = NSTextField::textFieldWithString(&NSString::from_str(url), mtm);
            field.setFrame(NSRect::new(
                NSPoint::new(4.0, page.size.height + 4.0),
                NSSize::new((frame.size.width - 8.0).max(1.0), 24.0),
            ));
            field.setAutoresizingMask(Mask::ViewWidthSizable | Mask::ViewMinYMargin);
            // SAFETY: The parent outlives its field and implements navigate:.
            unsafe {
                field.setTarget(Some(&view));
                field.setAction(Some(objc2::sel!(navigate:)));
            }
            view.ivars()
                .setAutoresizingMask(Mask::ViewWidthSizable | Mask::ViewHeightSizable);
            view.addSubview(view.ivars());
            view.addSubview(&field);
            window.setContentView(Some(&view));
            window.makeFirstResponder(Some(view.ivars()));
            view.load(url)
        }
    }

    fn create_browser(
        url: &str,
        display: DisplayGeometry,
        rect: MacRect,
    ) -> io::Result<OwnedTestCocoaWindow> {
        struct Request<'a> {
            url: &'a str,
            display: DisplayGeometry,
            rect: MacRect,
            result: io::Result<OwnedTestCocoaWindow>,
        }
        extern "C" fn create(ctx: *mut c_void) {
            // SAFETY: Synchronous main-queue dispatch borrows this request exclusively.
            let req = unsafe { &mut *ctx.cast::<Request<'_>>() };
            let Some(mtm) = MainThreadMarker::new() else {
                return;
            };
            let owned = OwnedTestCocoaWindow::create_on_main_thread(
                mtm,
                "Safari WebKit (Embedded)",
                WEBKIT_ID,
                req.rect,
                req.display,
            );
            // SAFETY: owned holds the retained NSWindow and this is the main thread.
            let window = unsafe { &*(owned.window_ptr as *const NSWindow) };
            req.result = BrowserView::install(mtm, window, req.url).map(|()| owned);
        }
        let mut req = Request {
            url,
            display,
            rect,
            result: Err(io::Error::other("no AppKit thread")),
        };
        let ptr = std::ptr::from_mut(&mut req).cast();
        if MainThreadMarker::new().is_some() {
            create(ptr);
        } else {
            // SAFETY: dispatch_sync_f completes before req or url can be dropped.
            unsafe { dispatch_sync_f(&_dispatch_main_q, ptr, create) };
        }
        req.result
    }

    /// Shared state for a real self-owned Cocoa `NSWindow` (`--test-cocoa-window`).
    /// Controlled directly via AppKit on the main thread without needing TCC
    /// Accessibility consent.
    pub struct OwnedTestCocoaWindow {
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: String,
        title: String,
        display: DisplayGeometry,
        window_ptr: usize,
        crop_top: f64,
        state: Arc<Mutex<OwnedWindowState>>,
    }

    struct OwnedWindowState {
        quartz_rect: MacRect,
        minimized: bool,
        active: bool,
        closed: bool,
    }

    // SAFETY: All AppKit calls on `window_ptr` are dispatched synchronously to `_dispatch_main_q`.
    unsafe impl Send for OwnedTestCocoaWindow {}

    impl OwnedTestCocoaWindow {
        /// Must be called on macOS main thread after `NSApplication::sharedApplication`.
        pub fn create_on_main_thread(
            mtm: MainThreadMarker,
            title: &str,
            bundle_id: &str,
            initial_quartz: MacRect,
            display: DisplayGeometry,
        ) -> Self {
            let is_webkit = bundle_id == WEBKIT_ID;
            let app = NSApplication::sharedApplication(mtm);
            // Keep embedded borderless WKWebView windows in Accessory activation
            // policy so the bridge daemon never creates a Dock icon or macOS
            // menu bar that can disrupt a fullscreen host compositor window.
            app.setActivationPolicy(if is_webkit {
                NSApplicationActivationPolicy::Accessory
            } else {
                NSApplicationActivationPolicy::Regular
            });

            let cocoa = display.quartz_to_cocoa(initial_quartz);
            let frame = NSRect::new(
                NSPoint::new(cocoa.x, cocoa.y),
                NSSize::new(cocoa.width.max(100.0), cocoa.height.max(80.0)),
            );
            // Embedded WKWebView runs borderless inside the KDE/GNOME window
            // frame (keeping its own in-view URL bar without a duplicate macOS
            // titlebar). `--test-cocoa-window` keeps a standard titled frame.
            let style = if is_webkit {
                NSWindowStyleMask::Borderless
            } else {
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Miniaturizable
                    | NSWindowStyleMask::Resizable
            };
            // SAFETY: The main-thread marker authorizes AppKit allocation and the initializer consumes it.
            let window: Retained<NSWindow> = if is_webkit {
                unsafe {
                    let alloc: objc2::rc::Allocated<BorderlessWebKitWindow> =
                        BorderlessWebKitWindow::alloc(mtm);
                    let w: Retained<BorderlessWebKitWindow> = msg_send![
                        alloc,
                        initWithContentRect: frame,
                        styleMask: style,
                        backing: NSBackingStoreType::Buffered,
                        defer: false
                    ];
                    Retained::into_super(w)
                }
            } else {
                unsafe {
                    NSWindow::initWithContentRect_styleMask_backing_defer(
                        NSWindow::alloc(mtm),
                        frame,
                        style,
                        NSBackingStoreType::Buffered,
                        false,
                    )
                }
            };
            // SAFETY: The newly created window is main-thread owned and retained by Rust.
            unsafe { window.setReleasedWhenClosed(false) };
            window.setTitle(&NSString::from_str(title));
            if is_webkit {
                window.setHasShadow(false);
                window.setLevel(0);
                window.orderFrontRegardless();
            } else {
                window.makeKeyAndOrderFront(None);
            }

            let crop_top = if is_webkit || !crate::geometry::mac_crop_titlebar_enabled() {
                0.0
            } else {
                crate::geometry::DEFAULT_MACOS_TITLEBAR_PT
            };
            let wn = window.windowNumber();
            let cg_window_id = u32::try_from(wn)
                .ok()
                .filter(|&n| n > 0)
                .unwrap_or(0x7fff_0001);
            let raw_ptr = Retained::into_raw(window) as usize;
            let _ = NSScreen::mainScreen(mtm);

            Self {
                cg_window_id,
                host_pid: std::process::id() as i32,
                bundle_id: bundle_id.to_string(),
                title: title.to_string(),
                display,
                window_ptr: raw_ptr,
                crop_top,
                state: Arc::new(Mutex::new(OwnedWindowState {
                    quartz_rect: initial_quartz,
                    minimized: false,
                    active: true,
                    closed: false,
                })),
            }
        }

        pub fn cg_window_id(&self) -> u32 {
            self.cg_window_id
        }

        pub fn host_pid(&self) -> i32 {
            self.host_pid
        }

        pub fn info(&self) -> Option<NativeWindowInfo> {
            let st = self.state.lock().ok()?;
            if st.closed {
                return None;
            }
            Some(NativeWindowInfo {
                cg_window_id: self.cg_window_id,
                host_pid: self.host_pid,
                bundle_id: self.bundle_id.clone(),
                title: self.title.clone(),
                quartz_rect: st.quartz_rect,
                crop_top: self.crop_top,
                on_screen: !st.minimized,
                minimized: st.minimized,
                active: st.active,
                ..NativeWindowInfo::default()
            })
        }

        fn run_on_main<F: FnOnce(&NSWindow) + Send>(&self, f: F) {
            if MainThreadMarker::new().is_some() {
                // SAFETY: The window is retained until Drop and this access runs on the main thread.
                let win = unsafe { &*(self.window_ptr as *const NSWindow) };
                f(win);
                return;
            }
            struct Ctx<F> {
                ptr: usize,
                f: Option<F>,
            }
            extern "C" fn trampoline<F: FnOnce(&NSWindow)>(ctx: *mut c_void) {
                // SAFETY: dispatch_sync_f borrows the stack context exclusively until this callback returns.
                let ctx = unsafe { &mut *(ctx as *mut Ctx<F>) };
                if let Some(f) = ctx.f.take() {
                    // SAFETY: The window is retained until Drop and this access runs on the main thread.
                    let win = unsafe { &*(ctx.ptr as *const NSWindow) };
                    f(win);
                }
            }
            let mut ctx = Ctx {
                ptr: self.window_ptr,
                f: Some(f),
            };
            // SAFETY: Synchronous dispatch keeps the stack context live through the trampoline.
            unsafe {
                dispatch_sync_f(
                    &_dispatch_main_q,
                    (&mut ctx as *mut Ctx<F>).cast::<c_void>(),
                    trampoline::<F>,
                );
            }
        }

        pub fn set_display(&mut self, display: DisplayGeometry) {
            self.display = display;
        }

        pub fn apply_quartz_geometry(&self, quartz: MacRect) {
            let cocoa = self.display.quartz_to_cocoa(quartz);
            self.run_on_main(|win| {
                let frame = NSRect::new(
                    NSPoint::new(cocoa.x, cocoa.y),
                    NSSize::new(cocoa.width.max(1.0), cocoa.height.max(1.0)),
                );
                win.setFrame_display(frame, true);
            });
            if let Ok(mut st) = self.state.lock() {
                st.quartz_rect = quartz;
            }
        }

        pub fn apply_minimized(&self, minimized: bool) {
            self.run_on_main(|win| {
                if minimized {
                    win.miniaturize(None);
                } else {
                    win.deminiaturize(None);
                }
            });
            if let Ok(mut st) = self.state.lock() {
                st.minimized = minimized;
            }
        }

        pub fn apply_raise(&self) {
            self.run_on_main(|win| {
                // Keep embedded/test Cocoa window strictly at NSNormalWindowLevel (0)
                // so it stays beneath Waycompose's level-3 hole-punched desktop
                // canvas while ordering to the top of level 0.
                win.setLevel(0);
                win.orderFrontRegardless();
                win.makeKeyWindow();
            });
            if let Ok(mut st) = self.state.lock() {
                st.active = true;
            }
        }

        pub fn apply_close(&self) {
            self.run_on_main(|win| {
                win.close();
            });
            if let Ok(mut st) = self.state.lock() {
                st.closed = true;
            }
        }
    }

    impl Drop for OwnedTestCocoaWindow {
        fn drop(&mut self) {
            let raw = std::mem::take(&mut self.window_ptr);
            if raw == 0 {
                return;
            }
            extern "C" fn close_and_release_window(ptr: *mut c_void) {
                // SAFETY: Drop transfers the one retained window reference to this main-thread callback.
                if let Some(window) = unsafe { Retained::<NSWindow>::from_raw(ptr.cast()) } {
                    window.close();
                    drop(window);
                }
            }
            if MainThreadMarker::new().is_some() {
                close_and_release_window(raw as *mut c_void);
            } else {
                // Dispatch asynchronously onto `_dispatch_main_q` so dropping from
                // a worker thread while the main thread is joining cannot deadlock,
                // while still closing and releasing the `NSWindow` on the main thread.
                // SAFETY: The callback takes ownership of the retained window on the main queue.
                unsafe {
                    dispatch_async_f(
                        &_dispatch_main_q,
                        raw as *mut c_void,
                        close_and_release_window,
                    );
                }
            }
        }
    }

    /// Hybrid macOS backend: drives in-process [`OwnedTestCocoaWindow`] directly
    /// via AppKit and delegates external macOS app windows to [`MacOsAxBackend`].
    pub struct HybridMacBackend {
        ax: MacOsAxBackend,
        owned: HashMap<u32, OwnedTestCocoaWindow>,
    }

    impl HybridMacBackend {
        pub fn new(primary_screen_height: f64, owned_test_window: Option<OwnedTestCocoaWindow>) -> Self {
            Self::with_sidecar_candidates(
                primary_screen_height,
                owned_test_window,
                crate::screencapture::resolve_sidecar_socket_candidates(None, None),
            )
        }

        pub fn with_sidecar_candidates(
            primary_screen_height: f64,
            owned_test_window: Option<OwnedTestCocoaWindow>,
            sidecar_candidates: Vec<PathBuf>,
        ) -> Self {
            Self {
                ax: MacOsAxBackend::with_sidecar_candidates(
                    primary_screen_height,
                    sidecar_candidates,
                ),
                owned: owned_test_window
                    .into_iter()
                    .map(|w| (w.cg_window_id(), w))
                    .collect(),
            }
        }

        fn matches_owned(&self, cg_window_id: u32) -> Option<&OwnedTestCocoaWindow> {
            self.owned.get(&cg_window_id)
        }
    }

    impl MacWindowBackend for HybridMacBackend {
        fn watch_bundle(&mut self, bundle: &str) {
            self.ax.watch_bundle(bundle);
        }

        fn open_webkit(
            &mut self,
            url: &str,
            display: DisplayGeometry,
            rect: crate::geometry::Rect,
        ) -> io::Result<u32> {
            let window = create_browser(url, display, display.kwin_to_quartz(rect))?;
            let id = window.cg_window_id();
            window.apply_quartz_geometry(crate::geometry::apply_crop_top_to_quartz(
                display.kwin_to_quartz(rect),
                window.crop_top,
            ));
            self.owned.insert(id, window);
            Ok(id)
        }

        fn accessibility_status(&self) -> AccessibilityStatus {
            self.ax.accessibility_status()
        }

        fn list_windows(
            &self,
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let mut list = self.ax.list_windows(filter_pids, filter_bundles)?;
            list.retain(|info| !self.owned.contains_key(&info.cg_window_id));
            list.extend(self.owned.values().filter_map(OwnedTestCocoaWindow::info));

            Ok(list)
        }

        fn is_in_process_window(&self, cg_window_id: u32) -> bool {
            self.matches_owned(cg_window_id).is_some()
        }

        fn query_tracked_windows(
            &self,
            tracked_ids: &[u32],
            filter_pids: &[i32],
            filter_bundles: &[String],
        ) -> io::Result<Vec<NativeWindowInfo>> {
            let mut external_ids = Vec::new();
            let mut out = Vec::new();
            for &wid in tracked_ids {
                if let Some(owned) = self.matches_owned(wid) {
                    if let Some(info) = owned.info() {
                        out.push(info);
                    }
                } else {
                    external_ids.push(wid);
                }
            }
            if !external_ids.is_empty() {
                out.extend(self.ax.query_tracked_windows(
                    &external_ids,
                    filter_pids,
                    filter_bundles,
                )?);
            }
            Ok(out)
        }

        fn set_geometry(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            quartz_rect: MacRect,
        ) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_quartz_geometry(quartz_rect);
                return Ok(());
            }
            self.ax.set_geometry(cg_window_id, host_pid, quartz_rect)
        }

        fn set_minimized(
            &mut self,
            cg_window_id: u32,
            host_pid: i32,
            minimized: bool,
        ) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_minimized(minimized);
                return Ok(());
            }
            self.ax.set_minimized(cg_window_id, host_pid, minimized)
        }

        fn raise_and_focus(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(owned) = self.matches_owned(cg_window_id) {
                owned.apply_raise();
                return Ok(());
            }
            self.ax.raise_and_focus(cg_window_id, host_pid)
        }

        fn close_window(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
            if let Some(owned) = self.owned.remove(&cg_window_id) {
                owned.apply_close();
                return Ok(());
            }
            self.ax.close_window(cg_window_id, host_pid)
        }

        fn window_crop_top(&self, cg_window_id: u32, host_pid: i32) -> f64 {
            if let Some(window) = self.matches_owned(cg_window_id) {
                return window.crop_top;
            }
            self.ax.window_crop_top(cg_window_id, host_pid)
        }

        fn window_size_constraints(
            &self,
            cg_window_id: u32,
            host_pid: i32,
        ) -> Option<WindowSizeConstraints> {
            if self.matches_owned(cg_window_id).is_some() {
                return Some(WindowSizeConstraints::default());
            }
            self.ax.window_size_constraints(cg_window_id, host_pid)
        }

        fn is_draggable_titlebar_point(
            &self,
            cg_window_id: u32,
            host_pid: i32,
            local_x: f64,
            local_y: f64,
        ) -> bool {
            self.ax
                .is_draggable_titlebar_point(cg_window_id, host_pid, local_x, local_y)
        }

        fn watch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            self.ax.watch_pid(host_pid)
        }

        fn unwatch_pid(&mut self, host_pid: i32) -> io::Result<()> {
            self.ax.unwatch_pid(host_pid)
        }

        fn event_fd(&self) -> Option<RawFd> {
            self.ax.event_fd()
        }

        fn drain_events(&mut self) -> Vec<MacOsEvent> {
            self.ax.drain_events()
        }

        fn set_display_geometry(&mut self, display: DisplayGeometry) {
            for win in self.owned.values_mut() {
                win.set_display(display);
            }
        }

        fn query_host_desktop_origin(&self, target: &str) -> Option<(f64, f64, f64, Option<i32>)> {
            self.ax.query_host_desktop_origin(target)
        }

        fn get_menubar(&self, host_pid: i32) -> io::Result<Vec<MenuNode>> {
            self.ax.get_menubar(host_pid)
        }

        fn press_menu_item(&mut self, host_pid: i32, path: &[u32]) -> io::Result<()> {
            self.ax.press_menu_item(host_pid, path)
        }

        fn list_running_apps(&self) -> io::Result<Vec<RunningAppInfo>> {
            self.ax.list_running_apps()
        }

        fn quit_app(&mut self, pid: i32, force: bool) -> io::Result<()> {
            self.ax.quit_app(pid, force)
        }

        fn reopen_app(&mut self, bundle_id: &str) -> io::Result<()> {
            self.ax.reopen_app(bundle_id)
        }

        fn activate_app(&mut self, pid: i32) -> io::Result<()> {
            self.ax.activate_app(pid)
        }

        fn find_session_pids(&self, session_id: &str) -> Vec<i32> {
            self.ax.find_session_pids(session_id)
        }

        fn is_pid_alive(&self, pid: i32) -> bool {
            self.ax.is_pid_alive(pid)
        }

        fn signal_pid(&mut self, pid: i32, sig: i32) -> io::Result<()> {
            self.ax.signal_pid(pid, sig)
        }

        fn tcc_permissions_status(&self) -> io::Result<TccPermissionsStatus> {
            self.ax.tcc_permissions_status()
        }

        fn open_permission_settings(&self, permission: &str) -> io::Result<()> {
            self.ax.open_permission_settings(permission)
        }

        fn ensure_virtual_stage(&self) -> Option<VirtualStageBounds> {
            self.ax.ensure_virtual_stage()
        }

        fn release_virtual_stage(&self) {
            self.ax.release_virtual_stage()
        }

        fn update_glass_backdrop(&mut self, params: &GlassBackdropParams) -> io::Result<()> {
            self.ax.update_glass_backdrop(params)
        }

        fn clear_glass_backdrop(&mut self, cg_window_id: u32) {
            self.ax.clear_glass_backdrop(cg_window_id)
        }

        fn capture_host_backdrop_region(
            &self,
            target: &str,
            quartz_rect: MacRect,
            sample_ring_only: bool,
        ) -> Option<HostBackdropPixels> {
            self.ax
                .capture_host_backdrop_region(target, quartz_rect, sample_ring_only)
        }

        fn frontmost_app_pid(&self) -> Option<i32> {
            self.ax.frontmost_app_pid()
        }

        fn activate_compositor_face(&self, target: &str) -> bool {
            self.ax.activate_compositor_face(target)
        }

        fn set_focus_sync_hosted_pid(&self, pid: i32, target: &str) {
            self.ax.set_focus_sync_hosted_pid(pid, target)
        }

        fn primary_display_visible_origin(&self) -> (f64, f64) {
            self.ax.primary_display_visible_origin()
        }

        fn warp_cursor_if_sole_wm(&self, sole_wm_mode: bool, x: f64, y: f64) {
            self.ax.warp_cursor_if_sole_wm(sole_wm_mode, x, y);
        }

        fn restart_helper(&mut self) -> io::Result<()> {
            self.ax.restart_helper()
        }

        fn poll_sidecar_reconnect(&mut self) -> bool {
            self.ax.poll_sidecar_reconnect()
        }

        fn is_sidecar_connected(&self) -> bool {
            self.ax.is_sidecar_connected()
        }

        fn helper_restart_wait_delay(&self) -> Duration {
            self.ax.helper_restart_wait_delay()
        }
    }
}

#[cfg(target_os = "macos")]
pub use macos_impl::{
    HybridMacBackend, MacOsAxBackend, OwnedTestCocoaWindow, primary_display_geometry,
};

#[cfg(test)]
mod sidecar_ax_tests {
    use super::*;
    use std::os::fd::BorrowedFd;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::AtomicU64;

    fn temp_sock(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(1);
        let n = SEQ.fetch_add(1, Ordering::SeqCst);
        std::env::temp_dir().join(format!(
            "wc-bridge-ax-sidecar-{}-{}-{n}.sock",
            std::process::id(),
            tag
        ))
    }

    #[test]
    fn sidecar_ax_delegates_all_ops_and_streams_events_to_event_fd() {
        let sock_path = temp_sock("full");
        let _ = std::fs::remove_file(&sock_path);
        let listener = UnixListener::bind(&sock_path).unwrap();

        let recorded_ops = Arc::new(Mutex::new(Vec::<String>::new()));
        let sub_writer: Arc<Mutex<Option<UnixStream>>> = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));

        let ops_srv = Arc::clone(&recorded_ops);
        let sub_srv = Arc::clone(&sub_writer);
        let stop_srv = Arc::clone(&stop);
        let srv_path = sock_path.clone();
        let server = thread::spawn(move || {
            let _ = listener.set_nonblocking(false);
            while !stop_srv.load(Ordering::Acquire) {
                let Ok((stream, _)) = listener.accept() else {
                    break;
                };
                if stop_srv.load(Ordering::Acquire) {
                    break;
                }
                let ops_conn = Arc::clone(&ops_srv);
                let sub_conn = Arc::clone(&sub_srv);
                thread::spawn(move || {
                    let Ok(write_stream) = stream.try_clone() else {
                        return;
                    };
                    let mut reader = BufReader::new(stream);
                    let mut line = String::new();
                    while reader.read_line(&mut line).unwrap_or(0) > 0 {
                        let trimmed = line.trim().to_string();
                        line.clear();
                        let Ok(JsonValue::Object(req)) = parse_json(&trimmed) else {
                            continue;
                        };
                        let op = req
                            .get("op")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("")
                            .to_string();
                        ops_conn.lock().unwrap().push(op.clone());
                        let mut out = write_stream.try_clone().unwrap();
                        match op.as_str() {
                            "ax_status" => {
                                let _ = out.write_all(
                                    b"{\"ok\":true,\"trusted\":true,\"detail\":\"WaycomposeHardwareHelper.app\"}\n",
                                );
                            }
                            "ax_list_windows" | "ax_query_tracked_windows" => {
                                let _ = out.write_all(
                                    b"{\"ok\":true,\"windows\":[{\"cg_window_id\":555,\"host_pid\":9001,\"bundle_id\":\"com.apple.Safari\",\"title\":\"Real Unredacted Title\",\"x\":10,\"y\":20,\"width\":1200,\"height\":800,\"crop_top\":38,\"on_screen\":true,\"minimized\":false,\"active\":true}]}\n",
                                );
                            }
                            "ax_window_crop_top" => {
                                let _ = out.write_all(b"{\"ok\":true,\"crop_top\":38.0}\n");
                            }
                            "ax_subscribe" => {
                                let _ = out.write_all(b"{\"ok\":true}\n");
                                let _ = out.flush();
                                *sub_conn.lock().unwrap() = Some(out);
                                continue;
                            }
                            "ax_unsubscribe" => {
                                let _ = out.write_all(b"{\"ok\":true}\n");
                                let _ = out.flush();
                                *sub_conn.lock().unwrap() = None;
                                break;
                            }
                            "virtual_display_ensure" => {
                                let _ = out.write_all(
                                    b"{\"ok\":true,\"available\":true,\"display_id\":888,\"x\":1920,\"y\":0,\"w\":1920,\"h\":1200,\"scale\":2}\n",
                                );
                            }
                            "virtual_display_release" => {
                                let _ = out.write_all(b"{\"ok\":true}\n");
                            }
                            "frontmost_app" => {
                                let _ = out.write_all(
                                    b"{\"ok\":true,\"pid\":9001,\"bundle_id\":\"com.apple.Safari\"}\n",
                                );
                            }
                            "activate_face_for_target" | "activate_app" => {
                                let _ = out.write_all(b"{\"ok\":true,\"activated\":true}\n");
                            }
                            "set_focus_sync_hosted_pid" => {
                                let _ = out.write_all(b"{\"ok\":true,\"pid\":9001}\n");
                            }
                            _ => {
                                let _ = out.write_all(b"{\"ok\":true}\n");
                            }
                        }
                        let _ = out.flush();
                    }
                });
            }
            let _ = std::fs::remove_file(&srv_path);
        });

        let mut fallback = MockMacWindowBackend::new();
        fallback.trusted = false;
        let mut backend =
            SidecarMacWindowBackend::new(fallback, vec![sock_path.clone()]).unwrap();

        assert!(backend.is_sidecar_subscribed());
        let status = backend.accessibility_status();
        assert!(status.trusted);
        assert!(status.detail.contains("WaycomposeHardwareHelper.app"));

        let listed = backend.list_windows(&[9001], &[]).unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].title, "Real Unredacted Title");

        let tracked = backend.query_tracked_windows(&[555], &[], &[]).unwrap();
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].cg_window_id, 555);

        backend
            .set_geometry(555, 9001, MacRect::new(100.0, 200.0, 640.0, 480.0))
            .unwrap();
        backend.set_minimized(555, 9001, true).unwrap();
        backend.raise_and_focus(555, 9001).unwrap();
        backend.close_window(555, 9001).unwrap();
        assert!((backend.window_crop_top(555, 9001) - 0.0).abs() < 1e-6);
        assert!((listed[0].crop_top - 0.0).abs() < 1e-6);
        backend.watch_pid(9001).unwrap();
        backend.unwatch_pid(9001).unwrap();
        let stage = backend
            .ensure_virtual_stage()
            .expect("sidecar virtual stage must be returned");
        assert_eq!(stage.display_id, 888);
        assert_eq!(stage.x, 1920.0);
        assert_eq!(stage.w, 1920.0);
        assert_eq!(stage.h, 1200.0);
        assert_eq!(stage.scale, 2.0);
        assert_eq!(backend.frontmost_app_pid(), Some(9001));
        assert!(backend.activate_compositor_face("kwin"));
        assert!(backend.activate_compositor_face("cosmic"));
        backend.activate_app(9001).unwrap();
        backend.set_focus_sync_hosted_pid(9001, "kwin");
        backend.release_virtual_stage();
        assert!(
            backend.fallback().commands.is_empty(),
            "commands must go to sidecar, not local fallback"
        );

        // Push a live AX event over the sidecar stream and verify event_fd() wakes immediately.
        let fd = backend.event_fd().expect("sidecar event_fd must be present");
        {
            let mut guard = sub_writer.lock().unwrap();
            let stream = guard.as_mut().expect("ax_subscribe writer must be connected");
            stream
                .write_all(
                    b"{\"event\":\"ax_event\",\"kind\":\"WindowMoved\",\"cg_window_id\":555,\"host_pid\":9001,\"x\":33,\"y\":44,\"width\":640,\"height\":480}\n",
                )
                .unwrap();
            stream
                .write_all(
                    b"{\"event\":\"ax_event\",\"kind\":\"AppActivated\",\"host_pid\":9001,\"bundle_id\":\"com.apple.Safari\"}\n",
                )
                .unwrap();
            stream.flush().unwrap();
        }

        // Wait on event_fd() using poll_fds (0% CPU wakeup).
        // SAFETY: `fd` belongs to `backend`'s live WakePipe for the duration of poll.
        let mut pfds = [wc_unix_ipc::PollEntry::new(
            unsafe { BorrowedFd::borrow_raw(fd) },
            libc::POLLIN,
        )];
        let ready = wc_unix_ipc::poll_fds(&mut pfds, 2000).unwrap();
        assert!(ready > 0 && (pfds[0].revents & libc::POLLIN) != 0);

        let mut received = Vec::new();
        for _ in 0..40 {
            received.extend(backend.drain_events());
            if received.len() >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            received,
            vec![
                MacOsEvent::WindowMoved {
                    cg_window_id: 555,
                    host_pid: 9001,
                    quartz_rect: MacRect::new(33.0, 44.0, 640.0, 480.0),
                },
                MacOsEvent::AppActivated {
                    host_pid: 9001,
                    bundle_id: "com.apple.Safari".to_string(),
                },
            ]
        );

        drop(backend);
        stop.store(true, Ordering::Release);
        let _ = UnixStream::connect(&sock_path);
        let _ = server.join();
    }

    #[test]
    fn sidecar_ax_falls_back_cleanly_when_socket_is_absent() {
        let missing = temp_sock("missing");
        let mut fallback = MockMacWindowBackend::new();
        fallback.trusted = true;
        fallback.insert_window(NativeWindowInfo {
            cg_window_id: 77,
            host_pid: 1234,
            bundle_id: "org.waycompose.test".into(),
            title: "Local Fallback".into(),
            quartz_rect: MacRect::new(0.0, 0.0, 400.0, 300.0),
            crop_top: 28.0,
            on_screen: true,
            minimized: false,
            active: false,
            ..NativeWindowInfo::default()
        });

        let mut backend = SidecarMacWindowBackend::new(fallback, vec![missing]).unwrap();
        assert!(!backend.is_sidecar_subscribed());
        assert!(backend.accessibility_status().trusted);
        assert_eq!(backend.list_windows(&[], &[]).unwrap().len(), 1);
        backend
            .set_geometry(77, 1234, MacRect::new(5.0, 6.0, 400.0, 300.0))
            .unwrap();
        backend.watch_pid(1234).unwrap();
        assert!(backend.fallback().watched_pids.contains(&1234));
        assert_eq!(backend.fallback().commands.len(), 1);
        assert!((backend.window_crop_top(77, 1234) - 0.0).abs() < 1e-6);
    }

    #[test]
    fn tcc_permissions_status_includes_camera_with_backward_compat_default() {
        assert!(is_valid_tcc_permission("camera"));
        assert!(ALLOWED_TCC_PERMISSIONS.contains(&"camera"));

        // Older sidecar JSON omitting "camera" defaults to NotDetermined.
        let legacy_val = parse_json(
            r#"{"accessibility":"granted","screen_recording":"granted","location":"granted","bluetooth":"granted","helper_app_path":"/Applications/WaycomposeHardwareHelper.app"}"#,
        )
        .unwrap();
        let legacy = TccPermissionsStatus::from_json_obj(legacy_val.as_object().unwrap());
        assert_eq!(legacy.camera, TccPermissionState::NotDetermined);
        assert!(!legacy.is_all_granted());
        assert!(!legacy.missing_critical());
        assert_eq!(legacy.missing_permissions(), vec!["camera"]);

        // Explicit camera=granted satisfies all_granted and round-trips via to_json().
        let full_val = parse_json(
            r#"{"accessibility":"granted","screen_recording":"granted","location":"granted","bluetooth":"granted","camera":"granted","helper_app_path":"/Applications/WaycomposeHardwareHelper.app"}"#,
        )
        .unwrap();
        let full = TccPermissionsStatus::from_json_obj(full_val.as_object().unwrap());
        assert_eq!(full.camera, TccPermissionState::Granted);
        assert!(full.is_all_granted());
        assert!(full.missing_permissions().is_empty());
        assert!(full.to_json().contains("\"camera\":\"granted\""));
    }

    fn build_kern_procargs2_buffer(
        exec_path: &str,
        exec_nul_pad: usize,
        argv: &[&str],
        env_nul_pad: usize,
        envp: &[&str],
    ) -> Vec<u8> {
        let mut buf = Vec::new();
        buf.extend_from_slice(&(argv.len() as i32).to_ne_bytes());
        buf.extend_from_slice(exec_path.as_bytes());
        buf.push(0);
        buf.resize(buf.len() + exec_nul_pad, 0);
        for arg in argv {
            buf.extend_from_slice(arg.as_bytes());
            buf.push(0);
        }
        buf.resize(buf.len() + env_nul_pad, 0);
        for env in envp {
            buf.extend_from_slice(env.as_bytes());
            buf.push(0);
        }
        buf.push(0);
        buf
    }

    #[test]
    fn parse_kern_procargs2_env_extracts_exact_wc_session_id_and_rejects_mismatches() {
        let buf = build_kern_procargs2_buffer(
            "/Applications/TextEdit.app/Contents/MacOS/TextEdit",
            5, // realistic pointer-alignment NUL padding
            &[
                "/Applications/TextEdit.app/Contents/MacOS/TextEdit",
                "-psn_0_12345",
            ],
            2,
            &[
                "HOME=/Users/alice",
                "WC_SESSION_ID=session-abc-123",
                "PATH=/usr/bin:/bin",
                "EXTRA=a=b=c",
            ],
        );

        let envs = parse_kern_procargs2_env(&buf);
        assert_eq!(
            envs,
            vec![
                ("HOME".to_string(), "/Users/alice".to_string()),
                ("WC_SESSION_ID".to_string(), "session-abc-123".to_string()),
                ("PATH".to_string(), "/usr/bin:/bin".to_string()),
                ("EXTRA".to_string(), "a=b=c".to_string()),
            ]
        );
        assert!(kern_procargs2_env_matches(
            &buf,
            WC_SESSION_ID_ENV,
            "session-abc-123"
        ));
        // Non-matching value or prefix/substring must NOT match.
        assert!(!kern_procargs2_env_matches(
            &buf,
            WC_SESSION_ID_ENV,
            "session-abc"
        ));
        assert!(!kern_procargs2_env_matches(
            &buf,
            WC_SESSION_ID_ENV,
            "session-other"
        ));
        // Empty key or empty value must NEVER match.
        assert!(!kern_procargs2_env_matches(&buf, WC_SESSION_ID_ENV, ""));
        assert!(!kern_procargs2_env_matches(&buf, "", "session-abc-123"));

        // An argv entry containing `WC_SESSION_ID=...` (like `/usr/bin/open --env WC_SESSION_ID=...`)
        // must NEVER false-match as an envp variable!
        let open_argv_buf = build_kern_procargs2_buffer(
            "/usr/bin/open",
            3,
            &[
                "/usr/bin/open",
                "--env",
                "WC_SESSION_ID=session-abc-123",
                "-b",
                "com.apple.TextEdit",
            ],
            0,
            &["HOME=/Users/alice"],
        );
        assert!(!kern_procargs2_env_matches(
            &open_argv_buf,
            WC_SESSION_ID_ENV,
            "session-abc-123"
        ));

        // Truncated or malformed buffers never panic and return empty.
        assert!(parse_kern_procargs2_env(&[]).is_empty());
        assert!(parse_kern_procargs2_env(&[1, 0, 0]).is_empty());
        assert!(parse_kern_procargs2_env(&(-1i32).to_ne_bytes()).is_empty());

        // `find_pids_with_env_var` rejects empty key/value unconditionally.
        assert!(find_pids_with_env_var(WC_SESSION_ID_ENV, "").is_empty());
        assert!(find_pids_with_env_var("", "session-abc-123").is_empty());

        // `/usr/bin/open` env arg helper.
        assert_eq!(
            build_open_env_args(Some("session-abc-123")),
            vec!["--env", "WC_SESSION_ID=session-abc-123"]
        );
        assert!(build_open_env_args(None).is_empty());
        assert!(build_open_env_args(Some("   ")).is_empty());
    }

    #[test]
    fn cosmic_host_window_matching_and_face_bundle_ranking() {
        assert_eq!(
            classify_host_desktop_window("cosmic", "COSMIC", "COSMIC Desktop"),
            (true, true)
        );
        assert_eq!(
            classify_host_desktop_window("cosmic", "Waycompose", "cosmic-comp"),
            (true, true)
        );
        assert_eq!(
            classify_host_desktop_window("cosmic", "GNOME", "GNOME Shell"),
            (true, false)
        );
        assert_eq!(
            classify_host_desktop_window("cosmic", "Safari", "Example"),
            (false, false)
        );

        assert_eq!(
            compositor_face_bundle_rank("cosmic", "org.waycompose.hl-app.cosmic"),
            Some(0)
        );
        assert_eq!(
            compositor_face_bundle_rank("cosmic", "org.waycompose.hl-app.waycompose"),
            Some(1)
        );
        assert_eq!(
            compositor_face_bundle_rank("cosmic", "org.waycompose.hl-app.gnome"),
            Some(2)
        );
        assert_eq!(
            compositor_face_bundle_rank("cosmic", "org.waycompose.hardware-helper"),
            None
        );
        assert_eq!(
            compositor_face_bundle_rank("cosmic", "com.apple.Safari"),
            None
        );
    }

    #[test]
    fn classify_ax_titlebar_hit_rules_and_mock_backend() {
        // Draggable native macOS titlebar/toolbar hits inside 0..=64pt.
        assert!(classify_ax_titlebar_hit("AXWindow", None, false, 12.0));
        assert!(classify_ax_titlebar_hit("AXToolbar", None, false, 36.0));
        assert!(classify_ax_titlebar_hit("AXStaticText", None, false, 16.0));
        assert!(classify_ax_titlebar_hit("AXGroup", None, false, 24.0));
        assert!(classify_ax_titlebar_hit("AXToolbar", None, false, 0.0));
        assert!(classify_ax_titlebar_hit("AXToolbar", None, false, 64.0));

        // Reject interactive controls (traffic lights, URL bar, tabs, toolbar buttons, content).
        assert!(!classify_ax_titlebar_hit("AXButton", Some("AXCloseButton"), true, 14.0));
        assert!(!classify_ax_titlebar_hit("AXButton", Some("AXMinimizeButton"), true, 14.0));
        assert!(!classify_ax_titlebar_hit("AXButton", Some("AXFullScreenButton"), true, 14.0));
        assert!(!classify_ax_titlebar_hit("AXButton", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXTextField", Some("AXSearchField"), false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXTextField", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXRadioButton", Some("AXTabButton"), true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXRadioButton", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXTabGroup", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXWebArea", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXScrollArea", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXSegmentedControl", None, false, 20.0));
        assert!(!classify_ax_titlebar_hit("AXPopUpButton", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXMenuButton", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXLink", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXImage", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXImage", None, false, 20.0));
        // Interactive AXGroup / AXStaticText with AXPress action is NOT draggable.
        assert!(!classify_ax_titlebar_hit("AXGroup", None, true, 20.0));
        assert!(!classify_ax_titlebar_hit("AXStaticText", None, true, 20.0));
        // Subrole override rejects interactive subrole even on AXGroup.
        assert!(!classify_ax_titlebar_hit("AXGroup", Some("AXTabButton"), false, 20.0));

        // Reject outside 0..=64pt titlebar band and non-finite coordinates.
        assert!(!classify_ax_titlebar_hit("AXWindow", None, false, 64.1));
        assert!(!classify_ax_titlebar_hit("AXToolbar", None, false, 100.0));
        assert!(!classify_ax_titlebar_hit("AXWindow", None, false, -1.0));
        assert!(!classify_ax_titlebar_hit("AXWindow", None, false, f64::NAN));

        // MockMacWindowBackend supports pluggable draggable-region hit-testing and fast-rejects > 64pt.
        let mut mock = MockMacWindowBackend::new();
        assert!(!mock.is_draggable_titlebar_point(10, 42, 200.0, 14.0));
        mock.draggable_titlebar_checker = Some(Arc::new(|_wid, _pid, lx, ly| {
            // Traffic lights occupy x < 72; remaining top 38pt is AXToolbar.
            if lx < 72.0 {
                classify_ax_titlebar_hit("AXButton", Some("AXCloseButton"), true, ly)
            } else {
                classify_ax_titlebar_hit("AXToolbar", None, false, ly)
            }
        }));
        assert!(!mock.is_draggable_titlebar_point(10, 42, 20.0, 14.0));
        assert!(mock.is_draggable_titlebar_point(10, 42, 200.0, 14.0));
        assert!(!mock.is_draggable_titlebar_point(10, 42, 200.0, 70.0));
    }

    #[test]
    fn border_ring_interpolation_replaces_interior_without_touching_edges() {
        let w = 6usize;
        let h = 6usize;
        let stride = w * 4;
        // Fill entire buffer with red (0, 0, 255, 255), then paint blue border (200, 100, 40, 255).
        let mut buf = vec![0u8; stride * h];
        for px in buf.chunks_exact_mut(4) {
            px.copy_from_slice(&[0, 0, 255, 255]);
        }
        for y in 0..h {
            for x in 0..w {
                if x == 0 || y == 0 || x == w - 1 || y == h - 1 {
                    let off = y * stride + x * 4;
                    buf[off..off + 4].copy_from_slice(&[200, 100, 40, 255]);
                }
            }
        }
        fill_backdrop_interior_from_border(&mut buf, w, h, stride);
        // Center pixel must now be reconstructed from the blue border, NOT the old red interior.
        let center = (3 * stride) + (3 * 4);
        assert_eq!(&buf[center..center + 4], &[200, 100, 40, 255]);
    }

    #[test]
    fn resolve_host_desktop_titlebar_inset_handles_notched_fullscreen_and_borderless() {
        let primary = MacRect::new(0.0, 0.0, 1512.0, 982.0);
        // 1. Standard fullscreen: 0pt inset.
        assert_eq!(
            resolve_host_desktop_titlebar_inset(primary, primary, None),
            0.0
        );
        // 2. Notched MacBook fullscreen (starts at y=37 below notch, reaches bottom 982): 0pt inset!
        let notched_fs = MacRect::new(0.0, 37.0, 1512.0, 945.0);
        assert_eq!(
            resolve_host_desktop_titlebar_inset(notched_fs, primary, None),
            0.0
        );
        // 3. Secondary display fullscreen at x=1512: 0pt inset!
        let secondary = MacRect::new(1512.0, 0.0, 2560.0, 1440.0);
        assert_eq!(
            resolve_host_desktop_titlebar_inset(secondary, secondary, None),
            0.0
        );
        // 4. Borderless windowed host where AX explicitly reports 0.0: preserve 0.0 (do NOT override with 28pt)!
        let windowed = MacRect::new(100.0, 80.0, 1200.0, 760.0);
        assert_eq!(
            resolve_host_desktop_titlebar_inset(windowed, primary, Some(0.0)),
            0.0
        );
        // 5. Titled windowed host with AX crop 28.0 or AX unavailable -> 28.0.
        assert_eq!(
            resolve_host_desktop_titlebar_inset(windowed, primary, Some(28.0)),
            28.0
        );
        assert_eq!(
            resolve_host_desktop_titlebar_inset(windowed, primary, None),
            crate::geometry::DEFAULT_MACOS_TITLEBAR_PT
        );
    }
}
