//! Pure-Rust Virtual KMS scanout presenter (`KmsPresenter`) for `wc-hl-manager`.
//!
//! Connects directly to `wc-compositor` over `AF_UNIX` speaking the raw Wayland
//! wire protocol (`wl_compositor`, `wl_shm`, `xdg_wm_base`,
//! `zwp_linux_dmabuf_v1`, `wl_seat`/`wl_keyboard`/`wl_pointer`) with zero
//! external Cargo crates:
//! - Presents `GemBacking::Prime` commits zero-copy via `zwp_linux_dmabuf_v1`
//!   (registering retained native host token fds on `<wayland_socket>.prime`).
//! - Presents `GemBacking::Dumb` commits via `wl_shm` pools backed by the
//!   unlinked host dumb-buffer fds in [`DrmBroker`].
//! - Updates the hardware cursor surface (`wl_pointer.set_cursor`) when the
//!   virtual KMS cursor plane changes.
//! - Translates `xdg_toplevel.configure(w, h)` into updated [`DrmModeInfo`]
//!   modes on [`DrmBroker`] plus `HOTPLUG=1` broadcasts on [`UeventBroker`].
//! - Forwards `wl_keyboard` and `wl_pointer` input events into [`EvdevBroker`].
//!
//! Blocks on a single `libc::poll` over `[wayland_fd, commit_wake_rfd,
//! stop_wake_rfd]` with timeout `-1` for 0.0% idle CPU usage.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use dwsl_drm::kms::{
    CRTC_ID, DRM_FORMAT_ABGR8888, DRM_FORMAT_ARGB8888, DRM_FORMAT_XBGR8888, DRM_FORMAT_XRGB8888,
    DrmModeInfo, GemBacking, KmsCommitSink, KmsOutputDesc, KmsScanoutCommit,
};

use crate::drm::{
    DrmBroker, create_nonblock_pipe, drain_wake_pipe, set_nonblock_cloexec, signal_wake_pipe,
};
use crate::evdev::{
    EvdevBroker, MtContact, TOUCHPAD_ABS_X_MAX, TOUCHPAD_ABS_Y_MAX, TOUCHPAD_MAX_SLOTS,
};
use crate::hw_display::{
    DisplayHotplugWatch, DisplayModeChange, HostDisplayBackend, HostDisplayInfo,
    default_host_display_backend,
};
use crate::uevent::UeventBroker;

// ---- Wayland core bootstrap ID ----

pub const WL_DISPLAY: u32 = 1;
const FIRST_CLIENT_ID: u32 = 2;
const MAX_CLIENT_ID: u32 = 0xff00_0000;

// ---- Wayland core + xdg-shell + linux-dmabuf-v1 wire opcodes ----

pub const REQ_DISPLAY_SYNC: u16 = 0;
pub const REQ_DISPLAY_GET_REGISTRY: u16 = 1;
pub const EVT_DISPLAY_ERROR: u16 = 0;
pub const EVT_DISPLAY_DELETE_ID: u16 = 1;

pub const REQ_REGISTRY_BIND: u16 = 0;
pub const EVT_REGISTRY_GLOBAL: u16 = 0;
pub const EVT_REGISTRY_GLOBAL_REMOVE: u16 = 1;

pub const EVT_CALLBACK_DONE: u16 = 0;

pub const REQ_COMPOSITOR_CREATE_SURFACE: u16 = 0;

pub const REQ_SHM_CREATE_POOL: u16 = 0;
pub const REQ_SHM_POOL_CREATE_BUFFER: u16 = 0;
pub const REQ_SHM_POOL_DESTROY: u16 = 1;

pub const REQ_BUFFER_DESTROY: u16 = 0;
pub const EVT_BUFFER_RELEASE: u16 = 0;

pub const REQ_SURFACE_DESTROY: u16 = 0;
pub const REQ_SURFACE_ATTACH: u16 = 1;
pub const REQ_SURFACE_DAMAGE: u16 = 2;
pub const REQ_SURFACE_FRAME: u16 = 3;
pub const REQ_SURFACE_COMMIT: u16 = 6;
pub const REQ_SURFACE_SET_BUFFER_SCALE: u16 = 8;
pub const REQ_SURFACE_DAMAGE_BUFFER: u16 = 9;
pub const EVT_SURFACE_PREFERRED_BUFFER_SCALE: u16 = 2;

pub const EVT_OUTPUT_GEOMETRY: u16 = 0;
pub const EVT_OUTPUT_MODE: u16 = 1;
pub const EVT_OUTPUT_DONE: u16 = 2;
pub const EVT_OUTPUT_SCALE: u16 = 3;
pub const WL_OUTPUT_MODE_CURRENT: u32 = 1;

pub const REQ_WM_BASE_GET_XDG_SURFACE: u16 = 2;
pub const REQ_WM_BASE_PONG: u16 = 3;
pub const EVT_WM_BASE_PING: u16 = 0;

pub const REQ_XDG_SURFACE_DESTROY: u16 = 0;
pub const REQ_XDG_SURFACE_GET_TOPLEVEL: u16 = 1;
pub const REQ_XDG_SURFACE_ACK_CONFIGURE: u16 = 4;
pub const EVT_XDG_SURFACE_CONFIGURE: u16 = 0;

pub const REQ_TOPLEVEL_DESTROY: u16 = 0;
pub const REQ_TOPLEVEL_SET_TITLE: u16 = 2;
pub const REQ_TOPLEVEL_SET_APP_ID: u16 = 3;
pub const REQ_TOPLEVEL_SET_FULLSCREEN: u16 = 11;
pub const EVT_TOPLEVEL_CONFIGURE: u16 = 0;
pub const EVT_TOPLEVEL_CLOSE: u16 = 1;

pub const REQ_DMABUF_CREATE_PARAMS: u16 = 1;
pub const REQ_DMABUF_PARAMS_DESTROY: u16 = 0;
pub const REQ_DMABUF_PARAMS_ADD: u16 = 1;
pub const REQ_DMABUF_PARAMS_CREATE_IMMED: u16 = 3;

pub const REQ_SEAT_GET_POINTER: u16 = 0;
pub const REQ_SEAT_GET_KEYBOARD: u16 = 1;
pub const EVT_SEAT_CAPABILITIES: u16 = 0;
pub const SEAT_CAP_POINTER: u32 = 1;
pub const SEAT_CAP_KEYBOARD: u32 = 2;

pub const REQ_POINTER_SET_CURSOR: u16 = 0;
pub const EVT_POINTER_ENTER: u16 = 0;
pub const EVT_POINTER_LEAVE: u16 = 1;
pub const EVT_POINTER_MOTION: u16 = 2;
pub const EVT_POINTER_BUTTON: u16 = 3;
pub const EVT_POINTER_AXIS: u16 = 4;
pub const EVT_POINTER_FRAME: u16 = 5;
pub const EVT_POINTER_AXIS_SOURCE: u16 = 6;
pub const EVT_POINTER_AXIS_STOP: u16 = 7;
pub const EVT_POINTER_AXIS_DISCRETE: u16 = 8;
pub const EVT_POINTER_AXIS_VALUE120: u16 = 9;

pub const REQ_POINTER_GESTURES_GET_SWIPE_GESTURE: u16 = 0;
pub const REQ_POINTER_GESTURES_GET_PINCH_GESTURE: u16 = 1;
pub const EVT_GESTURE_SWIPE_BEGIN: u16 = 0;
pub const EVT_GESTURE_SWIPE_UPDATE: u16 = 1;
pub const EVT_GESTURE_SWIPE_END: u16 = 2;
pub const EVT_GESTURE_PINCH_BEGIN: u16 = 0;
pub const EVT_GESTURE_PINCH_UPDATE: u16 = 1;
pub const EVT_GESTURE_PINCH_END: u16 = 2;

pub const EVT_KEYBOARD_KEYMAP: u16 = 0;
pub const EVT_KEYBOARD_ENTER: u16 = 1;
pub const EVT_KEYBOARD_LEAVE: u16 = 2;
pub const EVT_KEYBOARD_KEY: u16 = 3;
pub const EVT_KEYBOARD_MODIFIERS: u16 = 4;
pub const EVT_KEYBOARD_REPEAT_INFO: u16 = 5;

pub const WL_SHM_FORMAT_ARGB8888: u32 = 0;
pub const WL_SHM_FORMAT_XRGB8888: u32 = 1;

pub const DEFAULT_KMS_WIDTH: u32 = 1280;
pub const DEFAULT_KMS_HEIGHT: u32 = 800;
pub const DEFAULT_KMS_TITLE: &str = "Waycompose Hyper Linux";
pub const DEFAULT_KMS_APP_ID: &str = "org.waycompose.kms";
pub const DEFAULT_KMS_RESIZE_DEBOUNCE: Duration = Duration::from_millis(100);
/// Safety timeout for completing a deferred `DRM_EVENT_FLIP_COMPLETE` if the
/// host Wayland compositor pauses frame callbacks (e.g. minimized/occluded).
const FRAME_CB_FLIP_TIMEOUT: Duration = Duration::from_millis(50);
/// Wait window after an in-place `Connected -> Connected` resize hotplug before
/// falling back to a disconnect/reconnect pulse for compositors whose connector
/// scanner ignores in-place mode updates (such as Smithay's `DrmScanner` in
/// `cosmic-comp`). Set to 800 ms so KWin/Mutter have ample time to reallocate
/// GBM/EGL swapchains and commit the resized mode in place during startup
/// without triggering a spurious connector disconnect/reconnect storm.
const RESIZE_HOTPLUG_FALLBACK_TIMEOUT: Duration = Duration::from_millis(800);
/// Brief disconnected interval during the adaptive hotplug pulse so the guest
/// compositor observes `DRM_MODE_DISCONNECTED` before `DRM_MODE_CONNECTED`.
const RESIZE_HOTPLUG_DISCONNECT_PULSE: Duration = Duration::from_millis(50);

/// Configuration for [`KmsPresenter`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsPresenterConfig {
    pub prime_socket: Option<PathBuf>,
    pub initial_width: u32,
    pub initial_height: u32,
    pub title: String,
    pub app_id: String,
    pub resize_debounce: Duration,
    /// Enable Full-Shell multi-monitor physical display sync, hotplug
    /// monitoring, secondary borderless display surfaces, and native host
    /// modeset forwarding.
    pub full_shell_mode: bool,
    /// When `true` (main sole-WM shell), display mode/origin changes committed
    /// by Linux use `kCGConfigurePermanently` (`2`); when `false`, changes use
    /// `kCGConfigureForSession` (`1`) so macOS restores the original layout on exit.
    pub sole_wm_mode: bool,
}

impl Default for KmsPresenterConfig {
    fn default() -> Self {
        Self {
            prime_socket: None,
            initial_width: DEFAULT_KMS_WIDTH,
            initial_height: DEFAULT_KMS_HEIGHT,
            title: DEFAULT_KMS_TITLE.to_string(),
            app_id: DEFAULT_KMS_APP_ID.to_string(),
            resize_debounce: DEFAULT_KMS_RESIZE_DEBOUNCE,
            full_shell_mode: false,
            sole_wm_mode: false,
        }
    }
}

/// Derive the default `<wayland_socket>.prime` registration socket path.
pub fn default_prime_socket_for(wayland_socket: &Path) -> PathBuf {
    let mut os = wayland_socket.as_os_str().to_os_string();
    os.push(".prime");
    PathBuf::from(os)
}

/// Parse a `<WxH>` size flag (e.g. `"1280x800"`).
pub fn parse_kms_size(raw: &str) -> Result<(u32, u32), String> {
    let trimmed = raw.trim();
    let Some((w_s, h_s)) = trimmed.split_once(['x', 'X']) else {
        return Err(format!("--kms-size expects <WxH>, got {raw:?}"));
    };
    let w: u32 = w_s
        .trim()
        .parse()
        .map_err(|_| format!("invalid --kms-size width in {raw:?}"))?;
    let h: u32 = h_s
        .trim()
        .parse()
        .map_err(|_| format!("invalid --kms-size height in {raw:?}"))?;
    if w == 0 || h == 0 || w > 8192 || h > 8192 {
        return Err(format!(
            "--kms-size dimensions must be within 1..=8192, got {w}x{h}"
        ));
    }
    Ok((w, h))
}

/// Nominal logical pixels-per-inch matching Apple MacBook Liquid Retina panels
/// (~113.5 logical PPI -> ~227 physical PPI at 2x scale, above COSMIC's 220 DPI
/// 200% auto-scale threshold, Mutter's 192 DPI HiDPI threshold, and matching
/// KDE Plasma's 200% auto-scaling).
const LOGICAL_RETINA_PPI: f64 = 113.5;

/// Compute realistic physical display dimensions `(mm_width, mm_height)` for a
/// connector whose logical window size is `(logical_width, logical_height)`.
pub fn physical_mm_for_logical_size(logical_width: u32, logical_height: u32) -> (u32, u32) {
    let mm_w = ((f64::from(logical_width.max(1)) * 25.4) / LOGICAL_RETINA_PPI)
        .round()
        .clamp(1.0, 2550.0) as u32;
    let mm_h = ((f64::from(logical_height.max(1)) * 25.4) / LOGICAL_RETINA_PPI)
        .round()
        .clamp(1.0, 2550.0) as u32;
    (mm_w, mm_h)
}

/// Build the virtual connector mode list containing only the current
/// host-window mode `(width, height)` as preferred (matching `virtio-gpu` /
/// `qxl` virtual KMS connectors so compositors like Mutter drop the stale
/// mode on hotplug and switch immediately to the resized dimensions).
pub fn build_mode_list(width: u32, height: u32) -> Vec<DrmModeInfo> {
    let w = width.clamp(1, u16::MAX as u32) as u16;
    let h = height.clamp(1, u16::MAX as u32) as u16;
    vec![DrmModeInfo::new(w, h, 60, true)]
}

// ---- Wayland wire encoding / decoding helpers ----

fn wl_header(object: u32, opcode: u16, size: usize) -> [u8; 8] {
    let mut out = [0u8; 8];
    out[0..4].copy_from_slice(&object.to_ne_bytes());
    out[4..8].copy_from_slice(&(((size as u32) << 16) | u32::from(opcode)).to_ne_bytes());
    out
}

fn wl_msg(object: u32, opcode: u16, args: &[u32]) -> Vec<u8> {
    let size = 8 + args.len() * 4;
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&wl_header(object, opcode, size));
    for &a in args {
        out.extend_from_slice(&a.to_ne_bytes());
    }
    out
}

fn wl_push_string(body: &mut Vec<u8>, s: &str) {
    let len = s.len() + 1;
    body.extend_from_slice(&(len as u32).to_ne_bytes());
    body.extend_from_slice(s.as_bytes());
    body.push(0);
    let pad = (4 - (len % 4)) % 4;
    body.extend(std::iter::repeat_n(0u8, pad));
}

fn wl_finish(object: u32, opcode: u16, body: &[u8]) -> Vec<u8> {
    let size = 8 + body.len();
    let mut out = Vec::with_capacity(size);
    out.extend_from_slice(&wl_header(object, opcode, size));
    out.extend_from_slice(body);
    out
}

fn wl_bind(registry_id: u32, name: u32, interface: &str, version: u32, new_id: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&name.to_ne_bytes());
    wl_push_string(&mut body, interface);
    body.extend_from_slice(&version.to_ne_bytes());
    body.extend_from_slice(&new_id.to_ne_bytes());
    wl_finish(registry_id, REQ_REGISTRY_BIND, &body)
}

struct WlReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WlReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u32(&mut self) -> Option<u32> {
        let s = self.buf.get(self.pos..self.pos + 4)?;
        self.pos += 4;
        Some(u32::from_ne_bytes(s.try_into().ok()?))
    }

    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }

    fn string(&mut self) -> Option<&'a str> {
        let len = self.u32()? as usize;
        if len == 0 {
            return Some("");
        }
        let padded = (len + 3) & !3;
        let bytes = self.buf.get(self.pos..self.pos + padded)?;
        self.pos += padded;
        let raw = &bytes[..len];
        let trimmed = raw.strip_suffix(&[0]).unwrap_or(raw);
        std::str::from_utf8(trimmed).ok()
    }
}

/// Maximum time [`WaylandConn::send`] waits for a backpressured Wayland peer
/// socket before failing instead of hanging frame presentation or shutdown.
const WAYLAND_SEND_TIMEOUT: Duration = Duration::from_secs(5);
/// Read/write timeout on the host PRIME registration Unix socket.
const PRIME_REG_IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Low-level Wayland Unix socket transport supporting non-blocking buffered
/// reads with `SCM_RIGHTS` fd capture and bounded blocking writes with `SCM_RIGHTS`.
struct WaylandConn {
    stream: UnixStream,
    stop: Arc<AtomicBool>,
    rx_buf: Vec<u8>,
    rx_fds: VecDeque<OwnedFd>,
}

impl WaylandConn {
    fn new(stream: UnixStream, stop: Arc<AtomicBool>) -> io::Result<Self> {
        set_nonblock_cloexec(&stream)?;
        #[cfg(target_os = "macos")]
        // SAFETY: The socket is live and each option points to a c_int of the supplied size.
        unsafe {
            let one: libc::c_int = 1;
            libc::setsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
        Ok(Self {
            stream,
            stop,
            rx_buf: Vec::with_capacity(4096),
            rx_fds: VecDeque::new(),
        })
    }

    fn send(&mut self, mut bytes: &[u8], mut fds: &[BorrowedFd<'_>]) -> io::Result<()> {
        let socket = self.stream.as_fd();
        let deadline = Instant::now() + WAYLAND_SEND_TIMEOUT;
        while !bytes.is_empty() {
            if self.stop.load(Ordering::Acquire) {
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "KMS presenter stopped during Wayland send",
                ));
            }
            match wc_unix_ipc::send_with_fds(socket, bytes, fds) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    bytes = &bytes[n..];
                    fds = &[];
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "Wayland socket send timed out (peer stalled)",
                        ));
                    }
                    let wait_ms = (deadline - now)
                        .min(Duration::from_millis(25))
                        .as_millis()
                        .max(1) as i32;
                    let mut writable = [wc_unix_ipc::PollEntry::new(socket, libc::POLLOUT)];
                    wc_unix_ipc::poll_fds(&mut writable, wait_ms)?;
                    if (writable[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0
                        && (writable[0].revents & libc::POLLOUT) == 0
                    {
                        return Err(io::Error::new(
                            io::ErrorKind::BrokenPipe,
                            "Wayland peer closed during send",
                        ));
                    }
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Drain bytes and rights until the nonblocking socket would block.
    fn read_available(&mut self) -> io::Result<bool> {
        let mut tmp = [0; 4096];
        let mut read_any = false;
        loop {
            match wc_unix_ipc::recv_with_fds(self.stream.as_fd(), &mut tmp, 124) {
                Ok((0, _)) => return Ok(read_any),
                Ok((n, rights)) => {
                    read_any = true;
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                    self.rx_fds.extend(rights);
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(true),
                Err(err) => return Err(err),
            }
        }
    }

    fn next_message(&mut self) -> io::Result<Option<(u32, u16, Vec<u8>)>> {
        if self.rx_buf.len() < 8 {
            return Ok(None);
        }
        let obj = u32::from_ne_bytes(
            self.rx_buf[0..4]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let word = u32::from_ne_bytes(
            self.rx_buf[4..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let opcode = (word & 0xffff) as u16;
        let size = (word >> 16) as usize;
        if size < 8 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("corrupt Wayland message header: size={size} < 8 (obj={obj}, op={opcode})"),
            ));
        }
        if self.rx_buf.len() < size {
            return Ok(None);
        }
        let body = self.rx_buf[8..size].to_vec();
        self.rx_buf.drain(..size);
        Ok(Some((obj, opcode, body)))
    }
}

struct WakeCommitSink {
    latest_by_crtc: Arc<Mutex<BTreeMap<u32, KmsScanoutCommit>>>,
    wake_wfd: Arc<Mutex<Option<OwnedFd>>>,
}

impl KmsCommitSink for WakeCommitSink {
    fn on_commit(&self, commit: &KmsScanoutCommit) {
        if let Ok(mut map) = self.latest_by_crtc.lock() {
            map.insert(commit.crtc_id, commit.clone());
        }
        if let Ok(guard) = self.wake_wfd.lock()
            && let Some(ref wfd) = *guard
        {
            signal_wake_pipe(wfd.as_raw_fd());
        }
    }
}

/// Adaptive hotplug state machine for virtual connector resizes.
///
/// Most compositors (Mutter, KWin) handle `HOTPLUG_MODE_UPDATE=1` with a single
/// `Connected -> Connected` uevent. Compositors using Smithay's `DrmScanner`
/// (e.g. `cosmic-comp`) only emit output events on `Disconnected <-> Connected`
/// transitions; if the guest does not modeset to `target` within
/// [`RESIZE_HOTPLUG_FALLBACK_TIMEOUT`], we issue a single brief
/// disconnect/reconnect pulse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResizeHotplugFallback {
    AwaitingModeset {
        target: (u32, u32),
        deadline: Instant,
    },
    DisconnectPulse {
        target: (u32, u32),
        reconnect_at: Instant,
    },
}

/// Dedicated borderless Wayland surface + xdg toplevel presenting one
/// secondary physical CRTC (`output_index >= 1`) in Full-Shell mode.
struct SecondaryOutputSurface {
    crtc_id: u32,
    display_id: u32,
    surface_id: u32,
    xdg_surface_id: u32,
    toplevel_id: u32,
    configured: bool,
    output_scale: u32,
    logical_size: (u32, u32),
    current_mode: (u32, u32),
    frame_cb_id: Option<u32>,
    in_flight_commit_seq: Option<u64>,
    frame_cb_sent_at: Option<Instant>,
    pending_commit: Option<KmsScanoutCommit>,
    attached_primary_buf: Option<u32>,
}

/// Normalize opaque 32-bit cursor plane formats to their alpha-bearing
/// counterparts so transparent cursor pixels are never forced opaque (`0xFF`)
/// by `wl_shm` / `zwp_linux_dmabuf_v1` consumers.
fn cursor_plane_fourcc(fourcc: u32) -> u32 {
    match fourcc {
        DRM_FORMAT_XRGB8888 => DRM_FORMAT_ARGB8888,
        DRM_FORMAT_XBGR8888 => DRM_FORMAT_ABGR8888,
        other => other,
    }
}

fn clamp_cursor_hotspot(hot: i32, extent: u32) -> i32 {
    let max_coord = extent.saturating_sub(1).min(i32::MAX as u32) as i32;
    hot.clamp(0, max_coord)
}

struct BufferDesc<'a> {
    gem_id: u64,
    backing: &'a GemBacking,
    width: u32,
    height: u32,
    stride: u32,
    offset: u32,
    fourcc: u32,
    modifier: u64,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct DmabufKey {
    gem_id: u64,
    width: u32,
    height: u32,
    stride: u32,
    offset: u32,
    fourcc: u32,
    modifier: u64,
}

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct ShmKey {
    gem_id: u64,
    width: u32,
    height: u32,
    stride: u32,
    offset: u32,
    shm_fmt: u32,
}

#[derive(Clone, Copy, Debug)]
struct ShmBufEntry {
    pool_id: u32,
    buf_id: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CursorApplied {
    enabled: bool,
    fb_id: u32,
    gem_id: u64,
    buf_id: u32,
    width: u32,
    height: u32,
    hot_x: i32,
    hot_y: i32,
    buffer_scale: u32,
    applied_serial: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CursorLogSignature {
    kind: &'static str,
    width: u32,
    height: u32,
    fourcc: u32,
}

const TOUCHPAD_CENTER_X: f64 = (TOUCHPAD_ABS_X_MAX as f64) / 2.0;
const TOUCHPAD_CENTER_Y: f64 = (TOUCHPAD_ABS_Y_MAX as f64) / 2.0;
const SWIPE_FINGER_SPACING: f64 = 900.0;
const PINCH_INITIAL_RADIUS: f64 = 1200.0;
const GESTURE_DELTA_SCALE: f64 = 12.0;

#[derive(Clone, Debug)]
enum ActiveGesture {
    Swipe {
        tracking_ids: Vec<u16>,
        cx: f64,
        cy: f64,
    },
    Pinch {
        tracking_ids: Vec<u16>,
        cx: f64,
        cy: f64,
        scale: f64,
        angle_rad: f64,
    },
}

impl ActiveGesture {
    fn contacts(&self) -> Vec<MtContact> {
        match self {
            Self::Swipe {
                tracking_ids,
                cx,
                cy,
            } => {
                let n = tracking_ids.len();
                let half_span = (n.saturating_sub(1) as f64) * 0.5 * SWIPE_FINGER_SPACING;
                tracking_ids
                    .iter()
                    .enumerate()
                    .map(|(i, &id)| {
                        let x = (cx - half_span + (i as f64) * SWIPE_FINGER_SPACING).round() as i32;
                        let y = cy.round() as i32;
                        MtContact {
                            id,
                            x: x.clamp(0, TOUCHPAD_ABS_X_MAX),
                            y: y.clamp(0, TOUCHPAD_ABS_Y_MAX),
                        }
                    })
                    .collect()
            }
            Self::Pinch {
                tracking_ids,
                cx,
                cy,
                scale,
                angle_rad,
            } => {
                let n = tracking_ids.len().max(1);
                let radius = (PINCH_INITIAL_RADIUS * scale).clamp(200.0, 2900.0);
                let step = std::f64::consts::TAU / (n as f64);
                tracking_ids
                    .iter()
                    .enumerate()
                    .map(|(i, &id)| {
                        let theta = angle_rad + (i as f64) * step;
                        let x = (cx + radius * theta.cos()).round() as i32;
                        let y = (cy + radius * theta.sin()).round() as i32;
                        MtContact {
                            id,
                            x: x.clamp(0, TOUCHPAD_ABS_X_MAX),
                            y: y.clamp(0, TOUCHPAD_ABS_Y_MAX),
                        }
                    })
                    .collect()
            }
        }
    }
}

#[derive(Default)]
struct RegistryGlobals {
    compositor: Option<(u32, u32)>,
    shm: Option<(u32, u32)>,
    wm_base: Option<(u32, u32)>,
    dmabuf: Option<(u32, u32)>,
    seat: Option<(u32, u32)>,
    output: Option<(u32, u32)>,
    pointer_gestures: Option<(u32, u32)>,
}

struct PresenterState {
    conn: WaylandConn,
    config: KmsPresenterConfig,
    drm: Arc<Mutex<DrmBroker>>,
    shared_drm: dwsl_drm::drm::SharedDrm,
    evdev: Arc<Mutex<EvdevBroker>>,
    uevent: Arc<Mutex<UeventBroker>>,
    display_backend: Option<Arc<dyn HostDisplayBackend>>,
    host_displays: HashMap<u32, HostDisplayInfo>,
    secondary_surfaces: BTreeMap<u32, SecondaryOutputSurface>,

    next_id: u32,
    free_ids: VecDeque<u32>,
    live_ids: HashSet<u32>,

    registry_id: Option<u32>,
    init_sync_id: Option<u32>,
    compositor_id: Option<u32>,
    shm_id: Option<u32>,
    wm_base_id: Option<u32>,
    dmabuf_id: Option<u32>,
    seat_id: Option<u32>,
    output_id: Option<u32>,
    pointer_gestures_id: Option<u32>,
    swipe_gesture_id: Option<u32>,
    pinch_gesture_id: Option<u32>,
    surface_id: Option<u32>,
    cursor_surface_id: Option<u32>,
    xdg_surface_id: Option<u32>,
    toplevel_id: Option<u32>,
    keyboard_id: Option<u32>,
    pointer_id: Option<u32>,

    globals: RegistryGlobals,
    bound: bool,
    compositor_version: u32,
    seat_version: u32,
    configured: bool,

    output_scale: u32,
    wl_output_scale: u32,
    wl_output_mode: Option<(u32, u32)>,
    has_preferred_buffer_scale: bool,
    logical_size: (u32, u32),
    presented_logical_size: Option<(u32, u32)>,
    current_mode: (u32, u32),
    pending_resize: Option<(u32, u32, Instant)>,
    resize_hotplug_fallback: Option<ResizeHotplugFallback>,
    last_disconnect_pulse_mode: Option<(u32, u32)>,
    last_clamped_log: Option<((u32, u32), (u32, u32))>,
    frame_cb_id: Option<u32>,
    in_flight_commit_seq: Option<u64>,
    frame_cb_sent_at: Option<Instant>,
    pending_commit: Option<KmsScanoutCommit>,
    last_presented_commit: Option<KmsScanoutCommit>,

    prime_reg_stream: Option<UnixStream>,
    registered_nonces: HashSet<[u8; 16]>,
    dmabuf_cache: HashMap<DmabufKey, u32>,
    shm_cache: HashMap<ShmKey, ShmBufEntry>,
    attached_primary_buf: Option<u32>,
    attached_cursor_buf: Option<u32>,

    last_pointer_enter_serial: Option<u32>,
    applied_cursor: Option<CursorApplied>,
    last_logged_cursor: Option<CursorLogSignature>,
    pending_abs: Option<(i32, i32)>,
    pending_v120: i32,
    pending_h120: i32,
    pending_v120_set: bool,
    pending_h120_set: bool,
    pending_v_legacy: f64,
    pending_h_legacy: f64,
    scroll_v_frac: f64,
    scroll_h_frac: f64,
    pending_axis_stop_v: bool,
    pending_axis_stop_h: bool,
    wheel_v_accum: i32,
    wheel_h_accum: i32,
    active_gesture: Option<ActiveGesture>,
    next_mt_tracking_id: u16,

    closed: bool,
    logged_first_frame: bool,
    logged_no_dmabuf: bool,
    logged_missing_prime_fd: bool,
    logged_missing_dumb_fd: bool,
    logged_prime_reg_err: bool,
    logged_inactive_commit: bool,
}

impl PresenterState {
    fn new(
        conn: WaylandConn,
        config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
        display_backend: Option<Arc<dyn HostDisplayBackend>>,
    ) -> Self {
        let initial_size = (config.initial_width, config.initial_height);
        let shared_drm = drm.lock().unwrap_or_else(|e| e.into_inner()).shared();
        Self {
            conn,
            config,
            drm,
            shared_drm,
            evdev,
            uevent,
            display_backend,
            host_displays: HashMap::new(),
            secondary_surfaces: BTreeMap::new(),
            next_id: FIRST_CLIENT_ID,
            free_ids: VecDeque::new(),
            live_ids: HashSet::new(),
            registry_id: None,
            init_sync_id: None,
            compositor_id: None,
            shm_id: None,
            wm_base_id: None,
            dmabuf_id: None,
            seat_id: None,
            output_id: None,
            pointer_gestures_id: None,
            swipe_gesture_id: None,
            pinch_gesture_id: None,
            surface_id: None,
            cursor_surface_id: None,
            xdg_surface_id: None,
            toplevel_id: None,
            keyboard_id: None,
            pointer_id: None,
            globals: RegistryGlobals::default(),
            bound: false,
            compositor_version: 0,
            seat_version: 0,
            configured: false,
            output_scale: 1,
            wl_output_scale: 1,
            wl_output_mode: None,
            has_preferred_buffer_scale: false,
            logical_size: initial_size,
            presented_logical_size: None,
            current_mode: initial_size,
            pending_resize: None,
            resize_hotplug_fallback: None,
            last_disconnect_pulse_mode: None,
            last_clamped_log: None,
            frame_cb_id: None,
            in_flight_commit_seq: None,
            frame_cb_sent_at: None,
            pending_commit: None,
            last_presented_commit: None,
            prime_reg_stream: None,
            registered_nonces: HashSet::new(),
            dmabuf_cache: HashMap::new(),
            shm_cache: HashMap::new(),
            attached_primary_buf: None,
            attached_cursor_buf: None,
            last_pointer_enter_serial: None,
            applied_cursor: None,
            last_logged_cursor: None,
            pending_abs: None,
            pending_v120: 0,
            pending_h120: 0,
            pending_v120_set: false,
            pending_h120_set: false,
            pending_v_legacy: 0.0,
            pending_h_legacy: 0.0,
            scroll_v_frac: 0.0,
            scroll_h_frac: 0.0,
            pending_axis_stop_v: false,
            pending_axis_stop_h: false,
            wheel_v_accum: 0,
            wheel_h_accum: 0,
            active_gesture: None,
            next_mt_tracking_id: 1,
            closed: false,
            logged_first_frame: false,
            logged_no_dmabuf: false,
            logged_missing_prime_fd: false,
            logged_missing_dumb_fd: false,
            logged_prime_reg_err: false,
            logged_inactive_commit: false,
        }
    }

    fn alloc_id(&mut self) -> io::Result<u32> {
        if let Some(id) = self.free_ids.pop_front() {
            self.live_ids.insert(id);
            return Ok(id);
        }
        let id = self.next_id;
        if !(FIRST_CLIENT_ID..MAX_CLIENT_ID).contains(&id) {
            return Err(io::Error::other("Wayland client object ID space exhausted"));
        }
        self.next_id += 1;
        self.live_ids.insert(id);
        Ok(id)
    }

    fn send_hello(&mut self) -> io::Result<()> {
        let registry_id = self.alloc_id()?;
        let sync_id = self.alloc_id()?;
        self.registry_id = Some(registry_id);
        self.init_sync_id = Some(sync_id);
        let mut out = wl_msg(WL_DISPLAY, REQ_DISPLAY_GET_REGISTRY, &[registry_id]);
        out.extend_from_slice(&wl_msg(WL_DISPLAY, REQ_DISPLAY_SYNC, &[sync_id]));
        self.conn.send(&out, &[])
    }

    fn bind_globals_and_create_window(&mut self) -> io::Result<()> {
        if self.bound {
            return Ok(());
        }
        let Some(registry_id) = self.registry_id else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Wayland registry not initialized",
            ));
        };
        let (Some(comp), Some(shm), Some(wm_base)) = (
            self.globals.compositor,
            self.globals.shm,
            self.globals.wm_base,
        ) else {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "missing required Wayland globals (wl_compositor/wl_shm/xdg_wm_base)",
            ));
        };
        self.bound = true;
        self.compositor_version = comp.1.min(6);

        let compositor_id = self.alloc_id()?;
        let shm_id = self.alloc_id()?;
        let wm_base_id = self.alloc_id()?;
        self.compositor_id = Some(compositor_id);
        self.shm_id = Some(shm_id);
        self.wm_base_id = Some(wm_base_id);

        let mut out = wl_bind(
            registry_id,
            comp.0,
            "wl_compositor",
            self.compositor_version,
            compositor_id,
        );
        out.extend_from_slice(&wl_bind(registry_id, shm.0, "wl_shm", shm.1.min(1), shm_id));
        out.extend_from_slice(&wl_bind(
            registry_id,
            wm_base.0,
            "xdg_wm_base",
            wm_base.1.min(2),
            wm_base_id,
        ));

        if let Some((name, ver)) = self.globals.dmabuf {
            let dmabuf_id = self.alloc_id()?;
            self.dmabuf_id = Some(dmabuf_id);
            out.extend_from_slice(&wl_bind(
                registry_id,
                name,
                "zwp_linux_dmabuf_v1",
                ver.min(4),
                dmabuf_id,
            ));
        }
        if let Some((name, ver)) = self.globals.seat {
            let bind_ver = ver.min(8);
            let seat_id = self.alloc_id()?;
            self.seat_id = Some(seat_id);
            out.extend_from_slice(&wl_bind(registry_id, name, "wl_seat", bind_ver, seat_id));
            self.seat_version = bind_ver;
        }
        if let Some((name, ver)) = self.globals.output
            && ver >= 2
        {
            let output_id = self.alloc_id()?;
            self.output_id = Some(output_id);
            out.extend_from_slice(&wl_bind(
                registry_id,
                name,
                "wl_output",
                ver.min(4),
                output_id,
            ));
        }
        if let Some((name, ver)) = self.globals.pointer_gestures {
            let pg_id = self.alloc_id()?;
            self.pointer_gestures_id = Some(pg_id);
            out.extend_from_slice(&wl_bind(
                registry_id,
                name,
                "zwp_pointer_gestures_v1",
                ver.min(3),
                pg_id,
            ));
        }

        // Create main scanout surface + hardware cursor surface + xdg toplevel.
        let surface_id = self.alloc_id()?;
        let cursor_surface_id = self.alloc_id()?;
        let xdg_surface_id = self.alloc_id()?;
        let toplevel_id = self.alloc_id()?;
        self.surface_id = Some(surface_id);
        self.cursor_surface_id = Some(cursor_surface_id);
        self.xdg_surface_id = Some(xdg_surface_id);
        self.toplevel_id = Some(toplevel_id);

        out.extend_from_slice(&wl_msg(
            compositor_id,
            REQ_COMPOSITOR_CREATE_SURFACE,
            &[surface_id],
        ));
        out.extend_from_slice(&wl_msg(
            compositor_id,
            REQ_COMPOSITOR_CREATE_SURFACE,
            &[cursor_surface_id],
        ));
        out.extend_from_slice(&wl_msg(
            wm_base_id,
            REQ_WM_BASE_GET_XDG_SURFACE,
            &[xdg_surface_id, surface_id],
        ));
        out.extend_from_slice(&wl_msg(
            xdg_surface_id,
            REQ_XDG_SURFACE_GET_TOPLEVEL,
            &[toplevel_id],
        ));

        let mut title_body = Vec::new();
        wl_push_string(&mut title_body, &self.config.title);
        out.extend_from_slice(&wl_finish(toplevel_id, REQ_TOPLEVEL_SET_TITLE, &title_body));

        let mut app_id_body = Vec::new();
        wl_push_string(&mut app_id_body, &self.config.app_id);
        out.extend_from_slice(&wl_finish(
            toplevel_id,
            REQ_TOPLEVEL_SET_APP_ID,
            &app_id_body,
        ));

        // Initial bufferless commit to request the initial xdg_surface.configure.
        out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]));
        eprintln!(
            "wc-kms-presenter: globals bound (compositor v{}, has_dmabuf={}, seat v{}, has_output={}, has_gestures={}, mode={}x{}, full_shell={})",
            self.compositor_version,
            self.dmabuf_id.is_some(),
            self.seat_version,
            self.output_id.is_some(),
            self.pointer_gestures_id.is_some(),
            self.current_mode.0,
            self.current_mode.1,
            self.config.full_shell_mode,
        );
        self.conn.send(&out, &[])?;
        if self.config.full_shell_mode {
            self.sync_secondary_surfaces()?;
        }
        Ok(())
    }

    fn process_wayland_events(&mut self) -> io::Result<()> {
        while let Some((obj, opcode, body)) = self.conn.next_message()? {
            self.dispatch_event(obj, opcode, &body)?;
            if self.closed {
                break;
            }
        }
        Ok(())
    }

    fn dispatch_event(&mut self, obj: u32, opcode: u16, body: &[u8]) -> io::Result<()> {
        let mut r = WlReader::new(body);
        if obj == WL_DISPLAY {
            match opcode {
                EVT_DISPLAY_ERROR => {
                    let err_obj = r.u32().unwrap_or(0);
                    let code = r.u32().unwrap_or(0);
                    let msg = r.string().unwrap_or("");
                    eprintln!(
                        "wc-kms-presenter: wl_display error on obj {err_obj} code {code}: {msg}"
                    );
                    self.closed = true;
                }
                EVT_DISPLAY_DELETE_ID => {
                    if let Some(id) = r.u32() {
                        if self.init_sync_id == Some(id) {
                            self.init_sync_id = None;
                        }
                        let cleared_frame_cb = self.frame_cb_id == Some(id);
                        let completed_primary_seq = if cleared_frame_cb {
                            self.frame_cb_id = None;
                            self.frame_cb_sent_at = None;
                            self.in_flight_commit_seq.take()
                        } else {
                            None
                        };
                        let cleared_sec = self
                            .secondary_surfaces
                            .iter_mut()
                            .find_map(|(&crtc_id, sec)| {
                                if sec.frame_cb_id == Some(id) {
                                    sec.frame_cb_id = None;
                                    sec.frame_cb_sent_at = None;
                                    Some((crtc_id, sec.in_flight_commit_seq.take()))
                                } else {
                                    None
                                }
                            });
                        if self.live_ids.remove(&id) {
                            self.free_ids.push_back(id);
                        }
                        if let Some(seq) = completed_primary_seq {
                            self.complete_page_flips(CRTC_ID, seq);
                        }
                        if cleared_frame_cb {
                            self.try_present_pending()?;
                        }
                        if let Some((crtc_id, sec_seq)) = cleared_sec {
                            if let Some(seq) = sec_seq {
                                self.complete_page_flips(crtc_id, seq);
                            }
                            self.try_present_pending_secondary(crtc_id)?;
                        }
                    }
                }
                _ => {}
            }
        } else if Some(obj) == self.registry_id {
            if opcode == EVT_REGISTRY_GLOBAL
                && let (Some(name), Some(iface), Some(version)) = (r.u32(), r.string(), r.u32())
            {
                match iface {
                    "wl_compositor" => self.globals.compositor = Some((name, version)),
                    "wl_shm" => self.globals.shm = Some((name, version)),
                    "xdg_wm_base" => self.globals.wm_base = Some((name, version)),
                    "zwp_linux_dmabuf_v1" => self.globals.dmabuf = Some((name, version)),
                    "wl_seat" => self.globals.seat = Some((name, version)),
                    "wl_output" => {
                        if self.globals.output.is_none() {
                            self.globals.output = Some((name, version));
                        }
                        if self.bound
                            && self.output_id.is_none()
                            && version >= 2
                            && let Some(reg_id) = self.registry_id
                        {
                            let output_id = self.alloc_id()?;
                            self.output_id = Some(output_id);
                            let msg = wl_bind(
                                reg_id,
                                name,
                                "wl_output",
                                version.min(4),
                                output_id,
                            );
                            self.conn.send(&msg, &[])?;
                        }
                    }
                    "zwp_pointer_gestures_v1" => {
                        self.globals.pointer_gestures = Some((name, version));
                        if self.bound
                            && self.pointer_gestures_id.is_none()
                            && let Some(reg_id) = self.registry_id
                        {
                            let pg_id = self.alloc_id()?;
                            self.pointer_gestures_id = Some(pg_id);
                            let mut out = wl_bind(
                                reg_id,
                                name,
                                "zwp_pointer_gestures_v1",
                                version.min(3),
                                pg_id,
                            );
                            if let Some(ptr_id) = self.pointer_id {
                                self.append_pointer_gesture_bindings(pg_id, ptr_id, &mut out)?;
                            }
                            self.conn.send(&out, &[])?;
                        }
                    }
                    _ => {}
                }
            }
        } else if Some(obj) == self.output_id {
            match opcode {
                EVT_OUTPUT_MODE => {
                    if let (Some(flags), Some(w), Some(h), Some(_refresh)) =
                        (r.u32(), r.i32(), r.i32(), r.i32())
                        && w > 0
                        && h > 0
                        && ((flags & WL_OUTPUT_MODE_CURRENT) != 0 || self.wl_output_mode.is_none())
                    {
                        self.wl_output_mode = Some((w as u32, h as u32));
                    }
                }
                EVT_OUTPUT_SCALE => {
                    if let Some(scale) = r.i32()
                        && scale >= 1
                    {
                        self.wl_output_scale = (scale as u32).clamp(1, 8);
                        if !self.has_preferred_buffer_scale {
                            self.set_output_scale(scale as u32);
                        }
                    }
                }
                EVT_OUTPUT_DONE => {
                    let clamped = self.clamp_windowed_logical_size(self.logical_size);
                    if clamped != self.logical_size {
                        self.logical_size = clamped;
                        self.schedule_mode_update();
                    }
                }
                EVT_OUTPUT_GEOMETRY => {}
                _ => {}
            }
        } else if Some(obj) == self.surface_id {
            if opcode == EVT_SURFACE_PREFERRED_BUFFER_SCALE
                && let Some(scale) = r.i32()
                && scale >= 1
            {
                self.has_preferred_buffer_scale = true;
                self.set_output_scale(scale as u32);
            }
        } else if Some(obj) == self.init_sync_id && opcode == EVT_CALLBACK_DONE {
            self.init_sync_id = None;
            self.bind_globals_and_create_window()?;
        } else if Some(obj) == self.wm_base_id && opcode == EVT_WM_BASE_PING {
            if let Some(serial) = r.u32() {
                let msg = wl_msg(obj, REQ_WM_BASE_PONG, &[serial]);
                self.conn.send(&msg, &[])?;
            }
        } else if Some(obj) == self.toplevel_id {
            match opcode {
                EVT_TOPLEVEL_CONFIGURE => {
                    if let (Some(w), Some(h)) = (r.i32(), r.i32())
                        && w > 0
                        && h > 0
                    {
                        let clamped = self.clamp_windowed_logical_size((w as u32, h as u32));
                        if clamped != self.logical_size {
                            self.logical_size = clamped;
                            self.schedule_mode_update();
                        } else if self.desired_physical_mode() != self.current_mode {
                            self.schedule_mode_update();
                        }
                    }
                }
                EVT_TOPLEVEL_CLOSE => {
                    self.closed = true;
                }
                _ => {}
            }
        } else if Some(obj) == self.xdg_surface_id && opcode == EVT_XDG_SURFACE_CONFIGURE {
            if let Some(serial) = r.u32() {
                let ack = wl_msg(obj, REQ_XDG_SURFACE_ACK_CONFIGURE, &[serial]);
                self.conn.send(&ack, &[])?;
                let was_configured = self.configured;
                self.configured = true;
                if !was_configured {
                    eprintln!(
                        "wc-kms-presenter: xdg_surface configured (serial={serial}, mode={}x{})",
                        self.current_mode.0, self.current_mode.1,
                    );
                    self.try_present_pending()?;
                } else if !self.try_present_pending()?
                    && self.frame_cb_id.is_none()
                    && self.pending_resize.is_none()
                    && let Some(surface_id) = self.surface_id
                {
                    // xdg-shell requires a wl_surface.commit after ack_configure
                    // for post-initial configures so the acknowledged serial
                    // takes effect even when no new KMS frame is presented now.
                    // Skip the bare commit while a frame callback is already in
                    // flight or a resize is still debouncing to avoid redundant
                    // commits carrying a stale pre-resize buffer.
                    let commit = wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]);
                    self.conn.send(&commit, &[])?;
                }
            }
        } else if Some(obj) == self.seat_id && opcode == EVT_SEAT_CAPABILITIES {
            if let Some(caps) = r.u32() {
                let mut out = Vec::new();
                if (caps & SEAT_CAP_KEYBOARD) != 0 && self.keyboard_id.is_none() {
                    let kbd_id = self.alloc_id()?;
                    self.keyboard_id = Some(kbd_id);
                    out.extend_from_slice(&wl_msg(obj, REQ_SEAT_GET_KEYBOARD, &[kbd_id]));
                }
                if (caps & SEAT_CAP_POINTER) != 0 && self.pointer_id.is_none() {
                    let ptr_id = self.alloc_id()?;
                    self.pointer_id = Some(ptr_id);
                    out.extend_from_slice(&wl_msg(obj, REQ_SEAT_GET_POINTER, &[ptr_id]));
                    if let Some(pg_id) = self.pointer_gestures_id {
                        self.append_pointer_gesture_bindings(pg_id, ptr_id, &mut out)?;
                    }
                }
                if !out.is_empty() {
                    self.conn.send(&out, &[])?;
                }
            }
        } else if Some(obj) == self.keyboard_id {
            match opcode {
                EVT_KEYBOARD_KEYMAP => {
                    // Consume and close the keymap fd attached to this event so
                    // rx_fds stays aligned with subsequent fd-bearing events.
                    let _ = self.conn.rx_fds.pop_front();
                }
                EVT_KEYBOARD_KEY => {
                    let _serial = r.u32();
                    let _time = r.u32();
                    if let (Some(key), Some(state)) = (r.u32(), r.u32()) {
                        self.evdev
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .inject_key(key as u16, state == 1);
                    }
                }
                EVT_KEYBOARD_LEAVE => {
                    self.evdev
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .release_all_keys();
                }
                EVT_KEYBOARD_ENTER | EVT_KEYBOARD_MODIFIERS | EVT_KEYBOARD_REPEAT_INFO => {}
                _ => {}
            }
        } else if Some(obj) == self.pointer_id {
            match opcode {
                EVT_POINTER_ENTER => {
                    if let (Some(serial), Some(_surface), Some(sx), Some(sy)) =
                        (r.u32(), r.u32(), r.i32(), r.i32())
                    {
                        self.last_pointer_enter_serial = Some(serial);
                        let (abs_x, abs_y) = self.scale_pointer_fixed(sx, sy);
                        self.evdev
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .inject_abs_motion(abs_x, abs_y);
                        self.reapply_cursor_on_enter(serial)?;
                    }
                }
                EVT_POINTER_LEAVE => {
                    self.flush_pointer_frame();
                    self.scroll_v_frac = 0.0;
                    self.scroll_h_frac = 0.0;
                    self.wheel_v_accum = 0;
                    self.wheel_h_accum = 0;
                    self.end_active_gesture();
                }
                EVT_POINTER_MOTION => {
                    let _time = r.u32();
                    if let (Some(sx), Some(sy)) = (r.i32(), r.i32()) {
                        let (abs_x, abs_y) = self.scale_pointer_fixed(sx, sy);
                        self.pending_abs = Some((abs_x, abs_y));
                        if self.seat_version < 5 {
                            self.flush_pointer_frame();
                        }
                    }
                }
                EVT_POINTER_BUTTON => {
                    let _serial = r.u32();
                    let _time = r.u32();
                    if let (Some(button), Some(state)) = (r.u32(), r.u32()) {
                        if let Some((x, y)) = self.pending_abs.take() {
                            self.evdev
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .inject_abs_motion(x, y);
                        }
                        self.evdev
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .inject_button(button as u16, state == 1);
                    }
                }
                EVT_POINTER_AXIS => {
                    let _time = r.u32();
                    if let (Some(axis), Some(val_fixed)) = (r.u32(), r.i32()) {
                        // Convert Wayland wl_fixed_t (10.0 logical units per
                        // wheel detent) into Linux 120-step hi-res units using
                        // floating-point accumulation so slow smooth 2D scrolls
                        // never lose fractional sub-unit deltas.
                        let hi_res = (f64::from(val_fixed) / 256.0) * 12.0;
                        match axis {
                            0 => self.pending_v_legacy += -hi_res,
                            1 => self.pending_h_legacy += hi_res,
                            _ => {}
                        }
                        if self.seat_version < 5 {
                            self.flush_pointer_frame();
                        }
                    }
                }
                EVT_POINTER_AXIS_SOURCE => {
                    let _source = r.u32();
                }
                EVT_POINTER_AXIS_STOP => {
                    let _time = r.u32();
                    if let Some(axis) = r.u32() {
                        match axis {
                            0 => self.pending_axis_stop_v = true,
                            1 => self.pending_axis_stop_h = true,
                            _ => {}
                        }
                        if self.seat_version < 5 {
                            self.flush_pointer_frame();
                        }
                    }
                }
                EVT_POINTER_AXIS_DISCRETE => {}
                EVT_POINTER_AXIS_VALUE120 => {
                    if let (Some(axis), Some(val120)) = (r.u32(), r.i32()) {
                        match axis {
                            0 => {
                                // Negate vertical: Linux REL_WHEEL positive is up,
                                // Wayland vertical positive is down.
                                self.pending_v120 += -val120;
                                self.pending_v120_set = true;
                            }
                            1 => {
                                self.pending_h120 += val120;
                                self.pending_h120_set = true;
                            }
                            _ => {}
                        }
                    }
                }
                EVT_POINTER_FRAME => {
                    self.flush_pointer_frame();
                }
                _ => {}
            }
        } else if Some(obj) == self.swipe_gesture_id {
            match opcode {
                EVT_GESTURE_SWIPE_BEGIN => {
                    let _serial = r.u32();
                    let _time = r.u32();
                    let _surface = r.u32();
                    if let Some(fingers) = r.u32() {
                        self.begin_swipe_gesture(fingers);
                    }
                }
                EVT_GESTURE_SWIPE_UPDATE => {
                    let _time = r.u32();
                    if let (Some(dx), Some(dy)) = (r.i32(), r.i32()) {
                        self.update_swipe_gesture(dx, dy);
                    }
                }
                EVT_GESTURE_SWIPE_END => {
                    self.end_active_gesture();
                }
                _ => {}
            }
        } else if Some(obj) == self.pinch_gesture_id {
            match opcode {
                EVT_GESTURE_PINCH_BEGIN => {
                    let _serial = r.u32();
                    let _time = r.u32();
                    let _surface = r.u32();
                    if let Some(fingers) = r.u32() {
                        self.begin_pinch_gesture(fingers);
                    }
                }
                EVT_GESTURE_PINCH_UPDATE => {
                    let _time = r.u32();
                    if let (Some(dx), Some(dy), Some(scale), Some(rotation)) =
                        (r.i32(), r.i32(), r.i32(), r.i32())
                    {
                        self.update_pinch_gesture(dx, dy, scale, rotation);
                    }
                }
                EVT_GESTURE_PINCH_END => {
                    self.end_active_gesture();
                }
                _ => {}
            }
        } else if Some(obj) == self.frame_cb_id && opcode == EVT_CALLBACK_DONE {
            self.frame_cb_id = None;
            self.frame_cb_sent_at = None;
            if let Some(seq) = self.in_flight_commit_seq.take() {
                self.complete_page_flips(CRTC_ID, seq);
            }
            self.try_present_pending()?;
        } else if self.dispatch_secondary_event(obj, opcode, r)? {
            // Handled by a secondary Full-Shell output surface.
        } else if opcode == EVT_BUFFER_RELEASE {
            // Buffer release is handled lazily via GEM refcount + attached tracking.
        }
        Ok(())
    }

    fn dispatch_secondary_event(
        &mut self,
        obj: u32,
        opcode: u16,
        mut r: WlReader<'_>,
    ) -> io::Result<bool> {
        if self.secondary_surfaces.is_empty() {
            return Ok(false);
        }
        if opcode == EVT_CALLBACK_DONE {
            let matched = self.secondary_surfaces.iter_mut().find_map(|(&crtc_id, sec)| {
                if sec.frame_cb_id == Some(obj) {
                    sec.frame_cb_id = None;
                    sec.frame_cb_sent_at = None;
                    Some((crtc_id, sec.in_flight_commit_seq.take()))
                } else {
                    None
                }
            });
            if let Some((crtc_id, sec_seq)) = matched {
                if let Some(seq) = sec_seq {
                    self.complete_page_flips(crtc_id, seq);
                }
                self.try_present_pending_secondary(crtc_id)?;
                return Ok(true);
            }
        }
        if opcode == EVT_SURFACE_PREFERRED_BUFFER_SCALE
            && let Some(sec) = self
                .secondary_surfaces
                .values_mut()
                .find(|s| s.surface_id == obj)
            && let Some(scale) = r.i32()
            && scale >= 1
        {
            sec.output_scale = (scale as u32).clamp(1, 8);
            return Ok(true);
        }
        if let Some(sec) = self
            .secondary_surfaces
            .values_mut()
            .find(|s| s.toplevel_id == obj)
        {
            if opcode == EVT_TOPLEVEL_CONFIGURE
                && let (Some(w), Some(h)) = (r.i32(), r.i32())
                && w > 0
                && h > 0
            {
                sec.logical_size = (w as u32, h as u32);
            }
            return Ok(true);
        }
        if opcode == EVT_XDG_SURFACE_CONFIGURE
            && let Some((crtc_id, surface_id, was_configured, has_frame_cb)) = self
                .secondary_surfaces
                .iter_mut()
                .find_map(|(&crtc_id, sec)| {
                    if sec.xdg_surface_id == obj {
                        let was = sec.configured;
                        sec.configured = true;
                        Some((crtc_id, sec.surface_id, was, sec.frame_cb_id.is_some()))
                    } else {
                        None
                    }
                })
            && let Some(serial) = r.u32()
        {
            let ack = wl_msg(obj, REQ_XDG_SURFACE_ACK_CONFIGURE, &[serial]);
            self.conn.send(&ack, &[])?;
            if !was_configured {
                self.try_present_pending_secondary(crtc_id)?;
            } else if !self.try_present_pending_secondary(crtc_id)? && !has_frame_cb {
                let commit = wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]);
                self.conn.send(&commit, &[])?;
            }
            return Ok(true);
        }
        Ok(false)
    }

    fn append_pointer_gesture_bindings(
        &mut self,
        pg_id: u32,
        ptr_id: u32,
        out: &mut Vec<u8>,
    ) -> io::Result<()> {
        if self.swipe_gesture_id.is_none() {
            let swipe_id = self.alloc_id()?;
            self.swipe_gesture_id = Some(swipe_id);
            out.extend_from_slice(&wl_msg(
                pg_id,
                REQ_POINTER_GESTURES_GET_SWIPE_GESTURE,
                &[swipe_id, ptr_id],
            ));
        }
        if self.pinch_gesture_id.is_none() {
            let pinch_id = self.alloc_id()?;
            self.pinch_gesture_id = Some(pinch_id);
            out.extend_from_slice(&wl_msg(
                pg_id,
                REQ_POINTER_GESTURES_GET_PINCH_GESTURE,
                &[pinch_id, ptr_id],
            ));
        }
        Ok(())
    }

    fn alloc_mt_tracking_ids(&mut self, count: usize) -> Vec<u16> {
        let mut ids = Vec::with_capacity(count);
        for _ in 0..count {
            let id = self.next_mt_tracking_id;
            self.next_mt_tracking_id = self.next_mt_tracking_id.wrapping_add(1).max(1);
            ids.push(id);
        }
        ids
    }

    fn begin_swipe_gesture(&mut self, fingers: u32) {
        let count = (fingers as usize).clamp(2, TOUCHPAD_MAX_SLOTS);
        let tracking_ids = self.alloc_mt_tracking_ids(count);
        let gesture = ActiveGesture::Swipe {
            tracking_ids,
            cx: TOUCHPAD_CENTER_X,
            cy: TOUCHPAD_CENTER_Y,
        };
        let contacts = gesture.contacts();
        self.active_gesture = Some(gesture);
        self.evdev
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inject_multitouch_frame(&contacts);
    }

    fn update_swipe_gesture(&mut self, dx_fixed: i32, dy_fixed: i32) {
        let dx = f64::from(dx_fixed) / 256.0;
        let dy = f64::from(dy_fixed) / 256.0;
        let contacts = match self.active_gesture.as_mut() {
            Some(ActiveGesture::Swipe { cx, cy, .. }) => {
                *cx = (*cx + dx * GESTURE_DELTA_SCALE)
                    .clamp(1500.0, (TOUCHPAD_ABS_X_MAX as f64) - 1500.0);
                *cy = (*cy + dy * GESTURE_DELTA_SCALE)
                    .clamp(500.0, (TOUCHPAD_ABS_Y_MAX as f64) - 500.0);
                self.active_gesture.as_ref().map(ActiveGesture::contacts)
            }
            _ => None,
        };
        if let Some(contacts) = contacts {
            self.evdev
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .inject_multitouch_frame(&contacts);
        }
    }

    fn begin_pinch_gesture(&mut self, fingers: u32) {
        let count = (fingers as usize).clamp(2, TOUCHPAD_MAX_SLOTS);
        let tracking_ids = self.alloc_mt_tracking_ids(count);
        let gesture = ActiveGesture::Pinch {
            tracking_ids,
            cx: TOUCHPAD_CENTER_X,
            cy: TOUCHPAD_CENTER_Y,
            scale: 1.0,
            angle_rad: 0.0,
        };
        let contacts = gesture.contacts();
        self.active_gesture = Some(gesture);
        self.evdev
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .inject_multitouch_frame(&contacts);
    }

    fn update_pinch_gesture(
        &mut self,
        dx_fixed: i32,
        dy_fixed: i32,
        scale_fixed: i32,
        rotation_fixed: i32,
    ) {
        let dx = f64::from(dx_fixed) / 256.0;
        let dy = f64::from(dy_fixed) / 256.0;
        let new_scale = (f64::from(scale_fixed) / 256.0).clamp(0.1, 4.0);
        let rot_deg = f64::from(rotation_fixed) / 256.0;
        let contacts = match self.active_gesture.as_mut() {
            Some(ActiveGesture::Pinch {
                cx,
                cy,
                scale,
                angle_rad,
                ..
            }) => {
                *cx = (*cx + dx * GESTURE_DELTA_SCALE)
                    .clamp(1500.0, (TOUCHPAD_ABS_X_MAX as f64) - 1500.0);
                *cy = (*cy + dy * GESTURE_DELTA_SCALE)
                    .clamp(500.0, (TOUCHPAD_ABS_Y_MAX as f64) - 500.0);
                *scale = new_scale;
                *angle_rad += rot_deg.to_radians();
                self.active_gesture.as_ref().map(ActiveGesture::contacts)
            }
            _ => None,
        };
        if let Some(contacts) = contacts {
            self.evdev
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .inject_multitouch_frame(&contacts);
        }
    }

    fn end_active_gesture(&mut self) {
        if self.active_gesture.take().is_some() {
            self.evdev
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .inject_multitouch_frame(&[]);
        }
    }

    fn output_logical_bounds(&self) -> Option<(u32, u32)> {
        let (mw, mh) = self.wl_output_mode?;
        let scale = self.wl_output_scale.max(1);
        Some((mw.div_ceil(scale).max(1), mh.div_ceil(scale).max(1)))
    }

    fn clamp_windowed_logical_size(&mut self, size: (u32, u32)) -> (u32, u32) {
        let (w, h) = (size.0.max(1), size.1.max(1));
        if self.config.full_shell_mode {
            return (w, h);
        }
        if let Some((max_w, max_h)) = self.output_logical_bounds() {
            let cw = w.min(max_w);
            let ch = h.min(max_h);
            if (cw, ch) != (w, h) {
                let entry = ((w, h), (cw, ch));
                if self.last_clamped_log != Some(entry) {
                    self.last_clamped_log = Some(entry);
                    eprintln!(
                        "wc-kms-presenter: clamped oversized windowed configure {w}x{h} -> {cw}x{ch} (wl_output logical bounds {max_w}x{max_h})"
                    );
                }
            } else {
                self.last_clamped_log = None;
            }
            return (cw, ch);
        }
        (w, h)
    }

    fn set_output_scale(&mut self, scale: u32) {
        let clamped = scale.clamp(1, 8);
        if clamped != self.output_scale {
            self.output_scale = clamped;
            self.schedule_mode_update();
        }
    }

    fn desired_physical_mode(&self) -> (u32, u32) {
        let scale = self.output_scale.max(1);
        (
            self.logical_size
                .0
                .max(1)
                .saturating_mul(scale)
                .min(u16::MAX as u32),
            self.logical_size
                .1
                .max(1)
                .saturating_mul(scale)
                .min(u16::MAX as u32),
        )
    }

    fn schedule_mode_update(&mut self) {
        if self.config.full_shell_mode && self.display_backend.is_some() {
            // In Full-Shell multi-monitor mode, physical modes come directly
            // from HostDisplayBackend rather than clamping to one window resize.
            return;
        }
        let new_mode = self.desired_physical_mode();
        if new_mode == self.current_mode {
            self.pending_resize = None;
        } else if self.config.resize_debounce.is_zero() || !self.configured {
            // Apply the initial startup configure (before xdg_surface is
            // configured) immediately with 0ms debounce; keep the 100ms
            // debounce exclusively for subsequent interactive drag resizes.
            self.pending_resize = None;
            self.apply_resize_mode(new_mode);
        } else {
            self.pending_resize = Some((
                new_mode.0,
                new_mode.1,
                Instant::now() + self.config.resize_debounce,
            ));
        }
    }

    fn complete_page_flips(&self, crtc_id: u32, up_to_commit_seq: u64) {
        self.shared_drm
            .complete_page_flips(crtc_id, up_to_commit_seq);
    }

    fn apply_resize_mode(&mut self, new_mode: (u32, u32)) {
        if new_mode == self.current_mode {
            return;
        }
        let old_mode = self.current_mode;
        self.current_mode = new_mode;
        if self.last_disconnect_pulse_mode.is_some_and(|m| m != new_mode) {
            self.last_disconnect_pulse_mode = None;
        }
        let (mm_w, mm_h) = physical_mm_for_logical_size(self.logical_size.0, self.logical_size.1);
        let modes = build_mode_list(new_mode.0, new_mode.1);
        {
            let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            drm.shared().set_physical_mm(mm_w, mm_h);
            drm.set_modes(modes);
            drm.shared().set_connector_connected(0, true);
        }
        let delivered = {
            self.uevent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .broadcast_drm_hotplug()
        };
        let already_pulsed = self.last_disconnect_pulse_mode == Some(new_mode);
        let needs_modeset = !already_pulsed
            && self.logged_first_frame
            && self
                .last_presented_commit
                .as_ref()
                .is_some_and(|c| c.active && (c.width, c.height) != new_mode);
        self.resize_hotplug_fallback = needs_modeset.then(|| ResizeHotplugFallback::AwaitingModeset {
            target: new_mode,
            deadline: Instant::now() + RESIZE_HOTPLUG_FALLBACK_TIMEOUT,
        });
        eprintln!(
            "wc-kms-presenter: resize {}x{} -> {}x{} (logical={}x{}, scale={}, mm={}x{}, hotplug_delivered={delivered})",
            old_mode.0,
            old_mode.1,
            new_mode.0,
            new_mode.1,
            self.logical_size.0,
            self.logical_size.1,
            self.output_scale,
            mm_w,
            mm_h,
        );
    }

    fn flush_pending_resize(&mut self, now: Instant) -> bool {
        let mut acted = false;
        if let Some((w, h, deadline)) = self.pending_resize
            && now >= deadline
        {
            self.pending_resize = None;
            self.apply_resize_mode((w, h));
            acted = true;
        }
        match self.resize_hotplug_fallback {
            Some(ResizeHotplugFallback::AwaitingModeset { target, deadline })
                if now >= deadline =>
            {
                let modeset_applied_in_kms =
                    self.shared_drm.output_by_crtc(CRTC_ID).is_some_and(|out| {
                        out.active
                            && out.active_mode.as_ref().is_some_and(|m| {
                                (u32::from(m.hdisplay), u32::from(m.vdisplay)) == target
                            })
                    });
                let frame_presented_at_target = self
                    .last_presented_commit
                    .as_ref()
                    .is_some_and(|c| c.active && (c.width, c.height) == target);
                let still_stale = target == self.current_mode
                    && self.last_disconnect_pulse_mode != Some(target)
                    && !modeset_applied_in_kms
                    && !frame_presented_at_target;
                if still_stale {
                    self.last_disconnect_pulse_mode = Some(target);
                    {
                        let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
                        drm.shared().set_connector_connected(0, false);
                    }
                    let delivered = self
                        .uevent
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .broadcast_drm_hotplug();
                    self.resize_hotplug_fallback = Some(ResizeHotplugFallback::DisconnectPulse {
                        target,
                        reconnect_at: now + RESIZE_HOTPLUG_DISCONNECT_PULSE,
                    });
                    eprintln!(
                        "wc-kms-presenter: resize {}x{} not applied in-place; pulsing connector disconnect (hotplug_delivered={delivered})",
                        target.0, target.1,
                    );
                    acted = true;
                } else {
                    self.resize_hotplug_fallback = None;
                }
            }
            Some(ResizeHotplugFallback::DisconnectPulse {
                target,
                reconnect_at,
            }) if now >= reconnect_at => {
                self.resize_hotplug_fallback = None;
                let mode = self.current_mode;
                let (mm_w, mm_h) =
                    physical_mm_for_logical_size(self.logical_size.0, self.logical_size.1);
                let modes = build_mode_list(mode.0, mode.1);
                {
                    let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
                    drm.shared().set_physical_mm(mm_w, mm_h);
                    drm.set_modes(modes);
                    drm.shared().set_connector_connected(0, true);
                }
                let delivered = self
                    .uevent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .broadcast_drm_hotplug();
                eprintln!(
                    "wc-kms-presenter: reconnected connector at {}x{} after disconnect pulse (target={}x{}, hotplug_delivered={delivered})",
                    mode.0, mode.1, target.0, target.1,
                );
                acted = true;
            }
            _ => {}
        }
        acted
    }

    fn flush_timed_out_flips(&mut self, now: Instant) -> io::Result<()> {
        if self.frame_cb_id.is_some()
            && self
                .frame_cb_sent_at
                .is_some_and(|at| now.saturating_duration_since(at) >= FRAME_CB_FLIP_TIMEOUT)
        {
            self.frame_cb_id = None;
            self.frame_cb_sent_at = None;
            if let Some(seq) = self.in_flight_commit_seq.take() {
                self.complete_page_flips(CRTC_ID, seq);
            }
            self.try_present_pending()?;
        }
        let timed_out_sec: Vec<(u32, Option<u64>)> = self
            .secondary_surfaces
            .iter_mut()
            .filter_map(|(&crtc_id, sec)| {
                if sec.frame_cb_id.is_some()
                    && sec
                        .frame_cb_sent_at
                        .is_some_and(|at| now.saturating_duration_since(at) >= FRAME_CB_FLIP_TIMEOUT)
                {
                    sec.frame_cb_id = None;
                    sec.frame_cb_sent_at = None;
                    Some((crtc_id, sec.in_flight_commit_seq.take()))
                } else {
                    None
                }
            })
            .collect();
        for (crtc_id, sec_seq) in timed_out_sec {
            if let Some(seq) = sec_seq {
                self.complete_page_flips(crtc_id, seq);
            }
            self.try_present_pending_secondary(crtc_id)?;
        }
        Ok(())
    }

    fn poll_timeout_ms(&self, now: Instant) -> i32 {
        let mut earliest: Option<Instant> = None;
        let mut consider = |deadline: Instant| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(deadline),
                None => deadline,
            });
        };
        if let Some((_, _, deadline)) = self.pending_resize {
            consider(deadline);
        }
        match self.resize_hotplug_fallback {
            Some(ResizeHotplugFallback::AwaitingModeset { deadline, .. }) => consider(deadline),
            Some(ResizeHotplugFallback::DisconnectPulse { reconnect_at, .. }) => {
                consider(reconnect_at)
            }
            None => {}
        }
        if self.frame_cb_id.is_some()
            && let Some(sent_at) = self.frame_cb_sent_at
        {
            consider(sent_at + FRAME_CB_FLIP_TIMEOUT);
        }
        for sec in self.secondary_surfaces.values() {
            if sec.frame_cb_id.is_some()
                && let Some(sent_at) = sec.frame_cb_sent_at
            {
                consider(sent_at + FRAME_CB_FLIP_TIMEOUT);
            }
        }
        match earliest {
            None => -1,
            Some(deadline) => {
                let rem = deadline.saturating_duration_since(now);
                let ms = rem.as_millis().min(i32::MAX as u128) as i32;
                ms.max(1)
            }
        }
    }

    fn scale_pointer_fixed(&self, sx_fixed: i32, sy_fixed: i32) -> (i32, i32) {
        // Map pointer coordinates against the actual presented surface logical
        // dimensions (falling back to the host window's logical size before the
        // first frame) so clicks stay aligned even when the guest FB lags behind
        // a window resize.
        let (surf_w, surf_h) = self.presented_logical_size.unwrap_or(self.logical_size);
        let win_w = surf_w.max(1) as f64;
        let win_h = surf_h.max(1) as f64;
        let sx = (f64::from(sx_fixed) / 256.0).clamp(0.0, win_w);
        let sy = (f64::from(sy_fixed) / 256.0).clamp(0.0, win_h);
        let abs_x = ((sx / win_w) * 65535.0).round() as i32;
        let abs_y = ((sy / win_h) * 65535.0).round() as i32;
        (abs_x.clamp(0, 65535), abs_y.clamp(0, 65535))
    }

    fn flush_pointer_frame(&mut self) {
        let abs = self.pending_abs.take();
        let v120 = if self.pending_v120_set {
            self.scroll_v_frac = 0.0;
            self.pending_v120
        } else if self.pending_v_legacy != 0.0 {
            let total = self.scroll_v_frac + self.pending_v_legacy;
            let emit = total.round() as i32;
            self.scroll_v_frac = total - f64::from(emit);
            emit
        } else {
            0
        };
        let h120 = if self.pending_h120_set {
            self.scroll_h_frac = 0.0;
            self.pending_h120
        } else if self.pending_h_legacy != 0.0 {
            let total = self.scroll_h_frac + self.pending_h_legacy;
            let emit = total.round() as i32;
            self.scroll_h_frac = total - f64::from(emit);
            emit
        } else {
            0
        };
        let stop_v = self.pending_axis_stop_v;
        let stop_h = self.pending_axis_stop_h;

        self.pending_v120 = 0;
        self.pending_h120 = 0;
        self.pending_v120_set = false;
        self.pending_h120_set = false;
        self.pending_v_legacy = 0.0;
        self.pending_h_legacy = 0.0;
        self.pending_axis_stop_v = false;
        self.pending_axis_stop_h = false;

        if abs.is_some() || v120 != 0 || h120 != 0 {
            let mut evdev = self.evdev.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((x, y)) = abs {
                evdev.inject_abs_motion(x, y);
            }
            if v120 != 0 || h120 != 0 {
                self.wheel_v_accum += v120;
                self.wheel_h_accum += h120;
                let rel_v = self.wheel_v_accum / 120;
                self.wheel_v_accum %= 120;
                let rel_h = self.wheel_h_accum / 120;
                self.wheel_h_accum %= 120;
                evdev.inject_wheel(v120, h120, rel_v, rel_h);
            }
        }

        if stop_v {
            self.scroll_v_frac = 0.0;
            self.wheel_v_accum = 0;
        }
        if stop_h {
            self.scroll_h_frac = 0.0;
            self.wheel_h_accum = 0;
        }
    }

    fn on_new_commit(&mut self, commit: KmsScanoutCommit) -> io::Result<()> {
        if self.config.full_shell_mode && self.display_backend.is_some() {
            self.forward_modeset_requests();
        }
        if commit.crtc_id == CRTC_ID {
            if commit.active && commit.backing.is_some() {
                if let Some(ResizeHotplugFallback::AwaitingModeset { target, .. }) =
                    self.resize_hotplug_fallback
                    && (commit.width, commit.height) == target
                {
                    self.resize_hotplug_fallback = None;
                }
                if self.last_disconnect_pulse_mode == Some((commit.width, commit.height)) {
                    self.last_disconnect_pulse_mode = None;
                }
            }
            let replaced = self.pending_commit.replace(commit);
            if let Some(prev) = replaced
                && self.frame_cb_id.is_none()
            {
                self.complete_page_flips(CRTC_ID, prev.commit_seq);
            }
            self.try_present_pending()?;
        } else {
            let crtc_id = commit.crtc_id;
            let commit_seq = commit.commit_seq;
            if let Some(sec) = self.secondary_surfaces.get_mut(&crtc_id) {
                let no_frame = sec.frame_cb_id.is_none();
                let replaced = sec.pending_commit.replace(commit);
                if let Some(prev) = replaced
                    && no_frame
                {
                    self.complete_page_flips(crtc_id, prev.commit_seq);
                }
                self.try_present_pending_secondary(crtc_id)?;
            } else {
                self.complete_page_flips(crtc_id, commit_seq);
            }
        }
        Ok(())
    }

    /// Synchronize physical host displays (excluding `"Waycompose Stage"`) into
    /// `sv-drm`'s multi-output KMS state, broadcast `HOTPLUG=1` when changed,
    /// and spawn/tear down secondary borderless Wayland surfaces.
    fn sync_host_displays(&mut self, broadcast_hotplug: bool) -> io::Result<bool> {
        if !self.config.full_shell_mode {
            return Ok(false);
        }
        let Some(ref backend) = self.display_backend else {
            return Ok(false);
        };
        let displays = match backend.enumerate_displays() {
            Ok(d) => d,
            Err(e) => {
                eprintln!("wc-kms-presenter: host display enumeration failed: {e}");
                return Ok(false);
            }
        };
        if displays.is_empty() {
            return Ok(false);
        }

        let descs: Vec<KmsOutputDesc> = displays
            .iter()
            .map(HostDisplayInfo::to_kms_output_desc)
            .collect();
        self.host_displays = displays.iter().map(|d| (d.display_id, d.clone())).collect();
        if let Some(primary) = displays.first() {
            self.logical_size = (primary.logical_width.max(1), primary.logical_height.max(1));
            self.current_mode = (
                primary.current_mode.pixel_width.max(1),
                primary.current_mode.pixel_height.max(1),
            );
            self.output_scale = primary.scale_factor().clamp(1, 8);
        }

        let changed = {
            let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            drm.shared().update_outputs(&descs)
        };
        if changed && broadcast_hotplug {
            let delivered = self
                .uevent
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .broadcast_drm_hotplug();
            eprintln!(
                "wc-kms-presenter: host display hotplug synced {} physical display(s) (hotplug_delivered={delivered})",
                descs.len(),
            );
        }
        if self.bound {
            self.sync_secondary_surfaces()?;
        }
        Ok(changed)
    }

    /// Create dedicated borderless fullscreen Wayland surfaces for newly
    /// connected secondary physical displays (`output_index >= 1`) and destroy
    /// surfaces for unplugged secondary displays.
    fn sync_secondary_surfaces(&mut self) -> io::Result<()> {
        if !self.bound || !self.config.full_shell_mode {
            return Ok(());
        }
        let (Some(compositor_id), Some(wm_base_id)) = (self.compositor_id, self.wm_base_id) else {
            return Ok(());
        };
        let outputs = {
            let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            drm.shared().outputs_snapshot()
        };

        let mut desired_crtcs: HashSet<u32> = HashSet::new();
        for out in &outputs {
            if out.output_index >= 1 && out.connected {
                desired_crtcs.insert(out.crtc_id);
            }
        }

        // Tear down secondary surfaces whose physical display was unplugged.
        let stale: Vec<u32> = self
            .secondary_surfaces
            .keys()
            .copied()
            .filter(|crtc_id| !desired_crtcs.contains(crtc_id))
            .collect();
        let mut out_msgs = Vec::new();
        for crtc_id in stale {
            if let Some(sec) = self.secondary_surfaces.remove(&crtc_id) {
                out_msgs.extend_from_slice(&wl_msg(sec.toplevel_id, REQ_TOPLEVEL_DESTROY, &[]));
                out_msgs.extend_from_slice(&wl_msg(
                    sec.xdg_surface_id,
                    REQ_XDG_SURFACE_DESTROY,
                    &[],
                ));
                out_msgs.extend_from_slice(&wl_msg(sec.surface_id, REQ_SURFACE_DESTROY, &[]));
                eprintln!(
                    "wc-kms-presenter: tore down secondary surface for unplugged CRTC {} (display_id={})",
                    sec.crtc_id, sec.display_id,
                );
            }
        }

        // Create surfaces for newly connected secondary displays and refresh existing ones.
        for out in &outputs {
            if out.output_index < 1 || !out.connected {
                continue;
            }
            let mode_dims = out
                .current_mode
                .as_ref()
                .or_else(|| out.modes.first())
                .map_or((1920, 1080), |m| (u32::from(m.hdisplay), u32::from(m.vdisplay)));
            let scale = out.scale.clamp(1, 8);
            let logical = (mode_dims.0.div_ceil(scale), mode_dims.1.div_ceil(scale));

            if let Some(sec) = self.secondary_surfaces.get_mut(&out.crtc_id) {
                sec.display_id = out.display_id;
                sec.output_scale = scale;
                sec.current_mode = mode_dims;
                sec.logical_size = logical;
                continue;
            }

            let surface_id = self.alloc_id()?;
            let xdg_surface_id = self.alloc_id()?;
            let toplevel_id = self.alloc_id()?;

            out_msgs.extend_from_slice(&wl_msg(
                compositor_id,
                REQ_COMPOSITOR_CREATE_SURFACE,
                &[surface_id],
            ));
            out_msgs.extend_from_slice(&wl_msg(
                wm_base_id,
                REQ_WM_BASE_GET_XDG_SURFACE,
                &[xdg_surface_id, surface_id],
            ));
            out_msgs.extend_from_slice(&wl_msg(
                xdg_surface_id,
                REQ_XDG_SURFACE_GET_TOPLEVEL,
                &[toplevel_id],
            ));

            let title = format!("{} [{}]", self.config.title, out.name);
            let mut title_body = Vec::new();
            wl_push_string(&mut title_body, &title);
            out_msgs.extend_from_slice(&wl_finish(toplevel_id, REQ_TOPLEVEL_SET_TITLE, &title_body));

            let app_id = format!("{}.output.{}", self.config.app_id, out.display_id);
            let mut app_id_body = Vec::new();
            wl_push_string(&mut app_id_body, &app_id);
            out_msgs.extend_from_slice(&wl_finish(
                toplevel_id,
                REQ_TOPLEVEL_SET_APP_ID,
                &app_id_body,
            ));
            out_msgs.extend_from_slice(&wl_msg(toplevel_id, REQ_TOPLEVEL_SET_FULLSCREEN, &[0]));
            out_msgs.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]));

            self.secondary_surfaces.insert(
                out.crtc_id,
                SecondaryOutputSurface {
                    crtc_id: out.crtc_id,
                    display_id: out.display_id,
                    surface_id,
                    xdg_surface_id,
                    toplevel_id,
                    configured: false,
                    output_scale: scale,
                    logical_size: logical,
                    current_mode: mode_dims,
                    frame_cb_id: None,
                    in_flight_commit_seq: None,
                    frame_cb_sent_at: None,
                    pending_commit: None,
                    attached_primary_buf: None,
                },
            );
            eprintln!(
                "wc-kms-presenter: spawned borderless secondary surface for CRTC {} (slot={}, display_id={}, {}x{}, scale={scale})",
                out.crtc_id, out.output_index, out.display_id, mode_dims.0, mode_dims.1,
            );
        }

        if !out_msgs.is_empty() {
            self.conn.send(&out_msgs, &[])?;
            self.prune_dead_buffers()?;
        }
        Ok(())
    }

    /// Forward mode/origin changes committed by Linux KWin/GNOME/COSMIC onto
    /// physical host displays via [`HostDisplayBackend::apply_display_layout`].
    fn forward_modeset_requests(&mut self) {
        let Some(ref backend) = self.display_backend else {
            return;
        };
        let reqs = {
            let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            drm.shared().drain_modeset_requests()
        };
        if reqs.is_empty() {
            return;
        }
        let mut changes = Vec::new();
        for req in reqs {
            if !req.active || req.display_id == 0 {
                continue;
            }
            let Some(mode) = req.mode else {
                continue;
            };
            let want_w = u32::from(mode.hdisplay);
            let want_h = u32::from(mode.vdisplay);
            let want_hz = if mode.vrefresh == 0 { 60 } else { mode.vrefresh };

            let (mode_changed, origin_changed) = match self.host_displays.get(&req.display_id) {
                Some(cached) => {
                    let cur = &cached.current_mode;
                    let cur_hz = if cur.refresh_hz == 0 { 60 } else { cur.refresh_hz };
                    let dims_match = (cur.pixel_width == want_w && cur.pixel_height == want_h)
                        || (cur.logical_width == want_w
                            && cur.logical_height == want_h
                            && !cur.is_hidpi);
                    let m_chg = !(dims_match && cur_hz == want_hz);
                    let o_chg = req.origin != (cached.origin_x, cached.origin_y);
                    (m_chg, o_chg)
                }
                None => (true, false),
            };
            if mode_changed || origin_changed {
                changes.push(DisplayModeChange {
                    display_id: req.display_id,
                    width: mode_changed.then_some(want_w),
                    height: mode_changed.then_some(want_h),
                    refresh_hz: mode_changed.then_some(want_hz),
                    origin: origin_changed.then_some(req.origin),
                });
            }
        }
        if changes.is_empty() {
            return;
        }
        match backend.apply_display_layout(&changes, self.config.sole_wm_mode) {
            Ok(scope) => {
                eprintln!(
                    "wc-kms-presenter: applied {} host display mode change(s) (scope={}, sole_wm={})",
                    changes.len(),
                    scope.as_str(),
                    self.config.sole_wm_mode,
                );
                if let Ok(refreshed) = backend.enumerate_displays() {
                    self.host_displays = refreshed.into_iter().map(|d| (d.display_id, d)).collect();
                }
            }
            Err(e) => {
                eprintln!(
                    "wc-kms-presenter: failed to apply host display layout ({} change(s)): {e}",
                    changes.len(),
                );
            }
        }
    }

    fn try_present_pending_secondary(&mut self, crtc_id: u32) -> io::Result<bool> {
        let can_present = self
            .secondary_surfaces
            .get(&crtc_id)
            .is_some_and(|s| s.configured && s.frame_cb_id.is_none());
        if !can_present {
            return Ok(false);
        }
        let commit = self
            .secondary_surfaces
            .get_mut(&crtc_id)
            .and_then(|s| s.pending_commit.take());
        let Some(commit) = commit else {
            return Ok(false);
        };
        self.present_secondary_commit(crtc_id, &commit)
    }

    fn present_secondary_commit(
        &mut self,
        crtc_id: u32,
        commit: &KmsScanoutCommit,
    ) -> io::Result<bool> {
        let Some((surface_id, output_scale, current_mode, logical_size)) = self
            .secondary_surfaces
            .get(&crtc_id)
            .map(|s| (s.surface_id, s.output_scale, s.current_mode, s.logical_size))
        else {
            return Ok(false);
        };

        let primary_buf = if commit.active
            && let Some(ref backing) = commit.backing
        {
            let primary_offset = commit.primary_fb.as_ref().map_or(0, |fb| fb.offset);
            self.ensure_buffer_for_backing(BufferDesc {
                gem_id: commit.gem_id,
                backing,
                width: commit.width,
                height: commit.height,
                stride: commit.stride,
                offset: primary_offset,
                fourcc: commit.fourcc,
                modifier: commit.modifier,
            })?
        } else {
            None
        };

        let mut committed = false;
        if let Some(buf_id) = primary_buf {
            let cb_id = self.alloc_id()?;
            let scale = output_scale.max(1);
            let buf_scale = if scale > 1
                && commit.width.is_multiple_of(scale)
                && commit.height.is_multiple_of(scale)
                && ((commit.width, commit.height) == current_mode
                    || commit.width > logical_size.0
                    || commit.height > logical_size.1)
            {
                scale
            } else {
                1
            };
            let mut out = Vec::new();
            if self.compositor_version >= 3 {
                out.extend_from_slice(&wl_msg(
                    surface_id,
                    REQ_SURFACE_SET_BUFFER_SCALE,
                    &[buf_scale],
                ));
            }
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_ATTACH, &[buf_id, 0, 0]));
            out.extend_from_slice(&self.damage_request(
                surface_id,
                commit.width,
                commit.height,
                buf_scale,
            ));
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_FRAME, &[cb_id]));
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]));
            self.conn.send(&out, &[])?;
            if let Some(sec) = self.secondary_surfaces.get_mut(&crtc_id) {
                sec.attached_primary_buf = Some(buf_id);
                sec.frame_cb_id = Some(cb_id);
                sec.in_flight_commit_seq = Some(commit.commit_seq);
                sec.frame_cb_sent_at = Some(Instant::now());
            }
            committed = true;
        } else {
            self.complete_page_flips(crtc_id, commit.commit_seq);
        }
        self.prune_dead_buffers()?;
        Ok(committed)
    }

    fn try_present_pending(&mut self) -> io::Result<bool> {
        if !self.configured || self.frame_cb_id.is_some() {
            return Ok(false);
        }
        let Some(commit) = self.pending_commit.take() else {
            return Ok(false);
        };
        let committed = self.present_commit(&commit)?;
        self.last_presented_commit = Some(commit);
        Ok(committed)
    }

    fn ensure_buffer_for_backing(&mut self, desc: BufferDesc<'_>) -> io::Result<Option<u32>> {
        let BufferDesc {
            gem_id,
            backing,
            width,
            height,
            stride,
            offset,
            fourcc,
            modifier,
        } = desc;
        if width == 0 || height == 0 || stride == 0 {
            return Ok(None);
        }
        match backing {
            GemBacking::Prime(token) => {
                let Some(dmabuf_id) = self.dmabuf_id else {
                    if !self.logged_no_dmabuf {
                        self.logged_no_dmabuf = true;
                        eprintln!(
                            "wc-kms-presenter: dropping PRIME commit (zwp_linux_dmabuf_v1 global unavailable)"
                        );
                    }
                    return Ok(None);
                };
                let key = DmabufKey {
                    gem_id,
                    width,
                    height,
                    stride,
                    offset,
                    fourcc,
                    modifier,
                };
                if let Some(&buf_id) = self.dmabuf_cache.get(&key) {
                    return Ok(Some(buf_id));
                }
                let native_fd = {
                    self.drm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .prime_fd_by_nonce(&token.nonce)
                };
                let Some(native_fd) = native_fd else {
                    if !self.logged_missing_prime_fd {
                        self.logged_missing_prime_fd = true;
                        eprintln!(
                            "wc-kms-presenter: missing native PRIME backing fd for gem_id={gem_id} ({width}x{height} fourcc={fourcc:#010x})"
                        );
                    }
                    return Ok(None);
                };

                // Register token identity on `<wayland_socket>.prime` once per
                // nonce so `wc-compositor`'s native PRIME registry retains the
                // inode even if the guest closes its local dma-buf fd.
                if let Some(ref prime_path) = self.config.prime_socket
                    && !self.registered_nonces.contains(&token.nonce)
                {
                    if self.prime_reg_stream.is_none() {
                        match UnixStream::connect(prime_path) {
                            Ok(stream) => {
                                let _ = stream.set_read_timeout(Some(PRIME_REG_IO_TIMEOUT));
                                let _ = stream.set_write_timeout(Some(PRIME_REG_IO_TIMEOUT));
                                #[cfg(target_os = "macos")]
                                // SAFETY: `stream` is an open socket fd and `one` is a valid c_int.
                                unsafe {
                                    let one: libc::c_int = 1;
                                    let _ = libc::setsockopt(
                                        stream.as_raw_fd(),
                                        libc::SOL_SOCKET,
                                        libc::SO_NOSIGPIPE,
                                        (&raw const one).cast(),
                                        std::mem::size_of::<libc::c_int>() as libc::socklen_t,
                                    );
                                }
                                self.prime_reg_stream = Some(stream);
                            }
                            Err(e) => {
                                if !self.logged_prime_reg_err {
                                    self.logged_prime_reg_err = true;
                                    eprintln!(
                                        "wc-kms-presenter: failed to connect to PRIME registry {}: {e}",
                                        prime_path.display()
                                    );
                                }
                                return Ok(None);
                            }
                        }
                    }
                    if let Some(ref mut stream) = self.prime_reg_stream {
                        let encoded = token.encode();
                        match dwsl_drm::native_prime::register(stream, native_fd.as_fd(), &encoded) {
                            Ok(()) => {
                                self.registered_nonces.insert(token.nonce);
                                self.logged_prime_reg_err = false;
                            }
                            Err(e) => {
                                // Drop broken registration connection so next
                                // commit can reconnect cleanly; never send an
                                // unregistered fd to zwp_linux_dmabuf_v1.
                                self.prime_reg_stream = None;
                                if !self.logged_prime_reg_err {
                                    self.logged_prime_reg_err = true;
                                    eprintln!(
                                        "wc-kms-presenter: native PRIME registration failed on {}: {e}",
                                        prime_path.display()
                                    );
                                }
                                return Ok(None);
                            }
                        }
                    }
                }

                let params_id = self.alloc_id()?;
                let buf_id = self.alloc_id()?;

                let create_params = wl_msg(dmabuf_id, REQ_DMABUF_CREATE_PARAMS, &[params_id]);
                self.conn.send(&create_params, &[])?;

                let mod_hi = (modifier >> 32) as u32;
                let mod_lo = (modifier & 0xffff_ffff) as u32;
                let add_plane = wl_msg(
                    params_id,
                    REQ_DMABUF_PARAMS_ADD,
                    &[0, offset, stride, mod_hi, mod_lo],
                );
                self.conn.send(&add_plane, &[native_fd.as_fd()])?;

                let mut tail = wl_msg(
                    params_id,
                    REQ_DMABUF_PARAMS_CREATE_IMMED,
                    &[buf_id, width, height, fourcc, 0],
                );
                tail.extend_from_slice(&wl_msg(params_id, REQ_DMABUF_PARAMS_DESTROY, &[]));
                self.conn.send(&tail, &[])?;

                self.dmabuf_cache.insert(key, buf_id);
                Ok(Some(buf_id))
            }
            GemBacking::Dumb(info) => {
                let Some(row_bytes) = u64::from(width).checked_mul(4) else {
                    return Ok(None);
                };
                if u64::from(stride) < row_bytes {
                    return Ok(None);
                }
                let Some(required_end) = u64::from(stride)
                    .checked_mul(u64::from(height - 1))
                    .and_then(|n| n.checked_add(row_bytes))
                    .and_then(|n| n.checked_add(u64::from(offset)))
                else {
                    return Ok(None);
                };
                if required_end > info.size {
                    return Ok(None);
                }
                let shm_fmt = match fourcc {
                    DRM_FORMAT_ARGB8888 => WL_SHM_FORMAT_ARGB8888,
                    DRM_FORMAT_XRGB8888 => WL_SHM_FORMAT_XRGB8888,
                    other => other,
                };
                let key = ShmKey {
                    gem_id: info.gem_id,
                    width,
                    height,
                    stride,
                    offset,
                    shm_fmt,
                };
                if let Some(entry) = self.shm_cache.get(&key) {
                    return Ok(Some(entry.buf_id));
                }
                let backing_fd = {
                    self.drm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .dumb_backing_fd(info.gem_id)
                };
                let Some(backing_fd) = backing_fd else {
                    if !self.logged_missing_dumb_fd {
                        self.logged_missing_dumb_fd = true;
                        eprintln!(
                            "wc-kms-presenter: missing dumb backing fd for gem_id={} ({width}x{height} fourcc={fourcc:#010x})",
                            info.gem_id
                        );
                    }
                    return Ok(None);
                };

                let Some(shm_id) = self.shm_id else {
                    return Ok(None);
                };
                // Wayland wl_shm.create_pool/create_buffer take signed 32-bit `int` arguments;
                // reject out-of-range sizes/geometry cleanly instead of truncating and triggering
                // a fatal Wayland protocol error.
                let (Ok(pool_size), Ok(_off_i32), Ok(_w_i32), Ok(_h_i32), Ok(_stride_i32)) = (
                    i32::try_from(info.size),
                    i32::try_from(offset),
                    i32::try_from(width),
                    i32::try_from(height),
                    i32::try_from(stride),
                ) else {
                    return Ok(None);
                };
                let pool_id = self.alloc_id()?;
                let buf_id = self.alloc_id()?;

                let create_pool = wl_msg(shm_id, REQ_SHM_CREATE_POOL, &[pool_id, pool_size as u32]);
                self.conn.send(&create_pool, &[backing_fd.as_fd()])?;

                let create_buf = wl_msg(
                    pool_id,
                    REQ_SHM_POOL_CREATE_BUFFER,
                    &[buf_id, offset, width, height, stride, shm_fmt],
                );
                self.conn.send(&create_buf, &[])?;

                self.shm_cache
                    .insert(key, ShmBufEntry { pool_id, buf_id });
                Ok(Some(buf_id))
            }
        }
    }

    fn primary_buffer_scale(&self, buf_w: u32, buf_h: u32) -> u32 {
        let scale = self.output_scale.max(1);
        if scale == 1 || !buf_w.is_multiple_of(scale) || !buf_h.is_multiple_of(scale) {
            return 1;
        }
        if (buf_w, buf_h) == self.current_mode
            || (buf_w > self.logical_size.0 && buf_h > self.logical_size.1)
        {
            scale
        } else {
            1
        }
    }

    fn cursor_buffer_scale(&self, buf_w: u32, buf_h: u32) -> u32 {
        let scale = self.output_scale.max(1);
        if scale > 1 && buf_w.is_multiple_of(scale) && buf_h.is_multiple_of(scale) {
            scale
        } else {
            1
        }
    }

    fn damage_request(
        &self,
        surface_id: u32,
        width: u32,
        height: u32,
        buffer_scale: u32,
    ) -> Vec<u8> {
        if self.compositor_version >= 4 {
            wl_msg(surface_id, REQ_SURFACE_DAMAGE_BUFFER, &[0, 0, width, height])
        } else {
            let scale = buffer_scale.max(1);
            wl_msg(
                surface_id,
                REQ_SURFACE_DAMAGE,
                &[0, 0, width.div_ceil(scale), height.div_ceil(scale)],
            )
        }
    }

    fn present_commit(&mut self, commit: &KmsScanoutCommit) -> io::Result<bool> {
        // Update hardware cursor surface first if cursor plane state changed.
        self.apply_cursor_state(commit)?;

        // Present primary scanout plane.
        let primary_buf = if commit.active
            && let Some(ref backing) = commit.backing
        {
            let primary_offset = commit.primary_fb.as_ref().map_or(0, |fb| fb.offset);
            self.ensure_buffer_for_backing(BufferDesc {
                gem_id: commit.gem_id,
                backing,
                width: commit.width,
                height: commit.height,
                stride: commit.stride,
                offset: primary_offset,
                fourcc: commit.fourcc,
                modifier: commit.modifier,
            })?
        } else {
            if !self.logged_first_frame && !self.logged_inactive_commit {
                self.logged_inactive_commit = true;
                eprintln!(
                    "wc-kms-presenter: commit seq={} skipped (active={}, has_backing={}, fb={})",
                    commit.commit_seq,
                    commit.active,
                    commit.backing.is_some(),
                    commit.fb_id,
                );
            }
            None
        };

        let mut committed = false;
        if let (Some(buf_id), Some(surface_id)) = (primary_buf, self.surface_id) {
            let cb_id = self.alloc_id()?;
            let buf_scale = self.primary_buffer_scale(commit.width, commit.height);
            let mut out = Vec::new();
            if self.compositor_version >= 3 {
                out.extend_from_slice(&wl_msg(
                    surface_id,
                    REQ_SURFACE_SET_BUFFER_SCALE,
                    &[buf_scale],
                ));
            }
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_ATTACH, &[buf_id, 0, 0]));
            out.extend_from_slice(&self.damage_request(
                surface_id,
                commit.width,
                commit.height,
                buf_scale,
            ));
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_FRAME, &[cb_id]));
            out.extend_from_slice(&wl_msg(surface_id, REQ_SURFACE_COMMIT, &[]));
            self.conn.send(&out, &[])?;
            self.attached_primary_buf = Some(buf_id);
            self.frame_cb_id = Some(cb_id);
            self.in_flight_commit_seq = Some(commit.commit_seq);
            self.frame_cb_sent_at = Some(Instant::now());
            self.presented_logical_size = Some((
                commit.width.div_ceil(buf_scale).max(1),
                commit.height.div_ceil(buf_scale).max(1),
            ));
            committed = true;
            if !self.logged_first_frame {
                self.logged_first_frame = true;
                let kind = match commit.backing.as_ref() {
                    Some(GemBacking::Prime(_)) => "prime",
                    Some(GemBacking::Dumb(_)) => "dumb",
                    None => "none",
                };
                eprintln!(
                    "wc-kms-presenter: first frame presented (kind={kind}, fb={}, {}x{}, scale={buf_scale}, stride={}, fourcc={:#010x}, mod={:#x})",
                    commit.fb_id,
                    commit.width,
                    commit.height,
                    commit.stride,
                    commit.fourcc,
                    commit.modifier,
                );
            }
        } else {
            self.complete_page_flips(commit.crtc_id, commit.commit_seq);
        }

        self.prune_dead_buffers()?;
        Ok(committed)
    }

    fn apply_cursor_state(&mut self, commit: &KmsScanoutCommit) -> io::Result<()> {
        let cur = &commit.cursor;
        let disabled = CursorApplied {
            enabled: false,
            fb_id: 0,
            gem_id: 0,
            buf_id: 0,
            width: 0,
            height: 0,
            hot_x: 0,
            hot_y: 0,
            buffer_scale: 1,
            applied_serial: self.last_pointer_enter_serial,
        };

        let mut cursor_diag: Option<(CursorLogSignature, u32, u32)> = None;
        let next_applied = if cur.enabled {
            if let Some(ref fb) = cur.fb {
                let fourcc = cursor_plane_fourcc(fb.fourcc);
                let kind = match fb.backing {
                    GemBacking::Prime(_) => "prime",
                    GemBacking::Dumb(_) => "dumb",
                };
                if let Some(buf_id) = self.ensure_buffer_for_backing(BufferDesc {
                    gem_id: fb.gem_id,
                    backing: &fb.backing,
                    width: fb.width,
                    height: fb.height,
                    stride: fb.stride,
                    offset: fb.offset,
                    fourcc,
                    modifier: fb.modifier,
                })? {
                    cursor_diag = Some((
                        CursorLogSignature {
                            kind,
                            width: fb.width,
                            height: fb.height,
                            fourcc,
                        },
                        fb.fb_id,
                        fb.stride,
                    ));
                    let cursor_scale = self.cursor_buffer_scale(fb.width, fb.height);
                    let scale_i32 = cursor_scale as i32;
                    CursorApplied {
                        enabled: true,
                        fb_id: fb.fb_id,
                        gem_id: fb.gem_id,
                        buf_id,
                        width: fb.width,
                        height: fb.height,
                        hot_x: clamp_cursor_hotspot(cur.hot_x, fb.width) / scale_i32,
                        hot_y: clamp_cursor_hotspot(cur.hot_y, fb.height) / scale_i32,
                        buffer_scale: cursor_scale,
                        applied_serial: self.last_pointer_enter_serial,
                    }
                } else {
                    disabled
                }
            } else if cur.gem_id != 0 {
                // Legacy `DRM_MODE_CURSOR` / `DRM_MODE_CURSOR2` path: raw GEM
                // handle without an `ADDFB2` wrapper is always ARGB8888.
                let gem_obj = {
                    self.drm
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .shared()
                        .gem_object(cur.gem_id)
                };
                if let Some(obj) = gem_obj {
                    let (kind, w, h, stride) = match &obj.backing {
                        GemBacking::Dumb(info) => (
                            "dumb",
                            if cur.width > 0 { cur.width } else { info.width },
                            if cur.height > 0 {
                                cur.height
                            } else {
                                info.height
                            },
                            info.pitch,
                        ),
                        GemBacking::Prime(_) => (
                            "prime",
                            cur.width,
                            cur.height,
                            cur.width.saturating_mul(4),
                        ),
                    };
                    if let Some(buf_id) = self.ensure_buffer_for_backing(BufferDesc {
                        gem_id: obj.gem_id,
                        backing: &obj.backing,
                        width: w,
                        height: h,
                        stride,
                        offset: 0,
                        fourcc: DRM_FORMAT_ARGB8888,
                        modifier: 0,
                    })? {
                        cursor_diag = Some((
                            CursorLogSignature {
                                kind,
                                width: w,
                                height: h,
                                fourcc: DRM_FORMAT_ARGB8888,
                            },
                            0,
                            stride,
                        ));
                        let cursor_scale = self.cursor_buffer_scale(w, h);
                        let scale_i32 = cursor_scale as i32;
                        CursorApplied {
                            enabled: true,
                            fb_id: 0,
                            gem_id: obj.gem_id,
                            buf_id,
                            width: w,
                            height: h,
                            hot_x: clamp_cursor_hotspot(cur.hot_x, w) / scale_i32,
                            hot_y: clamp_cursor_hotspot(cur.hot_y, h) / scale_i32,
                            buffer_scale: cursor_scale,
                            applied_serial: self.last_pointer_enter_serial,
                        }
                    } else {
                        disabled
                    }
                } else {
                    disabled
                }
            } else {
                disabled
            }
        } else {
            disabled
        };

        if let Some((sig, fb_id, stride)) = cursor_diag
            && self.last_logged_cursor != Some(sig)
        {
            self.last_logged_cursor = Some(sig);
            eprintln!(
                "wc-kms-presenter: cursor commit (kind={}, fb={fb_id}, {}x{}, stride={stride}, fourcc={:#010x}, hot={},{})",
                sig.kind,
                sig.width,
                sig.height,
                sig.fourcc,
                next_applied.hot_x,
                next_applied.hot_y,
            );
        }

        // Re-commit on cursor-only commits (primary fb unchanged) even when the
        // compositor rewrote pixels in-place inside the same cursor BO/FB.
        let primary_unchanged = self
            .last_presented_commit
            .as_ref()
            .is_some_and(|prev| prev.fb_id == commit.fb_id && prev.gem_id == commit.gem_id);
        let in_place_cursor_update = next_applied.enabled && primary_unchanged;

        if self.applied_cursor == Some(next_applied) && !in_place_cursor_update {
            return Ok(());
        }
        self.applied_cursor = Some(next_applied);

        if next_applied.enabled {
            let Some(cursor_surface_id) = self.cursor_surface_id else {
                return Ok(());
            };
            let mut out = Vec::new();
            // Send `wl_pointer.set_cursor` BEFORE `wl_surface.attach`+`commit`
            // so `wc-compositor` assigns `CURSOR_IMAGE_ROLE` and records the
            // new hotspot before processing the cursor surface commit.
            if let (Some(serial), Some(pointer_id)) =
                (self.last_pointer_enter_serial, self.pointer_id)
            {
                out.extend_from_slice(&wl_msg(
                    pointer_id,
                    REQ_POINTER_SET_CURSOR,
                    &[
                        serial,
                        cursor_surface_id,
                        next_applied.hot_x as u32,
                        next_applied.hot_y as u32,
                    ],
                ));
            }
            if self.compositor_version >= 3 {
                out.extend_from_slice(&wl_msg(
                    cursor_surface_id,
                    REQ_SURFACE_SET_BUFFER_SCALE,
                    &[next_applied.buffer_scale],
                ));
            }
            out.extend_from_slice(&wl_msg(
                cursor_surface_id,
                REQ_SURFACE_ATTACH,
                &[next_applied.buf_id, 0, 0],
            ));
            out.extend_from_slice(&self.damage_request(
                cursor_surface_id,
                next_applied.width,
                next_applied.height,
                next_applied.buffer_scale,
            ));
            out.extend_from_slice(&wl_msg(cursor_surface_id, REQ_SURFACE_COMMIT, &[]));
            self.conn.send(&out, &[])?;
            self.attached_cursor_buf = Some(next_applied.buf_id);
        } else {
            self.attached_cursor_buf = None;
            if let (Some(serial), Some(pointer_id)) =
                (self.last_pointer_enter_serial, self.pointer_id)
            {
                let msg = wl_msg(pointer_id, REQ_POINTER_SET_CURSOR, &[serial, 0, 0, 0]);
                self.conn.send(&msg, &[])?;
            }
        }
        Ok(())
    }

    fn reapply_cursor_on_enter(&mut self, serial: u32) -> io::Result<()> {
        let Some(pointer_id) = self.pointer_id else {
            return Ok(());
        };
        let Some(mut c) = self.applied_cursor else {
            return Ok(());
        };
        c.applied_serial = Some(serial);
        self.applied_cursor = Some(c);
        if c.enabled {
            let Some(cursor_surface_id) = self.cursor_surface_id else {
                return Ok(());
            };
            // Assign `CURSOR_IMAGE_ROLE` via `set_cursor` first, then re-commit
            // the attached cursor buffer so a cursor committed before the first
            // `wl_pointer.enter` is read by `wc-compositor` immediately.
            let mut out = wl_msg(
                pointer_id,
                REQ_POINTER_SET_CURSOR,
                &[serial, cursor_surface_id, c.hot_x as u32, c.hot_y as u32],
            );
            if self.compositor_version >= 3 {
                out.extend_from_slice(&wl_msg(
                    cursor_surface_id,
                    REQ_SURFACE_SET_BUFFER_SCALE,
                    &[c.buffer_scale],
                ));
            }
            out.extend_from_slice(&wl_msg(cursor_surface_id, REQ_SURFACE_ATTACH, &[c.buf_id, 0, 0]));
            out.extend_from_slice(&self.damage_request(
                cursor_surface_id,
                c.width,
                c.height,
                c.buffer_scale,
            ));
            out.extend_from_slice(&wl_msg(cursor_surface_id, REQ_SURFACE_COMMIT, &[]));
            self.conn.send(&out, &[])
        } else {
            let msg = wl_msg(pointer_id, REQ_POINTER_SET_CURSOR, &[serial, 0, 0, 0]);
            self.conn.send(&msg, &[])
        }
    }

    fn prune_dead_buffers(&mut self) -> io::Result<()> {
        if self.dmabuf_cache.is_empty() && self.shm_cache.is_empty() {
            return Ok(());
        }
        let shared = {
            self.drm
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .shared()
        };
        let attached_primary = self.attached_primary_buf;
        let attached_cursor = self.attached_cursor_buf;
        let attached_secondary: HashSet<u32> = self
            .secondary_surfaces
            .values()
            .filter_map(|s| s.attached_primary_buf)
            .collect();
        let mut destroy_msgs = Vec::new();

        self.dmabuf_cache.retain(|k, &mut buf_id| {
            let keep = attached_primary == Some(buf_id)
                || attached_cursor == Some(buf_id)
                || attached_secondary.contains(&buf_id)
                || shared.gem_object(k.gem_id).is_some();
            if !keep {
                destroy_msgs.extend_from_slice(&wl_msg(buf_id, REQ_BUFFER_DESTROY, &[]));
            }
            keep
        });

        self.shm_cache.retain(|k, entry| {
            let keep = attached_primary == Some(entry.buf_id)
                || attached_cursor == Some(entry.buf_id)
                || attached_secondary.contains(&entry.buf_id)
                || shared.gem_object(k.gem_id).is_some();
            if !keep {
                destroy_msgs.extend_from_slice(&wl_msg(entry.buf_id, REQ_BUFFER_DESTROY, &[]));
                destroy_msgs.extend_from_slice(&wl_msg(
                    entry.pool_id,
                    REQ_SHM_POOL_DESTROY,
                    &[],
                ));
            }
            keep
        });

        if !self.registered_nonces.is_empty() {
            let drm = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            self.registered_nonces
                .retain(|nonce| drm.prime_fd_by_nonce(nonce).is_some());
        }

        if !destroy_msgs.is_empty() {
            self.conn.send(&destroy_msgs, &[])?;
        }
        Ok(())
    }
}

/// Default retry budget when connecting `wc-kms-presenter` to the host
/// Wayland compositor socket (`--kms-wayland-socket`).
pub const KMS_WAYLAND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Poll/backoff interval between transient KMS Wayland socket connect retries.
pub const KMS_WAYLAND_CONNECT_RETRY_INTERVAL: Duration = Duration::from_millis(50);

/// Connect to the host Wayland compositor socket, retrying transient
/// `NotFound` (`ENOENT`), `ConnectionRefused` (`ECONNREFUSED`), and
/// `Interrupted` (`EINTR`) errors for up to `timeout` while a freshly
/// restarted compositor finishes unlinking and re-binding `wayland-0`.
pub fn connect_wayland_socket_with_retry(
    wayland_socket: &Path,
    timeout: Duration,
) -> io::Result<UnixStream> {
    connect_wayland_socket_with_retry_until(
        wayland_socket,
        timeout,
        KMS_WAYLAND_CONNECT_RETRY_INTERVAL,
        || false,
    )
}

/// Connect to the host Wayland compositor socket with explicit retry backoff
/// and cancellation predicate.
pub fn connect_wayland_socket_with_retry_until<F>(
    wayland_socket: &Path,
    timeout: Duration,
    retry_interval: Duration,
    mut should_stop: F,
) -> io::Result<UnixStream>
where
    F: FnMut() -> bool,
{
    let started = Instant::now();
    let deadline = started + timeout;
    let mut attempts: u32 = 0;
    loop {
        attempts = attempts.saturating_add(1);
        match UnixStream::connect(wayland_socket) {
            Ok(stream) => return Ok(stream),
            Err(err)
                if matches!(
                    err.kind(),
                    io::ErrorKind::NotFound
                        | io::ErrorKind::ConnectionRefused
                        | io::ErrorKind::Interrupted
                ) =>
            {
                if should_stop() {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        format!(
                            "interrupted while connecting to KMS Wayland socket {} after {} attempts: {err}",
                            wayland_socket.display(),
                            attempts
                        ),
                    ));
                }
                let now = Instant::now();
                if now >= deadline {
                    return Err(io::Error::new(
                        err.kind(),
                        format!(
                            "could not connect to KMS Wayland socket {} after {} attempts ({:.2}s): {err}",
                            wayland_socket.display(),
                            attempts,
                            started.elapsed().as_secs_f64()
                        ),
                    ));
                }
                let remaining = deadline.saturating_duration_since(now);
                thread::sleep(retry_interval.min(remaining));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Handle to the running `wc-kms-presenter` background thread inside
/// `wc-hl-manager`.
pub struct KmsPresenter {
    drm: Arc<Mutex<DrmBroker>>,
    stop: Arc<AtomicBool>,
    stop_wake_wfd: Option<OwnedFd>,
    commit_wake_wfd: Arc<Mutex<Option<OwnedFd>>>,
    join: Option<thread::JoinHandle<()>>,
}

impl KmsPresenter {
    /// Connect to `wayland_socket` and start the `wc-kms-presenter` thread.
    pub fn spawn(
        wayland_socket: &Path,
        config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
    ) -> io::Result<Self> {
        let display_backend = if config.full_shell_mode {
            default_host_display_backend()
        } else {
            None
        };
        Self::spawn_with_display_backend(wayland_socket, config, drm, evdev, uevent, display_backend)
    }

    /// Connect to `wayland_socket` and start `wc-kms-presenter` with an
    /// explicit [`HostDisplayBackend`].
    pub fn spawn_with_display_backend(
        wayland_socket: &Path,
        mut config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
        display_backend: Option<Arc<dyn HostDisplayBackend>>,
    ) -> io::Result<Self> {
        if config.prime_socket.is_none() {
            config.prime_socket = Some(default_prime_socket_for(wayland_socket));
        }
        let stream =
            connect_wayland_socket_with_retry(wayland_socket, KMS_WAYLAND_CONNECT_TIMEOUT)?;
        Self::spawn_on_stream_with_display_backend(
            stream,
            config,
            drm,
            evdev,
            uevent,
            display_backend,
        )
    }

    /// Start the `wc-kms-presenter` thread on an already-connected host Wayland
    /// socket stream, resolving default PRIME socket and display backend from
    /// `wayland_socket` and `config`.
    pub fn spawn_on_connected_socket(
        wayland_socket: &Path,
        stream: UnixStream,
        mut config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
    ) -> io::Result<Self> {
        if config.prime_socket.is_none() {
            config.prime_socket = Some(default_prime_socket_for(wayland_socket));
        }
        let display_backend = if config.full_shell_mode {
            default_host_display_backend()
        } else {
            None
        };
        Self::spawn_on_stream_with_display_backend(
            stream,
            config,
            drm,
            evdev,
            uevent,
            display_backend,
        )
    }

    /// Start the `wc-kms-presenter` thread on an already-connected
    /// `UnixStream` (used by both [`Self::spawn`] and mock-server unit tests).
    pub fn spawn_on_stream(
        stream: UnixStream,
        config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
    ) -> io::Result<Self> {
        Self::spawn_on_stream_with_display_backend(stream, config, drm, evdev, uevent, None)
    }

    /// Start the `wc-kms-presenter` thread on an already-connected
    /// `UnixStream` with an explicit [`HostDisplayBackend`] (used by Full-Shell
    /// launches and deterministic multi-monitor unit tests).
    pub fn spawn_on_stream_with_display_backend(
        stream: UnixStream,
        config: KmsPresenterConfig,
        drm: Arc<Mutex<DrmBroker>>,
        evdev: Arc<Mutex<EvdevBroker>>,
        uevent: Arc<Mutex<UeventBroker>>,
        display_backend: Option<Arc<dyn HostDisplayBackend>>,
    ) -> io::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let conn = WaylandConn::new(stream, Arc::clone(&stop))?;
        let (commit_rfd, commit_wfd) = create_nonblock_pipe()?;
        let (stop_rfd, stop_wfd) = create_nonblock_pipe()?;

        let latest_commits: Arc<Mutex<BTreeMap<u32, KmsScanoutCommit>>> =
            Arc::new(Mutex::new(BTreeMap::new()));
        let commit_wake_wfd = Arc::new(Mutex::new(Some(commit_wfd)));
        let sink = Arc::new(WakeCommitSink {
            latest_by_crtc: Arc::clone(&latest_commits),
            wake_wfd: Arc::clone(&commit_wake_wfd),
        });

        let hotplug_watch = if config.full_shell_mode {
            display_backend
                .as_ref()
                .and_then(|b| match b.watch_hotplug() {
                    Ok(w) => Some(w),
                    Err(e) => {
                        eprintln!("wc-kms-presenter: display hotplug watcher unavailable: {e}");
                        None
                    }
                })
        } else {
            None
        };

        let drm_bg = Arc::clone(&drm);

        let mut state = PresenterState::new(
            conn,
            config.clone(),
            drm_bg,
            evdev,
            uevent,
            display_backend,
        );

        let synced_physical = state.sync_host_displays(false)?;
        {
            let guard = drm.lock().unwrap_or_else(|e| e.into_inner());
            if !synced_physical {
                let initial_modes = build_mode_list(config.initial_width, config.initial_height);
                let (mm_w, mm_h) =
                    physical_mm_for_logical_size(config.initial_width, config.initial_height);
                guard.shared().set_physical_mm(mm_w, mm_h);
                guard.set_modes(initial_modes);
            }
            guard.set_commit_sink(Some(sink));
            guard.shared().set_presenter_paced_flips(true);
        }

        state.send_hello()?;

        let join = thread::Builder::new()
            .name("wc-kms-presenter".into())
            .spawn(move || {
                run_presenter_loop(
                    state,
                    commit_rfd,
                    stop_rfd,
                    hotplug_watch,
                    latest_commits,
                    stop_bg,
                );
            })?;

        Ok(Self {
            drm,
            stop,
            stop_wake_wfd: Some(stop_wfd),
            commit_wake_wfd,
            join: Some(join),
        })
    }

    fn shutdown_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        {
            let guard = self.drm.lock().unwrap_or_else(|e| e.into_inner());
            guard.shared().set_presenter_paced_flips(false);
            guard.set_commit_sink(None);
        }
        if let Some(ref wfd) = self.stop_wake_wfd {
            signal_wake_pipe(wfd.as_raw_fd());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        self.stop_wake_wfd = None;
        if let Ok(mut guard) = self.commit_wake_wfd.lock() {
            *guard = None;
        }
    }

    pub fn stop(mut self) {
        self.shutdown_inner();
    }
}

impl Drop for KmsPresenter {
    fn drop(&mut self) {
        self.shutdown_inner();
    }
}

fn run_presenter_loop(
    mut state: PresenterState,
    commit_rfd: OwnedFd,
    stop_rfd: OwnedFd,
    hotplug_watch: Option<DisplayHotplugWatch>,
    latest_commits: Arc<Mutex<BTreeMap<u32, KmsScanoutCommit>>>,
    stop: Arc<AtomicBool>,
) {
    while !stop.load(Ordering::Acquire) && !state.closed {
        let now = Instant::now();
        state.flush_pending_resize(now);
        if let Err(e) = state.flush_timed_out_flips(now) {
            eprintln!("wc-kms-presenter: flip timeout flush error: {e}");
            break;
        }
        let timeout_ms = state.poll_timeout_ms(now);
        let (socket, commit, shutdown, hotplug) = if let Some(ref watch) = hotplug_watch {
            let mut pfds = [
                wc_unix_ipc::PollEntry::new(state.conn.stream.as_fd(), libc::POLLIN),
                wc_unix_ipc::PollEntry::new(commit_rfd.as_fd(), libc::POLLIN),
                wc_unix_ipc::PollEntry::new(stop_rfd.as_fd(), libc::POLLIN),
                wc_unix_ipc::PollEntry::new(watch.read_fd(), libc::POLLIN),
            ];
            if wc_unix_ipc::poll_fds(&mut pfds, timeout_ms).is_err() {
                break;
            }
            let [s, c, st, h] = pfds.map(|p| p.revents);
            (s, c, st, h)
        } else {
            let mut pfds = [
                wc_unix_ipc::PollEntry::new(state.conn.stream.as_fd(), libc::POLLIN),
                wc_unix_ipc::PollEntry::new(commit_rfd.as_fd(), libc::POLLIN),
                wc_unix_ipc::PollEntry::new(stop_rfd.as_fd(), libc::POLLIN),
            ];
            if wc_unix_ipc::poll_fds(&mut pfds, timeout_ms).is_err() {
                break;
            }
            let [s, c, st] = pfds.map(|p| p.revents);
            (s, c, st, 0)
        };

        if (shutdown & (libc::POLLIN | libc::POLLHUP)) != 0 || stop.load(Ordering::Acquire) {
            drain_wake_pipe(stop_rfd.as_raw_fd());
            break;
        }

        if (commit & libc::POLLIN) != 0 {
            drain_wake_pipe(commit_rfd.as_raw_fd());
            let batch: Vec<KmsScanoutCommit> = latest_commits
                .lock()
                .map(|mut map| std::mem::take(&mut *map).into_values().collect())
                .unwrap_or_default();
            let mut err_hit = false;
            for commit in batch {
                if let Err(e) = state.on_new_commit(commit) {
                    eprintln!("wc-kms-presenter: commit presentation error: {e}");
                    err_hit = true;
                    break;
                }
            }
            if err_hit {
                break;
            }
        }

        if (hotplug & libc::POLLIN) != 0
            && let Some(ref watch) = hotplug_watch
        {
            watch.drain();
            if let Err(e) = state.sync_host_displays(true) {
                eprintln!("wc-kms-presenter: hotplug sync error: {e}");
                break;
            }
        }

        if (socket & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
            match state.conn.read_available() {
                Ok(true) => {
                    if let Err(e) = state.process_wayland_events() {
                        eprintln!("wc-kms-presenter: Wayland dispatch error: {e}");
                        break;
                    }
                }
                Ok(false) => {
                    // Clean EOF from Wayland compositor; flush any buffered events first.
                    let _ = state.process_wayland_events();
                    if !stop.load(Ordering::Acquire) {
                        eprintln!("wc-kms-presenter: Wayland peer closed (EOF)");
                    }
                    break;
                }
                Err(e) => {
                    eprintln!("wc-kms-presenter: Wayland read error: {e}");
                    break;
                }
            }
            if (socket & (libc::POLLHUP | libc::POLLERR)) != 0 && state.closed {
                break;
            }
        }
    }
    state.shared_drm.set_presenter_paced_flips(false);
}

#[cfg(test)]
mod tests {
    use super::*;

    use dwsl_drm::drm::{
        DRM_PRIME_FD_TO_HANDLE, DRM_SET_CLIENT_CAP, DrmNodeKind, drm_ioc,
    };
    use dwsl_drm::kms::{
        ATOMIC_SIZE, CONNECTOR_ID, CREATE_BLOB_SIZE, CREATE_DUMB_SIZE, CRTC_ID, CURSOR2_SIZE,
        CURSOR_PLANE_ID, DRM_CLIENT_CAP_ATOMIC, DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_MODE_ADDFB2,
        DRM_MODE_ATOMIC, DRM_MODE_ATOMIC_ALLOW_MODESET, DRM_MODE_CREATE_DUMB,
        DRM_MODE_CREATEPROPBLOB, DRM_MODE_CURSOR2, DRM_MODE_CURSOR_BO, DRM_MODE_CURSOR_MOVE,
        DRM_MODE_GETCONNECTOR, DRM_MODE_MAP_DUMB, FB_CMD2_SIZE, GET_CONNECTOR_SIZE, MAP_DUMB_SIZE,
        MODEINFO_SIZE, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
        PROP_CRTC_X, PROP_CRTC_Y, PROP_FB_ID, PROP_HOTSPOT_X, PROP_HOTSPOT_Y, PROP_MODE_ID,
        PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y,
    };
    use dwsl_drm::token_wire::Token;

    use crate::drm::{create_unlinked_file, pwrite_all};
    use crate::evdev::{
        ABS_MT_POSITION_X, ABS_MT_POSITION_Y, ABS_MT_TRACKING_ID, ABS_X, ABS_Y, BTN_LEFT,
        BTN_TOOL_DOUBLETAP, BTN_TOOL_TRIPLETAP, BTN_TOUCH, EV_ABS, EV_KEY, EV_REL, EV_SYN,
        EvdevKind, LinuxInputEvent, REL_HWHEEL_HI_RES, REL_WHEEL, REL_WHEEL_HI_RES, SYN_REPORT,
    };
    use crate::uevent::{UDEV_MONITOR_HEADER_SIZE, UEVENT_GROUP_UDEV};

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum WlObjKind {
        Display,
        Registry,
        Callback,
        Compositor,
        Shm,
        WmBase,
        Dmabuf,
        Seat,
        Output,
        PointerGestures,
        SwipeGesture,
        PinchGesture,
        Surface,
        XdgSurface,
        Toplevel,
        Keyboard,
        Pointer,
        DmabufParams,
        ShmPool,
        Buffer,
    }

    struct MockWlServer {
        conn: WaylandConn,
        next_expected_id: u32,
        live_objs: HashMap<u32, WlObjKind>,
        freed_ids: HashSet<u32>,
        allocated_new_ids: Vec<(u32, WlObjKind)>,
        registry_id: Option<u32>,
        compositor_id: Option<u32>,
        compositor_bound_ver: Option<u32>,
        shm_id: Option<u32>,
        wm_base_id: Option<u32>,
        dmabuf_id: Option<u32>,
        seat_id: Option<u32>,
        output_id: Option<u32>,
        pointer_gestures_id: Option<u32>,
        swipe_gesture_id: Option<u32>,
        pinch_gesture_id: Option<u32>,
        surface_id: Option<u32>,
        cursor_surface_id: Option<u32>,
        xdg_surface_id: Option<u32>,
        toplevel_id: Option<u32>,
        keyboard_id: Option<u32>,
        pointer_id: Option<u32>,
    }

    impl MockWlServer {
        fn new(stream: UnixStream) -> Self {
            let mut live_objs = HashMap::new();
            live_objs.insert(WL_DISPLAY, WlObjKind::Display);
            Self {
                conn: WaylandConn::new(stream, Arc::new(AtomicBool::new(false))).unwrap(),
                next_expected_id: FIRST_CLIENT_ID,
                live_objs,
                freed_ids: HashSet::new(),
                allocated_new_ids: Vec::new(),
                registry_id: None,
                compositor_id: None,
                compositor_bound_ver: None,
                shm_id: None,
                wm_base_id: None,
                dmabuf_id: None,
                seat_id: None,
                output_id: None,
                pointer_gestures_id: None,
                swipe_gesture_id: None,
                pinch_gesture_id: None,
                surface_id: None,
                cursor_surface_id: None,
                xdg_surface_id: None,
                toplevel_id: None,
                keyboard_id: None,
                pointer_id: None,
            }
        }

        fn send(&mut self, bytes: &[u8]) {
            self.conn.send(bytes, &[]).unwrap();
        }

        fn send_delete_id(&mut self, id: u32) {
            assert!(
                self.live_objs.remove(&id).is_some(),
                "server delete_id for non-live object {id}"
            );
            assert!(
                self.freed_ids.insert(id),
                "server sent duplicate delete_id for {id}"
            );
            self.send(&wl_msg(WL_DISPLAY, EVT_DISPLAY_DELETE_ID, &[id]));
        }

        fn register_new_id(&mut self, new_id: u32, kind: WlObjKind) {
            assert!(
                !self.live_objs.contains_key(&new_id),
                "wayland-server protocol violation: duplicate live new_id {new_id} ({kind:?})"
            );
            if new_id == self.next_expected_id {
                self.next_expected_id += 1;
            } else if self.freed_ids.remove(&new_id) {
                // Valid reuse of a previously delete_id-freed client object ID.
            } else {
                panic!(
                    "wayland-server protocol violation: Invalid new_id: {new_id} \
                     (expected {} or one of freed {:?}) for {kind:?}",
                    self.next_expected_id, self.freed_ids
                );
            }
            self.live_objs.insert(new_id, kind);
            self.allocated_new_ids.push((new_id, kind));
        }

        fn track_client_msg(&mut self, obj: u32, op: u16, body: &[u8]) {
            let kind = *self
                .live_objs
                .get(&obj)
                .unwrap_or_else(|| panic!("client sent request op={op} to unknown object {obj}"));
            let mut r = WlReader::new(body);
            match (kind, op) {
                (WlObjKind::Display, REQ_DISPLAY_GET_REGISTRY) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Registry);
                    self.registry_id = Some(id);
                }
                (WlObjKind::Display, REQ_DISPLAY_SYNC) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Callback);
                }
                (WlObjKind::Registry, REQ_REGISTRY_BIND) => {
                    let _name = r.u32().unwrap();
                    let iface = r.string().unwrap();
                    let ver = r.u32().unwrap();
                    let new_id = r.u32().unwrap();
                    let bound_kind = match iface {
                        "wl_compositor" => {
                            self.compositor_id = Some(new_id);
                            self.compositor_bound_ver = Some(ver);
                            WlObjKind::Compositor
                        }
                        "wl_shm" => {
                            self.shm_id = Some(new_id);
                            WlObjKind::Shm
                        }
                        "xdg_wm_base" => {
                            self.wm_base_id = Some(new_id);
                            WlObjKind::WmBase
                        }
                        "zwp_linux_dmabuf_v1" => {
                            self.dmabuf_id = Some(new_id);
                            WlObjKind::Dmabuf
                        }
                        "wl_seat" => {
                            self.seat_id = Some(new_id);
                            WlObjKind::Seat
                        }
                        "wl_output" => {
                            self.output_id = Some(new_id);
                            WlObjKind::Output
                        }
                        "zwp_pointer_gestures_v1" => {
                            self.pointer_gestures_id = Some(new_id);
                            WlObjKind::PointerGestures
                        }
                        other => panic!("unexpected global bind: {other}"),
                    };
                    self.register_new_id(new_id, bound_kind);
                }
                (WlObjKind::Compositor, REQ_COMPOSITOR_CREATE_SURFACE) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Surface);
                    if self.surface_id.is_none() {
                        self.surface_id = Some(id);
                    } else if self.cursor_surface_id.is_none() {
                        self.cursor_surface_id = Some(id);
                    }
                }
                (WlObjKind::WmBase, REQ_WM_BASE_GET_XDG_SURFACE) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::XdgSurface);
                    if self.xdg_surface_id.is_none() {
                        self.xdg_surface_id = Some(id);
                    }
                }
                (WlObjKind::XdgSurface, REQ_XDG_SURFACE_GET_TOPLEVEL) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Toplevel);
                    if self.toplevel_id.is_none() {
                        self.toplevel_id = Some(id);
                    }
                }
                (WlObjKind::Seat, REQ_SEAT_GET_KEYBOARD) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Keyboard);
                    self.keyboard_id = Some(id);
                }
                (WlObjKind::Seat, REQ_SEAT_GET_POINTER) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Pointer);
                    self.pointer_id = Some(id);
                }
                (WlObjKind::PointerGestures, REQ_POINTER_GESTURES_GET_SWIPE_GESTURE) => {
                    let id = r.u32().unwrap();
                    let _ptr = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::SwipeGesture);
                    self.swipe_gesture_id = Some(id);
                }
                (WlObjKind::PointerGestures, REQ_POINTER_GESTURES_GET_PINCH_GESTURE) => {
                    let id = r.u32().unwrap();
                    let _ptr = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::PinchGesture);
                    self.pinch_gesture_id = Some(id);
                }
                (WlObjKind::Dmabuf, REQ_DMABUF_CREATE_PARAMS) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::DmabufParams);
                }
                (WlObjKind::DmabufParams, REQ_DMABUF_PARAMS_CREATE_IMMED) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Buffer);
                }
                (WlObjKind::Shm, REQ_SHM_CREATE_POOL) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::ShmPool);
                }
                (WlObjKind::ShmPool, REQ_SHM_POOL_CREATE_BUFFER) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Buffer);
                }
                (WlObjKind::Surface, REQ_SURFACE_FRAME) => {
                    let id = r.u32().unwrap();
                    self.register_new_id(id, WlObjKind::Callback);
                }
                _ => {}
            }
        }

        fn recv_msg(&mut self, timeout: Duration) -> (u32, u16, Vec<u8>, Vec<OwnedFd>) {
            let deadline = Instant::now() + timeout;
            loop {
                if let Some((obj, op, body)) = self.conn.next_message().unwrap() {
                    let kind = self.live_objs.get(&obj).copied();
                    let expects_fd = matches!(
                        (kind, op),
                        (Some(WlObjKind::Shm), REQ_SHM_CREATE_POOL)
                            | (Some(WlObjKind::DmabufParams), REQ_DMABUF_PARAMS_ADD)
                    );
                    let fds = if expects_fd {
                        self.conn.rx_fds.pop_front().into_iter().collect()
                    } else {
                        Vec::new()
                    };
                    self.track_client_msg(obj, op, &body);
                    return (obj, op, body, fds);
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(
                    !rem.is_zero(),
                    "timed out waiting for Wayland client message"
                );
                let mut pfd = [wc_unix_ipc::PollEntry::new(
                    self.conn.stream.as_fd(),
                    libc::POLLIN,
                )];
                let ms = rem.as_millis().min(i32::MAX as u128) as i32;
                if wc_unix_ipc::poll_fds(&mut pfd, ms.max(1)).unwrap() > 0 {
                    assert!(
                        self.conn.read_available().unwrap(),
                        "client disconnected early"
                    );
                }
            }
        }

        fn recv_until(
            &mut self,
            timeout: Duration,
            mut pred: impl FnMut(u32, u16, &[u8], &[OwnedFd]) -> bool,
        ) -> Vec<(u32, u16, Vec<u8>, Vec<OwnedFd>)> {
            let deadline = Instant::now() + timeout;
            let mut msgs = Vec::new();
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                assert!(!rem.is_zero(), "timed out waiting for expected Wayland message");
                let (obj, op, body, fds) = self.recv_msg(rem);
                let matched = pred(obj, op, &body, &fds);
                msgs.push((obj, op, body, fds));
                if matched {
                    return msgs;
                }
            }
        }

        fn advertise_globals_and_handshake_opts(
            &mut self,
            compositor_ver: u32,
            advertise_dmabuf: bool,
            seat_caps: Option<u32>,
            output_ver: Option<u32>,
            gestures_ver: Option<u32>,
        ) -> Vec<(u32, u16, Vec<u8>, Vec<OwnedFd>)> {
            // Expect get_registry + sync.
            let (obj1, op1, body1, _) = self.recv_msg(Duration::from_secs(2));
            assert_eq!((obj1, op1), (WL_DISPLAY, REQ_DISPLAY_GET_REGISTRY));
            let registry_id = u32::from_ne_bytes(body1[0..4].try_into().unwrap());
            let (obj2, op2, body2, _) = self.recv_msg(Duration::from_secs(2));
            assert_eq!((obj2, op2), (WL_DISPLAY, REQ_DISPLAY_SYNC));
            let sync_id = u32::from_ne_bytes(body2[0..4].try_into().unwrap());
            assert_eq!(registry_id, 2);
            assert_eq!(sync_id, 3);

            // Advertise requested globals + finish sync.
            let mut globals: Vec<(u32, &str, u32)> = vec![
                (1, "wl_compositor", compositor_ver),
                (2, "wl_shm", 1),
                (3, "xdg_wm_base", 2),
            ];
            if advertise_dmabuf {
                globals.push((4, "zwp_linux_dmabuf_v1", 4));
            }
            if seat_caps.is_some() {
                globals.push((5, "wl_seat", 8));
            }
            if let Some(ver) = output_ver {
                globals.push((6, "wl_output", ver));
            }
            if let Some(ver) = gestures_ver {
                globals.push((7, "zwp_pointer_gestures_v1", ver));
            }
            let mut burst = Vec::new();
            for (name, iface, ver) in globals {
                let mut body = Vec::new();
                body.extend_from_slice(&name.to_ne_bytes());
                wl_push_string(&mut body, iface);
                body.extend_from_slice(&ver.to_ne_bytes());
                burst.extend_from_slice(&wl_finish(registry_id, EVT_REGISTRY_GLOBAL, &body));
            }
            burst.extend_from_slice(&wl_msg(sync_id, EVT_CALLBACK_DONE, &[0]));
            self.send(&burst);
            self.send_delete_id(sync_id);

            // Receive binds + surface/toplevel setup up to the initial bufferless commit.
            let mut setup = Vec::new();
            let deadline = Instant::now() + Duration::from_secs(2);
            loop {
                let rem = deadline.saturating_duration_since(Instant::now());
                let (obj, op, body, fds) = self.recv_msg(rem);
                let is_done = Some(obj) == self.surface_id && op == REQ_SURFACE_COMMIT;
                setup.push((obj, op, body, fds));
                if is_done {
                    break;
                }
            }

            let toplevel_id = self.toplevel_id.expect("xdg_toplevel created");
            let xdg_surface_id = self.xdg_surface_id.expect("xdg_surface created");

            // Send initial xdg_toplevel.configure(0, 0, []) + xdg_surface.configure(42)
            // + optional wl_seat.capabilities(...).
            let mut cfg = Vec::new();
            cfg.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[0, 0, 0]));
            cfg.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[42]));
            if let (Some(seat_id), Some(caps)) = (self.seat_id, seat_caps) {
                cfg.extend_from_slice(&wl_msg(seat_id, EVT_SEAT_CAPABILITIES, &[caps]));
            }
            self.send(&cfg);

            let want_kbd = seat_caps.is_some_and(|c| (c & SEAT_CAP_KEYBOARD) != 0);
            let want_ptr = seat_caps.is_some_and(|c| (c & SEAT_CAP_POINTER) != 0);
            let want_gestures = want_ptr && self.pointer_gestures_id.is_some();
            let seat_id = self.seat_id;
            let pg_id = self.pointer_gestures_id;

            // Wait for ack_configure(42) and expected seat input/gesture objects.
            let mut saw_ack = false;
            let mut saw_kbd = !want_kbd;
            let mut saw_ptr = !want_ptr;
            let mut saw_swipe = !want_gestures;
            let mut saw_pinch = !want_gestures;
            let post = self.recv_until(Duration::from_secs(2), |obj, op, body, _| {
                if obj == xdg_surface_id && op == REQ_XDG_SURFACE_ACK_CONFIGURE {
                    assert_eq!(u32::from_ne_bytes(body[0..4].try_into().unwrap()), 42);
                    saw_ack = true;
                }
                if Some(obj) == seat_id && op == REQ_SEAT_GET_KEYBOARD {
                    saw_kbd = true;
                }
                if Some(obj) == seat_id && op == REQ_SEAT_GET_POINTER {
                    saw_ptr = true;
                }
                if Some(obj) == pg_id && op == REQ_POINTER_GESTURES_GET_SWIPE_GESTURE {
                    saw_swipe = true;
                }
                if Some(obj) == pg_id && op == REQ_POINTER_GESTURES_GET_PINCH_GESTURE {
                    saw_pinch = true;
                }
                saw_ack && saw_kbd && saw_ptr && saw_swipe && saw_pinch
            });
            let mut all = setup;
            all.extend(post);
            all
        }

        fn advertise_globals_and_handshake_with(
            &mut self,
            advertise_dmabuf: bool,
            seat_caps: Option<u32>,
        ) -> Vec<(u32, u16, Vec<u8>, Vec<OwnedFd>)> {
            self.advertise_globals_and_handshake_opts(4, advertise_dmabuf, seat_caps, None, None)
        }

        fn advertise_globals_and_handshake(&mut self) -> Vec<(u32, u16, Vec<u8>, Vec<OwnedFd>)> {
            self.advertise_globals_and_handshake_with(true, Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD))
        }
    }

    struct LocalMem {
        regions: std::collections::BTreeMap<u64, Vec<u8>>,
        next: u64,
    }

    impl LocalMem {
        fn new() -> Self {
            Self {
                regions: std::collections::BTreeMap::new(),
                next: 0x2000_0000,
            }
        }

        fn alloc(&mut self, data: Vec<u8>) -> u64 {
            let addr = self.next;
            self.next += ((data.len() as u64).max(1) + 0xfff) & !0xfff;
            self.regions.insert(addr, data);
            addr
        }

        fn read(&self, addr: u64, len: usize) -> Vec<u8> {
            for (&base, buf) in &self.regions {
                if addr >= base && (addr - base) as usize + len <= buf.len() {
                    let off = (addr - base) as usize;
                    return buf[off..off + len].to_vec();
                }
            }
            panic!("unmapped read {addr:#x}");
        }

        fn write(&mut self, addr: u64, data: &[u8]) {
            for (&base, buf) in &mut self.regions {
                if addr >= base && (addr - base) as usize + data.len() <= buf.len() {
                    let off = (addr - base) as usize;
                    buf[off..off + data.len()].copy_from_slice(data);
                    return;
                }
            }
            panic!("unmapped write {addr:#x}");
        }
    }

    fn broker_ioctl(
        drm: &Arc<Mutex<DrmBroker>>,
        mem: &mut LocalMem,
        fh: u64,
        cmd: u32,
        arg: u64,
        prime_token: &[u8],
        prime_host_fd: Option<OwnedFd>,
    ) {
        let mut inputs: Vec<dwsl_drm::cuse::IoVec> = Vec::new();
        let mut outputs: Vec<dwsl_drm::cuse::IoVec> = Vec::new();
        let mut pending_fd = prime_host_fd;
        for _ in 0..8 {
            let mut in_data = Vec::new();
            for v in &inputs {
                in_data.extend_from_slice(&mem.read(v.base, v.len as usize));
            }
            let out_size: u32 = outputs.iter().map(|v| v.len as u32).sum();
            let tok = if in_data.is_empty() { &[][..] } else { prime_token };
            let fd = if in_data.is_empty() {
                None
            } else {
                pending_fd.take()
            };
            let reply = drm
                .lock()
                .unwrap()
                .ioctl(fh, 0, 10, cmd, arg, out_size, &in_data, tok, fd)
                .unwrap();
            match reply {
                crate::drm::DrmIoctlReply::Retry { input, output } => {
                    inputs = input;
                    outputs = output;
                }
                crate::drm::DrmIoctlReply::Done { out_data, .. }
                | crate::drm::DrmIoctlReply::PrimeExportDone { out_data, .. } => {
                    let mut off = 0usize;
                    for v in outputs {
                        let n = (v.len as usize).min(out_data.len() - off);
                        mem.write(v.base, &out_data[off..off + n]);
                        off += n;
                    }
                    return;
                }
            }
        }
        panic!("ioctl exceeded retry bound");
    }

    fn commit_atomic_fb(
        drm: &Arc<Mutex<DrmBroker>>,
        mem: &mut LocalMem,
        fh: u64,
        fb_id: u32,
        w: u32,
        h: u32,
        mode_blob_id: u32,
    ) {
        let objs: [u32; 3] = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID];
        let count_props: [u32; 3] = [1, 2, 10];
        let props: [u32; 13] = [
            PROP_CRTC_ID,
            PROP_ACTIVE,
            PROP_MODE_ID,
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
        ];
        let values: [u64; 13] = [
            CRTC_ID as u64,
            1,
            mode_blob_id as u64,
            fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            (w as u64) << 16,
            (h as u64) << 16,
            0,
            0,
            w as u64,
            h as u64,
        ];
        let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let cnt_ptr = mem.alloc(count_props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_ptr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_ptr = mem.alloc(values.iter().flat_map(|v| v.to_ne_bytes()).collect());

        let mut req = [0u8; ATOMIC_SIZE];
        req[0..4].copy_from_slice(&DRM_MODE_ATOMIC_ALLOW_MODESET.to_ne_bytes());
        req[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        req[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
        req[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
        req[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
        req[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
        let addr = mem.alloc(req.to_vec());
        broker_ioctl(
            drm,
            mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            addr,
            &[],
            None,
        );
    }

    #[test]
    fn kms_presenter_presents_prime_dmabuf_and_dumb_shm_commits() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let setup_msgs = server.advertise_globals_and_handshake();
        let registry_id = server.registry_id.unwrap();
        let dmabuf_id = server.dmabuf_id.unwrap();
        let shm_id = server.shm_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        // Verify all 5 globals were bound.
        let bind_count = setup_msgs
            .iter()
            .filter(|(obj, op, _, _)| *obj == registry_id && *op == REQ_REGISTRY_BIND)
            .count();
        assert_eq!(bind_count, 5);

        // Prepare primary DRM open with UNIVERSAL_PLANES + ATOMIC.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 10).unwrap();
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }

        // Mode blob for 640x480.
        let mode_bytes = DrmModeInfo::new(640, 480, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        );
        let mode_blob_id =
            u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap());

        // --- Commit 1: PRIME dmabuf ---
        let token = Token {
            size: 640 * 480 * 4,
            nonce: [0x99u8; 16],
            name: "/tmp/sv-kms-presenter-prime".into(),
            record: String::new(),
        };
        let encoded = token.encode();
        let native_fd = create_unlinked_file(b"/tmp/wc-kms-prime-XXXXXX\0", token.size).unwrap();
        pwrite_all(native_fd.as_raw_fd(), &encoded, 0).unwrap();
        use std::os::unix::fs::MetadataExt;
        let orig_st = std::fs::File::from(native_fd.try_clone().unwrap()).metadata().unwrap();

        let mut prime_in = [0u8; 12];
        prime_in[8..12].copy_from_slice(&5i32.to_ne_bytes());
        let p_addr = mem.alloc(prime_in.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            p_addr,
            &encoded,
            Some(native_fd),
        );
        let prime_handle = u32::from_ne_bytes(mem.read(p_addr, 4).try_into().unwrap());

        let mut fb1 = [0u8; FB_CMD2_SIZE];
        fb1[4..8].copy_from_slice(&640u32.to_ne_bytes());
        fb1[8..12].copy_from_slice(&480u32.to_ne_bytes());
        fb1[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb1[20..24].copy_from_slice(&prime_handle.to_ne_bytes());
        fb1[36..40].copy_from_slice(&(640u32 * 4).to_ne_bytes());
        let fb1_addr = mem.alloc(fb1.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb1_addr,
            &[],
            None,
        );
        let fb1_id = u32::from_ne_bytes(mem.read(fb1_addr, 4).try_into().unwrap());
        commit_atomic_fb(&drm, &mut mem, fh, fb1_id, 640, 480, mode_blob_id);

        // Expect create_params -> add(fd) -> create_immed -> destroy -> attach -> damage_buffer -> frame -> commit.
        let prime_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let create_params = prime_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == dmabuf_id && *op == REQ_DMABUF_CREATE_PARAMS)
            .expect("zwp_linux_dmabuf_v1.create_params");
        let params_id = u32::from_ne_bytes(create_params.2[0..4].try_into().unwrap());

        let add_msg = prime_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == params_id && *op == REQ_DMABUF_PARAMS_ADD)
            .expect("zwp_linux_buffer_params_v1.add");
        assert_eq!(
            add_msg.3.len(),
            1,
            "dmabuf add must pass native fd via SCM_RIGHTS"
        );
        let rx_st = std::fs::File::from(add_msg.3[0].try_clone().unwrap()).metadata().unwrap();
        assert_eq!(
            (rx_st.dev(), rx_st.ino()),
            (orig_st.dev(), orig_st.ino())
        );

        let create_immed = prime_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == params_id && *op == REQ_DMABUF_PARAMS_CREATE_IMMED)
            .expect("zwp_linux_buffer_params_v1.create_immed");
        let dmabuf_buf_id = u32::from_ne_bytes(create_immed.2[0..4].try_into().unwrap());
        assert_eq!(u32::from_ne_bytes(create_immed.2[4..8].try_into().unwrap()), 640);
        assert_eq!(u32::from_ne_bytes(create_immed.2[8..12].try_into().unwrap()), 480);
        assert_eq!(
            u32::from_ne_bytes(create_immed.2[12..16].try_into().unwrap()),
            DRM_FORMAT_ARGB8888
        );
        assert!(
            prime_msgs
                .iter()
                .any(|(obj, op, _, _)| *obj == params_id && *op == REQ_DMABUF_PARAMS_DESTROY),
            "zwp_linux_buffer_params_v1.destroy must be sent"
        );
        server.send_delete_id(params_id);

        let attach1 = prime_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_ATTACH)
            .expect("wl_surface.attach");
        assert_eq!(u32::from_ne_bytes(attach1.2[0..4].try_into().unwrap()), dmabuf_buf_id);

        let frame1 = prime_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_FRAME)
            .expect("wl_surface.frame");
        let frame1_cb = u32::from_ne_bytes(frame1.2[0..4].try_into().unwrap());

        // Complete frame callback so the next commit can present immediately.
        server.send(&wl_msg(frame1_cb, EVT_CALLBACK_DONE, &[1]));
        server.send_delete_id(frame1_cb);

        // --- Commit 2: Dumb buffer (wl_shm) ---
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&480u32.to_ne_bytes());
        dumb_req[4..8].copy_from_slice(&640u32.to_ne_bytes());
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let d_addr = mem.alloc(dumb_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            d_addr,
            &[],
            None,
        );
        let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
        let d_handle = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
        let d_pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());

        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&d_handle.to_ne_bytes());
        let m_addr = mem.alloc(map_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            m_addr,
            &[],
            None,
        );
        let mmap_offset =
            u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
        let dumb_info = drm.lock().unwrap().dumb_mmap(fh, mmap_offset).unwrap();
        assert_eq!(
            // SAFETY: The source slice covers the requested byte count for the entire call.
            unsafe {
                libc::pwrite(
                    dumb_info.backing_fd.as_raw_fd(),
                    b"RGBA".as_ptr().cast(),
                    4,
                    0,
                )
            },
            4
        );

        let mut fb2 = [0u8; FB_CMD2_SIZE];
        fb2[4..8].copy_from_slice(&640u32.to_ne_bytes());
        fb2[8..12].copy_from_slice(&480u32.to_ne_bytes());
        fb2[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
        fb2[20..24].copy_from_slice(&d_handle.to_ne_bytes());
        fb2[36..40].copy_from_slice(&d_pitch.to_ne_bytes());
        let fb2_addr = mem.alloc(fb2.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb2_addr,
            &[],
            None,
        );
        let fb2_id = u32::from_ne_bytes(mem.read(fb2_addr, 4).try_into().unwrap());
        commit_atomic_fb(&drm, &mut mem, fh, fb2_id, 640, 480, mode_blob_id);

        let shm_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let create_pool = shm_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == shm_id && *op == REQ_SHM_CREATE_POOL)
            .expect("wl_shm.create_pool");
        let pool_id = u32::from_ne_bytes(create_pool.2[0..4].try_into().unwrap());
        assert_eq!(
            create_pool.3.len(),
            1,
            "wl_shm.create_pool must pass backing fd"
        );
        let mut magic = [0u8; 4];
        assert_eq!(
            // SAFETY: The output buffer covers the requested byte count at this offset.
            unsafe {
                libc::pread(
                    create_pool.3[0].as_raw_fd(),
                    magic.as_mut_ptr().cast(),
                    4,
                    0,
                )
            },
            4
        );
        assert_eq!(&magic, b"RGBA");

        let create_buf = shm_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == pool_id && *op == REQ_SHM_POOL_CREATE_BUFFER)
            .expect("wl_shm_pool.create_buffer");
        let shm_buf_id = u32::from_ne_bytes(create_buf.2[0..4].try_into().unwrap());
        assert_eq!(
            u32::from_ne_bytes(create_buf.2[20..24].try_into().unwrap()),
            WL_SHM_FORMAT_XRGB8888
        );

        let attach2 = shm_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_ATTACH)
            .expect("wl_surface.attach for shm");
        assert_eq!(u32::from_ne_bytes(attach2.2[0..4].try_into().unwrap()), shm_buf_id);

        presenter.stop();
    }

    #[test]
    fn kms_presenter_resize_updates_shared_drm_modes_and_broadcasts_hotplug() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let toplevel_id = server.toplevel_id.unwrap();
        let xdg_surface_id = server.xdg_surface_id.unwrap();

        // Inject xdg_toplevel.configure(1600, 900, []) + xdg_surface.configure(43).
        let mut resize = wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1600, 900, 0]);
        resize.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[43]));
        server.send(&resize);

        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 43
        });

        // Verify hotplug uevent arrived on udev_fd.
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let mut buf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let n = unsafe { libc::recv(udev_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n as usize > UDEV_MONITOR_HEADER_SIZE);
        let props = String::from_utf8_lossy(&buf[UDEV_MONITOR_HEADER_SIZE..n as usize]);
        assert!(props.contains("HOTPLUG=1\0"));
        assert!(props.contains("SUBSYSTEM=drm\0"));

        // Verify SharedDrm preferred mode is now 1600x900 via GETCONNECTOR.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 20).unwrap();
        let mut mem = LocalMem::new();
        let modes_ptr = mem.alloc(vec![0u8; MODEINFO_SIZE * 4]);
        let mut req = [0u8; GET_CONNECTOR_SIZE];
        req[8..16].copy_from_slice(&modes_ptr.to_ne_bytes());
        req[32..36].copy_from_slice(&4u32.to_ne_bytes());
        req[48..52].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        let req_addr = mem.alloc(req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32),
            req_addr,
            &[],
            None,
        );
        let count_modes = u32::from_ne_bytes(mem.read(req_addr + 32, 4).try_into().unwrap());
        assert_eq!(count_modes, 1, "resized connector must advertise only the active host mode");
        let first_mode = DrmModeInfo::from_bytes(&mem.read(modes_ptr, MODEINFO_SIZE)).unwrap();
        assert_eq!((first_mode.hdisplay, first_mode.vdisplay), (1600, 900));
        assert_ne!(first_mode.type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED, 0);

        presenter.stop();
    }

    #[test]
    fn build_mode_list_advertises_only_current_preferred_mode() {
        let modes = build_mode_list(818, 962);
        assert_eq!(modes.len(), 1);
        assert_eq!((modes[0].hdisplay, modes[0].vdisplay), (818, 962));
        assert_ne!(modes[0].type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED, 0);
    }

    #[test]
    fn kms_presenter_forwards_keyboard_and_pointer_events_to_evdev() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let (kbd_id, kwake, _) = evdev.lock().unwrap().open(EvdevKind::Keyboard).unwrap();
        let (ptr_id, pwake, _) = evdev.lock().unwrap().open(EvdevKind::Pointer).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1000,
                initial_height: 500,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let keyboard_id = server.keyboard_id.unwrap();
        let pointer_id = server.pointer_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let wm_base_id = server.wm_base_id.unwrap();

        // Send wl_keyboard.key(30, pressed), wl_pointer.motion(500.0, 250.0) + frame,
        // wl_pointer.button(BTN_LEFT, pressed), wl_pointer.axis_value120(vertical, 120) + frame,
        // wl_keyboard.leave, and a ping to synchronize receipt.
        let mut evs = Vec::new();
        evs.extend_from_slice(&wl_msg(keyboard_id, EVT_KEYBOARD_KEY, &[1, 100, 30, 1]));
        let sx_fixed = (500i32 << 8) as u32;
        let sy_fixed = (250i32 << 8) as u32;
        evs.extend_from_slice(&wl_msg(
            pointer_id,
            EVT_POINTER_MOTION,
            &[101, sx_fixed, sy_fixed],
        ));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        evs.extend_from_slice(&wl_msg(
            pointer_id,
            EVT_POINTER_BUTTON,
            &[2, 102, BTN_LEFT as u32, 1],
        ));
        evs.extend_from_slice(&wl_msg(
            pointer_id,
            EVT_POINTER_AXIS_VALUE120,
            &[0, 120],
        ));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        evs.extend_from_slice(&wl_msg(keyboard_id, EVT_KEYBOARD_LEAVE, &[3, surface_id]));
        evs.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[777]));
        server.send(&evs);

        // Wait for pong(777) guaranteeing all preceding input events were processed.
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 777
        });

        // Verify keyboard received key press (30, 1) + SYN_REPORT, then leave -> release (30, 0) + SYN_REPORT.
        let mut kpfd = [wc_unix_ipc::PollEntry::new(kwake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut kpfd, 200).unwrap(), 1);
        let kraw = evdev.lock().unwrap().read(kbd_id, 240).unwrap();
        let kevs: Vec<LinuxInputEvent> = kraw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert_eq!(kevs.len(), 4);
        assert_eq!((kevs[0].type_, kevs[0].code, kevs[0].value), (EV_KEY, 30, 1));
        assert_eq!((kevs[1].type_, kevs[1].code, kevs[1].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!((kevs[2].type_, kevs[2].code, kevs[2].value), (EV_KEY, 30, 0));
        assert_eq!((kevs[3].type_, kevs[3].code, kevs[3].value), (EV_SYN, SYN_REPORT, 0));

        // Verify pointer received midpoint abs motion (32768, 32768), BTN_LEFT press,
        // and negated vertical scroll (-120 hi-res, -1 legacy detent).
        let mut ppfd = [wc_unix_ipc::PollEntry::new(pwake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut ppfd, 200).unwrap(), 1);
        let praw = evdev.lock().unwrap().read(ptr_id, 480).unwrap();
        let pevs: Vec<LinuxInputEvent> = praw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert_eq!(pevs.len(), 8);
        assert_eq!((pevs[0].type_, pevs[0].code, pevs[0].value), (EV_ABS, ABS_X, 32768));
        assert_eq!((pevs[1].type_, pevs[1].code, pevs[1].value), (EV_ABS, ABS_Y, 32768));
        assert_eq!((pevs[2].type_, pevs[2].code, pevs[2].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!(
            (pevs[3].type_, pevs[3].code, pevs[3].value),
            (EV_KEY, BTN_LEFT, 1)
        );
        assert_eq!((pevs[4].type_, pevs[4].code, pevs[4].value), (EV_SYN, SYN_REPORT, 0));
        assert_eq!(
            (pevs[5].type_, pevs[5].code, pevs[5].value),
            (EV_REL, REL_WHEEL_HI_RES, -120)
        );
        assert_eq!((pevs[6].type_, pevs[6].code, pevs[6].value), (EV_REL, REL_WHEEL, -1));
        assert_eq!((pevs[7].type_, pevs[7].code, pevs[7].value), (EV_SYN, SYN_REPORT, 0));

        presenter.stop();
    }

    #[test]
    fn kms_presenter_skips_unregistered_prime_and_forwards_atomic_cursor_hotspot() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                prime_socket: Some(PathBuf::from("/tmp/wc-nonexistent-prime-reg.sock")),
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let pointer_id = server.pointer_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let cursor_surface_id = server.cursor_surface_id.unwrap();
        let wm_base_id = server.wm_base_id.unwrap();
        let dmabuf_id = server.dmabuf_id.unwrap();

        // Enter pointer so wl_pointer.set_cursor has a valid enter serial.
        server.send(&wl_msg(pointer_id, EVT_POINTER_ENTER, &[99, surface_id, 0, 0]));

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 30).unwrap();
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }

        let mode_bytes = DrmModeInfo::new(640, 480, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        );
        let mode_blob_id =
            u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap());

        // 1) PRIME commit when prime_socket connect fails must NOT send create_params/attach.
        let token = Token {
            size: 640 * 480 * 4,
            nonce: [0x55u8; 16],
            name: "/tmp/sv-kms-unreg-prime".into(),
            record: String::new(),
        };
        let encoded = token.encode();
        let native_fd =
            create_unlinked_file(b"/tmp/wc-kms-unreg-XXXXXX\0", token.size).unwrap();
        pwrite_all(native_fd.as_raw_fd(), &encoded, 0).unwrap();

        let mut prime_in = [0u8; 12];
        prime_in[8..12].copy_from_slice(&5i32.to_ne_bytes());
        let p_addr = mem.alloc(prime_in.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            p_addr,
            &encoded,
            Some(native_fd),
        );
        let prime_handle = u32::from_ne_bytes(mem.read(p_addr, 4).try_into().unwrap());

        let mut fb1 = [0u8; FB_CMD2_SIZE];
        fb1[4..8].copy_from_slice(&640u32.to_ne_bytes());
        fb1[8..12].copy_from_slice(&480u32.to_ne_bytes());
        fb1[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb1[20..24].copy_from_slice(&prime_handle.to_ne_bytes());
        fb1[36..40].copy_from_slice(&(640u32 * 4).to_ne_bytes());
        let fb1_addr = mem.alloc(fb1.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb1_addr,
            &[],
            None,
        );
        let fb1_id = u32::from_ne_bytes(mem.read(fb1_addr, 4).try_into().unwrap());
        commit_atomic_fb(&drm, &mut mem, fh, fb1_id, 640, 480, mode_blob_id);

        // Give the presenter loop a moment to process the commit, then ping to barrier.
        std::thread::sleep(Duration::from_millis(20));
        server.send(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[888]));
        let msgs = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 888
        });
        assert!(
            !msgs
                .iter()
                .any(|(obj, op, _, _)| (*obj == dmabuf_id && *op == REQ_DMABUF_CREATE_PARAMS)
                    || (*obj == surface_id && *op == REQ_SURFACE_ATTACH)),
            "unregistered PRIME commit must not send create_params or attach"
        );

        // 2) Atomic cursor plane commit with HOTSPOT_X/HOTSPOT_Y forwards hotspot to wl_pointer.set_cursor.
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&64u32.to_ne_bytes());
        dumb_req[4..8].copy_from_slice(&64u32.to_ne_bytes());
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let d_addr = mem.alloc(dumb_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            d_addr,
            &[],
            None,
        );
        let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
        let cur_h = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
        let cur_pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());

        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&cur_h.to_ne_bytes());
        let m_addr = mem.alloc(map_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            m_addr,
            &[],
            None,
        );
        let cur_off =
            u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
        let _ = drm.lock().unwrap().dumb_mmap(fh, cur_off).unwrap();

        let mut cur_fb = [0u8; FB_CMD2_SIZE];
        cur_fb[4..8].copy_from_slice(&64u32.to_ne_bytes());
        cur_fb[8..12].copy_from_slice(&64u32.to_ne_bytes());
        cur_fb[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        cur_fb[20..24].copy_from_slice(&cur_h.to_ne_bytes());
        cur_fb[36..40].copy_from_slice(&cur_pitch.to_ne_bytes());
        let cur_fb_addr = mem.alloc(cur_fb.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            cur_fb_addr,
            &[],
            None,
        );
        let cur_fb_id = u32::from_ne_bytes(mem.read(cur_fb_addr, 4).try_into().unwrap());

        let objs: [u32; 1] = [CURSOR_PLANE_ID];
        let counts: [u32; 1] = [12];
        let props: [u32; 12] = [
            PROP_CRTC_ID,
            PROP_FB_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
            PROP_HOTSPOT_X,
            PROP_HOTSPOT_Y,
        ];
        let vals: [u64; 12] = [
            CRTC_ID as u64,
            cur_fb_id as u64,
            0,
            0,
            64 << 16,
            64 << 16,
            10,
            20,
            64,
            64,
            5,
            9,
        ];
        let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let cnt_ptr = mem.alloc(counts.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_ptr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_ptr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let mut areq = [0u8; ATOMIC_SIZE];
        areq[4..8].copy_from_slice(&1u32.to_ne_bytes());
        areq[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
        areq[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
        areq[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
        areq[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
        let a_addr = mem.alloc(areq.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            a_addr,
            &[],
            None,
        );

        let cur_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == pointer_id && op == REQ_POINTER_SET_CURSOR
        });
        let set_cur = cur_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == pointer_id && *op == REQ_POINTER_SET_CURSOR)
            .expect("wl_pointer.set_cursor");
        assert_eq!(u32::from_ne_bytes(set_cur.2[0..4].try_into().unwrap()), 99);
        assert_eq!(
            u32::from_ne_bytes(set_cur.2[4..8].try_into().unwrap()),
            cursor_surface_id
        );
        assert_eq!(u32::from_ne_bytes(set_cur.2[8..12].try_into().unwrap()), 5);
        assert_eq!(u32::from_ne_bytes(set_cur.2[12..16].try_into().unwrap()), 9);

        presenter.stop();
    }

    #[test]
    fn kms_presenter_strict_wayland_server_new_id_compliance() {
        // Part 1: Optional globals absent (no zwp_linux_dmabuf_v1, pointer-only seat)
        // must still allocate strictly sequential new_ids starting at 2 with zero gaps.
        {
            let drm = Arc::new(Mutex::new(DrmBroker::new()));
            let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
            let uevent = Arc::new(Mutex::new(UeventBroker::new()));
            let (client_stream, server_stream) = UnixStream::pair().unwrap();
            let mut server = MockWlServer::new(server_stream);

            let presenter = KmsPresenter::spawn_on_stream(
                client_stream,
                KmsPresenterConfig::default(),
                Arc::clone(&drm),
                Arc::clone(&evdev),
                Arc::clone(&uevent),
            )
            .unwrap();
            let _ = server.advertise_globals_and_handshake_with(false, Some(SEAT_CAP_POINTER));

            // 2=registry, 3=init_sync (deleted after bind burst), 4=compositor, 5=shm,
            // 6=wm_base, 7=seat, 8=surface, 9=cursor_surface, 10=xdg_surface, 11=toplevel,
            // then 3 recycled for wl_pointer (after delete_id(3)).
            assert_eq!(
                server.allocated_new_ids,
                vec![
                    (2, WlObjKind::Registry),
                    (3, WlObjKind::Callback),
                    (4, WlObjKind::Compositor),
                    (5, WlObjKind::Shm),
                    (6, WlObjKind::WmBase),
                    (7, WlObjKind::Seat),
                    (8, WlObjKind::Surface),
                    (9, WlObjKind::Surface),
                    (10, WlObjKind::XdgSurface),
                    (11, WlObjKind::Toplevel),
                    (3, WlObjKind::Pointer),
                ]
            );
            presenter.stop();
        }

        // Part 2: Full lifecycle (startup + PRIME + frame callback + SHM + cursor + delete_id reuse).
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();

        let dmabuf_id = server.dmabuf_id.unwrap();
        let shm_id = server.shm_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let pointer_id = server.pointer_id.unwrap();
        server.send(&wl_msg(pointer_id, EVT_POINTER_ENTER, &[7, surface_id, 0, 0]));

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 40).unwrap();
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }

        let mode_bytes = DrmModeInfo::new(640, 480, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        );
        let mode_blob_id =
            u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap());

        // 1) PRIME commit -> create_params, create_immed, params.destroy, frame callback.
        let token = Token {
            size: 640 * 480 * 4,
            nonce: [0x77u8; 16],
            name: "/tmp/sv-kms-strict-id-prime".into(),
            record: String::new(),
        };
        let encoded = token.encode();
        let native_fd =
            create_unlinked_file(b"/tmp/wc-kms-strict-XXXXXX\0", token.size).unwrap();
        pwrite_all(native_fd.as_raw_fd(), &encoded, 0).unwrap();
        let mut prime_in = [0u8; 12];
        prime_in[8..12].copy_from_slice(&5i32.to_ne_bytes());
        let p_addr = mem.alloc(prime_in.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
            p_addr,
            &encoded,
            Some(native_fd),
        );
        let prime_handle = u32::from_ne_bytes(mem.read(p_addr, 4).try_into().unwrap());
        let mut fb1 = [0u8; FB_CMD2_SIZE];
        fb1[4..8].copy_from_slice(&640u32.to_ne_bytes());
        fb1[8..12].copy_from_slice(&480u32.to_ne_bytes());
        fb1[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
        fb1[20..24].copy_from_slice(&prime_handle.to_ne_bytes());
        fb1[36..40].copy_from_slice(&(640u32 * 4).to_ne_bytes());
        let fb1_addr = mem.alloc(fb1.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb1_addr,
            &[],
            None,
        );
        let fb1_id = u32::from_ne_bytes(mem.read(fb1_addr, 4).try_into().unwrap());
        commit_atomic_fb(&drm, &mut mem, fh, fb1_id, 640, 480, mode_blob_id);

        let prime_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let params_id = prime_msgs
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == dmabuf_id && *op == REQ_DMABUF_CREATE_PARAMS)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("create_params");
        let frame1_cb = prime_msgs
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == surface_id && *op == REQ_SURFACE_FRAME)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("frame callback 1");
        server.send_delete_id(params_id);
        server.send(&wl_msg(frame1_cb, EVT_CALLBACK_DONE, &[10]));
        server.send_delete_id(frame1_cb);

        // 2) Dumb SHM primary + Dumb SHM cursor commit in one atomic commit.
        let create_dumb_fb = |mem: &mut LocalMem, w: u32, h: u32, fourcc: u32| -> u32 {
            let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
            dumb_req[0..4].copy_from_slice(&h.to_ne_bytes());
            dumb_req[4..8].copy_from_slice(&w.to_ne_bytes());
            dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
            let d_addr = mem.alloc(dumb_req.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                d_addr,
                &[],
                None,
            );
            let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
            let handle = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
            let pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());

            let mut map_req = [0u8; MAP_DUMB_SIZE];
            map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
            let m_addr = mem.alloc(map_req.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
                m_addr,
                &[],
                None,
            );
            let off =
                u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
            let _ = drm.lock().unwrap().dumb_mmap(fh, off).unwrap();

            let mut fb = [0u8; FB_CMD2_SIZE];
            fb[4..8].copy_from_slice(&w.to_ne_bytes());
            fb[8..12].copy_from_slice(&h.to_ne_bytes());
            fb[12..16].copy_from_slice(&fourcc.to_ne_bytes());
            fb[20..24].copy_from_slice(&handle.to_ne_bytes());
            fb[36..40].copy_from_slice(&pitch.to_ne_bytes());
            let fb_addr = mem.alloc(fb.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                fb_addr,
                &[],
                None,
            );
            u32::from_ne_bytes(mem.read(fb_addr, 4).try_into().unwrap())
        };

        let shm_fb_id = create_dumb_fb(&mut mem, 640, 480, DRM_FORMAT_XRGB8888);
        let cur_fb_id = create_dumb_fb(&mut mem, 64, 64, DRM_FORMAT_ARGB8888);

        let objs: [u32; 2] = [PRIMARY_PLANE_ID, CURSOR_PLANE_ID];
        let counts: [u32; 2] = [10, 12];
        let props: [u32; 22] = [
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
            PROP_CRTC_ID,
            PROP_FB_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
            PROP_HOTSPOT_X,
            PROP_HOTSPOT_Y,
        ];
        let vals: [u64; 22] = [
            shm_fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            640 << 16,
            480 << 16,
            0,
            0,
            640,
            480,
            CRTC_ID as u64,
            cur_fb_id as u64,
            0,
            0,
            64 << 16,
            64 << 16,
            0,
            0,
            64,
            64,
            2,
            3,
        ];
        let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let cnt_ptr = mem.alloc(counts.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_ptr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_ptr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let mut areq = [0u8; ATOMIC_SIZE];
        areq[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        areq[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
        areq[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
        areq[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
        areq[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
        let a_addr = mem.alloc(areq.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            a_addr,
            &[],
            None,
        );

        let shm_cur_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let pool_creates: Vec<u32> = shm_cur_msgs
            .iter()
            .filter(|(obj, op, _, _)| *obj == shm_id && *op == REQ_SHM_CREATE_POOL)
            .map(|(_, _, body, _)| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            .collect();
        assert_eq!(pool_creates.len(), 2, "cursor + primary SHM pools created");
        // Verify freed IDs from params_id / frame1_cb were reused only after delete_id
        // and no gap ever occurred (MockWlServer::register_new_id asserts every single one).
        assert!(
            server
                .allocated_new_ids
                .iter()
                .all(|(id, _)| (FIRST_CLIENT_ID..32).contains(id)),
            "all client IDs must stay tightly packed from 2 with zero gaps: {:?}",
            server.allocated_new_ids
        );
        assert!(
            pool_creates.contains(&params_id),
            "freed params_id ({params_id}) should be recycled after delete_id: {pool_creates:?}"
        );

        presenter.stop();
    }

    #[test]
    fn frame_callback_delete_id_without_done_drains_pending_commit() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let surface_id = server.surface_id.unwrap();

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 50).unwrap();
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }
        let mode_bytes = DrmModeInfo::new(640, 480, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        );
        let mode_blob_id =
            u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap());

        let create_dumb_fb = |mem: &mut LocalMem| -> u32 {
            let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
            dumb_req[0..4].copy_from_slice(&480u32.to_ne_bytes());
            dumb_req[4..8].copy_from_slice(&640u32.to_ne_bytes());
            dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
            let d_addr = mem.alloc(dumb_req.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                d_addr,
                &[],
                None,
            );
            let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
            let handle = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
            let pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());

            let mut map_req = [0u8; MAP_DUMB_SIZE];
            map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
            let m_addr = mem.alloc(map_req.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
                m_addr,
                &[],
                None,
            );
            let off =
                u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
            let _ = drm.lock().unwrap().dumb_mmap(fh, off).unwrap();

            let mut fb = [0u8; FB_CMD2_SIZE];
            fb[4..8].copy_from_slice(&640u32.to_ne_bytes());
            fb[8..12].copy_from_slice(&480u32.to_ne_bytes());
            fb[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
            fb[20..24].copy_from_slice(&handle.to_ne_bytes());
            fb[36..40].copy_from_slice(&pitch.to_ne_bytes());
            let fb_addr = mem.alloc(fb.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                fb_addr,
                &[],
                None,
            );
            u32::from_ne_bytes(mem.read(fb_addr, 4).try_into().unwrap())
        };

        let fb1 = create_dumb_fb(&mut mem);
        let fb2 = create_dumb_fb(&mut mem);
        commit_atomic_fb(&drm, &mut mem, fh, fb1, 640, 480, mode_blob_id);

        let msgs1 = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let frame1_cb = msgs1
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == surface_id && *op == REQ_SURFACE_FRAME)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("first commit should request a frame callback");

        // Queue second frame while frame1_cb is still pending, then release it
        // via wl_display.delete_id ONLY (no wl_callback.done).
        commit_atomic_fb(&drm, &mut mem, fh, fb2, 640, 480, mode_blob_id);
        server.send_delete_id(frame1_cb);

        let msgs2 = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        assert!(
            msgs2
                .iter()
                .any(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_ATTACH),
            "pending commit must be presented once delete_id clears frame_cb_id: {msgs2:?}"
        );

        presenter.stop();
    }

    #[test]
    fn post_initial_xdg_configure_commits_surface_after_ack() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let surface_id = server.surface_id.unwrap();
        let xdg_surface_id = server.xdg_surface_id.unwrap();

        server.send(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[99]));
        let msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let ack_idx = msgs
            .iter()
            .position(|(obj, op, body, _)| {
                *obj == xdg_surface_id
                    && *op == REQ_XDG_SURFACE_ACK_CONFIGURE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 99
            })
            .expect("expected ack_configure(99)");
        let commit_idx = msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_COMMIT)
            .expect("expected wl_surface.commit after post-initial ack_configure");
        assert!(
            ack_idx < commit_idx,
            "ack_configure must precede wl_surface.commit: {msgs:?}"
        );
        assert!(
            !msgs
                .iter()
                .any(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_ATTACH),
            "post-initial ack commit without pending KMS frame must not attach a null/new buffer: {msgs:?}"
        );

        presenter.stop();
    }

    #[test]
    fn cursor_format_stride_role_ordering_reapply_on_enter_and_inplace_update() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let pointer_id = server.pointer_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let cursor_surface_id = server.cursor_surface_id.unwrap();
        let shm_id = server.shm_id.unwrap();

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 41).unwrap();
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }

        // Create a 24x24 cursor dumb buffer (raw_pitch = 96 -> aligned pitch = 128)
        // and register its FB with opaque DRM_FORMAT_XRGB8888 to verify cursor plane
        // normalization to WL_SHM_FORMAT_ARGB8888 (preserving alpha) and exact pitch.
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&24u32.to_ne_bytes()); // height
        dumb_req[4..8].copy_from_slice(&24u32.to_ne_bytes()); // width
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes()); // bpp
        let d_addr = mem.alloc(dumb_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            d_addr,
            &[],
            None,
        );
        let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
        let cur_h = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
        let cur_pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());
        assert_eq!(cur_pitch, 128, "24px * 4 = 96 must align up to 128 bytes");

        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&cur_h.to_ne_bytes());
        let m_addr = mem.alloc(map_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            m_addr,
            &[],
            None,
        );
        let cur_off =
            u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
        let _ = drm.lock().unwrap().dumb_mmap(fh, cur_off).unwrap();

        let mut cur_fb = [0u8; FB_CMD2_SIZE];
        cur_fb[4..8].copy_from_slice(&24u32.to_ne_bytes());
        cur_fb[8..12].copy_from_slice(&24u32.to_ne_bytes());
        cur_fb[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
        cur_fb[20..24].copy_from_slice(&cur_h.to_ne_bytes());
        cur_fb[36..40].copy_from_slice(&cur_pitch.to_ne_bytes());
        let cur_fb_addr = mem.alloc(cur_fb.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            cur_fb_addr,
            &[],
            None,
        );
        let cur_fb_id = u32::from_ne_bytes(mem.read(cur_fb_addr, 4).try_into().unwrap());

        let commit_cursor = |mem: &mut LocalMem, hot_x: i32, hot_y: i32| {
            let objs: [u32; 1] = [CURSOR_PLANE_ID];
            let counts: [u32; 1] = [12];
            let props: [u32; 12] = [
                PROP_CRTC_ID,
                PROP_FB_ID,
                PROP_SRC_X,
                PROP_SRC_Y,
                PROP_SRC_W,
                PROP_SRC_H,
                PROP_CRTC_X,
                PROP_CRTC_Y,
                PROP_CRTC_W,
                PROP_CRTC_H,
                PROP_HOTSPOT_X,
                PROP_HOTSPOT_Y,
            ];
            let vals: [u64; 12] = [
                CRTC_ID as u64,
                cur_fb_id as u64,
                0,
                0,
                24 << 16,
                24 << 16,
                10,
                20,
                24,
                24,
                hot_x as i64 as u64,
                hot_y as i64 as u64,
            ];
            let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let cnt_ptr = mem.alloc(counts.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let props_ptr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let vals_ptr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let mut areq = [0u8; ATOMIC_SIZE];
            areq[4..8].copy_from_slice(&1u32.to_ne_bytes());
            areq[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
            areq[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
            areq[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
            areq[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
            let a_addr = mem.alloc(areq.to_vec());
            broker_ioctl(
                &drm,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
                a_addr,
                &[],
                None,
            );
        };

        // 1) Commit cursor BEFORE wl_pointer.enter (hotspot out-of-range clamped to 23).
        commit_cursor(&mut mem, 3, 99);
        let pre_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == cursor_surface_id && op == REQ_SURFACE_COMMIT
        });
        let pool_id = pre_msgs
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == shm_id && *op == REQ_SHM_CREATE_POOL)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("expected wl_shm.create_pool for cursor");
        let create_buf = pre_msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == pool_id && *op == REQ_SHM_POOL_CREATE_BUFFER)
            .expect("expected wl_shm_pool.create_buffer for cursor");
        let off = u32::from_ne_bytes(create_buf.2[4..8].try_into().unwrap());
        let w = u32::from_ne_bytes(create_buf.2[8..12].try_into().unwrap());
        let h = u32::from_ne_bytes(create_buf.2[12..16].try_into().unwrap());
        let stride = u32::from_ne_bytes(create_buf.2[16..20].try_into().unwrap());
        let fmt = u32::from_ne_bytes(create_buf.2[20..24].try_into().unwrap());
        assert_eq!((off, w, h, stride), (0, 24, 24, 128));
        assert_eq!(
            fmt, WL_SHM_FORMAT_ARGB8888,
            "cursor plane must normalize XRGB8888 to WL_SHM_FORMAT_ARGB8888 for transparency"
        );

        // 2) Send wl_pointer.enter: presenter must send set_cursor BEFORE attach+commit
        //    so wc-compositor assigns CURSOR_IMAGE_ROLE before reading pixels!
        server.send(&wl_msg(pointer_id, EVT_POINTER_ENTER, &[77, surface_id, 0, 0]));
        let enter_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == cursor_surface_id && op == REQ_SURFACE_COMMIT
        });
        let set_idx = enter_msgs
            .iter()
            .position(|(obj, op, body, _)| {
                *obj == pointer_id
                    && *op == REQ_POINTER_SET_CURSOR
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 77
                    && u32::from_ne_bytes(body[4..8].try_into().unwrap()) == cursor_surface_id
                    && u32::from_ne_bytes(body[8..12].try_into().unwrap()) == 3
                    && u32::from_ne_bytes(body[12..16].try_into().unwrap()) == 23
            })
            .expect("expected set_cursor(77, cursor_surface, 3, 23) on pointer enter");
        let commit_idx = enter_msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == cursor_surface_id && *op == REQ_SURFACE_COMMIT)
            .expect("expected cursor_surface.commit after set_cursor on pointer enter");
        assert!(
            set_idx < commit_idx,
            "wl_pointer.set_cursor must precede cursor_surface.commit: {enter_msgs:?}"
        );

        // 3) Re-commit the SAME cursor fb_id + hotspot (in-place pixel rewrite):
        //    presenter must still re-commit cursor_surface with set_cursor before commit.
        commit_cursor(&mut mem, 3, 23);
        let inplace_msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == cursor_surface_id && op == REQ_SURFACE_COMMIT
        });
        let set_idx2 = inplace_msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == pointer_id && *op == REQ_POINTER_SET_CURSOR)
            .expect("expected set_cursor on in-place cursor update");
        let commit_idx2 = inplace_msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == cursor_surface_id && *op == REQ_SURFACE_COMMIT)
            .expect("expected cursor_surface.commit on in-place cursor update");
        assert!(
            set_idx2 < commit_idx2,
            "wl_pointer.set_cursor must precede cursor_surface.commit on update: {inplace_msgs:?}"
        );

        presenter.stop();
    }

    #[test]
    fn legacy_drm_mode_cursor2_forwards_argb8888_dumb_buffer_and_hotspot() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let pointer_id = server.pointer_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let cursor_surface_id = server.cursor_surface_id.unwrap();
        let shm_id = server.shm_id.unwrap();

        let (ptr_id, _ptr_wake, _ptr_xf) = evdev.lock().unwrap().open(EvdevKind::Pointer).unwrap();
        server.send(&wl_msg(pointer_id, EVT_POINTER_ENTER, &[55, surface_id, 0, 0]));
        let enter_deadline = Instant::now() + Duration::from_secs(2);
        while evdev.lock().unwrap().read(ptr_id, 24 * 8).is_err() {
            assert!(
                Instant::now() < enter_deadline,
                "timed out waiting for presenter to process EVT_POINTER_ENTER"
            );
            std::thread::sleep(Duration::from_millis(2));
        }

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 42).unwrap();
        let mut mem = LocalMem::new();
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&64u32.to_ne_bytes());
        dumb_req[4..8].copy_from_slice(&64u32.to_ne_bytes());
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let d_addr = mem.alloc(dumb_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            d_addr,
            &[],
            None,
        );
        let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
        let cur_h = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
        let cur_pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());
        assert_eq!(cur_pitch, 256);

        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&cur_h.to_ne_bytes());
        let m_addr = mem.alloc(map_req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            m_addr,
            &[],
            None,
        );
        let cur_off =
            u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
        let _ = drm.lock().unwrap().dumb_mmap(fh, cur_off).unwrap();

        // Issue legacy DRM_MODE_CURSOR2 with raw GEM handle (no ADDFB2).
        let mut cur2 = [0u8; CURSOR2_SIZE];
        cur2[0..4].copy_from_slice(&(DRM_MODE_CURSOR_BO | DRM_MODE_CURSOR_MOVE).to_ne_bytes());
        cur2[4..8].copy_from_slice(&CRTC_ID.to_ne_bytes());
        cur2[8..12].copy_from_slice(&120i32.to_ne_bytes());
        cur2[12..16].copy_from_slice(&240i32.to_ne_bytes());
        cur2[16..20].copy_from_slice(&64u32.to_ne_bytes());
        cur2[20..24].copy_from_slice(&64u32.to_ne_bytes());
        cur2[24..28].copy_from_slice(&cur_h.to_ne_bytes());
        cur2[28..32].copy_from_slice(&4i32.to_ne_bytes());
        cur2[32..36].copy_from_slice(&6i32.to_ne_bytes());
        let c_addr = mem.alloc(cur2.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_CURSOR2, CURSOR2_SIZE as u32),
            c_addr,
            &[],
            None,
        );

        let mut msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == cursor_surface_id && op == REQ_SURFACE_COMMIT
        });
        if !msgs
            .iter()
            .any(|(obj, op, _, _)| *obj == pointer_id && *op == REQ_POINTER_SET_CURSOR)
        {
            msgs.extend(server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
                obj == pointer_id && op == REQ_POINTER_SET_CURSOR
            }));
        }
        let pool_id = msgs
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == shm_id && *op == REQ_SHM_CREATE_POOL)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("expected wl_shm.create_pool for legacy cursor");
        let create_buf = msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == pool_id && *op == REQ_SHM_POOL_CREATE_BUFFER)
            .expect("expected wl_shm_pool.create_buffer for legacy cursor");
        assert_eq!(u32::from_ne_bytes(create_buf.2[8..12].try_into().unwrap()), 64);
        assert_eq!(u32::from_ne_bytes(create_buf.2[12..16].try_into().unwrap()), 64);
        assert_eq!(u32::from_ne_bytes(create_buf.2[16..20].try_into().unwrap()), 256);
        assert_eq!(
            u32::from_ne_bytes(create_buf.2[20..24].try_into().unwrap()),
            WL_SHM_FORMAT_ARGB8888
        );
        let set_idx = msgs
            .iter()
            .position(|(obj, op, body, _)| {
                *obj == pointer_id
                    && *op == REQ_POINTER_SET_CURSOR
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 55
                    && u32::from_ne_bytes(body[4..8].try_into().unwrap()) == cursor_surface_id
                    && u32::from_ne_bytes(body[8..12].try_into().unwrap()) == 4
                    && u32::from_ne_bytes(body[12..16].try_into().unwrap()) == 6
            })
            .expect("expected set_cursor(55, cursor_surface, 4, 6) for legacy cursor");
        let commit_idx = msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == cursor_surface_id && *op == REQ_SURFACE_COMMIT)
            .expect("expected cursor_surface.commit for legacy cursor");
        assert!(set_idx < commit_idx);

        presenter.stop();
    }

    #[test]
    fn kms_presenter_debounces_rapid_resizes_into_single_hotplug() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                resize_debounce: Duration::from_millis(80),
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let toplevel_id = server.toplevel_id.unwrap();
        let xdg_surface_id = server.xdg_surface_id.unwrap();
        let surface_id = server.surface_id.unwrap();

        // Send 5 rapid toplevel+xdg_surface configures inside the debounce window.
        let steps: [(u32, u32, u32); 5] = [
            (1281, 801, 50),
            (1453, 879, 51),
            (1540, 920, 52),
            (1633, 961, 53),
            (1637, 962, 54),
        ];
        let mut ack_msgs = Vec::new();
        for (i, &(w, h, serial)) in steps.iter().enumerate() {
            let mut resize = wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[w, h, 0]);
            resize.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[serial]));
            server.send(&resize);
            let batch = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
                obj == xdg_surface_id
                    && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == serial
            });
            ack_msgs.extend(batch);
            if i + 1 < steps.len() {
                std::thread::sleep(Duration::from_millis(5));
            }
        }

        // All 5 configures must be acknowledged without emitting redundant bare
        // wl_surface.commit calls while the resize is still debouncing.
        assert!(
            !ack_msgs
                .iter()
                .any(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_COMMIT),
            "debouncing resize configures must not emit redundant stale commits: {ack_msgs:?}"
        );

        // Exactly 1 hotplug uevent must arrive once the debounce window settles.
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let mut buf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let n = unsafe { libc::recv(udev_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0) };
        assert!(n as usize > UDEV_MONITOR_HEADER_SIZE);
        let props = String::from_utf8_lossy(&buf[UDEV_MONITOR_HEADER_SIZE..n as usize]);
        assert!(props.contains("HOTPLUG=1\0"));
        assert!(props.contains("SUBSYSTEM=drm\0"));

        // Confirm no second hotplug uevent was queued for intermediate sizes.
        let mut pfd2 = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(
            wc_unix_ipc::poll_fds(&mut pfd2, 120).unwrap(),
            0,
            "5 rapid configures must coalesce into exactly 1 DRM hotplug uevent"
        );

        // Verify SharedDrm preferred mode is the final settled size 1637x962.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 60).unwrap();
        let mut mem = LocalMem::new();
        let modes_ptr = mem.alloc(vec![0u8; MODEINFO_SIZE * 4]);
        let mut req = [0u8; GET_CONNECTOR_SIZE];
        req[8..16].copy_from_slice(&modes_ptr.to_ne_bytes());
        req[32..36].copy_from_slice(&4u32.to_ne_bytes());
        req[48..52].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        let req_addr = mem.alloc(req.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32),
            req_addr,
            &[],
            None,
        );
        let count_modes = u32::from_ne_bytes(mem.read(req_addr + 32, 4).try_into().unwrap());
        assert_eq!(count_modes, 1);
        let first_mode = DrmModeInfo::from_bytes(&mem.read(modes_ptr, MODEINFO_SIZE)).unwrap();
        assert_eq!((first_mode.hdisplay, first_mode.vdisplay), (1637, 962));
        assert_ne!(first_mode.type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED, 0);

        presenter.stop();
    }

    #[test]
    fn kms_presenter_resize_debounce_zero_applies_immediately_and_revert_cancels() {
        // Part 1: Reverting back to current_mode before the debounce window expires
        // cancels the pending resize and emits zero hotplugs.
        {
            let drm = Arc::new(Mutex::new(DrmBroker::new()));
            let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
            let uevent = Arc::new(Mutex::new(UeventBroker::new()));
            let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();
            let (client_stream, server_stream) = UnixStream::pair().unwrap();
            let mut server = MockWlServer::new(server_stream);

            let presenter = KmsPresenter::spawn_on_stream(
                client_stream,
                KmsPresenterConfig {
                    resize_debounce: Duration::from_millis(80),
                    ..KmsPresenterConfig::default()
                },
                Arc::clone(&drm),
                Arc::clone(&evdev),
                Arc::clone(&uevent),
            )
            .unwrap();
            let _ = server.advertise_globals_and_handshake();
            let toplevel_id = server.toplevel_id.unwrap();
            let xdg_surface_id = server.xdg_surface_id.unwrap();

            let mut burst = wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1500, 900, 0]);
            burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[60]));
            burst.extend_from_slice(&wl_msg(
                toplevel_id,
                EVT_TOPLEVEL_CONFIGURE,
                &[DEFAULT_KMS_WIDTH, DEFAULT_KMS_HEIGHT, 0],
            ));
            burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[61]));
            server.send(&burst);
            let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
                obj == xdg_surface_id
                    && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 61
            });

            let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
            assert_eq!(
                wc_unix_ipc::poll_fds(&mut pfd, 140).unwrap(),
                0,
                "reverting to current_mode before deadline must cancel pending hotplug"
            );
            presenter.stop();
        }

        // Part 2: Zero debounce applies resize immediately.
        {
            let drm = Arc::new(Mutex::new(DrmBroker::new()));
            let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
            let uevent = Arc::new(Mutex::new(UeventBroker::new()));
            let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();
            let (client_stream, server_stream) = UnixStream::pair().unwrap();
            let mut server = MockWlServer::new(server_stream);

            let presenter = KmsPresenter::spawn_on_stream(
                client_stream,
                KmsPresenterConfig {
                    resize_debounce: Duration::ZERO,
                    ..KmsPresenterConfig::default()
                },
                Arc::clone(&drm),
                Arc::clone(&evdev),
                Arc::clone(&uevent),
            )
            .unwrap();
            let _ = server.advertise_globals_and_handshake();
            let toplevel_id = server.toplevel_id.unwrap();
            let xdg_surface_id = server.xdg_surface_id.unwrap();

            let mut resize = wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1440, 900, 0]);
            resize.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[70]));
            server.send(&resize);
            let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
                obj == xdg_surface_id
                    && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 70
            });

            let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
            assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap(), 1);
            presenter.stop();
        }
    }

    fn query_connector_mode_and_mm(drm: &Arc<Mutex<DrmBroker>>, fh: u64) -> (DrmModeInfo, u32, u32) {
        let mut mem = LocalMem::new();
        let modes_ptr = mem.alloc(vec![0u8; MODEINFO_SIZE * 4]);
        let mut req = [0u8; GET_CONNECTOR_SIZE];
        req[8..16].copy_from_slice(&modes_ptr.to_ne_bytes());
        req[32..36].copy_from_slice(&4u32.to_ne_bytes());
        req[48..52].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        let req_addr = mem.alloc(req.to_vec());
        broker_ioctl(
            drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32),
            req_addr,
            &[],
            None,
        );
        let resp = mem.read(req_addr, GET_CONNECTOR_SIZE);
        let count_modes = u32::from_ne_bytes(resp[32..36].try_into().unwrap());
        assert_eq!(count_modes, 1);
        let mm_width = u32::from_ne_bytes(resp[64..68].try_into().unwrap());
        let mm_height = u32::from_ne_bytes(resp[68..72].try_into().unwrap());
        let mode = DrmModeInfo::from_bytes(&mem.read(modes_ptr, MODEINFO_SIZE)).unwrap();
        (mode, mm_width, mm_height)
    }

    fn create_test_dumb_fb(
        drm: &Arc<Mutex<DrmBroker>>,
        mem: &mut LocalMem,
        fh: u64,
        w: u32,
        h: u32,
        fourcc: u32,
    ) -> u32 {
        let mut dumb_req = [0u8; CREATE_DUMB_SIZE];
        dumb_req[0..4].copy_from_slice(&h.to_ne_bytes());
        dumb_req[4..8].copy_from_slice(&w.to_ne_bytes());
        dumb_req[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let d_addr = mem.alloc(dumb_req.to_vec());
        broker_ioctl(
            drm,
            mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
            d_addr,
            &[],
            None,
        );
        let d_out = mem.read(d_addr, CREATE_DUMB_SIZE);
        let handle = u32::from_ne_bytes(d_out[16..20].try_into().unwrap());
        let pitch = u32::from_ne_bytes(d_out[20..24].try_into().unwrap());

        let mut map_req = [0u8; MAP_DUMB_SIZE];
        map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
        let m_addr = mem.alloc(map_req.to_vec());
        broker_ioctl(
            drm,
            mem,
            fh,
            drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
            m_addr,
            &[],
            None,
        );
        let off = u64::from_ne_bytes(mem.read(m_addr, MAP_DUMB_SIZE)[8..16].try_into().unwrap());
        let _ = drm.lock().unwrap().dumb_mmap(fh, off).unwrap();

        let mut fb = [0u8; FB_CMD2_SIZE];
        fb[4..8].copy_from_slice(&w.to_ne_bytes());
        fb[8..12].copy_from_slice(&h.to_ne_bytes());
        fb[12..16].copy_from_slice(&fourcc.to_ne_bytes());
        fb[20..24].copy_from_slice(&handle.to_ne_bytes());
        fb[36..40].copy_from_slice(&pitch.to_ne_bytes());
        let fb_addr = mem.alloc(fb.to_vec());
        broker_ioctl(
            drm,
            mem,
            fh,
            drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
            fb_addr,
            &[],
            None,
        );
        u32::from_ne_bytes(mem.read(fb_addr, 4).try_into().unwrap())
    }

    fn create_test_mode_blob(
        drm: &Arc<Mutex<DrmBroker>>,
        mem: &mut LocalMem,
        fh: u64,
        w: u16,
        h: u16,
    ) -> u32 {
        let mode_bytes = DrmModeInfo::new(w, h, 60, true).to_bytes();
        let mode_ptr = mem.alloc(mode_bytes.to_vec());
        let mut blob_req = [0u8; CREATE_BLOB_SIZE];
        blob_req[0..8].copy_from_slice(&mode_ptr.to_ne_bytes());
        blob_req[8..12].copy_from_slice(&(mode_bytes.len() as u32).to_ne_bytes());
        let blob_addr = mem.alloc(blob_req.to_vec());
        broker_ioctl(
            drm,
            mem,
            fh,
            drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
            blob_addr,
            &[],
            None,
        );
        u32::from_ne_bytes(mem.read(blob_addr, CREATE_BLOB_SIZE)[12..16].try_into().unwrap())
    }

    #[test]
    fn kms_presenter_retina_scale_2x_exposes_physical_drm_mode_and_sets_buffer_scale() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();
        let (ptr_id, pwake, _) = evdev.lock().unwrap().open(EvdevKind::Pointer).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                resize_debounce: Duration::from_millis(30),
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = server.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            Some(4),
            None,
        );
        assert_eq!(server.compositor_bound_ver, Some(6));
        let output_id = server.output_id.expect("wl_output should be bound");
        let toplevel_id = server.toplevel_id.unwrap();
        let xdg_surface_id = server.xdg_surface_id.unwrap();
        let surface_id = server.surface_id.unwrap();
        let cursor_surface_id = server.cursor_surface_id.unwrap();
        let pointer_id = server.pointer_id.unwrap();
        let wm_base_id = server.wm_base_id.unwrap();

        // Host advertises 2x Retina wl_output scale and configures logical 1637x962 window.
        let mut burst = Vec::new();
        burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_SCALE, &[2]));
        burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_DONE, &[]));
        burst.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1637, 962, 0]));
        burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[43]));
        server.send(&burst);

        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 43
        });

        // Wait for debounced DRM hotplug uevent.
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let mut ubuf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let n = unsafe { libc::recv(udev_fd.as_raw_fd(), ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };
        assert!(n as usize > UDEV_MONITOR_HEADER_SIZE);

        // Verify DRM mode is physical 3274x1924 with ~227 Retina DPI physical mm.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 70).unwrap();
        let (mode, mm_w, mm_h) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!((mode.hdisplay, mode.vdisplay), (3274, 1924));
        assert_ne!(mode.type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED, 0);
        assert_eq!((mm_w, mm_h), physical_mm_for_logical_size(1637, 962));
        let dpi_x = f64::from(mode.hdisplay) / (f64::from(mm_w) / 25.4);
        assert!(
            (220.0..=232.0).contains(&dpi_x),
            "expected ~227 Retina DPI (>= 220 for COSMIC 200% scaling), got {dpi_x:.1}"
        );

        // Enable atomic KMS and commit a native 3274x1924 physical framebuffer + 64x64 2x cursor.
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }

        // Enter pointer so set_cursor has a valid enter serial.
        server.send(&wl_msg(pointer_id, EVT_POINTER_ENTER, &[88, surface_id, 0, 0]));

        let mode_blob = create_test_mode_blob(&drm, &mut mem, fh, 3274, 1924);
        let fb_id = create_test_dumb_fb(&drm, &mut mem, fh, 3274, 1924, DRM_FORMAT_XRGB8888);
        let cur_fb_id = create_test_dumb_fb(&drm, &mut mem, fh, 64, 64, DRM_FORMAT_ARGB8888);

        let objs: [u32; 4] = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID, CURSOR_PLANE_ID];
        let counts: [u32; 4] = [1, 2, 10, 12];
        let props: [u32; 25] = [
            PROP_CRTC_ID,
            PROP_ACTIVE,
            PROP_MODE_ID,
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
            PROP_CRTC_ID,
            PROP_FB_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
            PROP_HOTSPOT_X,
            PROP_HOTSPOT_Y,
        ];
        let vals: [u64; 25] = [
            CRTC_ID as u64,
            1,
            mode_blob as u64,
            fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            3274u64 << 16,
            1924u64 << 16,
            0,
            0,
            3274,
            1924,
            CRTC_ID as u64,
            cur_fb_id as u64,
            0,
            0,
            64 << 16,
            64 << 16,
            10,
            20,
            64,
            64,
            10, // physical 2x hotspot X -> logical 5
            18, // physical 2x hotspot Y -> logical 9
        ];
        let objs_ptr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let cnt_ptr = mem.alloc(counts.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_ptr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_ptr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let mut areq = [0u8; ATOMIC_SIZE];
        areq[0..4].copy_from_slice(&DRM_MODE_ATOMIC_ALLOW_MODESET.to_ne_bytes());
        areq[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        areq[8..16].copy_from_slice(&objs_ptr.to_ne_bytes());
        areq[16..24].copy_from_slice(&cnt_ptr.to_ne_bytes());
        areq[24..32].copy_from_slice(&props_ptr.to_ne_bytes());
        areq[32..40].copy_from_slice(&vals_ptr.to_ne_bytes());
        let a_addr = mem.alloc(areq.to_vec());
        broker_ioctl(
            &drm,
            &mut mem,
            fh,
            drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
            a_addr,
            &[],
            None,
        );

        let mut msgs = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        if !msgs
            .iter()
            .any(|(obj, op, _, _)| *obj == pointer_id && *op == REQ_POINTER_SET_CURSOR)
        {
            msgs.extend(server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
                obj == pointer_id && op == REQ_POINTER_SET_CURSOR
            }));
        }

        // Verify primary surface sets buffer_scale=2 before commit.
        let scale_idx = msgs
            .iter()
            .position(|(obj, op, body, _)| {
                *obj == surface_id
                    && *op == REQ_SURFACE_SET_BUFFER_SCALE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 2
            })
            .expect("expected wl_surface.set_buffer_scale(2) on primary surface");
        let commit_idx = msgs
            .iter()
            .position(|(obj, op, _, _)| *obj == surface_id && *op == REQ_SURFACE_COMMIT)
            .unwrap();
        assert!(
            scale_idx < commit_idx,
            "set_buffer_scale(2) must precede wl_surface.commit"
        );

        // Verify cursor surface sets buffer_scale=2 and divides physical hotspot (10,18) -> (5,9).
        let set_cur = msgs
            .iter()
            .find(|(obj, op, _, _)| *obj == pointer_id && *op == REQ_POINTER_SET_CURSOR)
            .expect("expected wl_pointer.set_cursor");
        assert_eq!(u32::from_ne_bytes(set_cur.2[8..12].try_into().unwrap()), 5);
        assert_eq!(u32::from_ne_bytes(set_cur.2[12..16].try_into().unwrap()), 9);
        assert!(
            msgs.iter().any(|(obj, op, body, _)| {
                *obj == cursor_surface_id
                    && *op == REQ_SURFACE_SET_BUFFER_SCALE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 2
            }),
            "expected wl_surface.set_buffer_scale(2) on cursor surface"
        );

        // Drain the pointer-enter abs(0,0) event, then verify pointer motion at logical
        // midpoint (818.5, 481.0) maps to exact ABS center (32768, 32768).
        let _ = evdev.lock().unwrap().read(ptr_id, 480);
        let sx_fixed = ((818.5f64 * 256.0).round() as i32) as u32;
        let sy_fixed = ((481.0f64 * 256.0).round() as i32) as u32;
        let mut ptr_ev = Vec::new();
        ptr_ev.extend_from_slice(&wl_msg(
            pointer_id,
            EVT_POINTER_MOTION,
            &[200, sx_fixed, sy_fixed],
        ));
        ptr_ev.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        ptr_ev.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[901]));
        server.send(&ptr_ev);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 901
        });

        let mut ppfd = [wc_unix_ipc::PollEntry::new(pwake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut ppfd, 200).unwrap(), 1);
        let praw = evdev.lock().unwrap().read(ptr_id, 240).unwrap();
        let pevs: Vec<LinuxInputEvent> = praw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert_eq!(pevs.len(), 3);
        assert_eq!((pevs[0].type_, pevs[0].code, pevs[0].value), (EV_ABS, ABS_X, 32768));
        assert_eq!((pevs[1].type_, pevs[1].code, pevs[1].value), (EV_ABS, ABS_Y, 32768));
        assert_eq!((pevs[2].type_, pevs[2].code, pevs[2].value), (EV_SYN, SYN_REPORT, 0));

        presenter.stop();
    }

    #[test]
    fn kms_presenter_preferred_buffer_scale_updates_drm_mode_and_buffer_scale() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                resize_debounce: Duration::ZERO,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = server.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            None,
            None,
        );
        assert_eq!(server.compositor_bound_ver, Some(6));
        let surface_id = server.surface_id.unwrap();

        // Send wl_surface.preferred_buffer_scale(2) -> DRM mode upgrades 1280x800 -> 2560x1600.
        server.send(&wl_msg(surface_id, EVT_SURFACE_PREFERRED_BUFFER_SCALE, &[2]));

        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let mut ubuf = [0u8; 2048];
        // SAFETY: The receive buffer is writable for the supplied length.
        let n = unsafe { libc::recv(udev_fd.as_raw_fd(), ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };
        assert!(n as usize > UDEV_MONITOR_HEADER_SIZE);

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 71).unwrap();
        let (mode, _, _) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!((mode.hdisplay, mode.vdisplay), (2560, 1600));

        // Commit 1: 2560x1600 Retina framebuffer -> emits set_buffer_scale(2).
        let mut mem = LocalMem::new();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut b = [0u8; 16];
            b[0..8].copy_from_slice(&cap.to_ne_bytes());
            b[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(b.to_vec());
            broker_ioctl(&drm, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None);
        }
        let blob_2x = create_test_mode_blob(&drm, &mut mem, fh, 2560, 1600);
        let fb_2x = create_test_dumb_fb(&drm, &mut mem, fh, 2560, 1600, DRM_FORMAT_XRGB8888);
        commit_atomic_fb(&drm, &mut mem, fh, fb_2x, 2560, 1600, blob_2x);

        let msgs_2x = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        assert!(
            msgs_2x.iter().any(|(obj, op, body, _)| {
                *obj == surface_id
                    && *op == REQ_SURFACE_SET_BUFFER_SCALE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 2
            }),
            "2560x1600 Retina buffer must emit set_buffer_scale(2)"
        );
        let cb1 = msgs_2x
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == surface_id && *op == REQ_SURFACE_FRAME)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .unwrap();
        server.send(&wl_msg(cb1, EVT_CALLBACK_DONE, &[1]));
        server.send_delete_id(cb1);

        // Commit 2: 1x fallback framebuffer (640x480) -> emits set_buffer_scale(1).
        let blob_1x = create_test_mode_blob(&drm, &mut mem, fh, 640, 480);
        let fb_1x = create_test_dumb_fb(&drm, &mut mem, fh, 640, 480, DRM_FORMAT_XRGB8888);
        commit_atomic_fb(&drm, &mut mem, fh, fb_1x, 640, 480, blob_1x);

        let msgs_1x = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        assert!(
            msgs_1x.iter().any(|(obj, op, body, _)| {
                *obj == surface_id
                    && *op == REQ_SURFACE_SET_BUFFER_SCALE
                    && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 1
            }),
            "1x fallback buffer must emit set_buffer_scale(1)"
        );

        presenter.stop();
    }

    #[test]
    fn kms_presenter_diagonal_2d_smooth_scroll_and_axis_stop() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let (ptr_id, pwake, _) = evdev.lock().unwrap().open(EvdevKind::Pointer).unwrap();
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();
        let _ = server.advertise_globals_and_handshake();
        let pointer_id = server.pointer_id.unwrap();
        let wm_base_id = server.wm_base_id.unwrap();

        // 1) Diagonal 2D trackpad scroll: axis_source(Finger=1) + horizontal(-8.5) + vertical(12.25) + frame.
        //    Expect both REL_WHEEL_HI_RES (-147) and REL_HWHEEL_HI_RES (-102) in ONE atomic SYN_REPORT frame.
        let h_fixed = ((-8.5f64 * 256.0).round() as i32) as u32;
        let v_fixed = ((12.25f64 * 256.0).round() as i32) as u32;
        let mut evs = Vec::new();
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS_SOURCE, &[1]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS, &[100, 1, h_fixed]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS, &[100, 0, v_fixed]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        // Lift fingers with axis_stop on both axes so fractional/detent accumulators reset.
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS_SOURCE, &[1]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS_STOP, &[110, 1]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS_STOP, &[110, 0]));
        evs.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        evs.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[902]));
        server.send(&evs);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 902
        });

        let mut ppfd = [wc_unix_ipc::PollEntry::new(pwake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut ppfd, 200).unwrap(), 1);
        let praw = evdev.lock().unwrap().read(ptr_id, 480).unwrap();
        let pevs: Vec<LinuxInputEvent> = praw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        // Single SYN_REPORT containing vertical hi-res (-147), vertical detent (-1), and horizontal hi-res (-102).
        assert_eq!(pevs.len(), 4, "expected 1 diagonal scroll frame: {pevs:?}");
        assert_eq!(
            (pevs[0].type_, pevs[0].code, pevs[0].value),
            (EV_REL, REL_WHEEL_HI_RES, -147)
        );
        assert_eq!(
            (pevs[1].type_, pevs[1].code, pevs[1].value),
            (EV_REL, REL_WHEEL, -1)
        );
        assert_eq!(
            (pevs[2].type_, pevs[2].code, pevs[2].value),
            (EV_REL, REL_HWHEEL_HI_RES, -102)
        );
        assert_eq!((pevs[3].type_, pevs[3].code, pevs[3].value), (EV_SYN, SYN_REPORT, 0));

        // 2) Slow sub-unit trackpad scroll: 5 frames of 0.0390625 px (10/256 * 12 = 0.46875 hi-res each,
        //    total ~2.34 hi-res) must accumulate cleanly instead of rounding every frame to 0.
        let mut slow = Vec::new();
        for t in 0..5u32 {
            slow.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS_SOURCE, &[1]));
            slow.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS, &[200 + t, 0, 10]));
            slow.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_AXIS, &[200 + t, 1, 10]));
            slow.extend_from_slice(&wl_msg(pointer_id, EVT_POINTER_FRAME, &[]));
        }
        slow.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[903]));
        server.send(&slow);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 903
        });

        let sraw = evdev.lock().unwrap().read(ptr_id, 960).unwrap();
        let sevs: Vec<LinuxInputEvent> = sraw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        let v_sum: i32 = sevs
            .iter()
            .filter(|e| e.type_ == EV_REL && e.code == REL_WHEEL_HI_RES)
            .map(|e| e.value)
            .sum();
        let h_sum: i32 = sevs
            .iter()
            .filter(|e| e.type_ == EV_REL && e.code == REL_HWHEEL_HI_RES)
            .map(|e| e.value)
            .sum();
        assert_eq!(v_sum, -2, "5 * -0.46875 hi-res must accumulate to -2: {sevs:?}");
        assert_eq!(h_sum, 2, "5 * +0.46875 hi-res must accumulate to +2: {sevs:?}");

        presenter.stop();
    }

    #[test]
    fn kms_presenter_pointer_gestures_synthesize_touchpad_mt_b_frames() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));

        let (tp_id, tpwake, _) = evdev.lock().unwrap().open(EvdevKind::Touchpad).unwrap();
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig::default(),
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = server.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            Some(4),
            Some(3),
        );
        let swipe_id = server.swipe_gesture_id.expect("swipe gesture object bound");
        let pinch_id = server.pinch_gesture_id.expect("pinch gesture object bound");
        let surface_id = server.surface_id.unwrap();
        let wm_base_id = server.wm_base_id.unwrap();

        // 1) 2-finger pinch Begin -> Update(scale=1.5) -> End.
        let scale_1_5 = ((1.5f64 * 256.0).round() as i32) as u32;
        let mut pinch = Vec::new();
        pinch.extend_from_slice(&wl_msg(
            pinch_id,
            EVT_GESTURE_PINCH_BEGIN,
            &[1, 10, surface_id, 2],
        ));
        pinch.extend_from_slice(&wl_msg(
            pinch_id,
            EVT_GESTURE_PINCH_UPDATE,
            &[20, 0, 0, scale_1_5, 0],
        ));
        pinch.extend_from_slice(&wl_msg(pinch_id, EVT_GESTURE_PINCH_END, &[2, 30, 0]));
        pinch.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[904]));
        server.send(&pinch);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 904
        });

        let mut pfd = [wc_unix_ipc::PollEntry::new(tpwake.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 200).unwrap(), 1);
        let praw = evdev.lock().unwrap().read(tp_id, 4096).unwrap();
        let pevs: Vec<LinuxInputEvent> = praw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_KEY && e.code == BTN_TOUCH && e.value == 1),
            "pinch begin must press BTN_TOUCH: {pevs:?}"
        );
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_KEY && e.code == BTN_TOOL_DOUBLETAP && e.value == 1),
            "2-finger pinch must press BTN_TOOL_DOUBLETAP: {pevs:?}"
        );
        // Scale 1.5 expands 2 fingers from +/-1200 to +/-1800 around center 5000 -> 6800 and 3200.
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_ABS && e.code == ABS_MT_POSITION_X && e.value == 6800),
            "pinch scale 1.5 must move contact 0 to X=6800: {pevs:?}"
        );
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_ABS && e.code == ABS_MT_POSITION_X && e.value == 3200),
            "pinch scale 1.5 must move contact 1 to X=3200: {pevs:?}"
        );
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_ABS && e.code == ABS_MT_TRACKING_ID && e.value == -1),
            "pinch end must lift contacts (ABS_MT_TRACKING_ID=-1)"
        );
        assert!(
            pevs.iter()
                .any(|e| e.type_ == EV_KEY && e.code == BTN_TOUCH && e.value == 0),
            "pinch end must release BTN_TOUCH"
        );

        // 2) 3-finger swipe Begin -> Update(dx=40.0, dy=-20.0) -> End.
        let dx_40 = ((40.0f64 * 256.0).round() as i32) as u32;
        let dy_neg20 = ((-20.0f64 * 256.0).round() as i32) as u32;
        let mut swipe = Vec::new();
        swipe.extend_from_slice(&wl_msg(
            swipe_id,
            EVT_GESTURE_SWIPE_BEGIN,
            &[3, 40, surface_id, 3],
        ));
        swipe.extend_from_slice(&wl_msg(
            swipe_id,
            EVT_GESTURE_SWIPE_UPDATE,
            &[50, dx_40, dy_neg20],
        ));
        swipe.extend_from_slice(&wl_msg(swipe_id, EVT_GESTURE_SWIPE_END, &[4, 60, 0]));
        swipe.extend_from_slice(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[905]));
        server.send(&swipe);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 905
        });

        let sraw = evdev.lock().unwrap().read(tp_id, 4096).unwrap();
        let sevs: Vec<LinuxInputEvent> = sraw
            .chunks_exact(24)
            .map(|c| LinuxInputEvent::from_bytes(c).unwrap())
            .collect();
        assert!(
            sevs.iter()
                .any(|e| e.type_ == EV_KEY && e.code == BTN_TOOL_TRIPLETAP && e.value == 1),
            "3-finger swipe must press BTN_TOOL_TRIPLETAP: {sevs:?}"
        );
        // Center moves by dx=40*12=+480 (5000 -> 5480), dy=-20*12=-240 (3100 -> 2860).
        assert!(
            sevs.iter()
                .any(|e| e.type_ == EV_ABS && e.code == ABS_MT_POSITION_X && e.value == 5480),
            "3-finger swipe update must move middle finger to X=5480: {sevs:?}"
        );
        assert!(
            sevs.iter()
                .any(|e| e.type_ == EV_ABS && e.code == ABS_MT_POSITION_Y && e.value == 2860),
            "3-finger swipe update must move fingers to Y=2860: {sevs:?}"
        );
        assert!(
            sevs.iter()
                .any(|e| e.type_ == EV_KEY && e.code == BTN_TOUCH && e.value == 0),
            "swipe end must release BTN_TOUCH"
        );

        presenter.stop();
    }

    fn make_mock_builtin(id: u32) -> HostDisplayInfo {
        let cur = crate::hw_display::HostDisplayMode::new(2560, 1600, 1280, 800, 60, true);
        HostDisplayInfo {
            display_id: id,
            is_builtin: true,
            is_main: true,
            vendor_number: 0x0610,
            model_number: 0xA042,
            serial_number: 0,
            name: String::from("Built-in Retina"),
            origin_x: 0,
            origin_y: 0,
            logical_width: 1280,
            logical_height: 800,
            phys_width_mm: 286,
            phys_height_mm: 179,
            current_mode: cur.clone(),
            modes: vec![
                cur,
                crate::hw_display::HostDisplayMode::new(1920, 1200, 960, 600, 60, false),
            ],
        }
    }

    fn make_mock_external(id: u32, origin_x: i32) -> HostDisplayInfo {
        let cur = crate::hw_display::HostDisplayMode::new(3840, 2160, 1920, 1080, 60, true);
        HostDisplayInfo {
            display_id: id,
            is_builtin: false,
            is_main: false,
            vendor_number: 0x10AC,
            model_number: 0xD0F1,
            serial_number: 777,
            name: String::from("External 4K"),
            origin_x,
            origin_y: 0,
            logical_width: 1920,
            logical_height: 1080,
            phys_width_mm: 597,
            phys_height_mm: 336,
            current_mode: cur.clone(),
            modes: vec![
                cur,
                crate::hw_display::HostDisplayMode::new(2560, 1440, 1280, 720, 120, false),
            ],
        }
    }

    fn make_mock_stage(id: u32) -> HostDisplayInfo {
        let cur = crate::hw_display::HostDisplayMode::new(3840, 2400, 1920, 1200, 60, true);
        HostDisplayInfo {
            display_id: id,
            is_builtin: false,
            is_main: false,
            vendor_number: crate::hw_display::VIRTUAL_STAGE_VENDOR_ID,
            model_number: crate::hw_display::VIRTUAL_STAGE_MODEL_ID,
            serial_number: crate::hw_display::VIRTUAL_STAGE_SERIAL_NUM,
            name: String::from(crate::hw_display::VIRTUAL_STAGE_DISPLAY_NAME),
            origin_x: 16384,
            origin_y: 0,
            logical_width: 1920,
            logical_height: 1200,
            phys_width_mm: 600,
            phys_height_mm: 375,
            current_mode: cur.clone(),
            modes: vec![cur],
        }
    }

    fn commit_dumb_frame_on_output(
        drm: &Arc<Mutex<DrmBroker>>,
        fh: u64,
        output_idx: usize,
        w: u32,
        h: u32,
        refresh_hz: u32,
    ) {
        use dwsl_drm::kms::{connector_id_for, crtc_id_for, primary_plane_id_for};
        let mut broker = drm.lock().unwrap();
        let mut cd = vec![0u8; CREATE_DUMB_SIZE];
        cd[0..4].copy_from_slice(&h.to_ne_bytes());
        cd[4..8].copy_from_slice(&w.to_ne_bytes());
        cd[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let reply = broker
            .ioctl(
                fh,
                1000,
                500,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                0x1000,
                CREATE_DUMB_SIZE as u32,
                &cd,
                &[],
                None,
            )
            .unwrap();
        let cd_out = match reply {
            crate::drm::DrmIoctlReply::Done { out_data, .. } => out_data,
            other => panic!("unexpected create_dumb reply: {other:?}"),
        };
        let handle = u32::from_ne_bytes(cd_out[16..20].try_into().unwrap());
        let pitch = u32::from_ne_bytes(cd_out[20..24].try_into().unwrap());

        let mut md = vec![0u8; MAP_DUMB_SIZE];
        md[0..4].copy_from_slice(&handle.to_ne_bytes());
        let reply = broker
            .ioctl(
                fh,
                1000,
                500,
                drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
                0x1000,
                MAP_DUMB_SIZE as u32,
                &md,
                &[],
                None,
            )
            .unwrap();
        let md_out = match reply {
            crate::drm::DrmIoctlReply::Done { out_data, .. } => out_data,
            other => panic!("unexpected map_dumb reply: {other:?}"),
        };
        let mmap_off = u64::from_ne_bytes(md_out[8..16].try_into().unwrap());
        let _ = broker.dumb_mmap(fh, mmap_off).unwrap();

        let mut af = vec![0u8; FB_CMD2_SIZE];
        af[4..8].copy_from_slice(&w.to_ne_bytes());
        af[8..12].copy_from_slice(&h.to_ne_bytes());
        af[12..16].copy_from_slice(&DRM_FORMAT_XRGB8888.to_ne_bytes());
        af[20..24].copy_from_slice(&handle.to_ne_bytes());
        af[36..40].copy_from_slice(&pitch.to_ne_bytes());
        let reply = broker
            .ioctl(
                fh,
                1000,
                500,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                0x1000,
                FB_CMD2_SIZE as u32,
                &af,
                &[],
                None,
            )
            .unwrap();
        let af_out = match reply {
            crate::drm::DrmIoctlReply::Done { out_data, .. } => out_data,
            other => panic!("unexpected addfb2 reply: {other:?}"),
        };
        let fb_id = u32::from_ne_bytes(af_out[0..4].try_into().unwrap());

        let mode = DrmModeInfo::new(w as u16, h as u16, refresh_hz, true);
        let mut cb = vec![0u8; CREATE_BLOB_SIZE + MODEINFO_SIZE];
        cb[0..8].copy_from_slice(&0x2000u64.to_ne_bytes());
        cb[8..12].copy_from_slice(&(MODEINFO_SIZE as u32).to_ne_bytes());
        cb[CREATE_BLOB_SIZE..].copy_from_slice(&mode.to_bytes());
        let reply = broker
            .ioctl(
                fh,
                1000,
                500,
                drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
                0x1000,
                CREATE_BLOB_SIZE as u32,
                &cb,
                &[],
                None,
            )
            .unwrap();
        let cb_out = match reply {
            crate::drm::DrmIoctlReply::Done { out_data, .. } => out_data,
            other => panic!("unexpected createpropblob reply: {other:?}"),
        };
        let mode_blob = u32::from_ne_bytes(cb_out[12..16].try_into().unwrap());

        let conn = connector_id_for(output_idx);
        let crtc = crtc_id_for(output_idx);
        let plane = primary_plane_id_for(output_idx);
        let objs: [u32; 3] = [conn, crtc, plane];
        let counts: [u32; 3] = [1, 2, 10];
        let props: [u32; 13] = [
            PROP_CRTC_ID,
            PROP_ACTIVE,
            PROP_MODE_ID,
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_SRC_X,
            PROP_SRC_Y,
            PROP_SRC_W,
            PROP_SRC_H,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
        ];
        let vals: [u64; 13] = [
            u64::from(crtc),
            1,
            u64::from(mode_blob),
            u64::from(fb_id),
            u64::from(crtc),
            0,
            0,
            u64::from(w) << 16,
            u64::from(h) << 16,
            0,
            0,
            u64::from(w),
            u64::from(h),
        ];
        let mut atom = vec![0u8; ATOMIC_SIZE];
        let flags = DRM_MODE_ATOMIC_ALLOW_MODESET | dwsl_drm::kms::DRM_MODE_PAGE_FLIP_EVENT;
        atom[0..4].copy_from_slice(&flags.to_ne_bytes());
        atom[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        atom[8..16].copy_from_slice(&0x2000u64.to_ne_bytes());
        atom[16..24].copy_from_slice(&0x3000u64.to_ne_bytes());
        atom[24..32].copy_from_slice(&0x4000u64.to_ne_bytes());
        atom[32..40].copy_from_slice(&0x5000u64.to_ne_bytes());
        for o in objs {
            atom.extend_from_slice(&o.to_ne_bytes());
        }
        for c in counts {
            atom.extend_from_slice(&c.to_ne_bytes());
        }
        for p in props {
            atom.extend_from_slice(&p.to_ne_bytes());
        }
        for v in vals {
            atom.extend_from_slice(&v.to_ne_bytes());
        }
        let reply = broker
            .ioctl(
                fh,
                1000,
                500,
                drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
                0x1000,
                ATOMIC_SIZE as u32,
                &atom,
                &[],
                None,
            )
            .unwrap();
        match reply {
            crate::drm::DrmIoctlReply::Done { result: 0, .. } => {}
            other => panic!("unexpected atomic commit reply: {other:?}"),
        }
    }

    #[test]
    fn full_shell_multi_monitor_excludes_stage_routes_crtcs_hotplugs_and_forwards_modesets() {
        use crate::hw_display::{
            DisplayConfigScope, K_CG_CONFIGURE_FOR_SESSION, K_CG_CONFIGURE_PERMANENTLY,
            MockHostDisplayBackend,
        };

        let mock = Arc::new(MockHostDisplayBackend::new(vec![
            make_mock_stage(99),
            make_mock_builtin(1),
            make_mock_external(2, 1280),
        ]));

        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_rx = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_sock);

        let presenter = KmsPresenter::spawn_on_stream_with_display_backend(
            client_sock,
            KmsPresenterConfig {
                full_shell_mode: true,
                sole_wm_mode: true,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
            Some(mock.clone()),
        )
        .unwrap();

        // 1) Startup synced only physical displays (2 outputs; "Waycompose Stage" excluded!).
        let snaps = drm.lock().unwrap().shared().outputs_snapshot();
        assert_eq!(snaps.len(), 2);
        assert_eq!(snaps[0].display_id, 1);
        assert_eq!(snaps[0].modes.len(), 2);
        assert_eq!(snaps[1].display_id, 2);
        assert_eq!(snaps[1].modes.len(), 2);

        // Complete Wayland handshake; expect primary surface + secondary fullscreen surface!
        let setup = server.advertise_globals_and_handshake_opts(6, false, None, None, None);

        // Secondary surface creation messages arrive during bind_globals_and_create_window
        // (captured in `setup` before primary ack_configure(42)).
        let comp_id = server.compositor_id;
        let wm_id = server.wm_base_id;
        let primary_surf = server.surface_id.unwrap();
        let cursor_surf = server.cursor_surface_id.unwrap();
        let primary_xdg = server.xdg_surface_id.unwrap();
        let mut sec_surface_id = None;
        let mut sec_xdg_id = None;
        let mut sec_toplevel_id = None;
        let mut saw_fullscreen = false;
        let mut observe = |obj: u32, op: u16, body: &[u8]| -> bool {
            if Some(obj) == comp_id && op == REQ_COMPOSITOR_CREATE_SURFACE {
                let id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                if id != primary_surf && id != cursor_surf {
                    sec_surface_id = Some(id);
                }
            } else if Some(obj) == wm_id && op == REQ_WM_BASE_GET_XDG_SURFACE {
                let id = u32::from_ne_bytes(body[0..4].try_into().unwrap());
                if id != primary_xdg {
                    sec_xdg_id = Some(id);
                }
            } else if sec_xdg_id == Some(obj) && op == REQ_XDG_SURFACE_GET_TOPLEVEL {
                sec_toplevel_id = Some(u32::from_ne_bytes(body[0..4].try_into().unwrap()));
            } else if sec_toplevel_id == Some(obj) && op == REQ_TOPLEVEL_SET_FULLSCREEN {
                saw_fullscreen = true;
            } else if sec_surface_id == Some(obj) && op == REQ_SURFACE_COMMIT {
                return true;
            }
            false
        };
        let mut saw_sec_commit = false;
        for (obj, op, body, _) in &setup {
            if observe(*obj, *op, body) {
                saw_sec_commit = true;
            }
        }
        if !saw_sec_commit {
            let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
                observe(obj, op, body)
            });
        }
        let sec_surf = sec_surface_id.expect("secondary wl_surface created");
        let sec_xdg = sec_xdg_id.expect("secondary xdg_surface created");
        let sec_top = sec_toplevel_id.expect("secondary xdg_toplevel created");
        assert!(saw_fullscreen, "secondary surface must request borderless fullscreen");

        // Configure secondary surface so it can accept frames.
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&wl_msg(sec_top, EVT_TOPLEVEL_CONFIGURE, &[1920, 1080, 0]));
        cfg.extend_from_slice(&wl_msg(sec_xdg, EVT_XDG_SURFACE_CONFIGURE, &[77]));
        server.send(&cfg);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == sec_xdg && op == REQ_XDG_SURFACE_ACK_CONFIGURE
        });

        // Open DRM primary and enable ATOMIC.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 1000, 500).unwrap();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap_buf = vec![0u8; 16];
            cap_buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            cap_buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let _ = drm
                .lock()
                .unwrap()
                .ioctl(
                    fh,
                    1000,
                    500,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    0x1000,
                    0,
                    &cap_buf,
                    &[],
                    None,
                )
                .unwrap();
        }

        // 2) Initial atomic modesets matching current host modes (2560x1600@60 & 3840x2160@60)
        // must route frames to primary & secondary surfaces WITHOUT triggering redundant host reconfig!
        commit_dumb_frame_on_output(&drm, fh, 0, 2560, 1600, 60);
        let primary_surf = server.surface_id.unwrap();
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == primary_surf && op == REQ_SURFACE_COMMIT
        });

        commit_dumb_frame_on_output(&drm, fh, 1, 3840, 2160, 60);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == sec_surf && op == REQ_SURFACE_COMMIT
        });
        assert!(
            mock.applied_layouts().is_empty(),
            "matching boot modes must not redundantly reconfigure macOS displays"
        );

        // 3) Linux user changes DP-1 resolution/refresh to 2560x1440@120 -> forwarded to macOS
        // with kCGConfigurePermanently (2) because sole_wm_mode == true!
        commit_dumb_frame_on_output(&drm, fh, 1, 2560, 1440, 120);
        let wm_base_id = server.wm_base_id.unwrap();
        server.send(&wl_msg(wm_base_id, EVT_WM_BASE_PING, &[1234]));
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm_base_id
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 1234
        });

        let applied = mock.applied_layouts();
        assert_eq!(applied.len(), 1);
        assert!(applied[0].sole_wm_mode);
        assert_eq!(applied[0].scope, DisplayConfigScope::Permanently);
        assert_eq!(applied[0].cg_configure_option, K_CG_CONFIGURE_PERMANENTLY);
        assert_eq!(applied[0].changes[0].display_id, 2);
        assert_eq!(applied[0].changes[0].width, Some(2560));
        assert_eq!(applied[0].changes[0].height, Some(1440));
        assert_eq!(applied[0].changes[0].refresh_hz, Some(120));

        // 4) Hotplug unplug DP-1 -> WakePipe fires, HOTPLUG=1 uevent sent, secondary surface destroyed!
        assert!(mock.hotplug_disconnect(2));
        let teardown = server.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == sec_surf && op == REQ_SURFACE_DESTROY
        });
        assert!(
            teardown
                .iter()
                .any(|(obj, op, _, _)| *obj == sec_top && *op == REQ_TOPLEVEL_DESTROY),
            "unplug must destroy secondary xdg_toplevel"
        );
        assert!(
            teardown
                .iter()
                .any(|(obj, op, _, _)| *obj == sec_xdg && *op == REQ_XDG_SURFACE_DESTROY),
            "unplug must destroy secondary xdg_surface"
        );

        let mut ubuf = [0u8; 4096];
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_rx.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let (n, _) = wc_unix_ipc::recv_with_fds(udev_rx.as_fd(), &mut ubuf, 0).unwrap();
        assert!(n > UDEV_MONITOR_HEADER_SIZE);
        assert!(String::from_utf8_lossy(&ubuf[UDEV_MONITOR_HEADER_SIZE..n]).contains("HOTPLUG=1"));

        let snaps_after = drm.lock().unwrap().shared().outputs_snapshot();
        assert!(snaps_after[0].connected);
        assert!(!snaps_after[1].connected);

        presenter.stop();

        // 5) Verify sole_wm_mode == false uses kCGConfigureForSession (1).
        let mock_sess = Arc::new(MockHostDisplayBackend::new(vec![make_mock_builtin(10)]));
        let drm2 = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev2 = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent2 = Arc::new(Mutex::new(UeventBroker::new()));
        let (c2, s2) = UnixStream::pair().unwrap();
        let mut srv2 = MockWlServer::new(s2);
        let p2 = KmsPresenter::spawn_on_stream_with_display_backend(
            c2,
            KmsPresenterConfig {
                full_shell_mode: true,
                sole_wm_mode: false,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm2),
            evdev2,
            uevent2,
            Some(mock_sess.clone()),
        )
        .unwrap();
        let _ = srv2.advertise_globals_and_handshake_opts(6, false, None, None, None);
        let (fh2, _, _) = drm2.lock().unwrap().open(DrmNodeKind::Primary, 1000, 501).unwrap();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap_buf = vec![0u8; 16];
            cap_buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            cap_buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let _ = drm2
                .lock()
                .unwrap()
                .ioctl(
                    fh2,
                    1000,
                    501,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    0x1000,
                    0,
                    &cap_buf,
                    &[],
                    None,
                )
                .unwrap();
        }
        commit_dumb_frame_on_output(&drm2, fh2, 0, 1920, 1200, 60);
        let wm2 = srv2.wm_base_id.unwrap();
        srv2.send(&wl_msg(wm2, EVT_WM_BASE_PING, &[5555]));
        let _ = srv2.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm2
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 5555
        });

        let applied2 = mock_sess.applied_layouts();
        assert_eq!(applied2.len(), 1);
        assert!(!applied2[0].sole_wm_mode);
        assert_eq!(applied2[0].scope, DisplayConfigScope::ForSession);
        assert_eq!(applied2[0].cg_configure_option, K_CG_CONFIGURE_FOR_SESSION);
        p2.stop();
    }

    #[test]
    fn presenter_paced_flips_complete_on_frame_callback_and_adaptive_hotplug_pulses() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_rx = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut srv = MockWlServer::new(server_stream);
        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                resize_debounce: Duration::from_millis(10),
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = srv.advertise_globals_and_handshake_opts(
            6,
            false,
            Some(SEAT_CAP_POINTER),
            None,
            None,
        );
        let surface_id = srv.surface_id.unwrap();
        let toplevel_id = srv.toplevel_id.unwrap();
        let xdg_surface_id = srv.xdg_surface_id.unwrap();
        let pointer_id = srv.pointer_id.unwrap();

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 1000, 501).unwrap();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap_buf = vec![0u8; 16];
            cap_buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            cap_buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let _ = drm
                .lock()
                .unwrap()
                .ioctl(
                    fh,
                    1000,
                    501,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    0x1000,
                    0,
                    &cap_buf,
                    &[],
                    None,
                )
                .unwrap();
        }

        // 1) Atomic modeset with PAGE_FLIP_EVENT: flip completion must wait for
        //    wl_callback.done on the primary wl_surface.frame callback.
        commit_dumb_frame_on_output(&drm, fh, 0, 1280, 800, 60);
        let msgs = srv.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });
        let frame_cb_id = msgs
            .iter()
            .find_map(|(obj, op, body, _)| {
                (*obj == surface_id && *op == REQ_SURFACE_FRAME && body.len() >= 4)
                    .then(|| u32::from_ne_bytes(body[0..4].try_into().unwrap()))
            })
            .expect("expected wl_surface.frame callback");

        // Before wl_callback.done (within <50ms timeout), flip is still held.
        let shared = drm.lock().unwrap().shared();
        assert_eq!(
            shared.pending_page_flip_count(),
            1,
            "expected deferred flip to be pending before wl_callback.done"
        );
        assert_eq!(shared.read_events(fh, 64), Err(libc::EAGAIN));
        srv.send(&wl_msg(frame_cb_id, EVT_CALLBACK_DONE, &[16]));
        srv.send(&wl_msg(WL_DISPLAY, EVT_DISPLAY_DELETE_ID, &[frame_cb_id]));

        let deadline = Instant::now() + Duration::from_secs(1);
        let ev_bytes = loop {
            match shared.read_events(fh, 64) {
                Ok(b) => break b,
                Err(libc::EAGAIN) if Instant::now() < deadline => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("unexpected read_events error: {e}"),
            }
        };
        assert_eq!(ev_bytes.len(), dwsl_drm::kms::DRM_EVENT_VBLANK_SIZE);

        // 2) Host window resizes to 1600x1000 while guest keeps rendering 1280x800:
        //    - pointer at (640, 400) on the 1280x800 displayed surface maps to
        //      exact center (~32768, ~32768) instead of being skewed by 1600x1000.
        //    - after the in-place hotplug isn't applied by the guest, the presenter
        //      emits a disconnect + reconnect hotplug pulse (3 HOTPLUG=1 uevents total).
        srv.send(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1600, 1000, 0]));
        srv.send(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[42]));

        let (ptr_open_id, _ptr_wake_rfd, _ptr_meta) =
            evdev.lock().unwrap().open(EvdevKind::Pointer).unwrap();
        let half_x = 640i32 * 256;
        let half_y = 400i32 * 256;
        srv.send(&wl_msg(
            pointer_id,
            EVT_POINTER_ENTER,
            &[10, surface_id, half_x as u32, half_y as u32],
        ));
        let wm = srv.wm_base_id.unwrap();
        srv.send(&wl_msg(wm, EVT_WM_BASE_PING, &[9001]));
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == wm
                && op == REQ_WM_BASE_PONG
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 9001
        });
        let raw_ev = evdev.lock().unwrap().read(ptr_open_id, 256).unwrap();
        let mut saw_center_x = false;
        let mut saw_center_y = false;
        for chunk in raw_ev.chunks_exact(24) {
            let ev = LinuxInputEvent::from_bytes(chunk).unwrap();
            if ev.type_ == EV_ABS && ev.code == ABS_X && (ev.value - 32768).abs() <= 1 {
                saw_center_x = true;
            }
            if ev.type_ == EV_ABS && ev.code == ABS_Y && (ev.value - 32768).abs() <= 1 {
                saw_center_y = true;
            }
        }
        assert!(
            saw_center_x && saw_center_y,
            "pointer must map against presented 1280x800 surface logical size"
        );

        let mut hotplug_events = 0usize;
        let mut saw_disconnected = false;
        let pulse_deadline = Instant::now() + Duration::from_secs(2);
        let mut ubuf = [0u8; 4096];
        while hotplug_events < 3 && Instant::now() < pulse_deadline {
            let mut pfd = [wc_unix_ipc::PollEntry::new(udev_rx.as_fd(), libc::POLLIN)];
            if wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap() > 0 {
                let (n, _) = wc_unix_ipc::recv_with_fds(udev_rx.as_fd(), &mut ubuf, 0).unwrap();
                if n > UDEV_MONITOR_HEADER_SIZE
                    && String::from_utf8_lossy(&ubuf[UDEV_MONITOR_HEADER_SIZE..n])
                        .contains("HOTPLUG=1")
                {
                    hotplug_events += 1;
                    let snaps = drm.lock().unwrap().shared().outputs_snapshot();
                    if !snaps[0].connected {
                        saw_disconnected = true;
                    }
                }
            }
        }
        assert_eq!(
            hotplug_events, 3,
            "expected in-place + disconnect + reconnect HOTPLUG=1 uevents"
        );
        assert!(
            saw_disconnected,
            "connector must briefly transition to DRM_MODE_DISCONNECTED during pulse"
        );
        let final_snaps = drm.lock().unwrap().shared().outputs_snapshot();
        assert!(final_snaps[0].connected);
        assert_eq!(final_snaps[0].modes[0].hdisplay, 1600);
        assert_eq!(final_snaps[0].modes[0].vdisplay, 1000);

        presenter.stop();
    }

    #[test]
    fn windowed_configure_clamps_oversized_dimensions_to_wl_output_bounds() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                resize_debounce: Duration::ZERO,
                full_shell_mode: false,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = server.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            Some(4),
            None,
        );
        let output_id = server.output_id.expect("wl_output should be bound");
        let toplevel_id = server.toplevel_id.unwrap();
        let xdg_surface_id = server.xdg_surface_id.unwrap();

        // Host monitor is 1637x962 logical (3274x1924 physical at 2x Retina).
        // Simulate a macOS lock/wake/tiling quirk sending an oversized 2561x962
        // logical configure (which would stretch KWin DRM to 5122x1924 unclamped!).
        let mut burst = Vec::new();
        burst.extend_from_slice(&wl_msg(
            output_id,
            EVT_OUTPUT_MODE,
            &[WL_OUTPUT_MODE_CURRENT, 3274, 1924, 60_000],
        ));
        burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_SCALE, &[2]));
        burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_DONE, &[]));
        burst.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[2561, 962, 0]));
        burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[55]));
        server.send(&burst);

        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 55
        });

        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let mut ubuf = [0u8; 2048];
        // SAFETY: Valid writable buffer.
        let _ = unsafe { libc::recv(udev_fd.as_raw_fd(), ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 71).unwrap();
        let (mode, mm_w, mm_h) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!(
            (mode.hdisplay, mode.vdisplay),
            (3274, 1924),
            "windowed DRM mode must clamp oversized 2561x962 configure to wl_output logical bounds (1637x962 -> 3274x1924)"
        );
        assert_eq!((mm_w, mm_h), physical_mm_for_logical_size(1637, 962));

        // Normal smaller windowed resize within monitor bounds is still honored.
        let mut resize = Vec::new();
        resize.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1440, 900, 0]));
        resize.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[56]));
        server.send(&resize);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 56
        });
        let (mode2, _, _) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!((mode2.hdisplay, mode2.vdisplay), (2880, 1800));

        presenter.stop();
    }

    #[test]
    fn kms_presenter_initial_toplevel_configure_applies_immediately_without_debounce() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut server = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                // Large debounce so accidental debouncing of the initial
                // configure fails immediately.
                resize_debounce: Duration::from_millis(300),
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        // Perform registry handshake manually so the very first
        // xdg_toplevel.configure carries a non-default startup size (1600x900).
        let (obj1, op1, body1, _) = server.recv_msg(Duration::from_secs(2));
        assert_eq!((obj1, op1), (WL_DISPLAY, REQ_DISPLAY_GET_REGISTRY));
        let registry_id = u32::from_ne_bytes(body1[0..4].try_into().unwrap());
        let (obj2, op2, body2, _) = server.recv_msg(Duration::from_secs(2));
        assert_eq!((obj2, op2), (WL_DISPLAY, REQ_DISPLAY_SYNC));
        let sync_id = u32::from_ne_bytes(body2[0..4].try_into().unwrap());

        let mut globals_burst = Vec::new();
        for (name, iface, ver) in [
            (1u32, "wl_compositor", 4u32),
            (2, "wl_shm", 1),
            (3, "xdg_wm_base", 2),
        ] {
            let mut body = Vec::new();
            body.extend_from_slice(&name.to_ne_bytes());
            wl_push_string(&mut body, iface);
            body.extend_from_slice(&ver.to_ne_bytes());
            globals_burst.extend_from_slice(&wl_finish(registry_id, EVT_REGISTRY_GLOBAL, &body));
        }
        globals_burst.extend_from_slice(&wl_msg(sync_id, EVT_CALLBACK_DONE, &[0]));
        server.send(&globals_burst);

        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let rem = deadline.saturating_duration_since(Instant::now());
            let (obj, op, _, _) = server.recv_msg(rem);
            if Some(obj) == server.surface_id && op == REQ_SURFACE_COMMIT {
                break;
            }
        }

        let toplevel_id = server.toplevel_id.expect("xdg_toplevel created");
        let xdg_surface_id = server.xdg_surface_id.expect("xdg_surface created");

        let t0 = Instant::now();
        let mut init_cfg = Vec::new();
        init_cfg.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1600, 900, 0]));
        init_cfg.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[42]));
        server.send(&init_cfg);

        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 42
        });

        // Initial configure must apply immediately (0ms debounce, well under 300ms).
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        assert!(
            t0.elapsed() < Duration::from_millis(150),
            "initial EVT_TOPLEVEL_CONFIGURE should apply immediately without 300ms debounce"
        );
        let mut ubuf = [0u8; 2048];
        // SAFETY: Valid writable buffer.
        let _ = unsafe { libc::recv(udev_fd.as_raw_fd(), ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 72).unwrap();
        let (mode, _, _) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!((mode.hdisplay, mode.vdisplay), (1600, 900));

        // Subsequent interactive resize MUST still be debounced by 300ms.
        let mut drag = Vec::new();
        drag.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1700, 950, 0]));
        drag.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[43]));
        server.send(&drag);
        let _ = server.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 43
        });

        let mut pfd2 = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        assert_eq!(
            wc_unix_ipc::poll_fds(&mut pfd2, 80).unwrap(),
            0,
            "post-startup drag resize must still be debounced"
        );
        assert_eq!(
            wc_unix_ipc::poll_fds(&mut pfd2, 400).unwrap(),
            1,
            "post-startup drag resize must apply once debounce expires"
        );
        let (mode2, _, _) = query_connector_mode_and_mm(&drm, fh);
        assert_eq!((mode2.hdisplay, mode2.vdisplay), (1700, 950));

        presenter.stop();
    }

    #[test]
    fn retina_2x_physical_mm_meets_cosmic_200_percent_dpi_threshold() {
        for (lw, lh) in [
            (1280u32, 800u32),
            (1312, 820),
            (1344, 840),
            (1440, 870),
            (1440, 900),
            (1637, 962),
        ] {
            let (mm_w, mm_h) = physical_mm_for_logical_size(lw, lh);
            let phys_w = lw * 2;
            let phys_h = lh * 2;
            let dpi_x = f64::from(phys_w) / (f64::from(mm_w) / 25.4);
            let dpi_y = f64::from(phys_h) / (f64::from(mm_h) / 25.4);
            assert!(
                dpi_x >= 220.0 && dpi_y >= 220.0,
                "expected >= 220 DPI for {phys_w}x{phys_h} ({mm_w}x{mm_h} mm), got {dpi_x:.2}x{dpi_y:.2}"
            );
        }
        // COSMIC's `scale_from_dpi(height_px, dpi)` clamps max_scale to 1.5 when
        // height_px <= 1600 and unlocks 2.0 at height_px >= 1601. Verify our
        // 1312x820 Retina default (2624x1640) clears both height and DPI thresholds
        // while staying strictly inside a 1440x900 macOS titled window content area
        // (<= 838pt after menu bar + 28pt title bar) so wc-compositor never sends a
        // post-map clamp configure / DisconnectPulse during cosmic-comp startup.
        let (lw, lh) = (1312u32, 820u32);
        let (phys_w, phys_h) = (lw * 2, lh * 2);
        let (mm_w, mm_h) = physical_mm_for_logical_size(lw, lh);
        let diag_dpi = ((f64::from(phys_w).powi(2) + f64::from(phys_h).powi(2)).sqrt())
            / ((f64::from(mm_w).powi(2) + f64::from(mm_h).powi(2)).sqrt() / 25.4);
        assert!(phys_h >= 1601, "expected physical height >= 1601 for COSMIC 200%, got {phys_h}");
        assert!(diag_dpi >= 220.0, "expected >= 220 diag DPI, got {diag_dpi:.2}");
        assert!(
            lw <= 1440 && lh <= 838,
            "default 1312x820 must fit 1440x900 macOS titled content area (<= 838pt) without clamping"
        );
    }

    #[test]
    fn kms_presenter_retries_wayland_socket_bind_race() {
        let unique = format!(
            "wc-kms-retry-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("wayland-0");
        let bind_path = sock_path.clone();

        let binder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            let listener = std::os::unix::net::UnixListener::bind(&bind_path).unwrap();
            let (_conn, _) = listener.accept().unwrap();
        });

        let stream = connect_wayland_socket_with_retry(&sock_path, Duration::from_secs(2))
            .expect("retry helper must connect once compositor binds wayland-0");
        drop(stream);
        binder.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn kms_presenter_retries_stale_econnrefused_socket_and_succeeds_when_rebound() {
        let unique = format!(
            "wc-kms-stale-recover-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("wayland-0");

        // Create a real stale Unix socket inode on disk (bind then drop listener
        // without unlinking) so immediate connect() returns ECONNREFUSED.
        let stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(stale);
        assert_eq!(
            UnixStream::connect(&sock_path).unwrap_err().kind(),
            io::ErrorKind::ConnectionRefused
        );

        let rebind_path = sock_path.clone();
        let rebinder = thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            let _ = std::fs::remove_file(&rebind_path);
            let listener = std::os::unix::net::UnixListener::bind(&rebind_path).unwrap();
            let (_conn, _) = listener.accept().unwrap();
        });

        let stream = connect_wayland_socket_with_retry(&sock_path, Duration::from_secs(2))
            .expect("retry helper must succeed once stale ECONNREFUSED socket is replaced");
        drop(stream);
        rebinder.join().unwrap();
        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn kms_presenter_fails_fast_on_persistent_stale_econnrefused_socket() {
        let unique = format!(
            "wc-kms-stale-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("wayland-0");

        let stale = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        drop(stale);

        let started = Instant::now();
        let err = connect_wayland_socket_with_retry_until(
            &sock_path,
            Duration::from_millis(200),
            Duration::from_millis(25),
            || false,
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert_eq!(err.kind(), io::ErrorKind::ConnectionRefused);
        assert!(
            elapsed >= Duration::from_millis(150),
            "must retry across the configured budget before failing, elapsed={elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_secs(2),
            "must fail fast once budget expires, elapsed={elapsed:?}"
        );
        let msg = err.to_string();
        assert!(
            msg.contains("wayland-0") && msg.contains("attempts"),
            "error should report socket path and attempts, got: {msg}"
        );

        let _ = std::fs::remove_file(&sock_path);
        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn kms_presenter_fails_fast_on_missing_enoent_socket() {
        let unique = format!(
            "wc-kms-missing-fail-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let dir = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("wayland-0");

        let started = Instant::now();
        let err = connect_wayland_socket_with_retry_until(
            &sock_path,
            Duration::from_millis(150),
            Duration::from_millis(25),
            || false,
        )
        .unwrap_err();
        let elapsed = started.elapsed();

        assert_eq!(err.kind(), io::ErrorKind::NotFound);
        assert!(
            elapsed >= Duration::from_millis(120),
            "must retry ENOENT across the configured budget, elapsed={elapsed:?}"
        );

        let _ = std::fs::remove_dir(&dir);
    }

    #[test]
    fn in_place_kms_modeset_cancels_connector_disconnect_pulse() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut srv = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                resize_debounce: Duration::from_millis(10),
                full_shell_mode: false,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = srv.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            Some(4),
            None,
        );
        let output_id = srv.output_id.expect("wl_output should be bound");
        let surface_id = srv.surface_id.expect("wl_surface created");
        let toplevel_id = srv.toplevel_id.expect("xdg_toplevel created");
        let xdg_surface_id = srv.xdg_surface_id.expect("xdg_surface created");

        let mut init_burst = Vec::new();
        init_burst.extend_from_slice(&wl_msg(
            output_id,
            EVT_OUTPUT_MODE,
            &[WL_OUTPUT_MODE_CURRENT, 2880, 1800, 60_000],
        ));
        init_burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_SCALE, &[2]));
        init_burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_DONE, &[]));
        init_burst.extend_from_slice(&wl_msg(surface_id, EVT_SURFACE_PREFERRED_BUFFER_SCALE, &[2]));
        init_burst.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1280, 800, 0]));
        init_burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[1]));
        srv.send(&init_burst);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 1
        });

        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 101).unwrap();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap_buf = [0u8; 16];
            cap_buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            cap_buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let _ = drm
                .lock()
                .unwrap()
                .ioctl(
                    fh,
                    1000,
                    501,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    0x1000,
                    0,
                    &cap_buf,
                    &[],
                    None,
                )
                .unwrap();
        }
        commit_dumb_frame_on_output(&drm, fh, 0, 2560, 1600, 60);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });

        // Drain initial uevents.
        let mut ubuf = [0u8; 4096];
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        while wc_unix_ipc::poll_fds(&mut pfd, 30).unwrap_or(0) > 0 {
            let _ = wc_unix_ipc::recv_with_fds(udev_fd.as_fd(), &mut ubuf, 0);
        }

        // Send resize configure 1440x838 -> 2880x1676 (like KWin on 1440x900).
        let mut cfg = Vec::new();
        cfg.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1440, 838, 0]));
        cfg.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[2]));
        srv.send(&cfg);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 2
        });

        // Receive the single in-place HOTPLUG=1 uevent.
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 500).unwrap(), 1);
        let (n, _) = wc_unix_ipc::recv_with_fds(udev_fd.as_fd(), &mut ubuf, 0).unwrap();
        assert!(n > UDEV_MONITOR_HEADER_SIZE);

        // Guest compositor applies 2880x1676 in-place after 350ms (> old 250ms
        // timeout, < new 800ms timeout).
        std::thread::sleep(Duration::from_millis(350));
        commit_dumb_frame_on_output(&drm, fh, 0, 2880, 1676, 60);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });

        // Wait past the 800ms fallback deadline: ZERO disconnect/reconnect pulses.
        assert_eq!(
            wc_unix_ipc::poll_fds(&mut pfd, 700).unwrap(),
            0,
            "in-place KMS modeset at 350ms must cancel connector disconnect pulse"
        );
        presenter.stop();
    }

    #[test]
    fn repeated_clamped_windowed_configure_does_not_repeat_disconnect_pulse() {
        let drm = Arc::new(Mutex::new(DrmBroker::new()));
        let evdev = Arc::new(Mutex::new(EvdevBroker::new()));
        let uevent = Arc::new(Mutex::new(UeventBroker::new()));
        let udev_fd = uevent.lock().unwrap().subscribe(UEVENT_GROUP_UDEV).unwrap();

        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut srv = MockWlServer::new(server_stream);

        let presenter = KmsPresenter::spawn_on_stream(
            client_stream,
            KmsPresenterConfig {
                initial_width: 1280,
                initial_height: 800,
                resize_debounce: Duration::from_millis(10),
                full_shell_mode: false,
                ..KmsPresenterConfig::default()
            },
            Arc::clone(&drm),
            Arc::clone(&evdev),
            Arc::clone(&uevent),
        )
        .unwrap();

        let _ = srv.advertise_globals_and_handshake_opts(
            6,
            true,
            Some(SEAT_CAP_POINTER | SEAT_CAP_KEYBOARD),
            Some(4),
            None,
        );
        let output_id = srv.output_id.expect("wl_output should be bound");
        let surface_id = srv.surface_id.expect("wl_surface created");
        let toplevel_id = srv.toplevel_id.expect("xdg_toplevel created");
        let xdg_surface_id = srv.xdg_surface_id.expect("xdg_surface created");

        // Advertise 1440x870 logical output at scale 2 (2880x1740 physical) + initial configure.
        let mut init_burst = Vec::new();
        init_burst.extend_from_slice(&wl_msg(
            output_id,
            EVT_OUTPUT_MODE,
            &[WL_OUTPUT_MODE_CURRENT, 2880, 1740, 60_000],
        ));
        init_burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_SCALE, &[2]));
        init_burst.extend_from_slice(&wl_msg(output_id, EVT_OUTPUT_DONE, &[]));
        init_burst.extend_from_slice(&wl_msg(surface_id, EVT_SURFACE_PREFERRED_BUFFER_SCALE, &[2]));
        init_burst.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[1280, 800, 0]));
        init_burst.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[1]));
        srv.send(&init_burst);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 1
        });

        // Commit first frame at 2560x1600 so logged_first_frame is true.
        let (fh, _, _) = drm.lock().unwrap().open(DrmNodeKind::Primary, 0, 99).unwrap();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap_buf = [0u8; 16];
            cap_buf[0..8].copy_from_slice(&cap.to_ne_bytes());
            cap_buf[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let _ = drm
                .lock()
                .unwrap()
                .ioctl(
                    fh,
                    1000,
                    501,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    0x1000,
                    0,
                    &cap_buf,
                    &[],
                    None,
                )
                .unwrap();
        }
        commit_dumb_frame_on_output(&drm, fh, 0, 2560, 1600, 60);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, _, _| {
            obj == surface_id && op == REQ_SURFACE_COMMIT
        });

        // Drain any initial hotplug uevents.
        let mut ubuf = [0u8; 4096];
        let mut pfd = [wc_unix_ipc::PollEntry::new(udev_fd.as_fd(), libc::POLLIN)];
        while wc_unix_ipc::poll_fds(&mut pfd, 30).unwrap_or(0) > 0 {
            let _ = wc_unix_ipc::recv_with_fds(udev_fd.as_fd(), &mut ubuf, 0);
        }

        // First oversized configure 819x885 -> clamped to 819x870 (1638x1740):
        // emits in-place + disconnect + reconnect (3 HOTPLUG=1 uevents).
        let mut c1 = Vec::new();
        c1.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[819, 885, 0]));
        c1.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[2]));
        srv.send(&c1);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 2
        });
        let mut events = 0usize;
        let pulse_deadline = Instant::now() + Duration::from_secs(2);
        while events < 3 && Instant::now() < pulse_deadline {
            if wc_unix_ipc::poll_fds(&mut pfd, 50).unwrap() > 0 {
                let (n, _) = wc_unix_ipc::recv_with_fds(udev_fd.as_fd(), &mut ubuf, 0).unwrap();
                if n > UDEV_MONITOR_HEADER_SIZE {
                    events += 1;
                }
            }
        }
        assert_eq!(events, 3, "expected initial in-place + disconnect + reconnect pulse");

        // Repeat identical oversized configure 819x885 -> clamped size 819x870
        // matches current mode, so ZERO additional hotplugs or disconnect pulses fire.
        let mut c2 = Vec::new();
        c2.extend_from_slice(&wl_msg(toplevel_id, EVT_TOPLEVEL_CONFIGURE, &[819, 885, 0]));
        c2.extend_from_slice(&wl_msg(xdg_surface_id, EVT_XDG_SURFACE_CONFIGURE, &[3]));
        srv.send(&c2);
        let _ = srv.recv_until(Duration::from_secs(2), |obj, op, body, _| {
            obj == xdg_surface_id
                && op == REQ_XDG_SURFACE_ACK_CONFIGURE
                && u32::from_ne_bytes(body[0..4].try_into().unwrap()) == 3
        });
        assert_eq!(
            wc_unix_ipc::poll_fds(&mut pfd, 400).unwrap(),
            0,
            "repeated clamped configure matching current mode must emit zero hotplugs/disconnect pulses"
        );

        presenter.stop();
    }

    #[test]
    fn wayland_conn_send_aborts_promptly_on_stop_when_peer_stalled() {
        let (client_stream, _stalled_peer) = UnixStream::pair().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let mut conn = WaylandConn::new(client_stream, Arc::clone(&stop)).unwrap();
        let payload = vec![0x42u8; 64 * 1024];

        let stop_bg = Arc::clone(&stop);
        let stopper = thread::spawn(move || {
            thread::sleep(Duration::from_millis(80));
            stop_bg.store(true, Ordering::Release);
        });

        let started = Instant::now();
        let mut err = None;
        for _ in 0..256 {
            if let Err(e) = conn.send(&payload, &[]) {
                err = Some(e);
                break;
            }
        }
        stopper.join().unwrap();
        let err = err.expect("send to stalled unread peer must fail once stop is signaled");
        assert_eq!(err.kind(), io::ErrorKind::Interrupted);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "WaylandConn::send hung for {:?} after stop flag was set",
            started.elapsed()
        );
    }

    #[test]
    fn malformed_wayland_message_size_under_8_returns_invalid_data() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();
        let mut conn = WaylandConn::new(client_stream, Arc::new(AtomicBool::new(false))).unwrap();
        let mut corrupt = [0u8; 8];
        corrupt[0..4].copy_from_slice(&1u32.to_ne_bytes()); // obj 1
        corrupt[4..8].copy_from_slice(&((4u32 << 16) | 1u32).to_ne_bytes()); // size = 4 (< 8)
        let mut srv = server_stream;
        std::io::Write::write_all(&mut srv, &corrupt).unwrap();
        assert!(conn.read_available().unwrap());
        let err = conn.next_message().unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidData);
    }
}
