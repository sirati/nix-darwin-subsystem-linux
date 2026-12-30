//! Wayland `xdg_toplevel` proxy client for KWin 6 (SSD) and GNOME 50 / Mutter (CSD).
//!
//! Each native macOS window is registered as a single `wl_surface` +
//! `xdg_surface` + `xdg_toplevel` inside the Linux compositor:
//! - On KWin 6 (when `zxdg_decoration_manager_v1` is advertised): binds the
//!   decoration manager, requests `server_side` (native Breeze frames), and
//!   commits a 1x1 `#010201` sentinel buffer (`wp_single_pixel_buffer_manager_v1`
//!   or 1x1 `ARGB8888` `wl_shm` fallback) scaled via `wp_viewport` for
//!   `wc-compositor`'s scoped Metal hole punch-out.
//! - On GNOME 50.4 / Mutter (when `zxdg_decoration_manager_v1` is absent or
//!   configures `client_side`): renders a lightweight 38px Adwaita-styled CSD
//!   headerbar (title, minimize/maximize/close buttons, rounded top corners,
//!   interactive `xdg_toplevel.move` / `resize` edges) above a `#010201`
//!   sentinel content area, repainted strictly on title/focus/hover/resize
//!   changes (0% idle CPU).
//! - Mode C attaches native PRIME buffers and pins the corresponding Core Video
//!   frames until the compositor signals wl_buffer.release.
//! - Clipboard bridge hook: binds `ext_data_control_manager_v1` (or fallback
//!   `zwlr_data_control_manager_v1`) and synchronizes `NSPasteboard` on
//!   focus/paste transitions with 0 Hz polling.

use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use crate::csd::{
    CSD_CORNER_RADIUS, CSD_HEADER_HEIGHT, CsdButton, CsdHitZone, CsdPaintState, DecorationMode,
    HostClipboardBackend, SENTINEL_HOLE_ARGB, SENTINEL_SINGLE_PIXEL_RGBA, hit_test_csd,
    render_adwaita_csd_argb8888,
};
use crate::geometry::{RenderMode, normalize_proxy_app_id};
use crate::screencapture::{CaptureBuffer, CapturedFrame};
use crate::wayland_wire::{
    WL_DISPLAY_ID, WaylandConnection, WireReader, WireWriter, create_shm_fd_with_bytes, opcodes,
};

/// Wire opcodes and state enums for `ext_foreign_toplevel_list_v1`,
/// `zcosmic_toplevel_info_v1` (v2+), `zcosmic_toplevel_manager_v1`, and `wl_output`.
pub mod cosmic_opcodes {
    // ext_foreign_toplevel_list_v1
    pub const EXT_FOREIGN_TOPLEVEL_LIST_STOP: u16 = 0;
    pub const EXT_FOREIGN_TOPLEVEL_LIST_DESTROY: u16 = 1;
    pub const EXT_FOREIGN_TOPLEVEL_LIST_EVT_TOPLEVEL: u16 = 0;
    pub const EXT_FOREIGN_TOPLEVEL_LIST_EVT_FINISHED: u16 = 1;

    // ext_foreign_toplevel_handle_v1
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_DESTROY: u16 = 0;
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_CLOSED: u16 = 0;
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_DONE: u16 = 1;
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_TITLE: u16 = 2;
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_APP_ID: u16 = 3;
    pub const EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_IDENTIFIER: u16 = 4;

    // zcosmic_toplevel_info_v1 (v2+: get_cosmic_toplevel + done)
    pub const ZCOSMIC_TOPLEVEL_INFO_STOP: u16 = 0;
    pub const ZCOSMIC_TOPLEVEL_INFO_GET_COSMIC_TOPLEVEL: u16 = 1;
    pub const ZCOSMIC_TOPLEVEL_INFO_EVT_TOPLEVEL: u16 = 0;
    pub const ZCOSMIC_TOPLEVEL_INFO_EVT_FINISHED: u16 = 1;
    pub const ZCOSMIC_TOPLEVEL_INFO_EVT_DONE: u16 = 2;

    // zcosmic_toplevel_handle_v1
    pub const ZCOSMIC_TOPLEVEL_HANDLE_DESTROY: u16 = 0;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_CLOSED: u16 = 0;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_DONE: u16 = 1;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_TITLE: u16 = 2;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_APP_ID: u16 = 3;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_OUTPUT_ENTER: u16 = 4;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_OUTPUT_LEAVE: u16 = 5;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_WORKSPACE_ENTER: u16 = 6;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_WORKSPACE_LEAVE: u16 = 7;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE: u16 = 8;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_GEOMETRY: u16 = 9;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_EXT_WORKSPACE_ENTER: u16 = 10;
    pub const ZCOSMIC_TOPLEVEL_HANDLE_EVT_EXT_WORKSPACE_LEAVE: u16 = 11;

    // zcosmic_toplevel_handle_v1::state enum values
    pub const ZCOSMIC_TOPLEVEL_STATE_MAXIMIZED: u32 = 0;
    pub const ZCOSMIC_TOPLEVEL_STATE_MINIMIZED: u32 = 1;
    pub const ZCOSMIC_TOPLEVEL_STATE_ACTIVATED: u32 = 2;
    pub const ZCOSMIC_TOPLEVEL_STATE_FULLSCREEN: u32 = 3;
    pub const ZCOSMIC_TOPLEVEL_STATE_STICKY: u32 = 4;

    // zcosmic_toplevel_manager_v1
    pub const ZCOSMIC_TOPLEVEL_MANAGER_DESTROY: u16 = 0;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_CLOSE: u16 = 1;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_ACTIVATE: u16 = 2;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_SET_MAXIMIZED: u16 = 3;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_UNSET_MAXIMIZED: u16 = 4;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_SET_MINIMIZED: u16 = 5;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_UNSET_MINIMIZED: u16 = 6;
    pub const ZCOSMIC_TOPLEVEL_MANAGER_EVT_CAPABILITIES: u16 = 0;

    // wl_output
    pub const WL_OUTPUT_RELEASE: u16 = 0;
    pub const WL_OUTPUT_EVT_GEOMETRY: u16 = 0;
    pub const WL_OUTPUT_EVT_MODE: u16 = 1;
    pub const WL_OUTPUT_EVT_DONE: u16 = 2;
    pub const WL_OUTPUT_EVT_SCALE: u16 = 3;
    pub const WL_OUTPUT_MODE_CURRENT: u32 = 1;

    // zxdg_output_manager_v1 / zxdg_output_v1
    pub const ZXDG_OUTPUT_MANAGER_DESTROY: u16 = 0;
    pub const ZXDG_OUTPUT_MANAGER_GET_XDG_OUTPUT: u16 = 1;
    pub const ZXDG_OUTPUT_DESTROY: u16 = 0;
    pub const ZXDG_OUTPUT_EVT_LOGICAL_POSITION: u16 = 0;
    pub const ZXDG_OUTPUT_EVT_LOGICAL_SIZE: u16 = 1;
    pub const ZXDG_OUTPUT_EVT_DONE: u16 = 2;
}

/// Decoded state flags from `zcosmic_toplevel_handle_v1.state(array<u32>)`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CosmicToplevelStates {
    pub maximized: bool,
    pub minimized: bool,
    pub activated: bool,
    pub fullscreen: bool,
    pub sticky: bool,
}

/// Decode a `zcosmic_toplevel_handle_v1.state` `wl_array` payload into flags.
pub fn decode_cosmic_toplevel_states(raw_array: &[u8]) -> CosmicToplevelStates {
    let mut st = CosmicToplevelStates::default();
    for &chunk in raw_array.as_chunks::<4>().0 {
        match u32::from_le_bytes(chunk) {
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_MAXIMIZED => st.maximized = true,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_MINIMIZED => st.minimized = true,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_ACTIVATED => st.activated = true,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_FULLSCREEN => st.fullscreen = true,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_STICKY => st.sticky = true,
            _ => {}
        }
    }
    st
}

/// Decode a `zcosmic_toplevel_handle_v1.geometry(output, x, y, width, height)` event payload.
pub fn decode_cosmic_toplevel_geometry(payload: &[u8]) -> io::Result<(u32, i32, i32, i32, i32)> {
    let mut r = WireReader::new(payload);
    let output_id = r.get_u32()?;
    let x = r.get_i32()?;
    let y = r.get_i32()?;
    let width = r.get_i32()?;
    let height = r.get_i32()?;
    Ok((output_id, x, y, width, height))
}

/// Events emitted by the Linux Wayland compositor for proxied macOS windows
/// and the shared macOS Apps Manager window.
#[derive(Debug, Clone, PartialEq)]
pub enum ProxyEvent {
    Configured {
        cg_window_id: u32,
        width: i32,
        height: i32,
        activated: bool,
        resizing: bool,
        maximized: bool,
        fullscreen: bool,
    },
    CloseRequested {
        cg_window_id: u32,
    },
    ManagerConfigured {
        width: i32,
        height: i32,
    },
    ManagerCloseRequested,
    ManagerPointerMove {
        x: f64,
        y: f64,
    },
    ManagerPointerLeave,
    ManagerPointerClick {
        x: f64,
        y: f64,
        serial: u32,
    },
    ManagerScroll {
        delta: f64,
    },
    /// Native `cosmic-comp` foreign toplevel geometry & state update from
    /// `ext_foreign_toplevel_list_v1` + `zcosmic_toplevel_info_v1`.
    ForeignToplevelState {
        app_id: String,
        title: String,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        has_geometry: bool,
        activated: bool,
        minimized: bool,
        maximized: bool,
        fullscreen: bool,
    },
    /// Active window focus transition reported by `zcosmic_toplevel_info_v1`
    /// (for both Linux apps and macOS proxy windows).
    ForeignActiveWindowChanged {
        app_id: String,
        title: String,
    },
    /// Foreign toplevel closed by the compositor.
    ForeignToplevelClosed {
        app_id: String,
    },
    /// User pressed a mouse button inside a forwarded native macOS window,
    /// signalling that the bridge should immediately ensure macOS focus sync
    /// so the window renders active and accepts keyboard/mouse input.
    NativePointerActivated {
        cg_window_id: u32,
    },
}

/// Capabilities bound from the compositor's Wayland registry.
#[derive(Debug, Clone, Copy, Default)]
pub struct BoundGlobals {
    pub compositor_id: u32,
    pub shm_id: u32,
    pub xdg_wm_base_id: u32,
    pub seat_id: Option<u32>,
    pub viewporter_id: Option<u32>,
    pub single_pixel_id: Option<u32>,
    pub dmabuf_id: Option<u32>,
    pub dmabuf_version: u32,
    pub xdg_decoration_manager_id: Option<u32>,
    pub data_control_manager_id: Option<u32>,
    pub uses_ext_data_control: bool,
    pub appmenu_manager_id: Option<u32>,
    pub foreign_toplevel_list_id: Option<u32>,
    pub cosmic_toplevel_info_id: Option<u32>,
    pub cosmic_toplevel_info_version: u32,
    pub cosmic_toplevel_manager_id: Option<u32>,
    pub xdg_output_manager_id: Option<u32>,
}

struct SentinelPixelBacking {
    buffer_id: u32,
    shm_pool_id: Option<u32>,
    _shm_fd: Option<OwnedFd>,
    uses_single_pixel_protocol: bool,
}

struct LiveCaptureBuffer {
    buffer_id: u32,
    shm_pool_id: Option<u32>,
    _backing_fd: Option<OwnedFd>,
}

struct CsdShmBuffer {
    buffer_id: u32,
    shm_pool_id: u32,
    _shm_fd: OwnedFd,
}

/// Logical Wayland size constraints for a proxied macOS window.
///
/// `min_size` and `max_size` specify content bounds in Wayland logical units
/// (`0` for an unbounded axis per xdg-shell); proxy CSD header height is added
/// automatically when proxy CSD is drawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProxySizeConstraints {
    pub resizable: bool,
    pub min_size: Option<(i32, i32)>,
    pub max_size: Option<(i32, i32)>,
}

impl Default for ProxySizeConstraints {
    fn default() -> Self {
        Self {
            resizable: true,
            min_size: None,
            max_size: None,
        }
    }
}

struct ProxySurface {
    wl_surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    viewport_id: Option<u32>,
    decoration_id: Option<u32>,
    decoration_mode: DecorationMode,
    appmenu_id: Option<u32>,
    host_pid: i32,
    title: String,
    width: i32,
    height: i32,
    resizable: bool,
    min_size: Option<(i32, i32)>,
    max_size: Option<(i32, i32)>,
    fixed_width: i32,
    fixed_height: i32,
    activated: bool,
    maximized: bool,
    fullscreen: bool,
    hovered_button: Option<CsdButton>,
    pressed_button: Option<CsdButton>,
    configured: bool,
    pending_configure: Option<PendingToplevelConfigure>,
    render_mode: RenderMode,
    active_csd_buffer: Option<CsdShmBuffer>,
    last_csd_paint: Option<CsdPaintState>,
    csd_paint_count: u64,
    active_capture_buffer: Option<LiveCaptureBuffer>,
    attached_capture_frames: u64,
}

struct ManagerSurface {
    wl_surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    decoration_id: Option<u32>,
    decoration_mode: DecorationMode,
    width: i32,
    height: i32,
    configured: bool,
    pending_size: Option<(i32, i32)>,
    active_buffer: Option<CsdShmBuffer>,
}

#[derive(Debug, Clone, Copy, Default)]
struct PendingToplevelConfigure {
    width: i32,
    height: i32,
    activated: bool,
    resizing: bool,
    maximized: bool,
    fullscreen: bool,
}

struct ClipboardState {
    device_id: u32,
    active_source_id: Option<u32>,
    /// Data-control source IDs we already replaced or cancelled locally while
    /// awaiting `wl_display.delete_id`. Any late `DATA_CONTROL_SOURCE_EVT_SEND`
    /// for these IDs MUST still drain `take_rx_fd()` so the pipe fd closes
    /// cleanly (immediate EOF) and `rx_fds` stays aligned with the wire stream.
    retired_source_ids: HashSet<u32>,
    /// True after `sync_host_clipboard` calls `set_selection`, so the immediate
    /// compositor selection echo for our own offer is destroyed without calling
    /// `receive()` (which would deadlock waiting 160 ms on our own `SEND`).
    awaiting_own_selection_echo: bool,
    offered_utf8: Option<String>,
    pending_offers: HashMap<u32, Vec<String>>,
    last_host_change_count: i64,
    backend: Option<Box<dyn HostClipboardBackend>>,
}

#[derive(Debug, Default, Clone)]
struct ForeignToplevelEntry {
    cosmic_id: Option<u32>,
    identifier: String,
    app_id: String,
    title: String,
    pending_app_id: Option<String>,
    pending_title: Option<String>,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    has_geometry: bool,
    pending_geometry: Option<(i32, i32, i32, i32)>,
    states: CosmicToplevelStates,
    pending_states: Option<CosmicToplevelStates>,
    entered_outputs: HashSet<u32>,
    workspaces: HashSet<u32>,
    has_state_or_geom: bool,
    dirty: bool,
}

#[derive(Debug, Clone, Copy)]
struct OutputMetrics {
    version: u32,
    origin: (i32, i32),
    mode_size: Option<(i32, i32)>,
    int_scale: i32,
    logical_size: Option<(i32, i32)>,
    xdg_output_id: Option<u32>,
}

impl OutputMetrics {
    fn new(version: u32) -> Self {
        Self {
            version,
            origin: (0, 0),
            mode_size: None,
            int_scale: 1,
            logical_size: None,
            xdg_output_id: None,
        }
    }

    fn effective_logical_size(&self) -> Option<(i32, i32)> {
        if let Some((lw, lh)) = self.logical_size
            && lw > 0
            && lh > 0
        {
            return Some((lw, lh));
        }
        let (mw, mh) = self.mode_size?;
        if mw <= 0 || mh <= 0 {
            return None;
        }
        let s = self.int_scale.max(1);
        Some(((mw + s - 1) / s, (mh + s - 1) / s))
    }

    fn effective_scale(&self) -> Option<f64> {
        if let (Some((mw, mh)), Some((lw, lh))) = (self.mode_size, self.logical_size)
            && mw > 0
            && mh > 0
            && lw > 0
            && lh > 0
        {
            let sx = f64::from(mw) / f64::from(lw);
            let sy = f64::from(mh) / f64::from(lh);
            if sx.is_finite() && sy.is_finite() && sx > 0.0 && sy > 0.0 {
                return Some(0.5 * (sx + sy));
            }
        }
        if self.int_scale >= 1 && self.mode_size.is_some() {
            return Some(f64::from(self.int_scale));
        }
        None
    }
}

/// Wayland client owning all macOS proxy toplevels inside KWin 6, GNOME 50, or COSMIC.
pub struct WaylandProxyClient {
    conn: WaylandConnection,
    socket_path: Option<PathBuf>,
    registry_id: u32,
    globals: BoundGlobals,
    sentinel_backing: SentinelPixelBacking,
    input_targets: HashMap<u32, input_map::InputTarget>,
    keyboard_id: Option<u32>,
    keyboard_focus: Option<u32>,
    modifiers: input_map::ModifierTracker,
    mouse_state: input_map::MouseStateTracker,
    #[cfg(target_os = "macos")]
    leases: HashMap<u32, crate::screencapture::FrameLease>,
    pointer_id: Option<u32>,
    pointer_surface_id: Option<u32>,
    pointer_x: f64,
    pointer_y: f64,
    clipboard: Option<ClipboardState>,
    surfaces: HashMap<u32, ProxySurface>,
    wl_surface_to_cg: HashMap<u32, u32>,
    xdg_surface_to_cg: HashMap<u32, u32>,
    xdg_toplevel_to_cg: HashMap<u32, u32>,
    decoration_to_cg: HashMap<u32, u32>,
    retired_buffers: HashMap<u32, LiveCaptureBuffer>,
    bound_outputs: HashMap<u32, OutputMetrics>,
    xdg_output_to_wl_output: HashMap<u32, u32>,
    output_metrics_changed: bool,
    foreign_toplevels: HashMap<u32, ForeignToplevelEntry>,
    cosmic_to_foreign: HashMap<u32, u32>,
    cosmic_manager_caps: Vec<u32>,
    last_active_foreign: Option<(u32, String, String)>,
    dbus_unique_name: Option<String>,
    manager_surface: Option<ManagerSurface>,
    decorations_enabled: bool,
    sole_wm_mode: bool,
    virtual_stage: Option<crate::macos_ax::VirtualStageBounds>,
    focused_staged_window_id: Option<u32>,
    tcc_prompt_active: bool,
    stage_cursor_warped: bool,
    pre_stage_cursor_pos: Option<(f64, f64)>,
    cursor_restore_count: u64,
    last_warped_cursor: Option<(f64, f64)>,
    warp_count: u64,
    /// Last left-button press on a native macOS draggable titlebar region
    /// (`!decorations_enabled`): `(cg_window_id, local_x, local_y, wl_time_ms, instant)`.
    last_titlebar_click: Option<(u32, f64, f64, u32, std::time::Instant)>,
    /// Set when a left-button press was intercepted as a native macOS titlebar
    /// drag or double-click maximize so the matching release is not forwarded.
    titlebar_press_suppressed: Option<u32>,
    /// Counter and last forwarded native macOS mouse button event for observability & tests.
    native_button_forward_count: u64,
    last_forwarded_native_button: Option<(u32, u32, bool, f64, f64)>,
}

/// Parse `WC_MACOS_APP_DECORATIONS` environment value (default `true`;
/// `"0"`, `"false"`, `"off"`, or `"no"` disables extra compositor decorations).
pub fn parse_decorations_env(raw: Option<&str>) -> bool {
    !matches!(
        raw.map(|s| s.trim().to_ascii_lowercase()).as_deref(),
        Some("0" | "false" | "off" | "no")
    )
}

/// Read the initial `WC_MACOS_APP_DECORATIONS` preference from the environment.
pub fn default_decorations_enabled_from_env() -> bool {
    parse_decorations_env(std::env::var("WC_MACOS_APP_DECORATIONS").ok().as_deref())
}

/// Synchronous callbacks invoked during [`WaylandProxyClient::poll_events_with_hooks`].
pub trait ProxyPollHooks {
    fn is_draggable_titlebar(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        local_x: f64,
        local_y: f64,
    ) -> bool {
        let _ = (cg_window_id, host_pid, local_x, local_y);
        false
    }

    fn on_pointer_activate(&mut self, cg_window_id: u32, host_pid: i32) {
        let _ = (cg_window_id, host_pid);
    }

    /// Synchronously activate & raise `cg_window_id` before `mouseDown` and
    /// return `true` iff `cg_window_id` is now the focused staged window on
    /// the hidden virtual display (so `warp_cursor_if_staged` runs BEFORE the
    /// first `mouseDown` is posted via `CGEventPostToPid`).
    fn on_pointer_activate_staged(&mut self, cg_window_id: u32, host_pid: i32) -> bool {
        self.on_pointer_activate(cg_window_id, host_pid);
        false
    }
}

struct ClosurePollHooks<F, A> {
    titlebar: F,
    activate: A,
}

impl<F, A> ProxyPollHooks for ClosurePollHooks<F, A>
where
    F: FnMut(u32, i32, f64, f64) -> bool,
    A: FnMut(u32, i32),
{
    fn is_draggable_titlebar(
        &mut self,
        cg_window_id: u32,
        host_pid: i32,
        local_x: f64,
        local_y: f64,
    ) -> bool {
        (self.titlebar)(cg_window_id, host_pid, local_x, local_y)
    }

    fn on_pointer_activate(&mut self, cg_window_id: u32, host_pid: i32) {
        (self.activate)(cg_window_id, host_pid);
    }
}

impl WaylandProxyClient {
    pub(crate) fn set_input_target(
        &mut self,
        id: u32,
        pid: i32,
        rect: crate::geometry::MacRect,
        csd_inset_y: i32,
        scale: f64,
    ) {
        if pid > 0 {
            self.input_targets.insert(
                id,
                input_map::InputTarget {
                    host_pid: pid,
                    quartz_rect: rect,
                    csd_inset_y: csd_inset_y.max(0),
                    scale,
                },
            );
        } else {
            self.input_targets.remove(&id);
        }
    }

    /// Return the target `CGWindowID` when keyboard input on `surface` should be
    /// routed to the underlying macOS app (applies to BOTH `ZeroCopyScreenCapture`
    /// and opt-in DRM `HolePunchDirect` windows while KWin/GNOME keeps focus).
    pub(crate) fn native_keyboard_target(&self, surface: Option<u32>) -> Option<u32> {
        let id = *self.wl_surface_to_cg.get(&surface?)?;
        self.input_targets.contains_key(&id).then_some(id)
    }

    /// Return the target `CGWindowID` when pointer input at surface-local `(sx, sy)`
    /// should be routed to the macOS app (preserving GNOME CSD headerbar/button/resize
    /// interaction when `DecorationMode::ClientSide` is active).
    pub(crate) fn native_pointer_target(
        &self,
        surface: Option<u32>,
        sx: f64,
        sy: f64,
    ) -> Option<u32> {
        let id = *self.wl_surface_to_cg.get(&surface?)?;
        if !self.input_targets.contains_key(&id) {
            return None;
        }
        // Keep active drag routed to the native app even if pointer crosses chrome.
        if self.mouse_state.dragging_window() == Some(id) {
            return Some(id);
        }
        let surf = self.surfaces.get(&id)?;
        if self.surface_draws_proxy_csd(surf) {
            if surf.pressed_button.is_some() {
                return None;
            }
            if hit_test_csd(
                surf.width,
                surf.height,
                sx,
                sy,
                surf.maximized,
                surf.fullscreen,
            ) != CsdHitZone::Content
            {
                return None;
            }
        }
        Some(id)
    }

    fn surface_draws_proxy_csd(&self, surf: &ProxySurface) -> bool {
        self.decorations_enabled
            && surf.decoration_mode == DecorationMode::ClientSide
            && surf.render_mode == RenderMode::NoRenderPlane
    }

    /// Connect to the Linux compositor Wayland socket (e.g. `$session/kwin-0`
    /// or `$gnome_runtime/wayland-0`) and bind globals.
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let conn = WaylandConnection::connect(socket_path)?;
        Self::from_connection(conn, Some(socket_path.to_path_buf()))
    }

    /// Wrap an already-connected `UnixStream` (used by in-process mock compositor tests).
    pub fn from_stream(stream: UnixStream) -> io::Result<Self> {
        Self::from_connection(WaylandConnection::from_stream(stream), None)
    }

    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// True if a newly created proxy window on this compositor will draw the
    /// proxy's 38px Adwaita CSD headerbar (e.g. GNOME / Mutter with decorations enabled).
    pub fn will_draw_proxy_csd(&self) -> bool {
        self.decorations_enabled && self.globals.xdg_decoration_manager_id.is_none()
    }

    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.conn.raw_fd()
    }

    fn from_connection(
        mut conn: WaylandConnection,
        socket_path: Option<PathBuf>,
    ) -> io::Result<Self> {
        let registry_id = conn.get_registry()?;
        conn.roundtrip()?;

        let mut advertised: Vec<(u32, String, u32)> = Vec::new();
        while let Some(msg) = conn.next_event() {
            if msg.object_id == registry_id && msg.opcode == opcodes::WL_REGISTRY_EVT_GLOBAL {
                let mut r = WireReader::new(&msg.payload);
                let name = r.get_u32()?;
                let iface = r.get_string()?;
                let version = r.get_u32()?;
                advertised.push((name, iface, version));
            }
        }

        let mut globals = BoundGlobals::default();
        let mut ext_dc: Option<(u32, u32)> = None;
        let mut wlr_dc: Option<(u32, u32)> = None;
        let mut ext_toplevel_list: Option<(u32, u32)> = None;
        let mut cosmic_toplevel_info: Option<(u32, u32)> = None;
        let mut cosmic_toplevel_mgr: Option<(u32, u32)> = None;
        let mut advertised_outputs: Vec<(u32, u32)> = Vec::new();

        for (name, iface, version) in advertised {
            match iface.as_str() {
                "wl_compositor" if globals.compositor_id == 0 => {
                    globals.compositor_id =
                        conn.registry_bind(registry_id, name, &iface, version.min(4))?;
                }
                "wl_shm" if globals.shm_id == 0 => {
                    globals.shm_id = conn.registry_bind(registry_id, name, &iface, 1)?;
                }
                "xdg_wm_base" if globals.xdg_wm_base_id == 0 => {
                    globals.xdg_wm_base_id =
                        conn.registry_bind(registry_id, name, &iface, version.min(2))?;
                }
                "wl_seat" if globals.seat_id.is_none() => {
                    globals.seat_id =
                        Some(conn.registry_bind(registry_id, name, &iface, version.min(7))?);
                }
                "wp_viewporter" if globals.viewporter_id.is_none() => {
                    globals.viewporter_id =
                        Some(conn.registry_bind(registry_id, name, &iface, 1)?);
                }
                "wp_single_pixel_buffer_manager_v1" if globals.single_pixel_id.is_none() => {
                    globals.single_pixel_id =
                        Some(conn.registry_bind(registry_id, name, &iface, 1)?);
                }
                "zwp_linux_dmabuf_v1" if globals.dmabuf_id.is_none() => {
                    let v = version.min(4);
                    globals.dmabuf_id = Some(conn.registry_bind(registry_id, name, &iface, v)?);
                    globals.dmabuf_version = v;
                }
                "zxdg_decoration_manager_v1" if globals.xdg_decoration_manager_id.is_none() => {
                    globals.xdg_decoration_manager_id =
                        Some(conn.registry_bind(registry_id, name, &iface, 1)?);
                }
                "org_kde_kwin_appmenu_manager" if globals.appmenu_manager_id.is_none() => {
                    globals.appmenu_manager_id =
                        Some(conn.registry_bind(registry_id, name, &iface, 1)?);
                }
                "ext_data_control_manager_v1" if ext_dc.is_none() => {
                    ext_dc = Some((name, version.min(1)));
                }
                "zwlr_data_control_manager_v1" if wlr_dc.is_none() => {
                    wlr_dc = Some((name, version.min(2)));
                }
                "ext_foreign_toplevel_list_v1" if ext_toplevel_list.is_none() => {
                    ext_toplevel_list = Some((name, version.min(1)));
                }
                "zcosmic_toplevel_info_v1" if cosmic_toplevel_info.is_none() => {
                    cosmic_toplevel_info = Some((name, version.min(3)));
                }
                "zcosmic_toplevel_manager_v1" if cosmic_toplevel_mgr.is_none() => {
                    cosmic_toplevel_mgr = Some((name, version.min(4)));
                }
                "wl_output" => {
                    advertised_outputs.push((name, version.min(4)));
                }
                "zxdg_output_manager_v1" if globals.xdg_output_manager_id.is_none() => {
                    globals.xdg_output_manager_id = Some(conn.registry_bind(
                        registry_id,
                        name,
                        &iface,
                        version.min(3),
                    )?);
                }
                _ => {}
            }
        }

        // Bind all advertised `wl_output` globals (and `zxdg_output_v1` when
        // available) on KWin, GNOME, and COSMIC so the bridge always knows the
        // compositor's exact logical workspace size & HiDPI scale factor.
        let mut bound_outputs: HashMap<u32, OutputMetrics> = HashMap::new();
        let mut xdg_output_to_wl_output: HashMap<u32, u32> = HashMap::new();
        for (out_name, out_ver) in advertised_outputs {
            let out_id = conn.registry_bind(registry_id, out_name, "wl_output", out_ver)?;
            let mut metrics = OutputMetrics::new(out_ver);
            if let Some(xdg_mgr) = globals.xdg_output_manager_id {
                let xdg_id = conn.alloc_id();
                let mut w = WireWriter::new();
                w.put_u32(xdg_id);
                w.put_u32(out_id);
                conn.send(
                    xdg_mgr,
                    cosmic_opcodes::ZXDG_OUTPUT_MANAGER_GET_XDG_OUTPUT,
                    &w.into_bytes(),
                )?;
                metrics.xdg_output_id = Some(xdg_id);
                xdg_output_to_wl_output.insert(xdg_id, out_id);
            }
            bound_outputs.insert(out_id, metrics);
        }

        // Bind COSMIC foreign toplevel protocols only when `zcosmic_toplevel_info_v1`
        // is advertised; degrades cleanly to a complete no-op on KWin / GNOME.
        if let Some((info_name, info_ver)) = cosmic_toplevel_info {
            if let Some((list_name, list_ver)) = ext_toplevel_list {
                globals.foreign_toplevel_list_id = Some(conn.registry_bind(
                    registry_id,
                    list_name,
                    "ext_foreign_toplevel_list_v1",
                    list_ver,
                )?);
            }
            if globals.foreign_toplevel_list_id.is_some() || info_ver == 1 {
                globals.cosmic_toplevel_info_id = Some(conn.registry_bind(
                    registry_id,
                    info_name,
                    "zcosmic_toplevel_info_v1",
                    info_ver,
                )?);
                globals.cosmic_toplevel_info_version = info_ver;
                if let Some((mgr_name, mgr_ver)) = cosmic_toplevel_mgr {
                    globals.cosmic_toplevel_manager_id = Some(conn.registry_bind(
                        registry_id,
                        mgr_name,
                        "zcosmic_toplevel_manager_v1",
                        mgr_ver,
                    )?);
                }
            }
        }

        // Prefer standardized `ext-data-control-v1`, falling back to `wlr-data-control-v1`.
        if let Some((name, ver)) = ext_dc {
            globals.data_control_manager_id = Some(conn.registry_bind(
                registry_id,
                name,
                "ext_data_control_manager_v1",
                ver,
            )?);
            globals.uses_ext_data_control = true;
        } else if let Some((name, ver)) = wlr_dc {
            globals.data_control_manager_id = Some(conn.registry_bind(
                registry_id,
                name,
                "zwlr_data_control_manager_v1",
                ver,
            )?);
            globals.uses_ext_data_control = false;
        }

        if globals.compositor_id == 0 || globals.shm_id == 0 || globals.xdg_wm_base_id == 0 {
            return Err(io::Error::other(format!(
                "Wayland compositor missing required globals (compositor={}, shm={}, xdg_wm_base={})",
                globals.compositor_id, globals.shm_id, globals.xdg_wm_base_id
            )));
        }

        let clipboard = match (globals.data_control_manager_id, globals.seat_id) {
            (Some(dc_mgr), Some(seat_id)) => {
                let device_id = conn.data_control_get_data_device(dc_mgr, seat_id)?;
                #[cfg(target_os = "macos")]
                let default_backend: Option<Box<dyn HostClipboardBackend>> =
                    Some(Box::new(crate::csd::MacOsPasteboardBackend::new()));
                #[cfg(not(target_os = "macos"))]
                let default_backend: Option<Box<dyn HostClipboardBackend>> = None;
                let initial_count = default_backend
                    .as_ref()
                    .map_or(0, |b| b.change_count());
                Some(ClipboardState {
                    device_id,
                    active_source_id: None,
                    retired_source_ids: HashSet::new(),
                    awaiting_own_selection_echo: false,
                    offered_utf8: None,
                    pending_offers: HashMap::new(),
                    last_host_change_count: initial_count,
                    backend: default_backend,
                })
            }
            _ => None,
        };

        let sentinel_backing = create_sentinel_backing(&mut conn, &globals)?;
        conn.roundtrip()?;

        let mut client = Self {
            conn,
            socket_path,
            registry_id,
            globals,
            sentinel_backing,
            input_targets: HashMap::new(),
            keyboard_id: None,
            keyboard_focus: None,
            modifiers: input_map::ModifierTracker::default(),
            mouse_state: input_map::MouseStateTracker::default(),
            #[cfg(target_os = "macos")]
            leases: Default::default(),
            pointer_id: None,
            pointer_surface_id: None,
            pointer_x: 0.0,
            pointer_y: 0.0,
            clipboard,
            surfaces: HashMap::new(),
            wl_surface_to_cg: HashMap::new(),
            xdg_surface_to_cg: HashMap::new(),
            xdg_toplevel_to_cg: HashMap::new(),
            decoration_to_cg: HashMap::new(),
            retired_buffers: HashMap::new(),
            bound_outputs,
            xdg_output_to_wl_output,
            output_metrics_changed: false,
            foreign_toplevels: HashMap::new(),
            cosmic_to_foreign: HashMap::new(),
            cosmic_manager_caps: Vec::new(),
            last_active_foreign: None,
            dbus_unique_name: None,
            manager_surface: None,
            decorations_enabled: default_decorations_enabled_from_env(),
            sole_wm_mode: false,
            virtual_stage: None,
            focused_staged_window_id: None,
            tcc_prompt_active: false,
            stage_cursor_warped: false,
            pre_stage_cursor_pos: None,
            cursor_restore_count: 0,
            last_warped_cursor: None,
            warp_count: 0,
            last_titlebar_click: None,
            titlebar_press_suppressed: None,
            native_button_forward_count: 0,
            last_forwarded_native_button: None,
        };

        // Drain any initial seat capability events received during the roundtrip
        // so `wl_pointer` is bound immediately when available.
        let _ = client.poll_events();
        Ok(client)
    }

    pub fn globals(&self) -> BoundGlobals {
        self.globals
    }

    pub fn uses_single_pixel_no_render_plane(&self) -> bool {
        self.sentinel_backing.uses_single_pixel_protocol
    }

    /// True if the compositor advertised `org_kde_kwin_appmenu_manager` (KWin).
    pub fn supports_kwin_appmenu(&self) -> bool {
        self.globals.appmenu_manager_id.is_some()
    }

    /// True if the compositor advertised native `cosmic-comp` foreign toplevel
    /// tracking (`zcosmic_toplevel_info_v1`).
    pub fn supports_cosmic_toplevel(&self) -> bool {
        self.globals.cosmic_toplevel_info_id.is_some()
    }

    /// True if the compositor advertised `zcosmic_toplevel_manager_v1`.
    pub fn supports_cosmic_toplevel_manager(&self) -> bool {
        self.globals.cosmic_toplevel_manager_id.is_some()
    }

    fn find_cosmic_handle_for_app_id(&self, app_id: &str) -> Option<u32> {
        let want = app_id.trim();
        if want.is_empty() {
            return None;
        }
        let want_norm = normalize_proxy_app_id(want);
        let mut best: Option<(u32, u32)> = None;
        for (&foreign_id, entry) in &self.foreign_toplevels {
            let Some(cosmic_id) = entry.cosmic_id else {
                continue;
            };
            if (entry.app_id == want
                || entry.app_id.eq_ignore_ascii_case(want)
                || normalize_proxy_app_id(&entry.app_id) == want_norm)
                && best.is_none_or(|(prev_fid, _)| foreign_id < prev_fid)
            {
                best = Some((foreign_id, cosmic_id));
            }
        }
        best.map(|(_, cid)| cid)
    }

    /// Request `cosmic-comp` to activate/focus the toplevel matching `app_id`
    /// via `zcosmic_toplevel_manager_v1.activate(toplevel, seat)`.
    ///
    /// Returns `Ok(false)` gracefully when `zcosmic_toplevel_manager_v1`,
    /// `wl_seat`, or a matching handle is unavailable (e.g. KWin / GNOME).
    pub fn cosmic_activate_app_id(&mut self, app_id: &str) -> io::Result<bool> {
        let (Some(mgr_id), Some(seat_id)) = (
            self.globals.cosmic_toplevel_manager_id,
            self.globals.seat_id,
        ) else {
            return Ok(false);
        };
        let Some(cosmic_id) = self.find_cosmic_handle_for_app_id(app_id) else {
            return Ok(false);
        };
        let mut w = WireWriter::new();
        w.put_u32(cosmic_id);
        w.put_u32(seat_id);
        self.conn.send(
            mgr_id,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_ACTIVATE,
            &w.into_bytes(),
        )?;
        Ok(true)
    }

    /// Request `cosmic-comp` to minimize (`minimized = true`) or unminimize
    /// (`minimized = false`) the toplevel matching `app_id`.
    pub fn cosmic_set_minimized_app_id(
        &mut self,
        app_id: &str,
        minimized: bool,
    ) -> io::Result<bool> {
        let Some(mgr_id) = self.globals.cosmic_toplevel_manager_id else {
            return Ok(false);
        };
        let Some(cosmic_id) = self.find_cosmic_handle_for_app_id(app_id) else {
            return Ok(false);
        };
        let opcode = if minimized {
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_SET_MINIMIZED
        } else {
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_UNSET_MINIMIZED
        };
        let mut w = WireWriter::new();
        w.put_u32(cosmic_id);
        self.conn.send(mgr_id, opcode, &w.into_bytes())?;
        Ok(true)
    }

    /// Request `cosmic-comp` to close the toplevel matching `app_id`.
    pub fn cosmic_close_app_id(&mut self, app_id: &str) -> io::Result<bool> {
        let Some(mgr_id) = self.globals.cosmic_toplevel_manager_id else {
            return Ok(false);
        };
        let Some(cosmic_id) = self.find_cosmic_handle_for_app_id(app_id) else {
            return Ok(false);
        };
        let mut w = WireWriter::new();
        w.put_u32(cosmic_id);
        self.conn.send(
            mgr_id,
            cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_CLOSE,
            &w.into_bytes(),
        )?;
        Ok(true)
    }

    fn flush_foreign_toplevel(&mut self, foreign_id: u32, out: &mut Vec<ProxyEvent>) {
        let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) else {
            return;
        };
        let mut app_or_title_changed = false;
        let mut geom_or_state_changed = false;

        if let Some(new_app_id) = entry.pending_app_id.take()
            && entry.app_id != new_app_id
        {
            entry.app_id = new_app_id;
            app_or_title_changed = true;
        }
        if let Some(new_title) = entry.pending_title.take()
            && entry.title != new_title
        {
            entry.title = new_title;
            app_or_title_changed = true;
        }
        if let Some((gx, gy, gw, gh)) = entry.pending_geometry.take()
            && (!entry.has_geometry
                || entry.x != gx
                || entry.y != gy
                || entry.width != gw
                || entry.height != gh)
        {
            entry.x = gx;
            entry.y = gy;
            entry.width = gw;
            entry.height = gh;
            entry.has_geometry = true;
            entry.has_state_or_geom = true;
            geom_or_state_changed = true;
        }
        if let Some(new_states) = entry.pending_states.take()
            && (!entry.has_state_or_geom || entry.states != new_states)
        {
            entry.states = new_states;
            entry.has_state_or_geom = true;
            geom_or_state_changed = true;
        }
        entry.dirty = false;

        if entry.app_id.is_empty() {
            return;
        }
        let app_id = entry.app_id.clone();
        let title = entry.title.clone();
        let states = entry.states;
        let (x, y, width, height, has_geometry, has_state_or_geom) = (
            entry.x,
            entry.y,
            entry.width,
            entry.height,
            entry.has_geometry,
            entry.has_state_or_geom,
        );

        if has_state_or_geom && (geom_or_state_changed || app_or_title_changed) {
            out.push(ProxyEvent::ForeignToplevelState {
                app_id: app_id.clone(),
                title: title.clone(),
                x,
                y,
                width,
                height,
                has_geometry,
                activated: states.activated,
                minimized: states.minimized,
                maximized: states.maximized,
                fullscreen: states.fullscreen,
            });
        }

        if states.activated {
            let key = (foreign_id, app_id.clone(), title.clone());
            if self.last_active_foreign.as_ref() != Some(&key) {
                self.last_active_foreign = Some(key);
                out.push(ProxyEvent::ForeignActiveWindowChanged { app_id, title });
            }
        } else if self
            .last_active_foreign
            .as_ref()
            .is_some_and(|(id, _, _)| *id == foreign_id)
        {
            self.last_active_foreign = None;
        }
    }

    fn close_foreign_toplevel(&mut self, foreign_id: u32, out: &mut Vec<ProxyEvent>) {
        let Some(entry) = self.foreign_toplevels.remove(&foreign_id) else {
            return;
        };
        if let Some(cosmic_id) = entry.cosmic_id {
            self.cosmic_to_foreign.remove(&cosmic_id);
            // Protocol requires destroying the cosmic extension handle before
            // destroying the underlying ext_foreign_toplevel_handle_v1.
            let _ = self
                .conn
                .send(cosmic_id, cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_DESTROY, &[]);
        }
        if self.globals.foreign_toplevel_list_id.is_some()
            && entry.cosmic_id != Some(foreign_id)
        {
            let _ = self.conn.send(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_DESTROY,
                &[],
            );
        }
        if self
            .last_active_foreign
            .as_ref()
            .is_some_and(|(id, _, _)| *id == foreign_id)
        {
            self.last_active_foreign = None;
        }
        if !entry.app_id.is_empty() {
            out.push(ProxyEvent::ForeignToplevelClosed {
                app_id: entry.app_id,
            });
        }
    }

    /// Record the bridge's session D-Bus unique name (e.g. `":1.42"`) and
    /// immediately attach `org_kde_kwin_appmenu` addresses to all tracked proxy
    /// surfaces that already know their `host_pid`.
    pub fn set_dbus_unique_name(&mut self, unique_name: &str) -> io::Result<()> {
        if unique_name.is_empty() || self.dbus_unique_name.as_deref() == Some(unique_name) {
            return Ok(());
        }
        self.dbus_unique_name = Some(unique_name.to_string());
        let targets: Vec<(u32, i32)> = self
            .surfaces
            .iter()
            .filter_map(|(&cg_id, s)| (s.host_pid > 0).then_some((cg_id, s.host_pid)))
            .collect();
        for (cg_id, pid) in targets {
            let _ = self.set_window_appmenu(cg_id, pid);
        }
        Ok(())
    }

    /// Attach or update `org_kde_kwin_appmenu` on the proxy surface for
    /// `cg_window_id`, pointing KWin to `(unique_dbus_name, "/MenuBar/<host_pid>")`.
    pub fn set_window_appmenu(&mut self, cg_window_id: u32, host_pid: i32) -> io::Result<()> {
        let Some(surf) = self.surfaces.get_mut(&cg_window_id) else {
            return Ok(());
        };
        surf.host_pid = host_pid;
        if host_pid <= 0 {
            return Ok(());
        }
        let Some(appmenu_mgr) = self.globals.appmenu_manager_id else {
            return Ok(());
        };
        let Some(service_name) = self.dbus_unique_name.clone() else {
            return Ok(());
        };
        let wl_surface_id = surf.wl_surface_id;
        let appmenu_id = match surf.appmenu_id {
            Some(existing) => existing,
            None => {
                let id = self
                    .conn
                    .appmenu_manager_create(appmenu_mgr, wl_surface_id)?;
                surf.appmenu_id = Some(id);
                id
            }
        };
        let path = crate::appmenu::menubar_object_path(host_pid);
        self.conn
            .appmenu_set_address(appmenu_id, &service_name, &path)
    }

    /// True if the shared Wayland macOS Apps Manager window is open.
    pub fn has_manager_window(&self) -> bool {
        self.manager_surface.is_some()
    }

    /// True if the shared Manager window is ready to accept frames.
    pub fn is_manager_configured(&self) -> bool {
        self.manager_surface.as_ref().is_some_and(|m| m.configured)
    }

    /// True if the shared Manager window should draw its own CSD titlebar
    /// (e.g. GNOME / Mutter when `zxdg_decoration_manager_v1` is absent).
    pub fn manager_uses_csd(&self) -> bool {
        self.manager_surface
            .as_ref()
            .map_or(!self.supports_server_side_decorations(), |m| {
                m.decoration_mode == DecorationMode::ClientSide
            })
    }

    /// Open the shared Wayland "macOS Apps Manager" window on this compositor
    /// display (`kwin-0` or GNOME `wayland-0`).
    pub fn open_manager_window(&mut self, width: i32, height: i32) -> io::Result<()> {
        if self.manager_surface.is_some() {
            return Ok(());
        }
        let w = width.max(460);
        let h = height.max(320);
        let wl_surface_id = self
            .conn
            .compositor_create_surface(self.globals.compositor_id)?;
        self.conn.surface_set_input_region(wl_surface_id, 0)?;
        let xdg_surface_id = self
            .conn
            .xdg_wm_base_get_surface(self.globals.xdg_wm_base_id, wl_surface_id)?;
        let xdg_toplevel_id = self.conn.xdg_surface_get_toplevel(xdg_surface_id)?;
        self.conn
            .xdg_toplevel_set_app_id(xdg_toplevel_id, crate::apps_manager::MANAGER_APP_ID)?;
        self.conn.xdg_toplevel_set_title(
            xdg_toplevel_id,
            wc_unix_ipc::i18n::tr("manager.window_title"),
        )?;

        let (decoration_id, decoration_mode) =
            if let Some(dec_mgr) = self.globals.xdg_decoration_manager_id {
                let dec_id = self
                    .conn
                    .xdg_decoration_get_toplevel_decoration(dec_mgr, xdg_toplevel_id)?;
                self.conn.xdg_toplevel_decoration_set_mode(
                    dec_id,
                    opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE,
                )?;
                (Some(dec_id), DecorationMode::ServerSide)
            } else {
                (None, DecorationMode::ClientSide)
            };

        self.conn.surface_commit(wl_surface_id)?;
        self.manager_surface = Some(ManagerSurface {
            wl_surface_id,
            xdg_surface_id,
            xdg_toplevel_id,
            decoration_id,
            decoration_mode,
            width: w,
            height: h,
            configured: false,
            pending_size: None,
            active_buffer: None,
        });
        Ok(())
    }

    /// Commit a rendered ARGB8888 frame to the shared Wayland Apps Manager window.
    pub fn commit_manager_frame(
        &mut self,
        width: i32,
        height: i32,
        argb_bytes: &[u8],
    ) -> io::Result<()> {
        let (wl_surface_id, xdg_surface_id) = match self.manager_surface.as_ref() {
            Some(m) if m.configured => (m.wl_surface_id, m.xdg_surface_id),
            _ => return Ok(()),
        };
        let w = width.max(1);
        let h = height.max(1);
        let stride = w
            .checked_mul(4)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "manager stride overflow"))?;
        let needed = (stride as usize)
            .checked_mul(h as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "manager frame size overflow"))?;
        if argb_bytes.len() < needed {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "manager frame buffer shorter than width * height * 4",
            ));
        }
        let pool_size = i32::try_from(argb_bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidInput, "manager frame exceeds wl_shm i32 size")
        })?;
        let fd = create_shm_fd_with_bytes(argb_bytes)?;
        let pool_id =
            self.conn
                .shm_create_pool(self.globals.shm_id, fd.as_raw_fd(), pool_size)?;
        let buf_id = self.conn.shm_pool_create_buffer(
            pool_id,
            0,
            w,
            h,
            stride,
            opcodes::WL_SHM_FORMAT_ARGB8888,
        )?;
        self.set_opaque_rect(wl_surface_id, 0, 0, w, h)?;
        self.conn
            .xdg_surface_set_window_geometry(xdg_surface_id, 0, 0, w, h)?;
        self.conn.surface_attach(wl_surface_id, buf_id, 0, 0)?;
        self.conn.surface_damage(wl_surface_id, 0, 0, w, h)?;
        self.conn.surface_commit(wl_surface_id)?;

        let new_buf = CsdShmBuffer {
            buffer_id: buf_id,
            shm_pool_id: pool_id,
            _shm_fd: fd,
        };
        if let Some(m) = self.manager_surface.as_mut() {
            m.width = w;
            m.height = h;
            if let Some(prev) = m.active_buffer.replace(new_buf) {
                self.retired_buffers.insert(
                    prev.buffer_id,
                    LiveCaptureBuffer {
                        buffer_id: prev.buffer_id,
                        shm_pool_id: Some(prev.shm_pool_id),
                        _backing_fd: Some(prev._shm_fd),
                    },
                );
            }
        }
        Ok(())
    }

    pub fn start_manager_move(&mut self, serial: u32) -> io::Result<()> {
        if let (Some(m), Some(seat_id)) = (self.manager_surface.as_ref(), self.globals.seat_id) {
            self.conn
                .xdg_toplevel_move(m.xdg_toplevel_id, seat_id, serial)?;
        }
        Ok(())
    }

    /// Close and destroy the shared Wayland Apps Manager window.
    pub fn close_manager_window(&mut self) -> io::Result<()> {
        let Some(m) = self.manager_surface.take() else {
            return Ok(());
        };
        if let Some(dec_id) = m.decoration_id {
            let _ = self.conn.xdg_toplevel_decoration_destroy(dec_id);
        }
        if let Some(buf) = m.active_buffer {
            let _ = self.conn.buffer_destroy(buf.buffer_id);
            let _ = self.conn.shm_pool_destroy(buf.shm_pool_id);
        }
        let _ = self.conn.xdg_toplevel_destroy(m.xdg_toplevel_id);
        let _ = self.conn.xdg_surface_destroy(m.xdg_surface_id);
        let _ = self.conn.surface_destroy(m.wl_surface_id);
        Ok(())
    }

    /// True if the compositor advertised `zxdg_decoration_manager_v1` (KWin 6 SSD).
    pub fn supports_server_side_decorations(&self) -> bool {
        self.globals.xdg_decoration_manager_id.is_some()
    }

    /// True if extra compositor decorations (e.g. KWin SSD titlebar or GNOME
    /// proxy CSD headerbar) are currently enabled for proxied macOS windows.
    pub fn decorations_enabled(&self) -> bool {
        self.decorations_enabled
    }

    /// True when Full Shell Mode (`WC_MAC_SOLE_WM=1`) is enabled.
    ///
    /// Hidden macOS cursor mirroring (`CGWarpMouseCursorPosition`) onto the
    /// virtual stage is STRICTLY gated on this flag and is NEVER active in
    /// windowed mode (`false`).
    pub fn sole_wm_mode(&self) -> bool {
        self.sole_wm_mode
    }

    pub fn set_sole_wm_mode(&mut self, enabled: bool) {
        self.sole_wm_mode = enabled;
    }

    pub fn virtual_stage(&self) -> Option<crate::macos_ax::VirtualStageBounds> {
        self.virtual_stage
    }

    pub fn set_virtual_stage(&mut self, stage: Option<crate::macos_ax::VirtualStageBounds>) {
        self.virtual_stage = stage;
        if stage.is_none() {
            self.focused_staged_window_id = None;
            self.restore_stage_cursor_if_warped();
        }
    }

    pub fn focused_staged_window(&self) -> Option<u32> {
        self.focused_staged_window_id
    }

    pub fn set_focused_staged_window(&mut self, cg_window_id: Option<u32>) {
        let prev = self.focused_staged_window_id;
        self.focused_staged_window_id = cg_window_id;
        if prev.is_some() && cg_window_id.is_none() {
            self.restore_stage_cursor_if_warped();
        }
    }

    pub fn set_tcc_prompt_active(&mut self, active: bool) {
        self.tcc_prompt_active = active;
        if active {
            self.restore_stage_cursor_if_warped();
        }
    }

    pub fn cursor_restore_count(&self) -> u64 {
        self.cursor_restore_count
    }

    pub fn stage_cursor_warped(&self) -> bool {
        self.stage_cursor_warped
    }

    pub fn pointer_over_native_window(&self) -> Option<u32> {
        self.pointer_surface_id
            .and_then(|sid| self.wl_surface_to_cg.get(&sid).copied())
    }

    /// Cleanly restore cursor state after leaving a staged virtual-display
    /// window or handing focus back to the compositor.
    pub fn restore_stage_cursor_if_warped(&mut self) -> bool {
        if !self.stage_cursor_warped {
            return false;
        }
        self.stage_cursor_warped = false;
        self.cursor_restore_count = self.cursor_restore_count.saturating_add(1);
        let saved = self.pre_stage_cursor_pos.take();
        #[cfg(all(target_os = "macos", not(test)))]
        if !self.sole_wm_mode
            && let Some((rx, ry)) = saved
        {
            native_input::restore_cursor_position(rx, ry);
        }
        #[cfg(not(all(target_os = "macos", not(test))))]
        let _ = saved;
        true
    }

    pub fn last_warped_cursor(&self) -> Option<(f64, f64)> {
        self.last_warped_cursor
    }

    pub fn warp_count(&self) -> u64 {
        self.warp_count
    }

    /// Number of pointer button events forwarded to native macOS apps.
    pub fn native_button_forward_count(&self) -> u64 {
        self.native_button_forward_count
    }

    /// Last pointer button event forwarded to a native macOS app:
    /// `(cg_window_id, linux_button, pressed, surface_x, surface_y)`.
    pub fn last_forwarded_native_button(&self) -> Option<(u32, u32, bool, f64, f64)> {
        self.last_forwarded_native_button
    }

    fn warp_cursor_if_staged(
        &mut self,
        cg_window_id: u32,
        target: input_map::InputTarget,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        if self.tcc_prompt_active {
            return None;
        }
        let allowed = self.sole_wm_mode || self.focused_staged_window_id == Some(cg_window_id);
        if !allowed {
            return None;
        }
        let surface_size = self
            .surfaces
            .get(&cg_window_id)
            .filter(|s| s.render_mode == RenderMode::ZeroCopyScreenRecord)
            .map(|s| (s.width, s.height));
        let (wx, wy) = input_map::compute_staged_cursor_point_for_surface(
            self.virtual_stage,
            target,
            surface_size,
            sx,
            sy,
        )?;
        #[cfg(all(target_os = "macos", not(test)))]
        if !self.stage_cursor_warped
            && !self.sole_wm_mode
            && let Some((cx, cy)) = native_input::current_cursor_position()
            && self.virtual_stage.is_none_or(|s| {
                cx < s.x || cx >= s.x + s.w || cy < s.y || cy >= s.y + s.h
            })
        {
            self.pre_stage_cursor_pos = Some((cx, cy));
        }
        self.stage_cursor_warped = true;
        self.last_warped_cursor = Some((wx, wy));
        self.warp_count = self.warp_count.saturating_add(1);
        #[cfg(all(target_os = "macos", not(test)))]
        native_input::warp_cursor_if_staged(true, wx, wy);
        Some((wx, wy))
    }

    /// Enable or disable extra compositor decorations for all proxied macOS
    /// windows live at runtime, returning the resulting `decorations_enabled`
    /// state.
    ///
    /// For every open proxied macOS window with a `zxdg_toplevel_decoration_v1`
    /// object, requests `ServerSide` when `enabled` is `true` or `ClientSide`
    /// when `false` and immediately commits its `wl_surface` over the Wayland
    /// socket so every open window switches live without restarting.
    pub fn set_decorations_enabled(&mut self, enabled: bool) -> bool {
        if self.decorations_enabled == enabled {
            return self.decorations_enabled;
        }
        self.decorations_enabled = enabled;
        if enabled {
            self.last_titlebar_click = None;
            self.titlebar_press_suppressed = None;
        }
        let wire_mode = if enabled {
            opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE
        } else {
            opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        };
        let mut ids: Vec<u32> = self.surfaces.keys().copied().collect();
        ids.sort_unstable();
        for cg_id in ids {
            let (wl_surface_id, decoration_id, recommit_no_render_plane, update_constraints) = {
                let Some(surf) = self.surfaces.get_mut(&cg_id) else {
                    continue;
                };
                if surf.decoration_id.is_some() {
                    surf.decoration_mode = if enabled {
                        DecorationMode::ServerSide
                    } else {
                        DecorationMode::ClientSide
                    };
                } else if !surf.resizable {
                    let delta = if enabled {
                        CSD_HEADER_HEIGHT
                    } else {
                        -CSD_HEADER_HEIGHT
                    };
                    surf.fixed_height = (surf.fixed_height + delta).max(1);
                    surf.height = surf.fixed_height;
                }
                if !enabled {
                    surf.hovered_button = None;
                    surf.pressed_button = None;
                }
                surf.last_csd_paint = None;
                let recommit = surf.configured
                    && surf.render_mode == RenderMode::NoRenderPlane
                    && surf.decoration_id.is_none();
                let update_constraints = surf.decoration_id.is_none();
                (
                    surf.wl_surface_id,
                    surf.decoration_id,
                    recommit,
                    update_constraints,
                )
            };
            if update_constraints {
                let _ = self.apply_size_constraints(cg_id);
            }
            if let Some(dec_id) = decoration_id {
                let _ = self.conn.xdg_toplevel_decoration_set_mode(dec_id, wire_mode);
                let _ = self.conn.surface_commit(wl_surface_id);
            } else if recommit_no_render_plane {
                let _ = self.commit_no_render_plane(cg_id);
            } else {
                let _ = self.conn.surface_commit(wl_surface_id);
            }
        }
        self.decorations_enabled
    }

    /// True if the compositor advertised `ext_data_control_manager_v1` or
    /// `zwlr_data_control_manager_v1` alongside `wl_seat`.
    pub fn has_clipboard_bridge(&self) -> bool {
        self.clipboard.is_some()
    }

    /// Attach or replace the host clipboard backend (`NSPasteboard` on macOS,
    /// [`crate::csd::MockHostClipboard`] in tests).
    pub fn set_clipboard_backend(&mut self, backend: Box<dyn HostClipboardBackend>) {
        let initial = backend.change_count();
        if let Some(cb) = self.clipboard.as_mut() {
            cb.last_host_change_count = initial;
            cb.backend = Some(backend);
        }
    }

    /// Check `NSPasteboard.changeCount` on focus/paste transitions (0 Hz polling).
    /// Returns `Ok(true)` if the host clipboard changed and a new Wayland
    /// `data_control` selection was published.
    pub fn sync_host_clipboard_to_wayland(&mut self) -> io::Result<bool> {
        let Some(dc_mgr) = self.globals.data_control_manager_id else {
            return Ok(false);
        };
        let (device_id, new_text, prev_source) = {
            let Some(cb) = self.clipboard.as_mut() else {
                return Ok(false);
            };
            let Some(backend) = cb.backend.as_ref() else {
                return Ok(false);
            };
            let count = backend.change_count();
            if count == cb.last_host_change_count {
                return Ok(false);
            }
            cb.last_host_change_count = count;
            let Some(text) = backend.read_utf8() else {
                return Ok(false);
            };
            (cb.device_id, text, cb.active_source_id.take())
        };

        if let Some(old_src) = prev_source {
            if let Some(cb) = self.clipboard.as_mut() {
                cb.retired_source_ids.insert(old_src);
            }
            let _ = self.conn.data_control_source_destroy(old_src);
        }

        let src_id = self.conn.data_control_create_data_source(dc_mgr)?;
        self.conn
            .data_control_source_offer(src_id, "text/plain;charset=utf-8")?;
        self.conn.data_control_source_offer(src_id, "text/plain")?;
        self.conn
            .data_control_device_set_selection(device_id, src_id)?;

        if let Some(cb) = self.clipboard.as_mut() {
            cb.active_source_id = Some(src_id);
            cb.awaiting_own_selection_echo = true;
            cb.offered_utf8 = Some(new_text);
        }
        Ok(true)
    }

    pub fn decoration_mode(&self, cg_window_id: u32) -> Option<DecorationMode> {
        self.surfaces.get(&cg_window_id).map(|s| s.decoration_mode)
    }

    /// Returns the CSD headerbar height in pixels for `cg_window_id` (`38` when
    /// extra decorations are enabled and rendering GNOME 50 Adwaita CSD while
    /// not fullscreen, `0` otherwise).
    pub fn csd_header_height(&self, cg_window_id: u32) -> i32 {
        self.surfaces.get(&cg_window_id).map_or(0, |s| {
            if self.surface_draws_proxy_csd(s) && !s.fullscreen {
                CSD_HEADER_HEIGHT
            } else {
                0
            }
        })
    }

    /// Number of times the CSD buffer has been painted for `cg_window_id`.
    pub fn csd_paint_count(&self, cg_window_id: u32) -> u64 {
        self.surfaces
            .get(&cg_window_id)
            .map_or(0, |s| s.csd_paint_count)
    }

    pub fn render_mode(&self, cg_window_id: u32) -> Option<RenderMode> {
        self.surfaces.get(&cg_window_id).map(|s| s.render_mode)
    }

    pub fn has_live_capture_buffer(&self, cg_window_id: u32) -> bool {
        self.surfaces
            .get(&cg_window_id)
            .is_some_and(|s| s.active_capture_buffer.is_some())
    }

    pub fn attached_capture_frames(&self, cg_window_id: u32) -> u64 {
        self.surfaces
            .get(&cg_window_id)
            .map_or(0, |s| s.attached_capture_frames)
    }

    /// Return the primary compositor output's logical workspace size `(w, h)`
    /// (from `zxdg_output_v1.logical_size`, falling back to `wl_output.mode / scale`).
    pub fn primary_output_logical_size(&self) -> Option<(i32, i32)> {
        self.select_primary_output()
            .and_then(OutputMetrics::effective_logical_size)
    }

    /// Return the primary compositor output's scale factor (`mode / logical` or
    /// `wl_output.scale`).
    pub fn primary_output_scale(&self) -> Option<f64> {
        self.select_primary_output()
            .and_then(OutputMetrics::effective_scale)
    }

    /// Returns `true` once whenever `wl_output` / `zxdg_output_v1` reported a
    /// mode, logical-size, or scale change since the last check.
    pub fn take_output_metrics_changed(&mut self) -> bool {
        std::mem::replace(&mut self.output_metrics_changed, false)
    }

    fn select_primary_output(&self) -> Option<&OutputMetrics> {
        self.bound_outputs
            .iter()
            .filter(|(_, m)| m.effective_logical_size().is_some())
            .min_by_key(|&(id, m)| (m.origin != (0, 0), m.origin.0, m.origin.1, *id))
            .map(|(_, m)| m)
    }

    /// Return the proxy surface's current logical `(width, height)`.
    pub fn surface_logical_size(&self, cg_window_id: u32) -> Option<(i32, i32)> {
        self.surfaces.get(&cg_window_id).map(|s| (s.width, s.height))
    }

    /// Dynamically update resizability and min/max constraints for an existing
    /// proxy surface (e.g. when runtime AX/CGWindow clamping discovers a fixed-size
    /// macOS window or minimum/maximum bounds) and publish them immediately via
    /// `xdg_toplevel.set_min_size` / `set_max_size`.
    pub fn update_size_constraints(
        &mut self,
        cg_window_id: u32,
        constraints: ProxySizeConstraints,
        fixed_content_width: i32,
        fixed_content_height: i32,
    ) -> io::Result<()> {
        let wl_surface_id = {
            let Some(surf) = self.surfaces.get_mut(&cg_window_id) else {
                return Ok(());
            };
            let has_proxy_csd_chrome = self.decorations_enabled
                && surf.decoration_mode == DecorationMode::ClientSide
                && !surf.fullscreen;
            surf.resizable = constraints.resizable;
            surf.min_size = constraints.min_size;
            surf.max_size = constraints.max_size;
            let cw = fixed_content_width.max(1);
            let ch = fixed_content_height.max(1);
            surf.fixed_width = cw;
            surf.fixed_height = if has_proxy_csd_chrome {
                ch.saturating_add(CSD_HEADER_HEIGHT)
            } else {
                ch
            };
            if !surf.resizable {
                surf.width = cw;
                surf.height = if has_proxy_csd_chrome
                    && surf.render_mode == RenderMode::NoRenderPlane
                {
                    surf.fixed_height
                } else {
                    ch
                };
                surf.maximized = false;
                surf.fullscreen = false;
            }
            surf.wl_surface_id
        };
        self.apply_size_constraints(cg_window_id)?;
        self.conn.surface_commit(wl_surface_id)?;
        Ok(())
    }

    fn compute_wire_size_constraints(
        &self,
        surf: &ProxySurface,
    ) -> ((i32, i32), (i32, i32)) {
        let has_proxy_csd_chrome = self.decorations_enabled
            && surf.decoration_mode == DecorationMode::ClientSide
            && !surf.fullscreen;
        let csd_h = if has_proxy_csd_chrome && surf.render_mode == RenderMode::NoRenderPlane {
            CSD_HEADER_HEIGHT
        } else {
            0
        };
        if !surf.resizable {
            let fixed_h = if has_proxy_csd_chrome && surf.render_mode == RenderMode::ZeroCopyScreenRecord {
                (surf.fixed_height - CSD_HEADER_HEIGHT).max(1)
            } else {
                surf.fixed_height.max(1)
            };
            let fixed = (surf.fixed_width.max(1), fixed_h);
            return (fixed, fixed);
        }
        let min = match surf.min_size {
            Some((mw, mh)) => (
                mw.max(0),
                if mh > 0 { mh.saturating_add(csd_h) } else { 0 },
            ),
            None => (0, 0),
        };
        let max = match surf.max_size {
            Some((mw, mh)) => {
                let raw_w = mw.max(0);
                let raw_h = if mh > 0 { mh.saturating_add(csd_h) } else { 0 };
                let clamped_w = if raw_w > 0 && min.0 > 0 {
                    raw_w.max(min.0)
                } else {
                    raw_w
                };
                let clamped_h = if raw_h > 0 && min.1 > 0 {
                    raw_h.max(min.1)
                } else {
                    raw_h
                };
                (clamped_w, clamped_h)
            }
            None => (0, 0),
        };
        (min, max)
    }

    fn apply_size_constraints(&mut self, cg_window_id: u32) -> io::Result<()> {
        let Some(surf) = self.surfaces.get(&cg_window_id) else {
            return Ok(());
        };
        let toplevel_id = surf.xdg_toplevel_id;
        let ((min_w, min_h), (max_w, max_h)) = self.compute_wire_size_constraints(surf);
        self.conn.xdg_toplevel_set_min_size(toplevel_id, min_w, min_h)?;
        self.conn.xdg_toplevel_set_max_size(toplevel_id, max_w, max_h)?;
        Ok(())
    }

    /// Create one `wl_surface` + `xdg_surface` + `xdg_toplevel` proxy.
    ///
    /// - Requests `server_side` decoration when `zxdg_decoration_manager_v1` is
    ///   available (KWin 6 Breeze frames).
    /// - Falls back to lightweight 38px Adwaita CSD when absent (GNOME 50 / Mutter).
    /// - Starts strictly in [`RenderMode::NoRenderPlane`] with `#010201` sentinel fill.
    pub fn create_window(
        &mut self,
        cg_window_id: u32,
        app_id: &str,
        title: &str,
        initial_width: i32,
        initial_height: i32,
    ) -> io::Result<()> {
        self.create_window_with_constraints(
            cg_window_id,
            app_id,
            title,
            initial_width,
            initial_height,
            ProxySizeConstraints::default(),
        )
    }

    /// Create one `wl_surface` + `xdg_surface` + `xdg_toplevel` proxy and
    /// immediately publish its `xdg_toplevel.set_min_size` / `set_max_size`
    /// constraints before the initial `wl_surface.commit()`.
    pub fn create_window_with_constraints(
        &mut self,
        cg_window_id: u32,
        app_id: &str,
        title: &str,
        initial_width: i32,
        initial_height: i32,
        constraints: ProxySizeConstraints,
    ) -> io::Result<()> {
        if self.surfaces.contains_key(&cg_window_id) {
            return Ok(());
        }

        let width = initial_width.max(1);
        let height = initial_height.max(1);

        let wl_surface_id = self.conn.compositor_create_surface(self.globals.compositor_id)?;
        let viewport_id = match self.globals.viewporter_id {
            Some(vp) => Some(self.conn.viewporter_get_viewport(vp, wl_surface_id)?),
            None => None,
        };

        // NULL input region (0) = full surface accepts input for WM hit-testing and CSD controls.
        self.conn.surface_set_input_region(wl_surface_id, 0)?;

        let xdg_surface_id = self
            .conn
            .xdg_wm_base_get_surface(self.globals.xdg_wm_base_id, wl_surface_id)?;
        let xdg_toplevel_id = self.conn.xdg_surface_get_toplevel(xdg_surface_id)?;
        self.conn.xdg_toplevel_set_app_id(xdg_toplevel_id, app_id)?;
        self.conn.xdg_toplevel_set_title(xdg_toplevel_id, title)?;

        let (decoration_id, decoration_mode) =
            if let Some(dec_mgr) = self.globals.xdg_decoration_manager_id {
                let dec_id = self
                    .conn
                    .xdg_decoration_get_toplevel_decoration(dec_mgr, xdg_toplevel_id)?;
                let (wire_mode, mode) = if self.decorations_enabled {
                    (
                        opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE,
                        DecorationMode::ServerSide,
                    )
                } else {
                    (
                        opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE,
                        DecorationMode::ClientSide,
                    )
                };
                self.conn
                    .xdg_toplevel_decoration_set_mode(dec_id, wire_mode)?;
                self.decoration_to_cg.insert(dec_id, cg_window_id);
                (Some(dec_id), mode)
            } else {
                (None, DecorationMode::ClientSide)
            };

        let proxy_surface = ProxySurface {
            wl_surface_id,
            xdg_surface_id,
            xdg_toplevel_id,
            viewport_id,
            decoration_id,
            decoration_mode,
            appmenu_id: None,
            host_pid: 0,
            title: title.to_string(),
            width,
            height,
            resizable: constraints.resizable,
            min_size: constraints.min_size,
            max_size: constraints.max_size,
            fixed_width: width,
            fixed_height: height,
            activated: false,
            maximized: false,
            fullscreen: false,
            hovered_button: None,
            pressed_button: None,
            configured: false,
            pending_configure: None,
            render_mode: RenderMode::NoRenderPlane,
            active_csd_buffer: None,
            last_csd_paint: None,
            csd_paint_count: 0,
            active_capture_buffer: None,
            attached_capture_frames: 0,
        };
        let ((min_w, min_h), (max_w, max_h)) = self.compute_wire_size_constraints(&proxy_surface);
        self.conn
            .xdg_toplevel_set_min_size(xdg_toplevel_id, min_w, min_h)?;
        self.conn
            .xdg_toplevel_set_max_size(xdg_toplevel_id, max_w, max_h)?;

        // Initial role commit without a buffer per xdg-shell specification.
        self.conn.surface_commit(wl_surface_id)?;

        self.wl_surface_to_cg.insert(wl_surface_id, cg_window_id);
        self.xdg_surface_to_cg.insert(xdg_surface_id, cg_window_id);
        self.xdg_toplevel_to_cg.insert(xdg_toplevel_id, cg_window_id);
        self.surfaces.insert(cg_window_id, proxy_surface);
        Ok(())
    }

    pub fn update_title(&mut self, cg_window_id: u32, title: &str) -> io::Result<()> {
        let should_repaint_csd = if let Some(surface) = self.surfaces.get_mut(&cg_window_id) {
            if surface.title == title {
                return Ok(());
            }
            surface.title = title.to_string();
            self.conn
                .xdg_toplevel_set_title(surface.xdg_toplevel_id, title)?;
            surface.configured
                && surface.render_mode == RenderMode::NoRenderPlane
                && self.decorations_enabled
                && surface.decoration_mode == DecorationMode::ClientSide
        } else {
            false
        };
        if should_repaint_csd {
            self.commit_no_render_plane(cg_window_id)?;
        }
        Ok(())
    }

    pub fn set_minimized(&mut self, cg_window_id: u32) -> io::Result<()> {
        if let Some(surface) = self.surfaces.get(&cg_window_id) {
            self.conn
                .xdg_toplevel_set_minimized(surface.xdg_toplevel_id)?;
        }
        Ok(())
    }

    fn set_opaque_rect(&mut self, wl_surface_id: u32, x: i32, y: i32, w: i32, h: i32) -> io::Result<()> {
        let reg = self.conn.compositor_create_region(self.globals.compositor_id)?;
        if w > 0 && h > 0 {
            self.conn.region_add(reg, x, y, w, h)?;
        }
        self.conn.surface_set_opaque_region(wl_surface_id, reg)?;
        self.conn.region_destroy(reg)
    }

    /// Commit the normal-mode surface buffer for `cg_window_id`:
    /// - In `DecorationMode::ServerSide` (KWin 6): attaches the 1x1 `#010201`
    ///   sentinel buffer scaled via `wp_viewport` (zero GPU plane pixels).
    /// - In `DecorationMode::ClientSide` (GNOME 50 / Mutter): paints the 38px
    ///   Adwaita CSD headerbar + `#010201` sentinel content area ONLY when
    ///   title, focus, hover, maximized/fullscreen, or size actually changed.
    pub fn commit_no_render_plane(&mut self, cg_window_id: u32) -> io::Result<()> {
        let (wl_surface_id, xdg_surface_id, viewport_id, mode, paint_state, needs_csd_repaint) = {
            let Some(surface) = self.surfaces.get_mut(&cg_window_id) else {
                return Ok(());
            };
            let w = surface.width.max(1);
            let h = surface.height.max(1);
            surface.render_mode = RenderMode::NoRenderPlane;
            let state = CsdPaintState {
                width: w,
                height: h,
                title: surface.title.clone(),
                focused: surface.activated,
                maximized: surface.maximized,
                fullscreen: surface.fullscreen,
                hovered: surface.hovered_button,
            };
            let dirty = surface.active_csd_buffer.is_none()
                || surface.last_csd_paint.as_ref() != Some(&state);
            (
                surface.wl_surface_id,
                surface.xdg_surface_id,
                surface.viewport_id,
                surface.decoration_mode,
                state,
                dirty,
            )
        };

        let w = paint_state.width.clamp(1, crate::csd::MAX_CSD_SURFACE_DIM);
        let h = paint_state.height.clamp(1, crate::csd::MAX_CSD_SURFACE_DIM);

        if self.decorations_enabled && mode == DecorationMode::ClientSide {
            if !needs_csd_repaint {
                return Ok(());
            }
            let bytes = render_adwaita_csd_argb8888(&paint_state);
            let stride = w
                .checked_mul(4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "CSD stride overflow"))?;
            let pool_size = i32::try_from(bytes.len()).map_err(|_| {
                io::Error::new(io::ErrorKind::InvalidInput, "CSD buffer exceeds wl_shm i32 size")
            })?;
            let fd = create_shm_fd_with_bytes(&bytes)?;
            let pool_id = self.conn.shm_create_pool(
                self.globals.shm_id,
                fd.as_raw_fd(),
                pool_size,
            )?;
            let buf_id = self.conn.shm_pool_create_buffer(
                pool_id,
                0,
                w,
                h,
                stride,
                opcodes::WL_SHM_FORMAT_ARGB8888,
            )?;

            if let Some(vp) = viewport_id {
                self.conn.viewport_set_destination(vp, w, h)?;
            }
            let corner_r = if paint_state.maximized || paint_state.fullscreen {
                0
            } else {
                CSD_CORNER_RADIUS.min(w / 2).min(h / 2)
            };
            self.set_opaque_rect(wl_surface_id, 0, corner_r, w, (h - corner_r).max(0))?;
            self.conn
                .xdg_surface_set_window_geometry(xdg_surface_id, 0, 0, w, h)?;
            self.conn.surface_attach(wl_surface_id, buf_id, 0, 0)?;
            self.conn.surface_damage(wl_surface_id, 0, 0, w, h)?;
            self.conn.surface_commit(wl_surface_id)?;

            let new_csd = CsdShmBuffer {
                buffer_id: buf_id,
                shm_pool_id: pool_id,
                _shm_fd: fd,
            };
            if let Some(surface) = self.surfaces.get_mut(&cg_window_id) {
                if let Some(prev) = surface.active_csd_buffer.replace(new_csd) {
                    self.retired_buffers.insert(
                        prev.buffer_id,
                        LiveCaptureBuffer {
                            buffer_id: prev.buffer_id,
                            shm_pool_id: Some(prev.shm_pool_id),
                            _backing_fd: Some(prev._shm_fd),
                        },
                    );
                }
                surface.last_csd_paint = Some(paint_state);
                surface.csd_paint_count += 1;
            }
        } else {
            // Drop any prior CSD shm buffer if switched to SSD or extra decorations disabled.
            if let Some(old_csd) = self
                .surfaces
                .get_mut(&cg_window_id)
                .and_then(|s| s.active_csd_buffer.take())
            {
                let _ = self.conn.buffer_destroy(old_csd.buffer_id);
                let _ = self.conn.shm_pool_destroy(old_csd.shm_pool_id);
            }
            if let Some(vp) = viewport_id {
                self.conn.viewport_set_destination(vp, w, h)?;
            }
            self.set_opaque_rect(wl_surface_id, 0, 0, w, h)?;
            self.conn
                .xdg_surface_set_window_geometry(xdg_surface_id, 0, 0, w, h)?;
            self.conn
                .surface_attach(wl_surface_id, self.sentinel_backing.buffer_id, 0, 0)?;
            self.conn.surface_damage(wl_surface_id, 0, 0, w, h)?;
            self.conn.surface_commit(wl_surface_id)?;
        }
        Ok(())
    }

    pub(crate) fn ready_for_capture(&self, id: u32) -> bool {
        self.surfaces.get(&id).is_some_and(|s| s.configured)
    }

    /// Attach a completed frame after the initial xdg_surface.configure.
    pub fn attach_capture_frame(&mut self, frame: CapturedFrame) -> io::Result<()> {
        let Some(surface) = self.surfaces.get(&frame.cg_window_id) else {
            return Ok(());
        };
        let wl_surface_id = surface.wl_surface_id;
        let xdg_surface_id = surface.xdg_surface_id;
        let viewport_id = surface.viewport_id;

        let (live_buf, w, h) = match frame.buffer {
            CaptureBuffer::DmabufFd {
                fd,
                width,
                height,
                stride,
                format,
                modifier,
            } => {
                if let Some(dmabuf_id) = self.globals.dmabuf_id
                    && self.globals.dmabuf_version >= 2
                {
                    let params = self.conn.dmabuf_create_params(dmabuf_id)?;
                    self.conn.dmabuf_params_add(
                        params,
                        fd.as_raw_fd(),
                        0,
                        0,
                        stride.max(4) as u32,
                        modifier,
                    )?;
                    let buf_id = self.conn.dmabuf_params_create_immed(
                        params,
                        width.max(1),
                        height.max(1),
                        format,
                        0,
                    )?;
                    self.conn.dmabuf_params_destroy(params)?;
                    (
                        LiveCaptureBuffer {
                            buffer_id: buf_id,
                            shm_pool_id: None,
                            _backing_fd: Some(fd),
                        },
                        width.max(1),
                        height.max(1),
                    )
                } else {
                    let w = width.max(1);
                    let h = height.max(1);
                    let min_stride = w.checked_mul(4).ok_or(io::ErrorKind::InvalidInput)?;
                    if stride < min_stride {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "capture dmabuf fallback stride < width * 4",
                        ));
                    }
                    let size = stride.checked_mul(h).ok_or(io::ErrorKind::InvalidInput)?;
                    let pool = self
                        .conn
                        .shm_create_pool(self.globals.shm_id, fd.as_raw_fd(), size)?;
                    let buf_id = self.conn.shm_pool_create_buffer(
                        pool,
                        0,
                        w,
                        h,
                        stride,
                        opcodes::WL_SHM_FORMAT_ARGB8888,
                    )?;
                    (
                        LiveCaptureBuffer {
                            buffer_id: buf_id,
                            shm_pool_id: Some(pool),
                            _backing_fd: Some(fd),
                        },
                        w,
                        h,
                    )
                }
            }
            CaptureBuffer::ShmFd {
                fd,
                offset,
                width,
                height,
                stride,
                format,
            } => {
                if offset < 0 || width <= 0 || height <= 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid capture shm buffer dimensions or offset",
                    ));
                }
                let min_stride = width.checked_mul(4).ok_or(io::ErrorKind::InvalidInput)?;
                if stride < min_stride {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "capture shm stride < width * 4",
                    ));
                }
                let size = stride
                    .checked_mul(height)
                    .and_then(|bytes| bytes.checked_add(offset))
                    .filter(|&total| total > 0)
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let pool = self
                    .conn
                    .shm_create_pool(self.globals.shm_id, fd.as_raw_fd(), size)?;
                let buf_id = self.conn.shm_pool_create_buffer(
                    pool,
                    offset,
                    width,
                    height,
                    stride,
                    format,
                )?;
                (
                    LiveCaptureBuffer {
                        buffer_id: buf_id,
                        shm_pool_id: Some(pool),
                        _backing_fd: Some(fd),
                    },
                    width,
                    height,
                )
            }
            CaptureBuffer::Iosurface {
                width,
                height,
                stride,
                pixel_format,
                prime_fd,
                #[cfg(target_os = "macos")]
                lease,
                ..
            } => {
                let (Some(fd), Some(dmabuf)) = (prime_fd, self.globals.dmabuf_id) else {
                    return Err(io::Error::from(io::ErrorKind::Unsupported));
                };
                if self.globals.dmabuf_version < 2
                    || pixel_format != u32::from_be_bytes(*b"BGRA")
                    || width <= 0
                    || height <= 0
                    || stride / 4 < width
                {
                    return Err(io::Error::from(io::ErrorKind::Unsupported));
                }
                const DRM_FORMAT_ARGB8888: u32 = u32::from_le_bytes(*b"AR24");
                const DRM_FORMAT_MOD_LINEAR: u64 = 0;
                let params = self.conn.dmabuf_create_params(dmabuf)?;
                self.conn.dmabuf_params_add(
                    params,
                    fd.as_raw_fd(),
                    0,
                    0,
                    stride as u32,
                    DRM_FORMAT_MOD_LINEAR,
                )?;
                let buffer_id = self.conn.dmabuf_params_create_immed(
                    params,
                    width,
                    height,
                    DRM_FORMAT_ARGB8888,
                    0,
                )?;
                self.conn.dmabuf_params_destroy(params)?;
                #[cfg(target_os = "macos")]
                self.leases.insert(buffer_id, lease);
                (
                    LiveCaptureBuffer {
                        buffer_id,
                        shm_pool_id: None,
                        _backing_fd: Some(fd),
                    },
                    width,
                    height,
                )
            }
        };

        let (dest_w, dest_h, entering_capture) = match self.surfaces.get(&frame.cg_window_id) {
            Some(s) if viewport_id.is_some() && s.configured && s.width > 0 && s.height > 0 => {
                let entering = s.render_mode != RenderMode::ZeroCopyScreenRecord;
                // Zero-copy capture frames contain only the native macOS window pixels
                // (no 38px proxy CSD headerbar). Subtract CSD_HEADER_HEIGHT strictly ONCE
                // on the NoRenderPlane -> ZeroCopyScreenRecord transition so subsequent
                // frames and Mutter xdg_toplevel.configure echoes never shrink repeatedly.
                let csd_h = if entering && self.surface_draws_proxy_csd(s) && !s.fullscreen {
                    CSD_HEADER_HEIGHT
                } else {
                    0
                };
                (s.width, (s.height - csd_h).max(1), entering)
            }
            Some(s) => (w, h, s.render_mode != RenderMode::ZeroCopyScreenRecord),
            None => (w, h, false),
        };
        if entering_capture {
            let old_csd = if let Some(surface) = self.surfaces.get_mut(&frame.cg_window_id) {
                surface.render_mode = RenderMode::ZeroCopyScreenRecord;
                surface.width = dest_w;
                surface.height = dest_h;
                surface.hovered_button = None;
                surface.pressed_button = None;
                surface.active_csd_buffer.take()
            } else {
                None
            };
            if let Some(csd_buf) = old_csd {
                self.retired_buffers.insert(
                    csd_buf.buffer_id,
                    LiveCaptureBuffer {
                        buffer_id: csd_buf.buffer_id,
                        shm_pool_id: Some(csd_buf.shm_pool_id),
                        _backing_fd: Some(csd_buf._shm_fd),
                    },
                );
            }
            self.apply_size_constraints(frame.cg_window_id)?;
        }
        if let Some(vp) = viewport_id {
            self.conn.viewport_set_destination(vp, dest_w, dest_h)?;
        }
        // Clear any prior NoRenderPlane opaque region so Mutter respects macOS
        // rounded window corners (alpha == 0) cleanly without corner artifacts.
        self.set_opaque_rect(wl_surface_id, 0, 0, 0, 0)?;
        self.conn
            .xdg_surface_set_window_geometry(xdg_surface_id, 0, 0, dest_w, dest_h)?;
        self.conn
            .surface_attach(wl_surface_id, live_buf.buffer_id, 0, 0)?;
        self.conn.surface_damage(wl_surface_id, 0, 0, dest_w, dest_h)?;
        self.conn.surface_commit(wl_surface_id)?;

        let surface = self
            .surfaces
            .get_mut(&frame.cg_window_id)
            .ok_or(io::ErrorKind::NotFound)?;
        surface.render_mode = RenderMode::ZeroCopyScreenRecord;
        surface.width = dest_w;
        surface.height = dest_h;
        surface.attached_capture_frames += 1;
        if let Some(prev) = surface.active_capture_buffer.replace(live_buf) {
            self.retired_buffers.insert(prev.buffer_id, prev);
        }
        Ok(())
    }

    /// Immediately drop any live capture buffer and revert the proxy surface to
    /// [`RenderMode::NoRenderPlane`] (sentinel `#010201` / CSD).
    pub fn revert_to_no_render_plane(&mut self, cg_window_id: u32) -> io::Result<()> {
        let (prev, was_capture) = match self.surfaces.get_mut(&cg_window_id) {
            Some(s) => {
                let was_capture = s.render_mode == RenderMode::ZeroCopyScreenRecord;
                s.render_mode = RenderMode::NoRenderPlane;
                if was_capture
                    && self.decorations_enabled
                    && s.decoration_mode == DecorationMode::ClientSide
                    && !s.fullscreen
                {
                    s.height = if !s.resizable {
                        s.fixed_height
                    } else {
                        s.height.saturating_add(CSD_HEADER_HEIGHT)
                    };
                }
                // Force CSD re-attach when reverting from capture frames.
                s.last_csd_paint = None;
                (s.active_capture_buffer.take(), was_capture)
            }
            None => return Ok(()),
        };
        if was_capture {
            self.apply_size_constraints(cg_window_id)?;
        }
        self.commit_no_render_plane(cg_window_id)?;
        if let Some(buf) = prev {
            self.retire_capture(buf);
        }
        Ok(())
    }

    fn retire_capture(&mut self, buf: LiveCaptureBuffer) {
        #[cfg(target_os = "macos")]
        if self.leases.contains_key(&buf.buffer_id) {
            self.retired_buffers.insert(buf.buffer_id, buf);
            return;
        }
        let _ = self.conn.buffer_destroy(buf.buffer_id);
        if let Some(pool) = buf.shm_pool_id {
            let _ = self.conn.shm_pool_destroy(pool);
        }
    }

    /// Destroy all Wayland resources for a tracked macOS window.
    pub fn destroy_window(&mut self, cg_window_id: u32) -> io::Result<()> {
        let Some(surface) = self.surfaces.remove(&cg_window_id) else {
            return Ok(());
        };
        self.wl_surface_to_cg.remove(&surface.wl_surface_id);
        self.xdg_surface_to_cg.remove(&surface.xdg_surface_id);
        self.xdg_toplevel_to_cg.remove(&surface.xdg_toplevel_id);
        if let Some(dec_id) = surface.decoration_id {
            self.decoration_to_cg.remove(&dec_id);
            let _ = self.conn.xdg_toplevel_decoration_destroy(dec_id);
        }
        if let Some(appmenu_id) = surface.appmenu_id {
            let _ = self.conn.appmenu_release(appmenu_id);
        }
        if let Some(csd_buf) = surface.active_csd_buffer {
            let _ = self.conn.buffer_destroy(csd_buf.buffer_id);
            let _ = self.conn.shm_pool_destroy(csd_buf.shm_pool_id);
        }
        if let Some(buf) = surface.active_capture_buffer {
            self.retire_capture(buf);
        }
        self.input_targets.remove(&cg_window_id);
        self.mouse_state.clear_window(cg_window_id);
        if self
            .last_titlebar_click
            .is_some_and(|(wid, _, _, _, _)| wid == cg_window_id)
        {
            self.last_titlebar_click = None;
        }
        if self.titlebar_press_suppressed == Some(cg_window_id) {
            self.titlebar_press_suppressed = None;
        }
        let _ = self.conn.xdg_toplevel_destroy(surface.xdg_toplevel_id);
        let _ = self.conn.xdg_surface_destroy(surface.xdg_surface_id);
        if let Some(vp) = surface.viewport_id {
            let _ = self.conn.viewport_destroy(vp);
        }
        let _ = self.conn.surface_destroy(surface.wl_surface_id);
        Ok(())
    }

    fn update_csd_hover(&mut self, cg_window_id: u32, x: f64, y: f64) -> io::Result<()> {
        let hovered_changed = if let Some(surf) = self.surfaces.get_mut(&cg_window_id) {
            if !self.decorations_enabled || surf.decoration_mode != DecorationMode::ClientSide {
                false
            } else {
                let next_hover = match hit_test_csd(
                    surf.width,
                    surf.height,
                    x,
                    y,
                    surf.maximized,
                    surf.fullscreen,
                ) {
                    CsdHitZone::Button(b) => Some(b),
                    _ => None,
                };
                if surf.hovered_button != next_hover {
                    surf.hovered_button = next_hover;
                    surf.configured && surf.render_mode == RenderMode::NoRenderPlane
                } else {
                    false
                }
            }
        } else {
            false
        };
        if hovered_changed {
            self.commit_no_render_plane(cg_window_id)?;
        }
        Ok(())
    }

    fn handle_pointer_button(
        &mut self,
        serial: u32,
        button: u32,
        state: u32,
        out: &mut Vec<ProxyEvent>,
    ) -> io::Result<()> {
        if button != opcodes::WL_POINTER_BUTTON_LEFT {
            return Ok(());
        }
        let Some(wl_surface_id) = self.pointer_surface_id else {
            return Ok(());
        };
        let Some(&cg_id) = self.wl_surface_to_cg.get(&wl_surface_id) else {
            return Ok(());
        };
        let (mode, toplevel_id, w, h, resizable, maximized, fullscreen, prev_pressed) = {
            let Some(surf) = self.surfaces.get(&cg_id) else {
                return Ok(());
            };
            (
                surf.decoration_mode,
                surf.xdg_toplevel_id,
                surf.width,
                surf.height,
                surf.resizable,
                surf.maximized,
                surf.fullscreen,
                surf.pressed_button,
            )
        };
        if !self.decorations_enabled || mode != DecorationMode::ClientSide {
            return Ok(());
        }

        let zone = hit_test_csd(w, h, self.pointer_x, self.pointer_y, maximized, fullscreen);
        if state == opcodes::WL_POINTER_BUTTON_STATE_PRESSED {
            match zone {
                CsdHitZone::Button(btn) => {
                    if let Some(surf) = self.surfaces.get_mut(&cg_id) {
                        surf.pressed_button = Some(btn);
                    }
                }
                CsdHitZone::TitlebarDrag => {
                    if let Some(seat_id) = self.globals.seat_id {
                        self.conn.xdg_toplevel_move(toplevel_id, seat_id, serial)?;
                    }
                }
                CsdHitZone::ResizeEdge(edges) => {
                    if resizable && let Some(seat_id) = self.globals.seat_id {
                        self.conn
                            .xdg_toplevel_resize(toplevel_id, seat_id, serial, edges)?;
                    }
                }
                CsdHitZone::Content => {}
            }
        } else if state == opcodes::WL_POINTER_BUTTON_STATE_RELEASED {
            if let Some(surf) = self.surfaces.get_mut(&cg_id) {
                surf.pressed_button = None;
            }
            if let (Some(pressed), CsdHitZone::Button(released)) = (prev_pressed, zone)
                && pressed == released
            {
                match released {
                    CsdButton::Minimize => {
                        self.conn.xdg_toplevel_set_minimized(toplevel_id)?;
                    }
                    CsdButton::Maximize => {
                        if resizable {
                            if maximized {
                                self.conn.xdg_toplevel_unset_maximized(toplevel_id)?;
                            } else {
                                self.conn.xdg_toplevel_set_maximized(toplevel_id)?;
                            }
                        }
                    }
                    CsdButton::Close => {
                        out.push(ProxyEvent::CloseRequested {
                            cg_window_id: cg_id,
                        });
                    }
                }
            }
        }
        Ok(())
    }

    fn handle_data_control_selection(&mut self, offer_id: u32) -> io::Result<()> {
        if offer_id == 0 {
            return Ok(());
        }
        let chosen_mime = {
            let Some(cb) = self.clipboard.as_mut() else {
                return Ok(());
            };
            let mimes = cb.pending_offers.remove(&offer_id).unwrap_or_default();
            // Skip our own selection echo so we don't call `receive()` on our
            // own source and stall synchronously waiting for ourselves to reply.
            // Compositors (e.g. KWin XWayland clipboard bridge) may attach
            // legacy X11 aliases (`UTF8_STRING`, `STRING`) alongside our two
            // offered MIME types, so check subset containment rather than exact
            // length equality.
            if cb.active_source_id.is_some()
                && cb.awaiting_own_selection_echo
                && mimes.iter().any(|m| m == "text/plain;charset=utf-8")
                && mimes.iter().any(|m| m == "text/plain")
            {
                cb.awaiting_own_selection_echo = false;
                None
            } else if mimes.iter().any(|m| m == "text/plain;charset=utf-8") {
                Some("text/plain;charset=utf-8".to_string())
            } else if mimes.iter().any(|m| m == "text/plain") {
                Some("text/plain".to_string())
            } else {
                None
            }
        };

        let Some(mime) = chosen_mime else {
            let _ = self.conn.data_control_offer_destroy(offer_id);
            return Ok(());
        };

        let Ok((read_fd, write_fd)) = io::pipe() else {
            let _ = self.conn.data_control_offer_destroy(offer_id);
            return Ok(());
        };
        wc_unix_ipc::set_nonblocking(read_fd.as_fd(), true)?;

        self.conn
            .data_control_offer_receive(offer_id, &mime, write_fd.as_raw_fd())?;
        drop(write_fd);
        // Wait up to 500ms for a busy Wayland clipboard owner (e.g. plasmashell
        // Klipper during startup) to start writing, then drain until EOF with a
        // 200ms per-chunk idle timeout so we don't prematurely close the pipe
        // and trigger `QWaylandDataSource: peer closed pipe`.
        let mut collected = Vec::new();
        let mut entries = [wc_unix_ipc::PollEntry::new(read_fd.as_fd(), libc::POLLIN)];
        let mut buf = [0u8; 4096];
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(500);
        loop {
            let now = std::time::Instant::now();
            let timeout_ms = if collected.is_empty() {
                let Some(rem) = deadline.checked_duration_since(now) else {
                    break;
                };
                rem.as_millis().clamp(1, 500) as i32
            } else {
                200
            };
            match wc_unix_ipc::poll_fds(&mut entries, timeout_ms) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => break,
            }
            match (&read_fd).read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    collected.extend_from_slice(&buf[..n]);
                    if collected.len() >= 1024 * 1024 {
                        break;
                    }
                }
                Err(e)
                    if e.kind() == io::ErrorKind::WouldBlock
                        || e.kind() == io::ErrorKind::Interrupted =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        let _ = self.conn.data_control_offer_destroy(offer_id);

        if !collected.is_empty()
            && let Ok(text) = String::from_utf8(collected)
            && let Some(cb) = self.clipboard.as_mut()
            && cb.offered_utf8.as_deref() != Some(text.as_str())
            && let Some(backend) = cb.backend.as_mut()
        {
            cb.last_host_change_count = backend.write_utf8(&text);
            cb.offered_utf8 = Some(text);
        }
        Ok(())
    }

    /// Handle a left-button press/release on a native macOS window when extra
    /// compositor decorations are disabled (`!self.decorations_enabled`).
    ///
    /// Returns `Ok(true)` if the event was consumed as a native titlebar
    /// `xdg_toplevel.move`, double-click maximize toggle, or matching release
    /// (so no conflicting synthetic mouse click should be posted to macOS).
    fn try_handle_native_macos_titlebar_button<F>(
        &mut self,
        serial: u32,
        time: u32,
        button: u32,
        state: u32,
        is_draggable_titlebar: &mut F,
    ) -> io::Result<bool>
    where
        F: FnMut(u32, i32, f64, f64) -> bool,
    {
        if button != opcodes::WL_POINTER_BUTTON_LEFT {
            return Ok(false);
        }
        if state == opcodes::WL_POINTER_BUTTON_STATE_RELEASED {
            if self.titlebar_press_suppressed.take().is_some() {
                return Ok(true);
            }
            return Ok(false);
        }
        if state != opcodes::WL_POINTER_BUTTON_STATE_PRESSED {
            return Ok(false);
        }
        let Some(wl_surface_id) = self.pointer_surface_id else {
            return Ok(false);
        };
        let Some(&cg_id) = self.wl_surface_to_cg.get(&wl_surface_id) else {
            return Ok(false);
        };
        // Never interrupt an active content-area mouse drag.
        if self.mouse_state.dragging_window() == Some(cg_id) {
            return Ok(false);
        }
        let Some(surf) = self.surfaces.get(&cg_id) else {
            return Ok(false);
        };
        // Allow native macOS titlebar drag when extra compositor decorations are
        // disabled OR when GNOME ZeroCopyScreenRecord renders native macOS pixels
        // directly (without a proxy CSD headerbar or KWin SSD frame).
        let has_native_only_titlebar = !self.decorations_enabled
            || (surf.decoration_mode == DecorationMode::ClientSide
                && surf.render_mode == RenderMode::ZeroCopyScreenRecord);
        if !has_native_only_titlebar {
            return Ok(false);
        }
        let (toplevel_id, resizable, maximized, surf_host_pid, surf_sz) = (
            surf.xdg_toplevel_id,
            surf.resizable,
            surf.maximized,
            surf.host_pid,
            (surf.render_mode == RenderMode::ZeroCopyScreenRecord && surf.width > 0 && surf.height > 0)
                .then_some((surf.width, surf.height)),
        );
        let (host_pid, local_x, local_y) = match self.input_targets.get(&cg_id) {
            Some(&target) => {
                let (qx, qy) = input_map::surface_to_quartz_point_for_surface(
                    target,
                    surf_sz,
                    self.pointer_x,
                    self.pointer_y,
                );
                (
                    target.host_pid,
                    qx - target.quartz_rect.x,
                    qy - target.quartz_rect.y,
                )
            }
            None => (surf_host_pid, self.pointer_x, self.pointer_y),
        };
        // Fast reject outside the native macOS titlebar/toolbar band.
        if !local_x.is_finite()
            || !local_y.is_finite()
            || local_x < 0.0
            || !(0.0..=crate::macos_ax::MACOS_TITLEBAR_BAND_MAX_PT).contains(&local_y)
        {
            self.last_titlebar_click = None;
            return Ok(false);
        }
        if !is_draggable_titlebar(cg_id, host_pid, local_x, local_y) {
            self.last_titlebar_click = None;
            return Ok(false);
        }

        const DOUBLE_CLICK_MAX_MS: u32 = 400;
        const DOUBLE_CLICK_MAX_DIST_SQ: f64 = 16.0; // <= 4.0px
        let now = std::time::Instant::now();
        let is_double_click = self.last_titlebar_click.is_some_and(
            |(prev_wid, prev_x, prev_y, prev_time, prev_instant)| {
                if prev_wid != cg_id {
                    return false;
                }
                let dx = local_x - prev_x;
                let dy = local_y - prev_y;
                if dx * dx + dy * dy > DOUBLE_CLICK_MAX_DIST_SQ {
                    return false;
                }
                if prev_time != 0 || time != 0 {
                    time.wrapping_sub(prev_time) <= DOUBLE_CLICK_MAX_MS
                } else {
                    now.saturating_duration_since(prev_instant)
                        <= std::time::Duration::from_millis(u64::from(DOUBLE_CLICK_MAX_MS))
                }
            },
        );

        self.titlebar_press_suppressed = Some(cg_id);
        if is_double_click {
            self.last_titlebar_click = None;
            if resizable {
                if maximized {
                    self.conn.xdg_toplevel_unset_maximized(toplevel_id)?;
                } else {
                    self.conn.xdg_toplevel_set_maximized(toplevel_id)?;
                }
            }
        } else {
            self.last_titlebar_click = Some((cg_id, local_x, local_y, time, now));
            if let Some(seat_id) = self.globals.seat_id {
                self.conn.xdg_toplevel_move(toplevel_id, seat_id, serial)?;
            }
        }
        Ok(true)
    }

    /// Poll and dispatch any pending Wayland events from the compositor (non-blocking).
    pub fn poll_events(&mut self) -> io::Result<Vec<ProxyEvent>> {
        self.poll_events_with_titlebar_hit_test(|_, _, _, _| false)
    }

    /// Like [`Self::poll_events`], querying `is_draggable_titlebar(cg_window_id,
    /// host_pid, local_x, local_y)` on left-button presses when extra Linux
    /// decorations are disabled (`!decorations_enabled`) so draggable native
    /// macOS titlebar areas initiate `xdg_toplevel.move` (and double-click
    /// maximize toggle) cleanly while interactive macOS controls pass through.
    pub fn poll_events_with_titlebar_hit_test<F>(
        &mut self,
        is_draggable_titlebar: F,
    ) -> io::Result<Vec<ProxyEvent>>
    where
        F: FnMut(u32, i32, f64, f64) -> bool,
    {
        self.poll_events_with_hooks(is_draggable_titlebar, |_, _| {})
    }

    /// Like [`Self::poll_events_with_titlebar_hit_test`], also invoking
    /// `on_pointer_activate(cg_window_id, host_pid)` SYNCHRONOUSLY before
    /// dispatching `mouseDown` (`CGEventPostToPid`) on a hosted macOS window so
    /// the click always lands on an activated, raised macOS window.
    pub fn poll_events_with_hooks<F, A>(
        &mut self,
        is_draggable_titlebar: F,
        on_pointer_activate: A,
    ) -> io::Result<Vec<ProxyEvent>>
    where
        F: FnMut(u32, i32, f64, f64) -> bool,
        A: FnMut(u32, i32),
    {
        let mut hooks = ClosurePollHooks {
            titlebar: is_draggable_titlebar,
            activate: on_pointer_activate,
        };
        self.poll_events_with_hook_handler(&mut hooks)
    }

    /// Poll pending Wayland events using a shared mutable [`ProxyPollHooks`]
    /// implementation (avoids conflicting closure borrows when both hooks need
    /// access to the same macOS backend).
    pub fn poll_events_with_hook_handler<H: ProxyPollHooks>(
        &mut self,
        hooks: &mut H,
    ) -> io::Result<Vec<ProxyEvent>> {
        let messages = self.conn.drain_events_nonblocking()?;
        let mut out = Vec::new();
        let mut check_clipboard_on_focus = false;

        for msg in messages {
            if msg.object_id == WL_DISPLAY_ID && msg.opcode == opcodes::WL_DISPLAY_EVT_ERROR {
                let mut r = WireReader::new(&msg.payload);
                let obj = r.get_u32().unwrap_or(0);
                let code = r.get_u32().unwrap_or(0);
                let text = r.get_string().unwrap_or_default();
                return Err(io::Error::other(format!(
                    "Wayland wl_display error on obj {obj} code {code}: {text}"
                )));
            }
            if msg.object_id == WL_DISPLAY_ID && msg.opcode == opcodes::WL_DISPLAY_EVT_DELETE_ID {
                let mut r = WireReader::new(&msg.payload);
                if let Ok(deleted_id) = r.get_u32()
                    && let Some(cb) = self.clipboard.as_mut()
                {
                    cb.retired_source_ids.remove(&deleted_id);
                }
                continue;
            }

            if msg.object_id == self.registry_id && msg.opcode == opcodes::WL_REGISTRY_EVT_GLOBAL {
                let mut r = WireReader::new(&msg.payload);
                if let (Ok(name), Ok(iface), Ok(version)) =
                    (r.get_u32(), r.get_string(), r.get_u32())
                    && iface == "wl_output"
                {
                    let ver = version.min(4);
                    if let Ok(out_id) =
                        self.conn
                            .registry_bind(self.registry_id, name, "wl_output", ver)
                    {
                        let mut metrics = OutputMetrics::new(ver);
                        if let Some(xdg_mgr) = self.globals.xdg_output_manager_id {
                            let xdg_id = self.conn.alloc_id();
                            let mut w = WireWriter::new();
                            w.put_u32(xdg_id);
                            w.put_u32(out_id);
                            if self
                                .conn
                                .send(
                                    xdg_mgr,
                                    cosmic_opcodes::ZXDG_OUTPUT_MANAGER_GET_XDG_OUTPUT,
                                    &w.into_bytes(),
                                )
                                .is_ok()
                            {
                                metrics.xdg_output_id = Some(xdg_id);
                                self.xdg_output_to_wl_output.insert(xdg_id, out_id);
                            }
                        }
                        self.bound_outputs.insert(out_id, metrics);
                    }
                }
                continue;
            }

            if let Some(&wl_out_id) = self.xdg_output_to_wl_output.get(&msg.object_id) {
                if let Some(entry) = self.bound_outputs.get_mut(&wl_out_id) {
                    match msg.opcode {
                        cosmic_opcodes::ZXDG_OUTPUT_EVT_LOGICAL_POSITION => {
                            let mut r = WireReader::new(&msg.payload);
                            if let (Ok(x), Ok(y)) = (r.get_i32(), r.get_i32()) {
                                entry.origin = (x, y);
                            }
                        }
                        cosmic_opcodes::ZXDG_OUTPUT_EVT_LOGICAL_SIZE => {
                            let mut r = WireReader::new(&msg.payload);
                            if let (Ok(w), Ok(h)) = (r.get_i32(), r.get_i32())
                                && w > 0
                                && h > 0
                                && entry.logical_size != Some((w, h))
                            {
                                entry.logical_size = Some((w, h));
                                self.output_metrics_changed = true;
                            }
                        }
                        cosmic_opcodes::ZXDG_OUTPUT_EVT_DONE => {}
                        _ => {}
                    }
                }
                continue;
            }

            if let Some(entry) = self.bound_outputs.get_mut(&msg.object_id) {
                match msg.opcode {
                    cosmic_opcodes::WL_OUTPUT_EVT_GEOMETRY => {
                        let mut r = WireReader::new(&msg.payload);
                        if let (Ok(x), Ok(y)) = (r.get_i32(), r.get_i32()) {
                            entry.origin = (x, y);
                        }
                    }
                    cosmic_opcodes::WL_OUTPUT_EVT_MODE => {
                        let mut r = WireReader::new(&msg.payload);
                        if let (Ok(flags), Ok(w), Ok(h)) = (r.get_u32(), r.get_i32(), r.get_i32())
                            && (flags & cosmic_opcodes::WL_OUTPUT_MODE_CURRENT) != 0
                            && w > 0
                            && h > 0
                            && entry.mode_size != Some((w, h))
                        {
                            entry.mode_size = Some((w, h));
                            self.output_metrics_changed = true;
                        }
                    }
                    cosmic_opcodes::WL_OUTPUT_EVT_SCALE => {
                        let mut r = WireReader::new(&msg.payload);
                        if let Ok(factor) = r.get_i32()
                            && factor >= 1
                            && entry.int_scale != factor
                        {
                            entry.int_scale = factor;
                            self.output_metrics_changed = true;
                        }
                    }
                    cosmic_opcodes::WL_OUTPUT_EVT_DONE => {}
                    _ => {}
                }
                continue;
            }

            if Some(msg.object_id) == self.globals.foreign_toplevel_list_id {
                match msg.opcode {
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_EVT_TOPLEVEL => {
                        let mut r = WireReader::new(&msg.payload);
                        let foreign_id = r.get_u32()?;
                        let cosmic_id = if let Some(info_id) = self.globals.cosmic_toplevel_info_id
                            && self.globals.cosmic_toplevel_info_version >= 2
                        {
                            let cid = self.conn.alloc_id();
                            let mut w = WireWriter::new();
                            w.put_u32(cid);
                            w.put_u32(foreign_id);
                            self.conn.send(
                                info_id,
                                cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_GET_COSMIC_TOPLEVEL,
                                &w.into_bytes(),
                            )?;
                            self.cosmic_to_foreign.insert(cid, foreign_id);
                            Some(cid)
                        } else {
                            None
                        };
                        self.foreign_toplevels.insert(
                            foreign_id,
                            ForeignToplevelEntry {
                                cosmic_id,
                                ..ForeignToplevelEntry::default()
                            },
                        );
                    }
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_EVT_FINISHED => {}
                    _ => {}
                }
                continue;
            }

            if Some(msg.object_id) == self.globals.cosmic_toplevel_info_id {
                match msg.opcode {
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_TOPLEVEL => {
                        // v1 fallback if server only advertises version 1 without ext_foreign_toplevel_list_v1.
                        let mut r = WireReader::new(&msg.payload);
                        let cosmic_id = r.get_u32()?;
                        self.cosmic_to_foreign.insert(cosmic_id, cosmic_id);
                        self.foreign_toplevels.insert(
                            cosmic_id,
                            ForeignToplevelEntry {
                                cosmic_id: Some(cosmic_id),
                                ..ForeignToplevelEntry::default()
                            },
                        );
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_DONE => {
                        let mut dirty_ids: Vec<u32> = self
                            .foreign_toplevels
                            .iter()
                            .filter_map(|(&fid, e)| e.dirty.then_some(fid))
                            .collect();
                        dirty_ids.sort_unstable();
                        for fid in dirty_ids {
                            self.flush_foreign_toplevel(fid, &mut out);
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_FINISHED => {}
                    _ => {}
                }
                continue;
            }

            if Some(msg.object_id) == self.globals.cosmic_toplevel_manager_id {
                if msg.opcode == cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_EVT_CAPABILITIES {
                    let mut r = WireReader::new(&msg.payload);
                    if let Ok(arr) = r.get_array() {
                        self.cosmic_manager_caps = arr
                            .as_chunks::<4>()
                            .0
                            .iter()
                            .map(|&c| u32::from_le_bytes(c))
                            .collect();
                    }
                }
                continue;
            }

            if let Some(&foreign_id) = self.cosmic_to_foreign.get(&msg.object_id) {
                match msg.opcode {
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_CLOSED => {
                        self.close_foreign_toplevel(foreign_id, &mut out);
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_DONE => {
                        self.flush_foreign_toplevel(foreign_id, &mut out);
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_TITLE => {
                        let mut r = WireReader::new(&msg.payload);
                        let title = r.get_string()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_title = Some(title);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_APP_ID => {
                        let mut r = WireReader::new(&msg.payload);
                        let app_id = r.get_string()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_app_id = Some(app_id);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_OUTPUT_ENTER => {
                        let mut r = WireReader::new(&msg.payload);
                        let output_id = r.get_u32()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.entered_outputs.insert(output_id);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_OUTPUT_LEAVE => {
                        let mut r = WireReader::new(&msg.payload);
                        let output_id = r.get_u32()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.entered_outputs.remove(&output_id);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_WORKSPACE_ENTER
                    | cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_EXT_WORKSPACE_ENTER => {
                        let mut r = WireReader::new(&msg.payload);
                        let ws_id = r.get_u32()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.workspaces.insert(ws_id);
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_WORKSPACE_LEAVE
                    | cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_EXT_WORKSPACE_LEAVE => {
                        let mut r = WireReader::new(&msg.payload);
                        let ws_id = r.get_u32()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.workspaces.remove(&ws_id);
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE => {
                        let mut r = WireReader::new(&msg.payload);
                        let raw = r.get_array()?;
                        let states = decode_cosmic_toplevel_states(&raw);
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_states = Some(states);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_GEOMETRY => {
                        let (output_id, x, y, width, height) =
                            decode_cosmic_toplevel_geometry(&msg.payload)?;
                        let (ox, oy) = self
                            .bound_outputs
                            .get(&output_id)
                            .map_or((0, 0), |m| m.origin);
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_geometry =
                                Some((x.saturating_add(ox), y.saturating_add(oy), width, height));
                            entry.dirty = true;
                        }
                    }
                    _ => {}
                }
                continue;
            }

            if self.foreign_toplevels.contains_key(&msg.object_id) {
                let foreign_id = msg.object_id;
                match msg.opcode {
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_CLOSED => {
                        self.close_foreign_toplevel(foreign_id, &mut out);
                    }
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_DONE => {
                        self.flush_foreign_toplevel(foreign_id, &mut out);
                    }
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_TITLE => {
                        let mut r = WireReader::new(&msg.payload);
                        let title = r.get_string()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_title = Some(title);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_APP_ID => {
                        let mut r = WireReader::new(&msg.payload);
                        let app_id = r.get_string()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.pending_app_id = Some(app_id);
                            entry.dirty = true;
                        }
                    }
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_IDENTIFIER => {
                        let mut r = WireReader::new(&msg.payload);
                        let ident = r.get_string()?;
                        if let Some(entry) = self.foreign_toplevels.get_mut(&foreign_id) {
                            entry.identifier = ident;
                        }
                    }
                    _ => {}
                }
                continue;
            }

            if msg.object_id == self.globals.xdg_wm_base_id
                && msg.opcode == opcodes::XDG_WM_BASE_EVT_PING
            {
                let mut r = WireReader::new(&msg.payload);
                let serial = r.get_u32()?;
                self.conn
                    .xdg_wm_base_pong(self.globals.xdg_wm_base_id, serial)?;
                continue;
            }

            if Some(msg.object_id) == self.globals.seat_id
                && msg.opcode == opcodes::WL_SEAT_EVT_CAPABILITIES
            {
                let mut r = WireReader::new(&msg.payload);
                let caps = r.get_u32()?;
                if (caps & 2) != 0 && self.keyboard_id.is_none() {
                    let id = self.conn.alloc_id();
                    self.conn.send(msg.object_id, 1, &id.to_ne_bytes())?; // wl_seat.get_keyboard
                    self.keyboard_id = Some(id);
                }
                if (caps & opcodes::WL_SEAT_CAPABILITY_POINTER) != 0
                    && self.pointer_id.is_none()
                    && let Some(seat_id) = self.globals.seat_id
                {
                    self.pointer_id = Some(self.conn.seat_get_pointer(seat_id)?);
                }
                continue;
            }

            if Some(msg.object_id) == self.keyboard_id {
                let mut r = WireReader::new(&msg.payload);
                match msg.opcode {
                    0 => {
                        drop(self.conn.take_rx_fd());
                    } // wl_keyboard.keymap
                    1 => {
                        let _serial = r.get_u32()?;
                        self.keyboard_focus = Some(r.get_u32()?);
                    } // wl_keyboard.enter
                    2 => {
                        self.keyboard_focus = None;
                        self.modifiers.clear_depressed();
                    } // wl_keyboard.leave
                    3 => {
                        let _serial = r.get_u32()?;
                        let _time = r.get_u32()?;
                        let key = r.get_u32()?;
                        let pressed = r.get_u32()? != 0;
                        self.modifiers.on_evdev_key(key, pressed);
                        #[cfg(target_os = "macos")]
                        if let Some(id) = self.native_keyboard_target(self.keyboard_focus)
                            && let Some(&target) = self.input_targets.get(&id)
                        {
                            native_input::post_key(
                                target.host_pid,
                                key,
                                pressed,
                                self.modifiers.cg_flags(),
                            );
                        }
                        #[cfg(not(target_os = "macos"))]
                        let _ = self.native_keyboard_target(self.keyboard_focus);
                    } // wl_keyboard.key
                    4 => {
                        let _serial = r.get_u32()?;
                        let mods_depressed = r.get_u32()?;
                        let _mods_latched = r.get_u32()?;
                        let mods_locked = r.get_u32()?;
                        let _group = r.get_u32()?;
                        self.modifiers
                            .on_wayland_modifiers(mods_depressed, mods_locked);
                    } // wl_keyboard.modifiers
                    _ => {}
                }
                continue;
            }

            if Some(msg.object_id) == self.pointer_id {
                match msg.opcode {
                    opcodes::WL_POINTER_EVT_ENTER => {
                        let mut r = WireReader::new(&msg.payload);
                        let _serial = r.get_u32()?;
                        let surf_id = r.get_u32()?;
                        let sx = r.get_fixed()?;
                        let sy = r.get_fixed()?;
                        self.pointer_surface_id = Some(surf_id);
                        self.pointer_x = sx;
                        self.pointer_y = sy;
                        if self
                            .manager_surface
                            .as_ref()
                            .is_some_and(|m| m.wl_surface_id == surf_id)
                        {
                            out.push(ProxyEvent::ManagerPointerMove { x: sx, y: sy });
                            continue;
                        }
                        if let Some(id) = self.native_pointer_target(self.pointer_surface_id, sx, sy)
                        {
                            if let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id) {
                                self.update_csd_hover(cg_id, sx, sy)?;
                            }
                            if let Some(&target) = self.input_targets.get(&id) {
                                self.warp_cursor_if_staged(id, target, sx, sy);
                                #[cfg(target_os = "macos")]
                                {
                                    let surf_sz = self
                                        .surfaces
                                        .get(&id)
                                        .filter(|s| s.render_mode == RenderMode::ZeroCopyScreenRecord)
                                        .map(|s| (s.width, s.height));
                                    let flags = self.modifiers.cg_flags();
                                    native_input::post_mouse(
                                        &mut self.mouse_state,
                                        id,
                                        target,
                                        surf_sz,
                                        sx,
                                        sy,
                                        None,
                                        flags,
                                    );
                                }
                            }
                            continue;
                        }
                        if let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id) {
                            self.update_csd_hover(cg_id, sx, sy)?;
                        }
                    }
                    opcodes::WL_POINTER_EVT_LEAVE => {
                        let prev = self.pointer_surface_id.take();
                        self.titlebar_press_suppressed = None;
                        self.restore_stage_cursor_if_warped();
                        if let Some(surf_id) = prev
                            && self
                                .manager_surface
                                .as_ref()
                                .is_some_and(|m| m.wl_surface_id == surf_id)
                        {
                            out.push(ProxyEvent::ManagerPointerLeave);
                            continue;
                        }
                        if let Some(surf_id) = prev
                            && let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id)
                        {
                            self.mouse_state.clear_window(cg_id);
                            let changed = if let Some(s) = self.surfaces.get_mut(&cg_id) {
                                s.pressed_button = None;
                                if s.hovered_button.take().is_some() {
                                    s.configured
                                        && s.render_mode == RenderMode::NoRenderPlane
                                        && self.decorations_enabled
                                        && s.decoration_mode == DecorationMode::ClientSide
                                } else {
                                    false
                                }
                            } else {
                                false
                            };
                            if changed {
                                self.commit_no_render_plane(cg_id)?;
                            }
                        }
                    }
                    opcodes::WL_POINTER_EVT_MOTION => {
                        let mut r = WireReader::new(&msg.payload);
                        let _time = r.get_u32()?;
                        let sx = r.get_fixed()?;
                        let sy = r.get_fixed()?;
                        self.pointer_x = sx;
                        self.pointer_y = sy;
                        if self.pointer_surface_id.is_some_and(|sid| {
                            self.manager_surface
                                .as_ref()
                                .is_some_and(|m| m.wl_surface_id == sid)
                        }) {
                            out.push(ProxyEvent::ManagerPointerMove { x: sx, y: sy });
                            continue;
                        }
                        if let Some(id) = self.native_pointer_target(self.pointer_surface_id, sx, sy)
                        {
                            if let Some(surf_id) = self.pointer_surface_id
                                && let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id)
                            {
                                self.update_csd_hover(cg_id, sx, sy)?;
                            }
                            if let Some(&target) = self.input_targets.get(&id) {
                                self.warp_cursor_if_staged(id, target, sx, sy);
                                #[cfg(target_os = "macos")]
                                {
                                    let surf_sz = self
                                        .surfaces
                                        .get(&id)
                                        .filter(|s| s.render_mode == RenderMode::ZeroCopyScreenRecord)
                                        .map(|s| (s.width, s.height));
                                    let flags = self.modifiers.cg_flags();
                                    native_input::post_mouse(
                                        &mut self.mouse_state,
                                        id,
                                        target,
                                        surf_sz,
                                        sx,
                                        sy,
                                        None,
                                        flags,
                                    );
                                }
                            }
                            continue;
                        }
                        if let Some(surf_id) = self.pointer_surface_id
                            && let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id)
                        {
                            self.update_csd_hover(cg_id, sx, sy)?;
                        }
                    }
                    opcodes::WL_POINTER_EVT_BUTTON => {
                        let mut r = WireReader::new(&msg.payload);
                        let serial = r.get_u32()?;
                        let time = r.get_u32()?;
                        let button = r.get_u32()?;
                        let state = r.get_u32()?;
                        if self.pointer_surface_id.is_some_and(|sid| {
                            self.manager_surface
                                .as_ref()
                                .is_some_and(|m| m.wl_surface_id == sid)
                        }) {
                            if button == opcodes::WL_POINTER_BUTTON_LEFT
                                && state == opcodes::WL_POINTER_BUTTON_STATE_PRESSED
                            {
                                out.push(ProxyEvent::ManagerPointerClick {
                                    x: self.pointer_x,
                                    y: self.pointer_y,
                                    serial,
                                });
                            }
                            continue;
                        }
                        if self.try_handle_native_macos_titlebar_button(
                            serial,
                            time,
                            button,
                            state,
                            &mut |wid, pid, lx, ly| {
                                hooks.is_draggable_titlebar(wid, pid, lx, ly)
                            },
                        )? {
                            continue;
                        }
                        if let Some(id) = self.native_pointer_target(
                            self.pointer_surface_id,
                            self.pointer_x,
                            self.pointer_y,
                        ) {
                            if let Some(&target) = self.input_targets.get(&id) {
                                self.native_button_forward_count =
                                    self.native_button_forward_count.saturating_add(1);
                                self.last_forwarded_native_button =
                                    Some((id, button, state != 0, self.pointer_x, self.pointer_y));
                                if state != 0 {
                                    // Synchronously activate & raise the hosted macOS window BEFORE
                                    // posting `mouseDown` via `CGEventPostToPid` so clicks never
                                    // land on an unfocused macOS window, and immediately mark any
                                    // staged window focused so `warp_cursor_if_staged` warps the
                                    // macOS cursor BEFORE the first `mouseDown` is posted.
                                    if hooks.on_pointer_activate_staged(id, target.host_pid) {
                                        self.focused_staged_window_id = Some(id);
                                    }
                                    out.push(ProxyEvent::NativePointerActivated {
                                        cg_window_id: id,
                                    });
                                }
                                self.warp_cursor_if_staged(
                                    id,
                                    target,
                                    self.pointer_x,
                                    self.pointer_y,
                                );
                                #[cfg(target_os = "macos")]
                                {
                                    let surf_sz = self
                                        .surfaces
                                        .get(&id)
                                        .filter(|s| s.render_mode == RenderMode::ZeroCopyScreenRecord)
                                        .map(|s| (s.width, s.height));
                                    let flags = self.modifiers.cg_flags();
                                    native_input::post_mouse(
                                        &mut self.mouse_state,
                                        id,
                                        target,
                                        surf_sz,
                                        self.pointer_x,
                                        self.pointer_y,
                                        Some((button, state != 0)),
                                        flags,
                                    );
                                }
                                #[cfg(not(target_os = "macos"))]
                                let _ = target;
                            }
                            continue;
                        }
                        self.handle_pointer_button(serial, button, state, &mut out)?;
                    }
                    4 => {
                        let mut r = WireReader::new(&msg.payload);
                        let _time = r.get_u32()?;
                        let axis = r.get_u32()?;
                        let value = r.get_fixed()?;
                        if self.pointer_surface_id.is_some_and(|sid| {
                            self.manager_surface
                                .as_ref()
                                .is_some_and(|m| m.wl_surface_id == sid)
                        }) {
                            if axis == 0 {
                                out.push(ProxyEvent::ManagerScroll { delta: value });
                            }
                            continue;
                        }
                        if let Some(id) = self.native_pointer_target(
                            self.pointer_surface_id,
                            self.pointer_x,
                            self.pointer_y,
                        ) {
                            #[cfg(target_os = "macos")]
                            if let Some(&target) = self.input_targets.get(&id) {
                                let surf_sz = self
                                    .surfaces
                                    .get(&id)
                                    .filter(|s| s.render_mode == RenderMode::ZeroCopyScreenRecord)
                                    .map(|s| (s.width, s.height));
                                let flags = self.modifiers.cg_flags();
                                native_input::post_scroll(
                                    id,
                                    target,
                                    surf_sz,
                                    self.pointer_x,
                                    self.pointer_y,
                                    axis,
                                    value,
                                    flags,
                                );
                            }
                            #[cfg(not(target_os = "macos"))]
                            let _ = (id, axis, value);
                        }
                    }
                    _ => {}
                }
                continue;
            }

            // Clipboard data-control device/source/offer events.
            if let Some(cb) = self.clipboard.as_mut() {
                if msg.object_id == cb.device_id {
                    match msg.opcode {
                        opcodes::DATA_CONTROL_DEVICE_EVT_DATA_OFFER => {
                            let mut r = WireReader::new(&msg.payload);
                            let offer_id = r.get_u32()?;
                            cb.pending_offers.insert(offer_id, Vec::new());
                        }
                        opcodes::DATA_CONTROL_DEVICE_EVT_SELECTION => {
                            let mut r = WireReader::new(&msg.payload);
                            let offer_id = r.get_u32()?;
                            self.handle_data_control_selection(offer_id)?;
                        }
                        opcodes::DATA_CONTROL_DEVICE_EVT_FINISHED => {
                            if let Some(old) = cb.active_source_id.take() {
                                cb.retired_source_ids.insert(old);
                            }
                            cb.awaiting_own_selection_echo = false;
                        }
                        _ => {}
                    }
                    continue;
                }
                if cb.active_source_id == Some(msg.object_id) {
                    match msg.opcode {
                        opcodes::DATA_CONTROL_SOURCE_EVT_SEND => {
                            let mut r = WireReader::new(&msg.payload);
                            let _mime = r.get_string()?;
                            if let Some(fd) = self.conn.take_rx_fd()
                                && let Some(text) = self
                                    .clipboard
                                    .as_ref()
                                    .and_then(|c| c.offered_utf8.as_deref())
                            {
                                // Peers (e.g. Qt QWaylandDataOffer) may create the
                                // receive pipe with `O_NONBLOCK`; write with a
                                // bounded `POLLOUT` loop so large payloads never
                                // truncate on `WouldBlock` and dead readers never
                                // hang the bridge.
                                let _ = wc_unix_ipc::set_nonblocking(fd.as_fd(), true);
                                let mut file = std::fs::File::from(fd);
                                let bytes = text.as_bytes();
                                let mut written = 0usize;
                                let deadline = std::time::Instant::now()
                                    + std::time::Duration::from_millis(500);
                                while written < bytes.len() {
                                    match file.write(&bytes[written..]) {
                                        Ok(0) => break,
                                        Ok(n) => written += n,
                                        Err(e) if e.kind() == io::ErrorKind::Interrupted => {
                                            continue;
                                        }
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                                            let Some(rem) =
                                                deadline.checked_duration_since(std::time::Instant::now())
                                            else {
                                                break;
                                            };
                                            let mut pfd = [wc_unix_ipc::PollEntry::new(
                                                file.as_fd(),
                                                libc::POLLOUT,
                                            )];
                                            match wc_unix_ipc::poll_fds(
                                                &mut pfd,
                                                rem.as_millis().clamp(1, 500) as i32,
                                            ) {
                                                Ok(0) => break,
                                                Ok(_) => {}
                                                Err(pe)
                                                    if pe.kind() == io::ErrorKind::Interrupted =>
                                                {
                                                    continue;
                                                }
                                                Err(_) => break,
                                            }
                                        }
                                        Err(_) => break,
                                    }
                                }
                            }
                        }
                        opcodes::DATA_CONTROL_SOURCE_EVT_CANCELLED => {
                            if let Some(src) = cb.active_source_id.take() {
                                cb.retired_source_ids.insert(src);
                                cb.awaiting_own_selection_echo = false;
                                let _ = self.conn.data_control_source_destroy(src);
                            }
                        }
                        _ => {}
                    }
                    continue;
                }
                if cb.retired_source_ids.contains(&msg.object_id) {
                    match msg.opcode {
                        opcodes::DATA_CONTROL_SOURCE_EVT_SEND => {
                            let mut r = WireReader::new(&msg.payload);
                            let _mime = r.get_string()?;
                            // Drain and immediately close the pipe write fd so
                            // the peer sees EOF without stalling and rx_fds
                            // stays synchronized with subsequent SEND events.
                            drop(self.conn.take_rx_fd());
                        }
                        opcodes::DATA_CONTROL_SOURCE_EVT_CANCELLED => {}
                        _ => {}
                    }
                    continue;
                }
                if cb.pending_offers.contains_key(&msg.object_id)
                    && msg.opcode == opcodes::DATA_CONTROL_OFFER_EVT_OFFER
                {
                    let mut r = WireReader::new(&msg.payload);
                    let mime = r.get_string()?;
                    if let Some(list) = cb.pending_offers.get_mut(&msg.object_id) {
                        list.push(mime);
                    }
                    continue;
                }
            }

            #[cfg(target_os = "macos")]
            if msg.opcode == opcodes::WL_BUFFER_EVT_RELEASE
                && self.leases.remove(&msg.object_id).is_some()
            {
                // Release can precede the next attach, even while still current.
                self.retired_buffers.remove(&msg.object_id);
                for surface in self.surfaces.values_mut() {
                    if surface
                        .active_capture_buffer
                        .as_ref()
                        .is_some_and(|b| b.buffer_id == msg.object_id)
                    {
                        surface.active_capture_buffer = None;
                        break;
                    }
                }
                self.conn.buffer_destroy(msg.object_id)?;
                continue;
            }
            if msg.opcode == opcodes::WL_BUFFER_EVT_RELEASE
                && let Some(buf) = self.retired_buffers.remove(&msg.object_id)
            {
                let _ = self.conn.buffer_destroy(buf.buffer_id);
                if let Some(pool) = buf.shm_pool_id {
                    let _ = self.conn.shm_pool_destroy(pool);
                }
                continue;
            }

            if let Some(ref mut m) = self.manager_surface {
                if m.decoration_id == Some(msg.object_id)
                    && msg.opcode == opcodes::ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE
                {
                    let mut r = WireReader::new(&msg.payload);
                    let mode_val = r.get_u32()?;
                    m.decoration_mode =
                        if mode_val == opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE {
                            DecorationMode::ServerSide
                        } else {
                            DecorationMode::ClientSide
                        };
                    continue;
                }
                if m.xdg_toplevel_id == msg.object_id {
                    match msg.opcode {
                        opcodes::XDG_TOPLEVEL_EVT_CONFIGURE => {
                            let mut r = WireReader::new(&msg.payload);
                            let width = r.get_i32()?;
                            let height = r.get_i32()?;
                            let _states = r.get_array()?;
                            m.pending_size = Some((width, height));
                        }
                        opcodes::XDG_TOPLEVEL_EVT_CLOSE => {
                            out.push(ProxyEvent::ManagerCloseRequested);
                        }
                        _ => {}
                    }
                    continue;
                }
                if m.xdg_surface_id == msg.object_id
                    && msg.opcode == opcodes::XDG_SURFACE_EVT_CONFIGURE
                {
                    let mut r = WireReader::new(&msg.payload);
                    let serial = r.get_u32()?;
                    self.conn.xdg_surface_ack_configure(msg.object_id, serial)?;
                    if let Some((pw, ph)) = m.pending_size.take() {
                        if pw > 0 {
                            m.width = pw;
                        }
                        if ph > 0 {
                            m.height = ph;
                        }
                    }
                    m.configured = true;
                    out.push(ProxyEvent::ManagerConfigured {
                        width: m.width,
                        height: m.height,
                    });
                    continue;
                }
            }

            if let Some(&cg_id) = self.decoration_to_cg.get(&msg.object_id)
                && msg.opcode == opcodes::ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE
            {
                let mut r = WireReader::new(&msg.payload);
                let mode_val = r.get_u32()?;
                let new_mode = if mode_val == opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE {
                    DecorationMode::ServerSide
                } else {
                    DecorationMode::ClientSide
                };
                let should_commit = if let Some(surf) = self.surfaces.get_mut(&cg_id) {
                    if surf.decoration_mode != new_mode {
                        let was_proxy_csd =
                            self.decorations_enabled && surf.decoration_mode == DecorationMode::ClientSide;
                        let is_proxy_csd =
                            self.decorations_enabled && new_mode == DecorationMode::ClientSide;
                        surf.decoration_mode = new_mode;
                        surf.last_csd_paint = None;
                        surf.configured
                            && surf.render_mode == RenderMode::NoRenderPlane
                            && was_proxy_csd != is_proxy_csd
                    } else {
                        false
                    }
                } else {
                    false
                };
                if should_commit {
                    self.commit_no_render_plane(cg_id)?;
                }
                continue;
            }

            if let Some(&cg_id) = self.xdg_toplevel_to_cg.get(&msg.object_id) {
                match msg.opcode {
                    opcodes::XDG_TOPLEVEL_EVT_CONFIGURE => {
                        let mut r = WireReader::new(&msg.payload);
                        let width = r.get_i32()?;
                        let height = r.get_i32()?;
                        let states_raw = r.get_array()?;
                        let mut activated = false;
                        let mut resizing = false;
                        let mut maximized = false;
                        let mut fullscreen = false;
                        for &chunk in states_raw.as_chunks::<4>().0 {
                            let s = u32::from_le_bytes(chunk);
                            match s {
                                opcodes::XDG_TOPLEVEL_STATE_MAXIMIZED => maximized = true,
                                opcodes::XDG_TOPLEVEL_STATE_FULLSCREEN => fullscreen = true,
                                opcodes::XDG_TOPLEVEL_STATE_RESIZING => resizing = true,
                                opcodes::XDG_TOPLEVEL_STATE_ACTIVATED => activated = true,
                                _ => {}
                            }
                        }
                        if let Some(surf) = self.surfaces.get_mut(&cg_id) {
                            surf.pending_configure = Some(PendingToplevelConfigure {
                                width,
                                height,
                                activated,
                                resizing,
                                maximized,
                                fullscreen,
                            });
                        }
                    }
                    opcodes::XDG_TOPLEVEL_EVT_CLOSE => {
                        out.push(ProxyEvent::CloseRequested {
                            cg_window_id: cg_id,
                        });
                    }
                    _ => {}
                }
                continue;
            }

            if let Some(&cg_id) = self.xdg_surface_to_cg.get(&msg.object_id)
                && msg.opcode == opcodes::XDG_SURFACE_EVT_CONFIGURE
            {
                let mut r = WireReader::new(&msg.payload);
                let serial = r.get_u32()?;
                self.conn.xdg_surface_ack_configure(msg.object_id, serial)?;

                let (mode, focus_changed, event) = {
                    let surf = self
                        .surfaces
                        .get_mut(&cg_id)
                        .ok_or(io::ErrorKind::NotFound)?;
                    let pending = surf.pending_configure.take().unwrap_or_default();
                    if surf.resizable {
                        if pending.width > 0 {
                            surf.width = pending.width;
                        }
                        if pending.height > 0 {
                            surf.height = pending.height;
                        }
                        surf.maximized = pending.maximized;
                        surf.fullscreen = pending.fullscreen;
                    } else {
                        let has_proxy_csd_chrome = self.decorations_enabled
                            && surf.decoration_mode == DecorationMode::ClientSide
                            && !surf.fullscreen;
                        surf.width = surf.fixed_width;
                        surf.height = if has_proxy_csd_chrome
                            && surf.render_mode == RenderMode::ZeroCopyScreenRecord
                        {
                            (surf.fixed_height - CSD_HEADER_HEIGHT).max(1)
                        } else {
                            surf.fixed_height
                        };
                        surf.maximized = false;
                        surf.fullscreen = false;
                    }
                    let focus_changed = surf.activated != pending.activated;
                    surf.activated = pending.activated;
                    surf.configured = true;
                    (
                        surf.render_mode,
                        focus_changed,
                        ProxyEvent::Configured {
                            cg_window_id: cg_id,
                            width: surf.width,
                            height: surf.height,
                            activated: pending.activated,
                            resizing: surf.resizable && pending.resizing,
                            maximized: surf.maximized,
                            fullscreen: surf.fullscreen,
                        },
                    )
                };

                if focus_changed {
                    check_clipboard_on_focus = true;
                }

                if mode == RenderMode::NoRenderPlane {
                    self.commit_no_render_plane(cg_id)?;
                }
                out.push(event);
            }
        }

        // Zero-polling clipboard sync: check `NSPasteboard.changeCount` on focus transitions.
        if check_clipboard_on_focus {
            let _ = self.sync_host_clipboard_to_wayland();
        }
        Ok(out)
    }

    pub fn roundtrip(&mut self) -> io::Result<()> {
        self.conn.roundtrip()
    }
}

impl Drop for WaylandProxyClient {
    fn drop(&mut self) {
        let _ = self.close_manager_window();
        let ids: Vec<u32> = self.surfaces.keys().copied().collect();
        for id in ids {
            let _ = self.destroy_window(id);
        }
        if let Some(cb) = self.clipboard.take() {
            if let Some(src) = cb.active_source_id {
                let _ = self.conn.data_control_source_destroy(src);
            }
            for offer_id in cb.pending_offers.into_keys() {
                let _ = self.conn.data_control_offer_destroy(offer_id);
            }
            let _ = self.conn.data_control_device_destroy(cb.device_id);
        }
        if let Some(ptr) = self.pointer_id.take() {
            let _ = self.conn.pointer_release(ptr);
        }
        let foreign_entries: Vec<(u32, Option<u32>)> = self
            .foreign_toplevels
            .drain()
            .map(|(fid, e)| (fid, e.cosmic_id))
            .collect();
        self.cosmic_to_foreign.clear();
        for (fid, cid) in foreign_entries {
            if let Some(cosmic_id) = cid {
                let _ = self.conn.send(
                    cosmic_id,
                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_DESTROY,
                    &[],
                );
            }
            if self.globals.foreign_toplevel_list_id.is_some() && cid != Some(fid) {
                let _ = self.conn.send(
                    fid,
                    cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_DESTROY,
                    &[],
                );
            }
        }
        if let Some(mgr_id) = self.globals.cosmic_toplevel_manager_id.take() {
            let _ = self
                .conn
                .send(mgr_id, cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_DESTROY, &[]);
        }
        if let Some(list_id) = self.globals.foreign_toplevel_list_id.take() {
            let _ = self
                .conn
                .send(list_id, cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_STOP, &[]);
            let _ = self.conn.send(
                list_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_DESTROY,
                &[],
            );
        }
        for (out_id, metrics) in self.bound_outputs.drain() {
            if let Some(xdg_id) = metrics.xdg_output_id {
                let _ = self.conn.send(xdg_id, cosmic_opcodes::ZXDG_OUTPUT_DESTROY, &[]);
            }
            if metrics.version >= 3 {
                let _ = self.conn.send(out_id, cosmic_opcodes::WL_OUTPUT_RELEASE, &[]);
            }
        }
        if let Some(xdg_mgr) = self.globals.xdg_output_manager_id.take() {
            let _ = self
                .conn
                .send(xdg_mgr, cosmic_opcodes::ZXDG_OUTPUT_MANAGER_DESTROY, &[]);
        }
        let _ = self.conn.buffer_destroy(self.sentinel_backing.buffer_id);
        if let Some(pool) = self.sentinel_backing.shm_pool_id {
            let _ = self.conn.shm_pool_destroy(pool);
        }
    }
}

fn create_sentinel_backing(
    conn: &mut WaylandConnection,
    globals: &BoundGlobals,
) -> io::Result<SentinelPixelBacking> {
    if let Some(sp_id) = globals.single_pixel_id {
        let (r, g, b, a) = SENTINEL_SINGLE_PIXEL_RGBA;
        let buffer_id = conn.single_pixel_create_u32_rgba(sp_id, r, g, b, a)?;
        return Ok(SentinelPixelBacking {
            buffer_id,
            shm_pool_id: None,
            _shm_fd: None,
            uses_single_pixel_protocol: true,
        });
    }

    // Fallback: a single 4-byte 1x1 ARGB8888 `#010201` sentinel wl_shm buffer
    // shared across all SSD proxy windows.
    let sentinel_bytes = SENTINEL_HOLE_ARGB.to_le_bytes();
    let fd = create_shm_fd_with_bytes(&sentinel_bytes)?;
    let pool_id = conn.shm_create_pool(globals.shm_id, fd.as_raw_fd(), 4)?;
    let buffer_id = conn.shm_pool_create_buffer(
        pool_id,
        0,
        1,
        1,
        4,
        opcodes::WL_SHM_FORMAT_ARGB8888,
    )?;
    Ok(SentinelPixelBacking {
        buffer_id,
        shm_pool_id: Some(pool_id),
        _shm_fd: Some(fd),
        uses_single_pixel_protocol: false,
    })
}

/// Pure cross-platform translation from Wayland surface-local pointer, scroll,
/// and Linux evdev keyboard/modifier events to macOS Quartz `CGEvent` values.
pub mod input_map {
    use crate::geometry::MacRect;
    use std::time::{Duration, Instant};

    pub const CG_FLAG_ALPHA_SHIFT: u64 = 0x0001_0000;
    pub const CG_FLAG_SHIFT: u64 = 0x0002_0000;
    pub const CG_FLAG_CONTROL: u64 = 0x0004_0000;
    pub const CG_FLAG_ALTERNATE: u64 = 0x0008_0000;
    pub const CG_FLAG_COMMAND: u64 = 0x0010_0000;

    /// `kCGMouseEventNumber` integer field ID (`0`).
    pub const CG_MOUSE_EVENT_NUMBER_FIELD: u32 = 0;
    /// `kCGEventTargetUnixProcessID` integer field ID (`41`).
    pub const CG_EVENT_TARGET_UNIX_PROCESS_ID_FIELD: u32 = 41;
    /// `kCGEventSourceUserData` integer field ID (`42`).
    pub const CG_EVENT_SOURCE_USER_DATA_FIELD: u32 = 42;
    /// `kCGMouseEventWindowUnderMousePointer` integer field ID (`91`).
    pub const CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_FIELD: u32 = 91;
    /// `kCGMouseEventWindowUnderMousePointerThatCanHandleThisEvent` integer field ID (`92`).
    pub const CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_CAN_HANDLE_FIELD: u32 = 92;
    /// Synthetic event user-data tag (`"WCINPUT1"` = `0x5743_494E_5055_5431`),
    /// matching `wc_hl_container::hw_sidecar::WC_BRIDGE_SYNTHETIC_EVENT_TAG` so
    /// the hardware helper's `CGEventTap` ignores bridge-injected input.
    pub const WC_BRIDGE_SYNTHETIC_EVENT_TAG: i64 = 0x5743_494E_5055_5431;

    /// Return the `(field_id, user_data_tag)` pair stamped onto every synthetic
    /// `CGEvent` immediately before `CGEventPostToPid`.
    pub const fn synthetic_event_user_data_tag() -> (u32, i64) {
        (CG_EVENT_SOURCE_USER_DATA_FIELD, WC_BRIDGE_SYNTHETIC_EVENT_TAG)
    }

    /// Return the WindowServer routing fields stamped onto every synthetic
    /// mouse / scroll `CGEvent` posted via `CGEventPostToPid` so AppKit routes
    /// events directly to the targeted `NSWindow` even while staged on the
    /// hidden `CGVirtualDisplay`.
    pub const fn mouse_event_window_target_fields(
        window_id: u32,
        host_pid: i32,
        event_number: i64,
    ) -> [(u32, i64); 4] {
        [
            (CG_MOUSE_EVENT_NUMBER_FIELD, event_number),
            (CG_EVENT_TARGET_UNIX_PROCESS_ID_FIELD, host_pid as i64),
            (
                CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_FIELD,
                window_id as i64,
            ),
            (
                CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_CAN_HANDLE_FIELD,
                window_id as i64,
            ),
        ]
    }

    /// Return the target PID field stamped onto synthetic keyboard `CGEvent`s.
    pub const fn keyboard_event_target_field(host_pid: i32) -> (u32, i64) {
        (CG_EVENT_TARGET_UNIX_PROCESS_ID_FIELD, host_pid as i64)
    }

    pub const CG_EVENT_LEFT_MOUSE_DOWN: u32 = 1;
    pub const CG_EVENT_LEFT_MOUSE_UP: u32 = 2;
    pub const CG_EVENT_RIGHT_MOUSE_DOWN: u32 = 3;
    pub const CG_EVENT_RIGHT_MOUSE_UP: u32 = 4;
    pub const CG_EVENT_MOUSE_MOVED: u32 = 5;
    pub const CG_EVENT_LEFT_MOUSE_DRAGGED: u32 = 6;
    pub const CG_EVENT_RIGHT_MOUSE_DRAGGED: u32 = 7;
    pub const CG_EVENT_OTHER_MOUSE_DOWN: u32 = 25;
    pub const CG_EVENT_OTHER_MOUSE_UP: u32 = 26;
    pub const CG_EVENT_OTHER_MOUSE_DRAGGED: u32 = 27;

    #[derive(Debug, Clone, Copy, PartialEq)]
    pub struct InputTarget {
        pub host_pid: i32,
        pub quartz_rect: MacRect,
        pub csd_inset_y: i32,
        pub scale: f64,
    }

    /// Translate Wayland surface-local logical coordinates `(sx, sy)` into macOS
    /// Quartz top-left screen coordinates, subtracting any GNOME CSD headerbar
    /// inset so clicks inside the content area hit the exact target pixel.
    pub fn surface_to_quartz_point(target: InputTarget, sx: f64, sy: f64) -> (f64, f64) {
        let s = if target.scale.is_finite() && target.scale > 0.0 {
            target.scale
        } else {
            1.0
        };
        let content_y = sy - f64::from(target.csd_inset_y.max(0));
        (
            target.quartz_rect.x + sx / s,
            target.quartz_rect.y + content_y / s,
        )
    }

    /// Like [`surface_to_quartz_point`], fitting `(sx, sy)` proportionally to
    /// `target.quartz_rect` using the live Wayland proxy `surface_size` when
    /// known (e.g. `ZeroCopyScreenRecord` windows scaled via `wp_viewport`),
    /// guaranteeing 1:1 click accuracy even across dynamic HiDPI scale changes.
    pub fn surface_to_quartz_point_for_surface(
        target: InputTarget,
        surface_size: Option<(i32, i32)>,
        sx: f64,
        sy: f64,
    ) -> (f64, f64) {
        if let Some((sw, sh)) = surface_size
            && sw > 0
            && sh > 0
            && target.quartz_rect.width.is_finite()
            && target.quartz_rect.height.is_finite()
            && target.quartz_rect.width > 0.0
            && target.quartz_rect.height > 0.0
        {
            let inset = target.csd_inset_y.max(0);
            let content_w = f64::from(sw);
            let content_h = f64::from((sh - inset).max(1));
            let content_y = sy - f64::from(inset);
            return (
                target.quartz_rect.x + (sx / content_w) * target.quartz_rect.width,
                target.quartz_rect.y + (content_y / content_h) * target.quartz_rect.height,
            );
        }
        surface_to_quartz_point(target, sx, sy)
    }

    /// Compute the strictly clamped virtual-stage cursor mirror target in global
    /// Quartz coordinates for surface-local `(sx, sy)` over a hosted macOS window
    /// staged on the hidden `CGVirtualDisplay`.
    ///
    /// Returns `None` when `virtual_stage` is `None`, coordinates are non-finite,
    /// or the target window does not sit on `virtual_stage` (e.g. a primary-display
    /// DRM hole-punch window). Output is strictly clamped inside both the window
    /// rectangle and `virtual_stage` bounds so the cursor NEVER jumps onto the
    /// user's real monitor.
    pub fn compute_staged_cursor_point(
        virtual_stage: Option<crate::macos_ax::VirtualStageBounds>,
        target: InputTarget,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        compute_staged_cursor_point_for_surface(virtual_stage, target, None, sx, sy)
    }

    /// Like [`compute_staged_cursor_point`], fitting `(sx, sy)` proportionally
    /// to `target.quartz_rect` using `surface_size` when known so cursor
    /// warping matches [`surface_to_quartz_point_for_surface`] 1:1.
    pub fn compute_staged_cursor_point_for_surface(
        virtual_stage: Option<crate::macos_ax::VirtualStageBounds>,
        target: InputTarget,
        surface_size: Option<(i32, i32)>,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        if !sx.is_finite() || !sy.is_finite() {
            return None;
        }
        let stage = virtual_stage?;
        if !stage.x.is_finite()
            || !stage.y.is_finite()
            || !stage.w.is_finite()
            || !stage.h.is_finite()
            || stage.w <= 0.0
            || stage.h <= 0.0
        {
            return None;
        }
        let rect = target.quartz_rect;
        if !rect.x.is_finite()
            || !rect.y.is_finite()
            || !rect.width.is_finite()
            || !rect.height.is_finite()
            || rect.width <= 0.0
            || rect.height <= 0.0
        {
            return None;
        }
        let cx = rect.x + rect.width * 0.5;
        let cy = rect.y + rect.height * 0.5;
        if cx < stage.x || cx >= stage.x + stage.w || cy < stage.y || cy >= stage.y + stage.h {
            return None;
        }
        let (raw_x, raw_y) = surface_to_quartz_point_for_surface(target, surface_size, sx, sy);
        if !raw_x.is_finite() || !raw_y.is_finite() {
            return None;
        }
        let stage_max_x = (stage.x + stage.w - 1.0).max(stage.x);
        let stage_max_y = (stage.y + stage.h - 1.0).max(stage.y);
        let win_min_x = rect.x.clamp(stage.x, stage_max_x);
        let win_min_y = rect.y.clamp(stage.y, stage_max_y);
        let win_max_x = (rect.x + rect.width - 1.0).clamp(win_min_x, stage_max_x);
        let win_max_y = (rect.y + rect.height - 1.0).clamp(win_min_y, stage_max_y);
        Some((
            raw_x.clamp(win_min_x, win_max_x),
            raw_y.clamp(win_min_y, win_max_y),
        ))
    }

    /// Compute the clamped virtual-stage cursor mirror target in global Quartz
    /// coordinates when hovering a hosted macOS window staged on the hidden
    /// `CGVirtualDisplay` in Full Shell Mode (`sole_wm_mode == true`).
    pub fn compute_sole_wm_stage_cursor_point(
        sole_wm_mode: bool,
        virtual_stage: Option<crate::macos_ax::VirtualStageBounds>,
        target: InputTarget,
        sx: f64,
        sy: f64,
    ) -> Option<(f64, f64)> {
        if !sole_wm_mode {
            return None;
        }
        compute_staged_cursor_point(virtual_stage, target, sx, sy)
    }

    /// Convert a Wayland `wl_pointer.axis` event (`axis`: 0=vertical, 1=horizontal)
    /// into Quartz pixel scroll wheel deltas `(vertical, horizontal)`.
    pub fn scroll_axis_to_quartz_pixels(axis: u32, value: f64) -> (i32, i32) {
        if !value.is_finite() || value == 0.0 {
            return (0, 0);
        }
        let mut delta = -value.round() as i32;
        if delta == 0 {
            delta = if value > 0.0 { -1 } else { 1 };
        }
        if axis == 0 { (delta, 0) } else { (0, delta) }
    }

    /// Translate a Linux evdev keycode (from `wl_keyboard.key`, without XKB +8)
    /// into a macOS virtual key code (`CGKeyCode`).
    pub fn evdev_to_macos_keycode(code: u32) -> Option<u16> {
        const ANSI: [u16; 59] = [
            65535, 53, 18, 19, 20, 21, 23, 22, 26, 28, 25, 29, 27, 24, 51, 48, 12, 13, 14, 15,
            17, 16, 32, 34, 31, 35, 33, 30, 36, 59, 0, 1, 2, 3, 5, 4, 38, 40, 37, 41, 39, 50,
            56, 42, 6, 7, 8, 9, 11, 45, 46, 43, 47, 44, 60, 67, 58, 49, 57,
        ];
        match code {
            1..=58 => Some(ANSI[code as usize]),
            59..=68 => Some([122, 120, 99, 118, 96, 97, 98, 100, 101, 109][code as usize - 59]),
            71 => Some(89),  // Keypad 7
            72 => Some(91),  // Keypad 8
            73 => Some(92),  // Keypad 9
            74 => Some(78),  // Keypad Minus
            75 => Some(86),  // Keypad 4
            76 => Some(87),  // Keypad 5
            77 => Some(88),  // Keypad 6
            78 => Some(69),  // Keypad Plus
            79 => Some(83),  // Keypad 1
            80 => Some(84),  // Keypad 2
            81 => Some(85),  // Keypad 3
            82 => Some(82),  // Keypad 0
            83 => Some(65),  // Keypad Decimal
            86 => Some(10),  // ISO Section / 102nd key (< / >)
            87 => Some(103), // F11
            88 => Some(111), // F12
            96 => Some(76),  // Keypad Enter
            97 => Some(62),  // Right Ctrl
            98 => Some(75),  // Keypad Divide
            100 => Some(61), // Right Alt / Option
            102 => Some(115), // Home
            103 => Some(126), // Up
            104 => Some(116), // PageUp
            105 => Some(123), // Left
            106 => Some(124), // Right
            107 => Some(119), // End
            108 => Some(125), // Down
            109 => Some(121), // PageDown
            110 => Some(114), // Insert / Help
            111 => Some(117), // Forward Delete
            117 => Some(81),  // Keypad Equals
            125 => Some(55),  // Left Super / Command
            126 => Some(54),  // Right Super / Command
            _ => None,
        }
    }

    /// Tracks active keyboard modifiers from both physical evdev keys and
    /// `wl_keyboard.modifiers` so `CGEventSetFlags` stays accurate for Shift,
    /// Ctrl, Option/Alt, Command/Super, and Caps Lock.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct ModifierTracker {
        shift_l: bool,
        shift_r: bool,
        ctrl_l: bool,
        ctrl_r: bool,
        alt_l: bool,
        alt_r: bool,
        cmd_l: bool,
        cmd_r: bool,
        wl_depressed: u32,
        wl_locked: u32,
    }

    impl ModifierTracker {
        pub fn on_evdev_key(&mut self, code: u32, pressed: bool) {
            match code {
                42 => self.shift_l = pressed,
                54 => self.shift_r = pressed,
                29 => self.ctrl_l = pressed,
                97 => self.ctrl_r = pressed,
                56 => self.alt_l = pressed,
                100 => self.alt_r = pressed,
                125 => self.cmd_l = pressed,
                126 => self.cmd_r = pressed,
                _ => {}
            }
        }

        pub fn on_wayland_modifiers(&mut self, mods_depressed: u32, mods_locked: u32) {
            self.wl_depressed = mods_depressed;
            self.wl_locked = mods_locked;
        }

        pub fn clear_depressed(&mut self) {
            self.shift_l = false;
            self.shift_r = false;
            self.ctrl_l = false;
            self.ctrl_r = false;
            self.alt_l = false;
            self.alt_r = false;
            self.cmd_l = false;
            self.cmd_r = false;
            self.wl_depressed = 0;
        }

        pub fn cg_flags(&self) -> u64 {
            let mut flags = 0u64;
            if self.wl_locked & 2 != 0 {
                flags |= CG_FLAG_ALPHA_SHIFT;
            }
            if self.shift_l || self.shift_r || (self.wl_depressed & 1 != 0) {
                flags |= CG_FLAG_SHIFT;
            }
            if self.ctrl_l || self.ctrl_r || (self.wl_depressed & 4 != 0) {
                flags |= CG_FLAG_CONTROL;
            }
            if self.alt_l || self.alt_r || (self.wl_depressed & 8 != 0) {
                flags |= CG_FLAG_ALTERNATE;
            }
            if self.cmd_l || self.cmd_r || (self.wl_depressed & 64 != 0) {
                flags |= CG_FLAG_COMMAND;
            }
            flags
        }
    }

    /// Resolved Quartz mouse event ready for `CGEventCreateMouseEvent`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct ResolvedMouseEvent {
        pub kind: u32,
        pub button: u32,
        pub click_count: i64,
    }

    /// Tracks pressed mouse buttons (bitmask) and multi-click state per window
    /// for accurate click, double/triple-click, drag, and release routing.
    #[derive(Debug, Default)]
    pub struct MouseStateTracker {
        active_window: Option<u32>,
        pressed_mask: u8,
        last_click: Option<(u32, u32, f64, f64, Instant, i64)>,
        next_event_number: i64,
    }

    impl MouseStateTracker {
        pub fn next_event_number(&mut self) -> i64 {
            self.next_event_number = self.next_event_number.wrapping_add(1).max(1);
            self.next_event_number
        }
        pub fn dragging_window(&self) -> Option<u32> {
            (self.pressed_mask != 0).then_some(self.active_window?)
        }

        pub fn clear_window(&mut self, window_id: u32) {
            if self.active_window == Some(window_id) {
                self.active_window = None;
                self.pressed_mask = 0;
            }
            if self
                .last_click
                .is_some_and(|(wid, _, _, _, _, _)| wid == window_id)
            {
                self.last_click = None;
            }
        }

        pub fn resolve(
            &mut self,
            window_id: u32,
            qx: f64,
            qy: f64,
            button: Option<(u32, bool)>,
            now: Instant,
        ) -> Option<ResolvedMouseEvent> {
            match button {
                Some((code, down)) => {
                    let (btn, bit, down_kind, up_kind) = match code {
                        0x110 => (0u32, 1u8, CG_EVENT_LEFT_MOUSE_DOWN, CG_EVENT_LEFT_MOUSE_UP),
                        0x111 => (1u32, 2u8, CG_EVENT_RIGHT_MOUSE_DOWN, CG_EVENT_RIGHT_MOUSE_UP),
                        0x112 => (2u32, 4u8, CG_EVENT_OTHER_MOUSE_DOWN, CG_EVENT_OTHER_MOUSE_UP),
                        _ => return None,
                    };
                    if down {
                        if self.active_window != Some(window_id) {
                            self.active_window = Some(window_id);
                            self.pressed_mask = 0;
                        }
                        self.pressed_mask |= bit;
                        let click_count = match self.last_click {
                            Some((lw, lb, lx, ly, lt, lc))
                                if lw == window_id
                                    && lb == btn
                                    && now.saturating_duration_since(lt)
                                        <= Duration::from_millis(500)
                                    && (qx - lx).abs() <= 4.0
                                    && (qy - ly).abs() <= 4.0 =>
                            {
                                (lc % 3) + 1
                            }
                            _ => 1,
                        };
                        self.last_click = Some((window_id, btn, qx, qy, now, click_count));
                        Some(ResolvedMouseEvent {
                            kind: down_kind,
                            button: btn,
                            click_count,
                        })
                    } else {
                        if self.active_window == Some(window_id) {
                            self.pressed_mask &= !bit;
                            if self.pressed_mask == 0 {
                                self.active_window = None;
                            }
                        }
                        let click_count = self
                            .last_click
                            .filter(|(lw, lb, _, _, _, _)| *lw == window_id && *lb == btn)
                            .map_or(1, |(_, _, _, _, _, lc)| lc);
                        Some(ResolvedMouseEvent {
                            kind: up_kind,
                            button: btn,
                            click_count,
                        })
                    }
                }
                None => {
                    if self.active_window == Some(window_id) && self.pressed_mask != 0 {
                        let (kind, btn) = if self.pressed_mask & 1 != 0 {
                            (CG_EVENT_LEFT_MOUSE_DRAGGED, 0)
                        } else if self.pressed_mask & 2 != 0 {
                            (CG_EVENT_RIGHT_MOUSE_DRAGGED, 1)
                        } else {
                            (CG_EVENT_OTHER_MOUSE_DRAGGED, 2)
                        };
                        Some(ResolvedMouseEvent {
                            kind,
                            button: btn,
                            click_count: 1,
                        })
                    } else {
                        Some(ResolvedMouseEvent {
                            kind: CG_EVENT_MOUSE_MOVED,
                            button: 0,
                            click_count: 0,
                        })
                    }
                }
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod native_input {
    use super::input_map::{
        InputTarget, MouseStateTracker, evdev_to_macos_keycode, keyboard_event_target_field,
        mouse_event_window_target_fields, scroll_axis_to_quartz_pixels,
        surface_to_quartz_point_for_surface, synthetic_event_user_data_tag,
    };
    use std::{ffi::c_void, ptr::null_mut, time::Instant};
    type Event = *mut c_void;
    const K_CG_MOUSE_EVENT_CLICK_STATE: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Point {
        x: f64,
        y: f64,
    }
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGEventCreateMouseEvent(source: Event, kind: u32, point: Point, button: u32) -> Event;
        fn CGEventCreateKeyboardEvent(source: Event, key: u16, down: bool) -> Event;
        fn CGEventCreateScrollWheelEvent(
            source: Event,
            units: u32,
            count: u32,
            first: i32,
            ...
        ) -> Event;
        fn CGEventSetFlags(event: Event, flags: u64);
        fn CGEventSetIntegerValueField(event: Event, field: u32, value: i64);
        fn CGEventSetLocation(event: Event, point: Point);
        fn CGEventPostToPid(pid: i32, event: Event);
        #[cfg(not(test))]
        fn CGEventCreate(source: Event) -> Event;
        #[cfg(not(test))]
        fn CGEventGetLocation(event: Event) -> Point;
        #[cfg(not(test))]
        fn CGWarpMouseCursorPosition(new_cursor_position: Point) -> i32;
    }

    #[cfg(not(test))]
    pub(super) fn current_cursor_position() -> Option<(f64, f64)> {
        // SAFETY: `CGEventCreate(NULL)` creates a synthetic event stamped with
        // the current global Quartz cursor coordinates.
        let raw = unsafe { CGEventCreate(null_mut()) };
        let ev = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(raw) }?;
        let pt = unsafe { CGEventGetLocation(ev.as_ptr()) };
        (pt.x.is_finite() && pt.y.is_finite()).then_some((pt.x, pt.y))
    }

    #[cfg(not(test))]
    pub(super) fn warp_cursor_if_staged(allowed: bool, x: f64, y: f64) {
        if !allowed || !x.is_finite() || !y.is_finite() {
            return;
        }
        // SAFETY: Strictly gated on `allowed == true`, finite virtual-stage
        // coordinates, and `not(test)`.
        unsafe {
            let _ = CGWarpMouseCursorPosition(Point { x, y });
        }
    }

    #[cfg(not(test))]
    pub(super) fn restore_cursor_position(x: f64, y: f64) {
        if !x.is_finite() || !y.is_finite() {
            return;
        }
        // SAFETY: Finite saved pre-stage Quartz coordinates, `not(test)`.
        unsafe {
            let _ = CGWarpMouseCursorPosition(Point { x, y });
        }
    }

    fn post_with_flags(pid: i32, event: Event, flags: u64) {
        // SAFETY: each caller transfers one CGEventCreate result, possibly null.
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(event) } {
            let (tag_field, tag_value) = synthetic_event_user_data_tag();
            let (pid_field, pid_value) = keyboard_event_target_field(pid);
            // SAFETY: the retained event lives through flags/tag update and synchronous post.
            unsafe {
                CGEventSetFlags(event.as_ptr(), flags);
                CGEventSetIntegerValueField(event.as_ptr(), pid_field, pid_value);
                CGEventSetIntegerValueField(event.as_ptr(), tag_field, tag_value);
                CGEventPostToPid(pid, event.as_ptr());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn post_mouse(
        mouse_state: &mut MouseStateTracker,
        window_id: u32,
        target: InputTarget,
        surface_size: Option<(i32, i32)>,
        sx: f64,
        sy: f64,
        button: Option<(u32, bool)>,
        flags: u64,
    ) {
        let (qx, qy) = surface_to_quartz_point_for_surface(target, surface_size, sx, sy);
        let Some(resolved) = mouse_state.resolve(window_id, qx, qy, button, Instant::now()) else {
            return;
        };
        let event_num = mouse_state.next_event_number();
        let point = Point { x: qx, y: qy };
        // SAFETY: CoreGraphics accepts a null default source and valid event kind/point/button.
        let raw = unsafe {
            CGEventCreateMouseEvent(null_mut(), resolved.kind, point, resolved.button)
        };
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(raw) } {
            let (tag_field, tag_value) = synthetic_event_user_data_tag();
            let target_fields =
                mouse_event_window_target_fields(window_id, target.host_pid, event_num);
            // SAFETY: retained CGEvent lives through field updates and CGEventPostToPid.
            unsafe {
                if resolved.click_count > 0 {
                    CGEventSetIntegerValueField(
                        event.as_ptr(),
                        K_CG_MOUSE_EVENT_CLICK_STATE,
                        resolved.click_count,
                    );
                }
                for (field, val) in target_fields {
                    CGEventSetIntegerValueField(event.as_ptr(), field, val);
                }
                CGEventSetFlags(event.as_ptr(), flags);
                CGEventSetIntegerValueField(event.as_ptr(), tag_field, tag_value);
                CGEventPostToPid(target.host_pid, event.as_ptr());
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn post_scroll(
        window_id: u32,
        target: InputTarget,
        surface_size: Option<(i32, i32)>,
        sx: f64,
        sy: f64,
        axis: u32,
        value: f64,
        flags: u64,
    ) {
        let (v, h) = scroll_axis_to_quartz_pixels(axis, value);
        if v == 0 && h == 0 {
            return;
        }
        let (qx, qy) = surface_to_quartz_point_for_surface(target, surface_size, sx, sy);
        // SAFETY: The wheel count matches the supplied signed 32-bit pixel deltas.
        let raw = unsafe { CGEventCreateScrollWheelEvent(null_mut(), 0, 2, v, h) };
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(raw) } {
            let (tag_field, tag_value) = synthetic_event_user_data_tag();
            let target_fields = mouse_event_window_target_fields(window_id, target.host_pid, 0);
            // SAFETY: retained CGEvent lives through location/flags/tag updates and post.
            unsafe {
                CGEventSetLocation(event.as_ptr(), Point { x: qx, y: qy });
                for (field, val) in target_fields {
                    CGEventSetIntegerValueField(event.as_ptr(), field, val);
                }
                CGEventSetFlags(event.as_ptr(), flags);
                CGEventSetIntegerValueField(event.as_ptr(), tag_field, tag_value);
                CGEventPostToPid(target.host_pid, event.as_ptr());
            }
        }
    }

    pub(super) fn post_key(pid: i32, code: u32, down: bool, flags: u64) {
        let Some(key) = evdev_to_macos_keycode(code) else {
            return;
        };
        // SAFETY: CoreGraphics accepts a null source, virtual key code, and key-down flag.
        post_with_flags(pid, unsafe { CGEventCreateKeyboardEvent(null_mut(), key, down) }, flags);
    }
}

#[cfg(test)]
mod decoration_toggle_tests {
    use super::*;
    use crate::wayland_wire::{WireWriter, encode_frame, recv_with_fds, send_with_fds};
    use std::collections::VecDeque;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    #[derive(Default)]
    struct MiniState {
        decoration_modes: Vec<(u32, u32)>,
        surface_commits: Vec<u32>,
        wl_surfaces: Vec<u32>,
        pointer_id: Option<u32>,
        toplevel_moves: Vec<(u32, u32, u32)>,
        set_maximized: Vec<u32>,
        unset_maximized: Vec<u32>,
    }

    struct MiniCompositor {
        stream: UnixStream,
        rx_buf: Vec<u8>,
        rx_fds: VecDeque<OwnedFd>,
        object_types: HashMap<u32, &'static str>,
        toplevel_to_xdg_surface: HashMap<u32, u32>,
        state: Arc<Mutex<MiniState>>,
        next_serial: u32,
    }

    impl MiniCompositor {
        fn new(stream: UnixStream) -> (Self, Arc<Mutex<MiniState>>) {
            let state = Arc::new(Mutex::new(MiniState::default()));
            let mut object_types = HashMap::new();
            object_types.insert(WL_DISPLAY_ID, "wl_display");
            (
                Self {
                    stream,
                    rx_buf: Vec::new(),
                    rx_fds: VecDeque::new(),
                    object_types,
                    toplevel_to_xdg_surface: HashMap::new(),
                    state: Arc::clone(&state),
                    next_serial: 1,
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

        fn pump(&mut self) -> io::Result<usize> {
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
            let mut handled = 0;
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
                self.handle(obj, opcode, &payload)?;
                handled += 1;
            }
            Ok(handled)
        }

        fn handle(&mut self, obj: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
            let kind = *self.object_types.get(&obj).unwrap_or(&"unknown");
            let mut r = WireReader::new(payload);
            match (kind, opcode) {
                ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                    let cb = r.get_u32()?;
                    let mut w = WireWriter::new();
                    w.put_u32(1);
                    self.send_event(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                }
                ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                    let reg = r.get_u32()?;
                    self.object_types.insert(reg, "wl_registry");
                    self.send_global(reg, 1, "wl_compositor", 4)?;
                    self.send_global(reg, 2, "wl_shm", 1)?;
                    self.send_global(reg, 3, "xdg_wm_base", 2)?;
                    self.send_global(reg, 4, "wp_viewporter", 1)?;
                    self.send_global(reg, 5, "wp_single_pixel_buffer_manager_v1", 1)?;
                    self.send_global(reg, 6, "zxdg_decoration_manager_v1", 1)?;
                    self.send_global(reg, 7, "wl_seat", 7)?;
                }
                ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                    let _name = r.get_u32()?;
                    let iface = r.get_string()?;
                    let _ver = r.get_u32()?;
                    let new_id = r.get_u32()?;
                    let tag: &'static str = match iface.as_str() {
                        "wl_compositor" => "wl_compositor",
                        "wl_shm" => "wl_shm",
                        "xdg_wm_base" => "xdg_wm_base",
                        "wp_viewporter" => "wp_viewporter",
                        "wp_single_pixel_buffer_manager_v1" => "wp_single_pixel",
                        "zxdg_decoration_manager_v1" => "zxdg_dec_mgr",
                        "wl_seat" => "wl_seat",
                        _ => "other",
                    };
                    self.object_types.insert(new_id, tag);
                    if tag == "wl_seat" {
                        let mut w = WireWriter::new();
                        w.put_u32(opcodes::WL_SEAT_CAPABILITY_POINTER);
                        self.send_event(new_id, opcodes::WL_SEAT_EVT_CAPABILITIES, &w.into_bytes())?;
                    }
                }
                ("wl_seat", opcodes::WL_SEAT_GET_POINTER) => {
                    let ptr_id = r.get_u32()?;
                    self.object_types.insert(ptr_id, "wl_pointer");
                    self.state.lock().unwrap().pointer_id = Some(ptr_id);
                }
                ("wl_compositor", opcodes::WL_COMPOSITOR_CREATE_SURFACE) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "wl_surface");
                    self.state.lock().unwrap().wl_surfaces.push(id);
                }
                ("wl_surface", opcodes::WL_SURFACE_COMMIT) => {
                    self.state.lock().unwrap().surface_commits.push(obj);
                }
                ("xdg_wm_base", opcodes::XDG_WM_BASE_GET_XDG_SURFACE) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "xdg_surface");
                }
                ("xdg_surface", opcodes::XDG_SURFACE_GET_TOPLEVEL) => {
                    let id = r.get_u32()?;
                    self.object_types.insert(id, "xdg_toplevel");
                    self.toplevel_to_xdg_surface.insert(id, obj);
                    let mut tw = WireWriter::new();
                    tw.put_i32(0);
                    tw.put_i32(0);
                    tw.put_array(&[]);
                    self.send_event(id, opcodes::XDG_TOPLEVEL_EVT_CONFIGURE, &tw.into_bytes())?;
                    self.next_serial += 1;
                    let mut sw = WireWriter::new();
                    sw.put_u32(self.next_serial);
                    self.send_event(obj, opcodes::XDG_SURFACE_EVT_CONFIGURE, &sw.into_bytes())?;
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_MOVE) => {
                    let seat = r.get_u32()?;
                    let serial = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .toplevel_moves
                        .push((obj, seat, serial));
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_SET_MAXIMIZED) => {
                    self.state.lock().unwrap().set_maximized.push(obj);
                    if let Some(&xdg_surf) = self.toplevel_to_xdg_surface.get(&obj) {
                        let mut tw = WireWriter::new();
                        tw.put_i32(1920);
                        tw.put_i32(1080);
                        tw.put_array(&opcodes::XDG_TOPLEVEL_STATE_MAXIMIZED.to_le_bytes());
                        self.send_event(obj, opcodes::XDG_TOPLEVEL_EVT_CONFIGURE, &tw.into_bytes())?;
                        self.next_serial += 1;
                        let mut sw = WireWriter::new();
                        sw.put_u32(self.next_serial);
                        self.send_event(
                            xdg_surf,
                            opcodes::XDG_SURFACE_EVT_CONFIGURE,
                            &sw.into_bytes(),
                        )?;
                    }
                }
                ("xdg_toplevel", opcodes::XDG_TOPLEVEL_UNSET_MAXIMIZED) => {
                    self.state.lock().unwrap().unset_maximized.push(obj);
                    if let Some(&xdg_surf) = self.toplevel_to_xdg_surface.get(&obj) {
                        let mut tw = WireWriter::new();
                        tw.put_i32(900);
                        tw.put_i32(650);
                        tw.put_array(&[]);
                        self.send_event(obj, opcodes::XDG_TOPLEVEL_EVT_CONFIGURE, &tw.into_bytes())?;
                        self.next_serial += 1;
                        let mut sw = WireWriter::new();
                        sw.put_u32(self.next_serial);
                        self.send_event(
                            xdg_surf,
                            opcodes::XDG_SURFACE_EVT_CONFIGURE,
                            &sw.into_bytes(),
                        )?;
                    }
                }
                ("zxdg_dec_mgr", opcodes::ZXDG_DECORATION_MANAGER_GET_TOPLEVEL_DECORATION) => {
                    let dec_id = r.get_u32()?;
                    self.object_types.insert(dec_id, "zxdg_dec");
                }
                ("zxdg_dec", opcodes::ZXDG_TOPLEVEL_DECORATION_SET_MODE) => {
                    let mode = r.get_u32()?;
                    self.state
                        .lock()
                        .unwrap()
                        .decoration_modes
                        .push((obj, mode));
                    let mut w = WireWriter::new();
                    w.put_u32(mode);
                    self.send_event(
                        obj,
                        opcodes::ZXDG_TOPLEVEL_DECORATION_EVT_CONFIGURE,
                        &w.into_bytes(),
                    )?;
                }
                _ => {}
            }
            Ok(())
        }
    }

    fn spawn_mini_proxy() -> (
        WaylandProxyClient,
        Arc<Mutex<MiniCompositor>>,
        Arc<Mutex<MiniState>>,
    ) {
        let (client_sock, server_sock) = UnixStream::pair().expect("UnixStream::pair");
        let (comp, state) = MiniCompositor::new(server_sock);
        let comp = Arc::new(Mutex::new(comp));
        let comp_bg = Arc::clone(&comp);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let jh = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = comp_bg.lock().unwrap().pump();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let proxy = WaylandProxyClient::from_stream(client_sock).expect("connect mini compositor");
        stop.store(true, Ordering::Relaxed);
        jh.join().unwrap();
        (proxy, comp, state)
    }

    #[test]
    fn parse_decorations_env_values() {
        assert!(parse_decorations_env(None));
        assert!(parse_decorations_env(Some("")));
        assert!(parse_decorations_env(Some("1")));
        assert!(parse_decorations_env(Some("true")));
        assert!(parse_decorations_env(Some("on")));
        assert!(!parse_decorations_env(Some("0")));
        assert!(!parse_decorations_env(Some("false")));
        assert!(!parse_decorations_env(Some("off")));
        assert!(!parse_decorations_env(Some(" OFF ")));
        assert!(!parse_decorations_env(Some("no")));
    }

    #[test]
    fn live_decoration_toggle_updates_open_and_new_windows_without_proxy_csd() {
        let (mut proxy, comp, state) = spawn_mini_proxy();
        assert!(proxy.decorations_enabled());

        // Create two open windows while extra decorations are ON -> both request ServerSide.
        proxy
            .create_window(10, "macos-com.apple.Safari", "Safari", 900, 650)
            .unwrap();
        proxy
            .create_window(20, "macos-com.apple.Notes", "Notes", 600, 450)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        assert_eq!(proxy.decoration_mode(10), Some(DecorationMode::ServerSide));
        assert_eq!(proxy.decoration_mode(20), Some(DecorationMode::ServerSide));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.decoration_modes.len(), 2);
            assert!(st
                .decoration_modes
                .iter()
                .all(|&(_, m)| m == opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE));
        }

        // Toggle OFF live -> BOTH open windows switch to ClientSide and commit immediately.
        let commits_before_off = state.lock().unwrap().surface_commits.len();
        assert!(!proxy.set_decorations_enabled(false));
        assert!(!proxy.decorations_enabled());
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();

        assert_eq!(proxy.decoration_mode(10), Some(DecorationMode::ClientSide));
        assert_eq!(proxy.decoration_mode(20), Some(DecorationMode::ClientSide));
        // When toggled OFF on KWin, proxy MUST NOT draw an extra 38px Adwaita CSD headerbar.
        assert_eq!(proxy.csd_header_height(10), 0);
        assert_eq!(proxy.csd_paint_count(10), 0);
        // Pointer clicks in the top 38px (macOS native titlebar) route straight to the macOS app.
        let surf10 = state.lock().unwrap().wl_surfaces[0];
        proxy.set_input_target(
            10,
            1234,
            crate::geometry::MacRect::new(0.0, 0.0, 900.0, 650.0),
            0,
            1.0,
        );
        assert_eq!(proxy.native_pointer_target(Some(surf10), 100.0, 12.0), Some(10));

        {
            let st = state.lock().unwrap();
            assert_eq!(st.decoration_modes.len(), 4);
            assert_eq!(
                st.decoration_modes[2].1,
                opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
            );
            assert_eq!(
                st.decoration_modes[3].1,
                opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
            );
            assert!(
                st.surface_commits.len() >= commits_before_off + 2,
                "toggling off must immediately commit both open surfaces"
            );
        }

        // Newly created window while OFF starts directly in ClientSide.
        proxy
            .create_window(30, "macos-com.apple.TextEdit", "TextEdit", 700, 500)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(proxy.decoration_mode(30), Some(DecorationMode::ClientSide));
        assert_eq!(
            state.lock().unwrap().decoration_modes.last().unwrap().1,
            opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_CLIENT_SIDE
        );

        // Toggle back ON live -> all three open windows switch to ServerSide and commit.
        let commits_before_on = state.lock().unwrap().surface_commits.len();
        assert!(proxy.set_decorations_enabled(true));
        assert!(proxy.decorations_enabled());
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(proxy.decoration_mode(10), Some(DecorationMode::ServerSide));
        assert_eq!(proxy.decoration_mode(20), Some(DecorationMode::ServerSide));
        assert_eq!(proxy.decoration_mode(30), Some(DecorationMode::ServerSide));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.decoration_modes.len(), 8);
            assert!(st.decoration_modes[5..8]
                .iter()
                .all(|&(_, m)| m == opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE));
            assert!(st.surface_commits.len() >= commits_before_on + 3);
        }
    }

    #[test]
    fn synthetic_cgevent_tag_matches_sidecar_constant() {
        assert_eq!(input_map::CG_EVENT_SOURCE_USER_DATA_FIELD, 42);
        assert_eq!(
            input_map::WC_BRIDGE_SYNTHETIC_EVENT_TAG,
            0x5743_494E_5055_5431i64
        );
        assert_eq!(
            input_map::WC_BRIDGE_SYNTHETIC_EVENT_TAG.to_be_bytes(),
            *b"WCINPUT1"
        );
        assert_eq!(
            input_map::synthetic_event_user_data_tag(),
            (42, 0x5743_494E_5055_5431i64)
        );
    }

    #[test]
    fn sole_wm_stage_cursor_point_gating_and_clamping() {
        use crate::geometry::MacRect;
        use crate::macos_ax::VirtualStageBounds;

        let stage = VirtualStageBounds {
            display_id: 9001,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        let staged_target = input_map::InputTarget {
            host_pid: 4200,
            quartz_rect: MacRect::new(1944.0, 24.0, 800.0, 600.0),
            csd_inset_y: 0,
            scale: 1.0,
        };
        let primary_target = input_map::InputTarget {
            host_pid: 4201,
            quartz_rect: MacRect::new(120.0, 80.0, 900.0, 600.0),
            csd_inset_y: 0,
            scale: 1.0,
        };

        // Windowed mode (`sole_wm_mode == false`) MUST NEVER compute a warp point!
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                false,
                Some(stage),
                staged_target,
                100.0,
                50.0,
            ),
            None
        );

        // Full Shell Mode with no virtual stage -> None.
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(true, None, staged_target, 100.0, 50.0),
            None
        );

        // Full Shell Mode over primary-display DRM window -> None (never warps off virtual stage).
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                true,
                Some(stage),
                primary_target,
                100.0,
                50.0,
            ),
            None
        );

        // Full Shell Mode over staged window -> exact virtual-stage coordinates.
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                true,
                Some(stage),
                staged_target,
                100.0,
                50.0,
            ),
            Some((2044.0, 74.0))
        );

        // Scale & CSD inset accounted for accurately.
        let scaled_csd_target = input_map::InputTarget {
            host_pid: 4200,
            quartz_rect: MacRect::new(1944.0, 24.0, 800.0, 600.0),
            csd_inset_y: 38,
            scale: 2.0,
        };
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                true,
                Some(stage),
                scaled_csd_target,
                200.0,
                138.0,
            ),
            Some((2044.0, 74.0))
        );

        // Out-of-bounds hover is clamped strictly inside the staged window & virtual stage.
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                true,
                Some(stage),
                staged_target,
                -50.0,
                9999.0,
            ),
            Some((1944.0, 623.0))
        );

        // Non-finite input -> None.
        assert_eq!(
            input_map::compute_sole_wm_stage_cursor_point(
                true,
                Some(stage),
                staged_target,
                f64::NAN,
                50.0,
            ),
            None
        );
    }

    #[test]
    fn pointer_motion_warps_only_in_sole_wm_mode_on_staged_window() {
        use crate::geometry::MacRect;
        use crate::macos_ax::VirtualStageBounds;

        let (mut proxy, comp, state) = spawn_mini_proxy();
        let stage = VirtualStageBounds {
            display_id: 9001,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        proxy.set_virtual_stage(Some(stage));
        proxy
            .create_window(10, "macos-com.apple.Notes", "Notes", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf_id, ptr_id) = {
            let st = state.lock().unwrap();
            (st.wl_surfaces[0], st.pointer_id.expect("wl_pointer bound"))
        };
        proxy.set_input_target(
            10,
            4200,
            MacRect::new(1944.0, 24.0, 800.0, 600.0),
            0,
            1.0,
        );

        // Send pointer enter + motion while `sole_wm_mode == false` (windowed mode): NEVER warps!
        assert!(!proxy.sole_wm_mode());
        {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_u32(surf_id);
            w.put_fixed(100.0);
            w.put_fixed(50.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();

            let mut m = WireWriter::new();
            m.put_u32(10);
            m.put_fixed(150.0);
            m.put_fixed(75.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_MOTION, &m.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert_eq!(proxy.warp_count(), 0);
        assert_eq!(proxy.last_warped_cursor(), None);

        // Enable Full Shell Mode (`sole_wm_mode == true`) and send motion -> warps to exact stage coords!
        proxy.set_sole_wm_mode(true);
        {
            let mut m = WireWriter::new();
            m.put_u32(20);
            m.put_fixed(150.0);
            m.put_fixed(75.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_MOTION, &m.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert_eq!(proxy.warp_count(), 1);
        assert_eq!(proxy.last_warped_cursor(), Some((2094.0, 99.0)));
    }

    #[test]
    fn pointer_motion_warps_focused_staged_window_and_restores_on_leave_or_tcc() {
        use crate::geometry::MacRect;
        use crate::macos_ax::VirtualStageBounds;

        let (mut proxy, comp, state) = spawn_mini_proxy();
        let stage = VirtualStageBounds {
            display_id: 9001,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        proxy.set_virtual_stage(Some(stage));
        proxy
            .create_window(10, "macos-com.apple.Notes", "Notes", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf_id, ptr_id) = {
            let st = state.lock().unwrap();
            (st.wl_surfaces[0], st.pointer_id.expect("wl_pointer bound"))
        };
        proxy.set_input_target(
            10,
            4200,
            MacRect::new(1944.0, 24.0, 800.0, 600.0),
            0,
            1.0,
        );

        // Windowed mode (`sole_wm_mode == false`), window 10 is staged AND actively focused -> warps!
        assert!(!proxy.sole_wm_mode());
        proxy.set_focused_staged_window(Some(10));
        {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_u32(surf_id);
            w.put_fixed(100.0);
            w.put_fixed(50.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();

            // Out-of-bounds motion must clamp strictly inside stage/window bounds!
            let mut m = WireWriter::new();
            m.put_u32(10);
            m.put_fixed(9999.0);
            m.put_fixed(-100.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_MOTION, &m.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert_eq!(proxy.warp_count(), 2);
        assert_eq!(proxy.last_warped_cursor(), Some((2743.0, 24.0)));
        assert!(proxy.stage_cursor_warped());

        // Pointer leave cleanly restores cursor state!
        {
            let mut l = WireWriter::new();
            l.put_u32(2);
            l.put_u32(surf_id);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_LEAVE, &l.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert!(!proxy.stage_cursor_warped());
        assert_eq!(proxy.cursor_restore_count(), 1);

        // When TCC prompt is active -> zero warp!
        proxy.set_tcc_prompt_active(true);
        {
            let mut w = WireWriter::new();
            w.put_u32(3);
            w.put_u32(surf_id);
            w.put_fixed(120.0);
            w.put_fixed(60.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert_eq!(proxy.warp_count(), 2, "must not warp while TCC prompt is active");
    }

    #[test]
    fn pointer_button_press_invokes_synchronous_activation_hook_before_post_mouse() {
        use crate::geometry::MacRect;

        let (mut proxy, comp, state) = spawn_mini_proxy();
        proxy
            .create_window(10, "macos-com.apple.Notes", "Notes", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf_id, ptr_id) = {
            let st = state.lock().unwrap();
            (st.wl_surfaces[0], st.pointer_id.expect("wl_pointer bound"))
        };
        proxy.set_input_target(10, 4200, MacRect::new(100.0, 100.0, 800.0, 600.0), 0, 1.0);

        {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_u32(surf_id);
            w.put_fixed(120.0);
            w.put_fixed(90.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();

            let mut b = WireWriter::new();
            b.put_u32(2);
            b.put_u32(10);
            b.put_u32(opcodes::WL_POINTER_BUTTON_LEFT);
            b.put_u32(opcodes::WL_POINTER_BUTTON_STATE_PRESSED);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_BUTTON, &b.into_bytes())
                .unwrap();
        }

        let mut activated = Vec::new();
        let events = proxy
            .poll_events_with_hooks(|_, _, _, _| false, |wid, pid| activated.push((wid, pid)))
            .unwrap();
        assert_eq!(activated, vec![(10, 4200)]);
        assert!(events.iter().any(|e| matches!(
            e,
            ProxyEvent::NativePointerActivated { cg_window_id: 10 }
        )));
    }

    #[test]
    fn native_macos_csd_draggable_titlebar_move_button_passthrough_and_double_click_maximize() {
        use crate::geometry::MacRect;
        use crate::macos_ax::classify_ax_titlebar_hit;

        let (mut proxy, comp, state) = spawn_mini_proxy();
        // Disable extra Linux decorations so native macOS CSD drag pass-through is active.
        assert!(!proxy.set_decorations_enabled(false));

        // Window 10: resizable Safari window; Window 20: non-resizable Preferences dialog.
        proxy
            .create_window(10, "macos-com.apple.Safari", "Safari", 900, 650)
            .unwrap();
        proxy
            .create_window_with_constraints(
                20,
                "macos-com.apple.Safari",
                "Settings",
                500,
                400,
                ProxySizeConstraints {
                    resizable: false,
                    min_size: Some((500, 400)),
                    max_size: Some((500, 400)),
                },
            )
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf10, surf20, ptr_id) = {
            let st = state.lock().unwrap();
            (
                st.wl_surfaces[0],
                st.wl_surfaces[1],
                st.pointer_id.expect("wl_pointer bound"),
            )
        };
        proxy.set_input_target(10, 4200, MacRect::new(0.0, 0.0, 900.0, 650.0), 0, 1.0);
        proxy.set_input_target(20, 4200, MacRect::new(0.0, 0.0, 500.0, 400.0), 0, 1.0);

        // Mock AX hit classifier: x < 72 is traffic-light AXButton; x in 80..120 is toolbar AXButton;
        // x >= 120 in top 48pt is draggable AXToolbar; y > 48 is AXWebArea.
        let mut hit_test = |_wid: u32, _pid: i32, lx: f64, ly: f64| -> bool {
            if ly > 48.0 {
                classify_ax_titlebar_hit("AXWebArea", None, false, ly)
            } else if lx < 72.0 {
                classify_ax_titlebar_hit("AXButton", Some("AXCloseButton"), true, ly)
            } else if (80.0..=120.0).contains(&lx) {
                classify_ax_titlebar_hit("AXButton", Some("AXToolbarButton"), true, ly)
            } else {
                classify_ax_titlebar_hit("AXToolbar", None, false, ly)
            }
        };

        let send_enter = |comp: &Arc<Mutex<MiniCompositor>>, surf: u32, x: f64, y: f64| {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_u32(surf);
            w.put_fixed(x);
            w.put_fixed(y);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();
        };
        let send_motion = |comp: &Arc<Mutex<MiniCompositor>>, x: f64, y: f64| {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_fixed(x);
            w.put_fixed(y);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_MOTION, &w.into_bytes())
                .unwrap();
        };
        let send_button =
            |comp: &Arc<Mutex<MiniCompositor>>, serial: u32, time: u32, btn: u32, st: u32| {
                let mut w = WireWriter::new();
                w.put_u32(serial);
                w.put_u32(time);
                w.put_u32(btn);
                w.put_u32(st);
                comp.lock()
                    .unwrap()
                    .send_event(ptr_id, opcodes::WL_POINTER_EVT_BUTTON, &w.into_bytes())
                    .unwrap();
            };

        // 1. Left-click on draggable titlebar point (300, 16) -> emits xdg_toplevel.move,
        //    and does NOT forward a synthetic mouse click to macOS.
        send_enter(&comp, surf10, 300.0, 16.0);
        send_button(
            &comp,
            101,
            1000,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            102,
            1050,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().toplevel_moves.len(), 1);
        assert_eq!(state.lock().unwrap().toplevel_moves[0].2, 101);
        assert_eq!(proxy.native_button_forward_count(), 0);

        // 2. Clicking a toolbar button at the SAME Y (100, 16) forwards straight to macOS
        //    and does NOT emit xdg_toplevel.move.
        send_motion(&comp, 100.0, 16.0);
        send_button(
            &comp,
            103,
            1100,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            104,
            1120,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().toplevel_moves.len(), 1);
        assert_eq!(proxy.native_button_forward_count(), 2);
        assert_eq!(
            proxy.last_forwarded_native_button(),
            Some((10, opcodes::WL_POINTER_BUTTON_LEFT, false, 100.0, 16.0))
        );

        // 3. Double-click (<= 400ms, <= 4px) on draggable titlebar of resizable window 10
        //    toggles set_maximized, then a second double-click toggles unset_maximized!
        send_motion(&comp, 350.0, 16.0);
        send_button(
            &comp,
            201,
            2000,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        // Compositor sends wl_pointer.leave during move grab, then wl_pointer.enter before click 2.
        comp.lock()
            .unwrap()
            .send_event(ptr_id, opcodes::WL_POINTER_EVT_LEAVE, &[])
            .unwrap();
        send_enter(&comp, surf10, 352.0, 17.0);
        send_button(
            &comp,
            202,
            2250,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            203,
            2280,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        // Pump compositor's maximized configure reply back into proxy.
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().set_maximized.len(), 1);
        assert_eq!(state.lock().unwrap().unset_maximized.len(), 0);
        assert_eq!(proxy.native_button_forward_count(), 2);

        // Second double-click on maximized window 10 unmaximizes it.
        send_button(
            &comp,
            210,
            3000,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            211,
            3040,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        send_button(
            &comp,
            212,
            3200,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            213,
            3230,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().set_maximized.len(), 1);
        assert_eq!(state.lock().unwrap().unset_maximized.len(), 1);
        assert_eq!(proxy.native_button_forward_count(), 2);

        // 4. Slow clicks (> 400ms apart) or clicks > 4px apart emit move, NOT maximize.
        let moves_before = state.lock().unwrap().toplevel_moves.len();
        send_button(
            &comp,
            220,
            4000,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            221,
            4020,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        send_button(
            &comp,
            222,
            4500,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            223,
            4520,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().toplevel_moves.len(), moves_before + 2);
        assert_eq!(state.lock().unwrap().set_maximized.len(), 1);

        // 5. Double-click on draggable titlebar of non-resizable window 20 does NOT maximize.
        send_enter(&comp, surf20, 260.0, 16.0);
        send_button(
            &comp,
            301,
            5000,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            302,
            5020,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        send_button(
            &comp,
            303,
            5200,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_PRESSED,
        );
        send_button(
            &comp,
            304,
            5220,
            opcodes::WL_POINTER_BUTTON_LEFT,
            opcodes::WL_POINTER_BUTTON_STATE_RELEASED,
        );
        proxy
            .poll_events_with_titlebar_hit_test(&mut hit_test)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(
            state.lock().unwrap().set_maximized.len(),
            1,
            "non-resizable window must NOT emit xdg_toplevel.set_maximized on double-click"
        );
        assert_eq!(state.lock().unwrap().unset_maximized.len(), 1);
    }

    #[test]
    fn cosmic_toplevel_wire_decoders_and_graceful_degradation() {
        // Without COSMIC globals (KWin / GNOME), proxy degrades gracefully to no-op.
        let (mut proxy, _comp, _state) = spawn_mini_proxy();
        assert!(!proxy.supports_cosmic_toplevel());
        assert!(!proxy.supports_cosmic_toplevel_manager());
        assert!(!proxy.cosmic_activate_app_id("macos-com.apple.Safari").unwrap());
        assert!(!proxy.cosmic_set_minimized_app_id("macos-com.apple.Safari", true).unwrap());
        assert!(!proxy.cosmic_close_app_id("macos-com.apple.Safari").unwrap());

        // Pure wire decoding of zcosmic_toplevel_handle_v1.state(array<u32>).
        let mut raw_states = Vec::new();
        raw_states.extend_from_slice(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_MAXIMIZED.to_le_bytes());
        raw_states.extend_from_slice(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
        raw_states.extend_from_slice(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_STICKY.to_le_bytes());
        let decoded = decode_cosmic_toplevel_states(&raw_states);
        assert_eq!(
            decoded,
            CosmicToplevelStates {
                maximized: true,
                minimized: false,
                activated: true,
                fullscreen: false,
                sticky: true,
            }
        );

        let mut min_fs = Vec::new();
        min_fs.extend_from_slice(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_MINIMIZED.to_le_bytes());
        min_fs.extend_from_slice(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_FULLSCREEN.to_le_bytes());
        assert_eq!(
            decode_cosmic_toplevel_states(&min_fs),
            CosmicToplevelStates {
                maximized: false,
                minimized: true,
                activated: false,
                fullscreen: true,
                sticky: false,
            }
        );

        // Pure wire decoding of zcosmic_toplevel_handle_v1.geometry(output, x, y, w, h).
        let mut gw = WireWriter::new();
        gw.put_u32(77);
        gw.put_i32(140);
        gw.put_i32(64);
        gw.put_i32(1024);
        gw.put_i32(720);
        assert_eq!(
            decode_cosmic_toplevel_geometry(&gw.into_bytes()).unwrap(),
            (77, 140, 64, 1024, 720)
        );
        assert!(decode_cosmic_toplevel_geometry(&[0u8; 8]).is_err());
    }

    #[test]
    fn cosmic_comp_foreign_toplevel_geometry_state_focus_and_activation_wire_roundtrip() {
        #[derive(Default)]
        struct CosmicState {
            list_id: Option<u32>,
            info_id: Option<u32>,
            mgr_id: Option<u32>,
            output_id: Option<u32>,
            seat_id: Option<u32>,
            cosmic_handles: Vec<(u32, u32)>, // (cosmic_id, foreign_id)
            activations: Vec<(u32, u32)>,    // (cosmic_id, seat_id)
            minimized_reqs: Vec<(u32, bool)>,
            close_reqs: Vec<u32>,
            destroyed: Vec<u32>,
        }

        struct MockCosmicComp {
            stream: UnixStream,
            rx_buf: Vec<u8>,
            rx_fds: VecDeque<OwnedFd>,
            object_types: HashMap<u32, &'static str>,
            state: Arc<Mutex<CosmicState>>,
        }

        impl MockCosmicComp {
            fn new(stream: UnixStream) -> (Self, Arc<Mutex<CosmicState>>) {
                let state = Arc::new(Mutex::new(CosmicState::default()));
                let mut object_types = HashMap::new();
                object_types.insert(WL_DISPLAY_ID, "wl_display");
                (
                    Self {
                        stream,
                        rx_buf: Vec::new(),
                        rx_fds: VecDeque::new(),
                        object_types,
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

            fn pump(&mut self) -> io::Result<usize> {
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
                let mut handled = 0;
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
                    self.handle(obj, opcode, &payload)?;
                    handled += 1;
                }
                Ok(handled)
            }

            fn handle(&mut self, obj: u32, opcode: u16, payload: &[u8]) -> io::Result<()> {
                let kind = *self.object_types.get(&obj).unwrap_or(&"unknown");
                let mut r = WireReader::new(payload);
                match (kind, opcode) {
                    ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                        let cb = r.get_u32()?;
                        let mut w = WireWriter::new();
                        w.put_u32(1);
                        self.send_event(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())?;
                    }
                    ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                        let reg = r.get_u32()?;
                        self.object_types.insert(reg, "wl_registry");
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
                        let new_id = r.get_u32()?;
                        let tag: &'static str = match iface.as_str() {
                            "wl_compositor" => "wl_compositor",
                            "wl_shm" => "wl_shm",
                            "xdg_wm_base" => "xdg_wm_base",
                            "wl_seat" => "wl_seat",
                            "wl_output" => "wl_output",
                            "ext_foreign_toplevel_list_v1" => "ext_list",
                            "zcosmic_toplevel_info_v1" => "cosmic_info",
                            "zcosmic_toplevel_manager_v1" => "cosmic_mgr",
                            _ => "other",
                        };
                        self.object_types.insert(new_id, tag);
                        let mut st = self.state.lock().unwrap();
                        match tag {
                            "wl_seat" => st.seat_id = Some(new_id),
                            "wl_output" => {
                                st.output_id = Some(new_id);
                                // Emit wl_output.geometry with x=10, y=20 offset to verify global coordinate translation.
                                let mut ow = WireWriter::new();
                                ow.put_i32(10);
                                ow.put_i32(20);
                                ow.put_i32(300);
                                ow.put_i32(200);
                                ow.put_i32(0);
                                ow.put_string("Waycompose");
                                ow.put_string("Virtual");
                                ow.put_i32(0);
                                self.send_event(
                                    new_id,
                                    cosmic_opcodes::WL_OUTPUT_EVT_GEOMETRY,
                                    &ow.into_bytes(),
                                )?;
                            }
                            "ext_list" => st.list_id = Some(new_id),
                            "cosmic_info" => st.info_id = Some(new_id),
                            "cosmic_mgr" => {
                                st.mgr_id = Some(new_id);
                                let mut caps = Vec::new();
                                for c in [1u32, 2, 3, 4] {
                                    caps.extend_from_slice(&c.to_le_bytes());
                                }
                                let mut cw = WireWriter::new();
                                cw.put_array(&caps);
                                self.send_event(
                                    new_id,
                                    cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_EVT_CAPABILITIES,
                                    &cw.into_bytes(),
                                )?;
                            }
                            _ => {}
                        }
                    }
                    ("cosmic_info", cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_GET_COSMIC_TOPLEVEL) => {
                        let cid = r.get_u32()?;
                        let fid = r.get_u32()?;
                        self.object_types.insert(cid, "cosmic_handle");
                        self.state.lock().unwrap().cosmic_handles.push((cid, fid));
                    }
                    ("cosmic_mgr", cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_ACTIVATE) => {
                        let cid = r.get_u32()?;
                        let sid = r.get_u32()?;
                        self.state.lock().unwrap().activations.push((cid, sid));
                    }
                    ("cosmic_mgr", cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_SET_MINIMIZED) => {
                        let cid = r.get_u32()?;
                        self.state.lock().unwrap().minimized_reqs.push((cid, true));
                    }
                    ("cosmic_mgr", cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_UNSET_MINIMIZED) => {
                        let cid = r.get_u32()?;
                        self.state.lock().unwrap().minimized_reqs.push((cid, false));
                    }
                    ("cosmic_mgr", cosmic_opcodes::ZCOSMIC_TOPLEVEL_MANAGER_CLOSE) => {
                        let cid = r.get_u32()?;
                        self.state.lock().unwrap().close_reqs.push(cid);
                    }
                    ("cosmic_handle", cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_DESTROY)
                    | ("ext_handle", cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_DESTROY) => {
                        self.state.lock().unwrap().destroyed.push(obj);
                    }
                    _ => {}
                }
                Ok(())
            }
        }

        let (client_sock, server_sock) = UnixStream::pair().unwrap();
        let (comp, state) = MockCosmicComp::new(server_sock);
        let comp = Arc::new(Mutex::new(comp));
        let comp_bg = Arc::clone(&comp);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let jh = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                let _ = comp_bg.lock().unwrap().pump();
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let mut proxy = WaylandProxyClient::from_stream(client_sock).unwrap();
        stop.store(true, Ordering::Relaxed);
        jh.join().unwrap();

        assert!(proxy.supports_cosmic_toplevel());
        assert!(proxy.supports_cosmic_toplevel_manager());
        let (list_id, info_id, output_id, seat_id) = {
            let st = state.lock().unwrap();
            (
                st.list_id.expect("ext_foreign_toplevel_list_v1 bound"),
                st.info_id.expect("zcosmic_toplevel_info_v1 bound"),
                st.output_id.expect("wl_output bound"),
                st.seat_id.expect("wl_seat bound"),
            )
        };

        // Compositor announces a proxied macOS window via ext_foreign_toplevel_list_v1.
        let foreign_id: u32 = 0xff00_0001;
        {
            let mut c = comp.lock().unwrap();
            c.object_types.insert(foreign_id, "ext_handle");
            let mut w = WireWriter::new();
            w.put_u32(foreign_id);
            c.send_event(
                list_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_LIST_EVT_TOPLEVEL,
                &w.into_bytes(),
            )
            .unwrap();
            let mut iw = WireWriter::new();
            iw.put_string("win-ident-1");
            c.send_event(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_IDENTIFIER,
                &iw.into_bytes(),
            )
            .unwrap();
            let mut aw = WireWriter::new();
            aw.put_string("macos-com.apple.Safari");
            c.send_event(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_APP_ID,
                &aw.into_bytes(),
            )
            .unwrap();
            let mut tw = WireWriter::new();
            tw.put_string("Safari - Start Page");
            c.send_event(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_TITLE,
                &tw.into_bytes(),
            )
            .unwrap();
            c.send_event(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_DONE,
                &[],
            )
            .unwrap();
        }
        // Client sends zcosmic_toplevel_info_v1.get_cosmic_toplevel(cosmic_id, foreign_id).
        assert!(proxy.poll_events().unwrap().is_empty());
        comp.lock().unwrap().pump().unwrap();
        let cosmic_id = {
            let st = state.lock().unwrap();
            assert_eq!(st.cosmic_handles.len(), 1);
            assert_eq!(st.cosmic_handles[0].1, foreign_id);
            st.cosmic_handles[0].0
        };

        // Compositor sends output_enter, geometry (100, 50, 900, 640), state=[activated], and info.done.
        {
            let c = comp.lock().unwrap();
            let mut ow = WireWriter::new();
            ow.put_u32(output_id);
            c.send_event(
                cosmic_id,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_OUTPUT_ENTER,
                &ow.into_bytes(),
            )
            .unwrap();
            let mut gw = WireWriter::new();
            gw.put_u32(output_id);
            gw.put_i32(100);
            gw.put_i32(50);
            gw.put_i32(900);
            gw.put_i32(640);
            c.send_event(
                cosmic_id,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_GEOMETRY,
                &gw.into_bytes(),
            )
            .unwrap();
            let mut sw = WireWriter::new();
            sw.put_array(&cosmic_opcodes::ZCOSMIC_TOPLEVEL_STATE_ACTIVATED.to_le_bytes());
            c.send_event(
                cosmic_id,
                cosmic_opcodes::ZCOSMIC_TOPLEVEL_HANDLE_EVT_STATE,
                &sw.into_bytes(),
            )
            .unwrap();
            c.send_event(info_id, cosmic_opcodes::ZCOSMIC_TOPLEVEL_INFO_EVT_DONE, &[])
                .unwrap();
        }

        let events = proxy.poll_events().unwrap();
        assert_eq!(
            events,
            vec![
                ProxyEvent::ForeignToplevelState {
                    app_id: "macos-com.apple.Safari".into(),
                    title: "Safari - Start Page".into(),
                    // Includes output origin offset (10, 20)!
                    x: 110,
                    y: 70,
                    width: 900,
                    height: 640,
                    has_geometry: true,
                    activated: true,
                    minimized: false,
                    maximized: false,
                    fullscreen: false,
                },
                ProxyEvent::ForeignActiveWindowChanged {
                    app_id: "macos-com.apple.Safari".into(),
                    title: "Safari - Start Page".into(),
                },
            ]
        );

        // macOS -> COSMIC activation, minimize/unminimize, and close requests.
        assert!(proxy.cosmic_activate_app_id("macos-com.apple.Safari").unwrap());
        assert!(proxy.cosmic_set_minimized_app_id("macos-com.apple.Safari", true).unwrap());
        assert!(proxy.cosmic_set_minimized_app_id("macos-com.apple.Safari", false).unwrap());
        assert!(proxy.cosmic_close_app_id("macos-com.apple.Safari").unwrap());
        comp.lock().unwrap().pump().unwrap();
        {
            let st = state.lock().unwrap();
            assert_eq!(st.activations, vec![(cosmic_id, seat_id)]);
            assert_eq!(st.minimized_reqs, vec![(cosmic_id, true), (cosmic_id, false)]);
            assert_eq!(st.close_reqs, vec![cosmic_id]);
        }

        // Compositor closes the foreign toplevel -> emits ForeignToplevelClosed and destroys cosmic handle first.
        comp.lock()
            .unwrap()
            .send_event(
                foreign_id,
                cosmic_opcodes::EXT_FOREIGN_TOPLEVEL_HANDLE_EVT_CLOSED,
                &[],
            )
            .unwrap();
        let closed_events = proxy.poll_events().unwrap();
        assert_eq!(
            closed_events,
            vec![ProxyEvent::ForeignToplevelClosed {
                app_id: "macos-com.apple.Safari".into(),
            }]
        );
        comp.lock().unwrap().pump().unwrap();
        assert_eq!(state.lock().unwrap().destroyed, vec![cosmic_id, foreign_id]);
    }

    #[test]
    fn input_map_window_target_fields_and_proportional_surface_mapping() {
        use super::input_map::*;
        use crate::geometry::MacRect;

        let fields = mouse_event_window_target_fields(777, 9100, 42);
        assert_eq!(
            fields,
            [
                (CG_MOUSE_EVENT_NUMBER_FIELD, 42),
                (CG_EVENT_TARGET_UNIX_PROCESS_ID_FIELD, 9100),
                (CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_FIELD, 777),
                (CG_MOUSE_EVENT_WINDOW_UNDER_MOUSE_POINTER_CAN_HANDLE_FIELD, 777),
            ]
        );
        assert_eq!(
            keyboard_event_target_field(9100),
            (CG_EVENT_TARGET_UNIX_PROCESS_ID_FIELD, 9100)
        );

        // Staged macOS window (760x520pt at virtual stage origin 1920, 48) mapped onto a
        // 2x Retina KWin logical surface (1520x1040). Midpoint (760, 520) hits exact center
        // (1920 + 380, 48 + 260) regardless of scale field.
        let target = InputTarget {
            host_pid: 9100,
            quartz_rect: MacRect::new(1920.0, 48.0, 760.0, 520.0),
            csd_inset_y: 0,
            scale: 2.0,
        };
        assert_eq!(
            surface_to_quartz_point_for_surface(target, Some((1520, 1040)), 760.0, 520.0),
            (2300.0, 308.0)
        );
        // Without explicit surface size, divides cleanly by target.scale (2.0).
        assert_eq!(
            surface_to_quartz_point_for_surface(target, None, 760.0, 520.0),
            (2300.0, 308.0)
        );
    }

    #[test]
    fn binds_wl_output_and_xdg_output_for_hidpi_scale_discovery() {
        let (a, b) = UnixStream::pair().unwrap();
        b.set_nonblocking(true).unwrap();
        let (comp, _state) = MiniCompositor::new(b);
        let done = Arc::new(AtomicBool::new(false));
        let done_srv = Arc::clone(&done);

        let srv_thread = std::thread::spawn(move || {
            let mut c = comp;
            let mut xdg_out_id = 0u32;
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while !done_srv.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                let mut tmp = [0u8; 4096];
                let mut fds = VecDeque::new();
                match recv_with_fds(c.stream.as_raw_fd(), &mut tmp, &mut fds) {
                    Ok(n) if n > 0 => c.rx_buf.extend_from_slice(&tmp[..n]),
                    Ok(_) => break,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                        continue;
                    }
                    Err(_) => break,
                }
                while c.rx_buf.len() >= 8 {
                    let obj = u32::from_ne_bytes(c.rx_buf[0..4].try_into().unwrap());
                    let w1 = u32::from_ne_bytes(c.rx_buf[4..8].try_into().unwrap());
                    let size = (w1 >> 16) as usize;
                    let opcode = (w1 & 0xffff) as u16;
                    if c.rx_buf.len() < size {
                        break;
                    }
                    let payload = c.rx_buf[8..size].to_vec();
                    c.rx_buf.drain(..size);
                    let kind = c.object_types.get(&obj).copied().unwrap_or("");
                    match (kind, opcode) {
                        ("wl_display", opcodes::WL_DISPLAY_GET_REGISTRY) => {
                            let mut r = WireReader::new(&payload);
                            let reg_id = r.get_u32().unwrap();
                            c.object_types.insert(reg_id, "wl_registry");
                            for (name, iface, ver) in [
                                (1, "wl_compositor", 4),
                                (2, "wl_shm", 1),
                                (3, "xdg_wm_base", 2),
                                (4, "wl_output", 4),
                                (5, "zxdg_output_manager_v1", 3),
                            ] {
                                let mut w = WireWriter::new();
                                w.put_u32(name);
                                w.put_string(iface);
                                w.put_u32(ver);
                                let frame = encode_frame(
                                    reg_id,
                                    opcodes::WL_REGISTRY_EVT_GLOBAL,
                                    &w.into_bytes(),
                                )
                                .unwrap();
                                send_with_fds(c.stream.as_raw_fd(), &frame, &[]).unwrap();
                            }
                        }
                        ("wl_display", opcodes::WL_DISPLAY_SYNC) => {
                            let mut r = WireReader::new(&payload);
                            let cb = r.get_u32().unwrap();
                            let mut w = WireWriter::new();
                            w.put_u32(0);
                            let frame =
                                encode_frame(cb, opcodes::WL_CALLBACK_EVT_DONE, &w.into_bytes())
                                    .unwrap();
                            send_with_fds(c.stream.as_raw_fd(), &frame, &[]).unwrap();
                        }
                        ("wl_registry", opcodes::WL_REGISTRY_BIND) => {
                            let mut r = WireReader::new(&payload);
                            let _name = r.get_u32().unwrap();
                            let iface = r.get_string().unwrap();
                            let _ver = r.get_u32().unwrap();
                            let new_id = r.get_u32().unwrap();
                            match iface.as_str() {
                                "wl_output" => {
                                    let out_id = new_id;
                                    c.object_types.insert(new_id, "wl_output");
                                    // Mode: 2408x1506 physical Retina pixels, CURRENT flag = 1.
                                    let mut mw = WireWriter::new();
                                    mw.put_u32(cosmic_opcodes::WL_OUTPUT_MODE_CURRENT);
                                    mw.put_i32(2408);
                                    mw.put_i32(1506);
                                    mw.put_i32(60000);
                                    let mframe = encode_frame(
                                        out_id,
                                        cosmic_opcodes::WL_OUTPUT_EVT_MODE,
                                        &mw.into_bytes(),
                                    )
                                    .unwrap();
                                    send_with_fds(c.stream.as_raw_fd(), &mframe, &[]).unwrap();
                                    let mut sw = WireWriter::new();
                                    sw.put_i32(2);
                                    let sframe = encode_frame(
                                        out_id,
                                        cosmic_opcodes::WL_OUTPUT_EVT_SCALE,
                                        &sw.into_bytes(),
                                    )
                                    .unwrap();
                                    send_with_fds(c.stream.as_raw_fd(), &sframe, &[]).unwrap();
                                }
                                "zxdg_output_manager_v1" => {
                                    c.object_types.insert(new_id, "zxdg_output_manager_v1");
                                }
                                _ => {}
                            }
                        }
                        ("zxdg_output_manager_v1", cosmic_opcodes::ZXDG_OUTPUT_MANAGER_GET_XDG_OUTPUT) => {
                            let mut r = WireReader::new(&payload);
                            xdg_out_id = r.get_u32().unwrap();
                            let _wl_out = r.get_u32().unwrap();
                            // KWin at 150% fractional scale: logical size = 1605x1004.
                            let mut lw = WireWriter::new();
                            lw.put_i32(1605);
                            lw.put_i32(1004);
                            let lframe = encode_frame(
                                xdg_out_id,
                                cosmic_opcodes::ZXDG_OUTPUT_EVT_LOGICAL_SIZE,
                                &lw.into_bytes(),
                            )
                            .unwrap();
                            send_with_fds(c.stream.as_raw_fd(), &lframe, &[]).unwrap();
                        }
                        _ => {}
                    }
                }
            }
            assert_ne!(xdg_out_id, 0);
        });

        let mut proxy = WaylandProxyClient::from_stream(a).unwrap();
        let _ = proxy.poll_events();
        done.store(true, Ordering::Release);
        srv_thread.join().unwrap();
        assert_eq!(proxy.primary_output_logical_size(), Some((1605, 1004)));
        let s = proxy.primary_output_scale().unwrap();
        assert!((s - 1.5).abs() < 0.01, "expected ~1.5x fractional KWin scale, got {s}");
    }

    #[test]
    fn first_click_on_unfocused_staged_window_warps_cursor_synchronously() {
        use crate::geometry::MacRect;
        use crate::macos_ax::VirtualStageBounds;

        let (mut proxy, comp, state) = spawn_mini_proxy();
        let stage = VirtualStageBounds {
            display_id: 9020,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        proxy.set_virtual_stage(Some(stage));
        proxy
            .create_window(10, "macos-com.apple.Safari", "Safari", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();

        let (surf_id, ptr_id) = {
            let st = state.lock().unwrap();
            (st.wl_surfaces[0], st.pointer_id.expect("wl_pointer bound"))
        };
        proxy.set_input_target(
            10,
            4200,
            MacRect::new(1944.0, 24.0, 800.0, 600.0),
            0,
            1.0,
        );

        // Windowed mode, unfocused staged window: hover alone does NOT warp.
        assert!(!proxy.sole_wm_mode());
        assert_eq!(proxy.focused_staged_window(), None);
        {
            let mut w = WireWriter::new();
            w.put_u32(1);
            w.put_u32(surf_id);
            w.put_fixed(18.0);
            w.put_fixed(14.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &w.into_bytes())
                .unwrap();

            // First click (e.g. on macOS traffic-light close button at (18, 14)):
            let mut b = WireWriter::new();
            b.put_u32(2);
            b.put_u32(10);
            b.put_u32(opcodes::WL_POINTER_BUTTON_LEFT);
            b.put_u32(opcodes::WL_POINTER_BUTTON_STATE_PRESSED);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_BUTTON, &b.into_bytes())
                .unwrap();
        }

        struct StagedActivateHook {
            activated: Vec<(u32, i32)>,
        }
        impl ProxyPollHooks for StagedActivateHook {
            fn on_pointer_activate_staged(&mut self, cg_window_id: u32, host_pid: i32) -> bool {
                self.activated.push((cg_window_id, host_pid));
                true
            }
        }
        let mut hook = StagedActivateHook {
            activated: Vec::new(),
        };
        proxy.poll_events_with_hook_handler(&mut hook).unwrap();

        assert_eq!(hook.activated, vec![(10, 4200)]);
        assert_eq!(proxy.focused_staged_window(), Some(10));
        assert_eq!(
            proxy.warp_count(),
            1,
            "first click on an unfocused staged window MUST warp cursor synchronously before mouseDown"
        );
        assert_eq!(proxy.last_warped_cursor(), Some((1962.0, 38.0)));
    }

    #[test]
    fn staged_cursor_point_uses_proportional_surface_size_and_leave_clears_drag() {
        use crate::geometry::MacRect;
        use crate::macos_ax::VirtualStageBounds;

        let stage = VirtualStageBounds {
            display_id: 9021,
            x: 1920.0,
            y: 0.0,
            w: 1920.0,
            h: 1200.0,
            scale: 2.0,
        };
        // Staged macOS window is 800x600pt while Wayland logical surface is 1200x900 (1.5x).
        let target = input_map::InputTarget {
            host_pid: 4200,
            quartz_rect: MacRect::new(1944.0, 24.0, 800.0, 600.0),
            csd_inset_y: 0,
            scale: 1.0, // stale scale; surface_size overrides proportionally!
        };
        let warped = input_map::compute_staged_cursor_point_for_surface(
            Some(stage),
            target,
            Some((1200, 900)),
            600.0,
            450.0,
        );
        assert_eq!(warped, Some((2344.0, 324.0)));

        // Verify pointer leave clears any active mouse drag so hover never gets stuck dragging.
        let (mut proxy, comp, state) = spawn_mini_proxy();
        proxy
            .create_window(11, "macos-com.apple.TextEdit", "TextEdit", 800, 600)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();
        comp.lock().unwrap().pump().unwrap();
        let (surf_id, ptr_id) = {
            let st = state.lock().unwrap();
            (st.wl_surfaces[0], st.pointer_id.expect("wl_pointer bound"))
        };
        proxy.set_input_target(11, 4201, MacRect::new(100.0, 100.0, 800.0, 600.0), 0, 1.0);
        // Simulate an active drag in MouseStateTracker and then receive WL_POINTER_EVT_LEAVE.
        let _ = proxy.mouse_state.resolve(
            11,
            200.0,
            200.0,
            Some((opcodes::WL_POINTER_BUTTON_LEFT, true)),
            std::time::Instant::now(),
        );
        assert_eq!(proxy.mouse_state.dragging_window(), Some(11));
        {
            let mut e = WireWriter::new();
            e.put_u32(1);
            e.put_u32(surf_id);
            e.put_fixed(100.0);
            e.put_fixed(100.0);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_ENTER, &e.into_bytes())
                .unwrap();

            let mut l = WireWriter::new();
            l.put_u32(2);
            l.put_u32(surf_id);
            comp.lock()
                .unwrap()
                .send_event(ptr_id, opcodes::WL_POINTER_EVT_LEAVE, &l.into_bytes())
                .unwrap();
        }
        proxy.poll_events().unwrap();
        assert_eq!(
            proxy.mouse_state.dragging_window(),
            None,
            "wl_pointer.leave must clear stuck drag state"
        );
    }

    #[test]
    fn evdev_to_macos_keycode_covers_numpad_and_iso_section() {
        assert_eq!(input_map::evdev_to_macos_keycode(71), Some(89)); // KP7
        assert_eq!(input_map::evdev_to_macos_keycode(78), Some(69)); // KP+
        assert_eq!(input_map::evdev_to_macos_keycode(82), Some(82)); // KP0
        assert_eq!(input_map::evdev_to_macos_keycode(83), Some(65)); // KP.
        assert_eq!(input_map::evdev_to_macos_keycode(86), Some(10)); // ISO 102nd
        assert_eq!(input_map::evdev_to_macos_keycode(98), Some(75)); // KP/
        assert_eq!(input_map::evdev_to_macos_keycode(117), Some(81)); // KP=
    }

    #[test]
    fn attach_capture_frame_rejects_negative_offset_and_stride_overflow() {
        let (mut proxy, comp, _state) = spawn_mini_proxy();
        proxy
            .create_window(42, "macos-com.apple.Safari", "Safari", 400, 300)
            .unwrap();
        comp.lock().unwrap().pump().unwrap();
        proxy.poll_events().unwrap();

        let bad_offset = CapturedFrame {
            cg_window_id: 42,
            sequence: 1,
            buffer: CaptureBuffer::ShmFd {
                fd: crate::wayland_wire::create_zeroed_shm_fd(64).unwrap(),
                offset: -4,
                width: 4,
                height: 4,
                stride: 16,
                format: opcodes::WL_SHM_FORMAT_ARGB8888,
            },
        };
        assert!(proxy.attach_capture_frame(bad_offset).is_err());

        let overflow = CapturedFrame {
            cg_window_id: 42,
            sequence: 2,
            buffer: CaptureBuffer::ShmFd {
                fd: crate::wayland_wire::create_zeroed_shm_fd(64).unwrap(),
                offset: i32::MAX - 8,
                width: 4,
                height: 4,
                stride: 16,
                format: opcodes::WL_SHM_FORMAT_ARGB8888,
            },
        };
        assert!(proxy.attach_capture_frame(overflow).is_err());
    }
}
