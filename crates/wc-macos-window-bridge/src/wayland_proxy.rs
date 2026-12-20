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

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::path::Path;

use crate::csd::{
    CSD_CORNER_RADIUS, CSD_HEADER_HEIGHT, CsdButton, CsdHitZone, CsdPaintState, DecorationMode,
    HostClipboardBackend, SENTINEL_HOLE_ARGB, SENTINEL_SINGLE_PIXEL_RGBA, hit_test_csd,
    render_adwaita_csd_argb8888,
};
use crate::geometry::RenderMode;
use crate::screencapture::{CaptureBuffer, CapturedFrame};
use crate::wayland_wire::{
    WL_DISPLAY_ID, WaylandConnection, WireReader, create_shm_fd_with_bytes, opcodes,
};

/// Events emitted by the Linux Wayland compositor for proxied macOS windows.
#[derive(Debug, Clone, PartialEq, Eq)]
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

struct ProxySurface {
    wl_surface_id: u32,
    xdg_surface_id: u32,
    xdg_toplevel_id: u32,
    viewport_id: Option<u32>,
    decoration_id: Option<u32>,
    decoration_mode: DecorationMode,
    title: String,
    width: i32,
    height: i32,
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
    offered_utf8: Option<String>,
    pending_offers: HashMap<u32, Vec<String>>,
    last_host_change_count: i64,
    backend: Option<Box<dyn HostClipboardBackend>>,
}

/// Wayland client owning all macOS proxy toplevels inside KWin 6 or GNOME 50.
pub struct WaylandProxyClient {
    conn: WaylandConnection,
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
        if surf.decoration_mode == DecorationMode::ClientSide {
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

    /// Connect to the Linux compositor Wayland socket (e.g. `$session/kwin-0`
    /// or `$gnome_runtime/wayland-0`) and bind globals.
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let conn = WaylandConnection::connect(socket_path)?;
        Self::from_connection(conn)
    }

    /// Wrap an already-connected `UnixStream` (used by in-process mock compositor tests).
    pub fn from_stream(stream: UnixStream) -> io::Result<Self> {
        Self::from_connection(WaylandConnection::from_stream(stream))
    }

    pub fn raw_fd(&self) -> std::os::fd::RawFd {
        self.conn.raw_fd()
    }

    fn from_connection(mut conn: WaylandConnection) -> io::Result<Self> {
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
                "ext_data_control_manager_v1" if ext_dc.is_none() => {
                    ext_dc = Some((name, version.min(1)));
                }
                "zwlr_data_control_manager_v1" if wlr_dc.is_none() => {
                    wlr_dc = Some((name, version.min(2)));
                }
                _ => {}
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

    /// True if the compositor advertised `zxdg_decoration_manager_v1` (KWin 6 SSD).
    pub fn supports_server_side_decorations(&self) -> bool {
        self.globals.xdg_decoration_manager_id.is_some()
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
            cb.offered_utf8 = Some(new_text);
        }
        Ok(true)
    }

    pub fn decoration_mode(&self, cg_window_id: u32) -> Option<DecorationMode> {
        self.surfaces.get(&cg_window_id).map(|s| s.decoration_mode)
    }

    /// Returns the CSD headerbar height in pixels for `cg_window_id` (`38` when
    /// rendering GNOME 50 Adwaita CSD and not fullscreen, `0` for KWin SSD).
    pub fn csd_header_height(&self, cg_window_id: u32) -> i32 {
        self.surfaces.get(&cg_window_id).map_or(0, |s| {
            if s.decoration_mode == DecorationMode::ClientSide && !s.fullscreen {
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
                self.conn.xdg_toplevel_decoration_set_mode(
                    dec_id,
                    opcodes::ZXDG_TOPLEVEL_DECORATION_MODE_SERVER_SIDE,
                )?;
                self.decoration_to_cg.insert(dec_id, cg_window_id);
                (Some(dec_id), DecorationMode::ServerSide)
            } else {
                (None, DecorationMode::ClientSide)
            };

        // Initial role commit without a buffer per xdg-shell specification.
        self.conn.surface_commit(wl_surface_id)?;

        self.wl_surface_to_cg.insert(wl_surface_id, cg_window_id);
        self.xdg_surface_to_cg.insert(xdg_surface_id, cg_window_id);
        self.xdg_toplevel_to_cg.insert(xdg_toplevel_id, cg_window_id);
        self.surfaces.insert(
            cg_window_id,
            ProxySurface {
                wl_surface_id,
                xdg_surface_id,
                xdg_toplevel_id,
                viewport_id,
                decoration_id,
                decoration_mode,
                title: title.to_string(),
                width,
                height,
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
            },
        );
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

        let w = paint_state.width;
        let h = paint_state.height;

        match mode {
            DecorationMode::ServerSide => {
                // Drop any prior CSD shm buffer if the compositor switched us to SSD.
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
            DecorationMode::ClientSide => {
                if !needs_csd_repaint {
                    return Ok(());
                }
                let bytes = render_adwaita_csd_argb8888(&paint_state);
                let stride = w.saturating_mul(4);
                let fd = create_shm_fd_with_bytes(&bytes)?;
                let pool_id = self.conn.shm_create_pool(
                    self.globals.shm_id,
                    fd.as_raw_fd(),
                    bytes.len() as i32,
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
            }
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
                    let size = stride.max(4).saturating_mul(height.max(1));
                    let pool = self
                        .conn
                        .shm_create_pool(self.globals.shm_id, fd.as_raw_fd(), size)?;
                    let buf_id = self.conn.shm_pool_create_buffer(
                        pool,
                        0,
                        width.max(1),
                        height.max(1),
                        stride.max(4),
                        opcodes::WL_SHM_FORMAT_ARGB8888,
                    )?;
                    (
                        LiveCaptureBuffer {
                            buffer_id: buf_id,
                            shm_pool_id: Some(pool),
                            _backing_fd: Some(fd),
                        },
                        width.max(1),
                        height.max(1),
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
                let size = offset
                    .saturating_add(stride.max(4).saturating_mul(height.max(1)))
                    .max(4);
                let pool = self
                    .conn
                    .shm_create_pool(self.globals.shm_id, fd.as_raw_fd(), size)?;
                let buf_id = self.conn.shm_pool_create_buffer(
                    pool,
                    offset,
                    width.max(1),
                    height.max(1),
                    stride.max(4),
                    format,
                )?;
                (
                    LiveCaptureBuffer {
                        buffer_id: buf_id,
                        shm_pool_id: Some(pool),
                        _backing_fd: Some(fd),
                    },
                    width.max(1),
                    height.max(1),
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

        let (dest_w, dest_h) = match self.surfaces.get(&frame.cg_window_id) {
            Some(s) if viewport_id.is_some() && s.configured && s.width > 0 && s.height > 0 => {
                (s.width, s.height)
            }
            _ => (w, h),
        };
        if let Some(vp) = viewport_id {
            self.conn.viewport_set_destination(vp, dest_w, dest_h)?;
        }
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
        let prev = match self.surfaces.get_mut(&cg_window_id) {
            Some(s) => {
                s.render_mode = RenderMode::NoRenderPlane;
                // Force CSD re-attach when reverting from capture frames.
                s.last_csd_paint = None;
                s.active_capture_buffer.take()
            }
            None => return Ok(()),
        };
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
        if let Some(csd_buf) = surface.active_csd_buffer {
            let _ = self.conn.buffer_destroy(csd_buf.buffer_id);
            let _ = self.conn.shm_pool_destroy(csd_buf.shm_pool_id);
        }
        if let Some(buf) = surface.active_capture_buffer {
            self.retire_capture(buf);
        }
        self.input_targets.remove(&cg_window_id);
        self.mouse_state.clear_window(cg_window_id);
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
            if surf.decoration_mode != DecorationMode::ClientSide {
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
        let (mode, toplevel_id, w, h, maximized, fullscreen, prev_pressed) = {
            let Some(surf) = self.surfaces.get(&cg_id) else {
                return Ok(());
            };
            (
                surf.decoration_mode,
                surf.xdg_toplevel_id,
                surf.width,
                surf.height,
                surf.maximized,
                surf.fullscreen,
                surf.pressed_button,
            )
        };
        if mode != DecorationMode::ClientSide {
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
                    if let Some(seat_id) = self.globals.seat_id {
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
                        if maximized {
                            self.conn.xdg_toplevel_unset_maximized(toplevel_id)?;
                        } else {
                            self.conn.xdg_toplevel_set_maximized(toplevel_id)?;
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
            if mimes.iter().any(|m| m == "text/plain;charset=utf-8") {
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
        // Wait briefly (up to 100ms) for the Wayland clipboard owner to write into the pipe.
        let mut collected = Vec::new();
        let mut entries = [wc_unix_ipc::PollEntry::new(read_fd.as_fd(), libc::POLLIN)];
        let mut buf = [0u8; 4096];
        for _ in 0..8 {
            if wc_unix_ipc::poll_fds(&mut entries, 20).unwrap_or(0) == 0 {
                break;
            }
            let Ok(n) = (&read_fd).read(&mut buf) else {
                break;
            };
            if n > 0 {
                collected.extend_from_slice(&buf[..n]);
                if collected.len() >= 1024 * 1024 {
                    break;
                }
            } else {
                break;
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

    /// Poll and dispatch any pending Wayland events from the compositor (non-blocking).
    pub fn poll_events(&mut self) -> io::Result<Vec<ProxyEvent>> {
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
                        if let Some(id) = self.native_pointer_target(self.pointer_surface_id, sx, sy)
                        {
                            if let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id) {
                                self.update_csd_hover(cg_id, sx, sy)?;
                            }
                            #[cfg(target_os = "macos")]
                            if let Some(&target) = self.input_targets.get(&id) {
                                let flags = self.modifiers.cg_flags();
                                native_input::post_mouse(
                                    &mut self.mouse_state,
                                    id,
                                    target,
                                    sx,
                                    sy,
                                    None,
                                    flags,
                                );
                            }
                            #[cfg(not(target_os = "macos"))]
                            let _ = id;
                            continue;
                        }
                        if let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id) {
                            self.update_csd_hover(cg_id, sx, sy)?;
                        }
                    }
                    opcodes::WL_POINTER_EVT_LEAVE => {
                        let prev = self.pointer_surface_id.take();
                        if let Some(surf_id) = prev
                            && let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id)
                        {
                            let changed = if let Some(s) = self.surfaces.get_mut(&cg_id) {
                                s.pressed_button = None;
                                if s.hovered_button.take().is_some() {
                                    s.configured
                                        && s.render_mode == RenderMode::NoRenderPlane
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
                        if let Some(id) = self.native_pointer_target(self.pointer_surface_id, sx, sy)
                        {
                            if let Some(surf_id) = self.pointer_surface_id
                                && let Some(&cg_id) = self.wl_surface_to_cg.get(&surf_id)
                            {
                                self.update_csd_hover(cg_id, sx, sy)?;
                            }
                            #[cfg(target_os = "macos")]
                            if let Some(&target) = self.input_targets.get(&id) {
                                let flags = self.modifiers.cg_flags();
                                native_input::post_mouse(
                                    &mut self.mouse_state,
                                    id,
                                    target,
                                    sx,
                                    sy,
                                    None,
                                    flags,
                                );
                            }
                            #[cfg(not(target_os = "macos"))]
                            let _ = id;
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
                        let _time = r.get_u32()?;
                        let button = r.get_u32()?;
                        let state = r.get_u32()?;
                        if let Some(id) = self.native_pointer_target(
                            self.pointer_surface_id,
                            self.pointer_x,
                            self.pointer_y,
                        ) {
                            #[cfg(target_os = "macos")]
                            if let Some(&target) = self.input_targets.get(&id) {
                                let flags = self.modifiers.cg_flags();
                                native_input::post_mouse(
                                    &mut self.mouse_state,
                                    id,
                                    target,
                                    self.pointer_x,
                                    self.pointer_y,
                                    Some((button, state != 0)),
                                    flags,
                                );
                            }
                            #[cfg(not(target_os = "macos"))]
                            let _ = (id, button, state);
                            continue;
                        }
                        self.handle_pointer_button(serial, button, state, &mut out)?;
                    }
                    4 => {
                        let mut r = WireReader::new(&msg.payload);
                        let _time = r.get_u32()?;
                        let axis = r.get_u32()?;
                        let value = r.get_fixed()?;
                        if let Some(id) = self.native_pointer_target(
                            self.pointer_surface_id,
                            self.pointer_x,
                            self.pointer_y,
                        ) {
                            #[cfg(target_os = "macos")]
                            if let Some(&target) = self.input_targets.get(&id) {
                                let flags = self.modifiers.cg_flags();
                                native_input::post_scroll(
                                    target,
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
                            cb.active_source_id = None;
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
                                let _ = std::fs::File::from(fd).write_all(text.as_bytes());
                            }
                        }
                        opcodes::DATA_CONTROL_SOURCE_EVT_CANCELLED => {
                            if let Some(src) = cb.active_source_id.take() {
                                let _ = self.conn.data_control_source_destroy(src);
                            }
                        }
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
                        surf.decoration_mode = new_mode;
                        surf.last_csd_paint = None;
                        surf.configured && surf.render_mode == RenderMode::NoRenderPlane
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
                    if pending.width > 0 {
                        surf.width = pending.width;
                    }
                    if pending.height > 0 {
                        surf.height = pending.height;
                    }
                    let focus_changed = surf.activated != pending.activated;
                    surf.activated = pending.activated;
                    surf.maximized = pending.maximized;
                    surf.fullscreen = pending.fullscreen;
                    surf.configured = true;
                    (
                        surf.render_mode,
                        focus_changed,
                        ProxyEvent::Configured {
                            cg_window_id: cg_id,
                            width: surf.width,
                            height: surf.height,
                            activated: pending.activated,
                            resizing: pending.resizing,
                            maximized: pending.maximized,
                            fullscreen: pending.fullscreen,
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
            87 => Some(103), // F11
            88 => Some(111), // F12
            96 => Some(76),  // Keypad Enter
            97 => Some(62),  // Right Ctrl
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
    }

    impl MouseStateTracker {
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
        InputTarget, MouseStateTracker, evdev_to_macos_keycode, scroll_axis_to_quartz_pixels,
        surface_to_quartz_point,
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
    }

    fn post_with_flags(pid: i32, event: Event, flags: u64) {
        // SAFETY: each caller transfers one CGEventCreate result, possibly null.
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(event) } {
            // SAFETY: the retained event lives through flags update and synchronous post.
            unsafe {
                CGEventSetFlags(event.as_ptr(), flags);
                CGEventPostToPid(pid, event.as_ptr());
            }
        }
    }

    pub(super) fn post_mouse(
        mouse_state: &mut MouseStateTracker,
        window_id: u32,
        target: InputTarget,
        sx: f64,
        sy: f64,
        button: Option<(u32, bool)>,
        flags: u64,
    ) {
        let (qx, qy) = surface_to_quartz_point(target, sx, sy);
        let Some(resolved) = mouse_state.resolve(window_id, qx, qy, button, Instant::now()) else {
            return;
        };
        let point = Point { x: qx, y: qy };
        // SAFETY: CoreGraphics accepts a null default source and valid event kind/point/button.
        let raw = unsafe {
            CGEventCreateMouseEvent(null_mut(), resolved.kind, point, resolved.button)
        };
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(raw) } {
            // SAFETY: retained CGEvent lives through field updates and CGEventPostToPid.
            unsafe {
                if resolved.click_count > 0 {
                    CGEventSetIntegerValueField(
                        event.as_ptr(),
                        K_CG_MOUSE_EVENT_CLICK_STATE,
                        resolved.click_count,
                    );
                }
                CGEventSetFlags(event.as_ptr(), flags);
                CGEventPostToPid(target.host_pid, event.as_ptr());
            }
        }
    }

    pub(super) fn post_scroll(
        target: InputTarget,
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
        let (qx, qy) = surface_to_quartz_point(target, sx, sy);
        // SAFETY: The wheel count matches the supplied signed 32-bit pixel deltas.
        let raw = unsafe { CGEventCreateScrollWheelEvent(null_mut(), 0, 2, v, h) };
        if let Some(event) = unsafe { wc_macos_abi::cf::CfRef::<()>::from_owned(raw) } {
            // SAFETY: retained CGEvent lives through location/flags updates and post.
            unsafe {
                CGEventSetLocation(event.as_ptr(), Point { x: qx, y: qy });
                CGEventSetFlags(event.as_ptr(), flags);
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
