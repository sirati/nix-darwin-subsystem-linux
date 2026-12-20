//! Core window bridge coordinator combining KWin/GNOME Wayland proxy surfaces,
//! JSON-lines IPC & D-Bus events, loop-free geometry reconciliation, zero-polling
//! `AXObserver`/`NSWorkspace` native macOS observation, Mode A `HoleGeometryUpdate`
//! emission, and on-demand zero-copy ScreenCaptureKit.

use std::collections::{HashMap, HashSet};
use std::io;
use std::os::fd::RawFd;
use std::time::Instant;

use crate::csd::{CSD_CORNER_RADIUS, DecorationMode};
use crate::dbus_bridge::DbusBridgeEvent;
use crate::geometry::{
    DisplayGeometry, HoleGeometryUpdate, ReconcileAction, Rect, RenderMode as ProxyMode,
    TrackedMacWindow, WindowReconciler, apply_crop_top_to_quartz, normalize_proxy_app_id,
    strip_crop_top_from_quartz,
};
use crate::kwin_ipc::{IpcMessage, format_err_reply, format_ok_reply, format_window_json};
use crate::macos_ax::{MacOsEvent, MacWindowBackend};
use crate::screencapture::{CaptureStatus, WindowCaptureBackend};
use crate::wayland_proxy::{ProxyEvent, WaylandProxyClient};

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

/// Orchestrates proxied macOS windows inside KWin 6 and GNOME 50.
pub struct WindowBridge<M: MacWindowBackend, C: WindowCaptureBackend> {
    display: DisplayGeometry,
    reconciler: WindowReconciler,
    windows: HashMap<u32, TrackedMacWindow>,
    app_id_index: HashMap<String, u32>,
    launched: HashSet<String>,
    drm_hole_punch_bundles: HashSet<String>,
    drm_hole_punch_windows: HashSet<u32>,
    drm_hole_punch_pids: HashSet<i32>,
    capture_paused_errors: HashSet<u32>,
    capturing: HashMap<u32, (i32, i32)>,
    recording_active: bool,
    overview_active: bool,
    proxy: Option<WaylandProxyClient>,
    mac_backend: M,
    capture_backend: C,
    hole_callback: Option<HoleUpdateCallback>,
    pending_hole_updates: Vec<HoleGeometryUpdate>,
    last_emitted_holes: HashMap<u32, HoleGeometryUpdate>,
    pending_wm_activations: Vec<String>,
}

impl<M: MacWindowBackend, C: WindowCaptureBackend> WindowBridge<M, C> {
    pub fn new(
        display: DisplayGeometry,
        reconciler: WindowReconciler,
        proxy: Option<WaylandProxyClient>,
        mac_backend: M,
        capture_backend: C,
    ) -> Self {
        Self {
            display,
            reconciler,
            windows: HashMap::new(),
            app_id_index: HashMap::new(),
            launched: Default::default(),
            drm_hole_punch_bundles: Default::default(),
            drm_hole_punch_windows: Default::default(),
            drm_hole_punch_pids: Default::default(),
            capture_paused_errors: Default::default(),
            capturing: Default::default(),
            recording_active: false,
            overview_active: false,
            proxy,
            mac_backend,
            capture_backend,
            hole_callback: None,
            pending_hole_updates: Vec::new(),
            last_emitted_holes: HashMap::new(),
            pending_wm_activations: Vec::new(),
        }
    }

    pub fn display(&self) -> DisplayGeometry {
        self.display
    }

    pub fn set_display(&mut self, display: DisplayGeometry) {
        self.display = display;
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

    /// Drain pending `app_id`s that should be activated inside KWin/GNOME in
    /// response to native macOS focus transitions.
    pub fn drain_wm_activations(&mut self) -> Vec<String> {
        std::mem::take(&mut self.pending_wm_activations)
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

        tracked.crop_top = self.mac_backend.window_crop_top(cg_window_id, host_pid);

        if let Some(proxy) = self.proxy.as_mut() {
            proxy.create_window(
                tracked.cg_window_id,
                &tracked.app_id,
                &tracked.title,
                tracked.kwin_rect.width,
                tracked.kwin_rect.height,
            )?;
            if proxy.decoration_mode(tracked.cg_window_id) == Some(DecorationMode::ClientSide) {
                tracked.corner_radius = CSD_CORNER_RADIUS as f32;
            }
        }

        if host_pid > 0 && !self.mac_backend.is_in_process_window(cg_window_id) {
            let _ = self.mac_backend.watch_pid(host_pid);
        }

        self.app_id_index
            .insert(tracked.app_id.clone(), tracked.cg_window_id);
        let id = tracked.cg_window_id;
        self.windows.insert(id, tracked);
        self.refresh_capture(id)?;
        self.emit_hole_update_if_changed(id);
        Ok(())
    }

    /// Unregister a window, stopping any capture, detaching its `AXObserver` if
    /// no sibling windows remain for that PID, emitting a hidden hole update,
    /// and destroying its Wayland proxy surface.
    pub fn unregister_window(&mut self, cg_window_id: u32) -> io::Result<()> {
        let Some(removed) = self.windows.remove(&cg_window_id) else {
            return Ok(());
        };
        if self.app_id_index.get(&removed.app_id) == Some(&cg_window_id) {
            self.app_id_index.remove(&removed.app_id);
            if let Some(other) = self.windows.values().find(|w| w.app_id == removed.app_id) {
                self.app_id_index
                    .insert(other.app_id.clone(), other.cg_window_id);
            }
        }
        self.last_emitted_holes.remove(&cg_window_id);
        self.drm_hole_punch_windows.remove(&cg_window_id);
        self.capture_paused_errors.remove(&cg_window_id);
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
        for id in self.windows.keys().copied().collect::<Vec<_>>() {
            self.refresh_capture(id)?;
            self.emit_hole_update_if_changed(id);
        }
        Ok(())
    }

    /// Stop all active ScreenCaptureKit streams (used during daemon shutdown).
    pub fn stop_all_captures(&mut self) -> io::Result<()> {
        self.capture_backend.stop_all()?;
        let ids: Vec<u32> = self.capturing.drain().map(|(id, _)| id).collect();
        for id in ids {
            if let Some(w) = self.windows.get_mut(&id) {
                w.render_mode = ProxyMode::NoRenderPlane;
            }
            if let Some(proxy) = self.proxy.as_mut() {
                let _ = proxy.revert_to_no_render_plane(id);
            }
        }
        Ok(())
    }

    pub fn render_mode(&self, id: u32) -> Option<RenderMode> {
        let w = self.windows.get(&id)?;
        Some(RenderMode::route(&w.bundle_id, self.is_drm_hole_punch(id)))
    }

    fn effective_mode_label(&self, id: u32) -> Option<&'static str> {
        match self.render_mode(id)? {
            RenderMode::EmbeddedWebView => Some("embedded_webview"),
            RenderMode::HolePunchDirect => Some("hole_punch_drm"),
            RenderMode::ZeroCopyScreenCapture => None,
        }
    }

    fn refresh_capture(&mut self, id: u32) -> io::Result<()> {
        let Some(w) = self.windows.get(&id) else {
            return Ok(());
        };
        let size = (w.kwin_rect.width.max(1), w.kwin_rect.height.max(1));
        let host_pid = w.host_pid;
        let macos_rect = w.macos_rect;
        let visible_for_capture = !w.minimized && w.workspace_visible;
        let mode = self.render_mode(id);
        let csd_h = self.csd_header_height_for(id);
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
        let (host_pid, crop_top, action, focus_changed) = {
            let Some(win) = self.windows.get_mut(&cg_window_id) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("unknown window id {cg_window_id}"),
                ));
            };
            let prev_active = win.active;
            if let Some(cr) = client_rect {
                win.client_rect = cr.clamped_min_size(1, 1);
            } else {
                win.client_rect = kwin_rect.clamped_min_size(1, 1);
            }
            if let Some(occ) = occluders {
                win.occluders = occ;
            }
            if let Some(vis) = workspace_visible {
                win.workspace_visible = vis;
            }
            let host_pid = win.host_pid;
            let crop_top = win.crop_top;
            // Align hole-punched / embedded WebKit windows directly to the
            // inner cutout rect below KWin's Breeze SSD titlebar or GNOME's
            // Adwaita CSD headerbar.
            let target_rect = if uses_hole {
                win.hole_geometry_update(false, csd_h).content_rect
            } else {
                kwin_rect
            };
            let action = self.reconciler.on_kwin_update(
                win,
                target_rect,
                active,
                minimized,
                &self.display,
                now,
            );
            // Keep outer frame coordinates tracked alongside inner client_rect.
            if matches!(action, ReconcileAction::ApplyToMacOs { .. }) {
                win.kwin_rect = kwin_rect.clamped_min_size(1, 1);
            }
            (host_pid, crop_top, action, prev_active != active)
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
                self.mac_backend
                    .set_geometry(cg_window_id, host_pid, target_quartz)?;
            }
            if minimized_changed {
                self.mac_backend
                    .set_minimized(cg_window_id, host_pid, minimized)?;
            }
            if raise_focus {
                self.mac_backend.raise_and_focus(cg_window_id, host_pid)?;
            }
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

    /// Close a proxied macOS window in response to KWin/GNOME closing it.
    pub fn handle_kwin_close(&mut self, cg_window_id: u32) -> io::Result<()> {
        let host_pid = self
            .windows
            .get(&cg_window_id)
            .map(|w| w.host_pid)
            .unwrap_or(0);
        let _ = self.mac_backend.close_window(cg_window_id, host_pid);
        self.unregister_window(cg_window_id)
    }

    /// Handle one decoded D-Bus event by dispatching it into the bridge command handler.
    pub fn handle_dbus_event(&mut self, event: DbusBridgeEvent, now: Instant) -> String {
        self.handle_ipc(Ok(event.into()), now)
    }

    fn discover_bundle(&mut self, bundle: &str, now: Instant) -> io::Result<()> {
        let filter = [bundle.to_owned()];
        for info in self.mac_backend.list_windows(&[], &filter)? {
            if info.bundle_id == bundle && info.on_screen {
                self.handle_macos_event(MacOsEvent::WindowCreated { info }, &[], &filter, now)?;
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

    /// Handle one parsed JSON-lines IPC message and return the JSON reply line.
    pub fn handle_ipc(&mut self, msg: Result<IpcMessage, String>, now: Instant) -> String {
        let msg = match msg {
            Ok(m) => m,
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
                match self.discover_bundle(&bundle_id, now) {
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
            IpcMessage::Ping => format_ok_reply("\"pong\":true"),
            IpcMessage::SetKwinOrigin {
                x,
                y,
                scale,
                screen_height,
            } => {
                self.display = DisplayGeometry::new(
                    x,
                    y,
                    scale.unwrap_or(self.display.scale),
                    screen_height.unwrap_or(self.display.primary_screen_height),
                );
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
                if let Err(e) = self.mac_backend.raise_and_focus(id, host_pid) {
                    return format_err_reply(&e.to_string());
                }
                let _ = self.refresh_capture(id);
                self.pending_wm_activations.push(canonical.clone());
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

    /// Drain Wayland events and the latest complete sample per active stream.
    pub fn step(&mut self, now: Instant) -> io::Result<()> {
        let events = match self.proxy.as_mut() {
            Some(proxy) => proxy.poll_events()?,
            None => Vec::new(),
        };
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
                        p.decoration_mode(cg_window_id) == Some(DecorationMode::ClientSide)
                    });
                    if let Some(win) = self.windows.get_mut(&cg_window_id) {
                        win.corner_radius = if is_csd && !maximized && !fullscreen {
                            CSD_CORNER_RADIUS as f32
                        } else {
                            0.0
                        };
                    }
                    if let Some(win) = self.windows.get(&cg_window_id) {
                        let rect = Rect::new(win.kwin_rect.x, win.kwin_rect.y, width, height);
                        let minimized = win.minimized;
                        let _ =
                            self.apply_kwin_geometry(cg_window_id, rect, activated, minimized, now);
                    }
                }
                ProxyEvent::CloseRequested { cg_window_id } => {
                    self.handle_kwin_close(cg_window_id)?;
                }
            }
        }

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
            let fail = match frame {
                Err(_) => true,
                Ok(None) => self.capture_backend.status(id) != CaptureStatus::Active,
                Ok(Some(frame)) => {
                    if let Some(proxy) = self.proxy.as_mut() {
                        match proxy.attach_capture_frame(frame) {
                            Ok(()) => false,
                            Err(e) if e.kind() == io::ErrorKind::Unsupported => true,
                            Err(e) => return Err(e),
                        }
                    } else {
                        false
                    }
                }
            };
            if fail {
                // Stop the broken capture stream cleanly without ever turning on
                // hole-punching for a ZeroCopyScreenCapture window.
                self.capture_paused_errors.insert(id);
                self.refresh_capture(id)?;
                self.emit_hole_update_if_changed(id);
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
                quartz_rect,
                ..
            } => {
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
                quartz_rect,
                crop_top,
                ..
            } => {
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
                    if minimized_changed
                        && minimized
                        && let Some(proxy) = self.proxy.as_mut()
                    {
                        let _ = proxy.set_minimized(cg_window_id);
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
                    self.pending_wm_activations.push(app_id);
                    if let Some(proxy) = self.proxy.as_mut() {
                        let _ = proxy.sync_host_clipboard_to_wayland();
                    }
                    return Ok(Some((id, action)));
                }
                Ok(None)
            }
            MacOsEvent::WindowCreated { info } => {
                let matches_watch = self.launched.contains(&info.bundle_id)
                    || watch_pids.contains(&info.host_pid)
                    || (!watch_bundles.is_empty()
                        && watch_bundles.iter().any(|b| b == &info.bundle_id))
                    || self.windows.values().any(|w| w.host_pid == info.host_pid);
                if matches_watch && !self.windows.contains_key(&info.cg_window_id) {
                    let content_quartz =
                        strip_crop_top_from_quartz(info.quartz_rect, info.crop_top);
                    let kwin_rect = self.display.quartz_to_kwin(content_quartz);
                    self.register_window(
                        info.cg_window_id,
                        info.host_pid,
                        info.bundle_id,
                        info.title,
                        None,
                        kwin_rect,
                    )?;
                    if let Some(win) = self.windows.get_mut(&info.cg_window_id)
                        && info.crop_top > 0.0
                    {
                        win.crop_top = info.crop_top;
                    }
                }
                Ok(None)
            }
            MacOsEvent::WindowDestroyed { cg_window_id, .. } => {
                if self.windows.contains_key(&cg_window_id) {
                    self.unregister_window(cg_window_id)?;
                }
                Ok(None)
            }
            MacOsEvent::AppLaunched {
                host_pid,
                bundle_id,
            } => {
                let matches_watch = (!watch_pids.is_empty() && watch_pids.contains(&host_pid))
                    || (!watch_bundles.is_empty() && watch_bundles.iter().any(|b| b == &bundle_id));
                if (matches_watch || self.launched.contains(&bundle_id)) && host_pid > 0 {
                    let _ = self.mac_backend.watch_pid(host_pid);
                    if self.launched.contains(&bundle_id) {
                        self.discover_bundle(&bundle_id, now)?;
                    }
                }
                Ok(None)
            }
            MacOsEvent::AppActivated {
                host_pid,
                bundle_id,
            } => {
                if self.launched.contains(&bundle_id) {
                    let _ = self.mac_backend.watch_pid(host_pid);
                    self.discover_bundle(&bundle_id, now)?;
                }
                if let Some(win) = self.windows.values().find(|w| {
                    w.host_pid == host_pid || (!bundle_id.is_empty() && w.bundle_id == bundle_id)
                }) {
                    let app_id = win.app_id.clone();
                    self.pending_wm_activations.push(app_id);
                }
                if let Some(proxy) = self.proxy.as_mut() {
                    let _ = proxy.sync_host_clipboard_to_wayland();
                }
                Ok(None)
            }
            MacOsEvent::AppTerminated { host_pid, .. } => {
                let dead_ids: Vec<u32> = self
                    .windows
                    .values()
                    .filter(|w| w.host_pid == host_pid)
                    .map(|w| w.cg_window_id)
                    .collect();
                for id in dead_ids {
                    self.unregister_window(id)?;
                }
                let _ = self.mac_backend.unwatch_pid(host_pid);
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
}
