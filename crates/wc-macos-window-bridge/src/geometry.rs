//! Pure coordinate translation, tracked window state machine, and loop-free
//! geometry reconciliation between KWin and native macOS windows.

use std::time::{Duration, Instant};

/// Integer rectangle in KWin logical coordinates (top-left origin relative to
/// KWin's output/content area).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    pub const fn new(x: i32, y: i32, width: i32, height: i32) -> Self {
        Self { x, y, width, height }
    }

    pub const fn has_positive_size(&self) -> bool {
        self.width > 0 && self.height > 0
    }

    pub fn clamped_min_size(&self, min_w: i32, min_h: i32) -> Self {
        Self {
            x: self.x,
            y: self.y,
            width: self.width.max(min_w),
            height: self.height.max(min_h),
        }
    }

    pub fn approx_eq(&self, other: &Self, epsilon: i32) -> bool {
        let Ok(eps) = u32::try_from(epsilon) else {
            return false;
        };
        self.x.abs_diff(other.x) <= eps
            && self.y.abs_diff(other.y) <= eps
            && self.width.abs_diff(other.width) <= eps
            && self.height.abs_diff(other.height) <= eps
    }
}

/// Floating-point rectangle in macOS display points.
///
/// Depending on the conversion helper, `y` is either in Quartz/Accessibility
/// coordinates (origin at top-left of the primary display, +y downward) or
/// AppKit/Cocoa coordinates (origin at bottom-left of the primary display, +y
/// upward).
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct MacRect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl MacRect {
    pub const fn new(x: f64, y: f64, width: f64, height: f64) -> Self {
        Self { x, y, width, height }
    }

    pub fn approx_eq(&self, other: &Self, pos_eps: f64, size_eps: f64) -> bool {
        (self.x - other.x).abs() <= pos_eps
            && (self.y - other.y).abs() <= pos_eps
            && (self.width - other.width).abs() <= size_eps
            && (self.height - other.height).abs() <= size_eps
    }
}

/// Mapping parameters between KWin's content area and macOS screen space.
///
/// - `(kwin_origin_x, kwin_origin_y)` is the top-left corner of KWin's content
///   area in macOS Quartz top-left points.
/// - `scale` is the ratio of KWin coordinate units per macOS point (default
///   `1.0`; e.g. `2.0` when KWin coordinates are 2x Retina backing pixels while
///   Quartz/AX uses 1x points).
/// - `primary_screen_height` is the height of macOS's primary display in
///   points, required to flip between Quartz (top-left) and Cocoa (bottom-left)
///   Y coordinates.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct DisplayGeometry {
    pub kwin_origin_x: f64,
    pub kwin_origin_y: f64,
    pub scale: f64,
    pub primary_screen_height: f64,
}

impl Default for DisplayGeometry {
    fn default() -> Self {
        Self {
            kwin_origin_x: 0.0,
            kwin_origin_y: 0.0,
            scale: 1.0,
            primary_screen_height: 900.0,
        }
    }
}

impl DisplayGeometry {
    pub fn new(
        kwin_origin_x: f64,
        kwin_origin_y: f64,
        scale: f64,
        primary_screen_height: f64,
    ) -> Self {
        let safe_origin_x = if kwin_origin_x.is_finite() { kwin_origin_x } else { 0.0 };
        let safe_origin_y = if kwin_origin_y.is_finite() { kwin_origin_y } else { 0.0 };
        let safe_scale = if scale.is_finite() && scale > 0.0 { scale } else { 1.0 };
        let safe_height = if primary_screen_height.is_finite() && primary_screen_height > 0.0 {
            primary_screen_height
        } else {
            900.0
        };
        Self {
            kwin_origin_x: safe_origin_x,
            kwin_origin_y: safe_origin_y,
            scale: safe_scale,
            primary_screen_height: safe_height,
        }
    }

    fn effective_scale(&self) -> f64 {
        if self.scale.is_finite() && self.scale > 0.0 {
            self.scale
        } else {
            1.0
        }
    }

    /// Translate KWin top-left coordinates to macOS Quartz/AX top-left points.
    pub fn kwin_to_quartz(&self, kwin: Rect) -> MacRect {
        let s = self.effective_scale();
        MacRect {
            x: self.kwin_origin_x + (kwin.x as f64) / s,
            y: self.kwin_origin_y + (kwin.y as f64) / s,
            width: (kwin.width.max(1) as f64) / s,
            height: (kwin.height.max(1) as f64) / s,
        }
    }

    /// Translate macOS Quartz/AX top-left points to KWin top-left coordinates.
    pub fn quartz_to_kwin(&self, quartz: MacRect) -> Rect {
        let s = self.effective_scale();
        Rect {
            x: ((quartz.x - self.kwin_origin_x) * s).round() as i32,
            y: ((quartz.y - self.kwin_origin_y) * s).round() as i32,
            width: (quartz.width * s).round().max(1.0) as i32,
            height: (quartz.height * s).round().max(1.0) as i32,
        }
    }

    /// Convert Quartz top-left points to Cocoa (`NSWindow`) bottom-left points.
    pub fn quartz_to_cocoa(&self, quartz: MacRect) -> MacRect {
        MacRect {
            x: quartz.x,
            y: self.primary_screen_height - (quartz.y + quartz.height),
            width: quartz.width,
            height: quartz.height,
        }
    }

    /// Convert Cocoa (`NSWindow`) bottom-left points to Quartz top-left points.
    pub fn cocoa_to_quartz(&self, cocoa: MacRect) -> MacRect {
        MacRect {
            x: cocoa.x,
            y: self.primary_screen_height - (cocoa.y + cocoa.height),
            width: cocoa.width,
            height: cocoa.height,
        }
    }

    /// Translate KWin top-left coordinates directly to Cocoa (`NSWindow`) frame.
    pub fn kwin_to_cocoa(&self, kwin: Rect) -> MacRect {
        self.quartz_to_cocoa(self.kwin_to_quartz(kwin))
    }

    /// Translate a Cocoa (`NSWindow`) frame directly to KWin coordinates.
    pub fn cocoa_to_kwin(&self, cocoa: MacRect) -> Rect {
        self.quartz_to_kwin(self.cocoa_to_quartz(cocoa))
    }
}

/// Compute the effective ratio of Linux compositor logical units per macOS
/// Quartz point (`DisplayGeometry.scale`) from live host window dimensions
/// (`wc-compositor` content rect in macOS points + backing scale) and the
/// Linux compositor's `wl_output` / `zxdg_output_v1` logical workspace metrics.
///
/// Examples:
/// - MacBook Neo Retina 2x (`1204x753` pt, `backing=2.0`) with KWin at 100%
///   (`2408x1506` logical) -> `2.0` KWin units per macOS point.
/// - MacBook Neo Retina 2x (`1204x753` pt, `backing=2.0`) with KWin at 150%
///   (`1605x1004` logical) -> `4/3` (~`1.3333`) KWin units per macOS point.
/// - MacBook Neo Retina 2x (`1204x753` pt, `backing=2.0`) with KWin at 200%
///   (`1204x753` logical) -> `1.0` KWin unit per macOS point.
/// - 1x display (`1280x800` pt, `backing=1.0`) with KWin at 100% -> `1.0`.
pub fn compute_effective_display_scale(
    host_width_pt: f64,
    host_height_pt: f64,
    host_backing_scale: f64,
    output_logical_size: Option<(i32, i32)>,
    output_scale: Option<f64>,
    fallback_scale: f64,
) -> f64 {
    let safe_fallback = if fallback_scale.is_finite() && fallback_scale > 0.0 {
        fallback_scale
    } else {
        1.0
    };
    if let Some((lw, lh)) = output_logical_size
        && lw > 0
        && lh > 0
        && host_width_pt.is_finite()
        && host_height_pt.is_finite()
        && host_width_pt > 0.0
        && host_height_pt > 0.0
    {
        let rx = f64::from(lw) / host_width_pt;
        let ry = f64::from(lh) / host_height_pt;
        if rx.is_finite()
            && ry.is_finite()
            && (0.25..=8.0).contains(&rx)
            && (0.25..=8.0).contains(&ry)
        {
            let rel_diff = (rx - ry).abs() / rx.max(ry);
            if rel_diff <= 0.05 {
                let avg = 0.5 * (rx + ry);
                // Snap within 0.002 to exact integer/half-integer ratios (1.0, 1.5, 2.0, etc.).
                let half_snapped = (avg * 2.0).round() / 2.0;
                if (avg - half_snapped).abs() <= 0.002 {
                    return half_snapped;
                }
                return avg;
            }
        }
    }
    if let Some(s_wl) = output_scale
        && s_wl.is_finite()
        && s_wl > 0.0
        && host_backing_scale.is_finite()
        && host_backing_scale > 0.0
    {
        return (host_backing_scale / s_wl).clamp(0.25, 8.0);
    }
    safe_fallback
}

/// How the Wayland proxy surface inside KWin is backed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RenderMode {
    /// Default mode: 1x1 transparent proxy buffer scaled via `wp_viewporter`.
    /// Allocates zero GPU plane pixels while KWin manages tiling, positioning,
    /// resizing, stacking, Alt+Tab, Overview, minimize, and close.
    #[default]
    NoRenderPlane,
    /// Active ONLY when Linux screen recording is enabled: attaches a live
    /// zero-copy `IOSurface` / `dmabuf` / shared frame from ScreenCaptureKit.
    ZeroCopyScreenRecord,
}

impl RenderMode {
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::NoRenderPlane => "no_render_plane",
            Self::ZeroCopyScreenRecord => "zero_copy_screen_record",
        }
    }
}

/// Echo suppression record for a recently applied push in one direction.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SyncStamp {
    pub at: Instant,
    pub kwin_rect: Rect,
    pub macos_rect: MacRect,
    pub active: bool,
    pub minimized: bool,
}

/// Hole-punching geometry update ready to forward straight to `wc-compositor`'s
/// `ToFace::SetHoles`.
#[derive(Debug, Clone, PartialEq)]
pub struct HoleGeometryUpdate {
    pub app_id: String,
    pub content_rect: Rect,
    pub corner_radius: f32,
    pub occluders: Vec<Rect>,
    pub visible: bool,
}

/// Default standard macOS titlebar height in Quartz points when finer AX child
/// geometry is unavailable for a titled window.
pub const DEFAULT_MACOS_TITLEBAR_PT: f64 = 28.0;

/// Environment variable that opts into cropping native macOS titlebars
/// (`crop_top > 0`). Disabled by default so proxied macOS windows display the
/// entire macOS window (including unified titlebars/toolbars like Safari tabs,
/// Clock, System Settings, and Finder) inside KWin's frame.
pub const MAC_CROP_TITLEBAR_ENV: &str = "WC_MAC_CROP_TITLEBAR";

/// Returns `true` only when `WC_MAC_CROP_TITLEBAR=1` is explicitly set.
pub fn mac_crop_titlebar_enabled() -> bool {
    std::env::var_os(MAC_CROP_TITLEBAR_ENV).is_some_and(|v| v == "1")
}

/// Resolve the effective `crop_top` offset in Quartz points. Returns `0.0`
/// unless titlebar cropping is explicitly opted in (`WC_MAC_CROP_TITLEBAR=1`).
pub fn effective_crop_top(raw_crop_top: f64, crop_titlebar_enabled: bool) -> f64 {
    if crop_titlebar_enabled && raw_crop_top.is_finite() && raw_crop_top > 0.0 {
        raw_crop_top
    } else {
        0.0
    }
}

/// Compute the top titlebar crop offset (`crop_top`, in Quartz points) for a
/// native macOS window from Accessibility child rects, clamped safely to
/// `[0.0, window_height * 0.5]`.
///
/// Precedence:
/// 1. Explicit content child top (`content_y - window_y`) when strictly inside the window.
/// 2. Toolbar bottom (`toolbar_bottom_y - window_y`) when present.
/// 3. Traffic-light close button geometry (`(close_y - window_y) * 2 + close_h`).
/// 4. Fallback `0.0` (borderless/fullscreen) or `DEFAULT_MACOS_TITLEBAR_PT` when
///    `has_standard_titlebar` is true.
pub fn compute_crop_top_from_rects(
    window_y: f64,
    window_height: f64,
    content_y: Option<f64>,
    toolbar_bottom_y: Option<f64>,
    close_button_y_and_h: Option<(f64, f64)>,
    has_standard_titlebar: bool,
) -> f64 {
    if !window_height.is_finite() || window_height <= 1.0 {
        return 0.0;
    }
    let max_crop = (window_height * 0.5).max(0.0);

    let candidate = if let Some(cy) = content_y
        && cy.is_finite()
        && cy > window_y + 1.0
    {
        cy - window_y
    } else if let Some(tb) = toolbar_bottom_y
        && tb.is_finite()
        && tb > window_y + 1.0
    {
        tb - window_y
    } else if let Some((by, bh)) = close_button_y_and_h
        && by.is_finite()
        && bh.is_finite()
        && bh > 0.0
        && by >= window_y
    {
        (by - window_y) * 2.0 + bh
    } else if has_standard_titlebar {
        DEFAULT_MACOS_TITLEBAR_PT
    } else {
        0.0
    };

    if candidate.is_finite() && candidate > 0.0 {
        candidate.min(max_crop)
    } else {
        0.0
    }
}

/// Shift a target content Quartz rectangle upward by `crop_top` so the native
/// macOS window's content area aligns 1:1 with the Linux proxy hole while its
/// native titlebar sits hidden behind Linux chrome (Mode A hole-punching).
pub fn apply_crop_top_to_quartz(content_quartz: MacRect, crop_top: f64) -> MacRect {
    let crop = if crop_top.is_finite() && crop_top > 0.0 {
        crop_top
    } else {
        0.0
    };
    MacRect {
        x: content_quartz.x,
        y: content_quartz.y - crop,
        width: content_quartz.width,
        height: content_quartz.height + crop,
    }
}

/// Remove `crop_top` from an observed macOS window Quartz rectangle to recover
/// the visible content rectangle.
pub fn strip_crop_top_from_quartz(window_quartz: MacRect, crop_top: f64) -> MacRect {
    let crop = if crop_top.is_finite() && crop_top > 0.0 {
        crop_top.min((window_quartz.height - 1.0).max(0.0))
    } else {
        0.0
    };
    MacRect {
        x: window_quartz.x,
        y: window_quartz.y + crop,
        width: window_quartz.width,
        height: (window_quartz.height - crop).max(1.0),
    }
}

/// Complete tracked state for one native macOS window proxied inside KWin/GNOME.
#[derive(Debug, Clone, PartialEq)]
pub struct TrackedMacWindow {
    pub cg_window_id: u32,
    pub host_pid: i32,
    pub bundle_id: String,
    pub title: String,
    pub app_id: String,
    pub kwin_rect: Rect,
    pub client_rect: Rect,
    pub macos_rect: MacRect,
    pub crop_top: f64,
    pub corner_radius: f32,
    pub occluders: Vec<Rect>,
    pub workspace_visible: bool,
    pub active: bool,
    pub minimized: bool,
    pub render_mode: RenderMode,
    pub last_kwin_push: Option<SyncStamp>,
    pub last_macos_push: Option<SyncStamp>,
}

/// Primary prefix matching `macos-<sanitized_bundle_id>.desktop` and `StartupWMClass`
/// so GNOME Dash and KDE Plasma Task Manager match running native macOS windows
/// to their generated `.desktop` icons cleanly.
pub const MACOS_APP_ID_PREFIX: &str = "macos-";

/// Legacy prefix accepted alongside [`MACOS_APP_ID_PREFIX`] for backwards
/// compatibility with existing KWin/IPC callers.
pub const LEGACY_MACOS_APP_ID_PREFIX: &str = "macos.";

/// Sanitize a macOS bundle identifier identically to `wc_hl_container::macos_apps::sanitize_bundle_id`.
pub fn sanitize_bundle_id(bundle_id: &str) -> String {
    let mut out = String::with_capacity(bundle_id.len());
    for ch in bundle_id.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_start_matches('.');
    if trimmed.is_empty() {
        "unknown".to_string()
    } else {
        trimmed.to_string()
    }
}

/// True if `app_id` identifies a Waycompose macOS proxy window (`macos-...` or legacy `macos....`).
pub fn is_macos_proxy_app_id(app_id: &str) -> bool {
    app_id.starts_with(MACOS_APP_ID_PREFIX) || app_id.starts_with(LEGACY_MACOS_APP_ID_PREFIX)
}

/// Normalize either `macos-<id>` or legacy `macos.<id>` to canonical `macos-<sanitized_id>`.
pub fn normalize_proxy_app_id(app_id: &str) -> String {
    let trimmed = app_id.trim();
    if let Some(rest) = trimmed.strip_prefix(MACOS_APP_ID_PREFIX) {
        format!("{MACOS_APP_ID_PREFIX}{}", sanitize_bundle_id(rest))
    } else if let Some(rest) = trimmed.strip_prefix(LEGACY_MACOS_APP_ID_PREFIX) {
        format!("{MACOS_APP_ID_PREFIX}{}", sanitize_bundle_id(rest))
    } else {
        trimmed.to_string()
    }
}

/// Build a canonical Wayland `app_id` matching `.desktop` `StartupWMClass`
/// (`macos-<sanitized_bundle_id>`).
pub fn canonical_app_id(bundle_id: &str, explicit_app_id: Option<&str>) -> String {
    if let Some(id) = explicit_app_id {
        let trimmed = id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    let trimmed = bundle_id.trim();
    if let Some(rest) = trimmed
        .strip_prefix(MACOS_APP_ID_PREFIX)
        .or_else(|| trimmed.strip_prefix(LEGACY_MACOS_APP_ID_PREFIX))
    {
        format!("{MACOS_APP_ID_PREFIX}{}", sanitize_bundle_id(rest))
    } else if trimmed.is_empty() {
        format!("{MACOS_APP_ID_PREFIX}unknown")
    } else {
        format!("{MACOS_APP_ID_PREFIX}{}", sanitize_bundle_id(trimmed))
    }
}

impl TrackedMacWindow {
    pub fn new(
        cg_window_id: u32,
        host_pid: i32,
        bundle_id: impl Into<String>,
        title: impl Into<String>,
        explicit_app_id: Option<&str>,
        kwin_rect: Rect,
        display: &DisplayGeometry,
    ) -> Self {
        let bundle_id = bundle_id.into();
        let app_id = canonical_app_id(&bundle_id, explicit_app_id);
        let kwin_rect = kwin_rect.clamped_min_size(1, 1);
        let macos_rect = display.kwin_to_quartz(kwin_rect);
        Self {
            cg_window_id,
            host_pid,
            bundle_id,
            title: title.into(),
            app_id,
            kwin_rect,
            client_rect: kwin_rect,
            macos_rect,
            crop_top: 0.0,
            corner_radius: 0.0,
            occluders: Vec::new(),
            workspace_visible: true,
            active: false,
            minimized: false,
            render_mode: RenderMode::NoRenderPlane,
            last_kwin_push: None,
            last_macos_push: None,
        }
    }

    /// Build a [`HoleGeometryUpdate`] representing this proxy window's visible
    /// hole-punching content area, corner radius, and occluders for
    /// `wc-compositor`'s `ToFace::SetHoles`.
    pub fn hole_geometry_update(
        &self,
        overview_active: bool,
        csd_header_height: i32,
    ) -> HoleGeometryUpdate {
        let inset_top = csd_header_height.max(0);
        let content_rect = if inset_top > 0 && self.client_rect.height > inset_top {
            Rect::new(
                self.client_rect.x,
                self.client_rect.y.saturating_add(inset_top),
                self.client_rect.width,
                (self.client_rect.height - inset_top).max(1),
            )
        } else {
            self.client_rect
        };
        let visible = !self.minimized
            && self.workspace_visible
            && !overview_active
            && content_rect.has_positive_size();
        HoleGeometryUpdate {
            app_id: self.app_id.clone(),
            content_rect,
            corner_radius: self.corner_radius,
            occluders: self.occluders.clone(),
            visible,
        }
    }
}

/// Tuning parameters for hysteresis and echo suppression.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReconcilerConfig {
    /// Duration after pushing geometry in one direction during which a matching
    /// observation from the opposite side is suppressed as an echo.
    pub echo_window: Duration,
    /// Minimum change in macOS Quartz position (points) to trigger an AX move.
    pub position_epsilon_pts: f64,
    /// Minimum change in macOS Quartz size (points) to trigger an AX resize.
    pub size_epsilon_pts: f64,
    /// Minimum change in KWin integer coordinates (px) to treat as distinct.
    pub kwin_epsilon_px: i32,
}

impl Default for ReconcilerConfig {
    fn default() -> Self {
        Self {
            echo_window: Duration::from_millis(250),
            position_epsilon_pts: 1.5,
            size_epsilon_pts: 1.5,
            kwin_epsilon_px: 2,
        }
    }
}

/// Result of reconciling a geometry/state event from either KWin or macOS.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ReconcileAction {
    /// No-op (echo suppressed or delta within hysteresis epsilon).
    None,
    /// Forward updated geometry/state from KWin to the native macOS window.
    ApplyToMacOs {
        quartz: MacRect,
        geometry_changed: bool,
        minimized_changed: bool,
        minimized: bool,
        raise_focus: bool,
    },
    /// Forward updated geometry/state observed on macOS back to KWin tracking.
    ApplyToKwin {
        kwin: Rect,
        geometry_changed: bool,
        minimized_changed: bool,
        minimized: bool,
        active: bool,
    },
}

/// Loop-free bidirectional reconciler with hysteresis and echo suppression.
#[derive(Debug, Clone, Copy, Default)]
pub struct WindowReconciler {
    pub config: ReconcilerConfig,
}

impl WindowReconciler {
    pub const fn new(config: ReconcilerConfig) -> Self {
        Self { config }
    }

    /// Reconcile a geometry/state update sent by KWin.
    pub fn on_kwin_update(
        &self,
        win: &mut TrackedMacWindow,
        raw_kwin: Rect,
        active: bool,
        minimized: bool,
        display: &DisplayGeometry,
        now: Instant,
    ) -> ReconcileAction {
        let new_kwin = raw_kwin.clamped_min_size(1, 1);

        // Echo suppression: if macOS just pushed this same geometry to KWin
        // within `echo_window`, ignore the bounce-back.
        if let Some(stamp) = win.last_macos_push
            && now.saturating_duration_since(stamp.at) <= self.config.echo_window
            && new_kwin.approx_eq(&stamp.kwin_rect, self.config.kwin_epsilon_px)
            && minimized == stamp.minimized
            && active == stamp.active
        {
            return ReconcileAction::None;
        }

        let target_quartz = display.kwin_to_quartz(new_kwin);
        let geometry_changed = !target_quartz.approx_eq(
            &win.macos_rect,
            self.config.position_epsilon_pts,
            self.config.size_epsilon_pts,
        );
        let minimized_changed = minimized != win.minimized;
        let raise_focus = active && !win.active && !minimized;

        if !geometry_changed && !minimized_changed && !raise_focus {
            // Keep tracking exact active flag even on deactivation without
            // issuing redundant AX calls.
            win.active = active;
            return ReconcileAction::None;
        }

        win.kwin_rect = new_kwin;
        win.macos_rect = target_quartz;
        win.active = active;
        win.minimized = minimized;
        win.last_kwin_push = Some(SyncStamp {
            at: now,
            kwin_rect: new_kwin,
            macos_rect: target_quartz,
            active,
            minimized,
        });

        ReconcileAction::ApplyToMacOs {
            quartz: target_quartz,
            geometry_changed,
            minimized_changed,
            minimized,
            raise_focus,
        }
    }

    /// Reconcile a geometry/state observation polled from macOS CG/AX.
    pub fn on_macos_observed(
        &self,
        win: &mut TrackedMacWindow,
        observed_quartz: MacRect,
        active: bool,
        minimized: bool,
        display: &DisplayGeometry,
        now: Instant,
    ) -> ReconcileAction {
        // Echo suppression: while a KWin-driven move/resize is in flight on
        // macOS (within `echo_window`), ignore stale or echoed macOS window
        // observations so KWin's authoritative geometry is not overwritten
        // before AppKit/AX settles.
        if let Some(stamp) = win.last_kwin_push
            && now.saturating_duration_since(stamp.at) <= self.config.echo_window
        {
            return ReconcileAction::None;
        }

        let observed_kwin = display.quartz_to_kwin(observed_quartz);
        let geometry_changed =
            !observed_kwin.approx_eq(&win.kwin_rect, self.config.kwin_epsilon_px);
        let minimized_changed = minimized != win.minimized;
        let active_changed = active != win.active;

        if !geometry_changed && !minimized_changed && !active_changed {
            return ReconcileAction::None;
        }

        win.macos_rect = observed_quartz;
        win.kwin_rect = observed_kwin;
        win.minimized = minimized;
        win.active = active;
        win.last_macos_push = Some(SyncStamp {
            at: now,
            kwin_rect: observed_kwin,
            macos_rect: observed_quartz,
            active,
            minimized,
        });

        ReconcileAction::ApplyToKwin {
            kwin: observed_kwin,
            geometry_changed,
            minimized_changed,
            minimized,
            active,
        }
    }

    /// Transition render mode when Linux screen recording toggles on or off.
    /// Returns `Some(new_mode)` only when the mode actually changes.
    pub fn set_recording_active(
        win: &mut TrackedMacWindow,
        recording_active: bool,
    ) -> Option<RenderMode> {
        let target = if recording_active {
            RenderMode::ZeroCopyScreenRecord
        } else {
            RenderMode::NoRenderPlane
        };
        if win.render_mode == target {
            None
        } else {
            win.render_mode = target;
            Some(target)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_crop_top_zero_preserves_full_macos_window_and_opt_in_crops() {
        let raw = compute_crop_top_from_rects(
            100.0,
            600.0,
            Some(152.0),
            Some(138.0),
            Some((108.0, 12.0)),
            true,
        );
        assert_eq!(raw, 52.0);

        // Default (WC_MAC_CROP_TITLEBAR != "1"): crop_top is 0.0 so the entire
        // macOS window (including unified titlebars/toolbars) is preserved 1:1.
        let default_crop = effective_crop_top(raw, false);
        assert_eq!(default_crop, 0.0);
        let target = MacRect::new(200.0, 140.0, 960.0, 640.0);
        assert_eq!(apply_crop_top_to_quartz(target, default_crop), target);
        assert_eq!(strip_crop_top_from_quartz(target, default_crop), target);

        // Opt-in (WC_MAC_CROP_TITLEBAR=1): preserves computed titlebar crop.
        let opted_in_crop = effective_crop_top(raw, true);
        assert_eq!(opted_in_crop, 52.0);
        assert_eq!(
            apply_crop_top_to_quartz(target, opted_in_crop),
            MacRect::new(200.0, 88.0, 960.0, 692.0)
        );
    }

    #[test]
    fn effective_display_scale_and_hole_punch_coordinates_have_zero_drift() {
        // 1x display at 100% KWin -> 1.0
        assert_eq!(
            compute_effective_display_scale(1280.0, 800.0, 1.0, Some((1280, 800)), Some(1.0), 1.0),
            1.0
        );
        // MacBook Neo Retina 2x (1204x753 pt) with KWin at 100% (2408x1506 logical) -> 2.0
        let s_retina_100 =
            compute_effective_display_scale(1204.0, 753.0, 2.0, Some((2408, 1506)), Some(1.0), 1.0);
        assert_eq!(s_retina_100, 2.0);
        // MacBook Neo Retina 2x with KWin at 150% (1605x1004 logical) -> ~4/3
        let s_retina_150 =
            compute_effective_display_scale(1204.0, 753.0, 2.0, Some((1605, 1004)), Some(1.5), 1.0);
        assert!((s_retina_150 - (4.0 / 3.0)).abs() < 0.002, "got {s_retina_150}");
        // MacBook Neo Retina 2x with KWin at 200% (1204x753 logical) -> 1.0
        assert_eq!(
            compute_effective_display_scale(1204.0, 753.0, 2.0, Some((1204, 753)), Some(2.0), 1.0),
            1.0
        );
        // Fallback when Wayland output metrics are unavailable preserves prior scale.
        assert_eq!(
            compute_effective_display_scale(1204.0, 753.0, 2.0, None, None, 1.0),
            1.0
        );

        // Verify zero drift at top-left (0, 0), mid-screen, and bottom-right on 2x Retina:
        // KWin window moves by (dx, dy) in KWin logical units -> macOS Quartz moves by (dx/2, dy/2),
        // matching the exact screen position of KWin's rendered cutout inside wc-compositor!
        let origin_x = 120.0;
        let origin_y = 64.0;
        let d2 = DisplayGeometry::new(origin_x, origin_y, s_retina_100, 900.0);
        for (kx, ky, kw, kh) in [
            (0, 0, 800, 600),
            (600, 400, 800, 600),
            (1400, 800, 800, 600),
        ] {
            let q = d2.kwin_to_quartz(Rect::new(kx, ky, kw, kh));
            assert_eq!(q.x, origin_x + (kx as f64) / 2.0);
            assert_eq!(q.y, origin_y + (ky as f64) / 2.0);
            assert_eq!(q.width, (kw as f64) / 2.0);
            assert_eq!(q.height, (kh as f64) / 2.0);
            // Round-trip back to KWin is exact.
            assert_eq!(d2.quartz_to_kwin(q), Rect::new(kx, ky, kw, kh));
        }

        // Verify 1x display has 1:1 mapping everywhere.
        let d1 = DisplayGeometry::new(50.0, 30.0, 1.0, 900.0);
        let q1 = d1.kwin_to_quartz(Rect::new(500, 320, 640, 480));
        assert_eq!(q1, MacRect::new(550.0, 350.0, 640.0, 480.0));
    }

    #[test]
    fn rect_approx_eq_and_display_geometry_handle_extremes_without_overflow() {
        let min_rect = Rect::new(i32::MIN, i32::MIN, 100, 100);
        let max_rect = Rect::new(i32::MAX, i32::MAX, 100, 100);
        assert!(!min_rect.approx_eq(&max_rect, 2));
        assert!(!Rect::new(-1, 0, 10, 10).approx_eq(&Rect::new(i32::MAX, 0, 10, 10), 2));
        assert!(!Rect::new(0, 0, 10, 10).approx_eq(&Rect::new(0, 0, 10, 10), -1));

        let safe = DisplayGeometry::new(f64::NAN, f64::INFINITY, -2.0, f64::NEG_INFINITY);
        assert_eq!(safe.kwin_origin_x, 0.0);
        assert_eq!(safe.kwin_origin_y, 0.0);
        assert_eq!(safe.scale, 1.0);
        assert_eq!(safe.primary_screen_height, 900.0);
    }
}
