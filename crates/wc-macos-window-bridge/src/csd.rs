//! Lightweight GNOME 50 / Adwaita Client-Side Decoration (CSD) renderer,
//! hit-tester, `#010201` Mode A/B sentinel fill constants, and zero-polling
//! `NSPasteboard` clipboard backend for `WaylandProxyClient`.

use std::sync::{Arc, Mutex};

use crate::wayland_wire::opcodes;

/// Height in logical pixels of the GNOME 50 Adwaita CSD headerbar.
pub const CSD_HEADER_HEIGHT: i32 = 38;

/// Top corner radius in logical pixels for floating Adwaita CSD windows.
pub const CSD_CORNER_RADIUS: i32 = 12;

/// Interactive edge resize hit-zone thickness in logical pixels.
pub const CSD_RESIZE_BORDER: i32 = 6;

/// Near-black `#010201` sentinel RGB color for `wc-compositor`'s scoped Metal
/// hole punch-out in Mode A/B (`WL_SHM_FORMAT_ARGB8888` opaque pixel).
pub const SENTINEL_HOLE_R: u8 = 0x01;
pub const SENTINEL_HOLE_G: u8 = 0x02;
pub const SENTINEL_HOLE_B: u8 = 0x01;
pub const SENTINEL_HOLE_ARGB: u32 = 0xFF01_0201;

/// 32-bit UNORM RGBA tuple for `wp_single_pixel_buffer_manager_v1` representing
/// opaque `#010201` sentinel pixels.
pub const SENTINEL_SINGLE_PIXEL_RGBA: (u32, u32, u32, u32) = (
    (SENTINEL_HOLE_R as u32) * 0x0101_0101,
    (SENTINEL_HOLE_G as u32) * 0x0101_0101,
    (SENTINEL_HOLE_B as u32) * 0x0101_0101,
    0xFFFF_FFFF,
);

/// Active decoration mode for a proxy Wayland toplevel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecorationMode {
    /// Compositor draws native frames (`zxdg_decoration_manager_v1`, e.g. KWin 6 Breeze).
    ServerSide,
    /// Proxy renders a 38px Adwaita CSD headerbar (e.g. GNOME 50.4 / Mutter).
    ClientSide,
}

/// Interactive window control buttons in the Adwaita CSD headerbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsdButton {
    Minimize,
    Maximize,
    Close,
}

/// Result of hit-testing pointer coordinates `(x, y)` on a CSD proxy surface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CsdHitZone {
    Button(CsdButton),
    TitlebarDrag,
    ResizeEdge(u32),
    Content,
}

/// Visual state controlling CSD headerbar rendering.
/// Repaints occur ONLY when this struct changes (0% idle CPU).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsdPaintState {
    pub width: i32,
    pub height: i32,
    pub title: String,
    pub focused: bool,
    pub maximized: bool,
    pub fullscreen: bool,
    pub hovered: Option<CsdButton>,
}

const BTN_DIAMETER: i32 = 24;
const BTN_RADIUS: i32 = BTN_DIAMETER / 2;
const BTN_SPACING: i32 = 32;
const BTN_RIGHT_MARGIN: i32 = 10;

fn button_center(width: i32, btn: CsdButton) -> (i32, i32) {
    let cy = CSD_HEADER_HEIGHT / 2;
    let right_cx = width - BTN_RIGHT_MARGIN - BTN_RADIUS;
    let cx = match btn {
        CsdButton::Close => right_cx,
        CsdButton::Maximize => right_cx - BTN_SPACING,
        CsdButton::Minimize => right_cx - BTN_SPACING * 2,
    };
    (cx, cy)
}

/// Hit-test `(x, y)` in surface-local logical coordinates on a CSD window.
pub fn hit_test_csd(
    width: i32,
    height: i32,
    x: f64,
    y: f64,
    maximized: bool,
    fullscreen: bool,
) -> CsdHitZone {
    if fullscreen || !x.is_finite() || !y.is_finite() {
        return CsdHitZone::Content;
    }
    let xi = x.round() as i32;
    let yi = y.round() as i32;

    // 1. Check circular headerbar buttons first so clicks near the top-right
    // corner never accidentally initiate a resize instead of Close.
    if (0..CSD_HEADER_HEIGHT).contains(&yi) {
        let r2 = i64::from(BTN_RADIUS) * i64::from(BTN_RADIUS);
        for btn in [CsdButton::Close, CsdButton::Maximize, CsdButton::Minimize] {
            let (cx, cy) = button_center(width, btn);
            let dx = i64::from(xi) - i64::from(cx);
            let dy = i64::from(yi) - i64::from(cy);
            if dx * dx + dy * dy <= r2 {
                return CsdHitZone::Button(btn);
            }
        }
    }

    // 2. Interactive resize edges (when floating, not maximized).
    if !maximized {
        let mut edges: u32 = opcodes::XDG_TOPLEVEL_RESIZE_EDGE_NONE;
        if yi < CSD_RESIZE_BORDER {
            edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_TOP;
        } else if yi >= height.saturating_sub(CSD_RESIZE_BORDER) {
            edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_BOTTOM;
        }
        if xi < CSD_RESIZE_BORDER {
            edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_LEFT;
        } else if xi >= width.saturating_sub(CSD_RESIZE_BORDER) {
            edges |= opcodes::XDG_TOPLEVEL_RESIZE_EDGE_RIGHT;
        }
        if edges != opcodes::XDG_TOPLEVEL_RESIZE_EDGE_NONE {
            return CsdHitZone::ResizeEdge(edges);
        }
    }

    // 3. Remaining headerbar area drags the window.
    if (0..CSD_HEADER_HEIGHT).contains(&yi) {
        return CsdHitZone::TitlebarDrag;
    }

    CsdHitZone::Content
}

/// Maximum CSD surface width/height accepted by [`render_adwaita_csd_argb8888`]
/// to prevent integer overflow or OOM on malformed compositor configures.
pub const MAX_CSD_SURFACE_DIM: i32 = 8192;

/// Render a full ARGB8888 pixel buffer (`width * height * 4` bytes) containing:
/// - A 38px Adwaita-styled CSD headerbar (rounded top corners, centered title,
///   circular minimize/maximize/close buttons with hover highlights)
/// - A solid `#010201` (`SENTINEL_HOLE_ARGB`) content area below `y = 38`
///   for `wc-compositor`'s scoped Metal hole punch-out.
pub fn render_adwaita_csd_argb8888(state: &CsdPaintState) -> Vec<u8> {
    let clamped_w = state.width.clamp(1, MAX_CSD_SURFACE_DIM);
    let clamped_h = state.height.clamp(1, MAX_CSD_SURFACE_DIM);
    let w = clamped_w as usize;
    let h = clamped_h as usize;
    let mut pixels = vec![0u32; w * h];

    let header_h = if state.fullscreen {
        0
    } else {
        (CSD_HEADER_HEIGHT as usize).min(h)
    };
    let radius = if state.maximized || state.fullscreen {
        0
    } else {
        CSD_CORNER_RADIUS.min(clamped_w / 2).min(clamped_h / 2)
    };

    // Adwaita Dark headerbar palette.
    let bg_color: u32 = if state.focused { 0xFF30_3030 } else { 0xFF24_2424 };
    let top_highlight: u32 = if state.focused { 0xFF3D_3D3D } else { 0xFF2E_2E2E };
    let divider_color: u32 = 0xFF1C_1C1C;
    let title_color: u32 = if state.focused { 0xFFFF_FFFF } else { 0xFF9A_9996 };

    // Fill headerbar rows.
    for y in 0..header_h {
        let row_color = if y == 0 {
            top_highlight
        } else if y + 1 == header_h {
            divider_color
        } else {
            bg_color
        };
        let row_start = y * w;
        for x in 0..w {
            pixels[row_start + x] = row_color;
        }
    }

    // Fill content rows with exact `#010201` sentinel pixels.
    for y in header_h..h {
        let row_start = y * w;
        for x in 0..w {
            pixels[row_start + x] = SENTINEL_HOLE_ARGB;
        }
    }

    // Draw Adwaita circular window control buttons and crisp centered title.
    if header_h >= 28 && clamped_w >= 120 {
        draw_button(&mut pixels, w, h, state, clamped_w, CsdButton::Minimize);
        draw_button(&mut pixels, w, h, state, clamped_w, CsdButton::Maximize);
        draw_button(&mut pixels, w, h, state, clamped_w, CsdButton::Close);

        // Centered title clipped safely away from buttons.
        let right_reserved = BTN_RIGHT_MARGIN + BTN_SPACING * 3 + 8;
        let max_title_w = (clamped_w - right_reserved * 2).max(0);
        if max_title_w >= 12 && !state.title.is_empty() {
            draw_centered_title(
                &mut pixels,
                w,
                h,
                &state.title,
                header_h as i32,
                max_title_w,
                title_color,
            );
        }
    }

    // Apply rounded top corners (alpha = 0 outside corner arcs).
    if radius > 0 {
        apply_rounded_top_corners(&mut pixels, w, h, radius);
    }

    let mut out = Vec::with_capacity(pixels.len() * 4);
    for px in pixels {
        out.extend_from_slice(&px.to_le_bytes());
    }
    out
}

fn set_px(pixels: &mut [u32], w: usize, h: usize, x: i32, y: i32, argb: u32) {
    if x >= 0 && y >= 0 && (x as usize) < w && (y as usize) < h {
        pixels[(y as usize) * w + (x as usize)] = argb;
    }
}

fn draw_button(
    pixels: &mut [u32],
    w: usize,
    h: usize,
    state: &CsdPaintState,
    clamped_w: i32,
    btn: CsdButton,
) {
    let (cx, cy) = button_center(clamped_w, btn);
    let hovered = state.hovered == Some(btn);
    let circle_color: u32 = match (btn, hovered, state.focused) {
        (CsdButton::Close, true, _) => 0xFFC0_1C28, // Adwaita destructive red on hover
        (_, true, _) => 0xFF4F_4F4F,
        (_, false, true) => 0xFF3F_3F3F,
        (_, false, false) => 0xFF2E_2E2E,
    };
    let glyph_color: u32 = if hovered || state.focused {
        0xFFFF_FFFF
    } else {
        0xFF9A_9996
    };

    let r2 = BTN_RADIUS * BTN_RADIUS;
    for dy in -BTN_RADIUS..=BTN_RADIUS {
        for dx in -BTN_RADIUS..=BTN_RADIUS {
            if dx * dx + dy * dy <= r2 {
                set_px(pixels, w, h, cx + dx, cy + dy, circle_color);
            }
        }
    }

    // Crisp vector-style icons inside the 24px circular Adwaita button.
    match btn {
        CsdButton::Minimize => {
            for dx in -4..=4 {
                set_px(pixels, w, h, cx + dx, cy + 2, glyph_color);
                set_px(pixels, w, h, cx + dx, cy + 3, glyph_color);
            }
        }
        CsdButton::Maximize => {
            for dx in -4..=4 {
                set_px(pixels, w, h, cx + dx, cy - 4, glyph_color);
                set_px(pixels, w, h, cx + dx, cy + 4, glyph_color);
            }
            for dy in -4..=4 {
                set_px(pixels, w, h, cx - 4, cy + dy, glyph_color);
                set_px(pixels, w, h, cx + 4, cy + dy, glyph_color);
            }
        }
        CsdButton::Close => {
            for d in -4..=4 {
                set_px(pixels, w, h, cx + d, cy + d, glyph_color);
                set_px(pixels, w, h, cx + d, cy - d, glyph_color);
                set_px(pixels, w, h, cx + d + 1, cy + d, glyph_color);
                set_px(pixels, w, h, cx + d + 1, cy - d, glyph_color);
            }
        }
    }
}

fn apply_rounded_top_corners(pixels: &mut [u32], w: usize, h: usize, r: i32) {
    let r_f = r as f32;
    for y in 0..(r as usize).min(h) {
        let dy = r_f - (y as f32 + 0.5);
        for x in 0..(r as usize).min(w) {
            let dx = r_f - (x as f32 + 0.5);
            let dist = (dx * dx + dy * dy).sqrt();
            if dist > r_f {
                pixels[y * w + x] = 0x0000_0000;
                pixels[y * w + (w - 1 - x)] = 0x0000_0000;
            }
        }
    }
}

/// Minimal 5x7 ASCII bitmap font (uppercase/lowercase/digits/punctuation) for
/// crisp zero-dependency headerbar title rendering.
fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch.to_ascii_uppercase() {
        'A' => [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'B' => [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E],
        'C' => [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E],
        'D' => [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C],
        'E' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F],
        'F' => [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10],
        'G' => [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0E],
        'H' => [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11],
        'I' => [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E],
        'J' => [0x07, 0x02, 0x02, 0x02, 0x12, 0x12, 0x0C],
        'K' => [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11],
        'L' => [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F],
        'M' => [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11],
        'N' => [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11],
        'O' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'P' => [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10],
        'Q' => [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D],
        'R' => [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11],
        'S' => [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E],
        'T' => [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04],
        'U' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
        'V' => [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04],
        'W' => [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11],
        'X' => [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11],
        'Y' => [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04],
        'Z' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F],
        '0' => [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E],
        '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
        '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
        '3' => [0x1E, 0x01, 0x01, 0x0E, 0x01, 0x01, 0x1E],
        '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
        '5' => [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E],
        '6' => [0x0E, 0x10, 0x1E, 0x11, 0x11, 0x11, 0x0E],
        '7' => [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08],
        '8' => [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E],
        '9' => [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x01, 0x0E],
        '-' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
        ':' => [0x00, 0x0C, 0x0C, 0x00, 0x0C, 0x0C, 0x00],
        '/' => [0x01, 0x02, 0x02, 0x04, 0x08, 0x08, 0x10],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F],
        ' ' => [0x00; 7],
        _ => [0x00, 0x0E, 0x01, 0x06, 0x04, 0x00, 0x04],
    }
}

fn draw_centered_title(
    pixels: &mut [u32],
    w: usize,
    h: usize,
    title: &str,
    header_h: i32,
    max_width: i32,
    color: u32,
) {
    let scale = 2;
    let char_advance = 6 * scale;
    let max_chars = (max_width / char_advance).max(0) as usize;
    if max_chars == 0 {
        return;
    }
    let chars: Vec<char> = title.chars().take(max_chars).collect();
    let total_w = (chars.len() as i32) * char_advance - scale;
    let start_x = ((w as i32) - total_w) / 2;
    let start_y = (header_h - 7 * scale) / 2;

    for (idx, ch) in chars.into_iter().enumerate() {
        let rows = glyph_5x7(ch);
        let gx = start_x + (idx as i32) * char_advance;
        for (ry, bits) in rows.iter().enumerate() {
            for rx in 0..5 {
                if (bits & (1 << (4 - rx))) != 0 {
                    for sy in 0..scale {
                        for sx in 0..scale {
                            set_px(
                                pixels,
                                w,
                                h,
                                gx + rx * scale + sx,
                                start_y + (ry as i32) * scale + sy,
                                color,
                            );
                        }
                    }
                }
            }
        }
    }
}

// ------------------------------------------- Zero-polling clipboard bridge ---

/// Platform-independent host clipboard interface checked ONLY on focus/paste
/// transitions (0 Hz polling).
pub trait HostClipboardBackend: Send {
    /// Return the current monotonic clipboard change counter (e.g.
    /// `NSPasteboard.generalPasteboard.changeCount`).
    fn change_count(&self) -> i64;

    /// Read current plain UTF-8 text from the host clipboard, if any.
    fn read_utf8(&self) -> Option<String>;

    /// Write plain UTF-8 text to the host clipboard and return the resulting
    /// `change_count` so our own write is never echoed back to Wayland.
    fn write_utf8(&mut self, text: &str) -> i64;
}

/// In-memory mock host clipboard for Linux unit/integration tests.
#[derive(Debug, Clone, Default)]
pub struct MockHostClipboard {
    state: Arc<Mutex<(i64, Option<String>)>>,
}

impl MockHostClipboard {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_external_text(&self, text: impl Into<String>) -> i64 {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.0 += 1;
        g.1 = Some(text.into());
        g.0
    }

    pub fn current_text(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }

    pub fn current_change_count(&self) -> i64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0
    }
}

impl HostClipboardBackend for MockHostClipboard {
    fn change_count(&self) -> i64 {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0
    }

    fn read_utf8(&self) -> Option<String> {
        self.state
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .1
            .clone()
    }

    fn write_utf8(&mut self, text: &str) -> i64 {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.0 += 1;
        g.1 = Some(text.to_string());
        g.0
    }
}

/// Real macOS `NSPasteboard` backend (zero polling; `changeCount` is queried
/// strictly on focus/paste transitions).
#[cfg(target_os = "macos")]
pub struct MacOsPasteboardBackend;

#[cfg(target_os = "macos")]
impl MacOsPasteboardBackend {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(target_os = "macos")]
impl Default for MacOsPasteboardBackend {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(target_os = "macos")]
impl HostClipboardBackend for MacOsPasteboardBackend {
    fn change_count(&self) -> i64 {
        use objc2::runtime::AnyObject;
        use objc2::{class, msg_send};
        // SAFETY: The shared pasteboard is live and changeCount returns NSInteger.
        unsafe {
            let pb: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if pb.is_null() {
                return 0;
            }
            let count: isize = msg_send![pb, changeCount];
            count as i64
        }
    }

    fn read_utf8(&self) -> Option<String> {
        use objc2::runtime::AnyObject;
        use objc2::{class, msg_send};
        use objc2_foundation::NSString;
        // SAFETY: The pasteboard lends the requested NSString through its conversion to Rust.
        unsafe {
            let pb: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if pb.is_null() {
                return None;
            }
            let pb_type = NSString::from_str("public.utf8-plain-text");
            let s: *mut NSString = msg_send![pb, stringForType: &*pb_type];
            if s.is_null() {
                return None;
            }
            Some((*s).to_string())
        }
    }

    fn write_utf8(&mut self, text: &str) -> i64 {
        use objc2::runtime::AnyObject;
        use objc2::{class, msg_send};
        use objc2_foundation::NSString;
        // SAFETY: The pasteboard and both NSString arguments remain live through setString:forType:.
        unsafe {
            let pb: *mut AnyObject = msg_send![class!(NSPasteboard), generalPasteboard];
            if pb.is_null() {
                return 0;
            }
            let _: isize = msg_send![pb, clearContents];
            let ns_text = NSString::from_str(text);
            let pb_type = NSString::from_str("public.utf8-plain-text");
            let _: bool = msg_send![pb, setString: &*ns_text, forType: &*pb_type];
            let count: isize = msg_send![pb, changeCount];
            count as i64
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hit_test_csd_handles_huge_and_non_finite_coordinates_without_overflow() {
        // Wayland fixed-point coords can reach +/-8.38M; squaring in i32 would overflow.
        assert_eq!(
            hit_test_csd(800, 600, 5_000_000.0, 19.0, true, false),
            CsdHitZone::TitlebarDrag
        );
        assert_eq!(
            hit_test_csd(800, 600, -5_000_000.0, 19.0, true, false),
            CsdHitZone::TitlebarDrag
        );
        assert_eq!(
            hit_test_csd(800, 600, f64::NAN, 19.0, false, false),
            CsdHitZone::Content
        );
        assert_eq!(
            hit_test_csd(800, 600, 10.0, f64::INFINITY, false, false),
            CsdHitZone::Content
        );
    }
}
