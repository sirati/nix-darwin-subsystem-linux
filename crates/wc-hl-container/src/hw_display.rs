//! Host physical display enumeration, hotplug monitoring (`WakePipe`), and
//! native display configuration (`kCGConfigurePermanently` vs
//! `kCGConfigureForSession`) for multi-monitor Full-Shell KMS mode.
//!
//! Architecture:
//! - Platform-neutral trait [`HostDisplayBackend`] and deterministic in-memory
//!   [`MockHostDisplayBackend`] so Linux, Windows, and headless CI tests run
//!   without ever touching live host display settings.
//! - Native macOS CoreGraphics FFI backend (`#[cfg(target_os = "macos")]`
//!   [`macos::MacOsHostDisplayBackend`]) using `CGGetOnlineDisplayList`,
//!   `CGDisplayCopyAllDisplayModes`, `CGDisplayRegisterReconfigurationCallback`,
//!   and `CGBeginDisplayConfiguration` / `CGConfigureDisplayWithDisplayMode` /
//!   `CGConfigureDisplayOrigin` / `CGCompleteDisplayConfiguration` (with
//!   automatic `CGCancelDisplayConfiguration` rollback on any error).
//! - Strictly filters out the hidden `"Waycompose Stage"` `CGVirtualDisplay`
//!   so it never leaks into Linux KWin/GNOME/COSMIC as a phantom monitor.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};

use dwsl_drm::kms::{
    DRM_MODE_CONNECTOR_DisplayPort, DRM_MODE_CONNECTOR_eDP, DrmModeInfo, KmsOutputDesc,
    MAX_HEIGHT, MAX_WIDTH,
};

use crate::drm::{create_nonblock_pipe, drain_wake_pipe, signal_wake_pipe};
pub use crate::hw_brightness::{
    DisplayConfigScope, K_CG_CONFIGURE_FOR_APP_ONLY, K_CG_CONFIGURE_FOR_SESSION,
    K_CG_CONFIGURE_PERMANENTLY, sole_wm_mode_from_env, sole_wm_mode_from_value,
};

// ---- Virtual staging display exclusion constants ----

/// Display name assigned to the hidden Retina `CGVirtualDisplay` stage in
/// `wc-macos-hw-helper`.
pub const VIRTUAL_STAGE_DISPLAY_NAME: &str = "Waycompose Stage";

/// Vendor ID configured on `CGVirtualDisplayDescriptor` for `"Waycompose Stage"`.
pub const VIRTUAL_STAGE_VENDOR_ID: u32 = 0x1E6D;

/// Product/Model ID (`"WC"`) configured on `CGVirtualDisplayDescriptor` for
/// `"Waycompose Stage"`.
pub const VIRTUAL_STAGE_MODEL_ID: u32 = 0x5743;

/// Serial number configured on `CGVirtualDisplayDescriptor` for `"Waycompose Stage"`.
pub const VIRTUAL_STAGE_SERIAL_NUM: u32 = 1;

/// Optional environment variable specifying the numeric `CGDirectDisplayID` of
/// the hidden `"Waycompose Stage"` virtual display.
pub const VIRTUAL_STAGE_ENV_VAR: &str = "WC_VIRTUAL_STAGE_DISPLAY_ID";

/// Parse an optional `WC_VIRTUAL_STAGE_DISPLAY_ID` value.
pub fn virtual_stage_display_id_from_value(raw: Option<&str>) -> Option<u32> {
    raw.and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&id| id != 0)
}

/// Read `WC_VIRTUAL_STAGE_DISPLAY_ID` from the process environment.
pub fn virtual_stage_display_id_from_env() -> Option<u32> {
    let val = std::env::var(VIRTUAL_STAGE_ENV_VAR).ok();
    virtual_stage_display_id_from_value(val.as_deref())
}

/// Parse `WC_FULL_SHELL` (or `WC_MAC_SOLE_WM`) boolean mode flag.
pub fn full_shell_mode_from_values(full_shell: Option<&str>, sole_wm: Option<&str>) -> bool {
    sole_wm_mode_from_value(full_shell) || sole_wm_mode_from_value(sole_wm)
}

/// Read whether Full-Shell multi-monitor KMS mode is enabled from the process
/// environment (`WC_FULL_SHELL=1` or `WC_MAC_SOLE_WM=1`).
pub fn full_shell_mode_from_env() -> bool {
    let fs = std::env::var("WC_FULL_SHELL").ok();
    let sw = std::env::var("WC_MAC_SOLE_WM").ok();
    full_shell_mode_from_values(fs.as_deref(), sw.as_deref())
}

/// Identity fields used to classify whether an online host display is the
/// hidden `"Waycompose Stage"` `CGVirtualDisplay`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayIdentity {
    pub display_id: u32,
    pub vendor_number: u32,
    pub model_number: u32,
    pub serial_number: u32,
    pub name: Option<String>,
}

/// Returns `true` when `ident` matches the hidden `"Waycompose Stage"` virtual
/// display so it is excluded from Linux DRM/KMS connector enumeration.
pub fn is_virtual_stage_display(ident: &DisplayIdentity, explicit_stage_id: Option<u32>) -> bool {
    if ident.display_id != 0 && explicit_stage_id == Some(ident.display_id) {
        return true;
    }
    if let Some(ref name) = ident.name
        && name.trim().eq_ignore_ascii_case(VIRTUAL_STAGE_DISPLAY_NAME)
    {
        return true;
    }
    if ident.vendor_number == VIRTUAL_STAGE_VENDOR_ID
        && ident.model_number == VIRTUAL_STAGE_MODEL_ID
    {
        return true;
    }
    false
}

// ---- Display modes & metadata ----

/// One display mode reported by the host display server (macOS CoreGraphics or
/// mock backend).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostDisplayMode {
    /// Physical pixel width (e.g. `2560` on 13" Retina, `3840` on 4K).
    pub pixel_width: u32,
    /// Physical pixel height (e.g. `1600` on 13" Retina, `2160` on 4K).
    pub pixel_height: u32,
    /// Logical point width (e.g. `1280` on 13" Retina @ 2x).
    pub logical_width: u32,
    /// Logical point height (e.g. `800` on 13" Retina @ 2x).
    pub logical_height: u32,
    /// Refresh rate in Hz (rounded; `0` normalized to `60`).
    pub refresh_hz: u32,
    /// True if this mode is currently active on the display.
    pub is_current: bool,
    /// True if this mode is a Retina / HiDPI backing mode (`pixel_width > logical_width`).
    pub is_hidpi: bool,
}

impl HostDisplayMode {
    pub fn new(
        pixel_width: u32,
        pixel_height: u32,
        logical_width: u32,
        logical_height: u32,
        refresh_hz: u32,
        is_current: bool,
    ) -> Self {
        let hz = if refresh_hz == 0 { 60 } else { refresh_hz };
        let is_hidpi = pixel_width > logical_width || pixel_height > logical_height;
        Self {
            pixel_width,
            pixel_height,
            logical_width,
            logical_height,
            refresh_hz: hz,
            is_current,
            is_hidpi,
        }
    }

    /// Integer backing scale factor (`1` for standard DPI, `2` for Retina 2x).
    pub fn scale_factor(&self) -> u32 {
        if self.logical_width == 0 {
            return 1;
        }
        (f64::from(self.pixel_width) / f64::from(self.logical_width))
            .round()
            .clamp(1.0, 8.0) as u32
    }

    /// Convert to a Linux DRM/KMS [`DrmModeInfo`] using physical pixel dimensions.
    pub fn to_drm_mode_info(&self, preferred: bool) -> DrmModeInfo {
        let w = self.pixel_width.clamp(1, u16::MAX as u32) as u16;
        let h = self.pixel_height.clamp(1, u16::MAX as u32) as u16;
        let hz = if self.refresh_hz == 0 { 60 } else { self.refresh_hz };
        DrmModeInfo::new(w, h, hz, preferred)
    }

    fn is_valid(&self) -> bool {
        self.pixel_width > 0
            && self.pixel_height > 0
            && self.logical_width > 0
            && self.logical_height > 0
            && self.pixel_width <= MAX_WIDTH
            && self.pixel_height <= MAX_HEIGHT
            && self.logical_width <= MAX_WIDTH
            && self.logical_height <= MAX_HEIGHT
    }
}

/// Deduplicate and sort a raw list of host display modes into a clean,
/// deterministic list suitable for Linux DRM/KMS connectors.
///
/// - Filters out zero-sized or out-of-range (`> 8192`) modes.
/// - Normalizes `refresh_hz == 0` to `60`.
/// - Deduplicates by `(pixel_width, pixel_height, refresh_hz)`, preferring
///   `is_current` first, then `is_hidpi`, then higher logical density.
/// - Sorts with the current mode first, then descending by pixel area, width,
///   and refresh rate.
pub fn dedup_and_sort_modes(
    raw_modes: Vec<HostDisplayMode>,
    current: Option<&HostDisplayMode>,
) -> Vec<HostDisplayMode> {
    let mut by_key: HashMap<(u32, u32, u32), HostDisplayMode> = HashMap::new();

    let mut insert_mode = |mut m: HostDisplayMode| {
        if m.refresh_hz == 0 {
            m.refresh_hz = 60;
        }
        m.is_hidpi = m.pixel_width > m.logical_width || m.pixel_height > m.logical_height;
        if !m.is_valid() {
            return;
        }
        if let Some(cur) = current
            && m.pixel_width == cur.pixel_width
            && m.pixel_height == cur.pixel_height
            && m.refresh_hz == if cur.refresh_hz == 0 { 60 } else { cur.refresh_hz }
        {
            m.is_current = true;
        }
        let key = (m.pixel_width, m.pixel_height, m.refresh_hz);
        match by_key.get(&key) {
            None => {
                by_key.insert(key, m);
            }
            Some(existing) => {
                let replace = (m.is_current && !existing.is_current)
                    || (m.is_current == existing.is_current && m.is_hidpi && !existing.is_hidpi)
                    || (m.is_current == existing.is_current
                        && m.is_hidpi == existing.is_hidpi
                        && m.logical_width > existing.logical_width);
                if replace {
                    by_key.insert(key, m);
                }
            }
        }
    };

    for mode in raw_modes {
        insert_mode(mode);
    }
    if let Some(cur) = current {
        let mut cur_copy = cur.clone();
        cur_copy.is_current = true;
        insert_mode(cur_copy);
    }

    let mut out: Vec<HostDisplayMode> = by_key.into_values().collect();
    out.sort_by(|a, b| {
        let area_a = u64::from(a.pixel_width) * u64::from(a.pixel_height);
        let area_b = u64::from(b.pixel_width) * u64::from(b.pixel_height);
        b.is_current
            .cmp(&a.is_current)
            .then_with(|| area_b.cmp(&area_a))
            .then_with(|| b.pixel_width.cmp(&a.pixel_width))
            .then_with(|| b.refresh_hz.cmp(&a.refresh_hz))
            .then_with(|| b.is_hidpi.cmp(&a.is_hidpi))
    });
    out
}

/// Find the best matching mode index in `modes` for a requested `(width, height, refresh_hz)`.
///
/// Matches physical pixel dimensions `(pixel_width, pixel_height)` first, then
/// falls back to logical dimensions `(logical_width, logical_height)`. Among
/// dimension matches, prefers an exact refresh-rate match (or closest refresh
/// rate when `refresh_hz` is `Some`), then HiDPI modes.
pub fn find_best_matching_mode(
    modes: &[HostDisplayMode],
    width: u32,
    height: u32,
    refresh_hz: Option<u32>,
) -> Option<usize> {
    let want_hz = refresh_hz.filter(|&r| r > 0);
    let score = |m: &HostDisplayMode| -> Option<(u8, u32, u8, u32)> {
        let dim_tier = if m.pixel_width == width && m.pixel_height == height {
            0u8
        } else if m.logical_width == width && m.logical_height == height {
            1u8
        } else {
            return None;
        };
        let hz = if m.refresh_hz == 0 { 60 } else { m.refresh_hz };
        let hz_diff = want_hz.map_or(0, |target| hz.abs_diff(target));
        let hidpi_penalty = if m.is_hidpi { 0u8 } else { 1u8 };
        // Lower tuple is better; break ties by higher refresh rate (u32::MAX - hz).
        Some((dim_tier, hz_diff, hidpi_penalty, u32::MAX - hz))
    };

    modes
        .iter()
        .enumerate()
        .filter_map(|(i, m)| score(m).map(|s| (i, s)))
        .min_by_key(|&(_, s)| s)
        .map(|(i, _)| i)
}

/// Physical host display snapshot enumerated by [`HostDisplayBackend`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostDisplayInfo {
    pub display_id: u32,
    pub is_builtin: bool,
    pub is_main: bool,
    pub vendor_number: u32,
    pub model_number: u32,
    pub serial_number: u32,
    pub name: String,
    pub origin_x: i32,
    pub origin_y: i32,
    pub logical_width: u32,
    pub logical_height: u32,
    pub phys_width_mm: u32,
    pub phys_height_mm: u32,
    pub current_mode: HostDisplayMode,
    pub modes: Vec<HostDisplayMode>,
}

impl HostDisplayInfo {
    pub fn identity(&self) -> DisplayIdentity {
        DisplayIdentity {
            display_id: self.display_id,
            vendor_number: self.vendor_number,
            model_number: self.model_number,
            serial_number: self.serial_number,
            name: if self.name.is_empty() {
                None
            } else {
                Some(self.name.clone())
            },
        }
    }

    pub fn scale_factor(&self) -> u32 {
        self.current_mode.scale_factor()
    }

    /// Convert this physical host display into a [`KmsOutputDesc`] carrying all
    /// enumerated modes, physical dimensions, origin, scale, and `display_id`.
    pub fn to_kms_output_desc(&self) -> KmsOutputDesc {
        let connector_type = if self.is_builtin {
            DRM_MODE_CONNECTOR_eDP
        } else {
            DRM_MODE_CONNECTOR_DisplayPort
        };
        let (fallback_mm_w, fallback_mm_h) = crate::kms_presenter::physical_mm_for_logical_size(
            self.logical_width.max(1),
            self.logical_height.max(1),
        );
        let phys_width_mm = if self.phys_width_mm > 0 {
            self.phys_width_mm
        } else {
            fallback_mm_w
        };
        let phys_height_mm = if self.phys_height_mm > 0 {
            self.phys_height_mm
        } else {
            fallback_mm_h
        };

        let clean_modes = dedup_and_sort_modes(self.modes.clone(), Some(&self.current_mode));
        let drm_modes: Vec<DrmModeInfo> = if clean_modes.is_empty() {
            vec![self.current_mode.to_drm_mode_info(true)]
        } else {
            clean_modes
                .iter()
                .enumerate()
                .map(|(idx, m)| {
                    let preferred = m.is_current || idx == 0;
                    m.to_drm_mode_info(preferred)
                })
                .collect()
        };
        let current_mode = drm_modes
            .iter()
            .find(|m| m.type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED != 0)
            .or_else(|| drm_modes.first())
            .cloned();

        KmsOutputDesc {
            display_id: self.display_id,
            connected: true,
            connector_type,
            phys_width_mm,
            phys_height_mm,
            origin: (self.origin_x, self.origin_y),
            modes: drm_modes,
            current_mode,
            scale: self.scale_factor(),
            name: if self.name.is_empty() {
                if self.is_builtin {
                    String::from("Built-in Display")
                } else {
                    format!("Display {}", self.display_id)
                }
            } else {
                self.name.clone()
            },
        }
    }
}

/// Requested mode (resolution/refresh) and/or desktop `(x, y)` origin change
/// for one physical display.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayModeChange {
    pub display_id: u32,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub refresh_hz: Option<u32>,
    pub origin: Option<(i32, i32)>,
}

// ---- Non-blocking WakePipe & Hotplug Watch ----

/// Non-blocking self-pipe writer shared with hotplug callbacks (0% idle CPU).
pub struct WakePipeWriter {
    wfd: OwnedFd,
    closed: AtomicBool,
}

impl WakePipeWriter {
    pub fn signal(&self) {
        if !self.closed.load(Ordering::Acquire) {
            signal_wake_pipe(self.wfd.as_raw_fd());
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
    }
}

/// Non-blocking self-pipe (`rfd`, `writer`) for event-driven hotplug wakeups.
pub struct WakePipe {
    rfd: OwnedFd,
    writer: Arc<WakePipeWriter>,
}

impl WakePipe {
    pub fn new() -> io::Result<Self> {
        let (rfd, wfd) = create_nonblock_pipe()?;
        Ok(Self {
            rfd,
            writer: Arc::new(WakePipeWriter {
                wfd,
                closed: AtomicBool::new(false),
            }),
        })
    }

    pub fn read_fd(&self) -> BorrowedFd<'_> {
        self.rfd.as_fd()
    }

    pub fn raw_read_fd(&self) -> RawFd {
        self.rfd.as_raw_fd()
    }

    pub fn writer(&self) -> Arc<WakePipeWriter> {
        Arc::clone(&self.writer)
    }

    pub fn signal(&self) {
        self.writer.signal();
    }

    pub fn drain(&self) {
        drain_wake_pipe(self.rfd.as_raw_fd());
    }
}

/// Active display hotplug / reconfiguration watcher backed by a [`WakePipe`].
///
/// Dropping this handle cleanly unregisters the underlying CoreGraphics
/// reconfiguration callback (or mock listener).
pub struct DisplayHotplugWatch {
    pipe: WakePipe,
    _guard: Box<dyn Send + Sync>,
}

impl DisplayHotplugWatch {
    pub fn new<G: Send + Sync + 'static>(pipe: WakePipe, guard: G) -> Self {
        Self {
            pipe,
            _guard: Box::new(guard),
        }
    }

    pub fn read_fd(&self) -> BorrowedFd<'_> {
        self.pipe.read_fd()
    }

    pub fn raw_read_fd(&self) -> RawFd {
        self.pipe.raw_read_fd()
    }

    pub fn drain(&self) {
        self.pipe.drain();
    }
}

// ---- HostDisplayBackend trait ----

/// Platform-neutral interface to physical host display enumeration, hotplug
/// notifications, and native display configuration.
pub trait HostDisplayBackend: Send + Sync + 'static {
    /// Enumerate all online physical host displays, strictly excluding the
    /// hidden `"Waycompose Stage"` `CGVirtualDisplay`.
    fn enumerate_displays(&self) -> io::Result<Vec<HostDisplayInfo>>;

    /// Register an event-driven hotplug watcher backed by a [`WakePipe`].
    fn watch_hotplug(&self) -> io::Result<DisplayHotplugWatch>;

    /// Apply resolution/refresh and/or `(x, y)` origin arrangement changes
    /// across one or more displays.
    ///
    /// Selects `kCGConfigurePermanently` (`2`) when `sole_wm_mode == true`, and
    /// `kCGConfigureForSession` (`1`) when `sole_wm_mode == false`.
    fn apply_display_layout(
        &self,
        changes: &[DisplayModeChange],
        sole_wm_mode: bool,
    ) -> io::Result<DisplayConfigScope>;
}

/// Return the default platform host display backend (`MacOsHostDisplayBackend`
/// on macOS; `None` on Linux/Windows unless a mock backend is injected).
pub fn default_host_display_backend() -> Option<Arc<dyn HostDisplayBackend>> {
    #[cfg(target_os = "macos")]
    {
        Some(Arc::new(macos::MacOsHostDisplayBackend::new()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

// ---- Deterministic MockHostDisplayBackend ----

/// Record of one [`HostDisplayBackend::apply_display_layout`] transaction for
/// deterministic test assertions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedLayoutApply {
    pub changes: Vec<DisplayModeChange>,
    pub sole_wm_mode: bool,
    pub scope: DisplayConfigScope,
    pub cg_configure_option: u32,
    pub committed: bool,
    pub cancelled: bool,
}

struct MockWatchGuard {
    writer: Arc<WakePipeWriter>,
    watchers: Arc<Mutex<Vec<Weak<WakePipeWriter>>>>,
}

impl Drop for MockWatchGuard {
    fn drop(&mut self) {
        self.writer.close();
        let target = Arc::as_ptr(&self.writer);
        if let Ok(mut list) = self.watchers.lock() {
            list.retain(|w| w.as_ptr() != target && w.strong_count() > 0);
        }
    }
}

/// Deterministic in-memory [`HostDisplayBackend`] for Linux/Windows/macOS unit
/// tests (never mutates live host displays).
pub struct MockHostDisplayBackend {
    displays: Mutex<Vec<HostDisplayInfo>>,
    explicit_stage_id: Mutex<Option<u32>>,
    watchers: Arc<Mutex<Vec<Weak<WakePipeWriter>>>>,
    applied_layouts: Mutex<Vec<RecordedLayoutApply>>,
    fail_on_display: Mutex<Option<u32>>,
    fail_on_complete: AtomicBool,
}

impl MockHostDisplayBackend {
    pub fn new(displays: Vec<HostDisplayInfo>) -> Self {
        Self {
            displays: Mutex::new(displays),
            explicit_stage_id: Mutex::new(None),
            watchers: Arc::new(Mutex::new(Vec::new())),
            applied_layouts: Mutex::new(Vec::new()),
            fail_on_display: Mutex::new(None),
            fail_on_complete: AtomicBool::new(false),
        }
    }

    pub fn with_explicit_stage_id(self, stage_id: Option<u32>) -> Self {
        *self
            .explicit_stage_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = stage_id;
        self
    }

    pub fn set_explicit_stage_id(&self, stage_id: Option<u32>) {
        *self
            .explicit_stage_id
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = stage_id;
    }

    pub fn set_fail_on_display(&self, display_id: Option<u32>) {
        *self
            .fail_on_display
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = display_id;
    }

    pub fn set_fail_on_complete(&self, fail: bool) {
        self.fail_on_complete.store(fail, Ordering::Release);
    }

    /// Replace the mock display list and notify all hotplug watchers.
    pub fn set_displays(&self, displays: Vec<HostDisplayInfo>) {
        *self.displays.lock().unwrap_or_else(|e| e.into_inner()) = displays;
        self.trigger_reconfigure();
    }

    /// Simulate hotplugging a new physical display (or updating an existing one)
    /// and wake all registered hotplug watchers.
    pub fn hotplug_connect(&self, display: HostDisplayInfo) {
        {
            let mut list = self.displays.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = list.iter_mut().find(|d| d.display_id == display.display_id) {
                *existing = display;
            } else {
                list.push(display);
            }
        }
        self.trigger_reconfigure();
    }

    /// Simulate unplugging a physical display and wake all registered hotplug
    /// watchers.
    pub fn hotplug_disconnect(&self, display_id: u32) -> bool {
        let removed = {
            let mut list = self.displays.lock().unwrap_or_else(|e| e.into_inner());
            let before = list.len();
            list.retain(|d| d.display_id != display_id);
            list.len() != before
        };
        if removed {
            self.trigger_reconfigure();
        }
        removed
    }

    /// Wake all live hotplug `WakePipe`s.
    pub fn trigger_reconfigure(&self) {
        let mut list = self.watchers.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|weak| {
            if let Some(writer) = weak.upgrade() {
                writer.signal();
                true
            } else {
                false
            }
        });
    }

    pub fn active_watcher_count(&self) -> usize {
        let mut list = self.watchers.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|w| w.strong_count() > 0);
        list.len()
    }

    pub fn applied_layouts(&self) -> Vec<RecordedLayoutApply> {
        self.applied_layouts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }
}

fn sort_physical_displays(displays: &mut [HostDisplayInfo]) {
    displays.sort_by(|a, b| {
        b.is_builtin
            .cmp(&a.is_builtin)
            .then_with(|| b.is_main.cmp(&a.is_main))
            .then_with(|| a.origin_x.cmp(&b.origin_x))
            .then_with(|| a.origin_y.cmp(&b.origin_y))
            .then_with(|| a.display_id.cmp(&b.display_id))
    });
}

impl HostDisplayBackend for MockHostDisplayBackend {
    fn enumerate_displays(&self) -> io::Result<Vec<HostDisplayInfo>> {
        let explicit_stage = *self
            .explicit_stage_id
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let stage_id = explicit_stage.or_else(virtual_stage_display_id_from_env);
        let raw = self
            .displays
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut out: Vec<HostDisplayInfo> = raw
            .into_iter()
            .filter(|d| !is_virtual_stage_display(&d.identity(), stage_id))
            .map(|mut d| {
                d.modes = dedup_and_sort_modes(d.modes, Some(&d.current_mode));
                d
            })
            .collect();
        sort_physical_displays(&mut out);
        Ok(out)
    }

    fn watch_hotplug(&self) -> io::Result<DisplayHotplugWatch> {
        let pipe = WakePipe::new()?;
        let writer = pipe.writer();
        self.watchers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(Arc::downgrade(&writer));
        Ok(DisplayHotplugWatch::new(
            pipe,
            MockWatchGuard {
                writer,
                watchers: Arc::clone(&self.watchers),
            },
        ))
    }

    fn apply_display_layout(
        &self,
        changes: &[DisplayModeChange],
        sole_wm_mode: bool,
    ) -> io::Result<DisplayConfigScope> {
        let scope = DisplayConfigScope::from_sole_wm_mode(sole_wm_mode);
        let cg_option = scope.cg_configure_option();
        if changes.is_empty() {
            return Ok(scope);
        }

        let explicit_stage = *self
            .explicit_stage_id
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let stage_id = explicit_stage.or_else(virtual_stage_display_id_from_env);
        let fail_disp = *self
            .fail_on_display
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let fail_complete = self.fail_on_complete.load(Ordering::Acquire);

        let mut displays_guard = self.displays.lock().unwrap_or_else(|e| e.into_inner());
        let mut staged = displays_guard.clone();

        let record_cancel = |applied: &Mutex<Vec<RecordedLayoutApply>>, err: io::Error| {
            applied
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push(RecordedLayoutApply {
                    changes: changes.to_vec(),
                    sole_wm_mode,
                    scope,
                    cg_configure_option: cg_option,
                    committed: false,
                    cancelled: true,
                });
            Err(err)
        };

        for ch in changes {
            if fail_disp == Some(ch.display_id) {
                return record_cancel(
                    &self.applied_layouts,
                    io::Error::other(format!(
                        "mock display configuration failed on display {}",
                        ch.display_id
                    )),
                );
            }
            let Some(disp) = staged.iter_mut().find(|d| d.display_id == ch.display_id) else {
                return record_cancel(
                    &self.applied_layouts,
                    io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("unknown display {}", ch.display_id),
                    ),
                );
            };
            if is_virtual_stage_display(&disp.identity(), stage_id) {
                return record_cancel(
                    &self.applied_layouts,
                    io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to configure hidden Waycompose Stage display",
                    ),
                );
            }
            if let (Some(w), Some(h)) = (ch.width, ch.height) {
                let Some(mode_idx) = find_best_matching_mode(&disp.modes, w, h, ch.refresh_hz)
                else {
                    return record_cancel(
                        &self.applied_layouts,
                        io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "display {} has no mode matching {}x{}@{:?}",
                                ch.display_id, w, h, ch.refresh_hz
                            ),
                        ),
                    );
                };
                for (i, m) in disp.modes.iter_mut().enumerate() {
                    m.is_current = i == mode_idx;
                }
                let chosen = disp.modes[mode_idx].clone();
                disp.logical_width = chosen.logical_width;
                disp.logical_height = chosen.logical_height;
                disp.current_mode = chosen;
            }
            if let Some((ox, oy)) = ch.origin {
                disp.origin_x = ox;
                disp.origin_y = oy;
            }
        }

        if fail_complete {
            return record_cancel(
                &self.applied_layouts,
                io::Error::other("mock CGCompleteDisplayConfiguration failed"),
            );
        }

        // Atomic commit: publish staged state and record transaction.
        *displays_guard = staged;
        drop(displays_guard);
        self.applied_layouts
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(RecordedLayoutApply {
                changes: changes.to_vec(),
                sole_wm_mode,
                scope,
                cg_configure_option: cg_option,
                committed: true,
                cancelled: false,
            });
        Ok(scope)
    }
}

// ---- Native macOS CoreGraphics backend ----

#[cfg(target_os = "macos")]
pub mod macos {
    use super::*;
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::AtomicI32;

    const K_CG_ERROR_SUCCESS: i32 = 0;
    /// `kCGDisplayBeginConfigurationFlag` — fired before changes commit; we
    /// wait for the post-configuration callback (bit 0 clear) to signal wake.
    const K_CG_DISPLAY_BEGIN_CONFIGURATION_FLAG: u32 = 1 << 0;

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct CGSize {
        width: f64,
        height: f64,
    }

    #[repr(C)]
    #[derive(Clone, Copy, Debug)]
    struct CGRect {
        origin: CGPoint,
        size: CGSize,
    }

    type CGDisplayReconfigurationCallBack =
        unsafe extern "C" fn(display: u32, flags: u32, user_info: *mut c_void);

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGGetOnlineDisplayList(
            max_displays: u32,
            online_displays: *mut u32,
            display_count: *mut u32,
        ) -> i32;
        fn CGMainDisplayID() -> u32;
        fn CGDisplayIsBuiltin(display: u32) -> u32;
        fn CGDisplayVendorNumber(display: u32) -> u32;
        fn CGDisplayModelNumber(display: u32) -> u32;
        fn CGDisplaySerialNumber(display: u32) -> u32;
        fn CGDisplayBounds(display: u32) -> CGRect;
        fn CGDisplayScreenSize(display: u32) -> CGSize;
        fn CGDisplayCopyDisplayMode(display: u32) -> *mut c_void;
        fn CGDisplayCopyAllDisplayModes(display: u32, options: *const c_void) -> *mut c_void;
        fn CGDisplayModeGetWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetHeight(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetPixelWidth(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetPixelHeight(mode: *mut c_void) -> usize;
        fn CGDisplayModeGetRefreshRate(mode: *mut c_void) -> f64;
        fn CGDisplayModeIsUsableForDesktopGUI(mode: *mut c_void) -> bool;
        fn CGDisplayModeRelease(mode: *mut c_void);
        fn CGBeginDisplayConfiguration(config: *mut *mut c_void) -> i32;
        fn CGConfigureDisplayWithDisplayMode(
            config: *mut c_void,
            display: u32,
            mode: *mut c_void,
            options: *const c_void,
        ) -> i32;
        fn CGConfigureDisplayOrigin(config: *mut c_void, display: u32, x: i32, y: i32) -> i32;
        fn CGCompleteDisplayConfiguration(config: *mut c_void, option: u32) -> i32;
        fn CGCancelDisplayConfiguration(config: *mut c_void) -> i32;
        fn CGDisplayRegisterReconfigurationCallback(
            callback: CGDisplayReconfigurationCallBack,
            user_info: *mut c_void,
        ) -> i32;
        fn CGDisplayRemoveReconfigurationCallback(
            callback: CGDisplayReconfigurationCallBack,
            user_info: *mut c_void,
        ) -> i32;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFArrayGetCount(the_array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(the_array: *const c_void, idx: isize) -> *const c_void;
        fn CFRelease(cf: *const c_void);
    }

    struct OwnedDisplayMode(*mut c_void);

    impl Drop for OwnedDisplayMode {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `CGDisplayCopyDisplayMode` (+1 retain).
                unsafe { CGDisplayModeRelease(self.0) };
            }
        }
    }

    struct OwnedCfArray(*mut c_void);

    impl Drop for OwnedCfArray {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` is an owned CFArray (+1 retain).
                unsafe { CFRelease(self.0.cast()) };
            }
        }
    }

    /// RAII guard for a CoreGraphics display configuration transaction.
    /// Automatically cancels via `CGCancelDisplayConfiguration` on drop unless
    /// [`Self::complete`] is called.
    struct DisplayConfigTx(*mut c_void);

    impl DisplayConfigTx {
        fn begin() -> io::Result<Self> {
            let mut cfg: *mut c_void = null_mut();
            // SAFETY: `cfg` is a valid writable out-pointer.
            let err = unsafe { CGBeginDisplayConfiguration(&mut cfg) };
            if err != K_CG_ERROR_SUCCESS || cfg.is_null() {
                return Err(io::Error::other(format!(
                    "CGBeginDisplayConfiguration failed (CGError={err})"
                )));
            }
            Ok(Self(cfg))
        }

        fn configure_mode(&mut self, display_id: u32, mode_ref: *mut c_void) -> io::Result<()> {
            // SAFETY: `self.0` is an active transaction and `mode_ref` is a valid borrowed CGDisplayModeRef.
            let err =
                unsafe { CGConfigureDisplayWithDisplayMode(self.0, display_id, mode_ref, null()) };
            if err != K_CG_ERROR_SUCCESS {
                return Err(io::Error::other(format!(
                    "CGConfigureDisplayWithDisplayMode failed for display {display_id} (CGError={err})"
                )));
            }
            Ok(())
        }

        fn configure_origin(&mut self, display_id: u32, x: i32, y: i32) -> io::Result<()> {
            // SAFETY: `self.0` is an active display configuration transaction.
            let err = unsafe { CGConfigureDisplayOrigin(self.0, display_id, x, y) };
            if err != K_CG_ERROR_SUCCESS {
                return Err(io::Error::other(format!(
                    "CGConfigureDisplayOrigin failed for display {display_id} ({x},{y}) (CGError={err})"
                )));
            }
            Ok(())
        }

        fn complete(mut self, option: u32) -> io::Result<()> {
            let ptr = std::mem::replace(&mut self.0, null_mut());
            // SAFETY: `ptr` is an active display configuration transaction consumed by CGCompleteDisplayConfiguration.
            let err = unsafe { CGCompleteDisplayConfiguration(ptr, option) };
            if err != K_CG_ERROR_SUCCESS {
                return Err(io::Error::other(format!(
                    "CGCompleteDisplayConfiguration(option={option}) failed (CGError={err})"
                )));
            }
            Ok(())
        }
    }

    impl Drop for DisplayConfigTx {
        fn drop(&mut self) {
            if !self.0.is_null() {
                let ptr = std::mem::replace(&mut self.0, null_mut());
                // SAFETY: transaction was not completed; cancel to restore display state cleanly.
                unsafe {
                    let _ = CGCancelDisplayConfiguration(ptr);
                }
            }
        }
    }

    fn read_cg_mode(mode_ref: *mut c_void, is_current: bool) -> Option<HostDisplayMode> {
        if mode_ref.is_null() {
            return None;
        }
        // SAFETY: `mode_ref` is a valid non-null `CGDisplayModeRef`.
        let (pw, ph, lw, lh, refresh) = unsafe {
            (
                CGDisplayModeGetPixelWidth(mode_ref) as u32,
                CGDisplayModeGetPixelHeight(mode_ref) as u32,
                CGDisplayModeGetWidth(mode_ref) as u32,
                CGDisplayModeGetHeight(mode_ref) as u32,
                CGDisplayModeGetRefreshRate(mode_ref),
            )
        };
        let hz = if refresh.is_finite() && refresh > 0.5 {
            refresh.round().clamp(1.0, 1000.0) as u32
        } else {
            60
        };
        let mode = HostDisplayMode::new(pw, ph, lw, lh, hz, is_current);
        mode.is_valid().then_some(mode)
    }

    struct ReconfigContext {
        wfd: AtomicI32,
        _writer: Arc<WakePipeWriter>,
    }

    unsafe extern "C" fn on_display_reconfig(
        _display: u32,
        flags: u32,
        user_info: *mut c_void,
    ) {
        if user_info.is_null() || (flags & K_CG_DISPLAY_BEGIN_CONFIGURATION_FLAG) != 0 {
            return;
        }
        // SAFETY: `user_info` points to a live `ReconfigContext` owned by `MacOsReconfigGuard`
        // until after `CGDisplayRemoveReconfigurationCallback` returns.
        let ctx = unsafe { &*(user_info as *const ReconfigContext) };
        let fd = ctx.wfd.load(Ordering::Acquire);
        if fd >= 0 {
            signal_wake_pipe(fd);
        }
    }

    struct MacOsReconfigGuard {
        ctx_ptr: *mut ReconfigContext,
    }

    // SAFETY: `ctx_ptr` is only dereferenced through atomic operations and freed on drop
    // after unregistering the CoreGraphics callback.
    unsafe impl Send for MacOsReconfigGuard {}
    // SAFETY: `MacOsReconfigGuard` provides no shared unsynchronized mutation.
    unsafe impl Sync for MacOsReconfigGuard {}

    impl Drop for MacOsReconfigGuard {
        fn drop(&mut self) {
            if !self.ctx_ptr.is_null() {
                // SAFETY: `ctx_ptr` was created with `Box::into_raw` and registered with CG.
                unsafe {
                    (*self.ctx_ptr).wfd.store(-1, Ordering::Release);
                    let _ = CGDisplayRemoveReconfigurationCallback(
                        on_display_reconfig,
                        self.ctx_ptr.cast(),
                    );
                    drop(Box::from_raw(self.ctx_ptr));
                }
                self.ctx_ptr = null_mut();
            }
        }
    }

    /// Native macOS CoreGraphics implementation of [`HostDisplayBackend`].
    pub struct MacOsHostDisplayBackend {
        explicit_stage_id: Mutex<Option<u32>>,
    }

    impl Default for MacOsHostDisplayBackend {
        fn default() -> Self {
            Self::new()
        }
    }

    impl MacOsHostDisplayBackend {
        pub fn new() -> Self {
            Self {
                explicit_stage_id: Mutex::new(None),
            }
        }

        pub fn with_explicit_stage_id(self, stage_id: Option<u32>) -> Self {
            *self
                .explicit_stage_id
                .lock()
                .unwrap_or_else(|e| e.into_inner()) = stage_id;
            self
        }

        fn stage_id(&self) -> Option<u32> {
            self.explicit_stage_id
                .lock()
                .ok()
                .and_then(|g| *g)
                .or_else(virtual_stage_display_id_from_env)
        }
    }

    impl HostDisplayBackend for MacOsHostDisplayBackend {
        fn enumerate_displays(&self) -> io::Result<Vec<HostDisplayInfo>> {
            let mut count: u32 = 0;
            // SAFETY: querying count with null output buffer is documented by CoreGraphics.
            let err = unsafe { CGGetOnlineDisplayList(0, null_mut(), &mut count) };
            if err != K_CG_ERROR_SUCCESS {
                return Err(io::Error::other(format!(
                    "CGGetOnlineDisplayList(count) failed (CGError={err})"
                )));
            }
            if count == 0 {
                return Ok(Vec::new());
            }
            let cap = (count as usize).min(64);
            let mut ids = vec![0u32; cap];
            let mut actual: u32 = 0;
            // SAFETY: `ids` has capacity `cap` elements.
            let err = unsafe { CGGetOnlineDisplayList(cap as u32, ids.as_mut_ptr(), &mut actual) };
            if err != K_CG_ERROR_SUCCESS {
                return Err(io::Error::other(format!(
                    "CGGetOnlineDisplayList failed (CGError={err})"
                )));
            }
            ids.truncate((actual as usize).min(cap));

            // SAFETY: `CGMainDisplayID` has no preconditions.
            let main_id = unsafe { CGMainDisplayID() };
            let stage_id = self.stage_id();
            let mut results = Vec::new();

            for id in ids {
                // SAFETY: CoreGraphics display property queries take a live `CGDirectDisplayID`.
                let (vendor, model, serial, is_builtin, bounds, screen_mm) = unsafe {
                    (
                        CGDisplayVendorNumber(id),
                        CGDisplayModelNumber(id),
                        CGDisplaySerialNumber(id),
                        CGDisplayIsBuiltin(id) != 0,
                        CGDisplayBounds(id),
                        CGDisplayScreenSize(id),
                    )
                };

                let ident = DisplayIdentity {
                    display_id: id,
                    vendor_number: vendor,
                    model_number: model,
                    serial_number: serial,
                    name: None,
                };
                if is_virtual_stage_display(&ident, stage_id) {
                    continue;
                }

                // SAFETY: returns owned (+1) `CGDisplayModeRef` or null.
                let cur_mode_ref = OwnedDisplayMode(unsafe { CGDisplayCopyDisplayMode(id) });
                let Some(current_mode) = read_cg_mode(cur_mode_ref.0, true) else {
                    continue;
                };

                let mut raw_modes = Vec::new();
                // SAFETY: returns owned (+1) `CFArrayRef` of `CGDisplayModeRef` or null.
                let all_modes = OwnedCfArray(unsafe { CGDisplayCopyAllDisplayModes(id, null()) });
                if !all_modes.0.is_null() {
                    // SAFETY: `all_modes.0` is a valid non-null CFArray.
                    let n = unsafe { CFArrayGetCount(all_modes.0.cast()) };
                    for idx in 0..n {
                        // SAFETY: `idx` is within `0..n`.
                        let mref = unsafe { CFArrayGetValueAtIndex(all_modes.0.cast(), idx) }
                            as *mut c_void;
                        if mref.is_null() {
                            continue;
                        }
                        // SAFETY: `mref` is a borrowed `CGDisplayModeRef`.
                        let usable = unsafe { CGDisplayModeIsUsableForDesktopGUI(mref) };
                        if !usable {
                            continue;
                        }
                        if let Some(m) = read_cg_mode(mref, false) {
                            raw_modes.push(m);
                        }
                    }
                }

                let modes = dedup_and_sort_modes(raw_modes, Some(&current_mode));
                let phys_width_mm = if screen_mm.width.is_finite() && screen_mm.width > 1.0 {
                    screen_mm.width.round().clamp(1.0, 4095.0) as u32
                } else {
                    0
                };
                let phys_height_mm = if screen_mm.height.is_finite() && screen_mm.height > 1.0 {
                    screen_mm.height.round().clamp(1.0, 4095.0) as u32
                } else {
                    0
                };

                let logical_w = if bounds.size.width.is_finite() && bounds.size.width >= 1.0 {
                    bounds.size.width.round() as u32
                } else {
                    current_mode.logical_width
                };
                let logical_h = if bounds.size.height.is_finite() && bounds.size.height >= 1.0 {
                    bounds.size.height.round() as u32
                } else {
                    current_mode.logical_height
                };
                let name = if is_builtin {
                    String::from("Built-in Retina")
                } else {
                    format!("Display {id}")
                };

                results.push(HostDisplayInfo {
                    display_id: id,
                    is_builtin,
                    is_main: id == main_id,
                    vendor_number: vendor,
                    model_number: model,
                    serial_number: serial,
                    name,
                    origin_x: bounds.origin.x.round() as i32,
                    origin_y: bounds.origin.y.round() as i32,
                    logical_width: logical_w,
                    logical_height: logical_h,
                    phys_width_mm,
                    phys_height_mm,
                    current_mode,
                    modes,
                });
            }

            sort_physical_displays(&mut results);
            Ok(results)
        }

        fn watch_hotplug(&self) -> io::Result<DisplayHotplugWatch> {
            let pipe = WakePipe::new()?;
            let writer = pipe.writer();
            let raw_wfd = writer.wfd.as_raw_fd();
            let ctx = Box::new(ReconfigContext {
                wfd: AtomicI32::new(raw_wfd),
                _writer: writer,
            });
            let ctx_ptr = Box::into_raw(ctx);
            // SAFETY: `on_display_reconfig` matches `CGDisplayReconfigurationCallBack` and `ctx_ptr`
            // stays alive until `MacOsReconfigGuard::drop` unregisters the callback.
            let err = unsafe {
                CGDisplayRegisterReconfigurationCallback(on_display_reconfig, ctx_ptr.cast())
            };
            if err != K_CG_ERROR_SUCCESS {
                // SAFETY: registration failed so no callback can reference `ctx_ptr`.
                unsafe {
                    drop(Box::from_raw(ctx_ptr));
                }
                return Err(io::Error::other(format!(
                    "CGDisplayRegisterReconfigurationCallback failed (CGError={err})"
                )));
            }
            Ok(DisplayHotplugWatch::new(
                pipe,
                MacOsReconfigGuard { ctx_ptr },
            ))
        }

        fn apply_display_layout(
            &self,
            changes: &[DisplayModeChange],
            sole_wm_mode: bool,
        ) -> io::Result<DisplayConfigScope> {
            let scope = DisplayConfigScope::from_sole_wm_mode(sole_wm_mode);
            if changes.is_empty() {
                return Ok(scope);
            }
            let stage_id = self.stage_id();
            let mut tx = DisplayConfigTx::begin()?;
            // Retain copied mode lists alive for the duration of the transaction.
            let mut kept_arrays: Vec<OwnedCfArray> = Vec::new();

            for ch in changes {
                // SAFETY: CoreGraphics identity queries for `ch.display_id`.
                let (vendor, model, serial) = unsafe {
                    (
                        CGDisplayVendorNumber(ch.display_id),
                        CGDisplayModelNumber(ch.display_id),
                        CGDisplaySerialNumber(ch.display_id),
                    )
                };
                let ident = DisplayIdentity {
                    display_id: ch.display_id,
                    vendor_number: vendor,
                    model_number: model,
                    serial_number: serial,
                    name: None,
                };
                if is_virtual_stage_display(&ident, stage_id) {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "refusing to configure hidden Waycompose Stage display",
                    ));
                }

                if let (Some(w), Some(h)) = (ch.width, ch.height) {
                    // SAFETY: returns owned (+1) CFArray of `CGDisplayModeRef` or null.
                    let arr = OwnedCfArray(unsafe {
                        CGDisplayCopyAllDisplayModes(ch.display_id, null())
                    });
                    if arr.0.is_null() {
                        return Err(io::Error::new(
                            io::ErrorKind::NotFound,
                            format!("no display modes available for display {}", ch.display_id),
                        ));
                    }
                    // SAFETY: `arr.0` is non-null CFArray.
                    let n = unsafe { CFArrayGetCount(arr.0.cast()) };
                    let mut parsed_modes = Vec::new();
                    let mut mode_refs = Vec::new();
                    for idx in 0..n {
                        // SAFETY: `idx` is within `0..n`.
                        let mref = unsafe { CFArrayGetValueAtIndex(arr.0.cast(), idx) }
                            as *mut c_void;
                        if mref.is_null() {
                            continue;
                        }
                        // SAFETY: `mref` is a borrowed `CGDisplayModeRef`.
                        if !unsafe { CGDisplayModeIsUsableForDesktopGUI(mref) } {
                            continue;
                        }
                        if let Some(parsed) = read_cg_mode(mref, false) {
                            parsed_modes.push(parsed);
                            mode_refs.push(mref);
                        }
                    }
                    let Some(best_idx) =
                        find_best_matching_mode(&parsed_modes, w, h, ch.refresh_hz)
                    else {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            format!(
                                "display {} has no matching mode for {}x{}@{:?}",
                                ch.display_id, w, h, ch.refresh_hz
                            ),
                        ));
                    };
                    tx.configure_mode(ch.display_id, mode_refs[best_idx])?;
                    kept_arrays.push(arr);
                }

                if let Some((ox, oy)) = ch.origin {
                    tx.configure_origin(ch.display_id, ox, oy)?;
                }
            }

            tx.complete(scope.cg_configure_option())?;
            drop(kept_arrays);
            Ok(scope)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_builtin(id: u32) -> HostDisplayInfo {
        let cur = HostDisplayMode::new(2560, 1600, 1280, 800, 60, true);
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
                HostDisplayMode::new(1920, 1200, 960, 600, 60, false),
                HostDisplayMode::new(1440, 900, 1440, 900, 60, false),
            ],
        }
    }

    fn sample_external(id: u32, origin_x: i32) -> HostDisplayInfo {
        let cur = HostDisplayMode::new(3840, 2160, 1920, 1080, 60, true);
        HostDisplayInfo {
            display_id: id,
            is_builtin: false,
            is_main: false,
            vendor_number: 0x10AC,
            model_number: 0xD0F1,
            serial_number: 4242,
            name: String::from("Dell U2723QE"),
            origin_x,
            origin_y: 0,
            logical_width: 1920,
            logical_height: 1080,
            phys_width_mm: 597,
            phys_height_mm: 336,
            current_mode: cur.clone(),
            modes: vec![
                cur,
                HostDisplayMode::new(2560, 1440, 1280, 720, 120, false),
                HostDisplayMode::new(1920, 1080, 1920, 1080, 60, false),
            ],
        }
    }

    fn sample_virtual_stage(id: u32) -> HostDisplayInfo {
        let cur = HostDisplayMode::new(3840, 2400, 1920, 1200, 60, true);
        HostDisplayInfo {
            display_id: id,
            is_builtin: false,
            is_main: false,
            vendor_number: VIRTUAL_STAGE_VENDOR_ID,
            model_number: VIRTUAL_STAGE_MODEL_ID,
            serial_number: VIRTUAL_STAGE_SERIAL_NUM,
            name: String::from(VIRTUAL_STAGE_DISPLAY_NAME),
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

    #[test]
    fn excludes_virtual_stage_display_by_vendor_model_name_and_explicit_id() {
        let builtin = sample_builtin(1);
        let external = sample_external(2, 1280);
        let stage_by_ids = sample_virtual_stage(99);
        let mut stage_by_name_only = sample_external(100, 9999);
        stage_by_name_only.name = String::from("Waycompose Stage");
        let stage_by_explicit = sample_external(101, 12000);

        let backend = MockHostDisplayBackend::new(vec![
            stage_by_ids,
            external.clone(),
            stage_by_name_only,
            builtin.clone(),
            stage_by_explicit,
        ])
        .with_explicit_stage_id(Some(101));

        let listed = backend.enumerate_displays().unwrap();
        assert_eq!(listed.len(), 2);
        // Built-in Retina is always ordered first (slot 0 -> eDP-1).
        assert_eq!(listed[0].display_id, 1);
        assert!(listed[0].is_builtin);
        assert_eq!(listed[1].display_id, 2);
        assert!(!listed[1].is_builtin);

        // Attempting to configure the hidden stage display is rejected.
        let err = backend
            .apply_display_layout(
                &[DisplayModeChange {
                    display_id: 99,
                    width: Some(1920),
                    height: Some(1200),
                    refresh_hz: Some(60),
                    origin: None,
                }],
                true,
            )
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    }

    #[test]
    fn dedup_and_sort_modes_cleans_duplicates_and_invalid_entries() {
        let cur = HostDisplayMode::new(2560, 1600, 1280, 800, 0, true);
        let modes = dedup_and_sort_modes(
            vec![
                HostDisplayMode::new(0, 800, 0, 800, 60, false), // invalid
                HostDisplayMode::new(9999, 1080, 9999, 1080, 60, false), // > MAX_WIDTH
                HostDisplayMode::new(2560, 1600, 2560, 1600, 60, false), // non-HiDPI dup of cur
                HostDisplayMode::new(3840, 2160, 3840, 2160, 60, false),
                HostDisplayMode::new(3840, 2160, 1920, 1080, 60, false), // HiDPI preferred over 1x dup
                HostDisplayMode::new(1920, 1080, 1920, 1080, 120, false),
            ],
            Some(&cur),
        );
        assert_eq!(modes.len(), 3);
        // Current mode comes first and normalizes 0Hz -> 60Hz.
        assert_eq!((modes[0].pixel_width, modes[0].pixel_height, modes[0].refresh_hz), (2560, 1600, 60));
        assert!(modes[0].is_current);
        assert!(modes[0].is_hidpi);
        // 4K mode kept the HiDPI variant.
        assert_eq!((modes[1].pixel_width, modes[1].pixel_height), (3840, 2160));
        assert!(modes[1].is_hidpi);
        assert_eq!(modes[1].logical_width, 1920);
        assert_eq!((modes[2].pixel_width, modes[2].pixel_height, modes[2].refresh_hz), (1920, 1080, 120));
    }

    #[test]
    fn hotplug_watch_wake_pipe_signals_on_connect_disconnect_and_cleans_up_on_drop() {
        let backend = MockHostDisplayBackend::new(vec![sample_builtin(1)]);
        let watch = backend.watch_hotplug().unwrap();
        assert_eq!(backend.active_watcher_count(), 1);

        // Initially idle (poll returns 0).
        let mut pfd = [wc_unix_ipc::PollEntry::new(watch.read_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 0);

        // Hotplug external monitor -> wakes pipe immediately.
        backend.hotplug_connect(sample_external(2, 1280));
        let mut pfd = [wc_unix_ipc::PollEntry::new(watch.read_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        assert_ne!(pfd[0].revents & libc::POLLIN, 0);
        watch.drain();
        assert_eq!(backend.enumerate_displays().unwrap().len(), 2);

        // Unplug external monitor -> wakes pipe again.
        assert!(backend.hotplug_disconnect(2));
        let mut pfd = [wc_unix_ipc::PollEntry::new(watch.read_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        watch.drain();
        assert_eq!(backend.enumerate_displays().unwrap().len(), 1);

        // Dropping watch unregisters it cleanly.
        drop(watch);
        assert_eq!(backend.active_watcher_count(), 0);
    }

    #[test]
    fn apply_display_layout_selects_permanent_vs_session_and_rolls_back_on_error() {
        let backend =
            MockHostDisplayBackend::new(vec![sample_builtin(1), sample_external(2, 1280)]);

        // 1) Co-hosted / non-sole-WM mode -> kCGConfigureForSession (1).
        let scope_sess = backend
            .apply_display_layout(
                &[DisplayModeChange {
                    display_id: 2,
                    width: Some(2560),
                    height: Some(1440),
                    refresh_hz: Some(120),
                    origin: Some((1280, -100)),
                }],
                false,
            )
            .unwrap();
        assert_eq!(scope_sess, DisplayConfigScope::ForSession);
        assert_eq!(scope_sess.cg_configure_option(), K_CG_CONFIGURE_FOR_SESSION);
        assert_eq!(K_CG_CONFIGURE_FOR_SESSION, 1);

        let disps = backend.enumerate_displays().unwrap();
        assert_eq!(disps[1].current_mode.pixel_width, 2560);
        assert_eq!(disps[1].current_mode.pixel_height, 1440);
        assert_eq!(disps[1].current_mode.refresh_hz, 120);
        assert_eq!((disps[1].origin_x, disps[1].origin_y), (1280, -100));

        // 2) Sole-WM Full-Shell mode -> kCGConfigurePermanently (2).
        let scope_perm = backend
            .apply_display_layout(
                &[
                    DisplayModeChange {
                        display_id: 1,
                        width: Some(1920),
                        height: Some(1200),
                        refresh_hz: Some(60),
                        origin: Some((0, 0)),
                    },
                    DisplayModeChange {
                        display_id: 2,
                        width: Some(1920),
                        height: Some(1080),
                        refresh_hz: Some(60),
                        origin: Some((960, 0)),
                    },
                ],
                true,
            )
            .unwrap();
        assert_eq!(scope_perm, DisplayConfigScope::Permanently);
        assert_eq!(scope_perm.cg_configure_option(), K_CG_CONFIGURE_PERMANENTLY);
        assert_eq!(K_CG_CONFIGURE_PERMANENTLY, 2);

        // 3) Transactional rollback: if display 2 fails, display 1 MUST remain untouched!
        backend.set_fail_on_display(Some(2));
        let err = backend
            .apply_display_layout(
                &[
                    DisplayModeChange {
                        display_id: 1,
                        width: Some(2560),
                        height: Some(1600),
                        refresh_hz: Some(60),
                        origin: Some((0, 0)),
                    },
                    DisplayModeChange {
                        display_id: 2,
                        width: Some(3840),
                        height: Some(2160),
                        refresh_hz: Some(60),
                        origin: Some((1280, 0)),
                    },
                ],
                true,
            )
            .unwrap_err();
        assert!(err.to_string().contains("display 2"));
        backend.set_fail_on_display(None);

        // Display 1 stayed at 1920x1200 (rolled back cleanly).
        let disps = backend.enumerate_displays().unwrap();
        assert_eq!(disps[0].current_mode.pixel_width, 1920);
        assert_eq!(disps[1].current_mode.pixel_width, 1920);

        // 4) Failure during CGCompleteDisplayConfiguration also rolls back cleanly.
        backend.set_fail_on_complete(true);
        assert!(
            backend
                .apply_display_layout(
                    &[DisplayModeChange {
                        display_id: 1,
                        width: Some(2560),
                        height: Some(1600),
                        refresh_hz: Some(60),
                        origin: None,
                    }],
                    false,
                )
                .is_err()
        );
        backend.set_fail_on_complete(false);
        assert_eq!(
            backend.enumerate_displays().unwrap()[0].current_mode.pixel_width,
            1920
        );

        let history = backend.applied_layouts();
        assert_eq!(history.len(), 4);
        assert_eq!(
            (history[0].cg_configure_option, history[0].committed, history[0].cancelled),
            (1, true, false)
        );
        assert_eq!(
            (history[1].cg_configure_option, history[1].committed, history[1].cancelled),
            (2, true, false)
        );
        assert_eq!((history[2].committed, history[2].cancelled), (false, true));
        assert_eq!((history[3].committed, history[3].cancelled), (false, true));
    }

    #[test]
    fn host_display_info_converts_to_kms_output_desc_with_real_modes() {
        let edp = sample_builtin(10).to_kms_output_desc();
        assert_eq!(edp.display_id, 10);
        assert_eq!(edp.connector_type, DRM_MODE_CONNECTOR_eDP);
        assert_eq!((edp.phys_width_mm, edp.phys_height_mm), (286, 179));
        assert_eq!(edp.scale, 2);
        assert_eq!(edp.modes.len(), 3);
        assert_eq!((edp.modes[0].hdisplay, edp.modes[0].vdisplay), (2560, 1600));
        assert_ne!(
            edp.modes[0].type_flags & dwsl_drm::kms::DRM_MODE_TYPE_PREFERRED,
            0
        );

        let dp = sample_external(20, 1280).to_kms_output_desc();
        assert_eq!(dp.display_id, 20);
        assert_eq!(dp.connector_type, DRM_MODE_CONNECTOR_DisplayPort);
        assert_eq!(dp.origin, (1280, 0));
        assert_eq!(dp.modes.len(), 3);
    }
}
