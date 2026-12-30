//! Virtual DRM/KMS state machine, UAPI structs, dumb buffers, framebuffers,
//! atomic commits, scanout commit events, and monotonic 60 Hz vblank events.
//!
//! Pure Rust, zero external crates beyond `libc`, portable across Linux and
//! macOS (`cfg(unix)`) so HyperLinux on macOS can run the exact same virtual
//! KMS implementation as Linux CUSE.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::Arc;

use crate::token_wire::Token;

// ---- DRM ioctl command numbers (nr component, type = 'd') ----

pub const DRM_SET_MASTER: u32 = 0x1e;
pub const DRM_DROP_MASTER: u32 = 0x1f;
pub const DRM_WAIT_VBLANK: u32 = 0x3a;
pub const DRM_CRTC_GET_SEQUENCE: u32 = 0x3b;
pub const DRM_CRTC_QUEUE_SEQUENCE: u32 = 0x3c;

pub const DRM_MODE_GETRESOURCES: u32 = 0xa0;
pub const DRM_MODE_GETCRTC: u32 = 0xa1;
pub const DRM_MODE_SETCRTC: u32 = 0xa2;
pub const DRM_MODE_CURSOR: u32 = 0xa3;
pub const DRM_MODE_GETENCODER: u32 = 0xa6;
pub const DRM_MODE_GETCONNECTOR: u32 = 0xa7;
pub const DRM_MODE_GETPROPERTY: u32 = 0xaa;
pub const DRM_MODE_SETPROPERTY: u32 = 0xab;
pub const DRM_MODE_GETPROPBLOB: u32 = 0xac;
pub const DRM_MODE_GETFB: u32 = 0xad;
pub const DRM_MODE_ADDFB: u32 = 0xae;
pub const DRM_MODE_RMFB: u32 = 0xaf;
pub const DRM_MODE_PAGE_FLIP: u32 = 0xb0;
pub const DRM_MODE_DIRTYFB: u32 = 0xb1;
pub const DRM_MODE_CREATE_DUMB: u32 = 0xb2;
pub const DRM_MODE_MAP_DUMB: u32 = 0xb3;
pub const DRM_MODE_DESTROY_DUMB: u32 = 0xb4;
pub const DRM_MODE_GETPLANERESOURCES: u32 = 0xb5;
pub const DRM_MODE_GETPLANE: u32 = 0xb6;
pub const DRM_MODE_SETPLANE: u32 = 0xb7;
pub const DRM_MODE_ADDFB2: u32 = 0xb8;
pub const DRM_MODE_OBJ_GETPROPERTIES: u32 = 0xb9;
pub const DRM_MODE_OBJ_SETPROPERTY: u32 = 0xba;
pub const DRM_MODE_CURSOR2: u32 = 0xbb;
pub const DRM_MODE_ATOMIC: u32 = 0xbc;
pub const DRM_MODE_CREATEPROPBLOB: u32 = 0xbd;
pub const DRM_MODE_DESTROYPROPBLOB: u32 = 0xbe;
pub const DRM_MODE_LIST_LESSEES: u32 = 0xc7;
pub const DRM_MODE_GETFB2: u32 = 0xce;
pub const DRM_MODE_CLOSEFB: u32 = 0xd0;
pub const DRM_SET_CLIENT_NAME: u32 = 0xd1;

// ---- DRM capabilities & client capabilities ----

pub const DRM_CAP_VBLANK_HIGH_CRTC: u64 = 0x2;
pub const DRM_CAP_DUMB_PREFERRED_DEPTH: u64 = 0x3;
pub const DRM_CAP_DUMB_PREFER_SHADOW: u64 = 0x4;
pub const DRM_CAP_ASYNC_PAGE_FLIP: u64 = 0x7;
pub const DRM_CAP_CURSOR_WIDTH: u64 = 0x8;
pub const DRM_CAP_CURSOR_HEIGHT: u64 = 0x9;
pub const DRM_CAP_PAGE_FLIP_TARGET: u64 = 0x11;
pub const DRM_CAP_CRTC_IN_VBLANK_EVENT: u64 = 0x12;

pub const DRM_CLIENT_CAP_STEREO_3D: u64 = 1;
pub const DRM_CLIENT_CAP_UNIVERSAL_PLANES: u64 = 2;
pub const DRM_CLIENT_CAP_ATOMIC: u64 = 3;
pub const DRM_CLIENT_CAP_ASPECT_RATIO: u64 = 4;
pub const DRM_CLIENT_CAP_WRITEBACK_CONNECTORS: u64 = 5;
pub const DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT: u64 = 6;

// ---- DRM KMS constants ----

pub const DRM_DISPLAY_MODE_LEN: usize = 32;
pub const DRM_PROP_NAME_LEN: usize = 32;

pub const DRM_MODE_TYPE_PREFERRED: u32 = 1 << 3;
pub const DRM_MODE_TYPE_DRIVER: u32 = 1 << 6;

pub const DRM_MODE_FLAG_PHSYNC: u32 = 1 << 0;
pub const DRM_MODE_FLAG_NVSYNC: u32 = 1 << 3;

pub const DRM_MODE_DPMS_ON: u64 = 0;
pub const DRM_MODE_DPMS_OFF: u64 = 3;

pub const DRM_MODE_ENCODER_VIRTUAL: u32 = 5;
#[allow(non_upper_case_globals)]
pub const DRM_MODE_CONNECTOR_DisplayPort: u32 = 10;
#[allow(non_upper_case_globals)]
pub const DRM_MODE_CONNECTOR_eDP: u32 = 14;
pub const DRM_MODE_CONNECTOR_VIRTUAL: u32 = 15;

pub const DRM_MODE_CONNECTED: u32 = 1;
pub const DRM_MODE_DISCONNECTED: u32 = 2;
pub const DRM_MODE_SUBPIXEL_UNKNOWN: u32 = 1;

pub const DRM_PLANE_TYPE_OVERLAY: u64 = 0;
pub const DRM_PLANE_TYPE_PRIMARY: u64 = 1;
pub const DRM_PLANE_TYPE_CURSOR: u64 = 2;

pub const DRM_MODE_OBJECT_CRTC: u32 = 0xcccc_cccc;
pub const DRM_MODE_OBJECT_CONNECTOR: u32 = 0xc0c0_c0c0;
pub const DRM_MODE_OBJECT_ENCODER: u32 = 0xe0e0_e0e0;
pub const DRM_MODE_OBJECT_FB: u32 = 0xfbfb_fbfb;
pub const DRM_MODE_OBJECT_BLOB: u32 = 0xbbbb_bbbb;
pub const DRM_MODE_OBJECT_PLANE: u32 = 0xeeee_eeee;
pub const DRM_MODE_OBJECT_ANY: u32 = 0;

pub const DRM_MODE_PROP_RANGE: u32 = 1 << 1;
pub const DRM_MODE_PROP_IMMUTABLE: u32 = 1 << 2;
pub const DRM_MODE_PROP_ENUM: u32 = 1 << 3;
pub const DRM_MODE_PROP_BLOB: u32 = 1 << 4;
pub const DRM_MODE_PROP_OBJECT: u32 = 1 << 6;
pub const DRM_MODE_PROP_SIGNED_RANGE: u32 = 2 << 6;
pub const DRM_MODE_PROP_ATOMIC: u32 = 0x8000_0000;

pub const DRM_MODE_FB_INTERLACED: u32 = 1 << 0;
pub const DRM_MODE_FB_MODIFIERS: u32 = 1 << 1;

pub const DRM_MODE_PAGE_FLIP_EVENT: u32 = 0x01;
pub const DRM_MODE_PAGE_FLIP_ASYNC: u32 = 0x02;
pub const DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE: u32 = 0x04;
pub const DRM_MODE_PAGE_FLIP_TARGET_RELATIVE: u32 = 0x08;
pub const DRM_MODE_PAGE_FLIP_FLAGS: u32 = DRM_MODE_PAGE_FLIP_EVENT
    | DRM_MODE_PAGE_FLIP_ASYNC
    | DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE
    | DRM_MODE_PAGE_FLIP_TARGET_RELATIVE;

pub const DRM_MODE_ATOMIC_TEST_ONLY: u32 = 0x0100;
pub const DRM_MODE_ATOMIC_NONBLOCK: u32 = 0x0200;
pub const DRM_MODE_ATOMIC_ALLOW_MODESET: u32 = 0x0400;
pub const DRM_MODE_ATOMIC_FLAGS: u32 = DRM_MODE_PAGE_FLIP_EVENT
    | DRM_MODE_PAGE_FLIP_ASYNC
    | DRM_MODE_ATOMIC_TEST_ONLY
    | DRM_MODE_ATOMIC_NONBLOCK
    | DRM_MODE_ATOMIC_ALLOW_MODESET;

pub const DRM_MODE_CURSOR_BO: u32 = 0x01;
pub const DRM_MODE_CURSOR_MOVE: u32 = 0x02;
pub const DRM_MODE_CURSOR_FLAGS: u32 = 0x03;

pub const DRM_EVENT_VBLANK: u32 = 0x01;
pub const DRM_EVENT_FLIP_COMPLETE: u32 = 0x02;
pub const DRM_EVENT_CRTC_SEQUENCE: u32 = 0x03;
pub const DRM_EVENT_VBLANK_SIZE: usize = 32;

pub const DRM_VBLANK_ABSOLUTE: u32 = 0x0;
pub const DRM_VBLANK_RELATIVE: u32 = 0x1;
pub const DRM_VBLANK_TYPES_MASK: u32 = DRM_VBLANK_ABSOLUTE | DRM_VBLANK_RELATIVE;
pub const DRM_VBLANK_HIGH_CRTC_MASK: u32 = 0x0000_003e;
pub const DRM_VBLANK_HIGH_CRTC_SHIFT: u32 = 1;
pub const DRM_VBLANK_EVENT: u32 = 0x0400_0000;
pub const DRM_VBLANK_NEXTONMISS: u32 = 0x1000_0000;
pub const DRM_VBLANK_SECONDARY: u32 = 0x2000_0000;
pub const DRM_VBLANK_SIGNAL: u32 = 0x4000_0000;

pub const DRM_CRTC_SEQUENCE_RELATIVE: u32 = 0x01;
pub const DRM_CRTC_SEQUENCE_NEXT_ON_MISS: u32 = 0x02;

// ---- DRM FourCC pixel formats & modifiers ----

pub const fn fourcc_code(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

pub const DRM_FORMAT_XRGB8888: u32 = fourcc_code(b'X', b'R', b'2', b'4');
pub const DRM_FORMAT_ARGB8888: u32 = fourcc_code(b'A', b'R', b'2', b'4');
pub const DRM_FORMAT_XBGR8888: u32 = fourcc_code(b'X', b'B', b'2', b'4');
pub const DRM_FORMAT_ABGR8888: u32 = fourcc_code(b'A', b'B', b'2', b'4');
pub const DRM_FORMAT_RGBX8888: u32 = fourcc_code(b'R', b'X', b'2', b'4');
pub const DRM_FORMAT_RGBA8888: u32 = fourcc_code(b'R', b'A', b'2', b'4');
pub const DRM_FORMAT_BGRX8888: u32 = fourcc_code(b'B', b'X', b'2', b'4');
pub const DRM_FORMAT_BGRA8888: u32 = fourcc_code(b'B', b'A', b'2', b'4');
pub const DRM_FORMAT_RGB888: u32 = fourcc_code(b'R', b'G', b'2', b'4');
pub const DRM_FORMAT_BGR888: u32 = fourcc_code(b'B', b'G', b'2', b'4');
pub const DRM_FORMAT_RGB565: u32 = fourcc_code(b'R', b'G', b'1', b'6');
pub const DRM_FORMAT_XRGB1555: u32 = fourcc_code(b'X', b'R', b'1', b'5');
pub const DRM_FORMAT_XRGB2101010: u32 = fourcc_code(b'X', b'R', b'3', b'0');
pub const DRM_FORMAT_ARGB2101010: u32 = fourcc_code(b'A', b'R', b'3', b'0');
pub const DRM_FORMAT_XBGR2101010: u32 = fourcc_code(b'X', b'B', b'3', b'0');
pub const DRM_FORMAT_ABGR2101010: u32 = fourcc_code(b'A', b'B', b'3', b'0');
pub const DRM_FORMAT_NV12: u32 = fourcc_code(b'N', b'V', b'1', b'2');

pub const DRM_FORMAT_MOD_LINEAR: u64 = 0;
pub const DRM_FORMAT_MOD_INVALID: u64 = 0x00ff_ffff_ffff_ffff;

pub const PRIMARY_FORMATS: &[u32] = &[
    DRM_FORMAT_XRGB8888,
    DRM_FORMAT_ARGB8888,
    DRM_FORMAT_XBGR8888,
    DRM_FORMAT_ABGR8888,
];

pub const CURSOR_FORMATS: &[u32] = &[
    DRM_FORMAT_ARGB8888,
    DRM_FORMAT_XRGB8888,
];

// ---- Fixed Virtual KMS Topology Object IDs ----

/// Maximum simultaneous virtual KMS outputs (`eDP-1` + `DP-1..DP-7`).
pub const MAX_KMS_OUTPUTS: usize = 8;

/// Object ID stride between consecutive KMS outputs.
///
/// Output 0 keeps the exact legacy IDs (`31..=35`); outputs `1..=7` occupy
/// `36..=70`, staying strictly below dynamic blob/FB object IDs (`>= 100`).
pub const OUTPUT_ID_STRIDE: u32 = 5;

pub const CONNECTOR_ID: u32 = 31;
pub const ENCODER_ID: u32 = 32;
pub const CRTC_ID: u32 = 33;
pub const PRIMARY_PLANE_ID: u32 = 34;
pub const CURSOR_PLANE_ID: u32 = 35;

pub const fn connector_id_for(index: usize) -> u32 {
    CONNECTOR_ID + (index as u32) * OUTPUT_ID_STRIDE
}

pub const fn encoder_id_for(index: usize) -> u32 {
    ENCODER_ID + (index as u32) * OUTPUT_ID_STRIDE
}

pub const fn crtc_id_for(index: usize) -> u32 {
    CRTC_ID + (index as u32) * OUTPUT_ID_STRIDE
}

pub const fn primary_plane_id_for(index: usize) -> u32 {
    PRIMARY_PLANE_ID + (index as u32) * OUTPUT_ID_STRIDE
}

pub const fn cursor_plane_id_for(index: usize) -> u32 {
    CURSOR_PLANE_ID + (index as u32) * OUTPUT_ID_STRIDE
}

// ---- Property IDs ----

pub const PROP_DPMS: u32 = 1;
pub const PROP_CRTC_ID: u32 = 2;
pub const PROP_LINK_STATUS: u32 = 3;
pub const PROP_NON_DESKTOP: u32 = 4;
pub const PROP_EDID: u32 = 5;
pub const PROP_ACTIVE: u32 = 6;
pub const PROP_MODE_ID: u32 = 7;
pub const PROP_TYPE: u32 = 10;
pub const PROP_FB_ID: u32 = 11;
pub const PROP_SRC_X: u32 = 12;
pub const PROP_SRC_Y: u32 = 13;
pub const PROP_SRC_W: u32 = 14;
pub const PROP_SRC_H: u32 = 15;
pub const PROP_CRTC_X: u32 = 16;
pub const PROP_CRTC_Y: u32 = 17;
pub const PROP_CRTC_W: u32 = 18;
pub const PROP_CRTC_H: u32 = 19;
pub const PROP_IN_FORMATS: u32 = 20;
pub const PROP_HOTSPOT_X: u32 = 21;
pub const PROP_HOTSPOT_Y: u32 = 22;
pub const PROP_HOTPLUG_MODE_UPDATE: u32 = 23;
pub const PROP_PANEL_ORIENTATION: u32 = 24;
pub const PROP_MAX_BPC: u32 = 25;

pub const DRM_MODE_PANEL_ORIENTATION_NORMAL: u64 = 0;
pub const DEFAULT_MAX_BPC: u64 = 8;
pub const MAX_BPC_RANGE_MIN: u64 = 8;
pub const MAX_BPC_RANGE_MAX: u64 = 10;

/// Default physical panel size (~13" MacBook Retina, ~227 DPI so Mutter/KWin
/// auto-select 200% HiDPI scaling on native Retina modes).
pub const DEFAULT_MM_WIDTH: u32 = 286;
pub const DEFAULT_MM_HEIGHT: u32 = 179;

pub const EDID_LENGTH: usize = 128;

// ---- Struct sizes (64-bit Linux UAPI ABI) ----

pub const MODEINFO_SIZE: usize = 68;
pub const CARD_RES_SIZE: usize = 64;
pub const CRTC_SIZE: usize = 104;
pub const GET_ENCODER_SIZE: usize = 20;
pub const GET_CONNECTOR_SIZE: usize = 80;
pub const GET_PLANE_RES_SIZE: usize = 16;
pub const GET_PLANE_SIZE: usize = 32;
pub const SET_PLANE_SIZE: usize = 48;
pub const GET_PROPERTY_SIZE: usize = 64;
pub const PROPERTY_ENUM_SIZE: usize = 40;
pub const OBJ_GET_PROPERTIES_SIZE: usize = 32;
pub const OBJ_SET_PROPERTY_SIZE: usize = 24;
pub const CONNECTOR_SET_PROPERTY_SIZE: usize = 16;
pub const GET_BLOB_SIZE: usize = 16;
pub const CREATE_BLOB_SIZE: usize = 16;
pub const DESTROY_BLOB_SIZE: usize = 4;
pub const CREATE_DUMB_SIZE: usize = 32;
pub const MAP_DUMB_SIZE: usize = 16;
pub const DESTROY_DUMB_SIZE: usize = 4;
pub const FB_CMD_SIZE: usize = 28;
pub const FB_CMD2_SIZE: usize = 104;
pub const RMFB_SIZE: usize = 4;
pub const CLOSEFB_SIZE: usize = 8;
pub const PAGE_FLIP_SIZE: usize = 24;
pub const DIRTYFB_SIZE: usize = 24;
pub const ATOMIC_SIZE: usize = 56;
pub const LIST_LESSEES_SIZE: usize = 16;
pub const CURSOR_SIZE: usize = 28;
pub const CURSOR2_SIZE: usize = 36;
pub const CRTC_GET_SEQ_SIZE: usize = 24;
pub const CRTC_QUEUE_SEQ_SIZE: usize = 24;
pub const SET_CLIENT_NAME_SIZE: usize = 16;

pub const MAX_WIDTH: u32 = 8192;
pub const MAX_HEIGHT: u32 = 8192;
pub const CURSOR_WIDTH: u64 = 64;
pub const CURSOR_HEIGHT: u64 = 64;
pub const MAX_BLOB_SIZE: usize = 65536;
pub const MAX_USER_BLOBS_PER_FILE: usize = 64;
pub const MAX_TOTAL_USER_BLOBS: usize = 256;
pub const MAX_USER_BLOB_BYTES_PER_FILE: usize = 2 * 1024 * 1024;
pub const MAX_TOTAL_USER_BLOB_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_FBS_PER_FILE: usize = 256;
pub const MAX_TOTAL_FBS: usize = 1024;
const MAX_QUEUED_COMMITS: usize = 64;
const MAX_QUEUED_MODESET_REQUESTS: usize = 64;
const MAX_QUEUED_EVENTS_PER_FILE: usize = 256;
const DEFAULT_REFRESH_HZ: u64 = 60;

// ---- Public Data Types ----

/// Alias matching kernel `drm_mode_modeinfo` naming.
pub type DrmModeModeInfo = DrmModeInfo;

/// Display mode matching `struct drm_mode_modeinfo` (68 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DrmModeInfo {
    pub clock: u32,
    pub hdisplay: u16,
    pub hsync_start: u16,
    pub hsync_end: u16,
    pub htotal: u16,
    pub hskew: u16,
    pub vdisplay: u16,
    pub vsync_start: u16,
    pub vsync_end: u16,
    pub vtotal: u16,
    pub vscan: u16,
    pub vrefresh: u32,
    pub flags: u32,
    pub type_flags: u32,
    pub name: [u8; DRM_DISPLAY_MODE_LEN],
}

impl DrmModeInfo {
    /// Construct a standard virtual CVT-like mode for `width x height @ refresh_hz`.
    pub fn new(width: u16, height: u16, refresh_hz: u32, preferred: bool) -> Self {
        let hdisplay = width;
        let hsync_start = width.saturating_add(48);
        let hsync_end = hsync_start.saturating_add(32);
        let htotal = width.saturating_add(160);
        let vdisplay = height;
        let vsync_start = height.saturating_add(3);
        let vsync_end = vsync_start.saturating_add(6);
        let vtotal = height.saturating_add(35);
        let clock = ((htotal as u64 * vtotal as u64 * refresh_hz as u64) / 1000) as u32;
        let mut name = [0u8; DRM_DISPLAY_MODE_LEN];
        let label = format!("{width}x{height}");
        let n = label.len().min(DRM_DISPLAY_MODE_LEN - 1);
        name[..n].copy_from_slice(&label.as_bytes()[..n]);
        let mut type_flags = DRM_MODE_TYPE_DRIVER;
        if preferred {
            type_flags |= DRM_MODE_TYPE_PREFERRED;
        }
        Self {
            clock,
            hdisplay,
            hsync_start,
            hsync_end,
            htotal,
            hskew: 0,
            vdisplay,
            vsync_start,
            vsync_end,
            vtotal,
            vscan: 0,
            vrefresh: refresh_hz,
            flags: DRM_MODE_FLAG_PHSYNC | DRM_MODE_FLAG_NVSYNC,
            type_flags,
            name,
        }
    }

    pub fn to_bytes(&self) -> [u8; MODEINFO_SIZE] {
        let mut b = [0u8; MODEINFO_SIZE];
        b[0..4].copy_from_slice(&self.clock.to_ne_bytes());
        b[4..6].copy_from_slice(&self.hdisplay.to_ne_bytes());
        b[6..8].copy_from_slice(&self.hsync_start.to_ne_bytes());
        b[8..10].copy_from_slice(&self.hsync_end.to_ne_bytes());
        b[10..12].copy_from_slice(&self.htotal.to_ne_bytes());
        b[12..14].copy_from_slice(&self.hskew.to_ne_bytes());
        b[14..16].copy_from_slice(&self.vdisplay.to_ne_bytes());
        b[16..18].copy_from_slice(&self.vsync_start.to_ne_bytes());
        b[18..20].copy_from_slice(&self.vsync_end.to_ne_bytes());
        b[20..22].copy_from_slice(&self.vtotal.to_ne_bytes());
        b[22..24].copy_from_slice(&self.vscan.to_ne_bytes());
        b[24..28].copy_from_slice(&self.vrefresh.to_ne_bytes());
        b[28..32].copy_from_slice(&self.flags.to_ne_bytes());
        b[32..36].copy_from_slice(&self.type_flags.to_ne_bytes());
        b[36..68].copy_from_slice(&self.name);
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() != MODEINFO_SIZE {
            return None;
        }
        let u16_at = |o: usize| u16::from_ne_bytes(crate::field(b, o));
        let u32_at = |o: usize| u32::from_ne_bytes(crate::field(b, o));
        let mut name = [0u8; DRM_DISPLAY_MODE_LEN];
        name.copy_from_slice(&b[36..68]);
        Some(Self {
            clock: u32_at(0),
            hdisplay: u16_at(4),
            hsync_start: u16_at(6),
            hsync_end: u16_at(8),
            htotal: u16_at(10),
            hskew: u16_at(12),
            vdisplay: u16_at(14),
            vsync_start: u16_at(16),
            vsync_end: u16_at(18),
            vtotal: u16_at(20),
            vscan: u16_at(22),
            vrefresh: u32_at(24),
            flags: u32_at(28),
            type_flags: u32_at(32),
            name,
        })
    }
}

/// Description of one physical or virtual KMS display output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsOutputDesc {
    /// Host display identifier (`CGDirectDisplayID` on macOS; `0` if synthetic).
    pub display_id: u32,
    /// Whether a display is currently connected on this connector.
    pub connected: bool,
    /// DRM connector type (`DRM_MODE_CONNECTOR_eDP`, `DRM_MODE_CONNECTOR_DisplayPort`, or `DRM_MODE_CONNECTOR_VIRTUAL`).
    pub connector_type: u32,
    /// Physical panel width in millimeters.
    pub phys_width_mm: u32,
    /// Physical panel height in millimeters.
    pub phys_height_mm: u32,
    /// Global desktop origin `(x, y)` in logical coordinates.
    pub origin: (i32, i32),
    /// Advertised display modes (real host modes when synchronized from macOS).
    pub modes: Vec<DrmModeInfo>,
    /// Currently active host mode, if known.
    pub current_mode: Option<DrmModeInfo>,
    /// Display backing scale factor (1 for standard DPI, 2 for Retina HiDPI).
    pub scale: u32,
    /// Optional human-readable display name embedded in the EDID product descriptor.
    pub name: String,
}

impl KmsOutputDesc {
    /// Default single-output built-in eDP display descriptor.
    pub fn default_edp() -> Self {
        let modes = vec![
            DrmModeInfo::new(1280, 800, 60, true),
            DrmModeInfo::new(1600, 1000, 60, false),
            DrmModeInfo::new(1920, 1080, 60, false),
        ];
        Self {
            display_id: 0,
            connected: true,
            connector_type: KmsConfig::connector_type_from_env(),
            phys_width_mm: DEFAULT_MM_WIDTH,
            phys_height_mm: DEFAULT_MM_HEIGHT,
            origin: (0, 0),
            current_mode: modes.first().cloned(),
            modes,
            scale: 1,
            name: String::from("Waycompose"),
        }
    }
}

/// Read-only snapshot of a virtual KMS output slot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsOutputSnapshot {
    pub output_index: usize,
    pub connector_id: u32,
    pub encoder_id: u32,
    pub crtc_id: u32,
    pub primary_plane_id: u32,
    pub cursor_plane_id: u32,
    pub display_id: u32,
    pub connected: bool,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub phys_width_mm: u32,
    pub phys_height_mm: u32,
    pub origin: (i32, i32),
    pub modes: Vec<DrmModeInfo>,
    pub current_mode: Option<DrmModeInfo>,
    pub scale: u32,
    pub active: bool,
    pub active_mode: Option<DrmModeInfo>,
    pub edid_blob_id: u32,
    pub name: String,
}

/// Mode or activation change requested by a Linux DRM/KMS compositor
/// (KWin, GNOME Mutter, or COSMIC) via atomic commit or `SETCRTC`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsModesetRequest {
    pub output_index: usize,
    pub connector_id: u32,
    pub crtc_id: u32,
    pub display_id: u32,
    pub active: bool,
    pub mode: Option<DrmModeInfo>,
    pub origin: (i32, i32),
}

/// Optional notification sink invoked when `update_outputs` changes topology,
/// connectivity, modes, or origins.
pub trait KmsHotplugNotifier: Send + Sync {
    fn on_hotplug(&self);
}

impl<F: Fn() + Send + Sync> KmsHotplugNotifier for F {
    fn on_hotplug(&self) {
        self();
    }
}

/// Optional callback sink invoked when a Linux compositor commits a modeset
/// change on a CRTC so `kms_presenter` can apply it natively on the host.
pub trait KmsModesetSink: Send + Sync {
    fn on_modeset(&self, req: &KmsModesetRequest);
}

impl<F: Fn(&KmsModesetRequest) + Send + Sync> KmsModesetSink for F {
    fn on_modeset(&self, req: &KmsModesetRequest) {
        self(req);
    }
}

/// Configuration for the virtual KMS connector(s) & modes.
#[derive(Clone, Debug)]
pub struct KmsConfig {
    pub modes: Vec<DrmModeInfo>,
    pub mm_width: u32,
    pub mm_height: u32,
    pub connector_type: u32,
    /// Optional explicit multi-output configuration (`1..=MAX_KMS_OUTPUTS`).
    /// When empty, a single built-in output is constructed from `modes`,
    /// `mm_width`, `mm_height`, and `connector_type`.
    pub outputs: Vec<KmsOutputDesc>,
}

impl KmsConfig {
    /// Construct a `KmsConfig` from an explicit list of outputs (`1..=MAX_KMS_OUTPUTS`).
    ///
    /// Passing a single output preserves default single-connector `eDP`
    /// behavior (`GETRESOURCES` reports 1 connector/CRTC/encoder).
    pub fn new(mut outputs: Vec<KmsOutputDesc>) -> Self {
        if outputs.is_empty() {
            return Self::default();
        }
        outputs.truncate(MAX_KMS_OUTPUTS);
        let first = &outputs[0];
        Self {
            modes: if first.modes.is_empty() {
                vec![DrmModeInfo::new(1280, 800, 60, true)]
            } else {
                first.modes.clone()
            },
            mm_width: first.phys_width_mm,
            mm_height: first.phys_height_mm,
            connector_type: first.connector_type,
            outputs,
        }
    }

    /// Resolve connector type from `WC_DRM_CONNECTOR_TYPE` (`virtual` forces
    /// `DRM_MODE_CONNECTOR_VIRTUAL = 15`). Defaults to an internal eDP panel
    /// (`DRM_MODE_CONNECTOR_eDP = 14`) so Mutter 50 (`meta_output_info_is_builtin`),
    /// KWin `--drm`, and COSMIC automatically bind `/sys/class/backlight/apple-panel-bl`.
    pub fn connector_type_from_env() -> u32 {
        Self::connector_type_from_value(std::env::var("WC_DRM_CONNECTOR_TYPE").ok().as_deref())
    }

    pub fn connector_type_from_value(val: Option<&str>) -> u32 {
        match val.map(str::trim) {
            Some(v) if v.eq_ignore_ascii_case("virtual") => DRM_MODE_CONNECTOR_VIRTUAL,
            _ => DRM_MODE_CONNECTOR_eDP,
        }
    }

    pub fn with_connector_type(mut self, connector_type: u32) -> Self {
        self.connector_type = connector_type;
        if let Some(first) = self.outputs.first_mut() {
            first.connector_type = connector_type;
        }
        self
    }

    pub fn with_physical_mm(mut self, mm_width: u32, mm_height: u32) -> Self {
        self.mm_width = mm_width;
        self.mm_height = mm_height;
        if let Some(first) = self.outputs.first_mut() {
            first.phys_width_mm = mm_width;
            first.phys_height_mm = mm_height;
        }
        self
    }

    pub(crate) fn resolved_outputs(&self) -> Vec<KmsOutputDesc> {
        if !self.outputs.is_empty() {
            let mut out = self.outputs.clone();
            out.truncate(MAX_KMS_OUTPUTS);
            return out;
        }
        let modes = if self.modes.is_empty() {
            vec![DrmModeInfo::new(1280, 800, 60, true)]
        } else {
            self.modes.clone()
        };
        let current_mode = modes
            .iter()
            .find(|m| m.type_flags & DRM_MODE_TYPE_PREFERRED != 0)
            .or_else(|| modes.first())
            .cloned();
        vec![KmsOutputDesc {
            display_id: 0,
            connected: true,
            connector_type: self.connector_type,
            phys_width_mm: self.mm_width,
            phys_height_mm: self.mm_height,
            origin: (0, 0),
            modes,
            current_mode,
            scale: 1,
            name: String::from("Waycompose"),
        }]
    }
}

impl Default for KmsConfig {
    fn default() -> Self {
        Self {
            modes: vec![
                DrmModeInfo::new(1280, 800, 60, true),
                DrmModeInfo::new(1600, 1000, 60, false),
                DrmModeInfo::new(1920, 1080, 60, false),
            ],
            mm_width: DEFAULT_MM_WIDTH,
            mm_height: DEFAULT_MM_HEIGHT,
            connector_type: Self::connector_type_from_env(),
            outputs: Vec::new(),
        }
    }
}

/// Synthesize a valid 128-byte VESA EDID v1.4 block for `mode` and optional
/// physical panel size `(mm_width, mm_height)` (defaulting to MacBook 13"
/// `286x179mm` when either dimension is 0).
pub fn build_edid_v1_4(mode: &DrmModeInfo, mm_width: u32, mm_height: u32) -> [u8; EDID_LENGTH] {
    build_edid_v1_4_for_output(mode, mm_width, mm_height, 1, 1, "Waycompose")
}

/// Synthesize a valid 128-byte VESA EDID v1.4 block for a specific output with
/// distinct serial number, product code, and product name so compositors
/// (KWin, GNOME Mutter, COSMIC) distinguish multiple connected displays.
pub fn build_edid_v1_4_for_output(
    mode: &DrmModeInfo,
    mm_width: u32,
    mm_height: u32,
    serial: u32,
    product_code: u16,
    product_name: &str,
) -> [u8; EDID_LENGTH] {
    let mm_w = if mm_width > 0 { mm_width } else { DEFAULT_MM_WIDTH };
    let mm_h = if mm_height > 0 { mm_height } else { DEFAULT_MM_HEIGHT };

    let mut edid = [0u8; EDID_LENGTH];

    // Fixed EDID header (bytes 0..8).
    edid[0..8].copy_from_slice(&[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);

    // Manufacturer ID "WCP" (big-endian 3x 5-bit compressed ASCII):
    // W=23, C=3, P=16 -> (23<<10) | (3<<5) | 16 = 0x5C70.
    edid[8] = 0x5C;
    edid[9] = 0x70;
    // Product code (LE) + serial number (LE).
    let pc = if product_code > 0 { product_code } else { 1 };
    let sn = if serial > 0 { serial } else { 1 };
    edid[10..12].copy_from_slice(&pc.to_le_bytes());
    edid[12..16].copy_from_slice(&sn.to_le_bytes());
    // Week 1, Year 2026 (2026 - 1990 = 36).
    edid[16] = 1;
    edid[17] = 36;
    // EDID structure version 1.4.
    edid[18] = 1;
    edid[19] = 4;

    // Basic display parameters:
    // Byte 20: Digital (0x80) | 8-bit color depth (0x20) | DisplayPort/eDP (0x05).
    edid[20] = 0xA5;
    // Bytes 21..22: Physical screen size in cm (rounded, clamped 1..=255).
    edid[21] = ((mm_w.saturating_add(5)) / 10).clamp(1, 255) as u8;
    edid[22] = ((mm_h.saturating_add(5)) / 10).clamp(1, 255) as u8;
    // Byte 23: Gamma 2.20 -> (2.20 * 100) - 100 = 120.
    edid[23] = 120;
    // Byte 24: Feature support — sRGB default (0x04) + preferred timing in DTD1 (0x02).
    edid[24] = 0x06;

    // Bytes 25..35: Standard sRGB chromaticity coordinates (D65 white).
    edid[25..35].copy_from_slice(&[0xEE, 0x91, 0xA3, 0x54, 0x4C, 0x99, 0x26, 0x0F, 0x50, 0x54]);

    // Bytes 35..38: Established timings (none).
    // Bytes 38..54: Standard timings (unused markers 0x01, 0x01).
    edid[38..54].fill(0x01);

    // Bytes 54..72: Detailed Timing Descriptor 1 (preferred/active mode).
    let dtd = &mut edid[54..72];
    let pixel_clock_10khz = (mode.clock / 10).clamp(1, u16::MAX as u32) as u16;
    dtd[0..2].copy_from_slice(&pixel_clock_10khz.to_le_bytes());

    let h_active = mode.hdisplay.min(4095);
    let h_blank = mode.htotal.saturating_sub(mode.hdisplay).min(4095);
    dtd[2] = (h_active & 0xFF) as u8;
    dtd[3] = (h_blank & 0xFF) as u8;
    dtd[4] = ((((h_active >> 8) & 0x0F) << 4) | ((h_blank >> 8) & 0x0F)) as u8;

    let v_active = mode.vdisplay.min(4095);
    let v_blank = mode.vtotal.saturating_sub(mode.vdisplay).min(4095);
    dtd[5] = (v_active & 0xFF) as u8;
    dtd[6] = (v_blank & 0xFF) as u8;
    dtd[7] = ((((v_active >> 8) & 0x0F) << 4) | ((v_blank >> 8) & 0x0F)) as u8;

    let h_sync_off = mode.hsync_start.saturating_sub(mode.hdisplay).min(1023);
    let h_sync_pw = mode.hsync_end.saturating_sub(mode.hsync_start).min(1023);
    let v_sync_off = mode.vsync_start.saturating_sub(mode.vdisplay).min(63);
    let v_sync_pw = mode.vsync_end.saturating_sub(mode.vsync_start).min(63);
    dtd[8] = (h_sync_off & 0xFF) as u8;
    dtd[9] = (h_sync_pw & 0xFF) as u8;
    dtd[10] = ((((v_sync_off & 0x0F) << 4) | (v_sync_pw & 0x0F)) & 0xFF) as u8;
    dtd[11] = ((((h_sync_off >> 8) & 0x03) << 6)
        | (((h_sync_pw >> 8) & 0x03) << 4)
        | (((v_sync_off >> 4) & 0x03) << 2)
        | ((v_sync_pw >> 4) & 0x03)) as u8;

    // Physical image size in exact mm (12-bit H and V).
    let h_mm = mm_w.min(4095);
    let v_mm = mm_h.min(4095);
    dtd[12] = (h_mm & 0xFF) as u8;
    dtd[13] = (v_mm & 0xFF) as u8;
    dtd[14] = ((((h_mm >> 8) & 0x0F) << 4) | ((v_mm >> 8) & 0x0F)) as u8;
    dtd[15] = 0; // H border
    dtd[16] = 0; // V border
    // Digital separate sync, +HSync, -VSync (matching DRM_MODE_FLAG_PHSYNC | NVSYNC).
    dtd[17] = 0x1A;

    // Bytes 72..90: Display Product Name descriptor (tag 0xFC).
    edid[72..77].copy_from_slice(&[0x00, 0x00, 0x00, 0xFC, 0x00]);
    let mut name_buf = [b' '; 13];
    let sanitized: Vec<u8> = product_name
        .bytes()
        .filter(|b| (0x20..=0x7E).contains(b))
        .take(13)
        .collect();
    let label = if sanitized.is_empty() { b"Waycompose".as_slice() } else { &sanitized };
    let n = label.len().min(13);
    name_buf[..n].copy_from_slice(&label[..n]);
    if n < 13 {
        name_buf[n] = b'\n';
    }
    edid[77..90].copy_from_slice(&name_buf);

    // Bytes 90..108: Display Range Limits descriptor (tag 0xFD).
    let max_v_rate = mode.vrefresh.clamp(120, 240) as u8;
    let max_pclk_10mhz = (mode.clock / 10_000).saturating_add(1).clamp(60, 255) as u8;
    edid[90..108].copy_from_slice(&[
        0x00, 0x00, 0x00, 0xFD, 0x00,
        48, max_v_rate, // Min/Max V rate (Hz)
        30, 200,        // Min/Max H rate (kHz)
        max_pclk_10mhz, // Max pixel clock (in 10 MHz units)
        0x00, 0x0A, 0x20, 0x20, 0x20, 0x20, 0x20, 0x20,
    ]);

    // Bytes 108..126: Dummy descriptor (tag 0x10).
    edid[108..113].copy_from_slice(&[0x00, 0x00, 0x00, 0x10, 0x00]);

    // Byte 126: Extension flag (0 extensions).
    edid[126] = 0;

    // Byte 127: Checksum so sum(edid[0..128]) % 256 == 0.
    let sum = edid[..127].iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    edid[127] = 0u8.wrapping_sub(sum);

    edid
}

/// Metadata for a dumb buffer created via `DRM_IOCTL_MODE_CREATE_DUMB`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DumbBufferInfo {
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub pitch: u32,
    pub size: u64,
    /// Page-aligned fake mmap offset returned by `DRM_IOCTL_MODE_MAP_DUMB`.
    pub mmap_offset: u64,
}

/// Backing storage behind a GEM object in the shared object space.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GemBacking {
    /// Imported PRIME / dma-buf token (zero-copy GPU memory).
    Prime(Token),
    /// Dumb scanout buffer created via `DRM_IOCTL_MODE_CREATE_DUMB`.
    Dumb(DumbBufferInfo),
}

/// One shared GEM object in [`GemStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GemObject {
    pub gem_id: u64,
    pub backing: GemBacking,
}

/// Metadata for a registered KMS framebuffer (`ADDFB` / `ADDFB2`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsFramebufferInfo {
    pub fb_id: u32,
    pub gem_id: u64,
    /// Per-open GEM handle used when the FB was created.
    pub gem_handle: u32,
    pub backing: GemBacking,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub offset: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub flags: u32,
    pub depth: u32,
    pub bpp: u32,
    pub plane_gem_ids: [u64; 4],
    pub pitches: [u32; 4],
    pub offsets: [u32; 4],
    pub modifiers: [u64; 4],
}

/// Cursor plane state carried inside [`KmsScanoutCommit`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct KmsCursorState {
    pub enabled: bool,
    pub fb: Option<KmsFramebufferInfo>,
    pub gem_id: u64,
    pub x: i32,
    pub y: i32,
    pub width: u32,
    pub height: u32,
    pub hot_x: i32,
    pub hot_y: i32,
}

/// A committed virtual KMS scanout frame ready for Waycompose presentation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KmsScanoutCommit {
    /// Monotonically increasing commit counter.
    pub commit_seq: u64,
    /// Vblank sequence number associated with this commit.
    pub vblank_seq: u32,
    /// Zero-based output slot index (`0..MAX_KMS_OUTPUTS`).
    pub output_index: usize,
    /// Connector ID associated with this CRTC.
    pub connector_id: u32,
    /// Host display identifier (`CGDirectDisplayID` on macOS; `0` if synthetic).
    pub display_id: u32,
    pub crtc_id: u32,
    pub active: bool,
    pub mode: Option<DrmModeInfo>,
    /// Active primary framebuffer ID (0 if disabled).
    pub fb_id: u32,
    /// Shared GEM object ID of the primary framebuffer (0 if disabled).
    pub gem_id: u64,
    /// Per-open GEM handle used to create the primary framebuffer (0 if disabled).
    pub gem_handle: u32,
    /// Backing of the primary framebuffer (PRIME token or dumb buffer).
    pub backing: Option<GemBacking>,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub modifier: u64,
    /// Primary plane source rect (16.16 fixed point) and CRTC destination rect.
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    pub crtc_x: i32,
    pub crtc_y: i32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    /// Complete primary framebuffer metadata when active.
    pub primary_fb: Option<KmsFramebufferInfo>,
    /// Current cursor state.
    pub cursor: KmsCursorState,
    /// True for modesetting commits (`SETCRTC` or atomic modeset).
    pub is_modeset: bool,
}

/// Callback sink invoked after every non-test KMS scanout commit (outside the
/// internal state lock, so implementations may inspect `SharedDrm`).
pub trait KmsCommitSink: Send + Sync {
    fn on_commit(&self, commit: &KmsScanoutCommit);
}

impl<F: Fn(&KmsScanoutCommit) + Send + Sync> KmsCommitSink for F {
    fn on_commit(&self, commit: &KmsScanoutCommit) {
        self(commit);
    }
}

/// Optional wakeup callback invoked when DRM events (such as
/// `DRM_EVENT_FLIP_COMPLETE`) are queued for an open file handle `fh`.
pub trait EventNotifier: Send + Sync {
    fn on_events_ready(&self, fh: u64);
}

impl<F: Fn(u64) + Send + Sync> EventNotifier for F {
    fn on_events_ready(&self, fh: u64) {
        self(fh);
    }
}

/// Standard 32-byte `struct drm_event_vblank` readable from a DRM fd.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmEventVblank {
    pub event_type: u32,
    pub user_data: u64,
    pub tv_sec: u32,
    pub tv_usec: u32,
    pub sequence: u32,
    pub crtc_id: u32,
}

impl DrmEventVblank {
    pub fn to_bytes(&self) -> [u8; DRM_EVENT_VBLANK_SIZE] {
        let mut b = [0u8; DRM_EVENT_VBLANK_SIZE];
        b[0..4].copy_from_slice(&self.event_type.to_ne_bytes());
        b[4..8].copy_from_slice(&(DRM_EVENT_VBLANK_SIZE as u32).to_ne_bytes());
        b[8..16].copy_from_slice(&self.user_data.to_ne_bytes());
        b[16..20].copy_from_slice(&self.tv_sec.to_ne_bytes());
        b[20..24].copy_from_slice(&self.tv_usec.to_ne_bytes());
        b[24..28].copy_from_slice(&self.sequence.to_ne_bytes());
        b[28..32].copy_from_slice(&self.crtc_id.to_ne_bytes());
        b
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < DRM_EVENT_VBLANK_SIZE {
            return None;
        }
        let u32_at = |o: usize| u32::from_ne_bytes(crate::field(b, o));
        let length = u32_at(4) as usize;
        if length != DRM_EVENT_VBLANK_SIZE {
            return None;
        }
        Some(Self {
            event_type: u32_at(0),
            user_data: u64::from_ne_bytes(crate::field(b, 8)),
            tv_sec: u32_at(16),
            tv_usec: u32_at(20),
            sequence: u32_at(24),
            crtc_id: u32_at(28),
        })
    }
}

/// Standard 32-byte `struct drm_event_crtc_sequence`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DrmEventCrtcSequence {
    pub user_data: u64,
    pub time_ns: i64,
    pub sequence: u64,
}

impl DrmEventCrtcSequence {
    pub fn to_bytes(&self) -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..4].copy_from_slice(&DRM_EVENT_CRTC_SEQUENCE.to_ne_bytes());
        b[4..8].copy_from_slice(&32u32.to_ne_bytes());
        b[8..16].copy_from_slice(&self.user_data.to_ne_bytes());
        b[16..24].copy_from_slice(&self.time_ns.to_ne_bytes());
        b[24..32].copy_from_slice(&self.sequence.to_ne_bytes());
        b
    }
}

// ---- Property metadata ----

#[derive(Clone, Debug)]
pub(crate) struct PropDef {
    pub id: u32,
    pub name: &'static str,
    pub flags: u32,
    pub values: Vec<u64>,
    pub enums: Vec<(u64, &'static str)>,
}

impl PropDef {
    pub fn is_atomic(&self) -> bool {
        self.flags & DRM_MODE_PROP_ATOMIC != 0
    }

    pub fn is_immutable(&self) -> bool {
        self.flags & DRM_MODE_PROP_IMMUTABLE != 0
    }
}

fn build_properties() -> BTreeMap<u32, PropDef> {
    let mut m = BTreeMap::new();
    let mut add = |p: PropDef| {
        m.insert(p.id, p);
    };
    add(PropDef {
        id: PROP_DPMS,
        name: "DPMS",
        flags: DRM_MODE_PROP_ENUM,
        values: vec![0, 1, 2, 3],
        enums: vec![(0, "On"), (1, "Standby"), (2, "Suspend"), (3, "Off")],
    });
    add(PropDef {
        id: PROP_CRTC_ID,
        name: "CRTC_ID",
        flags: DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC,
        values: vec![DRM_MODE_OBJECT_CRTC as u64],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_LINK_STATUS,
        name: "link-status",
        flags: DRM_MODE_PROP_ENUM,
        values: vec![0, 1],
        enums: vec![(0, "Good"), (1, "Bad")],
    });
    add(PropDef {
        id: PROP_NON_DESKTOP,
        name: "non-desktop",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: vec![0, 1],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_EDID,
        name: "EDID",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_IMMUTABLE,
        values: vec![],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_HOTPLUG_MODE_UPDATE,
        name: "hotplug_mode_update",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE,
        values: vec![0, 1],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_PANEL_ORIENTATION,
        name: "panel orientation",
        flags: DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE,
        values: vec![0, 1, 2, 3],
        enums: vec![
            (DRM_MODE_PANEL_ORIENTATION_NORMAL, "Normal"),
            (1, "Upside Down"),
            (2, "Left Side Up"),
            (3, "Right Side Up"),
        ],
    });
    add(PropDef {
        id: PROP_MAX_BPC,
        name: "max bpc",
        flags: DRM_MODE_PROP_RANGE,
        values: vec![MAX_BPC_RANGE_MIN, MAX_BPC_RANGE_MAX],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_ACTIVE,
        name: "ACTIVE",
        flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
        values: vec![0, 1],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_MODE_ID,
        name: "MODE_ID",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_ATOMIC,
        values: vec![],
        enums: vec![],
    });
    add(PropDef {
        id: PROP_TYPE,
        name: "type",
        flags: DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE,
        values: vec![DRM_PLANE_TYPE_OVERLAY, DRM_PLANE_TYPE_PRIMARY, DRM_PLANE_TYPE_CURSOR],
        enums: vec![
            (DRM_PLANE_TYPE_OVERLAY, "Overlay"),
            (DRM_PLANE_TYPE_PRIMARY, "Primary"),
            (DRM_PLANE_TYPE_CURSOR, "Cursor"),
        ],
    });
    add(PropDef {
        id: PROP_FB_ID,
        name: "FB_ID",
        flags: DRM_MODE_PROP_OBJECT | DRM_MODE_PROP_ATOMIC,
        values: vec![DRM_MODE_OBJECT_FB as u64],
        enums: vec![],
    });
    for (id, name) in [
        (PROP_SRC_X, "SRC_X"),
        (PROP_SRC_Y, "SRC_Y"),
        (PROP_SRC_W, "SRC_W"),
        (PROP_SRC_H, "SRC_H"),
    ] {
        add(PropDef {
            id,
            name,
            flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
            values: vec![0, u32::MAX as u64],
            enums: vec![],
        });
    }
    for (id, name) in [(PROP_CRTC_X, "CRTC_X"), (PROP_CRTC_Y, "CRTC_Y")] {
        add(PropDef {
            id,
            name,
            flags: DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC,
            values: vec![i32::MIN as i64 as u64, i32::MAX as i64 as u64],
            enums: vec![],
        });
    }
    for (id, name) in [(PROP_CRTC_W, "CRTC_W"), (PROP_CRTC_H, "CRTC_H")] {
        add(PropDef {
            id,
            name,
            flags: DRM_MODE_PROP_RANGE | DRM_MODE_PROP_ATOMIC,
            values: vec![0, i32::MAX as u64],
            enums: vec![],
        });
    }
    add(PropDef {
        id: PROP_IN_FORMATS,
        name: "IN_FORMATS",
        flags: DRM_MODE_PROP_BLOB | DRM_MODE_PROP_IMMUTABLE,
        values: vec![],
        enums: vec![],
    });
    for (id, name) in [(PROP_HOTSPOT_X, "HOTSPOT_X"), (PROP_HOTSPOT_Y, "HOTSPOT_Y")] {
        add(PropDef {
            id,
            name,
            flags: DRM_MODE_PROP_SIGNED_RANGE | DRM_MODE_PROP_ATOMIC,
            values: vec![i32::MIN as i64 as u64, i32::MAX as i64 as u64],
            enums: vec![],
        });
    }
    m
}

/// Build a valid `struct drm_format_modifier_blob` for `formats` with
/// `DRM_FORMAT_MOD_LINEAR`.
pub fn build_in_formats_blob(formats: &[u32]) -> Vec<u8> {
    let count_formats = formats.len() as u32;
    let formats_offset: u32 = 24;
    let raw_mod_off = formats_offset + count_formats * 4;
    let modifiers_offset = (raw_mod_off + 7) & !7;
    let count_modifiers: u32 = 1;
    let total = modifiers_offset as usize + 24;
    let mut b = vec![0u8; total];
    // Header (`drm_format_modifier_blob`, 24 bytes)
    b[0..4].copy_from_slice(&1u32.to_ne_bytes()); // FORMAT_BLOB_CURRENT
    b[4..8].copy_from_slice(&0u32.to_ne_bytes()); // flags
    b[8..12].copy_from_slice(&count_formats.to_ne_bytes());
    b[12..16].copy_from_slice(&formats_offset.to_ne_bytes());
    b[16..20].copy_from_slice(&count_modifiers.to_ne_bytes());
    b[20..24].copy_from_slice(&modifiers_offset.to_ne_bytes());
    // Formats array
    for (i, &fmt) in formats.iter().enumerate() {
        let o = formats_offset as usize + i * 4;
        b[o..o + 4].copy_from_slice(&fmt.to_ne_bytes());
    }
    // Single modifier entry (`drm_format_modifier`, 24 bytes): linear for all formats
    let mask = if formats.len() >= 64 { u64::MAX } else { (1u64 << formats.len()) - 1 };
    let mo = modifiers_offset as usize;
    b[mo..mo + 8].copy_from_slice(&mask.to_ne_bytes());
    b[mo + 8..mo + 12].copy_from_slice(&0u32.to_ne_bytes()); // offset
    b[mo + 12..mo + 16].copy_from_slice(&0u32.to_ne_bytes()); // pad
    b[mo + 16..mo + 24].copy_from_slice(&DRM_FORMAT_MOD_LINEAR.to_ne_bytes());
    b
}

/// Per-file and global virtual dumb-buffer allocation caps.
pub const MAX_DUMB_PER_FILE: usize = 64;
pub const MAX_TOTAL_DUMB: usize = 256;
pub const MAX_DUMB_BYTES_PER_FILE: u64 = 512 * 1024 * 1024;
pub const MAX_TOTAL_DUMB_BYTES: u64 = 1024 * 1024 * 1024;

// ---- Shared GEM store ----

struct GemEntry {
    obj: GemObject,
    refcount: usize,
}

pub(crate) struct GemStore {
    next_gem_id: u64,
    next_mmap_offset: u64,
    gems: HashMap<u64, GemEntry>,
    prime_by_nonce: HashMap<[u8; 16], u64>,
    dumb_by_offset: HashMap<u64, u64>,
    dumb_count: usize,
    dumb_bytes: u64,
}

impl Default for GemStore {
    fn default() -> Self {
        Self {
            next_gem_id: 1,
            // Start fake dumb mmap offsets at 256 MiB, aligned to 64 KiB (safe for 4 KiB & 16 KiB pages).
            next_mmap_offset: 0x1000_0000,
            gems: HashMap::new(),
            prime_by_nonce: HashMap::new(),
            dumb_by_offset: HashMap::new(),
            dumb_count: 0,
            dumb_bytes: 0,
        }
    }
}

impl GemStore {
    /// Register or reuse the shared GEM object for a PRIME token (keyed by nonce),
    /// incrementing its refcount by 1.
    pub fn acquire_prime(&mut self, token: Token) -> u64 {
        if let Some(&gem_id) = self.prime_by_nonce.get(&token.nonce)
            && let Some(e) = self.gems.get_mut(&gem_id)
        {
            e.refcount += 1;
            return gem_id;
        }
        let gem_id = self.alloc_gem_id();
        self.prime_by_nonce.insert(token.nonce, gem_id);
        self.gems.insert(
            gem_id,
            GemEntry { obj: GemObject { gem_id, backing: GemBacking::Prime(token) }, refcount: 1 },
        );
        gem_id
    }

    /// Create a new dumb buffer GEM object with refcount = 1, enforcing
    /// per-file and global count/byte caps.
    pub fn create_dumb_checked(
        &mut self,
        width: u32,
        height: u32,
        bpp: u32,
        file_dumb_count: usize,
        file_dumb_bytes: u64,
    ) -> Result<DumbBufferInfo, i32> {
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
            return Err(libc::EINVAL);
        }
        if bpp == 0 || bpp > 64 {
            return Err(libc::EINVAL);
        }
        let bytes_per_pixel = bpp.div_ceil(8);
        let raw_pitch = width.checked_mul(bytes_per_pixel).ok_or(libc::EINVAL)?;
        let pitch = (raw_pitch.checked_add(63).ok_or(libc::EINVAL)?) & !63;
        let raw_size = (pitch as u64).checked_mul(height as u64).ok_or(libc::EINVAL)?;
        let size = (raw_size.checked_add(4095).ok_or(libc::EINVAL)?) & !4095;
        if file_dumb_count >= MAX_DUMB_PER_FILE
            || file_dumb_bytes
                .checked_add(size)
                .is_none_or(|b| b > MAX_DUMB_BYTES_PER_FILE)
            || self.dumb_count >= MAX_TOTAL_DUMB
            || self
                .dumb_bytes
                .checked_add(size)
                .is_none_or(|b| b > MAX_TOTAL_DUMB_BYTES)
        {
            return Err(libc::ENOMEM);
        }
        let step = (size.checked_add(65535).ok_or(libc::EINVAL)?) & !65535;
        let mmap_offset = self.next_mmap_offset;
        self.next_mmap_offset = self.next_mmap_offset.checked_add(step).ok_or(libc::ENOMEM)?;
        let gem_id = self.alloc_gem_id();
        let info = DumbBufferInfo { gem_id, width, height, bpp, pitch, size, mmap_offset };
        self.dumb_by_offset.insert(mmap_offset, gem_id);
        self.gems.insert(
            gem_id,
            GemEntry { obj: GemObject { gem_id, backing: GemBacking::Dumb(info.clone()) }, refcount: 1 },
        );
        self.dumb_count += 1;
        self.dumb_bytes += size;
        Ok(info)
    }

    /// Create a new dumb buffer GEM object with refcount = 1.
    pub fn create_dumb(&mut self, width: u32, height: u32, bpp: u32) -> Result<DumbBufferInfo, i32> {
        self.create_dumb_checked(width, height, bpp, 0, 0)
    }

    pub fn add_ref(&mut self, gem_id: u64) -> bool {
        if let Some(e) = self.gems.get_mut(&gem_id) {
            e.refcount += 1;
            true
        } else {
            false
        }
    }

    pub fn release(&mut self, gem_id: u64) {
        let drop_entry = if let Some(e) = self.gems.get_mut(&gem_id) {
            e.refcount = e.refcount.saturating_sub(1);
            e.refcount == 0
        } else {
            false
        };
        if drop_entry
            && let Some(e) = self.gems.remove(&gem_id)
        {
            match &e.obj.backing {
                GemBacking::Prime(t) => {
                    self.prime_by_nonce.remove(&t.nonce);
                }
                GemBacking::Dumb(d) => {
                    self.dumb_by_offset.remove(&d.mmap_offset);
                    self.dumb_count = self.dumb_count.saturating_sub(1);
                    self.dumb_bytes = self.dumb_bytes.saturating_sub(d.size);
                }
            }
        }
    }

    pub fn get(&self, gem_id: u64) -> Option<&GemObject> {
        self.gems.get(&gem_id).map(|e| &e.obj)
    }

    pub fn dumb_by_offset(&self, offset: u64) -> Option<DumbBufferInfo> {
        let &gem_id = self.dumb_by_offset.get(&offset)?;
        match &self.gems.get(&gem_id)?.obj.backing {
            GemBacking::Dumb(d) => Some(d.clone()),
            GemBacking::Prime(_) => None,
        }
    }

    pub fn dumb_by_gem_id(&self, gem_id: u64) -> Option<DumbBufferInfo> {
        match &self.gems.get(&gem_id)?.obj.backing {
            GemBacking::Dumb(d) => Some(d.clone()),
            GemBacking::Prime(_) => None,
        }
    }

    fn alloc_gem_id(&mut self) -> u64 {
        let id = self.next_gem_id;
        self.next_gem_id += 1;
        id
    }
}

// ---- KMS internal state ----

#[derive(Clone, Debug)]
pub(crate) struct PlaneState {
    pub id: u32,
    pub plane_type: u64,
    pub crtc_id: u32,
    pub fb_id: u32,
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    pub crtc_x: i32,
    pub crtc_y: i32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    pub in_formats_blob_id: u32,
}

#[derive(Clone, Debug)]
pub(crate) struct CrtcState {
    pub active: bool,
    pub mode_id: u32,
    pub mode: Option<DrmModeInfo>,
}

#[derive(Clone, Debug)]
pub(crate) struct ConnectorState {
    pub crtc_id: u32,
    pub dpms: u64,
    pub link_status: u64,
    pub edid_blob_id: u32,
    pub panel_orientation: u64,
    pub max_bpc: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct BlobEntry {
    pub data: Vec<u8>,
    pub immutable: bool,
    pub owner_fh: Option<u64>,
}

#[derive(Clone, Debug)]
pub(crate) struct FbEntry {
    pub info: KmsFramebufferInfo,
    pub owner_fh: u64,
    pub closed: bool,
}

/// Per-output display state (one connector + encoder + CRTC + primary plane + cursor plane).
#[derive(Clone, Debug)]
pub(crate) struct KmsOutputState {
    pub index: usize,
    pub connector_id: u32,
    pub encoder_id: u32,
    pub crtc_id: u32,
    pub display_id: u32,
    pub connected: bool,
    pub connector_type: u32,
    pub connector_type_id: u32,
    pub phys_width_mm: u32,
    pub phys_height_mm: u32,
    pub origin: (i32, i32),
    pub modes: Vec<DrmModeInfo>,
    pub current_mode: Option<DrmModeInfo>,
    pub scale: u32,
    pub name: String,
    pub connector: ConnectorState,
    pub crtc: CrtcState,
    pub primary: PlaneState,
    pub cursor: PlaneState,
    /// Legacy cursor fields (used when `DRM_IOCTL_MODE_CURSOR`/`CURSOR2` sets a raw GEM handle).
    pub legacy_cursor_gem_id: u64,
    pub legacy_cursor_w: u32,
    pub legacy_cursor_h: u32,
    pub cursor_hot_x: i32,
    pub cursor_hot_y: i32,
}

impl KmsOutputState {
    fn new(
        index: usize,
        desc: &KmsOutputDesc,
        connector_type_id: u32,
        primary_in_formats_id: u32,
        cursor_in_formats_id: u32,
        edid_blob_id: u32,
    ) -> Self {
        Self {
            index,
            connector_id: connector_id_for(index),
            encoder_id: encoder_id_for(index),
            crtc_id: crtc_id_for(index),
            display_id: desc.display_id,
            connected: desc.connected,
            connector_type: desc.connector_type,
            connector_type_id,
            phys_width_mm: desc.phys_width_mm,
            phys_height_mm: desc.phys_height_mm,
            origin: desc.origin,
            modes: desc.modes.clone(),
            current_mode: desc.current_mode.clone(),
            scale: desc.scale.max(1),
            name: desc.name.clone(),
            connector: ConnectorState {
                crtc_id: 0,
                dpms: DRM_MODE_DPMS_ON,
                link_status: 0,
                edid_blob_id,
                panel_orientation: DRM_MODE_PANEL_ORIENTATION_NORMAL,
                max_bpc: DEFAULT_MAX_BPC,
            },
            crtc: CrtcState {
                active: false,
                mode_id: 0,
                mode: None,
            },
            primary: PlaneState {
                id: primary_plane_id_for(index),
                plane_type: DRM_PLANE_TYPE_PRIMARY,
                crtc_id: 0,
                fb_id: 0,
                src_x: 0,
                src_y: 0,
                src_w: 0,
                src_h: 0,
                crtc_x: 0,
                crtc_y: 0,
                crtc_w: 0,
                crtc_h: 0,
                in_formats_blob_id: primary_in_formats_id,
            },
            cursor: PlaneState {
                id: cursor_plane_id_for(index),
                plane_type: DRM_PLANE_TYPE_CURSOR,
                crtc_id: 0,
                fb_id: 0,
                src_x: 0,
                src_y: 0,
                src_w: 0,
                src_h: 0,
                crtc_x: 0,
                crtc_y: 0,
                crtc_w: 0,
                crtc_h: 0,
                in_formats_blob_id: cursor_in_formats_id,
            },
            legacy_cursor_gem_id: 0,
            legacy_cursor_w: 0,
            legacy_cursor_h: 0,
            cursor_hot_x: 0,
            cursor_hot_y: 0,
        }
    }

    pub fn snapshot(&self) -> KmsOutputSnapshot {
        KmsOutputSnapshot {
            output_index: self.index,
            connector_id: self.connector_id,
            encoder_id: self.encoder_id,
            crtc_id: self.crtc_id,
            primary_plane_id: self.primary.id,
            cursor_plane_id: self.cursor.id,
            display_id: self.display_id,
            connected: self.connected,
            connector_type: self.connector_type,
            connector_type_id: self.connector_type_id,
            phys_width_mm: self.phys_width_mm,
            phys_height_mm: self.phys_height_mm,
            origin: self.origin,
            modes: self.modes.clone(),
            current_mode: self.current_mode.clone(),
            scale: self.scale,
            active: self.crtc.active,
            active_mode: self.crtc.mode.clone(),
            edid_blob_id: self.connector.edid_blob_id,
            name: self.name.clone(),
        }
    }

    fn preferred_mode(&self) -> DrmModeInfo {
        self.modes
            .iter()
            .find(|m| m.type_flags & DRM_MODE_TYPE_PREFERRED != 0)
            .or(self.current_mode.as_ref())
            .or_else(|| self.modes.first())
            .cloned()
            .unwrap_or_else(|| DrmModeInfo::new(1280, 800, 60, true))
    }
}

/// A `DRM_EVENT_FLIP_COMPLETE` event held until the active display presenter
/// finishes presenting its scanout commit (aligned with the host frame clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PendingFlipEvent {
    pub fh: u64,
    pub crtc_id: u32,
    pub commit_seq: u64,
    pub user_data: u64,
}

/// Complete shared device state for a virtual DRM device (shared across
/// `/dev/dri/card0` primary opens and `/dev/dri/renderD128` render opens).
pub(crate) struct DrmCore {
    pub next_fh: u64,
    pub next_obj_id: u32,
    pub next_magic: u32,
    /// Currently active DRM master file handle (only one at a time on `card0`).
    pub active_master: Option<u64>,
    /// Pending `GET_MAGIC` tokens: magic -> fh.
    pub magic_to_fh: HashMap<u32, u64>,
    /// Authenticated open file handles.
    pub authenticated_fhs: HashMap<u64, bool>,
    /// Shared GEM/PRIME/Dumb object store.
    pub gems: GemStore,
    /// Virtual KMS config (modes, physical dimensions, initial outputs).
    pub config: KmsConfig,
    /// Static property table.
    pub props: BTreeMap<u32, PropDef>,
    /// Property blobs (kernel immutable + user blobs).
    pub blobs: HashMap<u32, BlobEntry>,
    pub primary_in_formats_id: u32,
    pub cursor_in_formats_id: u32,
    /// Active framebuffers.
    pub fbs: BTreeMap<u32, FbEntry>,
    /// Multi-output display state (`1..=MAX_KMS_OUTPUTS`).
    pub outputs: Vec<KmsOutputState>,
    /// Monotonic counter incremented on every topology/mode hotplug change.
    pub hotplug_seq: u64,
    /// Monotonic clock epoch (nanoseconds) for vblank sequence calculation.
    pub epoch_mono_ns: u64,
    pub last_vblank_seq: u32,
    pub commit_seq: u64,
    /// When `true` and a `commit_sink` is attached, active primary commits with
    /// backing hold `DRM_EVENT_FLIP_COMPLETE` until the presenter finishes the
    /// frame (preventing compositors from overwriting frontbuffers mid-scanout).
    pub presenter_paced_flips: bool,
    /// Deferred page-flip completion events awaiting presenter completion.
    pub pending_flips: VecDeque<PendingFlipEvent>,
    /// Per-open DRM event queues (each item is a serialized 32-byte `drm_event_*`).
    pub event_queues: HashMap<u64, VecDeque<Vec<u8>>>,
    /// Optional scanout commit callback for Waycompose.
    pub commit_sink: Option<Arc<dyn KmsCommitSink>>,
    /// Optional event readiness notifier (e.g. pipe wakeup in `hl_drm.c`).
    pub event_notifier: Option<Arc<dyn EventNotifier>>,
    /// Optional hotplug notifier fired when `update_outputs` changes topology/modes.
    pub hotplug_notifier: Option<Arc<dyn KmsHotplugNotifier>>,
    /// Optional modeset sink fired when a Linux compositor changes CRTC mode/active state.
    pub modeset_sink: Option<Arc<dyn KmsModesetSink>>,
    /// Queue of modeset requests committed by the Linux compositor.
    pub modeset_requests: VecDeque<KmsModesetRequest>,
    /// Ring buffer of recent commits for polling consumers / tests.
    pub commits: VecDeque<KmsScanoutCommit>,
    pub latest_commit: Option<KmsScanoutCommit>,
}

/// Public standalone handle to the virtual KMS state machine (primarily for
/// direct unit testing and non-CUSE callers; `SharedDrm` embeds the same core).
pub struct KmsState(pub(crate) DrmCore);

impl KmsState {
    pub fn new(config: KmsConfig) -> Self {
        Self(DrmCore::new(config))
    }

    pub fn update_outputs(&mut self, outputs: &[KmsOutputDesc]) -> bool {
        self.0.update_outputs(outputs)
    }

    pub fn outputs(&self) -> Vec<KmsOutputSnapshot> {
        self.0.outputs_snapshot()
    }

    pub fn hotplug_seq(&self) -> u64 {
        self.0.hotplug_seq
    }

    pub fn drain_modeset_requests(&mut self) -> Vec<KmsModesetRequest> {
        self.0.modeset_requests.drain(..).collect()
    }
}

/// Current monotonic timestamp in nanoseconds.
///
/// On macOS, HyperLinux maps guest `CLOCK_MONOTONIC` (vDSO, `sys_clock_gettime`,
/// `timerfd_settime`, `futex`) to Darwin `CLOCK_MONOTONIC_RAW` (`mach_absolute_time`,
/// excluding system sleep), whereas Darwin `CLOCK_MONOTONIC` includes sleep time and
/// can be hours ahead. Match that epoch so DRM vblank/page-flip timestamps align with
/// guest `g_get_monotonic_time()` and `timerfd_settime(TFD_TIMER_ABSTIME)`.
pub fn monotonic_ns() -> u64 {
    #[cfg(target_os = "macos")]
    let clk = libc::CLOCK_MONOTONIC_RAW;
    #[cfg(not(target_os = "macos"))]
    let clk = libc::CLOCK_MONOTONIC;

    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: valid timespec pointer.
    if unsafe { libc::clock_gettime(clk, &mut ts) } == 0 {
        (ts.tv_sec as u64)
            .saturating_mul(1_000_000_000)
            .saturating_add(ts.tv_nsec as u64)
    } else {
        0
    }
}

/// Map legacy `(bpp, depth)` to a DRM FourCC code.
pub fn legacy_fb_format(bpp: u32, depth: u32) -> Option<u32> {
    match (bpp, depth) {
        (16, 15) => Some(DRM_FORMAT_XRGB1555),
        (16, 16) => Some(DRM_FORMAT_RGB565),
        (24, 24) => Some(DRM_FORMAT_RGB888),
        (32, 24) => Some(DRM_FORMAT_XRGB8888),
        (32, 30) => Some(DRM_FORMAT_XRGB2101010),
        (32, 32) => Some(DRM_FORMAT_ARGB8888),
        _ => None,
    }
}

/// Derive `(bpp, depth)` from a DRM FourCC code for `GETFB`.
pub fn format_bpp_depth(fourcc: u32) -> Option<(u32, u32)> {
    match fourcc {
        DRM_FORMAT_XRGB8888 | DRM_FORMAT_XBGR8888 | DRM_FORMAT_RGBX8888 | DRM_FORMAT_BGRX8888 => {
            Some((32, 24))
        }
        DRM_FORMAT_ARGB8888 | DRM_FORMAT_ABGR8888 | DRM_FORMAT_RGBA8888 | DRM_FORMAT_BGRA8888 => {
            Some((32, 32))
        }
        DRM_FORMAT_XRGB2101010 | DRM_FORMAT_XBGR2101010 => Some((32, 30)),
        DRM_FORMAT_ARGB2101010 | DRM_FORMAT_ABGR2101010 => Some((32, 32)),
        DRM_FORMAT_RGB888 | DRM_FORMAT_BGR888 => Some((24, 24)),
        DRM_FORMAT_RGB565 => Some((16, 16)),
        DRM_FORMAT_XRGB1555 => Some((16, 15)),
        DRM_FORMAT_NV12 => Some((12, 12)),
        _ => None,
    }
}

impl DrmCore {
    pub fn new(config: KmsConfig) -> Self {
        let mut blobs = HashMap::new();
        let primary_in_formats_id = 100u32;
        let cursor_in_formats_id = 101u32;
        blobs.insert(
            primary_in_formats_id,
            BlobEntry {
                data: build_in_formats_blob(PRIMARY_FORMATS),
                immutable: true,
                owner_fh: None,
            },
        );
        blobs.insert(
            cursor_in_formats_id,
            BlobEntry {
                data: build_in_formats_blob(CURSOR_FORMATS),
                immutable: true,
                owner_fh: None,
            },
        );

        let initial_descs = config.resolved_outputs();
        let mut next_obj_id = 102u32;
        let mut type_counts: HashMap<u32, u32> = HashMap::new();
        let mut outputs = Vec::with_capacity(initial_descs.len());
        for (idx, desc) in initial_descs.iter().enumerate().take(MAX_KMS_OUTPUTS) {
            let type_id = {
                let c = type_counts.entry(desc.connector_type).or_insert(0);
                *c += 1;
                *c
            };
            let edid_blob_id = if desc.connected {
                let mode = desc
                    .modes
                    .iter()
                    .find(|m| m.type_flags & DRM_MODE_TYPE_PREFERRED != 0)
                    .or(desc.current_mode.as_ref())
                    .or_else(|| desc.modes.first())
                    .cloned()
                    .unwrap_or_else(|| DrmModeInfo::new(1280, 800, 60, true));
                let serial = if desc.display_id != 0 {
                    desc.display_id
                } else {
                    (idx as u32) + 1
                };
                let product_code = (idx as u16) + 1;
                let edid = build_edid_v1_4_for_output(
                    &mode,
                    desc.phys_width_mm,
                    desc.phys_height_mm,
                    serial,
                    product_code,
                    &desc.name,
                )
                .to_vec();
                let id = next_obj_id;
                next_obj_id += 1;
                blobs.insert(
                    id,
                    BlobEntry { data: edid, immutable: true, owner_fh: None },
                );
                id
            } else {
                0
            };
            outputs.push(KmsOutputState::new(
                idx,
                desc,
                type_id,
                primary_in_formats_id,
                cursor_in_formats_id,
                edid_blob_id,
            ));
        }

        Self {
            next_fh: 0,
            next_obj_id,
            next_magic: 1,
            active_master: None,
            magic_to_fh: HashMap::new(),
            authenticated_fhs: HashMap::new(),
            gems: GemStore::default(),
            config,
            props: build_properties(),
            blobs,
            primary_in_formats_id,
            cursor_in_formats_id,
            fbs: BTreeMap::new(),
            outputs,
            hotplug_seq: 0,
            epoch_mono_ns: monotonic_ns(),
            last_vblank_seq: 0,
            commit_seq: 0,
            presenter_paced_flips: false,
            pending_flips: VecDeque::new(),
            event_queues: HashMap::new(),
            commit_sink: None,
            event_notifier: None,
            hotplug_notifier: None,
            modeset_sink: None,
            modeset_requests: VecDeque::new(),
            commits: VecDeque::new(),
            latest_commit: None,
        }
    }

    pub fn alloc_fh(&mut self) -> u64 {
        self.next_fh += 1;
        self.next_fh
    }

    pub fn alloc_obj_id(&mut self) -> u32 {
        loop {
            let id = self.next_obj_id;
            self.next_obj_id = self.next_obj_id.wrapping_add(1).max(100);
            if !self.blobs.contains_key(&id) && !self.fbs.contains_key(&id) {
                return id;
            }
        }
    }

    pub fn output_index_by_connector(&self, conn_id: u32) -> Option<usize> {
        self.outputs.iter().position(|o| o.connector_id == conn_id)
    }

    pub fn output_index_by_encoder(&self, enc_id: u32) -> Option<usize> {
        self.outputs.iter().position(|o| o.encoder_id == enc_id)
    }

    pub fn output_index_by_crtc(&self, crtc_id: u32) -> Option<usize> {
        self.outputs.iter().position(|o| o.crtc_id == crtc_id)
    }

    /// Resolve a plane ID to `(output_index, is_primary)`.
    pub fn output_index_by_plane(&self, plane_id: u32) -> Option<(usize, bool)> {
        for (i, o) in self.outputs.iter().enumerate() {
            if o.primary.id == plane_id {
                return Some((i, true));
            }
            if o.cursor.id == plane_id {
                return Some((i, false));
            }
        }
        None
    }

    pub fn outputs_snapshot(&self) -> Vec<KmsOutputSnapshot> {
        self.outputs.iter().map(KmsOutputState::snapshot).collect()
    }

    fn recompute_connector_type_ids(&mut self) {
        let mut counts: HashMap<u32, u32> = HashMap::new();
        for out in &mut self.outputs {
            let c = counts.entry(out.connector_type).or_insert(0);
            *c += 1;
            out.connector_type_id = *c;
        }
    }

    /// Apply a live hotplug update from host display enumeration.
    ///
    /// Matches incoming displays to stable connector slots (by `display_id`
    /// first, then built-in `eDP-1` -> slot 0, then lowest available external
    /// `DP-1..DP-7` slot up to `MAX_KMS_OUTPUTS`), marks unplugged connectors
    /// `DRM_MODE_DISCONNECTED`, refreshes EDID blobs on changes, and returns
    /// `true` if any connector's connectivity, type, physical size, modes,
    /// current mode, scale, or origin changed.
    pub fn update_outputs(&mut self, incoming: &[KmsOutputDesc]) -> bool {
        let incoming = &incoming[..incoming.len().min(MAX_KMS_OUTPUTS)];
        let mut claimed: Vec<Option<&KmsOutputDesc>> = vec![None; self.outputs.len()];
        let mut unassigned: Vec<&KmsOutputDesc> = Vec::new();

        // Pass 1: match by stable non-zero display_id.
        for desc in incoming {
            if desc.display_id != 0
                && let Some(idx) = self
                    .outputs
                    .iter()
                    .position(|o| o.display_id == desc.display_id)
                && claimed[idx].is_none()
            {
                claimed[idx] = Some(desc);
                continue;
            }
            unassigned.push(desc);
        }

        // Pass 2: place built-in eDP (or first display if slot 0 is synthetic/unassigned)
        // into slot 0, and remaining displays into lowest free slot or newly grown slot.
        let mut pending_new: Vec<&KmsOutputDesc> = Vec::new();
        for desc in unassigned {
            let want_slot0 = claimed.first().is_some_and(|c| c.is_none())
                && (desc.connector_type == DRM_MODE_CONNECTOR_eDP
                    || self.outputs[0].display_id == 0
                    || !self.outputs[0].connected);
            if want_slot0 {
                claimed[0] = Some(desc);
                continue;
            }
            // Prefer an existing unclaimed disconnected external slot (>= 1).
            if let Some(slot_idx) = (1..self.outputs.len())
                .find(|&i| claimed[i].is_none() && !self.outputs[i].connected)
            {
                claimed[slot_idx] = Some(desc);
                continue;
            }
            // Otherwise any unclaimed slot (e.g. replacement monitor on same slot).
            if let Some(slot_idx) = (0..self.outputs.len()).find(|&i| claimed[i].is_none()) {
                claimed[slot_idx] = Some(desc);
                continue;
            }
            pending_new.push(desc);
        }

        let mut changed = false;

        // Update existing slots.
        for (idx, assigned) in claimed.into_iter().enumerate() {
            match assigned {
                Some(desc) => {
                    let scale = desc.scale.max(1);
                    let out = &mut self.outputs[idx];
                    let slot_changed = out.display_id != desc.display_id
                        || out.connected != desc.connected
                        || out.connector_type != desc.connector_type
                        || out.phys_width_mm != desc.phys_width_mm
                        || out.phys_height_mm != desc.phys_height_mm
                        || out.origin != desc.origin
                        || out.modes != desc.modes
                        || out.current_mode != desc.current_mode
                        || out.scale != scale
                        || out.name != desc.name;
                    if slot_changed {
                        out.display_id = desc.display_id;
                        out.connected = desc.connected;
                        out.connector_type = desc.connector_type;
                        out.phys_width_mm = desc.phys_width_mm;
                        out.phys_height_mm = desc.phys_height_mm;
                        out.origin = desc.origin;
                        out.modes = desc.modes.clone();
                        out.current_mode = desc.current_mode.clone();
                        out.scale = scale;
                        out.name = desc.name.clone();
                        changed = true;
                        self.refresh_edid_blob_for(idx);
                    }
                }
                None => {
                    let out = &mut self.outputs[idx];
                    if out.connected || !out.modes.is_empty() {
                        out.connected = false;
                        out.modes.clear();
                        out.current_mode = None;
                        out.display_id = 0;
                        let old_edid = out.connector.edid_blob_id;
                        out.connector.edid_blob_id = 0;
                        if old_edid != 0 {
                            self.blobs.remove(&old_edid);
                        }
                        changed = true;
                    }
                }
            }
        }

        // Grow new output slots up to MAX_KMS_OUTPUTS.
        for desc in pending_new {
            if self.outputs.len() >= MAX_KMS_OUTPUTS {
                break;
            }
            let idx = self.outputs.len();
            let mut state = KmsOutputState::new(
                idx,
                desc,
                1,
                self.primary_in_formats_id,
                self.cursor_in_formats_id,
                0,
            );
            // Secondary outputs default to DisplayPort if caller left connector_type 0.
            if state.connector_type == 0 {
                state.connector_type = DRM_MODE_CONNECTOR_DisplayPort;
            }
            self.outputs.push(state);
            self.refresh_edid_blob_for(idx);
            changed = true;
        }

        self.recompute_connector_type_ids();

        // Keep legacy `config` mirror synchronized with slot 0.
        if let Some(slot0) = self.outputs.first() {
            if !slot0.modes.is_empty() {
                self.config.modes = slot0.modes.clone();
            }
            self.config.mm_width = slot0.phys_width_mm;
            self.config.mm_height = slot0.phys_height_mm;
            self.config.connector_type = slot0.connector_type;
        }

        if changed {
            self.hotplug_seq = self.hotplug_seq.wrapping_add(1);
        }
        changed
    }

    pub fn is_master(&self, fh: u64) -> bool {
        self.active_master == Some(fh)
    }

    pub fn open_primary(&mut self, fh: u64) {
        self.event_queues.insert(fh, VecDeque::new());
        if self.active_master.is_none() {
            self.active_master = Some(fh);
            self.authenticated_fhs.insert(fh, true);
        } else {
            self.authenticated_fhs.insert(fh, false);
        }
    }

    pub fn open_render(&mut self, fh: u64) {
        self.event_queues.insert(fh, VecDeque::new());
    }

    /// Cleanly release an open file, releasing master if held and preserving any
    /// active CRTC mode blobs until their CRTC changes mode.
    pub fn release_file(&mut self, fh: u64) {
        if self.active_master == Some(fh) {
            self.active_master = None;
        }
        self.authenticated_fhs.remove(&fh);
        self.magic_to_fh.retain(|_, v| *v != fh);
        self.pending_flips.retain(|p| p.fh != fh);
        self.event_queues.remove(&fh);

        let active_mode_ids: Vec<u32> = self
            .outputs
            .iter()
            .filter_map(|o| (o.crtc.mode_id != 0).then_some(o.crtc.mode_id))
            .collect();
        for (&id, b) in self.blobs.iter_mut() {
            if b.owner_fh == Some(fh) && active_mode_ids.contains(&id) {
                b.owner_fh = None;
            }
        }
        self.blobs.retain(|_, b| b.owner_fh != Some(fh));

        let owned_fbs: Vec<u32> = self
            .fbs
            .iter()
            .filter_map(|(&id, fb)| (fb.owner_fh == fh).then_some(id))
            .collect();
        for fb_id in owned_fbs {
            let _ = self.remove_fb(fb_id);
        }
    }

    pub fn set_master(&mut self, fh: u64) -> Result<(), i32> {
        match self.active_master {
            Some(cur) if cur == fh => Ok(()),
            Some(_) => Err(libc::EBUSY),
            None => {
                self.active_master = Some(fh);
                self.authenticated_fhs.insert(fh, true);
                Ok(())
            }
        }
    }

    pub fn drop_master(&mut self, fh: u64) -> Result<(), i32> {
        if self.active_master == Some(fh) {
            self.active_master = None;
            Ok(())
        } else {
            Err(libc::EINVAL)
        }
    }

    pub fn get_magic(&mut self, fh: u64, existing: &mut u32) -> u32 {
        if *existing != 0 {
            return *existing;
        }
        loop {
            let m = self.next_magic;
            self.next_magic = self.next_magic.wrapping_add(1).max(1);
            if let std::collections::hash_map::Entry::Vacant(e) = self.magic_to_fh.entry(m) {
                e.insert(fh);
                *existing = m;
                return m;
            }
        }
    }

    pub fn auth_magic(&mut self, caller_fh: u64, magic: u32) -> Result<(), i32> {
        if !self.is_master(caller_fh) {
            return Err(libc::EACCES);
        }
        if magic == 0 {
            return Err(libc::EINVAL);
        }
        let target_fh = self.magic_to_fh.remove(&magic).ok_or(libc::EINVAL)?;
        if let Some(auth) = self.authenticated_fhs.get_mut(&target_fh) {
            *auth = true;
            Ok(())
        } else {
            Err(libc::EINVAL)
        }
    }

    /// Return `(vblank_sequence, mono_sec, mono_usec, mono_ns)` for output slot
    /// `output_idx` at its active mode's refresh rate (default 60 Hz).
    pub fn vblank_now_for(&mut self, output_idx: usize, advance: bool) -> (u32, u32, u32, u64) {
        let now = monotonic_ns();
        let refresh = self
            .outputs
            .get(output_idx)
            .and_then(|o| o.crtc.mode.as_ref())
            .map(|m| m.vrefresh as u64)
            .filter(|&r| r > 0)
            .unwrap_or(DEFAULT_REFRESH_HZ);
        let period_ns = (1_000_000_000u64 / refresh).max(1);
        let elapsed = now.saturating_sub(self.epoch_mono_ns);
        let time_seq = (elapsed / period_ns) as u32;
        let seq = if advance {
            time_seq.max(self.last_vblank_seq.wrapping_add(1))
        } else {
            time_seq.max(self.last_vblank_seq)
        };
        self.last_vblank_seq = seq;
        let sec = (now / 1_000_000_000) as u32;
        let usec = ((now % 1_000_000_000) / 1000) as u32;
        (seq, sec, usec, now)
    }

    /// Convenience wrapper for slot 0 vblank timing.
    #[allow(dead_code)]
    pub fn vblank_now(&mut self, advance: bool) -> (u32, u32, u32, u64) {
        self.vblank_now_for(0, advance)
    }

    pub fn enqueue_event(&mut self, fh: u64, bytes: Vec<u8>) -> bool {
        if let Some(q) = self.event_queues.get_mut(&fh) {
            if q.len() >= MAX_QUEUED_EVENTS_PER_FILE {
                q.pop_front();
            }
            q.push_back(bytes);
            true
        } else {
            false
        }
    }

    /// Enqueue `DRM_EVENT_FLIP_COMPLETE` for all pending flips matching the
    /// optional `crtc_id` and `up_to_commit_seq` filter, stamped with the
    /// current monotonic vblank time. Returns `(completed_count, notify_fhs)`.
    pub fn complete_pending_flips(
        &mut self,
        crtc_id: Option<u32>,
        up_to_commit_seq: Option<u64>,
    ) -> (usize, Vec<u64>) {
        if self.pending_flips.is_empty() {
            return (0, Vec::new());
        }
        let mut ready = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_flips.len());
        while let Some(flip) = self.pending_flips.pop_front() {
            let crtc_match = crtc_id.is_none_or(|id| flip.crtc_id == id);
            let seq_match = up_to_commit_seq.is_none_or(|seq| flip.commit_seq <= seq);
            if crtc_match && seq_match {
                ready.push(flip);
            } else {
                remaining.push_back(flip);
            }
        }
        self.pending_flips = remaining;
        if ready.is_empty() {
            return (0, Vec::new());
        }
        let mut completed = 0usize;
        let mut notify_fhs = Vec::new();
        for flip in ready {
            let idx = self.output_index_by_crtc(flip.crtc_id).unwrap_or(0);
            let (vseq, sec, usec, _) = self.vblank_now_for(idx, true);
            let ev = DrmEventVblank {
                event_type: DRM_EVENT_FLIP_COMPLETE,
                user_data: flip.user_data,
                tv_sec: sec,
                tv_usec: usec,
                sequence: vseq,
                crtc_id: flip.crtc_id,
            };
            if self.enqueue_event(flip.fh, ev.to_bytes().to_vec()) {
                completed += 1;
                if !notify_fhs.contains(&flip.fh) {
                    notify_fhs.push(flip.fh);
                }
            }
        }
        (completed, notify_fhs)
    }

    /// Toggle connection state on one virtual output slot and update its EDID
    /// blob + hotplug sequence. Returns `true` if connectivity changed.
    pub fn set_connector_connected(&mut self, output_idx: usize, connected: bool) -> bool {
        let Some(out) = self.outputs.get_mut(output_idx) else {
            return false;
        };
        if out.connected == connected {
            return false;
        }
        out.connected = connected;
        if connected {
            self.refresh_edid_blob_for(output_idx);
        } else {
            let old_edid = out.connector.edid_blob_id;
            out.connector.edid_blob_id = 0;
            if old_edid != 0 {
                self.blobs.remove(&old_edid);
            }
        }
        self.hotplug_seq = self.hotplug_seq.wrapping_add(1);
        true
    }

    pub fn read_events(&mut self, fh: u64, max_bytes: usize) -> Result<Vec<u8>, i32> {
        let q = self.event_queues.get_mut(&fh).ok_or(libc::EBADF)?;
        let Some(front) = q.front() else {
            return Err(libc::EAGAIN);
        };
        if max_bytes < front.len() {
            return Err(libc::EINVAL);
        }
        let mut out = Vec::new();
        while let Some(ev) = q.front() {
            if out.len() + ev.len() > max_bytes {
                break;
            }
            out.extend_from_slice(ev);
            q.pop_front();
        }
        Ok(out)
    }

    pub fn has_pending_events(&self, fh: u64) -> bool {
        self.event_queues.get(&fh).is_some_and(|q| !q.is_empty())
    }

    pub fn create_blob(&mut self, fh: u64, data: Vec<u8>) -> Result<u32, i32> {
        if data.is_empty() || data.len() > MAX_BLOB_SIZE {
            return Err(libc::EINVAL);
        }
        let mut fh_count = 0usize;
        let mut fh_bytes = 0usize;
        let mut total_count = 0usize;
        let mut total_bytes = 0usize;
        for b in self.blobs.values() {
            if !b.immutable {
                total_count += 1;
                total_bytes = total_bytes.saturating_add(b.data.len());
                if b.owner_fh == Some(fh) {
                    fh_count += 1;
                    fh_bytes = fh_bytes.saturating_add(b.data.len());
                }
            }
        }
        if fh_count >= MAX_USER_BLOBS_PER_FILE
            || total_count >= MAX_TOTAL_USER_BLOBS
            || fh_bytes.saturating_add(data.len()) > MAX_USER_BLOB_BYTES_PER_FILE
            || total_bytes.saturating_add(data.len()) > MAX_TOTAL_USER_BLOB_BYTES
        {
            return Err(libc::ENOMEM);
        }
        let id = self.alloc_obj_id();
        self.blobs.insert(id, BlobEntry { data, immutable: false, owner_fh: Some(fh) });
        Ok(id)
    }

    pub fn destroy_blob(&mut self, fh: u64, blob_id: u32) -> Result<(), i32> {
        let in_use = self.outputs.iter().any(|o| o.crtc.mode_id == blob_id);
        let entry = self.blobs.get_mut(&blob_id).ok_or(libc::ENOENT)?;
        if entry.immutable || entry.owner_fh != Some(fh) {
            return Err(libc::EPERM);
        }
        if in_use {
            // Keep pinned for active CRTC until mode changes; user no longer owns it.
            entry.owner_fh = None;
        } else {
            self.blobs.remove(&blob_id);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_fb(
        &mut self,
        fh: u64,
        width: u32,
        height: u32,
        fourcc: u32,
        flags: u32,
        plane_gem_ids: [u64; 4],
        gem_handle: u32,
        pitches: [u32; 4],
        offsets: [u32; 4],
        modifiers: [u64; 4],
    ) -> Result<u32, i32> {
        if width == 0 || height == 0 || width > MAX_WIDTH || height > MAX_HEIGHT {
            return Err(libc::EINVAL);
        }
        if flags & !(DRM_MODE_FB_INTERLACED | DRM_MODE_FB_MODIFIERS) != 0 {
            return Err(libc::EINVAL);
        }
        let (bpp, depth) = format_bpp_depth(fourcc).ok_or(libc::EINVAL)?;
        if plane_gem_ids[0] == 0 || pitches[0] == 0 {
            return Err(libc::EINVAL);
        }
        let min_row_bytes = u64::from(width)
            .checked_mul(u64::from(bpp.div_ceil(8)))
            .ok_or(libc::EINVAL)?;
        if u64::from(pitches[0]) < min_row_bytes {
            return Err(libc::EINVAL);
        }
        let plane0_end = u64::from(pitches[0])
            .checked_mul(u64::from(height))
            .and_then(|sz| u64::from(offsets[0]).checked_add(sz))
            .ok_or(libc::EINVAL)?;
        let modifier = if flags & DRM_MODE_FB_MODIFIERS != 0 {
            for i in 0..4 {
                if plane_gem_ids[i] != 0
                    && (modifiers[i] == DRM_FORMAT_MOD_INVALID
                        || modifiers[i] != DRM_FORMAT_MOD_LINEAR)
                {
                    return Err(libc::EINVAL);
                }
            }
            DRM_FORMAT_MOD_LINEAR
        } else {
            DRM_FORMAT_MOD_LINEAR
        };
        let backing = self.gems.get(plane_gem_ids[0]).ok_or(libc::ENOENT)?.backing.clone();
        if let GemBacking::Dumb(ref dumb) = backing
            && plane0_end > dumb.size
        {
            return Err(libc::EINVAL);
        }
        // Validate secondary plane pitch/offset arithmetic (and dumb backing size).
        for i in 1..4 {
            if plane_gem_ids[i] != 0 {
                if pitches[i] == 0 {
                    return Err(libc::EINVAL);
                }
                let plane_h = if fourcc == DRM_FORMAT_NV12 {
                    u64::from(height).div_ceil(2)
                } else {
                    u64::from(height)
                };
                let plane_end = u64::from(pitches[i])
                    .checked_mul(plane_h)
                    .and_then(|sz| u64::from(offsets[i]).checked_add(sz))
                    .ok_or(libc::EINVAL)?;
                let obj = self.gems.get(plane_gem_ids[i]).ok_or(libc::ENOENT)?;
                if let GemBacking::Dumb(ref dumb) = obj.backing
                    && plane_end > dumb.size
                {
                    return Err(libc::EINVAL);
                }
            }
        }
        let fh_fbs = self.fbs.values().filter(|f| f.owner_fh == fh && !f.closed).count();
        if fh_fbs >= MAX_FBS_PER_FILE || self.fbs.len() >= MAX_TOTAL_FBS {
            return Err(libc::ENOMEM);
        }
        // Add ref for each distinct non-zero plane gem_id.
        let mut refd = Vec::new();
        for &gid in &plane_gem_ids {
            if gid != 0 && !refd.contains(&gid) {
                if !self.gems.add_ref(gid) {
                    for prev in refd {
                        self.gems.release(prev);
                    }
                    return Err(libc::ENOENT);
                }
                refd.push(gid);
            }
        }
        let fb_id = self.alloc_obj_id();
        let info = KmsFramebufferInfo {
            fb_id,
            gem_id: plane_gem_ids[0],
            gem_handle,
            backing,
            width,
            height,
            stride: pitches[0],
            offset: offsets[0],
            fourcc,
            modifier,
            flags,
            depth,
            bpp,
            plane_gem_ids,
            pitches,
            offsets,
            modifiers: if flags & DRM_MODE_FB_MODIFIERS != 0 { modifiers } else { [0; 4] },
        };
        self.fbs.insert(fb_id, FbEntry { info, owner_fh: fh, closed: false });
        Ok(fb_id)
    }

    pub fn remove_fb_for_file(&mut self, fh: u64, fb_id: u32) -> Result<(), i32> {
        let entry = self.fbs.get(&fb_id).ok_or(libc::ENOENT)?;
        if entry.owner_fh != fh || entry.closed {
            return Err(libc::ENOENT);
        }
        self.remove_fb(fb_id)
    }

    pub fn remove_fb(&mut self, fb_id: u32) -> Result<(), i32> {
        let entry = self.fbs.remove(&fb_id).ok_or(libc::ENOENT)?;
        for out in &mut self.outputs {
            if out.primary.fb_id == fb_id {
                out.primary.fb_id = 0;
                out.primary.crtc_id = 0;
            }
            if out.cursor.fb_id == fb_id {
                out.cursor.fb_id = 0;
                out.cursor.crtc_id = 0;
            }
        }
        self.release_fb_gems(&entry.info.plane_gem_ids);
        Ok(())
    }

    pub fn close_fb_for_file(&mut self, fh: u64, fb_id: u32) -> Result<(), i32> {
        let entry = self.fbs.get(&fb_id).ok_or(libc::ENOENT)?;
        if entry.owner_fh != fh || entry.closed {
            return Err(libc::ENOENT);
        }
        self.close_fb(fb_id)
    }

    pub fn close_fb(&mut self, fb_id: u32) -> Result<(), i32> {
        let in_use = self
            .outputs
            .iter()
            .any(|o| o.primary.fb_id == fb_id || o.cursor.fb_id == fb_id);
        if in_use {
            let entry = self.fbs.get_mut(&fb_id).ok_or(libc::ENOENT)?;
            if entry.closed {
                return Err(libc::ENOENT);
            }
            entry.closed = true;
            Ok(())
        } else {
            self.remove_fb(fb_id)
        }
    }

    /// Release any `legacy_cursor_gem_id` held on an output that has switched
    /// to an atomic cursor FB or cleared its cursor.
    pub fn release_legacy_cursor_gem(&mut self, output_idx: usize) {
        if let Some(out) = self.outputs.get_mut(output_idx) {
            let old = out.legacy_cursor_gem_id;
            if old != 0 {
                out.legacy_cursor_gem_id = 0;
                out.legacy_cursor_w = 0;
                out.legacy_cursor_h = 0;
                self.gems.release(old);
            }
        }
    }

    fn reap_closed_fbs(&mut self) {
        let in_use: Vec<u32> = self
            .outputs
            .iter()
            .flat_map(|o| [o.primary.fb_id, o.cursor.fb_id])
            .filter(|&id| id != 0)
            .collect();
        let to_drop: Vec<u32> = self
            .fbs
            .iter()
            .filter_map(|(&id, fb)| (fb.closed && !in_use.contains(&id)).then_some(id))
            .collect();
        for id in to_drop {
            if let Some(e) = self.fbs.remove(&id) {
                self.release_fb_gems(&e.info.plane_gem_ids);
            }
        }
    }

    fn release_fb_gems(&mut self, plane_gem_ids: &[u64; 4]) {
        let mut done = Vec::new();
        for &gid in plane_gem_ids {
            if gid != 0 && !done.contains(&gid) {
                self.gems.release(gid);
                done.push(gid);
            }
        }
    }

    /// Rebuild connector `output_idx`'s immutable EDID v1.4 blob from its
    /// preferred mode and physical dimensions, assigning a fresh blob ID so
    /// compositors observing a hotplug re-read the updated EDID.
    pub fn refresh_edid_blob_for(&mut self, output_idx: usize) {
        let Some(out) = self.outputs.get(output_idx) else {
            return;
        };
        let old_id = out.connector.edid_blob_id;
        if !out.connected {
            self.outputs[output_idx].connector.edid_blob_id = 0;
            if old_id != 0 {
                self.blobs.remove(&old_id);
            }
            return;
        }
        let mode = out.preferred_mode();
        let serial = if out.display_id != 0 {
            out.display_id
        } else {
            (output_idx as u32) + 1
        };
        let product_code = (output_idx as u16) + 1;
        let edid = build_edid_v1_4_for_output(
            &mode,
            out.phys_width_mm,
            out.phys_height_mm,
            serial,
            product_code,
            &out.name,
        )
        .to_vec();
        let new_id = self.alloc_obj_id();
        self.blobs.insert(
            new_id,
            BlobEntry { data: edid, immutable: true, owner_fh: None },
        );
        self.outputs[output_idx].connector.edid_blob_id = new_id;
        if old_id != 0 && old_id != new_id {
            self.blobs.remove(&old_id);
        }
    }

    /// Rebuild slot 0's immutable EDID v1.4 blob (syncing from `self.config`
    /// for backward compatibility with single-output callers).
    pub fn refresh_edid_blob(&mut self) {
        if let Some(slot0) = self.outputs.first_mut() {
            if !self.config.modes.is_empty() {
                slot0.modes = self.config.modes.clone();
            }
            slot0.phys_width_mm = self.config.mm_width;
            slot0.phys_height_mm = self.config.mm_height;
            slot0.connector_type = self.config.connector_type;
        }
        self.refresh_edid_blob_for(0);
    }

    pub fn obj_properties(&self, obj_id: u32, obj_type: u32, atomic: bool) -> Result<Vec<(u32, u64)>, i32> {
        let all: Vec<(u32, u64)> = if let Some(idx) = self.output_index_by_connector(obj_id) {
            if obj_type != DRM_MODE_OBJECT_ANY && obj_type != DRM_MODE_OBJECT_CONNECTOR {
                return Err(libc::ENOENT);
            }
            let c = &self.outputs[idx].connector;
            vec![
                (PROP_DPMS, c.dpms),
                (PROP_CRTC_ID, c.crtc_id as u64),
                (PROP_LINK_STATUS, c.link_status),
                (PROP_NON_DESKTOP, 0),
                (PROP_EDID, c.edid_blob_id as u64),
                (PROP_HOTPLUG_MODE_UPDATE, 1),
                (PROP_PANEL_ORIENTATION, c.panel_orientation),
                (PROP_MAX_BPC, c.max_bpc),
            ]
        } else if let Some(idx) = self.output_index_by_crtc(obj_id) {
            if obj_type != DRM_MODE_OBJECT_ANY && obj_type != DRM_MODE_OBJECT_CRTC {
                return Err(libc::ENOENT);
            }
            let crtc = &self.outputs[idx].crtc;
            vec![
                (PROP_ACTIVE, u64::from(crtc.active)),
                (PROP_MODE_ID, crtc.mode_id as u64),
            ]
        } else if let Some((idx, is_primary)) = self.output_index_by_plane(obj_id) {
            if obj_type != DRM_MODE_OBJECT_ANY && obj_type != DRM_MODE_OBJECT_PLANE {
                return Err(libc::ENOENT);
            }
            let out = &self.outputs[idx];
            if is_primary {
                Self::plane_props(&out.primary, None)
            } else {
                Self::plane_props(&out.cursor, Some((out.cursor_hot_x, out.cursor_hot_y)))
            }
        } else {
            return Err(libc::ENOENT);
        };
        Ok(all
            .into_iter()
            .filter(|(pid, _)| atomic || !self.props[pid].is_atomic())
            .collect())
    }

    fn plane_props(p: &PlaneState, hotspot: Option<(i32, i32)>) -> Vec<(u32, u64)> {
        let mut props = vec![
            (PROP_TYPE, p.plane_type),
            (PROP_FB_ID, p.fb_id as u64),
            (PROP_CRTC_ID, p.crtc_id as u64),
            (PROP_SRC_X, p.src_x as u64),
            (PROP_SRC_Y, p.src_y as u64),
            (PROP_SRC_W, p.src_w as u64),
            (PROP_SRC_H, p.src_h as u64),
            (PROP_CRTC_X, p.crtc_x as i64 as u64),
            (PROP_CRTC_Y, p.crtc_y as i64 as u64),
            (PROP_CRTC_W, p.crtc_w as u64),
            (PROP_CRTC_H, p.crtc_h as u64),
            (PROP_IN_FORMATS, p.in_formats_blob_id as u64),
        ];
        if let Some((hot_x, hot_y)) = hotspot {
            props.push((PROP_HOTSPOT_X, hot_x as i64 as u64));
            props.push((PROP_HOTSPOT_Y, hot_y as i64 as u64));
        }
        props
    }

    /// Apply a single property change onto a candidate outputs vector and return
    /// the index of the modified output slot.
    pub fn apply_prop(
        &self,
        cand: &mut [KmsOutputState],
        obj_id: u32,
        prop_id: u32,
        value: u64,
    ) -> Result<usize, i32> {
        let def = self.props.get(&prop_id).ok_or(libc::EINVAL)?;
        if def.is_immutable() {
            return Err(libc::EINVAL);
        }
        if let Some(idx) = cand.iter().position(|o| o.connector_id == obj_id) {
            let out = &mut cand[idx];
            match prop_id {
                PROP_DPMS => {
                    if value > DRM_MODE_DPMS_OFF {
                        return Err(libc::EINVAL);
                    }
                    out.connector.dpms = value;
                }
                PROP_CRTC_ID => {
                    if value != 0 && value != out.crtc_id as u64 {
                        return Err(libc::EINVAL);
                    }
                    out.connector.crtc_id = value as u32;
                }
                PROP_LINK_STATUS => {
                    if value > 1 {
                        return Err(libc::EINVAL);
                    }
                    out.connector.link_status = value;
                }
                PROP_MAX_BPC => {
                    if !(MAX_BPC_RANGE_MIN..=MAX_BPC_RANGE_MAX).contains(&value) {
                        return Err(libc::EINVAL);
                    }
                    out.connector.max_bpc = value;
                }
                _ => return Err(libc::EINVAL),
            }
            return Ok(idx);
        }
        if let Some(idx) = cand.iter().position(|o| o.crtc_id == obj_id) {
            let out = &mut cand[idx];
            match prop_id {
                PROP_ACTIVE => {
                    if value > 1 {
                        return Err(libc::EINVAL);
                    }
                    out.crtc.active = value != 0;
                }
                PROP_MODE_ID => {
                    if value == 0 {
                        out.crtc.mode_id = 0;
                        out.crtc.mode = None;
                    } else {
                        let bid = u32::try_from(value).map_err(|_| libc::EINVAL)?;
                        let blob = self.blobs.get(&bid).ok_or(libc::ENOENT)?;
                        let mode = DrmModeInfo::from_bytes(&blob.data).ok_or(libc::EINVAL)?;
                        if mode.hdisplay == 0 || mode.vdisplay == 0 {
                            return Err(libc::EINVAL);
                        }
                        out.crtc.mode_id = bid;
                        out.crtc.mode = Some(mode);
                    }
                }
                _ => return Err(libc::EINVAL),
            }
            return Ok(idx);
        }
        if let Some((idx, is_primary)) = cand.iter().enumerate().find_map(|(i, o)| {
            if o.primary.id == obj_id {
                Some((i, true))
            } else if o.cursor.id == obj_id {
                Some((i, false))
            } else {
                None
            }
        }) {
            let out = &mut cand[idx];
            let expected_crtc = out.crtc_id as u64;
            let plane = if is_primary {
                &mut out.primary
            } else {
                &mut out.cursor
            };
            match prop_id {
                PROP_FB_ID => {
                    if value != 0 {
                        let fid = u32::try_from(value).map_err(|_| libc::EINVAL)?;
                        if !self.fbs.contains_key(&fid) {
                            return Err(libc::ENOENT);
                        }
                        plane.fb_id = fid;
                    } else {
                        plane.fb_id = 0;
                    }
                }
                PROP_CRTC_ID => {
                    if value != 0 && value != expected_crtc {
                        return Err(libc::EINVAL);
                    }
                    plane.crtc_id = value as u32;
                }
                PROP_SRC_X => plane.src_x = u32::try_from(value).map_err(|_| libc::EINVAL)?,
                PROP_SRC_Y => plane.src_y = u32::try_from(value).map_err(|_| libc::EINVAL)?,
                PROP_SRC_W => plane.src_w = u32::try_from(value).map_err(|_| libc::EINVAL)?,
                PROP_SRC_H => plane.src_h = u32::try_from(value).map_err(|_| libc::EINVAL)?,
                PROP_CRTC_X => {
                    let signed = value as i64;
                    if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
                        // Also tolerate unsigned 32-bit sign-extended-from-u32 callers.
                        if value <= u32::MAX as u64 {
                            plane.crtc_x = value as u32 as i32;
                        } else {
                            return Err(libc::EINVAL);
                        }
                    } else {
                        plane.crtc_x = signed as i32;
                    }
                }
                PROP_CRTC_Y => {
                    let signed = value as i64;
                    if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
                        if value <= u32::MAX as u64 {
                            plane.crtc_y = value as u32 as i32;
                        } else {
                            return Err(libc::EINVAL);
                        }
                    } else {
                        plane.crtc_y = signed as i32;
                    }
                }
                PROP_CRTC_W => {
                    if value > i32::MAX as u64 {
                        return Err(libc::EINVAL);
                    }
                    plane.crtc_w = value as u32;
                }
                PROP_CRTC_H => {
                    if value > i32::MAX as u64 {
                        return Err(libc::EINVAL);
                    }
                    plane.crtc_h = value as u32;
                }
                PROP_HOTSPOT_X | PROP_HOTSPOT_Y if !is_primary => {
                    let signed = value as i64;
                    let hot = if signed < i32::MIN as i64 || signed > i32::MAX as i64 {
                        if value <= u32::MAX as u64 {
                            value as u32 as i32
                        } else {
                            return Err(libc::EINVAL);
                        }
                    } else {
                        signed as i32
                    };
                    if prop_id == PROP_HOTSPOT_X {
                        out.cursor_hot_x = hot;
                    } else {
                        out.cursor_hot_y = hot;
                    }
                }
                _ => return Err(libc::EINVAL),
            }
            return Ok(idx);
        }
        Err(libc::ENOENT)
    }

    /// Record a modeset request for `output_idx` in `self.modeset_requests` and
    /// return it for optional sink delivery outside the mutex.
    pub fn record_modeset_request(&mut self, output_idx: usize) -> Option<KmsModesetRequest> {
        let out = self.outputs.get(output_idx)?;
        let req = KmsModesetRequest {
            output_index: out.index,
            connector_id: out.connector_id,
            crtc_id: out.crtc_id,
            display_id: out.display_id,
            active: out.crtc.active,
            mode: out.crtc.mode.clone(),
            origin: out.origin,
        };
        if self.modeset_requests.len() >= MAX_QUEUED_MODESET_REQUESTS {
            self.modeset_requests.pop_front();
        }
        self.modeset_requests.push_back(req.clone());
        Some(req)
    }

    /// Build a [`KmsScanoutCommit`] snapshot from output `output_idx`'s current
    /// state, record it in `commits`/`latest_commit`, and return it for sink
    /// delivery.
    pub fn record_commit_for(
        &mut self,
        output_idx: usize,
        vblank_seq: u32,
        is_modeset: bool,
    ) -> KmsScanoutCommit {
        self.commit_seq += 1;
        let out = &self.outputs[output_idx];
        let primary_fb = if out.primary.fb_id != 0 {
            self.fbs.get(&out.primary.fb_id).map(|e| e.info.clone())
        } else {
            None
        };
        let cursor_fb = if out.cursor.fb_id != 0 {
            self.fbs.get(&out.cursor.fb_id).map(|e| e.info.clone())
        } else {
            None
        };
        let cursor = if let Some(ref cfb) = cursor_fb {
            KmsCursorState {
                enabled: out.cursor.crtc_id != 0,
                fb: Some(cfb.clone()),
                gem_id: cfb.gem_id,
                x: out.cursor.crtc_x,
                y: out.cursor.crtc_y,
                width: if out.cursor.crtc_w > 0 {
                    out.cursor.crtc_w
                } else {
                    cfb.width
                },
                height: if out.cursor.crtc_h > 0 {
                    out.cursor.crtc_h
                } else {
                    cfb.height
                },
                hot_x: out.cursor_hot_x,
                hot_y: out.cursor_hot_y,
            }
        } else if out.legacy_cursor_gem_id != 0 {
            KmsCursorState {
                enabled: true,
                fb: None,
                gem_id: out.legacy_cursor_gem_id,
                x: out.cursor.crtc_x,
                y: out.cursor.crtc_y,
                width: out.legacy_cursor_w,
                height: out.legacy_cursor_h,
                hot_x: out.cursor_hot_x,
                hot_y: out.cursor_hot_y,
            }
        } else {
            KmsCursorState::default()
        };

        let (fb_id, gem_id, gem_handle, backing, width, height, stride, fourcc, modifier) =
            if let Some(ref pfb) = primary_fb {
                (
                    pfb.fb_id,
                    pfb.gem_id,
                    pfb.gem_handle,
                    Some(pfb.backing.clone()),
                    pfb.width,
                    pfb.height,
                    pfb.stride,
                    pfb.fourcc,
                    pfb.modifier,
                )
            } else {
                (0, 0, 0, None, 0, 0, 0, 0, 0)
            };

        let commit = KmsScanoutCommit {
            commit_seq: self.commit_seq,
            vblank_seq,
            output_index: out.index,
            connector_id: out.connector_id,
            display_id: out.display_id,
            crtc_id: out.crtc_id,
            active: out.crtc.active,
            mode: out.crtc.mode.clone(),
            fb_id,
            gem_id,
            gem_handle,
            backing,
            width,
            height,
            stride,
            fourcc,
            modifier,
            src_x: out.primary.src_x,
            src_y: out.primary.src_y,
            src_w: out.primary.src_w,
            src_h: out.primary.src_h,
            crtc_x: out.primary.crtc_x,
            crtc_y: out.primary.crtc_y,
            crtc_w: out.primary.crtc_w,
            crtc_h: out.primary.crtc_h,
            primary_fb,
            cursor,
            is_modeset,
        };
        if self.commits.len() >= MAX_QUEUED_COMMITS {
            self.commits.pop_front();
        }
        self.commits.push_back(commit.clone());
        self.latest_commit = Some(commit.clone());
        self.reap_closed_fbs();
        commit
    }

    /// Clean up detached old mode blob when `MODE_ID` changes and no CRTC references it.
    pub fn cleanup_detached_blob(&mut self, old_blob_id: u32) {
        let still_used = self.outputs.iter().any(|o| o.crtc.mode_id == old_blob_id);
        if old_blob_id != 0
            && !still_used
            && let Some(b) = self.blobs.get(&old_blob_id)
            && !b.immutable
            && b.owner_fh.is_none()
        {
            self.blobs.remove(&old_blob_id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connector_exposes_immutable_hotplug_mode_update_property() {
        let core = DrmCore::new(KmsConfig::default());
        let def = core
            .props
            .get(&PROP_HOTPLUG_MODE_UPDATE)
            .expect("hotplug_mode_update property registered");
        assert_eq!(def.name, "hotplug_mode_update");
        assert_eq!(def.flags, DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE);
        assert_eq!(def.values, vec![0, 1]);
        assert!(def.is_immutable());
        assert!(!def.is_atomic());

        for atomic in [false, true] {
            let props = core
                .obj_properties(CONNECTOR_ID, DRM_MODE_OBJECT_CONNECTOR, atomic)
                .expect("connector properties");
            assert!(
                props.contains(&(PROP_HOTPLUG_MODE_UPDATE, 1)),
                "missing hotplug_mode_update=1 for atomic={atomic}: {props:?}"
            );
        }

        let mut cand = core.outputs.clone();
        assert_eq!(
            core.apply_prop(&mut cand, CONNECTOR_ID, PROP_HOTPLUG_MODE_UPDATE, 0),
            Err(libc::EINVAL)
        );
    }

    #[test]
    fn edid_v1_4_has_valid_header_checksum_physical_cm_and_mode() {
        let mode = DrmModeInfo::new(2560, 1600, 60, true);
        let edid = build_edid_v1_4(&mode, 286, 179);
        assert_eq!(edid.len(), EDID_LENGTH);
        assert_eq!(&edid[0..8], &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert_eq!(edid[18], 1);
        assert_eq!(edid[19], 4);
        let sum: u32 = edid.iter().map(|&b| b as u32).sum();
        assert_eq!(sum % 256, 0, "EDID checksum invalid: sum={sum}");
        // 286mm -> 29cm, 179mm -> 18cm (~227 DPI on 2560x1600 -> 200% HiDPI)
        assert_eq!(edid[21], 29);
        assert_eq!(edid[22], 18);
        // DTD 1 active resolution & exact mm encoding
        let h_active = (edid[56] as u16) | (((edid[58] as u16) & 0xF0) << 4);
        let v_active = (edid[59] as u16) | (((edid[61] as u16) & 0xF0) << 4);
        assert_eq!((h_active, v_active), (2560, 1600));
        let h_mm = (edid[66] as u32) | (((edid[68] as u32) & 0xF0) << 4);
        let v_mm = (edid[67] as u32) | (((edid[68] as u32) & 0x0F) << 8);
        assert_eq!((h_mm, v_mm), (286, 179));
    }

    #[test]
    fn connector_exposes_edid_blob_panel_orientation_and_max_bpc() {
        let mut core = DrmCore::new(KmsConfig::default());
        let props = core
            .obj_properties(CONNECTOR_ID, DRM_MODE_OBJECT_CONNECTOR, true)
            .expect("connector properties");

        let edid_id = props
            .iter()
            .find_map(|&(id, val)| (id == PROP_EDID).then_some(val as u32))
            .expect("PROP_EDID exposed");
        assert_ne!(edid_id, 0);
        let blob = core.blobs.get(&edid_id).expect("EDID blob stored");
        assert!(blob.immutable);
        assert_eq!(blob.data.len(), EDID_LENGTH);
        assert_eq!(&blob.data[0..8], &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert_eq!(blob.data.iter().map(|&b| b as u32).sum::<u32>() % 256, 0);

        // Panel orientation: immutable enum Normal=0
        let po_def = core.props.get(&PROP_PANEL_ORIENTATION).expect("panel orientation prop");
        assert_eq!(po_def.name, "panel orientation");
        assert_eq!(po_def.flags, DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE);
        assert!(po_def.enums.contains(&(0, "Normal")));
        assert!(props.contains(&(PROP_PANEL_ORIENTATION, DRM_MODE_PANEL_ORIENTATION_NORMAL)));

        // Max BPC: mutable range 8..=10 (matching Linux drm_connector_attach_max_bpc_property),
        // default 8, required mutable for KWin 6 atomic modeset commits.
        let bpc_def = core.props.get(&PROP_MAX_BPC).expect("max bpc prop");
        assert_eq!(bpc_def.name, "max bpc");
        assert_eq!(bpc_def.flags, DRM_MODE_PROP_RANGE);
        assert_eq!(bpc_def.values, vec![8, 10]);
        assert!(props.contains(&(PROP_MAX_BPC, 8)));

        // Panel orientation rejects writes (immutable), while max bpc accepts 8..=10 and rejects out-of-range.
        let mut cand = core.outputs.clone();
        assert_eq!(
            core.apply_prop(&mut cand, CONNECTOR_ID, PROP_PANEL_ORIENTATION, 1),
            Err(libc::EINVAL)
        );
        assert_eq!(core.apply_prop(&mut cand, CONNECTOR_ID, PROP_MAX_BPC, 10), Ok(0));
        assert_eq!(cand[0].connector.max_bpc, 10);
        assert_eq!(core.apply_prop(&mut cand, CONNECTOR_ID, PROP_MAX_BPC, 8), Ok(0));
        assert_eq!(cand[0].connector.max_bpc, 8);
        assert_eq!(
            core.apply_prop(&mut cand, CONNECTOR_ID, PROP_MAX_BPC, 6),
            Err(libc::EINVAL)
        );
        assert_eq!(
            core.apply_prop(&mut cand, CONNECTOR_ID, PROP_MAX_BPC, 12),
            Err(libc::EINVAL)
        );

        // Refreshing modes updates the EDID blob with a fresh ID & updated resolution
        core.config.modes = vec![DrmModeInfo::new(2560, 1600, 60, true)];
        core.refresh_edid_blob();
        let new_id = core.outputs[0].connector.edid_blob_id;
        assert_ne!(new_id, edid_id);
        let new_blob = core.blobs.get(&new_id).expect("updated EDID blob");
        let h_active = (new_blob.data[56] as u16) | (((new_blob.data[58] as u16) & 0xF0) << 4);
        assert_eq!(h_active, 2560);
    }

    #[test]
    fn kms_config_defaults_to_edp_and_supports_virtual_override() {
        let cfg = KmsConfig::default();
        assert_eq!(cfg.connector_type, DRM_MODE_CONNECTOR_eDP);
        assert_eq!(DRM_MODE_CONNECTOR_eDP, 14);
        assert_eq!(cfg.mm_width, DEFAULT_MM_WIDTH);
        assert_eq!(cfg.mm_height, DEFAULT_MM_HEIGHT);

        assert_eq!(KmsConfig::connector_type_from_value(None), DRM_MODE_CONNECTOR_eDP);
        assert_eq!(KmsConfig::connector_type_from_value(Some("edp")), DRM_MODE_CONNECTOR_eDP);
        assert_eq!(
            KmsConfig::connector_type_from_value(Some("virtual")),
            DRM_MODE_CONNECTOR_VIRTUAL
        );
        assert_eq!(
            KmsConfig::connector_type_from_value(Some("VIRTUAL")),
            DRM_MODE_CONNECTOR_VIRTUAL
        );
        let virt = cfg.with_connector_type(DRM_MODE_CONNECTOR_VIRTUAL);
        assert_eq!(virt.connector_type, DRM_MODE_CONNECTOR_VIRTUAL);
    }

    #[test]
    fn kms_state_multi_output_hotplug_connect_disconnect_and_edid_uniqueness() {
        let edp = KmsOutputDesc {
            display_id: 101,
            connected: true,
            connector_type: DRM_MODE_CONNECTOR_eDP,
            phys_width_mm: 286,
            phys_height_mm: 179,
            origin: (0, 0),
            modes: vec![
                DrmModeInfo::new(2560, 1600, 60, true),
                DrmModeInfo::new(1920, 1200, 60, false),
            ],
            current_mode: Some(DrmModeInfo::new(2560, 1600, 60, true)),
            scale: 2,
            name: String::from("Built-in Retina"),
        };
        let mut state = KmsState::new(KmsConfig::new(vec![edp.clone()]));
        assert_eq!(state.outputs().len(), 1);
        assert_eq!(state.outputs()[0].connector_id, CONNECTOR_ID);
        assert_eq!(state.outputs()[0].connector_type, DRM_MODE_CONNECTOR_eDP);
        assert_eq!(state.outputs()[0].connector_type_id, 1);
        assert_eq!(state.outputs()[0].modes.len(), 2);

        // Idempotent update returns false.
        assert!(!state.update_outputs(std::slice::from_ref(&edp)));
        assert_eq!(state.hotplug_seq(), 0);

        // Hotplug an external 4K DisplayPort monitor.
        let dp1 = KmsOutputDesc {
            display_id: 202,
            connected: true,
            connector_type: DRM_MODE_CONNECTOR_DisplayPort,
            phys_width_mm: 597,
            phys_height_mm: 336,
            origin: (1280, 0),
            modes: vec![
                DrmModeInfo::new(3840, 2160, 60, true),
                DrmModeInfo::new(2560, 1440, 120, false),
                DrmModeInfo::new(1920, 1080, 60, false),
            ],
            current_mode: Some(DrmModeInfo::new(3840, 2160, 60, true)),
            scale: 2,
            name: String::from("Studio Display"),
        };
        assert!(state.update_outputs(&[edp.clone(), dp1.clone()]));
        assert_eq!(state.hotplug_seq(), 1);
        let outs = state.outputs();
        assert_eq!(outs.len(), 2);
        assert_eq!(outs[0].connector_id, connector_id_for(0));
        assert_eq!(outs[0].connector_type_id, 1);
        assert_eq!(outs[1].connector_id, connector_id_for(1));
        assert_eq!(outs[1].crtc_id, crtc_id_for(1));
        assert_eq!(outs[1].connector_type, DRM_MODE_CONNECTOR_DisplayPort);
        assert_eq!(outs[1].connector_type_id, 1);
        assert_eq!(outs[1].origin, (1280, 0));
        assert_eq!(outs[1].modes.len(), 3);
        assert_ne!(outs[0].edid_blob_id, outs[1].edid_blob_id);

        // Distinct EDID serials between eDP-1 and DP-1.
        let edid0 = &state.0.blobs[&outs[0].edid_blob_id].data;
        let edid1 = &state.0.blobs[&outs[1].edid_blob_id].data;
        assert_ne!(&edid0[12..16], &edid1[12..16]);

        // Unplug DP-1 -> slot 1 stays present as disconnected so compositors observe teardown.
        assert!(state.update_outputs(std::slice::from_ref(&edp)));
        assert_eq!(state.hotplug_seq(), 2);
        let outs = state.outputs();
        assert_eq!(outs.len(), 2);
        assert!(outs[0].connected);
        assert!(!outs[1].connected);
        assert!(outs[1].modes.is_empty());
        assert_eq!(outs[1].edid_blob_id, 0);

        // Plugging up to MAX_KMS_OUTPUTS caps cleanly at 8 (eDP-1 + DP-1..DP-7).
        let mut many = vec![edp];
        for i in 1..=10u32 {
            many.push(KmsOutputDesc {
                display_id: 300 + i,
                connected: true,
                connector_type: DRM_MODE_CONNECTOR_DisplayPort,
                phys_width_mm: 527,
                phys_height_mm: 296,
                origin: ((i as i32) * 1920, 0),
                modes: vec![DrmModeInfo::new(1920, 1080, 60, true)],
                current_mode: Some(DrmModeInfo::new(1920, 1080, 60, true)),
                scale: 1,
                name: format!("DP-{i}"),
            });
        }
        assert!(state.update_outputs(&many));
        let outs = state.outputs();
        assert_eq!(outs.len(), MAX_KMS_OUTPUTS);
        assert_eq!(outs[0].connector_type, DRM_MODE_CONNECTOR_eDP);
        assert_eq!(outs[0].connector_type_id, 1);
        for (slot, out) in outs.iter().enumerate().take(MAX_KMS_OUTPUTS).skip(1) {
            assert_eq!(out.connector_type, DRM_MODE_CONNECTOR_DisplayPort);
            assert_eq!(out.connector_type_id, slot as u32);
            assert!(out.connected);
        }
    }

    #[test]
    fn create_blob_enforces_per_file_and_global_caps() {
        let mut core = DrmCore::new(KmsConfig::default());

        // Per-file byte cap: 32 * 64 KiB = 2 MiB fits, 33rd fails with ENOMEM.
        let mut ids = Vec::new();
        for _ in 0..(MAX_USER_BLOB_BYTES_PER_FILE / MAX_BLOB_SIZE) {
            ids.push(core.create_blob(1, vec![0xAB; MAX_BLOB_SIZE]).unwrap());
        }
        assert_eq!(core.create_blob(1, vec![0xCD; MAX_BLOB_SIZE]), Err(libc::ENOMEM));

        // Destroying one frees space.
        core.destroy_blob(1, ids.pop().unwrap()).unwrap();
        let replacement = core.create_blob(1, vec![0xEF; MAX_BLOB_SIZE]).unwrap();
        ids.push(replacement);

        // Global byte cap (4 MiB) across multiple opens: fh 2 gets another 2 MiB, fh 3 is rejected.
        for _ in 0..(MAX_USER_BLOB_BYTES_PER_FILE / MAX_BLOB_SIZE) {
            core.create_blob(2, vec![0x11; MAX_BLOB_SIZE]).unwrap();
        }
        assert_eq!(core.create_blob(3, vec![0x22; 16]), Err(libc::ENOMEM));

        // Closing fh 1 and fh 2 releases all their blobs.
        core.release_file(1);
        core.release_file(2);

        // Per-file count cap (64 tiny blobs) and global count cap (256 tiny blobs across 4 files).
        for fh in 10..14u64 {
            for _ in 0..MAX_USER_BLOBS_PER_FILE {
                core.create_blob(fh, vec![1u8; 8]).unwrap();
            }
            assert_eq!(core.create_blob(fh, vec![1u8; 8]), Err(libc::ENOMEM));
        }
        assert_eq!(core.create_blob(14, vec![1u8; 8]), Err(libc::ENOMEM));
    }

    #[test]
    fn add_fb_enforces_per_file_cap_without_leaking_gem_refs() {
        let mut core = DrmCore::new(KmsConfig::default());
        let dumb = core.gems.create_dumb(16, 16, 32).unwrap();
        let mut fb_ids = Vec::new();
        for _ in 0..MAX_FBS_PER_FILE {
            let id = core
                .add_fb(
                    7,
                    16,
                    16,
                    DRM_FORMAT_XRGB8888,
                    0,
                    [dumb.gem_id, 0, 0, 0],
                    1,
                    [dumb.pitch, 0, 0, 0],
                    [0; 4],
                    [0; 4],
                )
                .unwrap();
            fb_ids.push(id);
        }
        assert_eq!(
            core.add_fb(
                7,
                16,
                16,
                DRM_FORMAT_XRGB8888,
                0,
                [dumb.gem_id, 0, 0, 0],
                1,
                [dumb.pitch, 0, 0, 0],
                [0; 4],
                [0; 4],
            ),
            Err(libc::ENOMEM)
        );
        core.remove_fb_for_file(7, fb_ids.pop().unwrap()).unwrap();
        assert!(
            core.add_fb(
                7,
                16,
                16,
                DRM_FORMAT_XRGB8888,
                0,
                [dumb.gem_id, 0, 0, 0],
                1,
                [dumb.pitch, 0, 0, 0],
                [0; 4],
                [0; 4],
            )
            .is_ok()
        );
    }

    #[test]
    fn create_dumb_enforces_per_file_and_global_count_and_byte_caps() {
        let mut core = DrmCore::new(KmsConfig::default());

        // 1. Per-file count cap (MAX_DUMB_PER_FILE = 64).
        assert_eq!(
            core.gems
                .create_dumb_checked(64, 64, 32, MAX_DUMB_PER_FILE, 0),
            Err(libc::ENOMEM)
        );
        // 2. Per-file byte cap (MAX_DUMB_BYTES_PER_FILE = 512 MiB).
        assert_eq!(
            core.gems
                .create_dumb_checked(64, 64, 32, 1, MAX_DUMB_BYTES_PER_FILE),
            Err(libc::ENOMEM)
        );

        // 3. Global count cap (MAX_TOTAL_DUMB = 256) and reclaim on release.
        let mut ids = Vec::new();
        for _ in 0..MAX_TOTAL_DUMB {
            ids.push(core.gems.create_dumb(16, 16, 32).unwrap().gem_id);
        }
        assert_eq!(core.gems.create_dumb(16, 16, 32), Err(libc::ENOMEM));
        core.gems.release(ids.pop().unwrap());
        let extra = core.gems.create_dumb(16, 16, 32).unwrap().gem_id;
        core.gems.release(extra);
        for id in ids {
            core.gems.release(id);
        }

        // 4. Global byte cap (MAX_TOTAL_DUMB_BYTES = 1 GiB): 4096x4096x32 = 64 MiB each -> 16 max.
        let mut big_ids = Vec::new();
        for _ in 0..16 {
            big_ids.push(core.gems.create_dumb(4096, 4096, 32).unwrap().gem_id);
        }
        assert_eq!(core.gems.create_dumb(4096, 4096, 32), Err(libc::ENOMEM));
        for id in big_ids {
            core.gems.release(id);
        }
        assert!(core.gems.create_dumb(4096, 4096, 32).is_ok());
    }
}
