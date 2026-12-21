//! Virtual V4L2 / Camera host bridge, tear-free double-buffered SHM ring,
//! fast pixel format converters (BGRA/NV12/YUYV/RGB24), and V4L2 ioctl state machine.
//!
//! Architecture:
//! - Camera frames from macOS `AVFoundation` (inside `WaycomposeHardwareHelper.app`)
//!   are published into a `0600` double-buffered POSIX shared-memory ring (`CameraShmRing`)
//!   using per-slot atomic seqlocks so readers always receive tear-free frames.
//! - [`bgra_to_yuyv`], [`bgra_to_nv12`], [`bgra_to_rgb24`], [`nv12_to_yuyv`], and
//!   [`nv12_to_rgb24`] convert native macOS frames into standard Linux V4L2 pixel formats.
//! - [`V4l2VirtualDevice`] models standard Linux V4L2 ioctls (`VIDIOC_QUERYCAP`,
//!   `VIDIOC_ENUM_FMT`, `VIDIOC_G_FMT`/`S_FMT`/`TRY_FMT`, `VIDIOC_ENUM_FRAMESIZES`,
//!   `VIDIOC_ENUM_FRAMEINTERVALS`, `VIDIOC_REQBUFS`/`QUERYBUF`/`QBUF`/`DQBUF`,
//!   `VIDIOC_STREAMON`/`STREAMOFF`) ready to wire into `hl` virtual `/dev/video0`.
//! - Dropping a stream or calling `VIDIOC_STREAMOFF` immediately stops the sidecar stream
//!   so macOS turns off the green camera indicator LED and drops idle CPU to 0%.

use crate::hw_bluetooth::mini_json::{self, JsonValue};
use crate::hw_sidecar::{CameraSubscriptionGuard, HwSidecarClient, TccPermissionState};
use crate::protocol::peer_uid;
use std::collections::{HashMap, VecDeque};
use std::fmt::{self, Write as _};
use std::io::{self, BufRead, BufReader, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering, fence};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

// -------------------------------------------------- FourCC & V4L2 constants ---

/// Build a little-endian Linux V4L2 FourCC value (`v4l2_fourcc(a, b, c, d)`).
pub const fn v4l2_fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}

pub const V4L2_PIX_FMT_YUYV: u32 = v4l2_fourcc(b'Y', b'U', b'Y', b'V');
pub const V4L2_PIX_FMT_NV12: u32 = v4l2_fourcc(b'N', b'V', b'1', b'2');
pub const V4L2_PIX_FMT_RGB24: u32 = v4l2_fourcc(b'R', b'G', b'B', b'3');
pub const V4L2_PIX_FMT_BGR32: u32 = v4l2_fourcc(b'B', b'G', b'R', b'4');
pub const V4L2_PIX_FMT_MJPEG: u32 = v4l2_fourcc(b'M', b'J', b'P', b'G');

// Linux V4L2 capability bits (`<linux/videodev2.h>`).
pub const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
pub const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
pub const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

// Linux V4L2 buffer type & memory constants.
pub const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
pub const V4L2_MEMORY_MMAP: u32 = 1;
pub const V4L2_MEMORY_USERPTR: u32 = 2;
pub const V4L2_FIELD_NONE: u32 = 1;
pub const V4L2_COLORSPACE_SRGB: u32 = 8;
pub const V4L2_FRMSIZE_TYPE_DISCRETE: u32 = 1;
pub const V4L2_FRMIVAL_TYPE_DISCRETE: u32 = 1;

// Linux V4L2 buffer flags.
pub const V4L2_BUF_FLAG_MAPPED: u32 = 0x0000_0001;
pub const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
pub const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;
pub const V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC: u32 = 0x0000_2000;

// Standard Linux V4L2 ioctl request codes (x86_64/aarch64 ABI).
pub const VIDIOC_QUERYCAP: u64 = 0x8068_5600;
pub const VIDIOC_ENUM_FMT: u64 = 0xC040_5602;
pub const VIDIOC_G_FMT: u64 = 0xC0D0_5604;
pub const VIDIOC_S_FMT: u64 = 0xC0D0_5605;
pub const VIDIOC_REQBUFS: u64 = 0xC014_5608;
pub const VIDIOC_QUERYBUF: u64 = 0xC058_5609;
pub const VIDIOC_QBUF: u64 = 0xC058_560F;
pub const VIDIOC_DQBUF: u64 = 0xC058_5611;
pub const VIDIOC_STREAMON: u64 = 0x4004_5612;
pub const VIDIOC_STREAMOFF: u64 = 0x4004_5613;
pub const VIDIOC_TRY_FMT: u64 = 0xC0D0_5640;
pub const VIDIOC_ENUM_FRAMESIZES: u64 = 0xC02C_564A;
pub const VIDIOC_ENUM_FRAMEINTERVALS: u64 = 0xC034_564B;

// SHM ring constants.
pub const CAMERA_SHM_MAGIC: u32 = u32::from_le_bytes(*b"WCCM");
pub const CAMERA_SHM_VERSION: u32 = 1;
pub const CAMERA_SHM_SLOTS: u32 = 2;
pub const CAMERA_SHM_HEADER_BYTES: usize = 4096;

const MAX_V4L2_BUFFERS: u32 = 8;
const MIN_CAMERA_DIM: u32 = 16;
const MAX_CAMERA_DIM: u32 = 3840;

// -------------------------------------------------- Camera descriptors ---

/// Physical mount position of a camera device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CameraPosition {
    Front,
    Back,
    External,
    #[default]
    Unspecified,
}

impl CameraPosition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Front => "front",
            Self::Back => "back",
            Self::External => "external",
            Self::Unspecified => "unspecified",
        }
    }

    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "front" | "builtin" | "built_in" => Self::Front,
            "back" | "rear" => Self::Back,
            "external" | "continuity" | "usb" => Self::External,
            _ => Self::Unspecified,
        }
    }
}

/// Supported pixel formats for SHM transport and V4L2 negotiation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CameraPixelFormat {
    Bgra32,
    Nv12,
    Yuyv,
    Rgb24,
    Mjpeg,
}

impl CameraPixelFormat {
    pub const fn fourcc(self) -> u32 {
        match self {
            Self::Bgra32 => V4L2_PIX_FMT_BGR32,
            Self::Nv12 => V4L2_PIX_FMT_NV12,
            Self::Yuyv => V4L2_PIX_FMT_YUYV,
            Self::Rgb24 => V4L2_PIX_FMT_RGB24,
            Self::Mjpeg => V4L2_PIX_FMT_MJPEG,
        }
    }

    pub const fn from_fourcc(code: u32) -> Option<Self> {
        match code {
            V4L2_PIX_FMT_BGR32 => Some(Self::Bgra32),
            V4L2_PIX_FMT_NV12 => Some(Self::Nv12),
            V4L2_PIX_FMT_YUYV => Some(Self::Yuyv),
            V4L2_PIX_FMT_RGB24 => Some(Self::Rgb24),
            V4L2_PIX_FMT_MJPEG => Some(Self::Mjpeg),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bgra32 => "BGRA",
            Self::Nv12 => "NV12",
            Self::Yuyv => "YUYV",
            Self::Rgb24 => "RGB24",
            Self::Mjpeg => "MJPEG",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "BGRA" | "BGR4" | "BGR32" | "BGRA32" => Some(Self::Bgra32),
            "NV12" | "420V" | "420F" => Some(Self::Nv12),
            "YUYV" | "YUY2" => Some(Self::Yuyv),
            "RGB24" | "RGB3" => Some(Self::Rgb24),
            "MJPEG" | "MJPG" => Some(Self::Mjpeg),
            _ => None,
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::Bgra32 => "32-bit BGRA 8-8-8-8",
            Self::Nv12 => "Y/UV 4:2:0 (NV12)",
            Self::Yuyv => "YUYV 4:2:2",
            Self::Rgb24 => "24-bit RGB 8-8-8",
            Self::Mjpeg => "Motion-JPEG",
        }
    }

    pub fn bytes_per_line(self, width: u32) -> Option<u32> {
        match self {
            Self::Bgra32 => width.checked_mul(4),
            Self::Nv12 => Some(width),
            Self::Yuyv => width.checked_mul(2),
            Self::Rgb24 => width.checked_mul(3),
            Self::Mjpeg => Some(0),
        }
    }

    pub fn frame_bytes(self, width: u32, height: u32) -> Option<usize> {
        let w = usize::try_from(width).ok()?;
        let h = usize::try_from(height).ok()?;
        match self {
            Self::Bgra32 => w.checked_mul(4)?.checked_mul(h),
            Self::Nv12 => w.checked_mul(h)?.checked_mul(3)?.checked_div(2),
            Self::Yuyv => w.checked_mul(2)?.checked_mul(h),
            Self::Rgb24 => w.checked_mul(3)?.checked_mul(h),
            Self::Mjpeg => w.checked_mul(h),
        }
    }
}

/// Camera device descriptor returned by `camera_list` and `AVFoundation` discovery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraDevice {
    pub id: String,
    pub name: String,
    pub position: CameraPosition,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
}

impl CameraDevice {
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        position: CameraPosition,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Self {
        Self {
            id: id.into(),
            name: name.into(),
            position,
            width,
            height,
            fps,
        }
    }
}

/// Metadata returned when `camera_start` succeeds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraSessionInfo {
    pub session_id: String,
    pub device_id: String,
    pub shm_path: String,
    pub width: u32,
    pub height: u32,
    pub fps: u32,
    pub pixel_format: CameraPixelFormat,
    pub slots: u32,
    pub slot_bytes: u32,
}

/// Structured error returned when `camera_start` cannot begin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CameraStartError {
    pub status: &'static str,
    pub message: String,
}

impl CameraStartError {
    pub fn permission_denied(msg: impl Into<String>) -> Self {
        Self {
            status: "permission_denied",
            message: msg.into(),
        }
    }

    pub fn unavailable(msg: impl Into<String>) -> Self {
        Self {
            status: "unavailable",
            message: msg.into(),
        }
    }

    pub fn not_found(msg: impl Into<String>) -> Self {
        Self {
            status: "not_found",
            message: msg.into(),
        }
    }

    pub fn failed(msg: impl Into<String>) -> Self {
        Self {
            status: "failed",
            message: msg.into(),
        }
    }
}

impl fmt::Display for CameraStartError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.status, self.message)
    }
}

/// Errors produced by camera conversion, SHM ring, or backend operations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CameraError {
    PermissionDenied(String),
    NotFound(String),
    InvalidArgument(String),
    Unavailable(String),
    Busy(String),
    Io(String),
}

impl fmt::Display for CameraError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PermissionDenied(m) => write!(f, "camera permission denied: {m}"),
            Self::NotFound(m) => write!(f, "camera not found: {m}"),
            Self::InvalidArgument(m) => write!(f, "invalid camera argument: {m}"),
            Self::Unavailable(m) => write!(f, "camera unavailable: {m}"),
            Self::Busy(m) => write!(f, "camera busy: {m}"),
            Self::Io(m) => write!(f, "camera I/O error: {m}"),
        }
    }
}

impl std::error::Error for CameraError {}

impl From<io::Error> for CameraError {
    fn from(err: io::Error) -> Self {
        match err.kind() {
            io::ErrorKind::PermissionDenied => Self::PermissionDenied(err.to_string()),
            io::ErrorKind::NotFound => Self::NotFound(err.to_string()),
            io::ErrorKind::InvalidInput => Self::InvalidArgument(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

impl From<CameraStartError> for CameraError {
    fn from(err: CameraStartError) -> Self {
        match err.status {
            "permission_denied" => Self::PermissionDenied(err.message),
            "not_found" => Self::NotFound(err.message),
            "unavailable" => Self::Unavailable(err.message),
            _ => Self::Io(err.message),
        }
    }
}

// -------------------------------------------------- SHM double-buffered ring ---

/// Snapshot of metadata for one frame in [`CameraShmRing`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CameraFrameHeader {
    pub magic: u32,
    pub version: u32,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub pixel_format: u32,
    pub frame_seq: u64,
    pub timestamp_ns: u64,
    pub payload_bytes: u32,
    pub active_slot: u32,
}

#[repr(C)]
struct RawSlotMeta {
    seq_lock: AtomicU64,
    width: u32,
    height: u32,
    stride: u32,
    pixel_format: u32,
    payload_bytes: u32,
    _pad: u32,
    frame_seq: u64,
    timestamp_ns: u64,
}

#[repr(C)]
struct RawShmHeader {
    magic: u32,
    version: u32,
    slots: u32,
    slot_bytes: u32,
    active_slot: AtomicU32,
    _reserved: u32,
    latest_frame_seq: AtomicU64,
    slot_meta: [RawSlotMeta; CAMERA_SHM_SLOTS as usize],
}

const _: () = assert!(std::mem::size_of::<RawShmHeader>() <= CAMERA_SHM_HEADER_BYTES);

fn align_up_page(bytes: usize) -> Option<usize> {
    bytes.checked_add(4095).map(|v| v & !4095)
}

fn sanitize_shm_tag(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(24));
    for ch in raw.chars().take(24) {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        out.push_str("default");
    }
    out
}

pub fn monotonic_timestamp_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos().min(u128::from(u64::MAX)) as u64)
}

/// Double-buffered `0600` POSIX shared-memory camera frame publisher.
///
/// Writers publish into the inactive slot bracketed by a per-slot atomic seqlock,
/// then atomically flip `active_slot`, allowing lock-free readers to extract
/// guaranteed tear-free frames.
pub struct CameraShmRing {
    path: PathBuf,
    ptr: *mut u8,
    total_bytes: usize,
    slot_bytes: u32,
    next_seq: u64,
}

// SAFETY: `CameraShmRing` exclusively owns its writable mmap mapping and mutates
// it only through `&mut self`.
unsafe impl Send for CameraShmRing {}

impl CameraShmRing {
    /// Allocate a `0600` double-buffered SHM ring able to hold frames up to
    /// `max_width x max_height` at 4 bytes/pixel (BGRA32).
    pub fn create(device_tag: &str, max_width: u32, max_height: u32) -> io::Result<Self> {
        static RING_SEQ: AtomicU64 = AtomicU64::new(1);
        let w = usize::try_from(max_width.max(MIN_CAMERA_DIM))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "width overflow"))?;
        let h = usize::try_from(max_height.max(MIN_CAMERA_DIM))
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "height overflow"))?;
        let raw_slot = w
            .checked_mul(4)
            .and_then(|s| s.checked_mul(h))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "camera slot overflow"))?;
        let slot_bytes_usize = align_up_page(raw_slot.max(4096))
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "slot alignment overflow"))?;
        let slot_bytes = u32::try_from(slot_bytes_usize)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "slot size exceeds u32"))?;
        let total_bytes = CAMERA_SHM_HEADER_BYTES
            .checked_add(
                slot_bytes_usize
                    .checked_mul(CAMERA_SHM_SLOTS as usize)
                    .ok_or_else(|| {
                        io::Error::new(io::ErrorKind::InvalidInput, "camera ring size overflow")
                    })?,
            )
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "camera total size overflow")
            })?;

        let seq = RING_SEQ.fetch_add(1, Ordering::Relaxed);
        let tag = sanitize_shm_tag(device_tag);
        let path = std::env::temp_dir().join(format!(
            "wc-cam-{}-{tag}-{seq}.shm",
            std::process::id()
        ));

        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).write(true).create_new(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&path)?;
        if let Err(err) = file.set_len(total_bytes as u64) {
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }

        // SAFETY: `file` is a newly created regular file sized to `total_bytes`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                total_bytes,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            let err = io::Error::last_os_error();
            let _ = std::fs::remove_file(&path);
            return Err(err);
        }

        let base = ptr.cast::<u8>();
        // SAFETY: `base` points to `CAMERA_SHM_HEADER_BYTES` (4096) zero-initialized
        // page-aligned memory, which satisfies `RawShmHeader` alignment and size.
        unsafe {
            let hdr = &mut *base.cast::<RawShmHeader>();
            hdr.magic = CAMERA_SHM_MAGIC;
            hdr.version = CAMERA_SHM_VERSION;
            hdr.slots = CAMERA_SHM_SLOTS;
            hdr.slot_bytes = slot_bytes;
            hdr.active_slot.store(0, Ordering::Relaxed);
            hdr.latest_frame_seq.store(0, Ordering::Release);
            for slot in &hdr.slot_meta {
                slot.seq_lock.store(0, Ordering::Release);
            }
        }

        Ok(Self {
            path,
            ptr: base,
            total_bytes,
            slot_bytes,
            next_seq: 1,
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn path_str(&self) -> String {
        self.path.to_string_lossy().into_owned()
    }

    pub fn slots(&self) -> u32 {
        CAMERA_SHM_SLOTS
    }

    pub fn slot_bytes(&self) -> u32 {
        self.slot_bytes
    }

    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    fn header_mut(&mut self) -> &mut RawShmHeader {
        // SAFETY: `self.ptr` is page-aligned and live for the lifetime of `self`.
        unsafe { &mut *self.ptr.cast::<RawShmHeader>() }
    }

    /// Write a tightly packed or strided single-plane frame from a safe slice.
    pub fn write_frame_slice(
        &mut self,
        width: u32,
        height: u32,
        src_stride: u32,
        pixel_format: CameraPixelFormat,
        timestamp_ns: u64,
        src: &[u8],
    ) -> io::Result<CameraFrameHeader> {
        if width == 0 || height == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid camera frame dimensions",
            ));
        }
        let expected_bytes = pixel_format
            .frame_bytes(width, height)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "frame size overflow"))?;
        let dst_stride = pixel_format
            .bytes_per_line(width)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "stride overflow"))?;

        if pixel_format == CameraPixelFormat::Nv12 || pixel_format == CameraPixelFormat::Mjpeg {
            if src.len() < expected_bytes {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "source buffer shorter than frame bytes",
                ));
            }
            return self.publish_slot(
                width,
                height,
                dst_stride,
                pixel_format,
                timestamp_ns,
                expected_bytes,
                |dst| {
                    dst[..expected_bytes].copy_from_slice(&src[..expected_bytes]);
                },
            );
        }

        let src_stride_usize = src_stride as usize;
        let dst_stride_usize = dst_stride as usize;
        if src_stride_usize < dst_stride_usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source stride smaller than row width",
            ));
        }
        let needed_src = src_stride_usize
            .checked_mul(height as usize)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "source size overflow"))?;
        if src.len() < needed_src {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source slice shorter than stride * height",
            ));
        }
        // SAFETY: `src` is valid for `src_stride * height` bytes.
        unsafe {
            self.write_strided_raw(
                width,
                height,
                src_stride_usize,
                pixel_format,
                timestamp_ns,
                src.as_ptr(),
            )
        }
    }

    /// Write one strided single-plane frame (e.g., locked BGRA `CVPixelBuffer`) directly
    /// into the inactive SHM slot without intermediate heap allocation.
    ///
    /// # Safety
    /// `src_ptr` must be non-null and readable for `src_stride * height` bytes.
    pub unsafe fn write_strided_raw(
        &mut self,
        width: u32,
        height: u32,
        src_stride: usize,
        pixel_format: CameraPixelFormat,
        timestamp_ns: u64,
        src_ptr: *const u8,
    ) -> io::Result<CameraFrameHeader> {
        if width == 0 || height == 0 || src_ptr.is_null() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid camera frame dimensions or null pointer",
            ));
        }
        let dst_stride = pixel_format
            .bytes_per_line(width)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "stride overflow"))?;
        let dst_stride_usize = dst_stride as usize;
        if src_stride < dst_stride_usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source stride smaller than destination row width",
            ));
        }
        let h = height as usize;
        let payload_bytes = dst_stride_usize
            .checked_mul(h)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "payload size overflow"))?;
        self.publish_slot(
            width,
            height,
            dst_stride,
            pixel_format,
            timestamp_ns,
            payload_bytes,
            |dst| {
                // SAFETY: Caller guarantees `src_ptr` is readable for `src_stride * h` bytes,
                // and `dst.len() >= payload_bytes == dst_stride_usize * h`.
                unsafe {
                    if src_stride == dst_stride_usize {
                        std::ptr::copy_nonoverlapping(src_ptr, dst.as_mut_ptr(), payload_bytes);
                    } else {
                        for row in 0..h {
                            std::ptr::copy_nonoverlapping(
                                src_ptr.add(row * src_stride),
                                dst.as_mut_ptr().add(row * dst_stride_usize),
                                dst_stride_usize,
                            );
                        }
                    }
                }
            },
        )
    }

    /// Write a 2-plane NV12 (`420v`/`420f`) frame directly from locked `CVPixelBuffer` planes.
    ///
    /// # Safety
    /// `y_ptr` must be readable for `y_stride * height` bytes and `uv_ptr` must be
    /// readable for `uv_stride * (height / 2)` bytes.
    #[allow(clippy::too_many_arguments)]
    pub unsafe fn write_nv12_planes(
        &mut self,
        width: u32,
        height: u32,
        y_stride: usize,
        y_ptr: *const u8,
        uv_stride: usize,
        uv_ptr: *const u8,
        timestamp_ns: u64,
    ) -> io::Result<CameraFrameHeader> {
        if width < 2
            || height < 2
            || !width.is_multiple_of(2)
            || !height.is_multiple_of(2)
            || y_ptr.is_null()
            || uv_ptr.is_null()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NV12 requires non-null even dimensions >= 2",
            ));
        }
        let w = width as usize;
        let h = height as usize;
        let uv_h = h / 2;
        if y_stride < w || uv_stride < w {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "NV12 plane stride smaller than width",
            ));
        }
        let y_bytes = w
            .checked_mul(h)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "NV12 Y size overflow"))?;
        let uv_bytes = w
            .checked_mul(uv_h)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "NV12 UV size overflow"))?;
        let payload_bytes = y_bytes
            .checked_add(uv_bytes)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "NV12 size overflow"))?;

        self.publish_slot(
            width,
            height,
            width,
            CameraPixelFormat::Nv12,
            timestamp_ns,
            payload_bytes,
            |dst| {
                // SAFETY: Caller guarantees `y_ptr` and `uv_ptr` are valid for their respective planes.
                unsafe {
                    if y_stride == w {
                        std::ptr::copy_nonoverlapping(y_ptr, dst.as_mut_ptr(), y_bytes);
                    } else {
                        for row in 0..h {
                            std::ptr::copy_nonoverlapping(
                                y_ptr.add(row * y_stride),
                                dst.as_mut_ptr().add(row * w),
                                w,
                            );
                        }
                    }
                    let dst_uv = dst.as_mut_ptr().add(y_bytes);
                    if uv_stride == w {
                        std::ptr::copy_nonoverlapping(uv_ptr, dst_uv, uv_bytes);
                    } else {
                        for row in 0..uv_h {
                            std::ptr::copy_nonoverlapping(
                                uv_ptr.add(row * uv_stride),
                                dst_uv.add(row * w),
                                w,
                            );
                        }
                    }
                }
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn publish_slot<F>(
        &mut self,
        width: u32,
        height: u32,
        stride: u32,
        pixel_format: CameraPixelFormat,
        timestamp_ns: u64,
        payload_bytes: usize,
        write_pixels: F,
    ) -> io::Result<CameraFrameHeader>
    where
        F: FnOnce(&mut [u8]),
    {
        if payload_bytes > self.slot_bytes as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "camera frame payload {payload_bytes} exceeds SHM slot capacity {}",
                    self.slot_bytes
                ),
            ));
        }
        let payload_u32 = u32::try_from(payload_bytes)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "payload exceeds u32"))?;

        let frame_seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let slot_idx = ((frame_seq - 1) % u64::from(CAMERA_SHM_SLOTS)) as usize;
        let slot_offset = CAMERA_SHM_HEADER_BYTES + slot_idx * (self.slot_bytes as usize);
        let slot_len = self.slot_bytes as usize;

        // Begin seqlock write transaction (odd = write in progress).
        {
            let hdr = self.header_mut();
            let prev = hdr.slot_meta[slot_idx].seq_lock.load(Ordering::Relaxed);
            let odd = if prev & 1 == 0 { prev + 1 } else { prev + 2 };
            hdr.slot_meta[slot_idx].seq_lock.store(odd, Ordering::Release);
            fence(Ordering::Release);
        }

        // Write pixel data into the inactive double-buffer plane.
        // SAFETY: `slot_offset + slot_len <= self.total_bytes` and this slot is
        // bracketed by an odd `seq_lock` value.
        let dst_slice = unsafe { std::slice::from_raw_parts_mut(self.ptr.add(slot_offset), slot_len) };
        write_pixels(dst_slice);

        // Commit per-slot metadata, finish seqlock (even), and publish `active_slot`.
        let hdr = self.header_mut();
        let meta = &mut hdr.slot_meta[slot_idx];
        meta.width = width;
        meta.height = height;
        meta.stride = stride;
        meta.pixel_format = pixel_format.fourcc();
        meta.payload_bytes = payload_u32;
        meta.frame_seq = frame_seq;
        meta.timestamp_ns = timestamp_ns;
        fence(Ordering::Release);
        let cur = meta.seq_lock.load(Ordering::Relaxed);
        meta.seq_lock.store(cur.wrapping_add(1), Ordering::Release);
        hdr.active_slot.store(slot_idx as u32, Ordering::Release);
        hdr.latest_frame_seq.store(frame_seq, Ordering::Release);

        Ok(CameraFrameHeader {
            magic: CAMERA_SHM_MAGIC,
            version: CAMERA_SHM_VERSION,
            width,
            height,
            stride,
            pixel_format: pixel_format.fourcc(),
            frame_seq,
            timestamp_ns,
            payload_bytes: payload_u32,
            active_slot: slot_idx as u32,
        })
    }
}

impl Drop for CameraShmRing {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.total_bytes > 0 {
            // SAFETY: `ptr` and `total_bytes` came from a successful `mmap` in `create`.
            unsafe {
                libc::munmap(self.ptr.cast(), self.total_bytes);
            }
            self.ptr = std::ptr::null_mut();
        }
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Lock-free read-only consumer of a [`CameraShmRing`].
///
/// Validates the per-slot seqlock before and after copying pixel planes so
/// consumers never observe torn frames even under concurrent 60fps capture.
pub struct CameraShmReader {
    ptr: *const u8,
    total_bytes: usize,
    slot_bytes: u32,
}

// SAFETY: `CameraShmReader` only performs read-only atomic/volatile reads from a
// shared `PROT_READ` mapping.
unsafe impl Send for CameraShmReader {}
// SAFETY: Concurrent readers perform no mutations on the shared mapping.
unsafe impl Sync for CameraShmReader {}

impl CameraShmReader {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = std::fs::OpenOptions::new().read(true).open(path)?;
        let len = usize::try_from(file.metadata()?.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "shm file too large"))?;
        if len < CAMERA_SHM_HEADER_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "camera shm file shorter than header",
            ));
        }

        // SAFETY: `file` is a valid readable regular file of length `len`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_SHARED,
                file.as_raw_fd(),
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let base = ptr.cast::<u8>().cast_const();
        // SAFETY: `len >= CAMERA_SHM_HEADER_BYTES >= size_of::<RawShmHeader>()`.
        let (magic, version, slots, slot_bytes) = unsafe {
            let hdr = &*base.cast::<RawShmHeader>();
            (hdr.magic, hdr.version, hdr.slots, hdr.slot_bytes)
        };
        if magic != CAMERA_SHM_MAGIC || version != CAMERA_SHM_VERSION || slots != CAMERA_SHM_SLOTS {
            // SAFETY: Unmap before returning validation error.
            unsafe {
                libc::munmap(ptr, len);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("invalid camera shm header (magic=0x{magic:08x}, version={version}, slots={slots})"),
            ));
        }
        let required = CAMERA_SHM_HEADER_BYTES
            .saturating_add((slot_bytes as usize).saturating_mul(slots as usize));
        if slot_bytes == 0 || len < required {
            // SAFETY: Unmap before returning validation error.
            unsafe {
                libc::munmap(ptr, len);
            }
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "camera shm file truncated",
            ));
        }

        Ok(Self {
            ptr: base,
            total_bytes: len,
            slot_bytes,
        })
    }

    fn header(&self) -> &RawShmHeader {
        // SAFETY: `self.ptr` is page-aligned and validated during `open`.
        unsafe { &*self.ptr.cast::<RawShmHeader>() }
    }

    pub fn latest_frame_seq(&self) -> u64 {
        self.header().latest_frame_seq.load(Ordering::Acquire)
    }

    /// Read a consistent snapshot of the latest published frame header without copying pixels.
    pub fn latest_header(&self) -> Option<CameraFrameHeader> {
        let hdr = self.header();
        if hdr.latest_frame_seq.load(Ordering::Acquire) == 0 {
            return None;
        }
        for _ in 0..8 {
            let slot_idx = (hdr.active_slot.load(Ordering::Acquire) as usize) % (CAMERA_SHM_SLOTS as usize);
            let meta = &hdr.slot_meta[slot_idx];
            let s1 = meta.seq_lock.load(Ordering::Acquire);
            if s1 == 0 || (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            // SAFETY: Plain reads of initialized header fields validated by seqlock `s1 == s2`.
            let snapshot = unsafe {
                CameraFrameHeader {
                    magic: hdr.magic,
                    version: hdr.version,
                    width: std::ptr::read_volatile(&raw const meta.width),
                    height: std::ptr::read_volatile(&raw const meta.height),
                    stride: std::ptr::read_volatile(&raw const meta.stride),
                    pixel_format: std::ptr::read_volatile(&raw const meta.pixel_format),
                    frame_seq: std::ptr::read_volatile(&raw const meta.frame_seq),
                    timestamp_ns: std::ptr::read_volatile(&raw const meta.timestamp_ns),
                    payload_bytes: std::ptr::read_volatile(&raw const meta.payload_bytes),
                    active_slot: slot_idx as u32,
                }
            };
            fence(Ordering::Acquire);
            let s2 = meta.seq_lock.load(Ordering::Acquire);
            if s1 == s2 {
                return Some(snapshot);
            }
        }
        None
    }

    /// Copy the latest tear-free frame into `dst`. Returns `Ok(None)` if no frame has
    /// been published yet.
    pub fn read_latest_frame(&self, dst: &mut Vec<u8>) -> io::Result<Option<CameraFrameHeader>> {
        let hdr = self.header();
        if hdr.latest_frame_seq.load(Ordering::Acquire) == 0 {
            return Ok(None);
        }
        for _ in 0..16 {
            let slot_idx =
                (hdr.active_slot.load(Ordering::Acquire) as usize) % (CAMERA_SHM_SLOTS as usize);
            let meta = &hdr.slot_meta[slot_idx];
            let s1 = meta.seq_lock.load(Ordering::Acquire);
            if s1 == 0 || (s1 & 1) != 0 {
                std::hint::spin_loop();
                continue;
            }
            // SAFETY: Volatile reads of metadata validated afterwards by seqlock `s1 == s2`.
            let snapshot = unsafe {
                CameraFrameHeader {
                    magic: hdr.magic,
                    version: hdr.version,
                    width: std::ptr::read_volatile(&raw const meta.width),
                    height: std::ptr::read_volatile(&raw const meta.height),
                    stride: std::ptr::read_volatile(&raw const meta.stride),
                    pixel_format: std::ptr::read_volatile(&raw const meta.pixel_format),
                    frame_seq: std::ptr::read_volatile(&raw const meta.frame_seq),
                    timestamp_ns: std::ptr::read_volatile(&raw const meta.timestamp_ns),
                    payload_bytes: std::ptr::read_volatile(&raw const meta.payload_bytes),
                    active_slot: slot_idx as u32,
                }
            };
            let payload = snapshot.payload_bytes as usize;
            if payload > self.slot_bytes as usize {
                std::hint::spin_loop();
                continue;
            }
            let slot_offset = CAMERA_SHM_HEADER_BYTES + slot_idx * (self.slot_bytes as usize);
            dst.resize(payload, 0);
            // SAFETY: `slot_offset + payload <= self.total_bytes`; if a concurrent writer
            // modifies this slot during the copy, `s2 != s1` will reject the copy and retry.
            unsafe {
                std::ptr::copy_nonoverlapping(self.ptr.add(slot_offset), dst.as_mut_ptr(), payload);
            }
            fence(Ordering::Acquire);
            let s2 = meta.seq_lock.load(Ordering::Acquire);
            if s1 == s2 {
                return Ok(Some(snapshot));
            }
        }
        Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "camera shm writer contention exceeded retries",
        ))
    }

    /// Read a frame only if its `frame_seq` is strictly greater than `last_seq`.
    pub fn read_frame_if_newer(
        &self,
        last_seq: u64,
        dst: &mut Vec<u8>,
    ) -> io::Result<Option<CameraFrameHeader>> {
        if self.latest_frame_seq() <= last_seq {
            return Ok(None);
        }
        match self.read_latest_frame(dst)? {
            Some(h) if h.frame_seq > last_seq => Ok(Some(h)),
            _ => Ok(None),
        }
    }
}

impl Drop for CameraShmReader {
    fn drop(&mut self) {
        if !self.ptr.is_null() && self.total_bytes > 0 {
            // SAFETY: `ptr` and `total_bytes` came from a successful `mmap` in `open`.
            unsafe {
                libc::munmap(self.ptr.cast_mut().cast(), self.total_bytes);
            }
            self.ptr = std::ptr::null();
        }
    }
}

// -------------------------------------------------- Pixel format converters ---

#[inline]
fn rgb_to_y_bt601(r: i32, g: i32, b: i32) -> u8 {
    let y = ((66 * r + 129 * g + 25 * b + 128) >> 8) + 16;
    y.clamp(16, 235) as u8
}

#[inline]
fn rgb_to_u_bt601(r: i32, g: i32, b: i32) -> u8 {
    let u = ((-38 * r - 74 * g + 112 * b + 128) >> 8) + 128;
    u.clamp(16, 240) as u8
}

#[inline]
fn rgb_to_v_bt601(r: i32, g: i32, b: i32) -> u8 {
    let v = ((112 * r - 94 * g - 18 * b + 128) >> 8) + 128;
    v.clamp(16, 240) as u8
}

/// Convert packed BGRA8888 pixels to YUYV (4:2:2 packed, ITU-R BT.601 limited range).
///
/// Requires `width >= 2`, even `width`, `height >= 1`, and `src_stride >= width * 4`.
pub fn bgra_to_yuyv(
    bgra: &[u8],
    width: usize,
    height: usize,
    src_stride: usize,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    if width < 2 || !width.is_multiple_of(2) || height == 0 {
        return Err(CameraError::InvalidArgument(
            "bgra_to_yuyv requires even width >= 2 and height >= 1".to_string(),
        ));
    }
    let min_stride = width
        .checked_mul(4)
        .ok_or_else(|| CameraError::InvalidArgument("stride overflow".to_string()))?;
    if src_stride < min_stride {
        return Err(CameraError::InvalidArgument(
            "src_stride smaller than width * 4".to_string(),
        ));
    }
    let needed = src_stride
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("source buffer overflow".to_string()))?;
    if bgra.len() < needed {
        return Err(CameraError::InvalidArgument(
            "source BGRA buffer shorter than src_stride * height".to_string(),
        ));
    }
    let out_len = width
        .checked_mul(2)
        .and_then(|v| v.checked_mul(height))
        .ok_or_else(|| CameraError::InvalidArgument("YUYV output size overflow".to_string()))?;
    dst.clear();
    dst.reserve(out_len);

    for row in 0..height {
        let row_start = row * src_stride;
        let row_slice = &bgra[row_start..row_start + min_stride];
        for pair in row_slice.chunks_exact(8) {
            let b0 = i32::from(pair[0]);
            let g0 = i32::from(pair[1]);
            let r0 = i32::from(pair[2]);
            let b1 = i32::from(pair[4]);
            let g1 = i32::from(pair[5]);
            let r1 = i32::from(pair[6]);

            let y0 = rgb_to_y_bt601(r0, g0, b0);
            let y1 = rgb_to_y_bt601(r1, g1, b1);
            let r_avg = (r0 + r1 + 1) >> 1;
            let g_avg = (g0 + g1 + 1) >> 1;
            let b_avg = (b0 + b1 + 1) >> 1;
            let u = rgb_to_u_bt601(r_avg, g_avg, b_avg);
            let v = rgb_to_v_bt601(r_avg, g_avg, b_avg);

            dst.push(y0);
            dst.push(u);
            dst.push(y1);
            dst.push(v);
        }
    }
    Ok(())
}

/// Convert packed BGRA8888 pixels to NV12 (4:2:0 semi-planar Y + interleaved UV, BT.601).
///
/// Requires even `width >= 2`, even `height >= 2`, and `src_stride >= width * 4`.
pub fn bgra_to_nv12(
    bgra: &[u8],
    width: usize,
    height: usize,
    src_stride: usize,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    if width < 2 || !width.is_multiple_of(2) || height < 2 || !height.is_multiple_of(2) {
        return Err(CameraError::InvalidArgument(
            "bgra_to_nv12 requires even width >= 2 and even height >= 2".to_string(),
        ));
    }
    let min_stride = width
        .checked_mul(4)
        .ok_or_else(|| CameraError::InvalidArgument("stride overflow".to_string()))?;
    if src_stride < min_stride {
        return Err(CameraError::InvalidArgument(
            "src_stride smaller than width * 4".to_string(),
        ));
    }
    let needed = src_stride
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("source buffer overflow".to_string()))?;
    if bgra.len() < needed {
        return Err(CameraError::InvalidArgument(
            "source BGRA buffer shorter than src_stride * height".to_string(),
        ));
    }
    let y_len = width
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 Y plane overflow".to_string()))?;
    let uv_len = y_len / 2;
    let total = y_len
        .checked_add(uv_len)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 total size overflow".to_string()))?;

    dst.clear();
    dst.resize(total, 0);
    let (y_plane, uv_plane) = dst.split_at_mut(y_len);

    // Fill Y plane row-by-row.
    for row in 0..height {
        let row_src = &bgra[row * src_stride..row * src_stride + min_stride];
        let row_dst = &mut y_plane[row * width..(row + 1) * width];
        for (px, out_y) in row_src.chunks_exact(4).zip(row_dst.iter_mut()) {
            *out_y = rgb_to_y_bt601(i32::from(px[2]), i32::from(px[1]), i32::from(px[0]));
        }
    }

    // Fill interleaved UV plane over 2x2 blocks.
    for by in 0..(height / 2) {
        let r0_off = (by * 2) * src_stride;
        let r1_off = (by * 2 + 1) * src_stride;
        let row0 = &bgra[r0_off..r0_off + min_stride];
        let row1 = &bgra[r1_off..r1_off + min_stride];
        let uv_row = &mut uv_plane[by * width..(by + 1) * width];
        for bx in 0..(width / 2) {
            let i0 = bx * 8;
            let b_sum = i32::from(row0[i0])
                + i32::from(row0[i0 + 4])
                + i32::from(row1[i0])
                + i32::from(row1[i0 + 4]);
            let g_sum = i32::from(row0[i0 + 1])
                + i32::from(row0[i0 + 5])
                + i32::from(row1[i0 + 1])
                + i32::from(row1[i0 + 5]);
            let r_sum = i32::from(row0[i0 + 2])
                + i32::from(row0[i0 + 6])
                + i32::from(row1[i0 + 2])
                + i32::from(row1[i0 + 6]);
            let r_avg = (r_sum + 2) >> 2;
            let g_avg = (g_sum + 2) >> 2;
            let b_avg = (b_sum + 2) >> 2;
            uv_row[bx * 2] = rgb_to_u_bt601(r_avg, g_avg, b_avg);
            uv_row[bx * 2 + 1] = rgb_to_v_bt601(r_avg, g_avg, b_avg);
        }
    }
    Ok(())
}

/// Convert packed BGRA8888 pixels to tightly packed RGB24.
pub fn bgra_to_rgb24(
    bgra: &[u8],
    width: usize,
    height: usize,
    src_stride: usize,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    if width == 0 || height == 0 {
        return Err(CameraError::InvalidArgument(
            "bgra_to_rgb24 requires width >= 1 and height >= 1".to_string(),
        ));
    }
    let min_stride = width
        .checked_mul(4)
        .ok_or_else(|| CameraError::InvalidArgument("stride overflow".to_string()))?;
    if src_stride < min_stride {
        return Err(CameraError::InvalidArgument(
            "src_stride smaller than width * 4".to_string(),
        ));
    }
    let needed = src_stride
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("source buffer overflow".to_string()))?;
    if bgra.len() < needed {
        return Err(CameraError::InvalidArgument(
            "source BGRA buffer shorter than src_stride * height".to_string(),
        ));
    }
    let out_len = width
        .checked_mul(3)
        .and_then(|v| v.checked_mul(height))
        .ok_or_else(|| CameraError::InvalidArgument("RGB24 size overflow".to_string()))?;
    dst.clear();
    dst.reserve(out_len);

    for row in 0..height {
        let row_slice = &bgra[row * src_stride..row * src_stride + min_stride];
        for px in row_slice.chunks_exact(4) {
            dst.push(px[2]);
            dst.push(px[1]);
            dst.push(px[0]);
        }
    }
    Ok(())
}

/// Convert NV12 (4:2:0 semi-planar) to YUYV (4:2:2 packed).
pub fn nv12_to_yuyv(
    nv12: &[u8],
    width: usize,
    height: usize,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    if width < 2 || !width.is_multiple_of(2) || height < 2 || !height.is_multiple_of(2) {
        return Err(CameraError::InvalidArgument(
            "nv12_to_yuyv requires even width >= 2 and even height >= 2".to_string(),
        ));
    }
    let y_len = width
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 Y overflow".to_string()))?;
    let total = y_len
        .checked_add(y_len / 2)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 total overflow".to_string()))?;
    if nv12.len() < total {
        return Err(CameraError::InvalidArgument(
            "source NV12 buffer shorter than width * height * 3 / 2".to_string(),
        ));
    }
    let (y_plane, uv_plane) = nv12.split_at(y_len);
    dst.clear();
    dst.reserve(width * height * 2);

    for row in 0..height {
        let y_row = &y_plane[row * width..(row + 1) * width];
        let uv_row = &uv_plane[(row / 2) * width..(row / 2 + 1) * width];
        for x in (0..width).step_by(2) {
            dst.push(y_row[x]);
            dst.push(uv_row[x]);
            dst.push(y_row[x + 1]);
            dst.push(uv_row[x + 1]);
        }
    }
    Ok(())
}

/// Convert NV12 (4:2:0 semi-planar BT.601) to RGB24.
pub fn nv12_to_rgb24(
    nv12: &[u8],
    width: usize,
    height: usize,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    if width < 2 || !width.is_multiple_of(2) || height < 2 || !height.is_multiple_of(2) {
        return Err(CameraError::InvalidArgument(
            "nv12_to_rgb24 requires even width >= 2 and even height >= 2".to_string(),
        ));
    }
    let y_len = width
        .checked_mul(height)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 Y overflow".to_string()))?;
    let total = y_len
        .checked_add(y_len / 2)
        .ok_or_else(|| CameraError::InvalidArgument("NV12 total overflow".to_string()))?;
    if nv12.len() < total {
        return Err(CameraError::InvalidArgument(
            "source NV12 buffer shorter than width * height * 3 / 2".to_string(),
        ));
    }
    let (y_plane, uv_plane) = nv12.split_at(y_len);
    dst.clear();
    dst.reserve(width * height * 3);

    for row in 0..height {
        let y_row = &y_plane[row * width..(row + 1) * width];
        let uv_row = &uv_plane[(row / 2) * width..(row / 2 + 1) * width];
        for x in 0..width {
            let c = i32::from(y_row[x]) - 16;
            let d = i32::from(uv_row[x & !1]) - 128;
            let e = i32::from(uv_row[(x & !1) + 1]) - 128;
            let r = ((298 * c + 409 * e + 128) >> 8).clamp(0, 255) as u8;
            let g = ((298 * c - 100 * d - 208 * e + 128) >> 8).clamp(0, 255) as u8;
            let b = ((298 * c + 516 * d + 128) >> 8).clamp(0, 255) as u8;
            dst.push(r);
            dst.push(g);
            dst.push(b);
        }
    }
    Ok(())
}

/// Convert a raw frame from `src_fmt` into `dst_fmt` (fast path when formats match).
pub fn convert_camera_frame(
    src: &[u8],
    width: u32,
    height: u32,
    src_stride: u32,
    src_fmt: CameraPixelFormat,
    dst_fmt: CameraPixelFormat,
    dst: &mut Vec<u8>,
) -> Result<(), CameraError> {
    let w = width as usize;
    let h = height as usize;
    let s = src_stride as usize;
    if src_fmt == dst_fmt {
        let expected = dst_fmt
            .frame_bytes(width, height)
            .ok_or_else(|| CameraError::InvalidArgument("frame size overflow".to_string()))?;
        let dst_row = dst_fmt
            .bytes_per_line(width)
            .ok_or_else(|| CameraError::InvalidArgument("stride overflow".to_string()))?
            as usize;
        dst.clear();
        if dst_fmt == CameraPixelFormat::Nv12 || dst_fmt == CameraPixelFormat::Mjpeg || s == dst_row
        {
            if src.len() < expected {
                return Err(CameraError::InvalidArgument(
                    "source buffer shorter than expected frame size".to_string(),
                ));
            }
            dst.extend_from_slice(&src[..expected]);
        } else {
            let needed = s
                .checked_mul(h)
                .ok_or_else(|| CameraError::InvalidArgument("source size overflow".to_string()))?;
            if s < dst_row || src.len() < needed {
                return Err(CameraError::InvalidArgument(
                    "source stride/length invalid".to_string(),
                ));
            }
            dst.reserve(expected);
            for row in 0..h {
                dst.extend_from_slice(&src[row * s..row * s + dst_row]);
            }
        }
        return Ok(());
    }

    match (src_fmt, dst_fmt) {
        (CameraPixelFormat::Bgra32, CameraPixelFormat::Yuyv) => bgra_to_yuyv(src, w, h, s, dst),
        (CameraPixelFormat::Bgra32, CameraPixelFormat::Nv12) => bgra_to_nv12(src, w, h, s, dst),
        (CameraPixelFormat::Bgra32, CameraPixelFormat::Rgb24) => bgra_to_rgb24(src, w, h, s, dst),
        (CameraPixelFormat::Nv12, CameraPixelFormat::Yuyv) => nv12_to_yuyv(src, w, h, dst),
        (CameraPixelFormat::Nv12, CameraPixelFormat::Rgb24) => nv12_to_rgb24(src, w, h, dst),
        _ => Err(CameraError::InvalidArgument(format!(
            "unsupported camera format conversion: {} -> {}",
            src_fmt.as_str(),
            dst_fmt.as_str()
        ))),
    }
}

// -------------------------------------------------- CameraBackend trait ---

/// Active handle to a running camera capture stream; dropping stops the stream.
pub struct CameraStreamHandle {
    pub info: CameraSessionInfo,
    reader: CameraShmReader,
    stop_fn: Option<Box<dyn FnOnce() + Send>>,
}

impl CameraStreamHandle {
    pub fn new(
        info: CameraSessionInfo,
        reader: CameraShmReader,
        stop_fn: Box<dyn FnOnce() + Send>,
    ) -> Self {
        Self {
            info,
            reader,
            stop_fn: Some(stop_fn),
        }
    }

    pub fn info(&self) -> &CameraSessionInfo {
        &self.info
    }

    pub fn reader(&self) -> &CameraShmReader {
        &self.reader
    }

    pub fn read_latest_frame(&self, dst: &mut Vec<u8>) -> io::Result<Option<CameraFrameHeader>> {
        self.reader.read_latest_frame(dst)
    }

    pub fn read_frame_if_newer(
        &self,
        last_seq: u64,
        dst: &mut Vec<u8>,
    ) -> io::Result<Option<CameraFrameHeader>> {
        self.reader.read_frame_if_newer(last_seq, dst)
    }

    pub fn stop(mut self) {
        if let Some(stop) = self.stop_fn.take() {
            stop();
        }
    }
}

impl Drop for CameraStreamHandle {
    fn drop(&mut self) {
        if let Some(stop) = self.stop_fn.take() {
            stop();
        }
    }
}

/// Abstract camera capture backend implemented by [`MockCameraBackend`] and [`SidecarCameraBackend`].
pub trait CameraBackend: Send + Sync {
    fn permission_state(&self) -> TccPermissionState;
    fn list_devices(&self) -> Result<Vec<CameraDevice>, CameraError>;
    fn start_stream(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraStreamHandle, CameraError>;
}

// -------------------------------------------------- MockCameraBackend ---

struct MockActiveStream {
    ring: CameraShmRing,
    width: u32,
    height: u32,
    fps: u32,
}

/// Deterministic in-memory + real `0600` SHM camera backend for unit/integration tests
/// and non-macOS development.
pub struct MockCameraBackend {
    permission: Mutex<TccPermissionState>,
    devices: Mutex<Vec<CameraDevice>>,
    streams: Arc<Mutex<HashMap<String, MockActiveStream>>>,
    next_session: AtomicU64,
}

impl MockCameraBackend {
    pub fn with_sample_camera() -> Self {
        Self {
            permission: Mutex::new(TccPermissionState::Granted),
            devices: Mutex::new(vec![CameraDevice::new(
                "mock-facetime-hd",
                "FaceTime HD Camera",
                CameraPosition::Front,
                1280,
                720,
                30,
            )]),
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_session: AtomicU64::new(1),
        }
    }

    pub fn with_devices(devices: Vec<CameraDevice>, permission: TccPermissionState) -> Self {
        Self {
            permission: Mutex::new(permission),
            devices: Mutex::new(devices),
            streams: Arc::new(Mutex::new(HashMap::new())),
            next_session: AtomicU64::new(1),
        }
    }

    pub fn set_permission(&self, state: TccPermissionState) {
        *self.permission.lock().unwrap_or_else(|e| e.into_inner()) = state;
    }

    pub fn active_stream_count(&self) -> usize {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Push a custom BGRA test frame into an active mock session.
    pub fn push_bgra_frame(&self, session_id: &str, bgra: &[u8]) -> Result<CameraFrameHeader, CameraError> {
        let mut streams = self.streams.lock().unwrap_or_else(|e| e.into_inner());
        let stream = streams
            .get_mut(session_id)
            .ok_or_else(|| CameraError::NotFound(format!("session {session_id} not active")))?;
        let stride = stream.width.saturating_mul(4);
        stream
            .ring
            .write_frame_slice(
                stream.width,
                stream.height,
                stride,
                CameraPixelFormat::Bgra32,
                monotonic_timestamp_ns(),
                bgra,
            )
            .map_err(CameraError::from)
    }

    /// Start a raw sidecar-style mock session (returning `CameraSessionInfo`) without
    /// consuming the ring via a `CameraStreamHandle`. Used by `MockHelperProvider`.
    pub fn start_session_raw(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraSessionInfo, CameraStartError> {
        let perm = *self.permission.lock().unwrap_or_else(|e| e.into_inner());
        if !perm.is_granted() {
            return Err(CameraStartError::permission_denied(
                "mock camera permission not granted",
            ));
        }
        let dev = {
            let devs = self.devices.lock().unwrap_or_else(|e| e.into_inner());
            if device_id.is_empty() {
                devs.first().cloned()
            } else {
                devs.iter().find(|d| d.id == device_id).cloned()
            }
        }
        .ok_or_else(|| CameraStartError::not_found(format!("unknown camera device: {device_id}")))?;

        let w = if width == 0 { dev.width } else { width }
            .clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM)
            & !1;
        let h = if height == 0 { dev.height } else { height }
            .clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM)
            & !1;
        let f = if fps == 0 { dev.fps } else { fps }.clamp(1, 60);

        let mut ring = CameraShmRing::create(&dev.id, w, h)
            .map_err(|e| CameraStartError::failed(format!("create camera shm: {e}")))?;

        // Publish an initial deterministic BGRA color-bar test frame so consumers
        // immediately observe valid pixels without polling timers (0% idle CPU).
        let stride = w.saturating_mul(4);
        let mut frame = vec![0u8; (stride as usize).saturating_mul(h as usize)];
        for y in 0..(h as usize) {
            for x in 0..(w as usize) {
                let off = y * (stride as usize) + x * 4;
                frame[off] = ((x * 255) / (w as usize).max(1)) as u8; // B
                frame[off + 1] = ((y * 255) / (h as usize).max(1)) as u8; // G
                frame[off + 2] = 0xC0; // R
                frame[off + 3] = 0xFF; // A
            }
        }
        ring.write_frame_slice(
            w,
            h,
            stride,
            CameraPixelFormat::Bgra32,
            monotonic_timestamp_ns(),
            &frame,
        )
        .map_err(|e| CameraStartError::failed(format!("write initial mock frame: {e}")))?;

        let sid = format!(
            "mock-cam-{}",
            self.next_session.fetch_add(1, Ordering::SeqCst)
        );
        let info = CameraSessionInfo {
            session_id: sid.clone(),
            device_id: dev.id,
            shm_path: ring.path_str(),
            width: w,
            height: h,
            fps: f,
            pixel_format: CameraPixelFormat::Bgra32,
            slots: ring.slots(),
            slot_bytes: ring.slot_bytes(),
        };
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                sid,
                MockActiveStream {
                    ring,
                    width: w,
                    height: h,
                    fps: f,
                },
            );
        Ok(info)
    }

    pub fn stop_session_raw(&self, session_id: &str) {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(session_id);
    }

    pub fn stream_fps(&self, session_id: &str) -> Option<u32> {
        self.streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(session_id)
            .map(|s| s.fps)
    }
}

impl CameraBackend for MockCameraBackend {
    fn permission_state(&self) -> TccPermissionState {
        *self.permission.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn list_devices(&self) -> Result<Vec<CameraDevice>, CameraError> {
        Ok(self.devices.lock().unwrap_or_else(|e| e.into_inner()).clone())
    }

    fn start_stream(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraStreamHandle, CameraError> {
        let info = self.start_session_raw(device_id, width, height, fps)?;
        let reader = CameraShmReader::open(Path::new(&info.shm_path))?;
        let streams = Arc::clone(&self.streams);
        let sid = info.session_id.clone();
        Ok(CameraStreamHandle::new(
            info,
            reader,
            Box::new(move || {
                streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
            }),
        ))
    }
}

// -------------------------------------------------- SidecarCameraBackend ---

/// [`CameraBackend`] that talks to `WaycomposeHardwareHelper.app` over the
/// peer-UID-authenticated `0600` `hw-sidecar.sock`, with optional fallback backend.
pub struct SidecarCameraBackend<F: CameraBackend> {
    client: Arc<HwSidecarClient>,
    fallback: Option<Arc<F>>,
}

impl<F: CameraBackend> SidecarCameraBackend<F> {
    pub fn new(client: Arc<HwSidecarClient>, fallback: Option<Arc<F>>) -> Self {
        Self { client, fallback }
    }
}

impl<F: CameraBackend> CameraBackend for SidecarCameraBackend<F> {
    fn permission_state(&self) -> TccPermissionState {
        match self.client.camera_permission() {
            Ok(state) => state,
            Err(_) => self
                .fallback
                .as_ref()
                .map_or(TccPermissionState::Unknown, |fb| fb.permission_state()),
        }
    }

    fn list_devices(&self) -> Result<Vec<CameraDevice>, CameraError> {
        match self.client.camera_list() {
            Ok(devs) => Ok(devs),
            Err(err) => {
                if let Some(ref fb) = self.fallback {
                    fb.list_devices()
                } else {
                    Err(CameraError::from(err))
                }
            }
        }
    }

    fn start_stream(
        &self,
        device_id: &str,
        width: u32,
        height: u32,
        fps: u32,
    ) -> Result<CameraStreamHandle, CameraError> {
        match self.client.camera_start(device_id, width, height, fps) {
            Ok((info, guard)) => {
                let reader = CameraShmReader::open(Path::new(&info.shm_path))?;
                let guard_slot: Mutex<Option<CameraSubscriptionGuard>> = Mutex::new(Some(guard));
                Ok(CameraStreamHandle::new(
                    info,
                    reader,
                    Box::new(move || {
                        if let Ok(mut g) = guard_slot.lock() {
                            *g = None;
                        }
                    }),
                ))
            }
            Err(err) => {
                if err.kind() == io::ErrorKind::PermissionDenied {
                    return Err(CameraError::PermissionDenied(err.to_string()));
                }
                if let Some(ref fb) = self.fallback {
                    fb.start_stream(device_id, width, height, fps)
                } else {
                    Err(CameraError::from(err))
                }
            }
        }
    }
}

// -------------------------------------------------- V4L2 virtual device ---

/// Linux V4L2 ioctl error with POSIX `errno`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V4l2Error {
    pub errno: i32,
    pub message: String,
}

impl V4l2Error {
    pub fn new(errno: i32, msg: impl Into<String>) -> Self {
        Self {
            errno,
            message: msg.into(),
        }
    }
}

impl fmt::Display for V4l2Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "V4L2 errno {}: {}", self.errno, self.message)
    }
}

impl std::error::Error for V4l2Error {}

impl From<CameraError> for V4l2Error {
    fn from(err: CameraError) -> Self {
        let errno = match err {
            CameraError::PermissionDenied(_) => libc::EACCES,
            CameraError::NotFound(_) => libc::ENODEV,
            CameraError::InvalidArgument(_) => libc::EINVAL,
            CameraError::Busy(_) => libc::EBUSY,
            CameraError::Unavailable(_) | CameraError::Io(_) => libc::EIO,
        };
        Self::new(errno, err.to_string())
    }
}

/// Rust representation of `struct v4l2_capability`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V4l2Capability {
    pub driver: String,
    pub card: String,
    pub bus_info: String,
    pub version: u32,
    pub capabilities: u32,
    pub device_caps: u32,
}

/// Rust representation of `struct v4l2_fmtdesc`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct V4l2FmtDesc {
    pub index: u32,
    pub buf_type: u32,
    pub flags: u32,
    pub description: String,
    pub pixelformat: u32,
}

/// Rust representation of `struct v4l2_pix_format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2PixFormat {
    pub width: u32,
    pub height: u32,
    pub pixelformat: u32,
    pub field: u32,
    pub bytesperline: u32,
    pub sizeimage: u32,
    pub colorspace: u32,
}

/// Rust representation of `struct v4l2_frmsizeenum` (discrete).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2FrmSizeEnum {
    pub index: u32,
    pub pixel_format: u32,
    pub frmsize_type: u32,
    pub width: u32,
    pub height: u32,
}

/// Rust representation of `struct v4l2_frmivalenum` (discrete).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2FrmIvalEnum {
    pub index: u32,
    pub pixel_format: u32,
    pub width: u32,
    pub height: u32,
    pub frmival_type: u32,
    pub numerator: u32,
    pub denominator: u32,
}

/// Rust representation of `struct v4l2_requestbuffers`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2RequestBuffers {
    pub count: u32,
    pub buf_type: u32,
    pub memory: u32,
}

/// Rust representation of `struct v4l2_buffer`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct V4l2Buffer {
    pub index: u32,
    pub buf_type: u32,
    pub bytesused: u32,
    pub flags: u32,
    pub field: u32,
    pub timestamp_ns: u64,
    pub sequence: u32,
    pub memory: u32,
    pub offset: u32,
    pub length: u32,
}

#[derive(Clone, Debug)]
struct VirtualBufferSlot {
    index: u32,
    offset: u32,
    length: u32,
    bytesused: u32,
    flags: u32,
    timestamp_ns: u64,
    sequence: u32,
    data: Vec<u8>,
}

const SUPPORTED_V4L2_FORMATS: &[CameraPixelFormat] = &[
    CameraPixelFormat::Yuyv,
    CameraPixelFormat::Nv12,
    CameraPixelFormat::Rgb24,
    CameraPixelFormat::Bgra32,
];

const STANDARD_DISCRETE_SIZES: &[(u32, u32)] = &[(640, 480), (1280, 720), (1920, 1080)];
const STANDARD_FPS_LIST: &[u32] = &[30, 15, 60];

/// Stateful virtual Linux V4L2 capture device ready to wire into `hl` `/dev/video0`.
///
/// Manages format negotiation, MMAP buffer queues, on-the-fly BGRA/NV12 -> YUYV/NV12/RGB24
/// conversion, and stream lifecycle (`VIDIOC_STREAMON` starts capture; `VIDIOC_STREAMOFF`
/// or `Drop` tears it down so the macOS green camera LED turns off immediately).
pub struct V4l2VirtualDevice<B: CameraBackend> {
    backend: Arc<B>,
    device_id: String,
    card_name: String,
    native_width: u32,
    native_height: u32,
    native_fps: u32,
    format: V4l2PixFormat,
    fps: u32,
    buffers: Vec<VirtualBufferSlot>,
    queued: VecDeque<u32>,
    streaming: bool,
    active_stream: Option<CameraStreamHandle>,
    last_shm_seq: u64,
    v4l2_seq: u32,
    raw_scratch: Vec<u8>,
}

impl<B: CameraBackend> V4l2VirtualDevice<B> {
    /// Open a virtual `/dev/video0` bound to `device_id` (or the default camera if empty).
    pub fn open(backend: Arc<B>, device_id: &str) -> Result<Self, V4l2Error> {
        let devices = backend.list_devices().unwrap_or_default();
        let selected = if device_id.is_empty() {
            devices.first().cloned()
        } else {
            devices.iter().find(|d| d.id == device_id).cloned()
        };
        let (resolved_id, card_name, native_w, native_h, native_fps) = match selected {
            Some(dev) => (
                dev.id,
                dev.name,
                dev.width.clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM) & !1,
                dev.height.clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM) & !1,
                dev.fps.clamp(1, 60),
            ),
            None if device_id.is_empty() => (
                String::new(),
                "Waycompose Virtual Camera".to_string(),
                1280,
                720,
                30,
            ),
            None => {
                return Err(V4l2Error::new(
                    libc::ENODEV,
                    format!("camera device not found: {device_id}"),
                ));
            }
        };
        let format = Self::build_pix_format(native_w, native_h, CameraPixelFormat::Yuyv);
        Ok(Self {
            backend,
            device_id: resolved_id,
            card_name,
            native_width: native_w,
            native_height: native_h,
            native_fps,
            format,
            fps: native_fps,
            buffers: Vec::new(),
            queued: VecDeque::new(),
            streaming: false,
            active_stream: None,
            last_shm_seq: 0,
            v4l2_seq: 0,
            raw_scratch: Vec::new(),
        })
    }

    fn build_pix_format(width: u32, height: u32, fmt: CameraPixelFormat) -> V4l2PixFormat {
        let w = width.clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM) & !1;
        let h = height.clamp(MIN_CAMERA_DIM, MAX_CAMERA_DIM) & !1;
        let bytesperline = fmt.bytes_per_line(w).unwrap_or(w.saturating_mul(2));
        let sizeimage = fmt
            .frame_bytes(w, h)
            .and_then(|v| u32::try_from(v).ok())
            .unwrap_or_else(|| bytesperline.saturating_mul(h));
        V4l2PixFormat {
            width: w,
            height: h,
            pixelformat: fmt.fourcc(),
            field: V4L2_FIELD_NONE,
            bytesperline,
            sizeimage,
            colorspace: V4L2_COLORSPACE_SRGB,
        }
    }

    pub fn is_streaming(&self) -> bool {
        self.streaming
    }

    pub fn active_session_id(&self) -> Option<&str> {
        self.active_stream.as_ref().map(|s| s.info.session_id.as_str())
    }

    /// `VIDIOC_QUERYCAP`
    pub fn querycap(&self) -> V4l2Capability {
        V4l2Capability {
            driver: "waycompose-v4l2".to_string(),
            card: self.card_name.clone(),
            bus_info: "platform:waycompose-camera0".to_string(),
            version: (6 << 16) | (1 << 8),
            capabilities: V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING | V4L2_CAP_DEVICE_CAPS,
            device_caps: V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING,
        }
    }

    /// `VIDIOC_ENUM_FMT`
    pub fn enum_fmt(&self, index: u32, buf_type: u32) -> Result<V4l2FmtDesc, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        let fmt = SUPPORTED_V4L2_FORMATS
            .get(index as usize)
            .copied()
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "format index out of range"))?;
        Ok(V4l2FmtDesc {
            index,
            buf_type,
            flags: 0,
            description: fmt.description().to_string(),
            pixelformat: fmt.fourcc(),
        })
    }

    /// `VIDIOC_ENUM_FRAMESIZES`
    pub fn enum_framesizes(
        &self,
        index: u32,
        pixel_format: u32,
    ) -> Result<V4l2FrmSizeEnum, V4l2Error> {
        let Some(fmt) = CameraPixelFormat::from_fourcc(pixel_format) else {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported pixel_format"));
        };
        if !SUPPORTED_V4L2_FORMATS.contains(&fmt) {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported pixel_format"));
        }
        let mut sizes: Vec<(u32, u32)> = STANDARD_DISCRETE_SIZES.to_vec();
        if !sizes.contains(&(self.native_width, self.native_height)) {
            sizes.push((self.native_width, self.native_height));
        }
        let &(width, height) = sizes
            .get(index as usize)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "framesize index out of range"))?;
        Ok(V4l2FrmSizeEnum {
            index,
            pixel_format,
            frmsize_type: V4L2_FRMSIZE_TYPE_DISCRETE,
            width,
            height,
        })
    }

    /// `VIDIOC_ENUM_FRAMEINTERVALS`
    pub fn enum_frameintervals(
        &self,
        index: u32,
        pixel_format: u32,
        width: u32,
        height: u32,
    ) -> Result<V4l2FrmIvalEnum, V4l2Error> {
        let Some(fmt) = CameraPixelFormat::from_fourcc(pixel_format) else {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported pixel_format"));
        };
        if !SUPPORTED_V4L2_FORMATS.contains(&fmt) || width < MIN_CAMERA_DIM || height < MIN_CAMERA_DIM
        {
            return Err(V4l2Error::new(libc::EINVAL, "invalid framesize/format"));
        }
        let mut fps_list: Vec<u32> = STANDARD_FPS_LIST
            .iter()
            .copied()
            .filter(|&f| f <= self.native_fps.max(30))
            .collect();
        if !fps_list.contains(&self.native_fps) {
            fps_list.push(self.native_fps);
        }
        let &fps = fps_list
            .get(index as usize)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "frameinterval index out of range"))?;
        Ok(V4l2FrmIvalEnum {
            index,
            pixel_format,
            width,
            height,
            frmival_type: V4L2_FRMIVAL_TYPE_DISCRETE,
            numerator: 1,
            denominator: fps.max(1),
        })
    }

    /// `VIDIOC_G_FMT`
    pub fn g_fmt(&self, buf_type: u32) -> Result<V4l2PixFormat, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        Ok(self.format)
    }

    /// `VIDIOC_TRY_FMT`
    pub fn try_fmt(&self, buf_type: u32, req: V4l2PixFormat) -> Result<V4l2PixFormat, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        let chosen = CameraPixelFormat::from_fourcc(req.pixelformat)
            .filter(|f| SUPPORTED_V4L2_FORMATS.contains(f))
            .unwrap_or(CameraPixelFormat::Yuyv);
        let w = if req.width == 0 {
            self.format.width
        } else {
            req.width
        };
        let h = if req.height == 0 {
            self.format.height
        } else {
            req.height
        };
        Ok(Self::build_pix_format(w, h, chosen))
    }

    /// `VIDIOC_S_FMT`
    pub fn s_fmt(&mut self, buf_type: u32, req: V4l2PixFormat) -> Result<V4l2PixFormat, V4l2Error> {
        if self.streaming {
            return Err(V4l2Error::new(
                libc::EBUSY,
                "cannot change V4L2 format while streaming",
            ));
        }
        let negotiated = self.try_fmt(buf_type, req)?;
        self.format = negotiated;
        Ok(negotiated)
    }

    /// `VIDIOC_REQBUFS`
    pub fn reqbufs(&mut self, req: V4l2RequestBuffers) -> Result<V4l2RequestBuffers, V4l2Error> {
        if req.buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        if req.memory != V4L2_MEMORY_MMAP && req.memory != V4L2_MEMORY_USERPTR {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 memory type"));
        }
        if self.streaming {
            return Err(V4l2Error::new(
                libc::EBUSY,
                "cannot reallocate buffers while streaming",
            ));
        }
        let count = req.count.min(MAX_V4L2_BUFFERS);
        self.queued.clear();
        self.buffers.clear();
        let stride_align = align_up_page(self.format.sizeimage as usize).unwrap_or(4096) as u32;
        for idx in 0..count {
            self.buffers.push(VirtualBufferSlot {
                index: idx,
                offset: idx.saturating_mul(stride_align),
                length: self.format.sizeimage,
                bytesused: 0,
                flags: V4L2_BUF_FLAG_MAPPED,
                timestamp_ns: 0,
                sequence: 0,
                data: vec![0u8; self.format.sizeimage as usize],
            });
        }
        Ok(V4l2RequestBuffers {
            count,
            buf_type: req.buf_type,
            memory: req.memory,
        })
    }

    /// `VIDIOC_QUERYBUF`
    pub fn querybuf(&self, buf_type: u32, index: u32) -> Result<V4l2Buffer, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        let slot = self
            .buffers
            .get(index as usize)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "buffer index out of range"))?;
        Ok(V4l2Buffer {
            index: slot.index,
            buf_type,
            bytesused: slot.bytesused,
            flags: slot.flags,
            field: V4L2_FIELD_NONE,
            timestamp_ns: slot.timestamp_ns,
            sequence: slot.sequence,
            memory: V4L2_MEMORY_MMAP,
            offset: slot.offset,
            length: slot.length,
        })
    }

    /// `VIDIOC_QBUF`
    pub fn qbuf(&mut self, buf_type: u32, index: u32) -> Result<V4l2Buffer, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        let slot = self
            .buffers
            .get_mut(index as usize)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "buffer index out of range"))?;
        if (slot.flags & V4L2_BUF_FLAG_QUEUED) != 0 {
            return Err(V4l2Error::new(libc::EINVAL, "buffer already queued"));
        }
        slot.flags = (slot.flags & !V4L2_BUF_FLAG_DONE) | V4L2_BUF_FLAG_QUEUED;
        slot.bytesused = 0;
        self.queued.push_back(index);
        self.querybuf(buf_type, index)
    }

    /// `VIDIOC_STREAMON` — starts the underlying macOS AVFoundation / mock stream.
    pub fn streamon(&mut self, buf_type: u32) -> Result<(), V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        if self.buffers.is_empty() {
            return Err(V4l2Error::new(
                libc::EINVAL,
                "VIDIOC_REQBUFS must be called before VIDIOC_STREAMON",
            ));
        }
        if self.streaming {
            return Ok(());
        }
        let handle = self.backend.start_stream(
            &self.device_id,
            self.format.width,
            self.format.height,
            self.fps,
        )?;
        self.active_stream = Some(handle);
        self.streaming = true;
        self.last_shm_seq = 0;
        self.v4l2_seq = 0;
        Ok(())
    }

    /// `VIDIOC_DQBUF` — dequeues one filled buffer with the latest frame converted
    /// to the negotiated V4L2 pixel format.
    pub fn dqbuf(&mut self, buf_type: u32, nonblocking: bool) -> Result<V4l2Buffer, V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        if !self.streaming {
            return Err(V4l2Error::new(
                libc::EINVAL,
                "cannot DQBUF while not streaming",
            ));
        }
        let Some(index) = self.queued.front().copied() else {
            return Err(V4l2Error::new(libc::EAGAIN, "no queued buffers available"));
        };
        let Some(ref stream) = self.active_stream else {
            return Err(V4l2Error::new(libc::EIO, "missing active camera stream"));
        };

        let header = if nonblocking {
            stream
                .read_frame_if_newer(self.last_shm_seq, &mut self.raw_scratch)
                .map_err(|e| V4l2Error::new(libc::EIO, e.to_string()))?
        } else {
            stream
                .read_frame_if_newer(self.last_shm_seq, &mut self.raw_scratch)
                .map_err(|e| V4l2Error::new(libc::EIO, e.to_string()))?
                .or_else(|| {
                    stream
                        .read_latest_frame(&mut self.raw_scratch)
                        .ok()
                        .flatten()
                })
        };

        let Some(hdr) = header else {
            return Err(V4l2Error::new(libc::EAGAIN, "no camera frame ready"));
        };

        let src_fmt = CameraPixelFormat::from_fourcc(hdr.pixel_format)
            .ok_or_else(|| V4l2Error::new(libc::EIO, "unsupported shm pixel format"))?;
        let dst_fmt = CameraPixelFormat::from_fourcc(self.format.pixelformat)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "unsupported negotiated format"))?;

        let _ = self.queued.pop_front();
        let slot = self
            .buffers
            .get_mut(index as usize)
            .ok_or_else(|| V4l2Error::new(libc::EINVAL, "buffer index out of range"))?;

        convert_camera_frame(
            &self.raw_scratch,
            hdr.width,
            hdr.height,
            hdr.stride,
            src_fmt,
            dst_fmt,
            &mut slot.data,
        )?;
        let bytesused = u32::try_from(slot.data.len()).unwrap_or(u32::MAX);
        self.last_shm_seq = hdr.frame_seq;
        let seq = self.v4l2_seq;
        self.v4l2_seq = self.v4l2_seq.saturating_add(1);

        slot.bytesused = bytesused;
        slot.timestamp_ns = hdr.timestamp_ns;
        slot.sequence = seq;
        slot.flags = (slot.flags & !V4L2_BUF_FLAG_QUEUED)
            | V4L2_BUF_FLAG_DONE
            | V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;

        Ok(V4l2Buffer {
            index: slot.index,
            buf_type,
            bytesused: slot.bytesused,
            flags: slot.flags,
            field: V4L2_FIELD_NONE,
            timestamp_ns: slot.timestamp_ns,
            sequence: slot.sequence,
            memory: V4L2_MEMORY_MMAP,
            offset: slot.offset,
            length: slot.length.max(bytesused),
        })
    }

    /// Borrow the converted pixel payload of a buffer slot (models mmap'd `/dev/video0` buffer).
    pub fn buffer_bytes(&self, index: u32) -> Option<&[u8]> {
        self.buffers.get(index as usize).map(|b| b.data.as_slice())
    }

    /// `VIDIOC_STREAMOFF` — stops capture immediately (macOS green LED turns OFF).
    pub fn streamoff(&mut self, buf_type: u32) -> Result<(), V4l2Error> {
        if buf_type != V4L2_BUF_TYPE_VIDEO_CAPTURE {
            return Err(V4l2Error::new(libc::EINVAL, "unsupported v4l2 buf_type"));
        }
        self.active_stream = None;
        self.streaming = false;
        self.queued.clear();
        for slot in &mut self.buffers {
            slot.flags &= !(V4L2_BUF_FLAG_QUEUED | V4L2_BUF_FLAG_DONE);
            slot.bytesused = 0;
        }
        Ok(())
    }
}

impl<B: CameraBackend> Drop for V4l2VirtualDevice<B> {
    fn drop(&mut self) {
        let _ = self.streamoff(V4L2_BUF_TYPE_VIDEO_CAPTURE);
    }
}

// -------------------------------------------------- Virtual V4L2 host socket ---

fn json_escape(s: &str) -> String {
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

pub fn encode_camera_device_json(dev: &CameraDevice) -> String {
    format!(
        "{{\"id\":{},\"name\":{},\"position\":{},\"width\":{},\"height\":{},\"fps\":{}}}",
        json_escape(&dev.id),
        json_escape(&dev.name),
        json_escape(dev.position.as_str()),
        dev.width,
        dev.height,
        dev.fps,
    )
}

pub fn decode_camera_device_json(val: &JsonValue) -> Option<CameraDevice> {
    let id = val.get("id")?.as_str()?.to_string();
    let name = val
        .get("name")
        .and_then(JsonValue::as_str)
        .unwrap_or(&id)
        .to_string();
    let position = val
        .get("position")
        .and_then(JsonValue::as_str)
        .map(CameraPosition::parse)
        .unwrap_or(CameraPosition::Unspecified);
    let width = val
        .get("width")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(1280);
    let height = val
        .get("height")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(720);
    let fps = val
        .get("fps")
        .and_then(JsonValue::as_i64)
        .and_then(|v| u32::try_from(v).ok())
        .unwrap_or(30);
    Some(CameraDevice {
        id,
        name,
        position,
        width,
        height,
        fps,
    })
}

fn verify_same_uid(stream: &UnixStream) -> io::Result<()> {
    let uid = peer_uid(stream.as_raw_fd())?;
    // SAFETY: `geteuid` has no preconditions and is thread-safe.
    let self_uid = unsafe { libc::geteuid() };
    if uid != self_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("camera v4l2 peer uid {uid} != euid {self_uid}"),
        ));
    }
    Ok(())
}

/// Bind a `0600` peer-UID-authenticated Unix socket for the virtual V4L2 host service.
pub fn bind_v4l2_socket(path: &Path) -> io::Result<UnixListener> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    let _ = std::fs::remove_file(path);
    let listener = UnixListener::bind(path)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}

/// Handle one peer-UID-authenticated virtual V4L2 control connection.
///
/// Protocol (JSON-lines):
/// - `{"op":"list_devices"}` -> `{"ok":true,"devices":[...]}`
/// - `{"op":"querycap","device_id":"..."}` -> `{"ok":true,"driver":...,"card":...,"capabilities":...}`
/// - `{"op":"s_fmt","width":W,"height":H,"pixelformat":"YUYV"}` -> `{"ok":true,"width":...,"height":...,"bytesperline":...,"sizeimage":...}`
/// - `{"op":"stream_on","device_id":"...","width":W,"height":H,"fps":F}` -> `{"ok":true,"session_id":...,"shm_path":...}`
/// - `{"op":"stream_off"}` -> `{"ok":true}`
///
/// Dropping/closing the socket automatically tears down the active camera stream.
pub fn handle_v4l2_connection<B: CameraBackend>(stream: UnixStream, backend: Arc<B>) {
    if verify_same_uid(&stream).is_err() {
        return;
    }
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(stream);
    let mut device: Option<V4l2VirtualDevice<B>> = None;
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let reply = match mini_json::parse(trimmed) {
            Some(req) => dispatch_v4l2_request(&req, &backend, &mut device),
            None => "{\"ok\":false,\"error\":\"invalid json\"}".to_string(),
        };
        if writer.write_all(reply.as_bytes()).is_err()
            || writer.write_all(b"\n").is_err()
            || writer.flush().is_err()
        {
            break;
        }
    }
    // Dropping `device` guarantees `VIDIOC_STREAMOFF` runs on client disconnect.
    drop(device);
}

fn dispatch_v4l2_request<B: CameraBackend>(
    req: &JsonValue,
    backend: &Arc<B>,
    device: &mut Option<V4l2VirtualDevice<B>>,
) -> String {
    let Some(op) = req.get("op").and_then(JsonValue::as_str) else {
        return "{\"ok\":false,\"error\":\"missing op\"}".to_string();
    };
    match op {
        "list_devices" => match backend.list_devices() {
            Ok(devs) => {
                let mut arr = String::from("[");
                for (i, d) in devs.iter().enumerate() {
                    if i > 0 {
                        arr.push(',');
                    }
                    arr.push_str(&encode_camera_device_json(d));
                }
                arr.push(']');
                format!("{{\"ok\":true,\"devices\":{arr}}}")
            }
            Err(e) => format!("{{\"ok\":false,\"error\":{}}}", json_escape(&e.to_string())),
        },
        "querycap" => {
            let dev_id = req
                .get("device_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if device.is_none() {
                match V4l2VirtualDevice::open(Arc::clone(backend), dev_id) {
                    Ok(d) => *device = Some(d),
                    Err(e) => {
                        return format!(
                            "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                            e.errno,
                            json_escape(&e.message)
                        );
                    }
                }
            }
            if let Some(ref d) = *device {
                let cap = d.querycap();
                format!(
                    "{{\"ok\":true,\"driver\":{},\"card\":{},\"bus_info\":{},\"capabilities\":{},\"device_caps\":{}}}",
                    json_escape(&cap.driver),
                    json_escape(&cap.card),
                    json_escape(&cap.bus_info),
                    cap.capabilities,
                    cap.device_caps,
                )
            } else {
                "{\"ok\":false,\"error\":\"device unavailable\"}".to_string()
            }
        }
        "s_fmt" => {
            if device.is_none() {
                let dev_id = req
                    .get("device_id")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("");
                match V4l2VirtualDevice::open(Arc::clone(backend), dev_id) {
                    Ok(d) => *device = Some(d),
                    Err(e) => {
                        return format!(
                            "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                            e.errno,
                            json_escape(&e.message)
                        );
                    }
                }
            }
            let width = req
                .get("width")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(1280);
            let height = req
                .get("height")
                .and_then(JsonValue::as_i64)
                .and_then(|v| u32::try_from(v).ok())
                .unwrap_or(720);
            let pixfmt = req
                .get("pixelformat")
                .and_then(JsonValue::as_str)
                .and_then(CameraPixelFormat::parse)
                .unwrap_or(CameraPixelFormat::Yuyv);
            let Some(ref mut d) = *device else {
                return "{\"ok\":false,\"error\":\"device unavailable\"}".to_string();
            };
            let req_fmt = V4l2VirtualDevice::<B>::build_pix_format(width, height, pixfmt);
            match d.s_fmt(V4L2_BUF_TYPE_VIDEO_CAPTURE, req_fmt) {
                Ok(fmt) => format!(
                    "{{\"ok\":true,\"width\":{},\"height\":{},\"pixelformat\":{},\"bytesperline\":{},\"sizeimage\":{}}}",
                    fmt.width, fmt.height, fmt.pixelformat, fmt.bytesperline, fmt.sizeimage,
                ),
                Err(e) => format!(
                    "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                    e.errno,
                    json_escape(&e.message)
                ),
            }
        }
        "stream_on" => {
            let dev_id = req
                .get("device_id")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if device.is_none() {
                match V4l2VirtualDevice::open(Arc::clone(backend), dev_id) {
                    Ok(d) => *device = Some(d),
                    Err(e) => {
                        return format!(
                            "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                            e.errno,
                            json_escape(&e.message)
                        );
                    }
                }
            }
            let Some(ref mut d) = *device else {
                return "{\"ok\":false,\"error\":\"device unavailable\"}".to_string();
            };
            if d.buffers.is_empty()
                && let Err(e) = d.reqbufs(V4l2RequestBuffers {
                    count: 2,
                    buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
                    memory: V4L2_MEMORY_MMAP,
                })
            {
                return format!(
                    "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                    e.errno,
                    json_escape(&e.message)
                );
            }
            match d.streamon(V4L2_BUF_TYPE_VIDEO_CAPTURE) {
                Ok(()) => {
                    let (sid, shm_path) = d
                        .active_stream
                        .as_ref()
                        .map_or(("", ""), |s| (s.info.session_id.as_str(), s.info.shm_path.as_str()));
                    format!(
                        "{{\"ok\":true,\"session_id\":{},\"shm_path\":{}}}",
                        json_escape(sid),
                        json_escape(shm_path),
                    )
                }
                Err(e) => format!(
                    "{{\"ok\":false,\"errno\":{},\"error\":{}}}",
                    e.errno,
                    json_escape(&e.message)
                ),
            }
        }
        "stream_off" => {
            if let Some(ref mut d) = *device {
                let _ = d.streamoff(V4L2_BUF_TYPE_VIDEO_CAPTURE);
            }
            "{\"ok\":true}".to_string()
        }
        other => format!(
            "{{\"ok\":false,\"error\":{}}}",
            json_escape(&format!("unknown v4l2 op: {other}"))
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread;

    #[test]
    fn bgra_to_yuyv_exact_bt601_color_math() {
        // 4x1 BGRA pixels: Black, White, Pure Red, Pure Blue
        // BGRA byte order: [B, G, R, A]
        let bgra: Vec<u8> = vec![
            0, 0, 0, 255, // Black
            255, 255, 255, 255, // White
            0, 0, 255, 255, // Red
            255, 0, 0, 255, // Blue
        ];
        let mut yuyv = Vec::new();
        bgra_to_yuyv(&bgra, 4, 1, 16, &mut yuyv).unwrap();
        assert_eq!(yuyv.len(), 8);

        // Pair 0: Black (Y=16) + White (Y=235), average RGB=(128,128,128) -> U=128, V=128
        assert_eq!(yuyv[0], 16, "black Y must be 16");
        assert_eq!(yuyv[1], 128, "neutral grey U must be 128");
        assert_eq!(yuyv[2], 235, "white Y must be 235");
        assert_eq!(yuyv[3], 128, "neutral grey V must be 128");

        // Pair 1: Red (Y=81 or 82) + Blue (Y=41)
        assert_eq!(yuyv[4], rgb_to_y_bt601(255, 0, 0));
        assert_eq!(yuyv[6], rgb_to_y_bt601(0, 0, 255));
        assert!(yuyv[4] == 81 || yuyv[4] == 82, "red Y={}", yuyv[4]);
        assert!(yuyv[6] == 40 || yuyv[6] == 41, "blue Y={}", yuyv[6]);

        // Solid green 2x1: ((129*255+128)>>8)+16 = 144, U=54, V=34.
        let green = vec![0, 255, 0, 255, 0, 255, 0, 255];
        bgra_to_yuyv(&green, 2, 1, 8, &mut yuyv).unwrap();
        assert_eq!(yuyv, vec![144, 54, 144, 34]);
    }

    #[test]
    fn bgra_to_nv12_exact_bt601_planes_and_stride() {
        // 2x2 solid red with padded stride (16 bytes/row instead of 8).
        let mut bgra = vec![0u8; 32];
        for row in 0..2 {
            for col in 0..2 {
                let off = row * 16 + col * 4;
                bgra[off] = 0; // B
                bgra[off + 1] = 0; // G
                bgra[off + 2] = 255; // R
                bgra[off + 3] = 255; // A
            }
        }
        let mut nv12 = Vec::new();
        bgra_to_nv12(&bgra, 2, 2, 16, &mut nv12).unwrap();
        // 2x2 NV12 = 4 Y bytes + 2 UV bytes = 6 bytes.
        assert_eq!(nv12.len(), 6);
        let expected_y = rgb_to_y_bt601(255, 0, 0);
        let expected_u = rgb_to_u_bt601(255, 0, 0);
        let expected_v = rgb_to_v_bt601(255, 0, 0);
        assert_eq!(&nv12[0..4], &[expected_y; 4]);
        assert_eq!(nv12[4], expected_u);
        assert_eq!(nv12[5], expected_v);
        assert_eq!(expected_y, 82);
        assert_eq!(expected_u, 90);
        assert_eq!(expected_v, 240);

        // Verify NV12 -> YUYV and NV12 -> RGB24 roundtrip sanity.
        let mut yuyv = Vec::new();
        nv12_to_yuyv(&nv12, 2, 2, &mut yuyv).unwrap();
        assert_eq!(
            yuyv,
            vec![
                expected_y, expected_u, expected_y, expected_v,
                expected_y, expected_u, expected_y, expected_v,
            ]
        );
        let mut rgb = Vec::new();
        nv12_to_rgb24(&nv12, 2, 2, &mut rgb).unwrap();
        assert_eq!(rgb.len(), 12);
        assert!(rgb[0] >= 250 && rgb[1] <= 5 && rgb[2] <= 5, "rgb={rgb:?}");
    }

    #[test]
    fn camera_shm_ring_tear_free_double_buffer_roundtrip() {
        let mut ring = CameraShmRing::create("unit-test", 64, 32).unwrap();
        let path = ring.path().to_path_buf();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "camera shm file must be mode 0600");

        let reader = CameraShmReader::open(&path).unwrap();
        let mut buf = Vec::new();
        assert!(reader.read_latest_frame(&mut buf).unwrap().is_none());

        // Write frame 1 (solid 0x11) into slot 0, then frame 2 (solid 0x22) into slot 1,
        // then frame 3 (solid 0x33) into slot 0.
        let w = 32u32;
        let h = 16u32;
        let stride = w * 4;
        for seq in 1u64..=3 {
            let fill = (seq as u8) * 0x11;
            let src = vec![fill; (stride * h) as usize];
            let hdr = ring
                .write_frame_slice(w, h, stride, CameraPixelFormat::Bgra32, seq * 1_000_000, &src)
                .unwrap();
            assert_eq!(hdr.frame_seq, seq);
            assert_eq!(hdr.active_slot, ((seq - 1) % 2) as u32);

            let read_hdr = reader.read_latest_frame(&mut buf).unwrap().unwrap();
            assert_eq!(read_hdr, hdr);
            assert_eq!(buf.len(), (stride * h) as usize);
            assert!(buf.iter().all(|&b| b == fill), "frame {seq} must be tear-free");
        }

        // Concurrent writer + reader stress check: every frame read must have uniform fill byte.
        let reader_arc = Arc::new(reader);
        let r_clone = Arc::clone(&reader_arc);
        let started = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let started_r = Arc::clone(&started);
        let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let done_r = Arc::clone(&done);
        let reader_thread = thread::spawn(move || {
            let mut local = Vec::new();
            let mut reads = 0usize;
            started_r.store(true, Ordering::Release);
            while !done_r.load(Ordering::Acquire) || reads == 0 {
                if let Ok(Some(hdr)) = r_clone.read_latest_frame(&mut local) {
                    let expected = if hdr.frame_seq <= 3 {
                        (hdr.frame_seq as u8) * 0x11
                    } else {
                        (hdr.frame_seq & 0xFF) as u8
                    };
                    assert!(
                        local.iter().all(|&b| b == expected),
                        "detected torn frame at seq {}",
                        hdr.frame_seq
                    );
                    reads += 1;
                }
            }
            reads
        });

        while !started.load(Ordering::Acquire) {
            thread::yield_now();
        }
        for seq in 4u64..=500 {
            let fill = (seq & 0xFF) as u8;
            let src = vec![fill; (stride * h) as usize];
            ring.write_frame_slice(w, h, stride, CameraPixelFormat::Bgra32, seq * 1000, &src)
                .unwrap();
        }
        done.store(true, Ordering::Release);
        let total_reads = reader_thread.join().unwrap();
        assert!(total_reads > 0);

        drop(reader_arc);
        drop(ring);
        assert!(!path.exists(), "dropping CameraShmRing must unlink shm file");
    }

    #[test]
    fn v4l2_virtual_device_ioctl_state_machine_roundtrip() {
        let backend = Arc::new(MockCameraBackend::with_sample_camera());
        let mut dev = V4l2VirtualDevice::open(Arc::clone(&backend), "").unwrap();

        // 1. QUERYCAP
        let cap = dev.querycap();
        assert_eq!(cap.driver, "waycompose-v4l2");
        assert_eq!(cap.card, "FaceTime HD Camera");
        assert_ne!(cap.capabilities & V4L2_CAP_VIDEO_CAPTURE, 0);
        assert_ne!(cap.capabilities & V4L2_CAP_STREAMING, 0);

        // 2. ENUM_FMT / ENUM_FRAMESIZES / ENUM_FRAMEINTERVALS
        let f0 = dev.enum_fmt(0, V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap();
        assert_eq!(f0.pixelformat, V4L2_PIX_FMT_YUYV);
        let f1 = dev.enum_fmt(1, V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap();
        assert_eq!(f1.pixelformat, V4L2_PIX_FMT_NV12);
        assert_eq!(
            dev.enum_fmt(99, V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap_err().errno,
            libc::EINVAL
        );
        let sz0 = dev.enum_framesizes(0, V4L2_PIX_FMT_YUYV).unwrap();
        assert_eq!((sz0.width, sz0.height), (640, 480));
        let iv0 = dev
            .enum_frameintervals(0, V4L2_PIX_FMT_YUYV, 640, 480)
            .unwrap();
        assert_eq!((iv0.numerator, iv0.denominator), (1, 30));

        // 3. TRY_FMT / S_FMT / G_FMT
        let req = V4l2PixFormat {
            width: 320,
            height: 240,
            pixelformat: V4L2_PIX_FMT_YUYV,
            field: V4L2_FIELD_NONE,
            bytesperline: 0,
            sizeimage: 0,
            colorspace: V4L2_COLORSPACE_SRGB,
        };
        let tried = dev.try_fmt(V4L2_BUF_TYPE_VIDEO_CAPTURE, req).unwrap();
        assert_eq!(tried.bytesperline, 640);
        assert_eq!(tried.sizeimage, 320 * 240 * 2);
        let set = dev.s_fmt(V4L2_BUF_TYPE_VIDEO_CAPTURE, req).unwrap();
        assert_eq!(dev.g_fmt(V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap(), set);

        // 4. REQBUFS / QUERYBUF / QBUF
        let rb = dev
            .reqbufs(V4l2RequestBuffers {
                count: 2,
                buf_type: V4L2_BUF_TYPE_VIDEO_CAPTURE,
                memory: V4L2_MEMORY_MMAP,
            })
            .unwrap();
        assert_eq!(rb.count, 2);
        let qb0 = dev.querybuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, 0).unwrap();
        assert_eq!(qb0.length, 320 * 240 * 2);
        assert_eq!(qb0.offset, 0);
        dev.qbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, 0).unwrap();
        dev.qbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, 1).unwrap();

        // 5. STREAMON -> active_stream_count == 1 -> S_FMT rejected EBUSY
        assert_eq!(backend.active_stream_count(), 0);
        dev.streamon(V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap();
        assert!(dev.is_streaming());
        assert_eq!(backend.active_stream_count(), 1);
        assert_eq!(
            dev.s_fmt(V4L2_BUF_TYPE_VIDEO_CAPTURE, req).unwrap_err().errno,
            libc::EBUSY
        );

        // 6. DQBUF receives YUYV-converted frame from BGRA mock SHM ring.
        let dq0 = dev.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, true).unwrap();
        assert_eq!(dq0.index, 0);
        assert_eq!(dq0.sequence, 0);
        assert_eq!(dq0.bytesused, 320 * 240 * 2);
        assert_ne!(dq0.flags & V4L2_BUF_FLAG_DONE, 0);
        let bytes0 = dev.buffer_bytes(0).unwrap();
        assert_eq!(bytes0.len(), 320 * 240 * 2);

        // Nonblocking DQBUF with no new frame returns EAGAIN.
        assert_eq!(
            dev.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, true).unwrap_err().errno,
            libc::EAGAIN
        );

        // Push a fresh solid green BGRA frame and dequeue buffer 1.
        let sid = dev.active_session_id().unwrap().to_string();
        let mut green_frame = vec![0u8; 320 * 240 * 4];
        for px in green_frame.chunks_exact_mut(4) {
            px.copy_from_slice(&[0, 255, 0, 255]);
        }
        backend.push_bgra_frame(&sid, &green_frame).unwrap();
        let dq1 = dev.dqbuf(V4L2_BUF_TYPE_VIDEO_CAPTURE, true).unwrap();
        assert_eq!(dq1.index, 1);
        assert_eq!(dq1.sequence, 1);
        let bytes1 = dev.buffer_bytes(1).unwrap();
        assert_eq!(&bytes1[0..4], &[144, 54, 144, 34]);

        // 7. STREAMOFF tears down backend stream (0 active streams -> LED off).
        dev.streamoff(V4L2_BUF_TYPE_VIDEO_CAPTURE).unwrap();
        assert!(!dev.is_streaming());
        assert_eq!(backend.active_stream_count(), 0);
    }

    #[test]
    fn v4l2_socket_disconnect_auto_stops_camera_stream() {
        let sock = std::env::temp_dir().join(format!(
            "wc-v4l2-cam-test-{}.sock",
            std::process::id()
        ));
        let listener = bind_v4l2_socket(&sock).unwrap();
        let backend = Arc::new(MockCameraBackend::with_sample_camera());
        let srv_backend = Arc::clone(&backend);
        let srv = thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                handle_v4l2_connection(stream, srv_backend);
            }
        });

        let mut client = UnixStream::connect(&sock).unwrap();
        let mut reader = BufReader::new(client.try_clone().unwrap());
        let mut line = String::new();

        client.write_all(b"{\"op\":\"list_devices\"}\n").unwrap();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("FaceTime HD Camera"), "{line}");

        line.clear();
        client
            .write_all(b"{\"op\":\"stream_on\",\"device_id\":\"mock-facetime-hd\"}\n")
            .unwrap();
        reader.read_line(&mut line).unwrap();
        assert!(line.contains("\"ok\":true"), "{line}");
        assert_eq!(backend.active_stream_count(), 1);

        // Drop client without stream_off -> server auto-stops camera stream.
        drop(reader);
        drop(client);
        srv.join().unwrap();
        assert_eq!(backend.active_stream_count(), 0);
        let _ = std::fs::remove_file(&sock);
    }
}
