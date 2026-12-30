//! The DRM ioctls the node answers (docs/waycompose-design.md §104).
//!
//! Only what Mesa's GBM, Zink, libdrm and KWin ask a render node: the version,
//! the caps, and PRIME import of our tokens into per-open GEM handles. No
//! memory lives here; a GEM handle is only a name for a token's nonce, so that
//! importers that insist on a handle get a stable one.
//!
//! Layouts are the kernel's (`include/uapi/drm/drm.h`), in both the 64-bit
//! and the 32-bit (compat) ABI where they differ (`size_t` and pointers in
//! `drm_version` and `drm_unique`).

use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(target_os = "linux")]
use std::ffi::CString;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, AsRawFd, FromRawFd, OwnedFd};

use std::sync::{Arc, Mutex};

use crate::cuse::{Device, InHeader, IoVec, IoctlIn, IoctlReply, OpenIn, PollIn, ReadIn};
use crate::kms::{
    self, ATOMIC_SIZE, CARD_RES_SIZE, CLOSEFB_SIZE, CONNECTOR_SET_PROPERTY_SIZE,
    CREATE_BLOB_SIZE, CREATE_DUMB_SIZE, CRTC_GET_SEQ_SIZE, CRTC_QUEUE_SEQ_SIZE,
    CRTC_SIZE, CURSOR_FORMATS, CURSOR_HEIGHT, CURSOR_SIZE, CURSOR_WIDTH,
    CURSOR2_SIZE, DESTROY_BLOB_SIZE, DESTROY_DUMB_SIZE, DIRTYFB_SIZE, DRM_CAP_ASYNC_PAGE_FLIP,
    DRM_CAP_CRTC_IN_VBLANK_EVENT, DRM_CAP_CURSOR_HEIGHT, DRM_CAP_CURSOR_WIDTH,
    DRM_CAP_DUMB_PREFER_SHADOW, DRM_CAP_DUMB_PREFERRED_DEPTH, DRM_CAP_PAGE_FLIP_TARGET,
    DRM_CAP_VBLANK_HIGH_CRTC, DRM_CLIENT_CAP_ASPECT_RATIO, DRM_CLIENT_CAP_ATOMIC,
    DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT, DRM_CLIENT_CAP_STEREO_3D,
    DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_WRITEBACK_CONNECTORS,
    DRM_CRTC_GET_SEQUENCE, DRM_CRTC_QUEUE_SEQUENCE, DRM_CRTC_SEQUENCE_NEXT_ON_MISS,
    DRM_CRTC_SEQUENCE_RELATIVE, DRM_DROP_MASTER, DRM_EVENT_FLIP_COMPLETE, DRM_EVENT_VBLANK,
    DRM_MODE_ADDFB, DRM_MODE_ADDFB2, DRM_MODE_ATOMIC, DRM_MODE_ATOMIC_ALLOW_MODESET,
    DRM_MODE_ATOMIC_FLAGS, DRM_MODE_ATOMIC_TEST_ONLY, DRM_MODE_CLOSEFB, DRM_MODE_CONNECTED,
    DRM_MODE_CREATE_DUMB, DRM_MODE_CREATEPROPBLOB, DRM_MODE_CURSOR,
    DRM_MODE_CURSOR_BO, DRM_MODE_CURSOR_FLAGS, DRM_MODE_CURSOR_MOVE, DRM_MODE_CURSOR2,
    DRM_MODE_DESTROY_DUMB, DRM_MODE_DESTROYPROPBLOB, DRM_MODE_DIRTYFB, DRM_MODE_DISCONNECTED,
    DRM_MODE_ENCODER_VIRTUAL, DRM_MODE_GETCONNECTOR, DRM_MODE_GETCRTC, DRM_MODE_GETENCODER,
    DRM_MODE_GETFB, DRM_MODE_GETFB2, DRM_MODE_GETPLANE, DRM_MODE_GETPLANERESOURCES,
    DRM_MODE_GETPROPBLOB, DRM_MODE_GETPROPERTY, DRM_MODE_GETRESOURCES, DRM_MODE_LIST_LESSEES,
    DRM_MODE_MAP_DUMB, DRM_MODE_OBJ_GETPROPERTIES, DRM_MODE_OBJ_SETPROPERTY,
    DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_PAGE_FLIP, DRM_MODE_PAGE_FLIP_EVENT,
    DRM_MODE_PAGE_FLIP_FLAGS, DRM_MODE_RMFB, DRM_MODE_SETCRTC, DRM_MODE_SETPLANE,
    DRM_MODE_SETPROPERTY, DRM_MODE_SUBPIXEL_UNKNOWN, DRM_MODE_TYPE_PREFERRED,
    DRM_SET_CLIENT_NAME, DRM_SET_MASTER,
    DRM_VBLANK_EVENT, DRM_VBLANK_HIGH_CRTC_MASK, DRM_VBLANK_HIGH_CRTC_SHIFT,
    DRM_VBLANK_NEXTONMISS, DRM_VBLANK_RELATIVE, DRM_VBLANK_SECONDARY, DRM_VBLANK_SIGNAL,
    DRM_VBLANK_TYPES_MASK, DRM_WAIT_VBLANK, DrmCore, DrmEventCrtcSequence, DrmEventVblank,
    DrmModeInfo, DumbBufferInfo, EventNotifier, FB_CMD_SIZE, FB_CMD2_SIZE,
    GET_BLOB_SIZE, GET_CONNECTOR_SIZE, GET_ENCODER_SIZE, GET_PLANE_RES_SIZE, GET_PLANE_SIZE,
    GET_PROPERTY_SIZE, GemBacking, GemObject, KmsCommitSink, KmsConfig, KmsHotplugNotifier,
    KmsModesetRequest, KmsModesetSink, KmsOutputDesc, KmsOutputSnapshot, KmsScanoutCommit,
    LIST_LESSEES_SIZE, MAP_DUMB_SIZE, MAX_BLOB_SIZE, MAX_HEIGHT, MAX_WIDTH, MODEINFO_SIZE,
    OBJ_GET_PROPERTIES_SIZE, OBJ_SET_PROPERTY_SIZE, PAGE_FLIP_SIZE, PRIMARY_FORMATS,
    PROPERTY_ENUM_SIZE, PendingFlipEvent, RMFB_SIZE, SET_CLIENT_NAME_SIZE, SET_PLANE_SIZE,
};
use crate::relay_api::{self as relay, Relay};
use crate::token_wire::Token;

/// `DRM_IOCTL_BASE`.
pub const DRM_IOCTL_BASE: u32 = b'd' as u32;

pub const DRM_VERSION: u32 = 0x00;
pub const DRM_GET_UNIQUE: u32 = 0x01;
pub const DRM_GET_MAGIC: u32 = 0x02;
pub const DRM_GEM_CLOSE: u32 = 0x09;
pub const DRM_GET_CAP: u32 = 0x0c;
pub const DRM_SET_CLIENT_CAP: u32 = 0x0d;
pub const DRM_AUTH_MAGIC: u32 = 0x11;
pub const DRM_PRIME_HANDLE_TO_FD: u32 = 0x2d;
pub const DRM_PRIME_FD_TO_HANDLE: u32 = 0x2e;
/// `DRM_IOCTL_MODE_*` live in 0xA0..=0xCF.
pub const DRM_MODE_FIRST: u32 = 0xa0;
pub const DRM_MODE_LAST: u32 = 0xcf;

pub const DRM_CAP_DUMB_BUFFER: u64 = 0x1;
pub const DRM_CAP_PRIME: u64 = 0x5;
pub const DRM_CAP_TIMESTAMP_MONOTONIC: u64 = 0x6;
pub const DRM_CAP_ADDFB2_MODIFIERS: u64 = 0x10;
pub const DRM_CAP_SYNCOBJ: u64 = 0x13;
pub const DRM_CAP_SYNCOBJ_TIMELINE: u64 = 0x14;
pub const DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP: u64 = 0x15;
pub const DRM_PRIME_CAP_IMPORT: u64 = 0x1;
pub const DRM_PRIME_CAP_EXPORT: u64 = 0x2;

/// DRM syncobj ioctls (`DRM_IOCTL_SYNCOBJ_*`: 0xBF..=0xC5, 0xCA..=0xCD, 0xCF).
/// `sv-drm` advertises `DRM_CAP_SYNCOBJ = 0` and `DRM_CAP_SYNCOBJ_TIMELINE = 0`,
/// matching Linux's `drivers/gpu/drm/drm_syncobj.c` `-EOPNOTSUPP` contract.
/// Compositors such as Smithay/cosmic-comp probe `SYNCOBJ_CREATE` (0xBF) and
/// `SYNCOBJ_EVENTFD` (0xCF) unconditionally because no `DRM_CAP` exists for
/// `SYNCOBJ_EVENTFD`, so handle them cleanly without noisy warning spam.
pub const fn is_syncobj_ioctl(nr: u32) -> bool {
    matches!(nr, 0xbf..=0xc5 | 0xca..=0xcd | 0xcf)
}

pub const NAME: &str = "svdrm";
pub const DATE: &str = "20261019";
pub const DESC: &str = "shared_vulkan userspace render node";
pub const VERSION: (i32, i32, i32) = (1, 0, 0);

/// `_IOC_NR`, `_IOC_TYPE`, `_IOC_SIZE` (asm-generic layout: x86, arm64).
pub fn ioc_nr(cmd: u32) -> u32 {
    cmd & 0xff
}
pub fn ioc_type(cmd: u32) -> u32 {
    (cmd >> 8) & 0xff
}
pub fn ioc_size(cmd: u32) -> u32 {
    (cmd >> 16) & 0x3fff
}
/// `_IOC(dir, 'd', nr, size)`; dir 1 = write (to the kernel), 2 = read, 3 = both.
pub const fn drm_ioc(dir: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (DRM_IOCTL_BASE << 8) | nr
}

/// Whether an open DRM file handle belongs to the primary node
/// (`/dev/dri/card0`, minor 0, supporting KMS + DRM master) or the render node
/// (`/dev/dri/renderD128`, minor 128, render-only).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DrmNodeKind {
    Primary,
    #[default]
    Render,
}

/// What a cap query answers on a render node; `None` is EINVAL.
pub fn cap_value(cap: u64) -> Option<u64> {
    cap_value_for(DrmNodeKind::Render, cap)
}

/// What a cap query answers for a specific [`DrmNodeKind`]; `None` is EINVAL.
pub fn cap_value_for(kind: DrmNodeKind, cap: u64) -> Option<u64> {
    match kind {
        DrmNodeKind::Render => match cap {
            DRM_CAP_PRIME => Some(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            DRM_CAP_SYNCOBJ
            | DRM_CAP_SYNCOBJ_TIMELINE
            | DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP
            | DRM_CAP_DUMB_BUFFER
            | DRM_CAP_ADDFB2_MODIFIERS => Some(0),
            DRM_CAP_TIMESTAMP_MONOTONIC => Some(1),
            _ => None,
        },
        DrmNodeKind::Primary => match cap {
            DRM_CAP_DUMB_BUFFER => Some(1),
            DRM_CAP_VBLANK_HIGH_CRTC => Some(1),
            DRM_CAP_DUMB_PREFERRED_DEPTH => Some(24),
            DRM_CAP_DUMB_PREFER_SHADOW => Some(0),
            DRM_CAP_PRIME => Some(DRM_PRIME_CAP_IMPORT | DRM_PRIME_CAP_EXPORT),
            DRM_CAP_TIMESTAMP_MONOTONIC => Some(1),
            DRM_CAP_ASYNC_PAGE_FLIP => Some(0),
            DRM_CAP_CURSOR_WIDTH => Some(CURSOR_WIDTH),
            DRM_CAP_CURSOR_HEIGHT => Some(CURSOR_HEIGHT),
            DRM_CAP_ADDFB2_MODIFIERS => Some(1),
            DRM_CAP_PAGE_FLIP_TARGET => Some(0),
            DRM_CAP_CRTC_IN_VBLANK_EVENT => Some(1),
            DRM_CAP_SYNCOBJ | DRM_CAP_SYNCOBJ_TIMELINE | DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP => Some(0),
            _ => None,
        },
    }
}

/// The caller's pointer width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Abi {
    B64,
    B32,
}

impl Abi {
    pub fn of(a: &IoctlIn) -> Abi {
        if a.is_32bit() { Abi::B32 } else { Abi::B64 }
    }
    fn word(self) -> usize {
        match self {
            Abi::B64 => 8,
            Abi::B32 => 4,
        }
    }
    fn get(self, b: &[u8], off: usize) -> u64 {
        match self {
            Abi::B64 => u64::from_ne_bytes(crate::field(b, off)),
            Abi::B32 => u32::from_ne_bytes(crate::field(b, off)) as u64,
        }
    }
    fn put(self, b: &mut [u8], off: usize, v: u64) {
        match self {
            Abi::B64 => b[off..off + 8].copy_from_slice(&v.to_ne_bytes()),
            Abi::B32 => b[off..off + 4].copy_from_slice(&(v as u32).to_ne_bytes()),
        }
    }
    /// `sizeof(struct drm_version)`: three ints, then three (size_t, char*).
    pub fn version_size(self) -> usize {
        match self {
            Abi::B64 => 64,
            Abi::B32 => 36,
        }
    }
    /// Offset of the `i`th (len, ptr) pair in `drm_version`.
    fn version_pair(self, i: usize) -> usize {
        let first = match self {
            Abi::B64 => 16, // 12 bytes of ints, padded to 8
            Abi::B32 => 12,
        };
        first + i * 2 * self.word()
    }
    /// `sizeof(struct drm_unique)`: (size_t, char*).
    pub fn unique_size(self) -> usize {
        2 * self.word()
    }
    /// `sizeof(union drm_wait_vblank)`: 24 on 64-bit, 16 on 32-bit.
    pub fn wait_vblank_size(self) -> usize {
        8 + 2 * self.word()
    }
}

/// Round for a struct without pointers: ask for it (and room to write it back
/// when `out`), then run `f` on its bytes. `f` returns the bytes to write back.
fn fixed(a: &IoctlIn, data: &[u8], size: usize, out: bool, f: impl FnOnce(&[u8]) -> Result<Vec<u8>, i32>) -> IoctlReply {
    let want_out = if out { size } else { 0 };
    if data.len() != size || a.out_size as usize != want_out {
        let v = IoVec { base: a.arg, len: size as u64 };
        return IoctlReply::Retry { input: vec![v], output: if out { vec![v] } else { vec![] } };
    }
    match f(data) {
        Ok(d) => {
            debug_assert_eq!(d.len(), want_out);
            IoctlReply::Done { result: 0, data: d }
        }
        Err(e) => IoctlReply::Error(e),
    }
}

/// `DRM_IOCTL_VERSION`: the struct, then the three strings, each cut to the
/// caller's buffer length; the `*_len` fields always say the full length (the
/// kernel's `drm_copy_field`). Two retries: one to read the struct, one, once
/// the buffer pointers are known, to write the strings.
pub fn version(a: &IoctlIn, data: &[u8]) -> IoctlReply {
    let abi = Abi::of(a);
    let size = abi.version_size();
    let whole = IoVec { base: a.arg, len: size as u64 };
    if data.len() != size {
        return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
    }
    let mut st = data.to_vec();
    st[0..4].copy_from_slice(&VERSION.0.to_ne_bytes());
    st[4..8].copy_from_slice(&VERSION.1.to_ne_bytes());
    st[8..12].copy_from_slice(&VERSION.2.to_ne_bytes());
    let mut output = vec![whole];
    let mut strings = Vec::new();
    for (i, s) in [NAME, DATE, DESC].iter().enumerate() {
        let off = abi.version_pair(i);
        let ulen = abi.get(data, off);
        let ptr = abi.get(data, off + abi.word());
        let n = ulen.min(s.len() as u64) as usize;
        abi.put(&mut st, off, s.len() as u64);
        if n > 0 {
            if ptr == 0 {
                return IoctlReply::Error(libc::EFAULT);
            }
            output.push(IoVec { base: ptr, len: n as u64 });
            strings.extend_from_slice(&s.as_bytes()[..n]);
        }
    }
    let total: u64 = output.iter().map(|v| v.len).sum();
    if a.out_size as u64 != total {
        return IoctlReply::Retry { input: vec![whole], output };
    }
    st.extend_from_slice(&strings);
    IoctlReply::Done { result: 0, data: st }
}

/// Resolves a caller's fd to the token behind it.
pub trait FdResolver {
    /// The token behind fd `fd` of task `pid`; errno on failure.
    fn token(&self, pid: u32, fd: i32) -> Result<Token, i32>;
}

/// Optional exporter for `DRM_IOCTL_PRIME_HANDLE_TO_FD` (used by in-process
/// hosts such as HyperLinux that can install a dma-buf fd into the caller's
/// descriptor table). When absent, `DRM_IOCTL_PRIME_HANDLE_TO_FD` immediately
/// returns `ENOSYS` as CUSE cannot hand out fds.
pub trait PrimeExporter: Send + Sync {
    fn export_fd(&self, pid: u32, obj: &GemObject, flags: u32) -> Result<i32, i32>;
}

/// `TMPFS_MAGIC`: memfds live on the kernel's internal shmem mount.
#[cfg(target_os = "linux")]
const TMPFS_MAGIC: i64 = 0x0102_1994;

/// Resolves through `/proc/<pid>/fd/<fd>`, where `pid` is the task that issued
/// the ioctl (from the FUSE header, in our pid namespace).
///
/// Never blocks and never opens anything but a memfd: the link is first opened
/// `O_PATH` (which runs no driver `open`, so a client cannot point us at a FIFO,
/// at a FUSE file it serves itself, or at this very node and deadlock the
/// loop), checked to be a regular file on tmpfs, and only then reopened for
/// reading through `/proc/self/fd`, which names that same inode.
#[cfg(target_os = "linux")]
pub struct ProcResolver;

#[cfg(target_os = "linux")]
fn open_c(path: &str, flags: libc::c_int) -> Result<OwnedFd, i32> {
    let p = CString::new(path).map_err(|_| libc::EINVAL)?;
    // SAFETY: valid C string; the result is checked.
    let fd = unsafe { libc::open(p.as_ptr(), flags) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO));
    }
    // SAFETY: a fresh descriptor we own.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
impl FdResolver for ProcResolver {
    fn token(&self, pid: u32, fd: i32) -> Result<Token, i32> {
        if pid == 0 || fd < 0 {
            return Err(libc::EBADF);
        }
        let path = open_c(&format!("/proc/{pid}/fd/{fd}"), libc::O_PATH | libc::O_CLOEXEC).map_err(|_| libc::EBADF)?;
        // SAFETY: plain syscalls into zeroed out-structs.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(path.as_raw_fd(), &mut st) } != 0 || st.st_mode & libc::S_IFMT != libc::S_IFREG {
            return Err(libc::EINVAL);
        }
        let mut sf: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstatfs(path.as_raw_fd(), &mut sf) } != 0 || sf.f_type as i64 != TMPFS_MAGIC {
            return Err(libc::EINVAL);
        }
        let f = open_c(
            &format!("/proc/self/fd/{}", path.as_raw_fd()),
            libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_NOCTTY,
        )
        .map_err(|_| libc::EINVAL)?;
        crate::token::read(f.as_fd()).map_err(|_| libc::EINVAL)
    }
}

/// One open file description of the node.
#[derive(Debug, Default)]
pub struct OpenFile {
    /// Who opened it (for the log).
    pub pid: u32,
    /// Primary (`card0`) or render (`renderD128`).
    pub kind: DrmNodeKind,
    /// GEM handle -> the PRIME token it names.
    pub handles: BTreeMap<u32, Token>,
    /// Token nonce -> GEM handle: the same allocation imports to the same handle.
    pub by_nonce: HashMap<[u8; 16], u32>,
    /// GEM handle -> shared `gem_id` in [`SharedDrm`] (covers both PRIME and dumb buffers).
    pub gem_handles: BTreeMap<u32, u64>,
    /// Shared `gem_id` -> per-open GEM handle.
    pub by_gem_id: HashMap<u64, u32>,
    /// Client capabilities set via `DRM_IOCTL_SET_CLIENT_CAP`.
    pub stereo_3d: bool,
    pub universal_planes: bool,
    pub atomic: bool,
    pub aspect_ratio: bool,
    pub cursor_plane_hotspot: bool,
    /// Magic token assigned by `DRM_IOCTL_GET_MAGIC` (0 until requested).
    pub magic: u32,
    next_handle: u32,
}

impl OpenFile {
    fn alloc_handle(&mut self) -> u32 {
        loop {
            self.next_handle = self.next_handle.wrapping_add(1).max(1);
            if !self.handles.contains_key(&self.next_handle)
                && !self.gem_handles.contains_key(&self.next_handle)
            {
                return self.next_handle;
            }
        }
    }

    /// The handle for `t`, made on first import.
    pub fn import(&mut self, t: Token) -> u32 {
        if let Some(&h) = self.by_nonce.get(&t.nonce) {
            return h;
        }
        let h = self.alloc_handle();
        self.by_nonce.insert(t.nonce, h);
        self.handles.insert(h, t);
        h
    }

    /// Import a PRIME token backed by shared `gem_id`; returns `(handle, is_new)`.
    pub(crate) fn import_prime(&mut self, t: Token, gem_id: u64) -> (u32, bool) {
        if let Some(&h) = self.by_nonce.get(&t.nonce) {
            return (h, false);
        }
        if let Some(&h) = self.by_gem_id.get(&gem_id) {
            self.by_nonce.insert(t.nonce, h);
            self.handles.insert(h, t);
            return (h, false);
        }
        let h = self.alloc_handle();
        self.by_nonce.insert(t.nonce, h);
        self.handles.insert(h, t);
        self.gem_handles.insert(h, gem_id);
        self.by_gem_id.insert(gem_id, h);
        (h, true)
    }

    /// Bind a newly created dumb buffer `gem_id` to a fresh handle on this open.
    pub(crate) fn insert_gem(&mut self, gem_id: u64) -> u32 {
        let h = self.alloc_handle();
        self.gem_handles.insert(h, gem_id);
        self.by_gem_id.insert(gem_id, h);
        h
    }

    /// Ensure this open has a handle referencing `gem_id` (reusing if present);
    /// returns `(handle, is_new)`.
    pub(crate) fn ensure_gem_handle(&mut self, gem_id: u64, obj: &GemObject) -> (u32, bool) {
        if let Some(&h) = self.by_gem_id.get(&gem_id) {
            return (h, false);
        }
        let h = self.alloc_handle();
        self.gem_handles.insert(h, gem_id);
        self.by_gem_id.insert(gem_id, h);
        if let GemBacking::Prime(ref t) = obj.backing {
            self.by_nonce.insert(t.nonce, h);
            self.handles.insert(h, t.clone());
        }
        (h, true)
    }

    /// Always allocate a fresh handle for `gem_id` (used by `DRM_IOCTL_MODE_GETFB2`).
    pub(crate) fn alloc_fresh_gem_handle(&mut self, gem_id: u64) -> u32 {
        let h = self.alloc_handle();
        self.gem_handles.insert(h, gem_id);
        self.by_gem_id.entry(gem_id).or_insert(h);
        h
    }

    /// Drop a handle; false if there was none.
    pub fn close(&mut self, h: u32) -> bool {
        self.close_gem(h).is_some()
    }

    /// Drop a handle and return the released shared `gem_id` (if tracked in `SharedDrm`).
    pub(crate) fn close_gem(&mut self, h: u32) -> Option<Option<u64>> {
        let prime_removed = match self.handles.remove(&h) {
            Some(t) => {
                self.by_nonce.remove(&t.nonce);
                true
            }
            None => false,
        };
        let gem_id = self.gem_handles.remove(&h);
        if let Some(gid) = gem_id {
            if self.by_gem_id.get(&gid) == Some(&h) {
                self.by_gem_id.remove(&gid);
                // Re-point `by_gem_id` if another handle on this open aliases `gid`.
                if let Some((&other_h, _)) = self.gem_handles.iter().find(|(_, g)| **g == gid) {
                    self.by_gem_id.insert(gid, other_h);
                }
            }
            return Some(Some(gid));
        }
        if prime_removed {
            Some(None)
        } else {
            None
        }
    }
}

/// Shared virtual DRM device state across opens of `/dev/dri/card0` (primary)
/// and `/dev/dri/renderD128` (render).
///
/// Cloning [`SharedDrm`] shares the same GEM/PRIME object space, DRM master
/// lock, KMS topology, framebuffers, property blobs, vblank clock, and scanout
/// commit sink.
#[derive(Clone)]
pub struct SharedDrm(Arc<Mutex<DrmCore>>);

impl Default for SharedDrm {
    fn default() -> Self {
        Self::new()
    }
}

impl SharedDrm {
    pub fn new() -> Self {
        Self::with_config(KmsConfig::default())
    }

    pub fn with_config(config: KmsConfig) -> Self {
        Self(Arc::new(Mutex::new(DrmCore::new(config))))
    }

    /// Install or clear the callback invoked on every non-test scanout commit.
    pub fn set_commit_sink(&self, sink: Option<Arc<dyn KmsCommitSink>>) {
        if let Ok(mut c) = self.0.lock() {
            c.commit_sink = sink;
        }
    }

    /// Install or clear the wakeup callback invoked when DRM events are queued
    /// for an open file handle.
    pub fn set_event_notifier(&self, notifier: Option<Arc<dyn EventNotifier>>) {
        if let Ok(mut c) = self.0.lock() {
            c.event_notifier = notifier;
        }
    }

    /// Install or clear the hotplug notifier invoked when [`Self::update_outputs`]
    /// changes connector state, mode lists, or origins.
    pub fn set_hotplug_notifier(&self, notifier: Option<Arc<dyn KmsHotplugNotifier>>) {
        if let Ok(mut c) = self.0.lock() {
            c.hotplug_notifier = notifier;
        }
    }

    /// Install or clear the callback invoked when a Linux compositor commits a
    /// CRTC modeset change.
    pub fn set_modeset_sink(&self, sink: Option<Arc<dyn KmsModesetSink>>) {
        if let Ok(mut c) = self.0.lock() {
            c.modeset_sink = sink;
        }
    }

    /// Synchronize physical host displays into the multi-output virtual KMS
    /// topology (`eDP-1` + `DP-1..DP-7`). Returns `true` if any connector
    /// changed and fires any registered [`KmsHotplugNotifier`] outside the lock.
    pub fn update_outputs(&self, outputs: &[KmsOutputDesc]) -> bool {
        let (changed, notifier) = match self.0.lock() {
            Ok(mut c) => {
                let changed = c.update_outputs(outputs);
                let notifier = if changed { c.hotplug_notifier.clone() } else { None };
                (changed, notifier)
            }
            Err(_) => (false, None),
        };
        if let Some(n) = notifier {
            n.on_hotplug();
        }
        changed
    }

    /// Snapshot of all configured virtual KMS output slots.
    pub fn outputs_snapshot(&self) -> Vec<KmsOutputSnapshot> {
        self.0.lock().map(|c| c.outputs_snapshot()).unwrap_or_default()
    }

    /// Look up one virtual KMS output snapshot by CRTC ID.
    pub fn output_by_crtc(&self, crtc_id: u32) -> Option<KmsOutputSnapshot> {
        let c = self.0.lock().ok()?;
        let idx = c.output_index_by_crtc(crtc_id)?;
        Some(c.outputs[idx].snapshot())
    }

    /// Look up one virtual KMS output snapshot by host `display_id`.
    pub fn output_by_display_id(&self, display_id: u32) -> Option<KmsOutputSnapshot> {
        let c = self.0.lock().ok()?;
        c.outputs
            .iter()
            .find(|o| o.display_id == display_id)
            .map(|o| o.snapshot())
    }

    /// Monotonic count of hotplug topology/mode updates applied to this device.
    pub fn hotplug_seq(&self) -> u64 {
        self.0.lock().map(|c| c.hotplug_seq).unwrap_or(0)
    }

    /// Drain queued modeset requests committed by the Linux compositor.
    pub fn drain_modeset_requests(&self) -> Vec<KmsModesetRequest> {
        self.0
            .lock()
            .map(|mut c| c.modeset_requests.drain(..).collect())
            .unwrap_or_default()
    }

    /// Replace the advertised virtual connector display modes (e.g. when a
    /// Waycompose macOS window resizes) and refresh the synthesized EDID blob.
    pub fn set_modes(&self, modes: Vec<DrmModeInfo>) {
        if !modes.is_empty()
            && let Ok(mut c) = self.0.lock()
        {
            let preferred = modes
                .iter()
                .find(|m| m.type_flags & DRM_MODE_TYPE_PREFERRED != 0)
                .or_else(|| modes.first())
                .cloned();
            c.config.modes = modes.clone();
            if let Some(slot0) = c.outputs.first_mut() {
                slot0.modes = modes;
                slot0.current_mode = preferred;
            }
            c.hotplug_seq = c.hotplug_seq.wrapping_add(1);
            c.refresh_edid_blob();
        }
    }

    /// Toggle connection state on output slot `output_idx` (e.g. to issue a
    /// disconnect/reconnect hotplug pulse for compositors whose connector
    /// scanner ignores in-place `Connected -> Connected` mode updates).
    pub fn set_connector_connected(&self, output_idx: usize, connected: bool) -> bool {
        let (changed, notifier) = match self.0.lock() {
            Ok(mut c) => {
                let changed = c.set_connector_connected(output_idx, connected);
                let notifier = if changed { c.hotplug_notifier.clone() } else { None };
                (changed, notifier)
            }
            Err(_) => (false, None),
        };
        if let Some(n) = notifier {
            n.on_hotplug();
        }
        changed
    }

    /// Enable or disable presenter-paced `DRM_EVENT_FLIP_COMPLETE` delivery.
    ///
    /// When enabled (and a `commit_sink` is registered), active primary commits
    /// with backing defer `DRM_EVENT_FLIP_COMPLETE` until the presenter calls
    /// [`Self::complete_page_flips`] after host presentation finishes, preventing
    /// guest compositors from recycling frontbuffers mid-scanout. Disabling
    /// immediately flushes any pending flip completions.
    pub fn set_presenter_paced_flips(&self, enabled: bool) {
        let (notifier, notify_fhs) = match self.0.lock() {
            Ok(mut c) => {
                c.presenter_paced_flips = enabled;
                if !enabled {
                    let (_, fhs) = c.complete_pending_flips(None, None);
                    (c.event_notifier.clone(), fhs)
                } else {
                    (None, Vec::new())
                }
            }
            Err(_) => (None, Vec::new()),
        };
        if let Some(n) = notifier {
            for fh in notify_fhs {
                n.on_events_ready(fh);
            }
        }
    }

    /// Complete deferred `DRM_EVENT_FLIP_COMPLETE` events for `crtc_id` with
    /// `commit_seq <= up_to_commit_seq`, stamping fresh vblank timing and waking
    /// any registered [`EventNotifier`].
    pub fn complete_page_flips(&self, crtc_id: u32, up_to_commit_seq: u64) -> usize {
        let (completed, notifier, notify_fhs) = match self.0.lock() {
            Ok(mut c) => {
                let (n, fhs) = c.complete_pending_flips(Some(crtc_id), Some(up_to_commit_seq));
                (n, c.event_notifier.clone(), fhs)
            }
            Err(_) => (0, None, Vec::new()),
        };
        if let Some(n) = notifier {
            for fh in notify_fhs {
                n.on_events_ready(fh);
            }
        }
        completed
    }

    /// Complete all deferred `DRM_EVENT_FLIP_COMPLETE` events across all CRTCs.
    pub fn complete_all_page_flips(&self) -> usize {
        let (completed, notifier, notify_fhs) = match self.0.lock() {
            Ok(mut c) => {
                let (n, fhs) = c.complete_pending_flips(None, None);
                (n, c.event_notifier.clone(), fhs)
            }
            Err(_) => (0, None, Vec::new()),
        };
        if let Some(n) = notifier {
            for fh in notify_fhs {
                n.on_events_ready(fh);
            }
        }
        completed
    }

    /// Number of deferred `DRM_EVENT_FLIP_COMPLETE` events awaiting presenter completion.
    pub fn pending_page_flip_count(&self) -> usize {
        self.0.lock().map(|c| c.pending_flips.len()).unwrap_or(0)
    }

    /// Update the connector's physical panel dimensions in millimeters and
    /// refresh the synthesized EDID blob.
    pub fn set_physical_mm(&self, mm_width: u32, mm_height: u32) {
        if let Ok(mut c) = self.0.lock() {
            c.config.mm_width = mm_width;
            c.config.mm_height = mm_height;
            if let Some(slot0) = c.outputs.first_mut() {
                slot0.phys_width_mm = mm_width;
                slot0.phys_height_mm = mm_height;
            }
            c.refresh_edid_blob();
        }
    }

    /// Update the DRM connector type (e.g. `DRM_MODE_CONNECTOR_eDP` = 14 vs
    /// `DRM_MODE_CONNECTOR_VIRTUAL` = 15).
    pub fn set_connector_type(&self, connector_type: u32) {
        if let Ok(mut c) = self.0.lock() {
            c.config.connector_type = connector_type;
            if let Some(slot0) = c.outputs.first_mut() {
                slot0.connector_type = connector_type;
            }
        }
    }

    /// Drain all queued [`KmsScanoutCommit`]s recorded since the last drain.
    pub fn drain_commits(&self) -> Vec<KmsScanoutCommit> {
        self.0.lock().map(|mut c| c.commits.drain(..).collect()).unwrap_or_default()
    }

    /// Most recent committed scanout frame, if any.
    pub fn latest_commit(&self) -> Option<KmsScanoutCommit> {
        self.0.lock().ok().and_then(|c| c.latest_commit.clone())
    }

    /// Currently active DRM master file handle on the primary node, if any.
    pub fn active_master(&self) -> Option<u64> {
        self.0.lock().ok().and_then(|c| c.active_master)
    }

    /// Whether `fh` currently holds DRM master.
    pub fn is_master(&self, fh: u64) -> bool {
        self.0.lock().is_ok_and(|c| c.is_master(fh))
    }

    /// Read whole pending DRM events (e.g. 32-byte `drm_event_vblank` records)
    /// for open file `fh`, up to `max_bytes`. Returns `Err(EAGAIN)` when empty,
    /// `Err(EINVAL)` if `max_bytes` is smaller than the next event, or
    /// `Err(EBADF)` if `fh` is unknown.
    pub fn read_events(&self, fh: u64, max_bytes: usize) -> Result<Vec<u8>, i32> {
        self.0.lock().map_err(|_| libc::EIO)?.read_events(fh, max_bytes)
    }

    /// Poll mask (`POLLIN | POLLRDNORM` or `0`) for pending DRM events on `fh`.
    pub fn poll_events(&self, fh: u64) -> u32 {
        if self.has_pending_events(fh) {
            (libc::POLLIN | libc::POLLRDNORM) as u32
        } else {
            0
        }
    }

    /// Whether `fh` has one or more unread DRM events queued.
    pub fn has_pending_events(&self, fh: u64) -> bool {
        self.0.lock().is_ok_and(|c| c.has_pending_events(fh))
    }

    /// Look up a live dumb buffer by the fake mmap offset returned from
    /// `DRM_IOCTL_MODE_MAP_DUMB`.
    pub fn dumb_buffer_by_offset(&self, offset: u64) -> Option<DumbBufferInfo> {
        self.0.lock().ok().and_then(|c| c.gems.dumb_by_offset(offset))
    }

    /// Look up a live dumb buffer by its shared `gem_id`.
    pub fn dumb_buffer_by_gem_id(&self, gem_id: u64) -> Option<DumbBufferInfo> {
        self.0.lock().ok().and_then(|c| c.gems.dumb_by_gem_id(gem_id))
    }

    /// Look up any live shared GEM object (PRIME token or dumb buffer) by `gem_id`.
    pub fn gem_object(&self, gem_id: u64) -> Option<GemObject> {
        self.0.lock().ok().and_then(|c| c.gems.get(gem_id).cloned())
    }
}

/// The DRM node: per-open state, shared virtual KMS + master + GEM core, and
/// the ioctl table.
pub struct DrmNode<R: FdResolver> {
    pub files: HashMap<u64, OpenFile>,
    shared: SharedDrm,
    default_kind: DrmNodeKind,
    resolver: R,
    exporter: Option<Arc<dyn PrimeExporter>>,
    logged: HashSet<u32>,
    /// The services the node introduces clients to (§112); `None`: the
    /// connect ioctl answers `EOPNOTSUPP`.
    relay: Option<Arc<dyn Relay>>,
    relay_said: HashSet<(u32, i32, String)>,
}

impl<R: FdResolver> DrmNode<R> {
    /// A render node (`DrmNodeKind::Render`) with its own [`SharedDrm`].
    pub fn new(resolver: R) -> Self {
        Self::with_shared(SharedDrm::new(), DrmNodeKind::Render, resolver)
    }

    /// A primary node (`DrmNodeKind::Primary`, `/dev/dri/card0`) with its own
    /// [`SharedDrm`].
    pub fn new_primary(resolver: R) -> Self {
        Self::with_shared(SharedDrm::new(), DrmNodeKind::Primary, resolver)
    }

    /// A node backed by an existing [`SharedDrm`], sharing GEM/PRIME objects,
    /// master tracking, and KMS state with sibling primary/render nodes.
    pub fn with_shared(shared: SharedDrm, default_kind: DrmNodeKind, resolver: R) -> Self {
        DrmNode {
            files: HashMap::new(),
            shared,
            default_kind,
            resolver,
            exporter: None,
            logged: HashSet::new(),
            relay: None,
            relay_said: HashSet::new(),
        }
    }

    /// A render node that also answers [`relay::DRM_IOCTL_SVDRM_CONNECT`].
    pub fn with_relay(resolver: R, relay: Arc<dyn Relay>) -> Self {
        DrmNode { relay: Some(relay), ..DrmNode::new(resolver) }
    }

    pub fn set_relay(&mut self, relay: Arc<dyn Relay>) {
        self.relay = Some(relay);
    }

    pub fn set_prime_exporter(&mut self, exporter: Arc<dyn PrimeExporter>) {
        self.exporter = Some(exporter);
    }

    pub fn shared(&self) -> &SharedDrm {
        &self.shared
    }

    /// Open a handle with an explicit [`DrmNodeKind`] (allowing one `DrmNode`
    /// instance to serve both `card0` and `renderD128` opens over the same
    /// [`SharedDrm`]).
    pub fn open_with_kind(&mut self, hdr: &InHeader, _a: &OpenIn, kind: DrmNodeKind) -> Result<u64, i32> {
        let mut core = self.shared.0.lock().map_err(|_| libc::EIO)?;
        let fh = core.alloc_fh();
        match kind {
            DrmNodeKind::Primary => core.open_primary(fh),
            DrmNodeKind::Render => core.open_render(fh),
        }
        drop(core);
        self.files.insert(fh, OpenFile { pid: hdr.pid, kind, ..Default::default() });
        Ok(fh)
    }

    /// Look up the shared `gem_id` behind a per-open GEM handle.
    pub fn gem_id_for_handle(&self, fh: u64, handle: u32) -> Option<u64> {
        self.files.get(&fh)?.gem_handles.get(&handle).copied()
    }

    pub fn read_events(&self, fh: u64, max_bytes: usize) -> Result<Vec<u8>, i32> {
        self.shared.read_events(fh, max_bytes)
    }

    pub fn poll_events(&self, fh: u64) -> u32 {
        self.shared.poll_events(fh)
    }

    pub fn is_master(&self, fh: u64) -> bool {
        self.shared.is_master(fh)
    }

    pub fn active_master(&self) -> Option<u64> {
        self.shared.active_master()
    }

    pub fn drain_commits(&self) -> Vec<KmsScanoutCommit> {
        self.shared.drain_commits()
    }

    pub fn latest_commit(&self) -> Option<KmsScanoutCommit> {
        self.shared.latest_commit()
    }

    pub fn dumb_buffer_by_offset(&self, offset: u64) -> Option<DumbBufferInfo> {
        self.shared.dumb_buffer_by_offset(offset)
    }

    pub fn dumb_buffer_by_gem_id(&self, gem_id: u64) -> Option<DumbBufferInfo> {
        self.shared.dumb_buffer_by_gem_id(gem_id)
    }

    fn log_once(&mut self, nr: u32, cmd: u32, pid: u32, what: &str) {
        if self.logged.insert(nr) {
            eprintln!("sv-drm: ioctl nr {nr:#04x} (cmd {cmd:#010x}) from pid {pid}: {what}");
        }
    }

    /// Fire external commit / event notifications outside the `DrmCore` mutex.
    fn deliver_post_commit(
        commit_sink: Option<Arc<dyn KmsCommitSink>>,
        commit: Option<KmsScanoutCommit>,
        notifier: Option<Arc<dyn EventNotifier>>,
        notify_fh: Option<u64>,
    ) {
        if let (Some(sink), Some(c)) = (commit_sink, commit) {
            sink.on_commit(&c);
        }
        if let (Some(n), Some(fh)) = (notifier, notify_fh) {
            n.on_events_ready(fh);
        }
    }

    /// Fire multi-CRTC commits, modeset notifications, and event readiness
    /// notifications outside the `DrmCore` mutex.
    fn deliver_post_batch(
        commit_sink: Option<Arc<dyn KmsCommitSink>>,
        commits: Vec<KmsScanoutCommit>,
        modeset_sink: Option<Arc<dyn KmsModesetSink>>,
        modesets: Vec<KmsModesetRequest>,
        notifier: Option<Arc<dyn EventNotifier>>,
        notify_fh: Option<u64>,
    ) {
        if let Some(sink) = modeset_sink {
            for req in &modesets {
                sink.on_modeset(req);
            }
        }
        if let Some(sink) = commit_sink {
            for c in &commits {
                sink.on_commit(c);
            }
        }
        if let (Some(n), Some(fh)) = (notifier, notify_fh) {
            n.on_events_ready(fh);
        }
    }
}

/// Helper for output-pointer KMS ioctls (two-pass CUSE retry): reads the
/// `struct_size`-byte struct on round 1, then builds the output struct plus
/// any caller-sized output arrays; retries once if extra output iovecs are
/// needed, and finishes on the following round.
fn with_out_ptrs(
    a: &IoctlIn,
    data: &[u8],
    struct_size: usize,
    build: impl FnOnce(&[u8]) -> Result<(Vec<u8>, Vec<(IoVec, Vec<u8>)>), i32>,
) -> IoctlReply {
    let whole = IoVec { base: a.arg, len: struct_size as u64 };
    if data.len() != struct_size {
        return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
    }
    let (mut st, extras) = match build(data) {
        Ok(v) => v,
        Err(e) => return IoctlReply::Error(e),
    };
    debug_assert_eq!(st.len(), struct_size);
    let mut output = vec![whole];
    let mut extra_bytes = Vec::new();
    for (iov, bytes) in extras {
        debug_assert_eq!(iov.len as usize, bytes.len());
        if !bytes.is_empty() {
            if iov.base == 0 {
                return IoctlReply::Error(libc::EFAULT);
            }
            output.push(iov);
            extra_bytes.extend_from_slice(&bytes);
        }
    }
    let total: u64 = output.iter().map(|v| v.len).sum();
    if a.out_size as u64 != total {
        return IoctlReply::Retry { input: vec![whole], output };
    }
    st.extend_from_slice(&extra_bytes);
    IoctlReply::Done { result: 0, data: st }
}

fn read_u32(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes(crate::field(b, o))
}

fn read_i32(b: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes(crate::field(b, o))
}

fn read_u64(b: &[u8], o: usize) -> u64 {
    u64::from_ne_bytes(crate::field(b, o))
}

fn write_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_ne_bytes());
}

fn write_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_ne_bytes());
}

fn pack_u32s(vals: &[u32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out
}

fn pack_u64s(vals: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        out.extend_from_slice(&v.to_ne_bytes());
    }
    out
}

impl<R: FdResolver> DrmNode<R> {
    fn handle_primary_ioctl(&mut self, hdr: &InHeader, a: &IoctlIn, data: &[u8]) -> IoctlReply {
        let nr = ioc_nr(a.cmd);
        let abi = Abi::of(a);
        let fh = a.fh;

        match nr {
            // ---- Master & authentication ----
            DRM_SET_MASTER => {
                let mut core = match self.shared.0.lock() {
                    Ok(c) => c,
                    Err(_) => return IoctlReply::Error(libc::EIO),
                };
                match core.set_master(fh) {
                    Ok(()) => IoctlReply::Done { result: 0, data: vec![] },
                    Err(e) => IoctlReply::Error(e),
                }
            }
            DRM_DROP_MASTER => {
                let mut core = match self.shared.0.lock() {
                    Ok(c) => c,
                    Err(_) => return IoctlReply::Error(libc::EIO),
                };
                match core.drop_master(fh) {
                    Ok(()) => IoctlReply::Done { result: 0, data: vec![] },
                    Err(e) => IoctlReply::Error(e),
                }
            }
            DRM_GET_MAGIC => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, 4, true, |_| {
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let magic = core.get_magic(fh, &mut file.magic);
                    Ok(magic.to_ne_bytes().to_vec())
                })
            }
            DRM_AUTH_MAGIC => {
                let shared = &self.shared;
                fixed(a, data, 4, false, |d| {
                    let magic = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    core.auth_magic(fh, magic)?;
                    Ok(vec![])
                })
            }

            // ---- Client capabilities ----
            DRM_SET_CLIENT_CAP => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                fixed(a, data, 16, false, |d| {
                    let cap = read_u64(d, 0);
                    let val = read_u64(d, 8);
                    if val > 1 {
                        return Err(libc::EINVAL);
                    }
                    let on = val == 1;
                    match cap {
                        DRM_CLIENT_CAP_STEREO_3D => file.stereo_3d = on,
                        DRM_CLIENT_CAP_UNIVERSAL_PLANES => file.universal_planes = on,
                        DRM_CLIENT_CAP_ATOMIC => {
                            file.atomic = on;
                            if on {
                                file.universal_planes = true;
                                file.aspect_ratio = true;
                            }
                        }
                        DRM_CLIENT_CAP_ASPECT_RATIO => file.aspect_ratio = on,
                        DRM_CLIENT_CAP_WRITEBACK_CONNECTORS => {
                            if on {
                                if !file.atomic {
                                    return Err(libc::EINVAL);
                                }
                                return Err(libc::EOPNOTSUPP);
                            }
                        }
                        DRM_CLIENT_CAP_CURSOR_PLANE_HOTSPOT => {
                            if on && !file.atomic {
                                return Err(libc::EINVAL);
                            }
                            file.cursor_plane_hotspot = on;
                        }
                        _ => return Err(libc::EINVAL),
                    }
                    Ok(vec![])
                })
            }

            // ---- Vblank & CRTC sequence ----
            DRM_WAIT_VBLANK => {
                let sz = abi.wait_vblank_size();
                let shared = &self.shared;
                let mut notifier_out = None;
                let reply = fixed(a, data, sz, true, |d| {
                    let req_type = read_u32(d, 0);
                    let req_seq = read_u32(d, 4);
                    let signal = abi.get(d, 8);
                    if req_type & DRM_VBLANK_SIGNAL != 0 {
                        return Err(libc::EINVAL);
                    }
                    let valid_vblank_bits = DRM_VBLANK_TYPES_MASK
                        | DRM_VBLANK_HIGH_CRTC_MASK
                        | DRM_VBLANK_EVENT
                        | DRM_VBLANK_NEXTONMISS
                        | DRM_VBLANK_SECONDARY;
                    if req_type & !valid_vblank_bits != 0 {
                        return Err(libc::EINVAL);
                    }
                    let crtc_idx = if req_type & DRM_VBLANK_HIGH_CRTC_MASK != 0 {
                        ((req_type & DRM_VBLANK_HIGH_CRTC_MASK) >> DRM_VBLANK_HIGH_CRTC_SHIFT)
                            as usize
                    } else if req_type & DRM_VBLANK_SECONDARY != 0 {
                        1
                    } else {
                        0
                    };
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if crtc_idx >= core.outputs.len() {
                        return Err(libc::EINVAL);
                    }
                    let crtc_id = core.outputs[crtc_idx].crtc_id;
                    let (cur_seq, sec, usec, _) = core.vblank_now_for(crtc_idx, false);
                    let target = if req_type & DRM_VBLANK_TYPES_MASK == DRM_VBLANK_RELATIVE {
                        cur_seq.wrapping_add(req_seq)
                    } else if req_type & DRM_VBLANK_NEXTONMISS != 0 && req_seq <= cur_seq {
                        cur_seq.wrapping_add(1)
                    } else {
                        req_seq
                    };
                    // Advance global vblank sequence by at most 1 so an untrusted
                    // client passing req_seq = u32::MAX cannot poison last_vblank_seq.
                    if target == cur_seq.wrapping_add(1) && target > core.last_vblank_seq {
                        core.last_vblank_seq = target;
                    }
                    if req_type & DRM_VBLANK_EVENT != 0 {
                        let ev = DrmEventVblank {
                            event_type: DRM_EVENT_VBLANK,
                            user_data: signal,
                            tv_sec: sec,
                            tv_usec: usec,
                            sequence: target,
                            crtc_id,
                        };
                        core.enqueue_event(fh, ev.to_bytes().to_vec());
                        notifier_out = core.event_notifier.clone();
                    }
                    let mut out = vec![0u8; sz];
                    write_u32(&mut out, 0, req_type);
                    write_u32(&mut out, 4, target);
                    abi.put(&mut out, 8, sec as u64);
                    abi.put(&mut out, 8 + abi.word(), usec as u64);
                    Ok(out)
                });
                if let Some(n) = notifier_out {
                    n.on_events_ready(fh);
                }
                reply
            }

            DRM_CRTC_GET_SEQUENCE => {
                let shared = &self.shared;
                fixed(a, data, CRTC_GET_SEQ_SIZE, true, |d| {
                    let crtc_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let idx = core.output_index_by_crtc(crtc_id).ok_or(libc::ENOENT)?;
                    let (seq, _, _, now_ns) = core.vblank_now_for(idx, false);
                    let active = u32::from(core.outputs[idx].crtc.active);
                    let mut out = vec![0u8; CRTC_GET_SEQ_SIZE];
                    write_u32(&mut out, 0, crtc_id);
                    write_u32(&mut out, 4, active);
                    write_u64(&mut out, 8, seq as u64);
                    write_u64(&mut out, 16, now_ns);
                    Ok(out)
                })
            }

            DRM_CRTC_QUEUE_SEQUENCE => {
                let shared = &self.shared;
                let mut notifier_out = None;
                let reply = fixed(a, data, CRTC_QUEUE_SEQ_SIZE, true, |d| {
                    let crtc_id = read_u32(d, 0);
                    let flags = read_u32(d, 4);
                    let req_seq = read_u64(d, 8);
                    let user_data = read_u64(d, 16);
                    if flags & !(DRM_CRTC_SEQUENCE_RELATIVE | DRM_CRTC_SEQUENCE_NEXT_ON_MISS) != 0 {
                        return Err(libc::EINVAL);
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let idx = core.output_index_by_crtc(crtc_id).ok_or(libc::ENOENT)?;
                    let (cur_seq, _, _, now_ns) = core.vblank_now_for(idx, false);
                    let cur = cur_seq as u64;
                    let target = if flags & DRM_CRTC_SEQUENCE_RELATIVE != 0 {
                        cur.wrapping_add(req_seq)
                    } else if flags & DRM_CRTC_SEQUENCE_NEXT_ON_MISS != 0 && req_seq <= cur {
                        cur.wrapping_add(1)
                    } else {
                        req_seq
                    };
                    let ev = DrmEventCrtcSequence {
                        user_data,
                        time_ns: now_ns as i64,
                        sequence: target,
                    };
                    core.enqueue_event(fh, ev.to_bytes().to_vec());
                    notifier_out = core.event_notifier.clone();
                    let mut out = d.to_vec();
                    write_u64(&mut out, 8, target);
                    Ok(out)
                });
                if let Some(n) = notifier_out {
                    n.on_events_ready(fh);
                }
                reply
            }

            // ---- KMS resource & topology queries ----
            DRM_MODE_GETRESOURCES => {
                let shared = &self.shared;
                with_out_ptrs(a, data, CARD_RES_SIZE, |d| {
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let fb_ptr = read_u64(d, 0);
                    let crtc_ptr = read_u64(d, 8);
                    let conn_ptr = read_u64(d, 16);
                    let enc_ptr = read_u64(d, 24);
                    let in_fbs = read_u32(d, 32) as usize;
                    let in_crtcs = read_u32(d, 36) as usize;
                    let in_conns = read_u32(d, 40) as usize;
                    let in_encs = read_u32(d, 44) as usize;

                    let fbs: Vec<u32> = core
                        .fbs
                        .iter()
                        .filter_map(|(&id, fb)| (fb.owner_fh == fh && !fb.closed).then_some(id))
                        .collect();
                    let crtcs: Vec<u32> = core.outputs.iter().map(|o| o.crtc_id).collect();
                    let conns: Vec<u32> = core.outputs.iter().map(|o| o.connector_id).collect();
                    let encs: Vec<u32> = core.outputs.iter().map(|o| o.encoder_id).collect();

                    let mut out = d.to_vec();
                    write_u32(&mut out, 32, fbs.len() as u32);
                    write_u32(&mut out, 36, crtcs.len() as u32);
                    write_u32(&mut out, 40, conns.len() as u32);
                    write_u32(&mut out, 44, encs.len() as u32);
                    write_u32(&mut out, 48, 1); // min_width
                    write_u32(&mut out, 52, MAX_WIDTH);
                    write_u32(&mut out, 56, 1); // min_height
                    write_u32(&mut out, 60, MAX_HEIGHT);

                    let mut extras = Vec::new();
                    if in_fbs >= fbs.len() && !fbs.is_empty() {
                        let bytes = pack_u32s(&fbs);
                        extras.push((IoVec { base: fb_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_crtcs >= crtcs.len() && !crtcs.is_empty() {
                        let bytes = pack_u32s(&crtcs);
                        extras.push((IoVec { base: crtc_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_conns >= conns.len() && !conns.is_empty() {
                        let bytes = pack_u32s(&conns);
                        extras.push((IoVec { base: conn_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_encs >= encs.len() && !encs.is_empty() {
                        let bytes = pack_u32s(&encs);
                        extras.push((IoVec { base: enc_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_GETCRTC => {
                let shared = &self.shared;
                fixed(a, data, CRTC_SIZE, true, |d| {
                    let crtc_id = read_u32(d, 12);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let idx = core.output_index_by_crtc(crtc_id).ok_or(libc::ENOENT)?;
                    let output = &core.outputs[idx];
                    let mut out = vec![0u8; CRTC_SIZE];
                    write_u32(&mut out, 12, output.crtc_id);
                    write_u32(&mut out, 16, output.primary.fb_id);
                    write_u32(&mut out, 20, output.primary.src_x >> 16);
                    write_u32(&mut out, 24, output.primary.src_y >> 16);
                    write_u32(&mut out, 28, 0); // gamma_size
                    if let Some(ref mode) = output.crtc.mode
                        && output.crtc.active
                    {
                        write_u32(&mut out, 32, 1);
                        out[36..104].copy_from_slice(&mode.to_bytes());
                    }
                    Ok(out)
                })
            }

            DRM_MODE_SETCRTC => self.handle_setcrtc(a, data),

            DRM_MODE_GETENCODER => {
                let shared = &self.shared;
                fixed(a, data, GET_ENCODER_SIZE, true, |d| {
                    let enc_id = read_u32(d, 0);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let idx = core.output_index_by_encoder(enc_id).ok_or(libc::ENOENT)?;
                    let output = &core.outputs[idx];
                    let crtc_mask = 1u32 << idx;
                    let mut out = vec![0u8; GET_ENCODER_SIZE];
                    write_u32(&mut out, 0, output.encoder_id);
                    write_u32(&mut out, 4, DRM_MODE_ENCODER_VIRTUAL);
                    write_u32(&mut out, 8, output.connector.crtc_id);
                    write_u32(&mut out, 12, crtc_mask); // possible_crtcs
                    write_u32(&mut out, 16, crtc_mask); // possible_clones
                    Ok(out)
                })
            }

            DRM_MODE_GETCONNECTOR => {
                let atomic = self.files[&fh].atomic;
                let shared = &self.shared;
                with_out_ptrs(a, data, GET_CONNECTOR_SIZE, |d| {
                    let conn_id = read_u32(d, 48);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let idx = core.output_index_by_connector(conn_id).ok_or(libc::ENOENT)?;
                    let output = &core.outputs[idx];
                    let encoders_ptr = read_u64(d, 0);
                    let modes_ptr = read_u64(d, 8);
                    let props_ptr = read_u64(d, 16);
                    let prop_values_ptr = read_u64(d, 24);
                    let in_modes = read_u32(d, 32) as usize;
                    let in_props = read_u32(d, 36) as usize;
                    let in_encs = read_u32(d, 40) as usize;

                    let encs = [output.encoder_id];
                    let modes: &[DrmModeInfo] = if output.connected { &output.modes } else { &[] };
                    let props = core.obj_properties(conn_id, DRM_MODE_OBJECT_CONNECTOR, atomic)?;

                    let mut out = d.to_vec();
                    write_u32(&mut out, 32, modes.len() as u32);
                    write_u32(&mut out, 36, props.len() as u32);
                    write_u32(&mut out, 40, encs.len() as u32);
                    write_u32(
                        &mut out,
                        44,
                        if output.connector.crtc_id != 0 { output.encoder_id } else { 0 },
                    );
                    write_u32(&mut out, 48, output.connector_id);
                    write_u32(&mut out, 52, output.connector_type);
                    write_u32(&mut out, 56, output.connector_type_id);
                    write_u32(
                        &mut out,
                        60,
                        if output.connected { DRM_MODE_CONNECTED } else { DRM_MODE_DISCONNECTED },
                    );
                    write_u32(&mut out, 64, if output.connected { output.phys_width_mm } else { 0 });
                    write_u32(&mut out, 68, if output.connected { output.phys_height_mm } else { 0 });
                    write_u32(&mut out, 72, DRM_MODE_SUBPIXEL_UNKNOWN);
                    write_u32(&mut out, 76, 0);

                    let mut extras = Vec::new();
                    if in_encs >= encs.len() {
                        let bytes = pack_u32s(&encs);
                        extras.push((IoVec { base: encoders_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_modes >= modes.len() && !modes.is_empty() {
                        let mut bytes = Vec::with_capacity(modes.len() * MODEINFO_SIZE);
                        for m in modes {
                            bytes.extend_from_slice(&m.to_bytes());
                        }
                        extras.push((IoVec { base: modes_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_props >= props.len() && !props.is_empty() {
                        let prop_ids: Vec<u32> = props.iter().map(|(id, _)| *id).collect();
                        let prop_vals: Vec<u64> = props.iter().map(|(_, v)| *v).collect();
                        let id_bytes = pack_u32s(&prop_ids);
                        let val_bytes = pack_u64s(&prop_vals);
                        extras.push((IoVec { base: props_ptr, len: id_bytes.len() as u64 }, id_bytes));
                        extras.push((IoVec { base: prop_values_ptr, len: val_bytes.len() as u64 }, val_bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_GETPLANERESOURCES => {
                let universal = self.files[&fh].universal_planes;
                let shared = &self.shared;
                with_out_ptrs(a, data, GET_PLANE_RES_SIZE, |d| {
                    let ptr = read_u64(d, 0);
                    let in_count = read_u32(d, 8) as usize;
                    let planes: Vec<u32> = if universal {
                        let core = shared.0.lock().map_err(|_| libc::EIO)?;
                        core.outputs
                            .iter()
                            .flat_map(|o| [o.primary.id, o.cursor.id])
                            .collect()
                    } else {
                        Vec::new()
                    };
                    let mut out = d.to_vec();
                    write_u32(&mut out, 8, planes.len() as u32);
                    let mut extras = Vec::new();
                    if in_count >= planes.len() && !planes.is_empty() {
                        let bytes = pack_u32s(&planes);
                        extras.push((IoVec { base: ptr, len: bytes.len() as u64 }, bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_GETPLANE => {
                let shared = &self.shared;
                with_out_ptrs(a, data, GET_PLANE_SIZE, |d| {
                    let plane_id = read_u32(d, 0);
                    let in_formats = read_u32(d, 20) as usize;
                    let formats_ptr = read_u64(d, 24);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let (idx, is_primary) =
                        core.output_index_by_plane(plane_id).ok_or(libc::ENOENT)?;
                    let output = &core.outputs[idx];
                    let (plane, formats) = if is_primary {
                        (&output.primary, PRIMARY_FORMATS)
                    } else {
                        (&output.cursor, CURSOR_FORMATS)
                    };
                    let mut out = d.to_vec();
                    write_u32(&mut out, 0, plane.id);
                    write_u32(&mut out, 4, plane.crtc_id);
                    write_u32(&mut out, 8, plane.fb_id);
                    write_u32(&mut out, 12, 1u32 << idx); // possible_crtcs
                    write_u32(&mut out, 16, 0); // gamma_size
                    write_u32(&mut out, 20, formats.len() as u32);
                    let mut extras = Vec::new();
                    if in_formats >= formats.len() && !formats.is_empty() {
                        let bytes = pack_u32s(formats);
                        extras.push((IoVec { base: formats_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_GETPROPERTY => {
                let shared = &self.shared;
                with_out_ptrs(a, data, GET_PROPERTY_SIZE, |d| {
                    let values_ptr = read_u64(d, 0);
                    let enum_ptr = read_u64(d, 8);
                    let prop_id = read_u32(d, 16);
                    let in_values = read_u32(d, 56) as usize;
                    let in_enums = read_u32(d, 60) as usize;
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let def = core.props.get(&prop_id).ok_or(libc::ENOENT)?;

                    let mut out = d.to_vec();
                    write_u32(&mut out, 16, def.id);
                    write_u32(&mut out, 20, def.flags);
                    out[24..56].fill(0);
                    let name_bytes = def.name.as_bytes();
                    let n = name_bytes.len().min(31);
                    out[24..24 + n].copy_from_slice(&name_bytes[..n]);
                    write_u32(&mut out, 56, def.values.len() as u32);
                    write_u32(&mut out, 60, def.enums.len() as u32);

                    let mut extras = Vec::new();
                    if in_values >= def.values.len() && !def.values.is_empty() {
                        let bytes = pack_u64s(&def.values);
                        extras.push((IoVec { base: values_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    if in_enums >= def.enums.len() && !def.enums.is_empty() {
                        let mut bytes = Vec::with_capacity(def.enums.len() * PROPERTY_ENUM_SIZE);
                        for &(val, ename) in &def.enums {
                            let mut e = [0u8; PROPERTY_ENUM_SIZE];
                            e[0..8].copy_from_slice(&val.to_ne_bytes());
                            let eb = ename.as_bytes();
                            let en = eb.len().min(31);
                            e[8..8 + en].copy_from_slice(&eb[..en]);
                            bytes.extend_from_slice(&e);
                        }
                        extras.push((IoVec { base: enum_ptr, len: bytes.len() as u64 }, bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_OBJ_GETPROPERTIES => {
                let atomic = self.files[&fh].atomic;
                let shared = &self.shared;
                with_out_ptrs(a, data, OBJ_GET_PROPERTIES_SIZE, |d| {
                    let props_ptr = read_u64(d, 0);
                    let values_ptr = read_u64(d, 8);
                    let in_count = read_u32(d, 16) as usize;
                    let obj_id = read_u32(d, 20);
                    let obj_type = read_u32(d, 24);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let props = core.obj_properties(obj_id, obj_type, atomic)?;

                    let mut out = d.to_vec();
                    write_u32(&mut out, 16, props.len() as u32);
                    let mut extras = Vec::new();
                    if in_count >= props.len() && !props.is_empty() {
                        let prop_ids: Vec<u32> = props.iter().map(|(id, _)| *id).collect();
                        let prop_vals: Vec<u64> = props.iter().map(|(_, v)| *v).collect();
                        let id_bytes = pack_u32s(&prop_ids);
                        let val_bytes = pack_u64s(&prop_vals);
                        extras.push((IoVec { base: props_ptr, len: id_bytes.len() as u64 }, id_bytes));
                        extras.push((IoVec { base: values_ptr, len: val_bytes.len() as u64 }, val_bytes));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_SETPROPERTY => {
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, CONNECTOR_SET_PROPERTY_SIZE, false, |d| {
                    let value = read_u64(d, 0);
                    let prop_id = read_u32(d, 8);
                    let conn_id = read_u32(d, 12);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.is_master(fh) {
                        return Err(libc::EACCES);
                    }
                    if core.output_index_by_connector(conn_id).is_none() {
                        return Err(libc::ENOENT);
                    }
                    let mut cand = core.outputs.clone();
                    let idx = core.apply_prop(&mut cand, conn_id, prop_id, value)?;
                    core.outputs = cand;
                    let (vseq, _, _, _) = core.vblank_now_for(idx, false);
                    let commit = core.record_commit_for(idx, vseq, false);
                    post = Some((core.commit_sink.clone(), commit));
                    Ok(vec![])
                });
                if let Some((sink, commit)) = post {
                    Self::deliver_post_commit(sink, Some(commit), None, None);
                }
                reply
            }

            DRM_MODE_OBJ_SETPROPERTY => {
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, OBJ_SET_PROPERTY_SIZE, false, |d| {
                    let value = read_u64(d, 0);
                    let prop_id = read_u32(d, 8);
                    let obj_id = read_u32(d, 12);
                    let obj_type = read_u32(d, 16);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.is_master(fh) {
                        return Err(libc::EACCES);
                    }
                    let actual_type = if core.output_index_by_connector(obj_id).is_some() {
                        kms::DRM_MODE_OBJECT_CONNECTOR
                    } else if core.output_index_by_crtc(obj_id).is_some() {
                        kms::DRM_MODE_OBJECT_CRTC
                    } else if core.output_index_by_plane(obj_id).is_some() {
                        kms::DRM_MODE_OBJECT_PLANE
                    } else {
                        return Err(libc::ENOENT);
                    };
                    if obj_type != kms::DRM_MODE_OBJECT_ANY && obj_type != actual_type {
                        return Err(libc::ENOENT);
                    }
                    let old_mode_ids: Vec<u32> = core.outputs.iter().map(|o| o.crtc.mode_id).collect();
                    let mut cand = core.outputs.clone();
                    let idx = core.apply_prop(&mut cand, obj_id, prop_id, value)?;
                    core.outputs = cand;
                    for old_id in old_mode_ids {
                        core.cleanup_detached_blob(old_id);
                    }
                    let (vseq, _, _, _) = core.vblank_now_for(idx, false);
                    let commit = core.record_commit_for(idx, vseq, false);
                    post = Some((core.commit_sink.clone(), commit));
                    Ok(vec![])
                });
                if let Some((sink, commit)) = post {
                    Self::deliver_post_commit(sink, Some(commit), None, None);
                }
                reply
            }

            // ---- Property blobs ----
            DRM_MODE_GETPROPBLOB => {
                let shared = &self.shared;
                with_out_ptrs(a, data, GET_BLOB_SIZE, |d| {
                    let blob_id = read_u32(d, 0);
                    let in_len = read_u32(d, 4) as usize;
                    let data_ptr = read_u64(d, 8);
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let blob = core.blobs.get(&blob_id).ok_or(libc::ENOENT)?;
                    let mut out = d.to_vec();
                    write_u32(&mut out, 4, blob.data.len() as u32);
                    let mut extras = Vec::new();
                    if in_len >= blob.data.len() && !blob.data.is_empty() {
                        extras.push((
                            IoVec { base: data_ptr, len: blob.data.len() as u64 },
                            blob.data.clone(),
                        ));
                    }
                    Ok((out, extras))
                })
            }

            DRM_MODE_CREATEPROPBLOB => self.handle_create_blob(a, data),

            DRM_MODE_DESTROYPROPBLOB => {
                let shared = &self.shared;
                fixed(a, data, DESTROY_BLOB_SIZE, true, |d| {
                    let blob_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    core.destroy_blob(fh, blob_id)?;
                    Ok(d.to_vec())
                })
            }

            // ---- Dumb buffers ----
            DRM_MODE_CREATE_DUMB => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, CREATE_DUMB_SIZE, true, |d| {
                    let height = read_u32(d, 0);
                    let width = read_u32(d, 4);
                    let bpp = read_u32(d, 8);
                    let flags = read_u32(d, 12);
                    if flags != 0 {
                        return Err(libc::EINVAL);
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let mut file_dumb_count = 0usize;
                    let mut file_dumb_bytes = 0u64;
                    for &gid in file.by_gem_id.keys() {
                        if let Some(d) = core.gems.dumb_by_gem_id(gid) {
                            file_dumb_count += 1;
                            file_dumb_bytes = file_dumb_bytes.saturating_add(d.size);
                        }
                    }
                    let info = core.gems.create_dumb_checked(
                        width,
                        height,
                        bpp,
                        file_dumb_count,
                        file_dumb_bytes,
                    )?;
                    let handle = file.insert_gem(info.gem_id);
                    let mut out = d.to_vec();
                    write_u32(&mut out, 16, handle);
                    write_u32(&mut out, 20, info.pitch);
                    write_u64(&mut out, 24, info.size);
                    Ok(out)
                })
            }

            DRM_MODE_MAP_DUMB => {
                let Some(file) = self.files.get(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, MAP_DUMB_SIZE, true, |d| {
                    let handle = read_u32(d, 0);
                    let gem_id = *file.gem_handles.get(&handle).ok_or(libc::ENOENT)?;
                    let core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let info = core.gems.dumb_by_gem_id(gem_id).ok_or(libc::EINVAL)?;
                    let mut out = d.to_vec();
                    write_u64(&mut out, 8, info.mmap_offset);
                    Ok(out)
                })
            }

            DRM_MODE_DESTROY_DUMB => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, DESTROY_DUMB_SIZE, true, |d| {
                    let handle = read_u32(d, 0);
                    let gem_id = *file.gem_handles.get(&handle).ok_or(libc::ENOENT)?;
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if core.gems.dumb_by_gem_id(gem_id).is_none() {
                        return Err(libc::EINVAL);
                    }
                    file.close_gem(handle);
                    core.gems.release(gem_id);
                    Ok(d.to_vec())
                })
            }

            // ---- Framebuffers ----
            DRM_MODE_ADDFB => {
                let Some(file) = self.files.get(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, FB_CMD_SIZE, true, |d| {
                    let width = read_u32(d, 4);
                    let height = read_u32(d, 8);
                    let pitch = read_u32(d, 12);
                    let bpp = read_u32(d, 16);
                    let depth = read_u32(d, 20);
                    let handle = read_u32(d, 24);
                    let fourcc = kms::legacy_fb_format(bpp, depth).ok_or(libc::EINVAL)?;
                    let gem_id = *file.gem_handles.get(&handle).ok_or(libc::ENOENT)?;
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let fb_id = core.add_fb(
                        fh,
                        width,
                        height,
                        fourcc,
                        0,
                        [gem_id, 0, 0, 0],
                        handle,
                        [pitch, 0, 0, 0],
                        [0; 4],
                        [0; 4],
                    )?;
                    let mut out = d.to_vec();
                    write_u32(&mut out, 0, fb_id);
                    Ok(out)
                })
            }

            DRM_MODE_ADDFB2 => {
                let Some(file) = self.files.get(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, FB_CMD2_SIZE, true, |d| {
                    let width = read_u32(d, 4);
                    let height = read_u32(d, 8);
                    let pixel_format = read_u32(d, 12);
                    let flags = read_u32(d, 16);
                    let mut handles = [0u32; 4];
                    let mut pitches = [0u32; 4];
                    let mut offsets = [0u32; 4];
                    let mut modifiers = [0u64; 4];
                    for i in 0..4 {
                        handles[i] = read_u32(d, 20 + i * 4);
                        pitches[i] = read_u32(d, 36 + i * 4);
                        offsets[i] = read_u32(d, 52 + i * 4);
                        modifiers[i] = read_u64(d, 72 + i * 8);
                    }
                    let mut plane_gem_ids = [0u64; 4];
                    for i in 0..4 {
                        if handles[i] != 0 {
                            plane_gem_ids[i] = *file.gem_handles.get(&handles[i]).ok_or(libc::ENOENT)?;
                        }
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let fb_id = core.add_fb(
                        fh,
                        width,
                        height,
                        pixel_format,
                        flags,
                        plane_gem_ids,
                        handles[0],
                        pitches,
                        offsets,
                        modifiers,
                    )?;
                    let mut out = d.to_vec();
                    write_u32(&mut out, 0, fb_id);
                    Ok(out)
                })
            }

            DRM_MODE_GETFB => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, FB_CMD_SIZE, true, |d| {
                    let fb_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let info = core.fbs.get(&fb_id).ok_or(libc::ENOENT)?.info.clone();
                    let handle = if core.is_master(fh) {
                        if let Some(obj) = core.gems.get(info.gem_id).cloned() {
                            let (h, is_new) = file.ensure_gem_handle(info.gem_id, &obj);
                            if is_new {
                                core.gems.add_ref(info.gem_id);
                            }
                            h
                        } else {
                            0
                        }
                    } else {
                        0
                    };
                    let mut out = vec![0u8; FB_CMD_SIZE];
                    write_u32(&mut out, 0, info.fb_id);
                    write_u32(&mut out, 4, info.width);
                    write_u32(&mut out, 8, info.height);
                    write_u32(&mut out, 12, info.stride);
                    write_u32(&mut out, 16, info.bpp);
                    write_u32(&mut out, 20, info.depth);
                    write_u32(&mut out, 24, handle);
                    Ok(out)
                })
            }

            DRM_MODE_GETFB2 => {
                let Some(file) = self.files.get_mut(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, FB_CMD2_SIZE, true, |d| {
                    let fb_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let info = core.fbs.get(&fb_id).ok_or(libc::ENOENT)?.info.clone();
                    let is_master = core.is_master(fh);
                    let mut handles = [0u32; 4];
                    if is_master {
                        let mut assigned: HashMap<u64, u32> = HashMap::new();
                        for (handle, gid) in handles.iter_mut().zip(info.plane_gem_ids) {
                            if gid != 0 {
                                *handle = if let Some(&h) = assigned.get(&gid) {
                                    h
                                } else {
                                    let h = file.alloc_fresh_gem_handle(gid);
                                    core.gems.add_ref(gid);
                                    assigned.insert(gid, h);
                                    h
                                };
                            }
                        }
                    }
                    let mut out = vec![0u8; FB_CMD2_SIZE];
                    write_u32(&mut out, 0, info.fb_id);
                    write_u32(&mut out, 4, info.width);
                    write_u32(&mut out, 8, info.height);
                    write_u32(&mut out, 12, info.fourcc);
                    write_u32(&mut out, 16, info.flags);
                    for (i, handle) in handles.into_iter().enumerate() {
                        write_u32(&mut out, 20 + i * 4, handle);
                        write_u32(&mut out, 36 + i * 4, info.pitches[i]);
                        write_u32(&mut out, 52 + i * 4, info.offsets[i]);
                        write_u64(&mut out, 72 + i * 8, info.modifiers[i]);
                    }
                    Ok(out)
                })
            }

            DRM_MODE_RMFB => {
                let shared = &self.shared;
                fixed(a, data, RMFB_SIZE, true, |d| {
                    let fb_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    core.remove_fb_for_file(fh, fb_id)?;
                    Ok(d.to_vec())
                })
            }

            DRM_MODE_CLOSEFB => {
                let shared = &self.shared;
                fixed(a, data, CLOSEFB_SIZE, true, |d| {
                    let fb_id = read_u32(d, 0);
                    let pad = read_u32(d, 4);
                    if pad != 0 {
                        return Err(libc::EINVAL);
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    core.close_fb_for_file(fh, fb_id)?;
                    Ok(d.to_vec())
                })
            }

            DRM_MODE_DIRTYFB => {
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, DIRTYFB_SIZE, true, |d| {
                    let fb_id = read_u32(d, 0);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.fbs.contains_key(&fb_id) {
                        return Err(libc::ENOENT);
                    }
                    let active_idxs: Vec<usize> = core
                        .outputs
                        .iter()
                        .enumerate()
                        .filter_map(|(i, o)| {
                            (o.primary.fb_id == fb_id && o.crtc.active).then_some(i)
                        })
                        .collect();
                    if !active_idxs.is_empty() {
                        let mut commits = Vec::with_capacity(active_idxs.len());
                        for idx in active_idxs {
                            let (vseq, _, _, _) = core.vblank_now_for(idx, false);
                            commits.push(core.record_commit_for(idx, vseq, false));
                        }
                        post = Some((core.commit_sink.clone(), commits));
                    }
                    Ok(d.to_vec())
                });
                if let Some((sink, commits)) = post {
                    Self::deliver_post_batch(sink, commits, None, Vec::new(), None, None);
                }
                reply
            }

            // ---- Legacy planes & cursors ----
            DRM_MODE_SETPLANE => {
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, SET_PLANE_SIZE, true, |d| {
                    let plane_id = read_u32(d, 0);
                    let crtc_id = read_u32(d, 4);
                    let fb_id = read_u32(d, 8);
                    let crtc_x = read_i32(d, 16);
                    let crtc_y = read_i32(d, 20);
                    let crtc_w = read_u32(d, 24);
                    let crtc_h = read_u32(d, 28);
                    let src_x = read_u32(d, 32);
                    let src_y = read_u32(d, 36);
                    let src_h = read_u32(d, 40);
                    let src_w = read_u32(d, 44);
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.is_master(fh) {
                        return Err(libc::EACCES);
                    }
                    let (idx, is_primary) =
                        core.output_index_by_plane(plane_id).ok_or(libc::ENOENT)?;
                    let expected_crtc = core.outputs[idx].crtc_id;
                    if crtc_id != 0 && crtc_id != expected_crtc {
                        return Err(libc::ENOENT);
                    }
                    if fb_id != 0 && crtc_id == 0 {
                        return Err(libc::EINVAL);
                    }
                    if fb_id != 0 && !core.fbs.contains_key(&fb_id) {
                        return Err(libc::ENOENT);
                    }
                    let plane = if is_primary {
                        &mut core.outputs[idx].primary
                    } else {
                        &mut core.outputs[idx].cursor
                    };
                    if fb_id == 0 {
                        plane.fb_id = 0;
                        plane.crtc_id = 0;
                    } else {
                        plane.fb_id = fb_id;
                        plane.crtc_id = crtc_id;
                        plane.crtc_x = crtc_x;
                        plane.crtc_y = crtc_y;
                        plane.crtc_w = crtc_w;
                        plane.crtc_h = crtc_h;
                        plane.src_x = src_x;
                        plane.src_y = src_y;
                        plane.src_w = src_w;
                        plane.src_h = src_h;
                    }
                    if !is_primary {
                        core.release_legacy_cursor_gem(idx);
                    }
                    let (vseq, _, _, _) = core.vblank_now_for(idx, false);
                    let commit = core.record_commit_for(idx, vseq, false);
                    post = Some((core.commit_sink.clone(), commit));
                    Ok(d.to_vec())
                });
                if let Some((sink, commit)) = post {
                    Self::deliver_post_commit(sink, Some(commit), None, None);
                }
                reply
            }

            DRM_MODE_CURSOR | DRM_MODE_CURSOR2 => {
                let sz = if nr == DRM_MODE_CURSOR2 { CURSOR2_SIZE } else { CURSOR_SIZE };
                let Some(file) = self.files.get(&fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, sz, true, |d| {
                    let flags = read_u32(d, 0);
                    let crtc_id = read_u32(d, 4);
                    let x = read_i32(d, 8);
                    let y = read_i32(d, 12);
                    let width = read_u32(d, 16);
                    let height = read_u32(d, 20);
                    let handle = read_u32(d, 24);
                    if flags == 0 || (flags & !DRM_MODE_CURSOR_FLAGS) != 0 {
                        return Err(libc::EINVAL);
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.is_master(fh) {
                        return Err(libc::EACCES);
                    }
                    let idx = core.output_index_by_crtc(crtc_id).ok_or(libc::ENOENT)?;
                    if flags & DRM_MODE_CURSOR_BO != 0 && handle != 0 {
                        if width == 0 || height == 0 || width > kms::MAX_WIDTH || height > kms::MAX_HEIGHT {
                            return Err(libc::EINVAL);
                        }
                        let gem_id = *file.gem_handles.get(&handle).ok_or(libc::ENOENT)?;
                        if !core.gems.add_ref(gem_id) {
                            return Err(libc::ENOENT);
                        }
                        let old_gem_id = core.outputs[idx].legacy_cursor_gem_id;
                        let output = &mut core.outputs[idx];
                        output.legacy_cursor_gem_id = gem_id;
                        output.legacy_cursor_w = width;
                        output.legacy_cursor_h = height;
                        output.cursor.fb_id = 0;
                        output.cursor.crtc_id = crtc_id;
                        output.cursor.crtc_w = width;
                        output.cursor.crtc_h = height;
                        if old_gem_id != 0 {
                            core.gems.release(old_gem_id);
                        }
                    } else if flags & DRM_MODE_CURSOR_BO != 0 {
                        core.release_legacy_cursor_gem(idx);
                        let output = &mut core.outputs[idx];
                        output.cursor.fb_id = 0;
                        output.cursor.crtc_id = 0;
                    }
                    if flags & DRM_MODE_CURSOR_MOVE != 0 {
                        let output = &mut core.outputs[idx];
                        output.cursor.crtc_x = x;
                        output.cursor.crtc_y = y;
                    }
                    if flags & DRM_MODE_CURSOR_BO != 0 && nr == DRM_MODE_CURSOR2 {
                        let output = &mut core.outputs[idx];
                        output.cursor_hot_x = read_i32(d, 28);
                        output.cursor_hot_y = read_i32(d, 32);
                    }
                    let (vseq, _, _, _) = core.vblank_now_for(idx, false);
                    let commit = core.record_commit_for(idx, vseq, false);
                    post = Some((core.commit_sink.clone(), commit));
                    Ok(d.to_vec())
                });
                if let Some((sink, commit)) = post {
                    Self::deliver_post_commit(sink, Some(commit), None, None);
                }
                reply
            }

            // ---- Scanout pageflip & atomic commit ----
            DRM_MODE_PAGE_FLIP => {
                let shared = &self.shared;
                let mut post = None;
                let reply = fixed(a, data, PAGE_FLIP_SIZE, true, |d| {
                    let crtc_id = read_u32(d, 0);
                    let fb_id = read_u32(d, 4);
                    let flags = read_u32(d, 8);
                    let user_data = read_u64(d, 16);
                    if flags & !DRM_MODE_PAGE_FLIP_FLAGS != 0 {
                        return Err(libc::EINVAL);
                    }
                    // DRM_CAP_ASYNC_PAGE_FLIP == 0 and DRM_CAP_PAGE_FLIP_TARGET == 0:
                    // reject async and target-sequence page-flip flags per Linux DRM ABI.
                    if flags
                        & (kms::DRM_MODE_PAGE_FLIP_ASYNC
                            | kms::DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE
                            | kms::DRM_MODE_PAGE_FLIP_TARGET_RELATIVE)
                        != 0
                    {
                        return Err(libc::EINVAL);
                    }
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    if !core.is_master(fh) {
                        return Err(libc::EACCES);
                    }
                    let idx = core.output_index_by_crtc(crtc_id).ok_or(libc::ENOENT)?;
                    if !core.outputs[idx].crtc.active {
                        return Err(libc::EINVAL);
                    }
                    if !core.fbs.contains_key(&fb_id) {
                        return Err(libc::ENOENT);
                    }
                    core.outputs[idx].primary.fb_id = fb_id;
                    core.outputs[idx].primary.crtc_id = crtc_id;
                    let (vseq, sec, usec, _) = core.vblank_now_for(idx, true);
                    let commit = core.record_commit_for(idx, vseq, false);
                    let mut notify_fh = None;
                    if flags & DRM_MODE_PAGE_FLIP_EVENT != 0 {
                        if core.presenter_paced_flips
                            && core.commit_sink.is_some()
                            && commit.active
                            && commit.backing.is_some()
                        {
                            core.pending_flips.push_back(PendingFlipEvent {
                                fh,
                                crtc_id,
                                commit_seq: commit.commit_seq,
                                user_data,
                            });
                        } else {
                            let ev = DrmEventVblank {
                                event_type: DRM_EVENT_FLIP_COMPLETE,
                                user_data,
                                tv_sec: sec,
                                tv_usec: usec,
                                sequence: vseq,
                                crtc_id,
                            };
                            core.enqueue_event(fh, ev.to_bytes().to_vec());
                            notify_fh = Some(fh);
                        }
                    }
                    post = Some((
                        core.commit_sink.clone(),
                        commit,
                        core.event_notifier.clone(),
                        notify_fh,
                    ));
                    Ok(d.to_vec())
                });
                if let Some((sink, commit, notifier, notify_fh)) = post {
                    Self::deliver_post_commit(sink, Some(commit), notifier, notify_fh);
                }
                reply
            }

            DRM_MODE_ATOMIC => self.handle_atomic(a, data),

            DRM_MODE_LIST_LESSEES => fixed(a, data, LIST_LESSEES_SIZE, true, |d| {
                if read_u32(d, 4) != 0 {
                    return Err(libc::EINVAL);
                }
                // Virtual KMS has zero active DRM leases.
                let mut out = d.to_vec();
                write_u32(&mut out, 0, 0);
                Ok(out)
            }),

            DRM_SET_CLIENT_NAME => fixed(a, data, SET_CLIENT_NAME_SIZE, true, |d| Ok(d.to_vec())),

            _ if (DRM_MODE_FIRST..=DRM_MODE_LAST).contains(&nr) => {
                self.log_once(nr, a.cmd, hdr.pid, "unsupported KMS ioctl on primary node: EOPNOTSUPP");
                IoctlReply::Error(libc::EOPNOTSUPP)
            }

            _ => {
                self.log_once(nr, a.cmd, hdr.pid, "unhandled on primary node: EINVAL");
                IoctlReply::Error(libc::EINVAL)
            }
        }
    }

    fn handle_create_blob(&mut self, a: &IoctlIn, data: &[u8]) -> IoctlReply {
        let fh = a.fh;
        let whole = IoVec { base: a.arg, len: CREATE_BLOB_SIZE as u64 };
        if data.len() < CREATE_BLOB_SIZE {
            return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
        }
        let data_ptr = read_u64(data, 0);
        let length = read_u32(data, 8) as usize;
        if length == 0 || length > MAX_BLOB_SIZE {
            return IoctlReply::Error(libc::EINVAL);
        }
        if data_ptr == 0 {
            return IoctlReply::Error(libc::EFAULT);
        }
        let want_in = CREATE_BLOB_SIZE + length;
        if data.len() != want_in || a.out_size as usize != CREATE_BLOB_SIZE {
            return IoctlReply::Retry {
                input: vec![whole, IoVec { base: data_ptr, len: length as u64 }],
                output: vec![whole],
            };
        }
        let mut core = match self.shared.0.lock() {
            Ok(c) => c,
            Err(_) => return IoctlReply::Error(libc::EIO),
        };
        let blob_id = match core.create_blob(fh, data[CREATE_BLOB_SIZE..].to_vec()) {
            Ok(id) => id,
            Err(e) => return IoctlReply::Error(e),
        };
        let mut out = data[..CREATE_BLOB_SIZE].to_vec();
        write_u32(&mut out, 12, blob_id);
        IoctlReply::Done { result: 0, data: out }
    }

    fn handle_setcrtc(&mut self, a: &IoctlIn, data: &[u8]) -> IoctlReply {
        let fh = a.fh;
        let whole = IoVec { base: a.arg, len: CRTC_SIZE as u64 };
        if data.len() < CRTC_SIZE {
            return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
        }
        let set_conns_ptr = read_u64(data, 0);
        let count_conns = read_u32(data, 8) as usize;
        if count_conns > 16 {
            return IoctlReply::Error(libc::EINVAL);
        }
        if count_conns > 0 && set_conns_ptr == 0 {
            return IoctlReply::Error(libc::EFAULT);
        }
        let want_in = CRTC_SIZE + count_conns * 4;
        if data.len() != want_in || a.out_size as usize != CRTC_SIZE {
            let mut input = vec![whole];
            if count_conns > 0 {
                input.push(IoVec { base: set_conns_ptr, len: (count_conns * 4) as u64 });
            }
            return IoctlReply::Retry { input, output: vec![whole] };
        }

        let crtc_id = read_u32(data, 12);
        let fb_id = read_u32(data, 16);
        let x = read_u32(data, 20);
        let y = read_u32(data, 24);
        let mode_valid = read_u32(data, 32);
        let mut conns = Vec::with_capacity(count_conns);
        for i in 0..count_conns {
            conns.push(read_u32(data, CRTC_SIZE + i * 4));
        }

        let (sink, commit, modeset_sink, modesets) = {
            let mut core = match self.shared.0.lock() {
                Ok(c) => c,
                Err(_) => return IoctlReply::Error(libc::EIO),
            };
            if !core.is_master(fh) {
                return IoctlReply::Error(libc::EACCES);
            }
            let Some(idx) = core.output_index_by_crtc(crtc_id) else {
                return IoctlReply::Error(libc::ENOENT);
            };
            let expected_conn = core.outputs[idx].connector_id;
            let old_mode_id = core.outputs[idx].crtc.mode_id;
            if fb_id == 0 && count_conns == 0 {
                let output = &mut core.outputs[idx];
                output.crtc.active = false;
                output.crtc.mode_id = 0;
                output.crtc.mode = None;
                output.connector.crtc_id = 0;
                output.primary.fb_id = 0;
                output.primary.crtc_id = 0;
            } else {
                if count_conns != 1 || conns[0] != expected_conn {
                    return IoctlReply::Error(libc::ENOENT);
                }
                if fb_id == 0 || !core.fbs.contains_key(&fb_id) {
                    return IoctlReply::Error(libc::ENOENT);
                }
                if mode_valid == 0 {
                    return IoctlReply::Error(libc::EINVAL);
                }
                let Some(mode) = DrmModeInfo::from_bytes(&data[36..104]) else {
                    return IoctlReply::Error(libc::EINVAL);
                };
                if mode.hdisplay == 0 || mode.vdisplay == 0 {
                    return IoctlReply::Error(libc::EINVAL);
                }
                if x > u16::MAX as u32 || y > u16::MAX as u32 {
                    return IoctlReply::Error(libc::EINVAL);
                }
                let blob_id = core.alloc_obj_id();
                core.blobs.insert(
                    blob_id,
                    kms::BlobEntry { data: mode.to_bytes().to_vec(), immutable: false, owner_fh: None },
                );
                let w = mode.hdisplay as u32;
                let h = mode.vdisplay as u32;
                let output = &mut core.outputs[idx];
                output.crtc.active = true;
                output.crtc.mode_id = blob_id;
                output.crtc.mode = Some(mode);
                output.connector.crtc_id = crtc_id;
                output.primary.crtc_id = crtc_id;
                output.primary.fb_id = fb_id;
                output.primary.src_x = x << 16;
                output.primary.src_y = y << 16;
                output.primary.src_w = w << 16;
                output.primary.src_h = h << 16;
                output.primary.crtc_x = 0;
                output.primary.crtc_y = 0;
                output.primary.crtc_w = w;
                output.primary.crtc_h = h;
            }
            core.cleanup_detached_blob(old_mode_id);
            let modesets = core.record_modeset_request(idx).into_iter().collect();
            let (vseq, _, _, _) = core.vblank_now_for(idx, true);
            let commit = core.record_commit_for(idx, vseq, true);
            (core.commit_sink.clone(), commit, core.modeset_sink.clone(), modesets)
        };
        Self::deliver_post_batch(sink, vec![commit], modeset_sink, modesets, None, None);
        IoctlReply::Done { result: 0, data: data[..CRTC_SIZE].to_vec() }
    }

    fn handle_atomic(&mut self, a: &IoctlIn, data: &[u8]) -> IoctlReply {
        let fh = a.fh;
        let whole = IoVec { base: a.arg, len: ATOMIC_SIZE as u64 };
        if data.len() < ATOMIC_SIZE {
            return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
        }
        let flags = read_u32(data, 0);
        let count_objs = read_u32(data, 4) as usize;
        let objs_ptr = read_u64(data, 8);
        let count_props_ptr = read_u64(data, 16);
        let props_ptr = read_u64(data, 24);
        let prop_values_ptr = read_u64(data, 32);
        let reserved = read_u64(data, 40);
        let user_data = read_u64(data, 48);

        if reserved != 0 || (flags & !DRM_MODE_ATOMIC_FLAGS) != 0 {
            return IoctlReply::Error(libc::EINVAL);
        }
        // DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP == 0, and Linux DRM also forbids
        // combining DRM_MODE_ATOMIC_ALLOW_MODESET with DRM_MODE_PAGE_FLIP_ASYNC.
        if flags & kms::DRM_MODE_PAGE_FLIP_ASYNC != 0 {
            return IoctlReply::Error(libc::EINVAL);
        }
        if (flags & DRM_MODE_ATOMIC_TEST_ONLY != 0) && (flags & DRM_MODE_PAGE_FLIP_EVENT != 0) {
            return IoctlReply::Error(libc::EINVAL);
        }
        if !self.files[&fh].atomic {
            return IoctlReply::Error(libc::EINVAL);
        }
        if count_objs > 64 {
            return IoctlReply::Error(libc::EINVAL);
        }

        // Round 2 -> fetch objs[] and count_props[].
        let stage2_len = ATOMIC_SIZE + count_objs * 8;
        if count_objs > 0 && data.len() < stage2_len {
            if objs_ptr == 0 || count_props_ptr == 0 {
                return IoctlReply::Error(libc::EFAULT);
            }
            return IoctlReply::Retry {
                input: vec![
                    whole,
                    IoVec { base: objs_ptr, len: (count_objs * 4) as u64 },
                    IoVec { base: count_props_ptr, len: (count_objs * 4) as u64 },
                ],
                output: vec![whole],
            };
        }

        let mut objs = Vec::with_capacity(count_objs);
        let mut count_props = Vec::with_capacity(count_objs);
        let mut total_props: usize = 0;
        for i in 0..count_objs {
            objs.push(read_u32(data, ATOMIC_SIZE + i * 4));
            let cp = read_u32(data, ATOMIC_SIZE + count_objs * 4 + i * 4) as usize;
            total_props = match total_props.checked_add(cp) {
                Some(n) if n <= 256 => n,
                _ => return IoctlReply::Error(libc::EINVAL),
            };
            count_props.push(cp);
        }

        // Round 3 -> fetch props[] and prop_values[].
        let stage3_len = stage2_len + total_props * 12;
        if data.len() != stage3_len {
            if total_props > 0 && (props_ptr == 0 || prop_values_ptr == 0) {
                return IoctlReply::Error(libc::EFAULT);
            }
            let mut input = vec![whole];
            if count_objs > 0 {
                input.push(IoVec { base: objs_ptr, len: (count_objs * 4) as u64 });
                input.push(IoVec { base: count_props_ptr, len: (count_objs * 4) as u64 });
            }
            if total_props > 0 {
                input.push(IoVec { base: props_ptr, len: (total_props * 4) as u64 });
                input.push(IoVec { base: prop_values_ptr, len: (total_props * 8) as u64 });
            }
            return IoctlReply::Retry { input, output: vec![whole] };
        }
        if a.out_size as usize != ATOMIC_SIZE {
            return IoctlReply::Retry { input: vec![whole], output: vec![whole] };
        }

        let props_off = stage2_len;
        let vals_off = stage2_len + total_props * 4;

        let post = {
            let mut core = match self.shared.0.lock() {
                Ok(c) => c,
                Err(_) => return IoctlReply::Error(libc::EIO),
            };
            if !core.is_master(fh) {
                return IoctlReply::Error(libc::EACCES);
            }

            let n_outputs = core.outputs.len();
            let was_active: Vec<bool> = core.outputs.iter().map(|o| o.crtc.active).collect();
            let old_mode_id: Vec<u32> = core.outputs.iter().map(|o| o.crtc.mode_id).collect();
            let old_conn_crtc: Vec<u32> =
                core.outputs.iter().map(|o| o.connector.crtc_id).collect();
            let mut touched = vec![false; n_outputs];
            let mut cand = core.outputs.clone();

            let mut idx = 0usize;
            for (obj_i, &obj_id) in objs.iter().enumerate() {
                for _ in 0..count_props[obj_i] {
                    let prop_id = read_u32(data, props_off + idx * 4);
                    let val = read_u64(data, vals_off + idx * 8);
                    idx += 1;
                    match core.apply_prop(&mut cand, obj_id, prop_id, val) {
                        Ok(out_idx) => touched[out_idx] = true,
                        Err(e) => return IoctlReply::Error(e),
                    }
                }
            }

            // Atomic consistency checks across all outputs.
            let mut modeset_per_out = vec![false; n_outputs];
            let mut any_modeset = false;
            for i in 0..n_outputs {
                if cand[i].crtc.active && cand[i].crtc.mode_id == 0 {
                    return IoctlReply::Error(libc::EINVAL);
                }
                for plane in [&cand[i].primary, &cand[i].cursor] {
                    if (plane.fb_id == 0) != (plane.crtc_id == 0) {
                        return IoctlReply::Error(libc::EINVAL);
                    }
                }
                let is_ms = cand[i].crtc.active != was_active[i]
                    || cand[i].crtc.mode_id != old_mode_id[i]
                    || cand[i].connector.crtc_id != old_conn_crtc[i];
                modeset_per_out[i] = is_ms;
                if is_ms {
                    any_modeset = true;
                }
            }
            if any_modeset && (flags & DRM_MODE_ATOMIC_ALLOW_MODESET == 0) {
                return IoctlReply::Error(libc::EINVAL);
            }

            let mut commit_indices: Vec<usize> = (0..n_outputs).filter(|&i| touched[i]).collect();
            if commit_indices.is_empty() && n_outputs > 0 {
                commit_indices.push(0);
            }

            if flags & DRM_MODE_PAGE_FLIP_EVENT != 0 {
                let any_active = commit_indices
                    .iter()
                    .any(|&i| was_active[i] || cand[i].crtc.active);
                if !any_active {
                    return IoctlReply::Error(libc::EINVAL);
                }
            }

            if flags & DRM_MODE_ATOMIC_TEST_ONLY != 0 {
                return IoctlReply::Done { result: 0, data: data[..ATOMIC_SIZE].to_vec() };
            }

            // Commit candidate state atomically.
            let old_cursor_fbs: Vec<u32> = core.outputs.iter().map(|o| o.cursor.fb_id).collect();
            core.outputs = cand;
            for (i, &old_cfb) in old_cursor_fbs.iter().enumerate() {
                if core.outputs[i].cursor.fb_id != 0 && core.outputs[i].cursor.fb_id != old_cfb {
                    core.release_legacy_cursor_gem(i);
                }
            }
            for old_id in old_mode_id {
                core.cleanup_detached_blob(old_id);
            }

            let mut commits = Vec::with_capacity(commit_indices.len());
            let mut modesets = Vec::new();
            let mut notify_fh = None;
            for i in commit_indices {
                let is_ms = modeset_per_out[i];
                if is_ms
                    && let Some(req) = core.record_modeset_request(i)
                {
                    modesets.push(req);
                }
                let (vseq, sec, usec, _) = core.vblank_now_for(i, true);
                let commit = core.record_commit_for(i, vseq, is_ms);
                if flags & DRM_MODE_PAGE_FLIP_EVENT != 0
                    && (was_active[i] || core.outputs[i].crtc.active)
                {
                    let crtc_id = core.outputs[i].crtc_id;
                    if core.presenter_paced_flips
                        && core.commit_sink.is_some()
                        && commit.active
                        && commit.backing.is_some()
                    {
                        core.pending_flips.push_back(PendingFlipEvent {
                            fh,
                            crtc_id,
                            commit_seq: commit.commit_seq,
                            user_data,
                        });
                    } else {
                        let ev = DrmEventVblank {
                            event_type: DRM_EVENT_FLIP_COMPLETE,
                            user_data,
                            tv_sec: sec,
                            tv_usec: usec,
                            sequence: vseq,
                            crtc_id,
                        };
                        core.enqueue_event(fh, ev.to_bytes().to_vec());
                        notify_fh = Some(fh);
                    }
                }
                commits.push(commit);
            }
            (
                core.commit_sink.clone(),
                commits,
                core.modeset_sink.clone(),
                modesets,
                core.event_notifier.clone(),
                notify_fh,
            )
        };

        Self::deliver_post_batch(post.0, post.1, post.2, post.3, post.4, post.5);
        IoctlReply::Done { result: 0, data: data[..ATOMIC_SIZE].to_vec() }
    }
}

impl<R: FdResolver> Device for DrmNode<R> {
    fn open(&mut self, hdr: &InHeader, a: &OpenIn) -> Result<u64, i32> {
        let kind = self.default_kind;
        self.open_with_kind(hdr, a, kind)
    }

    fn release(&mut self, fh: u64) {
        if let Some(file) = self.files.remove(&fh)
            && let Ok(mut core) = self.shared.0.lock()
        {
            for &gid in file.gem_handles.values() {
                core.gems.release(gid);
            }
            core.release_file(fh);
        }
    }

    fn poll(&mut self, _hdr: &InHeader, arg: &PollIn) -> u32 {
        if !self.files.contains_key(&arg.fh) {
            return 0;
        }
        self.shared.poll_events(arg.fh) & (arg.events | libc::POLLERR as u32 | libc::POLLHUP as u32)
    }

    fn read(&mut self, _hdr: &InHeader, arg: &ReadIn) -> Result<Vec<u8>, i32> {
        let Some(file) = self.files.get(&arg.fh) else {
            return Err(libc::EBADF);
        };
        if file.kind == DrmNodeKind::Render {
            return Err(libc::EINVAL);
        }
        self.shared.read_events(arg.fh, arg.size as usize)
    }

    fn ioctl(&mut self, hdr: &InHeader, a: &IoctlIn, data: &[u8]) -> IoctlReply {
        let (cmd, nr, pid) = (a.cmd, ioc_nr(a.cmd), hdr.pid);
        let Some(&kind) = self.files.get(&a.fh).map(|f| &f.kind) else {
            return IoctlReply::Error(libc::EBADF);
        };
        if ioc_type(cmd) != DRM_IOCTL_BASE {
            if self.logged.insert(0x1_0000 | (cmd & 0xffff)) {
                eprintln!("sv-drm: non-DRM ioctl cmd {cmd:#010x} from pid {pid}: ENOTTY");
            }
            return IoctlReply::Error(libc::ENOTTY);
        }
        let abi = Abi::of(a);
        let expect = match nr {
            DRM_VERSION => Some(abi.version_size()),
            DRM_GET_UNIQUE => Some(abi.unique_size()),
            DRM_GET_CAP => Some(16),
            DRM_GEM_CLOSE => Some(8),
            DRM_PRIME_FD_TO_HANDLE | DRM_PRIME_HANDLE_TO_FD => Some(12),
            relay::DRM_SVDRM_CONNECT => Some(relay::CONNECT_SIZE),
            _ if kind == DrmNodeKind::Primary => match nr {
                DRM_SET_MASTER | DRM_DROP_MASTER => Some(0),
                DRM_GET_MAGIC | DRM_AUTH_MAGIC => Some(4),
                DRM_SET_CLIENT_CAP => Some(16),
                DRM_WAIT_VBLANK => Some(abi.wait_vblank_size()),
                DRM_CRTC_GET_SEQUENCE => Some(CRTC_GET_SEQ_SIZE),
                DRM_CRTC_QUEUE_SEQUENCE => Some(CRTC_QUEUE_SEQ_SIZE),
                DRM_MODE_GETRESOURCES => Some(CARD_RES_SIZE),
                DRM_MODE_GETCRTC | DRM_MODE_SETCRTC => Some(CRTC_SIZE),
                DRM_MODE_CURSOR => Some(CURSOR_SIZE),
                DRM_MODE_CURSOR2 => Some(CURSOR2_SIZE),
                DRM_MODE_GETENCODER => Some(GET_ENCODER_SIZE),
                DRM_MODE_GETCONNECTOR => Some(GET_CONNECTOR_SIZE),
                DRM_MODE_GETPROPERTY => Some(GET_PROPERTY_SIZE),
                DRM_MODE_SETPROPERTY => Some(CONNECTOR_SET_PROPERTY_SIZE),
                DRM_MODE_GETPROPBLOB => Some(GET_BLOB_SIZE),
                DRM_MODE_GETFB | DRM_MODE_ADDFB => Some(FB_CMD_SIZE),
                DRM_MODE_RMFB => Some(RMFB_SIZE),
                DRM_MODE_PAGE_FLIP => Some(PAGE_FLIP_SIZE),
                DRM_MODE_DIRTYFB => Some(DIRTYFB_SIZE),
                DRM_MODE_CREATE_DUMB => Some(CREATE_DUMB_SIZE),
                DRM_MODE_MAP_DUMB => Some(MAP_DUMB_SIZE),
                DRM_MODE_DESTROY_DUMB => Some(DESTROY_DUMB_SIZE),
                DRM_MODE_GETPLANERESOURCES => Some(GET_PLANE_RES_SIZE),
                DRM_MODE_GETPLANE => Some(GET_PLANE_SIZE),
                DRM_MODE_SETPLANE => Some(SET_PLANE_SIZE),
                DRM_MODE_ADDFB2 | DRM_MODE_GETFB2 => Some(FB_CMD2_SIZE),
                DRM_MODE_OBJ_GETPROPERTIES => Some(OBJ_GET_PROPERTIES_SIZE),
                DRM_MODE_OBJ_SETPROPERTY => Some(OBJ_SET_PROPERTY_SIZE),
                DRM_MODE_ATOMIC => Some(ATOMIC_SIZE),
                DRM_MODE_CREATEPROPBLOB => Some(CREATE_BLOB_SIZE),
                DRM_MODE_DESTROYPROPBLOB => Some(DESTROY_BLOB_SIZE),
                DRM_MODE_LIST_LESSEES => Some(LIST_LESSEES_SIZE),
                DRM_MODE_CLOSEFB => Some(CLOSEFB_SIZE),
                DRM_SET_CLIENT_NAME => Some(SET_CLIENT_NAME_SIZE),
                _ => None,
            },
            _ => None,
        };
        if let Some(s) = expect
            && ioc_size(cmd) as usize != s
        {
            self.log_once(nr, cmd, pid, "unexpected argument size: EINVAL");
            return IoctlReply::Error(libc::EINVAL);
        }
        match nr {
            DRM_VERSION => version(a, data),
            DRM_GET_UNIQUE => fixed(a, data, abi.unique_size(), true, |d| {
                // An empty bus id: unique_len = 0, nothing copied.
                let mut d = d.to_vec();
                abi.put(&mut d, 0, 0);
                Ok(d)
            }),
            DRM_GET_CAP => fixed(a, data, 16, true, |d| {
                let cap = u64::from_ne_bytes(crate::field(d, 0));
                let v = cap_value_for(kind, cap).ok_or(libc::EINVAL)?;
                let mut d = d.to_vec();
                d[8..16].copy_from_slice(&v.to_ne_bytes());
                Ok(d)
            }),
            DRM_GEM_CLOSE => {
                let Some(file) = self.files.get_mut(&a.fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, 8, false, |d| {
                    let h = u32::from_ne_bytes(crate::field(d, 0));
                    let pad = u32::from_ne_bytes(crate::field(d, 4));
                    if pad != 0 {
                        return Err(libc::EINVAL);
                    }
                    let closed = file.close_gem(h).ok_or(libc::EINVAL)?;
                    if let Some(gid) = closed
                        && let Ok(mut core) = shared.0.lock()
                    {
                        core.gems.release(gid);
                    }
                    Ok(vec![])
                })
            }
            DRM_PRIME_FD_TO_HANDLE => {
                let resolver = &self.resolver;
                let Some(file) = self.files.get_mut(&a.fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, 12, true, |d| {
                    let fd = i32::from_ne_bytes(crate::field(d, 8));
                    let t = resolver.token(pid, fd)?;
                    let mut core = shared.0.lock().map_err(|_| libc::EIO)?;
                    let gem_id = core.gems.acquire_prime(t.clone());
                    let (h, is_new) = file.import_prime(t, gem_id);
                    if !is_new {
                        // Already imported on this open; drop extra ref taken above.
                        core.gems.release(gem_id);
                    }
                    let mut d = d.to_vec();
                    d[0..4].copy_from_slice(&h.to_ne_bytes());
                    Ok(d)
                })
            }
            DRM_PRIME_HANDLE_TO_FD => {
                let Some(exporter) = self.exporter.clone() else {
                    // The kernel turns ENOSYS from a FUSE server into ENOTTY.
                    self.log_once(nr, cmd, pid, "PRIME_HANDLE_TO_FD: a CUSE server cannot hand out fds (ENOSYS)");
                    return IoctlReply::Error(libc::ENOSYS);
                };
                let Some(file) = self.files.get(&a.fh) else {
                    return IoctlReply::Error(libc::EBADF);
                };
                let shared = &self.shared;
                fixed(a, data, 12, true, |d| {
                    let handle = read_u32(d, 0);
                    let flags = read_u32(d, 4);
                    let gem_id = *file.gem_handles.get(&handle).ok_or(libc::ENOENT)?;
                    let obj = shared
                        .0
                        .lock()
                        .map_err(|_| libc::EIO)?
                        .gems
                        .get(gem_id)
                        .cloned()
                        .ok_or(libc::ENOENT)?;
                    let fd = exporter.export_fd(pid, &obj, flags)?;
                    let mut d = d.to_vec();
                    d[8..12].copy_from_slice(&fd.to_ne_bytes());
                    Ok(d)
                })
            }
            relay::DRM_SVDRM_CONNECT => {
                let Some(r) = self.relay.clone() else {
                    self.log_once(nr, cmd, pid, "SVDRM_CONNECT on a node without --services: EOPNOTSUPP");
                    return IoctlReply::Error(libc::EOPNOTSUPP);
                };
                let uid = hdr.uid;
                let mut asked = None;
                let reply = fixed(a, data, relay::CONNECT_SIZE, false, |d| {
                    let (fd, name) = relay::decode_connect(d)?;
                    let r = r.connect(uid, pid, fd, &name).map(|()| vec![]);
                    asked = Some(name);
                    r
                });
                // A client retries while its service is not up yet: each
                // (pid, outcome, service) is said once.
                if let Some(name) = asked {
                    let e = match &reply {
                        IoctlReply::Error(e) => *e,
                        _ => 0,
                    };
                    if self.relay_said.insert((pid, e, name.clone())) {
                        match e {
                            0 => eprintln!("sv-drm: pid {pid} (uid {uid}) passed to {name}"),
                            e => eprintln!("sv-drm: pid {pid} (uid {uid}) to {name}: errno {e}"),
                        }
                    }
                }
                reply
            }
            nr if is_syncobj_ioctl(nr) => IoctlReply::Error(libc::EOPNOTSUPP),
            _ if kind == DrmNodeKind::Primary => self.handle_primary_ioctl(hdr, a, data),
            DRM_GET_MAGIC | DRM_AUTH_MAGIC | DRM_SET_MASTER | DRM_DROP_MASTER => {
                IoctlReply::Error(libc::EACCES)
            }
            DRM_SET_CLIENT_CAP => IoctlReply::Error(libc::EINVAL),
            DRM_MODE_FIRST..=DRM_MODE_LAST => {
                self.log_once(nr, cmd, pid, "KMS on a render node: EOPNOTSUPP");
                IoctlReply::Error(libc::EOPNOTSUPP)
            }
            _ => {
                self.log_once(nr, cmd, pid, "unhandled: EINVAL");
                IoctlReply::Error(libc::EINVAL)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cuse::tests::{Got, decode_ioctl_reply, init_req, req, req_as};
    use crate::cuse::{
        DevInfo, FUSE_IOCTL_32BIT, FUSE_IOCTL_UNRESTRICTED, FUSE_OPEN, FUSE_RELEASE, OutHeader, ReleaseIn, Server,
        Wire,
    };

    const IOCTL_VERSION: u32 = drm_ioc(3, DRM_VERSION, 64);
    const IOCTL_VERSION32: u32 = drm_ioc(3, DRM_VERSION, 36);
    const IOCTL_GET_UNIQUE: u32 = drm_ioc(3, DRM_GET_UNIQUE, 16);
    const IOCTL_GET_MAGIC: u32 = drm_ioc(2, DRM_GET_MAGIC, 4);
    const IOCTL_GET_CAP: u32 = drm_ioc(3, DRM_GET_CAP, 16);
    const IOCTL_SET_CLIENT_CAP: u32 = drm_ioc(1, DRM_SET_CLIENT_CAP, 16);
    const IOCTL_GEM_CLOSE: u32 = drm_ioc(1, DRM_GEM_CLOSE, 8);
    const IOCTL_FD_TO_HANDLE: u32 = drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12);
    const IOCTL_HANDLE_TO_FD: u32 = drm_ioc(3, DRM_PRIME_HANDLE_TO_FD, 12);
    const IOCTL_MODE_GETRESOURCES: u32 = drm_ioc(3, 0xa0, 64);
    const IOCTL_SYNCOBJ_CREATE: u32 = drm_ioc(3, 0xbf, 16); // in the 0xA0..=0xCF range
    const IOCTL_SYNCOBJ_EVENTFD: u32 = drm_ioc(3, 0xcf, 24);
    const IOCTL_I915_GETPARAM: u32 = drm_ioc(3, 0x46, 16);

    #[test]
    fn the_ioctl_numbers_are_libdrms() {
        // As libdrm/xf86drm.h computes them on x86_64.
        assert_eq!(IOCTL_VERSION, 0xc040_6400);
        assert_eq!(IOCTL_GET_CAP, 0xc010_640c);
        assert_eq!(IOCTL_FD_TO_HANDLE, 0xc00c_642e);
        assert_eq!(IOCTL_HANDLE_TO_FD, 0xc00c_642d);
        assert_eq!(IOCTL_GEM_CLOSE, 0x4008_6409);
        assert_eq!(IOCTL_GET_UNIQUE, 0xc010_6401);
        assert_eq!(IOCTL_GET_MAGIC, 0x8004_6402);
    }

    #[test]
    fn caps() {
        assert_eq!(cap_value(DRM_CAP_PRIME), Some(3));
        assert_eq!(cap_value(DRM_CAP_SYNCOBJ), Some(0));
        assert_eq!(cap_value(DRM_CAP_SYNCOBJ_TIMELINE), Some(0));
        assert_eq!(cap_value(DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP), Some(0));
        assert_eq!(cap_value_for(DrmNodeKind::Primary, DRM_CAP_SYNCOBJ), Some(0));
        assert_eq!(cap_value_for(DrmNodeKind::Primary, DRM_CAP_SYNCOBJ_TIMELINE), Some(0));
        assert_eq!(cap_value_for(DrmNodeKind::Primary, DRM_CAP_ATOMIC_ASYNC_PAGE_FLIP), Some(0));
        assert_eq!(cap_value(DRM_CAP_DUMB_BUFFER), Some(0));
        assert_eq!(cap_value(DRM_CAP_TIMESTAMP_MONOTONIC), Some(1));
        assert_eq!(cap_value(DRM_CAP_ADDFB2_MODIFIERS), Some(0));
        assert_eq!(cap_value(0x8), None); // DRM_CAP_CURSOR_WIDTH
    }

    /// A resolver over a fixed table, for tests that need no real fds.
    struct Table(HashMap<(u32, i32), Token>);
    impl FdResolver for Table {
        fn token(&self, pid: u32, fd: i32) -> Result<Token, i32> {
            self.0.get(&(pid, fd)).cloned().ok_or(libc::EINVAL)
        }
    }

    fn tok(n: u8) -> Token {
        Token { size: 4096, nonce: [n; 16], name: format!("/dev/shm/sv-{n}"), record: String::new() }
    }

    /// A server after CUSE_INIT and one OPEN by `pid`; returns it and the fh.
    fn opened<R: FdResolver>(r: R, pid: u32) -> (Server<DrmNode<R>>, u64) {
        let mut s =
            Server::new(DrmNode::new(r), DevInfo { devname: "dri/renderD128".into(), dev_major: 0, dev_minor: 128 });
        s.handle(&init_req(1, 45)).unwrap();
        let r = s.handle(&req(FUSE_OPEN, 2, pid, &OpenIn { flags: 2, open_flags: 0 }.to_bytes())).unwrap();
        let fh = u64::from_ne_bytes(r[16..24].try_into().unwrap());
        (s, fh)
    }

    /// Drive one ioctl through the kernel's retry loop against simulated user
    /// memory, as fs/fuse/ioctl.c does: returns the result (or -errno), the
    /// number of rounds, and the memory after.
    fn drive<D: Device>(s: &mut Server<D>, pid: u32, fh: u64, cmd: u32, flags: u32, mem: &mut UserMem) -> (i32, usize) {
        drive_as(s, pid, 1000, fh, cmd, flags, mem)
    }

    /// [`drive`] for a caller of uid `uid`.
    fn drive_as<D: Device>(
        s: &mut Server<D>,
        pid: u32,
        uid: u32,
        fh: u64,
        cmd: u32,
        flags: u32,
        mem: &mut UserMem,
    ) -> (i32, usize) {
        let (mut ins, mut outs): (Vec<IoVec>, Vec<IoVec>) = (vec![], vec![]);
        for round in 1..10 {
            let data: Vec<u8> = ins.iter().flat_map(|v| mem.read(v.base, v.len)).collect();
            let out_size: u64 = outs.iter().map(|v| v.len).sum();
            let a = IoctlIn {
                fh,
                flags: FUSE_IOCTL_UNRESTRICTED | flags,
                cmd,
                arg: mem.arg,
                in_size: data.len() as u32,
                out_size: out_size as u32,
            };
            let mut body = a.to_bytes();
            body.extend_from_slice(&data);
            let unique = 100 + round as u64;
            let r = s.handle(&req_as(crate::cuse::FUSE_IOCTL, unique, pid, uid, &body)).unwrap();
            match decode_ioctl_reply(&r, unique) {
                Got::Err(e) => return (-e, round),
                Got::Retry(i, o) => (ins, outs) = (i, o),
                Got::Done(res, d) => {
                    assert!(d.len() as u64 <= out_size);
                    let mut off = 0;
                    for v in &outs {
                        let n = (v.len as usize).min(d.len() - off);
                        mem.write(v.base, &d[off..off + n]);
                        off += n;
                    }
                    return (res, round);
                }
            }
        }
        panic!("no end to the retries");
    }

    /// The caller's address space: a few disjoint regions.
    struct UserMem {
        arg: u64,
        regions: Vec<(u64, Vec<u8>)>,
    }
    impl UserMem {
        fn new(arg: u64, st: Vec<u8>) -> Self {
            UserMem { arg, regions: vec![(arg, st)] }
        }
        fn add(&mut self, base: u64, len: usize) {
            self.regions.push((base, vec![0xee; len]));
        }
        fn find(&mut self, base: u64, len: u64) -> &mut [u8] {
            for (b, v) in &mut self.regions {
                if base >= *b && base + len <= *b + v.len() as u64 {
                    let o = (base - *b) as usize;
                    return &mut v[o..o + len as usize];
                }
            }
            panic!("EFAULT at {base:#x}+{len}");
        }
        fn read(&mut self, base: u64, len: u64) -> Vec<u8> {
            self.find(base, len).to_vec()
        }
        fn write(&mut self, base: u64, d: &[u8]) {
            self.find(base, d.len() as u64).copy_from_slice(d);
        }
        fn st(&self) -> &[u8] {
            &self.regions[0].1
        }
        fn region(&self, i: usize) -> &[u8] {
            &self.regions[i].1
        }
    }

    fn u64_at(b: &[u8], o: usize) -> u64 {
        u64::from_ne_bytes(b[o..o + 8].try_into().unwrap())
    }
    fn u32_at(b: &[u8], o: usize) -> u32 {
        u32::from_ne_bytes(b[o..o + 4].try_into().unwrap())
    }

    #[test]
    fn get_cap_takes_one_retry() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut st = DRM_CAP_PRIME.to_ne_bytes().to_vec();
        st.extend_from_slice(&0u64.to_ne_bytes());
        let mut m = UserMem::new(0x7000, st);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GET_CAP, 0, &mut m), (0, 2));
        assert_eq!(u64_at(m.st(), 8), 3);

        let mut st = 0x8u64.to_ne_bytes().to_vec();
        st.extend_from_slice(&[0; 8]);
        let mut m = UserMem::new(0x7000, st);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GET_CAP, 0, &mut m).0, -libc::EINVAL);
    }

    #[test]
    fn version_with_buffers_takes_two_retries() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        // drmGetVersion's second call: buffers of the lengths the first returned,
        // here deliberately one short for the description.
        let mut st = vec![0u8; 64];
        let (name, date, desc) = (0x9000u64, 0xa000u64, 0xb000u64);
        for (i, (l, p)) in [(5u64, name), (8, date), (DESC.len() as u64 - 1, desc)].iter().enumerate() {
            st[16 + i * 16..24 + i * 16].copy_from_slice(&l.to_ne_bytes());
            st[24 + i * 16..32 + i * 16].copy_from_slice(&p.to_ne_bytes());
        }
        let mut m = UserMem::new(0x8000, st);
        m.add(name, 16);
        m.add(date, 16);
        m.add(desc, 64);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_VERSION, 0, &mut m), (0, 3), "first, struct, strings");
        let st = m.st();
        assert_eq!((u32_at(st, 0), u32_at(st, 4), u32_at(st, 8)), (1, 0, 0));
        assert_eq!(u64_at(st, 16), 5);
        assert_eq!(u64_at(st, 32), 8);
        assert_eq!(u64_at(st, 48), DESC.len() as u64, "the full length, not the copied one");
        assert_eq!((u64_at(st, 24), u64_at(st, 40), u64_at(st, 56)), (name, date, desc), "pointers untouched");
        assert_eq!(&m.region(1)[..6], b"svdrm\xee");
        assert_eq!(&m.region(2)[..9], b"20261019\xee");
        let d = m.region(3);
        assert_eq!(&d[..DESC.len() - 1], &DESC.as_bytes()[..DESC.len() - 1]);
        assert_eq!(d[DESC.len() - 1], 0xee, "never more than the caller's length");
    }

    #[test]
    fn version_with_zero_lengths_takes_one_retry() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut m = UserMem::new(0x8000, vec![0u8; 64]);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_VERSION, 0, &mut m), (0, 2));
        let st = m.st();
        assert_eq!((u64_at(st, 16), u64_at(st, 32), u64_at(st, 48)), (5, 8, DESC.len() as u64));
    }

    #[test]
    fn version_from_a_32bit_caller() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut st = vec![0u8; 36];
        st[12..16].copy_from_slice(&64u32.to_ne_bytes()); // name_len
        st[16..20].copy_from_slice(&0x9000u32.to_ne_bytes()); // name
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, 64);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_VERSION32, FUSE_IOCTL_32BIT, &mut m), (0, 3));
        assert_eq!(u32_at(m.st(), 12), 5);
        assert_eq!(u32_at(m.st(), 20), 8);
        assert_eq!(&m.region(1)[..5], b"svdrm");
        // The 64-bit number from a 32-bit caller is a size mismatch.
        let mut m = UserMem::new(0x8000, vec![0; 64]);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_VERSION, FUSE_IOCTL_32BIT, &mut m).0, -libc::EINVAL);
    }

    #[test]
    fn version_with_a_null_buffer_faults() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut st = vec![0u8; 64];
        st[16..24].copy_from_slice(&5u64.to_ne_bytes());
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_VERSION, 0, &mut m).0, -libc::EFAULT);
    }

    #[test]
    fn get_unique_is_empty() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut st = 32u64.to_ne_bytes().to_vec();
        st.extend_from_slice(&0x9000u64.to_ne_bytes());
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, 32);
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GET_UNIQUE, 0, &mut m), (0, 2));
        assert_eq!(u64_at(m.st(), 0), 0);
        assert_eq!(m.region(1), &[0xee; 32][..]);
    }

    #[test]
    fn refusals_come_without_a_retry() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        for (cmd, e) in [
            (IOCTL_GET_MAGIC, libc::EACCES),
            (drm_ioc(1, DRM_AUTH_MAGIC, 4), libc::EACCES),
            (IOCTL_SET_CLIENT_CAP, libc::EINVAL),
            (IOCTL_HANDLE_TO_FD, libc::ENOSYS),
            (IOCTL_MODE_GETRESOURCES, libc::EOPNOTSUPP),
            (IOCTL_SYNCOBJ_CREATE, libc::EOPNOTSUPP),
            (IOCTL_SYNCOBJ_EVENTFD, libc::EOPNOTSUPP),
            (IOCTL_I915_GETPARAM, libc::EINVAL),
            (drm_ioc(3, 0xd0, 8), libc::EINVAL),
            (0x5401, libc::ENOTTY), // TCGETS
        ] {
            let mut m = UserMem::new(0x8000, vec![0; 64]);
            assert_eq!(drive(&mut s, 42, fh, cmd, 0, &mut m), (-e, 1), "cmd {cmd:#x}");
        }
        // An ioctl on an fh the kernel never opened.
        let mut m = UserMem::new(0x8000, vec![0; 16]);
        assert_eq!(drive(&mut s, 42, fh + 1, IOCTL_GET_CAP, 0, &mut m).0, -libc::EBADF);
    }

    fn prime(fd: i32) -> Vec<u8> {
        let mut st = vec![0u8; 12];
        st[0..4].copy_from_slice(&0xdead_beefu32.to_ne_bytes());
        st[8..12].copy_from_slice(&fd.to_ne_bytes());
        st
    }

    fn gem_close(h: u32) -> Vec<u8> {
        let mut st = h.to_ne_bytes().to_vec();
        st.extend_from_slice(&[0; 4]);
        st
    }

    #[test]
    fn prime_import_gem_close_release() {
        let table = Table(HashMap::from([((42, 5), tok(1)), ((42, 6), tok(1)), ((42, 7), tok(2)), ((43, 5), tok(3))]));
        let (mut s, fh) = opened(table, 42);
        let import = |s: &mut Server<DrmNode<Table>>, pid: u32, fd: i32| {
            let mut m = UserMem::new(0x8000, prime(fd));
            let (r, rounds) = drive(s, pid, fh, IOCTL_FD_TO_HANDLE, 0, &mut m);
            assert!(r < 0 || rounds == 2);
            if r < 0 { Err(-r) } else { Ok(u32_at(m.st(), 0)) }
        };
        let h1 = import(&mut s, 42, 5).unwrap();
        assert_ne!(h1, 0);
        assert_eq!(import(&mut s, 42, 6), Ok(h1), "same allocation, same handle");
        let h2 = import(&mut s, 42, 7).unwrap();
        assert_ne!(h1, h2);
        // fd 5 of another pid is a different file: the resolver is asked with
        // the pid of the ioctl, never the opener's.
        let h3 = import(&mut s, 43, 5).unwrap();
        assert!(h3 != h1 && h3 != h2);
        assert_eq!(import(&mut s, 42, 99), Err(libc::EINVAL));
        assert_eq!(s.dev.files[&fh].handles.len(), 3);

        let mut m = UserMem::new(0x8000, gem_close(h1));
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GEM_CLOSE, 0, &mut m), (0, 2));
        let mut m = UserMem::new(0x8000, gem_close(h1));
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GEM_CLOSE, 0, &mut m).0, -libc::EINVAL, "already closed");
        let mut m = UserMem::new(0x8000, gem_close(12345));
        assert_eq!(drive(&mut s, 42, fh, IOCTL_GEM_CLOSE, 0, &mut m).0, -libc::EINVAL);
        let h1b = import(&mut s, 42, 5).unwrap();
        assert!(h1b != h2 && h1b != h3, "a reimport gets a live-unique handle");

        let rel = ReleaseIn { fh, flags: 2, release_flags: 0, lock_owner: 0 }.to_bytes();
        let r = s.handle(&req(FUSE_RELEASE, 50, 42, &rel)).unwrap();
        assert_eq!(OutHeader::parse(&r).unwrap().error, 0);
        assert!(s.dev.files.is_empty(), "release drops the open's handles");
    }

    #[test]
    fn handles_are_per_open() {
        let table = Table(HashMap::from([((42, 5), tok(1))]));
        let (mut s, fh1) = opened(table, 42);
        let r = s.handle(&req(FUSE_OPEN, 3, 42, &OpenIn::default().to_bytes())).unwrap();
        let fh2 = u64::from_ne_bytes(r[16..24].try_into().unwrap());
        assert_ne!(fh1, fh2);
        for fh in [fh1, fh2] {
            let mut m = UserMem::new(0x8000, prime(5));
            assert_eq!(drive(&mut s, 42, fh, IOCTL_FD_TO_HANDLE, 0, &mut m).0, 0);
            assert_eq!(u32_at(m.st(), 0), 1);
        }
        let mut m = UserMem::new(0x8000, gem_close(1));
        assert_eq!(drive(&mut s, 42, fh1, IOCTL_GEM_CLOSE, 0, &mut m).0, 0);
        assert_eq!(s.dev.files[&fh2].handles.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_proc_resolver_reads_real_tokens_of_the_calling_pid() {
        use std::os::fd::AsRawFd;
        let t = tok(9);
        let fd = crate::token::create(&t).unwrap().fd;
        let pid = std::process::id();
        assert_eq!(ProcResolver.token(pid, fd.as_raw_fd()), Ok(t.clone()));

        // Through the whole node.
        let (mut s, fh) = opened(ProcResolver, pid);
        let mut m = UserMem::new(0x8000, prime(fd.as_raw_fd()));
        assert_eq!(drive(&mut s, pid, fh, IOCTL_FD_TO_HANDLE, 0, &mut m), (0, 2));
        assert_eq!(s.dev.files[&fh].handles[&u32_at(m.st(), 0)], t);

        // Not a token: a plain file, a pipe (would block if opened), /dev/null, nothing.
        let f = std::fs::File::open("/proc/self/exe").unwrap();
        assert_eq!(ProcResolver.token(pid, f.as_raw_fd()), Err(libc::EINVAL));
        let mut p = [0; 2];
        // SAFETY: pipe into a valid array; closed below.
        assert_eq!(unsafe { libc::pipe2(p.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        assert_eq!(ProcResolver.token(pid, p[0]), Err(libc::EINVAL));
        // SAFETY: our pipe fds.
        unsafe {
            libc::close(p[0]);
            libc::close(p[1]);
        }
        let n = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(ProcResolver.token(pid, n.as_raw_fd()), Err(libc::EINVAL));
        assert_eq!(ProcResolver.token(pid, 100_000), Err(libc::EBADF));
        assert_eq!(ProcResolver.token(pid, -1), Err(libc::EBADF));
        assert_eq!(ProcResolver.token(0, 3), Err(libc::EBADF));
        // An unsealed memfd with a valid header.
        let name = CString::new("x").unwrap();
        // SAFETY: test-only syscalls on a fresh memfd.
        let raw = unsafe { libc::memfd_create(name.as_ptr(), libc::MFD_CLOEXEC) };
        let h = t.encode();
        unsafe { libc::pwrite(raw, h.as_ptr().cast(), h.len(), 0) };
        assert_eq!(ProcResolver.token(pid, raw), Err(libc::EINVAL));
        unsafe { libc::close(raw) };
    }

    // ---- §112: the connect ioctl, through the kernel's retry loop ----

    use crate::relay_api::{DRM_IOCTL_SVDRM_CONNECT, encode_connect};
    #[cfg(target_os = "linux")]
    use crate::relay::{CONNECT_SIZE, Registration, Scope, Services, bind_services, peer_cred};
    #[cfg(target_os = "linux")]
    use std::io::{Read, Write};
    #[cfg(target_os = "linux")]
    use std::os::unix::net::UnixStream;

    fn connect_arg(fd: i32, name: &str) -> UserMem {
        UserMem::new(0x8000, encode_connect(fd, name).unwrap().to_vec())
    }

    #[test]
    fn connect_without_services_is_not_supported() {
        let (mut s, fh) = opened(Table(HashMap::new()), 42);
        let mut m = connect_arg(3, "sv-gpu:/x");
        assert_eq!(drive(&mut s, 42, fh, DRM_IOCTL_SVDRM_CONNECT, 0, &mut m), (-libc::EOPNOTSUPP, 1));
        // The wrong size for the number is refused before anything else.
        let mut m = UserMem::new(0x8000, vec![0; 72]);
        assert_eq!(drive(&mut s, 42, fh, drm_ioc(1, 0x40, 72), 0, &mut m).0, -libc::EINVAL);
    }

    /// The whole rule through the node, with real descriptors of this process:
    /// a name nobody registered is ENOENT, a name registered by another uid
    /// is EACCES (the caller's uid is the FUSE header's), and a granted one
    /// reaches the service with the client's own `SO_PEERCRED`.
    #[cfg(target_os = "linux")]
    #[test]
    fn connect_is_forwarded_only_to_the_callers_own_service() {
        let svc = Services::new();
        // SAFETY: getter.
        let me_uid = unsafe { libc::geteuid() };
        let me = std::process::id();
        let (reg_ours, reg_theirs) = UnixStream::pair().unwrap();
        svc.add("sv-gpu:/run/icd.sock", Scope::Uid(me_uid), reg_theirs).unwrap();
        let (other_ours, other_theirs) = UnixStream::pair().unwrap();
        svc.add("sv-gpu:/run/other.sock", Scope::Uid(me_uid + 1), other_theirs).unwrap();
        let mut reg = Registration::from_stream(reg_ours);
        let node = DrmNode::with_relay(Table(HashMap::new()), svc.clone());
        let mut s = Server::new(node, DevInfo { devname: "dri/renderD128".into(), dev_major: 0, dev_minor: 128 });
        s.handle(&init_req(1, 45)).unwrap();
        let r = s.handle(&req(FUSE_OPEN, 2, me, &OpenIn { flags: 2, open_flags: 0 }.to_bytes())).unwrap();
        let fh = u64::from_ne_bytes(r[16..24].try_into().unwrap());

        let (mut client, far) = UnixStream::pair().unwrap();
        let fd = far.as_raw_fd();
        let mut m = connect_arg(fd, "sv-gpu:/run/nobody.sock");
        assert_eq!(drive_as(&mut s, me, me_uid, fh, DRM_IOCTL_SVDRM_CONNECT, 0, &mut m), (-libc::ENOENT, 2), "unregistered");
        let mut m = connect_arg(fd, "sv-gpu:/run/other.sock");
        assert_eq!(drive_as(&mut s, me, me_uid, fh, DRM_IOCTL_SVDRM_CONNECT, 0, &mut m).0, -libc::EACCES, "another uid's");
        let mut m = connect_arg(fd, "sv-gpu:/run/icd.sock");
        assert_eq!(
            drive_as(&mut s, me, me_uid + 7, fh, DRM_IOCTL_SVDRM_CONNECT, 0, &mut m).0,
            -libc::EACCES,
            "a caller of another uid asking for this uid's service"
        );
        let mut m = connect_arg(fd, "sv-gpu:/run/icd.sock");
        assert_eq!(drive_as(&mut s, me, me_uid, fh, DRM_IOCTL_SVDRM_CONNECT, 0, &mut m), (0, 2), "granted, one retry");
        drop(far);

        let mut got = reg.accept().unwrap();
        assert_eq!((got.uid, got.pid), (me_uid, me));
        let c = peer_cred(&got.stream).unwrap();
        assert_eq!((c.uid, c.pid as u32), (me_uid, me), "the service sees the client's SO_PEERCRED");
        client.write_all(b"hello").unwrap();
        let mut b = [0u8; 5];
        got.stream.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"hello");
        // Nothing reached the other uid's service.
        other_ours.set_nonblocking(true).unwrap();
        let mut z = [0u8; 1];
        assert_eq!((&other_ours).read(&mut z).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
        assert_eq!(CONNECT_SIZE, 68);
    }

    /// The same through [`crate::cuse::serve`] over a seqpacket socketpair, as
    /// `/dev/cuse` carries it, with the registration made on a real control
    /// socket.
    #[cfg(target_os = "linux")]
    #[test]
    fn connect_through_the_serve_loop_and_a_control_socket() {
        use crate::cuse::{IoctlOut, serve};
        use std::os::fd::{AsFd, FromRawFd, OwnedFd};
        let dir = std::env::temp_dir().join(format!("sv-drm-node-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("services.sock");
        let svc = Services::new();
        svc.listen(bind_services(&path).unwrap()).unwrap();
        let mut reg = Registration::register(&path, "sv-bell:/run/hub.sock", false).unwrap();
        while svc.is_empty() {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        let mut sv = [0; 2];
        // SAFETY: socketpair into a valid array.
        assert_eq!(unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC, 0, sv.as_mut_ptr()) }, 0);
        // SAFETY: fresh descriptors we own.
        let (a, b) = unsafe { (OwnedFd::from_raw_fd(sv[0]), OwnedFd::from_raw_fd(sv[1])) };
        let node = DrmNode::with_relay(ProcResolver, svc.clone());
        let t = std::thread::spawn(move || {
            let mut s = Server::new(node, DevInfo { devname: "dri/renderD128".into(), dev_major: 0, dev_minor: 128 });
            serve(b.as_fd(), &mut s, || Ok(true), |_| Ok(())).unwrap()
        });
        let send = |m: &[u8]| {
            // SAFETY: valid buffer.
            assert_eq!(unsafe { libc::write(a.as_raw_fd(), m.as_ptr().cast(), m.len()) }, m.len() as isize);
        };
        let recv = || {
            let mut buf = vec![0u8; 8192];
            // SAFETY: valid buffer.
            let n = unsafe { libc::read(a.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            buf.truncate(n.max(0) as usize);
            buf
        };
        let me = std::process::id();
        // SAFETY: getter.
        let uid = unsafe { libc::geteuid() };
        send(&init_req(1, 45));
        recv();
        send(&req_as(FUSE_OPEN, 2, me, uid, &OpenIn::default().to_bytes()));
        let fh = u64::from_ne_bytes(recv()[16..24].try_into().unwrap());
        let (mut client, far) = UnixStream::pair().unwrap();
        let arg = encode_connect(far.as_raw_fd(), "sv-bell:/run/hub.sock").unwrap();
        let ioctl = |unique: u64, data: &[u8], uid: u32| {
            let a = IoctlIn {
                fh,
                flags: FUSE_IOCTL_UNRESTRICTED,
                cmd: DRM_IOCTL_SVDRM_CONNECT,
                arg: 0x9000,
                in_size: data.len() as u32,
                out_size: 0,
            };
            let mut body = a.to_bytes();
            body.extend_from_slice(data);
            req_as(crate::cuse::FUSE_IOCTL, unique, me, uid, &body)
        };
        send(&ioctl(3, &[], uid));
        assert!(matches!(decode_ioctl_reply(&recv(), 3), Got::Retry(..)));
        send(&ioctl(4, &arg, uid + 1));
        assert_eq!(decode_ioctl_reply(&recv(), 4), Got::Err(libc::EACCES), "cross-uid");
        send(&ioctl(5, &arg, uid));
        let r = recv();
        assert_eq!(IoctlOut::parse(&r[16..]).unwrap().result, 0);
        let mut got = reg.accept().unwrap();
        assert_eq!(peer_cred(&got.stream).unwrap().pid as u32, me);
        got.stream.write_all(b"x").unwrap();
        let mut c = [0u8; 1];
        client.read_exact(&mut c).unwrap();
        assert_eq!(&c, b"x");
        drop(a);
        assert!(matches!(t.join().unwrap(), crate::cuse::Stop::Closed));
        let _ = std::fs::remove_dir_all(&dir);
    }

    // ---- Phase 1: Virtual KMS, primary node (/dev/dri/card0), and DRM master ----

    use crate::cuse::{FUSE_POLL, FUSE_READ, PollOut};
    use crate::kms::{
        CONNECTOR_ID, CRTC_ID, CURSOR_PLANE_ID, DRM_EVENT_VBLANK_SIZE, DRM_FORMAT_ARGB8888,
        DRM_FORMAT_MOD_INVALID, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XRGB8888,
        DRM_MODE_ATOMIC_NONBLOCK, DRM_MODE_CONNECTOR_DisplayPort, DRM_MODE_CONNECTOR_eDP,
        DRM_MODE_FB_MODIFIERS, DRM_MODE_OBJECT_CRTC, DRM_MODE_OBJECT_PLANE,
        DRM_MODE_TYPE_PREFERRED, ENCODER_ID, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H,
        PROP_CRTC_ID, PROP_CRTC_W, PROP_CRTC_X, PROP_CRTC_Y, PROP_DPMS, PROP_FB_ID,
        PROP_HOTSPOT_X, PROP_HOTSPOT_Y, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X,
        PROP_SRC_Y, connector_id_for, crtc_id_for, cursor_plane_id_for, encoder_id_for,
        primary_plane_id_for,
    };

    const IOCTL_SET_MASTER: u32 = drm_ioc(0, DRM_SET_MASTER, 0);
    const IOCTL_DROP_MASTER: u32 = drm_ioc(0, DRM_DROP_MASTER, 0);
    const IOCTL_AUTH_MAGIC: u32 = drm_ioc(1, DRM_AUTH_MAGIC, 4);
    const IOCTL_WAIT_VBLANK: u32 = drm_ioc(3, DRM_WAIT_VBLANK, 24);
    const IOCTL_CRTC_GET_SEQ: u32 = drm_ioc(3, DRM_CRTC_GET_SEQUENCE, 24);
    const IOCTL_MODE_GETCRTC: u32 = drm_ioc(3, DRM_MODE_GETCRTC, CRTC_SIZE as u32);
    const IOCTL_MODE_SETCRTC: u32 = drm_ioc(3, DRM_MODE_SETCRTC, CRTC_SIZE as u32);
    const IOCTL_MODE_CURSOR2: u32 = drm_ioc(3, DRM_MODE_CURSOR2, CURSOR2_SIZE as u32);
    const IOCTL_MODE_GETENCODER: u32 = drm_ioc(3, DRM_MODE_GETENCODER, GET_ENCODER_SIZE as u32);
    const IOCTL_MODE_GETCONNECTOR: u32 = drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32);
    const IOCTL_MODE_GETPLANERESOURCES: u32 =
        drm_ioc(3, DRM_MODE_GETPLANERESOURCES, GET_PLANE_RES_SIZE as u32);
    const IOCTL_MODE_GETPLANE: u32 = drm_ioc(3, DRM_MODE_GETPLANE, GET_PLANE_SIZE as u32);
    const IOCTL_MODE_GETPROPERTY: u32 = drm_ioc(3, DRM_MODE_GETPROPERTY, GET_PROPERTY_SIZE as u32);
    const IOCTL_MODE_OBJ_GETPROPERTIES: u32 =
        drm_ioc(3, DRM_MODE_OBJ_GETPROPERTIES, OBJ_GET_PROPERTIES_SIZE as u32);
    const IOCTL_MODE_GETPROPBLOB: u32 = drm_ioc(3, DRM_MODE_GETPROPBLOB, GET_BLOB_SIZE as u32);
    const IOCTL_MODE_CREATEPROPBLOB: u32 = drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32);
    const IOCTL_MODE_DESTROYPROPBLOB: u32 =
        drm_ioc(3, DRM_MODE_DESTROYPROPBLOB, DESTROY_BLOB_SIZE as u32);
    const IOCTL_MODE_CREATE_DUMB: u32 = drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32);
    const IOCTL_MODE_MAP_DUMB: u32 = drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32);
    const IOCTL_MODE_DESTROY_DUMB: u32 = drm_ioc(3, DRM_MODE_DESTROY_DUMB, DESTROY_DUMB_SIZE as u32);
    const IOCTL_MODE_ADDFB: u32 = drm_ioc(3, DRM_MODE_ADDFB, FB_CMD_SIZE as u32);
    const IOCTL_MODE_ADDFB2: u32 = drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32);
    const IOCTL_MODE_GETFB: u32 = drm_ioc(3, DRM_MODE_GETFB, FB_CMD_SIZE as u32);
    const IOCTL_MODE_GETFB2: u32 = drm_ioc(3, DRM_MODE_GETFB2, FB_CMD2_SIZE as u32);
    const IOCTL_MODE_RMFB: u32 = drm_ioc(3, DRM_MODE_RMFB, RMFB_SIZE as u32);
    const IOCTL_MODE_PAGE_FLIP: u32 = drm_ioc(3, DRM_MODE_PAGE_FLIP, PAGE_FLIP_SIZE as u32);
    const IOCTL_MODE_ATOMIC: u32 = drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32);
    const IOCTL_MODE_LIST_LESSEES: u32 =
        drm_ioc(3, DRM_MODE_LIST_LESSEES, LIST_LESSEES_SIZE as u32);

    fn opened_primary<R: FdResolver>(r: R, pid: u32) -> (Server<DrmNode<R>>, u64) {
        let mut s = Server::new(
            DrmNode::new_primary(r),
            DevInfo { devname: "dri/card0".into(), dev_major: 226, dev_minor: 0 },
        );
        s.handle(&init_req(1, 45)).unwrap();
        let fh = open_fh(&mut s, 2, pid);
        (s, fh)
    }

    fn open_fh<R: FdResolver>(s: &mut Server<DrmNode<R>>, unique: u64, pid: u32) -> u64 {
        let r = s.handle(&req(FUSE_OPEN, unique, pid, &OpenIn { flags: 2, open_flags: 0 }.to_bytes())).unwrap();
        assert_eq!(OutHeader::parse(&r).unwrap().error, 0);
        u64::from_ne_bytes(r[16..24].try_into().unwrap())
    }

    fn release_fh<R: FdResolver>(s: &mut Server<DrmNode<R>>, unique: u64, pid: u32, fh: u64) {
        let rel = ReleaseIn { fh, flags: 2, release_flags: 0, lock_owner: 0 }.to_bytes();
        let r = s.handle(&req(FUSE_RELEASE, unique, pid, &rel)).unwrap();
        assert_eq!(OutHeader::parse(&r).unwrap().error, 0);
    }

    fn poll_fh<R: FdResolver>(s: &mut Server<DrmNode<R>>, unique: u64, pid: u32, fh: u64) -> u32 {
        let p = PollIn { fh, kh: 0, flags: 0, events: libc::POLLIN as u32 }.to_bytes();
        let r = s.handle(&req(FUSE_POLL, unique, pid, &p)).unwrap();
        assert_eq!(OutHeader::parse(&r).unwrap().error, 0);
        PollOut::parse(&r[16..]).unwrap().revents
    }

    fn read_fh<R: FdResolver>(s: &mut Server<DrmNode<R>>, unique: u64, pid: u32, fh: u64, size: u32) -> Result<Vec<u8>, i32> {
        let rd = ReadIn { fh, offset: 0, size, read_flags: 0, lock_owner: 0, flags: 0, padding: 0 }.to_bytes();
        let r = s.handle(&req(FUSE_READ, unique, pid, &rd)).unwrap();
        let h = OutHeader::parse(&r).unwrap();
        if h.error != 0 {
            Err(-h.error)
        } else {
            Ok(r[16..].to_vec())
        }
    }

    fn set_client_cap<R: FdResolver>(s: &mut Server<DrmNode<R>>, pid: u32, fh: u64, cap: u64, val: u64) -> i32 {
        let mut st = vec![0u8; 16];
        write_u64(&mut st, 0, cap);
        write_u64(&mut st, 8, val);
        let mut m = UserMem::new(0x8000, st);
        drive(s, pid, fh, IOCTL_SET_CLIENT_CAP, 0, &mut m).0
    }

    fn create_dumb<R: FdResolver>(
        s: &mut Server<DrmNode<R>>,
        pid: u32,
        fh: u64,
        w: u32,
        h: u32,
        bpp: u32,
    ) -> (u32, u32, u64) {
        let mut st = vec![0u8; CREATE_DUMB_SIZE];
        write_u32(&mut st, 0, h);
        write_u32(&mut st, 4, w);
        write_u32(&mut st, 8, bpp);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(s, pid, fh, IOCTL_MODE_CREATE_DUMB, 0, &mut m).0, 0);
        (u32_at(m.st(), 16), u32_at(m.st(), 20), u64_at(m.st(), 24))
    }

    fn add_linear_fb2<R: FdResolver>(
        s: &mut Server<DrmNode<R>>,
        pid: u32,
        fh: u64,
        (w, h): (u32, u32),
        fourcc: u32,
        handle: u32,
        pitch: u32,
    ) -> u32 {
        let mut st = vec![0u8; FB_CMD2_SIZE];
        write_u32(&mut st, 4, w);
        write_u32(&mut st, 8, h);
        write_u32(&mut st, 12, fourcc);
        write_u32(&mut st, 16, DRM_MODE_FB_MODIFIERS);
        write_u32(&mut st, 20, handle);
        write_u32(&mut st, 36, pitch);
        write_u64(&mut st, 72, DRM_FORMAT_MOD_LINEAR);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(s, pid, fh, IOCTL_MODE_ADDFB2, 0, &mut m).0, 0);
        u32_at(m.st(), 0)
    }

    fn run_atomic<R: FdResolver>(
        s: &mut Server<DrmNode<R>>,
        pid: u32,
        fh: u64,
        flags: u32,
        user_data: u64,
        entries: &[(u32, &[(u32, u64)])],
    ) -> i32 {
        let mut objs = Vec::new();
        let mut counts = Vec::new();
        let mut props = Vec::new();
        let mut vals = Vec::new();
        for &(oid, plist) in entries {
            objs.push(oid);
            counts.push(plist.len() as u32);
            for &(pid_k, v) in plist {
                props.push(pid_k);
                vals.push(v);
            }
        }
        let mut st = vec![0u8; ATOMIC_SIZE];
        let (p_objs, p_counts, p_props, p_vals) = (0x9000u64, 0xa000u64, 0xb000u64, 0xc000u64);
        write_u32(&mut st, 0, flags);
        write_u32(&mut st, 4, objs.len() as u32);
        write_u64(&mut st, 8, if objs.is_empty() { 0 } else { p_objs });
        write_u64(&mut st, 16, if counts.is_empty() { 0 } else { p_counts });
        write_u64(&mut st, 24, if props.is_empty() { 0 } else { p_props });
        write_u64(&mut st, 32, if vals.is_empty() { 0 } else { p_vals });
        write_u64(&mut st, 48, user_data);

        let mut m = UserMem::new(0x8000, st);
        if !objs.is_empty() {
            m.regions.push((p_objs, pack_u32s(&objs)));
            m.regions.push((p_counts, pack_u32s(&counts)));
        }
        if !props.is_empty() {
            m.regions.push((p_props, pack_u32s(&props)));
            m.regions.push((p_vals, pack_u64s(&vals)));
        }
        drive(s, pid, fh, IOCTL_MODE_ATOMIC, 0, &mut m).0
    }

    #[test]
    fn primary_caps_and_ioctl_numbers_match_linux_uapi() {
        assert_eq!(IOCTL_SET_MASTER, 0x0000_641e);
        assert_eq!(IOCTL_DROP_MASTER, 0x0000_641f);
        assert_eq!(IOCTL_AUTH_MAGIC, 0x4004_6411);
        assert_eq!(IOCTL_WAIT_VBLANK, 0xc018_643a);
        assert_eq!(IOCTL_MODE_GETRESOURCES, 0xc040_64a0);
        assert_eq!(IOCTL_MODE_GETCRTC, 0xc068_64a1);
        assert_eq!(IOCTL_MODE_SETCRTC, 0xc068_64a2);
        assert_eq!(IOCTL_MODE_GETENCODER, 0xc014_64a6);
        assert_eq!(IOCTL_MODE_GETCONNECTOR, 0xc050_64a7);
        assert_eq!(IOCTL_MODE_GETPROPERTY, 0xc040_64aa);
        assert_eq!(IOCTL_MODE_GETPROPBLOB, 0xc010_64ac);
        assert_eq!(IOCTL_MODE_GETFB, 0xc01c_64ad);
        assert_eq!(IOCTL_MODE_ADDFB, 0xc01c_64ae);
        assert_eq!(IOCTL_MODE_RMFB, 0xc004_64af);
        assert_eq!(IOCTL_MODE_PAGE_FLIP, 0xc018_64b0);
        assert_eq!(IOCTL_MODE_CREATE_DUMB, 0xc020_64b2);
        assert_eq!(IOCTL_MODE_MAP_DUMB, 0xc010_64b3);
        assert_eq!(IOCTL_MODE_DESTROY_DUMB, 0xc004_64b4);
        assert_eq!(IOCTL_MODE_GETPLANERESOURCES, 0xc010_64b5);
        assert_eq!(IOCTL_MODE_GETPLANE, 0xc020_64b6);
        assert_eq!(IOCTL_MODE_ADDFB2, 0xc068_64b8);
        assert_eq!(IOCTL_MODE_OBJ_GETPROPERTIES, 0xc020_64b9);
        assert_eq!(IOCTL_MODE_ATOMIC, 0xc038_64bc);
        assert_eq!(IOCTL_MODE_CREATEPROPBLOB, 0xc010_64bd);
        assert_eq!(IOCTL_MODE_DESTROYPROPBLOB, 0xc004_64be);
        assert_eq!(IOCTL_MODE_GETFB2, 0xc068_64ce);

        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        for (cap, expect) in [
            (DRM_CAP_DUMB_BUFFER, 1u64),
            (DRM_CAP_ADDFB2_MODIFIERS, 1),
            (DRM_CAP_TIMESTAMP_MONOTONIC, 1),
            (DRM_CAP_CURSOR_WIDTH, 64),
            (DRM_CAP_CURSOR_HEIGHT, 64),
            (DRM_CAP_PRIME, 3),
            (DRM_CAP_CRTC_IN_VBLANK_EVENT, 1),
        ] {
            let mut st = vec![0u8; 16];
            write_u64(&mut st, 0, cap);
            let mut m = UserMem::new(0x7000, st);
            assert_eq!(drive(&mut s, 100, fh, IOCTL_GET_CAP, 0, &mut m).0, 0);
            assert_eq!(u64_at(m.st(), 8), expect, "cap {cap:#x}");
        }
    }

    #[test]
    fn master_contention_take_device_handover_and_release() {
        let (mut s, fh1) = opened_primary(Table(HashMap::new()), 100);
        assert!(s.dev.is_master(fh1));
        assert_eq!(s.dev.active_master(), Some(fh1));

        // Second open while fh1 is master cannot steal master.
        let fh2 = open_fh(&mut s, 3, 200);
        assert!(!s.dev.is_master(fh2));

        let mut empty = UserMem::new(0, vec![]);
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_SET_MASTER, 0, &mut empty), (-libc::EBUSY, 1));
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_DROP_MASTER, 0, &mut empty), (-libc::EINVAL, 1));

        // GET_MAGIC on non-master fh2 + AUTH_MAGIC by master fh1 (and refusal by non-master fh2).
        let mut m_magic = UserMem::new(0x8000, vec![0u8; 4]);
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_GET_MAGIC, 0, &mut m_magic).0, 0);
        let magic = u32_at(m_magic.st(), 0);
        assert_ne!(magic, 0);

        let mut m_auth = UserMem::new(0x8000, magic.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_AUTH_MAGIC, 0, &mut m_auth).0, -libc::EACCES);
        let mut m_auth = UserMem::new(0x8000, magic.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_AUTH_MAGIC, 0, &mut m_auth).0, 0);
        // Re-authenticating a consumed magic fails with EINVAL.
        let mut m_auth = UserMem::new(0x8000, magic.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_AUTH_MAGIC, 0, &mut m_auth).0, -libc::EINVAL);

        // Non-master cannot perform atomic commits.
        assert_eq!(set_client_cap(&mut s, 200, fh2, DRM_CLIENT_CAP_ATOMIC, 1), 0);
        assert_eq!(run_atomic(&mut s, 200, fh2, 0, 0, &[]), -libc::EACCES);

        // systemd-logind TakeDevice handover: fh1 drops master -> fh2 claims SET_MASTER.
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_DROP_MASTER, 0, &mut empty), (0, 1));
        assert_eq!(s.dev.active_master(), None);
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_SET_MASTER, 0, &mut empty), (0, 1));
        assert!(s.dev.is_master(fh2));
        // Idempotent SET_MASTER on current master succeeds.
        assert_eq!(drive(&mut s, 200, fh2, IOCTL_SET_MASTER, 0, &mut empty), (0, 1));
        // fh1 is now blocked by EBUSY.
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_SET_MASTER, 0, &mut empty), (-libc::EBUSY, 1));

        // Closing the master fd releases master cleanly so fh1 can reclaim it.
        release_fh(&mut s, 50, 200, fh2);
        assert_eq!(s.dev.active_master(), None);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_SET_MASTER, 0, &mut empty), (0, 1));
        assert!(s.dev.is_master(fh1));
    }

    #[test]
    fn full_kms_probe_dumb_buffer_atomic_commit_and_vblank_event() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        let fh_nonmaster = open_fh(&mut s, 3, 200);

        let seen_commits: Arc<Mutex<Vec<KmsScanoutCommit>>> = Arc::new(Mutex::new(Vec::new()));
        let sink_ref = seen_commits.clone();
        s.dev.shared().set_commit_sink(Some(Arc::new(move |c: &KmsScanoutCommit| {
            sink_ref.lock().unwrap().push(c.clone());
        })));
        let notified_fhs: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));
        let notify_ref = notified_fhs.clone();
        s.dev.shared().set_event_notifier(Some(Arc::new(move |f: u64| {
            notify_ref.lock().unwrap().push(f);
        })));

        // Before UNIVERSAL_PLANES, GETPLANERESOURCES reports 0 planes.
        let mut m = UserMem::new(0x8000, vec![0u8; GET_PLANE_RES_SIZE]);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPLANERESOURCES, 0, &mut m).0, 0);
        assert_eq!(u32_at(m.st(), 8), 0);

        // Enable STEREO_3D, UNIVERSAL_PLANES, ATOMIC.
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_STEREO_3D, 1), 0);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1), 0);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_ATOMIC, 1), 0);

        // 1) GETRESOURCES (pass 1 counts, pass 2 arrays).
        let mut m = UserMem::new(0x8000, vec![0u8; CARD_RES_SIZE]);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETRESOURCES, 0, &mut m).0, 0);
        assert_eq!((u32_at(m.st(), 36), u32_at(m.st(), 40), u32_at(m.st(), 44)), (1, 1, 1));

        let mut st = vec![0u8; CARD_RES_SIZE];
        write_u64(&mut st, 8, 0x9000);
        write_u64(&mut st, 16, 0xa000);
        write_u64(&mut st, 24, 0xb000);
        write_u32(&mut st, 36, 1);
        write_u32(&mut st, 40, 1);
        write_u32(&mut st, 44, 1);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, 4);
        m.add(0xa000, 4);
        m.add(0xb000, 4);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETRESOURCES, 0, &mut m).0, 0);
        let crtc_id = u32_at(m.region(1), 0);
        let conn_id = u32_at(m.region(2), 0);
        let enc_id = u32_at(m.region(3), 0);
        assert_eq!((crtc_id, conn_id, enc_id), (CRTC_ID, CONNECTOR_ID, ENCODER_ID));

        // 2) GETENCODER.
        let mut st = vec![0u8; GET_ENCODER_SIZE];
        write_u32(&mut st, 0, enc_id);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETENCODER, 0, &mut m).0, 0);
        assert_eq!(u32_at(m.st(), 4), DRM_MODE_ENCODER_VIRTUAL);
        assert_eq!(u32_at(m.st(), 12), 1);

        // 3) GETCONNECTOR (2-pass: learn mode/prop/encoder counts, then fetch them).
        let mut st = vec![0u8; GET_CONNECTOR_SIZE];
        write_u32(&mut st, 48, conn_id);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut m).0, 0);
        let n_modes = u32_at(m.st(), 32);
        let n_props = u32_at(m.st(), 36);
        let n_encs = u32_at(m.st(), 40);
        assert_eq!(n_modes, 3);
        assert!(n_props >= 2);
        assert_eq!(n_encs, 1);
        assert_eq!(u32_at(m.st(), 52), crate::kms::DRM_MODE_CONNECTOR_eDP);
        assert_eq!(u32_at(m.st(), 60), DRM_MODE_CONNECTED);

        let mut st = vec![0u8; GET_CONNECTOR_SIZE];
        write_u64(&mut st, 0, 0x9000);
        write_u64(&mut st, 8, 0xa000);
        write_u64(&mut st, 16, 0xb000);
        write_u64(&mut st, 24, 0xc000);
        write_u32(&mut st, 32, n_modes);
        write_u32(&mut st, 36, n_props);
        write_u32(&mut st, 40, n_encs);
        write_u32(&mut st, 48, conn_id);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, n_encs as usize * 4);
        m.add(0xa000, n_modes as usize * MODEINFO_SIZE);
        m.add(0xb000, n_props as usize * 4);
        m.add(0xc000, n_props as usize * 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut m).0, 0);
        let mode0 = DrmModeInfo::from_bytes(&m.region(2)[..MODEINFO_SIZE]).unwrap();
        assert_eq!((mode0.hdisplay, mode0.vdisplay, mode0.vrefresh), (1280, 800, 60));
        assert_ne!(mode0.type_flags & DRM_MODE_TYPE_PREFERRED, 0);

        // 4) GETPLANERESOURCES + GETPLANE.
        let mut st = vec![0u8; GET_PLANE_RES_SIZE];
        write_u64(&mut st, 0, 0x9000);
        write_u32(&mut st, 8, 2);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPLANERESOURCES, 0, &mut m).0, 0);
        assert_eq!(u32_at(m.st(), 8), 2);
        let primary_plane = u32_at(m.region(1), 0);
        let cursor_plane = u32_at(m.region(1), 4);
        assert_eq!((primary_plane, cursor_plane), (PRIMARY_PLANE_ID, CURSOR_PLANE_ID));

        let mut st = vec![0u8; GET_PLANE_SIZE];
        write_u32(&mut st, 0, primary_plane);
        write_u32(&mut st, 20, PRIMARY_FORMATS.len() as u32);
        write_u64(&mut st, 24, 0x9000);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, PRIMARY_FORMATS.len() * 4);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPLANE, 0, &mut m).0, 0);
        assert_eq!(u32_at(m.region(1), 0), DRM_FORMAT_XRGB8888);

        // 5) OBJ_GETPROPERTIES + GETPROPERTY + GETPROPBLOB(IN_FORMATS).
        let fetch_props = |s: &mut Server<DrmNode<Table>>, obj_id: u32, obj_type: u32| -> HashMap<String, (u32, u64)> {
            let mut st = vec![0u8; OBJ_GET_PROPERTIES_SIZE];
            write_u32(&mut st, 20, obj_id);
            write_u32(&mut st, 24, obj_type);
            let mut m = UserMem::new(0x8000, st);
            assert_eq!(drive(s, 100, fh, IOCTL_MODE_OBJ_GETPROPERTIES, 0, &mut m).0, 0);
            let count = u32_at(m.st(), 16) as usize;
            let mut st2 = vec![0u8; OBJ_GET_PROPERTIES_SIZE];
            write_u64(&mut st2, 0, 0x9000);
            write_u64(&mut st2, 8, 0xa000);
            write_u32(&mut st2, 16, count as u32);
            write_u32(&mut st2, 20, obj_id);
            write_u32(&mut st2, 24, obj_type);
            let mut m2 = UserMem::new(0x8000, st2);
            m2.add(0x9000, count * 4);
            m2.add(0xa000, count * 8);
            assert_eq!(drive(s, 100, fh, IOCTL_MODE_OBJ_GETPROPERTIES, 0, &mut m2).0, 0);
            let mut out = HashMap::new();
            for i in 0..count {
                let pid = u32_at(m2.region(1), i * 4);
                let val = u64_at(m2.region(2), i * 8);
                let mut gp = vec![0u8; GET_PROPERTY_SIZE];
                write_u32(&mut gp, 16, pid);
                let mut mp = UserMem::new(0x8000, gp);
                assert_eq!(drive(s, 100, fh, IOCTL_MODE_GETPROPERTY, 0, &mut mp).0, 0);
                let raw_name = &mp.st()[24..56];
                let end = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
                let name = std::str::from_utf8(&raw_name[..end]).unwrap().to_string();
                out.insert(name, (pid, val));
            }
            out
        };

        let conn_props = fetch_props(&mut s, conn_id, DRM_MODE_OBJECT_CONNECTOR);
        assert!(conn_props.contains_key("CRTC_ID"));
        assert!(conn_props.contains_key("DPMS"));
        let crtc_props = fetch_props(&mut s, crtc_id, DRM_MODE_OBJECT_CRTC);
        assert!(crtc_props.contains_key("ACTIVE"));
        assert!(crtc_props.contains_key("MODE_ID"));
        let plane_props = fetch_props(&mut s, primary_plane, DRM_MODE_OBJECT_PLANE);
        for req_name in [
            "type", "FB_ID", "CRTC_ID", "SRC_X", "SRC_Y", "SRC_W", "SRC_H",
            "CRTC_X", "CRTC_Y", "CRTC_W", "CRTC_H", "IN_FORMATS",
        ] {
            assert!(plane_props.contains_key(req_name), "missing plane prop {req_name}");
        }
        assert_eq!(plane_props["type"].1, 1); // Primary
        assert!(!plane_props.contains_key("HOTSPOT_X"));
        assert!(!plane_props.contains_key("HOTSPOT_Y"));
        let cursor_props = fetch_props(&mut s, cursor_plane, DRM_MODE_OBJECT_PLANE);
        assert_eq!(cursor_props["type"].1, 2); // Cursor
        assert_eq!(cursor_props["HOTSPOT_X"], (PROP_HOTSPOT_X, 0));
        assert_eq!(cursor_props["HOTSPOT_Y"], (PROP_HOTSPOT_Y, 0));
        let in_formats_blob_id = plane_props["IN_FORMATS"].1 as u32;
        assert_ne!(in_formats_blob_id, 0);

        // Fetch IN_FORMATS blob and validate header + linear modifier.
        let mut gb = vec![0u8; GET_BLOB_SIZE];
        write_u32(&mut gb, 0, in_formats_blob_id);
        let mut mb = UserMem::new(0x8000, gb);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPBLOB, 0, &mut mb).0, 0);
        let blob_len = u32_at(mb.st(), 4) as usize;
        assert_eq!(blob_len, 64);
        let mut gb2 = vec![0u8; GET_BLOB_SIZE];
        write_u32(&mut gb2, 0, in_formats_blob_id);
        write_u32(&mut gb2, 4, blob_len as u32);
        write_u64(&mut gb2, 8, 0x9000);
        let mut mb2 = UserMem::new(0x8000, gb2);
        mb2.add(0x9000, blob_len);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPBLOB, 0, &mut mb2).0, 0);
        assert_eq!(u32_at(mb2.region(1), 0), 1); // FORMAT_BLOB_CURRENT
        assert_eq!(u32_at(mb2.region(1), 8), 4); // count_formats (XRGB8888, ARGB8888, XBGR8888, ABGR8888)
        assert_eq!(u32_at(mb2.region(1), 16), 1); // count_modifiers
        let mod_off = u32_at(mb2.region(1), 20) as usize;
        assert_eq!(u64_at(mb2.region(1), mod_off), 0b1111);
        assert_eq!(u64_at(mb2.region(1), mod_off + 16), DRM_FORMAT_MOD_LINEAR);

        // 6) CREATEPROPBLOB with preferred mode.
        let mode_bytes = mode0.to_bytes().to_vec();
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode_bytes));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let mode_blob_id = u32_at(mcb.st(), 12);
        assert_ne!(mode_blob_id, 0);

        // 7) CREATE_DUMB + MAP_DUMB + ADDFB2 (primary + cursor).
        let (dumb_h, dumb_pitch, dumb_size) = create_dumb(&mut s, 100, fh, 1280, 800, 32);
        assert_ne!(dumb_h, 0);
        assert_eq!(dumb_pitch, 1280 * 4);
        assert!(dumb_size >= (dumb_pitch as u64) * 800);
        let mut md = vec![0u8; MAP_DUMB_SIZE];
        write_u32(&mut md, 0, dumb_h);
        let mut mmd = UserMem::new(0x8000, md);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_MAP_DUMB, 0, &mut mmd).0, 0);
        let mmap_off = u64_at(mmd.st(), 8);
        assert_eq!(s.dev.dumb_buffer_by_offset(mmap_off).unwrap().pitch, dumb_pitch);

        let fb_id = add_linear_fb2(
            &mut s, 100, fh, (1280, 800), DRM_FORMAT_XRGB8888, dumb_h, dumb_pitch,
        );
        // ADDFB2 with DRM_MODE_FB_MODIFIERS must reject DRM_FORMAT_MOD_INVALID and non-linear modifiers.
        for bad_mod in [DRM_FORMAT_MOD_INVALID, 0x0100_0000_0000_0001] {
            let mut bad_fb = vec![0u8; FB_CMD2_SIZE];
            write_u32(&mut bad_fb, 4, 1280);
            write_u32(&mut bad_fb, 8, 800);
            write_u32(&mut bad_fb, 12, DRM_FORMAT_XRGB8888);
            write_u32(&mut bad_fb, 16, DRM_MODE_FB_MODIFIERS);
            write_u32(&mut bad_fb, 20, dumb_h);
            write_u32(&mut bad_fb, 36, dumb_pitch);
            write_u64(&mut bad_fb, 72, bad_mod);
            let mut mbad = UserMem::new(0x8000, bad_fb);
            assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_ADDFB2, 0, &mut mbad).0, -libc::EINVAL);
        }
        // ADDFB2 without DRM_MODE_FB_MODIFIERS normalizes to DRM_FORMAT_MOD_LINEAR even if modifier bytes are nonzero.
        let mut nomod_fb = vec![0u8; FB_CMD2_SIZE];
        write_u32(&mut nomod_fb, 4, 1280);
        write_u32(&mut nomod_fb, 8, 800);
        write_u32(&mut nomod_fb, 12, DRM_FORMAT_XRGB8888);
        write_u32(&mut nomod_fb, 16, 0);
        write_u32(&mut nomod_fb, 20, dumb_h);
        write_u32(&mut nomod_fb, 36, dumb_pitch);
        write_u64(&mut nomod_fb, 72, DRM_FORMAT_MOD_INVALID);
        let mut mnomod = UserMem::new(0x8000, nomod_fb);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_ADDFB2, 0, &mut mnomod).0, 0);
        let nomod_fb_id = u32_at(mnomod.st(), 0);
        let mut rm_nomod = UserMem::new(0x8000, nomod_fb_id.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_RMFB, 0, &mut rm_nomod).0, 0);

        let (cur_h, cur_pitch, _) = create_dumb(&mut s, 100, fh, 64, 64, 32);
        let cur_fb = add_linear_fb2(
            &mut s, 100, fh, (64, 64), DRM_FORMAT_ARGB8888, cur_h, cur_pitch,
        );

        // GETFB / GETFB2 return handles for master and 0 for non-master.
        let mut gfb2 = vec![0u8; FB_CMD2_SIZE];
        write_u32(&mut gfb2, 0, fb_id);
        let mut mg = UserMem::new(0x8000, gfb2.clone());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETFB2, 0, &mut mg).0, 0);
        assert_eq!(u32_at(mg.st(), 4), 1280);
        assert_eq!(u32_at(mg.st(), 12), DRM_FORMAT_XRGB8888);
        let fresh_h = u32_at(mg.st(), 20);
        assert_ne!(fresh_h, 0);
        // Close the fresh handle returned by GETFB2.
        let mut mg_close = UserMem::new(0x8000, gem_close(fresh_h));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_GEM_CLOSE, 0, &mut mg_close).0, 0);

        let mut mg_non = UserMem::new(0x8000, gfb2);
        assert_eq!(drive(&mut s, 200, fh_nonmaster, IOCTL_MODE_GETFB2, 0, &mut mg_non).0, 0);
        assert_eq!(u32_at(mg_non.st(), 20), 0, "non-master does not receive GEM handles");

        // 8) MODE_ATOMIC validation: modeset without ALLOW_MODESET -> EINVAL.
        let atomic_props: &[(u32, &[(u32, u64)])] = &[
            (conn_id, &[(PROP_CRTC_ID, crtc_id as u64), (PROP_DPMS, 0)]),
            (crtc_id, &[(PROP_ACTIVE, 1), (PROP_MODE_ID, mode_blob_id as u64)]),
            (
                primary_plane,
                &[
                    (PROP_CRTC_ID, crtc_id as u64),
                    (PROP_FB_ID, fb_id as u64),
                    (PROP_SRC_X, 0),
                    (PROP_SRC_Y, 0),
                    (PROP_SRC_W, 1280 << 16),
                    (PROP_SRC_H, 800 << 16),
                    (PROP_CRTC_X, 0),
                    (PROP_CRTC_Y, 0),
                    (PROP_CRTC_W, 1280),
                    (PROP_CRTC_H, 800),
                ],
            ),
            (
                cursor_plane,
                &[
                    (PROP_CRTC_ID, crtc_id as u64),
                    (PROP_FB_ID, cur_fb as u64),
                    (PROP_SRC_X, 0),
                    (PROP_SRC_Y, 0),
                    (PROP_SRC_W, 64 << 16),
                    (PROP_SRC_H, 64 << 16),
                    (PROP_CRTC_X, 100),
                    (PROP_CRTC_Y, 200),
                    (PROP_CRTC_W, 64),
                    (PROP_CRTC_H, 64),
                    (PROP_HOTSPOT_X, 7),
                    (PROP_HOTSPOT_Y, 13),
                ],
            ),
        ];
        // Primary plane must reject cursor-only HOTSPOT_X/HOTSPOT_Y properties.
        assert_eq!(
            run_atomic(&mut s, 100, fh, DRM_MODE_ATOMIC_TEST_ONLY, 0, &[(primary_plane, &[(PROP_HOTSPOT_X, 1)])]),
            -libc::EINVAL
        );
        assert_eq!(run_atomic(&mut s, 100, fh, DRM_MODE_ATOMIC_NONBLOCK, 0x1111, atomic_props), -libc::EINVAL);

        // TEST_ONLY + ALLOW_MODESET succeeds without committing or emitting events.
        assert_eq!(
            run_atomic(&mut s, 100, fh, DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_ATOMIC_ALLOW_MODESET, 0, atomic_props),
            0
        );
        assert!(seen_commits.lock().unwrap().is_empty());
        assert_eq!(poll_fh(&mut s, 40, 100, fh), 0);

        // Real commit with ALLOW_MODESET | NONBLOCK | PAGE_FLIP_EVENT!
        assert_eq!(
            run_atomic(
                &mut s,
                100,
                fh,
                DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT,
                0xdead_beef_cafe_1234,
                atomic_props,
            ),
            0
        );

        // Verify KmsScanoutCommit callback & payload!
        let commits = seen_commits.lock().unwrap();
        assert_eq!(commits.len(), 1);
        let c = &commits[0];
        assert!(c.active && c.is_modeset);
        assert_eq!((c.fb_id, c.width, c.height, c.stride), (fb_id, 1280, 800, dumb_pitch));
        assert_eq!((c.fourcc, c.modifier), (DRM_FORMAT_XRGB8888, DRM_FORMAT_MOD_LINEAR));
        assert!(matches!(c.backing, Some(GemBacking::Dumb(ref d)) if d.mmap_offset == mmap_off));
        assert!(c.cursor.enabled);
        assert_eq!((c.cursor.x, c.cursor.y, c.cursor.width, c.cursor.height), (100, 200, 64, 64));
        assert_eq!((c.cursor.hot_x, c.cursor.hot_y), (7, 13));
        assert_eq!(c.cursor.fb.as_ref().unwrap().fb_id, cur_fb);
        drop(commits);
        let cursor_props_after = fetch_props(&mut s, cursor_plane, DRM_MODE_OBJECT_PLANE);
        assert_eq!(cursor_props_after["HOTSPOT_X"].1, 7);
        assert_eq!(cursor_props_after["HOTSPOT_Y"].1, 13);

        // Verify EventNotifier + poll(POLLIN) + read() of 32-byte drm_event_vblank!
        assert_eq!(*notified_fhs.lock().unwrap(), vec![fh]);
        assert_ne!(poll_fh(&mut s, 41, 100, fh) & libc::POLLIN as u32, 0);
        // Buffer too small -> EINVAL without consuming event.
        assert_eq!(read_fh(&mut s, 42, 100, fh, 16), Err(libc::EINVAL));
        let ev_bytes = read_fh(&mut s, 43, 100, fh, 128).unwrap();
        assert_eq!(ev_bytes.len(), DRM_EVENT_VBLANK_SIZE);
        let ev = DrmEventVblank::from_bytes(&ev_bytes).unwrap();
        assert_eq!(ev.event_type, DRM_EVENT_FLIP_COMPLETE);
        assert_eq!(ev.user_data, 0xdead_beef_cafe_1234);
        assert_eq!(ev.crtc_id, CRTC_ID);
        assert!(ev.sequence >= 1);
        assert!(ev.tv_sec > 0 || ev.tv_usec > 0);
        // Queue is now empty.
        assert_eq!(poll_fh(&mut s, 44, 100, fh), 0);
        assert_eq!(read_fh(&mut s, 45, 100, fh, 128), Err(libc::EAGAIN));

        // Cleanup: DESTROYPROPBLOB, RMFB, DESTROY_DUMB.
        let mut db = UserMem::new(0x8000, mode_blob_id.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_DESTROYPROPBLOB, 0, &mut db).0, 0);
        let mut rfb = UserMem::new(0x8000, fb_id.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_RMFB, 0, &mut rfb).0, 0);
        let mut dd = UserMem::new(0x8000, dumb_h.to_ne_bytes().to_vec());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_DESTROY_DUMB, 0, &mut dd).0, 0);
        // After RMFB + DESTROY_DUMB, dumb buffer is reaped.
        assert!(s.dev.dumb_buffer_by_offset(mmap_off).is_none());
    }

    #[test]
    fn prime_shared_gem_space_addfb2_and_atomic_zero_copy_commit() {
        /// Mock exporter handing back a synthetic fd mapped in `Table` for re-import.
        struct MockExporter(HashMap<[u8; 16], i32>);
        impl PrimeExporter for MockExporter {
            fn export_fd(&self, _pid: u32, obj: &GemObject, _flags: u32) -> Result<i32, i32> {
                match &obj.backing {
                    GemBacking::Prime(t) => self.0.get(&t.nonce).copied().ok_or(libc::ENOENT),
                    GemBacking::Dumb(_) => Err(libc::EINVAL),
                }
            }
        }

        let t1 = tok(0x41);
        let t2 = tok(0x42);
        let shared = SharedDrm::new();

        // Render node (/dev/dri/renderD128) and Primary node (/dev/dri/card0) share `SharedDrm`.
        let mut render_node = DrmNode::with_shared(
            shared.clone(),
            DrmNodeKind::Render,
            Table(HashMap::from([((100, 10), t1.clone()), ((100, 11), t2.clone())])),
        );
        render_node.set_prime_exporter(Arc::new(MockExporter(HashMap::from([
            (t1.nonce, 20),
            (t2.nonce, 21),
        ]))));
        let mut render_srv = Server::new(
            render_node,
            DevInfo { devname: "dri/renderD128".into(), dev_major: 226, dev_minor: 128 },
        );
        render_srv.handle(&init_req(1, 45)).unwrap();
        let fh_render = open_fh(&mut render_srv, 2, 100);

        let card_node = DrmNode::with_shared(
            shared.clone(),
            DrmNodeKind::Primary,
            Table(HashMap::from([((100, 20), t1.clone()), ((100, 21), t2.clone())])),
        );
        let mut card_srv = Server::new(
            card_node,
            DevInfo { devname: "dri/card0".into(), dev_major: 226, dev_minor: 0 },
        );
        card_srv.handle(&init_req(1, 45)).unwrap();
        let fh_card = open_fh(&mut card_srv, 2, 100);

        // Import t1 on renderD128, export via PRIME_HANDLE_TO_FD, then import on card0!
        let mut m = UserMem::new(0x8000, prime(10));
        assert_eq!(drive(&mut render_srv, 100, fh_render, IOCTL_FD_TO_HANDLE, 0, &mut m).0, 0);
        let h_render = u32_at(m.st(), 0);

        let mut exp_st = vec![0u8; 12];
        write_u32(&mut exp_st, 0, h_render);
        let mut m_exp = UserMem::new(0x8000, exp_st);
        assert_eq!(drive(&mut render_srv, 100, fh_render, IOCTL_HANDLE_TO_FD, 0, &mut m_exp).0, 0);
        let exported_fd = read_i32(m_exp.st(), 8);
        assert_eq!(exported_fd, 20);

        let mut m_imp = UserMem::new(0x8000, prime(exported_fd));
        assert_eq!(drive(&mut card_srv, 100, fh_card, IOCTL_FD_TO_HANDLE, 0, &mut m_imp).0, 0);
        let h_card1 = u32_at(m_imp.st(), 0);
        assert_eq!(
            render_srv.dev.gem_id_for_handle(fh_render, h_render),
            card_srv.dev.gem_id_for_handle(fh_card, h_card1),
            "renderD128 and card0 share the exact same GEM object space"
        );
        let gem_id1 = card_srv.dev.gem_id_for_handle(fh_card, h_card1).unwrap();

        // Also import t2 on card0 for pageflip testing.
        let mut m_imp2 = UserMem::new(0x8000, prime(21));
        assert_eq!(drive(&mut card_srv, 100, fh_card, IOCTL_FD_TO_HANDLE, 0, &mut m_imp2).0, 0);
        let h_card2 = u32_at(m_imp2.st(), 0);

        // Register PRIME handles as KMS framebuffers via ADDFB2.
        let fb1 = add_linear_fb2(
            &mut card_srv, 100, fh_card, (1920, 1080), DRM_FORMAT_XRGB8888, h_card1, 1920 * 4,
        );
        let fb2 = add_linear_fb2(
            &mut card_srv, 100, fh_card, (1920, 1080), DRM_FORMAT_XRGB8888, h_card2, 1920 * 4,
        );

        // Enable atomic + create 1920x1080 mode blob + commit fb1.
        assert_eq!(set_client_cap(&mut card_srv, 100, fh_card, DRM_CLIENT_CAP_ATOMIC, 1), 0);
        let mode1080 = DrmModeInfo::new(1920, 1080, 60, false);
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode1080.to_bytes().to_vec()));
        assert_eq!(drive(&mut card_srv, 100, fh_card, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let mode_blob = u32_at(mcb.st(), 12);

        assert_eq!(
            run_atomic(
                &mut card_srv,
                100,
                fh_card,
                DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
                0x101,
                &[
                    (CONNECTOR_ID, &[(PROP_CRTC_ID, CRTC_ID as u64)]),
                    (CRTC_ID, &[(PROP_ACTIVE, 1), (PROP_MODE_ID, mode_blob as u64)]),
                    (
                        PRIMARY_PLANE_ID,
                        &[
                            (PROP_CRTC_ID, CRTC_ID as u64),
                            (PROP_FB_ID, fb1 as u64),
                            (PROP_SRC_W, 1920 << 16),
                            (PROP_SRC_H, 1080 << 16),
                            (PROP_CRTC_W, 1920),
                            (PROP_CRTC_H, 1080),
                        ],
                    ),
                ],
            ),
            0
        );

        let drained = shared.drain_commits();
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].fb_id, fb1);
        assert_eq!(drained[0].gem_id, gem_id1);
        assert_eq!(drained[0].gem_handle, h_card1);
        assert_eq!(drained[0].backing, Some(GemBacking::Prime(t1.clone())));
        assert_eq!((drained[0].width, drained[0].height, drained[0].stride), (1920, 1080, 1920 * 4));

        // Flip to fb2 via non-modeset MODE_ATOMIC (no ALLOW_MODESET needed!).
        assert_eq!(
            run_atomic(
                &mut card_srv,
                100,
                fh_card,
                DRM_MODE_ATOMIC_NONBLOCK | DRM_MODE_PAGE_FLIP_EVENT,
                0x202,
                &[(PRIMARY_PLANE_ID, &[(PROP_FB_ID, fb2 as u64)])],
            ),
            0
        );
        let c2 = shared.latest_commit().unwrap();
        assert!(!c2.is_modeset);
        assert_eq!(c2.fb_id, fb2);
        assert_eq!(c2.backing, Some(GemBacking::Prime(t2)));

        // Legacy DRM_IOCTL_MODE_PAGE_FLIP back to fb1 also emits commit + vblank event.
        let mut pf = vec![0u8; PAGE_FLIP_SIZE];
        write_u32(&mut pf, 0, CRTC_ID);
        write_u32(&mut pf, 4, fb1);
        write_u32(&mut pf, 8, DRM_MODE_PAGE_FLIP_EVENT);
        write_u64(&mut pf, 16, 0x303);
        let mut mpf = UserMem::new(0x8000, pf);
        assert_eq!(drive(&mut card_srv, 100, fh_card, IOCTL_MODE_PAGE_FLIP, 0, &mut mpf).0, 0);
        assert_eq!(shared.latest_commit().unwrap().fb_id, fb1);

        // Read all 3 queued DRM_EVENT_FLIP_COMPLETE events in one read().
        let bytes = read_fh(&mut card_srv, 60, 100, fh_card, 256).unwrap();
        assert_eq!(bytes.len(), 3 * DRM_EVENT_VBLANK_SIZE);
        let evs: Vec<DrmEventVblank> = bytes
            .chunks_exact(DRM_EVENT_VBLANK_SIZE)
            .map(|c| DrmEventVblank::from_bytes(c).unwrap())
            .collect();
        assert_eq!(evs.iter().map(|e| e.user_data).collect::<Vec<_>>(), vec![0x101, 0x202, 0x303]);
        assert!(evs[0].sequence < evs[1].sequence && evs[1].sequence < evs[2].sequence);
    }

    #[test]
    fn legacy_setcrtc_cursor_and_wait_vblank() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        let (dumb_h, dumb_pitch, _) = create_dumb(&mut s, 100, fh, 1280, 800, 32);

        // Legacy ADDFB + GETFB.
        let mut add = vec![0u8; FB_CMD_SIZE];
        write_u32(&mut add, 4, 1280);
        write_u32(&mut add, 8, 800);
        write_u32(&mut add, 12, dumb_pitch);
        write_u32(&mut add, 16, 32);
        write_u32(&mut add, 20, 24);
        write_u32(&mut add, 24, dumb_h);
        let mut ma = UserMem::new(0x8000, add);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_ADDFB, 0, &mut ma).0, 0);
        let fb_id = u32_at(ma.st(), 0);
        assert_ne!(fb_id, 0);

        let mut gfb = vec![0u8; FB_CMD_SIZE];
        write_u32(&mut gfb, 0, fb_id);
        let mut mg = UserMem::new(0x8000, gfb);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETFB, 0, &mut mg).0, 0);
        assert_eq!((u32_at(mg.st(), 4), u32_at(mg.st(), 8), u32_at(mg.st(), 24)), (1280, 800, dumb_h));

        // Legacy SETCRTC -> GETCRTC.
        let mode = DrmModeInfo::new(1280, 800, 60, true);
        let mut sc = vec![0u8; CRTC_SIZE];
        write_u64(&mut sc, 0, 0x9000);
        write_u32(&mut sc, 8, 1);
        write_u32(&mut sc, 12, CRTC_ID);
        write_u32(&mut sc, 16, fb_id);
        write_u32(&mut sc, 32, 1);
        sc[36..104].copy_from_slice(&mode.to_bytes());
        let mut msc = UserMem::new(0x8000, sc);
        msc.regions.push((0x9000, CONNECTOR_ID.to_ne_bytes().to_vec()));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_SETCRTC, 0, &mut msc).0, 0);

        let mut gc = vec![0u8; CRTC_SIZE];
        write_u32(&mut gc, 12, CRTC_ID);
        let mut mgc = UserMem::new(0x8000, gc);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCRTC, 0, &mut mgc).0, 0);
        assert_eq!((u32_at(mgc.st(), 16), u32_at(mgc.st(), 32)), (fb_id, 1));
        assert_eq!(DrmModeInfo::from_bytes(&mgc.st()[36..104]).unwrap().hdisplay, 1280);

        // Legacy CURSOR2.
        let (cur_h, _, _) = create_dumb(&mut s, 100, fh, 64, 64, 32);
        let mut cur = vec![0u8; CURSOR2_SIZE];
        write_u32(&mut cur, 0, DRM_MODE_CURSOR_BO | DRM_MODE_CURSOR_MOVE);
        write_u32(&mut cur, 4, CRTC_ID);
        write_u32(&mut cur, 8, 320);
        write_u32(&mut cur, 12, 240);
        write_u32(&mut cur, 16, 64);
        write_u32(&mut cur, 20, 64);
        write_u32(&mut cur, 24, cur_h);
        write_u32(&mut cur, 28, 4);
        write_u32(&mut cur, 32, 8);
        let mut mcur = UserMem::new(0x8000, cur);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_CURSOR2, 0, &mut mcur).0, 0);
        let lc = s.dev.latest_commit().unwrap();
        assert!(lc.cursor.enabled);
        assert_eq!((lc.cursor.x, lc.cursor.y, lc.cursor.hot_x, lc.cursor.hot_y), (320, 240, 4, 8));

        // WAIT_VBLANK (monotonic 60 Hz timestamp + DRM_VBLANK_EVENT).
        let mut vb = vec![0u8; 24];
        write_u32(&mut vb, 0, DRM_VBLANK_RELATIVE | DRM_VBLANK_EVENT);
        write_u32(&mut vb, 4, 1);
        write_u64(&mut vb, 8, 0x5555);
        let mut mvb = UserMem::new(0x8000, vb);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_WAIT_VBLANK, 0, &mut mvb).0, 0);
        let vb_seq = u32_at(mvb.st(), 4);
        let vb_sec = u64_at(mvb.st(), 8);
        let vb_usec = u64_at(mvb.st(), 16);
        assert!(vb_sec > 0 || vb_usec > 0);
        let ev = DrmEventVblank::from_bytes(&read_fh(&mut s, 70, 100, fh, 64).unwrap()).unwrap();
        assert_eq!((ev.event_type, ev.user_data, ev.sequence, ev.crtc_id), (DRM_EVENT_VBLANK, 0x5555, vb_seq, CRTC_ID));

        // CRTC_GET_SEQUENCE.
        let mut gs = vec![0u8; CRTC_GET_SEQ_SIZE];
        write_u32(&mut gs, 0, CRTC_ID);
        let mut mgs = UserMem::new(0x8000, gs);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_CRTC_GET_SEQ, 0, &mut mgs).0, 0);
        assert_eq!(u32_at(mgs.st(), 4), 1); // active
        assert!(u64_at(mgs.st(), 8) >= vb_seq as u64);
        assert!(u64_at(mgs.st(), 16) > 0);
    }

    #[test]
    fn kms_edp_connector_edid_blob_and_readonly_props_via_ioctl() {
        use crate::kms::{
            DRM_MODE_CONNECTOR_eDP, DRM_MODE_PROP_ENUM, DRM_MODE_PROP_IMMUTABLE,
            DRM_MODE_PROP_RANGE, EDID_LENGTH, PROP_EDID, PROP_MAX_BPC, PROP_PANEL_ORIENTATION,
        };

        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        s.dev.shared().set_connector_type(DRM_MODE_CONNECTOR_eDP);
        s.dev.shared().set_physical_mm(286, 179);
        s.dev.shared().set_modes(vec![DrmModeInfo::new(2560, 1600, 60, true)]);

        // GETCONNECTOR pass 1 + 2: verify eDP connector type (14), mm, and properties.
        let mut st = vec![0u8; GET_CONNECTOR_SIZE];
        write_u32(&mut st, 48, CONNECTOR_ID);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut m).0, 0);
        let n_modes = u32_at(m.st(), 32);
        let n_props = u32_at(m.st(), 36);
        let n_encs = u32_at(m.st(), 40);
        assert_eq!(u32_at(m.st(), 52), DRM_MODE_CONNECTOR_eDP);
        assert_eq!(u32_at(m.st(), 64), 286);
        assert_eq!(u32_at(m.st(), 68), 179);

        let mut st = vec![0u8; GET_CONNECTOR_SIZE];
        write_u64(&mut st, 0, 0x9000);
        write_u64(&mut st, 8, 0xa000);
        write_u64(&mut st, 16, 0xb000);
        write_u64(&mut st, 24, 0xc000);
        write_u32(&mut st, 32, n_modes);
        write_u32(&mut st, 36, n_props);
        write_u32(&mut st, 40, n_encs);
        write_u32(&mut st, 48, CONNECTOR_ID);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, n_encs as usize * 4);
        m.add(0xa000, n_modes as usize * MODEINFO_SIZE);
        m.add(0xb000, n_props as usize * 4);
        m.add(0xc000, n_props as usize * 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut m).0, 0);

        let mut prop_map = std::collections::HashMap::new();
        for i in 0..n_props as usize {
            let pid = u32_at(m.region(3), i * 4);
            let pval = u64_at(m.region(4), i * 8);
            prop_map.insert(pid, pval);
        }
        let edid_blob_id = prop_map[&PROP_EDID] as u32;
        assert_ne!(edid_blob_id, 0);
        assert_eq!(prop_map[&PROP_PANEL_ORIENTATION], 0);
        assert_eq!(prop_map[&PROP_MAX_BPC], 8);

        // GETPROPBLOB for PROP_EDID: verify 128-byte EDID v1.4 header, cm size, and checksum.
        let mut gb = vec![0u8; GET_BLOB_SIZE];
        write_u32(&mut gb, 0, edid_blob_id);
        write_u32(&mut gb, 4, EDID_LENGTH as u32);
        write_u64(&mut gb, 8, 0xd000);
        let mut mgb = UserMem::new(0x8000, gb);
        mgb.add(0xd000, EDID_LENGTH);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPBLOB, 0, &mut mgb).0, 0);
        assert_eq!(u32_at(mgb.st(), 4), EDID_LENGTH as u32);
        let edid = mgb.region(1);
        assert_eq!(&edid[0..8], &[0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
        assert_eq!((edid[18], edid[19]), (1, 4));
        assert_eq!((edid[21], edid[22]), (29, 18));
        assert_eq!(edid.iter().map(|&b| b as u32).sum::<u32>() % 256, 0);

        // GETPROPERTY for "panel orientation" and "max bpc".
        let mut gp = vec![0u8; GET_PROPERTY_SIZE];
        write_u32(&mut gp, 16, PROP_PANEL_ORIENTATION);
        let mut mgp = UserMem::new(0x8000, gp);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPERTY, 0, &mut mgp).0, 0);
        assert_eq!(u32_at(mgp.st(), 20), DRM_MODE_PROP_ENUM | DRM_MODE_PROP_IMMUTABLE);
        assert!(mgp.st()[24..56].starts_with(b"panel orientation\0"));

        let mut gp2 = vec![0u8; GET_PROPERTY_SIZE];
        write_u32(&mut gp2, 16, PROP_MAX_BPC);
        let mut mgp2 = UserMem::new(0x8000, gp2);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPERTY, 0, &mut mgp2).0, 0);
        assert_eq!(u32_at(mgp2.st(), 20), DRM_MODE_PROP_RANGE);
        assert!(mgp2.st()[24..56].starts_with(b"max bpc\0"));
    }

    #[test]
    fn kms_list_lessees_ioctl_returns_zero_and_validates_pad() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        // Zero lessees on virtual KMS (even if caller passes a non-zero initial count).
        let mut st = vec![0u8; LIST_LESSEES_SIZE];
        write_u32(&mut st, 0, 7);
        write_u32(&mut st, 4, 0);
        write_u64(&mut st, 8, 0x9000);
        let mut m = UserMem::new(0x8000, st);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_LIST_LESSEES, 0, &mut m).0, 0);
        assert_eq!(u32_at(m.st(), 0), 0);

        // Non-zero pad must be rejected with EINVAL.
        let mut bad = vec![0u8; LIST_LESSEES_SIZE];
        write_u32(&mut bad, 4, 1);
        let mut mb = UserMem::new(0x8000, bad);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_LIST_LESSEES, 0, &mut mb).0, -libc::EINVAL);

        // Render node rejects KMS lease queries with EOPNOTSUPP.
        let (mut rs, rfh) = opened(Table(HashMap::new()), 100);
        let mut mr = UserMem::new(0x8000, vec![0u8; LIST_LESSEES_SIZE]);
        assert_eq!(
            drive(&mut rs, 100, rfh, IOCTL_MODE_LIST_LESSEES, 0, &mut mr).0,
            -libc::EOPNOTSUPP
        );
    }

    #[test]
    fn kms_kwin_atomic_modeset_with_max_bpc_and_in_formats_modifiers() {
        use crate::kms::{
            DRM_FORMAT_ABGR8888, DRM_FORMAT_XBGR8888, DRM_MODE_OBJECT_CONNECTOR, PROP_IN_FORMATS,
            PROP_MAX_BPC,
        };

        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        // 1) DRM_CAP_ADDFB2_MODIFIERS must be advertised as 1.
        let mut cap = vec![0u8; 16];
        write_u64(&mut cap, 0, DRM_CAP_ADDFB2_MODIFIERS);
        let mut mcap = UserMem::new(0x8000, cap);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_GET_CAP, 0, &mut mcap).0, 0);
        assert_eq!(u64_at(mcap.st(), 8), 1);

        // 2) Enable universal planes + atomic (KWin 6 init).
        let mut cc = vec![0u8; 16];
        write_u64(&mut cc, 0, DRM_CLIENT_CAP_UNIVERSAL_PLANES);
        write_u64(&mut cc, 8, 1);
        let mut mcc = UserMem::new(0x8000, cc);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_SET_CLIENT_CAP, 0, &mut mcc).0, 0);
        let mut cc2 = vec![0u8; 16];
        write_u64(&mut cc2, 0, DRM_CLIENT_CAP_ATOMIC);
        write_u64(&mut cc2, 8, 1);
        let mut mcc2 = UserMem::new(0x8000, cc2);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_SET_CLIENT_CAP, 0, &mut mcc2).0, 0);

        // 3) Verify IN_FORMATS blob lists DRM_FORMAT_MOD_LINEAR for all four 8-bit formats.
        let mut op = vec![0u8; OBJ_GET_PROPERTIES_SIZE];
        write_u64(&mut op, 0, 0x9000);
        write_u64(&mut op, 8, 0xa000);
        write_u32(&mut op, 16, 16);
        write_u32(&mut op, 20, PRIMARY_PLANE_ID);
        write_u32(&mut op, 24, DRM_MODE_OBJECT_PLANE);
        let mut mop = UserMem::new(0x8000, op);
        mop.add(0x9000, 16 * 4);
        mop.add(0xa000, 16 * 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_OBJ_GETPROPERTIES, 0, &mut mop).0, 0);
        let n_props = u32_at(mop.st(), 16) as usize;
        let in_formats_blob_id = (0..n_props)
            .find_map(|i| {
                (u32_at(mop.region(1), i * 4) == PROP_IN_FORMATS)
                    .then(|| u64_at(mop.region(2), i * 8) as u32)
            })
            .expect("IN_FORMATS property");
        let mut gb = vec![0u8; GET_BLOB_SIZE];
        write_u32(&mut gb, 0, in_formats_blob_id);
        write_u32(&mut gb, 4, 64);
        write_u64(&mut gb, 8, 0x9000);
        let mut mgb = UserMem::new(0x8000, gb);
        mgb.add(0x9000, 64);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPROPBLOB, 0, &mut mgb).0, 0);
        let blob = mgb.region(1);
        let fmt_count = u32_at(blob, 8) as usize;
        let fmt_off = u32_at(blob, 12) as usize;
        let mod_off = u32_at(blob, 20) as usize;
        let fmts: Vec<u32> = (0..fmt_count).map(|i| u32_at(blob, fmt_off + i * 4)).collect();
        assert_eq!(
            fmts,
            vec![DRM_FORMAT_XRGB8888, DRM_FORMAT_ARGB8888, DRM_FORMAT_XBGR8888, DRM_FORMAT_ABGR8888]
        );
        assert_eq!(u64_at(blob, mod_off), 0b1111);
        assert_eq!(u64_at(blob, mod_off + 16), DRM_FORMAT_MOD_LINEAR);

        // 4) Create preferred mode blob + linear FB, then run KWin 6 atomic TEST_ONLY + commit
        //    including CONNECTOR PROP_MAX_BPC (which previously failed with EINVAL and forced
        //    KWin into lowBandwidthFormats -> DRM_FORMAT_MOD_INVALID -> EGL_BAD_ALLOC).
        let mode = DrmModeInfo::new(1280, 800, 60, true);
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode.to_bytes().to_vec()));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let mode_blob_id = u32_at(mcb.st(), 12);

        let (dumb_h, dumb_pitch, _) = create_dumb(&mut s, 100, fh, 1280, 800, 32);
        let fb_id = add_linear_fb2(
            &mut s, 100, fh, (1280, 800), DRM_FORMAT_XRGB8888, dumb_h, dumb_pitch,
        );

        let kwin_commit = |bpc: u64| {
            [
                (CONNECTOR_ID, vec![(PROP_CRTC_ID, CRTC_ID as u64), (PROP_MAX_BPC, bpc)]),
                (CRTC_ID, vec![(PROP_ACTIVE, 1), (PROP_MODE_ID, mode_blob_id as u64)]),
                (
                    PRIMARY_PLANE_ID,
                    vec![
                        (PROP_CRTC_ID, CRTC_ID as u64),
                        (PROP_FB_ID, fb_id as u64),
                        (PROP_SRC_X, 0),
                        (PROP_SRC_Y, 0),
                        (PROP_SRC_W, 1280u64 << 16),
                        (PROP_SRC_H, 800u64 << 16),
                        (PROP_CRTC_X, 0),
                        (PROP_CRTC_Y, 0),
                        (PROP_CRTC_W, 1280),
                        (PROP_CRTC_H, 800),
                    ],
                ),
            ]
        };
        fn to_slices(v: &[(u32, Vec<(u32, u64)>)]) -> Vec<(u32, &[(u32, u64)])> {
            v.iter().map(|(id, ps)| (*id, ps.as_slice())).collect()
        }

        // TEST_ONLY with max bpc = 8 and 10 must succeed; out-of-range 6 / 12 must fail EINVAL.
        let c8 = kwin_commit(8);
        assert_eq!(
            run_atomic(
                &mut s, 100, fh, DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_ATOMIC_ALLOW_MODESET, 0,
                &to_slices(&c8),
            ),
            0
        );
        let c10 = kwin_commit(10);
        assert_eq!(
            run_atomic(
                &mut s, 100, fh, DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_ATOMIC_ALLOW_MODESET, 0,
                &to_slices(&c10),
            ),
            0
        );
        let c6 = kwin_commit(6);
        assert_eq!(
            run_atomic(
                &mut s, 100, fh, DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_ATOMIC_ALLOW_MODESET, 0,
                &to_slices(&c6),
            ),
            -libc::EINVAL
        );

        // Actual atomic modeset commit with max bpc = 10 persists on CONNECTOR_ID.
        assert_eq!(
            run_atomic(&mut s, 100, fh, DRM_MODE_ATOMIC_ALLOW_MODESET, 0, &to_slices(&c10)),
            0
        );
        let mut cop = vec![0u8; OBJ_GET_PROPERTIES_SIZE];
        write_u64(&mut cop, 0, 0x9000);
        write_u64(&mut cop, 8, 0xa000);
        write_u32(&mut cop, 16, 16);
        write_u32(&mut cop, 20, CONNECTOR_ID);
        write_u32(&mut cop, 24, DRM_MODE_OBJECT_CONNECTOR);
        let mut mcop = UserMem::new(0x8000, cop);
        mcop.add(0x9000, 16 * 4);
        mcop.add(0xa000, 16 * 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_OBJ_GETPROPERTIES, 0, &mut mcop).0, 0);
        let cn = u32_at(mcop.st(), 16) as usize;
        let max_bpc_val = (0..cn)
            .find_map(|i| {
                (u32_at(mcop.region(1), i * 4) == PROP_MAX_BPC)
                    .then(|| u64_at(mcop.region(2), i * 8))
            })
            .expect("PROP_MAX_BPC");
        assert_eq!(max_bpc_val, 10);
    }

    #[test]
    fn multi_connector_hotplug_modes_and_dual_crtc_atomic_modeset() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1), 0);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_ATOMIC, 1), 0);

        let hotplug_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let hp_ref = hotplug_count.clone();
        s.dev.shared().set_hotplug_notifier(Some(Arc::new(move || {
            hp_ref.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })));
        let modesets: Arc<Mutex<Vec<KmsModesetRequest>>> = Arc::new(Mutex::new(Vec::new()));
        let ms_ref = modesets.clone();
        s.dev.shared().set_modeset_sink(Some(Arc::new(move |req: &KmsModesetRequest| {
            ms_ref.lock().unwrap().push(req.clone());
        })));

        let edp = KmsOutputDesc {
            display_id: 1,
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
            name: String::from("MacBook Retina"),
        };
        let dp1 = KmsOutputDesc {
            display_id: 2,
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
            name: String::from("Pro Display"),
        };

        // Hotplug both outputs -> triggers notifier once.
        assert!(s.dev.shared().update_outputs(&[edp.clone(), dp1.clone()]));
        assert_eq!(hotplug_count.load(std::sync::atomic::Ordering::SeqCst), 1);

        // 1) GETRESOURCES reports 2 CRTCs, 2 connectors, 2 encoders.
        let mut st = vec![0u8; CARD_RES_SIZE];
        write_u64(&mut st, 8, 0x9000);
        write_u64(&mut st, 16, 0xa000);
        write_u64(&mut st, 24, 0xb000);
        write_u32(&mut st, 36, 2);
        write_u32(&mut st, 40, 2);
        write_u32(&mut st, 44, 2);
        let mut m = UserMem::new(0x8000, st);
        m.add(0x9000, 8);
        m.add(0xa000, 8);
        m.add(0xb000, 8);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETRESOURCES, 0, &mut m).0, 0);
        assert_eq!((u32_at(m.st(), 36), u32_at(m.st(), 40), u32_at(m.st(), 44)), (2, 2, 2));
        assert_eq!((u32_at(m.region(1), 0), u32_at(m.region(1), 4)), (crtc_id_for(0), crtc_id_for(1)));
        assert_eq!(
            (u32_at(m.region(2), 0), u32_at(m.region(2), 4)),
            (connector_id_for(0), connector_id_for(1))
        );
        assert_eq!(
            (u32_at(m.region(3), 0), u32_at(m.region(3), 4)),
            (encoder_id_for(0), encoder_id_for(1))
        );

        // 2) GETPLANERESOURCES reports 4 planes (primary+cursor for CRTC 0 and CRTC 1) with distinct possible_crtcs masks.
        let mut pr = vec![0u8; GET_PLANE_RES_SIZE];
        write_u64(&mut pr, 0, 0x9000);
        write_u32(&mut pr, 8, 4);
        let mut mpr = UserMem::new(0x8000, pr);
        mpr.add(0x9000, 16);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPLANERESOURCES, 0, &mut mpr).0, 0);
        assert_eq!(u32_at(mpr.st(), 8), 4);
        assert_eq!(
            [
                u32_at(mpr.region(1), 0),
                u32_at(mpr.region(1), 4),
                u32_at(mpr.region(1), 8),
                u32_at(mpr.region(1), 12),
            ],
            [
                primary_plane_id_for(0),
                cursor_plane_id_for(0),
                primary_plane_id_for(1),
                cursor_plane_id_for(1),
            ]
        );
        let mut gp1 = vec![0u8; GET_PLANE_SIZE];
        write_u32(&mut gp1, 0, primary_plane_id_for(1));
        let mut mgp1 = UserMem::new(0x8000, gp1);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETPLANE, 0, &mut mgp1).0, 0);
        assert_eq!(u32_at(mgp1.st(), 12), 1 << 1); // possible_crtcs bit 1

        // 3) GETCONNECTOR for DP-1 returns DisplayPort type, connector_type_id=1, CONNECTED, 3 modes, 597x336mm.
        let mut gc = vec![0u8; GET_CONNECTOR_SIZE];
        write_u32(&mut gc, 48, connector_id_for(1));
        let mut mgc = UserMem::new(0x8000, gc);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut mgc).0, 0);
        assert_eq!(u32_at(mgc.st(), 32), 3); // 3 modes
        assert_eq!(u32_at(mgc.st(), 52), DRM_MODE_CONNECTOR_DisplayPort);
        assert_eq!(u32_at(mgc.st(), 56), 1); // DP-1
        assert_eq!(u32_at(mgc.st(), 60), DRM_MODE_CONNECTED);
        assert_eq!(u32_at(mgc.st(), 64), 597);
        assert_eq!(u32_at(mgc.st(), 68), 336);

        // 4) Dual-CRTC atomic modeset on CRTC 0 (2560x1600@60) + CRTC 1 (2560x1440@120) with PAGE_FLIP_EVENT.
        let create_mode_blob = |s: &mut Server<DrmNode<Table>>, mode: &DrmModeInfo| -> u32 {
            let mut cb = vec![0u8; CREATE_BLOB_SIZE];
            write_u64(&mut cb, 0, 0x9000);
            write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
            let mut mcb = UserMem::new(0x8000, cb);
            mcb.regions.push((0x9000, mode.to_bytes().to_vec()));
            assert_eq!(drive(s, 100, fh, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
            u32_at(mcb.st(), 12)
        };
        let blob0 = create_mode_blob(&mut s, &edp.modes[0]);
        let blob1 = create_mode_blob(&mut s, &dp1.modes[1]); // 2560x1440@120
        let (h0, p0, _) = create_dumb(&mut s, 100, fh, 2560, 1600, 32);
        let fb0 = add_linear_fb2(&mut s, 100, fh, (2560, 1600), DRM_FORMAT_XRGB8888, h0, p0);
        let (h1, p1, _) = create_dumb(&mut s, 100, fh, 2560, 1440, 32);
        let fb1 = add_linear_fb2(&mut s, 100, fh, (2560, 1440), DRM_FORMAT_XRGB8888, h1, p1);

        let rc = run_atomic(
            &mut s,
            100,
            fh,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
            0xfeed_face,
            &[
                (connector_id_for(0), &[(PROP_CRTC_ID, crtc_id_for(0) as u64)]),
                (crtc_id_for(0), &[(PROP_ACTIVE, 1), (PROP_MODE_ID, blob0 as u64)]),
                (
                    primary_plane_id_for(0),
                    &[
                        (PROP_FB_ID, fb0 as u64),
                        (PROP_CRTC_ID, crtc_id_for(0) as u64),
                        (PROP_SRC_W, 2560u64 << 16),
                        (PROP_SRC_H, 1600u64 << 16),
                        (PROP_CRTC_W, 2560),
                        (PROP_CRTC_H, 1600),
                    ],
                ),
                (connector_id_for(1), &[(PROP_CRTC_ID, crtc_id_for(1) as u64)]),
                (crtc_id_for(1), &[(PROP_ACTIVE, 1), (PROP_MODE_ID, blob1 as u64)]),
                (
                    primary_plane_id_for(1),
                    &[
                        (PROP_FB_ID, fb1 as u64),
                        (PROP_CRTC_ID, crtc_id_for(1) as u64),
                        (PROP_SRC_W, 2560u64 << 16),
                        (PROP_SRC_H, 1440u64 << 16),
                        (PROP_CRTC_W, 2560),
                        (PROP_CRTC_H, 1440),
                    ],
                ),
            ],
        );
        assert_eq!(rc, 0);

        // Two scanout commits + two modeset requests + two DRM_EVENT_FLIP_COMPLETE events (one per CRTC).
        let commits = s.dev.drain_commits();
        assert_eq!(commits.len(), 2);
        assert_eq!((commits[0].crtc_id, commits[0].display_id, commits[0].fb_id), (crtc_id_for(0), 1, fb0));
        assert_eq!((commits[1].crtc_id, commits[1].display_id, commits[1].fb_id), (crtc_id_for(1), 2, fb1));

        let ms = modesets.lock().unwrap();
        assert_eq!(ms.len(), 2);
        assert_eq!(ms[0].display_id, 1);
        assert_eq!(ms[0].mode.as_ref().unwrap().hdisplay, 2560);
        assert_eq!(ms[1].display_id, 2);
        assert_eq!(ms[1].mode.as_ref().unwrap().vrefresh, 120);
        drop(ms);

        let ev_bytes = read_fh(&mut s, 60, 100, fh, 128).unwrap();
        assert_eq!(ev_bytes.len(), DRM_EVENT_VBLANK_SIZE * 2);
        let ev0 = DrmEventVblank::from_bytes(&ev_bytes[..DRM_EVENT_VBLANK_SIZE]).unwrap();
        let ev1 = DrmEventVblank::from_bytes(&ev_bytes[DRM_EVENT_VBLANK_SIZE..]).unwrap();
        assert_eq!((ev0.event_type, ev0.crtc_id, ev0.user_data), (DRM_EVENT_FLIP_COMPLETE, crtc_id_for(0), 0xfeed_face));
        assert_eq!((ev1.event_type, ev1.crtc_id, ev1.user_data), (DRM_EVENT_FLIP_COMPLETE, crtc_id_for(1), 0xfeed_face));

        // 5) Hotplug disconnect DP-1 -> GETCONNECTOR reports DRM_MODE_DISCONNECTED & 0 modes.
        assert!(s.dev.shared().update_outputs(&[edp]));
        assert_eq!(hotplug_count.load(std::sync::atomic::Ordering::SeqCst), 2);
        let mut gc_disc = vec![0u8; GET_CONNECTOR_SIZE];
        write_u32(&mut gc_disc, 48, connector_id_for(1));
        let mut mgc_disc = UserMem::new(0x8000, gc_disc);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut mgc_disc).0, 0);
        assert_eq!(u32_at(mgc_disc.st(), 60), DRM_MODE_DISCONNECTED);
        assert_eq!(u32_at(mgc_disc.st(), 32), 0);
    }

    #[test]
    fn presenter_paced_flips_defer_until_completed_and_toggle_connector() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_UNIVERSAL_PLANES, 1), 0);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_ATOMIC, 1), 0);

        let notified = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let notified_cb = Arc::clone(&notified);
        s.dev.shared().set_event_notifier(Some(Arc::new(move |_fh| {
            notified_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        })));
        s.dev.shared().set_commit_sink(Some(Arc::new(|_commit: &KmsScanoutCommit| {})));
        s.dev.shared().set_presenter_paced_flips(true);

        let mode = DrmModeInfo::new(1280, 800, 60, true);
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode.to_bytes().to_vec()));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let blob_id = u32_at(mcb.st(), 12);

        let (h0, p0, _) = create_dumb(&mut s, 100, fh, 1280, 800, 32);
        let fb0 = add_linear_fb2(&mut s, 100, fh, (1280, 800), DRM_FORMAT_XRGB8888, h0, p0);

        let rc = run_atomic(
            &mut s,
            100,
            fh,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
            0x1234_5678,
            &[
                (CONNECTOR_ID, &[(PROP_CRTC_ID, CRTC_ID as u64)]),
                (CRTC_ID, &[(PROP_ACTIVE, 1), (PROP_MODE_ID, blob_id as u64)]),
                (
                    PRIMARY_PLANE_ID,
                    &[
                        (PROP_FB_ID, fb0 as u64),
                        (PROP_CRTC_ID, CRTC_ID as u64),
                        (PROP_SRC_W, 1280u64 << 16),
                        (PROP_SRC_H, 800u64 << 16),
                        (PROP_CRTC_W, 1280),
                        (PROP_CRTC_H, 800),
                    ],
                ),
            ],
        );
        assert_eq!(rc, 0);

        // Flip event must be held back until the presenter signals completion.
        assert_eq!(s.dev.shared().pending_page_flip_count(), 1);
        assert_eq!(notified.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert_eq!(read_fh(&mut s, 10, 100, fh, 64), Err(libc::EAGAIN));

        let commits = s.dev.drain_commits();
        assert_eq!(commits.len(), 1);
        let completed = s
            .dev
            .shared()
            .complete_page_flips(CRTC_ID, commits[0].commit_seq);
        assert_eq!(completed, 1);
        assert_eq!(s.dev.shared().pending_page_flip_count(), 0);
        assert_eq!(notified.load(std::sync::atomic::Ordering::SeqCst), 1);

        let ev_bytes = read_fh(&mut s, 11, 100, fh, 64).unwrap();
        let ev = DrmEventVblank::from_bytes(&ev_bytes).unwrap();
        assert_eq!((ev.event_type, ev.crtc_id, ev.user_data), (DRM_EVENT_FLIP_COMPLETE, CRTC_ID, 0x1234_5678));

        // Disabling presenter-paced flips flushes any still-pending flip events.
        let mut pf = vec![0u8; PAGE_FLIP_SIZE];
        write_u32(&mut pf, 0, CRTC_ID);
        write_u32(&mut pf, 4, fb0);
        write_u32(&mut pf, 8, DRM_MODE_PAGE_FLIP_EVENT);
        write_u64(&mut pf, 16, 0xdead_beef);
        let mut mpf = UserMem::new(0x8000, pf);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_PAGE_FLIP, 0, &mut mpf).0, 0);
        assert_eq!(s.dev.shared().pending_page_flip_count(), 1);
        assert_eq!(read_fh(&mut s, 12, 100, fh, 64), Err(libc::EAGAIN));

        s.dev.shared().set_presenter_paced_flips(false);
        assert_eq!(s.dev.shared().pending_page_flip_count(), 0);
        let ev2_bytes = read_fh(&mut s, 13, 100, fh, 64).unwrap();
        let ev2 = DrmEventVblank::from_bytes(&ev2_bytes).unwrap();
        assert_eq!(ev2.user_data, 0xdead_beef);

        // Connector disconnect/reconnect pulse updates GETCONNECTOR + hotplug_seq.
        let seq_before = s.dev.shared().hotplug_seq();
        assert!(s.dev.shared().set_connector_connected(0, false));
        assert!(s.dev.shared().hotplug_seq() > seq_before);
        let mut gc = vec![0u8; GET_CONNECTOR_SIZE];
        write_u32(&mut gc, 48, CONNECTOR_ID);
        let mut mgc = UserMem::new(0x8000, gc.clone());
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut mgc).0, 0);
        assert_eq!(u32_at(mgc.st(), 60), DRM_MODE_DISCONNECTED);

        assert!(s.dev.shared().set_connector_connected(0, true));
        let mut mgc2 = UserMem::new(0x8000, gc);
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_GETCONNECTOR, 0, &mut mgc2).0, 0);
        assert_eq!(u32_at(mgc2.st(), 60), DRM_MODE_CONNECTED);
    }

    #[test]
    fn syncobj_ioctls_refused_silently_on_primary_and_render() {
        for (mut s, fh) in [opened(Table(HashMap::new()), 42), opened_primary(Table(HashMap::new()), 42)] {
            for (nr, size) in [
                (0xbf, 8),  // DRM_IOCTL_SYNCOBJ_CREATE
                (0xc0, 8),  // DRM_IOCTL_SYNCOBJ_DESTROY
                (0xc5, 16), // DRM_IOCTL_SYNCOBJ_SIGNAL
                (0xca, 48), // DRM_IOCTL_SYNCOBJ_TIMELINE_WAIT
                (0xcf, 24), // DRM_IOCTL_SYNCOBJ_EVENTFD
            ] {
                let cmd = drm_ioc(3, nr, size);
                let mut m = UserMem::new(0x8000, vec![0; 64]);
                assert_eq!(drive(&mut s, 42, fh, cmd, 0, &mut m), (-libc::EOPNOTSUPP, 1), "nr {nr:#x}");
            }
            // Known-unsupported syncobj probes must not spam `logged` warnings.
            assert!(s.dev.logged.is_empty(), "unexpected logged ioctls: {:?}", s.dev.logged);
        }
    }

    #[test]
    fn high_vrefresh_mode_blob_does_not_divide_by_zero() {
        let (mut s, fh) = opened_primary(Table(HashMap::new()), 100);
        assert_eq!(set_client_cap(&mut s, 100, fh, DRM_CLIENT_CAP_ATOMIC, 1), 0);
        let mut mode = DrmModeInfo::new(1280, 800, 60, false);
        mode.vrefresh = u32::MAX; // 1e9 / u32::MAX == 0 without clamp
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode.to_bytes().to_vec()));
        assert_eq!(drive(&mut s, 100, fh, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let blob_id = u32_at(mcb.st(), 12);

        let rc = run_atomic(
            &mut s,
            100,
            fh,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
            0x42,
            &[
                (CONNECTOR_ID, &[(PROP_CRTC_ID, CRTC_ID as u64)]),
                (CRTC_ID, &[(PROP_ACTIVE, 1), (PROP_MODE_ID, blob_id as u64)]),
            ],
        );
        assert_eq!(rc, 0);
    }

    #[test]
    fn async_atomic_and_page_flip_flags_are_rejected_and_fb_ownership_is_enforced() {
        const IOCTL_MODE_CLOSEFB: u32 = drm_ioc(3, DRM_MODE_CLOSEFB, CLOSEFB_SIZE as u32);
        const IOCTL_MODE_SETPLANE: u32 = drm_ioc(3, DRM_MODE_SETPLANE, SET_PLANE_SIZE as u32);
        const IOCTL_MODE_CURSOR: u32 = drm_ioc(3, DRM_MODE_CURSOR, CURSOR_SIZE as u32);

        let (mut s, fh1) = opened_primary(Table(HashMap::new()), 100);
        assert_eq!(set_client_cap(&mut s, 100, fh1, DRM_CLIENT_CAP_ATOMIC, 1), 0);

        // Open a second non-master client on the same primary node.
        let r = s.handle(&req(FUSE_OPEN, 200, 101, &OpenIn::default().to_bytes())).unwrap();
        let fh2 = crate::cuse::OpenOut::parse(&r[16..]).unwrap().fh;

        // Create a 64x64 dumb buffer on fh1 and register an FB.
        let mut cd = vec![0u8; CREATE_DUMB_SIZE];
        write_u32(&mut cd, 0, 64);
        write_u32(&mut cd, 4, 64);
        write_u32(&mut cd, 8, 32);
        let mut mcd = UserMem::new(0x8000, cd);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CREATE_DUMB, 0, &mut mcd).0, 0);
        let handle = u32_at(mcd.st(), 16);
        let pitch = u32_at(mcd.st(), 20);

        // ADDFB2 with too-small pitch or dumb-buffer overflow must fail with EINVAL.
        let mut bad_fb = vec![0u8; FB_CMD2_SIZE];
        write_u32(&mut bad_fb, 4, 64);
        write_u32(&mut bad_fb, 8, 64);
        write_u32(&mut bad_fb, 12, DRM_FORMAT_XRGB8888);
        write_u32(&mut bad_fb, 20, handle);
        write_u32(&mut bad_fb, 36, 64); // < 64 * 4
        let mut m_bad = UserMem::new(0x8000, bad_fb.clone());
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_ADDFB2, 0, &mut m_bad).0, -libc::EINVAL);

        // Oversized dimensions exceeding dumb buffer size must fail with EINVAL.
        write_u32(&mut bad_fb, 4, 128);
        write_u32(&mut bad_fb, 8, 128);
        write_u32(&mut bad_fb, 36, 128 * 4);
        let mut m_over = UserMem::new(0x8000, bad_fb);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_ADDFB2, 0, &mut m_over).0, -libc::EINVAL);

        // Valid FB created by fh1.
        let fb_id = add_linear_fb2(&mut s, 100, fh1, (64, 64), DRM_FORMAT_XRGB8888, handle, pitch);

        // fh2 (non-owner) cannot RMFB or CLOSEFB fh1's framebuffer.
        let mut rm = vec![0u8; RMFB_SIZE];
        write_u32(&mut rm, 0, fb_id);
        let mut m_rm = UserMem::new(0x8000, rm);
        assert_eq!(drive(&mut s, 101, fh2, IOCTL_MODE_RMFB, 0, &mut m_rm).0, -libc::ENOENT);

        let mut cf = vec![0u8; CLOSEFB_SIZE];
        write_u32(&mut cf, 0, fb_id);
        let mut m_cf = UserMem::new(0x8000, cf.clone());
        assert_eq!(drive(&mut s, 101, fh2, IOCTL_MODE_CLOSEFB, 0, &mut m_cf).0, -libc::ENOENT);

        // Atomic async page flip and modeset+async must both be rejected with EINVAL.
        assert_eq!(
            run_atomic(&mut s, 100, fh1, kms::DRM_MODE_PAGE_FLIP_ASYNC, 0, &[]),
            -libc::EINVAL
        );
        assert_eq!(
            run_atomic(
                &mut s,
                100,
                fh1,
                DRM_MODE_ATOMIC_ALLOW_MODESET | kms::DRM_MODE_PAGE_FLIP_ASYNC,
                0,
                &[],
            ),
            -libc::EINVAL
        );

        // Activate CRTC with fb_id via atomic modeset.
        let mode = DrmModeInfo::new(640, 480, 60, false);
        let mut cb = vec![0u8; CREATE_BLOB_SIZE];
        write_u64(&mut cb, 0, 0x9000);
        write_u32(&mut cb, 8, MODEINFO_SIZE as u32);
        let mut mcb = UserMem::new(0x8000, cb);
        mcb.regions.push((0x9000, mode.to_bytes().to_vec()));
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CREATEPROPBLOB, 0, &mut mcb).0, 0);
        let blob_id = u32_at(mcb.st(), 12);
        assert_eq!(
            run_atomic(
                &mut s,
                100,
                fh1,
                DRM_MODE_ATOMIC_ALLOW_MODESET,
                0,
                &[
                    (CONNECTOR_ID, &[(PROP_CRTC_ID, CRTC_ID as u64)]),
                    (CRTC_ID, &[(PROP_ACTIVE, 1), (PROP_MODE_ID, blob_id as u64)]),
                    (
                        PRIMARY_PLANE_ID,
                        &[
                            (PROP_CRTC_ID, CRTC_ID as u64),
                            (PROP_FB_ID, fb_id as u64),
                            (PROP_SRC_W, 64u64 << 16),
                            (PROP_SRC_H, 64u64 << 16),
                            (PROP_CRTC_W, 64),
                            (PROP_CRTC_H, 64),
                        ],
                    ),
                ],
            ),
            0
        );

        // Legacy PAGE_FLIP with ASYNC or TARGET_* must be rejected with EINVAL.
        for bad_flag in [
            kms::DRM_MODE_PAGE_FLIP_ASYNC,
            kms::DRM_MODE_PAGE_FLIP_TARGET_ABSOLUTE,
            kms::DRM_MODE_PAGE_FLIP_TARGET_RELATIVE,
        ] {
            let mut pf = vec![0u8; PAGE_FLIP_SIZE];
            write_u32(&mut pf, 0, CRTC_ID);
            write_u32(&mut pf, 4, fb_id);
            write_u32(&mut pf, 8, bad_flag);
            let mut mpf = UserMem::new(0x8000, pf);
            assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_PAGE_FLIP, 0, &mut mpf).0, -libc::EINVAL);
        }

        // Double CLOSEFB on an in-use FB: first succeeds, second returns ENOENT.
        let mut m_cf1 = UserMem::new(0x8000, cf.clone());
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CLOSEFB, 0, &mut m_cf1).0, 0);
        let mut m_cf2 = UserMem::new(0x8000, cf);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CLOSEFB, 0, &mut m_cf2).0, -libc::ENOENT);

        // SETPLANE with fb_id != 0 and crtc_id == 0 must fail with EINVAL.
        let mut sp = vec![0u8; SET_PLANE_SIZE];
        write_u32(&mut sp, 0, PRIMARY_PLANE_ID);
        write_u32(&mut sp, 4, 0);
        write_u32(&mut sp, 8, fb_id);
        let mut msp = UserMem::new(0x8000, sp);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_SETPLANE, 0, &mut msp).0, -libc::EINVAL);

        // WAIT_VBLANK with req_seq = u32::MAX must not poison global last_vblank_seq.
        let mut vb = vec![0u8; 24];
        write_u32(&mut vb, 0, kms::DRM_VBLANK_ABSOLUTE);
        write_u32(&mut vb, 4, u32::MAX);
        let mut mvb = UserMem::new(0x8000, vb);
        assert_eq!(drive(&mut s, 101, fh2, IOCTL_WAIT_VBLANK, 0, &mut mvb).0, 0);
        let mut gs = vec![0u8; CRTC_GET_SEQ_SIZE];
        write_u32(&mut gs, 0, CRTC_ID);
        let mut mgs = UserMem::new(0x8000, gs);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_CRTC_GET_SEQ, 0, &mut mgs).0, 0);
        let seq = u64_at(mgs.st(), 8);
        assert!(seq < u32::MAX as u64, "WAIT_VBLANK poisoned last_vblank_seq to {seq}");

        // Legacy CURSOR holds a GEM ref until cleared even after client destroys handle.
        let mut cur = vec![0u8; CURSOR_SIZE];
        write_u32(&mut cur, 0, kms::DRM_MODE_CURSOR_BO);
        write_u32(&mut cur, 4, CRTC_ID);
        write_u32(&mut cur, 16, 64);
        write_u32(&mut cur, 20, 64);
        write_u32(&mut cur, 24, handle);
        let mut mcur = UserMem::new(0x8000, cur);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CURSOR, 0, &mut mcur).0, 0);
        let gem_id = s.dev.files[&fh1].gem_handles[&handle];
        // Destroy the client's dumb handle; cursor should still pin gem_id in core.gems.
        let mut dd = vec![0u8; DESTROY_DUMB_SIZE];
        write_u32(&mut dd, 0, handle);
        let mut mdd = UserMem::new(0x8000, dd);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_DESTROY_DUMB, 0, &mut mdd).0, 0);
        assert!(s.dev.shared().0.lock().unwrap().gems.get(gem_id).is_some());
        // Clear cursor BO -> releases cursor's ref.
        let mut cur_clear = vec![0u8; CURSOR_SIZE];
        write_u32(&mut cur_clear, 0, kms::DRM_MODE_CURSOR_BO);
        write_u32(&mut cur_clear, 4, CRTC_ID);
        let mut mcur_clear = UserMem::new(0x8000, cur_clear);
        assert_eq!(drive(&mut s, 100, fh1, IOCTL_MODE_CURSOR, 0, &mut mcur_clear).0, 0);
    }
}
