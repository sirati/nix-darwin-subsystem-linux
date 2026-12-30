//! The existing DRM ioctl state machine, called inside hl rather than via CUSE.
//! Callbacks copy only bounded ioctl metadata. Allocation payloads stay mapped.
//!
//! One process-wide [`SharedDrm`] backs both `/dev/dri/card0` (primary KMS node)
//! and `/dev/dri/renderD128` (render node) so they share a single GEM/PRIME
//! object space, DRM master lock, virtual KMS topology, and scanout commit queue.
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, OnceLock};
use dwsl_drm::cuse::{Device, InHeader, IoVec, IoctlIn, IoctlReply, OpenIn};
use dwsl_drm::drm::{
    DRM_GEM_CLOSE, DRM_PRIME_FD_TO_HANDLE, DrmNode, DrmNodeKind, FdResolver, PrimeExporter,
    SharedDrm, ioc_nr,
};
use dwsl_drm::kms::{
    DRM_MODE_CLOSEFB, DRM_MODE_DESTROY_DUMB, DRM_MODE_RMFB, EventNotifier, GemBacking, GemObject,
    KmsScanoutCommit, MAX_BLOB_SIZE,
};
use dwsl_drm::relay_api;
use dwsl_drm::token_wire::Token;
use wc_hl_container::drm::DrmIoctlReply;

use crate::ffi_check;

/// Backing kind reported in [`WcHlDrmScanoutCommit::backing_kind`].
pub const WC_HL_DRM_BACKING_NONE: u32 = 0;
pub const WC_HL_DRM_BACKING_PRIME: u32 = 1;
pub const WC_HL_DRM_BACKING_DUMB: u32 = 2;

const MAX_IOCTL_IOV_LEN: usize = MAX_BLOB_SIZE;
const MAX_IOCTL_TOTAL_LEN: usize = MAX_BLOB_SIZE * 2;
const MAX_OVERFLOW_COMMITS: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Callbacks {
    pub context: *mut c_void,
    pub read: unsafe extern "C" fn(*mut c_void, u64, *mut u8, u64) -> i32,
    pub write: unsafe extern "C" fn(*mut c_void, u64, *const u8, u64) -> i32,
    /// Return the immutable capability header, after validating native backing
    /// identity and runtime sealing. Returning mutable file bytes is invalid.
    pub token: unsafe extern "C" fn(*mut c_void, i32, *mut u8, u64) -> i32,
    pub relay: unsafe extern "C" fn(*mut c_void, i32, *const u8, u64) -> i32,
}
// SAFETY: callbacks are only passed by value on the calling thread for the
// duration of one synchronous `wc_hl_drm_ioctl` call and are never stored
// across locks or threads.
unsafe impl Send for Callbacks {}

/// C callback used to export a GEM object (PRIME token or dumb buffer) as a
/// guest dma-buf fd in `DRM_IOCTL_PRIME_HANDLE_TO_FD`.
///
/// Returns the newly installed guest fd (`>= 0`) or a negative host errno.
pub type WcHlDrmPrimeExportFn = unsafe extern "C" fn(
    context: *mut c_void,
    pid: u32,
    gem_id: u64,
    is_dumb: u8,
    flags: u32,
    token_bytes: *const u8,
    token_len: u64,
    dumb_offset: u64,
    dumb_size: u64,
) -> i32;

/// Extended PRIME import callback returning both the validated canonical token
/// header bytes and a caller-owned `F_DUPFD_CLOEXEC` duplicate of the native
/// host backing fd in `*out_host_fd` (used for cross-box `OP_DRM_IOCTL`).
pub type WcHlDrmPrimeTokenFdFn = unsafe extern "C" fn(
    context: *mut c_void,
    guest_fd: i32,
    out_token: *mut u8,
    token_cap: u64,
    out_host_fd: *mut i32,
) -> i32;

/// Extended PRIME export callback adopting a host fd returned by
/// `wc-hl-manager` (`DrmIoctlReply::PrimeExportDone`) directly into the guest
/// `fd_table`. Takes ownership of `host_fd` (must close on error).
pub type WcHlDrmPrimeAdoptExportFn = unsafe extern "C" fn(
    context: *mut c_void,
    pid: u32,
    gem_id: u64,
    is_dumb: u8,
    flags: u32,
    host_fd: i32,
    token_bytes: *const u8,
    token_len: u64,
    dumb_size: u64,
) -> i32;

/// Dumb buffer metadata returned by [`wc_hl_drm_dumb_mmap_info`].
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WcHlDrmDumbInfo {
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub pitch: u32,
    pub size: u64,
    pub mmap_offset: u64,
    pub has_backing: u32,
    pub _pad: u32,
}

/// C-ABI snapshot of a [`KmsScanoutCommit`] for zero-copy Waycompose scanout.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WcHlDrmScanoutCommit {
    pub commit_seq: u64,
    pub vblank_seq: u32,
    pub crtc_id: u32,
    pub active: u8,
    pub is_modeset: u8,
    pub cursor_enabled: u8,
    pub _pad0: u8,
    pub fb_id: u32,
    pub gem_handle: u32,
    pub backing_kind: u32,
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub fourcc: u32,
    pub modifier: u64,
    pub mode_width: u32,
    pub mode_height: u32,
    pub mode_vrefresh: u32,
    pub src_x: u32,
    pub src_y: u32,
    pub src_w: u32,
    pub src_h: u32,
    pub crtc_x: i32,
    pub crtc_y: i32,
    pub crtc_w: u32,
    pub crtc_h: u32,
    pub token_len: u32,
    pub dumb_offset: u64,
    pub dumb_size: u64,
    pub token_bytes: [u8; 448],
    pub cursor_fb_id: u32,
    pub cursor_width: u32,
    pub cursor_height: u32,
    pub cursor_x: i32,
    pub cursor_y: i32,
    pub cursor_hot_x: i32,
    pub cursor_hot_y: i32,
    pub _pad1: u32,
    pub cursor_gem_id: u64,
}

const _: () = assert!(std::mem::size_of::<WcHlDrmDumbInfo>() == 48);
const _: () = assert!(std::mem::size_of::<WcHlDrmScanoutCommit>() == 616);

impl Default for WcHlDrmScanoutCommit {
    fn default() -> Self {
        Self {
            commit_seq: 0,
            vblank_seq: 0,
            crtc_id: 0,
            active: 0,
            is_modeset: 0,
            cursor_enabled: 0,
            _pad0: 0,
            fb_id: 0,
            gem_handle: 0,
            backing_kind: WC_HL_DRM_BACKING_NONE,
            gem_id: 0,
            width: 0,
            height: 0,
            stride: 0,
            fourcc: 0,
            modifier: 0,
            mode_width: 0,
            mode_height: 0,
            mode_vrefresh: 0,
            src_x: 0,
            src_y: 0,
            src_w: 0,
            src_h: 0,
            crtc_x: 0,
            crtc_y: 0,
            crtc_w: 0,
            crtc_h: 0,
            token_len: 0,
            dumb_offset: 0,
            dumb_size: 0,
            token_bytes: [0u8; 448],
            cursor_fb_id: 0,
            cursor_width: 0,
            cursor_height: 0,
            cursor_x: 0,
            cursor_y: 0,
            cursor_hot_x: 0,
            cursor_hot_y: 0,
            _pad1: 0,
            cursor_gem_id: 0,
        }
    }
}

impl WcHlDrmScanoutCommit {
    fn from_kms(c: &KmsScanoutCommit) -> Self {
        let mut out = Self {
            commit_seq: c.commit_seq,
            vblank_seq: c.vblank_seq,
            crtc_id: c.crtc_id,
            active: u8::from(c.active),
            is_modeset: u8::from(c.is_modeset),
            cursor_enabled: u8::from(c.cursor.enabled),
            _pad0: 0,
            fb_id: c.fb_id,
            gem_handle: c.gem_handle,
            backing_kind: WC_HL_DRM_BACKING_NONE,
            gem_id: c.gem_id,
            width: c.width,
            height: c.height,
            stride: c.stride,
            fourcc: c.fourcc,
            modifier: c.modifier,
            mode_width: c.mode.as_ref().map_or(0, |m| u32::from(m.hdisplay)),
            mode_height: c.mode.as_ref().map_or(0, |m| u32::from(m.vdisplay)),
            mode_vrefresh: c.mode.as_ref().map_or(0, |m| m.vrefresh),
            src_x: c.src_x,
            src_y: c.src_y,
            src_w: c.src_w,
            src_h: c.src_h,
            crtc_x: c.crtc_x,
            crtc_y: c.crtc_y,
            crtc_w: c.crtc_w,
            crtc_h: c.crtc_h,
            token_len: 0,
            dumb_offset: 0,
            dumb_size: 0,
            token_bytes: [0u8; 448],
            cursor_fb_id: c.cursor.fb.as_ref().map_or(0, |f| f.fb_id),
            cursor_width: c.cursor.width,
            cursor_height: c.cursor.height,
            cursor_x: c.cursor.x,
            cursor_y: c.cursor.y,
            cursor_hot_x: c.cursor.hot_x,
            cursor_hot_y: c.cursor.hot_y,
            _pad1: 0,
            cursor_gem_id: c.cursor.gem_id,
        };
        match &c.backing {
            Some(GemBacking::Prime(token)) => {
                let encoded = token.encode();
                let n = encoded.len().min(out.token_bytes.len());
                out.backing_kind = WC_HL_DRM_BACKING_PRIME;
                out.token_len = n as u32;
                out.token_bytes[..n].copy_from_slice(&encoded[..n]);
                out.dumb_size = token.size;
            }
            Some(GemBacking::Dumb(info)) => {
                out.backing_kind = WC_HL_DRM_BACKING_DUMB;
                out.dumb_offset = info.mmap_offset;
                out.dumb_size = info.size;
            }
            None => {}
        }
        out
    }
}

struct PipeEventNotifier {
    wake_pipes: Arc<Mutex<HashMap<u64, i32>>>,
}

impl EventNotifier for PipeEventNotifier {
    fn on_events_ready(&self, fh: u64) {
        let Ok(pipes) = self.wake_pipes.lock() else {
            return;
        };
        if let Some(&fd) = pipes.get(&fh)
            && fd >= 0
        {
            let byte: u8 = 1;
            // SAFETY: `fd` stays open while `fh` is registered (`State::drop`
            // removes `fh` under this mutex before C closes the pipe). The
            // pipe write end is non-blocking, so a full pipe never blocks.
            let _ = unsafe { libc::write(fd, (&byte as *const u8).cast(), 1) };
        }
    }
}

struct DrmRuntime {
    shared: SharedDrm,
    wake_pipes: Arc<Mutex<HashMap<u64, i32>>>,
    dumb_backings: Mutex<HashMap<u64, OwnedFd>>,
    overflow_commits: Mutex<VecDeque<KmsScanoutCommit>>,
}

impl DrmRuntime {
    fn new() -> Arc<Self> {
        let shared = SharedDrm::new();
        let wake_pipes = Arc::new(Mutex::new(HashMap::new()));
        shared.set_event_notifier(Some(Arc::new(PipeEventNotifier {
            wake_pipes: wake_pipes.clone(),
        })));
        Arc::new(Self {
            shared,
            wake_pipes,
            dumb_backings: Mutex::new(HashMap::new()),
            overflow_commits: Mutex::new(VecDeque::new()),
        })
    }

    fn prune_dead_dumb_backings(&self) {
        if let Ok(mut map) = self.dumb_backings.lock() {
            map.retain(|&gem_id, _| self.shared.dumb_buffer_by_gem_id(gem_id).is_some());
        }
    }

    fn has_dumb_backing(&self, gem_id: u64) -> bool {
        self.dumb_backings
            .lock()
            .is_ok_and(|m| m.contains_key(&gem_id))
    }

    fn get_dumb_backing_fd(&self, gem_id: u64) -> Result<OwnedFd, i32> {
        if self.shared.dumb_buffer_by_gem_id(gem_id).is_none() {
            self.prune_dead_dumb_backings();
            return Err(libc::ENOENT);
        }
        let map = self.dumb_backings.lock().map_err(|_| libc::EIO)?;
        let fd = map.get(&gem_id).ok_or(libc::ENOENT)?;
        dup_cloexec(fd.as_raw_fd())
    }

    fn attach_dumb_backing_fd(&self, gem_id: u64, backing_fd: i32) -> Result<OwnedFd, i32> {
        if backing_fd < 0 {
            return Err(libc::EBADF);
        }
        let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
        // SAFETY: `backing_fd >= 0` is checked above and `st` is writable.
        if unsafe { libc::fstat(backing_fd, st.as_mut_ptr()) } != 0 {
            return Err(std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EBADF));
        }
        // SAFETY: `fstat` succeeded and initialized `st`.
        let st = unsafe { st.assume_init() };
        if !crate::is_mappable_file_stat(&st) || st.st_size < 0 {
            return Err(libc::EINVAL);
        }
        if self.shared.dumb_buffer_by_gem_id(gem_id).is_none() {
            return Err(libc::ENOENT);
        }
        let mut map = self.dumb_backings.lock().map_err(|_| libc::EIO)?;
        // Re-check liveness under lock to avoid attaching to a just-reaped gem_id.
        if self.shared.dumb_buffer_by_gem_id(gem_id).is_none() {
            map.remove(&gem_id);
            return Err(libc::ENOENT);
        }
        if let Some(existing) = map.get(&gem_id) {
            return dup_cloexec(existing.as_raw_fd());
        }
        let stored = dup_cloexec(backing_fd)?;
        let ret = dup_cloexec(stored.as_raw_fd())?;
        map.insert(gem_id, stored);
        Ok(ret)
    }

    fn drain_commits(&self, max_out: usize) -> Result<Vec<KmsScanoutCommit>, i32> {
        let mut q = self.overflow_commits.lock().map_err(|_| libc::EIO)?;
        for c in self.shared.drain_commits() {
            if q.len() >= MAX_OVERFLOW_COMMITS {
                q.pop_front();
            }
            q.push_back(c);
        }
        if max_out == 0 {
            return Ok(Vec::new());
        }
        let n = max_out.min(q.len());
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            if let Some(c) = q.pop_front() {
                out.push(c);
            }
        }
        Ok(out)
    }

    fn pending_commit_count(&self) -> Result<usize, i32> {
        let mut q = self.overflow_commits.lock().map_err(|_| libc::EIO)?;
        for c in self.shared.drain_commits() {
            if q.len() >= MAX_OVERFLOW_COMMITS {
                q.pop_front();
            }
            q.push_back(c);
        }
        Ok(q.len())
    }
}

static GLOBAL_RUNTIME: OnceLock<Arc<DrmRuntime>> = OnceLock::new();

fn global_runtime() -> &'static Arc<DrmRuntime> {
    GLOBAL_RUNTIME.get_or_init(DrmRuntime::new)
}

/// Access the process-wide [`SharedDrm`] shared across `/dev/dri/card0` and
/// `/dev/dri/renderD128` (for in-process Waycompose scanout integration).
pub fn shared_drm() -> SharedDrm {
    global_runtime().shared.clone()
}

/// Duplicate the host backing file descriptor for a live dumb buffer `gem_id`,
/// if one has been attached via guest `mmap()` or `PRIME_HANDLE_TO_FD`.
pub fn dumb_backing_fd(gem_id: u64) -> Option<OwnedFd> {
    global_runtime().get_dumb_backing_fd(gem_id).ok()
}

fn dup_cloexec(fd: i32) -> Result<OwnedFd, i32> {
    // SAFETY: `borrow_fd` rejects negative descriptors with `-EBADF`; caller
    // guarantees a non-negative `fd` stays open for this `fcntl` call.
    let borrowed = unsafe { ffi_check::borrow_fd(fd) }.map_err(|e| -e)?;
    // SAFETY: `F_DUPFD_CLOEXEC` creates a fresh independent CLOEXEC descriptor.
    let dup = unsafe { libc::fcntl(borrowed.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EBADF));
    }
    // SAFETY: `dup` is a valid freshly allocated fd owned by us.
    Ok(unsafe { OwnedFd::from_raw_fd(dup) })
}

struct LocalResolver(Arc<Mutex<Option<Token>>>);
impl FdResolver for LocalResolver {
    fn token(&self, _pid: u32, _fd: i32) -> Result<Token, i32> {
        self.0
            .lock()
            .map_err(|_| libc::EIO)?
            .clone()
            .ok_or(libc::EBADF)
    }
}

#[derive(Clone, Copy)]
struct PrimeExporterSlot {
    func: Option<WcHlDrmPrimeExportFn>,
    context: *mut c_void,
}
// SAFETY: `context` outlives `Open` and is only invoked synchronously on the
// calling thread during `wc_hl_drm_ioctl`.
unsafe impl Send for PrimeExporterSlot {}

struct PendingLocalExport {
    pid: u32,
    gem_id: u64,
    is_dumb: bool,
    flags: u32,
    token_bytes: Vec<u8>,
    dumb_offset: u64,
    dumb_size: u64,
}

struct CPrimeExporter {
    slot: Mutex<PrimeExporterSlot>,
    pending: Mutex<Option<PendingLocalExport>>,
}

impl PrimeExporter for CPrimeExporter {
    fn export_fd(&self, pid: u32, obj: &GemObject, flags: u32) -> Result<i32, i32> {
        let has_func = self.slot.lock().map_err(|_| libc::EIO)?.func.is_some();
        if !has_func {
            return Err(libc::ENOSYS);
        }
        let pending = match &obj.backing {
            GemBacking::Prime(token) => PendingLocalExport {
                pid,
                gem_id: obj.gem_id,
                is_dumb: false,
                flags,
                token_bytes: token.encode(),
                dumb_offset: 0,
                dumb_size: token.size,
            },
            GemBacking::Dumb(info) => PendingLocalExport {
                pid,
                gem_id: obj.gem_id,
                is_dumb: true,
                flags,
                token_bytes: Vec::new(),
                dumb_offset: info.mmap_offset,
                dumb_size: info.size,
            },
        };
        *self.pending.lock().map_err(|_| libc::EIO)? = Some(pending);
        // Sentinel fd 0; `wc_hl_drm_ioctl` invokes the C callback AFTER
        // releasing `open.0` and patches bytes 8..12 with the real guest fd.
        Ok(0)
    }
}

struct LocalState {
    runtime: Arc<DrmRuntime>,
    node: DrmNode<LocalResolver>,
    fh: u64,
    kind: DrmNodeKind,
    pending_token: Arc<Mutex<Option<Token>>>,
    exporter: Arc<CPrimeExporter>,
}

impl Drop for LocalState {
    fn drop(&mut self) {
        // Unregister wakeup pipe BEFORE releasing handle / returning to C `close(peer)`.
        if let Ok(mut pipes) = self.runtime.wake_pipes.lock() {
            pipes.remove(&self.fh);
        }
        self.node.release(self.fh);
        self.runtime.prune_dead_dumb_backings();
    }
}

#[derive(Clone, Copy)]
struct RemoteTokenFdSlot {
    func: Option<WcHlDrmPrimeTokenFdFn>,
    context: *mut c_void,
}
// SAFETY: `context` is owned by the C `drm_open` state and outlives `Open`.
unsafe impl Send for RemoteTokenFdSlot {}

#[derive(Clone, Copy)]
struct RemoteAdoptExportSlot {
    func: Option<WcHlDrmPrimeAdoptExportFn>,
    context: *mut c_void,
}
// SAFETY: `context` is owned by the C `drm_open` state and outlives `Open`.
unsafe impl Send for RemoteAdoptExportSlot {}

#[derive(Clone, Copy)]
struct RemoteIoctlCtx {
    fh: u64,
    token_fd_fn: RemoteTokenFdSlot,
    adopt_export_fn: RemoteAdoptExportSlot,
}

struct RemoteState {
    fh: u64,
    kind: DrmNodeKind,
    wake_rfd: OwnedFd,
    transfer_fd: Option<OwnedFd>,
    token_fd_fn: RemoteTokenFdSlot,
    adopt_export_fn: RemoteAdoptExportSlot,
}

impl Drop for RemoteState {
    fn drop(&mut self) {
        let _ = crate::container::with_client(|c| c.drm_close(self.fh));
    }
}

enum OpenInner {
    Local(LocalState),
    Remote(RemoteState),
}

pub struct Open(Mutex<OpenInner>);

fn header(uid: u32, pid: u32) -> InHeader {
    InHeader {
        uid,
        pid,
        ..Default::default()
    }
}

fn pos_errno(rc: i32) -> i32 {
    if rc == 0 {
        libc::EIO
    } else {
        rc.checked_abs().unwrap_or(libc::EIO)
    }
}

fn errno(f: impl FnOnce() -> Result<i32, i32>) -> i32 {
    catch_unwind(AssertUnwindSafe(f))
        .map_or(-libc::EIO, |r| r.unwrap_or_else(|e| e.checked_neg().unwrap_or(-libc::EIO)))
}

fn open_in_runtime(
    runtime: Arc<DrmRuntime>,
    kind: DrmNodeKind,
    uid: u32,
    pid: u32,
) -> Result<Open, i32> {
    let pending_token = Arc::new(Mutex::new(None));
    let exporter = Arc::new(CPrimeExporter {
        slot: Mutex::new(PrimeExporterSlot {
            func: None,
            context: std::ptr::null_mut(),
        }),
        pending: Mutex::new(None),
    });
    let mut node = DrmNode::with_shared(
        runtime.shared.clone(),
        kind,
        LocalResolver(pending_token.clone()),
    );
    node.set_prime_exporter(exporter.clone());
    let fh = node.open(&header(uid, pid), &OpenIn::default())?;
    Ok(Open(Mutex::new(OpenInner::Local(LocalState {
        runtime,
        node,
        fh,
        kind,
        pending_token,
        exporter,
    }))))
}

/// # Safety
/// `out` must be aligned and writable.
unsafe fn open_kind_ffi(kind: DrmNodeKind, uid: u32, pid: u32, out: *mut *mut Open) -> i32 {
    // SAFETY: caller guarantees `out` is writable; `out_mut` checks non-null and alignment.
    let out_slot = match unsafe { ffi_check::out_mut(out) } {
        Ok(slot) => slot,
        Err(e) => return e,
    };
    *out_slot = std::ptr::null_mut();
    errno(|| {
        let open = if crate::container::is_connected() {
            let (fh, wake_rfd, transfer_fd) = crate::container::with_client(|c| {
                c.drm_open(kind, uid, pid)
            })
            .map_err(pos_errno)?;
            Open(Mutex::new(OpenInner::Remote(RemoteState {
                fh,
                kind,
                wake_rfd,
                transfer_fd: Some(transfer_fd),
                token_fd_fn: RemoteTokenFdSlot {
                    func: None,
                    context: std::ptr::null_mut(),
                },
                adopt_export_fn: RemoteAdoptExportSlot {
                    func: None,
                    context: std::ptr::null_mut(),
                },
            })))
        } else {
            open_in_runtime(global_runtime().clone(), kind, uid, pid)?
        };
        *out_slot = Box::into_raw(Box::new(open));
        Ok(0)
    })
}

/// Attach to an existing cross-box DRM handle `fh` proving possession of
/// `transfer_fd` received via `SCM_RIGHTS` (`DevTransferHeader`). Locally
/// duplicates `transfer_fd` (`FD_CLOEXEC`) into `RemoteState.transfer_fd` and
/// `*out_transfer_fd` so re-transfer works without retaining `transfer_fd` in
/// `wc-hl-manager` (Trap #7/#8).
///
/// # Safety
/// All non-null output pointers must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_attach_fd(
    fh: u64,
    transfer_fd: i32,
    out_handle: *mut *mut Open,
    out_is_primary: *mut i32,
    out_wake_fd: *mut i32,
    out_transfer_fd: *mut i32,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_handle.cast_const(), 1),
        ffi_check::opt_ptr_range(out_is_primary.cast_const()),
        ffi_check::byte_range(out_wake_fd.cast_const(), 1),
        ffi_check::byte_range(out_transfer_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2), Ok(r3)) => [r0, r1, r2, r3],
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all outputs are disjoint;
    // `out_mut`/`opt_out_mut` check non-null and alignment, and caller guarantees
    // writable storage.
    let (handle_slot, mut primary_slot, wake_slot, xfer_slot) = match (
        unsafe { ffi_check::out_mut(out_handle) },
        unsafe { ffi_check::opt_out_mut(out_is_primary) },
        unsafe { ffi_check::out_mut(out_wake_fd) },
        unsafe { ffi_check::out_mut(out_transfer_fd) },
    ) {
        (Ok(h), Ok(p), Ok(w), Ok(x)) => (h, p, w, x),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    *handle_slot = std::ptr::null_mut();
    if let Some(p) = primary_slot.as_deref_mut() {
        *p = 0;
    }
    *wake_slot = -1;
    *xfer_slot = -1;
    if transfer_fd < 0 {
        return -libc::EBADF;
    }

    errno(|| {
        // Duplicate `transfer_fd` locally BEFORE incrementing broker refcount
        // so EMFILE never leaks a daemon ref and both `RemoteState.transfer_fd`
        // and `*out_transfer_fd` preserve re-transfer.
        let local_xfer = dup_cloexec(transfer_fd)?;
        let ret_xfer = dup_cloexec(transfer_fd)?;
        let (kind, wake_rfd) =
            crate::container::with_client(|c| c.drm_attach_with_fd(fh, transfer_fd))
                .map_err(pos_errno)?;
        // Construct `RemoteState` immediately so that if `dup_cloexec` on
        // `wake_rfd` fails, `RemoteState::drop` balances `drm_close(fh)`.
        let state = RemoteState {
            fh,
            kind,
            wake_rfd,
            transfer_fd: Some(local_xfer),
            token_fd_fn: RemoteTokenFdSlot {
                func: None,
                context: std::ptr::null_mut(),
            },
            adopt_export_fn: RemoteAdoptExportSlot {
                func: None,
                context: std::ptr::null_mut(),
            },
        };
        let ret_wake = dup_cloexec(state.wake_rfd.as_raw_fd())?;
        let open = Open(Mutex::new(OpenInner::Remote(state)));
        *handle_slot = Box::into_raw(Box::new(open));
        if let Some(p) = primary_slot {
            *p = i32::from(kind == DrmNodeKind::Primary);
        }
        *wake_slot = ret_wake.into_raw_fd();
        *xfer_slot = ret_xfer.into_raw_fd();
        Ok(0)
    })
}

/// Attach to an existing cross-box DRM handle `fh` on the same connection
/// (cross-connection callers must use [`wc_hl_drm_attach_fd`] with `transfer_fd`).
///
/// # Safety
/// All non-null output pointers must be aligned, writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_attach(
    fh: u64,
    out_handle: *mut *mut Open,
    out_is_primary: *mut i32,
    out_wake_fd: *mut i32,
    out_transfer_fd: *mut i32,
) -> i32 {
    let ranges = match (
        ffi_check::byte_range(out_handle.cast_const(), 1),
        ffi_check::opt_ptr_range(out_is_primary.cast_const()),
        ffi_check::byte_range(out_wake_fd.cast_const(), 1),
        ffi_check::byte_range(out_transfer_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2), Ok(r3)) => [r0, r1, r2, r3],
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved all outputs are disjoint;
    // `out_mut`/`opt_out_mut` check non-null and alignment, and caller guarantees
    // writable storage.
    let (handle_slot, mut primary_slot, wake_slot, xfer_slot) = match (
        unsafe { ffi_check::out_mut(out_handle) },
        unsafe { ffi_check::opt_out_mut(out_is_primary) },
        unsafe { ffi_check::out_mut(out_wake_fd) },
        unsafe { ffi_check::out_mut(out_transfer_fd) },
    ) {
        (Ok(h), Ok(p), Ok(w), Ok(x)) => (h, p, w, x),
        (Err(e), _, _, _) | (_, Err(e), _, _) | (_, _, Err(e), _) | (_, _, _, Err(e)) => {
            return e;
        }
    };
    *handle_slot = std::ptr::null_mut();
    if let Some(p) = primary_slot.as_deref_mut() {
        *p = 0;
    }
    *wake_slot = -1;
    *xfer_slot = -1;

    errno(|| {
        let (kind, wake_rfd) =
            crate::container::with_client(|c| c.drm_attach(fh)).map_err(pos_errno)?;
        // Construct `RemoteState` immediately so that if `dup_cloexec` fails
        // (e.g. `EMFILE`), `RemoteState::drop` balances `drm_close(fh)`.
        let state = RemoteState {
            fh,
            kind,
            wake_rfd,
            transfer_fd: None,
            token_fd_fn: RemoteTokenFdSlot {
                func: None,
                context: std::ptr::null_mut(),
            },
            adopt_export_fn: RemoteAdoptExportSlot {
                func: None,
                context: std::ptr::null_mut(),
            },
        };
        let ret_wake = dup_cloexec(state.wake_rfd.as_raw_fd())?;
        let open = Open(Mutex::new(OpenInner::Remote(state)));
        *handle_slot = Box::into_raw(Box::new(open));
        if let Some(p) = primary_slot {
            *p = i32::from(kind == DrmNodeKind::Primary);
        }
        *wake_slot = ret_wake.into_raw_fd();
        *xfer_slot = -1;
        Ok(0)
    })
}

/// Export a caller-owned `FD_CLOEXEC` duplicate of the remote event wake pipe
/// read end, or `-ENOTCONN` for a standalone local handle.
///
/// # Safety
/// `handle` must be a live open handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_export_wake_fd(handle: *mut Open) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let guard = open.0.lock().map_err(|_| libc::EIO)?;
        match &*guard {
            OpenInner::Remote(r) => Ok(dup_cloexec(r.wake_rfd.as_raw_fd())?.into_raw_fd()),
            OpenInner::Local(_) => Err(libc::ENOTCONN),
        }
    })
}

/// Export a caller-owned `FD_CLOEXEC` duplicate of the `DevTransferHeader`
/// transfer fd for `SCM_RIGHTS` passing, or `-ENOTCONN` for a standalone local
/// handle.
///
/// # Safety
/// `handle` must be a live open handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_export_transfer_fd(handle: *mut Open) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let guard = open.0.lock().map_err(|_| libc::EIO)?;
        match &*guard {
            OpenInner::Remote(r) => match r.transfer_fd.as_ref() {
                Some(tfd) => Ok(dup_cloexec(tfd.as_raw_fd())?.into_raw_fd()),
                None => Err(libc::EOPNOTSUPP),
            },
            OpenInner::Local(_) => Err(libc::ENOTCONN),
        }
    })
}

/// Adjust the daemon-side in-flight `SCM_RIGHTS` transfer reference count for a
/// remote DRM handle (`delta = +1` before sending `transfer_fd`, `delta = -1`
/// if `sendmsg` fails). Returns `0` on success or negative host errno
/// (`-ENOTCONN` for a standalone local handle).
///
/// # Safety
/// `handle` must be a live open handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_transfer_ref(handle: *mut Open, delta: i32) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    if delta != 1 && delta != -1 {
        return -libc::EINVAL;
    }
    errno(|| {
        let fh = {
            let guard = open.0.lock().map_err(|_| libc::EIO)?;
            match &*guard {
                OpenInner::Remote(r) => r.fh,
                OpenInner::Local(_) => return Err(libc::ENOTCONN),
            }
        };
        crate::container::with_client(|c| c.drm_transfer_ref(fh, delta)).map_err(pos_errno)?;
        Ok(0)
    })
}

/// Open a `/dev/dri/renderD128` render node handle sharing the process-wide `SharedDrm`.
///
/// # Safety
/// `out` must be writable and released once through `wc_hl_drm_release`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_open(uid: u32, pid: u32, out: *mut *mut Open) -> i32 {
    // SAFETY: caller guarantees `out` is writable.
    unsafe { open_kind_ffi(DrmNodeKind::Render, uid, pid, out) }
}

/// Open a `/dev/dri/card0` primary KMS node handle sharing the process-wide `SharedDrm`.
///
/// # Safety
/// `out` must be writable and released once through `wc_hl_drm_release`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_open_primary(uid: u32, pid: u32, out: *mut *mut Open) -> i32 {
    // SAFETY: caller guarantees `out` is writable.
    unsafe { open_kind_ffi(DrmNodeKind::Primary, uid, pid, out) }
}

/// Install or clear the `PrimeExporter` callback for `DRM_IOCTL_PRIME_HANDLE_TO_FD`.
///
/// # Safety
/// `handle` must be a live open handle. When `export_fn` is `Some`, `context`
/// must remain valid until cleared or `wc_hl_drm_release` completes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_set_prime_exporter(
    handle: *mut Open,
    export_fn: Option<WcHlDrmPrimeExportFn>,
    context: *mut c_void,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let guard = open.0.lock().map_err(|_| libc::EIO)?;
        if let OpenInner::Local(state) = &*guard {
            let mut slot = state.exporter.slot.lock().map_err(|_| libc::EIO)?;
            slot.func = export_fn;
            slot.context = context;
        }
        Ok(0)
    })
}

/// Install or clear the extended PRIME import callback used in connected mode
/// to fetch both token bytes and a duplicated native host fd for `OP_DRM_IOCTL`.
///
/// # Safety
/// `handle` must be a live open handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_set_prime_token_fd_fn(
    handle: *mut Open,
    func: Option<WcHlDrmPrimeTokenFdFn>,
    context: *mut c_void,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let mut guard = open.0.lock().map_err(|_| libc::EIO)?;
        if let OpenInner::Remote(r) = &mut *guard {
            r.token_fd_fn = RemoteTokenFdSlot { func, context };
        }
        Ok(0)
    })
}

/// Install or clear the extended PRIME export adoption callback used in
/// connected mode when `OP_DRM_IOCTL` returns `PrimeExportDone`.
///
/// # Safety
/// `handle` must be a live open handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_set_prime_adopt_exporter(
    handle: *mut Open,
    func: Option<WcHlDrmPrimeAdoptExportFn>,
    context: *mut c_void,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let mut guard = open.0.lock().map_err(|_| libc::EIO)?;
        if let OpenInner::Remote(r) = &mut *guard {
            r.adopt_export_fn = RemoteAdoptExportSlot { func, context };
        }
        Ok(0)
    })
}

fn read_guest_iovs(cb: &Callbacks, inputs: &[IoVec]) -> Result<Vec<u8>, i32> {
    let mut data = Vec::new();
    for v in inputs {
        let len = usize::try_from(v.len).map_err(|_| libc::EOVERFLOW)?;
        let Some(new_len) = data.len().checked_add(len) else {
            return Err(libc::E2BIG);
        };
        if len > MAX_IOCTL_IOV_LEN || new_len > MAX_IOCTL_TOTAL_LEN {
            return Err(libc::E2BIG);
        }
        if len == 0 {
            continue;
        }
        let off = data.len();
        data.resize(new_len, 0);
        // SAFETY: `cb` is valid for this synchronous ioctl call and `data[off..]`
        // has `len == v.len` writable bytes.
        let r = unsafe { (cb.read)(cb.context, v.base, data[off..].as_mut_ptr(), v.len) };
        if r < 0 {
            return Err(pos_errno(r));
        }
    }
    Ok(data)
}

fn write_guest_iovs(cb: &Callbacks, outputs: &[IoVec], data: &[u8]) -> Result<(), i32> {
    let mut off = 0usize;
    for v in outputs {
        let v_len = usize::try_from(v.len).unwrap_or(usize::MAX);
        let n = v_len.min(data.len().saturating_sub(off));
        if n > 0 {
            // SAFETY: `cb` is valid for this synchronous ioctl call and `data[off..off+n]`
            // is readable for `n` bytes.
            let r = unsafe { (cb.write)(cb.context, v.base, data[off..].as_ptr(), n as u64) };
            if r < 0 {
                return Err(pos_errno(r));
            }
            off += n;
        }
    }
    Ok(())
}

fn ioctl_svdrm_connect(cmd: u32, arg: u64, cb: &Callbacks) -> Result<i32, i32> {
    if dwsl_drm::drm::ioc_size(cmd) as usize != relay_api::CONNECT_SIZE {
        return Err(libc::EINVAL);
    }
    let mut buf = [0u8; relay_api::CONNECT_SIZE];
    // SAFETY: `cb` is valid for this synchronous call and `buf` is writable.
    let r = unsafe { (cb.read)(cb.context, arg, buf.as_mut_ptr(), buf.len() as u64) };
    if r < 0 {
        return Err(pos_errno(r));
    }
    let (guest_fd, service) = relay_api::decode_connect(&buf)?;
    // SAFETY: `cb` is valid for this synchronous call and `service` is readable.
    let rc = unsafe {
        (cb.relay)(
            cb.context,
            guest_fd,
            service.as_ptr(),
            service.len() as u64,
        )
    };
    if rc < 0 { Err(pos_errno(rc)) } else { Ok(0) }
}

fn ioctl_remote(
    remote: &RemoteIoctlCtx,
    uid: u32,
    pid: u32,
    cmd: u32,
    arg: u64,
    cb: &Callbacks,
) -> Result<i32, i32> {
    let nr = ioc_nr(cmd);
    let is_drm_base = dwsl_drm::drm::ioc_type(cmd) == dwsl_drm::drm::DRM_IOCTL_BASE;
    let mut inputs: Vec<IoVec> = Vec::new();
    let mut outputs: Vec<IoVec> = Vec::new();
    for _ in 0..8 {
        let data = read_guest_iovs(cb, &inputs)?;
        let out_size = outputs
            .iter()
            .try_fold(0u32, |n, v| n.checked_add(v.len.try_into().ok()?))
            .ok_or(libc::E2BIG)?;
        if out_size as usize > MAX_IOCTL_TOTAL_LEN {
            return Err(libc::E2BIG);
        }

        let mut prime_token = Vec::new();
        let mut prime_host_fd: Option<OwnedFd> = None;
        if is_drm_base && nr == DRM_PRIME_FD_TO_HANDLE && data.len() == 12 {
            let guest_fd = i32::from_ne_bytes(data[8..12].try_into().map_err(|_| libc::EINVAL)?);
            let mut tok_buf = [0u8; 448];
            if let Some(f) = remote.token_fd_fn.func {
                let mut raw_host_fd: i32 = -1;
                // SAFETY: `f` and `context` were registered by the caller; `tok_buf`
                // and `raw_host_fd` are valid writable stack storage.
                let n = unsafe {
                    f(
                        remote.token_fd_fn.context,
                        guest_fd,
                        tok_buf.as_mut_ptr(),
                        tok_buf.len() as u64,
                        &mut raw_host_fd,
                    )
                };
                if n < 0 {
                    if raw_host_fd >= 0 {
                        // SAFETY: callback transferred ownership of `raw_host_fd` to us.
                        unsafe { libc::close(raw_host_fd) };
                    }
                    return Err(pos_errno(n));
                }
                if n as usize > tok_buf.len() {
                    if raw_host_fd >= 0 {
                        // SAFETY: callback transferred ownership of `raw_host_fd` to us.
                        unsafe { libc::close(raw_host_fd) };
                    }
                    return Err(libc::EINVAL);
                }
                prime_token.extend_from_slice(&tok_buf[..n as usize]);
                if raw_host_fd >= 0 {
                    // SAFETY: callback transferred ownership of a fresh CLOEXEC fd.
                    prime_host_fd = Some(unsafe { OwnedFd::from_raw_fd(raw_host_fd) });
                }
            } else {
                // SAFETY: `cb` is valid for this synchronous call and `tok_buf` is writable.
                let n = unsafe {
                    (cb.token)(
                        cb.context,
                        guest_fd,
                        tok_buf.as_mut_ptr(),
                        tok_buf.len() as u64,
                    )
                };
                if n < 0 {
                    return Err(pos_errno(n));
                }
                if n as usize > tok_buf.len() {
                    return Err(libc::EINVAL);
                }
                prime_token.extend_from_slice(&tok_buf[..n as usize]);
            }
        }

        let reply = crate::container::with_client(|c| {
            c.drm_ioctl(
                remote.fh,
                uid,
                pid,
                cmd,
                arg,
                out_size,
                &data,
                &prime_token,
                prime_host_fd.as_ref().map(AsRawFd::as_raw_fd),
            )
        })
        .map_err(pos_errno)?;
        drop(prime_host_fd);

        match reply {
            DrmIoctlReply::Retry { input, output } => {
                inputs = input;
                outputs = output;
            }
            DrmIoctlReply::Done { result, out_data } => {
                if out_data.len() > out_size as usize {
                    return Err(libc::EIO);
                }
                write_guest_iovs(cb, &outputs, &out_data)?;
                return Ok(result);
            }
            DrmIoctlReply::PrimeExportDone {
                result,
                mut out_data,
                export,
            } => {
                if out_data.len() > out_size as usize || out_data.len() < 12 {
                    return Err(libc::EIO);
                }
                let Some(adopt_fn) = remote.adopt_export_fn.func else {
                    return Err(libc::ENOSYS);
                };
                let raw_fd = export.fd.into_raw_fd();
                let tok_ptr = if export.token_bytes.is_empty() {
                    std::ptr::null()
                } else {
                    export.token_bytes.as_ptr()
                };
                // SAFETY: `adopt_fn` and `context` were registered by the caller;
                // `raw_fd` ownership is transferred to `adopt_fn` and `tok_ptr` is
                // valid for `export.token_bytes.len()` bytes during this call.
                let gfd = unsafe {
                    adopt_fn(
                        remote.adopt_export_fn.context,
                        pid,
                        export.gem_id,
                        u8::from(export.is_dumb),
                        export.flags,
                        raw_fd,
                        tok_ptr,
                        export.token_bytes.len() as u64,
                        export.dumb_size,
                    )
                };
                if gfd < 0 {
                    return Err(pos_errno(gfd));
                }
                out_data[8..12].copy_from_slice(&gfd.to_ne_bytes());
                write_guest_iovs(cb, &outputs, &out_data)?;
                return Ok(result);
            }
        }
    }
    Err(libc::ELOOP)
}

/// Dispatch a DRM/KMS ioctl on `handle`.
///
/// Lock-ordering invariant: `open.0` (and every other `wc_hyperlinux::drm`
/// mutex) is NEVER held while invoking ANY `hl` callback (`cb.read`,
/// `cb.write`, `cb.token`, `cb.relay`, `token_fd_fn`, `adopt_export_fn`, or
/// `export_fn`). This prevents AB-BA deadlocks with `hl`'s `mmap_lock` /
/// `fd_lock` when another thread calls `wc_hl_drm_dumb_mmap*` from `sys_mmap`.
///
/// # Safety
/// `handle` is a live open handle. Callbacks must validate every guest range.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_ioctl(
    handle: *mut Open,
    uid: u32,
    pid: u32,
    cmd: u32,
    arg: u64,
    cb: Callbacks,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    errno(|| {
        let nr = ioc_nr(cmd);
        let is_drm_base = dwsl_drm::drm::ioc_type(cmd) == dwsl_drm::drm::DRM_IOCTL_BASE;
        // DRM_IOCTL_SVDRM_CONNECT operates purely on guest callbacks and
        // WC_HL_RELAY; dispatch with zero DRM mutexes held.
        if is_drm_base && nr == relay_api::DRM_SVDRM_CONNECT {
            return ioctl_svdrm_connect(cmd, arg, &cb);
        }

        // Snapshot remote routing context under a brief lock and release
        // `open.0` BEFORE touching guest memory or container IPC.
        let remote_ctx = {
            let guard = open.0.lock().map_err(|_| libc::EIO)?;
            match &*guard {
                OpenInner::Remote(r) => Some(RemoteIoctlCtx {
                    fh: r.fh,
                    token_fd_fn: r.token_fd_fn,
                    adopt_export_fn: r.adopt_export_fn,
                }),
                OpenInner::Local(_) => None,
            }
        };
        if let Some(r) = remote_ctx {
            return ioctl_remote(&r, uid, pid, cmd, arg, &cb);
        }

        let mut inputs: Vec<IoVec> = Vec::new();
        let mut outputs: Vec<IoVec> = Vec::new();
        for _ in 0..8 {
            // 1. Read guest inputs BEFORE acquiring `open.0`.
            let data = read_guest_iovs(&cb, &inputs)?;
            let out_size = outputs
                .iter()
                .try_fold(0u32, |n, v| n.checked_add(v.len.try_into().ok()?))
                .ok_or(libc::E2BIG)?;
            if out_size as usize > MAX_IOCTL_TOTAL_LEN {
                return Err(libc::E2BIG);
            }

            // 2. Pre-resolve PRIME import token BEFORE acquiring `open.0`.
            let pre_token = if is_drm_base && nr == DRM_PRIME_FD_TO_HANDLE && data.len() == 12 {
                let guest_fd =
                    i32::from_ne_bytes(data[8..12].try_into().map_err(|_| libc::EINVAL)?);
                let mut bytes = [0u8; 448];
                // SAFETY: `cb` is valid for this synchronous ioctl call and
                // `bytes` is a 448-byte writable stack buffer.
                let n = unsafe {
                    (cb.token)(cb.context, guest_fd, bytes.as_mut_ptr(), bytes.len() as u64)
                };
                if n < 0 {
                    return Err(pos_errno(n));
                }
                if n as usize > bytes.len() {
                    return Err(libc::EINVAL);
                }
                Some(Token::decode(&bytes[..n as usize]).map_err(|_| libc::EINVAL)?)
            } else {
                None
            };

            // 3. Acquire `open.0`, execute pure in-memory DRM state transition,
            //    and release `open.0` BEFORE any C callback or guest write.
            let (reply, pending_export, exporter_slot) = {
                let mut guard = open.0.lock().map_err(|_| libc::EIO)?;
                let OpenInner::Local(state) = &mut *guard else {
                    return Err(libc::EIO);
                };
                *state.pending_token.lock().map_err(|_| libc::EIO)? = pre_token;
                *state.exporter.pending.lock().map_err(|_| libc::EIO)? = None;

                // Ensure per-call slots are always cleared even on unwind.
                struct ClearSlots {
                    token: Arc<Mutex<Option<Token>>>,
                    exporter: Arc<CPrimeExporter>,
                }
                impl Drop for ClearSlots {
                    fn drop(&mut self) {
                        if let Ok(mut t) = self.token.lock() {
                            *t = None;
                        }
                        if let Ok(mut p) = self.exporter.pending.lock() {
                            *p = None;
                        }
                    }
                }
                let clear = ClearSlots {
                    token: state.pending_token.clone(),
                    exporter: state.exporter.clone(),
                };

                let request = IoctlIn {
                    fh: state.fh,
                    cmd,
                    arg,
                    flags: 0,
                    in_size: data.len() as u32,
                    out_size,
                };
                let reply = state.node.ioctl(&header(uid, pid), &request, &data);
                let pending_export = state
                    .exporter
                    .pending
                    .lock()
                    .map_err(|_| libc::EIO)?
                    .take();
                let exporter_slot = if pending_export.is_some() {
                    Some(*state.exporter.slot.lock().map_err(|_| libc::EIO)?)
                } else {
                    None
                };
                drop(clear);

                if is_drm_base
                    && matches!(reply, IoctlReply::Done { .. })
                    && matches!(
                        nr,
                        DRM_GEM_CLOSE
                            | DRM_MODE_DESTROY_DUMB
                            | DRM_MODE_RMFB
                            | DRM_MODE_CLOSEFB
                    )
                {
                    state.runtime.prune_dead_dumb_backings();
                }
                (reply, pending_export, exporter_slot)
            };

            // 4. Perform deferred PRIME export callback and guest writes with
            //    ZERO Rust DRM mutexes held.
            match reply {
                IoctlReply::Error(e) => return Err(e),
                IoctlReply::Retry { input, output } => {
                    inputs = input;
                    outputs = output;
                }
                IoctlReply::Done { result, mut data } => {
                    if data.len() > out_size as usize {
                        return Err(libc::EIO);
                    }
                    if let Some(exp) = pending_export {
                        if data.len() < 12 {
                            return Err(libc::EIO);
                        }
                        let Some(slot) = exporter_slot else {
                            return Err(libc::ENOSYS);
                        };
                        let Some(f) = slot.func else {
                            return Err(libc::ENOSYS);
                        };
                        let tok_ptr = if exp.token_bytes.is_empty() {
                            std::ptr::null()
                        } else {
                            exp.token_bytes.as_ptr()
                        };
                        // SAFETY: `f` and `slot.context` were registered by the caller
                        // for the lifetime of this `Open` handle; `tok_ptr` is null
                        // with `token_len == 0` for dumb buffers or valid for
                        // `exp.token_bytes.len()` bytes for PRIME buffers.
                        let gfd = unsafe {
                            f(
                                slot.context,
                                exp.pid,
                                exp.gem_id,
                                u8::from(exp.is_dumb),
                                exp.flags,
                                tok_ptr,
                                exp.token_bytes.len() as u64,
                                exp.dumb_offset,
                                exp.dumb_size,
                            )
                        };
                        if gfd < 0 {
                            return Err(pos_errno(gfd));
                        }
                        data[8..12].copy_from_slice(&gfd.to_ne_bytes());
                    }
                    write_guest_iovs(&cb, &outputs, &data)?;
                    return Ok(result);
                }
            }
        }
        Err(libc::ELOOP)
    })
}

/// Drain complete 32-byte `drm_event_vblank` / `drm_event_crtc_sequence` records
/// from `handle` into `buf` (up to `cap` bytes).
///
/// Returns bytes written (`>= 0`), or negative host errno (`-EAGAIN` when empty,
/// `-EINVAL` on render node or when `cap` is smaller than the next event,
/// `-EBADF` on null handle).
///
/// # Safety
/// `handle` must be live; `buf` must have `cap` writable bytes when `cap > 0`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_read_events(
    handle: *mut Open,
    buf: *mut u8,
    cap: usize,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping(handle.cast_const(), 1, buf.cast_const(), cap) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `buf` does not alias `open`, and
    // `slice_out` validates non-null, alignment, and bounded `cap`.
    let out_buf = match unsafe { ffi_check::slice_out(buf, cap, ffi_check::MAX_IO_BUF_LEN) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    errno(|| {
        if out_buf.is_empty() {
            return Ok(0);
        }
        let max_bytes = out_buf.len().min(i32::MAX as usize);
        let remote_fh = {
            let guard = open.0.lock().map_err(|_| libc::EIO)?;
            match &*guard {
                OpenInner::Local(state) => {
                    if state.kind == DrmNodeKind::Render {
                        return Err(libc::EINVAL);
                    }
                    let bytes = state.node.read_events(state.fh, max_bytes)?;
                    let n = bytes.len().min(out_buf.len());
                    out_buf[..n].copy_from_slice(&bytes[..n]);
                    return Ok(n as i32);
                }
                OpenInner::Remote(r) => {
                    if r.kind == DrmNodeKind::Render {
                        return Err(libc::EINVAL);
                    }
                    r.fh
                }
            }
        };
        let bytes =
            crate::container::with_client(|c| c.drm_read_events(remote_fh, max_bytes as u32))
                .map_err(pos_errno)?;
        let n = bytes.len().min(out_buf.len());
        out_buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n as i32)
    })
}

/// Check `SharedDrm::poll_events` readiness (`POLLIN | POLLRDNORM` or `0`) and,
/// when `wake_fd >= 0`, install `wake_fd` as the pipe write end that receives a
/// wakeup byte from `EventNotifier` whenever DRM events are queued for `handle`.
///
/// Pass `wake_fd < 0` to query readiness without changing the registered pipe fd.
///
/// # Safety
/// `handle` must be live. Any `wake_fd >= 0` must be a non-blocking pipe write
/// end that stays open until `wc_hl_drm_release(handle)` returns.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_poll_events(handle: *mut Open, wake_fd: i32) -> u32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let Ok(open) = (unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) })
    else {
        return 0;
    };
    catch_unwind(AssertUnwindSafe(|| {
        let remote_fh = {
            let Ok(guard) = open.0.lock() else {
                return 0;
            };
            match &*guard {
                OpenInner::Local(state) => {
                    if wake_fd >= 0 {
                        // Validate that `wake_fd` is open and non-blocking so
                        // `PipeEventNotifier::on_events_ready` can never block
                        // while holding `SharedDrm` + `wake_pipes` locks.
                        // SAFETY: `F_GETFL` takes no pointers; invalid descriptors return -1.
                        let fl = unsafe { libc::fcntl(wake_fd, libc::F_GETFL) };
                        let ok = if fl < 0 {
                            false
                        } else if (fl & libc::O_NONBLOCK) != 0 {
                            true
                        } else {
                            // SAFETY: `wake_fd` is a valid open descriptor (`fl >= 0`);
                            // setting `O_NONBLOCK` prevents blocking under DRM locks.
                            unsafe { libc::fcntl(wake_fd, libc::F_SETFL, fl | libc::O_NONBLOCK) == 0 }
                        };
                        if ok && let Ok(mut pipes) = state.runtime.wake_pipes.lock() {
                            pipes.insert(state.fh, wake_fd);
                        }
                    }
                    return state.node.poll_events(state.fh);
                }
                OpenInner::Remote(r) => r.fh,
            }
        };
        crate::container::with_client(|c| c.drm_poll_fd(remote_fh)).unwrap_or(0)
    }))
    .unwrap_or(0)
}

/// Single-RPC dumb buffer lookup + host backing fd fetch (`OP_DRM_DUMB_MMAP`)
/// for connected `wc-hl-manager` handles. Returns `-ENOTCONN` on standalone
/// local handles so C callers fall back to `wc_hl_drm_dumb_mmap_info`.
///
/// # Safety
/// `handle` must be live; `out_info` and `out_backing_fd` must be aligned,
/// writable, and non-overlapping.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_dumb_mmap(
    handle: *mut Open,
    offset: u64,
    out_info: *mut WcHlDrmDumbInfo,
    out_backing_fd: *mut i32,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    let ranges = match (
        ffi_check::byte_range(handle.cast_const(), 1),
        ffi_check::byte_range(out_info.cast_const(), 1),
        ffi_check::byte_range(out_backing_fd.cast_const(), 1),
    ) {
        (Ok(r0), Ok(r1), Ok(r2)) => [r0, r1, r2],
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping_ranges(&ranges) {
        return e;
    }
    // SAFETY: `non_overlapping_ranges` proved outputs are disjoint from `open`
    // and each other; `out_mut` checks non-null and alignment.
    let (info_slot, fd_slot) = match (unsafe { ffi_check::out_mut(out_info) }, unsafe {
        ffi_check::out_mut(out_backing_fd)
    }) {
        (Ok(i), Ok(f)) => (i, f),
        (Err(e), _) | (_, Err(e)) => return e,
    };
    *fd_slot = -1;
    errno(|| {
        let fh = {
            let guard = open.0.lock().map_err(|_| libc::EIO)?;
            let OpenInner::Remote(r) = &*guard else {
                return Err(libc::ENOTCONN);
            };
            r.fh
        };
        let info = crate::container::with_client(|c| c.drm_dumb_mmap(fh, offset))
            .map_err(pos_errno)?;
        *info_slot = WcHlDrmDumbInfo {
            gem_id: info.gem_id,
            width: info.width,
            height: info.height,
            bpp: info.bpp,
            pitch: info.pitch,
            size: info.size,
            mmap_offset: info.mmap_offset,
            has_backing: 1,
            _pad: 0,
        };
        *fd_slot = info.backing_fd.into_raw_fd();
        Ok(0)
    })
}

/// Look up dumb buffer geometry and mmap size for a fake `DRM_IOCTL_MODE_MAP_DUMB`
/// offset.
///
/// Returns `0` on success, `-ENOENT` if `offset` does not match a live dumb
/// buffer, `-EBADF` if `handle` is null, or `-EINVAL` if `out` is null.
///
/// # Safety
/// `handle` must be live and `out` must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_dumb_mmap_info(
    handle: *mut Open,
    offset: u64,
    out: *mut WcHlDrmDumbInfo,
) -> i32 {
    // SAFETY: caller guarantees `handle` is live; `in_ref_with_err` checks null/alignment.
    let open = match unsafe { ffi_check::in_ref_with_err(handle.cast_const(), -libc::EBADF) } {
        Ok(o) => o,
        Err(e) => return e,
    };
    if let Err(e) = ffi_check::non_overlapping(handle.cast_const(), 1, out.cast_const(), 1) {
        return e;
    }
    // SAFETY: `non_overlapping` proved `out` does not alias `open`; `out_mut`
    // checks non-null and alignment.
    let out_slot = match unsafe { ffi_check::out_mut(out) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    errno(|| {
        let remote_fh = {
            let guard = open.0.lock().map_err(|_| libc::EIO)?;
            match &*guard {
                OpenInner::Local(state) => {
                    let info = state
                        .node
                        .dumb_buffer_by_offset(offset)
                        .ok_or(libc::ENOENT)?;
                    let has_backing = u32::from(state.runtime.has_dumb_backing(info.gem_id));
                    *out_slot = WcHlDrmDumbInfo {
                        gem_id: info.gem_id,
                        width: info.width,
                        height: info.height,
                        bpp: info.bpp,
                        pitch: info.pitch,
                        size: info.size,
                        mmap_offset: info.mmap_offset,
                        has_backing,
                        _pad: 0,
                    };
                    return Ok(0);
                }
                OpenInner::Remote(r) => r.fh,
            }
        };
        let info = crate::container::with_client(|c| c.drm_dumb_mmap(remote_fh, offset))
            .map_err(pos_errno)?;
        *out_slot = WcHlDrmDumbInfo {
            gem_id: info.gem_id,
            width: info.width,
            height: info.height,
            bpp: info.bpp,
            pitch: info.pitch,
            size: info.size,
            mmap_offset: info.mmap_offset,
            has_backing: 1,
            _pad: 0,
        };
        Ok(0)
    })
}

/// Duplicate the attached host backing fd for a live dumb buffer `gem_id`.
///
/// Returns `0` on success (writing a CLOEXEC fd owned by the caller into `*out_fd`),
/// or `-ENOENT` / `-EINVAL`.
///
/// # Safety
/// `out_fd` must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_dumb_get_backing_fd(gem_id: u64, out_fd: *mut i32) -> i32 {
    // SAFETY: caller guarantees `out_fd` is writable; `out_mut` checks null/alignment.
    let out_slot = match unsafe { ffi_check::out_mut(out_fd) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    *out_slot = -1;
    errno(|| {
        let fd = global_runtime().get_dumb_backing_fd(gem_id)?;
        *out_slot = fd.into_raw_fd();
        Ok(0)
    })
}

/// Atomically attach `backing_fd` (duplicated CLOEXEC) to live dumb buffer
/// `gem_id` if none is attached yet, and optionally return a caller-owned
/// CLOEXEC duplicate of the winning backing fd in `*out_fd`.
///
/// # Safety
/// `backing_fd` must be a valid host fd; `out_fd` may be null or aligned/writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_dumb_attach_backing_fd(
    gem_id: u64,
    backing_fd: i32,
    out_fd: *mut i32,
) -> i32 {
    // SAFETY: caller guarantees non-null `out_fd` is writable; `opt_out_mut` checks alignment.
    let mut out_slot = match unsafe { ffi_check::opt_out_mut(out_fd) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if let Some(slot) = out_slot.as_deref_mut() {
        *slot = -1;
    }
    // SAFETY: `borrow_fd` rejects negative descriptors with `-EBADF` before use.
    let borrowed = match unsafe { ffi_check::borrow_fd(backing_fd) } {
        Ok(f) => f,
        Err(e) => return e,
    };
    errno(|| {
        let fd = global_runtime().attach_dumb_backing_fd(gem_id, borrowed.as_raw_fd())?;
        if let Some(slot) = out_slot {
            *slot = fd.into_raw_fd();
        }
        Ok(0)
    })
}

/// Read the most recent committed virtual KMS scanout frame.
///
/// Returns `1` if a commit was present (copied into `*out`), `0` if no commit
/// has been recorded yet, or `-EINVAL` if `out` is null.
///
/// # Safety
/// `out` must be aligned and writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_latest_commit(out: *mut WcHlDrmScanoutCommit) -> i32 {
    // SAFETY: caller guarantees `out` is writable; `out_mut` checks null/alignment.
    let out_slot = match unsafe { ffi_check::out_mut(out) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    errno(|| match global_runtime().shared.latest_commit() {
        Some(c) => {
            *out_slot = WcHlDrmScanoutCommit::from_kms(&c);
            Ok(1)
        }
        None => {
            *out_slot = WcHlDrmScanoutCommit::default();
            Ok(0)
        }
    })
}

/// Drain up to `cap` queued virtual KMS scanout commits into `out`.
///
/// When `out` is null and `cap == 0`, queries the number of queued commits
/// without draining them (writing `*out_count` if non-null and returning the
/// count). Otherwise writes up to `cap` commits into `out`, sets `*out_count`
/// if non-null, and returns the number of commits written (`>= 0`) or `-errno`.
///
/// # Safety
/// `out` must have space for `cap` aligned elements when `cap > 0`; `out_count`
/// may be null or aligned/writable, disjoint from `out`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_drain_commits(
    out: *mut WcHlDrmScanoutCommit,
    cap: usize,
    out_count: *mut usize,
) -> i32 {
    if !out_count.is_null()
        && let Err(e) = ffi_check::non_overlapping(out.cast_const(), cap, out_count.cast_const(), 1)
    {
        return e;
    }
    // SAFETY: `non_overlapping` proved `out_count` is disjoint from `out`;
    // `opt_out_mut` checks alignment.
    let count_slot = match unsafe { ffi_check::opt_out_mut(out_count) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    if cap == 0 && out.is_null() {
        return errno(|| {
            let count = global_runtime().pending_commit_count()?;
            if let Some(slot) = count_slot {
                *slot = count;
            }
            Ok(count.min(i32::MAX as usize) as i32)
        });
    }
    // SAFETY: `non_overlapping` proved `out` is disjoint from `count_slot`;
    // `slice_out` validates non-null, alignment, and bounded `cap`.
    let out_slice = match unsafe { ffi_check::slice_out(out, cap, ffi_check::MAX_LIST_CAP) } {
        Ok(s) => s,
        Err(e) => return e,
    };
    errno(|| {
        let commits = global_runtime().drain_commits(out_slice.len())?;
        for (dst, c) in out_slice.iter_mut().zip(commits.iter()) {
            *dst = WcHlDrmScanoutCommit::from_kms(c);
        }
        if let Some(slot) = count_slot {
            *slot = commits.len();
        }
        Ok(commits.len() as i32)
    })
}

/// Release an open DRM handle allocated by `wc_hl_drm_open` or
/// `wc_hl_drm_open_primary`.
///
/// # Safety
/// Handle was allocated by `wc_hl_drm_open*` and has no concurrent users.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn wc_hl_drm_release(handle: *mut Open) {
    if !handle.is_null() && handle.is_aligned() {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            // SAFETY: non-null aligned handle; caller transfers unique Box ownership.
            drop(unsafe { Box::from_raw(handle) });
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Seek, SeekFrom, Write};
    use std::os::fd::AsFd;
    use dwsl_drm::drm::{
        DRM_GEM_CLOSE, DRM_PRIME_FD_TO_HANDLE, DRM_PRIME_HANDLE_TO_FD, drm_ioc,
    };
    use dwsl_drm::kms::{
        ATOMIC_SIZE, CONNECTOR_ID, CREATE_BLOB_SIZE, CREATE_DUMB_SIZE, CRTC_ID,
        DESTROY_DUMB_SIZE, DRM_CLIENT_CAP_ATOMIC, DRM_CLIENT_CAP_UNIVERSAL_PLANES,
        DRM_DROP_MASTER, DRM_EVENT_FLIP_COMPLETE, DRM_EVENT_VBLANK_SIZE, DRM_FORMAT_XRGB8888,
        DRM_MODE_ATOMIC, DRM_MODE_ATOMIC_ALLOW_MODESET, DRM_MODE_CREATE_DUMB,
        DRM_MODE_CREATEPROPBLOB, DRM_MODE_DESTROY_DUMB, DRM_MODE_MAP_DUMB,
        DRM_MODE_PAGE_FLIP_EVENT, DRM_SET_MASTER, DrmEventVblank, DrmModeInfo, FB_CMD2_SIZE,
        MAP_DUMB_SIZE, PRIMARY_PLANE_ID, PROP_ACTIVE, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W,
        PROP_CRTC_X, PROP_CRTC_Y, PROP_FB_ID, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X,
        PROP_SRC_Y,
    };

    // Serialize tests that exercise the process-wide global FFI `SharedDrm`.
    static FFI_TEST_LOCK: Mutex<()> = Mutex::new(());

    const IOCTL_SET_MASTER: u32 = drm_ioc(0, DRM_SET_MASTER, 0);
    const IOCTL_DROP_MASTER: u32 = drm_ioc(0, DRM_DROP_MASTER, 0);
    const IOCTL_SET_CLIENT_CAP: u32 = drm_ioc(1, dwsl_drm::drm::DRM_SET_CLIENT_CAP, 16);
    const IOCTL_GEM_CLOSE: u32 = drm_ioc(1, DRM_GEM_CLOSE, 8);
    const IOCTL_PRIME_HANDLE_TO_FD: u32 = drm_ioc(3, DRM_PRIME_HANDLE_TO_FD, 12);
    const IOCTL_PRIME_FD_TO_HANDLE: u32 = drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12);
    const IOCTL_MODE_CREATE_DUMB: u32 = drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32);
    const IOCTL_MODE_MAP_DUMB: u32 = drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32);
    const IOCTL_MODE_DESTROY_DUMB: u32 = drm_ioc(3, DRM_MODE_DESTROY_DUMB, DESTROY_DUMB_SIZE as u32);
    const IOCTL_MODE_ADDFB2: u32 = drm_ioc(3, dwsl_drm::kms::DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32);
    const IOCTL_MODE_CREATEPROPBLOB: u32 =
        drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32);
    const IOCTL_MODE_ATOMIC: u32 = drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32);

    struct MockGuest {
        mem: Vec<u8>,
        tokens: HashMap<i32, Vec<u8>>,
        next_export_fd: i32,
        exported: Vec<(u64, u8, u32)>,
    }

    impl MockGuest {
        fn new() -> Self {
            Self {
                mem: vec![0u8; 65536],
                tokens: HashMap::new(),
                next_export_fd: 50,
                exported: Vec::new(),
            }
        }

        fn put_bytes(&mut self, off: usize, data: &[u8]) {
            self.mem[off..off + data.len()].copy_from_slice(data);
        }

        fn put_u32(&mut self, off: usize, v: u32) {
            self.mem[off..off + 4].copy_from_slice(&v.to_ne_bytes());
        }

        fn put_u64(&mut self, off: usize, v: u64) {
            self.mem[off..off + 8].copy_from_slice(&v.to_ne_bytes());
        }

        fn get_u32(&self, off: usize) -> u32 {
            u32::from_ne_bytes(self.mem[off..off + 4].try_into().unwrap())
        }

        fn get_u64(&self, off: usize) -> u64 {
            u64::from_ne_bytes(self.mem[off..off + 8].try_into().unwrap())
        }

        fn callbacks(&mut self) -> Callbacks {
            Callbacks {
                context: (self as *mut Self).cast(),
                read: mock_read,
                write: mock_write,
                token: mock_token,
                relay: mock_relay,
            }
        }
    }

    unsafe extern "C" fn mock_read(
        ctx: *mut c_void,
        addr: u64,
        out: *mut u8,
        len: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `MockGuest` passed into `Callbacks`.
        let g = unsafe { &*(ctx as *const MockGuest) };
        let addr = addr as usize;
        let len = len as usize;
        if addr == 0 || addr + len > g.mem.len() {
            return -libc::EFAULT;
        }
        // SAFETY: `addr + len <= g.mem.len()` and `out` is a fresh `Vec` buffer of `len` bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(g.mem.as_ptr().add(addr), out, len);
        }
        0
    }

    unsafe extern "C" fn mock_write(
        ctx: *mut c_void,
        addr: u64,
        data: *const u8,
        len: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `MockGuest` passed into `Callbacks`.
        let g = unsafe { &mut *(ctx as *mut MockGuest) };
        let addr = addr as usize;
        let len = len as usize;
        if addr == 0 || addr + len > g.mem.len() {
            return -libc::EFAULT;
        }
        // SAFETY: `addr + len <= g.mem.len()` and `data` has `len` readable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(data, g.mem.as_mut_ptr().add(addr), len);
        }
        0
    }

    unsafe extern "C" fn mock_token(
        ctx: *mut c_void,
        fd: i32,
        out: *mut u8,
        cap: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `MockGuest` passed into `Callbacks`.
        let g = unsafe { &*(ctx as *const MockGuest) };
        let Some(tok) = g.tokens.get(&fd) else {
            return -libc::EBADF;
        };
        if tok.len() > cap as usize {
            return -libc::EINVAL;
        }
        // SAFETY: `tok.len() <= cap` and `out` is a writable stack buffer in the caller.
        unsafe {
            std::ptr::copy_nonoverlapping(tok.as_ptr(), out, tok.len());
        }
        tok.len() as i32
    }

    unsafe extern "C" fn mock_relay(
        _ctx: *mut c_void,
        _fd: i32,
        _name: *const u8,
        _len: u64,
    ) -> i32 {
        -libc::ENOENT
    }

    unsafe extern "C" fn mock_prime_export(
        ctx: *mut c_void,
        _pid: u32,
        gem_id: u64,
        is_dumb: u8,
        flags: u32,
        token_bytes: *const u8,
        token_len: u64,
        _dumb_offset: u64,
        _dumb_size: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `MockGuest` registered with `wc_hl_drm_set_prime_exporter`.
        let g = unsafe { &mut *(ctx as *mut MockGuest) };
        let fd = g.next_export_fd;
        g.next_export_fd += 1;
        g.exported.push((gem_id, is_dumb, flags));
        if is_dumb == 0 && !token_bytes.is_null() && token_len > 0 {
            // SAFETY: caller provides `token_len` readable encoded token bytes.
            let bytes = unsafe { std::slice::from_raw_parts(token_bytes, token_len as usize) };
            g.tokens.insert(fd, bytes.to_vec());
        }
        fd
    }

    fn make_token(nonce_byte: u8) -> Token {
        Token {
            size: 1280 * 800 * 4,
            nonce: [nonce_byte; 16],
            name: format!("/sv-test-buf-{nonce_byte}"),
            record: String::new(),
        }
    }

    #[test]
    fn card0_and_renderd128_share_gem_prime_space_and_exporter() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        let mut guest = MockGuest::new();
        let tok = make_token(0x42);
        guest.tokens.insert(10, tok.encode());

        let mut render: *mut Open = std::ptr::null_mut();
        let mut card: *mut Open = std::ptr::null_mut();
        // SAFETY: `render` and `card` are valid writable out-pointer slots.
        assert_eq!(unsafe { wc_hl_drm_open(1000, 100, &mut render) }, 0);
        // SAFETY: `card` is a valid writable out-pointer slot.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 100, &mut card) }, 0);
        assert!(!render.is_null() && !card.is_null());

        // Without exporter installed, PRIME_HANDLE_TO_FD stays -ENOSYS.
        guest.put_u32(64, 0); // handle
        guest.put_u32(68, 0); // flags
        guest.put_u32(72, 10); // fd
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `render` is a live handle and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(render, 1000, 100, IOCTL_PRIME_FD_TO_HANDLE, 64, cb) },
            0
        );
        let render_handle = guest.get_u32(64);
        assert_eq!(render_handle, 1);

        guest.put_u32(64, render_handle);
        guest.put_u32(68, 0);
        guest.put_u32(72, 0);
        assert_eq!(
            // SAFETY: `render` is a live handle and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(render, 1000, 100, IOCTL_PRIME_HANDLE_TO_FD, 64, cb) },
            -libc::ENOSYS
        );

        // Install PrimeExporter on renderD128 and export handle -> guest fd -> import on card0.
        assert_eq!(
            // SAFETY: `render` is live and `guest` outlives `render`.
            unsafe {
                wc_hl_drm_set_prime_exporter(
                    render,
                    Some(mock_prime_export),
                    (&mut guest as *mut MockGuest).cast(),
                )
            },
            0
        );
        guest.put_u32(64, render_handle);
        guest.put_u32(68, 0x80000); // DRM_CLOEXEC
        guest.put_u32(72, 0);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `render` is a live handle and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(render, 1000, 100, IOCTL_PRIME_HANDLE_TO_FD, 64, cb) },
            0
        );
        let exported_fd = guest.get_u32(72) as i32;
        assert_eq!(exported_fd, 50);
        assert_eq!(guest.exported.len(), 1);
        let exported_gem_id = guest.exported[0].0;
        assert_eq!(guest.exported[0].1, 0); // PRIME, not dumb

        // Import exported fd on card0 -> resolves to the EXACT SAME shared gem_id!
        guest.put_u32(64, 0);
        guest.put_u32(68, 0);
        guest.put_u32(72, exported_fd as u32);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card` is a live handle and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card, 1000, 100, IOCTL_PRIME_FD_TO_HANDLE, 64, cb) },
            0
        );
        let card_handle = guest.get_u32(64);
        assert_eq!(card_handle, 1);

        // Verify both handles map to the same shared gem_id in SharedDrm.
        let (r_gid, c_gid) = {
            // SAFETY: `render` is a live handle opened above.
            let rs = unsafe { &*render }.0.lock().unwrap();
            // SAFETY: `card` is a live handle opened above.
            let cs = unsafe { &*card }.0.lock().unwrap();
            let (OpenInner::Local(rs), OpenInner::Local(cs)) = (&*rs, &*cs) else {
                panic!("expected standalone LocalState");
            };
            (
                rs.node.gem_id_for_handle(rs.fh, render_handle),
                cs.node.gem_id_for_handle(cs.fh, card_handle),
            )
        };
        assert_eq!(r_gid, Some(exported_gem_id));
        assert_eq!(c_gid, Some(exported_gem_id));

        // Closing handle on renderD128 leaves the shared GEM object alive for card0.
        guest.put_u32(64, render_handle);
        guest.put_u32(68, 0);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `render` is a live handle and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(render, 1000, 100, IOCTL_GEM_CLOSE, 64, cb) },
            0
        );
        assert!(shared_drm().gem_object(exported_gem_id).is_some());

        // SAFETY: `render` and `card` are uniquely owned live handles released once.
        unsafe {
            wc_hl_drm_release(render);
            wc_hl_drm_release(card);
        }
        assert!(shared_drm().gem_object(exported_gem_id).is_none());
    }

    #[test]
    fn card0_master_handover_and_render_rejection() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        let mut guest = MockGuest::new();

        let mut card1: *mut Open = std::ptr::null_mut();
        let mut card2: *mut Open = std::ptr::null_mut();
        let mut render: *mut Open = std::ptr::null_mut();
        // SAFETY: output pointer slots are aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 101, &mut card1) }, 0);
        // SAFETY: output pointer slot is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 102, &mut card2) }, 0);
        // SAFETY: output pointer slot is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open(1000, 103, &mut render) }, 0);

        let cb = guest.callbacks();
        // card1 is auto-master; card2 cannot steal master while card1 holds it.
        assert_eq!(
            // SAFETY: `card2` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card2, 1000, 102, IOCTL_SET_MASTER, 0, cb) },
            -libc::EBUSY
        );
        assert_eq!(
            // SAFETY: `card2` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card2, 1000, 102, IOCTL_DROP_MASTER, 0, cb) },
            -libc::EINVAL
        );
        // Render node rejects master ioctls with -EACCES.
        assert_eq!(
            // SAFETY: `render` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(render, 1000, 103, IOCTL_SET_MASTER, 0, cb) },
            -libc::EACCES
        );

        // card1 drops master -> card2 claims it.
        assert_eq!(
            // SAFETY: `card1` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card1, 1000, 101, IOCTL_DROP_MASTER, 0, cb) },
            0
        );
        assert_eq!(
            // SAFETY: `card2` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card2, 1000, 102, IOCTL_SET_MASTER, 0, cb) },
            0
        );
        // Releasing card2 automatically releases master so card1 can reclaim it.
        // SAFETY: `card2` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(card2) };
        assert_eq!(
            // SAFETY: `card1` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card1, 1000, 101, IOCTL_SET_MASTER, 0, cb) },
            0
        );

        // SAFETY: `render` and `card1` are uniquely owned and released once.
        unsafe {
            wc_hl_drm_release(render);
            wc_hl_drm_release(card1);
        }
        assert_eq!(shared_drm().active_master(), None);
    }

    #[test]
    fn dumb_addfb2_atomic_commit_vblank_pipe_wakeup_and_drain() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        // Clear any prior commits from earlier tests.
        let mut stale = vec![WcHlDrmScanoutCommit::default(); 64];
        let mut stale_n = 0usize;
        // SAFETY: `stale` and `stale_n` are disjoint aligned writable buffers.
        assert!(unsafe { wc_hl_drm_drain_commits(stale.as_mut_ptr(), stale.len(), &mut stale_n) } >= 0);

        let mut guest = MockGuest::new();
        let mut card: *mut Open = std::ptr::null_mut();
        // SAFETY: `card` is a valid writable out-pointer slot.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 200, &mut card) }, 0);

        // Create a non-blocking pipe and install its write end via wc_hl_drm_poll_events.
        let mut pipefd = [-1i32; 2];
        // SAFETY: `pipefd` is a valid 2-element writable array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
        // SAFETY: `pipefd[0]` and `pipefd[1]` are valid descriptors returned by `pipe(2)`.
        unsafe {
            libc::fcntl(pipefd[0], libc::F_SETFL, libc::O_NONBLOCK);
            libc::fcntl(pipefd[1], libc::F_SETFL, libc::O_NONBLOCK);
        }
        // SAFETY: `pipefd[0]` is a valid freshly created fd owned by this test.
        let read_end = unsafe { OwnedFd::from_raw_fd(pipefd[0]) };
        // SAFETY: `pipefd[1]` is a valid freshly created fd owned by this test.
        let write_end = unsafe { OwnedFd::from_raw_fd(pipefd[1]) };

        assert_eq!(
            // SAFETY: `card` is live and `write_end` stays open until after `wc_hl_drm_release`.
            unsafe { wc_hl_drm_poll_events(card, write_end.as_raw_fd()) },
            0
        );

        // 1. Enable UNIVERSAL_PLANES + ATOMIC client caps.
        let cb = guest.callbacks();
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            guest.put_u64(64, cap);
            guest.put_u64(72, 1);
            assert_eq!(
                // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
                unsafe { wc_hl_drm_ioctl(card, 1000, 200, IOCTL_SET_CLIENT_CAP, 64, cb) },
                0
            );
        }

        // 2. CREATE_DUMB (1280x800 @ 32bpp) + MAP_DUMB + wc_hl_drm_dumb_mmap_info + backing fd.
        guest.put_u32(64, 800); // height
        guest.put_u32(68, 1280); // width
        guest.put_u32(72, 32); // bpp
        guest.put_u32(76, 0); // flags
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card, 1000, 200, IOCTL_MODE_CREATE_DUMB, 64, cb) },
            0
        );
        let dumb_handle = guest.get_u32(80);
        let dumb_pitch = guest.get_u32(84);
        let dumb_size = guest.get_u64(88);
        assert!(dumb_handle >= 1);
        assert_eq!(dumb_pitch, 1280 * 4);
        assert!(dumb_size >= (1280 * 800 * 4) as u64);

        guest.put_u32(64, dumb_handle);
        guest.put_u32(68, 0);
        guest.put_u64(72, 0);
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card, 1000, 200, IOCTL_MODE_MAP_DUMB, 64, cb) },
            0
        );
        let mmap_offset = guest.get_u64(72);
        assert!(mmap_offset >= 0x1000_0000);

        let mut dinfo = WcHlDrmDumbInfo::default();
        assert_eq!(
            // SAFETY: `card` is live and `dinfo` is aligned and writable.
            unsafe { wc_hl_drm_dumb_mmap_info(card, mmap_offset, &mut dinfo) },
            0
        );
        assert_eq!(dinfo.width, 1280);
        assert_eq!(dinfo.height, 800);
        assert_eq!(dinfo.pitch, dumb_pitch);
        assert_eq!(dinfo.size, dumb_size);
        assert_eq!(dinfo.mmap_offset, mmap_offset);
        assert_eq!(dinfo.has_backing, 0);

        // Attach a backing file to the dumb buffer and verify retrieval.
        let backing_path = std::env::temp_dir().join(format!(
            "wc-hl-drm-dumb-test-{}.bin",
            std::process::id()
        ));
        let mut backing_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(true)
            .open(&backing_path)
            .unwrap();
        let _ = std::fs::remove_file(&backing_path);
        backing_file.write_all(b"KMSPIXEL").unwrap();
        let mut dup_fd = -1i32;
        assert_eq!(
            // SAFETY: `backing_file` is open and `dup_fd` is aligned and writable.
            unsafe {
                wc_hl_drm_dumb_attach_backing_fd(
                    dinfo.gem_id,
                    backing_file.as_fd().as_raw_fd(),
                    &mut dup_fd,
                )
            },
            0
        );
        assert!(dup_fd >= 0);
        // SAFETY: `dup_fd` is a valid caller-owned fd returned by `wc_hl_drm_dumb_attach_backing_fd`.
        drop(unsafe { OwnedFd::from_raw_fd(dup_fd) });
        assert_eq!(
            // SAFETY: `card` is live and `dinfo` is aligned and writable.
            unsafe { wc_hl_drm_dumb_mmap_info(card, mmap_offset, &mut dinfo) },
            0
        );
        assert_eq!(dinfo.has_backing, 1);
        let mut fetched_fd = -1i32;
        assert_eq!(
            // SAFETY: `fetched_fd` is aligned and writable.
            unsafe { wc_hl_drm_dumb_get_backing_fd(dinfo.gem_id, &mut fetched_fd) },
            0
        );
        // SAFETY: `fetched_fd` is a valid caller-owned fd returned by `wc_hl_drm_dumb_get_backing_fd`.
        let mut fetched_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(fetched_fd) });
        fetched_file.seek(SeekFrom::Start(0)).unwrap();
        let mut magic = [0u8; 8];
        fetched_file.read_exact(&mut magic).unwrap();
        assert_eq!(&magic, b"KMSPIXEL");

        // 3. ADDFB2 on the dumb buffer.
        let fb_off = 256usize;
        guest.mem[fb_off..fb_off + FB_CMD2_SIZE].fill(0);
        guest.put_u32(fb_off + 4, 1280); // width
        guest.put_u32(fb_off + 8, 800); // height
        guest.put_u32(fb_off + 12, DRM_FORMAT_XRGB8888); // pixel_format
        guest.put_u32(fb_off + 16, 0); // flags
        guest.put_u32(fb_off + 20, dumb_handle); // handles[0]
        guest.put_u32(fb_off + 36, dumb_pitch); // pitches[0]
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card, 1000, 200, IOCTL_MODE_ADDFB2, fb_off as u64, cb) },
            0
        );
        let fb_id = guest.get_u32(fb_off);
        assert!(fb_id >= 100);

        // 4. CREATEPROPBLOB for 1280x800@60 mode.
        let mode_off = 512usize;
        let mode_bytes = DrmModeInfo::new(1280, 800, 60, true).to_bytes();
        guest.put_bytes(mode_off, &mode_bytes);
        let blob_off = 640usize;
        guest.put_u64(blob_off, mode_off as u64);
        guest.put_u32(blob_off + 8, mode_bytes.len() as u32);
        guest.put_u32(blob_off + 12, 0);
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe {
                wc_hl_drm_ioctl(
                    card,
                    1000,
                    200,
                    IOCTL_MODE_CREATEPROPBLOB,
                    blob_off as u64,
                    cb,
                )
            },
            0
        );
        let mode_blob_id = guest.get_u32(blob_off + 12);
        assert!(mode_blob_id >= 100);

        // 5. MODE_ATOMIC (modeset + PAGE_FLIP_EVENT) -> wakes EventNotifier pipe!
        let objs = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID];
        let count_props = [1u32, 2u32, 10u32];
        let props = [
            // connector
            PROP_CRTC_ID,
            // crtc
            PROP_ACTIVE,
            PROP_MODE_ID,
            // primary plane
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
            CRTC_ID as u64,
            1,
            mode_blob_id as u64,
            fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            1280u64 << 16,
            800u64 << 16,
            0,
            0,
            1280,
            800,
        ];

        let objs_off = 1024usize;
        for (i, &o) in objs.iter().enumerate() {
            guest.put_u32(objs_off + i * 4, o);
        }
        let cp_off = 1152usize;
        for (i, &c) in count_props.iter().enumerate() {
            guest.put_u32(cp_off + i * 4, c);
        }
        let props_off = 1280usize;
        for (i, &p) in props.iter().enumerate() {
            guest.put_u32(props_off + i * 4, p);
        }
        let vals_off = 1536usize;
        for (i, &v) in vals.iter().enumerate() {
            guest.put_u64(vals_off + i * 8, v);
        }
        let atomic_off = 2048usize;
        guest.put_u32(
            atomic_off,
            DRM_MODE_ATOMIC_ALLOW_MODESET | DRM_MODE_PAGE_FLIP_EVENT,
        );
        guest.put_u32(atomic_off + 4, objs.len() as u32);
        guest.put_u64(atomic_off + 8, objs_off as u64);
        guest.put_u64(atomic_off + 16, cp_off as u64);
        guest.put_u64(atomic_off + 24, props_off as u64);
        guest.put_u64(atomic_off + 32, vals_off as u64);
        guest.put_u64(atomic_off + 40, 0); // reserved
        guest.put_u64(atomic_off + 48, 0xdead_beef_cafe_babe); // user_data

        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe {
                wc_hl_drm_ioctl(card, 1000, 200, IOCTL_MODE_ATOMIC, atomic_off as u64, cb)
            },
            0
        );

        // EventNotifier must have written a wakeup byte to the pipe AND poll_events reports POLLIN!
        // SAFETY: `card` is live; `-1` queries readiness without updating `wake_fd`.
        let poll_mask = unsafe { wc_hl_drm_poll_events(card, -1) };
        assert_ne!(poll_mask & (libc::POLLIN as u32), 0);
        let mut wake_byte = [0u8; 8];
        // SAFETY: `read_end` is a valid non-blocking pipe fd and `wake_byte` is writable.
        let wn = unsafe {
            libc::read(
                read_end.as_raw_fd(),
                wake_byte.as_mut_ptr().cast(),
                wake_byte.len(),
            )
        };
        assert_eq!(wn, 1);
        assert_eq!(wake_byte[0], 1);

        // Drain the 32-byte drm_event_vblank via wc_hl_drm_read_events.
        let mut evbuf = [0u8; 64];
        // Buffer smaller than 32 bytes returns -EINVAL without consuming event.
        assert_eq!(
            // SAFETY: `card` is live and `evbuf` has 16 writable bytes.
            unsafe { wc_hl_drm_read_events(card, evbuf.as_mut_ptr(), 16) },
            -libc::EINVAL
        );
        // SAFETY: `card` is live and `evbuf` has `evbuf.len()` writable bytes.
        let n = unsafe { wc_hl_drm_read_events(card, evbuf.as_mut_ptr(), evbuf.len()) };
        assert_eq!(n, DRM_EVENT_VBLANK_SIZE as i32);
        let ev = DrmEventVblank::from_bytes(&evbuf[..n as usize]).unwrap();
        assert_eq!(ev.event_type, DRM_EVENT_FLIP_COMPLETE);
        assert_eq!(ev.user_data, 0xdead_beef_cafe_babe);
        assert_eq!(ev.crtc_id, CRTC_ID);

        // Queue is now empty -> EAGAIN and poll_events == 0.
        assert_eq!(
            // SAFETY: `card` is live and `evbuf` is writable.
            unsafe { wc_hl_drm_read_events(card, evbuf.as_mut_ptr(), evbuf.len()) },
            -libc::EAGAIN
        );
        // SAFETY: `card` is live.
        assert_eq!(unsafe { wc_hl_drm_poll_events(card, -1) }, 0);

        // 6. Verify wc_hl_drm_latest_commit & wc_hl_drm_drain_commits report the scanout commit!
        let mut latest = WcHlDrmScanoutCommit::default();
        // SAFETY: `latest` is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_latest_commit(&mut latest) }, 1);
        assert_eq!(latest.active, 1);
        assert_eq!(latest.is_modeset, 1);
        assert_eq!(latest.fb_id, fb_id);
        assert_eq!(latest.gem_id, dinfo.gem_id);
        assert_eq!(latest.backing_kind, WC_HL_DRM_BACKING_DUMB);
        assert_eq!(latest.dumb_offset, mmap_offset);
        assert_eq!(latest.dumb_size, dumb_size);
        assert_eq!(latest.width, 1280);
        assert_eq!(latest.height, 800);
        assert_eq!(latest.mode_width, 1280);
        assert_eq!(latest.mode_height, 800);
        assert_eq!(latest.mode_vrefresh, 60);

        let mut drained = [WcHlDrmScanoutCommit::default(); 4];
        let mut drained_count = 0usize;
        assert_eq!(
            // SAFETY: `drained` and `drained_count` are disjoint aligned writable buffers.
            unsafe {
                wc_hl_drm_drain_commits(drained.as_mut_ptr(), drained.len(), &mut drained_count)
            },
            1
        );
        assert_eq!(drained_count, 1);
        assert_eq!(drained[0].commit_seq, latest.commit_seq);

        // 7. Destroy dumb + release handle -> dumb buffer and attached backing fd are reaped.
        guest.put_u32(64, dumb_handle);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card, 1000, 200, IOCTL_MODE_DESTROY_DUMB, 64, cb) },
            0
        );
        // SAFETY: `card` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(card) };
        let mut dead_fd = -1i32;
        assert_eq!(
            // SAFETY: `dead_fd` is aligned and writable.
            unsafe { wc_hl_drm_dumb_get_backing_fd(dinfo.gem_id, &mut dead_fd) },
            -libc::ENOENT
        );
        drop(write_end);
        drop(read_end);
    }

    #[test]
    fn ffi_null_guards_and_render_read_events_rejection() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();
        assert_eq!(
            // SAFETY: null out pointer is rejected before dereference.
            unsafe { wc_hl_drm_open_primary(1000, 1, std::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null handle is rejected before dereference.
            unsafe { wc_hl_drm_read_events(std::ptr::null_mut(), std::ptr::null_mut(), 0) },
            -libc::EBADF
        );
        // SAFETY: null handle is rejected before dereference.
        assert_eq!(unsafe { wc_hl_drm_poll_events(std::ptr::null_mut(), -1) }, 0);
        assert_eq!(
            // SAFETY: null handle is rejected before dereference.
            unsafe { wc_hl_drm_dumb_mmap_info(std::ptr::null_mut(), 0, std::ptr::null_mut()) },
            -libc::EBADF
        );
        assert_eq!(
            // SAFETY: null out pointer is rejected before dereference.
            unsafe { wc_hl_drm_latest_commit(std::ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            // SAFETY: null out pointer with non-zero cap is rejected before dereference.
            unsafe { wc_hl_drm_drain_commits(std::ptr::null_mut(), 1, std::ptr::null_mut()) },
            -libc::EINVAL
        );
        // Negative backing fd returns -EBADF before borrowing.
        assert_eq!(
            // SAFETY: `-1` is rejected by `ffi_check::borrow_fd`.
            unsafe { wc_hl_drm_dumb_attach_backing_fd(1, -1, std::ptr::null_mut()) },
            -libc::EBADF
        );

        let mut render: *mut Open = std::ptr::null_mut();
        // SAFETY: `render` is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open(1000, 1, &mut render) }, 0);
        let mut buf = [0u8; 32];
        assert_eq!(
            // SAFETY: `render` is live and `buf` is writable.
            unsafe { wc_hl_drm_read_events(render, buf.as_mut_ptr(), buf.len()) },
            -libc::EINVAL
        );
        // SAFETY: `render` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(render) };
    }

    #[test]
    fn drm_hardening_guards_pos_errno_backing_type_and_nonblock_wake_pipe() {
        let _guard = FFI_TEST_LOCK.lock().unwrap();

        // `pos_errno` handles `i32::MIN` without overflow and never returns 0.
        assert_eq!(pos_errno(i32::MIN), libc::EIO);
        assert_eq!(pos_errno(0), libc::EIO);
        assert_eq!(pos_errno(-libc::EINVAL), libc::EINVAL);

        // Non-mappable fds (`/dev/null` char device and pipe) must be rejected
        // by `wc_hl_drm_dumb_attach_backing_fd` with -EINVAL.
        let dev_null = std::fs::File::open("/dev/null").unwrap();
        assert_eq!(
            // SAFETY: `dev_null` is a valid open fd; null `out_fd` is permitted.
            unsafe { wc_hl_drm_dumb_attach_backing_fd(1, dev_null.as_raw_fd(), std::ptr::null_mut()) },
            -libc::EINVAL
        );

        let mut pipefd = [-1i32; 2];
        // SAFETY: `pipefd` is a valid writable 2-element array for `pipe(2)`.
        assert_eq!(unsafe { libc::pipe(pipefd.as_mut_ptr()) }, 0);
        // SAFETY: `pipefd` holds freshly created descriptors owned by this test.
        let pipe_r = unsafe { OwnedFd::from_raw_fd(pipefd[0]) };
        // SAFETY: `pipefd[1]` is a freshly created descriptor owned by this test.
        let pipe_w = unsafe { OwnedFd::from_raw_fd(pipefd[1]) };
        assert_eq!(
            // SAFETY: `pipe_w` is an open pipe fd; pipes are non-mappable -> -EINVAL.
            unsafe { wc_hl_drm_dumb_attach_backing_fd(1, pipe_w.as_raw_fd(), std::ptr::null_mut()) },
            -libc::EINVAL
        );

        // Registering a blocking pipe with `wc_hl_drm_poll_events` upgrades it to
        // O_NONBLOCK so PipeEventNotifier cannot deadlock while holding locks.
        let mut card: *mut Open = std::ptr::null_mut();
        // SAFETY: `card` is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 400, &mut card) }, 0);
        // SAFETY: `card` is live and `pipe_w` stays open until after `wc_hl_drm_release`.
        let _ = unsafe { wc_hl_drm_poll_events(card, pipe_w.as_raw_fd()) };
        // SAFETY: `pipe_w` is a valid open fd.
        let flags = unsafe { libc::fcntl(pipe_w.as_raw_fd(), libc::F_GETFL) };
        assert!(flags >= 0 && (flags & libc::O_NONBLOCK) != 0);

        // Prime exporter returning `i32::MIN` must map cleanly to `-EIO` without panic.
        unsafe extern "C" fn export_i32_min(
            _ctx: *mut c_void,
            _pid: u32,
            _gem_id: u64,
            _is_dumb: u8,
            _flags: u32,
            _token_bytes: *const u8,
            _token_len: u64,
            _dumb_offset: u64,
            _dumb_size: u64,
        ) -> i32 {
            i32::MIN
        }
        assert_eq!(
            // SAFETY: `card` is live; callback does not use `context`.
            unsafe { wc_hl_drm_set_prime_exporter(card, Some(export_i32_min), std::ptr::null_mut()) },
            0
        );
        let mut guest = MockGuest::new();
        guest.put_u32(64, 64);
        guest.put_u32(68, 64);
        guest.put_u32(72, 32);
        guest.put_u32(76, 0);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest`.
            unsafe { wc_hl_drm_ioctl(card, 1000, 400, IOCTL_MODE_CREATE_DUMB, 64, cb) },
            0
        );
        let handle = guest.get_u32(80);
        guest.put_u32(128, handle);
        guest.put_u32(132, 0);
        guest.put_u32(136, 0);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card` is live and `cb` borrows `guest`.
            unsafe { wc_hl_drm_ioctl(card, 1000, 400, IOCTL_PRIME_HANDLE_TO_FD, 128, cb) },
            -libc::EIO
        );

        // SAFETY: `card` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(card) };
        drop(pipe_w);
        drop(pipe_r);
    }

    #[test]
    fn ffi_cross_box_drm_transfer_prime_dumb_evdev_and_uevent_roundtrip() {
        use std::ffi::CString;
        use std::time::{SystemTime, UNIX_EPOCH};
        use wc_hl_container::daemon::ContainerDaemon;
        use wc_hl_container::evdev::{
            EV_KEY, EV_SYN, EV_VERSION, EVIOCGVERSION, EVIOCREVOKE, LinuxInputEvent, SYN_REPORT,
        };
        use wc_hl_container::uevent::{UDEV_MONITOR_HEADER_SIZE, UEVENT_GROUP_UDEV};

        let _guard = FFI_TEST_LOCK.lock().unwrap();

        struct DisconnectGuard;
        impl Drop for DisconnectGuard {
            fn drop(&mut self) {
                crate::container::wc_hl_container_disconnect();
            }
        }
        let _disc = DisconnectGuard;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!(
            "wc-hl-ffi-kms-{}-{nanos}.sock",
            std::process::id()
        ));
        let daemon = ContainerDaemon::spawn("ffi-kms".into(), sock_path.clone()).unwrap();
        let c_sock = CString::new(sock_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_sock` is a valid NUL-terminated CString.
        assert_eq!(unsafe { crate::container::wc_hl_container_connect(c_sock.as_ptr()) }, 1);
        assert_eq!(crate::container::wc_hl_container_is_connected(), 1);

        // 1. Open /dev/dri/card0 via connected FFI -> probe DevTransferHeader -> attach second handle.
        let mut card1: *mut Open = std::ptr::null_mut();
        // SAFETY: `card1` is aligned and writable.
        assert_eq!(unsafe { wc_hl_drm_open_primary(0, 100, &mut card1) }, 0);
        // SAFETY: `card1` is a live remote DRM handle.
        let xfer1 = unsafe { wc_hl_drm_export_transfer_fd(card1) };
        assert!(xfer1 >= 0);
        // SAFETY: `card1` is a live remote DRM handle.
        let wake1 = unsafe { wc_hl_drm_export_wake_fd(card1) };
        assert!(wake1 >= 0);

        let mut kind = 0u8;
        let mut major = 0u32;
        let mut minor = 0u32;
        let mut fh = 0u64;
        assert_eq!(
            // SAFETY: `xfer1` is open and all four out pointers are aligned and disjoint.
            unsafe {
                crate::container::wc_hl_dev_probe_transfer_fd(
                    xfer1,
                    &mut kind,
                    &mut major,
                    &mut minor,
                    &mut fh,
                )
            },
            1
        );
        assert_eq!(kind, 1); // DevTransferKind::DrmPrimary
        assert_eq!((major, minor), (226, 0));
        assert!(fh > 0);
        let mut card2: *mut Open = std::ptr::null_mut();
        let mut is_primary = 0i32;
        let mut wake2 = -1i32;
        let mut xfer2 = -1i32;
        assert_eq!(
            // SAFETY: all four out pointers are aligned, writable, and disjoint;
            // `xfer1` is a live transfer token fd.
            unsafe {
                wc_hl_drm_attach_fd(fh, xfer1, &mut card2, &mut is_primary, &mut wake2, &mut xfer2)
            },
            0
        );
        // SAFETY: `xfer1` and `wake1` are caller-owned descriptors exported above.
        unsafe {
            libc::close(xfer1);
            libc::close(wake1);
        }
        assert_eq!(is_primary, 1);
        assert!(wake2 >= 0);
        assert!(xfer2 >= 0);
        // Verify re-transfer works from attached handle via RemoteState.transfer_fd.
        // SAFETY: `card2` is a live attached handle with locally dup'd `transfer_fd`.
        let re_xfer = unsafe { wc_hl_drm_export_transfer_fd(card2) };
        assert!(re_xfer >= 0);
        // SAFETY: caller-owned exported descriptor.
        unsafe { libc::close(re_xfer) };
        assert_eq!(daemon.drm().lock().unwrap().refs_for(fh), Some(2));

        // 2. Dumb buffer create + MAP_DUMB + single-RPC wc_hl_drm_dumb_mmap on attached handle.
        let mut guest = MockGuest::new();
        guest.put_u32(64, 64); // height
        guest.put_u32(68, 64); // width
        guest.put_u32(72, 32); // bpp
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card2` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card2, 0, 200, IOCTL_MODE_CREATE_DUMB, 64, cb) },
            0
        );
        let dumb_handle = guest.get_u32(80);
        assert_ne!(dumb_handle, 0);

        guest.put_u32(128, dumb_handle);
        guest.put_u32(132, 0);
        let cb = guest.callbacks();
        assert_eq!(
            // SAFETY: `card2` is live and `cb` borrows `guest` synchronously.
            unsafe { wc_hl_drm_ioctl(card2, 0, 200, IOCTL_MODE_MAP_DUMB, 128, cb) },
            0
        );
        let mmap_off = guest.get_u64(136);
        let mut dinfo = WcHlDrmDumbInfo::default();
        let mut backing_fd = -1i32;
        assert_eq!(
            // SAFETY: `card2` is live and `dinfo`/`backing_fd` are disjoint aligned outputs.
            unsafe { wc_hl_drm_dumb_mmap(card2, mmap_off, &mut dinfo, &mut backing_fd) },
            0
        );
        assert_eq!((dinfo.width, dinfo.height, dinfo.has_backing), (64, 64, 1));
        assert!(backing_fd >= 0);
        // SAFETY: `backing_fd` is caller-owned from `wc_hl_drm_dumb_mmap`.
        unsafe { libc::close(backing_fd) };

        // 3. Evdev FFI: open -> probe DevTransferHeader -> attach -> inject -> read -> EVIOCREVOKE -> -ENODEV.
        let mut ev_id = 0u64;
        let mut ev_wake1 = -1i32;
        let mut ev_xfer1 = -1i32;
        assert_eq!(
            // SAFETY: all three out pointers are aligned, writable, and disjoint.
            unsafe {
                crate::container::wc_hl_evdev_open(0, &mut ev_id, &mut ev_wake1, &mut ev_xfer1)
            },
            0
        );
        let mut ev_probe_kind = 0u8;
        let mut ev_major = 0u32;
        let mut ev_minor = 0u32;
        let mut ev_handle = 0u64;
        assert_eq!(
            // SAFETY: `ev_xfer1` is open and all four out pointers are aligned and disjoint.
            unsafe {
                crate::container::wc_hl_dev_probe_transfer_fd(
                    ev_xfer1,
                    &mut ev_probe_kind,
                    &mut ev_major,
                    &mut ev_minor,
                    &mut ev_handle,
                )
            },
            1
        );
        assert_eq!(ev_probe_kind, 3); // DevTransferKind::EvdevKeyboard
        assert_eq!((ev_major, ev_minor), (13, 64));
        assert_eq!(ev_handle, ev_id);

        let mut ev_kind2 = 99u8;
        let mut ev_wake2 = -1i32;
        let mut ev_xfer2 = -1i32;
        assert_eq!(
            // SAFETY: all three out pointers are aligned, writable, and disjoint;
            // `ev_xfer1` is a live transfer token fd.
            unsafe {
                crate::container::wc_hl_evdev_attach_fd(
                    ev_id,
                    ev_xfer1,
                    &mut ev_kind2,
                    &mut ev_wake2,
                    &mut ev_xfer2,
                )
            },
            0
        );
        assert_eq!(ev_kind2, 0);
        assert!(ev_wake2 >= 0);
        assert!(ev_xfer2 >= 0);

        let mut ver_bytes = [0u8; 4];
        let mut out_len = 0usize;
        assert_eq!(
            // SAFETY: `ver_bytes` and `out_len` are disjoint aligned writable outputs.
            unsafe {
                crate::container::wc_hl_evdev_ioctl(
                    ev_id,
                    EVIOCGVERSION,
                    std::ptr::null(),
                    0,
                    ver_bytes.as_mut_ptr(),
                    ver_bytes.len(),
                    &mut out_len,
                )
            },
            0
        );
        assert_eq!(out_len, 4);
        assert_eq!(u32::from_le_bytes(ver_bytes), EV_VERSION);

        daemon.evdev().lock().unwrap().inject_key(30, true);
        let mut ev_buf = [0u8; 96];
        // SAFETY: `ev_buf` is writable for 96 bytes.
        let n = unsafe {
            crate::container::wc_hl_evdev_read(ev_id, ev_buf.as_mut_ptr(), ev_buf.len())
        };
        assert_eq!(n, 48);
        let e0 = LinuxInputEvent::from_bytes(&ev_buf[0..24]).unwrap();
        let e1 = LinuxInputEvent::from_bytes(&ev_buf[24..48]).unwrap();
        assert_eq!((e0.type_, e0.code, e0.value), (EV_KEY, 30, 1));
        assert_eq!((e1.type_, e1.code, e1.value), (EV_SYN, SYN_REPORT, 0));

        let zero = 0i32.to_le_bytes();
        assert_eq!(
            // SAFETY: `zero` is readable for 4 bytes; output buffer is empty.
            unsafe {
                crate::container::wc_hl_evdev_ioctl(
                    ev_id,
                    EVIOCREVOKE,
                    zero.as_ptr(),
                    zero.len(),
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                )
            },
            0
        );
        assert_eq!(
            // SAFETY: `ev_buf` is writable for 96 bytes.
            unsafe {
                crate::container::wc_hl_evdev_read(ev_id, ev_buf.as_mut_ptr(), ev_buf.len())
            },
            -libc::ENODEV
        );
        assert_eq!(crate::container::wc_hl_evdev_close(ev_id), 0);
        assert_eq!(crate::container::wc_hl_evdev_close(ev_id), 0);
        // SAFETY: evdev wake/transfer fds are caller-owned descriptors opened above.
        unsafe {
            libc::close(ev_wake1);
            libc::close(ev_xfer1);
            libc::close(ev_wake2);
            libc::close(ev_xfer2);
        }

        // 4. Uevent FFI subscription receives HOTPLUG=1 on mode update.
        let mut ufd = -1i32;
        assert_eq!(
            // SAFETY: `ufd` is aligned and writable.
            unsafe { crate::container::wc_hl_uevent_subscribe(UEVENT_GROUP_UDEV, &mut ufd) },
            0
        );
        assert!(ufd >= 0);
        assert_eq!(
            daemon.set_kms_modes_and_hotplug(vec![DrmModeInfo::new(1440, 900, 60, true)]),
            1
        );
        let mut ubuf = [0u8; 2048];
        // SAFETY: `ufd` is an open datagram socket and `ubuf` is writable for 2048 bytes.
        let un = unsafe { libc::recv(ufd, ubuf.as_mut_ptr().cast(), ubuf.len(), 0) };
        assert!(un as usize > UDEV_MONITOR_HEADER_SIZE);
        let uprops = String::from_utf8_lossy(&ubuf[UDEV_MONITOR_HEADER_SIZE..un as usize]);
        assert!(uprops.contains("HOTPLUG=1\0"));
        // SAFETY: `ufd` is caller-owned from `wc_hl_uevent_subscribe`.
        unsafe { libc::close(ufd) };

        // SAFETY: `card2`, `card1`, `wake2`, and `xfer2` are uniquely owned and closed once.
        unsafe {
            wc_hl_drm_release(card2);
            wc_hl_drm_release(card1);
            libc::close(wake2);
            libc::close(xfer2);
        }
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 0);
        drop(daemon);
    }

    #[derive(Clone, Copy)]
    struct SendOpenPtr(*mut Open);
    // SAFETY: `Open` uses internal synchronization (`Mutex<OpenInner>`) and
    // stays allocated for the full lifetime of the test threads below.
    unsafe impl Send for SendOpenPtr {}

    #[derive(Clone, Copy)]
    struct SendGuestMutexPtr(*const Mutex<MockGuest>);
    // SAFETY: `Mutex<MockGuest>` is `Sync` and outlives the test threads.
    unsafe impl Send for SendGuestMutexPtr {}

    unsafe extern "C" fn locked_mock_read(
        ctx: *mut c_void,
        addr: u64,
        out: *mut u8,
        len: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `Mutex<MockGuest>` simulating `hl`'s `mmap_lock`.
        let lock = unsafe { &*(ctx as *const Mutex<MockGuest>) };
        let g = lock.lock().unwrap();
        let addr = addr as usize;
        let len = len as usize;
        if addr == 0 || addr + len > g.mem.len() {
            return -libc::EFAULT;
        }
        // SAFETY: `addr + len <= g.mem.len()` and `out` has `len` writable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(g.mem.as_ptr().add(addr), out, len);
        }
        0
    }

    unsafe extern "C" fn locked_mock_write(
        ctx: *mut c_void,
        addr: u64,
        data: *const u8,
        len: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `Mutex<MockGuest>` simulating `hl`'s `mmap_lock`.
        let lock = unsafe { &*(ctx as *const Mutex<MockGuest>) };
        let mut g = lock.lock().unwrap();
        let addr = addr as usize;
        let len = len as usize;
        if addr == 0 || addr + len > g.mem.len() {
            return -libc::EFAULT;
        }
        // SAFETY: `addr + len <= g.mem.len()` and `data` has `len` readable bytes.
        unsafe {
            std::ptr::copy_nonoverlapping(data, g.mem.as_mut_ptr().add(addr), len);
        }
        0
    }

    unsafe extern "C" fn locked_mock_token(
        ctx: *mut c_void,
        fd: i32,
        out: *mut u8,
        cap: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `Mutex<MockGuest>` simulating `hl` locks.
        let lock = unsafe { &*(ctx as *const Mutex<MockGuest>) };
        let g = lock.lock().unwrap();
        let Some(tok) = g.tokens.get(&fd) else {
            return -libc::EBADF;
        };
        if tok.len() > cap as usize {
            return -libc::EINVAL;
        }
        // SAFETY: `tok.len() <= cap` and `out` is a writable stack buffer.
        unsafe {
            std::ptr::copy_nonoverlapping(tok.as_ptr(), out, tok.len());
        }
        tok.len() as i32
    }

    unsafe extern "C" fn locked_mock_prime_export(
        ctx: *mut c_void,
        _pid: u32,
        gem_id: u64,
        is_dumb: u8,
        flags: u32,
        _token_bytes: *const u8,
        _token_len: u64,
        _dumb_offset: u64,
        _dumb_size: u64,
    ) -> i32 {
        // SAFETY: `ctx` points to the live `Mutex<MockGuest>` simulating `hl` locks.
        let lock = unsafe { &*(ctx as *const Mutex<MockGuest>) };
        let mut g = lock.lock().unwrap();
        let fd = g.next_export_fd;
        g.next_export_fd += 1;
        g.exported.push((gem_id, is_dumb, flags));
        fd
    }

    fn setup_atomic_dumb_state(
        card: *mut Open,
        guest_lock: &Mutex<MockGuest>,
    ) -> (u32, u64, usize) {
        let cb = Callbacks {
            context: (guest_lock as *const Mutex<MockGuest>).cast_mut().cast(),
            read: locked_mock_read,
            write: locked_mock_write,
            token: locked_mock_token,
            relay: mock_relay,
        };
        for cap in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            {
                let mut g = guest_lock.lock().unwrap();
                g.put_u64(64, cap);
                g.put_u64(72, 1);
            }
            assert_eq!(
                // SAFETY: `card` is live and `cb` points to `guest_lock`.
                unsafe { wc_hl_drm_ioctl(card, 1000, 300, IOCTL_SET_CLIENT_CAP, 64, cb) },
                0
            );
        }

        // Create dumb buffer (64x64 @ 32bpp, cursor-sized) + MAP_DUMB + ADDFB2.
        {
            let mut g = guest_lock.lock().unwrap();
            g.put_u32(64, 64); // height
            g.put_u32(68, 64); // width
            g.put_u32(72, 32); // bpp
            g.put_u32(76, 0); // flags
        }
        assert_eq!(
            // SAFETY: `card` is live and `cb` points to `guest_lock`.
            unsafe { wc_hl_drm_ioctl(card, 1000, 300, IOCTL_MODE_CREATE_DUMB, 64, cb) },
            0
        );
        let (dumb_handle, dumb_pitch) = {
            let g = guest_lock.lock().unwrap();
            (g.get_u32(80), g.get_u32(84))
        };

        {
            let mut g = guest_lock.lock().unwrap();
            g.put_u32(128, dumb_handle);
            g.put_u32(132, 0);
            g.put_u64(136, 0);
        }
        assert_eq!(
            // SAFETY: `card` is live and `cb` points to `guest_lock`.
            unsafe { wc_hl_drm_ioctl(card, 1000, 300, IOCTL_MODE_MAP_DUMB, 128, cb) },
            0
        );
        let mmap_offset = guest_lock.lock().unwrap().get_u64(136);

        let fb_off = 256usize;
        {
            let mut g = guest_lock.lock().unwrap();
            g.mem[fb_off..fb_off + FB_CMD2_SIZE].fill(0);
            g.put_u32(fb_off + 4, 64);
            g.put_u32(fb_off + 8, 64);
            g.put_u32(fb_off + 12, DRM_FORMAT_XRGB8888);
            g.put_u32(fb_off + 16, 0);
            g.put_u32(fb_off + 20, dumb_handle);
            g.put_u32(fb_off + 36, dumb_pitch);
        }
        assert_eq!(
            // SAFETY: `card` is live and `cb` points to `guest_lock`.
            unsafe { wc_hl_drm_ioctl(card, 1000, 300, IOCTL_MODE_ADDFB2, fb_off as u64, cb) },
            0
        );
        let fb_id = guest_lock.lock().unwrap().get_u32(fb_off);

        let mode_off = 512usize;
        let blob_off = 640usize;
        let mode_bytes = DrmModeInfo::new(64, 64, 60, true).to_bytes();
        {
            let mut g = guest_lock.lock().unwrap();
            g.put_bytes(mode_off, &mode_bytes);
            g.put_u64(blob_off, mode_off as u64);
            g.put_u32(blob_off + 8, mode_bytes.len() as u32);
            g.put_u32(blob_off + 12, 0);
        }
        assert_eq!(
            // SAFETY: `card` is live and `cb` points to `guest_lock`.
            unsafe {
                wc_hl_drm_ioctl(
                    card,
                    1000,
                    300,
                    IOCTL_MODE_CREATEPROPBLOB,
                    blob_off as u64,
                    cb,
                )
            },
            0
        );
        let mode_blob_id = guest_lock.lock().unwrap().get_u32(blob_off + 12);

        // Prepare a 3-round multi-iovec MODE_ATOMIC request in guest memory.
        let objs = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID];
        let count_props = [1u32, 2u32, 10u32];
        let props = [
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
            CRTC_ID as u64,
            1,
            mode_blob_id as u64,
            fb_id as u64,
            CRTC_ID as u64,
            0,
            0,
            64u64 << 16,
            64u64 << 16,
            0,
            0,
            64,
            64,
        ];
        let objs_off = 1024usize;
        let cp_off = 1152usize;
        let props_off = 1280usize;
        let vals_off = 1536usize;
        let atomic_off = 2048usize;
        {
            let mut g = guest_lock.lock().unwrap();
            for (i, &o) in objs.iter().enumerate() {
                g.put_u32(objs_off + i * 4, o);
            }
            for (i, &c) in count_props.iter().enumerate() {
                g.put_u32(cp_off + i * 4, c);
            }
            for (i, &p) in props.iter().enumerate() {
                g.put_u32(props_off + i * 4, p);
            }
            for (i, &v) in vals.iter().enumerate() {
                g.put_u64(vals_off + i * 8, v);
            }
            g.put_u32(atomic_off, DRM_MODE_ATOMIC_ALLOW_MODESET);
            g.put_u32(atomic_off + 4, objs.len() as u32);
            g.put_u64(atomic_off + 8, objs_off as u64);
            g.put_u64(atomic_off + 16, cp_off as u64);
            g.put_u64(atomic_off + 24, props_off as u64);
            g.put_u64(atomic_off + 32, vals_off as u64);
            g.put_u64(atomic_off + 40, 0);
            g.put_u64(atomic_off + 48, 0);
        }

        (dumb_handle, mmap_offset, atomic_off)
    }

    #[test]
    fn no_abba_deadlock_between_dumb_mmap_and_ioctl_local_mode() {
        use std::sync::{Barrier, mpsc};
        use std::time::Duration;

        let _guard = FFI_TEST_LOCK.lock().unwrap();
        let guest_lock = Box::new(Mutex::new(MockGuest::new()));
        let guest_ptr = SendGuestMutexPtr(&*guest_lock);

        let mut card: *mut Open = std::ptr::null_mut();
        // SAFETY: `card` is a valid writable out-pointer slot.
        assert_eq!(unsafe { wc_hl_drm_open_primary(1000, 300, &mut card) }, 0);
        assert_eq!(
            // SAFETY: `card` is live and `guest_lock` outlives the test threads.
            unsafe {
                wc_hl_drm_set_prime_exporter(
                    card,
                    Some(locked_mock_prime_export),
                    guest_ptr.0.cast_mut().cast(),
                )
            },
            0
        );

        let (dumb_handle, mmap_offset, atomic_off) = setup_atomic_dumb_state(card, &guest_lock);
        let export_off = 3072usize;
        {
            let mut g = guest_lock.lock().unwrap();
            g.put_u32(export_off, dumb_handle);
            g.put_u32(export_off + 4, 0);
            g.put_u32(export_off + 8, 0);
        }

        const ITERS: usize = 1000;
        let barrier = Arc::new(Barrier::new(2));
        let (done_tx, done_rx) = mpsc::channel();
        let card_send = SendOpenPtr(card);

        // Thread A: simulates `sys_mmap` holding `hl_mem_lock` -> `wc_hl_drm_dumb_mmap*`.
        let b_a = Arc::clone(&barrier);
        let tx_a = done_tx.clone();
        let t_a = std::thread::spawn(move || {
            let card_handle = card_send;
            let mem_lock = guest_ptr;
            b_a.wait();
            for _ in 0..ITERS {
                // SAFETY: `mem_lock.0` points to live `guest_lock` for the duration of this thread.
                let _hl_mem_guard = unsafe { &*mem_lock.0 }.lock().unwrap();
                let mut dinfo = WcHlDrmDumbInfo::default();
                let mut backing_fd = -1i32;
                // SAFETY: `card_handle.0` is live; outputs are disjoint and aligned.
                let rc_remote = unsafe {
                    wc_hl_drm_dumb_mmap(card_handle.0, mmap_offset, &mut dinfo, &mut backing_fd)
                };
                assert_eq!(rc_remote, -libc::ENOTCONN);
                // SAFETY: `card_handle.0` is live; `dinfo` is aligned and writable.
                let rc_local =
                    unsafe { wc_hl_drm_dumb_mmap_info(card_handle.0, mmap_offset, &mut dinfo) };
                assert_eq!(rc_local, 0);
                assert_eq!((dinfo.width, dinfo.height), (64, 64));
            }
            let _ = tx_a.send("thread_a");
        });

        // Thread B: simulates KMS thread calling `wc_hl_drm_ioctl` whose `read_guest` /
        // `write_guest` / `prime_export` callbacks acquire `hl_mem_lock`.
        let b_b = Arc::clone(&barrier);
        let tx_b = done_tx;
        let t_b = std::thread::spawn(move || {
            let card_handle = card_send;
            let mem_lock = guest_ptr;
            let cb = Callbacks {
                context: mem_lock.0.cast_mut().cast(),
                read: locked_mock_read,
                write: locked_mock_write,
                token: locked_mock_token,
                relay: mock_relay,
            };
            b_b.wait();
            for i in 0..ITERS {
                // SAFETY: `card_handle.0` is live and `cb` points to `guest_lock`.
                let rc = unsafe {
                    wc_hl_drm_ioctl(card_handle.0, 1000, 300, IOCTL_MODE_ATOMIC, atomic_off as u64, cb)
                };
                assert_eq!(rc, 0);
                if i % 8 == 0 {
                    // Also exercise deferred `PRIME_HANDLE_TO_FD` export callback under contention.
                    // SAFETY: `card_handle.0` is live and `cb` points to `guest_lock`.
                    let erc = unsafe {
                        wc_hl_drm_ioctl(
                            card_handle.0,
                            1000,
                            300,
                            IOCTL_PRIME_HANDLE_TO_FD,
                            export_off as u64,
                            cb,
                        )
                    };
                    assert_eq!(erc, 0);
                }
            }
            let _ = tx_b.send("thread_b");
        });

        let timeout = Duration::from_secs(15);
        for _ in 0..2 {
            done_rx
                .recv_timeout(timeout)
                .expect("AB-BA deadlock detected in local-mode wc_hl_drm_ioctl / wc_hl_drm_dumb_mmap*");
        }
        t_a.join().unwrap();
        t_b.join().unwrap();

        // SAFETY: both worker threads joined; `card` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(card) };
    }

    #[test]
    fn no_abba_deadlock_between_dumb_mmap_and_ioctl_remote_mode() {
        use std::ffi::CString;
        use std::sync::{Barrier, mpsc};
        use std::time::{Duration, SystemTime, UNIX_EPOCH};
        use wc_hl_container::daemon::ContainerDaemon;

        let _guard = FFI_TEST_LOCK.lock().unwrap();

        struct DisconnectGuard;
        impl Drop for DisconnectGuard {
            fn drop(&mut self) {
                crate::container::wc_hl_container_disconnect();
            }
        }
        let _disc = DisconnectGuard;

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let sock_path = std::env::temp_dir().join(format!(
            "wc-hl-abba-drm-{}-{nanos}.sock",
            std::process::id()
        ));
        let daemon = ContainerDaemon::spawn("abba-drm".into(), sock_path.clone()).unwrap();
        let c_sock = CString::new(sock_path.to_str().unwrap()).unwrap();
        // SAFETY: `c_sock` is a valid NUL-terminated CString.
        assert_eq!(unsafe { crate::container::wc_hl_container_connect(c_sock.as_ptr()) }, 1);

        let guest_lock = Box::new(Mutex::new(MockGuest::new()));
        let guest_ptr = SendGuestMutexPtr(&*guest_lock);

        let mut card: *mut Open = std::ptr::null_mut();
        // SAFETY: `card` is a valid writable out-pointer slot.
        assert_eq!(unsafe { wc_hl_drm_open_primary(0, 300, &mut card) }, 0);
        // SAFETY: `card` is a live remote DRM handle.
        let xfer = unsafe { wc_hl_drm_export_transfer_fd(card) };
        assert!(xfer >= 0);
        let mut fh = 0u64;
        assert_eq!(
            // SAFETY: `xfer` is open and `fh` is aligned and writable.
            unsafe {
                crate::container::wc_hl_dev_probe_transfer_fd(
                    xfer,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut fh,
                )
            },
            1
        );
        let (_dumb_handle, mmap_offset, atomic_off) = setup_atomic_dumb_state(card, &guest_lock);

        // Keep `xfer` open so the two worker-thread connections prove possession
        // via `wc_hl_drm_attach_fd` (since `TEST_CLIENT` is thread-local).
        // SAFETY: `card` is a live remote DRM handle.
        assert_eq!(unsafe { wc_hl_drm_transfer_ref(card, 1) }, 0);
        // SAFETY: `card` is a live remote DRM handle.
        assert_eq!(unsafe { wc_hl_drm_transfer_ref(card, 1) }, 0);

        const ITERS: usize = 1000;
        let barrier = Arc::new(Barrier::new(2));
        let (done_tx, done_rx) = mpsc::channel();
        let card_send = SendOpenPtr(card);
        let sock_a = sock_path.clone();
        let sock_b = sock_path;

        // Thread A: exact live `gnome-shell` main thread stack:
        // `sys_mmap` (holds `hl_mem_lock`) -> `hl_wc_drm_mmap` -> `wc_hl_drm_dumb_mmap`.
        let b_a = Arc::clone(&barrier);
        let tx_a = done_tx.clone();
        let t_a = std::thread::spawn(move || {
            let _t_disc = DisconnectGuard;
            let cs = CString::new(sock_a.to_str().unwrap()).unwrap();
            // SAFETY: `cs` is a valid NUL-terminated CString.
            assert_eq!(unsafe { crate::container::wc_hl_container_connect(cs.as_ptr()) }, 1);
            // Under `#[cfg(test)]`, `TEST_CLIENT` is thread-local so each thread opens
            // its own daemon connection; attach `fh` on this connection with `xfer` proof.
            let mut attached: *mut Open = std::ptr::null_mut();
            let mut wake_fd = -1i32;
            let mut xfer_fd = -1i32;
            assert_eq!(
                // SAFETY: all out pointers are disjoint, aligned, and writable; `xfer` stays open until join.
                unsafe {
                    wc_hl_drm_attach_fd(
                        fh,
                        xfer,
                        &mut attached,
                        std::ptr::null_mut(),
                        &mut wake_fd,
                        &mut xfer_fd,
                    )
                },
                0
            );
            // SAFETY: `wake_fd` and `xfer_fd` are caller-owned descriptors returned above.
            unsafe {
                libc::close(wake_fd);
                libc::close(xfer_fd);
            }
            let card_handle = card_send;
            let mem_lock = guest_ptr;
            b_a.wait();
            for _ in 0..ITERS {
                // SAFETY: `mem_lock.0` points to live `guest_lock` for the duration of this thread.
                let _hl_mem_guard = unsafe { &*mem_lock.0 }.lock().unwrap();
                let mut dinfo = WcHlDrmDumbInfo::default();
                let mut backing_fd = -1i32;
                // SAFETY: `card_handle.0` is live; outputs are disjoint and aligned.
                let rc = unsafe {
                    wc_hl_drm_dumb_mmap(card_handle.0, mmap_offset, &mut dinfo, &mut backing_fd)
                };
                assert_eq!(rc, 0);
                assert_eq!((dinfo.width, dinfo.height, dinfo.has_backing), (64, 64, 1));
                assert!(backing_fd >= 0);
                // SAFETY: `backing_fd` is caller-owned from `wc_hl_drm_dumb_mmap`.
                unsafe { libc::close(backing_fd) };
            }
            // SAFETY: `attached` is uniquely owned by this thread and released once.
            unsafe { wc_hl_drm_release(attached) };
            let _ = tx_a.send("thread_a");
        });

        // Thread B: exact live `gnome-shell` KMS thread stack:
        // `sys_ioctl` -> `drm_ioctl` -> `wc_hl_drm_ioctl` -> `read_guest`/`write_guest` (`hl_mem_lock`).
        let b_b = Arc::clone(&barrier);
        let tx_b = done_tx;
        let t_b = std::thread::spawn(move || {
            let _t_disc = DisconnectGuard;
            let cs = CString::new(sock_b.to_str().unwrap()).unwrap();
            // SAFETY: `cs` is a valid NUL-terminated CString.
            assert_eq!(unsafe { crate::container::wc_hl_container_connect(cs.as_ptr()) }, 1);
            let mut attached: *mut Open = std::ptr::null_mut();
            let mut wake_fd = -1i32;
            let mut xfer_fd = -1i32;
            assert_eq!(
                // SAFETY: all out pointers are disjoint, aligned, and writable; `xfer` stays open until join.
                unsafe {
                    wc_hl_drm_attach_fd(
                        fh,
                        xfer,
                        &mut attached,
                        std::ptr::null_mut(),
                        &mut wake_fd,
                        &mut xfer_fd,
                    )
                },
                0
            );
            // SAFETY: `wake_fd` and `xfer_fd` are caller-owned descriptors returned above.
            unsafe {
                libc::close(wake_fd);
                libc::close(xfer_fd);
            }
            let card_handle = card_send;
            let mem_lock = guest_ptr;
            let cb = Callbacks {
                context: mem_lock.0.cast_mut().cast(),
                read: locked_mock_read,
                write: locked_mock_write,
                token: locked_mock_token,
                relay: mock_relay,
            };
            b_b.wait();
            for _ in 0..ITERS {
                // SAFETY: `card_handle.0` is live and `cb` points to `guest_lock`.
                let rc = unsafe {
                    wc_hl_drm_ioctl(card_handle.0, 0, 300, IOCTL_MODE_ATOMIC, atomic_off as u64, cb)
                };
                assert_eq!(rc, 0);
            }
            // SAFETY: `attached` is uniquely owned by this thread and released once.
            unsafe { wc_hl_drm_release(attached) };
            let _ = tx_b.send("thread_b");
        });

        let timeout = Duration::from_secs(20);
        for _ in 0..2 {
            done_rx
                .recv_timeout(timeout)
                .expect("AB-BA deadlock detected in remote-mode wc_hl_drm_ioctl / wc_hl_drm_dumb_mmap");
        }
        t_a.join().unwrap();
        t_b.join().unwrap();
        // SAFETY: both worker threads joined; `xfer` is caller-owned and closed once.
        unsafe { libc::close(xfer) };

        // SAFETY: both worker threads joined; `card` is uniquely owned and released once.
        unsafe { wc_hl_drm_release(card) };
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 0);
        drop(daemon);
    }

    #[test]
    fn p1_1_p1_2_drm_and_evdev_attach_fd_reject_unauth_and_preserve_retransfer() {
        use std::ffi::CString;
        use wc_hl_container::daemon::ContainerDaemon;

        struct DisconnectGuard;
        impl Drop for DisconnectGuard {
            fn drop(&mut self) {
                crate::container::wc_hl_container_disconnect();
            }
        }

        let _guard = FFI_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!(
            "wc-hl-drm-retransfer-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sock_path = dir.join("mgr.sock");
        let daemon = ContainerDaemon::spawn("retransfer".into(), sock_path.clone()).unwrap();

        let _disc = DisconnectGuard;
        let c_sock = CString::new(sock_path.to_str().unwrap()).unwrap();
        // SAFETY: valid NUL-terminated CString.
        assert_eq!(
            unsafe { crate::container::wc_hl_container_connect(c_sock.as_ptr()) },
            1
        );

        // Connection 1 (logind): open DRM primary + evdev keyboard and export transfer FDs.
        let mut card1: *mut Open = std::ptr::null_mut();
        // SAFETY: valid writable output slot.
        assert_eq!(unsafe { wc_hl_drm_open_primary(0, 100, &mut card1) }, 0);
        // SAFETY: `card1` is live.
        let xfer1 = unsafe { wc_hl_drm_export_transfer_fd(card1) };
        assert!(xfer1 >= 0);
        let mut fh = 0u64;
        assert_eq!(
            // SAFETY: `xfer1` is open and `fh` is writable.
            unsafe {
                crate::container::wc_hl_dev_probe_transfer_fd(
                    xfer1,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    &mut fh,
                )
            },
            1
        );
        // SAFETY: `card1` is live.
        assert_eq!(unsafe { wc_hl_drm_transfer_ref(card1, 1) }, 0);

        let mut ev_id = 0u64;
        let mut ev_wake1 = -1i32;
        let mut ev_xfer1 = -1i32;
        assert_eq!(
            // SAFETY: valid disjoint output slots.
            unsafe {
                crate::container::wc_hl_evdev_open(0, &mut ev_id, &mut ev_wake1, &mut ev_xfer1)
            },
            0
        );
        assert_eq!(crate::container::wc_hl_evdev_transfer_ref(ev_id, 1), 0);

        // Connection 2 (compositor on separate thread): unauth attach without transfer_fd
        // fails with -EPERM even while transfer_ref(+1) is active, while attach_fd succeeds
        // and produces a locally dup'd out_transfer_fd usable for re-transfer to Connection 3!
        let sock2 = sock_path.clone();
        let sock3 = sock_path;
        let (re_drm_xfer, re_ev_xfer) = std::thread::spawn(move || {
            let _d2 = DisconnectGuard;
            let cs = CString::new(sock2.to_str().unwrap()).unwrap();
            // SAFETY: valid NUL-terminated CString.
            assert_eq!(
                unsafe { crate::container::wc_hl_container_connect(cs.as_ptr()) },
                1
            );

            // Unauthenticated cross-connection attach MUST fail with -EPERM!
            let mut bad_card: *mut Open = std::ptr::null_mut();
            let mut bad_w = -1i32;
            let mut bad_x = -1i32;
            assert_eq!(
                // SAFETY: disjoint writable outputs.
                unsafe {
                    wc_hl_drm_attach(fh, &mut bad_card, std::ptr::null_mut(), &mut bad_w, &mut bad_x)
                },
                -libc::EPERM
            );
            let mut bad_ek = 0u8;
            assert_eq!(
                // SAFETY: disjoint writable outputs.
                unsafe {
                    crate::container::wc_hl_evdev_attach(ev_id, &mut bad_ek, &mut bad_w, &mut bad_x)
                },
                -libc::EPERM
            );

            // Authenticated attach_fd succeeds and returns a valid locally dup'd xfer fd.
            let mut card2: *mut Open = std::ptr::null_mut();
            let mut is_prim = 0i32;
            let mut wake2 = -1i32;
            let mut xfer2 = -1i32;
            assert_eq!(
                // SAFETY: disjoint writable outputs and live `xfer1`.
                unsafe {
                    wc_hl_drm_attach_fd(fh, xfer1, &mut card2, &mut is_prim, &mut wake2, &mut xfer2)
                },
                0
            );
            assert_eq!(is_prim, 1);
            assert!(wake2 >= 0 && xfer2 >= 0);
            // Export from RemoteState.transfer_fd also succeeds for re-transfer!
            // SAFETY: `card2` is live.
            let re_drm = unsafe { wc_hl_drm_export_transfer_fd(card2) };
            assert!(re_drm >= 0);
            // SAFETY: caller-owned descriptors.
            unsafe {
                libc::close(wake2);
                libc::close(xfer2);
                wc_hl_drm_release(card2);
            }

            let mut ev_k2 = 99u8;
            let mut ev_w2 = -1i32;
            let mut ev_x2 = -1i32;
            assert_eq!(
                // SAFETY: disjoint writable outputs and live `ev_xfer1`.
                unsafe {
                    crate::container::wc_hl_evdev_attach_fd(
                        ev_id, ev_xfer1, &mut ev_k2, &mut ev_w2, &mut ev_x2,
                    )
                },
                0
            );
            assert_eq!(ev_k2, 0);
            assert!(ev_w2 >= 0 && ev_x2 >= 0);
            // SAFETY: caller-owned wake fd.
            unsafe { libc::close(ev_w2) };
            assert_eq!(crate::container::wc_hl_evdev_close(ev_id), 0);
            (re_drm, ev_x2)
        })
        .join()
        .unwrap();

        // Connection 3: re-transfer using the locally dup'd transfer FDs from Connection 2!
        std::thread::spawn(move || {
            let _d3 = DisconnectGuard;
            let cs = CString::new(sock3.to_str().unwrap()).unwrap();
            // SAFETY: valid NUL-terminated CString.
            assert_eq!(
                unsafe { crate::container::wc_hl_container_connect(cs.as_ptr()) },
                1
            );
            let mut card3: *mut Open = std::ptr::null_mut();
            let mut is_prim3 = 0i32;
            let mut wake3 = -1i32;
            let mut xfer3 = -1i32;
            assert_eq!(
                // SAFETY: disjoint outputs and live `re_drm_xfer`.
                unsafe {
                    wc_hl_drm_attach_fd(
                        fh, re_drm_xfer, &mut card3, &mut is_prim3, &mut wake3, &mut xfer3,
                    )
                },
                0
            );
            assert_eq!(is_prim3, 1);
            assert!(wake3 >= 0 && xfer3 >= 0);
            // SAFETY: caller-owned descriptors and unique handle.
            unsafe {
                libc::close(wake3);
                libc::close(xfer3);
                libc::close(re_drm_xfer);
                wc_hl_drm_release(card3);
            }

            let mut ev_k3 = 99u8;
            let mut ev_w3 = -1i32;
            let mut ev_x3 = -1i32;
            assert_eq!(
                // SAFETY: disjoint outputs and live `re_ev_xfer`.
                unsafe {
                    crate::container::wc_hl_evdev_attach_fd(
                        ev_id, re_ev_xfer, &mut ev_k3, &mut ev_w3, &mut ev_x3,
                    )
                },
                0
            );
            assert_eq!(ev_k3, 0);
            assert!(ev_w3 >= 0 && ev_x3 >= 0);
            // SAFETY: caller-owned descriptors.
            unsafe {
                libc::close(ev_w3);
                libc::close(ev_x3);
                libc::close(re_ev_xfer);
            }
            assert_eq!(crate::container::wc_hl_evdev_close(ev_id), 0);
        })
        .join()
        .unwrap();

        // Clean up Connection 1.
        // SAFETY: caller-owned descriptors and unique handle.
        unsafe {
            libc::close(xfer1);
            libc::close(ev_wake1);
            libc::close(ev_xfer1);
            wc_hl_drm_release(card1);
        }
        assert_eq!(crate::container::wc_hl_evdev_close(ev_id), 0);
        assert_eq!(daemon.drm().lock().unwrap().open_count(), 0);
        assert_eq!(daemon.evdev().lock().unwrap().open_count(), 0);
        drop(daemon);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
