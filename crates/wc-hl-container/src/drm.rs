//! Cross-box virtual DRM/KMS broker (`DrmBroker`) and `SCM_RIGHTS` device
//! transfer tokens (`DevTransferHeader`) for `wc-hl-manager`.
//!
//! Hosts one container-wide [`SharedDrm`] + [`DrmNode`] inside `wc-hl-manager`
//! so `/dev/dri/card0` (primary KMS node) and `/dev/dri/renderD128` (render
//! node) share GEM/PRIME object space, DRM master ownership, virtual KMS state,
//! dumb-buffer backings, and scanout commits across separate Hyper Linux (`hl`)
//! processes.
//!
//! When `systemd-logind` transfers an open `/dev/dri/card0` descriptor to
//! `gnome-shell` or `kwin_wayland` over D-Bus via `SCM_RIGHTS`, it sends the
//! 4096-byte unlinked [`DevTransferHeader`] token file (`transfer_fd`). The
//! receiving `hl` box probes `DEV_TRANSFER_MAGIC` and calls `OP_DRM_ATTACH` to
//! attach to the exact same `fh` (preserving DRM master ownership and sharing
//! refcount + event wake pipe).

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dwsl_drm::cuse::{Device, InHeader, IoVec, IoctlIn, IoctlReply, OpenIn};
use dwsl_drm::drm::{
    DRM_GEM_CLOSE, DRM_PRIME_FD_TO_HANDLE, DrmNode, DrmNodeKind, FdResolver, PrimeExporter,
    SharedDrm, ioc_nr,
};
use dwsl_drm::kms::{
    DRM_MODE_CLOSEFB, DRM_MODE_DESTROY_DUMB, DRM_MODE_RMFB, DrmModeInfo, EventNotifier,
    GemBacking, GemObject, KmsCommitSink, KmsConfig,
};
use dwsl_drm::token_wire::Token;

/// Magic value stored at offset 0 of every 4096-byte `FD_DEVICE` `SCM_RIGHTS`
/// transfer token file (`"WCDEV001"`).
pub const DEV_TRANSFER_MAGIC: u64 = 0x5743_4445_5630_3031;

/// Fixed byte length of every `DevTransferHeader` unlinked backing file.
pub const DEV_TRANSFER_PAGE_LEN: usize = 4096;

/// Linux character device major/minor numbers for `/dev/dri/card0` and
/// `/dev/dri/renderD128`.
pub const DRM_MAJOR: u32 = 226;
pub const DRM_PRIMARY_MINOR: u32 = 0;
pub const DRM_RENDER_MINOR: u32 = 128;

/// Device identity tag stored in [`DevTransferHeader::kind`].
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DevTransferKind {
    DrmPrimary = 1,
    DrmRender = 2,
    EvdevKeyboard = 3,
    EvdevPointer = 4,
}

impl DevTransferKind {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::DrmPrimary),
            2 => Some(Self::DrmRender),
            3 => Some(Self::EvdevKeyboard),
            4 => Some(Self::EvdevPointer),
            _ => None,
        }
    }
}

/// 32-byte header stored at offset 0 of an unlinked 4096-byte `0600` regular
/// file passed over `AF_UNIX` `SCM_RIGHTS` to transfer virtual DRM or evdev
/// open file descriptions across separate `hl` processes.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DevTransferHeader {
    pub magic: u64,
    pub kind: u8,
    pub _pad: [u8; 3],
    pub dev_major: u32,
    pub dev_minor: u32,
    pub _pad2: u32,
    pub handle_id: u64,
}

const _: () = assert!(std::mem::size_of::<DevTransferHeader>() == 32);

impl DevTransferHeader {
    pub fn new(kind: DevTransferKind, dev_major: u32, dev_minor: u32, handle_id: u64) -> Self {
        Self {
            magic: DEV_TRANSFER_MAGIC,
            kind: kind as u8,
            _pad: [0; 3],
            dev_major,
            dev_minor,
            _pad2: 0,
            handle_id,
        }
    }

    pub fn transfer_kind(&self) -> Option<DevTransferKind> {
        DevTransferKind::from_u8(self.kind)
    }

    pub fn to_bytes(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&self.magic.to_le_bytes());
        out[8] = self.kind;
        out[9..12].copy_from_slice(&self._pad);
        out[12..16].copy_from_slice(&self.dev_major.to_le_bytes());
        out[16..20].copy_from_slice(&self.dev_minor.to_le_bytes());
        out[20..24].copy_from_slice(&self._pad2.to_le_bytes());
        out[24..32].copy_from_slice(&self.handle_id.to_le_bytes());
        out
    }

    pub fn from_bytes(b: &[u8]) -> Option<Self> {
        if b.len() < 32 {
            return None;
        }
        let magic = u64::from_le_bytes(b[0..8].try_into().ok()?);
        let kind = b[8];
        let _pad = [b[9], b[10], b[11]];
        let dev_major = u32::from_le_bytes(b[12..16].try_into().ok()?);
        let dev_minor = u32::from_le_bytes(b[16..20].try_into().ok()?);
        let _pad2 = u32::from_le_bytes(b[20..24].try_into().ok()?);
        let handle_id = u64::from_le_bytes(b[24..32].try_into().ok()?);
        Some(Self {
            magic,
            kind,
            _pad,
            dev_major,
            dev_minor,
            _pad2,
            handle_id,
        })
    }
}

/// Set `O_NONBLOCK` and `FD_CLOEXEC` on a freshly created host fd.
pub(crate) fn set_nonblock_cloexec(fd: RawFd) -> io::Result<()> {
    // SAFETY: valid freshly created fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a non-blocking, close-on-exec host pipe `(read_fd, write_fd)`.
pub(crate) fn create_nonblock_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1i32; 2];
    // SAFETY: valid 2-element array for pipe(2).
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: pipe returned two owned valid fds.
    let rfd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wfd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    set_nonblock_cloexec(rfd.as_raw_fd())?;
    set_nonblock_cloexec(wfd.as_raw_fd())?;
    Ok((rfd, wfd))
}

/// Create an unlinked `0600` regular file sized to `size` bytes with `FD_CLOEXEC`.
pub(crate) fn create_unlinked_file(template_with_nul: &[u8], size: u64) -> io::Result<OwnedFd> {
    let mut tmpl = template_with_nul.to_vec();
    // SAFETY: writable NUL-terminated template for mkstemp(3).
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr().cast()) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // Unlink immediately so no leftover file survives a crash.
    unsafe {
        libc::unlink(tmpl.as_ptr().cast());
    }
    // SAFETY: mkstemp returned an owned valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if fd_flags >= 0 {
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
    }
    let off_size = libc::off_t::try_from(size)
        .map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    if unsafe { libc::ftruncate(fd.as_raw_fd(), off_size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Write `data` at `offset` in `fd` using `pwrite(2)` without modifying the
/// file offset.
pub(crate) fn pwrite_all(fd: RawFd, data: &[u8], offset: u64) -> io::Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        let off = libc::off_t::try_from(offset + written as u64)
            .map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
        let n = unsafe {
            libc::pwrite(
                fd,
                data[written..].as_ptr().cast(),
                data.len() - written,
                off,
            )
        };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short pwrite"));
        }
        written += n as usize;
    }
    Ok(())
}

/// Best-effort non-blocking write of 1 wake byte to a pipe write end.
pub(crate) fn signal_wake_pipe(wfd: RawFd) {
    let byte = [1u8];
    // SAFETY: non-blocking best-effort wake byte; EAGAIN means already armed.
    unsafe {
        libc::write(wfd, byte.as_ptr().cast(), 1);
    }
}

/// Best-effort non-blocking drain of all bytes from a pipe read end.
pub(crate) fn drain_wake_pipe(rfd: RawFd) {
    let mut buf = [0u8; 64];
    loop {
        // SAFETY: non-blocking read into stack buffer.
        let n = unsafe { libc::read(rfd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
    }
}

/// Create an unlinked 4096-byte `0600` regular file stamped with a
/// [`DevTransferHeader`] at offset 0.
pub fn create_transfer_fd(
    kind: DevTransferKind,
    dev_major: u32,
    dev_minor: u32,
    handle_id: u64,
) -> io::Result<OwnedFd> {
    let fd = create_unlinked_file(b"/tmp/wc-hl-dev-XXXXXX\0", DEV_TRANSFER_PAGE_LEN as u64)?;
    let hdr = DevTransferHeader::new(kind, dev_major, dev_minor, handle_id);
    pwrite_all(fd.as_raw_fd(), &hdr.to_bytes(), 0)?;
    Ok(fd)
}

/// Probe an arbitrary host fd received over `SCM_RIGHTS`.
///
/// Returns `Some(DevTransferHeader)` if `raw_fd` is a 4096-byte regular file
/// with [`DEV_TRANSFER_MAGIC`], a valid [`DevTransferKind`], and non-zero
/// `handle_id`.
pub fn probe_transfer_fd(raw_fd: RawFd) -> Option<DevTransferHeader> {
    if raw_fd < 0 {
        return None;
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return None;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_size != DEV_TRANSFER_PAGE_LEN as libc::off_t
    {
        return None;
    }
    let mut buf = [0u8; 32];
    let mut read_so_far = 0usize;
    while read_so_far < buf.len() {
        let n = unsafe {
            libc::pread(
                raw_fd,
                buf[read_so_far..].as_mut_ptr().cast(),
                buf.len() - read_so_far,
                read_so_far as libc::off_t,
            )
        };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if n == 0 {
            return None;
        }
        read_so_far += n as usize;
    }
    let hdr = DevTransferHeader::from_bytes(&buf)?;
    if hdr.magic != DEV_TRANSFER_MAGIC || hdr.transfer_kind().is_none() || hdr.handle_id == 0 {
        return None;
    }
    Some(hdr)
}

/// Encode [`DrmNodeKind`] for wire protocol (`0 = render, 1 = primary`).
pub fn drm_kind_to_u8(kind: DrmNodeKind) -> u8 {
    match kind {
        DrmNodeKind::Render => 0,
        DrmNodeKind::Primary => 1,
    }
}

/// Decode [`DrmNodeKind`] from wire protocol (`0 = render, 1 = primary`).
pub fn drm_kind_from_u8(v: u8) -> Result<DrmNodeKind, i32> {
    match v {
        0 => Ok(DrmNodeKind::Render),
        1 => Ok(DrmNodeKind::Primary),
        _ => Err(-libc::EINVAL),
    }
}

/// Metadata + exported host fd produced by `DRM_IOCTL_PRIME_HANDLE_TO_FD`.
#[derive(Debug)]
pub struct PrimeExportInfo {
    pub fd: OwnedFd,
    pub is_dumb: bool,
    pub flags: u32,
    pub gem_id: u64,
    pub dumb_size: u64,
    pub token_bytes: Vec<u8>,
}

/// Outcome of one `OP_DRM_IOCTL` step.
#[derive(Debug)]
pub enum DrmIoctlReply {
    Done {
        result: i32,
        out_data: Vec<u8>,
    },
    Retry {
        input: Vec<IoVec>,
        output: Vec<IoVec>,
    },
    PrimeExportDone {
        result: i32,
        out_data: Vec<u8>,
        export: PrimeExportInfo,
    },
}

/// Geometry + host backing fd returned by `OP_DRM_DUMB_MMAP`.
#[derive(Debug)]
pub struct DrmDumbMmapInfo {
    pub gem_id: u64,
    pub width: u32,
    pub height: u32,
    pub bpp: u32,
    pub pitch: u32,
    pub size: u64,
    pub mmap_offset: u64,
    pub backing_fd: OwnedFd,
}

/// Maximum duration an unattached in-flight `SCM_RIGHTS` transfer keeps a
/// closed DRM handle alive before reaping.
const INFLIGHT_TTL: Duration = Duration::from_secs(30);

/// Upper bound on concurrent in-flight transfer refs per DRM handle.
const MAX_INFLIGHT_PER_HANDLE: usize = 1024;

/// Per-open DRM file description tracked across boxes by [`DrmBroker`].
pub struct DrmOpenEntry {
    pub fh: u64,
    pub kind: DrmNodeKind,
    pub refs: usize,
    in_flight: Vec<Instant>,
    wake_rfd: OwnedFd,
    wake_wfd: OwnedFd,
    transfer_fd: OwnedFd,
}

struct PipeEventNotifier {
    wake_pipes: Arc<Mutex<HashMap<u64, RawFd>>>,
}

impl EventNotifier for PipeEventNotifier {
    fn on_events_ready(&self, fh: u64) {
        let Ok(pipes) = self.wake_pipes.lock() else {
            return;
        };
        if let Some(&wfd) = pipes.get(&fh)
            && wfd >= 0
        {
            signal_wake_pipe(wfd);
        }
    }
}

#[derive(Default)]
struct BackingStore {
    prime_fds: HashMap<[u8; 16], OwnedFd>,
    prime_gem_ids: HashMap<[u8; 16], u64>,
    dumb_backings: HashMap<u64, OwnedFd>,
}

impl BackingStore {
    fn ensure_dumb_backing(&mut self, gem_id: u64, size: u64) -> Result<OwnedFd, i32> {
        if let Some(existing) = self.dumb_backings.get(&gem_id) {
            return existing
                .try_clone()
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE));
        }
        let alloc_size = size.max(4096);
        let fd = create_unlinked_file(b"/tmp/wc-hl-dumb-XXXXXX\0", alloc_size)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOMEM))?;
        let cloned = fd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        self.dumb_backings.insert(gem_id, fd);
        Ok(cloned)
    }

    fn create_fallback_prime_fd(token: &Token, encoded: &[u8]) -> Result<OwnedFd, i32> {
        let min_len = if token.record.is_empty() {
            encoded.len() as u64
        } else {
            8192
        };
        let file_size = token.size.max(min_len);
        let fd = create_unlinked_file(b"/tmp/wc-hl-prime-XXXXXX\0", file_size)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::ENOMEM))?;
        pwrite_all(fd.as_raw_fd(), encoded, 0)
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EIO))?;
        Ok(fd)
    }

    fn export_prime_fd(&self, token: &Token, encoded: &[u8]) -> Result<OwnedFd, i32> {
        if let Some(existing) = self.prime_fds.get(&token.nonce) {
            return existing
                .try_clone()
                .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE));
        }
        Self::create_fallback_prime_fd(token, encoded)
    }
}

struct RpcFdResolver {
    pending_token: Arc<Mutex<Option<Token>>>,
}

impl FdResolver for RpcFdResolver {
    fn token(&self, _pid: u32, _fd: i32) -> Result<Token, i32> {
        self.pending_token
            .lock()
            .map_err(|_| libc::EIO)?
            .clone()
            .ok_or(libc::EBADF)
    }
}

struct RpcPrimeExporter {
    backings: Arc<Mutex<BackingStore>>,
    pending_export: Arc<Mutex<Option<PrimeExportInfo>>>,
}

impl PrimeExporter for RpcPrimeExporter {
    fn export_fd(&self, _pid: u32, obj: &GemObject, flags: u32) -> Result<i32, i32> {
        let mut backings = self.backings.lock().map_err(|_| libc::EIO)?;
        let export = match &obj.backing {
            GemBacking::Prime(token) => {
                let token_bytes = token.encode();
                let fd = backings
                    .export_prime_fd(token, &token_bytes)
                    .map_err(|e| e.abs())?;
                PrimeExportInfo {
                    fd,
                    is_dumb: false,
                    flags,
                    gem_id: obj.gem_id,
                    dumb_size: token.size,
                    token_bytes,
                }
            }
            GemBacking::Dumb(info) => {
                let fd = backings
                    .ensure_dumb_backing(info.gem_id, info.size)
                    .map_err(|e| e.abs())?;
                PrimeExportInfo {
                    fd,
                    is_dumb: true,
                    flags,
                    gem_id: info.gem_id,
                    dumb_size: info.size,
                    token_bytes: Vec::new(),
                }
            }
        };
        drop(backings);
        *self.pending_export.lock().map_err(|_| libc::EIO)? = Some(export);
        // Sentinel fd 0; the client overwrites bytes 8..12 with its installed guest fd.
        Ok(0)
    }
}

/// Container-wide virtual DRM/KMS broker hosted inside `wc-hl-manager`.
pub struct DrmBroker {
    shared: SharedDrm,
    node: DrmNode<RpcFdResolver>,
    opens: BTreeMap<u64, DrmOpenEntry>,
    wake_pipes: Arc<Mutex<HashMap<u64, RawFd>>>,
    backings: Arc<Mutex<BackingStore>>,
    resolver_token: Arc<Mutex<Option<Token>>>,
    pending_export: Arc<Mutex<Option<PrimeExportInfo>>>,
}

impl Default for DrmBroker {
    fn default() -> Self {
        Self::new()
    }
}

impl DrmBroker {
    pub fn new() -> Self {
        Self::with_config(KmsConfig::default())
    }

    pub fn with_config(config: KmsConfig) -> Self {
        let shared = SharedDrm::with_config(config);
        let wake_pipes = Arc::new(Mutex::new(HashMap::new()));
        shared.set_event_notifier(Some(Arc::new(PipeEventNotifier {
            wake_pipes: Arc::clone(&wake_pipes),
        })));
        let resolver_token = Arc::new(Mutex::new(None));
        let backings = Arc::new(Mutex::new(BackingStore::default()));
        let pending_export = Arc::new(Mutex::new(None));

        let mut node = DrmNode::with_shared(
            shared.clone(),
            DrmNodeKind::Render,
            RpcFdResolver {
                pending_token: Arc::clone(&resolver_token),
            },
        );
        node.set_prime_exporter(Arc::new(RpcPrimeExporter {
            backings: Arc::clone(&backings),
            pending_export: Arc::clone(&pending_export),
        }));

        Self {
            shared,
            node,
            opens: BTreeMap::new(),
            wake_pipes,
            backings,
            resolver_token,
            pending_export,
        }
    }

    /// Return a handle to the underlying [`SharedDrm`].
    pub fn shared(&self) -> SharedDrm {
        self.shared.clone()
    }

    /// Install or clear the KMS scanout commit sink (used by `kms_presenter`).
    ///
    /// Note: [`KmsCommitSink::on_commit`] may fire synchronously during
    /// [`Self::ioctl`] while the caller holds the outer `DrmBroker` mutex, so
    /// implementations must signal a wake pipe / separate queue rather than
    /// re-locking `DrmBroker`.
    pub fn set_commit_sink(&self, sink: Option<Arc<dyn KmsCommitSink>>) {
        self.shared.set_commit_sink(sink);
    }

    /// Replace the advertised virtual connector display modes (e.g. on host
    /// window resize).
    pub fn set_modes(&self, modes: Vec<DrmModeInfo>) {
        self.shared.set_modes(modes);
    }

    /// Duplicate the retained native host PRIME token fd for `nonce`, if any.
    pub fn prime_fd_by_nonce(&self, nonce: &[u8; 16]) -> Option<OwnedFd> {
        let backings = self.backings.lock().ok()?;
        backings.prime_fds.get(nonce)?.try_clone().ok()
    }

    /// Duplicate the host backing fd for a live dumb buffer `gem_id`, if one
    /// has been allocated (via `OP_DRM_DUMB_MMAP` or `PRIME_HANDLE_TO_FD`).
    pub fn dumb_backing_fd(&self, gem_id: u64) -> Option<OwnedFd> {
        self.shared.dumb_buffer_by_gem_id(gem_id)?;
        let backings = self.backings.lock().ok()?;
        backings.dumb_backings.get(&gem_id)?.try_clone().ok()
    }

    /// Currently active DRM master file handle on `/dev/dri/card0`, if any.
    pub fn active_master(&self) -> Option<u64> {
        self.shared.active_master()
    }

    /// Whether `fh` currently holds DRM master.
    pub fn is_master(&self, fh: u64) -> bool {
        self.shared.is_master(fh)
    }

    /// Number of currently open DRM file descriptions.
    pub fn open_count(&self) -> usize {
        self.opens.len()
    }

    /// Current cross-box attachment refcount for `fh`.
    pub fn refs_for(&self, fh: u64) -> Option<usize> {
        self.opens.get(&fh).map(|e| e.refs)
    }

    fn release_entry(&mut self, fh: u64) {
        if let Ok(mut pipes) = self.wake_pipes.lock() {
            pipes.remove(&fh);
        }
        self.opens.remove(&fh);
        self.node.release(fh);
        self.prune_dead_backings();
    }

    fn reap_expired_inflight_at(&mut self, now: Instant) {
        let mut dead = Vec::new();
        for (&fh, entry) in &mut self.opens {
            if !entry.in_flight.is_empty() {
                entry.in_flight.retain(|&deadline| deadline > now);
                if entry.refs == 0 && entry.in_flight.is_empty() {
                    dead.push(fh);
                }
            }
        }
        for fh in dead {
            self.release_entry(fh);
        }
    }

    /// Reap any expired in-flight `SCM_RIGHTS` transfer references, releasing
    /// handles whose `refs` have already reached 0.
    pub fn reap_expired_inflight(&mut self) {
        self.reap_expired_inflight_at(Instant::now());
    }

    /// Record one in-flight `SCM_RIGHTS` transfer for `fh` so a sender that
    /// immediately closes its descriptor after `sendmsg` does not destroy `fh`
    /// before the receiver calls [`Self::attach`].
    pub fn begin_transfer(&mut self, fh: u64) -> Result<(), i32> {
        let now = Instant::now();
        self.reap_expired_inflight_at(now);
        let entry = self.opens.get_mut(&fh).ok_or(-libc::EBADF)?;
        if entry.in_flight.len() >= MAX_INFLIGHT_PER_HANDLE {
            return Err(-libc::ENOMEM);
        }
        entry.in_flight.push(now + INFLIGHT_TTL);
        Ok(())
    }

    /// Cancel one uncommitted in-flight `SCM_RIGHTS` transfer for `fh` (e.g.
    /// when `sendmsg` fails). Releases `fh` if both `refs` and `in_flight`
    /// reach 0.
    pub fn cancel_transfer(&mut self, fh: u64) -> Result<(), i32> {
        self.reap_expired_inflight();
        let should_release = {
            let Some(entry) = self.opens.get_mut(&fh) else {
                return Err(-libc::EBADF);
            };
            entry.in_flight.pop();
            entry.refs == 0 && entry.in_flight.is_empty()
        };
        if should_release {
            self.release_entry(fh);
        }
        Ok(())
    }

    /// Open a new primary (`/dev/dri/card0`) or render (`/dev/dri/renderD128`)
    /// file description. Returns `(fh, wake_rfd, transfer_fd)`.
    pub fn open(
        &mut self,
        kind: DrmNodeKind,
        uid: u32,
        pid: u32,
    ) -> Result<(u64, OwnedFd, OwnedFd), i32> {
        self.reap_expired_inflight();
        let hdr = InHeader {
            uid,
            pid,
            ..Default::default()
        };
        let fh = self
            .node
            .open_with_kind(&hdr, &OpenIn::default(), kind)
            .map_err(|e| -e.abs())?;

        let (wake_rfd, wake_wfd) = match create_nonblock_pipe() {
            Ok(p) => p,
            Err(e) => {
                self.node.release(fh);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };
        let (transfer_kind, minor) = match kind {
            DrmNodeKind::Primary => (DevTransferKind::DrmPrimary, DRM_PRIMARY_MINOR),
            DrmNodeKind::Render => (DevTransferKind::DrmRender, DRM_RENDER_MINOR),
        };
        let transfer_fd = match create_transfer_fd(transfer_kind, DRM_MAJOR, minor, fh) {
            Ok(fd) => fd,
            Err(e) => {
                self.node.release(fh);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };

        let out_wake = match wake_rfd.try_clone() {
            Ok(fd) => fd,
            Err(e) => {
                self.node.release(fh);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };
        let out_transfer = match transfer_fd.try_clone() {
            Ok(fd) => fd,
            Err(e) => {
                self.node.release(fh);
                return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
            }
        };

        if let Ok(mut pipes) = self.wake_pipes.lock() {
            pipes.insert(fh, wake_wfd.as_raw_fd());
        }
        self.opens.insert(
            fh,
            DrmOpenEntry {
                fh,
                kind,
                refs: 1,
                in_flight: Vec::new(),
                wake_rfd,
                wake_wfd,
                transfer_fd,
            },
        );
        Ok((fh, out_wake, out_transfer))
    }

    /// Attach a second box to an existing open DRM file description `fh`
    /// (incrementing `refs`, consuming one in-flight transfer ref if present,
    /// and returning cloned `wake_rfd` and `transfer_fd`).
    pub fn attach(&mut self, fh: u64) -> Result<(DrmNodeKind, OwnedFd, OwnedFd), i32> {
        self.reap_expired_inflight();
        let entry = self.opens.get_mut(&fh).ok_or(-libc::ENOENT)?;
        let out_wake = entry
            .wake_rfd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        let out_transfer = entry
            .transfer_fd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        if !entry.in_flight.is_empty() {
            entry.in_flight.remove(0);
        }
        entry.refs = entry.refs.saturating_add(1);
        Ok((entry.kind, out_wake, out_transfer))
    }

    /// Decrement `refs` for `fh`; when both `refs` and `in_flight` hit 0,
    /// release the underlying `DrmNode` handle (releasing GEM handles and DRM
    /// master) and prune dead PRIME/dumb backings.
    pub fn close(&mut self, fh: u64) -> Result<(), i32> {
        self.reap_expired_inflight();
        let should_release = {
            let Some(entry) = self.opens.get_mut(&fh) else {
                return Err(-libc::EBADF);
            };
            if entry.refs == 0 {
                return Err(-libc::EBADF);
            }
            entry.refs -= 1;
            entry.refs == 0 && entry.in_flight.is_empty()
        };
        if should_release {
            self.release_entry(fh);
        }
        Ok(())
    }

    /// Execute one DRM ioctl round against `fh`.
    #[allow(clippy::too_many_arguments)]
    pub fn ioctl(
        &mut self,
        fh: u64,
        uid: u32,
        pid: u32,
        cmd: u32,
        arg: u64,
        out_size: u32,
        in_data: &[u8],
        prime_token: &[u8],
        prime_host_fd: Option<OwnedFd>,
    ) -> Result<DrmIoctlReply, i32> {
        if !self.opens.contains_key(&fh) {
            return Err(-libc::EBADF);
        }

        // Clear any leftover per-call slots defensively.
        if let Ok(mut slot) = self.resolver_token.lock() {
            *slot = None;
        }
        if let Ok(mut slot) = self.pending_export.lock() {
            *slot = None;
        }

        let nr = ioc_nr(cmd);
        let mut import_ctx: Option<(Token, Option<OwnedFd>)> = None;

        if nr == DRM_PRIME_FD_TO_HANDLE && in_data.len() == 12 {
            let token = Token::decode(prime_token).map_err(|_| -libc::EINVAL)?;
            if let Some(ref host_fd) = prime_host_fd {
                validate_prime_host_fd(host_fd.as_raw_fd(), token.size)?;
            }
            if let Ok(mut slot) = self.resolver_token.lock() {
                *slot = Some(token.clone());
            }
            import_ctx = Some((token, prime_host_fd));
        }

        let hdr = InHeader {
            uid,
            pid,
            ..Default::default()
        };
        let req = IoctlIn {
            fh,
            flags: 0,
            cmd,
            arg,
            in_size: in_data.len() as u32,
            out_size,
        };

        let reply = self.node.ioctl(&hdr, &req, in_data);

        // Always clear per-call resolver token immediately after ioctl.
        if let Ok(mut slot) = self.resolver_token.lock() {
            *slot = None;
        }
        let exported = self
            .pending_export
            .lock()
            .ok()
            .and_then(|mut slot| slot.take());

        match reply {
            IoctlReply::Error(e) => Err(-e.abs()),
            IoctlReply::Retry { input, output } => Ok(DrmIoctlReply::Retry { input, output }),
            IoctlReply::Done { result, data } => {
                if let Some((token, maybe_fd)) = import_ctx
                    && result == 0
                    && data.len() >= 4
                {
                    let handle = u32::from_ne_bytes(data[0..4].try_into().unwrap());
                    let gem_id = self.node.gem_id_for_handle(fh, handle);
                    if let Ok(mut backings) = self.backings.lock() {
                        if let Some(host_fd) = maybe_fd {
                            backings.prime_fds.entry(token.nonce).or_insert(host_fd);
                        }
                        if let Some(gid) = gem_id {
                            backings.prime_gem_ids.insert(token.nonce, gid);
                        }
                    }
                }

                if matches!(
                    nr,
                    DRM_GEM_CLOSE | DRM_MODE_DESTROY_DUMB | DRM_MODE_RMFB | DRM_MODE_CLOSEFB
                ) {
                    self.prune_dead_backings();
                }

                if let Some(export) = exported {
                    Ok(DrmIoctlReply::PrimeExportDone {
                        result,
                        out_data: data,
                        export,
                    })
                } else {
                    Ok(DrmIoctlReply::Done {
                        result,
                        out_data: data,
                    })
                }
            }
        }
    }

    /// Read whole pending DRM events for `fh`, up to `max_bytes`.
    /// Re-arms `wake_wfd` if more events remain queued.
    pub fn read_events(&mut self, fh: u64, max_bytes: u32) -> Result<Vec<u8>, i32> {
        let entry = self.opens.get(&fh).ok_or(-libc::EBADF)?;
        if entry.kind == DrmNodeKind::Render {
            return Err(-libc::EINVAL);
        }
        let wake_rfd = entry.wake_rfd.as_raw_fd();
        let wake_wfd = entry.wake_wfd.as_raw_fd();

        match self.shared.read_events(fh, max_bytes as usize) {
            Ok(bytes) => {
                drain_wake_pipe(wake_rfd);
                if self.shared.has_pending_events(fh) {
                    signal_wake_pipe(wake_wfd);
                }
                Ok(bytes)
            }
            Err(e) => {
                if e == libc::EAGAIN {
                    drain_wake_pipe(wake_rfd);
                }
                Err(-e.abs())
            }
        }
    }

    /// Poll readiness mask (`POLLIN | POLLRDNORM` or `0`) for pending DRM
    /// events on `fh`. Re-arms `wake_wfd` when non-zero; drains when zero.
    pub fn poll_fd(&self, fh: u64) -> Result<u32, i32> {
        let entry = self.opens.get(&fh).ok_or(-libc::EBADF)?;
        let mask = self.shared.poll_events(fh);
        if mask != 0 {
            signal_wake_pipe(entry.wake_wfd.as_raw_fd());
        } else {
            drain_wake_pipe(entry.wake_rfd.as_raw_fd());
        }
        Ok(mask)
    }

    /// Look up a live dumb buffer by fake mmap `offset`, allocate or reuse its
    /// unlinked host backing file, and return metadata + cloned `backing_fd`.
    pub fn dumb_mmap(&mut self, fh: u64, offset: u64) -> Result<DrmDumbMmapInfo, i32> {
        if !self.opens.contains_key(&fh) {
            return Err(-libc::EBADF);
        }
        let info = self
            .shared
            .dumb_buffer_by_offset(offset)
            .ok_or(-libc::ENOENT)?;
        let backing_fd = {
            let mut backings = self.backings.lock().map_err(|_| -libc::EIO)?;
            backings.ensure_dumb_backing(info.gem_id, info.size)?
        };
        Ok(DrmDumbMmapInfo {
            gem_id: info.gem_id,
            width: info.width,
            height: info.height,
            bpp: info.bpp,
            pitch: info.pitch,
            size: info.size,
            mmap_offset: info.mmap_offset,
            backing_fd,
        })
    }

    fn prune_dead_backings(&self) {
        let Ok(mut backings) = self.backings.lock() else {
            return;
        };
        backings
            .dumb_backings
            .retain(|&gem_id, _| self.shared.dumb_buffer_by_gem_id(gem_id).is_some());
        let shared = &self.shared;
        let gem_ids = &backings.prime_gem_ids;
        let dead_nonces: Vec<[u8; 16]> = backings
            .prime_fds
            .keys()
            .filter(|nonce| {
                gem_ids
                    .get(*nonce)
                    .is_some_and(|&gid| shared.gem_object(gid).is_none())
            })
            .copied()
            .collect();
        for nonce in dead_nonces {
            backings.prime_fds.remove(&nonce);
            backings.prime_gem_ids.remove(&nonce);
        }
        backings
            .prime_gem_ids
            .retain(|_, gid| shared.gem_object(*gid).is_some());
    }
}

fn validate_prime_host_fd(raw_fd: RawFd, expected_min_size: u64) -> Result<(), i32> {
    if raw_fd < 0 {
        return Err(-libc::EBADF);
    }
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
        return Err(-libc::EINVAL);
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size < 0 {
        return Err(-libc::EINVAL);
    }
    if (st.st_size as u64) < expected_min_size {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_transfer_header_roundtrip_and_probe() {
        let fd = create_transfer_fd(DevTransferKind::DrmPrimary, DRM_MAJOR, DRM_PRIMARY_MINOR, 77)
            .unwrap();
        let probed = probe_transfer_fd(fd.as_raw_fd()).expect("valid transfer token");
        assert_eq!(probed.magic, DEV_TRANSFER_MAGIC);
        assert_eq!(probed.transfer_kind(), Some(DevTransferKind::DrmPrimary));
        assert_eq!(probed.dev_major, 226);
        assert_eq!(probed.dev_minor, 0);
        assert_eq!(probed.handle_id, 77);

        // Non-regular fd (pipe) is rejected.
        let (rfd, _wfd) = create_nonblock_pipe().unwrap();
        assert_eq!(probe_transfer_fd(rfd.as_raw_fd()), None);

        // Regular file with wrong size or wrong magic is rejected.
        let bad = create_unlinked_file(b"/tmp/wc-hl-bad-XXXXXX\0", 64).unwrap();
        assert_eq!(probe_transfer_fd(bad.as_raw_fd()), None);
        let zero_page = create_unlinked_file(b"/tmp/wc-hl-zero-XXXXXX\0", 4096).unwrap();
        assert_eq!(probe_transfer_fd(zero_page.as_raw_fd()), None);
    }

    #[test]
    fn drm_broker_open_attach_close_refcounts_and_master() {
        let mut broker = DrmBroker::new();
        let (fh, _wake1, xfer1) = broker.open(DrmNodeKind::Primary, 0, 100).unwrap();
        assert_eq!(broker.open_count(), 1);
        assert_eq!(broker.refs_for(fh), Some(1));
        assert_eq!(broker.active_master(), Some(fh));

        let probed = probe_transfer_fd(xfer1.as_raw_fd()).unwrap();
        assert_eq!(probed.handle_id, fh);
        assert_eq!(probed.transfer_kind(), Some(DevTransferKind::DrmPrimary));

        let (kind, _wake2, _xfer2) = broker.attach(fh).unwrap();
        assert_eq!(kind, DrmNodeKind::Primary);
        assert_eq!(broker.refs_for(fh), Some(2));

        // Closing one ref keeps fh and DRM master alive.
        broker.close(fh).unwrap();
        assert_eq!(broker.refs_for(fh), Some(1));
        assert_eq!(broker.active_master(), Some(fh));

        // Closing last ref releases fh and drops DRM master.
        broker.close(fh).unwrap();
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);
        assert_eq!(broker.close(fh), Err(-libc::EBADF));
    }

    #[test]
    fn drm_broker_inflight_transfer_survives_sender_close_before_attach() {
        let mut broker = DrmBroker::new();
        let (fh, _wake1, _xfer1) = broker.open(DrmNodeKind::Primary, 0, 100).unwrap();
        assert_eq!(broker.active_master(), Some(fh));

        // Sender queues SCM_RIGHTS transfer and immediately closes its own fd.
        broker.begin_transfer(fh).unwrap();
        broker.close(fh).unwrap();
        assert_eq!(broker.open_count(), 1);
        assert_eq!(broker.refs_for(fh), Some(0));
        assert_eq!(broker.active_master(), Some(fh));
        // Double close while only in-flight ref remains returns -EBADF.
        assert_eq!(broker.close(fh), Err(-libc::EBADF));

        // Receiver later adopts the transfer_fd and attaches.
        let (kind, _wake2, _xfer2) = broker.attach(fh).unwrap();
        assert_eq!(kind, DrmNodeKind::Primary);
        assert_eq!(broker.refs_for(fh), Some(1));
        assert_eq!(broker.opens.get(&fh).unwrap().in_flight.len(), 0);
        assert_eq!(broker.active_master(), Some(fh));

        // Receiver closing now releases fh and drops DRM master.
        broker.close(fh).unwrap();
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);
    }

    #[test]
    fn drm_broker_inflight_cancel_releases_after_close() {
        let mut broker = DrmBroker::new();
        let (fh, _wake, _xfer) = broker.open(DrmNodeKind::Primary, 0, 101).unwrap();

        // sendmsg fails -> cancel_transfer -> close releases immediately.
        broker.begin_transfer(fh).unwrap();
        broker.cancel_transfer(fh).unwrap();
        assert_eq!(broker.open_count(), 1);
        broker.close(fh).unwrap();
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);

        // Also works if close happened before cancel_transfer.
        let (fh2, _wake2, _xfer2) = broker.open(DrmNodeKind::Primary, 0, 102).unwrap();
        broker.begin_transfer(fh2).unwrap();
        broker.close(fh2).unwrap();
        assert_eq!(broker.open_count(), 1);
        broker.cancel_transfer(fh2).unwrap();
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);
    }

    #[test]
    fn drm_broker_inflight_ttl_expiry_reaps_unattached_handle() {
        let mut broker = DrmBroker::new();
        let (fh, _wake, _xfer) = broker.open(DrmNodeKind::Primary, 0, 103).unwrap();

        broker.begin_transfer(fh).unwrap();
        broker.close(fh).unwrap();
        assert_eq!(broker.open_count(), 1);
        assert_eq!(broker.active_master(), Some(fh));

        // Before TTL expires, entry remains alive.
        let before = Instant::now() + Duration::from_secs(15);
        broker.reap_expired_inflight_at(before);
        assert_eq!(broker.open_count(), 1);

        // After TTL expires, entry is reaped and DRM master is released.
        let after = Instant::now() + INFLIGHT_TTL + Duration::from_secs(1);
        broker.reap_expired_inflight_at(after);
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);
        assert_eq!(broker.attach(fh).err(), Some(-libc::ENOENT));
    }
}
