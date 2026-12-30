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
use std::os::fd::{AsFd, AsRawFd, OwnedFd, RawFd};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use dwsl_drm::cuse::{Device, InHeader, IoVec, IoctlIn, IoctlReply, OpenIn};
use dwsl_drm::drm::{
    DRM_GEM_CLOSE, DRM_PRIME_FD_TO_HANDLE, DRM_SET_CLIENT_CAP, DrmNode, DrmNodeKind, FdResolver,
    PrimeExporter, SharedDrm, drm_ioc, ioc_nr,
};
use dwsl_drm::kms::{
    ATOMIC_SIZE, CURSOR_FORMATS, DRM_CLIENT_CAP_ATOMIC, DRM_FORMAT_ABGR2101010, DRM_FORMAT_ARGB8888,
    DRM_FORMAT_ARGB2101010, DRM_FORMAT_MOD_LINEAR, DRM_FORMAT_XBGR2101010, DRM_FORMAT_XRGB8888,
    DRM_FORMAT_XRGB2101010, DRM_MODE_ADDFB, DRM_MODE_ADDFB2, DRM_MODE_ATOMIC, DRM_MODE_CLOSEFB,
    DRM_MODE_CREATE_DUMB, DRM_MODE_CREATEPROPBLOB, DRM_MODE_DESTROY_DUMB, DRM_MODE_DESTROYPROPBLOB,
    DRM_MODE_FB_MODIFIERS, DRM_MODE_GETCONNECTOR, DRM_MODE_GETPROPERTY, DRM_MODE_OBJECT_ANY,
    DRM_MODE_OBJECT_CONNECTOR, DRM_MODE_OBJ_GETPROPERTIES, DRM_MODE_PROP_IMMUTABLE,
    DRM_MODE_PROP_RANGE, DRM_MODE_RMFB, DrmModeInfo, EventNotifier, FB_CMD_SIZE, FB_CMD2_SIZE,
    GET_CONNECTOR_SIZE, GET_PROPERTY_SIZE, GemBacking, GemObject, KmsCommitSink, KmsConfig,
    OBJ_GET_PROPERTIES_SIZE, PRIMARY_FORMATS, PROP_CRTC_H, PROP_CRTC_ID, PROP_CRTC_W, PROP_CRTC_X,
    PROP_CRTC_Y, PROP_FB_ID, PROP_MODE_ID, PROP_SRC_H, PROP_SRC_W, PROP_SRC_X, PROP_SRC_Y,
    format_bpp_depth, legacy_fb_format,
};
use dwsl_drm::token_wire::Token;

/// Virtual KMS connector property ID for QEMU/virtio-gpu `suggested X`
/// (immutable range `0..=u32::MAX`, value = output origin X, default `0`).
pub const PROP_SUGGESTED_X: u32 = 26;
/// Virtual KMS connector property ID for QEMU/virtio-gpu `suggested Y`
/// (immutable range `0..=u32::MAX`, value = output origin Y, default `0`).
pub const PROP_SUGGESTED_Y: u32 = 27;

/// Magic value stored at offset 0 of every 4096-byte `FD_DEVICE` `SCM_RIGHTS`
/// transfer token file (`"WCDEV001"`).
pub const DEV_TRANSFER_MAGIC: u64 = 0x5743_4445_5630_3031;

/// Fixed byte length of every `DevTransferHeader` unlinked backing file.
pub const DEV_TRANSFER_PAGE_LEN: usize = 4096;

/// Byte offset inside the 4096-byte `transfer_fd` backing page where the
/// per-handle 128-bit random capability nonce is stored (immediately after the
/// 32-byte [`DevTransferHeader`]).
const DEV_TRANSFER_NONCE_OFFSET: u64 = 32;

/// Generate a 128-bit random capability nonce from OS entropy.
pub(crate) fn random_transfer_nonce() -> [u8; 16] {
    let mut nonce = [0u8; 16];
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `nonce` is a valid 16-byte writable buffer.
        unsafe {
            libc::arc4random_buf(nonce.as_mut_ptr().cast(), nonce.len());
        }
    }
    #[cfg(target_os = "linux")]
    {
        let mut filled = 0usize;
        while filled < nonce.len() {
            // SAFETY: `nonce[filled..]` is a valid writable buffer of length `nonce.len() - filled`.
            let n = unsafe {
                libc::getrandom(
                    nonce[filled..].as_mut_ptr().cast(),
                    nonce.len() - filled,
                    0,
                )
            };
            if n > 0 {
                filled += n as usize;
            } else if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
                break;
            }
        }
        if filled < nonce.len()
            && let Ok(mut f) = std::fs::File::open("/dev/urandom")
        {
            use std::io::Read;
            let _ = f.read_exact(&mut nonce);
        }
    }
    nonce
}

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
pub(crate) fn set_nonblock_cloexec(fd: &impl AsFd) -> io::Result<()> {
    wc_unix_ipc::set_nonblocking(fd.as_fd(), true)?;
    // SAFETY: F_SETFD takes the integer descriptor flags for this live fd.
    if unsafe { libc::fcntl(fd.as_fd().as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Create a close-on-exec pipe whose two ends can be exported independently.
pub(crate) fn create_nonblock_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let (reader, writer) = io::pipe()?;
    wc_unix_ipc::set_nonblocking(reader.as_fd(), true)?;
    wc_unix_ipc::set_nonblocking(writer.as_fd(), true)?;
    Ok((reader.into(), writer.into()))
}

/// Allocate private anonymous backing storage.
pub(crate) fn create_unlinked_file(template_with_nul: &[u8], size: u64) -> io::Result<OwnedFd> {
    let name = std::ffi::CStr::from_bytes_with_nul(template_with_nul)
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    let len = usize::try_from(size).map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
    wc_unix_ipc::create_private_shm(&name.to_string_lossy(), len)
}

/// Write `data` at `offset` in `fd` using `pwrite(2)` without modifying the
/// file offset.
pub(crate) fn pwrite_all(fd: RawFd, data: &[u8], offset: u64) -> io::Result<()> {
    let mut written = 0usize;
    while written < data.len() {
        let off = libc::off_t::try_from(offset + written as u64)
            .map_err(|_| io::Error::from_raw_os_error(libc::EFBIG))?;
        // SAFETY: The source slice covers the requested byte count for the entire call.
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
/// [`DevTransferHeader`] at offset 0 and a 128-bit capability nonce at offset 32.
pub(crate) fn create_transfer_fd_with_nonce(
    kind: DevTransferKind,
    dev_major: u32,
    dev_minor: u32,
    handle_id: u64,
    nonce: &[u8; 16],
) -> io::Result<OwnedFd> {
    let fd = create_unlinked_file(b"/tmp/wc-hl-dev-XXXXXX\0", DEV_TRANSFER_PAGE_LEN as u64)?;
    let hdr = DevTransferHeader::new(kind, dev_major, dev_minor, handle_id);
    pwrite_all(fd.as_raw_fd(), &hdr.to_bytes(), 0)?;
    pwrite_all(fd.as_raw_fd(), nonce, DEV_TRANSFER_NONCE_OFFSET)?;
    Ok(fd)
}

/// Return `(st_dev, st_ino)` for a regular transfer token file so the broker
/// can verify capability proofs without retaining a host file descriptor.
pub(crate) fn stat_transfer_fd(fd: RawFd) -> io::Result<(u64, u64)> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: `libc::stat` is valid when zero-initialized.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` writes to valid local stat storage and borrows `fd`.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok((st.st_dev as u64, st.st_ino as u64))
}

/// Verify that a caller-supplied `candidate` fd matches the broker's
/// unlinked transfer token metadata `(expected_dev, expected_ino)` and
/// matching 128-bit capability nonce at offset 32.
pub(crate) fn verify_transfer_fd(
    candidate: RawFd,
    expected_dev: u64,
    expected_ino: u64,
    expected_nonce: &[u8; 16],
) -> bool {
    if candidate < 0 {
        return false;
    }
    // SAFETY: `libc::stat` is valid when zero-initialized.
    let mut cand_st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fstat` writes to valid local stat storage and borrows the fd.
    if unsafe { libc::fstat(candidate, &mut cand_st) } != 0 {
        return false;
    }
    if (cand_st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || cand_st.st_size != DEV_TRANSFER_PAGE_LEN as libc::off_t
    {
        return false;
    }
    if cand_st.st_dev as u64 != expected_dev || cand_st.st_ino as u64 != expected_ino {
        return false;
    }
    let mut buf = [0u8; 16];
    let mut read_so_far = 0usize;
    while read_so_far < buf.len() {
        // SAFETY: `buf[read_so_far..]` is writable for `buf.len() - read_so_far` bytes.
        let n = unsafe {
            libc::pread(
                candidate,
                buf[read_so_far..].as_mut_ptr().cast(),
                buf.len() - read_so_far,
                (DEV_TRANSFER_NONCE_OFFSET as usize + read_so_far) as libc::off_t,
            )
        };
        if n < 0 {
            if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return false;
        }
        if n == 0 {
            return false;
        }
        read_so_far += n as usize;
    }
    let mut diff = 0u8;
    for (a, b) in buf.iter().zip(expected_nonce.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

/// Create an unlinked 4096-byte `0600` regular file stamped with a
/// [`DevTransferHeader`] at offset 0.
pub fn create_transfer_fd(
    kind: DevTransferKind,
    dev_major: u32,
    dev_minor: u32,
    handle_id: u64,
) -> io::Result<OwnedFd> {
    let nonce = random_transfer_nonce();
    create_transfer_fd_with_nonce(kind, dev_major, dev_minor, handle_id, &nonce)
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
    // SAFETY: libc::stat contains only fields with valid all-zero representations.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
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
        // SAFETY: The output buffer covers the requested byte count at this offset.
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
const INFLIGHT_TTL: Duration = Duration::from_secs(5);

/// Upper bound on concurrent in-flight transfer refs per DRM handle.
const MAX_INFLIGHT_PER_HANDLE: usize = 64;

/// Upper bound on globally pinned (`refs == 0 && !in_flight.is_empty()`) handles.
pub const MAX_PINNED_HANDLES: usize = 32;

/// Upper bound on concurrent open DRM file descriptions per broker.
pub const MAX_DRM_OPENS: usize = 1024;

/// Reserved DRM open slots exclusively for privileged (initial-userns root / host) callers.
pub const ROOT_RESERVED_DRM_OPENS: usize = 64;

/// Per-owner open DRM handle cap for unprivileged callers across all connections.
pub const MAX_UNPRIV_DRM_OPENS_PER_OWNER: usize = 128;

/// Upper bound on retained unlinked dumb-buffer backing file descriptors.
pub const MAX_DUMB_BACKINGS: usize = 128;

/// Upper bound on live dumb buffers owned by a single DRM file handle `fh`.
pub const MAX_DUMB_PER_FH: usize = 32;

/// Upper bound on retained imported PRIME backing file descriptors.
pub const MAX_PRIME_BACKINGS: usize = 512;

/// Per-open DRM file description tracked across boxes by [`DrmBroker`].
/// Stores only `(transfer_dev, transfer_ino, transfer_nonce)` metadata rather
/// than retaining a long-lived `transfer_fd` in `wc-hl-manager`.
pub struct DrmOpenEntry {
    pub fh: u64,
    pub kind: DrmNodeKind,
    pub refs: usize,
    owner: crate::daemon::QuotaOwner,
    in_flight: Vec<Instant>,
    wake_rfd: OwnedFd,
    wake_wfd: OwnedFd,
    transfer_dev: u64,
    transfer_ino: u64,
    transfer_nonce: [u8; 16],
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
        if self.dumb_backings.len() >= MAX_DUMB_BACKINGS {
            return Err(-libc::ENOMEM);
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

#[derive(Clone, Debug)]
struct FbValidationMeta {
    owner_fh: u64,
    width: u32,
    height: u32,
    offset: u32,
    fourcc: u32,
    modifier: u64,
    backing: GemBacking,
}

struct ModeBlobMeta {
    owner_fh: u64,
    dims: (u32, u32),
}

fn decode_signed_crtc_coord(val: u64) -> Result<i32, i32> {
    let signed = val as i64;
    if (i32::MIN as i64..=i32::MAX as i64).contains(&signed) {
        Ok(signed as i32)
    } else if val <= u32::MAX as u64 {
        Ok(val as u32 as i32)
    } else {
        Err(-libc::EINVAL)
    }
}

/// Container-wide virtual DRM/KMS broker hosted inside `wc-hl-manager`.
pub struct DrmBroker {
    shared: SharedDrm,
    node: DrmNode<RpcFdResolver>,
    opens: BTreeMap<u64, DrmOpenEntry>,
    fh_atomic: HashMap<u64, bool>,
    fb_meta: HashMap<u32, FbValidationMeta>,
    mode_blobs: HashMap<u32, ModeBlobMeta>,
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
            fh_atomic: HashMap::new(),
            fb_meta: HashMap::new(),
            mode_blobs: HashMap::new(),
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
        self.fh_atomic.remove(&fh);
        self.fb_meta.retain(|_, meta| meta.owner_fh != fh);
        self.mode_blobs.retain(|_, meta| meta.owner_fh != fh);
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

    /// Number of currently disconnected-pinned handles (`refs == 0 && !in_flight.is_empty()`).
    pub fn pinned_count(&self) -> usize {
        self.opens
            .values()
            .filter(|e| e.refs == 0 && !e.in_flight.is_empty())
            .count()
    }

    /// Evict oldest disconnected-pinned handles until at most `limit` remain.
    fn evict_excess_pinned(&mut self, limit: usize) {
        let mut pinned: Vec<(u64, Instant)> = self
            .opens
            .iter()
            .filter(|(_, e)| e.refs == 0 && !e.in_flight.is_empty())
            .map(|(&fh, e)| {
                let earliest = e.in_flight.iter().copied().min().unwrap_or_else(Instant::now);
                (fh, earliest)
            })
            .collect();
        if pinned.len() <= limit {
            return;
        }
        pinned.sort_by_key(|&(_, t)| t);
        let to_evict = pinned.len() - limit;
        for (fh, _) in pinned.into_iter().take(to_evict) {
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
        self.evict_excess_pinned(MAX_PINNED_HANDLES);
        let entry = self.opens.get_mut(&fh).ok_or(-libc::EBADF)?;
        if entry.in_flight.len() >= MAX_INFLIGHT_PER_HANDLE {
            return Err(-libc::ENOMEM);
        }
        entry.in_flight.push(now + INFLIGHT_TTL);
        Ok(())
    }

    /// Cancel one uncommitted in-flight `SCM_RIGHTS` transfer for `fh` (e.g.
    /// when `sendmsg` fails). Returns `-EINVAL` if no transfer is in flight.
    /// Releases `fh` if both `refs` and `in_flight` reach 0.
    pub fn cancel_transfer(&mut self, fh: u64) -> Result<(), i32> {
        self.reap_expired_inflight();
        let should_release = {
            let Some(entry) = self.opens.get_mut(&fh) else {
                return Err(-libc::EBADF);
            };
            if entry.in_flight.pop().is_none() {
                return Err(-libc::EINVAL);
            }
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
        self.open_with_owner(kind, uid, pid, crate::daemon::QuotaOwner::Privileged)
    }

    /// Open a new DRM file description under `owner`, reserving
    /// `ROOT_RESERVED_DRM_OPENS` slots for privileged callers and enforcing
    /// `MAX_UNPRIV_DRM_OPENS_PER_OWNER` across all connections for unprivileged owners.
    pub fn open_with_owner(
        &mut self,
        kind: DrmNodeKind,
        uid: u32,
        pid: u32,
        owner: crate::daemon::QuotaOwner,
    ) -> Result<(u64, OwnedFd, OwnedFd), i32> {
        self.reap_expired_inflight();
        self.evict_excess_pinned(MAX_PINNED_HANDLES);
        let global_cap = if owner == crate::daemon::QuotaOwner::Privileged {
            MAX_DRM_OPENS
        } else {
            MAX_DRM_OPENS.saturating_sub(ROOT_RESERVED_DRM_OPENS)
        };
        if self.opens.len() >= global_cap {
            let pinned = self.pinned_count();
            if pinned > 0 {
                self.evict_excess_pinned(pinned - 1);
            }
        }
        if self.opens.len() >= global_cap {
            return Err(-libc::EMFILE);
        }
        if owner != crate::daemon::QuotaOwner::Privileged {
            let owner_count = self.opens.values().filter(|e| e.owner == owner).count();
            if owner_count >= MAX_UNPRIV_DRM_OPENS_PER_OWNER {
                return Err(-libc::EMFILE);
            }
        }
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
        let transfer_nonce = random_transfer_nonce();
        let out_transfer =
            match create_transfer_fd_with_nonce(transfer_kind, DRM_MAJOR, minor, fh, &transfer_nonce)
            {
                Ok(fd) => fd,
                Err(e) => {
                    self.node.release(fh);
                    return Err(-e.raw_os_error().unwrap_or(libc::EMFILE));
                }
            };
        let (transfer_dev, transfer_ino) = match stat_transfer_fd(out_transfer.as_raw_fd()) {
            Ok(meta) => meta,
            Err(e) => {
                self.node.release(fh);
                return Err(-e.raw_os_error().unwrap_or(libc::EIO));
            }
        };

        let out_wake = match wake_rfd.try_clone() {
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
                owner,
                in_flight: Vec::new(),
                wake_rfd,
                wake_wfd,
                transfer_dev,
                transfer_ino,
                transfer_nonce,
            },
        );
        Ok((fh, out_wake, out_transfer))
    }

    /// Attach a caller to an existing open DRM file description `fh` after
    /// verifying authorization:
    /// - If `transfer_fd` is supplied, it MUST match `fh`'s unlinked transfer
    ///   token metadata `(transfer_dev, transfer_ino)` and 128-bit capability nonce.
    /// - Otherwise, `already_owned` (same connection) MUST be true.
    ///
    /// Rejects unauthorized cross-client attaches with `-EPERM` even when
    /// `in_flight` transfer lifetime pins are active, and returns only `[wake_fd]`
    /// (the caller retains its own `transfer_fd`).
    pub fn attach_authorized(
        &mut self,
        fh: u64,
        already_owned: bool,
        transfer_fd: Option<&OwnedFd>,
    ) -> Result<(DrmNodeKind, OwnedFd), i32> {
        self.reap_expired_inflight();
        let entry = self.opens.get_mut(&fh).ok_or(-libc::ENOENT)?;
        if let Some(tfd) = transfer_fd {
            if !verify_transfer_fd(
                tfd.as_raw_fd(),
                entry.transfer_dev,
                entry.transfer_ino,
                &entry.transfer_nonce,
            ) {
                return Err(-libc::EPERM);
            }
        } else if !already_owned {
            return Err(-libc::EPERM);
        }
        let out_wake = entry
            .wake_rfd
            .try_clone()
            .map_err(|e| -e.raw_os_error().unwrap_or(libc::EMFILE))?;
        if !entry.in_flight.is_empty() {
            entry.in_flight.remove(0);
        }
        entry.refs = entry.refs.saturating_add(1);
        Ok((entry.kind, out_wake))
    }

    /// Attach a second box to an existing open DRM file description `fh`
    /// (incrementing `refs`, consuming one in-flight transfer ref if present,
    /// and returning cloned `wake_rfd`).
    pub fn attach(&mut self, fh: u64) -> Result<(DrmNodeKind, OwnedFd), i32> {
        self.attach_authorized(fh, true, None)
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
        } else {
            self.evict_excess_pinned(MAX_PINNED_HANDLES);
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

        if nr == DRM_MODE_GETPROPERTY
            && let Some(reply) = self.try_handle_suggested_getproperty(arg, out_size, in_data)
        {
            return reply;
        }
        if nr == DRM_MODE_OBJ_GETPROPERTIES
            && let Some(reply) =
                self.try_handle_connector_obj_getproperties(fh, uid, pid, arg, out_size, in_data)
        {
            return reply;
        }
        if nr == DRM_MODE_GETCONNECTOR
            && let Some(reply) =
                self.try_handle_getconnector_with_suggested(fh, uid, pid, arg, out_size, in_data)
        {
            return reply;
        }
        if nr == DRM_MODE_ADDFB2 && in_data.len() == FB_CMD2_SIZE {
            self.validate_addfb2_input(fh, in_data)?;
        }
        if nr == DRM_MODE_ATOMIC {
            self.validate_atomic_scanout(in_data, out_size)?;
        }

        if nr == DRM_MODE_CREATE_DUMB {
            self.prune_dead_backings();
            let dumb_count = self
                .node
                .files
                .get(&fh)
                .map(|f| {
                    f.by_gem_id
                        .keys()
                        .filter(|&&gid| self.shared.dumb_buffer_by_gem_id(gid).is_some())
                        .count()
                })
                .unwrap_or(0);
            if dumb_count >= MAX_DUMB_PER_FH {
                return Err(-libc::ENOMEM);
            }
        }

        let mut import_ctx: Option<(Token, Option<OwnedFd>)> = None;

        if nr == DRM_PRIME_FD_TO_HANDLE && in_data.len() == 12 {
            let token = Token::decode(prime_token).map_err(|_| -libc::EINVAL)?;
            if let Some(ref host_fd) = prime_host_fd {
                validate_prime_host_fd(host_fd.as_raw_fd(), token.size)?;
                self.prune_dead_backings();
                if let Ok(backings) = self.backings.lock()
                    && !backings.prime_fds.contains_key(&token.nonce)
                    && backings.prime_fds.len() >= MAX_PRIME_BACKINGS
                {
                    return Err(-libc::ENOMEM);
                }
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
                    let handle =
                        u32::from_ne_bytes(data[0..4].try_into().map_err(|_| -libc::EINVAL)?);
                    if let Some(gid) = self.node.gem_id_for_handle(fh, handle)
                        && let Ok(mut backings) = self.backings.lock()
                    {
                        backings.prime_gem_ids.insert(token.nonce, gid);
                        if let Some(host_fd) = maybe_fd
                            && !backings.prime_fds.contains_key(&token.nonce)
                            && backings.prime_fds.len() < MAX_PRIME_BACKINGS
                        {
                            backings.prime_fds.insert(token.nonce, host_fd);
                        }
                    }
                }

                if result == 0 {
                    self.record_post_ioctl_state(fh, nr, in_data, &data);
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

    fn suggested_xy_for_connector(&self, conn_id: u32) -> Option<(u64, u64)> {
        self.shared
            .outputs_snapshot()
            .into_iter()
            .find(|o| o.connector_id == conn_id)
            .map(|o| (o.origin.0.max(0) as u64, o.origin.1.max(0) as u64))
    }

    fn query_base_connector_props(
        &mut self,
        fh: u64,
        uid: u32,
        pid: u32,
        conn_id: u32,
    ) -> Result<Vec<(u32, u64)>, i32> {
        let hdr = InHeader {
            uid,
            pid,
            ..Default::default()
        };
        let cmd = drm_ioc(3, DRM_MODE_OBJ_GETPROPERTIES, OBJ_GET_PROPERTIES_SIZE as u32);
        let mut q = [0u8; OBJ_GET_PROPERTIES_SIZE];
        q[20..24].copy_from_slice(&conn_id.to_ne_bytes());
        q[24..28].copy_from_slice(&DRM_MODE_OBJECT_CONNECTOR.to_ne_bytes());
        let req1 = IoctlIn {
            fh,
            flags: 0,
            cmd,
            arg: 0x1000,
            in_size: OBJ_GET_PROPERTIES_SIZE as u32,
            out_size: OBJ_GET_PROPERTIES_SIZE as u32,
        };
        let count = match self.node.ioctl(&hdr, &req1, &q) {
            IoctlReply::Done { result: 0, data } if data.len() >= OBJ_GET_PROPERTIES_SIZE => {
                u32::from_ne_bytes(data[16..20].try_into().map_err(|_| -libc::EIO)?) as usize
            }
            IoctlReply::Error(e) => return Err(-e.abs()),
            _ => return Err(-libc::EIO),
        };
        if count == 0 {
            return Ok(Vec::new());
        }
        q[0..8].copy_from_slice(&0x2000u64.to_ne_bytes());
        q[8..16].copy_from_slice(&0x3000u64.to_ne_bytes());
        q[16..20].copy_from_slice(&(count as u32).to_ne_bytes());
        let total = OBJ_GET_PROPERTIES_SIZE + count * 4 + count * 8;
        let req2 = IoctlIn {
            fh,
            flags: 0,
            cmd,
            arg: 0x1000,
            in_size: OBJ_GET_PROPERTIES_SIZE as u32,
            out_size: total as u32,
        };
        match self.node.ioctl(&hdr, &req2, &q) {
            IoctlReply::Done { result: 0, data } if data.len() == total => {
                let ids_off = OBJ_GET_PROPERTIES_SIZE;
                let vals_off = ids_off + count * 4;
                let mut props = Vec::with_capacity(count);
                for i in 0..count {
                    let id = u32::from_ne_bytes(
                        data[ids_off + i * 4..ids_off + i * 4 + 4]
                            .try_into()
                            .map_err(|_| -libc::EIO)?,
                    );
                    let val = u64::from_ne_bytes(
                        data[vals_off + i * 8..vals_off + i * 8 + 8]
                            .try_into()
                            .map_err(|_| -libc::EIO)?,
                    );
                    props.push((id, val));
                }
                Ok(props)
            }
            IoctlReply::Error(e) => Err(-e.abs()),
            _ => Err(-libc::EIO),
        }
    }

    fn try_handle_suggested_getproperty(
        &self,
        arg: u64,
        out_size: u32,
        in_data: &[u8],
    ) -> Option<Result<DrmIoctlReply, i32>> {
        if in_data.len() != GET_PROPERTY_SIZE {
            return None;
        }
        let prop_id = u32::from_ne_bytes(in_data[16..20].try_into().ok()?);
        let name = match prop_id {
            PROP_SUGGESTED_X => "suggested X",
            PROP_SUGGESTED_Y => "suggested Y",
            _ => return None,
        };
        let values_ptr = u64::from_ne_bytes(in_data[0..8].try_into().ok()?);
        let in_values = u32::from_ne_bytes(in_data[56..60].try_into().ok()?) as usize;

        let mut st = in_data.to_vec();
        st[16..20].copy_from_slice(&prop_id.to_ne_bytes());
        st[20..24].copy_from_slice(&(DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE).to_ne_bytes());
        st[24..56].fill(0);
        let nb = name.as_bytes();
        st[24..24 + nb.len()].copy_from_slice(nb);
        st[56..60].copy_from_slice(&2u32.to_ne_bytes());
        st[60..64].copy_from_slice(&0u32.to_ne_bytes());

        let mut extras = Vec::new();
        if in_values >= 2 {
            let mut range = Vec::with_capacity(16);
            range.extend_from_slice(&0u64.to_ne_bytes());
            range.extend_from_slice(&(u32::MAX as u64).to_ne_bytes());
            extras.push((
                IoVec {
                    base: values_ptr,
                    len: 16,
                },
                range,
            ));
        }
        Some(drm_finish_with_out_ptrs(arg, out_size, st, extras))
    }

    fn try_handle_connector_obj_getproperties(
        &mut self,
        fh: u64,
        uid: u32,
        pid: u32,
        arg: u64,
        out_size: u32,
        in_data: &[u8],
    ) -> Option<Result<DrmIoctlReply, i32>> {
        if in_data.len() != OBJ_GET_PROPERTIES_SIZE {
            return None;
        }
        let obj_id = u32::from_ne_bytes(in_data[20..24].try_into().ok()?);
        let obj_type = u32::from_ne_bytes(in_data[24..28].try_into().ok()?);
        if obj_type != DRM_MODE_OBJECT_ANY && obj_type != DRM_MODE_OBJECT_CONNECTOR {
            return None;
        }
        let (sx, sy) = self.suggested_xy_for_connector(obj_id)?;
        let props_ptr = u64::from_ne_bytes(in_data[0..8].try_into().ok()?);
        let values_ptr = u64::from_ne_bytes(in_data[8..16].try_into().ok()?);
        let in_count = u32::from_ne_bytes(in_data[16..20].try_into().ok()?) as usize;

        let mut props = match self.query_base_connector_props(fh, uid, pid, obj_id) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        props.push((PROP_SUGGESTED_X, sx));
        props.push((PROP_SUGGESTED_Y, sy));

        let mut st = in_data.to_vec();
        st[16..20].copy_from_slice(&(props.len() as u32).to_ne_bytes());

        let mut extras = Vec::new();
        if in_count >= props.len() {
            let mut id_bytes = Vec::with_capacity(props.len() * 4);
            let mut val_bytes = Vec::with_capacity(props.len() * 8);
            for &(id, val) in &props {
                id_bytes.extend_from_slice(&id.to_ne_bytes());
                val_bytes.extend_from_slice(&val.to_ne_bytes());
            }
            extras.push((
                IoVec {
                    base: props_ptr,
                    len: id_bytes.len() as u64,
                },
                id_bytes,
            ));
            extras.push((
                IoVec {
                    base: values_ptr,
                    len: val_bytes.len() as u64,
                },
                val_bytes,
            ));
        }
        Some(drm_finish_with_out_ptrs(arg, out_size, st, extras))
    }

    fn try_handle_getconnector_with_suggested(
        &mut self,
        fh: u64,
        uid: u32,
        pid: u32,
        arg: u64,
        out_size: u32,
        in_data: &[u8],
    ) -> Option<Result<DrmIoctlReply, i32>> {
        if in_data.len() != GET_CONNECTOR_SIZE {
            return None;
        }
        let conn_id = u32::from_ne_bytes(in_data[48..52].try_into().ok()?);
        let (sx, sy) = self.suggested_xy_for_connector(conn_id)?;
        let encoders_ptr = u64::from_ne_bytes(in_data[0..8].try_into().ok()?);
        let modes_ptr = u64::from_ne_bytes(in_data[8..16].try_into().ok()?);
        let props_ptr = u64::from_ne_bytes(in_data[16..24].try_into().ok()?);
        let prop_values_ptr = u64::from_ne_bytes(in_data[24..32].try_into().ok()?);
        let in_modes = u32::from_ne_bytes(in_data[32..36].try_into().ok()?) as usize;
        let in_props = u32::from_ne_bytes(in_data[36..40].try_into().ok()?) as usize;
        let in_encs = u32::from_ne_bytes(in_data[40..44].try_into().ok()?) as usize;

        // Query base connector struct, encoders, and modes from `sv-drm` with `in_props = 0`.
        let hdr = InHeader {
            uid,
            pid,
            ..Default::default()
        };
        let cmd = drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32);
        let mut q = in_data.to_vec();
        q[36..40].copy_from_slice(&0u32.to_ne_bytes());
        // First get counts with zero buffers so we know exact encoder/mode output size.
        let mut q0 = q.clone();
        q0[32..36].copy_from_slice(&0u32.to_ne_bytes());
        q0[40..44].copy_from_slice(&0u32.to_ne_bytes());
        let base_st = match self.node.ioctl(
            &hdr,
            &IoctlIn {
                fh,
                flags: 0,
                cmd,
                arg: 0x1000,
                in_size: GET_CONNECTOR_SIZE as u32,
                out_size: GET_CONNECTOR_SIZE as u32,
            },
            &q0,
        ) {
            IoctlReply::Done { result: 0, data } if data.len() == GET_CONNECTOR_SIZE => data,
            IoctlReply::Error(e) => return Some(Err(-e.abs())),
            _ => return Some(Err(-libc::EIO)),
        };

        let n_modes = u32::from_ne_bytes(base_st[32..36].try_into().ok()?) as usize;
        let n_encs = u32::from_ne_bytes(base_st[40..44].try_into().ok()?) as usize;
        let want_encs = in_encs >= n_encs && n_encs > 0;
        let want_modes = in_modes >= n_modes && n_modes > 0;

        let mut enc_bytes = Vec::new();
        let mut mode_bytes = Vec::new();
        if want_encs || want_modes {
            let mut q_full = q.clone();
            q_full[0..8].copy_from_slice(&0x2000u64.to_ne_bytes());
            q_full[8..16].copy_from_slice(&0x3000u64.to_ne_bytes());
            q_full[32..36].copy_from_slice(&((if want_modes { n_modes } else { 0 }) as u32).to_ne_bytes());
            q_full[40..44].copy_from_slice(&((if want_encs { n_encs } else { 0 }) as u32).to_ne_bytes());
            let enc_len = if want_encs { n_encs * 4 } else { 0 };
            let mode_len = if want_modes { n_modes * 68 } else { 0 };
            let total = GET_CONNECTOR_SIZE + enc_len + mode_len;
            match self.node.ioctl(
                &hdr,
                &IoctlIn {
                    fh,
                    flags: 0,
                    cmd,
                    arg: 0x1000,
                    in_size: GET_CONNECTOR_SIZE as u32,
                    out_size: total as u32,
                },
                &q_full,
            ) {
                IoctlReply::Done { result: 0, data } if data.len() == total => {
                    enc_bytes.extend_from_slice(&data[GET_CONNECTOR_SIZE..GET_CONNECTOR_SIZE + enc_len]);
                    mode_bytes.extend_from_slice(
                        &data[GET_CONNECTOR_SIZE + enc_len..GET_CONNECTOR_SIZE + enc_len + mode_len],
                    );
                }
                IoctlReply::Error(e) => return Some(Err(-e.abs())),
                _ => return Some(Err(-libc::EIO)),
            }
        }

        let mut props = match self.query_base_connector_props(fh, uid, pid, conn_id) {
            Ok(p) => p,
            Err(e) => return Some(Err(e)),
        };
        props.push((PROP_SUGGESTED_X, sx));
        props.push((PROP_SUGGESTED_Y, sy));

        let mut st = base_st;
        st[36..40].copy_from_slice(&(props.len() as u32).to_ne_bytes());

        let mut extras = Vec::new();
        if !enc_bytes.is_empty() {
            extras.push((
                IoVec {
                    base: encoders_ptr,
                    len: enc_bytes.len() as u64,
                },
                enc_bytes,
            ));
        }
        if !mode_bytes.is_empty() {
            extras.push((
                IoVec {
                    base: modes_ptr,
                    len: mode_bytes.len() as u64,
                },
                mode_bytes,
            ));
        }
        if in_props >= props.len() {
            let mut id_bytes = Vec::with_capacity(props.len() * 4);
            let mut val_bytes = Vec::with_capacity(props.len() * 8);
            for &(id, val) in &props {
                id_bytes.extend_from_slice(&id.to_ne_bytes());
                val_bytes.extend_from_slice(&val.to_ne_bytes());
            }
            extras.push((
                IoVec {
                    base: props_ptr,
                    len: id_bytes.len() as u64,
                },
                id_bytes,
            ));
            extras.push((
                IoVec {
                    base: prop_values_ptr,
                    len: val_bytes.len() as u64,
                },
                val_bytes,
            ));
        }
        Some(drm_finish_with_out_ptrs(arg, out_size, st, extras))
    }

    fn validate_addfb2_input(&self, fh: u64, in_data: &[u8]) -> Result<(), i32> {
        let width = u32::from_ne_bytes(in_data[4..8].try_into().map_err(|_| -libc::EINVAL)?);
        let height = u32::from_ne_bytes(in_data[8..12].try_into().map_err(|_| -libc::EINVAL)?);
        let pixel_format =
            u32::from_ne_bytes(in_data[12..16].try_into().map_err(|_| -libc::EINVAL)?);
        let flags = u32::from_ne_bytes(in_data[16..20].try_into().map_err(|_| -libc::EINVAL)?);
        if width == 0 || height == 0 || (flags & !DRM_MODE_FB_MODIFIERS) != 0 {
            return Err(-libc::EINVAL);
        }
        let Some((bpp, _)) = format_bpp_depth(pixel_format) else {
            return Err(-libc::EINVAL);
        };
        let handle0 = u32::from_ne_bytes(in_data[20..24].try_into().map_err(|_| -libc::EINVAL)?);
        for i in 1..4 {
            let h = u32::from_ne_bytes(
                in_data[20 + i * 4..24 + i * 4]
                    .try_into()
                    .map_err(|_| -libc::EINVAL)?,
            );
            if h != 0 {
                return Err(-libc::EINVAL);
            }
        }
        let pitch0 = u32::from_ne_bytes(in_data[36..40].try_into().map_err(|_| -libc::EINVAL)?);
        let offset0 = u32::from_ne_bytes(in_data[52..56].try_into().map_err(|_| -libc::EINVAL)?);
        let min_row_bytes = width
            .checked_mul(bpp.div_ceil(8))
            .ok_or(-libc::EINVAL)?;
        if pitch0 < min_row_bytes {
            return Err(-libc::EINVAL);
        }
        let plane_bytes = u64::from(pitch0)
            .checked_mul(u64::from(height))
            .ok_or(-libc::EINVAL)?;
        let req_end = u64::from(offset0)
            .checked_add(plane_bytes)
            .ok_or(-libc::EINVAL)?;
        if handle0 != 0
            && let Some(gem_id) = self.node.gem_id_for_handle(fh, handle0)
            && let Some(obj) = self.shared.gem_object(gem_id)
        {
            match obj.backing {
                GemBacking::Prime(ref token) => {
                    if offset0 != 0 || req_end > token.size {
                        return Err(-libc::EINVAL);
                    }
                }
                GemBacking::Dumb(ref info) => {
                    if req_end > info.size {
                        return Err(-libc::EINVAL);
                    }
                }
            }
        }
        Ok(())
    }

    fn validate_atomic_scanout(&self, in_data: &[u8], out_size: u32) -> Result<(), i32> {
        if in_data.len() < ATOMIC_SIZE || out_size as usize != ATOMIC_SIZE {
            return Ok(());
        }
        let count_objs =
            u32::from_ne_bytes(in_data[4..8].try_into().map_err(|_| -libc::EINVAL)?) as usize;
        if count_objs == 0 || count_objs > 64 {
            return Ok(());
        }
        let stage2_len = ATOMIC_SIZE + count_objs * 8;
        if in_data.len() < stage2_len {
            return Ok(());
        }
        let mut objs = Vec::with_capacity(count_objs);
        let mut count_props = Vec::with_capacity(count_objs);
        let mut total_props = 0usize;
        for i in 0..count_objs {
            let oid = u32::from_ne_bytes(
                in_data[ATOMIC_SIZE + i * 4..ATOMIC_SIZE + i * 4 + 4]
                    .try_into()
                    .map_err(|_| -libc::EINVAL)?,
            );
            let cp = u32::from_ne_bytes(
                in_data[ATOMIC_SIZE + count_objs * 4 + i * 4..ATOMIC_SIZE + count_objs * 4 + i * 4 + 4]
                    .try_into()
                    .map_err(|_| -libc::EINVAL)?,
            ) as usize;
            total_props = total_props.checked_add(cp).ok_or(-libc::EINVAL)?;
            if total_props > 256 {
                return Err(-libc::EINVAL);
            }
            objs.push(oid);
            count_props.push(cp);
        }
        let stage3_len = stage2_len + total_props * 12;
        if in_data.len() != stage3_len {
            return Ok(());
        }

        let props_off = stage2_len;
        let vals_off = stage2_len + total_props * 4;
        let outputs = self.shared.outputs_snapshot();

        // Collect per-CRTC mode updates in this atomic commit.
        let mut crtc_mode_override: HashMap<u32, Option<(u32, u32)>> = HashMap::new();
        #[derive(Default)]
        struct PlaneUpdates {
            fb_id: Option<u32>,
            crtc_id: Option<u32>,
            src_x: Option<u32>,
            src_y: Option<u32>,
            src_w: Option<u32>,
            src_h: Option<u32>,
            crtc_x: Option<i32>,
            crtc_y: Option<i32>,
            crtc_w: Option<u32>,
            crtc_h: Option<u32>,
        }
        let mut plane_updates: HashMap<u32, PlaneUpdates> = HashMap::new();

        let mut idx = 0usize;
        for (obj_i, &obj_id) in objs.iter().enumerate() {
            for _ in 0..count_props[obj_i] {
                let prop_id = u32::from_ne_bytes(
                    in_data[props_off + idx * 4..props_off + idx * 4 + 4]
                        .try_into()
                        .map_err(|_| -libc::EINVAL)?,
                );
                let val = u64::from_ne_bytes(
                    in_data[vals_off + idx * 8..vals_off + idx * 8 + 8]
                        .try_into()
                        .map_err(|_| -libc::EINVAL)?,
                );
                idx += 1;

                if prop_id == PROP_SUGGESTED_X || prop_id == PROP_SUGGESTED_Y {
                    return Err(-libc::EINVAL);
                }

                if outputs.iter().any(|o| o.crtc_id == obj_id) && prop_id == PROP_MODE_ID {
                    if val == 0 {
                        crtc_mode_override.insert(obj_id, None);
                    } else if let Ok(bid) = u32::try_from(val)
                        && let Some(meta) = self.mode_blobs.get(&bid)
                    {
                        crtc_mode_override.insert(obj_id, Some(meta.dims));
                    }
                } else if outputs
                    .iter()
                    .any(|o| o.primary_plane_id == obj_id || o.cursor_plane_id == obj_id)
                {
                    let pu = plane_updates.entry(obj_id).or_default();
                    match prop_id {
                        PROP_FB_ID => {
                            pu.fb_id = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_CRTC_ID => {
                            pu.crtc_id = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_SRC_X => {
                            pu.src_x = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_SRC_Y => {
                            pu.src_y = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_SRC_W => {
                            pu.src_w = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_SRC_H => {
                            pu.src_h = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_CRTC_X => {
                            pu.crtc_x = Some(decode_signed_crtc_coord(val)?);
                        }
                        PROP_CRTC_Y => {
                            pu.crtc_y = Some(decode_signed_crtc_coord(val)?);
                        }
                        PROP_CRTC_W => {
                            pu.crtc_w = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        PROP_CRTC_H => {
                            pu.crtc_h = Some(u32::try_from(val).map_err(|_| -libc::EINVAL)?);
                        }
                        _ => {}
                    }
                }
            }
        }

        let backings = self.backings.lock().map_err(|_| -libc::EIO)?;
        for (plane_id, pu) in plane_updates {
            let Some((out, is_primary)) = outputs.iter().find_map(|o| {
                if o.primary_plane_id == plane_id {
                    Some((o, true))
                } else if o.cursor_plane_id == plane_id {
                    Some((o, false))
                } else {
                    None
                }
            }) else {
                continue;
            };
            let Some(fb_id) = pu.fb_id else {
                continue;
            };
            if fb_id == 0 {
                continue;
            }
            let Some(fb) = self.fb_meta.get(&fb_id) else {
                // Unknown FB ID: let sv-drm return -ENOENT.
                continue;
            };

            let allowed_formats = if is_primary {
                PRIMARY_FORMATS
            } else {
                CURSOR_FORMATS
            };
            if !allowed_formats.contains(&fb.fourcc) {
                return Err(-libc::EINVAL);
            }

            match &fb.backing {
                GemBacking::Prime(token) => {
                    if fb.modifier != DRM_FORMAT_MOD_LINEAR || fb.offset != 0 {
                        return Err(-libc::EINVAL);
                    }
                    if !backings.prime_fds.contains_key(&token.nonce) {
                        return Err(-libc::EINVAL);
                    }
                }
                GemBacking::Dumb(_) => {
                    if !matches!(
                        fb.fourcc,
                        DRM_FORMAT_ARGB8888
                            | DRM_FORMAT_XRGB8888
                            | DRM_FORMAT_ABGR2101010
                            | DRM_FORMAT_XBGR2101010
                            | DRM_FORMAT_ARGB2101010
                            | DRM_FORMAT_XRGB2101010
                    ) {
                        return Err(-libc::EINVAL);
                    }
                }
            }

            // Validate source rect bounds if explicitly specified.
            let sx = pu.src_x.unwrap_or(0);
            let sy = pu.src_y.unwrap_or(0);
            let sw = pu.src_w.unwrap_or(0);
            let sh = pu.src_h.unwrap_or(0);
            if sw != 0 || sh != 0 || sx != 0 || sy != 0 {
                if (sx & 0xffff) != 0
                    || (sy & 0xffff) != 0
                    || (sw & 0xffff) != 0
                    || (sh & 0xffff) != 0
                    || sw == 0
                    || sh == 0
                {
                    return Err(-libc::EINVAL);
                }
                let src_x_px = sx >> 16;
                let src_y_px = sy >> 16;
                let src_w_px = sw >> 16;
                let src_h_px = sh >> 16;
                if src_x_px.saturating_add(src_w_px) > fb.width
                    || src_y_px.saturating_add(src_h_px) > fb.height
                {
                    return Err(-libc::EINVAL);
                }
                if is_primary
                    && (src_x_px != 0
                        || src_y_px != 0
                        || src_w_px != fb.width
                        || src_h_px != fb.height)
                {
                    return Err(-libc::EINVAL);
                }
            }

            if is_primary {
                let cx = pu.crtc_x.unwrap_or(0);
                let cy = pu.crtc_y.unwrap_or(0);
                let cw = pu.crtc_w.unwrap_or(0);
                let ch = pu.crtc_h.unwrap_or(0);
                if cx != 0 || cy != 0 {
                    return Err(-libc::EINVAL);
                }
                if (cw != 0 && cw != fb.width) || (ch != 0 && ch != fb.height) {
                    return Err(-libc::EINVAL);
                }
                let target_crtc = pu.crtc_id.unwrap_or(out.crtc_id);
                let mode_dims = crtc_mode_override.get(&target_crtc).copied().unwrap_or_else(|| {
                    out.active_mode
                        .as_ref()
                        .map(|m| (u32::from(m.hdisplay), u32::from(m.vdisplay)))
                });
                if let Some((mw, mh)) = mode_dims
                    && cw != 0
                    && ch != 0
                    && (fb.width != mw || fb.height != mh)
                {
                    return Err(-libc::EINVAL);
                }
            }
        }
        Ok(())
    }

    fn record_post_ioctl_state(&mut self, fh: u64, nr: u32, in_data: &[u8], out_data: &[u8]) {
        match nr {
            DRM_SET_CLIENT_CAP if in_data.len() >= 16 => {
                if let (Ok(cap_b), Ok(val_b)) =
                    (in_data[0..8].try_into(), in_data[8..16].try_into())
                {
                    let cap = u64::from_ne_bytes(cap_b);
                    let val = u64::from_ne_bytes(val_b);
                    if cap == DRM_CLIENT_CAP_ATOMIC {
                        self.fh_atomic.insert(fh, val != 0);
                    }
                }
            }
            DRM_MODE_CREATEPROPBLOB if in_data.len() >= 16 && out_data.len() >= 16 => {
                if let (Ok(len_b), Ok(id_b)) =
                    (in_data[8..12].try_into(), out_data[12..16].try_into())
                {
                    let blob_len = u32::from_ne_bytes(len_b) as usize;
                    let blob_id = u32::from_ne_bytes(id_b);
                    if blob_id != 0
                        && blob_len == 68
                        && in_data.len() >= 16 + 68
                        && let Some(mode) = DrmModeInfo::from_bytes(&in_data[16..16 + 68])
                    {
                        self.mode_blobs.insert(
                            blob_id,
                            ModeBlobMeta {
                                owner_fh: fh,
                                dims: (u32::from(mode.hdisplay), u32::from(mode.vdisplay)),
                            },
                        );
                    }
                }
            }
            DRM_MODE_DESTROYPROPBLOB if in_data.len() >= 4 => {
                if let Ok(b) = in_data[0..4].try_into() {
                    let blob_id = u32::from_ne_bytes(b);
                    self.mode_blobs.remove(&blob_id);
                }
            }
            DRM_MODE_ADDFB if in_data.len() >= FB_CMD_SIZE && out_data.len() >= 4 => {
                if let (Ok(fb_b), Ok(w_b), Ok(h_b), Ok(bpp_b), Ok(depth_b), Ok(handle_b)) = (
                    out_data[0..4].try_into(),
                    in_data[4..8].try_into(),
                    in_data[8..12].try_into(),
                    in_data[16..20].try_into(),
                    in_data[20..24].try_into(),
                    in_data[24..28].try_into(),
                ) {
                    let fb_id = u32::from_ne_bytes(fb_b);
                    let width = u32::from_ne_bytes(w_b);
                    let height = u32::from_ne_bytes(h_b);
                    let bpp = u32::from_ne_bytes(bpp_b);
                    let depth = u32::from_ne_bytes(depth_b);
                    let handle = u32::from_ne_bytes(handle_b);
                    if let Some(fourcc) = legacy_fb_format(bpp, depth)
                        && let Some(gem_id) = self.node.gem_id_for_handle(fh, handle)
                        && let Some(obj) = self.shared.gem_object(gem_id)
                    {
                        self.fb_meta.insert(
                            fb_id,
                            FbValidationMeta {
                                owner_fh: fh,
                                width,
                                height,
                                offset: 0,
                                fourcc,
                                modifier: DRM_FORMAT_MOD_LINEAR,
                                backing: obj.backing,
                            },
                        );
                    }
                }
            }
            DRM_MODE_ADDFB2 if in_data.len() >= FB_CMD2_SIZE && out_data.len() >= 4 => {
                if let (Ok(fb_b), Ok(w_b), Ok(h_b), Ok(fmt_b), Ok(flags_b), Ok(h0_b), Ok(off0_b), Ok(mod0_b)) = (
                    out_data[0..4].try_into(),
                    in_data[4..8].try_into(),
                    in_data[8..12].try_into(),
                    in_data[12..16].try_into(),
                    in_data[16..20].try_into(),
                    in_data[20..24].try_into(),
                    in_data[52..56].try_into(),
                    in_data[72..80].try_into(),
                ) {
                    let fb_id = u32::from_ne_bytes(fb_b);
                    let width = u32::from_ne_bytes(w_b);
                    let height = u32::from_ne_bytes(h_b);
                    let fourcc = u32::from_ne_bytes(fmt_b);
                    let flags = u32::from_ne_bytes(flags_b);
                    let handle0 = u32::from_ne_bytes(h0_b);
                    let offset = u32::from_ne_bytes(off0_b);
                    let modifier = if flags & DRM_MODE_FB_MODIFIERS != 0 {
                        u64::from_ne_bytes(mod0_b)
                    } else {
                        DRM_FORMAT_MOD_LINEAR
                    };
                    if let Some(gem_id) = self.node.gem_id_for_handle(fh, handle0)
                        && let Some(obj) = self.shared.gem_object(gem_id)
                    {
                        self.fb_meta.insert(
                            fb_id,
                            FbValidationMeta {
                                owner_fh: fh,
                                width,
                                height,
                                offset,
                                fourcc,
                                modifier,
                                backing: obj.backing,
                            },
                        );
                    }
                }
            }
            DRM_MODE_RMFB | DRM_MODE_CLOSEFB if in_data.len() >= 4 => {
                if let Ok(b) = in_data[0..4].try_into() {
                    let fb_id = u32::from_ne_bytes(b);
                    self.fb_meta.remove(&fb_id);
                }
            }
            _ => {}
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
        let clamped_max = (max_bytes as usize).min(crate::protocol::MAX_FRAME_LEN - 64);

        match self.shared.read_events(fh, clamped_max) {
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
        let owns_gem = self
            .node
            .files
            .get(&fh)
            .is_some_and(|f| f.by_gem_id.contains_key(&info.gem_id));
        if !owns_gem {
            return Err(-libc::EPERM);
        }
        self.prune_dead_backings();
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
        let BackingStore {
            prime_fds,
            prime_gem_ids,
            dumb_backings,
        } = &mut *backings;
        dumb_backings.retain(|&gem_id, _| self.shared.dumb_buffer_by_gem_id(gem_id).is_some());
        let shared = &self.shared;
        prime_gem_ids.retain(|_, gid| shared.gem_object(*gid).is_some());
        prime_fds.retain(|nonce, _| {
            prime_gem_ids
                .get(nonce)
                .is_some_and(|&gid| shared.gem_object(gid).is_some())
        });
    }
}

fn drm_finish_with_out_ptrs(
    arg: u64,
    out_size: u32,
    mut st: Vec<u8>,
    extras: Vec<(IoVec, Vec<u8>)>,
) -> Result<DrmIoctlReply, i32> {
    let whole = IoVec {
        base: arg,
        len: st.len() as u64,
    };
    let mut output = vec![whole];
    let mut extra_bytes = Vec::new();
    for (iov, bytes) in extras {
        if !bytes.is_empty() {
            if iov.base == 0 {
                return Err(-libc::EFAULT);
            }
            output.push(iov);
            extra_bytes.extend_from_slice(&bytes);
        }
    }
    let total: u64 = output.iter().map(|v| v.len).sum();
    if u64::from(out_size) != total {
        return Ok(DrmIoctlReply::Retry {
            input: vec![whole],
            output,
        });
    }
    st.extend_from_slice(&extra_bytes);
    Ok(DrmIoctlReply::Done {
        result: 0,
        out_data: st,
    })
}

fn validate_prime_host_fd(raw_fd: RawFd, expected_min_size: u64) -> Result<(), i32> {
    if raw_fd < 0 {
        return Err(-libc::EBADF);
    }
    // SAFETY: libc::stat contains only fields with valid all-zero representations.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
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

        let (kind, _wake2) = broker.attach(fh).unwrap();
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
        let (kind, _wake2) = broker.attach(fh).unwrap();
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
        let before = Instant::now() + INFLIGHT_TTL / 2;
        broker.reap_expired_inflight_at(before);
        assert_eq!(broker.open_count(), 1);

        // After TTL expires, entry is reaped and DRM master is released.
        let after = Instant::now() + INFLIGHT_TTL + Duration::from_secs(1);
        broker.reap_expired_inflight_at(after);
        assert_eq!(broker.open_count(), 0);
        assert_eq!(broker.active_master(), None);
        assert_eq!(broker.attach(fh).err(), Some(-libc::ENOENT));
    }

    struct TestMem {
        buf: Vec<u8>,
    }

    impl TestMem {
        fn new() -> Self {
            Self { buf: vec![0u8; 4096] }
        }

        fn alloc(&mut self, data: Vec<u8>) -> u64 {
            let off = (self.buf.len() + 7) & !7;
            self.buf.resize(off, 0);
            self.buf.extend_from_slice(&data);
            off as u64
        }

        fn read(&self, addr: u64, len: usize) -> &[u8] {
            &self.buf[addr as usize..addr as usize + len]
        }

        fn write(&mut self, addr: u64, data: &[u8]) {
            self.buf[addr as usize..addr as usize + data.len()].copy_from_slice(data);
        }
    }

    fn drive_broker_ioctl(
        broker: &mut DrmBroker,
        mem: &mut TestMem,
        fh: u64,
        cmd: u32,
        arg: u64,
        prime_token: &[u8],
        prime_host_fd: Option<OwnedFd>,
    ) -> Result<i32, i32> {
        let mut in_iovs: Vec<IoVec> = Vec::new();
        let mut out_iovs: Vec<IoVec> = Vec::new();
        for _ in 0..8 {
            let mut in_bytes = Vec::new();
            for v in &in_iovs {
                in_bytes.extend_from_slice(mem.read(v.base, v.len as usize));
            }
            let out_size: u32 = out_iovs.iter().map(|v| v.len as u32).sum();
            let round_fd = if in_bytes.is_empty() {
                None
            } else {
                prime_host_fd.as_ref().and_then(|fd| fd.try_clone().ok())
            };
            match broker.ioctl(
                fh,
                0,
                100,
                cmd,
                arg,
                out_size,
                &in_bytes,
                prime_token,
                round_fd,
            )? {
                DrmIoctlReply::Retry { input, output } => {
                    in_iovs = input;
                    out_iovs = output;
                }
                DrmIoctlReply::Done { result, out_data }
                | DrmIoctlReply::PrimeExportDone {
                    result, out_data, ..
                } => {
                    let mut pos = 0usize;
                    for v in &out_iovs {
                        let n = v.len as usize;
                        mem.write(v.base, &out_data[pos..pos + n]);
                        pos += n;
                    }
                    return Ok(result);
                }
            }
        }
        panic!("ioctl exceeded retry rounds");
    }

    #[test]
    fn connector_exposes_hotplug_mode_update_and_suggested_xy_properties() {
        use dwsl_drm::kms::{CONNECTOR_ID, PROP_HOTPLUG_MODE_UPDATE};

        let mut broker = DrmBroker::new();
        let mut mem = TestMem::new();
        let (fh, _wake, _xfer) = broker.open(DrmNodeKind::Primary, 0, 100).unwrap();

        // Enable atomic client cap so all connector properties are visible.
        let mut cap = [0u8; 16];
        cap[0..8].copy_from_slice(&DRM_CLIENT_CAP_ATOMIC.to_ne_bytes());
        cap[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let cap_addr = mem.alloc(cap.to_vec());
        assert_eq!(
            drive_broker_ioctl(&mut broker, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), cap_addr, &[], None),
            Ok(0)
        );

        // Query connector properties via DRM_MODE_OBJ_GETPROPERTIES.
        let props_buf = mem.alloc(vec![0u8; 64 * 4]);
        let vals_buf = mem.alloc(vec![0u8; 64 * 8]);
        let mut req = [0u8; OBJ_GET_PROPERTIES_SIZE];
        req[0..8].copy_from_slice(&props_buf.to_ne_bytes());
        req[8..16].copy_from_slice(&vals_buf.to_ne_bytes());
        req[16..20].copy_from_slice(&64u32.to_ne_bytes());
        req[20..24].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        req[24..28].copy_from_slice(&DRM_MODE_OBJECT_CONNECTOR.to_ne_bytes());
        let req_addr = mem.alloc(req.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_OBJ_GETPROPERTIES, OBJ_GET_PROPERTIES_SIZE as u32),
                req_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let count = u32::from_ne_bytes(mem.read(req_addr + 16, 4).try_into().unwrap()) as usize;
        let mut pairs = Vec::new();
        for i in 0..count {
            let pid = u32::from_ne_bytes(mem.read(props_buf + (i * 4) as u64, 4).try_into().unwrap());
            let val = u64::from_ne_bytes(mem.read(vals_buf + (i * 8) as u64, 8).try_into().unwrap());
            pairs.push((pid, val));
        }
        assert!(pairs.contains(&(PROP_HOTPLUG_MODE_UPDATE, 1)), "{pairs:?}");
        assert!(pairs.contains(&(PROP_SUGGESTED_X, 0)), "{pairs:?}");
        assert!(pairs.contains(&(PROP_SUGGESTED_Y, 0)), "{pairs:?}");

        // Query DRM_MODE_GETPROPERTY metadata for suggested X and suggested Y.
        for (prop_id, expected_name) in [
            (PROP_SUGGESTED_X, "suggested X"),
            (PROP_SUGGESTED_Y, "suggested Y"),
        ] {
            let val_arr = mem.alloc(vec![0u8; 16]);
            let mut gp = [0u8; GET_PROPERTY_SIZE];
            gp[0..8].copy_from_slice(&val_arr.to_ne_bytes());
            gp[16..20].copy_from_slice(&prop_id.to_ne_bytes());
            gp[56..60].copy_from_slice(&2u32.to_ne_bytes());
            let gp_addr = mem.alloc(gp.to_vec());
            assert_eq!(
                drive_broker_ioctl(
                    &mut broker,
                    &mut mem,
                    fh,
                    drm_ioc(3, DRM_MODE_GETPROPERTY, GET_PROPERTY_SIZE as u32),
                    gp_addr,
                    &[],
                    None,
                ),
                Ok(0)
            );
            let flags = u32::from_ne_bytes(mem.read(gp_addr + 20, 4).try_into().unwrap());
            assert_eq!(flags, DRM_MODE_PROP_RANGE | DRM_MODE_PROP_IMMUTABLE);
            let raw_name = mem.read(gp_addr + 24, 32);
            let nul = raw_name.iter().position(|&b| b == 0).unwrap_or(32);
            assert_eq!(std::str::from_utf8(&raw_name[..nul]).unwrap(), expected_name);
            let min_v = u64::from_ne_bytes(mem.read(val_arr, 8).try_into().unwrap());
            let max_v = u64::from_ne_bytes(mem.read(val_arr + 8, 8).try_into().unwrap());
            assert_eq!((min_v, max_v), (0, u32::MAX as u64));
        }

        // Also verify DRM_MODE_GETCONNECTOR includes HOTPLUG_MODE_UPDATE + suggested X/Y.
        let enc_buf = mem.alloc(vec![0u8; 16]);
        let mode_buf = mem.alloc(vec![0u8; 4 * 68]);
        let cprops_buf = mem.alloc(vec![0u8; 64 * 4]);
        let cvals_buf = mem.alloc(vec![0u8; 64 * 8]);
        let mut gc = [0u8; GET_CONNECTOR_SIZE];
        gc[0..8].copy_from_slice(&enc_buf.to_ne_bytes());
        gc[8..16].copy_from_slice(&mode_buf.to_ne_bytes());
        gc[16..24].copy_from_slice(&cprops_buf.to_ne_bytes());
        gc[24..32].copy_from_slice(&cvals_buf.to_ne_bytes());
        gc[32..36].copy_from_slice(&4u32.to_ne_bytes());
        gc[36..40].copy_from_slice(&64u32.to_ne_bytes());
        gc[40..44].copy_from_slice(&4u32.to_ne_bytes());
        gc[48..52].copy_from_slice(&CONNECTOR_ID.to_ne_bytes());
        let gc_addr = mem.alloc(gc.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_GETCONNECTOR, GET_CONNECTOR_SIZE as u32),
                gc_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let ccount = u32::from_ne_bytes(mem.read(gc_addr + 36, 4).try_into().unwrap()) as usize;
        let mut cpairs = Vec::new();
        for i in 0..ccount {
            let pid = u32::from_ne_bytes(mem.read(cprops_buf + (i * 4) as u64, 4).try_into().unwrap());
            let val = u64::from_ne_bytes(mem.read(cvals_buf + (i * 8) as u64, 8).try_into().unwrap());
            cpairs.push((pid, val));
        }
        assert!(cpairs.contains(&(PROP_HOTPLUG_MODE_UPDATE, 1)), "{cpairs:?}");
        assert!(cpairs.contains(&(PROP_SUGGESTED_X, 0)), "{cpairs:?}");
        assert!(cpairs.contains(&(PROP_SUGGESTED_Y, 0)), "{cpairs:?}");
    }

    #[test]
    fn atomic_test_only_validates_prime_direct_scanout_and_rejects_unscannable_commits() {
        use dwsl_drm::kms::{
            CONNECTOR_ID, CREATE_BLOB_SIZE, CRTC_ID, DRM_CLIENT_CAP_UNIVERSAL_PLANES,
            DRM_MODE_ATOMIC_ALLOW_MODESET, DRM_MODE_ATOMIC_TEST_ONLY, PRIMARY_PLANE_ID,
            PROP_ACTIVE,
        };

        let mut broker = DrmBroker::new();
        let mut mem = TestMem::new();
        let (fh, _wake, _xfer) = broker.open(DrmNodeKind::Primary, 0, 100).unwrap();

        for cap_id in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap = [0u8; 16];
            cap[0..8].copy_from_slice(&cap_id.to_ne_bytes());
            cap[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let a = mem.alloc(cap.to_vec());
            assert_eq!(
                drive_broker_ioctl(&mut broker, &mut mem, fh, drm_ioc(1, DRM_SET_CLIENT_CAP, 16), a, &[], None),
                Ok(0)
            );
        }

        // Create mode blob 1280x800.
        let mode = DrmModeInfo::new(1280, 800, 60, true);
        let mode_addr = mem.alloc(mode.to_bytes().to_vec());
        let mut cb = [0u8; CREATE_BLOB_SIZE];
        cb[0..8].copy_from_slice(&mode_addr.to_ne_bytes());
        cb[8..12].copy_from_slice(&68u32.to_ne_bytes());
        let cb_addr = mem.alloc(cb.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
                cb_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let mode_blob_id = u32::from_ne_bytes(mem.read(cb_addr + 12, 4).try_into().unwrap());

        // Import a valid fullscreen 1280x800 PRIME buffer WITH retained host fd.
        let tok_good = Token {
            name: "/sv-shared-wc-test-scanout-good".to_owned(),
            record: String::new(),
            nonce: [0x11; 16],
            size: 1280 * 800 * 4,
        };
        let good_fd = create_unlinked_file(b"/tmp/wc-prime-good-XXXXXX\0", tok_good.size).unwrap();
        let p1_addr = mem.alloc(vec![0u8; 12]);
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
                p1_addr,
                &tok_good.encode(),
                Some(good_fd),
            ),
            Ok(0)
        );
        let h_good = u32::from_ne_bytes(mem.read(p1_addr, 4).try_into().unwrap());

        let mut fb_good = [0u8; FB_CMD2_SIZE];
        fb_good[4..8].copy_from_slice(&1280u32.to_ne_bytes());
        fb_good[8..12].copy_from_slice(&800u32.to_ne_bytes());
        fb_good[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb_good[20..24].copy_from_slice(&h_good.to_ne_bytes());
        fb_good[36..40].copy_from_slice(&(1280u32 * 4).to_ne_bytes());
        let fb_good_addr = mem.alloc(fb_good.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                fb_good_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let fb_good_id = u32::from_ne_bytes(mem.read(fb_good_addr, 4).try_into().unwrap());

        // Helper to issue DRM_MODE_ATOMIC TEST_ONLY for primary plane scanout.
        let run_atomic = |broker: &mut DrmBroker,
                          mem: &mut TestMem,
                          fb_id: u32,
                          src_w: u32,
                          src_h: u32,
                          crtc_x: i32,
                          crtc_w: u32,
                          crtc_h: u32|
         -> Result<i32, i32> {
            let objs = [CONNECTOR_ID, CRTC_ID, PRIMARY_PLANE_ID];
            let counts = [1u32, 2u32, 8u32];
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
                PROP_CRTC_W,
                PROP_CRTC_H,
            ];
            let vals = [
                u64::from(CRTC_ID),
                1u64,
                u64::from(mode_blob_id),
                u64::from(fb_id),
                u64::from(CRTC_ID),
                0u64,
                0u64,
                u64::from(src_w) << 16,
                u64::from(src_h) << 16,
                (crtc_x as i64) as u64,
                u64::from(crtc_w),
                u64::from(crtc_h),
            ];
            let counts_fixed = [1u32, 2u32, 9u32];
            let _ = counts;
            let objs_addr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let counts_addr = mem.alloc(counts_fixed.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let props_addr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let vals_addr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
            let mut atom = [0u8; ATOMIC_SIZE];
            let flags = DRM_MODE_ATOMIC_TEST_ONLY | DRM_MODE_ATOMIC_ALLOW_MODESET;
            atom[0..4].copy_from_slice(&flags.to_ne_bytes());
            atom[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
            atom[8..16].copy_from_slice(&objs_addr.to_ne_bytes());
            atom[16..24].copy_from_slice(&counts_addr.to_ne_bytes());
            atom[24..32].copy_from_slice(&props_addr.to_ne_bytes());
            atom[32..40].copy_from_slice(&vals_addr.to_ne_bytes());
            let atom_addr = mem.alloc(atom.to_vec());
            drive_broker_ioctl(
                broker,
                mem,
                fh,
                drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
                atom_addr,
                &[],
                None,
            )
        };

        // Fullscreen 1280x800 linear PRIME buffer passes TEST_ONLY.
        assert_eq!(run_atomic(&mut broker, &mut mem, fb_good_id, 1280, 800, 0, 1280, 800), Ok(0));
        // Cropped / scaled / offset primary scanout cleanly rejected with -EINVAL.
        assert_eq!(
            run_atomic(&mut broker, &mut mem, fb_good_id, 640, 400, 0, 1280, 800),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            run_atomic(&mut broker, &mut mem, fb_good_id, 1280, 800, 10, 1280, 800),
            Err(-libc::EINVAL)
        );

        // PRIME buffer without retained host backing fd is rejected with -EINVAL in TEST_ONLY.
        let tok_nofd = Token {
            name: "/sv-shared-wc-test-scanout-nofd".to_owned(),
            record: String::new(),
            nonce: [0x22; 16],
            size: 1280 * 800 * 4,
        };
        let p2_addr = mem.alloc(vec![0u8; 12]);
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
                p2_addr,
                &tok_nofd.encode(),
                None,
            ),
            Ok(0)
        );
        let h_nofd = u32::from_ne_bytes(mem.read(p2_addr, 4).try_into().unwrap());
        let mut fb_nofd = [0u8; FB_CMD2_SIZE];
        fb_nofd[4..8].copy_from_slice(&1280u32.to_ne_bytes());
        fb_nofd[8..12].copy_from_slice(&800u32.to_ne_bytes());
        fb_nofd[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb_nofd[20..24].copy_from_slice(&h_nofd.to_ne_bytes());
        fb_nofd[36..40].copy_from_slice(&(1280u32 * 4).to_ne_bytes());
        let fb_nofd_addr = mem.alloc(fb_nofd.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                fb_nofd_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let fb_nofd_id = u32::from_ne_bytes(mem.read(fb_nofd_addr, 4).try_into().unwrap());
        assert_eq!(
            run_atomic(&mut broker, &mut mem, fb_nofd_id, 1280, 800, 0, 1280, 800),
            Err(-libc::EINVAL)
        );
    }

    #[test]
    fn atomic_accepts_unsigned_u32_negative_crtc_coords_and_cleans_up_mode_blobs_on_close() {
        use dwsl_drm::kms::{
            CREATE_BLOB_SIZE, CREATE_DUMB_SIZE, CRTC_ID, CURSOR_PLANE_ID,
            DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_MODE_ATOMIC_TEST_ONLY, DRM_MODE_CREATE_DUMB,
        };

        assert_eq!(decode_signed_crtc_coord((-16i32) as i64 as u64), Ok(-16));
        assert_eq!(decode_signed_crtc_coord((-16i32) as u32 as u64), Ok(-16));
        assert_eq!(decode_signed_crtc_coord(42u64), Ok(42));
        assert_eq!(decode_signed_crtc_coord(0x1_0000_0000u64), Err(-libc::EINVAL));

        let mut broker = DrmBroker::new();
        let (fh1, _w1, _t1) = broker.open(DrmNodeKind::Primary, 0, 1).unwrap();
        let (fh2, _w2, _t2) = broker.open(DrmNodeKind::Primary, 0, 2).unwrap();
        let mut mem = TestMem::new();

        // Enable universal planes + atomic on fh1 and create a dumb cursor FB (64x64 ARGB8888).
        for cap_id in [DRM_CLIENT_CAP_UNIVERSAL_PLANES, DRM_CLIENT_CAP_ATOMIC] {
            let mut cap = [0u8; 16];
            cap[0..8].copy_from_slice(&cap_id.to_ne_bytes());
            cap[8..16].copy_from_slice(&1u64.to_ne_bytes());
            let cap_addr = mem.alloc(cap.to_vec());
            assert_eq!(
                drive_broker_ioctl(
                    &mut broker,
                    &mut mem,
                    fh1,
                    drm_ioc(1, DRM_SET_CLIENT_CAP, 16),
                    cap_addr,
                    &[],
                    None,
                ),
                Ok(0)
            );
        }

        let mut dumb = [0u8; CREATE_DUMB_SIZE];
        dumb[0..4].copy_from_slice(&64u32.to_ne_bytes());
        dumb[4..8].copy_from_slice(&64u32.to_ne_bytes());
        dumb[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let dumb_addr = mem.alloc(dumb.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh1,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                dumb_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let handle = u32::from_ne_bytes(mem.read(dumb_addr + 16, 4).try_into().unwrap());
        let pitch = u32::from_ne_bytes(mem.read(dumb_addr + 20, 4).try_into().unwrap());

        let mut fb2 = [0u8; FB_CMD2_SIZE];
        fb2[4..8].copy_from_slice(&64u32.to_ne_bytes());
        fb2[8..12].copy_from_slice(&64u32.to_ne_bytes());
        fb2[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        fb2[20..24].copy_from_slice(&handle.to_ne_bytes());
        fb2[36..40].copy_from_slice(&pitch.to_ne_bytes());
        let fb2_addr = mem.alloc(fb2.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh1,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                fb2_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let cursor_fb_id = u32::from_ne_bytes(mem.read(fb2_addr, 4).try_into().unwrap());

        // Atomic TEST_ONLY placing the cursor plane at (-12, -8) encoded as unsigned u32.
        let objs = [CURSOR_PLANE_ID];
        let counts = [6u32];
        let props = [
            PROP_FB_ID,
            PROP_CRTC_ID,
            PROP_CRTC_X,
            PROP_CRTC_Y,
            PROP_CRTC_W,
            PROP_CRTC_H,
        ];
        let vals = [
            u64::from(cursor_fb_id),
            u64::from(CRTC_ID),
            u64::from((-12i32) as u32),
            u64::from((-8i32) as u32),
            64u64,
            64u64,
        ];
        let objs_addr = mem.alloc(objs.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let counts_addr = mem.alloc(counts.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let props_addr = mem.alloc(props.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let vals_addr = mem.alloc(vals.iter().flat_map(|v| v.to_ne_bytes()).collect());
        let mut atom = [0u8; ATOMIC_SIZE];
        atom[0..4].copy_from_slice(&DRM_MODE_ATOMIC_TEST_ONLY.to_ne_bytes());
        atom[4..8].copy_from_slice(&(objs.len() as u32).to_ne_bytes());
        atom[8..16].copy_from_slice(&objs_addr.to_ne_bytes());
        atom[16..24].copy_from_slice(&counts_addr.to_ne_bytes());
        atom[24..32].copy_from_slice(&props_addr.to_ne_bytes());
        atom[32..40].copy_from_slice(&vals_addr.to_ne_bytes());
        let atom_addr = mem.alloc(atom.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh1,
                drm_ioc(3, DRM_MODE_ATOMIC, ATOMIC_SIZE as u32),
                atom_addr,
                &[],
                None,
            ),
            Ok(0)
        );

        // Create mode blobs on both fh1 and fh2, then close fh1 and verify only fh1's blob is reclaimed.
        let mode = DrmModeInfo::new(1280, 800, 60, true);
        let mode_addr = mem.alloc(mode.to_bytes().to_vec());

        let mut mk_blob = |broker: &mut DrmBroker, fh: u64| -> u32 {
            let mut req = [0u8; CREATE_BLOB_SIZE];
            req[0..8].copy_from_slice(&mode_addr.to_ne_bytes());
            req[8..12].copy_from_slice(&68u32.to_ne_bytes());
            let req_addr = mem.alloc(req.to_vec());
            assert_eq!(
                drive_broker_ioctl(
                    broker,
                    &mut mem,
                    fh,
                    drm_ioc(3, DRM_MODE_CREATEPROPBLOB, CREATE_BLOB_SIZE as u32),
                    req_addr,
                    &[],
                    None,
                ),
                Ok(0)
            );
            u32::from_ne_bytes(mem.read(req_addr + 12, 4).try_into().unwrap())
        };
        let blob1 = mk_blob(&mut broker, fh1);
        let blob2 = mk_blob(&mut broker, fh2);
        assert!(broker.mode_blobs.contains_key(&blob1));
        assert!(broker.mode_blobs.contains_key(&blob2));

        broker.close(fh1).unwrap();
        assert!(
            !broker.mode_blobs.contains_key(&blob1),
            "closing fh1 must reclaim mode_blobs owned by fh1"
        );
        assert!(
            broker.mode_blobs.contains_key(&blob2),
            "closing fh1 must preserve mode_blobs owned by fh2"
        );

        broker.close(fh2).unwrap();
        assert!(broker.mode_blobs.is_empty());
    }

    #[test]
    fn addfb2_rejects_width_bpp_overflow_and_oversized_prime_plane() {
        let mut broker = DrmBroker::new();
        let mut mem = TestMem::new();
        let (fh, _wake, _xfer) = broker.open(DrmNodeKind::Primary, 0, 200).unwrap();

        // Import a small 4096-byte PRIME buffer.
        let tok = Token {
            name: "/sv-shared-wc-test-small-prime".to_owned(),
            record: String::new(),
            nonce: [0x33; 16],
            size: 4096,
        };
        let fd = create_unlinked_file(b"/tmp/wc-prime-small-XXXXXX\0", tok.size).unwrap();
        let p_addr = mem.alloc(vec![0u8; 12]);
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12),
                p_addr,
                &tok.encode(),
                Some(fd),
            ),
            Ok(0)
        );
        let handle = u32::from_ne_bytes(mem.read(p_addr, 4).try_into().unwrap());

        // 1. width * 4 overflows u32 (0x5000_0000 * 4 = 0x1_4000_0000) with pitch = u32::MAX.
        let mut overflow_fb = [0u8; FB_CMD2_SIZE];
        overflow_fb[4..8].copy_from_slice(&0x5000_0000u32.to_ne_bytes());
        overflow_fb[8..12].copy_from_slice(&1u32.to_ne_bytes());
        overflow_fb[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        overflow_fb[20..24].copy_from_slice(&handle.to_ne_bytes());
        overflow_fb[36..40].copy_from_slice(&u32::MAX.to_ne_bytes());
        let ov_addr = mem.alloc(overflow_fb.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                ov_addr,
                &[],
                None,
            ),
            Err(-libc::EINVAL)
        );

        // 2. Plane size (64 * 4 * 64 = 16384) exceeds PRIME token.size (4096) -> -EINVAL.
        let mut oversized_fb = [0u8; FB_CMD2_SIZE];
        oversized_fb[4..8].copy_from_slice(&64u32.to_ne_bytes());
        oversized_fb[8..12].copy_from_slice(&64u32.to_ne_bytes());
        oversized_fb[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        oversized_fb[20..24].copy_from_slice(&handle.to_ne_bytes());
        oversized_fb[36..40].copy_from_slice(&(64u32 * 4).to_ne_bytes());
        let os_addr = mem.alloc(oversized_fb.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                os_addr,
                &[],
                None,
            ),
            Err(-libc::EINVAL)
        );

        // 3. Valid 32x32x4 = 4096-byte FB fits within token.size and succeeds.
        let mut ok_fb = [0u8; FB_CMD2_SIZE];
        ok_fb[4..8].copy_from_slice(&32u32.to_ne_bytes());
        ok_fb[8..12].copy_from_slice(&32u32.to_ne_bytes());
        ok_fb[12..16].copy_from_slice(&DRM_FORMAT_ARGB8888.to_ne_bytes());
        ok_fb[20..24].copy_from_slice(&handle.to_ne_bytes());
        ok_fb[36..40].copy_from_slice(&(32u32 * 4).to_ne_bytes());
        let ok_addr = mem.alloc(ok_fb.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_ADDFB2, FB_CMD2_SIZE as u32),
                ok_addr,
                &[],
                None,
            ),
            Ok(0)
        );
    }

    #[test]
    fn dumb_mmap_rejects_unrelated_fh_stealing_another_clients_framebuffer() {
        use dwsl_drm::kms::{DRM_MODE_CREATE_DUMB, DRM_MODE_MAP_DUMB};

        let mut broker = DrmBroker::new();
        let mut mem = TestMem::new();
        let (fh_owner, _w1, _t1) = broker.open(DrmNodeKind::Primary, 1000, 101).unwrap();
        let (fh_render, _w2, _t2) = broker.open(DrmNodeKind::Render, 1000, 102).unwrap();
        let (fh_other_primary, _w3, _t3) = broker.open(DrmNodeKind::Primary, 1000, 103).unwrap();

        // Owner creates a 64x64x32 dumb buffer and maps it.
        let mut create = [0u8; 32];
        create[0..4].copy_from_slice(&64u32.to_ne_bytes()); // height
        create[4..8].copy_from_slice(&64u32.to_ne_bytes()); // width
        create[8..12].copy_from_slice(&32u32.to_ne_bytes()); // bpp
        let create_addr = mem.alloc(create.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh_owner,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, 32),
                create_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let handle = u32::from_ne_bytes(mem.read(create_addr + 16, 4).try_into().unwrap());

        let mut map_req = [0u8; 16];
        map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
        let map_addr = mem.alloc(map_req.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh_owner,
                drm_ioc(3, DRM_MODE_MAP_DUMB, 16),
                map_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        let mmap_offset = u64::from_ne_bytes(mem.read(map_addr + 8, 8).try_into().unwrap());

        // Owner can map its own dumb buffer.
        assert!(broker.dumb_mmap(fh_owner, mmap_offset).is_ok());

        // Unrelated render and primary clients MUST NOT steal owner's framebuffer backing FD.
        assert_eq!(
            broker.dumb_mmap(fh_render, mmap_offset).err(),
            Some(-libc::EPERM)
        );
        assert_eq!(
            broker.dumb_mmap(fh_other_primary, mmap_offset).err(),
            Some(-libc::EPERM)
        );
    }

    #[test]
    fn dumb_backings_enforces_max_cap_and_reclaims_on_close() {
        use dwsl_drm::kms::{CREATE_DUMB_SIZE, DRM_MODE_CREATE_DUMB, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE};

        let mut broker = DrmBroker::new();
        let mut mem = TestMem::new();
        let mut fhs = Vec::new();
        let mut mapped = 0usize;

        // Open multiple files (each capped at MAX_DUMB_PER_FH = 32) to hit MAX_DUMB_BACKINGS = 128.
        for file_idx in 0..5 {
            let (fh, _w, _x) = broker
                .open(DrmNodeKind::Primary, 1000, 100 + file_idx)
                .unwrap();
            fhs.push(fh);
            for _ in 0..MAX_DUMB_PER_FH {
                let mut req = [0u8; CREATE_DUMB_SIZE];
                req[0..4].copy_from_slice(&16u32.to_ne_bytes());
                req[4..8].copy_from_slice(&16u32.to_ne_bytes());
                req[8..12].copy_from_slice(&32u32.to_ne_bytes());
                let create_addr = mem.alloc(req.to_vec());
                assert_eq!(
                    drive_broker_ioctl(
                        &mut broker,
                        &mut mem,
                        fh,
                        drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                        create_addr,
                        &[],
                        None,
                    ),
                    Ok(0)
                );
                let handle = u32::from_ne_bytes(mem.read(create_addr + 16, 4).try_into().unwrap());
                let mut map_req = [0u8; MAP_DUMB_SIZE];
                map_req[0..4].copy_from_slice(&handle.to_ne_bytes());
                let map_addr = mem.alloc(map_req.to_vec());
                assert_eq!(
                    drive_broker_ioctl(
                        &mut broker,
                        &mut mem,
                        fh,
                        drm_ioc(3, DRM_MODE_MAP_DUMB, MAP_DUMB_SIZE as u32),
                        map_addr,
                        &[],
                        None,
                    ),
                    Ok(0)
                );
                let offset = u64::from_ne_bytes(mem.read(map_addr + 8, 8).try_into().unwrap());
                if mapped < MAX_DUMB_BACKINGS {
                    broker.dumb_mmap(fh, offset).unwrap();
                    mapped += 1;
                } else {
                    assert_eq!(broker.dumb_mmap(fh, offset).err(), Some(-libc::ENOMEM));
                    // Releasing the first file reclaims its MAX_DUMB_PER_FH dumb backings.
                    broker.close(fhs.remove(0)).unwrap();
                    broker.dumb_mmap(fh, offset).unwrap();
                    for rem_fh in fhs {
                        broker.close(rem_fh).unwrap();
                    }
                    return;
                }
            }
        }
        panic!("expected to hit MAX_DUMB_BACKINGS cap");
    }

    #[test]
    fn p1_1_p1_2_drm_transfer_proof_dumb_per_fh_and_prime_fds_cap_prune() {
        use dwsl_drm::kms::{CREATE_DUMB_SIZE, DRM_MODE_CREATE_DUMB, DRM_MODE_DESTROY_DUMB};

        // Raise soft RLIMIT_NOFILE up to hard limit (capped at 16384) so opening
        // 512 real PRIME backing FDs never triggers EMFILE alongside parallel tests.
        // SAFETY: `libc::rlimit` is valid when zero-initialized.
        let mut rl: libc::rlimit = unsafe { std::mem::zeroed() };
        // SAFETY: `getrlimit`/`setrlimit` operate on valid local `rlimit` storage.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } == 0 {
            let target = rl.rlim_max.min(16_384);
            if rl.rlim_cur < target {
                rl.rlim_cur = target;
                // SAFETY: raising soft limit within rlim_max.
                let _ = unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) };
            }
        }

        let mut broker = DrmBroker::new();
        let (fh, _wake1, xfer1) = broker.open(DrmNodeKind::Primary, 0, 200).unwrap();

        // Unauthenticated cross-client attach fails even while in_flight pin is active!
        broker.begin_transfer(fh).unwrap();
        assert_eq!(
            broker.attach_authorized(fh, false, None).err(),
            Some(-libc::EPERM)
        );
        // Forged transfer_fd fails with -EPERM.
        let fake = create_transfer_fd(
            DevTransferKind::DrmPrimary,
            DRM_MAJOR,
            DRM_PRIMARY_MINOR,
            fh,
        )
        .unwrap();
        assert_eq!(
            broker.attach_authorized(fh, false, Some(&fake)).err(),
            Some(-libc::EPERM)
        );
        // Genuine transfer_fd succeeds using (transfer_dev, transfer_ino, transfer_nonce)
        // metadata (zero broker-retained transfer_fd) and returns only [wake_fd].
        let (kind, _wake2) = broker.attach_authorized(fh, false, Some(&xfer1)).unwrap();
        assert_eq!(kind, DrmNodeKind::Primary);
        assert_eq!(broker.refs_for(fh), Some(2));
        broker.close(fh).unwrap();

        // Per-fh dumb buffer cap (MAX_DUMB_PER_FH = 32).
        let mut mem = TestMem::new();
        let mut dumb_handles = Vec::new();
        for _ in 0..MAX_DUMB_PER_FH {
            let mut req = [0u8; CREATE_DUMB_SIZE];
            req[0..4].copy_from_slice(&16u32.to_ne_bytes());
            req[4..8].copy_from_slice(&16u32.to_ne_bytes());
            req[8..12].copy_from_slice(&32u32.to_ne_bytes());
            let addr = mem.alloc(req.to_vec());
            assert_eq!(
                drive_broker_ioctl(
                    &mut broker,
                    &mut mem,
                    fh,
                    drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                    addr,
                    &[],
                    None,
                ),
                Ok(0)
            );
            dumb_handles.push(u32::from_ne_bytes(mem.read(addr + 16, 4).try_into().unwrap()));
        }
        // 33rd dumb buffer on same fh must fail with -ENOMEM.
        let mut req33 = [0u8; CREATE_DUMB_SIZE];
        req33[0..4].copy_from_slice(&16u32.to_ne_bytes());
        req33[4..8].copy_from_slice(&16u32.to_ne_bytes());
        req33[8..12].copy_from_slice(&32u32.to_ne_bytes());
        let addr33 = mem.alloc(req33.to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                addr33,
                &[],
                None,
            ),
            Err(-libc::ENOMEM)
        );
        // Destroying one dumb buffer immediately restores headroom.
        let del_addr = mem.alloc(dumb_handles[0].to_ne_bytes().to_vec());
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_DESTROY_DUMB, 4),
                del_addr,
                &[],
                None,
            ),
            Ok(0)
        );
        assert_eq!(
            drive_broker_ioctl(
                &mut broker,
                &mut mem,
                fh,
                drm_ioc(3, DRM_MODE_CREATE_DUMB, CREATE_DUMB_SIZE as u32),
                addr33,
                &[],
                None,
            ),
            Ok(0)
        );

        // PRIME backing cap (MAX_PRIME_BACKINGS = 512) and leak-free retain() pruning.
        let backing_template = create_unlinked_file(b"/tmp/wc-prime-cap-XXXXXX\0", 4096).unwrap();
        let make_token = |idx: u32| -> Token {
            let mut nonce = [0u8; 16];
            nonce[0..4].copy_from_slice(&idx.to_le_bytes());
            nonce[4..8].copy_from_slice(&0xA5A5_5A5Au32.to_le_bytes());
            Token {
                name: format!("/sv-shared-wc-test-prime-{idx}"),
                size: 4096,
                nonce,
                record: String::new(),
            }
        };
        let prime_cmd = drm_ioc(3, DRM_PRIME_FD_TO_HANDLE, 12);
        let mut prime_handles = Vec::new();
        for idx in 0..(MAX_PRIME_BACKINGS as u32) {
            let tok = make_token(idx).encode();
            let dup = backing_template.try_clone().unwrap();
            let mut in_buf = [0u8; 12];
            in_buf[4..8].copy_from_slice(&0u32.to_ne_bytes());
            let reply = broker
                .ioctl(fh, 0, 200, prime_cmd, 0, 12, &in_buf, &tok, Some(dup))
                .unwrap();
            let DrmIoctlReply::Done { result: 0, out_data } = reply else {
                panic!("expected prime import success at idx {idx}");
            };
            prime_handles.push(u32::from_ne_bytes(out_data[0..4].try_into().unwrap()));
        }
        assert_eq!(broker.backings.lock().unwrap().prime_fds.len(), MAX_PRIME_BACKINGS);

        // 513th distinct PRIME import with host_fd must fail with -ENOMEM.
        let tok_over = make_token(MAX_PRIME_BACKINGS as u32).encode();
        let dup_over = backing_template.try_clone().unwrap();
        assert_eq!(
            broker
                .ioctl(fh, 0, 200, prime_cmd, 0, 12, &[0u8; 12], &tok_over, Some(dup_over))
                .err(),
            Some(-libc::ENOMEM)
        );

        // Inject an orphaned prime_fds entry (no prime_gem_ids entry) to confirm
        // retain() prunes even entries that lack a gem_id mapping.
        {
            let mut b = broker.backings.lock().unwrap();
            b.prime_fds
                .insert([0xFFu8; 16], backing_template.try_clone().unwrap());
        }
        // Close one GEM handle -> triggers prune_dead_backings -> removes closed + orphan!
        let close_cmd = drm_ioc(1, DRM_GEM_CLOSE, 8);
        let mut close_req = [0u8; 8];
        close_req[0..4].copy_from_slice(&prime_handles[0].to_ne_bytes());
        broker
            .ioctl(fh, 0, 200, close_cmd, 0, 0, &close_req, &[], None)
            .unwrap();
        assert_eq!(
            broker.backings.lock().unwrap().prime_fds.len(),
            MAX_PRIME_BACKINGS - 1
        );

        // Closing fh releases all remaining GEM handles and prunes prime_fds to 0.
        broker.close(fh).unwrap();
        assert_eq!(broker.backings.lock().unwrap().prime_fds.len(), 0);
        assert_eq!(broker.backings.lock().unwrap().prime_gem_ids.len(), 0);
    }
}
