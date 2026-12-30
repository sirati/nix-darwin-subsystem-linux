//! Live `/dev/fuse` `VirtualCharDevice` + `FUSE_OVER_IO_URING` guest ring adapter
//! wiring `hypercage-fuse` (ABI 7.45–7.48) directly into `hypercage-kernel`.

use std::any::Any;
use std::fs::{DirBuilder, File, Permissions};
use std::io;
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use hypercage_abi::errno::{EFAULT, EINVAL, ENOTCONN, ENOTTY};
use hypercage_abi::structs::LinuxStat;
use hypercage_fuse::abi::{
    FuseAttr, FuseIoUringCmd, FuseUringCmdReq, FuseUringReqHeader,
    FUSE_URING_ENT_FLAG_BUFPOOL_SLOT,
};
use hypercage_fuse::{
    errno as fuse_errno, FuseBroker, FuseError, FuseResult, FuseTransport, FuseVfs, FuseVfsConfig,
    PassthroughTable, RemoteFuseClient, RemoteFuseServer, UnixAncillaryConnector,
    UnixAncillaryTransport,
};
use hypercage_uring::{IoUringEngine, IoUringSqe, RingMemory};

use crate::virtfs::{VirtualCharDevice, VirtualDeviceFactory};

/// Shared open-handle counter so dropping the final `/dev/fuse` FD aborts its
/// FUSE transport cleanly and wakes all blocked client VFS calls with `ENOTCONN`.
#[derive(Clone)]
pub struct FuseCharDevice {
    transport: Arc<FuseTransport>,
    passthrough: Arc<PassthroughTable>,
    vfs: Arc<FuseVfs>,
    open_handles: Arc<AtomicUsize>,
}

impl FuseCharDevice {
    /// Construct a fresh `/dev/fuse` session handle backed by its own transport,
    /// `RLIMIT_NOFILE`-scaled passthrough backing table, and `FuseVfs` instance.
    pub fn new_session() -> Self {
        let (cur_nofile, _) = hypercage_container::host_nofile_limits();
        Self::new_session_with_nofile(cur_nofile)
    }

    /// Construct a fresh `/dev/fuse` session handle with an explicit `RLIMIT_NOFILE`
    /// budget for its process-scaled [`PassthroughTable`].
    pub fn new_session_with_nofile(rlimit_nofile: u64) -> Self {
        let config = FuseVfsConfig::default();
        let transport = Arc::new(FuseTransport::new());
        let passthrough = Arc::new(PassthroughTable::from_rlimit_nofile(
            config.max_stack_depth,
            rlimit_nofile,
        ));
        let vfs = Arc::new(FuseVfs::new(
            Arc::clone(&transport),
            Arc::clone(&passthrough),
            config,
        ));
        Self {
            transport,
            passthrough,
            vfs,
            open_handles: Arc::new(AtomicUsize::new(1)),
        }
    }

    /// Clone a `/dev/fuse` device handle sharing the same underlying FUSE session
    /// (used for `dup`/`dup2`/`fcntl(F_DUPFD)` and `FUSE_DEV_IOC_CLONE`).
    pub fn clone_session(&self) -> Self {
        self.open_handles.fetch_add(1, Ordering::AcqRel);
        Self {
            transport: Arc::clone(&self.transport),
            passthrough: Arc::clone(&self.passthrough),
            vfs: Arc::clone(&self.vfs),
            open_handles: Arc::clone(&self.open_handles),
        }
    }

    pub fn transport(&self) -> &Arc<FuseTransport> {
        &self.transport
    }

    pub fn passthrough(&self) -> &Arc<PassthroughTable> {
        &self.passthrough
    }

    pub fn vfs(&self) -> &Arc<FuseVfs> {
        &self.vfs
    }
}

impl Drop for FuseCharDevice {
    fn drop(&mut self) {
        if self.open_handles.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.transport.abort();
        }
    }
}

impl VirtualCharDevice for FuseCharDevice {
    fn name(&self) -> &str {
        "fuse"
    }

    fn read(&mut self, buf: &mut [u8]) -> Result<usize, i32> {
        self.transport.dev_read(buf).map_err(|e| e.to_errno())
    }

    fn write(&mut self, data: &[u8]) -> Result<usize, i32> {
        self.transport.dev_write(data).map_err(|e| e.to_errno())
    }

    fn ioctl(&mut self, _req: u64, _arg: u64) -> Result<i64, i32> {
        // Memory-reading ioctls (FUSE_DEV_IOC_BACKING_OPEN/CLOSE/CREATE/CLONE)
        // are intercepted directly in `dispatch::sys_ioctl` with GuestMemory access.
        Err(ENOTTY)
    }

    fn as_any(&self) -> Option<&dyn Any> {
        Some(self)
    }

    fn try_clone_device(&self) -> Option<Box<dyn VirtualCharDevice>> {
        Some(Box::new(self.clone_session()))
    }
}

/// Factory registered at `/dev/fuse` whenever a `FuseBroker` is configured.
pub struct FuseDeviceFactory {
    broker: Arc<FuseBroker>,
}

impl FuseDeviceFactory {
    pub fn new(broker: Arc<FuseBroker>) -> Self {
        Self { broker }
    }

    pub fn broker(&self) -> &Arc<FuseBroker> {
        &self.broker
    }
}

impl VirtualDeviceFactory for FuseDeviceFactory {
    fn open(&self, _flags: i32) -> Result<Box<dyn VirtualCharDevice>, i32> {
        Ok(Box::new(FuseCharDevice::new_session()))
    }
}

/// Parse `fd=<N>` from Linux FUSE `mount(2)` options string (e.g. `"fd=3,rootmode=40000"`).
pub fn parse_fuse_mount_fd(opts: &str) -> Option<i32> {
    for part in opts.split(',') {
        let trimmed = part.trim();
        if let Some(val) = trimmed.strip_prefix("fd=") {
            if let Ok(fd) = val.trim().parse::<i32>() {
                if fd >= 0 {
                    return Some(fd);
                }
            }
        }
    }
    None
}

/// Split a mount-relative path (`"/a/b/c"` or `"/file"`) into `(parent_path, leaf_name)`.
pub fn split_fuse_parent(rel: &str) -> Option<(&str, &str)> {
    let trimmed = rel.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return None;
    }
    match trimmed.rfind('/') {
        Some(0) => Some(("/", &trimmed[1..])),
        Some(idx) => Some((&trimmed[..idx], &trimmed[idx + 1..])),
        None => Some(("/", trimmed)),
    }
}

/// Convert `hypercage_fuse::FuseAttr` into a Linux x86_64 `LinuxStat`.
pub fn fuse_attr_to_linux_stat(attr: &FuseAttr) -> LinuxStat {
    LinuxStat {
        st_dev: 0x0046_5553, // "FUS" pseudo-device ID
        st_ino: attr.ino,
        st_nlink: u64::from(attr.nlink),
        st_mode: attr.mode,
        st_uid: attr.uid,
        st_gid: attr.gid,
        pad0: 0,
        st_rdev: u64::from(attr.rdev),
        st_size: attr.size as i64,
        st_blksize: i64::from(if attr.blksize == 0 { 4096 } else { attr.blksize }),
        st_blocks: attr.blocks as i64,
        st_atime: attr.atime as i64,
        st_atime_nsec: i64::from(attr.atimensec),
        st_mtime: attr.mtime as i64,
        st_mtime_nsec: i64::from(attr.mtimensec),
        st_ctime: attr.ctime as i64,
        st_ctime_nsec: i64::from(attr.ctimensec),
    }
}

/// Re-export of the full general-purpose `hypercage-uring` engine used for both
/// standard `io_uring` operations and `FUSE_OVER_IO_URING`.
pub type IoUringInstance = IoUringEngine;

/// Execute a single `FUSE_OVER_IO_URING` `IORING_OP_URING_CMD` (`ADD_QUEUE`,
/// `REGISTER`, `COMMIT_AND_FETCH`) against `transport`, reading/writing the guest
/// `FuseUringReqHeader` + payload directly through `RingMemory`.
pub fn exec_fuse_uring_cmd(
    mem: &dyn RingMemory,
    transport: &Arc<FuseTransport>,
    sqe: &IoUringSqe,
) -> i32 {
    let Some(cmd) = FuseIoUringCmd::from_u32(sqe.cmd_op()) else {
        return -EINVAL;
    };

    let cmd_req = if sqe.cmd.len() >= FuseUringCmdReq::SIZE {
        match FuseUringCmdReq::decode(&sqe.cmd[..FuseUringCmdReq::SIZE]) {
            Ok(r) => r,
            Err(_) => return -EINVAL,
        }
    } else {
        FuseUringCmdReq::default()
    };

    if matches!(cmd, FuseIoUringCmd::AddQueue) {
        let mut dummy_hdr = FuseUringReqHeader::default();
        return match transport.uring_cmd(cmd, cmd_req, &mut dummy_hdr, None) {
            Ok(cqe) => i32::from(cqe.qid),
            Err(e) => -e.to_errno(),
        };
    }

    let buf_addr = sqe.addr;
    let buf_len = sqe.len as usize;
    if buf_addr == 0 || buf_len < FuseUringReqHeader::SIZE {
        return -EINVAL;
    }

    let mut hdr_bytes = [0u8; FuseUringReqHeader::SIZE];
    if mem.read_bytes(buf_addr, &mut hdr_bytes).is_err() {
        return -EFAULT;
    }
    let mut req_hdr = match FuseUringReqHeader::decode(&hdr_bytes) {
        Ok(h) => h,
        Err(_) => return -EINVAL,
    };

    let payload_cap = buf_len.saturating_sub(FuseUringReqHeader::SIZE);
    let payload_addr = buf_addr + FuseUringReqHeader::SIZE as u64;
    let mut payload_buf = Vec::new();

    if matches!(cmd, FuseIoUringCmd::CommitAndFetch) {
        let reply_payload_sz = req_hdr.ring_ent_in_out.payload_sz as usize;
        if reply_payload_sz > 0 {
            if reply_payload_sz > payload_cap {
                return -EINVAL;
            }
            payload_buf.resize(reply_payload_sz, 0);
            if mem.read_bytes(payload_addr, &mut payload_buf).is_err() {
                return -EFAULT;
            }
            if (req_hdr.ring_ent_in_out.flags & FUSE_URING_ENT_FLAG_BUFPOOL_SLOT) != 0 {
                if let Some(pool) = transport.buf_pool() {
                    let (slot_id, offset) = req_hdr.ring_ent_in_out.unpack_bufpool_slot();
                    if pool
                        .write_slot(slot_id, offset as usize, &payload_buf)
                        .is_err()
                    {
                        return -EINVAL;
                    }
                }
            }
        }
    }

    let cqe = match transport.uring_cmd(cmd, cmd_req, &mut req_hdr, Some(&mut payload_buf)) {
        Ok(c) => c,
        Err(e) => {
            let code = e.to_errno();
            return if code == 0 { -ENOTCONN } else { -code };
        }
    };

    let mut out_hdr_bytes = Vec::with_capacity(FuseUringReqHeader::SIZE);
    req_hdr.encode_into(&mut out_hdr_bytes);
    if mem.write_bytes(buf_addr, &out_hdr_bytes).is_err() {
        return -EFAULT;
    }

    if let Some(slot_id) = cqe.zero_copy_slot {
        if let Some(pool) = transport.buf_pool() {
            let sz = (req_hdr.ring_ent_in_out.payload_sz as usize).min(payload_cap);
            if sz > 0 {
                if let Ok(slot_bytes) = pool.read_slot(slot_id, 0, sz) {
                    if mem.write_bytes(payload_addr, &slot_bytes).is_err() {
                        return -EFAULT;
                    }
                }
            }
        }
    } else if !payload_buf.is_empty() && payload_cap > 0 {
        let n = payload_buf.len().min(payload_cap);
        if mem.write_bytes(payload_addr, &payload_buf[..n]).is_err() {
            return -EFAULT;
        }
    }

    0
}

// ---------------------------------------------------------------------------
// Tier-1-Backed Pure-Safe `UnixAncillaryTransport` & Per-Mount `DaemonSocket`
// ---------------------------------------------------------------------------

fn map_unix_io_error(err: io::Error) -> FuseError {
    match err.kind() {
        io::ErrorKind::UnexpectedEof
        | io::ErrorKind::BrokenPipe
        | io::ErrorKind::ConnectionReset
        | io::ErrorKind::ConnectionAborted
        | io::ErrorKind::NotConnected
        | io::ErrorKind::ConnectionRefused => FuseError::Aborted,
        _ => {
            if let Some(raw) = err.raw_os_error() {
                if matches!(raw, 32 | 53 | 54 | 57 | 61 | 103 | 104 | 107 | 111) {
                    return FuseError::Aborted;
                }
            }
            FuseError::from(err)
        }
    }
}

/// Pure-safe `AF_UNIX` + `SCM_RIGHTS` transport delegating raw `sendmsg`/`recvmsg`
/// syscalls to Tier-1 `hypercage-sys` (via `hypercage-container::{send_frame, recv_frame}`).
pub struct HostUnixAncillaryTransport {
    stream: UnixStream,
}

impl HostUnixAncillaryTransport {
    pub fn new(stream: UnixStream) -> Self {
        Self { stream }
    }

    pub fn pair() -> io::Result<(Self, Self)> {
        let (a, b) = UnixStream::pair()?;
        Ok((Self { stream: a }, Self { stream: b }))
    }
}

impl UnixAncillaryTransport for HostUnixAncillaryTransport {
    fn send_frame(&self, payload: &[u8], file: Option<&File>) -> FuseResult<()> {
        let fd_slice: [i32; 1];
        let fds: &[i32] = if let Some(f) = file {
            fd_slice = [f.as_raw_fd()];
            &fd_slice
        } else {
            &[]
        };
        hypercage_container::send_frame(self.stream.as_raw_fd(), payload, fds)
            .map_err(map_unix_io_error)
    }

    fn recv_frame(&self) -> FuseResult<(Vec<u8>, Option<File>)> {
        let (payload, mut files) =
            hypercage_container::recv_frame_with_max_fds(self.stream.as_raw_fd(), 1)
                .map_err(map_unix_io_error)?;
        if files.len() > 1 {
            drop(files);
            return Err(FuseError::Errno(fuse_errno::EINVAL));
        }
        let file = files.pop();
        if let Some(ref f) = file {
            let meta = f.metadata().map_err(FuseError::from)?;
            if !meta.is_file() {
                return Err(FuseError::Errno(fuse_errno::EINVAL));
            }
        }
        Ok((payload, file))
    }

    fn shutdown(&self) {
        let _ = self.stream.shutdown(Shutdown::Both);
    }
}

/// Pure-safe peer-UID-verified `AF_UNIX` connector for decentralized FUSE `DaemonSocket` mounts.
#[derive(Debug, Clone, Copy)]
pub struct HostUnixAncillaryConnector {
    expected_uid: u32,
}

impl HostUnixAncillaryConnector {
    pub fn new(expected_uid: u32) -> Self {
        Self { expected_uid }
    }

    pub fn new_current_user() -> Self {
        let (euid, _) = hypercage_container::host_euid_egid();
        Self { expected_uid: euid }
    }
}

impl UnixAncillaryConnector for HostUnixAncillaryConnector {
    fn connect(&self, socket_path: &Path) -> FuseResult<Arc<dyn UnixAncillaryTransport>> {
        let stream = UnixStream::connect(socket_path).map_err(|e| match e.kind() {
            io::ErrorKind::NotFound => FuseError::Aborted,
            _ => map_unix_io_error(e),
        })?;
        let cred = hypercage_container::unix_get_peercred(stream.as_raw_fd());
        hypercage_container::verify_peer_uid(self.expected_uid, cred)
            .map_err(|_| FuseError::Errno(fuse_errno::EPERM))?;
        Ok(Arc::new(HostUnixAncillaryTransport::new(stream)))
    }
}

/// Verify that `dir` is an existing non-symlink `0o700` directory owned by `host_euid`.
pub fn ensure_verified_fuse_socket_dir(dir: &Path) -> io::Result<PathBuf> {
    let (host_euid, _) = hypercage_container::host_euid_egid();
    if !dir.exists() {
        DirBuilder::new().mode(0o700).create(dir)?;
        let _ = std::fs::set_permissions(dir, Permissions::from_mode(0o700));
    }
    let meta = std::fs::symlink_metadata(dir)?;
    let ft = meta.file_type();
    if ft.is_symlink() || !ft.is_dir() || meta.uid() != host_euid || (meta.mode() & 0o077) != 0 {
        return Err(io::Error::from_raw_os_error(hypercage_abi::errno::EPERM));
    }
    Ok(std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf()))
}

/// Allocate a fresh `0o700` UID-verified runtime directory for per-mount FUSE daemon sockets.
/// Kept short (< 60 bytes) to respect Darwin's 104-byte `sockaddr_un.sun_path` limit.
pub fn create_private_fuse_socket_dir() -> io::Result<PathBuf> {
    static NEXT_DIR_SEQ: AtomicU64 = AtomicU64::new(1);
    let pid = std::process::id();
    let (host_euid, _) = hypercage_container::host_euid_egid();
    let base = Path::new("/tmp");
    for _ in 0..32 {
        let seq = NEXT_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let nonce = (now_ns ^ ((pid as u64) << 32) ^ seq.wrapping_mul(0x9E37_79B9_7F4A_7C15))
            & 0xFFFF_FFFF;
        let candidate = base.join(format!(".hc-fd-{pid}-{seq}-{nonce:08x}"));
        match DirBuilder::new().mode(0o700).create(&candidate) {
            Ok(()) => {
                let _ = std::fs::set_permissions(&candidate, Permissions::from_mode(0o700));
                let meta = match std::fs::symlink_metadata(&candidate) {
                    Ok(m) => m,
                    Err(_) => {
                        let _ = std::fs::remove_dir(&candidate);
                        continue;
                    }
                };
                let ft = meta.file_type();
                if ft.is_symlink()
                    || !ft.is_dir()
                    || meta.uid() != host_euid
                    || (meta.mode() & 0o077) != 0
                {
                    if !ft.is_symlink() && ft.is_dir() {
                        let _ = std::fs::remove_dir(&candidate);
                    }
                    continue;
                }
                return Ok(std::fs::canonicalize(&candidate).unwrap_or(candidate));
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "failed to allocate private FUSE socket directory",
    ))
}

/// Maximum concurrent remote client connections accepted by a single
/// [`FuseDaemonSocketListener`] before excess connections are closed immediately.
pub const MAX_FUSE_DAEMON_CONNS: usize = 64;

/// Default per-client read/write socket timeout on accepted [`FuseDaemonSocketListener`]
/// connections so stalled half-header Slowloris clients cannot pin worker threads indefinitely.
pub const FUSE_DAEMON_CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);

struct ConnSlotGuard {
    active: Arc<AtomicUsize>,
}

impl ConnSlotGuard {
    fn try_acquire(active: &Arc<AtomicUsize>, max_conns: usize) -> Option<Self> {
        let mut cur = active.load(Ordering::Acquire);
        loop {
            if cur >= max_conns {
                return None;
            }
            match active.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ConnSlotGuard {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Active per-mount `AF_UNIX` listener owned by a FUSE daemon VMM process.
///
/// Serves remote clients directly from the daemon's local [`FuseTransport`] and
/// [`PassthroughTable`], sending `SCM_RIGHTS` backing FDs directly from daemon to
/// client with zero central broker backing FDs.
pub struct FuseDaemonSocketListener {
    socket_path: PathBuf,
    server: Arc<RemoteFuseServer>,
    stop: Arc<AtomicBool>,
    active_conn_count: Arc<AtomicUsize>,
    active_conns: Arc<Mutex<Vec<Weak<HostUnixAncillaryTransport>>>>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl FuseDaemonSocketListener {
    /// Bind a `0o600` per-mount `AF_UNIX` socket inside the `0o700` UID-verified
    /// `socket_dir` and start serving `SO_PEERCRED`-verified remote clients.
    pub fn bind(
        socket_dir: &Path,
        mountpoint: &str,
        transport: Arc<FuseTransport>,
        passthrough: Arc<PassthroughTable>,
        vfs: &FuseVfs,
    ) -> io::Result<Self> {
        Self::bind_with_limits(
            socket_dir,
            mountpoint,
            transport,
            passthrough,
            vfs,
            MAX_FUSE_DAEMON_CONNS,
            FUSE_DAEMON_CLIENT_IO_TIMEOUT,
        )
    }

    /// Bind a per-mount `AF_UNIX` socket with explicit concurrent-connection cap and
    /// per-client socket I/O timeout.
    pub fn bind_with_limits(
        socket_dir: &Path,
        mountpoint: &str,
        transport: Arc<FuseTransport>,
        passthrough: Arc<PassthroughTable>,
        vfs: &FuseVfs,
        max_conns: usize,
        io_timeout: Duration,
    ) -> io::Result<Self> {
        static NEXT_SOCK_SEQ: AtomicU64 = AtomicU64::new(1);
        let verified_dir = ensure_verified_fuse_socket_dir(socket_dir)?;
        let (host_euid, _) = hypercage_container::host_euid_egid();

        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        for &b in mountpoint.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0000_0100_0000_01b3);
        }
        let seq = NEXT_SOCK_SEQ.fetch_add(1, Ordering::Relaxed);
        let socket_path = verified_dir.join(format!("m-{seq}-{:08x}.sock", h as u32));
        if socket_path.exists() {
            let _ = std::fs::remove_file(&socket_path);
        }

        let listener = UnixListener::bind(&socket_path)?;
        std::fs::set_permissions(&socket_path, Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        let server = Arc::new(RemoteFuseServer::new(transport, passthrough));
        if let Some(raw_init) = vfs.raw_init_reply() {
            server.seed_init_reply(raw_init);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let active_conn_count = Arc::new(AtomicUsize::new(0));
        let active_conns: Arc<Mutex<Vec<Weak<HostUnixAncillaryTransport>>>> =
            Arc::new(Mutex::new(Vec::new()));

        let srv_bg = Arc::clone(&server);
        let stop_bg = Arc::clone(&stop);
        let count_bg = Arc::clone(&active_conn_count);
        let conns_bg = Arc::clone(&active_conns);
        let max_conns = max_conns.max(1);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Acquire) && !srv_bg.is_shutdown() {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if stream.set_nonblocking(false).is_err() {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let cred = hypercage_container::unix_get_peercred(stream.as_raw_fd());
                        if hypercage_container::verify_peer_uid(host_euid, cred).is_err() {
                            let _ = stream.shutdown(Shutdown::Both);
                            continue;
                        }
                        let Some(slot_guard) = ConnSlotGuard::try_acquire(&count_bg, max_conns)
                        else {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(stream);
                            continue;
                        };
                        if stream.set_read_timeout(Some(io_timeout)).is_err()
                            || stream.set_write_timeout(Some(io_timeout)).is_err()
                        {
                            let _ = stream.shutdown(Shutdown::Both);
                            drop(slot_guard);
                            continue;
                        }
                        let conn = Arc::new(HostUnixAncillaryTransport::new(stream));
                        {
                            let mut list = conns_bg.lock().unwrap_or_else(|e| e.into_inner());
                            list.retain(|w| w.strong_count() > 0);
                            list.push(Arc::downgrade(&conn));
                        }
                        let srv_conn = Arc::clone(&srv_bg);
                        let spawn_res = thread::Builder::new()
                            .name("hc-fuse-conn".to_string())
                            .spawn(move || {
                                let _guard = slot_guard;
                                srv_conn.serve_connection(conn);
                            });
                        if spawn_res.is_err() {
                            // `slot_guard` was moved into the closure and dropped on spawn error.
                            continue;
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            // Wake any remaining remote clients immediately on server exit.
            let mut list = conns_bg.lock().unwrap_or_else(|e| e.into_inner());
            for weak in list.drain(..) {
                if let Some(c) = weak.upgrade() {
                    c.shutdown();
                }
            }
        });

        Ok(Self {
            socket_path,
            server,
            stop,
            active_conn_count,
            active_conns,
            accept_thread: Mutex::new(Some(handle)),
        })
    }

    pub fn active_connection_count(&self) -> usize {
        self.active_conn_count.load(Ordering::Acquire)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn server(&self) -> &Arc<RemoteFuseServer> {
        &self.server
    }

    /// Stop accepting new clients, shut down active client connections immediately
    /// (causing remote clients to receive `-ENOTCONN`), and remove the socket file.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Release);
        self.server.shutdown();
        {
            let mut list = self.active_conns.lock().unwrap_or_else(|e| e.into_inner());
            for weak in list.drain(..) {
                if let Some(c) = weak.upgrade() {
                    c.shutdown();
                }
            }
        }
        if let Some(handle) = self
            .accept_thread
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .take()
        {
            let _ = handle.join();
        }
        let _ = std::fs::remove_file(&self.socket_path);
    }
}

impl Drop for FuseDaemonSocketListener {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Connect to a remote per-mount FUSE daemon `AF_UNIX` socket (verifying peer UID)
/// and attach it to `broker` as a decentralized `DaemonSocket` mount.
pub fn attach_remote_fuse_mount(
    broker: &FuseBroker,
    mountpoint: &str,
    socket_path: PathBuf,
    flags: u32,
) -> FuseResult<Arc<FuseVfs>> {
    let connector = HostUnixAncillaryConnector::new_current_user();
    let client = Arc::new(RemoteFuseClient::connect(socket_path.clone(), &connector)?);
    broker.mount_daemon_socket(
        mountpoint,
        socket_path,
        flags,
        client,
        FuseVfsConfig::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    #[test]
    fn fuse_daemon_socket_listener_caps_connections_and_times_out_slowloris() {
        let sock_dir = create_private_fuse_socket_dir().expect("private socket dir");
        let transport = Arc::new(FuseTransport::new());
        let passthrough = Arc::new(PassthroughTable::new(2));
        let vfs = FuseVfs::new(
            Arc::clone(&transport),
            Arc::clone(&passthrough),
            FuseVfsConfig::default(),
        );

        let listener = FuseDaemonSocketListener::bind_with_limits(
            &sock_dir,
            "/mnt/p2_1_test",
            Arc::clone(&transport),
            Arc::clone(&passthrough),
            &vfs,
            2,
            Duration::from_millis(200),
        )
        .expect("bind listener with limits");

        // Open 2 stalled half-header Slowloris clients (filling max_conns = 2).
        let mut slow1 = UnixStream::connect(listener.socket_path()).unwrap();
        let mut slow2 = UnixStream::connect(listener.socket_path()).unwrap();
        slow1.write_all(&[0x04, 0x00]).unwrap();
        slow2.write_all(&[0x04, 0x00]).unwrap();

        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while listener.active_connection_count() < 2 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(listener.active_connection_count(), 2);

        // 3rd excess connection must be closed immediately by the listener without exceeding cap.
        let mut excess = UnixStream::connect(listener.socket_path()).unwrap();
        excess
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut probe = [0u8; 1];
        let n = excess.read(&mut probe).unwrap_or(0);
        assert_eq!(n, 0, "excess connection above cap must be closed immediately");
        assert!(listener.active_connection_count() <= 2);

        // Wait for the 200ms per-client read timeout to evict both Slowloris threads cleanly.
        let evict_deadline = std::time::Instant::now() + Duration::from_secs(2);
        while listener.active_connection_count() > 0 && std::time::Instant::now() < evict_deadline
        {
            thread::sleep(Duration::from_millis(15));
        }
        assert_eq!(
            listener.active_connection_count(),
            0,
            "stalled half-header clients must time out and release connection slots"
        );

        drop(slow1);
        drop(slow2);
        listener.stop();
        transport.abort();
        let _ = std::fs::remove_dir_all(&sock_dir);
    }
}
