//! Multi-process FUSE 7.45–7.48 broker server (`FuseBrokerServer`) and typed RPC client
//! (`FuseBrokerClient`) wired into `wc-hl-manager`.
//!
//! Any FUSE daemon running inside a HyperLinux (`hl`) process can open `/dev/fuse`,
//! register passthrough backing files via `SCM_RIGHTS` (`FUSE_DEV_IOC_BACKING_OPEN` /
//! `CREATE` / `CLOSE`), call `mount("fuse" | "fuse.*")`, and serve requests over either
//! classic `/dev/fuse` or `FUSE_OVER_IO_URING` (`ADD_QUEUE`, `REGISTER`, single-step
//! `COMMIT_AND_FETCH`). Every other `hl` process connected to the same container manager
//! transparently routes VFS operations under the mountpoint through this shared
//! `Arc<FuseBroker>`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::daemon::{ContainerProcAuth, ContainerProcInfo, NetPeerAuth};
use crate::fuse::{
    DirEntry, FUSE_RPC_BACKING_CLOSE, FUSE_RPC_BACKING_CREATE, FUSE_RPC_BACKING_OPEN,
    FUSE_RPC_DEV_READ, FUSE_RPC_DEV_WRITE, FUSE_RPC_LIST_MOUNTS, FUSE_RPC_METRICS, FUSE_RPC_MOUNT,
    FUSE_RPC_SESSION_ALLOW_PID, FUSE_RPC_SESSION_CLONE, FUSE_RPC_SESSION_CLOSE,
    FUSE_RPC_SESSION_OPEN, FUSE_RPC_SYNC_INIT, FUSE_RPC_UMOUNT, FUSE_RPC_URING_CMD,
    FUSE_RPC_URING_COMMIT_ONLY, FUSE_RPC_VFS_CLOSE, FUSE_RPC_VFS_FSTAT, FUSE_RPC_VFS_FSYNC,
    FUSE_RPC_VFS_GETXATTR, FUSE_RPC_VFS_LISTXATTR, FUSE_RPC_VFS_LSEEK, FUSE_RPC_VFS_MKDIR,
    FUSE_RPC_VFS_OPEN, FUSE_RPC_VFS_READ, FUSE_RPC_VFS_READDIR, FUSE_RPC_VFS_READLINK,
    FUSE_RPC_VFS_RENAME, FUSE_RPC_VFS_RESOLVE, FUSE_RPC_VFS_SETATTR, FUSE_RPC_VFS_STAT,
    FUSE_RPC_VFS_STATFS, FUSE_RPC_VFS_SYMLINK, FUSE_RPC_VFS_TRUNCATE, FUSE_RPC_VFS_UNLINK,
    FUSE_RPC_VFS_WRITE, FuseAttr, FuseBroker, FuseEntryOut, FuseError, FuseTransport, FuseVfs,
    FuseVfsConfig, LookupOutcome, MAX_META_BACKING_IDS, NegotiatedSession, OpenDirHandle,
    OpenFileHandle, PassthroughTable, RoundTripSnapshot, abi, compose_symlink_path,
    fuse_socket_path, passthrough,
};
use crate::protocol::{self, Decoder, Encoder};

/// Explicit Linux ABI errno values (positive magnitudes; FUSE RPC wire errors are negated).
///
/// Never return `-libc::E*` directly on the FUSE RPC wire: on macOS/Darwin, errno values
/// diverge from Linux (e.g. Darwin `ELOOP` is 62 which Linux interprets as `ETIME`,
/// `ENOSYS` is 78 vs 38, `ENOTCONN` is 57 vs 107, `EOVERFLOW` is 84 vs 75).
#[allow(dead_code)]
mod linux_errno {
    pub use crate::fuse::errno::*;

    pub const EFAULT: i32 = 14;
    pub const EFBIG: i32 = 27;
    pub const EMLINK: i32 = 31;
    pub const EPIPE: i32 = 32;
    pub const EDEADLK: i32 = 35;
    pub const ENOLCK: i32 = 37;
    pub const EILSEQ: i32 = 84;
    pub const ECONNRESET: i32 = 104;
    pub const ECONNREFUSED: i32 = 111;
    pub const EDQUOT: i32 = 122;
    pub const ECANCELED: i32 = 125;
}

/// Translate a host OS errno (positive magnitude) into the corresponding Linux ABI errno.
fn host_errno_to_linux(host_errno: i32) -> i32 {
    match host_errno {
        libc::EPERM => linux_errno::EPERM,
        libc::ENOENT => linux_errno::ENOENT,
        libc::ESRCH => linux_errno::ESRCH,
        libc::EINTR => linux_errno::EINTR,
        libc::EIO => linux_errno::EIO,
        libc::ENXIO => linux_errno::ENXIO,
        libc::EBADF => linux_errno::EBADF,
        libc::EAGAIN => linux_errno::EAGAIN,
        libc::ENOMEM => linux_errno::ENOMEM,
        libc::EACCES => linux_errno::EACCES,
        libc::EFAULT => linux_errno::EFAULT,
        libc::EBUSY => linux_errno::EBUSY,
        libc::EEXIST => linux_errno::EEXIST,
        libc::EXDEV => linux_errno::EXDEV,
        libc::ENODEV => linux_errno::ENODEV,
        libc::ENOTDIR => linux_errno::ENOTDIR,
        libc::EISDIR => linux_errno::EISDIR,
        libc::EINVAL => linux_errno::EINVAL,
        libc::ENFILE => linux_errno::ENFILE,
        libc::EMFILE => linux_errno::EMFILE,
        libc::EFBIG => linux_errno::EFBIG,
        libc::ENOSPC => linux_errno::ENOSPC,
        libc::ESPIPE => linux_errno::ESPIPE,
        libc::EROFS => linux_errno::EROFS,
        libc::EMLINK => linux_errno::EMLINK,
        libc::EPIPE => linux_errno::EPIPE,
        libc::ERANGE => linux_errno::ERANGE,
        libc::EDEADLK => linux_errno::EDEADLK,
        libc::ENAMETOOLONG => linux_errno::ENAMETOOLONG,
        libc::ENOLCK => linux_errno::ENOLCK,
        libc::ENOSYS => linux_errno::ENOSYS,
        libc::ENOTEMPTY => linux_errno::ENOTEMPTY,
        libc::ELOOP => linux_errno::ELOOP,
        libc::ENODATA => linux_errno::ENODATA,
        libc::EPROTO => linux_errno::EPROTO,
        libc::EOVERFLOW => linux_errno::EOVERFLOW,
        libc::EILSEQ => linux_errno::EILSEQ,
        libc::EOPNOTSUPP => linux_errno::EOPNOTSUPP,
        #[cfg(target_os = "macos")]
        libc::ENOTSUP => linux_errno::EOPNOTSUPP,
        libc::ECONNABORTED => linux_errno::ECONNABORTED,
        libc::ECONNRESET => linux_errno::ECONNRESET,
        libc::ENOTCONN => linux_errno::ENOTCONN,
        libc::ETIMEDOUT => linux_errno::ETIMEDOUT,
        libc::ECONNREFUSED => linux_errno::ECONNREFUSED,
        libc::ESTALE => linux_errno::ESTALE,
        libc::EDQUOT => linux_errno::EDQUOT,
        libc::ECANCELED => linux_errno::ECANCELED,
        #[cfg(target_os = "macos")]
        libc::ENOATTR => linux_errno::ENODATA,
        #[cfg(target_os = "linux")]
        other if other > 0 => other,
        _ => linux_errno::EIO,
    }
}

fn io_error_to_linux_errno(err: &io::Error) -> i32 {
    if let Some(raw) = err.raw_os_error() {
        return host_errno_to_linux(raw);
    }
    match err.kind() {
        io::ErrorKind::NotFound => linux_errno::ENOENT,
        io::ErrorKind::PermissionDenied => linux_errno::EACCES,
        io::ErrorKind::AlreadyExists => linux_errno::EEXIST,
        io::ErrorKind::InvalidInput => linux_errno::EINVAL,
        io::ErrorKind::TimedOut => linux_errno::ETIMEDOUT,
        io::ErrorKind::WouldBlock => linux_errno::EAGAIN,
        io::ErrorKind::Interrupted => linux_errno::EINTR,
        io::ErrorKind::NotConnected => linux_errno::ENOTCONN,
        io::ErrorKind::ConnectionAborted => linux_errno::ECONNABORTED,
        io::ErrorKind::ConnectionReset => linux_errno::ECONNRESET,
        io::ErrorKind::ConnectionRefused => linux_errno::ECONNREFUSED,
        io::ErrorKind::BrokenPipe => linux_errno::EPIPE,
        _ => linux_errno::EIO,
    }
}

fn io_error_to_linux_wire(err: &io::Error) -> i32 {
    -io_error_to_linux_errno(err)
}

/// Convert a [`FuseError`] into a negated Linux ABI errno for the FUSE RPC wire.
///
/// `FuseError::Io` may carry a raw host OS errno (e.g. Darwin errno on macOS), so
/// translate it through [`host_errno_to_linux`] before putting it on the wire.
fn fuse_error_to_wire(err: FuseError) -> i32 {
    match err {
        FuseError::Io { errno, .. } => -host_errno_to_linux(errno),
        other => other.to_wire_error(),
    }
}

/// Validate an optional ephemeral `SCM_RIGHTS` backing FD attached to a FUSE
/// daemon reply (`FUSE_RPC_DEV_WRITE`, `FUSE_RPC_URING_CMD`, `FUSE_RPC_URING_COMMIT_ONLY`).
///
/// Rejects more than 1 FD or any non-regular file (directories, pipes/FIFOs,
/// sockets, devices) with `-EINVAL`, dropping all FDs immediately on error.
fn extract_regular_backing_file(in_fds: Vec<OwnedFd>) -> Result<Option<File>, i32> {
    if in_fds.is_empty() {
        return Ok(None);
    }
    if in_fds.len() > 1 {
        return Err(-linux_errno::EINVAL);
    }
    let Some(fd) = in_fds.into_iter().next() else {
        return Ok(None);
    };
    let file = File::from(fd);
    let meta = file.metadata().map_err(|e| io_error_to_linux_wire(&e))?;
    if !meta.is_file() {
        return Err(-linux_errno::EINVAL);
    }
    Ok(Some(file))
}

/// Fetch the authoritative file size for an open file handle.
///
/// For in-process passthrough handles backed by a local file, `fstat` the backing
/// file directly. For decentralized `client_passthrough_only` and non-passthrough
/// handles (zero broker-held FDs), query `vfs.getattr`.
fn resolve_file_size(vfs: &FuseVfs, ino: u64, fh: &OpenFileHandle) -> Result<u64, i32> {
    if let Some(backing_file) = fh.dup_backing_file() {
        return backing_file
            .metadata()
            .map(|m| m.len())
            .map_err(|e| io_error_to_linux_wire(&e));
    }
    let attr_fh = (!fh.synthetic_no_open).then_some(fh.fh);
    Ok(vfs.getattr(ino, attr_fh).map_err(fuse_error_to_wire)?.size)
}

// Linux aarch64 open(2) flags used when interpreting VFS_OPEN requests from `hl`.
const LINUX_O_ACCMODE: u32 = 0o3;
const LINUX_O_WRONLY: u32 = 0o1;
const LINUX_O_RDWR: u32 = 0o2;
const LINUX_O_CREAT: u32 = 0o100;
const LINUX_O_EXCL: u32 = 0o200;
const LINUX_O_TRUNC: u32 = 0o1000;
const LINUX_O_APPEND: u32 = 0o2000;
const LINUX_O_DIRECTORY: u32 = 0o40000;
const LINUX_O_NOFOLLOW: u32 = 0o100000;
const LINUX_O_PATH: u32 = 0o10000000; // 0x200000 (Linux aarch64 & x86_64)

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

const MNT_FORCE: i32 = 1;
const MNT_DETACH: i32 = 2;

const DEFAULT_INIT_WAIT: Duration = Duration::from_secs(5);

/// Resource and framing bounds for untrusted guest FUSE RPC peers.
const MAX_FUSE_SESSIONS: usize = 256;
const ROOT_RESERVED_FUSE_SESSIONS: usize = 32;
const MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER: usize = 32;
const MAX_SESSION_AUTHORIZED_PIDS: usize = 64;
const MAX_FUSE_HANDLES: usize = 8192;
const ROOT_RESERVED_FUSE_HANDLES: usize = 512;
const MAX_UNPRIV_FUSE_HANDLES_PER_OWNER: usize = 1024;
const MAX_CONCURRENT_ASYNC_INITS: usize = 32;
const ROOT_RESERVED_ASYNC_INITS: usize = 8;
const MAX_DEV_READ_BYTES: usize = protocol::MAX_FRAME_LEN - 64;
/// Per-session metadata-only backing ID cap (pure RAM integers, 0 host FDs held).
const MAX_SESSION_BACKING_IDS: usize = MAX_META_BACKING_IDS;
const MAX_SESSION_NOTIFY_STORE_BYTES: usize = 16 * 1024 * 1024;
const MAX_SESSION_NOTIFY_STORE_COUNT: usize = 16_384;
/// Clamp FUSE entry/attr TTL seconds to 10 years so `Instant::now() + Duration`
/// can never overflow and panic inside the cache layer on Linux or macOS.
const MAX_FUSE_TTL_SECS: u64 = 86_400 * 365 * 10;
const MAX_PENDING_OPCODE_ENTRIES: usize = 16_384;
const PUMP_WRITE_TIMEOUT: Duration = Duration::from_millis(500);
const MAX_VFS_READ_BYTES: u32 = (protocol::MAX_FRAME_LEN - 1024) as u32;
const MAX_VFS_READDIR_BYTES: u32 = 1024 * 1024;
const MAX_VFS_XATTR_BYTES: u32 = (protocol::MAX_FRAME_LEN - 1024) as u32;
const MAX_READDIR_ENTRIES: usize = 65536;

/// Maximum single `FUSE_READ` size permitted for a non-passthrough FUSE handle.
///
/// Mirrors Linux `fs/fuse/file.c` (`max_pages * PAGE_SIZE`, default 32 * 4 KiB =
/// 128 KiB). Sending larger single `FUSE_READ` packets causes compliant FUSE
/// daemons to clamp replies to `max_pages * 4096`, which in turn causes
/// `FuseCache::store_read_data` (under `FOPEN_KEEP_CACHE` / `FUSE_NO_OPEN_SUPPORT`)
/// to treat the clamped reply as EOF and truncate reads past 128 KiB.
fn max_fuse_read_chunk(vfs: &FuseVfs) -> u32 {
    const DEFAULT_MAX_FUSE_READ: u32 = 128 * 1024;
    let Some(session) = vfs.negotiated_session() else {
        return DEFAULT_MAX_FUSE_READ;
    };
    let by_pages = (session.max_pages as u32).saturating_mul(4096);
    if by_pages == 0 {
        DEFAULT_MAX_FUSE_READ
    } else {
        by_pages.clamp(4096, MAX_VFS_READ_BYTES)
    }
}

/// Read up to `size` bytes from an open FUSE file handle at `offset`.
///
/// Passthrough handles read directly from their host `PositionedBackingFile`
/// (which loops on partial `pread`/`EINTR`). Non-passthrough handles chunk
/// requests larger than `max_fuse_read_chunk(vfs)` into `max_pages * 4096`
/// `FUSE_READ` calls so large ELF / mmap materialization reads never exceed the
/// daemon's negotiated request size or falsely poison `cached_eof`.
fn read_vfs_handle(
    vfs: &FuseVfs,
    file_handle: &OpenFileHandle,
    offset: u64,
    size: u32,
) -> Result<Vec<u8>, i32> {
    if size == 0 {
        return Ok(Vec::new());
    }
    if file_handle.has_local_backing() {
        let mut data = vfs
            .read(file_handle, offset, size)
            .map_err(fuse_error_to_wire)?;
        if data.len() > size as usize {
            data.truncate(size as usize);
        }
        return Ok(data);
    }

    let max_chunk = max_fuse_read_chunk(vfs);
    if size <= max_chunk {
        let mut data = vfs
            .read(file_handle, offset, size)
            .map_err(fuse_error_to_wire)?;
        if data.len() > size as usize {
            data.truncate(size as usize);
        }
        return Ok(data);
    }

    let mut out = Vec::with_capacity((size as usize).min(max_chunk as usize));
    let mut cur_offset = offset;
    let mut remaining = size;
    while remaining > 0 {
        let want = remaining.min(max_chunk);
        let chunk = match vfs.read(file_handle, cur_offset, want) {
            Ok(bytes) => bytes,
            Err(e) => {
                if !out.is_empty() {
                    break;
                }
                return Err(fuse_error_to_wire(e));
            }
        };
        if chunk.is_empty() {
            break;
        }
        let take = chunk.len().min(want as usize);
        out.extend_from_slice(&chunk[..take]);
        remaining -= take as u32;
        if take < want as usize {
            break;
        }
        let Some(next_off) = cur_offset.checked_add(take as u64) else {
            break;
        };
        cur_offset = next_off;
    }
    Ok(out)
}

/// Linux `PATH_MAX` (4096 bytes) and `NAME_MAX` (255 bytes per path component).
const LINUX_PATH_MAX: usize = 4096;
const LINUX_NAME_MAX: usize = 255;

fn validate_wire_path(path: &str) -> Result<(), i32> {
    if path.as_bytes().contains(&0) {
        return Err(-linux_errno::EINVAL);
    }
    if path.len() > LINUX_PATH_MAX {
        return Err(-linux_errno::ENAMETOOLONG);
    }
    Ok(())
}

/// Strictly canonicalize an absolute FUSE guest path by collapsing repeated
/// slashes, `.` components, and `..` components (clamped at `/`).
///
/// Prevents `/mnt/app/../../etc/passwd` from matching the `/mnt/app` mount
/// prefix and prevents `/mnt/app/../app` from creating duplicate shadow mounts.
fn canonicalize_fuse_path(path: &str, preserve_trailing_slash: bool) -> Result<String, i32> {
    validate_wire_path(path)?;
    if path.is_empty() || !path.starts_with('/') {
        return Err(-linux_errno::EINVAL);
    }
    let had_trailing_slash = path.len() > 1 && path.ends_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            normal => {
                if normal.len() > LINUX_NAME_MAX {
                    return Err(-linux_errno::ENAMETOOLONG);
                }
                parts.push(normal);
            }
        }
    }
    if parts.is_empty() {
        return Ok("/".to_string());
    }
    let mut out = String::with_capacity(path.len());
    for part in parts {
        out.push('/');
        out.push_str(part);
    }
    if preserve_trailing_slash && had_trailing_slash {
        out.push('/');
    }
    if out.len() > LINUX_PATH_MAX {
        return Err(-linux_errno::ENAMETOOLONG);
    }
    Ok(out)
}

fn record_pending_opcode(pending: &Mutex<BTreeMap<u64, u32>>, unique: u64, opcode: u32) {
    if unique == 0 {
        return;
    }
    if matches!(
        abi::FuseOpcode::from_u32(opcode),
        Some(abi::FuseOpcode::Forget | abi::FuseOpcode::BatchForget | abi::FuseOpcode::Interrupt)
    ) {
        return;
    }
    let mut map = pending.lock().unwrap_or_else(|e| e.into_inner());
    if map.len() >= MAX_PENDING_OPCODE_ENTRIES {
        let _ = map.pop_first();
    }
    map.insert(unique, opcode);
}

fn record_pending_from_packet(pending: &Mutex<BTreeMap<u64, u32>>, pkt: &[u8]) {
    if pkt.len() >= abi::FuseInHeader::SIZE
        && let Ok(hdr) = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE])
    {
        record_pending_opcode(pending, hdr.unique, hdr.opcode);
    }
}

fn read_u64_le_at(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes(slice.try_into().ok()?))
}

fn read_u32_le_at(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes(slice.try_into().ok()?))
}

fn entry_out_needs_ttl_clamp(body: &[u8], base: usize) -> bool {
    if base
        .checked_add(abi::FuseEntryOut::SIZE)
        .is_none_or(|end| end > body.len())
    {
        return false;
    }
    read_u64_le_at(body, base + 16).is_some_and(|v| v > MAX_FUSE_TTL_SECS)
        || read_u64_le_at(body, base + 24).is_some_and(|v| v > MAX_FUSE_TTL_SECS)
        || read_u32_le_at(body, base + 32).is_some_and(|v| v > 999_999_999)
        || read_u32_le_at(body, base + 36).is_some_and(|v| v > 999_999_999)
}

fn clamp_entry_out_ttls(body: &mut [u8], base: usize) {
    if base
        .checked_add(abi::FuseEntryOut::SIZE)
        .is_none_or(|end| end > body.len())
    {
        return;
    }
    for off in [base + 16, base + 24] {
        if let Some(val) = read_u64_le_at(body, off)
            && val > MAX_FUSE_TTL_SECS
            && let Some(dst) = body.get_mut(off..off + 8)
        {
            dst.copy_from_slice(&MAX_FUSE_TTL_SECS.to_le_bytes());
        }
    }
    for off in [base + 32, base + 36] {
        if let Some(val) = read_u32_le_at(body, off)
            && val > 999_999_999
            && let Some(dst) = body.get_mut(off..off + 4)
        {
            dst.copy_from_slice(&999_999_999u32.to_le_bytes());
        }
    }
}

fn attr_out_needs_ttl_clamp(body: &[u8], min_len: usize) -> bool {
    if body.len() < min_len {
        return false;
    }
    read_u64_le_at(body, 0).is_some_and(|v| v > MAX_FUSE_TTL_SECS)
        || read_u32_le_at(body, 8).is_some_and(|v| v > 999_999_999)
}

fn clamp_attr_out_ttls(body: &mut [u8], min_len: usize) {
    if body.len() < min_len {
        return;
    }
    if let Some(val) = read_u64_le_at(body, 0)
        && val > MAX_FUSE_TTL_SECS
        && let Some(dst) = body.get_mut(0..8)
    {
        dst.copy_from_slice(&MAX_FUSE_TTL_SECS.to_le_bytes());
    }
    if let Some(val) = read_u32_le_at(body, 8)
        && val > 999_999_999
        && let Some(dst) = body.get_mut(8..12)
    {
        dst.copy_from_slice(&999_999_999u32.to_le_bytes());
    }
}

fn needs_ttl_clamp_for_opcode(opcode: u32, body: &[u8]) -> bool {
    match abi::FuseOpcode::from_u32(opcode) {
        Some(
            abi::FuseOpcode::Lookup
            | abi::FuseOpcode::Symlink
            | abi::FuseOpcode::Mknod
            | abi::FuseOpcode::Mkdir
            | abi::FuseOpcode::Link
            | abi::FuseOpcode::Create
            | abi::FuseOpcode::Tmpfile
            | abi::FuseOpcode::OpenAtomic,
        ) => entry_out_needs_ttl_clamp(body, 0),
        Some(abi::FuseOpcode::Getattr | abi::FuseOpcode::Setattr) => {
            attr_out_needs_ttl_clamp(body, abi::FuseAttrOut::SIZE)
        }
        Some(abi::FuseOpcode::Statx) => attr_out_needs_ttl_clamp(body, abi::FuseStatxOut::SIZE),
        Some(abi::FuseOpcode::Readdirplus) => {
            let mut pos = 0usize;
            while pos
                .checked_add(abi::FuseDirentplus::SIZE)
                .is_some_and(|end| end <= body.len())
            {
                let Some(namelen) = read_u32_le_at(body, pos + abi::FuseEntryOut::SIZE + 16) else {
                    break;
                };
                let Some(raw) = abi::FuseDirentplus::SIZE.checked_add(namelen as usize) else {
                    break;
                };
                let rec_size = abi::fuse_rec_align(raw);
                if rec_size < abi::FuseDirentplus::SIZE {
                    break;
                }
                let Some(next) = pos.checked_add(rec_size) else {
                    break;
                };
                if next > body.len() {
                    break;
                }
                if entry_out_needs_ttl_clamp(body, pos) {
                    return true;
                }
                pos = next;
            }
            false
        }
        _ => false,
    }
}

fn clamp_reply_body_ttls_for_opcode(opcode: u32, body: &mut [u8]) {
    match abi::FuseOpcode::from_u32(opcode) {
        Some(
            abi::FuseOpcode::Lookup
            | abi::FuseOpcode::Symlink
            | abi::FuseOpcode::Mknod
            | abi::FuseOpcode::Mkdir
            | abi::FuseOpcode::Link
            | abi::FuseOpcode::Create
            | abi::FuseOpcode::Tmpfile
            | abi::FuseOpcode::OpenAtomic,
        ) => clamp_entry_out_ttls(body, 0),
        Some(abi::FuseOpcode::Getattr | abi::FuseOpcode::Setattr) => {
            clamp_attr_out_ttls(body, abi::FuseAttrOut::SIZE)
        }
        Some(abi::FuseOpcode::Statx) => clamp_attr_out_ttls(body, abi::FuseStatxOut::SIZE),
        Some(abi::FuseOpcode::Readdirplus) => {
            let mut pos = 0usize;
            while pos
                .checked_add(abi::FuseDirentplus::SIZE)
                .is_some_and(|end| end <= body.len())
            {
                let Some(namelen) = read_u32_le_at(body, pos + abi::FuseEntryOut::SIZE + 16) else {
                    break;
                };
                let Some(raw) = abi::FuseDirentplus::SIZE.checked_add(namelen as usize) else {
                    break;
                };
                let rec_size = abi::fuse_rec_align(raw);
                if rec_size < abi::FuseDirentplus::SIZE {
                    break;
                }
                let Some(next) = pos.checked_add(rec_size) else {
                    break;
                };
                if next > body.len() {
                    break;
                }
                clamp_entry_out_ttls(body, pos);
                pos = next;
            }
        }
        _ => {}
    }
}

fn write_all_or_abort(tx: &mut UnixStream, mut buf: &[u8], transport: &FuseTransport) -> bool {
    while !buf.is_empty() {
        if transport.is_aborted() {
            return false;
        }
        match tx.write(buf) {
            Ok(0) => return false,
            Ok(n) => buf = &buf[n..],
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                if transport.is_aborted() {
                    return false;
                }
                continue;
            }
            Err(_) => return false,
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FuseMountScope {
    /// Mounted in the initial mount namespace (or by a host daemon such as
    /// `carbonsnow-fuse`): visible globally and inherited by child mount namespaces.
    Global,
    /// Mounted inside a non-initial mount namespace (`mnt_ns != initial_mnt_ns`):
    /// visible ONLY to callers in the same `mnt_ns` and never shadows or blocks
    /// mounts in `init_mnt_ns` or sibling namespaces.
    Namespace(u64),
}

fn is_in_initial_mnt_ns(auth: &ContainerProcAuth, info: &ContainerProcInfo) -> bool {
    if auth.initial_mnt_ns != 0 {
        info.mnt_ns == auth.initial_mnt_ns
    } else {
        info.mnt_owner_user_ns == auth.initial_user_ns
    }
}

fn match_mountpoint(canon: &str, mp: &str) -> Option<String> {
    if mp == "/" {
        Some(canon.to_owned())
    } else if canon == mp {
        Some("/".to_owned())
    } else if let Some(rest) = canon.strip_prefix(mp)
        && rest.starts_with('/')
    {
        Some(rest.to_owned())
    } else {
        None
    }
}

fn compute_mount_prefix_len(canon: &str, rel: &str) -> usize {
    if rel == "/" {
        canon.len()
    } else if canon == rel {
        1
    } else {
        canon.len().saturating_sub(rel.len())
    }
}

/// Quota classification for FUSE session, handle, and async-init accounting.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum FuseQuotaOwner {
    /// External host daemon, standalone mode (`proc_auth.is_none()`), or
    /// initial-userns root / `CAP_SYS_ADMIN` in `initial_user_ns`.
    Privileged,
    /// Unprivileged caller inside a non-initial `user_ns`.
    UserNs(u64),
    /// Unprivileged non-root caller inside `initial_user_ns`.
    InitKuid(u32),
}

struct AsyncInitGuard {
    counter: Arc<AtomicUsize>,
}

impl Drop for AsyncInitGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

struct FuseSessionEntry {
    transport: Arc<FuseTransport>,
    vfs: Arc<FuseVfs>,
    mountpoint: Mutex<Option<String>>,
    mount_scope: Mutex<Option<FuseMountScope>>,
    /// Client-side read stream when opened with `use_stream == 1` (dup'd for `CLONE`).
    stream_rx: Mutex<Option<OwnedFd>>,
    refcount: AtomicUsize,
    /// Quota bucket charged for this session so unprivileged callers cannot
    /// starve reserved root/host session capacity.
    quota_owner: FuseQuotaOwner,
    /// Metadata-only registered backing IDs for this session (0 host FDs held).
    backing_ids: Mutex<BTreeSet<i32>>,
    pending_opcodes: Arc<Mutex<BTreeMap<u64, u32>>>,
    pending_uring_opcodes: Mutex<BTreeMap<(u16, u64), u32>>,
    notify_store_budget: Mutex<(usize, usize)>,
    /// Host OS PIDs authorized to perform session-scoped operations on this
    /// FUSE session (`MOUNT`, `DEV_WRITE`, `BACKING_*`, `URING_*`, `SYNC_INIT`,
    /// `SESSION_CLONE`). Seeded from `FUSE_RPC_SESSION_OPEN`'s `peer_pid` and
    /// extended on `FUSE_RPC_SESSION_CLONE` and `FUSE_RPC_SESSION_ALLOW_PID`
    /// (covering `_FUSE_COMMFD` handoff where `owner_sock` retains PID A's
    /// connect-time `SO_PEERCRED`/`LOCAL_PEERPID`).
    authorized_pids: Mutex<BTreeSet<i32>>,
    /// Container credentials and mount namespace recorded at `mount_session()`
    /// time for Linux-faithful `umount_target()` authorization.
    mount_kuid: Mutex<Option<u32>>,
    mount_mnt_ns: Mutex<Option<u64>>,
    mount_owner_user_ns: Mutex<Option<u64>>,
}

fn check_session_owner(
    entry: &FuseSessionEntry,
    session_id: u64,
    conn_sessions: &[u64],
    peer_pid: Option<i32>,
) -> Result<(), i32> {
    if conn_sessions.contains(&session_id)
        || peer_pid.is_some_and(|p| {
            entry
                .authorized_pids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&p)
        })
    {
        Ok(())
    } else {
        Err(-linux_errno::EPERM)
    }
}

#[cfg(target_os = "linux")]
fn os_pid_matches_uid(target_pid: i32, expected_uid: u32) -> bool {
    let Ok(status) = fs::read_to_string(format!("/proc/{target_pid}/status")) else {
        return false;
    };
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let ruid = fields.next().and_then(|s| s.parse::<u32>().ok());
            let euid = fields.next().and_then(|s| s.parse::<u32>().ok());
            return ruid == Some(expected_uid) || euid == Some(expected_uid);
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn os_pid_matches_uid(target_pid: i32, expected_uid: u32) -> bool {
    use std::ffi::c_void;
    const PROC_PIDT_SHORTBSDINFO: libc::c_int = 13;
    #[repr(C)]
    #[derive(Clone, Copy, Default)]
    struct ProcBsdShortInfo {
        pbsi_pid: u32,
        pbsi_ppid: u32,
        pbsi_pgid: u32,
        pbsi_status: u32,
        pbsi_comm: [u8; 16],
        pbsi_flags: u32,
        pbsi_uid: u32,
        pbsi_gid: u32,
        pbsi_ruid: u32,
        pbsi_rgid: u32,
        pbsi_svuid: u32,
        pbsi_svgid: u32,
        pbsi_rfu: u32,
    }
    unsafe extern "C" {
        fn proc_pidinfo(
            pid: libc::c_int,
            flavor: libc::c_int,
            arg: u64,
            buffer: *mut c_void,
            buffersize: libc::c_int,
        ) -> libc::c_int;
    }
    let mut info = ProcBsdShortInfo::default();
    let sz = std::mem::size_of::<ProcBsdShortInfo>() as libc::c_int;
    // SAFETY: `info` is writable for `sz` bytes.
    let rc = unsafe {
        proc_pidinfo(
            target_pid as libc::c_int,
            PROC_PIDT_SHORTBSDINFO,
            0,
            (&mut info as *mut ProcBsdShortInfo).cast(),
            sz,
        )
    };
    rc >= sz && (info.pbsi_uid == expected_uid || info.pbsi_ruid == expected_uid)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn os_pid_matches_uid(_target_pid: i32, _expected_uid: u32) -> bool {
    false
}

fn host_pid_matches_uid(
    target_pid: i32,
    expected_uid: u32,
    proc_auth: Option<&Arc<RwLock<ContainerProcAuth>>>,
) -> bool {
    if target_pid <= 0 {
        return false;
    }
    if target_pid == std::process::id() as i32 {
        return true;
    }
    if let Some(auth_lock) = proc_auth
        && auth_lock
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .by_host_pid
            .get(&target_pid)
            .is_some_and(|p| p.is_running)
    {
        return true;
    }
    os_pid_matches_uid(target_pid, expected_uid)
}

enum OpenVfsKind {
    File {
        handle: OpenFileHandle,
        cursor: u64,
        append: bool,
    },
    Dir {
        handle: OpenDirHandle,
        cursor: u64,
    },
    /// Path-only descriptor (`O_PATH`): references an inode (including a
    /// symlink when combined with `O_NOFOLLOW`) without opening it on the
    /// FUSE daemon. Supports `fstat` and `close`; I/O ops return `-EBADF`.
    Path {
        is_dir: bool,
    },
}

struct OpenVfsHandle {
    vfs: Arc<FuseVfs>,
    session_id: u64,
    ino: u64,
    kind: OpenVfsKind,
    /// Host OS PID of the process that opened this handle (`SO_PEERCRED` /
    /// `LOCAL_PEERPID`). `hl_fuse_uring.c` opens handles on a dedicated
    /// `owner_sock` and issues I/O over ephemeral connections from the same
    /// process, so checking `conn_handles || owner_pid == peer_pid` blocks
    /// cross-process handle hijacking while preserving `hl`'s connection model.
    owner_pid: Option<i32>,
    quota_owner: FuseQuotaOwner,
}

fn check_vfs_handle_owner(
    handle: &OpenVfsHandle,
    handle_id: u64,
    conn_handles: &[u64],
    peer_pid: Option<i32>,
) -> Result<(), i32> {
    if conn_handles.contains(&handle_id)
        || (handle.owner_pid.is_some() && handle.owner_pid == peer_pid)
    {
        Ok(())
    } else {
        Err(-linux_errno::EPERM)
    }
}

fn check_peer_disconnect(fd: i32, revents: libc::c_short) -> (bool, bool) {
    #[cfg(target_os = "linux")]
    let hangup_mask = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL | libc::POLLRDHUP;
    #[cfg(not(target_os = "linux"))]
    let hangup_mask = libc::POLLHUP | libc::POLLERR | libc::POLLNVAL;

    if (revents & hangup_mask) != 0 {
        return (true, false);
    }
    if (revents & libc::POLLIN) != 0 {
        let mut byte = 0u8;
        // SAFETY: `byte` is a 1-byte writable stack slot; MSG_PEEK does not consume data.
        let n = unsafe {
            libc::recv(
                fd,
                (&mut byte as *mut u8).cast(),
                1,
                libc::MSG_PEEK | libc::MSG_DONTWAIT,
            )
        };
        if n == 0 {
            return (true, false);
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                return (true, false);
            }
            return (false, false);
        }
        return (false, true);
    }
    (false, false)
}

struct BrokerState {
    broker: Arc<FuseBroker>,
    /// Private mounts created inside non-initial mount namespaces (`mnt_ns != initial_mnt_ns`),
    /// keyed by `(mnt_ns, canonical_mountpoint)`. Completely isolated from `self.broker`
    /// (global / `init_mnt_ns`) and from other mount namespaces.
    ns_mounts: RwLock<BTreeMap<(u64, String), Arc<FuseVfs>>>,
    /// Serializes mount/unmount table updates and tracks `FuseVfs` pointers currently
    /// draining `FUSE_DESTROY` so `umount_target` never races `release_session` or a
    /// concurrent remount/double-umount.
    mount_lock: Mutex<BTreeSet<usize>>,
    sessions: Mutex<BTreeMap<u64, Arc<FuseSessionEntry>>>,
    next_session_id: AtomicU64,
    handles: Mutex<BTreeMap<u64, Mutex<OpenVfsHandle>>>,
    handle_owner_counts: Mutex<BTreeMap<FuseQuotaOwner, usize>>,
    next_handle_id: AtomicU64,
    pending_async_inits: Arc<AtomicUsize>,
    proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
}

impl BrokerState {
    fn new(
        broker: Arc<FuseBroker>,
        proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
    ) -> Self {
        Self {
            broker,
            ns_mounts: RwLock::new(BTreeMap::new()),
            mount_lock: Mutex::new(BTreeSet::new()),
            sessions: Mutex::new(BTreeMap::new()),
            next_session_id: AtomicU64::new(1),
            handles: Mutex::new(BTreeMap::new()),
            handle_owner_counts: Mutex::new(BTreeMap::new()),
            next_handle_id: AtomicU64::new(1),
            pending_async_inits: Arc::new(AtomicUsize::new(0)),
            proc_auth,
        }
    }

    fn classify_quota_owner(&self, peer_pid: Option<i32>) -> Result<FuseQuotaOwner, i32> {
        let Some(ref auth_lock) = self.proc_auth else {
            return Ok(FuseQuotaOwner::Privileged);
        };
        let Some(pid) = peer_pid else {
            return Err(-linux_errno::EPERM);
        };
        let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
        match auth.resolve_net_peer(pid) {
            NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => {
                Ok(FuseQuotaOwner::Privileged)
            }
            NetPeerAuth::ExitedContainer => Err(-linux_errno::EPERM),
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if is_initial_userns_root {
                    Ok(FuseQuotaOwner::Privileged)
                } else {
                    Err(-linux_errno::EPERM)
                }
            }
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                if !caller.is_running {
                    return Err(-linux_errno::EPERM);
                }
                if caller.is_initial_userns_root
                    || (caller.user_ns == auth.initial_user_ns
                        && (caller.kuid == 0 || caller.euid == 0 || caller.has_sys_admin_in_init))
                {
                    Ok(FuseQuotaOwner::Privileged)
                } else if caller.user_ns != auth.initial_user_ns {
                    let top_uns = if caller.top_non_init_user_ns != 0 {
                        caller.top_non_init_user_ns
                    } else {
                        auth.top_non_init_user_ns(caller.user_ns)
                    };
                    Ok(FuseQuotaOwner::UserNs(top_uns))
                } else {
                    Ok(FuseQuotaOwner::InitKuid(caller.kuid))
                }
            }
        }
    }

    fn check_session_quota_locked(
        sessions: &BTreeMap<u64, Arc<FuseSessionEntry>>,
        quota_owner: FuseQuotaOwner,
    ) -> Result<(), i32> {
        if sessions.len() >= MAX_FUSE_SESSIONS {
            return Err(-linux_errno::EMFILE);
        }
        if quota_owner != FuseQuotaOwner::Privileged {
            let unpriv_global_cap = MAX_FUSE_SESSIONS.saturating_sub(ROOT_RESERVED_FUSE_SESSIONS);
            if sessions.len() >= unpriv_global_cap {
                return Err(-linux_errno::EMFILE);
            }
            let owner_count = sessions
                .values()
                .filter(|e| e.quota_owner == quota_owner)
                .count();
            if owner_count >= MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER {
                return Err(-linux_errno::EMFILE);
            }
        }
        Ok(())
    }

    fn check_handle_quota_locked(
        total_handles: usize,
        owner_counts: &BTreeMap<FuseQuotaOwner, usize>,
        quota_owner: FuseQuotaOwner,
    ) -> Result<(), i32> {
        if total_handles >= MAX_FUSE_HANDLES {
            return Err(-linux_errno::EMFILE);
        }
        if quota_owner != FuseQuotaOwner::Privileged {
            let unpriv_global_cap = MAX_FUSE_HANDLES.saturating_sub(ROOT_RESERVED_FUSE_HANDLES);
            if total_handles >= unpriv_global_cap {
                return Err(-linux_errno::EMFILE);
            }
            let owner_count = owner_counts.get(&quota_owner).copied().unwrap_or(0);
            if owner_count >= MAX_UNPRIV_FUSE_HANDLES_PER_OWNER {
                return Err(-linux_errno::EMFILE);
            }
        }
        Ok(())
    }

    fn check_handle_quota(&self, quota_owner: FuseQuotaOwner) -> Result<(), i32> {
        let handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        let counts = self
            .handle_owner_counts
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        Self::check_handle_quota_locked(handles.len(), &counts, quota_owner)
    }

    fn try_acquire_async_init_slot(
        &self,
        quota_owner: FuseQuotaOwner,
    ) -> Result<AsyncInitGuard, i32> {
        let cap = if quota_owner == FuseQuotaOwner::Privileged {
            MAX_CONCURRENT_ASYNC_INITS
        } else {
            MAX_CONCURRENT_ASYNC_INITS.saturating_sub(ROOT_RESERVED_ASYNC_INITS)
        };
        let mut cur = self.pending_async_inits.load(Ordering::Acquire);
        loop {
            if cur >= cap {
                return Err(-linux_errno::EAGAIN);
            }
            match self.pending_async_inits.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Ok(AsyncInitGuard {
                        counter: Arc::clone(&self.pending_async_inits),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    fn register_backing_meta(
        &self,
        entry: &FuseSessionEntry,
        flags: u32,
        stack_depth: Option<u32>,
    ) -> Result<i32, i32> {
        let mut session_ids = entry.backing_ids.lock().unwrap_or_else(|e| e.into_inner());
        if entry.transport.is_aborted() {
            return Err(-linux_errno::ENOTCONN);
        }
        if session_ids.len() >= MAX_SESSION_BACKING_IDS {
            return Err(-linux_errno::EMFILE);
        }
        let id = entry
            .vfs
            .passthrough()
            .backing_register_meta(flags, stack_depth)
            .map_err(fuse_error_to_wire)?;
        session_ids.insert(id);
        Ok(id)
    }

    fn close_backing_meta(&self, entry: &FuseSessionEntry, backing_id: i32) -> Result<(), i32> {
        entry
            .vfs
            .passthrough()
            .backing_close_meta(backing_id)
            .map_err(fuse_error_to_wire)?;
        let mut session_ids = entry.backing_ids.lock().unwrap_or_else(|e| e.into_inner());
        session_ids.remove(&backing_id);
        Ok(())
    }

    fn caller_private_mnt_ns(&self, peer_pid: Option<i32>) -> Option<u64> {
        let auth_lock = self.proc_auth.as_ref()?;
        let pid = peer_pid?;
        let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
        match auth.resolve_net_peer(pid) {
            NetPeerAuth::LiveContainer(info)
            | NetPeerAuth::ContainerDescendant {
                info: Some(info), ..
            } => {
                if is_in_initial_mnt_ns(&auth, &info) {
                    None
                } else {
                    Some(info.mnt_ns)
                }
            }
            _ => None,
        }
    }

    fn authorize_mount_caller(
        &self,
        peer_pid: Option<i32>,
    ) -> Result<(FuseMountScope, Option<ContainerProcInfo>), i32> {
        let Some(ref auth_lock) = self.proc_auth else {
            return Ok((FuseMountScope::Global, None));
        };
        let Some(pid) = peer_pid else {
            return Err(-linux_errno::EPERM);
        };
        let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
        match auth.resolve_net_peer(pid) {
            NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => {
                Ok((FuseMountScope::Global, None))
            }
            NetPeerAuth::ExitedContainer => Err(-linux_errno::EPERM),
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => {
                if is_initial_userns_root {
                    Ok((FuseMountScope::Global, None))
                } else {
                    Err(-linux_errno::EPERM)
                }
            }
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                let is_init_admin = caller.is_initial_userns_root
                    || (caller.user_ns == auth.initial_user_ns
                        && (caller.euid == 0 || caller.has_sys_admin_in_init));
                let in_init_mnt = is_in_initial_mnt_ns(&auth, &caller);
                if is_init_admin {
                    let scope = if in_init_mnt {
                        FuseMountScope::Global
                    } else {
                        FuseMountScope::Namespace(caller.mnt_ns)
                    };
                    return Ok((scope, Some(caller)));
                }
                // Unprivileged / non-initial-userns callers may NEVER mount into `init_mnt_ns`
                // and MUST hold `CAP_SYS_ADMIN` in their own mount namespace's owning `user_ns`.
                if in_init_mnt
                    || !caller.has_cap_sys_admin
                    || !caller.has_sys_admin_in_mnt_ns
                    || !auth.has_sys_admin_in_user_ns(&caller, caller.mnt_owner_user_ns)
                {
                    return Err(-linux_errno::EPERM);
                }
                Ok((FuseMountScope::Namespace(caller.mnt_ns), Some(caller)))
            }
        }
    }

    fn resolve_mount_for_peer(
        &self,
        canon: &str,
        peer_pid: Option<i32>,
    ) -> Option<(Arc<FuseVfs>, String)> {
        let global = self.broker.resolve_mount(canon);
        let Some(mnt_ns) = self.caller_private_mnt_ns(peer_pid) else {
            return global;
        };
        let ns_best: Option<(usize, Arc<FuseVfs>, String)> = {
            let map = self.ns_mounts.read().unwrap_or_else(|e| e.into_inner());
            let mut best: Option<(usize, &Arc<FuseVfs>, String)> = None;
            for ((ns, mp), vfs) in map.range((mnt_ns, String::new())..) {
                if *ns != mnt_ns {
                    break;
                }
                if let Some(rel) = match_mountpoint(canon, mp) {
                    let is_better = match best {
                        None => true,
                        Some((best_len, _, _)) => mp.len() > best_len,
                    };
                    if is_better {
                        best = Some((mp.len(), vfs, rel));
                    }
                }
            }
            best.map(|(len, vfs, rel)| (len, Arc::clone(vfs), rel))
        };
        match (global, ns_best) {
            (None, None) => None,
            (Some(g), None) => Some(g),
            (None, Some((_, vfs, rel))) => Some((vfs, rel)),
            (Some((g_vfs, g_rel)), Some((ns_len, ns_vfs, ns_rel))) => {
                let g_len = compute_mount_prefix_len(canon, &g_rel);
                if ns_len >= g_len {
                    Some((ns_vfs, ns_rel))
                } else {
                    Some((g_vfs, g_rel))
                }
            }
        }
    }

    fn list_mounts_for_peer(&self, peer_pid: Option<i32>) -> Result<Vec<String>, i32> {
        if let Some(ref auth_lock) = self.proc_auth {
            let pid = peer_pid.ok_or(-linux_errno::EPERM)?;
            let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
            match auth.resolve_net_peer(pid) {
                NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => {}
                NetPeerAuth::ExitedContainer => return Err(-linux_errno::EPERM),
                NetPeerAuth::ContainerDescendant {
                    info: None,
                    is_initial_userns_root: false,
                } => return Err(-linux_errno::EPERM),
                NetPeerAuth::ContainerDescendant {
                    info: None,
                    is_initial_userns_root: true,
                } => {}
                NetPeerAuth::LiveContainer(caller)
                | NetPeerAuth::ContainerDescendant {
                    info: Some(caller), ..
                } => {
                    if !caller.is_running {
                        return Err(-linux_errno::EPERM);
                    }
                }
            }
        }
        let mut mounts = self.broker.mount_table().mountpoints();
        if let Some(mnt_ns) = self.caller_private_mnt_ns(peer_pid) {
            let map = self.ns_mounts.read().unwrap_or_else(|e| e.into_inner());
            for (ns, mp) in map.range((mnt_ns, String::new())..).map(|(k, _)| k) {
                if *ns != mnt_ns {
                    break;
                }
                mounts.push(mp.clone());
            }
            mounts.sort();
            mounts.dedup();
        }
        Ok(mounts)
    }

    fn is_direct_session_owner(
        &self,
        vfs: &Arc<FuseVfs>,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> bool {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .iter()
            .find(|(_, entry)| Arc::ptr_eq(&entry.vfs, vfs))
            .is_some_and(|(&sid, entry)| {
                check_session_owner(entry, sid, conn_sessions, peer_pid).is_ok()
            })
    }

    fn is_cross_mnt_umount_admin(&self, peer_pid: Option<i32>) -> bool {
        let Some(ref auth_lock) = self.proc_auth else {
            return true;
        };
        let Some(pid) = peer_pid else {
            return false;
        };
        let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
        match auth.resolve_net_peer(pid) {
            NetPeerAuth::HostTrusted | NetPeerAuth::ExternalHost => true,
            NetPeerAuth::ContainerDescendant {
                info: None,
                is_initial_userns_root,
            } => is_initial_userns_root,
            NetPeerAuth::LiveContainer(caller)
            | NetPeerAuth::ContainerDescendant {
                info: Some(caller), ..
            } => {
                caller.is_running
                    && (caller.is_initial_userns_root
                        || (caller.user_ns == auth.initial_user_ns
                            && (caller.kuid == 0 || caller.has_sys_admin_in_init)))
            }
            NetPeerAuth::ExitedContainer => false,
        }
    }

    fn is_authorized_umount_vfs(
        &self,
        vfs: &Arc<FuseVfs>,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> bool {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .iter()
            .find(|(_, entry)| Arc::ptr_eq(&entry.vfs, vfs))
            .is_some_and(|(&sid, entry)| {
                if check_session_owner(entry, sid, conn_sessions, peer_pid).is_ok() {
                    return true;
                }
                let (Some(auth_lock), Some(pid)) = (self.proc_auth.as_ref(), peer_pid) else {
                    return false;
                };
                let auth = auth_lock.read().unwrap_or_else(|e| e.into_inner());
                let Some(caller) = auth.by_host_pid.get(&pid).filter(|p| p.is_running) else {
                    return false;
                };
                if caller.is_initial_userns_root
                    || (caller.user_ns == auth.initial_user_ns
                        && (caller.kuid == 0 || caller.has_sys_admin_in_init))
                {
                    return true;
                }
                let mnt_owner_uns = *entry
                    .mount_owner_user_ns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let mount_mnt_ns = *entry
                    .mount_mnt_ns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(uns) = mnt_owner_uns
                    && mount_mnt_ns == Some(caller.mnt_ns)
                    && auth.has_sys_admin_in_user_ns(caller, uns)
                {
                    return true;
                }
                let mount_kuid = *entry
                    .mount_kuid
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                mnt_owner_uns == Some(caller.user_ns)
                    && mount_mnt_ns == Some(caller.mnt_ns)
                    && mount_kuid == Some(caller.kuid)
                    && (caller.user_ns == auth.initial_user_ns
                        || auth.has_sys_admin_in_user_ns(caller, caller.user_ns))
            })
    }

    fn lookup_umount_target(
        &self,
        target: &str,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> Option<(FuseMountScope, Arc<FuseVfs>)> {
        if let Some(mnt_ns) = self.caller_private_mnt_ns(peer_pid) {
            let map = self.ns_mounts.read().unwrap_or_else(|e| e.into_inner());
            if let Some(vfs) = map.get(&(mnt_ns, target.to_owned())) {
                return Some((FuseMountScope::Namespace(mnt_ns), Arc::clone(vfs)));
            }
        }
        if let Some(vfs) = self.broker.mount_table().get(target) {
            return Some((FuseMountScope::Global, vfs));
        }
        // Restrict cross-mnt_ns fallback scanning strictly to external host daemons,
        // initial-userns root (e.g. Test 10 umount2), or the direct owner of the FUSE
        // session (`conn_sessions` / `authorized_pids`). Non-initial-userns callers in
        // a private or sibling mnt_ns must NOT reach mounts in other mount namespaces.
        let allow_cross_mnt_admin = self.is_cross_mnt_umount_admin(peer_pid);
        let candidates: Vec<(u64, Arc<FuseVfs>)> = {
            let map = self.ns_mounts.read().unwrap_or_else(|e| e.into_inner());
            map.iter()
                .filter(|((_, mp), _)| mp == target)
                .map(|((ns, _), vfs)| (*ns, Arc::clone(vfs)))
                .collect()
        };
        for (ns, vfs) in candidates {
            let allowed = if allow_cross_mnt_admin {
                self.is_authorized_umount_vfs(&vfs, conn_sessions, peer_pid)
            } else {
                self.is_direct_session_owner(&vfs, conn_sessions, peer_pid)
            };
            if allowed {
                return Some((FuseMountScope::Namespace(ns), vfs));
            }
        }
        None
    }

    fn unmount_matching_locked(
        &self,
        scope: FuseMountScope,
        target: &str,
        expected: &Arc<FuseVfs>,
    ) -> bool {
        match scope {
            FuseMountScope::Global => match self.broker.mount_table().get(target) {
                Some(current) if Arc::ptr_eq(&current, expected) => {
                    let _ = self.broker.unmount(target);
                    true
                }
                _ => false,
            },
            FuseMountScope::Namespace(mnt_ns) => {
                let mut map = self.ns_mounts.write().unwrap_or_else(|e| e.into_inner());
                let key = (mnt_ns, target.to_owned());
                if map
                    .get(&key)
                    .is_some_and(|current| Arc::ptr_eq(current, expected))
                {
                    if let Some(removed) = map.remove(&key) {
                        removed.transport().abort();
                    }
                    true
                } else {
                    false
                }
            }
        }
    }

    fn clear_session_mountpoint(&self, vfs: &Arc<FuseVfs>) {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for entry in sessions.values() {
            if Arc::ptr_eq(&entry.vfs, vfs) {
                *entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *entry.mount_scope.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
    }

    fn session_id_for_vfs(&self, vfs: &Arc<FuseVfs>) -> Option<u64> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        sessions
            .iter()
            .find(|(_, entry)| Arc::ptr_eq(&entry.vfs, vfs))
            .map(|(&sid, _)| sid)
    }

    fn session_id_for_path(&self, path: &str, peer_pid: Option<i32>) -> u64 {
        let Ok(canon) = canonicalize_fuse_path(path, false) else {
            return 0;
        };
        let Some((vfs, _rel)) = self.resolve_mount_for_peer(&canon, peer_pid) else {
            return 0;
        };
        self.session_id_for_vfs(&vfs).unwrap_or(0)
    }

    fn session_id_for_umount(
        &self,
        path: &str,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> u64 {
        let Ok(canon) = canonicalize_fuse_path(path, false) else {
            return 0;
        };
        let Some((_, vfs)) = self.lookup_umount_target(&canon, conn_sessions, peer_pid) else {
            return 0;
        };
        self.session_id_for_vfs(&vfs).unwrap_or(0)
    }

    fn session_id_for_handle(&self, handle_id: u64) -> u64 {
        let map = self.handles.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&handle_id).map_or(0, |h_mtx| {
            h_mtx.lock().unwrap_or_else(|e| e.into_inner()).session_id
        })
    }

    fn is_session_aborted(&self, session_id: u64) -> bool {
        if session_id == 0 {
            return false;
        }
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        match sessions.get(&session_id) {
            Some(entry) => entry.transport.is_aborted(),
            None => true,
        }
    }

    fn get_session(&self, session_id: u64) -> Result<Arc<FuseSessionEntry>, i32> {
        self.sessions
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&session_id)
            .cloned()
            .ok_or(-linux_errno::EBADF)
    }

    fn get_authorized_session(
        &self,
        session_id: u64,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> Result<Arc<FuseSessionEntry>, i32> {
        let entry = self.get_session(session_id)?;
        check_session_owner(&entry, session_id, conn_sessions, peer_pid)?;
        Ok(entry)
    }

    fn create_session(
        &self,
        use_stream: bool,
        owner_pid: Option<i32>,
    ) -> Result<(u64, Option<OwnedFd>), i32> {
        let quota_owner = self.classify_quota_owner(owner_pid)?;
        {
            let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            Self::check_session_quota_locked(&sessions, quota_owner)?;
        }
        let transport = Arc::new(FuseTransport::new());
        let config = FuseVfsConfig::default();
        let passthrough = Arc::new(PassthroughTable::with_max_backing_ids(
            config.max_stack_depth,
            MAX_SESSION_BACKING_IDS,
        ));
        let vfs = Arc::new(FuseVfs::new(
            Arc::clone(&transport),
            passthrough,
            config,
        ));
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        let pending_opcodes = Arc::new(Mutex::new(BTreeMap::new()));

        let (out_rx, stored_rx) = if use_stream {
            let (client_rx, mut pump_tx) =
                UnixStream::pair().map_err(|e| io_error_to_linux_wire(&e))?;
            // Generous buffers for bursty FUSE packets.
            let sz: libc::c_int = 262_144;
            // SAFETY: setsockopt takes a c_int borrowed only for this call.
            unsafe {
                libc::setsockopt(
                    client_rx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVBUF,
                    (&raw const sz).cast(),
                    size_of_val(&sz) as libc::socklen_t,
                );
                libc::setsockopt(
                    pump_tx.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_SNDBUF,
                    (&raw const sz).cast(),
                    size_of_val(&sz) as libc::socklen_t,
                );
                #[cfg(target_os = "macos")]
                {
                    let one: libc::c_int = 1;
                    libc::setsockopt(
                        pump_tx.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_NOSIGPIPE,
                        (&raw const one).cast(),
                        size_of_val(&one) as libc::socklen_t,
                    );
                }
            }
            pump_tx
                .set_write_timeout(Some(PUMP_WRITE_TIMEOUT))
                .map_err(|e| io_error_to_linux_wire(&e))?;
            let rx_owned = OwnedFd::from(client_rx);
            let rx_for_client = rx_owned
                .try_clone()
                .map_err(|e| io_error_to_linux_wire(&e))?;
            let pump_transport = Arc::clone(&transport);
            let pump_pending = Arc::clone(&pending_opcodes);
            thread::Builder::new()
                .name(format!("wc-fuse-pump-{session_id}"))
                .spawn(move || {
                    loop {
                        match pump_transport.dev_read_vec() {
                            Ok(pkt) => {
                                record_pending_from_packet(&pump_pending, &pkt);
                                let len = (pkt.len() as u32).to_le_bytes();
                                if !write_all_or_abort(&mut pump_tx, &len, &pump_transport)
                                    || !write_all_or_abort(&mut pump_tx, &pkt, &pump_transport)
                                {
                                    break;
                                }
                            }
                            Err(_) => {
                                // Best-effort non-blocking EOF sentinel; never block
                                // on a stalled peer after unmount/close.
                                let _ = pump_tx.set_nonblocking(true);
                                let _ = pump_tx.write(&0u32.to_le_bytes());
                                break;
                            }
                        }
                    }
                })
                .map_err(|e| io_error_to_linux_wire(&e))?;
            (Some(rx_for_client), Some(rx_owned))
        } else {
            (None, None)
        };

        let mut authorized_pids = BTreeSet::new();
        if let Some(pid) = owner_pid {
            authorized_pids.insert(pid);
        }
        let entry = Arc::new(FuseSessionEntry {
            transport,
            vfs,
            mountpoint: Mutex::new(None),
            mount_scope: Mutex::new(None),
            stream_rx: Mutex::new(stored_rx),
            refcount: AtomicUsize::new(1),
            quota_owner,
            backing_ids: Mutex::new(BTreeSet::new()),
            pending_opcodes,
            pending_uring_opcodes: Mutex::new(BTreeMap::new()),
            notify_store_budget: Mutex::new((0, 0)),
            authorized_pids: Mutex::new(authorized_pids),
            mount_kuid: Mutex::new(None),
            mount_mnt_ns: Mutex::new(None),
            mount_owner_user_ns: Mutex::new(None),
        });
        let mut sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        if let Err(err) = Self::check_session_quota_locked(&sessions, quota_owner) {
            entry.transport.abort();
            return Err(err);
        }
        sessions.insert(session_id, entry);
        Ok((session_id, out_rx))
    }

    fn clone_session(
        &self,
        session_id: u64,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> Result<Option<OwnedFd>, i32> {
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        let entry = sessions.get(&session_id).ok_or(-linux_errno::EBADF)?;
        check_session_owner(entry, session_id, conn_sessions, peer_pid)?;
        if entry.transport.is_aborted() {
            return Err(-linux_errno::ENOTCONN);
        }
        let cloned_fd = {
            let guard = entry.stream_rx.lock().unwrap_or_else(|e| e.into_inner());
            match guard.as_ref() {
                Some(fd) => Some(fd.try_clone().map_err(|e| io_error_to_linux_wire(&e))?),
                None => None,
            }
        };
        // Increment refcount only after fd cloning succeeds, while still holding
        // `sessions` so we can neither leak a refcount on EMFILE nor race release_session.
        entry.refcount.fetch_add(1, Ordering::AcqRel);
        if let Some(pid) = peer_pid {
            let mut pids = entry
                .authorized_pids
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if pids.len() < MAX_SESSION_AUTHORIZED_PIDS {
                pids.insert(pid);
            }
        }
        Ok(cloned_fd)
    }

    fn allow_session_pid(
        &self,
        session_id: u64,
        target_pid: i32,
        conn_sessions: &[u64],
        expected_uid: u32,
    ) -> Result<(), i32> {
        if target_pid <= 0 {
            return Err(-linux_errno::EINVAL);
        }
        if !conn_sessions.contains(&session_id) {
            let exists = self
                .sessions
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&session_id);
            return Err(if exists {
                -linux_errno::EPERM
            } else {
                -linux_errno::EBADF
            });
        }
        if !host_pid_matches_uid(target_pid, expected_uid, self.proc_auth.as_ref()) {
            return Err(-linux_errno::EPERM);
        }
        let entry = self.get_session(session_id)?;
        if entry.transport.is_aborted() {
            return Err(-linux_errno::ENOTCONN);
        }
        let mut pids = entry
            .authorized_pids
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if !pids.contains(&target_pid) && pids.len() >= MAX_SESSION_AUTHORIZED_PIDS {
            return Err(-linux_errno::ENOSPC);
        }
        pids.insert(target_pid);
        Ok(())
    }

    fn release_session(&self, session_id: u64, force_abort: bool) -> bool {
        let entry_opt = {
            let mut map = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = map.get(&session_id) {
                let prev = entry.refcount.fetch_sub(1, Ordering::AcqRel);
                if force_abort || prev <= 1 {
                    map.remove(&session_id)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(entry) = entry_opt {
            {
                let _mount_guard = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
                let mp = entry
                    .mountpoint
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take();
                let scope = entry
                    .mount_scope
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .take()
                    .unwrap_or(FuseMountScope::Global);
                if let Some(mp) = mp {
                    let _ = self.unmount_matching_locked(scope, &mp, &entry.vfs);
                }
            }
            entry.transport.abort();
            // Clean up any metadata-only backing entries still registered on this session.
            let leaked_ids: Vec<i32> = {
                let mut session_ids = entry.backing_ids.lock().unwrap_or_else(|e| e.into_inner());
                std::mem::take(&mut *session_ids).into_iter().collect()
            };
            for id in leaked_ids {
                let _ = entry.vfs.passthrough().backing_close_meta(id);
            }
            // Drop stored stream fd so any peer sees EOF promptly.
            let _ = entry
                .stream_rx
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .take();
            true
        } else {
            false
        }
    }

    fn mount_session(
        &self,
        session_id: u64,
        target: &str,
        sync_init: bool,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> Result<(), i32> {
        let target = canonicalize_fuse_path(target, false)?;
        let entry = self.get_authorized_session(session_id, conn_sessions, peer_pid)?;
        if entry.transport.is_aborted() {
            return Err(-linux_errno::ENOTCONN);
        }
        let (scope, caller_info) = self.authorize_mount_caller(peer_pid)?;
        if target == "/" && !matches!(scope, FuseMountScope::Global) {
            return Err(-linux_errno::EBUSY);
        }
        let async_init_guard = if sync_init {
            None
        } else {
            let quota_owner = self.classify_quota_owner(peer_pid)?;
            Some(self.try_acquire_async_init_slot(quota_owner)?)
        };
        {
            let _mount_guard = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
            let mut mp = entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner());
            if mp.is_some() {
                return Err(-linux_errno::EBUSY);
            }
            match scope {
                FuseMountScope::Global => {
                    self.broker
                        .mount(&target, Arc::clone(&entry.vfs))
                        .map_err(fuse_error_to_wire)?;
                }
                FuseMountScope::Namespace(mnt_ns) => {
                    let mut map = self.ns_mounts.write().unwrap_or_else(|e| e.into_inner());
                    let key = (mnt_ns, target.clone());
                    if map.contains_key(&key) {
                        return Err(-linux_errno::EBUSY);
                    }
                    map.insert(key, Arc::clone(&entry.vfs));
                }
            }
            *mp = Some(target.clone());
            *entry.mount_scope.lock().unwrap_or_else(|e| e.into_inner()) = Some(scope);
            if let Some(info) = caller_info {
                *entry.mount_kuid.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.kuid);
                *entry.mount_mnt_ns.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.mnt_ns);
                *entry
                    .mount_owner_user_ns
                    .lock()
                    .unwrap_or_else(|e| e.into_inner()) = Some(info.mnt_owner_user_ns);
            }
        }

        if sync_init {
            if let Err(e) = entry.vfs.init() {
                let _mount_guard = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _ = self.unmount_matching_locked(scope, &target, &entry.vfs);
                *entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *entry.mount_scope.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(fuse_error_to_wire(e));
            }
        } else {
            let vfs = Arc::clone(&entry.vfs);
            let guard = async_init_guard;
            if let Err(e) = thread::Builder::new()
                .name(format!("wc-fuse-init-{session_id}"))
                .spawn(move || {
                    let _init_slot = guard;
                    let _ = vfs.init();
                })
            {
                let _mount_guard = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
                let _ = self.unmount_matching_locked(scope, &target, &entry.vfs);
                *entry.mountpoint.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *entry.mount_scope.lock().unwrap_or_else(|e| e.into_inner()) = None;
                return Err(io_error_to_linux_wire(&e));
            }
        }
        Ok(())
    }

    fn umount_target(
        &self,
        target: &str,
        flags: i32,
        conn_sessions: &[u64],
        peer_pid: Option<i32>,
    ) -> Result<(), i32> {
        let target = canonicalize_fuse_path(target, false)?;
        let (scope, vfs, vfs_ptr) = {
            let mut unmounting = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
            let Some((scope, vfs)) = self.lookup_umount_target(&target, conn_sessions, peer_pid)
            else {
                return Err(-linux_errno::ENOENT);
            };
            // Authorize umount per Linux semantics:
            // (a) session owner (`conn_sessions` or `authorized_pids`),
            // (b) running container process with `CAP_SYS_ADMIN` in the mount's
            //     owning `user_ns` or initial-userns root, or
            // (c) running container process in the same `mnt_ns` with matching
            //     `mount_kuid` (e.g. `fusermount3 -u` / rootless userns unmount).
            // Standalone mode (`proc_auth.is_none()`) enforces owner-only.
            if !self.is_authorized_umount_vfs(&vfs, conn_sessions, peer_pid) {
                return Err(-linux_errno::EPERM);
            }
            let vfs_ptr = Arc::as_ptr(&vfs) as usize;
            if unmounting.contains(&vfs_ptr) {
                return Err(-linux_errno::ENOENT);
            }
            if (flags & (MNT_FORCE | MNT_DETACH)) != 0 || vfs.negotiated_session().is_none() {
                let _ = self.unmount_matching_locked(scope, &target, &vfs);
                vfs.transport().abort();
                self.clear_session_mountpoint(&vfs);
                return Ok(());
            }
            unmounting.insert(vfs_ptr);
            (scope, vfs, vfs_ptr)
        };

        // Best-effort FUSE_DESTROY with bounded wait so stuck daemons cannot hang umount,
        // while fast-exit daemons wake us immediately upon reply or EOF.
        let destroy_vfs = Arc::clone(&vfs);
        let (tx, rx) = mpsc::sync_channel::<()>(1);
        if thread::Builder::new()
            .name("wc-fuse-destroy".into())
            .spawn(move || {
                let _ = destroy_vfs.destroy();
                let _ = tx.send(());
            })
            .is_ok()
        {
            let _ = rx.recv_timeout(Duration::from_millis(50));
        }

        // Complete detach: if `release_session()` already unmounted this exact `vfs` when
        // the daemon exited cleanly on `FUSE_DESTROY`, treat that as success instead of
        // failing with `-ENOENT`, and never disturb a new mount placed at `target`.
        {
            let mut unmounting = self.mount_lock.lock().unwrap_or_else(|e| e.into_inner());
            unmounting.remove(&vfs_ptr);
            let _ = self.unmount_matching_locked(scope, &target, &vfs);
            vfs.transport().abort();
            self.clear_session_mountpoint(&vfs);
        }
        Ok(())
    }

    fn resolve_ready(&self, path: &str, peer_pid: Option<i32>) -> Result<(Arc<FuseVfs>, String), i32> {
        let canon = canonicalize_fuse_path(path, false)?;
        let Some((vfs, rel)) = self.resolve_mount_for_peer(&canon, peer_pid) else {
            return Err(-linux_errno::ENOENT);
        };
        if vfs.negotiated_session().is_none() {
            vfs.wait_for_session(DEFAULT_INIT_WAIT)
                .map_err(fuse_error_to_wire)?;
        }
        Ok((vfs, rel))
    }

    /// Resolve a full guest path across all active FUSE mounts visible to `peer_pid`,
    /// waiting for `FUSE_INIT` on each mount encountered and following absolute symlinks
    /// across submounts/peer mounts with shared `MAXSYMLINKS` (40) protection.
    ///
    /// When `assigned_mount_key` is `Some(sid)` and symlink traversal crosses
    /// into a different mounted session `target_sid != sid`, returns
    /// `Err(VfsExecErr::CrossMountRedirect { .. })` BEFORE touching the target
    /// mount so the reactor can release `sid`'s worker slot and re-schedule the
    /// operation under `target_sid`'s quota.
    fn lookup_path_opts_scoped(
        &self,
        full_path: &str,
        follow_final: bool,
        assigned_mount_key: Option<u64>,
        initial_hops: usize,
        peer_pid: Option<i32>,
    ) -> Result<(Arc<FuseVfs>, FuseEntryOut), VfsExecErr> {
        let mut cur_path = canonicalize_fuse_path(full_path, true)?;
        let mut hops = initial_hops;
        loop {
            if let Some(assigned_sid) = assigned_mount_key {
                let target_sid = self.session_id_for_path(&cur_path, peer_pid);
                if target_sid != 0 && target_sid != assigned_sid {
                    if hops > 40 {
                        return Err(VfsExecErr::Errno(-linux_errno::ELOOP));
                    }
                    return Err(VfsExecErr::CrossMountRedirect {
                        target_mount_key: target_sid,
                        resolved_path: Some(cur_path),
                        resolved_path2: None,
                        hops_used: hops,
                    });
                }
            }
            let trailing_slash = cur_path.len() > 1 && cur_path.ends_with('/');
            let (vfs, mut rel) = self.resolve_ready(&cur_path, peer_pid)?;
            if trailing_slash && rel != "/" && !rel.ends_with('/') {
                rel.push('/');
            }
            match vfs
                .lookup_path_step(&rel, follow_final, hops)
                .map_err(fuse_error_to_wire)?
            {
                LookupOutcome::Found(entry) => return Ok((vfs, entry)),
                LookupOutcome::AbsoluteSymlink {
                    target,
                    remaining,
                    trailing_slash,
                    hops_used,
                } => {
                    hops = hops_used;
                    let composed = compose_symlink_path(&target, &remaining, trailing_slash);
                    cur_path = canonicalize_fuse_path(&composed, true)?;
                }
            }
        }
    }

    /// Resolve the parent directory of `full_path` (following symlinks across
    /// FUSE mounts visible to `peer_pid`) and return `(parent_vfs, parent_entry, leaf_name)`.
    fn lookup_parent_and_name_scoped(
        &self,
        full_path: &str,
        assigned_mount_key: Option<u64>,
        initial_hops: usize,
        peer_pid: Option<i32>,
    ) -> Result<(Arc<FuseVfs>, FuseEntryOut, String), VfsExecErr> {
        validate_wire_path(full_path)?;
        // Reject raw leaf "." / ".." before canonicalizing parent segments.
        let (_, raw_leaf) = split_parent_and_name(full_path)?;
        if raw_leaf == "." || raw_leaf == ".." {
            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
        }
        let canon = canonicalize_fuse_path(full_path, false)?;
        if let Some(assigned_sid) = assigned_mount_key {
            let target_sid = self.session_id_for_path(&canon, peer_pid);
            if target_sid != 0 && target_sid != assigned_sid {
                if initial_hops > 40 {
                    return Err(VfsExecErr::Errno(-linux_errno::ELOOP));
                }
                return Err(VfsExecErr::CrossMountRedirect {
                    target_mount_key: target_sid,
                    resolved_path: Some(canon),
                    resolved_path2: None,
                    hops_used: initial_hops,
                });
            }
        }
        let (_vfs, rel) = self.resolve_ready(&canon, peer_pid)?;
        if rel.trim_end_matches('/').is_empty() {
            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
        }
        let (parent_full, name) = split_parent_and_name(&canon)?;
        if name == "." || name == ".." {
            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
        }
        let (parent_vfs, parent_entry) = match self.lookup_path_opts_scoped(
            parent_full,
            true,
            assigned_mount_key,
            initial_hops,
            peer_pid,
        ) {
            Ok(res) => res,
            Err(VfsExecErr::CrossMountRedirect {
                target_mount_key,
                resolved_path: Some(resolved_parent),
                hops_used,
                ..
            }) => {
                let recombined = if resolved_parent == "/" {
                    format!("/{name}")
                } else {
                    format!("{}/{name}", resolved_parent.trim_end_matches('/'))
                };
                validate_wire_path(&recombined)?;
                return Err(VfsExecErr::CrossMountRedirect {
                    target_mount_key,
                    resolved_path: Some(recombined),
                    resolved_path2: None,
                    hops_used,
                });
            }
            Err(e) => return Err(e),
        };
        if (parent_entry.attr.mode & S_IFMT) != S_IFDIR {
            return Err(VfsExecErr::Errno(-linux_errno::ENOTDIR));
        }
        Ok((parent_vfs, parent_entry, name.to_owned()))
    }

    fn close_handle(&self, handle_id: u64) -> Result<(), i32> {
        let removed = {
            let mut handles = self.handles.lock().unwrap_or_else(|e| e.into_inner());
            let removed = handles.remove(&handle_id);
            if let Some(ref handle_mtx) = removed {
                let owner = handle_mtx
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .quota_owner;
                let mut counts = self
                    .handle_owner_counts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Some(c) = counts.get_mut(&owner) {
                    *c = c.saturating_sub(1);
                    if *c == 0 {
                        counts.remove(&owner);
                    }
                }
            }
            removed
        };
        let Some(handle_mtx) = removed else {
            return Err(-linux_errno::EBADF);
        };
        let guard = handle_mtx.into_inner().unwrap_or_else(|e| e.into_inner());
        let res = match guard.kind {
            OpenVfsKind::File { handle, .. } => guard.vfs.release(handle),
            OpenVfsKind::Dir { handle, .. } => guard.vfs.releasedir(handle),
            OpenVfsKind::Path { .. } => Ok(()),
        };
        match res {
            Ok(()) | Err(FuseError::Aborted) => Ok(()),
            Err(e) => Err(fuse_error_to_wire(e)),
        }
    }

    fn abort_all(&self) {
        self.broker.mount_table().abort_all();
        for vfs in self
            .ns_mounts
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .values()
        {
            vfs.transport().abort();
        }
        let sessions = self.sessions.lock().unwrap_or_else(|e| e.into_inner());
        for entry in sessions.values() {
            entry.transport.abort();
        }
    }
}

fn split_parent_and_name(rel: &str) -> Result<(&str, &str), i32> {
    let trimmed = rel.trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "/" {
        return Err(-linux_errno::EINVAL);
    }
    match trimmed.rfind('/') {
        Some(0) => Ok(("/", &trimmed[1..])),
        Some(idx) => Ok((&trimmed[..idx], &trimmed[idx + 1..])),
        None => Ok(("/", trimmed)),
    }
}

fn encode_attr(enc: &mut Encoder, attr: &FuseAttr) {
    enc.u64(attr.ino);
    enc.u64(attr.size);
    enc.u64(attr.blocks);
    enc.u64(attr.atime);
    enc.u64(attr.mtime);
    enc.u64(attr.ctime);
    enc.u32(attr.atimensec);
    enc.u32(attr.mtimensec);
    enc.u32(attr.ctimensec);
    enc.u32(attr.mode);
    enc.u32(attr.nlink);
    enc.u32(attr.uid);
    enc.u32(attr.gid);
    enc.u32(attr.rdev);
    enc.u32(attr.blksize);
}

fn decode_attr(dec: &mut Decoder<'_>) -> Result<FuseAttr, i32> {
    Ok(FuseAttr {
        ino: dec.u64()?,
        size: dec.u64()?,
        blocks: dec.u64()?,
        atime: dec.u64()?,
        mtime: dec.u64()?,
        ctime: dec.u64()?,
        atimensec: dec.u32()?,
        mtimensec: dec.u32()?,
        ctimensec: dec.u32()?,
        mode: dec.u32()?,
        nlink: dec.u32()?,
        uid: dec.u32()?,
        gid: dec.u32()?,
        rdev: dec.u32()?,
        blksize: dec.u32()?,
        flags: 0,
    })
}

#[derive(Debug)]
enum VfsExecErr {
    Errno(i32),
    CrossMountRedirect {
        target_mount_key: u64,
        resolved_path: Option<String>,
        resolved_path2: Option<String>,
        hops_used: usize,
    },
}

impl From<i32> for VfsExecErr {
    fn from(errno: i32) -> Self {
        Self::Errno(errno)
    }
}

#[derive(Clone, Debug, Default)]
struct MountRedirectCtx {
    assigned_mount_key: Option<u64>,
    initial_hops: usize,
    resolved_path: Option<String>,
    resolved_path2: Option<String>,
}

#[allow(clippy::too_many_arguments)]
fn handle_request(
    state: &BrokerState,
    op: u16,
    dec: &mut Decoder<'_>,
    in_fds: Vec<OwnedFd>,
    conn_sessions: &mut Vec<u64>,
    conn_handles: &mut Vec<u64>,
    peer_pid: Option<i32>,
    expected_uid: u32,
    redirect_ctx: &MountRedirectCtx,
) -> Result<(Vec<u8>, Vec<OwnedFd>), VfsExecErr> {
    let mut enc = Encoder::new();
    let mut out_fds = Vec::new();

    match op {
        FUSE_RPC_SESSION_OPEN => {
            let use_stream = dec.u8()? != 0;
            let (session_id, rx_fd) = state.create_session(use_stream, peer_pid)?;
            conn_sessions.push(session_id);
            enc.u64(session_id);
            if let Some(fd) = rx_fd {
                out_fds.push(fd);
            }
        }
        FUSE_RPC_SESSION_CLOSE => {
            let session_id = dec.u64()?;
            let Some(pos) = conn_sessions.iter().position(|&id| id == session_id) else {
                let exists = state
                    .sessions
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&session_id);
                return Err(VfsExecErr::Errno(if exists {
                    -linux_errno::EPERM
                } else {
                    -linux_errno::EBADF
                }));
            };
            conn_sessions.swap_remove(pos);
            state.release_session(session_id, false);
        }
        FUSE_RPC_SESSION_CLONE => {
            let session_id = dec.u64()?;
            let rx_fd = state.clone_session(session_id, conn_sessions, peer_pid)?;
            conn_sessions.push(session_id);
            enc.u64(session_id);
            if let Some(fd) = rx_fd {
                out_fds.push(fd);
            }
        }
        FUSE_RPC_SESSION_ALLOW_PID => {
            let session_id = dec.u64()?;
            let target_pid = dec.i32()?;
            state.allow_session_pid(session_id, target_pid, conn_sessions, expected_uid)?;
        }
        FUSE_RPC_MOUNT => {
            let session_id = dec.u64()?;
            let target = dec.str()?;
            let _subtype = dec.str()?;
            let _flags = dec.u64()?;
            let sync_init = dec.u8()? != 0;
            state.mount_session(session_id, &target, sync_init, conn_sessions, peer_pid)?;
        }
        FUSE_RPC_UMOUNT => {
            let target = dec.str()?;
            let flags = dec.i32()?;
            validate_wire_path(&target)?;
            state.umount_target(&target, flags, conn_sessions, peer_pid)?;
        }
        FUSE_RPC_LIST_MOUNTS => {
            let mounts = state.list_mounts_for_peer(peer_pid)?;
            enc.str_list(&mounts);
        }
        FUSE_RPC_SYNC_INIT => {
            let session_id = dec.u64()?;
            let timeout_ms = dec.u32()?;
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let timeout = if timeout_ms == 0 {
                DEFAULT_INIT_WAIT
            } else {
                Duration::from_millis(timeout_ms as u64)
            };
            let negotiated = entry
                .vfs
                .wait_for_session(timeout)
                .map_err(fuse_error_to_wire)?;
            enc.u32(negotiated.major);
            enc.u32(negotiated.minor);
            enc.u64(negotiated.capabilities.bits());
            enc.u32(negotiated.max_write);
            enc.u32(negotiated.max_readahead);
            enc.u16(negotiated.max_pages);
            enc.u32(negotiated.max_stack_depth);
        }
        FUSE_RPC_DEV_READ => {
            let session_id = dec.u64()?;
            let max_len = dec.u32()? as usize;
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let pkt = if max_len > 0 {
                let cap = max_len.min(MAX_DEV_READ_BYTES);
                let mut buf = vec![0u8; cap];
                let n = entry
                    .transport
                    .dev_read(&mut buf)
                    .map_err(fuse_error_to_wire)?;
                buf.truncate(n);
                buf
            } else {
                entry
                    .transport
                    .dev_read_vec()
                    .map_err(fuse_error_to_wire)?
            };
            record_pending_from_packet(&entry.pending_opcodes, &pkt);
            enc.bytes(&pkt);
        }
        FUSE_RPC_DEV_WRITE => {
            let session_id = dec.u64()?;
            let data = dec.bytes()?;
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let backing_file = extract_regular_backing_file(in_fds)?;
            let mut reserved_store: Option<usize> = None;
            let mut owned_buf: Option<Vec<u8>> = None;
            if data.len() >= abi::FuseOutHeader::SIZE
                && let Ok(out_hdr) = abi::FuseOutHeader::decode(&data[..abi::FuseOutHeader::SIZE])
            {
                let msg_len = out_hdr.len as usize;
                if msg_len >= abi::FuseOutHeader::SIZE && msg_len <= data.len() {
                    if out_hdr.unique == 0 {
                        if out_hdr.error == abi::FuseNotifyCode::Store as i32 {
                            let body = &data[abi::FuseOutHeader::SIZE..msg_len];
                            let st = abi::FuseNotifyStoreOut::decode(body)
                                .map_err(fuse_error_to_wire)?;
                            let sz = st.size as usize;
                            let end = abi::FuseNotifyStoreOut::SIZE
                                .checked_add(sz)
                                .ok_or(-linux_errno::EINVAL)?;
                            if end > body.len() {
                                return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
                            }
                            let mut budget = entry
                                .notify_store_budget
                                .lock()
                                .unwrap_or_else(|e| e.into_inner());
                            let next_bytes = budget
                                .0
                                .checked_add(sz)
                                .ok_or(-linux_errno::ENOMEM)?;
                            if budget.1 >= MAX_SESSION_NOTIFY_STORE_COUNT
                                || next_bytes > MAX_SESSION_NOTIFY_STORE_BYTES
                            {
                                return Err(VfsExecErr::Errno(-linux_errno::ENOMEM));
                            }
                            budget.0 = next_bytes;
                            budget.1 += 1;
                            reserved_store = Some(sz);
                        }
                    } else {
                        let opcode = entry
                            .pending_opcodes
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .remove(&out_hdr.unique);
                        if out_hdr.error == 0
                            && let Some(op) = opcode
                            && needs_ttl_clamp_for_opcode(
                                op,
                                &data[abi::FuseOutHeader::SIZE..msg_len],
                            )
                        {
                            let mut patched = data[..msg_len].to_vec();
                            clamp_reply_body_ttls_for_opcode(
                                op,
                                &mut patched[abi::FuseOutHeader::SIZE..],
                            );
                            owned_buf = Some(patched);
                        }
                    }
                }
            }
            let wire = owned_buf.as_deref().unwrap_or(data);
            let written = match entry.transport.dev_write_with_backing(wire, backing_file) {
                Ok(w) => w,
                Err(e) => {
                    if let Some(sz) = reserved_store {
                        let mut budget = entry
                            .notify_store_budget
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        budget.0 = budget.0.saturating_sub(sz);
                        budget.1 = budget.1.saturating_sub(1);
                    }
                    return Err(VfsExecErr::Errno(fuse_error_to_wire(e)));
                }
            };
            enc.u32(written as u32);
        }
        FUSE_RPC_BACKING_OPEN => {
            let session_id = dec.u64()?;
            let flags = dec.u32()?;
            // Metadata-only: drop any FD sent by a legacy client immediately without storing.
            drop(in_fds);
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let id = state.register_backing_meta(&entry, flags, None)?;
            enc.i32(id);
        }
        FUSE_RPC_BACKING_CREATE => {
            let session_id = dec.u64()?;
            let flags = dec.u32()?;
            let stack_depth = dec.u32()?;
            // Metadata-only: drop any FD sent by a legacy client immediately without storing.
            drop(in_fds);
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let id = state.register_backing_meta(&entry, flags, Some(stack_depth))?;
            enc.i32(id);
        }
        FUSE_RPC_BACKING_CLOSE => {
            let session_id = dec.u64()?;
            let backing_id = dec.i32()?;
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            state.close_backing_meta(&entry, backing_id)?;
        }
        FUSE_RPC_URING_CMD => {
            let session_id = dec.u64()?;
            let cmd_op = dec.u32()?;
            let qid = dec.u16()?;
            let commit_id = dec.u64()?;
            let flags = dec.u64()?;
            let hdr_bytes = dec.bytes()?;
            let mut payload = dec.bytes()?.to_vec();
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let backing_file = extract_regular_backing_file(in_fds)?;
            let cmd = abi::FuseIoUringCmd::from_u32(cmd_op).ok_or(-linux_errno::EINVAL)?;
            let mut header = if hdr_bytes.is_empty() {
                abi::FuseUringReqHeader::default()
            } else {
                abi::FuseUringReqHeader::decode(hdr_bytes).map_err(fuse_error_to_wire)?
            };
            if matches!(cmd, abi::FuseIoUringCmd::CommitAndFetch)
                && let Some(op) = entry
                    .pending_uring_opcodes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&(qid, commit_id))
                && let Ok(out_hdr) = header.out_header()
                && out_hdr.error == 0
            {
                let psz = header.ring_ent_in_out.payload_sz as usize;
                if psz > 0 && psz <= payload.len() {
                    clamp_reply_body_ttls_for_opcode(op, &mut payload[..psz]);
                } else {
                    let body_len = (out_hdr.len as usize)
                        .saturating_sub(abi::FuseOutHeader::SIZE)
                        .min(header.op_in.len());
                    clamp_reply_body_ttls_for_opcode(op, &mut header.op_in[..body_len]);
                }
            }
            let req = abi::FuseUringCmdReq {
                flags,
                commit_id,
                qid,
                padding: [0; 6],
            };
            let cqe = entry
                .transport
                .uring_cmd_with_backing(cmd, req, &mut header, Some(&mut payload), backing_file)
                .map_err(fuse_error_to_wire)?;
            if cqe.commit_id != 0 {
                let mut umap = entry
                    .pending_uring_opcodes
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if umap.len() >= MAX_PENDING_OPCODE_ENTRIES {
                    let _ = umap.pop_first();
                }
                umap.insert((cqe.qid, cqe.commit_id), cqe.opcode);
            }
            let mut out_hdr = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
            header.encode_into(&mut out_hdr);
            enc.u16(cqe.qid);
            enc.u64(cqe.commit_id);
            enc.u64(cqe.unique);
            enc.u32(cqe.opcode);
            enc.bytes(&out_hdr);
            enc.bytes(&payload);
        }
        FUSE_RPC_URING_COMMIT_ONLY => {
            let session_id = dec.u64()?;
            let qid = dec.u16()?;
            let commit_id = dec.u64()?;
            let hdr_bytes = dec.bytes()?;
            let mut payload = dec.bytes()?.to_vec();
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let backing_file = extract_regular_backing_file(in_fds)?;
            let mut header =
                abi::FuseUringReqHeader::decode(hdr_bytes).map_err(fuse_error_to_wire)?;
            if let Some(op) = entry
                .pending_uring_opcodes
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&(qid, commit_id))
                && let Ok(out_hdr) = header.out_header()
                && out_hdr.error == 0
            {
                let psz = header.ring_ent_in_out.payload_sz as usize;
                if psz > 0 && psz <= payload.len() {
                    clamp_reply_body_ttls_for_opcode(op, &mut payload[..psz]);
                } else {
                    let body_len = (out_hdr.len as usize)
                        .saturating_sub(abi::FuseOutHeader::SIZE)
                        .min(header.op_in.len());
                    clamp_reply_body_ttls_for_opcode(op, &mut header.op_in[..body_len]);
                }
            }
            let payload_opt = if payload.is_empty() {
                None
            } else {
                Some(payload.as_slice())
            };
            entry
                .transport
                .uring_commit_only_with_backing(qid, commit_id, &header, payload_opt, backing_file)
                .map_err(fuse_error_to_wire)?;
        }
        FUSE_RPC_METRICS => {
            let session_id = dec.u64()?;
            let entry = state.get_authorized_session(session_id, conn_sessions, peer_pid)?;
            let snap = entry.vfs.metrics_snapshot();
            enc.u64(snap.total_daemon_requests);
            enc.u64(snap.classic_requests);
            enc.u64(snap.uring_requests);
            enc.u64(snap.uring_register_calls);
            enc.u64(snap.uring_commit_and_fetch_calls);
            enc.u64(snap.uring_add_queue_calls);
            enc.u64(snap.uring_zero_copy_ops);
            enc.u64(snap.notifications_received);
            enc.u64(snap.passthrough_ops);
            enc.u64(snap.cache_hits);
            enc.u64(snap.no_open_skips);
            enc.u64(snap.open_atomic_calls);
            enc.u64(snap.writeback_buffered_writes);
        }

        // -------------------------------------------------------------------
        // Multi-process VFS client operations
        // -------------------------------------------------------------------
        FUSE_RPC_VFS_RESOLVE => {
            let path = dec.str()?;
            let matched = canonicalize_fuse_path(&path, false)
                .ok()
                .is_some_and(|canon| state.resolve_mount_for_peer(&canon, peer_pid).is_some());
            enc.u8(u8::from(matched));
        }
        FUSE_RPC_VFS_STAT => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let follow = dec.u8()? != 0;
            let (_vfs, entry) = state.lookup_path_opts_scoped(
                path,
                follow,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_OPEN => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let flags = dec.u32()?;
            let mode = dec.u32()?;
            let umask = dec.u32()?;
            validate_wire_path(path)?;
            let quota_owner = state.classify_quota_owner(peer_pid)?;
            state.check_handle_quota(quota_owner)?;

            let want_path = (flags & LINUX_O_PATH) != 0;
            let want_dir = (flags & LINUX_O_DIRECTORY) != 0;
            let want_nofollow = (flags & LINUX_O_NOFOLLOW) != 0;
            let want_creat = (flags & LINUX_O_CREAT) != 0;
            let want_excl = (flags & LINUX_O_EXCL) != 0;
            let want_trunc = (flags & LINUX_O_TRUNC) != 0;
            let want_write = (flags & LINUX_O_ACCMODE) == LINUX_O_WRONLY
                || (flags & LINUX_O_ACCMODE) == LINUX_O_RDWR;
            let follow_final = !want_nofollow && !(want_creat && want_excl);

            let (vfs, ino, attr, kind, ephemeral_backing) = if want_path {
                // Linux open(2): with O_PATH, flags other than O_CLOEXEC,
                // O_DIRECTORY, and O_NOFOLLOW are ignored; never create,
                // truncate, or send FUSE_OPEN / FUSE_OPENDIR. With O_NOFOLLOW
                // on a symlink, open a path-only handle to the symlink itself.
                let (vfs, entry) = state.lookup_path_opts_scoped(
                    path,
                    !want_nofollow,
                    redirect_ctx.assigned_mount_key,
                    redirect_ctx.initial_hops,
                    peer_pid,
                )?;
                let entry_is_dir = (entry.attr.mode & S_IFMT) == S_IFDIR;
                if want_dir && !entry_is_dir {
                    return Err(VfsExecErr::Errno(-linux_errno::ENOTDIR));
                }
                (
                    vfs,
                    entry.nodeid,
                    entry.attr,
                    OpenVfsKind::Path {
                        is_dir: entry_is_dir,
                    },
                    None,
                )
            } else if want_dir {
                let (vfs, entry) = state.lookup_path_opts_scoped(
                    path,
                    !want_nofollow,
                    redirect_ctx.assigned_mount_key,
                    redirect_ctx.initial_hops,
                    peer_pid,
                )?;
                if want_nofollow && (entry.attr.mode & S_IFMT) == S_IFLNK {
                    return Err(VfsExecErr::Errno(-linux_errno::ELOOP));
                }
                if (entry.attr.mode & S_IFMT) != S_IFDIR {
                    return Err(VfsExecErr::Errno(-linux_errno::ENOTDIR));
                }
                let dir_h = vfs
                    .opendir(entry.nodeid, flags)
                    .map_err(fuse_error_to_wire)?;
                (
                    vfs,
                    entry.nodeid,
                    entry.attr,
                    OpenVfsKind::Dir {
                        handle: dir_h,
                        cursor: 0,
                    },
                    None,
                )
            } else {
                // Try existing lookup first unless O_CREAT | O_EXCL.
                match state.lookup_path_opts_scoped(
                    path,
                    follow_final,
                    redirect_ctx.assigned_mount_key,
                    redirect_ctx.initial_hops,
                    peer_pid,
                ) {
                    Ok((vfs, entry)) => {
                        if want_creat && want_excl {
                            return Err(VfsExecErr::Errno(-linux_errno::EEXIST));
                        }
                        if want_nofollow && (entry.attr.mode & S_IFMT) == S_IFLNK {
                            return Err(VfsExecErr::Errno(-linux_errno::ELOOP));
                        }
                        if (entry.attr.mode & S_IFMT) == S_IFDIR {
                            if want_write {
                                return Err(VfsExecErr::Errno(-linux_errno::EISDIR));
                            }
                            let dir_h = vfs
                                .opendir(entry.nodeid, flags)
                                .map_err(fuse_error_to_wire)?;
                            (
                                vfs,
                                entry.nodeid,
                                entry.attr,
                                OpenVfsKind::Dir {
                                    handle: dir_h,
                                    cursor: 0,
                                },
                                None,
                            )
                        } else {
                            let (file_h, backing_fd) = vfs
                                .open_with_backing_fd(entry.nodeid, flags)
                                .map_err(fuse_error_to_wire)?;
                            let mut attr = entry.attr;
                            if want_trunc {
                                let set = abi::FuseSetattrIn {
                                    valid: abi::FATTR_SIZE
                                        | if !file_h.synthetic_no_open {
                                            abi::FATTR_FH
                                        } else {
                                            0
                                        },
                                    fh: if !file_h.synthetic_no_open {
                                        file_h.fh
                                    } else {
                                        0
                                    },
                                    size: 0,
                                    ..Default::default()
                                };
                                match vfs.setattr(entry.nodeid, set) {
                                    Ok(updated) => {
                                        attr = updated;
                                    }
                                    Err(err) => {
                                        drop(backing_fd);
                                        let _ = vfs.release(file_h);
                                        return Err(VfsExecErr::Errno(fuse_error_to_wire(err)));
                                    }
                                }
                            }
                            (
                                vfs,
                                entry.nodeid,
                                attr,
                                OpenVfsKind::File {
                                    handle: file_h,
                                    cursor: 0,
                                    append: (flags & LINUX_O_APPEND) != 0,
                                },
                                backing_fd,
                            )
                        }
                    }
                    Err(VfsExecErr::Errno(e)) if e == -linux_errno::ENOENT && want_creat => {
                        let (parent_vfs, parent_entry, name) = state
                            .lookup_parent_and_name_scoped(
                                path,
                                redirect_ctx.assigned_mount_key,
                                redirect_ctx.initial_hops,
                                peer_pid,
                            )?;
                        let (entry, file_h, backing_fd) = parent_vfs
                            .open_atomic_with_backing_fd(
                                parent_entry.nodeid,
                                &name,
                                flags,
                                mode,
                                umask,
                            )
                            .map_err(fuse_error_to_wire)?;
                        (
                            parent_vfs,
                            entry.nodeid,
                            entry.attr,
                            OpenVfsKind::File {
                                handle: file_h,
                                cursor: 0,
                                append: (flags & LINUX_O_APPEND) != 0,
                            },
                            backing_fd,
                        )
                    }
                    Err(err) => return Err(err),
                }
            };

            let is_dir = matches!(
                kind,
                OpenVfsKind::Dir { .. } | OpenVfsKind::Path { is_dir: true }
            );
            let is_passthrough =
                matches!(&kind, OpenVfsKind::File { handle, .. } if handle.is_passthrough());
            if let Some(backing_file) = ephemeral_backing {
                out_fds.push(OwnedFd::from(backing_file));
            } else if let OpenVfsKind::File { handle, .. } = &kind
                && let Some(backing_file) = handle.dup_backing_file()
            {
                out_fds.push(OwnedFd::from(backing_file));
            }
            let session_id = state.session_id_for_vfs(&vfs).unwrap_or(0);
            let handle_id = state.next_handle_id.fetch_add(1, Ordering::Relaxed);
            {
                let mut handles = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let mut counts = state
                    .handle_owner_counts
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if let Err(err) =
                    BrokerState::check_handle_quota_locked(handles.len(), &counts, quota_owner)
                {
                    drop(counts);
                    drop(handles);
                    match kind {
                        OpenVfsKind::File { handle, .. } => {
                            let _ = vfs.release(handle);
                        }
                        OpenVfsKind::Dir { handle, .. } => {
                            let _ = vfs.releasedir(handle);
                        }
                        OpenVfsKind::Path { .. } => {}
                    }
                    return Err(VfsExecErr::Errno(err));
                }
                handles.insert(
                    handle_id,
                    Mutex::new(OpenVfsHandle {
                        vfs,
                        session_id,
                        ino,
                        kind,
                        owner_pid: peer_pid,
                        quota_owner,
                    }),
                );
                *counts.entry(quota_owner).or_insert(0) += 1;
            }
            conn_handles.push(handle_id);

            enc.u64(handle_id);
            enc.u8(u8::from(is_dir));
            enc.u8(u8::from(is_passthrough));
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_READ => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let size = dec.u32()?.min(MAX_VFS_READ_BYTES);
            let use_cursor = dec.u8()? != 0;

            let (vfs, file_handle, offset) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                match &h.kind {
                    OpenVfsKind::File { handle, cursor, .. } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), handle.clone(), off)
                    }
                    OpenVfsKind::Dir { .. } => return Err(VfsExecErr::Errno(-linux_errno::EISDIR)),
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                }
            };
            let data = read_vfs_handle(&vfs, &file_handle, offset, size)?;
            if use_cursor && !data.is_empty() {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::File { cursor, .. } = &mut h.kind {
                        *cursor = offset.saturating_add(data.len() as u64);
                    }
                }
            }
            enc.bytes(&data);
        }
        FUSE_RPC_VFS_WRITE => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let use_cursor = dec.u8()? != 0;
            let data = dec.bytes()?;

            let (vfs, ino, file_handle, offset, append) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                match &h.kind {
                    OpenVfsKind::File {
                        handle,
                        cursor,
                        append,
                    } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), h.ino, handle.clone(), off, *append)
                    }
                    OpenVfsKind::Dir { .. } => return Err(VfsExecErr::Errno(-linux_errno::EISDIR)),
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                }
            };
            let eff_offset = if use_cursor && append {
                resolve_file_size(&vfs, ino, &file_handle)?
            } else {
                offset
            };
            let written = vfs
                .write(&file_handle, eff_offset, data)
                .map_err(fuse_error_to_wire)?;
            if use_cursor {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::File { cursor, .. } = &mut h.kind {
                        *cursor = eff_offset.saturating_add(written as u64);
                    }
                }
            }
            enc.u32(written as u32);
        }
        FUSE_RPC_VFS_LSEEK => {
            let handle_id = dec.u64()?;
            let offset = dec.u64()? as i64;
            let whence = dec.u32()?;

            let (vfs, ino, is_dir, cur_pos, file_handle_opt) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                match &h.kind {
                    OpenVfsKind::File { handle, cursor, .. } => {
                        (Arc::clone(&h.vfs), h.ino, false, *cursor, Some(handle.clone()))
                    }
                    OpenVfsKind::Dir { cursor, .. } => {
                        (Arc::clone(&h.vfs), h.ino, true, *cursor, None)
                    }
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                }
            };

            let new_pos: u64 = if is_dir {
                match whence {
                    passthrough::SEEK_SET => {
                        if offset < 0 {
                            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
                        }
                        offset as u64
                    }
                    passthrough::SEEK_CUR if offset == 0 => cur_pos,
                    _ => return Err(VfsExecErr::Errno(-linux_errno::EINVAL)),
                }
            } else {
                let fh = file_handle_opt.as_ref().ok_or(-linux_errno::EBADF)?;
                match whence {
                    passthrough::SEEK_SET => {
                        if offset < 0 {
                            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
                        }
                        offset as u64
                    }
                    passthrough::SEEK_CUR => {
                        let base =
                            i64::try_from(cur_pos).map_err(|_| -linux_errno::EOVERFLOW)?;
                        let target = base.checked_add(offset).ok_or(-linux_errno::EOVERFLOW)?;
                        if target < 0 {
                            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
                        }
                        target as u64
                    }
                    passthrough::SEEK_END => {
                        let size = resolve_file_size(&vfs, ino, fh)?;
                        let base = i64::try_from(size).map_err(|_| -linux_errno::EOVERFLOW)?;
                        let target = base.checked_add(offset).ok_or(-linux_errno::EOVERFLOW)?;
                        if target < 0 {
                            return Err(VfsExecErr::Errno(-linux_errno::EINVAL));
                        }
                        target as u64
                    }
                    passthrough::SEEK_DATA | passthrough::SEEK_HOLE => {
                        vfs.lseek(fh, offset, whence).map_err(fuse_error_to_wire)?
                    }
                    _ => return Err(VfsExecErr::Errno(-linux_errno::EINVAL)),
                }
            };

            let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(h_mtx) = map.get(&handle_id) {
                let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                match &mut h.kind {
                    OpenVfsKind::File { cursor, .. } | OpenVfsKind::Dir { cursor, .. } => {
                        *cursor = new_pos;
                    }
                    OpenVfsKind::Path { .. } => {}
                }
            }
            enc.u64(new_pos);
        }
        FUSE_RPC_VFS_FSTAT => {
            let handle_id = dec.u64()?;
            let (vfs, ino, fh_opt) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } if !handle.synthetic_no_open => {
                        Some(handle.fh)
                    }
                    _ => None,
                };
                (Arc::clone(&h.vfs), h.ino, fh)
            };
            let attr = vfs.getattr(ino, fh_opt).map_err(fuse_error_to_wire)?;
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_FSYNC => {
            let handle_id = dec.u64()?;
            let datasync = dec.u8()? != 0;
            let (vfs, fh) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                match &h.kind {
                    OpenVfsKind::File { handle, .. } => (Arc::clone(&h.vfs), handle.clone()),
                    OpenVfsKind::Dir { .. } => return Ok((enc.finish(), out_fds)),
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                }
            };
            vfs.fsync(&fh, datasync).map_err(fuse_error_to_wire)?;
        }
        FUSE_RPC_VFS_CLOSE => {
            let handle_id = dec.u64()?;
            let Some(pos) = conn_handles.iter().position(|&id| id == handle_id) else {
                let exists = state
                    .handles
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .contains_key(&handle_id);
                return Err(VfsExecErr::Errno(if exists {
                    -linux_errno::EPERM
                } else {
                    -linux_errno::EBADF
                }));
            };
            conn_handles.swap_remove(pos);
            state.close_handle(handle_id)?;
        }
        FUSE_RPC_VFS_READDIR => {
            let handle_id = dec.u64()?;
            let req_offset = dec.u64()?;
            let max_bytes = dec.u32()?.min(MAX_VFS_READDIR_BYTES);
            let use_cursor = dec.u8()? != 0;

            let (vfs, dir_h, offset) = {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                match &h.kind {
                    OpenVfsKind::Dir { handle, cursor } => {
                        let off = if use_cursor { *cursor } else { req_offset };
                        (Arc::clone(&h.vfs), handle.clone(), off)
                    }
                    OpenVfsKind::File { .. } => return Err(VfsExecErr::Errno(-linux_errno::ENOTDIR)),
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                }
            };
            let entries = vfs
                .readdir(&dir_h, offset, max_bytes)
                .map_err(fuse_error_to_wire)?;
            let mut count = 0usize;
            let mut wire_bytes = 4usize;
            let mut last_off: Option<u64> = None;
            for e in &entries {
                let entry_len = 8 + 8 + 4 + 4 + e.name.len();
                if count >= MAX_READDIR_ENTRIES
                    || wire_bytes.saturating_add(entry_len) > protocol::MAX_FRAME_LEN - 64
                {
                    break;
                }
                wire_bytes += entry_len;
                count += 1;
                last_off = Some(e.off);
            }
            if use_cursor && let Some(off) = last_off {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(h_mtx) = map.get(&handle_id) {
                    let mut h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                    if let OpenVfsKind::Dir { cursor, .. } = &mut h.kind {
                        *cursor = off;
                    }
                }
            }
            enc.u32(count as u32);
            for e in &entries[..count] {
                enc.u64(e.ino);
                enc.u64(e.off);
                enc.u32(e.entry_type);
                enc.str(&e.name);
            }
        }
        FUSE_RPC_VFS_MKDIR => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let mode = dec.u32()?;
            let umask = dec.u32()?;
            let (vfs, parent, name) = state.lookup_parent_and_name_scoped(
                path,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            let entry = vfs
                .mkdir(parent.nodeid, &name, mode, umask)
                .map_err(fuse_error_to_wire)?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_UNLINK => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let is_rmdir = dec.u8()? != 0;
            let (vfs, parent, name) = state.lookup_parent_and_name_scoped(
                path,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            if is_rmdir {
                vfs.rmdir(parent.nodeid, &name)
                    .map_err(fuse_error_to_wire)?;
            } else {
                vfs.unlink(parent.nodeid, &name)
                    .map_err(fuse_error_to_wire)?;
            }
        }
        FUSE_RPC_VFS_RENAME => {
            let raw_old = dec.str()?;
            let raw_new = dec.str()?;
            let flags = dec.u32()?;
            let old_path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_old);
            let new_path = redirect_ctx.resolved_path2.as_deref().unwrap_or(&raw_new);
            let (old_vfs, old_parent, old_name, new_vfs, new_parent, new_name) =
                if redirect_ctx.resolved_path2.is_some() {
                    let (nv, np, nn) = match state.lookup_parent_and_name_scoped(
                        new_path,
                        redirect_ctx.assigned_mount_key,
                        redirect_ctx.initial_hops,
                        peer_pid,
                    ) {
                        Ok(v) => v,
                        Err(VfsExecErr::CrossMountRedirect {
                            target_mount_key,
                            resolved_path: next_new,
                            hops_used,
                            ..
                        }) => {
                            return Err(VfsExecErr::CrossMountRedirect {
                                target_mount_key,
                                resolved_path: Some(old_path.to_owned()),
                                resolved_path2: next_new,
                                hops_used,
                            });
                        }
                        Err(e) => return Err(e),
                    };
                    let (ov, op, on) = match state.lookup_parent_and_name_scoped(
                        old_path,
                        redirect_ctx.assigned_mount_key,
                        redirect_ctx.initial_hops,
                        peer_pid,
                    ) {
                        Ok(v) => v,
                        Err(VfsExecErr::CrossMountRedirect { .. }) => {
                            // `old_path` was already fully resolved in pass 1 and
                            // `new_path` just resolved on `assigned_mount_key`, so
                            // crossing into another mount proves they reside on
                            // distinct mounts. Return `-EXDEV` immediately without
                            // touching `old_path`'s mount under `new_path`'s quota.
                            return Err(VfsExecErr::Errno(-linux_errno::EXDEV));
                        }
                        Err(e) => return Err(e),
                    };
                    (ov, op, on, nv, np, nn)
                } else {
                    let (ov, op, on) = match state.lookup_parent_and_name_scoped(
                        old_path,
                        redirect_ctx.assigned_mount_key,
                        redirect_ctx.initial_hops,
                        peer_pid,
                    ) {
                        Ok(v) => v,
                        Err(VfsExecErr::CrossMountRedirect {
                            target_mount_key,
                            resolved_path: next_old,
                            hops_used,
                            ..
                        }) => {
                            return Err(VfsExecErr::CrossMountRedirect {
                                target_mount_key,
                                resolved_path: next_old,
                                resolved_path2: None,
                                hops_used,
                            });
                        }
                        Err(e) => return Err(e),
                    };
                    let (nv, np, nn) = match state.lookup_parent_and_name_scoped(
                        new_path,
                        redirect_ctx.assigned_mount_key,
                        redirect_ctx.initial_hops,
                        peer_pid,
                    ) {
                        Ok(v) => v,
                        Err(VfsExecErr::CrossMountRedirect {
                            target_mount_key,
                            resolved_path: next_new,
                            hops_used,
                            ..
                        }) => {
                            return Err(VfsExecErr::CrossMountRedirect {
                                target_mount_key,
                                resolved_path: Some(old_path.to_owned()),
                                resolved_path2: next_new,
                                hops_used,
                            });
                        }
                        Err(e) => return Err(e),
                    };
                    (ov, op, on, nv, np, nn)
                };
            if !Arc::ptr_eq(&old_vfs, &new_vfs) {
                return Err(VfsExecErr::Errno(-linux_errno::EXDEV));
            }
            old_vfs
                .rename(
                    old_parent.nodeid,
                    &old_name,
                    new_parent.nodeid,
                    &new_name,
                    flags,
                )
                .map_err(fuse_error_to_wire)?;
        }
        FUSE_RPC_VFS_SYMLINK => {
            let target = dec.str()?;
            let raw_link_path = dec.str()?;
            let link_path = redirect_ctx
                .resolved_path
                .as_deref()
                .unwrap_or(&raw_link_path);
            validate_wire_path(&target)?;
            let (vfs, parent, name) = state.lookup_parent_and_name_scoped(
                link_path,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            let entry = vfs
                .symlink(parent.nodeid, &name, &target)
                .map_err(fuse_error_to_wire)?;
            encode_attr(&mut enc, &entry.attr);
        }
        FUSE_RPC_VFS_READLINK => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let (vfs, entry) = state.lookup_path_opts_scoped(
                path,
                false,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            let target = vfs.readlink(entry.nodeid).map_err(fuse_error_to_wire)?;
            enc.str(&target);
        }
        FUSE_RPC_VFS_TRUNCATE => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let handle_id = dec.u64()?;
            let size = dec.u64()?;
            let (vfs, ino, fh) = if handle_id != 0 {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } => {
                        (!handle.synthetic_no_open).then_some(handle.fh)
                    }
                    OpenVfsKind::Dir { .. } => return Err(VfsExecErr::Errno(-linux_errno::EISDIR)),
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                };
                (Arc::clone(&h.vfs), h.ino, fh)
            } else {
                let (vfs, entry) = state.lookup_path_opts_scoped(
                    path,
                    true,
                    redirect_ctx.assigned_mount_key,
                    redirect_ctx.initial_hops,
                    peer_pid,
                )?;
                (vfs, entry.nodeid, None)
            };
            let set = abi::FuseSetattrIn {
                valid: abi::FATTR_SIZE | if fh.is_some() { abi::FATTR_FH } else { 0 },
                fh: fh.unwrap_or(0),
                size,
                ..Default::default()
            };
            let attr = vfs.setattr(ino, set).map_err(fuse_error_to_wire)?;
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_STATFS => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let (vfs, ino) = match state.lookup_path_opts_scoped(
                path,
                true,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            ) {
                Ok((vfs, entry)) => (vfs, entry.nodeid),
                Err(redir @ VfsExecErr::CrossMountRedirect { .. }) => return Err(redir),
                Err(VfsExecErr::Errno(err))
                    if err == -linux_errno::ENOENT || err == -linux_errno::ENOSYS =>
                {
                    let (vfs, _rel) = state.resolve_ready(path, peer_pid)?;
                    (vfs, abi::FUSE_ROOT_ID)
                }
                Err(err) => return Err(err),
            };
            let sf = vfs.statfs(ino).map_err(fuse_error_to_wire)?;
            enc.u64(sf.st.blocks);
            enc.u64(sf.st.bfree);
            enc.u64(sf.st.bavail);
            enc.u64(sf.st.files);
            enc.u64(sf.st.ffree);
            enc.u32(sf.st.bsize);
            enc.u32(sf.st.namelen);
            enc.u32(sf.st.frsize);
        }
        FUSE_RPC_VFS_SETATTR => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let handle_id = dec.u64()?;
            let valid = dec.u32()?;
            let mode = dec.u32()?;
            let uid = dec.u32()?;
            let gid = dec.u32()?;
            let size = dec.u64()?;
            let atime = dec.u64()?;
            let atimensec = dec.u32()?;
            let mtime = dec.u64()?;
            let mtimensec = dec.u32()?;
            let (vfs, ino, fh) = if handle_id != 0 {
                let map = state.handles.lock().unwrap_or_else(|e| e.into_inner());
                let h_mtx = map.get(&handle_id).ok_or(-linux_errno::EBADF)?;
                let h = h_mtx.lock().unwrap_or_else(|e| e.into_inner());
                check_vfs_handle_owner(&h, handle_id, conn_handles, peer_pid)?;
                let fh = match &h.kind {
                    OpenVfsKind::File { handle, .. } => {
                        (!handle.synthetic_no_open).then_some(handle.fh)
                    }
                    OpenVfsKind::Dir { .. } => None,
                    OpenVfsKind::Path { .. } => return Err(VfsExecErr::Errno(-linux_errno::EBADF)),
                };
                (Arc::clone(&h.vfs), h.ino, fh)
            } else {
                let (vfs, entry) = state.lookup_path_opts_scoped(
                    path,
                    true,
                    redirect_ctx.assigned_mount_key,
                    redirect_ctx.initial_hops,
                    peer_pid,
                )?;
                (vfs, entry.nodeid, None)
            };
            let set = abi::FuseSetattrIn {
                valid: (valid & !abi::FATTR_FH) | if fh.is_some() { abi::FATTR_FH } else { 0 },
                fh: fh.unwrap_or(0),
                size,
                atime,
                mtime,
                atimensec,
                mtimensec,
                mode,
                uid,
                gid,
                ..Default::default()
            };
            let attr = vfs.setattr(ino, set).map_err(fuse_error_to_wire)?;
            encode_attr(&mut enc, &attr);
        }
        FUSE_RPC_VFS_GETXATTR => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let name = dec.str()?;
            let size = dec.u32()?.min(MAX_VFS_XATTR_BYTES);
            let follow = dec.u8()? != 0;
            validate_wire_path(&name)?;
            let (vfs, entry) = state.lookup_path_opts_scoped(
                path,
                follow,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            let (total_sz, data) = vfs
                .getxattr(entry.nodeid, &name, size)
                .map_err(fuse_error_to_wire)?;
            enc.u32(total_sz);
            enc.bytes(&data);
        }
        FUSE_RPC_VFS_LISTXATTR => {
            let raw_path = dec.str()?;
            let path = redirect_ctx.resolved_path.as_deref().unwrap_or(&raw_path);
            let size = dec.u32()?.min(MAX_VFS_XATTR_BYTES);
            let follow = dec.u8()? != 0;
            let (vfs, entry) = state.lookup_path_opts_scoped(
                path,
                follow,
                redirect_ctx.assigned_mount_key,
                redirect_ctx.initial_hops,
                peer_pid,
            )?;
            let (total_sz, data) = vfs
                .listxattr(entry.nodeid, size)
                .map_err(fuse_error_to_wire)?;
            enc.u32(total_sz);
            enc.bytes(&data);
        }
        _ => return Err(VfsExecErr::Errno(-linux_errno::ENOSYS)),
    }

    Ok((enc.finish(), out_fds))
}

/// Maximum concurrent client connections accepted by `FuseBrokerServer`.
pub const MAX_FUSE_CONNS: usize = 2048;
/// Wall-clock deadline to finish receiving a FUSE RPC frame once its first byte arrives.
const FUSE_PARTIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum concurrent blocking VFS I/O worker threads (lazy, exit when idle).
const MAX_FUSE_VFS_WORKERS: usize = 32;
/// Maximum concurrent VFS worker threads any single FUSE mount may occupy at low load.
const MAX_FUSE_VFS_WORKERS_PER_MOUNT: usize = 4;
/// Dynamic per-mount backpressure: once `total_active >= 8`, cap any single mount
/// to at most 2 active workers so multiple stalled mounts preserve immediate headroom
/// for independent healthy mounts.
const FUSE_VFS_SOFT_CAP_HIGH_ACTIVE: usize = 8;
const MAX_FUSE_VFS_WORKERS_PER_MOUNT_HIGH: usize = 2;
/// Dynamic per-mount backpressure: once `total_active >= 16`, cap any single mount
/// to 1 active worker so up to `MAX_FUSE_VFS_WORKERS` (32) distinct active mounts
/// each get guaranteed dispatch headroom.
const FUSE_VFS_SOFT_CAP_VERY_HIGH_ACTIVE: usize = 16;
/// Dedicated worker pool for clean `FUSE_RPC_UMOUNT` so unmounting a stalled mount
/// can never deadlock behind saturated VFS I/O workers or stalled `SYNC_INIT` calls.
const MAX_FUSE_UMOUNT_WORKERS: usize = 2;
const MAX_FUSE_UMOUNT_QUEUE: usize = 64;
/// Dedicated worker pool for blocking `FUSE_RPC_MOUNT(sync_init=true)` and `FUSE_RPC_SYNC_INIT`.
const MAX_FUSE_CTRL_WORKERS: usize = 4;
const MAX_FUSE_CTRL_QUEUE: usize = 64;
/// Maximum handle IDs coalesced into one background `CleanupHandles` worker job.
const FUSE_CLEANUP_BATCH_SIZE: usize = 64;
/// Maximum queued blocking VFS client requests waiting per mount in the reactor.
const MAX_FUSE_VFS_QUEUE_PER_MOUNT: usize = 256;
/// Maximum queued blocking VFS jobs waiting for a worker.
const MAX_FUSE_VFS_QUEUE: usize = MAX_FUSE_CONNS;
/// Maximum concurrent blocking FUSE daemon fetch threads (`DEV_READ` / `URING_CMD`).
const MAX_FUSE_DAEMON_WAITERS: usize = 64;
/// Maximum queued daemon fetch jobs.
const MAX_FUSE_DAEMON_QUEUE: usize = 256;
/// Idle exit timeout for lazy FUSE worker threads so idle thread count returns to 1.
const FUSE_WORKER_IDLE_TIMEOUT: Duration = Duration::from_millis(500);

#[derive(Debug)]
enum FuseWorkerJob {
    Request {
        conn_id: u64,
        mount_key: Option<u64>,
        unmounted_session: Option<u64>,
        payload: Vec<u8>,
        in_fds: Vec<OwnedFd>,
        conn_sessions: Vec<u64>,
        conn_handles: Vec<u64>,
        peer_pid: Option<i32>,
        redirect_ctx: MountRedirectCtx,
    },
    CloseHandleReply {
        conn_id: u64,
        mount_key: Option<u64>,
        handle_id: u64,
    },
    CleanupHandles {
        mount_key: Option<u64>,
        handle_ids: Vec<u64>,
    },
}

struct CrossMountRedirectJob {
    target_mount_key: u64,
    job: FuseWorkerJob,
}

struct FuseWorkerResult {
    conn_id: Option<u64>,
    mount_key: Option<u64>,
    unmounted_session: Option<u64>,
    reply: Result<(Vec<u8>, Vec<OwnedFd>), i32>,
    added_handles: Vec<u64>,
    redirect: Option<CrossMountRedirectJob>,
}

struct FuseWorkerPoolState {
    queue: VecDeque<FuseWorkerJob>,
    alive: usize,
    idle: usize,
    shutdown: bool,
}

/// Lazy elastic worker pool shared for either blocking VFS client ops (bounded
/// at `MAX_FUSE_VFS_WORKERS`) or blocking daemon `DEV_READ`/`URING_CMD` fetches
/// (separate pool so blocked VFS workers can never starve FUSE daemon fetchers).
///
/// Uses a single `Mutex<FuseWorkerPoolState>` + `Condvar` so job submission,
/// idle wakeups, and worker exit decisions are atomic (immune to lost-worker
/// wakeup races), and idle workers sleep concurrently in `Condvar::wait_timeout`
/// without holding the lock (O(1) concurrent teardown at `idle_timeout`).
struct FuseWorkerPool {
    state: Arc<BrokerState>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    done_tx: mpsc::Sender<FuseWorkerResult>,
    expected_uid: u32,
    max_workers: usize,
    queue_cap: usize,
    idle_timeout: Duration,
    name_prefix: &'static str,
    inner: Arc<(Mutex<FuseWorkerPoolState>, Condvar)>,
    next_worker_seq: u64,
}

impl FuseWorkerPool {
    fn new(
        state: Arc<BrokerState>,
        wake: Arc<wc_unix_ipc::WakePipe>,
        done_tx: mpsc::Sender<FuseWorkerResult>,
        expected_uid: u32,
        max_workers: usize,
        queue_cap: usize,
        name_prefix: &'static str,
    ) -> Self {
        Self::with_idle_timeout(
            state,
            wake,
            done_tx,
            expected_uid,
            max_workers,
            queue_cap,
            FUSE_WORKER_IDLE_TIMEOUT,
            name_prefix,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn with_idle_timeout(
        state: Arc<BrokerState>,
        wake: Arc<wc_unix_ipc::WakePipe>,
        done_tx: mpsc::Sender<FuseWorkerResult>,
        expected_uid: u32,
        max_workers: usize,
        queue_cap: usize,
        idle_timeout: Duration,
        name_prefix: &'static str,
    ) -> Self {
        Self {
            state,
            wake,
            done_tx,
            expected_uid,
            max_workers: max_workers.max(1),
            queue_cap,
            idle_timeout,
            name_prefix,
            inner: Arc::new((
                Mutex::new(FuseWorkerPoolState {
                    queue: VecDeque::new(),
                    alive: 0,
                    idle: 0,
                    shutdown: false,
                }),
                Condvar::new(),
            )),
            next_worker_seq: 0,
        }
    }

    #[cfg(test)]
    fn alive_workers(&self) -> usize {
        self.inner
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .alive
    }

    fn spawn_worker(&mut self) -> io::Result<()> {
        let state = Arc::clone(&self.state);
        let wake = Arc::clone(&self.wake);
        let done_tx = self.done_tx.clone();
        let inner = Arc::clone(&self.inner);
        let expected_uid = self.expected_uid;
        let idle_timeout = self.idle_timeout;
        let seq = self.next_worker_seq;
        self.next_worker_seq = self.next_worker_seq.wrapping_add(1);
        let name = format!("{}-{seq}", self.name_prefix);
        thread::Builder::new()
            .name(name)
            .spawn(move || {
                loop {
                    let job = {
                        let mut g = inner.0.lock().unwrap_or_else(|e| e.into_inner());
                        let mut deadline: Option<Instant> = None;
                        loop {
                            if let Some(job) = g.queue.pop_front() {
                                break Some(job);
                            }
                            if g.shutdown {
                                g.alive = g.alive.saturating_sub(1);
                                if g.alive == 0 {
                                    inner.1.notify_all();
                                }
                                break None;
                            }
                            let dl = *deadline.get_or_insert_with(|| Instant::now() + idle_timeout);
                            let rem = dl.saturating_duration_since(Instant::now());
                            if rem.is_zero() {
                                g.alive = g.alive.saturating_sub(1);
                                if g.alive == 0 {
                                    inner.1.notify_all();
                                }
                                break None;
                            }
                            g.idle += 1;
                            let (next_g, wait_res) = inner
                                .1
                                .wait_timeout(g, rem)
                                .unwrap_or_else(|e| e.into_inner());
                            g = next_g;
                            g.idle = g.idle.saturating_sub(1);
                            if let Some(job) = g.queue.pop_front() {
                                break Some(job);
                            }
                            if g.shutdown || wait_res.timed_out() {
                                g.alive = g.alive.saturating_sub(1);
                                if g.alive == 0 {
                                    inner.1.notify_all();
                                }
                                break None;
                            }
                        }
                    };
                    let Some(job) = job else {
                        break;
                    };
                    match job {
                        FuseWorkerJob::Request {
                            conn_id,
                            mount_key,
                            unmounted_session,
                            payload,
                            in_fds,
                            mut conn_sessions,
                            mut conn_handles,
                            peer_pid,
                            redirect_ctx,
                        } => {
                            let orig_handle_len = conn_handles.len();
                            let mut dec = Decoder::new(&payload);
                            let exec_res = match dec.u16().map_err(|_| -linux_errno::EINVAL) {
                                Ok(op) => handle_request(
                                    &state,
                                    op,
                                    &mut dec,
                                    in_fds,
                                    &mut conn_sessions,
                                    &mut conn_handles,
                                    peer_pid,
                                    expected_uid,
                                    &redirect_ctx,
                                ),
                                Err(e) => Err(VfsExecErr::Errno(e)),
                            };
                            match exec_res {
                                Ok(ok_reply) => {
                                    let added_handles = if conn_handles.len() > orig_handle_len {
                                        conn_handles.split_off(orig_handle_len)
                                    } else {
                                        Vec::new()
                                    };
                                    let _ = done_tx.send(FuseWorkerResult {
                                        conn_id: Some(conn_id),
                                        mount_key,
                                        unmounted_session,
                                        reply: Ok(ok_reply),
                                        added_handles,
                                        redirect: None,
                                    });
                                }
                                Err(VfsExecErr::Errno(errno)) => {
                                    let _ = done_tx.send(FuseWorkerResult {
                                        conn_id: Some(conn_id),
                                        mount_key,
                                        unmounted_session: None,
                                        reply: Err(errno),
                                        added_handles: Vec::new(),
                                        redirect: None,
                                    });
                                }
                                Err(VfsExecErr::CrossMountRedirect {
                                    target_mount_key,
                                    resolved_path,
                                    resolved_path2,
                                    hops_used,
                                }) => {
                                    conn_handles.truncate(orig_handle_len);
                                    let next_job = FuseWorkerJob::Request {
                                        conn_id,
                                        mount_key: Some(target_mount_key),
                                        unmounted_session: None,
                                        payload,
                                        in_fds: Vec::new(),
                                        conn_sessions,
                                        conn_handles,
                                        peer_pid,
                                        redirect_ctx: MountRedirectCtx {
                                            assigned_mount_key: Some(target_mount_key),
                                            initial_hops: hops_used,
                                            resolved_path,
                                            resolved_path2,
                                        },
                                    };
                                    let _ = done_tx.send(FuseWorkerResult {
                                        conn_id: Some(conn_id),
                                        mount_key,
                                        unmounted_session: None,
                                        reply: Ok((Vec::new(), Vec::new())),
                                        added_handles: Vec::new(),
                                        redirect: Some(CrossMountRedirectJob {
                                            target_mount_key,
                                            job: next_job,
                                        }),
                                    });
                                }
                            }
                            let _ = wake.wake();
                        }
                        FuseWorkerJob::CloseHandleReply {
                            conn_id,
                            mount_key,
                            handle_id,
                        } => {
                            let reply = state
                                .close_handle(handle_id)
                                .map(|()| (Vec::new(), Vec::new()));
                            let _ = done_tx.send(FuseWorkerResult {
                                conn_id: Some(conn_id),
                                mount_key,
                                unmounted_session: None,
                                reply,
                                added_handles: Vec::new(),
                                redirect: None,
                            });
                            let _ = wake.wake();
                        }
                        FuseWorkerJob::CleanupHandles {
                            mount_key,
                            handle_ids,
                        } => {
                            for hid in handle_ids {
                                let _ = state.close_handle(hid);
                            }
                            if mount_key.is_some() {
                                let _ = done_tx.send(FuseWorkerResult {
                                    conn_id: None,
                                    mount_key,
                                    unmounted_session: None,
                                    reply: Ok((Vec::new(), Vec::new())),
                                    added_handles: Vec::new(),
                                    redirect: None,
                                });
                                let _ = wake.wake();
                            }
                        }
                    }
                }
            })
            .map(|_| ())
    }

    fn submit(&mut self, job: FuseWorkerJob) -> Result<(), Box<(FuseWorkerJob, i32)>> {
        let spawn_action = {
            let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
            if g.shutdown || g.queue.len() >= self.queue_cap {
                return Err(Box::new((job, -linux_errno::EAGAIN)));
            }
            g.queue.push_back(job);
            if g.idle >= g.queue.len() {
                self.inner.1.notify_one();
                None
            } else if g.alive < self.max_workers {
                let prev_alive = g.alive;
                g.alive += 1;
                if g.idle > 0 {
                    self.inner.1.notify_one();
                }
                Some(prev_alive)
            } else {
                None
            }
        };
        if let Some(prev_alive) = spawn_action
            && self.spawn_worker().is_err()
        {
            let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
            g.alive = g.alive.saturating_sub(1);
            if g.alive == 0 {
                self.inner.1.notify_all();
                if prev_alive == 0
                    && let Some(returned) = g.queue.pop_back()
                {
                    return Err(Box::new((returned, -linux_errno::EAGAIN)));
                }
            }
        }
        Ok(())
    }

    fn shutdown(self) {
        let mut g = self.inner.0.lock().unwrap_or_else(|e| e.into_inner());
        g.shutdown = true;
        g.queue.clear();
        self.inner.1.notify_all();
        while g.alive > 0 {
            g = self.inner.1.wait(g).unwrap_or_else(|e| e.into_inner());
        }
    }
}

struct QueuedVfsJob {
    conn_id: u64,
    job: FuseWorkerJob,
}

#[derive(Default)]
struct MountVfsQueue {
    active: usize,
    waiting: VecDeque<QueuedVfsJob>,
    /// Coalesced background handle releases kept strictly OUTSIDE `waiting` so
    /// mass client disconnects can never exhaust the client request queue budget
    /// (`-EAGAIN`) or silently drop handles under worker-pool backpressure.
    pending_cleanup_handles: Vec<u64>,
}

impl MountVfsQueue {
    fn is_empty(&self) -> bool {
        self.active == 0 && self.waiting.is_empty() && self.pending_cleanup_handles.is_empty()
    }
}

/// Per-mount VFS concurrency cap, dynamic multi-mount backpressure, coalesced
/// handle cleanup, and bounded waiting queue owned exclusively by the
/// `run_fuse_reactor` thread.
struct MountVfsScheduler {
    mounts: BTreeMap<u64, MountVfsQueue>,
    total_active: usize,
}

impl MountVfsScheduler {
    fn new() -> Self {
        Self {
            mounts: BTreeMap::new(),
            total_active: 0,
        }
    }

    fn effective_mount_cap(&self) -> usize {
        if self.total_active >= FUSE_VFS_SOFT_CAP_VERY_HIGH_ACTIVE {
            1
        } else if self.total_active >= FUSE_VFS_SOFT_CAP_HIGH_ACTIVE {
            MAX_FUSE_VFS_WORKERS_PER_MOUNT_HIGH
        } else {
            MAX_FUSE_VFS_WORKERS_PER_MOUNT
        }
    }

    /// Submit a client VFS job. Returns `Ok(true)` if queued behind the
    /// per-mount or global cap, `Ok(false)` if dispatched directly to `vfs_pool`.
    fn submit_client(
        &mut self,
        mount_key: u64,
        conn_id: u64,
        job: FuseWorkerJob,
        vfs_pool: &mut FuseWorkerPool,
    ) -> Result<bool, i32> {
        let cap = self.effective_mount_cap();
        let can_dispatch_now = {
            let q = self.mounts.entry(mount_key).or_default();
            self.total_active < MAX_FUSE_VFS_WORKERS && q.active < cap && q.waiting.is_empty()
        };
        if can_dispatch_now {
            match vfs_pool.submit(job) {
                Ok(()) => {
                    if let Some(q) = self.mounts.get_mut(&mount_key) {
                        q.active += 1;
                    }
                    self.total_active += 1;
                    Ok(false)
                }
                Err(err) => {
                    let (_, errno) = *err;
                    if self.mounts.get(&mount_key).is_some_and(MountVfsQueue::is_empty) {
                        self.mounts.remove(&mount_key);
                    }
                    Err(errno)
                }
            }
        } else {
            let q = self.mounts.entry(mount_key).or_default();
            if q.waiting.len() >= MAX_FUSE_VFS_QUEUE_PER_MOUNT {
                return Err(-linux_errno::EAGAIN);
            }
            q.waiting.push_back(QueuedVfsJob { conn_id, job });
            Ok(true)
        }
    }

    /// Coalesce background handle releases per mount completely outside the client
    /// `waiting` queue so mass disconnects never block client VFS calls with
    /// `-EAGAIN` and never drop handle IDs on backpressure.
    fn submit_cleanup(
        &mut self,
        state: &BrokerState,
        handle_ids: Vec<u64>,
        vfs_pool: &mut FuseWorkerPool,
    ) {
        let mut by_mount: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for hid in handle_ids {
            let sid = state.session_id_for_handle(hid);
            by_mount.entry(sid).or_default().push(hid);
        }
        for (mk, ids) in by_mount {
            if state.is_session_aborted(mk) {
                for hid in ids {
                    let _ = state.close_handle(hid);
                }
                continue;
            }
            self.mounts
                .entry(mk)
                .or_default()
                .pending_cleanup_handles
                .extend(ids);
            self.dispatch_cleanup_for_mount(mk, vfs_pool);
        }
    }

    fn dispatch_cleanup_for_mount(&mut self, mk: u64, vfs_pool: &mut FuseWorkerPool) {
        while self.total_active < MAX_FUSE_VFS_WORKERS {
            let cap = self.effective_mount_cap();
            let batch = {
                let Some(q) = self.mounts.get_mut(&mk) else {
                    break;
                };
                if q.active >= cap || !q.waiting.is_empty() || q.pending_cleanup_handles.is_empty()
                {
                    break;
                }
                let n = q.pending_cleanup_handles.len().min(FUSE_CLEANUP_BATCH_SIZE);
                q.pending_cleanup_handles.drain(..n).collect::<Vec<u64>>()
            };
            let job = FuseWorkerJob::CleanupHandles {
                mount_key: Some(mk),
                handle_ids: batch,
            };
            match vfs_pool.submit(job) {
                Ok(()) => {
                    if let Some(q) = self.mounts.get_mut(&mk) {
                        q.active += 1;
                    }
                    self.total_active += 1;
                }
                Err(err) => {
                    let (returned, _) = *err;
                    if let FuseWorkerJob::CleanupHandles { handle_ids, .. } = returned {
                        self.mounts
                            .entry(mk)
                            .or_default()
                            .pending_cleanup_handles
                            .extend(handle_ids);
                    }
                    break;
                }
            }
        }
        if self.mounts.get(&mk).is_some_and(MountVfsQueue::is_empty) {
            self.mounts.remove(&mk);
        }
    }

    /// Cancel a disconnected client's queued VFS job. If it was a queued
    /// `VfsClose`, returns the `handle_id` so disconnect cleanup still closes it.
    fn cancel_conn(&mut self, mount_key: u64, conn_id: u64) -> Option<u64> {
        let mut restored_handle = None;
        let remove_entry = if let Some(q) = self.mounts.get_mut(&mount_key) {
            if let Some(pos) = q.waiting.iter().position(|w| w.conn_id == conn_id)
                && let Some(removed) = q.waiting.remove(pos)
                && let FuseWorkerJob::CloseHandleReply { handle_id, .. } = removed.job
            {
                restored_handle = Some(handle_id);
            }
            q.is_empty()
        } else {
            false
        };
        if remove_entry {
            self.mounts.remove(&mount_key);
        }
        restored_handle
    }

    fn release_active_slot(&mut self, mount_key: u64) {
        let mut remove_entry = false;
        if let Some(q) = self.mounts.get_mut(&mount_key) {
            if q.active > 0 {
                q.active -= 1;
                self.total_active = self.total_active.saturating_sub(1);
            }
            remove_entry = q.is_empty();
        }
        if remove_entry {
            self.mounts.remove(&mount_key);
        }
    }

    fn dispatch_client_for_mount(
        &mut self,
        mk: u64,
        conns: &mut Vec<FuseConn>,
        state: &Arc<BrokerState>,
        vfs_pool: &mut FuseWorkerPool,
        aborted_sessions: &mut Vec<u64>,
    ) {
        while self.total_active < MAX_FUSE_VFS_WORKERS {
            let cap = self.effective_mount_cap();
            let item = {
                let Some(q) = self.mounts.get_mut(&mk) else {
                    break;
                };
                if q.active >= cap {
                    break;
                }
                let Some(item) = q.waiting.pop_front() else {
                    break;
                };
                item
            };
            let Some(pos) = conns.iter().position(|c| c.conn_id == item.conn_id) else {
                continue;
            };
            match vfs_pool.submit(item.job) {
                Ok(()) => {
                    if let Some(q) = self.mounts.get_mut(&mk) {
                        q.active += 1;
                    }
                    self.total_active += 1;
                    conns[pos].in_flight = FuseInFlight::VfsWork {
                        mount_key: mk,
                        queued: false,
                    };
                }
                Err(err) => {
                    let (_, errno) = *err;
                    conns[pos].in_flight = FuseInFlight::None;
                    match conns[pos].enqueue_reply(Err(errno)) {
                        Ok(true) if conns[pos].read_eof => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                    }
                    break;
                }
            }
        }
        if self.mounts.get(&mk).is_some_and(MountVfsQueue::is_empty) {
            self.mounts.remove(&mk);
        }
    }

    fn dispatch_ready(
        &mut self,
        preferred_mk: u64,
        conns: &mut Vec<FuseConn>,
        state: &Arc<BrokerState>,
        vfs_pool: &mut FuseWorkerPool,
        aborted_sessions: &mut Vec<u64>,
    ) {
        if self.total_active >= MAX_FUSE_VFS_WORKERS {
            return;
        }
        // 1. Prioritize any mount with 0 active workers and queued client requests
        //    so independent healthy mounts always get immediate 1st-slot dispatch.
        let zero_active_waiting: Vec<u64> = self
            .mounts
            .iter()
            .filter(|&(_, q)| q.active == 0 && !q.waiting.is_empty())
            .map(|(&mk, _)| mk)
            .collect();
        for mk in zero_active_waiting {
            if self.total_active >= MAX_FUSE_VFS_WORKERS {
                return;
            }
            self.dispatch_client_for_mount(mk, conns, state, vfs_pool, aborted_sessions);
        }

        // 2. Dispatch waiting client requests on the completed mount, then any others
        //    that now fit beneath `effective_mount_cap()`.
        self.dispatch_client_for_mount(preferred_mk, conns, state, vfs_pool, aborted_sessions);
        if self.total_active < MAX_FUSE_VFS_WORKERS {
            let other_waiting: Vec<u64> = self
                .mounts
                .iter()
                .filter(|&(&mk, q)| mk != preferred_mk && !q.waiting.is_empty())
                .map(|(&mk, _)| mk)
                .collect();
            for mk in other_waiting {
                if self.total_active >= MAX_FUSE_VFS_WORKERS {
                    return;
                }
                self.dispatch_client_for_mount(mk, conns, state, vfs_pool, aborted_sessions);
            }
        }

        // 3. Drain coalesced background handle cleanups on idle/free mounts.
        self.dispatch_cleanup_for_mount(preferred_mk, vfs_pool);
        if self.total_active < MAX_FUSE_VFS_WORKERS {
            let cleanup_mounts: Vec<u64> = self
                .mounts
                .iter()
                .filter(|&(&mk, q)| {
                    mk != preferred_mk
                        && q.waiting.is_empty()
                        && !q.pending_cleanup_handles.is_empty()
                })
                .map(|(&mk, _)| mk)
                .collect();
            for mk in cleanup_mounts {
                if self.total_active >= MAX_FUSE_VFS_WORKERS {
                    return;
                }
                self.dispatch_cleanup_for_mount(mk, vfs_pool);
            }
        }
    }

    fn on_complete(
        &mut self,
        mount_key: u64,
        conns: &mut Vec<FuseConn>,
        state: &Arc<BrokerState>,
        vfs_pool: &mut FuseWorkerPool,
        aborted_sessions: &mut Vec<u64>,
    ) {
        self.release_active_slot(mount_key);
        self.dispatch_ready(mount_key, conns, state, vfs_pool, aborted_sessions);
    }

    /// Immediately fail/drain any queued jobs and pending handle cleanups belonging
    /// to an unmounted/aborted mount.
    fn cancel_mount_waiters(
        &mut self,
        mount_key: u64,
        conns: &mut Vec<FuseConn>,
        state: &Arc<BrokerState>,
        vfs_pool: &mut FuseWorkerPool,
        aborted_sessions: &mut Vec<u64>,
    ) {
        if mount_key == 0 {
            return;
        }
        let (drained, pending_cleanups): (Vec<QueuedVfsJob>, Vec<u64>) =
            match self.mounts.get_mut(&mount_key) {
                Some(q) => {
                    let items: Vec<_> = q.waiting.drain(..).collect();
                    let cleanups = std::mem::take(&mut q.pending_cleanup_handles);
                    if q.is_empty() {
                        self.mounts.remove(&mount_key);
                    }
                    (items, cleanups)
                }
                None => return,
            };
        for hid in pending_cleanups {
            let _ = state.close_handle(hid);
        }
        for item in drained {
            match item.job {
                FuseWorkerJob::Request {
                    conn_id, payload, ..
                } => {
                    let Some(pos) = conns.iter().position(|c| c.conn_id == conn_id) else {
                        continue;
                    };
                    conns[pos].in_flight = FuseInFlight::None;
                    let errno = unmounted_waiter_errno(&payload);
                    match conns[pos].enqueue_reply(Err(errno)) {
                        Ok(true) if conns[pos].read_eof => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                    }
                }
                FuseWorkerJob::CloseHandleReply {
                    conn_id, handle_id, ..
                } => {
                    // Transport is already aborted; close_handle completes without blocking.
                    let reply = state
                        .close_handle(handle_id)
                        .map(|()| (Vec::new(), Vec::new()));
                    let Some(pos) = conns.iter().position(|c| c.conn_id == conn_id) else {
                        continue;
                    };
                    conns[pos].in_flight = FuseInFlight::None;
                    match conns[pos].enqueue_reply(reply) {
                        Ok(true) if conns[pos].read_eof => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(state, vfs_pool, self));
                        }
                    }
                }
                FuseWorkerJob::CleanupHandles { handle_ids, .. } => {
                    for hid in handle_ids {
                        let _ = state.close_handle(hid);
                    }
                }
            }
        }
    }

    fn drain_all_pending_cleanup_on_shutdown(&mut self, state: &BrokerState) {
        for q in self.mounts.values_mut() {
            for hid in q.pending_cleanup_handles.drain(..) {
                let _ = state.close_handle(hid);
            }
        }
    }
}

fn unmounted_waiter_errno(payload: &[u8]) -> i32 {
    let mut dec = Decoder::new(payload);
    match dec.u16() {
        Ok(
            FUSE_RPC_VFS_READ
            | FUSE_RPC_VFS_WRITE
            | FUSE_RPC_VFS_LSEEK
            | FUSE_RPC_VFS_FSTAT
            | FUSE_RPC_VFS_FSYNC
            | FUSE_RPC_VFS_READDIR
            | FUSE_RPC_MOUNT
            | FUSE_RPC_SYNC_INIT,
        ) => -linux_errno::ENOTCONN,
        Ok(FUSE_RPC_VFS_TRUNCATE | FUSE_RPC_VFS_SETATTR) => {
            if dec.str().is_ok() && dec.u64().ok().is_some_and(|h| h != 0) {
                -linux_errno::ENOTCONN
            } else {
                -linux_errno::ENOENT
            }
        }
        _ => -linux_errno::ENOENT,
    }
}

enum FuseInFlight {
    None,
    /// Blocking VFS client request running in `vfs_pool` or queued in `MountVfsScheduler`.
    VfsWork {
        mount_key: u64,
        queued: bool,
    },
    /// Blocking control RPC (`UMOUNT`, `MOUNT(sync_init=true)`, `SYNC_INIT`) running in
    /// dedicated `umount_pool` or `ctrl_pool`.
    CtrlWork,
    /// Blocking daemon `DEV_READ` / `URING_CMD(Register|CommitAndFetch)` running in `daemon_pool`.
    DaemonWait {
        transport: Arc<FuseTransport>,
        ignore_pollin: bool,
    },
}

struct FuseConn {
    conn_id: u64,
    framed: protocol::NonBlockingFramedConn,
    peer_pid: Option<i32>,
    conn_sessions: Vec<u64>,
    conn_handles: Vec<u64>,
    in_flight: FuseInFlight,
    read_eof: bool,
}

impl FuseConn {
    fn new(conn_id: u64, stream: UnixStream, peer_pid: Option<i32>) -> io::Result<Self> {
        Ok(Self {
            conn_id,
            framed: protocol::NonBlockingFramedConn::new(stream)?,
            peer_pid,
            conn_sessions: Vec::new(),
            conn_handles: Vec::new(),
            in_flight: FuseInFlight::None,
            read_eof: false,
        })
    }

    fn enqueue_reply(&mut self, reply: Result<(Vec<u8>, Vec<OwnedFd>), i32>) -> io::Result<bool> {
        let mut resp = Encoder::new();
        let out_fds = match reply {
            Ok((body, fds)) if body.len() <= protocol::MAX_FRAME_LEN - 8 => {
                resp.i32(0);
                resp.bytes(&body);
                fds
            }
            Ok(_) => {
                resp.i32(-linux_errno::EOVERFLOW);
                resp.bytes(&[]);
                Vec::new()
            }
            Err(errno) => {
                resp.i32(errno);
                resp.bytes(&[]);
                Vec::new()
            }
        };
        self.framed.enqueue_frame(&resp.finish(), out_fds)?;
        self.framed.flush_writes()
    }

    /// Automatic crash cleanup: decrement each session reference held by this
    /// connection directly on the reactor (non-blocking; single-owner crashes hit
    /// refcount 0 and abort/unmount immediately), cancel any queued VFS request,
    /// and offload any open VFS handle releases per mount so `vfs.release()`
    /// never deadlocks the reactor or starves healthy mounts.
    fn cleanup(
        mut self,
        state: &Arc<BrokerState>,
        vfs_pool: &mut FuseWorkerPool,
        scheduler: &mut MountVfsScheduler,
    ) -> Vec<u64> {
        match self.in_flight {
            FuseInFlight::DaemonWait { transport, .. } => {
                transport.abort();
            }
            FuseInFlight::VfsWork {
                mount_key: mk,
                queued: true,
            } => {
                if let Some(hid) = scheduler.cancel_conn(mk, self.conn_id) {
                    self.conn_handles.push(hid);
                }
            }
            FuseInFlight::None | FuseInFlight::VfsWork { .. } | FuseInFlight::CtrlWork => {}
        }
        let mut aborted_sessions = Vec::new();
        for session_id in self.conn_sessions {
            if state.release_session(session_id, false) {
                aborted_sessions.push(session_id);
            }
        }
        if !self.conn_handles.is_empty() {
            scheduler.submit_cleanup(state, self.conn_handles, vfs_pool);
        }
        aborted_sessions
    }
}

enum FuseDispatchKind {
    /// Non-blocking control or reply RPC: execute directly on the reactor thread.
    /// Carries an optional `session_id` whose queued waiters should be cancelled
    /// if this direct op (`UMOUNT` force/detach or `SESSION_CLOSE`) aborts the mount.
    Direct { maybe_abort_session: Option<u64> },
    /// Clean `FUSE_RPC_UMOUNT`: execute in dedicated `umount_pool` so unmounting a
    /// stalled mount can never block behind saturated VFS I/O or `SYNC_INIT` workers.
    UmountPool { unmounted_session: Option<u64> },
    /// Blocking `FUSE_RPC_MOUNT(sync_init=true)` or `FUSE_RPC_SYNC_INIT`: execute in
    /// dedicated `ctrl_pool` separate from both VFS I/O and clean `UMOUNT`.
    CtrlPool,
    /// Blocking VFS client RPC: execute in `vfs_pool` subject to per-mount concurrency cap.
    VfsPool { mount_key: u64 },
    /// Blocking `FUSE_RPC_VFS_CLOSE` (remove handle ownership on reactor, close in `vfs_pool`).
    VfsClose { handle_id: u64, mount_key: u64 },
    /// Blocking daemon `DEV_READ` / `URING_CMD(Register|CommitAndFetch)`: execute in `daemon_pool`
    /// while the reactor monitors the client socket for disconnect and aborts `transport`.
    DaemonWait(Arc<FuseTransport>),
    /// Immediate error reply (e.g., invalid/unauthorized session or malformed frame).
    ImmediateErr(i32),
}

fn classify_fuse_request(
    state: &BrokerState,
    payload: &[u8],
    conn_sessions: &[u64],
    peer_pid: Option<i32>,
) -> FuseDispatchKind {
    let mut dec = Decoder::new(payload);
    let Ok(op) = dec.u16() else {
        return FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL);
    };
    match op {
        FUSE_RPC_SESSION_CLOSE => match dec.u64() {
            Ok(session_id) => FuseDispatchKind::Direct {
                maybe_abort_session: Some(session_id),
            },
            Err(_) => FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL),
        },
        FUSE_RPC_SESSION_OPEN
        | FUSE_RPC_SESSION_CLONE
        | FUSE_RPC_SESSION_ALLOW_PID
        | FUSE_RPC_LIST_MOUNTS
        | FUSE_RPC_DEV_WRITE
        | FUSE_RPC_URING_COMMIT_ONLY
        | FUSE_RPC_BACKING_OPEN
        | FUSE_RPC_BACKING_CREATE
        | FUSE_RPC_BACKING_CLOSE
        | FUSE_RPC_METRICS
        | FUSE_RPC_VFS_RESOLVE => FuseDispatchKind::Direct {
            maybe_abort_session: None,
        },
        FUSE_RPC_MOUNT => {
            // Only `sync_init == true` blocks waiting for FUSE_INIT; async mount is non-blocking.
            let parsed = dec.u64().and_then(|sid| {
                let _target = dec.str()?;
                let _subtype = dec.str()?;
                let _flags = dec.u64()?;
                let sync_init = dec.u8()? != 0;
                Ok((sid, sync_init))
            });
            match parsed {
                Ok((_, true)) => FuseDispatchKind::CtrlPool,
                Ok((_, false)) => FuseDispatchKind::Direct {
                    maybe_abort_session: None,
                },
                Err(_) => FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL),
            }
        }
        FUSE_RPC_UMOUNT => {
            // MNT_FORCE / MNT_DETACH are non-blocking; clean umount waits up to 50ms for FUSE_DESTROY.
            let parsed = dec.str().and_then(|target| Ok((target, dec.i32()?)));
            match parsed {
                Ok((target, flags)) => {
                    let target_sid = state.session_id_for_umount(&target, conn_sessions, peer_pid);
                    let target_sid_opt = (target_sid != 0).then_some(target_sid);
                    if (flags & (MNT_FORCE | MNT_DETACH)) != 0 {
                        FuseDispatchKind::Direct {
                            maybe_abort_session: target_sid_opt,
                        }
                    } else {
                        // Clean umount runs on the dedicated `umount_pool` so it can never
                        // deadlock behind saturated VFS I/O or stalled `SYNC_INIT` workers.
                        FuseDispatchKind::UmountPool {
                            unmounted_session: target_sid_opt,
                        }
                    }
                }
                Err(_) => FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL),
            }
        }
        FUSE_RPC_DEV_READ => {
            let Ok(session_id) = dec.u64() else {
                return FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL);
            };
            match state.get_authorized_session(session_id, conn_sessions, peer_pid) {
                Ok(entry) => FuseDispatchKind::DaemonWait(Arc::clone(&entry.transport)),
                Err(e) => FuseDispatchKind::ImmediateErr(e),
            }
        }
        FUSE_RPC_URING_CMD => {
            let (Ok(session_id), Ok(cmd_op)) = (dec.u64(), dec.u32()) else {
                return FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL);
            };
            match abi::FuseIoUringCmd::from_u32(cmd_op) {
                Some(abi::FuseIoUringCmd::Register | abi::FuseIoUringCmd::CommitAndFetch) => {
                    match state.get_authorized_session(session_id, conn_sessions, peer_pid) {
                        Ok(entry) => FuseDispatchKind::DaemonWait(Arc::clone(&entry.transport)),
                        Err(e) => FuseDispatchKind::ImmediateErr(e),
                    }
                }
                _ => FuseDispatchKind::Direct {
                    maybe_abort_session: None,
                },
            }
        }
        FUSE_RPC_VFS_CLOSE => match dec.u64() {
            Ok(handle_id) => FuseDispatchKind::VfsClose {
                handle_id,
                mount_key: state.session_id_for_handle(handle_id),
            },
            Err(_) => FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL),
        },
        FUSE_RPC_SYNC_INIT => match dec.u64() {
            Ok(_) => FuseDispatchKind::CtrlPool,
            Err(_) => FuseDispatchKind::ImmediateErr(-linux_errno::EINVAL),
        },
        FUSE_RPC_VFS_STAT
        | FUSE_RPC_VFS_OPEN
        | FUSE_RPC_VFS_MKDIR
        | FUSE_RPC_VFS_UNLINK
        | FUSE_RPC_VFS_RENAME
        | FUSE_RPC_VFS_READLINK
        | FUSE_RPC_VFS_STATFS
        | FUSE_RPC_VFS_GETXATTR
        | FUSE_RPC_VFS_LISTXATTR => {
            let mount_key = dec
                .str()
                .ok()
                .map_or(0, |path| state.session_id_for_path(&path, peer_pid));
            FuseDispatchKind::VfsPool { mount_key }
        }
        FUSE_RPC_VFS_SYMLINK => {
            let mount_key = dec
                .str()
                .and_then(|_| dec.str())
                .ok()
                .map_or(0, |link_path| state.session_id_for_path(&link_path, peer_pid));
            FuseDispatchKind::VfsPool { mount_key }
        }
        FUSE_RPC_VFS_TRUNCATE | FUSE_RPC_VFS_SETATTR => {
            let mount_key = match (dec.str(), dec.u64()) {
                (Ok(_), Ok(handle_id)) if handle_id != 0 => state.session_id_for_handle(handle_id),
                (Ok(path), Ok(_)) => state.session_id_for_path(&path, peer_pid),
                _ => 0,
            };
            FuseDispatchKind::VfsPool { mount_key }
        }
        FUSE_RPC_VFS_READ
        | FUSE_RPC_VFS_WRITE
        | FUSE_RPC_VFS_LSEEK
        | FUSE_RPC_VFS_FSTAT
        | FUSE_RPC_VFS_FSYNC
        | FUSE_RPC_VFS_READDIR => {
            let mount_key = dec
                .u64()
                .ok()
                .map_or(0, |hid| state.session_id_for_handle(hid));
            FuseDispatchKind::VfsPool { mount_key }
        }
        _ => FuseDispatchKind::ImmediateErr(-linux_errno::ENOSYS),
    }
}

#[allow(clippy::too_many_arguments)]
fn run_fuse_reactor(
    listener: UnixListener,
    wake: Arc<wc_unix_ipc::WakePipe>,
    stop: Arc<AtomicBool>,
    state: Arc<BrokerState>,
    expected_uid: u32,
    max_conns: usize,
    partial_timeout: Duration,
) {
    let (done_tx, done_rx) = mpsc::channel::<FuseWorkerResult>();
    let mut vfs_pool = FuseWorkerPool::new(
        Arc::clone(&state),
        Arc::clone(&wake),
        done_tx.clone(),
        expected_uid,
        MAX_FUSE_VFS_WORKERS,
        MAX_FUSE_VFS_QUEUE,
        "wc-fuse-vfs",
    );
    let mut umount_pool = FuseWorkerPool::new(
        Arc::clone(&state),
        Arc::clone(&wake),
        done_tx.clone(),
        expected_uid,
        MAX_FUSE_UMOUNT_WORKERS,
        MAX_FUSE_UMOUNT_QUEUE,
        "wc-fuse-umount",
    );
    let mut ctrl_pool = FuseWorkerPool::new(
        Arc::clone(&state),
        Arc::clone(&wake),
        done_tx.clone(),
        expected_uid,
        MAX_FUSE_CTRL_WORKERS,
        MAX_FUSE_CTRL_QUEUE,
        "wc-fuse-ctrl",
    );
    let mut daemon_pool = FuseWorkerPool::new(
        Arc::clone(&state),
        Arc::clone(&wake),
        done_tx,
        expected_uid,
        MAX_FUSE_DAEMON_WAITERS,
        MAX_FUSE_DAEMON_QUEUE,
        "wc-fuse-wait",
    );
    let mut scheduler = MountVfsScheduler::new();
    let mut conns: Vec<FuseConn> = Vec::new();
    let mut poll_set = protocol::PollSet::new();
    let mut next_conn_id: u64 = 1;

    while !stop.load(Ordering::Acquire) {
        let mut aborted_sessions: Vec<u64> = Vec::new();

        // 1. Drain completed async VFS, control, and daemon-wait replies.
        while let Ok(done) = done_rx.try_recv() {
            if let Some(sid) = done.unmounted_session {
                aborted_sessions.push(sid);
            }
            if let Some(redir) = done.redirect {
                // Cross-mount symlink hop: release the source mount's worker slot
                // immediately and re-schedule the request under the target mount's quota.
                if let Some(src_mk) = done.mount_key {
                    scheduler.release_active_slot(src_mk);
                }
                if let Some(conn_id) = done.conn_id
                    && let Some(pos) = conns.iter().position(|c| c.conn_id == conn_id)
                {
                    match scheduler.submit_client(
                        redir.target_mount_key,
                        conn_id,
                        redir.job,
                        &mut vfs_pool,
                    ) {
                        Ok(queued) => {
                            conns[pos].in_flight = FuseInFlight::VfsWork {
                                mount_key: redir.target_mount_key,
                                queued,
                            };
                        }
                        Err(errno) => {
                            conns[pos].in_flight = FuseInFlight::None;
                            match conns[pos].enqueue_reply(Err(errno)) {
                                Ok(true) if conns[pos].read_eof => {
                                    let dead = conns.swap_remove(pos);
                                    aborted_sessions.extend(dead.cleanup(
                                        &state,
                                        &mut vfs_pool,
                                        &mut scheduler,
                                    ));
                                }
                                Ok(_) => {}
                                Err(_) => {
                                    let dead = conns.swap_remove(pos);
                                    aborted_sessions.extend(dead.cleanup(
                                        &state,
                                        &mut vfs_pool,
                                        &mut scheduler,
                                    ));
                                }
                            }
                        }
                    }
                }
                if let Some(src_mk) = done.mount_key {
                    scheduler.dispatch_ready(
                        src_mk,
                        &mut conns,
                        &state,
                        &mut vfs_pool,
                        &mut aborted_sessions,
                    );
                }
                continue;
            }
            if let Some(conn_id) = done.conn_id {
                if let Some(pos) = conns.iter().position(|c| c.conn_id == conn_id) {
                    conns[pos].in_flight = FuseInFlight::None;
                    conns[pos].conn_handles.extend(done.added_handles);
                    match conns[pos].enqueue_reply(done.reply) {
                        Ok(true) if conns[pos].read_eof => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(
                                &state,
                                &mut vfs_pool,
                                &mut scheduler,
                            ));
                        }
                        Ok(_) => {}
                        Err(_) => {
                            let dead = conns.swap_remove(pos);
                            aborted_sessions.extend(dead.cleanup(
                                &state,
                                &mut vfs_pool,
                                &mut scheduler,
                            ));
                        }
                    }
                } else if !done.added_handles.is_empty() {
                    // Client disconnected while VFS_OPEN was in flight: release orphaned handles.
                    scheduler.submit_cleanup(&state, done.added_handles, &mut vfs_pool);
                }
            }
            if let Some(mk) = done.mount_key {
                scheduler.on_complete(
                    mk,
                    &mut conns,
                    &state,
                    &mut vfs_pool,
                    &mut aborted_sessions,
                );
            }
        }
        while let Some(sid) = aborted_sessions.pop() {
            scheduler.cancel_mount_waiters(
                sid,
                &mut conns,
                &state,
                &mut vfs_pool,
                &mut aborted_sessions,
            );
        }

        // 2. Evict connections exceeding partial-frame read or write-stall timeout.
        let now = Instant::now();
        let mut min_deadline: Option<Instant> = None;
        let mut idx = 0;
        while idx < conns.len() {
            if conns[idx].framed.is_timed_out(now, partial_timeout) {
                let dead = conns.swap_remove(idx);
                aborted_sessions.extend(dead.cleanup(&state, &mut vfs_pool, &mut scheduler));
                continue;
            }
            if let Some(dl) = conns[idx].framed.next_deadline(partial_timeout) {
                min_deadline = Some(match min_deadline {
                    Some(cur) => cur.min(dl),
                    None => dl,
                });
            }
            idx += 1;
        }
        while let Some(sid) = aborted_sessions.pop() {
            scheduler.cancel_mount_waiters(
                sid,
                &mut conns,
                &state,
                &mut vfs_pool,
                &mut aborted_sessions,
            );
        }

        // 3. Build pollfd set: [0] listener, [1] wake pipe, [2..] active clients.
        poll_set.clear();
        poll_set.push(listener.as_raw_fd(), libc::POLLIN);
        poll_set.push(wake.read_fd().as_raw_fd(), libc::POLLIN);
        for conn in &conns {
            let mut events: libc::c_short = 0;
            match &conn.in_flight {
                FuseInFlight::None => {
                    if !conn.read_eof && conn.framed.can_accept_read() {
                        events |= libc::POLLIN;
                    }
                    #[cfg(target_os = "linux")]
                    if !conn.read_eof {
                        events |= libc::POLLRDHUP;
                    }
                }
                FuseInFlight::VfsWork { .. } | FuseInFlight::CtrlWork => {
                    #[cfg(target_os = "linux")]
                    if !conn.read_eof {
                        events |= libc::POLLRDHUP;
                    }
                }
                FuseInFlight::DaemonWait { ignore_pollin, .. } => {
                    #[cfg(target_os = "linux")]
                    {
                        events |= if *ignore_pollin {
                            libc::POLLRDHUP
                        } else {
                            libc::POLLIN | libc::POLLRDHUP
                        };
                    }
                    #[cfg(not(target_os = "linux"))]
                    {
                        if !*ignore_pollin {
                            events |= libc::POLLIN;
                        }
                    }
                }
            }
            if conn.framed.has_pending_writes() {
                events |= libc::POLLOUT;
            }
            poll_set.push(conn.framed.raw_fd(), events);
        }

        let timeout_ms = protocol::compute_poll_timeout_ms(min_deadline, Instant::now());
        match poll_set.poll(timeout_ms) {
            Ok(0) => continue,
            Ok(_) => {}
            Err(_) => break,
        }

        if (poll_set.revents(1) & libc::POLLIN) != 0 {
            let _ = wake.drain();
        }
        if stop.load(Ordering::Acquire) {
            break;
        }

        // 4. Service ready client sockets (indices match poll_set slots 2..2+existing_len).
        let existing_len = conns.len();
        let mut to_close: Vec<usize> = Vec::new();
        for (i, conn) in conns.iter_mut().take(existing_len).enumerate() {
            let rev = poll_set.revents(2 + i);
            if rev == 0 {
                continue;
            }
            if (rev & (libc::POLLERR | libc::POLLNVAL)) != 0 {
                to_close.push(i);
                continue;
            }
            if (rev & libc::POLLOUT) != 0 && conn.framed.has_pending_writes() {
                match conn.framed.flush_writes() {
                    Ok(true)
                        if conn.read_eof && matches!(conn.in_flight, FuseInFlight::None) =>
                    {
                        to_close.push(i);
                        continue;
                    }
                    Ok(_) => {}
                    Err(_) => {
                        to_close.push(i);
                        continue;
                    }
                }
            }
            #[cfg(target_os = "linux")]
            let hup_mask = libc::POLLHUP | libc::POLLRDHUP;
            #[cfg(not(target_os = "linux"))]
            let hup_mask = libc::POLLHUP;

            match &mut conn.in_flight {
                FuseInFlight::DaemonWait {
                    transport,
                    ignore_pollin,
                } => {
                    let (disconnected, saw_unread) =
                        check_peer_disconnect(conn.framed.raw_fd(), rev);
                    if disconnected {
                        transport.abort();
                        to_close.push(i);
                    } else if saw_unread {
                        *ignore_pollin = true;
                    }
                }
                FuseInFlight::VfsWork { .. } | FuseInFlight::CtrlWork => {
                    if (rev & libc::POLLHUP) != 0 {
                        to_close.push(i);
                    } else {
                        #[cfg(target_os = "linux")]
                        if (rev & libc::POLLRDHUP) != 0 {
                            // Peer half-closed write side (`shutdown(SHUT_WR)`) while waiting
                            // to read the VFS reply: keep alive until reply drains.
                            conn.read_eof = true;
                        }
                    }
                }
                FuseInFlight::None => {
                    if !conn.read_eof
                        && conn.framed.can_accept_read()
                        && (rev & (libc::POLLIN | hup_mask)) != 0
                    {
                        match conn.framed.read_frame() {
                            Ok(protocol::FrameRead::Frame(payload, in_fds)) => {
                                match classify_fuse_request(
                                    &state,
                                    &payload,
                                    &conn.conn_sessions,
                                    conn.peer_pid,
                                ) {
                                    FuseDispatchKind::Direct {
                                        maybe_abort_session,
                                    } => {
                                        let mut dec = Decoder::new(&payload);
                                        let reply = match dec.u16().map_err(|_| -linux_errno::EINVAL)
                                        {
                                            Ok(op) => match handle_request(
                                                &state,
                                                op,
                                                &mut dec,
                                                in_fds,
                                                &mut conn.conn_sessions,
                                                &mut conn.conn_handles,
                                                conn.peer_pid,
                                                expected_uid,
                                                &MountRedirectCtx::default(),
                                            ) {
                                                Ok(v) => Ok(v),
                                                Err(VfsExecErr::Errno(e)) => Err(e),
                                                Err(VfsExecErr::CrossMountRedirect { .. }) => {
                                                    Err(-linux_errno::EIO)
                                                }
                                            },
                                            Err(e) => Err(e),
                                        };
                                        if reply.is_ok()
                                            && let Some(sid) = maybe_abort_session
                                            && state.is_session_aborted(sid)
                                        {
                                            aborted_sessions.push(sid);
                                        }
                                        if conn.enqueue_reply(reply).is_err() {
                                            to_close.push(i);
                                        }
                                    }
                                    FuseDispatchKind::UmountPool { unmounted_session } => {
                                        let job = FuseWorkerJob::Request {
                                            conn_id: conn.conn_id,
                                            mount_key: None,
                                            unmounted_session,
                                            payload,
                                            in_fds,
                                            conn_sessions: conn.conn_sessions.clone(),
                                            conn_handles: conn.conn_handles.clone(),
                                            peer_pid: conn.peer_pid,
                                            redirect_ctx: MountRedirectCtx::default(),
                                        };
                                        match umount_pool.submit(job) {
                                            Ok(()) => {
                                                conn.in_flight = FuseInFlight::CtrlWork;
                                            }
                                            Err(err) => {
                                                if conn.enqueue_reply(Err(err.1)).is_err() {
                                                    to_close.push(i);
                                                }
                                            }
                                        }
                                    }
                                    FuseDispatchKind::CtrlPool => {
                                        let job = FuseWorkerJob::Request {
                                            conn_id: conn.conn_id,
                                            mount_key: None,
                                            unmounted_session: None,
                                            payload,
                                            in_fds,
                                            conn_sessions: conn.conn_sessions.clone(),
                                            conn_handles: conn.conn_handles.clone(),
                                            peer_pid: conn.peer_pid,
                                            redirect_ctx: MountRedirectCtx::default(),
                                        };
                                        match ctrl_pool.submit(job) {
                                            Ok(()) => {
                                                conn.in_flight = FuseInFlight::CtrlWork;
                                            }
                                            Err(err) => {
                                                if conn.enqueue_reply(Err(err.1)).is_err() {
                                                    to_close.push(i);
                                                }
                                            }
                                        }
                                    }
                                    FuseDispatchKind::VfsPool { mount_key } => {
                                        let job = FuseWorkerJob::Request {
                                            conn_id: conn.conn_id,
                                            mount_key: Some(mount_key),
                                            unmounted_session: None,
                                            payload,
                                            in_fds,
                                            conn_sessions: conn.conn_sessions.clone(),
                                            conn_handles: conn.conn_handles.clone(),
                                            peer_pid: conn.peer_pid,
                                            redirect_ctx: MountRedirectCtx {
                                                assigned_mount_key: Some(mount_key),
                                                initial_hops: 0,
                                                resolved_path: None,
                                                resolved_path2: None,
                                            },
                                        };
                                        match scheduler.submit_client(
                                            mount_key,
                                            conn.conn_id,
                                            job,
                                            &mut vfs_pool,
                                        ) {
                                            Ok(queued) => {
                                                conn.in_flight =
                                                    FuseInFlight::VfsWork { mount_key, queued };
                                            }
                                            Err(errno) => {
                                                if conn.enqueue_reply(Err(errno)).is_err() {
                                                    to_close.push(i);
                                                }
                                            }
                                        }
                                    }
                                    FuseDispatchKind::VfsClose {
                                        handle_id,
                                        mount_key,
                                    } => {
                                        if let Some(pos) = conn
                                            .conn_handles
                                            .iter()
                                            .position(|&id| id == handle_id)
                                        {
                                            conn.conn_handles.swap_remove(pos);
                                            let job = FuseWorkerJob::CloseHandleReply {
                                                conn_id: conn.conn_id,
                                                mount_key: Some(mount_key),
                                                handle_id,
                                            };
                                            match scheduler.submit_client(
                                                mount_key,
                                                conn.conn_id,
                                                job,
                                                &mut vfs_pool,
                                            ) {
                                                Ok(queued) => {
                                                    conn.in_flight = FuseInFlight::VfsWork {
                                                        mount_key,
                                                        queued,
                                                    };
                                                }
                                                Err(errno) => {
                                                    conn.conn_handles.push(handle_id);
                                                    if conn.enqueue_reply(Err(errno)).is_err() {
                                                        to_close.push(i);
                                                    }
                                                }
                                            }
                                        } else {
                                            let exists = state
                                                .handles
                                                .lock()
                                                .unwrap_or_else(|e| e.into_inner())
                                                .contains_key(&handle_id);
                                            let err = if exists {
                                                -linux_errno::EPERM
                                            } else {
                                                -linux_errno::EBADF
                                            };
                                            if conn.enqueue_reply(Err(err)).is_err() {
                                                to_close.push(i);
                                            }
                                        }
                                    }
                                    FuseDispatchKind::DaemonWait(transport) => {
                                        let job = FuseWorkerJob::Request {
                                            conn_id: conn.conn_id,
                                            mount_key: None,
                                            unmounted_session: None,
                                            payload,
                                            in_fds,
                                            conn_sessions: conn.conn_sessions.clone(),
                                            conn_handles: conn.conn_handles.clone(),
                                            peer_pid: conn.peer_pid,
                                            redirect_ctx: MountRedirectCtx::default(),
                                        };
                                        match daemon_pool.submit(job) {
                                            Ok(()) => {
                                                conn.in_flight = FuseInFlight::DaemonWait {
                                                    transport,
                                                    ignore_pollin: false,
                                                };
                                            }
                                            Err(err) => {
                                                if conn.enqueue_reply(Err(err.1)).is_err() {
                                                    to_close.push(i);
                                                }
                                            }
                                        }
                                    }
                                    FuseDispatchKind::ImmediateErr(errno) => {
                                        if conn.enqueue_reply(Err(errno)).is_err() {
                                            to_close.push(i);
                                        }
                                    }
                                }
                            }
                            Ok(protocol::FrameRead::Eof) => {
                                conn.read_eof = true;
                                if !conn.framed.has_pending_writes() {
                                    to_close.push(i);
                                }
                            }
                            Ok(protocol::FrameRead::WouldBlock) => {
                                if (rev & hup_mask) != 0 {
                                    conn.read_eof = true;
                                    if !conn.framed.has_pending_writes() {
                                        to_close.push(i);
                                    }
                                }
                            }
                            Err(_) => {
                                to_close.push(i);
                            }
                        }
                    } else if conn.read_eof && !conn.framed.has_pending_writes() {
                        to_close.push(i);
                    }
                }
            }
        }
        for i in to_close.into_iter().rev() {
            let dead = conns.swap_remove(i);
            aborted_sessions.extend(dead.cleanup(&state, &mut vfs_pool, &mut scheduler));
        }
        while let Some(sid) = aborted_sessions.pop() {
            scheduler.cancel_mount_waiters(
                sid,
                &mut conns,
                &state,
                &mut vfs_pool,
                &mut aborted_sessions,
            );
        }

        // 5. Accept pending connections up to `max_conns`.
        if (poll_set.revents(0) & libc::POLLIN) != 0 {
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if conns.len() >= max_conns {
                            drop(stream);
                            continue;
                        }
                        let peer_pid = match protocol::peer_cred(stream.as_raw_fd()) {
                            Ok(cred) if cred.uid == expected_uid => cred.pid,
                            _ => {
                                drop(stream);
                                continue;
                            }
                        };
                        let conn_id = next_conn_id;
                        next_conn_id = next_conn_id.wrapping_add(1).max(1);
                        if let Ok(conn) = FuseConn::new(conn_id, stream, peer_pid) {
                            conns.push(conn);
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    // Clean shutdown: abort all transports first so every blocked worker wakes promptly,
    // drop all open client sockets, then wait for worker pools to drain.
    state.abort_all();
    scheduler.drain_all_pending_cleanup_on_shutdown(&state);
    for conn in conns.drain(..) {
        if let FuseInFlight::DaemonWait { transport, .. } = conn.in_flight {
            transport.abort();
        }
        for session_id in conn.conn_sessions {
            state.release_session(session_id, false);
        }
        for handle_id in conn.conn_handles {
            let _ = state.close_handle(handle_id);
        }
    }
    daemon_pool.shutdown();
    umount_pool.shutdown();
    ctrl_pool.shutdown();
    vfs_pool.shutdown();
}

/// Companion multi-process FUSE 7.45–7.48 broker server hosted inside `wc-hl-manager`.
pub struct FuseBrokerServer {
    socket_path: PathBuf,
    state: Arc<BrokerState>,
    stop: Arc<AtomicBool>,
    wake: Arc<wc_unix_ipc::WakePipe>,
    accept_thread: Option<JoinHandle<()>>,
}

impl FuseBrokerServer {
    /// Start the FUSE broker listening on `<manager_socket>.fuse` (or `HL_FUSE_SOCKET`).
    pub fn start(manager_socket: &Path) -> io::Result<Self> {
        Self::start_with_auth(manager_socket, None)
    }

    /// Start the FUSE broker listening on `<manager_socket>.fuse` (or `HL_FUSE_SOCKET`)
    /// wired to a shared [`ContainerProcAuth`] snapshot for namespace-faithful `umount`.
    pub fn start_with_auth(
        manager_socket: &Path,
        proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
    ) -> io::Result<Self> {
        let socket_path = fuse_socket_path(manager_socket);
        Self::start_at_with_auth(socket_path, Arc::new(FuseBroker::new()), proc_auth)
    }

    /// Start the FUSE broker at an explicit socket path with a shared `Arc<FuseBroker>`.
    pub fn start_at(socket_path: PathBuf, broker: Arc<FuseBroker>) -> io::Result<Self> {
        Self::start_at_with_auth(socket_path, broker, None)
    }

    /// Start the FUSE broker at an explicit socket path with a shared `Arc<FuseBroker>`
    /// and optional [`ContainerProcAuth`] snapshot.
    pub fn start_at_with_auth(
        socket_path: PathBuf,
        broker: Arc<FuseBroker>,
        proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
    ) -> io::Result<Self> {
        Self::start_at_with_limits_and_auth(
            socket_path,
            broker,
            MAX_FUSE_CONNS,
            FUSE_PARTIAL_FRAME_TIMEOUT,
            proc_auth,
        )
    }

    #[cfg(test)]
    fn start_at_with_limits(
        socket_path: PathBuf,
        broker: Arc<FuseBroker>,
        max_conns: usize,
        partial_timeout: Duration,
    ) -> io::Result<Self> {
        Self::start_at_with_limits_and_auth(socket_path, broker, max_conns, partial_timeout, None)
    }

    fn start_at_with_limits_and_auth(
        socket_path: PathBuf,
        broker: Arc<FuseBroker>,
        max_conns: usize,
        partial_timeout: Duration,
        proc_auth: Option<Arc<RwLock<ContainerProcAuth>>>,
    ) -> io::Result<Self> {
        if let Some(parent) = socket_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        let _ = fs::remove_file(&socket_path);
        let listener = UnixListener::bind(&socket_path)?;
        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600))?;
        listener.set_nonblocking(true)?;

        // SAFETY: geteuid has no preconditions.
        let expected_uid = unsafe { libc::geteuid() };
        let state = Arc::new(BrokerState::new(broker, proc_auth));
        let stop = Arc::new(AtomicBool::new(false));
        let wake = Arc::new(wc_unix_ipc::WakePipe::new()?);
        let accept_state = Arc::clone(&state);
        let accept_stop = Arc::clone(&stop);
        let accept_wake = Arc::clone(&wake);

        let accept_thread = thread::Builder::new()
            .name("wc-fuse-broker".into())
            .spawn(move || {
                run_fuse_reactor(
                    listener,
                    accept_wake,
                    accept_stop,
                    accept_state,
                    expected_uid,
                    max_conns,
                    partial_timeout,
                );
            })?;

        Ok(Self {
            socket_path,
            state,
            stop,
            wake,
            accept_thread: Some(accept_thread),
        })
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn broker(&self) -> &Arc<FuseBroker> {
        &self.state.broker
    }

    pub fn stop(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.state.abort_all();
        let _ = self.wake.wake();
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

impl Drop for FuseBrokerServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

// ---------------------------------------------------------------------------
// Typed RPC client (mirrors the exact wire protocol used by `hl_fuse_uring.c`)
// ---------------------------------------------------------------------------

/// Result of `FUSE_RPC_VFS_OPEN`.
#[derive(Debug, Clone)]
pub struct VfsOpenReply {
    pub handle_id: u64,
    pub is_dir: bool,
    pub is_passthrough: bool,
    pub attr: FuseAttr,
}

/// Result of `FUSE_RPC_URING_CMD`.
#[derive(Debug, Clone)]
pub struct UringCmdReply {
    pub qid: u16,
    pub commit_id: u64,
    pub unique: u64,
    pub opcode: u32,
    pub header: abi::FuseUringReqHeader,
    pub payload: Vec<u8>,
}

/// Typed synchronous client for `FuseBrokerServer`.
pub struct FuseBrokerClient {
    stream: UnixStream,
}

impl FuseBrokerClient {
    pub fn connect(socket_path: &Path) -> io::Result<Self> {
        let stream = UnixStream::connect(socket_path)?;
        Ok(Self { stream })
    }

    fn call(
        &mut self,
        payload: &[u8],
        fds: &[i32],
    ) -> Result<(Vec<u8>, Vec<OwnedFd>), i32> {
        let sock = self.stream.as_raw_fd();
        protocol::send_frame(sock, payload, fds).map_err(|_| -linux_errno::EPIPE)?;
        let (resp, out_fds) = protocol::recv_frame(sock).map_err(|_| -linux_errno::EPIPE)?;
        let mut dec = Decoder::new(&resp);
        let status = dec.i32()?;
        let body = dec.bytes()?.to_vec();
        if status != 0 {
            return Err(status);
        }
        Ok((body, out_fds))
    }

    pub fn session_open(&mut self, use_stream: bool) -> Result<(u64, Option<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_OPEN);
        enc.u8(u8::from(use_stream));
        let (body, mut fds) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let session_id = dec.u64()?;
        Ok((session_id, fds.drain(..).next()))
    }

    pub fn session_close(&mut self, session_id: u64) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_CLOSE);
        enc.u64(session_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn session_clone(&mut self, session_id: u64) -> Result<(u64, Option<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_CLONE);
        enc.u64(session_id);
        let (body, mut fds) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let cloned_id = dec.u64()?;
        Ok((cloned_id, fds.drain(..).next()))
    }

    pub fn session_allow_pid(&mut self, session_id: u64, target_pid: i32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SESSION_ALLOW_PID);
        enc.u64(session_id);
        enc.i32(target_pid);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn mount(
        &mut self,
        session_id: u64,
        target: &str,
        subtype: &str,
        flags: u64,
        sync_init: bool,
    ) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_MOUNT);
        enc.u64(session_id);
        enc.str(target);
        enc.str(subtype);
        enc.u64(flags);
        enc.u8(u8::from(sync_init));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn umount(&mut self, target: &str, flags: i32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_UMOUNT);
        enc.str(target);
        enc.i32(flags);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn list_mounts(&mut self) -> Result<Vec<String>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_LIST_MOUNTS);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.str_list()
    }

    pub fn sync_init(&mut self, session_id: u64, timeout_ms: u32) -> Result<NegotiatedSession, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_SYNC_INIT);
        enc.u64(session_id);
        enc.u32(timeout_ms);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let major = dec.u32()?;
        let minor = dec.u32()?;
        let caps = abi::FuseCapabilities(dec.u64()?);
        let max_write = dec.u32()?;
        let max_readahead = dec.u32()?;
        let max_pages = dec.u16()?;
        let max_stack_depth = dec.u32()?;
        Ok(NegotiatedSession {
            major,
            minor,
            capabilities: caps,
            max_readahead,
            max_write,
            max_pages,
            time_gran: 1,
            max_stack_depth,
            request_timeout: 0,
            no_open_support: caps.contains(abi::FUSE_NO_OPEN_SUPPORT),
            no_opendir_support: caps.contains(abi::FUSE_NO_OPENDIR_SUPPORT),
            writeback_cache: caps.contains(abi::FUSE_WRITEBACK_CACHE),
            cache_symlinks: caps.contains(abi::FUSE_CACHE_SYMLINKS),
            do_readdirplus: caps.contains(abi::FUSE_DO_READDIRPLUS),
            readdirplus_auto: caps.contains(abi::FUSE_READDIRPLUS_AUTO),
            passthrough: caps.contains(abi::FUSE_PASSTHROUGH),
            passthrough_v2: minor >= 47 && caps.contains(abi::FUSE_PASSTHROUGH_V2),
            over_io_uring: caps.contains(abi::FUSE_OVER_IO_URING),
            uring_bufpool: minor >= 46 && caps.contains(abi::FUSE_HAS_IO_URING_BUFPOOL),
            uring_zero_copy: minor >= 46 && caps.contains(abi::FUSE_URING_ZERO_COPY),
            has_syncfs: minor >= 34 || caps.contains(abi::FUSE_HAS_SYNCFS),
            per_inode_no_open: minor >= 48 && caps.contains(abi::FUSE_PER_INODE_NO_OPEN),
            open_atomic: minor >= 48,
        })
    }

    pub fn dev_read(&mut self, session_id: u64, max_len: u32) -> Result<Vec<u8>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_DEV_READ);
        enc.u64(session_id);
        enc.u32(max_len);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.bytes()?.to_vec())
    }

    pub fn dev_write(&mut self, session_id: u64, data: &[u8]) -> Result<u32, i32> {
        self.dev_write_with_fd(session_id, data, None)
    }

    pub fn dev_write_with_fd(
        &mut self,
        session_id: u64,
        data: &[u8],
        backing_fd: Option<i32>,
    ) -> Result<u32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_DEV_WRITE);
        enc.u64(session_id);
        enc.bytes(data);
        let fd_slice: &[i32] = match backing_fd {
            Some(ref fd) => std::slice::from_ref(fd),
            None => &[],
        };
        let (body, _) = self.call(&enc.finish(), fd_slice)?;
        let mut dec = Decoder::new(&body);
        dec.u32()
    }

    /// Metadata-only `FUSE_RPC_BACKING_OPEN` (zero FDs sent or retained in broker).
    pub fn backing_open_meta(&mut self, session_id: u64, flags: u32) -> Result<i32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_OPEN);
        enc.u64(session_id);
        enc.u32(flags);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.i32()
    }

    /// Metadata-only `FUSE_RPC_BACKING_CREATE` (zero FDs sent or retained in broker).
    pub fn backing_create_meta(
        &mut self,
        session_id: u64,
        flags: u32,
        stack_depth: u32,
    ) -> Result<i32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_CREATE);
        enc.u64(session_id);
        enc.u32(flags);
        enc.u32(stack_depth);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.i32()
    }

    pub fn backing_close(&mut self, session_id: u64, backing_id: i32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_BACKING_CLOSE);
        enc.u64(session_id);
        enc.i32(backing_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn uring_cmd(
        &mut self,
        session_id: u64,
        cmd: abi::FuseIoUringCmd,
        qid: u16,
        commit_id: u64,
        flags: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
    ) -> Result<UringCmdReply, i32> {
        self.uring_cmd_with_fd(session_id, cmd, qid, commit_id, flags, header, payload, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn uring_cmd_with_fd(
        &mut self,
        session_id: u64,
        cmd: abi::FuseIoUringCmd,
        qid: u16,
        commit_id: u64,
        flags: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
        backing_fd: Option<i32>,
    ) -> Result<UringCmdReply, i32> {
        let mut hdr_bytes = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
        header.encode_into(&mut hdr_bytes);
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_URING_CMD);
        enc.u64(session_id);
        enc.u32(cmd as u32);
        enc.u16(qid);
        enc.u64(commit_id);
        enc.u64(flags);
        enc.bytes(&hdr_bytes);
        enc.bytes(payload);
        let fd_slice: &[i32] = match backing_fd {
            Some(ref fd) => std::slice::from_ref(fd),
            None => &[],
        };
        let (body, _) = self.call(&enc.finish(), fd_slice)?;
        let mut dec = Decoder::new(&body);
        let out_qid = dec.u16()?;
        let out_commit_id = dec.u64()?;
        let unique = dec.u64()?;
        let opcode = dec.u32()?;
        let out_hdr_bytes = dec.bytes()?;
        let out_payload = dec.bytes()?.to_vec();
        let out_header = abi::FuseUringReqHeader::decode(out_hdr_bytes)
            .map_err(|_| -linux_errno::EPROTO)?;
        Ok(UringCmdReply {
            qid: out_qid,
            commit_id: out_commit_id,
            unique,
            opcode,
            header: out_header,
            payload: out_payload,
        })
    }

    pub fn uring_commit_only(
        &mut self,
        session_id: u64,
        qid: u16,
        commit_id: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
    ) -> Result<(), i32> {
        self.uring_commit_only_with_fd(session_id, qid, commit_id, header, payload, None)
    }

    pub fn uring_commit_only_with_fd(
        &mut self,
        session_id: u64,
        qid: u16,
        commit_id: u64,
        header: &abi::FuseUringReqHeader,
        payload: &[u8],
        backing_fd: Option<i32>,
    ) -> Result<(), i32> {
        let mut hdr_bytes = Vec::with_capacity(abi::FuseUringReqHeader::SIZE);
        header.encode_into(&mut hdr_bytes);
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_URING_COMMIT_ONLY);
        enc.u64(session_id);
        enc.u16(qid);
        enc.u64(commit_id);
        enc.bytes(&hdr_bytes);
        enc.bytes(payload);
        let fd_slice: &[i32] = match backing_fd {
            Some(ref fd) => std::slice::from_ref(fd),
            None => &[],
        };
        let _ = self.call(&enc.finish(), fd_slice)?;
        Ok(())
    }

    pub fn metrics(&mut self, session_id: u64) -> Result<RoundTripSnapshot, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_METRICS);
        enc.u64(session_id);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(RoundTripSnapshot {
            total_daemon_requests: dec.u64()?,
            classic_requests: dec.u64()?,
            uring_requests: dec.u64()?,
            uring_register_calls: dec.u64()?,
            uring_commit_and_fetch_calls: dec.u64()?,
            uring_add_queue_calls: dec.u64()?,
            uring_zero_copy_ops: dec.u64()?,
            notifications_received: dec.u64()?,
            passthrough_ops: dec.u64()?,
            cache_hits: dec.u64()?,
            no_open_skips: dec.u64()?,
            open_atomic_calls: dec.u64()?,
            writeback_buffered_writes: dec.u64()?,
        })
    }

    pub fn vfs_resolve(&mut self, path: &str) -> Result<bool, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_RESOLVE);
        enc.str(path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.u8()? != 0)
    }

    pub fn vfs_stat(&mut self, path: &str, follow_symlinks: bool) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_STAT);
        enc.str(path);
        enc.u8(u8::from(follow_symlinks));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_open(
        &mut self,
        path: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> Result<VfsOpenReply, i32> {
        self.vfs_open_with_fd(path, flags, mode, umask)
            .map(|(reply, _)| reply)
    }

    pub fn vfs_open_with_fd(
        &mut self,
        path: &str,
        flags: u32,
        mode: u32,
        umask: u32,
    ) -> Result<(VfsOpenReply, Option<OwnedFd>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_OPEN);
        enc.str(path);
        enc.u32(flags);
        enc.u32(mode);
        enc.u32(umask);
        let (body, mut fds) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let handle_id = dec.u64()?;
        let is_dir = dec.u8()? != 0;
        let is_passthrough = dec.u8()? != 0;
        let attr = decode_attr(&mut dec)?;
        Ok((
            VfsOpenReply {
                handle_id,
                is_dir,
                is_passthrough,
                attr,
            },
            fds.drain(..).next(),
        ))
    }

    pub fn vfs_read(
        &mut self,
        handle_id: u64,
        offset: u64,
        size: u32,
        use_cursor: bool,
    ) -> Result<Vec<u8>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READ);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u32(size);
        enc.u8(u8::from(use_cursor));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        Ok(dec.bytes()?.to_vec())
    }

    pub fn vfs_write(
        &mut self,
        handle_id: u64,
        offset: u64,
        use_cursor: bool,
        data: &[u8],
    ) -> Result<u32, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_WRITE);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u8(u8::from(use_cursor));
        enc.bytes(data);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.u32()
    }

    pub fn vfs_lseek(&mut self, handle_id: u64, offset: i64, whence: u32) -> Result<u64, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_LSEEK);
        enc.u64(handle_id);
        enc.u64(offset as u64);
        enc.u32(whence);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.u64()
    }

    pub fn vfs_fstat(&mut self, handle_id: u64) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_FSTAT);
        enc.u64(handle_id);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_fsync(&mut self, handle_id: u64, datasync: bool) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_FSYNC);
        enc.u64(handle_id);
        enc.u8(u8::from(datasync));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_close(&mut self, handle_id: u64) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_CLOSE);
        enc.u64(handle_id);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_readdir(
        &mut self,
        handle_id: u64,
        offset: u64,
        max_bytes: u32,
        use_cursor: bool,
    ) -> Result<Vec<DirEntry>, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READDIR);
        enc.u64(handle_id);
        enc.u64(offset);
        enc.u32(max_bytes);
        enc.u8(u8::from(use_cursor));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let n = dec.u32()? as usize;
        // Minimum encoded DirEntry: u64 ino + u64 off + u32 type + u32 name_len = 24 bytes.
        if n > MAX_READDIR_ENTRIES || n > dec.remaining() / 24 {
            return Err(-linux_errno::EPROTO);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let ino = dec.u64()?;
            let off = dec.u64()?;
            let entry_type = dec.u32()?;
            let name = dec.str()?;
            out.push(DirEntry {
                ino,
                off,
                entry_type,
                name,
                attr: None,
            });
        }
        Ok(out)
    }

    pub fn vfs_mkdir(&mut self, path: &str, mode: u32, umask: u32) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_MKDIR);
        enc.str(path);
        enc.u32(mode);
        enc.u32(umask);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_unlink(&mut self, path: &str, is_rmdir: bool) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_UNLINK);
        enc.str(path);
        enc.u8(u8::from(is_rmdir));
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_rename(&mut self, old_path: &str, new_path: &str, flags: u32) -> Result<(), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_RENAME);
        enc.str(old_path);
        enc.str(new_path);
        enc.u32(flags);
        let _ = self.call(&enc.finish(), &[])?;
        Ok(())
    }

    pub fn vfs_symlink(&mut self, target: &str, link_path: &str) -> Result<FuseAttr, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_SYMLINK);
        enc.str(target);
        enc.str(link_path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        decode_attr(&mut dec)
    }

    pub fn vfs_readlink(&mut self, path: &str) -> Result<String, i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_READLINK);
        enc.str(path);
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        dec.str()
    }

    pub fn vfs_getxattr(
        &mut self,
        path: &str,
        name: &str,
        size: u32,
        follow_symlinks: bool,
    ) -> Result<(u32, Vec<u8>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_GETXATTR);
        enc.str(path);
        enc.str(name);
        enc.u32(size);
        enc.u8(u8::from(follow_symlinks));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let total = dec.u32()?;
        let data = dec.bytes()?.to_vec();
        Ok((total, data))
    }

    pub fn vfs_listxattr(
        &mut self,
        path: &str,
        size: u32,
        follow_symlinks: bool,
    ) -> Result<(u32, Vec<u8>), i32> {
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_LISTXATTR);
        enc.str(path);
        enc.u32(size);
        enc.u8(u8::from(follow_symlinks));
        let (body, _) = self.call(&enc.finish(), &[])?;
        let mut dec = Decoder::new(&body);
        let total = dec.u32()?;
        let data = dec.bytes()?.to_vec();
        Ok((total, data))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::sync::atomic::AtomicU64;

    static TEST_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn temp_sock(tag: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!(
            "wc-fuse-mgr-{tag}-{}-{}",
            std::process::id(),
            TEST_COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let sock = dir.join("mgr.sock.fuse");
        (dir, sock)
    }

    fn build_reply(unique: u64, error: i32, body: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(abi::FuseOutHeader::SIZE + body.len());
        abi::FuseOutHeader {
            len: (abi::FuseOutHeader::SIZE + body.len()) as u32,
            error,
            unique,
        }
        .encode_into(&mut out);
        out.extend_from_slice(body);
        out
    }

    fn init_out_748(caps: u64) -> Vec<u8> {
        let (flags, flags2) = abi::FuseCapabilities(caps).to_wire();
        abi::FuseInitOut {
            major: abi::FUSE_KERNEL_VERSION,
            minor: abi::FUSE_KERNEL_MINOR_VERSION,
            max_readahead: 128 * 1024,
            flags,
            max_background: 16,
            congestion_threshold: 12,
            max_write: 128 * 1024,
            time_gran: 1,
            max_pages: 32,
            map_alignment: 0,
            flags2,
            max_stack_depth: 2,
            request_timeout: 0,
            unused: [0; 11],
        }
        .to_bytes()
    }

    fn file_attr(ino: u64, size: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size,
            blocks: size.div_ceil(512),
            mode: 0o100644,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        }
    }

    fn dir_attr(ino: u64) -> FuseAttr {
        FuseAttr {
            ino,
            size: 4096,
            blocks: 8,
            mode: S_IFDIR | 0o755,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        }
    }

    fn read_stream_packet(rx: &mut UnixStream) -> io::Result<Vec<u8>> {
        let mut len_buf = [0u8; 4];
        rx.read_exact(&mut len_buf)?;
        let len = u32::from_le_bytes(len_buf) as usize;
        if len == 0 {
            return Err(io::Error::new(io::ErrorKind::ConnectionAborted, "aborted"));
        }
        let mut pkt = vec![0u8; len];
        rx.read_exact(&mut pkt)?;
        Ok(pkt)
    }

    #[test]
    fn multi_client_dev_fuse_init_passthrough_and_readdirplus_cache() {
        let (dir, sock) = temp_sock("multi-pt");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Backing host file for FUSE_PASSTHROUGH (0 round-trips on read/write!).
        let backing_path = dir.join("backing.bin");
        fs::write(&backing_path, b"hello passthrough world!").unwrap();
        let backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        // Daemon connects, opens `/dev/fuse` with stream fd, mounts `/mnt/fuse`.
        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());

        let backing_id = daemon_ctl.backing_open_meta(session_id, 0).unwrap();
        assert!(backing_id > 0);

        // Async mount queues FUSE_INIT without deadlocking the single-threaded daemon.
        daemon_ctl
            .mount(session_id, "/mnt/fuse", "fuse.test", 0, false)
            .unwrap();
        assert_eq!(daemon_ctl.list_mounts().unwrap(), vec!["/mnt/fuse"]);

        let sock_for_daemon = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_for_daemon).unwrap();
            let mut open_count = 0usize;
            let mut read_count = 0usize;
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_DO_READDIRPLUS
                            | abi::FUSE_READDIRPLUS_AUTO
                            | abi::FUSE_NO_OPENDIR_SUPPORT
                            | abi::FUSE_CACHE_SYMLINKS
                            | abi::FUSE_ABORT_ERROR;
                        let reply = build_reply(hdr.unique, 0, &init_out_748(caps));
                        wr.dev_write(session_id, &reply).unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = if hdr.nodeid == abi::FUSE_ROOT_ID {
                            dir_attr(abi::FUSE_ROOT_ID)
                        } else {
                            file_attr(hdr.nodeid, 24)
                        };
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Readdirplus) => {
                        let req = abi::FuseReadIn::decode(body).unwrap();
                        let mut dir_bytes = Vec::new();
                        if req.offset == 0 {
                            let entry = abi::FuseEntryOut {
                                nodeid: 2,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(2, 24),
                            };
                            abi::encode_direntplus_record(
                                &mut dir_bytes,
                                entry,
                                1,
                                8, // DT_REG
                                "hello.txt",
                            );
                        }
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &dir_bytes))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Open) => {
                        open_count += 1;
                        let out = abi::FuseOpenOut {
                            fh: 42,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id,
                        };
                        wr.dev_write_with_fd(
                            session_id,
                            &build_reply(hdr.unique, 0, &out.to_bytes()),
                            Some(backing_file.as_raw_fd()),
                        )
                        .unwrap();
                    }
                    Some(abi::FuseOpcode::Read) => {
                        read_count += 1;
                        wr.dev_write(
                            session_id,
                            &build_reply(hdr.unique, -linux_errno::EIO, &[]),
                        )
                        .unwrap();
                    }
                    Some(abi::FuseOpcode::Release) => {
                        wr.dev_write(session_id, &build_reply(hdr.unique, 0, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(session_id, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = wr.dev_write(
                            session_id,
                            &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                        );
                    }
                }
            }
            (open_count, read_count)
        });

        // Wait for INIT 7.45-7.48 negotiation.
        let neg = daemon_ctl.sync_init(session_id, 3000).unwrap();
        assert_eq!(neg.major, 7);
        assert_eq!(neg.minor, 48);
        assert!(neg.passthrough);
        assert!(neg.passthrough_v2);
        assert!(neg.readdirplus_auto);
        assert!(neg.no_opendir_support);

        // Separate client process #2 opens `/mnt/fuse`, runs READDIRPLUS, then opens & reads
        // `/mnt/fuse/hello.txt` via zero-roundtrip client-owned FUSE_PASSTHROUGH + cached lookup!
        let mut client2 = FuseBrokerClient::connect(&sock).unwrap();
        assert!(client2.vfs_resolve("/mnt/fuse/hello.txt").unwrap());
        assert!(!client2.vfs_resolve("/etc/passwd").unwrap());

        let dir_open = client2
            .vfs_open("/mnt/fuse", LINUX_O_DIRECTORY, 0, 0)
            .unwrap();
        assert!(dir_open.is_dir);
        let entries = client2
            .vfs_readdir(dir_open.handle_id, 0, 4096, true)
            .unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, "hello.txt");
        client2.vfs_close(dir_open.handle_id).unwrap();

        // Lookup of `/mnt/fuse/hello.txt` hits the READDIRPLUS dentry+attr cache (0 LOOKUPs!).
        let st = client2.vfs_stat("/mnt/fuse/hello.txt", true).unwrap();
        assert_eq!(st.ino, 2);
        assert_eq!(st.size, 24);

        let (f, client_fd) = client2
            .vfs_open_with_fd("/mnt/fuse/hello.txt", LINUX_O_RDWR, 0, 0)
            .unwrap();
        assert!(f.is_passthrough);
        let client_file = File::from(client_fd.expect("client must receive ephemeral backing fd"));

        // Direct positioned passthrough I/O on client_file: 0 FUSE_READ/WRITE ops AND 0 broker FDs!
        use std::os::unix::fs::FileExt;
        let mut data = [0u8; 24];
        assert_eq!(client_file.read_at(&mut data, 0).unwrap(), 24);
        assert_eq!(&data, b"hello passthrough world!");
        assert_eq!(client_file.write_at(b"HYPERLINUX!", 6).unwrap(), 11);
        let mut data2 = [0u8; 24];
        assert_eq!(client_file.read_at(&mut data2, 0).unwrap(), 24);
        assert_eq!(&data2, b"hello HYPERLINUX! world!");
        client_file.sync_data().unwrap();
        drop(client_file);
        client2.vfs_close(f.handle_id).unwrap();

        let snap = daemon_ctl.metrics(session_id).unwrap();
        assert!(snap.cache_hits >= 2);
        assert!(snap.no_open_skips >= 1);

        // Clean umount2.
        daemon_ctl.umount("/mnt/fuse", 0).unwrap();
        assert!(daemon_ctl.list_mounts().unwrap().is_empty());

        let (open_count, read_count) = daemon_thread.join().unwrap();
        assert_eq!(open_count, 1);
        assert_eq!(read_count, 0, "passthrough must perform 0 FUSE_READ round-trips");

        daemon_ctl.backing_close(session_id, backing_id).unwrap();
        daemon_ctl.session_close(session_id).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_over_io_uring_add_queue_register_and_commit_and_fetch() {
        let (dir, sock) = temp_sock("uring");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon_ctl.session_open(false).unwrap();
        daemon_ctl
            .mount(session_id, "/mnt/uring", "fuse.uring", 0, false)
            .unwrap();

        // Complete FUSE_INIT over classic channel advertising FUSE_OVER_IO_URING + NO_OPEN.
        let init_pkt = daemon_ctl.dev_read(session_id, 65536).unwrap();
        let init_hdr = abi::FuseInHeader::decode(&init_pkt[..abi::FuseInHeader::SIZE]).unwrap();
        assert_eq!(init_hdr.opcode, abi::FuseOpcode::Init as u32);
        let caps = abi::FUSE_INIT_EXT
            | abi::FUSE_OVER_IO_URING
            | abi::FUSE_NO_OPEN_SUPPORT
            | abi::FUSE_CACHE_SYMLINKS;
        daemon_ctl
            .dev_write(session_id, &build_reply(init_hdr.unique, 0, &init_out_748(caps)))
            .unwrap();
        let neg = daemon_ctl.sync_init(session_id, 3000).unwrap();
        assert!(neg.over_io_uring);
        assert!(neg.no_open_support);

        // Add queue 0 via FUSE_IO_URING_CMD_ADD_QUEUE.
        let add_reply = daemon_ctl
            .uring_cmd(
                session_id,
                abi::FuseIoUringCmd::AddQueue,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
            )
            .unwrap();
        assert_eq!(add_reply.qid, 0);

        // Spawn a FUSE_OVER_IO_URING worker loop using REGISTER then single-step COMMIT_AND_FETCH!
        let sock_worker = sock.clone();
        let worker = thread::spawn(move || {
            let mut c = FuseBrokerClient::connect(&sock_worker).unwrap();
            let mut reply = match c.uring_cmd(
                session_id,
                abi::FuseIoUringCmd::Register,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
            ) {
                Ok(r) => r,
                Err(_) => return,
            };

            loop {
                let mut hdr = abi::FuseUringReqHeader::default();
                let mut out_payload = Vec::new();
                match abi::FuseOpcode::from_u32(reply.opcode) {
                    Some(abi::FuseOpcode::Lookup) => {
                        let entry = abi::FuseEntryOut {
                            nodeid: 10,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: file_attr(10, 13),
                        };
                        let eb = entry.to_bytes();
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + eb.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = eb.len() as u32;
                        out_payload = eb;
                    }
                    Some(abi::FuseOpcode::Read) => {
                        let data = b"uring payload";
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + data.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = data.len() as u32;
                        out_payload = data.to_vec();
                    }
                    Some(abi::FuseOpcode::Readlink) => {
                        let target = b"/usr/bin/target";
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + target.len()) as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = target.len() as u32;
                        out_payload = target.to_vec();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: 0,
                            unique: reply.unique,
                        });
                        let _ = c.uring_commit_only(session_id, 0, reply.commit_id, &hdr, &[]);
                        return;
                    }
                    _ => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: -linux_errno::ENOSYS,
                            unique: reply.unique,
                        });
                    }
                }

                match c.uring_cmd(
                    session_id,
                    abi::FuseIoUringCmd::CommitAndFetch,
                    0,
                    reply.commit_id,
                    0,
                    &hdr,
                    &out_payload,
                ) {
                    Ok(next) => reply = next,
                    Err(_) => return,
                }
            }
        });

        // Wait until the worker's REGISTER reaches the transport so the first
        // VFS request is deterministically routed through the io_uring queue.
        let reg_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while daemon_ctl.metrics(session_id).unwrap().uring_register_calls == 0
            && std::time::Instant::now() < reg_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(10));

        // Client performs lookup + open (0 round-trips via NO_OPEN!) + read + readlink twice (2nd cached!).
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let f = client.vfs_open("/mnt/uring/data.txt", 0, 0, 0).unwrap();
        let data = client.vfs_read(f.handle_id, 0, 64, true).unwrap();
        assert_eq!(&data, b"uring payload");
        client.vfs_close(f.handle_id).unwrap();

        assert_eq!(
            client.vfs_readlink("/mnt/uring/data.txt").unwrap(),
            "/usr/bin/target"
        );
        assert_eq!(
            client.vfs_readlink("/mnt/uring/data.txt").unwrap(),
            "/usr/bin/target"
        );

        let snap = daemon_ctl.metrics(session_id).unwrap();
        assert!(snap.uring_requests >= 3);
        assert_eq!(snap.uring_add_queue_calls, 1);
        assert_eq!(snap.uring_register_calls, 1);
        assert!(snap.uring_commit_and_fetch_calls >= 3);
        assert!(snap.no_open_skips >= 1);
        assert!(snap.cache_hits >= 2);

        daemon_ctl.umount("/mnt/uring", MNT_DETACH).unwrap();
        worker.join().unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn daemon_crash_disconnect_wakes_blocked_vfs_client_with_enotconn() {
        let (dir, sock) = temp_sock("crash");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut daemon = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon.session_open(false).unwrap();
        daemon
            .mount(session_id, "/mnt/crash", "fuse.crash", 0, false)
            .unwrap();

        // Complete INIT so VFS calls proceed to daemon.
        let init_pkt = daemon.dev_read(session_id, 65536).unwrap();
        let init_hdr = abi::FuseInHeader::decode(&init_pkt[..abi::FuseInHeader::SIZE]).unwrap();
        daemon
            .dev_write(
                session_id,
                &build_reply(init_hdr.unique, 0, &init_out_748(abi::FUSE_INIT_EXT)),
            )
            .unwrap();
        daemon.sync_init(session_id, 3000).unwrap();

        // Client starts a stat() that blocks waiting on the daemon.
        let sock_client = sock.clone();
        let waiter = thread::spawn(move || {
            let mut client = FuseBrokerClient::connect(&sock_client).unwrap();
            client.vfs_stat("/mnt/crash/never_replied", true)
        });

        // Give client a moment to enqueue the LOOKUP request.
        thread::sleep(Duration::from_millis(50));

        // Simulate daemon crash (SIGKILL): simply drop its connection without closing/unmounting!
        drop(daemon);

        // Blocked client MUST wake up promptly with -ENOTCONN, never deadlock!
        let err = waiter.join().unwrap().unwrap_err();
        assert_eq!(err, -linux_errno::ENOTCONN);

        // Mountpoint is automatically cleaned up after daemon crash.
        let mut probe = FuseBrokerClient::connect(&sock).unwrap();
        assert!(probe.list_mounts().unwrap().is_empty());

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn namespace_mutations_and_backing_create_stack_depth_enforced() {
        let (dir, sock) = temp_sock("ns-ops");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let backing_path = dir.join("ptv2.bin");
        fs::write(&backing_path, b"v2").unwrap();
        let backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, _) = daemon_ctl.session_open(false).unwrap();
        daemon_ctl
            .mount(session_id, "/mnt/ns", "fuse.ns", 0, false)
            .unwrap();

        // Backing create respects max_stack_depth (default 2): depth 2 ok, depth 3 -> ELOOP.
        let bid = daemon_ctl.backing_create_meta(session_id, 0, 2).unwrap();
        assert!(bid > 0);
        let err = daemon_ctl
            .backing_create_meta(session_id, 0, 3)
            .unwrap_err();
        assert_eq!(err, -linux_errno::ELOOP);
        daemon_ctl.backing_close(session_id, bid).unwrap();
        drop(backing_file);

        // Session clone increments refcount and preserves mount until all clones close.
        let (cloned_id, _) = daemon_ctl.session_clone(session_id).unwrap();
        assert_eq!(cloned_id, session_id);
        daemon_ctl.session_close(cloned_id).unwrap();
        assert_eq!(daemon_ctl.list_mounts().unwrap(), vec!["/mnt/ns"]);

        let sock_d = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut d = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = d.dev_read(session_id, 65536) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_CACHE_SYMLINKS;
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &init_out_748(caps)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: dir_attr(hdr.nodeid),
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Mkdir) => {
                        let out = abi::FuseEntryOut {
                            nodeid: 20,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: dir_attr(20),
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Symlink) => {
                        let out = abi::FuseEntryOut {
                            nodeid: 21,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: FuseAttr {
                                ino: 21,
                                mode: 0o120777,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Rename2 | abi::FuseOpcode::Rename | abi::FuseOpcode::Unlink | abi::FuseOpcode::Rmdir) => {
                        d.dev_write(session_id, &build_reply(hdr.unique, 0, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = d.dev_write(session_id, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = d.dev_write(
                            session_id,
                            &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                        );
                    }
                }
            }
        });

        daemon_ctl.sync_init(session_id, 3000).unwrap();
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let d_attr = client.vfs_mkdir("/mnt/ns/sub", 0o755, 0o022).unwrap();
        assert_eq!(d_attr.ino, 20);
        let l_attr = client.vfs_symlink("/bin/sh", "/mnt/ns/link").unwrap();
        assert_eq!(l_attr.ino, 21);
        // Symlink target is cached by FUSE_SYMLINK -> 0 READLINK round-trips!
        assert_eq!(client.vfs_readlink("/mnt/ns/link").unwrap(), "/bin/sh");
        client.vfs_rename("/mnt/ns/link", "/mnt/ns/link2", 0).unwrap();
        client.vfs_unlink("/mnt/ns/link2", false).unwrap();
        client.vfs_unlink("/mnt/ns/sub", true).unwrap();

        daemon_ctl.umount("/mnt/ns", 0).unwrap();
        daemon_thread.join().unwrap();
        daemon_ctl.session_close(session_id).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passthrough_open_transfers_backing_fd_and_supports_symlinks_xattrs_and_cross_mount() {
        let (dir, sock) = temp_sock("wave93-full");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let sys_backing_path = dir.join("toybox.bin");
        fs::write(&sys_backing_path, b"TOYBOX_ELF_PAYLOAD").unwrap();
        let sys_backing = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&sys_backing_path)
            .unwrap();

        let vend_backing_path = dir.join("vendor_hal.so");
        fs::write(&vend_backing_path, b"VENDOR_HAL_BYTES").unwrap();
        let vend_backing = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&vend_backing_path)
            .unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sys_sid, sys_rx) = daemon_ctl.session_open(true).unwrap();
        let (vend_sid, vend_rx) = daemon_ctl.session_open(true).unwrap();
        let mut sys_stream = UnixStream::from(sys_rx.unwrap());
        let mut vend_stream = UnixStream::from(vend_rx.unwrap());

        let sys_bid = daemon_ctl.backing_open_meta(sys_sid, 0).unwrap();
        let vend_bid = daemon_ctl.backing_open_meta(vend_sid, 0).unwrap();

        daemon_ctl
            .mount(sys_sid, "/system", "fuse.system", 0, false)
            .unwrap();
        daemon_ctl
            .mount(vend_sid, "/vendor", "fuse.vendor", 0, false)
            .unwrap();

        let link_attr = |ino: u64| FuseAttr {
            ino,
            size: 16,
            mode: S_IFLNK | 0o777,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        };

        // /system daemon:
        //   /bin/toybox (ino 10, passthrough, xattr security.selinux & user.role)
        //   /bin/sh (ino 11, symlink -> "/system/bin/toybox")
        //   /bin/hal (ino 12, symlink -> "/vendor/lib/hal.so")
        //   /bin/loop_a (ino 13, symlink -> "/vendor/lib/loop_b")
        let sock_sys = sock.clone();
        let sys_thread = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_sys).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut sys_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_CACHE_SYMLINKS;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = match hdr.nodeid {
                            abi::FUSE_ROOT_ID | 2 => dir_attr(hdr.nodeid),
                            10 => file_attr(10, 18),
                            11..=13 => link_attr(hdr.nodeid),
                            _ => return,
                        };
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let entry = match (hdr.nodeid, name) {
                            (abi::FUSE_ROOT_ID, "bin") => Some((2, dir_attr(2))),
                            (2, "toybox") => Some((10, file_attr(10, 18))),
                            (2, "sh") => Some((11, link_attr(11))),
                            (2, "hal") => Some((12, link_attr(12))),
                            (2, "loop_a") => Some((13, link_attr(13))),
                            _ => None,
                        };
                        match entry {
                            Some((ino, attr)) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Readlink) => {
                        let target: &[u8] = match hdr.nodeid {
                            11 => b"/system/bin/toybox",
                            12 => b"/vendor/lib/hal.so",
                            13 => b"/vendor/lib/loop_b",
                            _ => b"",
                        };
                        if target.is_empty() {
                            build_reply(hdr.unique, -linux_errno::EINVAL, &[])
                        } else {
                            build_reply(hdr.unique, 0, target)
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        let out = abi::FuseOpenOut {
                            fh: 100,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: sys_bid,
                        };
                        if wr
                            .dev_write_with_fd(
                                sys_sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(sys_backing.as_raw_fd()),
                            )
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Some(abi::FuseOpcode::Getxattr) => {
                        let req = abi::FuseGetxattrIn::decode(body).unwrap();
                        let name = std::str::from_utf8(&body[abi::FuseGetxattrIn::SIZE..])
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let val: Option<&[u8]> = match (hdr.nodeid, name) {
                            (10, "security.selinux") => Some(b"u:object_r:toolbox_exec:s0\0"),
                            (11, "security.selinux") => Some(b"u:object_r:sh_symlink:s0\0"),
                            _ => None,
                        };
                        match val {
                            Some(v) if req.size == 0 => {
                                let mut b = Vec::new();
                                abi::FuseGetxattrOut {
                                    size: v.len() as u32,
                                    padding: 0,
                                }
                                .encode_into(&mut b);
                                build_reply(hdr.unique, 0, &b)
                            }
                            Some(v) if (req.size as usize) < v.len() => {
                                build_reply(hdr.unique, -linux_errno::ERANGE, &[])
                            }
                            Some(v) => build_reply(hdr.unique, 0, v),
                            None => build_reply(hdr.unique, -linux_errno::ENODATA, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Listxattr) => {
                        let req = abi::FuseGetxattrIn::decode(body).unwrap();
                        let list = b"security.selinux\0";
                        if req.size == 0 {
                            let mut b = Vec::new();
                            abi::FuseGetxattrOut {
                                size: list.len() as u32,
                                padding: 0,
                            }
                            .encode_into(&mut b);
                            build_reply(hdr.unique, 0, &b)
                        } else if (req.size as usize) < list.len() {
                            build_reply(hdr.unique, -linux_errno::ERANGE, &[])
                        } else {
                            build_reply(hdr.unique, 0, list)
                        }
                    }
                    Some(abi::FuseOpcode::Release) => build_reply(hdr.unique, 0, &[]),
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sys_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sys_sid, &reply).is_err() {
                    break;
                }
            }
        });

        // /vendor daemon:
        //   /lib/hal.so (ino 20, passthrough)
        //   /lib/loop_b (ino 21, symlink -> "/system/bin/loop_a")
        let sock_vend = sock.clone();
        let vend_thread = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_vend).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut vend_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2
                            | abi::FUSE_CACHE_SYMLINKS;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let entry = match (hdr.nodeid, name) {
                            (abi::FUSE_ROOT_ID, "lib") => Some((2, dir_attr(2))),
                            (2, "hal.so") => Some((20, file_attr(20, 16))),
                            (2, "loop_b") => Some((21, link_attr(21))),
                            _ => None,
                        };
                        match entry {
                            Some((ino, attr)) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Readlink) => match hdr.nodeid {
                        21 => build_reply(hdr.unique, 0, b"/system/bin/loop_a"),
                        _ => build_reply(hdr.unique, -linux_errno::EINVAL, &[]),
                    },
                    Some(abi::FuseOpcode::Open) => {
                        let out = abi::FuseOpenOut {
                            fh: 200,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: vend_bid,
                        };
                        if wr
                            .dev_write_with_fd(
                                vend_sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(vend_backing.as_raw_fd()),
                            )
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Some(abi::FuseOpcode::Release) => build_reply(hdr.unique, 0, &[]),
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(vend_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(vend_sid, &reply).is_err() {
                    break;
                }
            }
        });

        daemon_ctl.sync_init(sys_sid, 3000).unwrap();
        daemon_ctl.sync_init(vend_sid, 3000).unwrap();

        let mut client = FuseBrokerClient::connect(&sock).unwrap();

        // 1. Submount absolute symlink (/system/bin/sh -> /system/bin/toybox) + SCM_RIGHTS backing fd.
        assert_eq!(client.vfs_readlink("/system/bin/sh").unwrap(), "/system/bin/toybox");
        let lstat = client.vfs_stat("/system/bin/sh", false).unwrap();
        assert_eq!(lstat.mode & S_IFMT, S_IFLNK);
        let stat = client.vfs_stat("/system/bin/sh", true).unwrap();
        assert_eq!(stat.ino, 10);
        assert_eq!(stat.size, 18);

        // O_NOFOLLOW on symlink returns -ELOOP (Linux ABI -40).
        assert_eq!(
            client
                .vfs_open_with_fd("/system/bin/sh", LINUX_O_NOFOLLOW, 0, 0)
                .unwrap_err(),
            -40
        );
        assert_eq!(
            client
                .vfs_open_with_fd("/system/bin/sh", LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW, 0, 0)
                .unwrap_err(),
            -40
        );

        let (reply, backing_fd) = client
            .vfs_open_with_fd("/system/bin/sh", 0, 0, 0)
            .unwrap();
        assert!(reply.is_passthrough);
        let mut host_file = File::from(backing_fd.expect("SCM_RIGHTS backing fd must be returned"));
        let mut content = Vec::new();
        host_file.read_to_end(&mut content).unwrap();
        assert_eq!(content, b"TOYBOX_ELF_PAYLOAD");
        client.vfs_close(reply.handle_id).unwrap();

        // 2. Cross-mount absolute symlink (/system/bin/hal -> /vendor/lib/hal.so) opens on /vendor!
        let (v_reply, v_fd) = client
            .vfs_open_with_fd("/system/bin/hal", 0, 0, 0)
            .unwrap();
        assert!(v_reply.is_passthrough);
        assert_eq!(v_reply.attr.ino, 20);
        let mut vend_file = File::from(v_fd.expect("cross-mount SCM_RIGHTS fd must be returned"));
        let mut vend_content = Vec::new();
        vend_file.read_to_end(&mut vend_content).unwrap();
        assert_eq!(vend_content, b"VENDOR_HAL_BYTES");
        client.vfs_close(v_reply.handle_id).unwrap();

        // 3. Cross-mount symlink loop terminates with -ELOOP (Linux ABI -40).
        assert_eq!(
            client.vfs_stat("/system/bin/loop_a", true).unwrap_err(),
            -40
        );

        // 4. getxattr / listxattr (follow_symlinks = true vs false, size == 0, ERANGE).
        let (sz, _) = client
            .vfs_getxattr("/system/bin/sh", "security.selinux", 0, true)
            .unwrap();
        assert_eq!(sz as usize, b"u:object_r:toolbox_exec:s0\0".len());
        let (_, val_follow) = client
            .vfs_getxattr("/system/bin/sh", "security.selinux", sz, true)
            .unwrap();
        assert_eq!(val_follow, b"u:object_r:toolbox_exec:s0\0");
        let (_, val_nofollow) = client
            .vfs_getxattr("/system/bin/sh", "security.selinux", 64, false)
            .unwrap();
        assert_eq!(val_nofollow, b"u:object_r:sh_symlink:s0\0");
        assert_eq!(
            client
                .vfs_getxattr("/system/bin/sh", "security.selinux", 4, true)
                .unwrap_err(),
            -linux_errno::ERANGE
        );
        let (lsz, _) = client.vfs_listxattr("/system/bin/sh", 0, true).unwrap();
        let (_, lbytes) = client.vfs_listxattr("/system/bin/sh", lsz, true).unwrap();
        assert_eq!(lbytes, b"security.selinux\0");

        daemon_ctl.umount("/system", 0).unwrap();
        daemon_ctl.umount("/vendor", 0).unwrap();
        sys_thread.join().unwrap();
        vend_thread.join().unwrap();
        daemon_ctl.backing_close(sys_sid, sys_bid).unwrap();
        daemon_ctl.backing_close(vend_sid, vend_bid).unwrap();
        daemon_ctl.session_close(sys_sid).unwrap();
        daemon_ctl.session_close(vend_sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wire_errnos_match_linux_abi_and_translate_host_io_errors() {
        // Explicit Linux ABI errno values (invariant across Linux & macOS hosts).
        assert_eq!(linux_errno::EAGAIN, 11);
        assert_eq!(linux_errno::EDEADLK, 35);
        assert_eq!(linux_errno::ENAMETOOLONG, 36);
        assert_eq!(linux_errno::ENOSYS, 38);
        assert_eq!(linux_errno::ENOTEMPTY, 39);
        assert_eq!(linux_errno::ELOOP, 40);
        assert_eq!(linux_errno::ENODATA, 61);
        assert_eq!(linux_errno::EPROTO, 71);
        assert_eq!(linux_errno::EOVERFLOW, 75);
        assert_eq!(linux_errno::EOPNOTSUPP, 95);
        assert_eq!(linux_errno::ENOTCONN, 107);
        assert_eq!(linux_errno::ESTALE, 116);

        // Host -> Linux translation covers every diverging Darwin/Linux errno.
        assert_eq!(host_errno_to_linux(libc::ELOOP), 40);
        assert_eq!(host_errno_to_linux(libc::ENOSYS), 38);
        assert_eq!(host_errno_to_linux(libc::ENOTEMPTY), 39);
        assert_eq!(host_errno_to_linux(libc::ENODATA), 61);
        assert_eq!(host_errno_to_linux(libc::EPROTO), 71);
        assert_eq!(host_errno_to_linux(libc::EOVERFLOW), 75);
        assert_eq!(host_errno_to_linux(libc::ENOTCONN), 107);
        assert_eq!(host_errno_to_linux(libc::ENAMETOOLONG), 36);
        assert_eq!(host_errno_to_linux(libc::EAGAIN), 11);
        assert_eq!(host_errno_to_linux(libc::EDEADLK), 35);
        assert_eq!(host_errno_to_linux(libc::EOPNOTSUPP), 95);
        assert_eq!(host_errno_to_linux(libc::ESTALE), 116);

        // FuseError::Io translates raw host OS errnos onto the Linux wire.
        assert_eq!(
            fuse_error_to_wire(FuseError::Io {
                errno: libc::ELOOP,
                message: "loop".into(),
            }),
            -40
        );
        assert_eq!(
            fuse_error_to_wire(FuseError::Io {
                errno: libc::ENOSYS,
                message: "nosys".into(),
            }),
            -38
        );
        assert_eq!(
            fuse_error_to_wire(FuseError::Io {
                errno: libc::ENOTCONN,
                message: "notconn".into(),
            }),
            -107
        );
        assert_eq!(
            fuse_error_to_wire(FuseError::Io {
                errno: libc::EOVERFLOW,
                message: "overflow".into(),
            }),
            -75
        );

        // Unknown RPC opcode over the wire returns exact Linux -ENOSYS (-38).
        let (dir, sock) = temp_sock("wire-enosys");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let mut enc = Encoder::new();
        enc.u16(0xFFFF);
        assert_eq!(client.call(&enc.finish(), &[]).unwrap_err(), -38);
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn passthrough_lseek_keeps_independent_per_handle_cursors_and_validates_whence() {
        use std::io::{Seek, SeekFrom};

        let (dir, sock) = temp_sock("pt-lseek");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let backing_path = dir.join("shared.bin");
        fs::write(&backing_path, b"0123456789abcdef").unwrap();
        let mut backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (session_id, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());

        let backing_id = daemon_ctl.backing_open_meta(session_id, 0).unwrap();
        daemon_ctl
            .mount(session_id, "/mnt/pt", "fuse.pt", 0, false)
            .unwrap();

        let daemon_backing = backing_file.try_clone().unwrap();
        let sock_d = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            let mut next_fh = 100u64;
            let mut read_or_write_rpcs = 0usize;
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps =
                            abi::FUSE_INIT_EXT | abi::FUSE_PASSTHROUGH | abi::FUSE_PASSTHROUGH_V2;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let len = daemon_backing.metadata().map(|m| m.len()).unwrap_or(16);
                        let out = abi::FuseAttrOut {
                            attr_valid: 0,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: file_attr(hdr.nodeid, len),
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if hdr.nodeid == abi::FUSE_ROOT_ID && name == "data.bin" {
                            let out = abi::FuseEntryOut {
                                nodeid: 2,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 0,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(2, 16),
                            };
                            build_reply(hdr.unique, 0, &out.to_bytes())
                        } else {
                            build_reply(hdr.unique, -linux_errno::ENOENT, &[])
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        next_fh += 1;
                        let out = abi::FuseOpenOut {
                            fh: next_fh,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id,
                        };
                        if wr
                            .dev_write_with_fd(
                                session_id,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(daemon_backing.as_raw_fd()),
                            )
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Some(abi::FuseOpcode::Lseek) => {
                        let req = abi::FuseLseekIn::decode(body).unwrap();
                        let len = daemon_backing.metadata().map(|m| m.len()).unwrap_or(16);
                        let off = req.offset as i64;
                        match req.whence {
                            passthrough::SEEK_DATA if off >= 0 && (off as u64) < len => {
                                let out = abi::FuseLseekOut { offset: off as u64 };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            passthrough::SEEK_HOLE if off >= 0 && (off as u64) < len => {
                                let out = abi::FuseLseekOut { offset: len };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            passthrough::SEEK_DATA | passthrough::SEEK_HOLE => {
                                build_reply(hdr.unique, -linux_errno::ENXIO, &[])
                            }
                            _ => build_reply(hdr.unique, -linux_errno::EINVAL, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Read | abi::FuseOpcode::Write) => {
                        read_or_write_rpcs += 1;
                        build_reply(hdr.unique, -linux_errno::EIO, &[])
                    }
                    Some(abi::FuseOpcode::Release) => build_reply(hdr.unique, 0, &[]),
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(session_id, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(session_id, &reply).is_err() {
                    break;
                }
            }
            read_or_write_rpcs
        });

        daemon_ctl.sync_init(session_id, 3000).unwrap();

        use std::os::unix::fs::FileExt;
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let (open1, fd1) = client
            .vfs_open_with_fd("/mnt/pt/data.bin", LINUX_O_RDWR, 0, 0)
            .unwrap();
        let (open2, fd2) = client
            .vfs_open_with_fd("/mnt/pt/data.bin", LINUX_O_RDWR, 0, 0)
            .unwrap();
        assert!(open1.is_passthrough);
        assert!(open2.is_passthrough);
        assert_ne!(open1.handle_id, open2.handle_id);
        let file1 = File::from(fd1.expect("open1 must receive ephemeral backing fd"));
        let file2 = File::from(fd2.expect("open2 must receive ephemeral backing fd"));

        // Direct positioned read on Open #1 reads all 16 bytes without touching shared OFD offset.
        let mut buf1 = [0u8; 16];
        assert_eq!(file1.read_at(&mut buf1, 0).unwrap(), 16);
        assert_eq!(&buf1, b"0123456789abcdef");

        // Even if the underlying host fd's shared kernel offset is pushed to EOF
        // (e.g. via a dup'd fd), Open #2's positioned read & cursor stay completely independent!
        backing_file.seek(SeekFrom::End(0)).unwrap();
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 0, passthrough::SEEK_CUR).unwrap(),
            0
        );
        let mut buf2 = [0u8; 16];
        assert_eq!(file2.read_at(&mut buf2, 0).unwrap(), 16);
        assert_eq!(&buf2, b"0123456789abcdef");

        // Broker SEEK_SET / SEEK_CUR / SEEK_END validation on Open #2.
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 5, passthrough::SEEK_SET).unwrap(),
            5
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 1, passthrough::SEEK_CUR).unwrap(),
            6
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 4, passthrough::SEEK_CUR).unwrap(),
            10
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 0, passthrough::SEEK_END).unwrap(),
            16
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, -4, passthrough::SEEK_END).unwrap(),
            12
        );

        // Direct positioned passthrough write on Open #1 grows file to 19 bytes;
        // SEEK_END on Open #2 sees live size 19 while 0 FUSE_READ/FUSE_WRITE RPCs occurred!
        assert_eq!(file1.write_at(b"XYZ", 16).unwrap(), 3);
        assert_eq!(file2.metadata().unwrap().len(), 19);
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 0, passthrough::SEEK_END).unwrap(),
            19
        );

        // SEEK_DATA / SEEK_HOLE delegate cleanly and report ENXIO past EOF.
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 4, passthrough::SEEK_DATA).unwrap(),
            4
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 4, passthrough::SEEK_HOLE).unwrap(),
            19
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 100, passthrough::SEEK_DATA).unwrap_err(),
            -linux_errno::ENXIO
        );

        // Negative target -> -EINVAL (-22), overflow -> -EOVERFLOW (-75), unknown whence -> -EINVAL (-22).
        assert_eq!(
            client.vfs_lseek(open2.handle_id, -1, passthrough::SEEK_SET).unwrap_err(),
            -22
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, -100, passthrough::SEEK_CUR).unwrap_err(),
            -22
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, -100, passthrough::SEEK_END).unwrap_err(),
            -22
        );
        assert_eq!(
            client.vfs_lseek(open2.handle_id, 10, passthrough::SEEK_SET).unwrap(),
            10
        );
        assert_eq!(
            client
                .vfs_lseek(open2.handle_id, i64::MAX, passthrough::SEEK_CUR)
                .unwrap_err(),
            -75
        );
        assert_eq!(
            client
                .vfs_lseek(open2.handle_id, i64::MAX, passthrough::SEEK_END)
                .unwrap_err(),
            -75
        );
        assert_eq!(client.vfs_lseek(open2.handle_id, 0, 5).unwrap_err(), -22);
        assert_eq!(client.vfs_lseek(open2.handle_id, 0, 99).unwrap_err(), -22);

        // Positioned pread/pwrite never disturbed the host File's kernel seek offset (still 16).
        assert_eq!(backing_file.stream_position().unwrap(), 16);
        drop(file1);
        drop(file2);

        client.vfs_close(open1.handle_id).unwrap();
        client.vfs_close(open2.handle_id).unwrap();
        daemon_ctl.umount("/mnt/pt", 0).unwrap();
        assert_eq!(daemon_thread.join().unwrap(), 0);
        daemon_ctl.backing_close(session_id, backing_id).unwrap();
        daemon_ctl.session_close(session_id).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn umount_succeeds_when_fast_exit_daemon_closes_session_on_destroy() {
        let (dir, sock) = temp_sock("fast-exit-umount");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Exercise both fast-exit patterns across multiple rounds to catch any timing race:
        // - reply_before_close = true: daemon replies 0 to FUSE_DESTROY then immediately closes session.
        // - reply_before_close = false: daemon immediately drops `/dev/fuse` upon seeing FUSE_DESTROY.
        for (round, reply_before_close) in [true, false, true, false, true].into_iter().enumerate() {
            let mountpoint = format!("/mnt/fast-{round}");
            let destroy_seen = Arc::new(AtomicBool::new(false));
            let destroy_seen_d = Arc::clone(&destroy_seen);
            let sock_d = sock.clone();
            let mp_d = mountpoint.clone();

            let (ready_tx, ready_rx) = mpsc::sync_channel::<()>(1);
            let daemon = thread::spawn(move || {
                let mut ctl = FuseBrokerClient::connect(&sock_d).unwrap();
                let (sid, rx_fd) = ctl.session_open(true).unwrap();
                let mut rx_stream = UnixStream::from(rx_fd.unwrap());
                ctl.mount(sid, &mp_d, "fuse.fast", 0, false).unwrap();

                let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
                while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                    let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                    match abi::FuseOpcode::from_u32(hdr.opcode) {
                        Some(abi::FuseOpcode::Init) => {
                            wr.dev_write(
                                sid,
                                &build_reply(hdr.unique, 0, &init_out_748(abi::FUSE_INIT_EXT)),
                            )
                            .unwrap();
                            ctl.sync_init(sid, 3000).unwrap();
                            let _ = ready_tx.send(());
                        }
                        Some(abi::FuseOpcode::Destroy) => {
                            destroy_seen_d.store(true, Ordering::Release);
                            if reply_before_close {
                                let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                                let _ = ctl.session_close(sid);
                            }
                            // Drop both connections immediately so handle_client triggers
                            // release_session() before umount_target finishes draining.
                            break;
                        }
                        _ => {
                            let _ = wr.dev_write(
                                sid,
                                &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                            );
                        }
                    }
                }
            });

            ready_rx
                .recv_timeout(Duration::from_secs(3))
                .expect("daemon must complete FUSE_INIT");

            let mut client = FuseBrokerClient::connect(&sock).unwrap();
            // Wait until mount is visible and initialized.
            assert_eq!(client.list_mounts().unwrap(), vec![mountpoint.clone()]);

            // Clean umount MUST return Ok(()) even when daemon exits and calls release_session()
            // in < 1ms upon receiving FUSE_DESTROY.
            client.umount(&mountpoint, 0).unwrap();
            daemon.join().unwrap();

            assert!(
                destroy_seen.load(Ordering::Acquire),
                "FUSE_DESTROY must be delivered before closing"
            );
            assert!(client.list_mounts().unwrap().is_empty());

            // Second umount on the now-unmounted path MUST fail with -ENOENT (-2).
            assert_eq!(client.umount(&mountpoint, 0).unwrap_err(), -linux_errno::ENOENT);
        }

        // Unmounting a path that was never mounted returns -ENOENT (-2).
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(
            client.umount("/mnt/never-mounted", 0).unwrap_err(),
            -linux_errno::ENOENT
        );

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn opath_nofollow_opens_symlink_without_fuse_open_and_enforces_ebadf() {
        let (dir, sock) = temp_sock("opath-symlink");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let backing_path = dir.join("libtest.so");
        fs::write(&backing_path, b"\x7fELF_FAKE_SO_BYTES").unwrap();
        let backing_file = File::open(&backing_path).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());
        let bid = daemon_ctl.backing_open_meta(sid, 0).unwrap();
        daemon_ctl
            .mount(sid, "/system", "fuse.opath", 0, false)
            .unwrap();

        let open_calls = Arc::new(AtomicUsize::new(0));
        let opendir_calls = Arc::new(AtomicUsize::new(0));
        let release_calls = Arc::new(AtomicUsize::new(0));
        let releasedir_calls = Arc::new(AtomicUsize::new(0));
        let open_calls_d = Arc::clone(&open_calls);
        let opendir_calls_d = Arc::clone(&opendir_calls);
        let release_calls_d = Arc::clone(&release_calls);
        let releasedir_calls_d = Arc::clone(&releasedir_calls);

        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            let link_attr = |ino: u64| FuseAttr {
                ino,
                size: 10,
                blocks: 0,
                mode: S_IFLNK | 0o777,
                nlink: 1,
                blksize: 4096,
                ..Default::default()
            };
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps =
                            abi::FUSE_INIT_EXT | abi::FUSE_PASSTHROUGH | abi::FUSE_PASSTHROUGH_V2;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let entry = match (hdr.nodeid, name) {
                            (abi::FUSE_ROOT_ID, "lib64") => Some((2, dir_attr(2))),
                            (2, "libtest.so") => Some((10, file_attr(10, 18))),
                            (2, "libtest.link") => Some((11, link_attr(11))),
                            _ => None,
                        };
                        match entry {
                            Some((ino, attr)) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = match hdr.nodeid {
                            abi::FUSE_ROOT_ID => Some(dir_attr(abi::FUSE_ROOT_ID)),
                            2 => Some(dir_attr(2)),
                            10 => Some(file_attr(10, 18)),
                            11 => Some(link_attr(11)),
                            _ => None,
                        };
                        match attr {
                            Some(attr) => {
                                let out = abi::FuseAttrOut {
                                    attr_valid: 60,
                                    attr_valid_nsec: 0,
                                    dummy: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Readlink) => match hdr.nodeid {
                        11 => build_reply(hdr.unique, 0, b"libtest.so"),
                        _ => build_reply(hdr.unique, -linux_errno::EINVAL, &[]),
                    },
                    Some(abi::FuseOpcode::Open) => {
                        open_calls_d.fetch_add(1, Ordering::Relaxed);
                        let out = abi::FuseOpenOut {
                            fh: 500,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: bid,
                        };
                        if wr
                            .dev_write_with_fd(
                                sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(backing_file.as_raw_fd()),
                            )
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Some(abi::FuseOpcode::Opendir) => {
                        opendir_calls_d.fetch_add(1, Ordering::Relaxed);
                        let out = abi::FuseOpenOut {
                            fh: 600,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Release) => {
                        release_calls_d.fetch_add(1, Ordering::Relaxed);
                        build_reply(hdr.unique, 0, &[])
                    }
                    Some(abi::FuseOpcode::Releasedir) => {
                        releasedir_calls_d.fetch_add(1, Ordering::Relaxed);
                        build_reply(hdr.unique, 0, &[])
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sid, &reply).is_err() {
                    break;
                }
            }
        });

        daemon_ctl.sync_init(sid, 3000).unwrap();
        let mut client = FuseBrokerClient::connect(&sock).unwrap();

        // Non-O_PATH O_NOFOLLOW on symlink still fails with -ELOOP (-40).
        assert_eq!(
            client
                .vfs_open_with_fd("/system/lib64/libtest.link", LINUX_O_NOFOLLOW, 0, 0)
                .unwrap_err(),
            -linux_errno::ELOOP
        );

        // O_PATH | O_NOFOLLOW on symlink succeeds without FUSE_OPEN and returns S_IFLNK.
        let (sym_reply, sym_fd) = client
            .vfs_open_with_fd(
                "/system/lib64/libtest.link",
                LINUX_O_PATH | LINUX_O_NOFOLLOW,
                0,
                0,
            )
            .unwrap();
        assert!(!sym_reply.is_dir);
        assert!(!sym_reply.is_passthrough);
        assert!(sym_fd.is_none());
        assert_eq!(sym_reply.attr.ino, 11);
        assert_eq!(sym_reply.attr.mode & S_IFMT, S_IFLNK);
        assert_eq!(open_calls.load(Ordering::Relaxed), 0);

        // fstat on the O_PATH symlink handle reports S_IFLNK.
        let sym_st = client.vfs_fstat(sym_reply.handle_id).unwrap();
        assert_eq!(sym_st.ino, 11);
        assert_eq!(sym_st.mode & S_IFMT, S_IFLNK);

        // readlink on the symlink path returns its relative target.
        assert_eq!(
            client.vfs_readlink("/system/lib64/libtest.link").unwrap(),
            "libtest.so"
        );

        // All I/O & mutating handle RPCs on an O_PATH handle return -EBADF (-9).
        assert_eq!(
            client.vfs_read(sym_reply.handle_id, 0, 16, true).unwrap_err(),
            -linux_errno::EBADF
        );
        assert_eq!(
            client
                .vfs_write(sym_reply.handle_id, 0, true, b"x")
                .unwrap_err(),
            -linux_errno::EBADF
        );
        assert_eq!(
            client
                .vfs_lseek(sym_reply.handle_id, 0, passthrough::SEEK_SET)
                .unwrap_err(),
            -linux_errno::EBADF
        );
        assert_eq!(
            client.vfs_fsync(sym_reply.handle_id, false).unwrap_err(),
            -linux_errno::EBADF
        );
        assert_eq!(
            client
                .vfs_readdir(sym_reply.handle_id, 0, 4096, true)
                .unwrap_err(),
            -linux_errno::EBADF
        );
        {
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_TRUNCATE);
            enc.str("");
            enc.u64(sym_reply.handle_id);
            enc.u64(0);
            assert_eq!(client.call(&enc.finish(), &[]).unwrap_err(), -linux_errno::EBADF);
        }
        {
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_SETATTR);
            enc.str("");
            enc.u64(sym_reply.handle_id);
            enc.u32(abi::FATTR_MODE);
            enc.u32(0o644);
            enc.u32(0);
            enc.u32(0);
            enc.u64(0);
            enc.u64(0);
            enc.u32(0);
            enc.u64(0);
            enc.u32(0);
            assert_eq!(client.call(&enc.finish(), &[]).unwrap_err(), -linux_errno::EBADF);
        }
        client.vfs_close(sym_reply.handle_id).unwrap();
        assert_eq!(release_calls.load(Ordering::Relaxed), 0);

        // O_PATH | O_DIRECTORY | O_NOFOLLOW on symlink returns -ENOTDIR (-20).
        assert_eq!(
            client
                .vfs_open_with_fd(
                    "/system/lib64/libtest.link",
                    LINUX_O_PATH | LINUX_O_DIRECTORY | LINUX_O_NOFOLLOW,
                    0,
                    0,
                )
                .unwrap_err(),
            -linux_errno::ENOTDIR
        );

        // O_PATH without O_NOFOLLOW follows symlink to libtest.so without FUSE_OPEN.
        let (follow_reply, follow_fd) = client
            .vfs_open_with_fd("/system/lib64/libtest.link", LINUX_O_PATH, 0, 0)
            .unwrap();
        assert!(!follow_reply.is_dir);
        assert!(!follow_reply.is_passthrough);
        assert!(follow_fd.is_none());
        assert_eq!(follow_reply.attr.ino, 10);
        assert_eq!(follow_reply.attr.mode & S_IFMT, 0o100000);
        assert_eq!(
            client
                .vfs_read(follow_reply.handle_id, 0, 16, true)
                .unwrap_err(),
            -linux_errno::EBADF
        );
        client.vfs_close(follow_reply.handle_id).unwrap();

        // O_PATH | O_DIRECTORY on directory succeeds without FUSE_OPENDIR.
        let (dir_reply, dir_fd) = client
            .vfs_open_with_fd("/system/lib64", LINUX_O_PATH | LINUX_O_DIRECTORY, 0, 0)
            .unwrap();
        assert!(dir_reply.is_dir);
        assert!(!dir_reply.is_passthrough);
        assert!(dir_fd.is_none());
        assert_eq!(dir_reply.attr.mode & S_IFMT, S_IFDIR);
        assert_eq!(
            client
                .vfs_readdir(dir_reply.handle_id, 0, 4096, true)
                .unwrap_err(),
            -linux_errno::EBADF
        );
        client.vfs_close(dir_reply.handle_id).unwrap();

        // O_PATH ignores O_WRONLY / O_CREAT / O_TRUNC per Linux open(2).
        let (ign_reply, _) = client
            .vfs_open_with_fd(
                "/system/lib64/libtest.so",
                LINUX_O_PATH | LINUX_O_WRONLY | LINUX_O_CREAT | LINUX_O_TRUNC,
                0o644,
                0,
            )
            .unwrap();
        assert_eq!(ign_reply.attr.ino, 10);
        client.vfs_close(ign_reply.handle_id).unwrap();

        // Confirm zero daemon OPEN / OPENDIR / RELEASE / RELEASEDIR calls occurred.
        assert_eq!(open_calls.load(Ordering::Relaxed), 0);
        assert_eq!(opendir_calls.load(Ordering::Relaxed), 0);
        assert_eq!(release_calls.load(Ordering::Relaxed), 0);
        assert_eq!(releasedir_calls.load(Ordering::Relaxed), 0);

        daemon_ctl.umount("/system", 0).unwrap();
        daemon.join().unwrap();
        daemon_ctl.backing_close(sid, bid).unwrap();
        daemon_ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cloned_session_survives_peer_disconnect_and_stop_survives_unlinked_socket() {
        let (dir, sock) = temp_sock("clone-survive");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut primary = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _rx1) = primary.session_open(true).unwrap();
        primary.mount(sid, "/mnt/cloned", "fuse.cloned", 0, false).unwrap();

        // Second connection clones the session and then crashes (drops without session_close).
        {
            let mut clone_conn = FuseBrokerClient::connect(&sock).unwrap();
            let (cloned_sid, _rx2) = clone_conn.session_clone(sid).unwrap();
            assert_eq!(cloned_sid, sid);
            // Drop clone_conn without calling session_close!
        }

        // Wait briefly for server's handle_client cleanup to run on clone_conn.
        thread::sleep(Duration::from_millis(50));

        // Primary still holds refcount=1, so the mount MUST stay alive!
        assert_eq!(primary.list_mounts().unwrap(), vec!["/mnt/cloned"]);

        // Now dropping primary reaches refcount=0 and automatically unmounts.
        drop(primary);
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut probe = FuseBrokerClient::connect(&sock).unwrap();
        while !probe.list_mounts().unwrap().is_empty()
            && std::time::Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(10));
        }
        assert!(probe.list_mounts().unwrap().is_empty());
        drop(probe);

        // Even if the socket file is externally unlinked before stop(), WakePipe wakes
        // accept_thread immediately without hanging.
        let _ = fs::remove_file(&sock);
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vfs_rejects_dot_dotdot_nul_and_oversized_reads_clamp_cleanly() {
        let (dir, sock) = temp_sock("vfs-guards");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // 5 MiB backing file (> MAX_FRAME_LEN = 4 MiB) to test huge VFS_READ clamping.
        let backing_path = dir.join("big.bin");
        fs::write(&backing_path, vec![0x42u8; 5 * 1024 * 1024]).unwrap();
        let backing_file = File::open(&backing_path).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());
        let bid = daemon_ctl.backing_open_meta(sid, 0).unwrap();
        daemon_ctl.mount(sid, "/mnt/guard", "fuse.guard", 0, false).unwrap();

        let setattr_saw_fh = Arc::new(AtomicBool::new(false));
        let setattr_saw_fh_d = Arc::clone(&setattr_saw_fh);
        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps = abi::FUSE_INIT_EXT
                            | abi::FUSE_PASSTHROUGH
                            | abi::FUSE_PASSTHROUGH_V2;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = if hdr.nodeid == abi::FUSE_ROOT_ID || hdr.nodeid == 2 {
                            dir_attr(hdr.nodeid)
                        } else {
                            file_attr(hdr.nodeid, 5 * 1024 * 1024)
                        };
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let entry = match (hdr.nodeid, name) {
                            (abi::FUSE_ROOT_ID, "sub") => Some((2, dir_attr(2))),
                            (abi::FUSE_ROOT_ID, "big.bin") => {
                                Some((10, file_attr(10, 5 * 1024 * 1024)))
                            }
                            _ => None,
                        };
                        match entry {
                            Some((ino, attr)) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        let out = abi::FuseOpenOut {
                            fh: 77,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: bid,
                        };
                        if wr
                            .dev_write_with_fd(
                                sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(backing_file.as_raw_fd()),
                            )
                            .is_err()
                        {
                            break;
                        }
                        continue;
                    }
                    Some(abi::FuseOpcode::Read) => {
                        // Legacy VFS_READ fallback on a client_passthrough_only handle chunks
                        // cleanly through FUSE_READ without requiring broker-held backing FDs.
                        let req = abi::FuseReadIn::decode(body).unwrap();
                        let sz = (req.size as usize).min(128 * 1024);
                        build_reply(hdr.unique, 0, &vec![0x42u8; sz])
                    }
                    Some(abi::FuseOpcode::Opendir) => {
                        let out = abi::FuseOpenOut {
                            fh: 88,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Setattr) => {
                        let req = abi::FuseSetattrIn::decode(body).unwrap();
                        if (req.valid & abi::FATTR_FH) != 0 {
                            setattr_saw_fh_d.store(true, Ordering::Release);
                        }
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: dir_attr(hdr.nodeid),
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Release | abi::FuseOpcode::Releasedir) => {
                        build_reply(hdr.unique, 0, &[])
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sid, &reply).is_err() {
                    break;
                }
            }
        });

        daemon_ctl.sync_init(sid, 3000).unwrap();
        let mut client = FuseBrokerClient::connect(&sock).unwrap();

        // 1. NUL bytes in paths / xattr names rejected with -EINVAL (-22).
        assert_eq!(
            client.vfs_stat("/mnt/guard/big\0.bin", true).unwrap_err(),
            -linux_errno::EINVAL
        );
        assert_eq!(
            client
                .vfs_getxattr("/mnt/guard/big.bin", "user.a\0b", 64, true)
                .unwrap_err(),
            -linux_errno::EINVAL
        );

        // 2. Leaf "." / ".." and non-directory parent rejected cleanly before reaching daemon.
        assert_eq!(
            client.vfs_mkdir("/mnt/guard/sub/..", 0o755, 0).unwrap_err(),
            -linux_errno::EINVAL
        );
        assert_eq!(
            client.vfs_unlink("/mnt/guard/sub/.", false).unwrap_err(),
            -linux_errno::EINVAL
        );
        assert_eq!(
            client.vfs_mkdir("/mnt/guard/big.bin/child", 0o755, 0).unwrap_err(),
            -linux_errno::ENOTDIR
        );

        // 3. Requesting u32::MAX read on a 5 MiB passthrough file clamps safely within MAX_FRAME_LEN
        //    instead of allocating 16 MiB and breaking the RPC connection.
        let opened = client.vfs_open("/mnt/guard/big.bin", 0, 0, 0).unwrap();
        let chunk = client.vfs_read(opened.handle_id, 0, u32::MAX, true).unwrap();
        assert_eq!(chunk.len(), MAX_VFS_READ_BYTES as usize);
        client.vfs_close(opened.handle_id).unwrap();

        // 4. VFS_SETATTR on a directory handle must NOT set FATTR_FH with fh=0.
        let dir_h = client
            .vfs_open("/mnt/guard/sub", LINUX_O_DIRECTORY, 0, 0)
            .unwrap();
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_SETATTR);
        enc.str("");
        enc.u64(dir_h.handle_id);
        enc.u32(abi::FATTR_MODE | abi::FATTR_FH);
        enc.u32(0o755);
        enc.u32(0);
        enc.u32(0);
        enc.u64(0);
        enc.u64(0);
        enc.u32(0);
        enc.u64(0);
        enc.u32(0);
        client.call(&enc.finish(), &[]).unwrap();
        assert!(
            !setattr_saw_fh.load(Ordering::Acquire),
            "directory setattr must not pass FATTR_FH"
        );
        client.vfs_close(dir_h.handle_id).unwrap();

        daemon_ctl.umount("/mnt/guard", 0).unwrap();
        daemon.join().unwrap();
        daemon_ctl.backing_close(sid, bid).unwrap();
        daemon_ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn readdir_client_rejects_inflated_entry_count_without_oom() {
        let (tx, rx) = UnixStream::pair().unwrap();
        let mut body = Encoder::new();
        body.u32(u32::MAX);
        let mut reply = Encoder::new();
        reply.i32(0);
        reply.bytes(&body.finish());
        let reply_bytes = reply.finish();

        let srv = thread::spawn(move || {
            let _ = protocol::recv_frame(tx.as_raw_fd()).unwrap();
            protocol::send_frame(tx.as_raw_fd(), &reply_bytes, &[]).unwrap();
        });

        let mut client = FuseBrokerClient { stream: rx };
        assert_eq!(
            client.vfs_readdir(1, 0, 4096, false).unwrap_err(),
            -linux_errno::EPROTO
        );
        srv.join().unwrap();
    }

    #[test]
    fn dev_read_undersized_max_len_preserves_request_for_retry() {
        let (dir, sock) = temp_sock("dev-read-retry");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(false).unwrap();
        assert!(rx_fd.is_none());
        ctl.mount(sid, "/mnt/retry", "fuse.retry", 0, false).unwrap();

        // Undersized max_len=1 must return -EINVAL WITHOUT dropping the pending FUSE_INIT.
        assert_eq!(ctl.dev_read(sid, 1).unwrap_err(), -linux_errno::EINVAL);

        // Retrying with a normal buffer receives the preserved FUSE_INIT request cleanly.
        let pkt = ctl.dev_read(sid, 65536).unwrap();
        let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
        assert_eq!(abi::FuseOpcode::from_u32(hdr.opcode), Some(abi::FuseOpcode::Init));
        ctl.dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)))
            .unwrap();
        ctl.sync_init(sid, 2000).unwrap();

        ctl.umount("/mnt/retry", MNT_FORCE).unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dev_write_clamps_huge_ttl_and_caps_notify_store() {
        let (dir, sock) = temp_sock("ttl-and-store");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _) = ctl.session_open(false).unwrap();
        ctl.mount(sid, "/mnt/safe", "fuse.safe", 0, false).unwrap();

        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut d = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = d.dev_read(sid, 65536) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let entry = FuseEntryOut {
                            nodeid: 42,
                            generation: 1,
                            entry_valid: u64::MAX,
                            attr_valid: u64::MAX,
                            entry_valid_nsec: u32::MAX,
                            attr_valid_nsec: u32::MAX,
                            attr: FuseAttr {
                                ino: 42,
                                size: 5,
                                mode: 0o100_644,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &entry.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let out = abi::FuseAttrOut {
                            attr_valid: u64::MAX,
                            attr_valid_nsec: u32::MAX,
                            dummy: 0,
                            attr: FuseAttr {
                                ino: hdr.nodeid,
                                size: 5,
                                mode: 0o100_644,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]));
                    }
                }
            }
        });

        ctl.sync_init(sid, 3000).unwrap();

        // Lookup with u64::MAX TTLs must succeed without panicking on Instant overflow.
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let st = client.vfs_stat("/mnt/safe/huge-ttl.txt", true).unwrap();
        assert_eq!(st.ino, 42);

        // FUSE_NOTIFY_STORE spam beyond MAX_SESSION_NOTIFY_STORE_BYTES (16 MiB) must be rejected with -ENOMEM.
        let chunk = vec![0xABu8; 2 * 1024 * 1024];
        let mut notify_pkt = Vec::with_capacity(
            abi::FuseOutHeader::SIZE + abi::FuseNotifyStoreOut::SIZE + chunk.len(),
        );
        let total_len =
            (abi::FuseOutHeader::SIZE + abi::FuseNotifyStoreOut::SIZE + chunk.len()) as u32;
        abi::FuseOutHeader {
            len: total_len,
            error: abi::FuseNotifyCode::Store as i32,
            unique: 0,
        }
        .encode_into(&mut notify_pkt);
        abi::FuseNotifyStoreOut {
            nodeid: 42,
            offset: 0,
            size: chunk.len() as u32,
            padding: 0,
        }
        .encode_into(&mut notify_pkt);
        notify_pkt.extend_from_slice(&chunk);

        for _ in 0..8 {
            ctl.dev_write(sid, &notify_pkt).unwrap();
        }
        // 9th 2 MiB store exceeds 16 MiB cap -> rejected with -ENOMEM.
        assert_eq!(
            ctl.dev_write(sid, &notify_pkt).unwrap_err(),
            -linux_errno::ENOMEM
        );

        ctl.umount("/mnt/safe", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backing_open_rejects_non_regular_fd_and_enforces_session_cap() {
        let (dir, sock) = temp_sock("backing-guards");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _) = ctl.session_open(false).unwrap();

        // Non-regular FD (pipe) attached to DEV_WRITE / URING_CMD / URING_COMMIT_ONLY
        // must be rejected immediately with -EINVAL (zero FD retention).
        let (rpipe, _wpipe) = io::pipe().unwrap();
        assert_eq!(
            ctl.dev_write_with_fd(sid, &[0u8; 16], Some(rpipe.as_raw_fd()))
                .unwrap_err(),
            -linux_errno::EINVAL
        );
        assert_eq!(
            ctl.uring_cmd_with_fd(
                sid,
                abi::FuseIoUringCmd::AddQueue,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
                Some(rpipe.as_raw_fd()),
            )
            .unwrap_err(),
            -linux_errno::EINVAL
        );
        assert_eq!(
            ctl.uring_commit_only_with_fd(
                sid,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
                Some(rpipe.as_raw_fd()),
            )
            .unwrap_err(),
            -linux_errno::EINVAL
        );

        // Metadata-only backing_open_meta scales cleanly past old 2048 cap with 0 broker FDs.
        let mut ids = Vec::with_capacity(3000);
        for _ in 0..3000 {
            let id = ctl.backing_open_meta(sid, 0).unwrap();
            assert!(id > 0);
            ids.push(id);
        }
        assert_eq!(
            server.state.get_session(sid).unwrap().vfs.passthrough().active_count(),
            3000
        );

        // Closing one backing ID frees its metadata entry immediately.
        let closed = ids.pop().unwrap();
        ctl.backing_close(sid, closed).unwrap();
        assert_eq!(
            server.state.get_session(sid).unwrap().vfs.passthrough().active_count(),
            2999
        );
        let replacement = ctl.backing_open_meta(sid, 0).unwrap();
        ids.push(replacement);

        // Closing the session reclaims all remaining metadata entries cleanly.
        ctl.session_close(sid).unwrap();

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_close_and_vfs_close_enforce_connection_ownership() {
        let (dir, sock) = temp_sock("fuse-close-own");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut owner = FuseBrokerClient::connect(&sock).unwrap();
        let mut attacker = FuseBrokerClient::connect(&sock).unwrap();

        let (sid, _) = owner.session_open(false).unwrap();
        owner.mount(sid, "/mnt/own", "fuse.own", 0, false).unwrap();

        // Attacker cannot close owner's FUSE session.
        assert_eq!(attacker.session_close(sid).unwrap_err(), -linux_errno::EPERM);
        assert_eq!(attacker.session_close(999_999).unwrap_err(), -linux_errno::EBADF);

        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut d = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = d.dev_read(sid, 65536) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let entry = FuseEntryOut {
                            nodeid: 10,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: FuseAttr {
                                ino: 10,
                                mode: 0o100_644,
                                nlink: 1,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &entry.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Open) => {
                        let open_out = abi::FuseOpenOut {
                            fh: 77,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &open_out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Release) => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]));
                    }
                }
            }
        });
        owner.sync_init(sid, 3000).unwrap();

        let opened = owner.vfs_open("/mnt/own/file.txt", 0, 0, 0).unwrap();
        // Attacker cannot close owner's VFS handle.
        assert_eq!(
            attacker.vfs_close(opened.handle_id).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(attacker.vfs_close(999_999).unwrap_err(), -linux_errno::EBADF);

        // Owner closes handle and session cleanly.
        owner.vfs_close(opened.handle_id).unwrap();
        owner.umount("/mnt/own", 0).unwrap();
        daemon.join().unwrap();
        owner.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_pump_exits_promptly_after_unmount_close_with_stalled_reader() {
        let (dir, sock) = temp_sock("pump-stalled");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let _held_rx = rx_fd.expect("stream mode returns rx_fd");
        let transport_weak = Arc::downgrade(&server.state.get_session(sid).unwrap().transport);

        ctl.mount(sid, "/mnt/stalled", "fuse.stalled", 0, false)
            .unwrap();

        // Flood queued requests while NEVER reading `_held_rx` so `pump_tx` fills its socket buffer.
        let transport = server.state.get_session(sid).unwrap().transport.clone();
        let big = vec![0x5Au8; 65536];
        for _ in 0..16 {
            let _ = transport.submit_noreply(abi::FuseOpcode::Forget, 1, 0, 0, 1, big.clone());
        }
        drop(transport);
        thread::sleep(Duration::from_millis(50));

        // Unmount + close session while client still holds `_held_rx` unread.
        ctl.umount("/mnt/stalled", MNT_FORCE).unwrap();
        ctl.session_close(sid).unwrap();

        // The pump thread owns the last strong `Arc<FuseTransport>`; wait for it to exit promptly.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        while transport_weak.strong_count() > 0 && std::time::Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(
            transport_weak.strong_count(),
            0,
            "wc-fuse-pump thread did not exit promptly after unmount+close while rx_fd was held"
        );

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn vfs_handle_ops_allow_same_pid_ephemeral_and_reject_cross_pid_hijacking() {
        let (dir, sock) = temp_sock("fuse-handle-own");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut owner = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _) = owner.session_open(false).unwrap();
        owner
            .mount(sid, "/mnt/hown", "fuse.hown", 0, false)
            .unwrap();

        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut d = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = d.dev_read(sid, 65536) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let entry = FuseEntryOut {
                            nodeid: 10,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: FuseAttr {
                                ino: 10,
                                mode: 0o100_644,
                                size: 5,
                                nlink: 1,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &entry.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Open) => {
                        let open_out = abi::FuseOpenOut {
                            fh: 77,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &open_out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Read) => {
                        d.dev_write(sid, &build_reply(hdr.unique, 0, b"hello"))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr_out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: FuseAttr {
                                ino: 10,
                                mode: 0o100_644,
                                size: 5,
                                nlink: 1,
                                ..Default::default()
                            },
                        };
                        d.dev_write(sid, &build_reply(hdr.unique, 0, &attr_out.to_bytes()))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Release) => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = d.dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]));
                    }
                }
            }
        });
        owner.sync_init(sid, 3000).unwrap();

        let opened = owner.vfs_open("/mnt/hown/secret.txt", 0, 0, 0).unwrap();

        // Same-PID ephemeral socket (matching hl_fuse_uring.c's fuse_rpc_call) works.
        let mut same_pid_ephemeral = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(
            same_pid_ephemeral
                .vfs_read(opened.handle_id, 0, 16, false)
                .unwrap(),
            b"hello"
        );
        assert_eq!(
            same_pid_ephemeral.vfs_fstat(opened.handle_id).unwrap().size,
            5
        );

        // Simulate a handle owned by a different OS PID: another process's socket
        // must be rejected with -EPERM across all handle-based VFS operations.
        {
            let map = server.state.handles.lock().unwrap();
            let mut h = map.get(&opened.handle_id).unwrap().lock().unwrap();
            h.owner_pid = Some(std::process::id() as i32 + 10_000);
        }
        let mut foreign = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(
            foreign.vfs_read(opened.handle_id, 0, 16, false).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign
                .vfs_write(opened.handle_id, 0, false, b"x")
                .unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign
                .vfs_lseek(opened.handle_id, 0, passthrough::SEEK_SET)
                .unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.vfs_fstat(opened.handle_id).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.vfs_fsync(opened.handle_id, false).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign
                .vfs_readdir(opened.handle_id, 0, 4096, false)
                .unwrap_err(),
            -linux_errno::EPERM
        );
        {
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_TRUNCATE);
            enc.str("");
            enc.u64(opened.handle_id);
            enc.u64(0);
            assert_eq!(foreign.call(&enc.finish(), &[]).unwrap_err(), -linux_errno::EPERM);
        }
        {
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_SETATTR);
            enc.str("");
            enc.u64(opened.handle_id);
            enc.u32(abi::FATTR_MODE);
            enc.u32(0o600);
            enc.u32(0);
            enc.u32(0);
            enc.u64(0);
            enc.u64(0);
            enc.u32(0);
            enc.u64(0);
            enc.u32(0);
            assert_eq!(foreign.call(&enc.finish(), &[]).unwrap_err(), -linux_errno::EPERM);
        }
        // Nonexistent handle still returns -EBADF.
        assert_eq!(
            foreign.vfs_read(999_999, 0, 16, false).unwrap_err(),
            -linux_errno::EBADF
        );

        // Original owner connection (which still holds `conn_handles`) can still read & close.
        assert_eq!(
            owner.vfs_read(opened.handle_id, 0, 16, false).unwrap(),
            b"hello"
        );
        owner.vfs_close(opened.handle_id).unwrap();
        owner.umount("/mnt/hown", 0).unwrap();
        daemon.join().unwrap();
        owner.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_session_ops_and_umount_reject_cross_pid_hijacking() {
        let (dir, sock) = temp_sock("fuse-session-own");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut owner = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _) = owner.session_open(false).unwrap();
        owner
            .mount(sid, "/mnt/sec", "fuse.sec", 0, false)
            .unwrap();

        // Simulate a foreign OS PID owning `sid`.
        {
            let mut sessions = server.state.sessions.lock().unwrap();
            let entry = sessions.get_mut(&sid).unwrap();
            let mutated = Arc::new(FuseSessionEntry {
                transport: Arc::clone(&entry.transport),
                vfs: Arc::clone(&entry.vfs),
                mountpoint: Mutex::new(entry.mountpoint.lock().unwrap().clone()),
                mount_scope: Mutex::new(*entry.mount_scope.lock().unwrap()),
                stream_rx: Mutex::new(None),
                refcount: AtomicUsize::new(entry.refcount.load(Ordering::Acquire)),
                quota_owner: entry.quota_owner,
                backing_ids: Mutex::new(BTreeSet::new()),
                pending_opcodes: Arc::clone(&entry.pending_opcodes),
                pending_uring_opcodes: Mutex::new(BTreeMap::new()),
                notify_store_budget: Mutex::new((0, 0)),
                authorized_pids: Mutex::new(BTreeSet::from([std::process::id() as i32 + 20_000])),
                mount_kuid: Mutex::new(None),
                mount_mnt_ns: Mutex::new(None),
                mount_owner_user_ns: Mutex::new(None),
            });
            *entry = mutated;
        }

        let reg_path = dir.join("b.bin");
        fs::write(&reg_path, b"abc").unwrap();
        let reg_file = File::open(&reg_path).unwrap();

        let mut foreign = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(foreign.session_clone(sid).unwrap_err(), -linux_errno::EPERM);
        assert_eq!(
            foreign.mount(sid, "/mnt/hijack", "fuse.x", 0, false).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.umount("/mnt/sec", MNT_FORCE).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.sync_init(sid, 100).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(foreign.dev_read(sid, 64).unwrap_err(), -linux_errno::EPERM);
        assert_eq!(
            foreign.dev_write(sid, &[0u8; 16]).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.backing_open_meta(sid, 0).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign.backing_create_meta(sid, 0, 1).unwrap_err(),
            -linux_errno::EPERM
        );
        drop(reg_file);
        assert_eq!(
            foreign.backing_close(sid, 1).unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign
                .uring_cmd(
                    sid,
                    abi::FuseIoUringCmd::Register,
                    0,
                    0,
                    0,
                    &abi::FuseUringReqHeader::default(),
                    &[],
                )
                .unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(
            foreign
                .uring_commit_only(sid, 0, 0, &abi::FuseUringReqHeader::default(), &[])
                .unwrap_err(),
            -linux_errno::EPERM
        );
        assert_eq!(foreign.metrics(sid).unwrap_err(), -linux_errno::EPERM);

        // Mount must remain completely intact!
        assert_eq!(owner.list_mounts().unwrap(), vec!["/mnt/sec"]);

        // Original owner connection (holds `conn_sessions`) can still unmount and close cleanly.
        owner.umount("/mnt/sec", MNT_FORCE).unwrap();
        owner.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_dotdot_traversal_and_duplicate_shadow_mount_blocked() {
        let (dir, sock) = temp_sock("fuse-dotdot");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid1, _) = ctl.session_open(false).unwrap();
        ctl.mount(sid1, "/mnt/app", "fuse.app", 0, false).unwrap();

        // `..` path traversal escapes `/mnt/app` to `/etc/passwd` -> NOT matched by FUSE mount!
        assert!(!ctl.vfs_resolve("/mnt/app/../../etc/passwd").unwrap());
        assert_eq!(
            ctl.vfs_stat("/mnt/app/../../etc/passwd", true).unwrap_err(),
            -linux_errno::ENOENT
        );
        assert!(ctl.vfs_resolve("/mnt/app/sub/../file.txt").unwrap());

        // Duplicate shadow mounts using `..` or trailing `/` canonicalize to `/mnt/app` -> -EBUSY!
        let (sid2, _) = ctl.session_open(false).unwrap();
        assert_eq!(
            ctl.mount(sid2, "/mnt/app/../app", "fuse.shadow", 0, false)
                .unwrap_err(),
            -linux_errno::EBUSY
        );
        assert_eq!(
            ctl.mount(sid2, "/mnt/app/", "fuse.shadow", 0, false)
                .unwrap_err(),
            -linux_errno::EBUSY
        );
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/mnt/app"]);

        ctl.session_close(sid2).unwrap();
        ctl.umount("/mnt/app/../app", MNT_FORCE).unwrap();
        ctl.session_close(sid1).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_broker_enforces_connection_cap_and_partial_frame_timeout() {
        let (dir, sock) = temp_sock("fuse-cap-timeout");
        let server = FuseBrokerServer::start_at_with_limits(
            sock.clone(),
            Arc::new(FuseBroker::new()),
            4,
            Duration::from_millis(120),
        )
        .unwrap();

        // Fill all 4 slots with stalled partial-frame peers (2 bytes of 4-byte header).
        let mut stalled = Vec::new();
        for _ in 0..4 {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(&[0x10, 0x00]).unwrap();
            stalled.push(s);
        }
        // Give the accept loop a moment to fill all 4 slots.
        thread::sleep(Duration::from_millis(30));

        // 5th client is rejected immediately while the 4 slots are full.
        let mut rejected = FuseBrokerClient::connect(&sock).unwrap();
        assert!(rejected.list_mounts().is_err());
        drop(rejected);

        // Once the 120ms partial-frame timeout evicts the 4 stalled clients, a
        // fresh client succeeds cleanly.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut recovered = false;
        while std::time::Instant::now() < deadline {
            if let Ok(mut c) = FuseBrokerClient::connect(&sock)
                && c.list_mounts().is_ok()
            {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        assert!(
            recovered,
            "FuseBrokerServer did not evict stalled partial-frame peers within timeout"
        );

        drop(stalled);
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_broker_unwinds_blocked_uring_and_dev_read_on_peer_disconnect() {
        let (dir, sock) = temp_sock("fuse-r7-disconnect");
        let server = FuseBrokerServer::start_at_with_limits(
            sock.clone(),
            Arc::new(FuseBroker::new()),
            8,
            Duration::from_secs(5),
        )
        .unwrap();

        // Exhaust all 8 slots with clients blocked inside FUSE_RPC_URING_CMD(Register)
        // and FUSE_RPC_DEV_READ, then disconnect all of them without replying.
        for i in 0..8 {
            let mut c = FuseBrokerClient::connect(&sock).unwrap();
            let (sid, _rx) = c.session_open(false).unwrap();
            let mut enc = Encoder::new();
            if i % 2 == 0 {
                enc.u16(FUSE_RPC_URING_CMD);
                enc.u64(sid);
                enc.u32(abi::FuseIoUringCmd::Register as u32);
                enc.u16(0);
                enc.u64(0);
                enc.u64(0);
                enc.bytes(&[]);
                enc.bytes(&[]);
            } else {
                enc.u16(FUSE_RPC_DEV_READ);
                enc.u64(sid);
                enc.u32(4096);
            }
            protocol::send_frame(c.stream.as_raw_fd(), &enc.finish(), &[]).unwrap();
            // Drop socket while handler thread is blocked inside hypercage-fuse!
            drop(c);
        }

        // All 8 handler threads and sessions must unwind promptly so client 9 succeeds.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut recovered = false;
        while std::time::Instant::now() < deadline {
            if let Ok(mut c) = FuseBrokerClient::connect(&sock)
                && c.list_mounts().is_ok()
                && server.state.sessions.lock().unwrap().is_empty()
            {
                recovered = true;
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
        assert!(
            recovered,
            "blocked URING_CMD / DEV_READ clients did not unwind after peer disconnect"
        );

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn single_session_opens_over_256_distinct_backings_and_falls_back_on_emfile() {
        let (dir, sock) = temp_sock("backing-300-fallback");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());

        // Register 3,000 metadata-only backing IDs on a single FUSE session
        // (> old 256 / 2048 caps) with ZERO backing FDs held in FuseBrokerServer.
        let total_regs = 3000usize;
        let mut backing_ids = Vec::with_capacity(total_regs);
        for _ in 0..total_regs {
            let id = ctl.backing_open_meta(sid, 0).unwrap();
            assert!(id > 0);
            backing_ids.push(id);
        }
        assert_eq!(
            server.state.get_session(sid).unwrap().vfs.passthrough().active_count(),
            total_regs
        );

        // Mount /system and verify fallback non-passthrough opens
        // (both clean backing_id=0 and stale FOPEN_PASSTHROUGH + backing_id=0) serve
        // exact bytes via FUSE_READ with is_passthrough == false and no backing fd.
        ctl.mount(sid, "/system", "fuse.system", 0, false).unwrap();

        let fallback_payload: Vec<u8> = (0usize..(192 * 1024))
            .map(|i| ((i.wrapping_mul(37) ^ (i >> 8)) & 0xFF) as u8 | 1)
            .collect();
        let daemon_payload = fallback_payload.clone();
        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps =
                            abi::FUSE_INIT_EXT | abi::FUSE_PASSTHROUGH | abi::FUSE_PASSTHROUGH_V2;
                        build_reply(hdr.unique, 0, &init_out_748(caps))
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let entry = match (hdr.nodeid, name) {
                            (abi::FUSE_ROOT_ID, "clean_fallback.so") => {
                                Some((10, file_attr(10, daemon_payload.len() as u64)))
                            }
                            (abi::FUSE_ROOT_ID, "stale_flag_fallback.so") => {
                                Some((11, file_attr(11, daemon_payload.len() as u64)))
                            }
                            _ => None,
                        };
                        match entry {
                            Some((ino, attr)) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr,
                                };
                                build_reply(hdr.unique, 0, &out.to_bytes())
                            }
                            None => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        // Ino 10: clean fallback (FOPEN_KEEP_CACHE, backing_id=0).
                        // Ino 11: FOPEN_PASSTHROUGH accidentally left set with backing_id=0.
                        let open_flags = if hdr.nodeid == 11 {
                            abi::FOPEN_PASSTHROUGH | abi::FOPEN_KEEP_CACHE
                        } else {
                            abi::FOPEN_KEEP_CACHE
                        };
                        let out = abi::FuseOpenOut {
                            fh: hdr.nodeid,
                            open_flags,
                            backing_id: 0,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Read) => {
                        let req = abi::FuseReadIn::decode(body).unwrap();
                        let off = req.offset as usize;
                        let max_read = 128 * 1024;
                        let sz = (req.size as usize).min(max_read);
                        let slice = if off >= daemon_payload.len() {
                            &[][..]
                        } else {
                            let end = off.saturating_add(sz).min(daemon_payload.len());
                            &daemon_payload[off..end]
                        };
                        build_reply(hdr.unique, 0, slice)
                    }
                    Some(abi::FuseOpcode::Release) => build_reply(hdr.unique, 0, &[]),
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sid, &reply).is_err() {
                    break;
                }
            }
        });

        ctl.sync_init(sid, 3000).unwrap();

        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        for path in ["/system/clean_fallback.so", "/system/stale_flag_fallback.so"] {
            let (open_rep, fd_opt) = client.vfs_open_with_fd(path, 0, 0, 0).unwrap();
            assert!(!open_rep.is_passthrough, "{path} must fall back to non-passthrough");
            assert!(fd_opt.is_none(), "{path} must not attach a backing fd on fallback");
            let data = client
                .vfs_read(open_rep.handle_id, 0, fallback_payload.len() as u32, false)
                .unwrap();
            assert_eq!(data.len(), fallback_payload.len());
            assert_eq!(data, fallback_payload);
            client.vfs_close(open_rep.handle_id).unwrap();
        }

        // Closing one backing ID frees its slot immediately; closing the session reclaims all.
        let closed = backing_ids.pop().unwrap();
        ctl.backing_close(sid, closed).unwrap();
        assert_eq!(
            server.state.get_session(sid).unwrap().vfs.passthrough().active_count(),
            total_regs - 1
        );
        let replacement = ctl.backing_open_meta(sid, 0).unwrap();
        assert!(replacement > 0);

        ctl.umount("/system", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_passthrough_large_unaligned_elf_reads_never_truncate_or_zero_dynamic() {
        let (dir, sock) = temp_sock("non-pt-elf-dynamic");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Build a 320 KiB synthetic ELF image with non-zero bytes throughout and a
        // distinctive `.dynamic` table at an unaligned offset well past 128 KiB
        // (0x3a7c8 = 239,560, crossing 4 KiB page and 64 KiB max_pages boundaries).
        let file_len = 320 * 1024;
        let dynamic_off = 0x3a7c8usize;
        let mut elf_image: Vec<u8> = (0usize..file_len)
            .map(|i| (((i.wrapping_mul(131) ^ (i >> 7) ^ 0x5A) & 0xFE) | 1) as u8)
            .collect();
        elf_image[0..4].copy_from_slice(b"\x7fELF");
        for (idx, chunk) in elf_image[dynamic_off..dynamic_off + 8192]
            .chunks_exact_mut(16)
            .enumerate()
        {
            let tag: u64 = 0x0000_0000_6000_0000 + (idx as u64) + 1;
            let val: u64 = 0xD1AA_0000_0000_0000 + (idx as u64) * 8;
            chunk[0..8].copy_from_slice(&tag.to_le_bytes());
            chunk[8..16].copy_from_slice(&val.to_le_bytes());
        }

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());
        ctl.mount(sid, "/system", "fuse.elf", 0, false).unwrap();

        // Daemon advertises max_pages = 16 (64 KiB) and strictly enforces that no
        // FUSE_READ exceeds 64 KiB (clamping as a compliant daemon would).
        let max_pages: u16 = 16;
        let max_read = (max_pages as usize) * 4096;
        let oversized_read_seen = Arc::new(AtomicBool::new(false));
        let oversized_seen_d = Arc::clone(&oversized_read_seen);
        let daemon_elf = elf_image.clone();
        let sock_d = sock.clone();

        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let (flags, flags2) =
                            abi::FuseCapabilities(abi::FUSE_INIT_EXT).to_wire();
                        let init = abi::FuseInitOut {
                            major: abi::FUSE_KERNEL_VERSION,
                            minor: abi::FUSE_KERNEL_MINOR_VERSION,
                            max_readahead: 128 * 1024,
                            flags,
                            max_background: 16,
                            congestion_threshold: 12,
                            max_write: 128 * 1024,
                            time_gran: 1,
                            max_pages,
                            map_alignment: 0,
                            flags2,
                            max_stack_depth: 2,
                            request_timeout: 0,
                            unused: [0; 11],
                        };
                        build_reply(hdr.unique, 0, &init.to_bytes())
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if hdr.nodeid == abi::FUSE_ROOT_ID && name == "libart.so" {
                            let out = abi::FuseEntryOut {
                                nodeid: 42,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(42, daemon_elf.len() as u64),
                            };
                            build_reply(hdr.unique, 0, &out.to_bytes())
                        } else {
                            build_reply(hdr.unique, -linux_errno::ENOENT, &[])
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        // FOPEN_KEEP_CACHE active without passthrough: if the broker
                        // sent an unchunked 256 KiB FUSE_READ and this daemon clamped
                        // to max_read (64 KiB), FuseCache::store_read_data would falsely
                        // poison cached_eof to 64 KiB and zero/truncate `.dynamic`!
                        let out = abi::FuseOpenOut {
                            fh: 42,
                            open_flags: abi::FOPEN_KEEP_CACHE,
                            backing_id: 0,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Read) => {
                        let req = abi::FuseReadIn::decode(body).unwrap();
                        if (req.size as usize) > max_read {
                            oversized_seen_d.store(true, Ordering::Release);
                        }
                        let off = req.offset as usize;
                        let sz = (req.size as usize).min(max_read);
                        let slice = if off >= daemon_elf.len() {
                            &[][..]
                        } else {
                            let end = off.saturating_add(sz).min(daemon_elf.len());
                            &daemon_elf[off..end]
                        };
                        build_reply(hdr.unique, 0, slice)
                    }
                    Some(abi::FuseOpcode::Release) => build_reply(hdr.unique, 0, &[]),
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sid, &reply).is_err() {
                    break;
                }
            }
        });

        let neg = ctl.sync_init(sid, 3000).unwrap();
        assert_eq!(neg.max_pages, max_pages);

        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let opened = client.vfs_open("/system/libart.so", 0, 0, 0).unwrap();
        assert!(!opened.is_passthrough);

        // 1. 256 KiB chunked materialization reads (matching hl_fuse_export_exec_fd).
        let first_256k = client
            .vfs_read(opened.handle_id, 0, 256 * 1024, false)
            .unwrap();
        assert_eq!(first_256k.len(), 256 * 1024);
        assert_eq!(first_256k, elf_image[..256 * 1024]);

        let tail_64k = client
            .vfs_read(opened.handle_id, 256 * 1024, 256 * 1024, false)
            .unwrap();
        assert_eq!(tail_64k.len(), 64 * 1024);
        assert_eq!(tail_64k, elf_image[256 * 1024..]);

        // 2. Unaligned `.dynamic` reads across page boundaries and across 64 KiB / 128 KiB spans.
        let dyn_8k = client
            .vfs_read(opened.handle_id, dynamic_off as u64, 8192, false)
            .unwrap();
        assert_eq!(dyn_8k, elf_image[dynamic_off..dynamic_off + 8192]);

        let dyn_to_eof = client
            .vfs_read(opened.handle_id, dynamic_off as u64, 128 * 1024, false)
            .unwrap();
        assert_eq!(dyn_to_eof, elf_image[dynamic_off..]);

        // 3. Cursor-based sequential reads in 192 KiB chunks reconstruct the entire file.
        let mut cursor_buf = Vec::new();
        loop {
            let chunk = client
                .vfs_read(opened.handle_id, 0, 192 * 1024, true)
                .unwrap();
            if chunk.is_empty() {
                break;
            }
            cursor_buf.extend_from_slice(&chunk);
        }
        assert_eq!(cursor_buf.len(), elf_image.len());
        assert_eq!(cursor_buf, elf_image);

        assert!(
            !oversized_read_seen.load(Ordering::Acquire),
            "broker must never send a FUSE_READ larger than negotiated max_pages * 4096"
        );

        client.vfs_close(opened.handle_id).unwrap();
        ctl.umount("/system", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round10_vfs_open_o_trunc_propagates_setattr_error_and_releases_handle() {
        let (dir, sock) = temp_sock("r10-otrunc");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());
        ctl.mount(sid, "/mnt/ro", "fuse.ro", 0, false).unwrap();

        let released_fhs = Arc::new(Mutex::new(Vec::<u64>::new()));
        let released_fhs_d = Arc::clone(&released_fhs);
        let next_fh = Arc::new(AtomicU64::new(100));
        let next_fh_d = Arc::clone(&next_fh);
        let sock_d = sock.clone();

        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                let reply = match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let (flags, flags2) =
                            abi::FuseCapabilities(abi::FUSE_INIT_EXT).to_wire();
                        let init = abi::FuseInitOut {
                            major: abi::FUSE_KERNEL_VERSION,
                            minor: abi::FUSE_KERNEL_MINOR_VERSION,
                            max_readahead: 128 * 1024,
                            flags,
                            max_background: 16,
                            congestion_threshold: 12,
                            max_write: 128 * 1024,
                            time_gran: 1,
                            max_pages: 32,
                            map_alignment: 0,
                            flags2,
                            max_stack_depth: 2,
                            request_timeout: 0,
                            unused: [0; 11],
                        };
                        build_reply(hdr.unique, 0, &init.to_bytes())
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let nodeid = match name {
                            "ro.txt" => 10,
                            "deny.txt" => 11,
                            "rw.txt" => 12,
                            _ => 0,
                        };
                        if hdr.nodeid == abi::FUSE_ROOT_ID && nodeid != 0 {
                            let out = abi::FuseEntryOut {
                                nodeid,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(nodeid, 128),
                            };
                            build_reply(hdr.unique, 0, &out.to_bytes())
                        } else {
                            build_reply(hdr.unique, -linux_errno::ENOENT, &[])
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        let fh = next_fh_d.fetch_add(1, Ordering::Relaxed);
                        let out = abi::FuseOpenOut {
                            fh,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        build_reply(hdr.unique, 0, &out.to_bytes())
                    }
                    Some(abi::FuseOpcode::Setattr) => match hdr.nodeid {
                        10 => build_reply(hdr.unique, -linux_errno::EROFS, &[]),
                        11 => build_reply(hdr.unique, -linux_errno::EACCES, &[]),
                        12 => {
                            let out = abi::FuseAttrOut {
                                attr_valid: 60,
                                attr_valid_nsec: 0,
                                dummy: 0,
                                attr: file_attr(12, 0),
                            };
                            build_reply(hdr.unique, 0, &out.to_bytes())
                        }
                        _ => build_reply(hdr.unique, -linux_errno::ENOENT, &[]),
                    },
                    Some(abi::FuseOpcode::Release) => {
                        let rel = abi::FuseReleaseIn::decode(body).unwrap();
                        released_fhs_d.lock().unwrap().push(rel.fh);
                        build_reply(hdr.unique, 0, &[])
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                };
                if wr.dev_write(sid, &reply).is_err() {
                    break;
                }
            }
        });

        ctl.sync_init(sid, 3000).unwrap();

        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let o_wronly_trunc = LINUX_O_WRONLY | LINUX_O_TRUNC;

        // O_TRUNC failing with -EROFS propagates -EROFS and releases the opened fh.
        assert_eq!(
            client
                .vfs_open("/mnt/ro/ro.txt", o_wronly_trunc, 0, 0)
                .err(),
            Some(-linux_errno::EROFS)
        );
        // O_TRUNC failing with -EACCES propagates -EACCES and releases the opened fh.
        assert_eq!(
            client
                .vfs_open("/mnt/ro/deny.txt", o_wronly_trunc, 0, 0)
                .err(),
            Some(-linux_errno::EACCES)
        );
        assert_eq!(server.state.handles.lock().unwrap().len(), 0);
        assert_eq!(*released_fhs.lock().unwrap(), vec![100, 101]);

        // O_TRUNC succeeding updates size to 0 and returns a valid handle.
        let ok = client
            .vfs_open("/mnt/ro/rw.txt", o_wronly_trunc, 0, 0)
            .unwrap();
        assert_eq!(ok.attr.size, 0);
        client.vfs_close(ok.handle_id).unwrap();
        assert_eq!(server.state.handles.lock().unwrap().len(), 0);
        assert_eq!(*released_fhs.lock().unwrap(), vec![100, 101, 102]);

        ctl.umount("/mnt/ro", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave96_fuse_umount_authorizes_root_or_same_kuid_and_blocks_foreign_user() {
        use crate::daemon::ContainerProcInfo;

        let (dir, sock) = temp_sock("fuse-w96-umount");
        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let server = FuseBrokerServer::start_at_with_auth(
            sock.clone(),
            Arc::new(FuseBroker::new()),
            Some(Arc::clone(&proc_auth)),
        )
        .unwrap();

        let self_pid = std::process::id() as i32;
        let foreign_daemon_pid = self_pid + 30_000;

        // Seed proc_auth with mount owner (uid=1000 in mnt_ns 10) and caller self_pid.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.initial_user_ns = 1;
            auth.by_host_pid.insert(
                foreign_daemon_pid,
                ContainerProcInfo {
                    vpid: 10,
                    tgid: 10,
                    host_pid: foreign_daemon_pid,
                    user_ns: 1,
                    top_non_init_user_ns: 1,
                    pid_ns: 1,
                    mnt_ns: 10,
                    net_ns: 1,
                    mnt_owner_user_ns: 1,
                    kuid: 1000,
                    euid: 1000,
                    can_set_context_mgr: false,
                    is_initial_userns_root: false,
                    has_sys_admin_in_init: false,
                    has_net_admin_in_init: false,
                    has_sys_admin_in_mnt_ns: false,
                    has_cap_sys_admin: false,
                    has_cap_net_admin: false,
                    is_running: true,
                },
            );
        }

        // Helper to mount a session whose authorized_pids belongs only to `foreign_daemon_pid`
        // (simulating a separate daemon process like fuse-overlayfs / Test 10 FUSE).
        let setup_foreign_mount = |target: &str, mnt_ns: u64, mnt_kuid: u32, mnt_uns: u64| -> (FuseBrokerClient, u64) {
            let saved_self = proc_auth.write().unwrap().by_host_pid.remove(&self_pid);
            let mut owner = FuseBrokerClient::connect(&sock).unwrap();
            let (sid, _) = owner.session_open(false).unwrap();
            owner.mount(sid, target, "fuse.test", 0, false).unwrap();
            if let Some(prev) = saved_self {
                proc_auth.write().unwrap().by_host_pid.insert(self_pid, prev);
            }
            let sessions = server.state.sessions.lock().unwrap();
            let entry = sessions.get(&sid).unwrap();
            {
                let mut pids = entry.authorized_pids.lock().unwrap();
                pids.clear();
                pids.insert(foreign_daemon_pid);
            }
            *entry.mount_kuid.lock().unwrap() = Some(mnt_kuid);
            *entry.mount_mnt_ns.lock().unwrap() = Some(mnt_ns);
            *entry.mount_owner_user_ns.lock().unwrap() = Some(mnt_uns);
            (owner, sid)
        };

        // 1. Unrelated different-UID unprivileged process (uid=2000) MUST get -EPERM.
        let (_owner1, _sid1) = setup_foreign_mount("/mnt/u1", 10, 1000, 1);
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                ContainerProcInfo {
                    vpid: 20,
                    tgid: 20,
                    host_pid: self_pid,
                    user_ns: 1,
                    top_non_init_user_ns: 1,
                    pid_ns: 1,
                    mnt_ns: 10,
                    net_ns: 1,
                    mnt_owner_user_ns: 1,
                    kuid: 2000,
                    euid: 2000,
                    can_set_context_mgr: false,
                    is_initial_userns_root: false,
                    has_sys_admin_in_init: false,
                    has_net_admin_in_init: false,
                    has_sys_admin_in_mnt_ns: false,
                    has_cap_sys_admin: false,
                    has_cap_net_admin: false,
                    is_running: true,
                },
            );
        }
        let mut caller = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(caller.umount("/mnt/u1", MNT_FORCE), Err(-linux_errno::EPERM));

        // 2. Same mnt_ns + matching mount_kuid (uid=1000, e.g. fusermount3 -u) SUCCEEDS.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.get_mut(&self_pid).unwrap().kuid = 1000;
            auth.by_host_pid.get_mut(&self_pid).unwrap().euid = 1000;
        }
        caller.umount("/mnt/u1", MNT_FORCE).unwrap();

        // 3. Different mnt_ns even with same kuid gets -EPERM unless CAP_SYS_ADMIN / root.
        let (_owner2, _sid2) = setup_foreign_mount("/mnt/u2", 10, 1000, 1);
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.get_mut(&self_pid).unwrap().mnt_ns = 99;
        }
        assert_eq!(caller.umount("/mnt/u2", MNT_FORCE), Err(-linux_errno::EPERM));

        // 4. Initial-userns root (CAP_SYS_ADMIN) SUCCEEDS across mount namespaces (Test 10 umount2).
        {
            let mut auth = proc_auth.write().unwrap();
            let info = auth.by_host_pid.get_mut(&self_pid).unwrap();
            info.kuid = 0;
            info.euid = 0;
            info.is_initial_userns_root = true;
            info.has_sys_admin_in_init = true;
            info.has_cap_sys_admin = true;
        }
        caller.umount("/mnt/u2", MNT_FORCE).unwrap();

        // 5. FUSE_RPC_SESSION_ALLOW_PID allows an owner_sock connection to authorize
        //    an adopting PID after _FUSE_COMMFD handoff, while rejecting foreign callers.
        let (mut owner3, sid3) = setup_foreign_mount("/mnt/u3", 10, 1000, 1);
        // Foreign connection (not owning sid3 in conn_sessions) cannot call session_allow_pid.
        assert_eq!(
            caller.session_allow_pid(sid3, self_pid),
            Err(-linux_errno::EPERM)
        );
        // Ephemeral `caller` (not in authorized_pids) cannot sync_init sid3 yet.
        assert_eq!(caller.sync_init(sid3, 10), Err(-linux_errno::EPERM));
        // `owner3` (whose conn_sessions holds sid3, like transferred owner_sock) authorizes `self_pid`.
        owner3.session_allow_pid(sid3, self_pid).unwrap();
        // Now `caller` passes session ownership check (times out waiting for INIT, not -EPERM!).
        assert_ne!(caller.sync_init(sid3, 10), Err(-linux_errno::EPERM));
        // Invalid non-positive PID is rejected with -EINVAL.
        assert_eq!(owner3.session_allow_pid(sid3, 0), Err(-linux_errno::EINVAL));

        owner3.umount("/mnt/u3", MNT_FORCE).unwrap();
        drop(caller);
        drop(owner3);
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    fn count_fuse_threads_with_prefix(prefix: &str) -> usize {
        let Ok(entries) = fs::read_dir("/proc/self/task") else {
            return 0;
        };
        entries
            .flatten()
            .filter(|e| {
                fs::read_to_string(e.path().join("comm"))
                    .map(|c| c.trim().starts_with(prefix))
                    .unwrap_or(false)
            })
            .count()
    }

    #[test]
    fn wave_a3_fuse_reactor_256_concurrent_clients_low_threads_and_fast_shutdown() {
        let _ = wc_unix_ipc::raise_nofile_limit(8192);
        assert_eq!(MAX_FUSE_CONNS, 2048);

        let (dir, sock) = temp_sock("a3-fuse-256");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut clients = Vec::with_capacity(256);
        for _ in 0..256 {
            let mut c = FuseBrokerClient::connect(&sock).unwrap();
            assert!(c.list_mounts().unwrap().is_empty());
            clients.push(c);
        }

        // All 256 simultaneous connections perform RPCs with 0 drops.
        for c in &mut clients {
            assert!(!c.vfs_resolve("/mnt/absent").unwrap());
        }

        #[cfg(target_os = "linux")]
        {
            assert_eq!(count_fuse_threads_with_prefix("wc-fuse-client"), 0);
            assert!(
                count_fuse_threads_with_prefix("wc-fuse-broker") < 16,
                "expected < 16 fuse reactor threads"
            );
        }

        // Stop cleanly in < 100ms while all 256 clients are still connected.
        let stop_started = Instant::now();
        server.stop();
        assert!(
            stop_started.elapsed() < Duration::from_millis(100),
            "FuseBrokerServer::stop() took {:?} with 256 live connections",
            stop_started.elapsed()
        );
        assert!(clients[0].list_mounts().is_err());

        drop(clients);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_a3_fuse_reactor_5s_slowloris_eviction_and_healthy_latency() {
        use std::io::Read;
        assert_eq!(FUSE_PARTIAL_FRAME_TIMEOUT, Duration::from_secs(5));

        let (dir, sock) = temp_sock("a3-fuse-5s-slow");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Persistent idle client at frame boundary must survive past 5 seconds.
        let mut idle_client = FuseBrokerClient::connect(&sock).unwrap();
        assert!(idle_client.list_mounts().unwrap().is_empty());

        let mut stalled = Vec::new();
        for _ in 0..4 {
            let mut s = UnixStream::connect(&sock).unwrap();
            s.write_all(&[0x20, 0x00]).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
            stalled.push(s);
        }
        let stall_start = Instant::now();

        let mut healthy = FuseBrokerClient::connect(&sock).unwrap();
        let rpc_start = Instant::now();
        for _ in 0..20 {
            assert!(healthy.list_mounts().unwrap().is_empty());
        }
        let avg_latency = rpc_start.elapsed() / 20;
        assert!(
            avg_latency < Duration::from_millis(5),
            "healthy FUSE client average latency {avg_latency:?} exceeded 5ms under slowloris load"
        );

        for s in &mut stalled {
            let mut buf = [0u8; 1];
            let n = s.read(&mut buf).unwrap_or(0);
            assert_eq!(n, 0, "expected stalled FUSE slowloris peer to receive EOF");
        }
        let elapsed = stall_start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(4500) && elapsed < Duration::from_secs(8),
            "expected ~5s FUSE slowloris eviction, got {elapsed:?}"
        );

        // Idle persistent client must remain connected and functional after 5s!
        assert!(idle_client.list_mounts().unwrap().is_empty());

        drop(healthy);
        drop(idle_client);
        drop(stalled);
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(target_os = "linux")]
    fn count_fds_pointing_to(target: &Path) -> usize {
        let Ok(canon_target) = fs::canonicalize(target) else {
            return 0;
        };
        let Ok(rd) = fs::read_dir("/proc/self/fd") else {
            return 0;
        };
        rd.flatten()
            .filter(|e| fs::read_link(e.path()).ok().as_deref() == Some(canon_target.as_path()))
            .count()
    }

    #[test]
    fn wave_a1_zero_broker_fds_across_3000_passthrough_opens_and_backing_close_lifecycle() {
        use std::os::unix::fs::FileExt;

        let (dir, sock) = temp_sock("a1-3000-zero-fd");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let backing_path = dir.join("wave_a1_3000_backing.bin");
        fs::write(&backing_path, b"DECENTRALIZED_PASSTHROUGH_OK").unwrap();
        let backing_file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&backing_path)
            .unwrap();

        #[cfg(target_os = "linux")]
        let baseline_target_fds = count_fds_pointing_to(&backing_path);
        #[cfg(target_os = "linux")]
        assert_eq!(baseline_target_fds, 1, "only daemon backing_file should be open initially");

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx_stream = UnixStream::from(rx_fd.unwrap());
        daemon_ctl.mount(sid, "/mnt/a1", "fuse.a1", 0, false).unwrap();

        // Register 3,000 backing IDs up front (0 FDs sent/retained in FuseBrokerServer!).
        let mut backing_ids = Vec::with_capacity(3000);
        for _ in 0..3000 {
            backing_ids.push(daemon_ctl.backing_open_meta(sid, 0).unwrap());
        }
        #[cfg(target_os = "linux")]
        assert_eq!(
            count_fds_pointing_to(&backing_path),
            baseline_target_fds,
            "3000 backing_open_meta calls must hold 0 backing FDs in FuseBrokerServer"
        );

        let daemon_bids = backing_ids.clone();
        let sock_d = sock.clone();
        let daemon = thread::spawn(move || {
            let mut wr = FuseBrokerClient::connect(&sock_d).unwrap();
            let mut open_idx = 0usize;
            while let Ok(pkt) = read_stream_packet(&mut rx_stream) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                match abi::FuseOpcode::from_u32(hdr.opcode) {
                    Some(abi::FuseOpcode::Init) => {
                        let caps =
                            abi::FUSE_INIT_EXT | abi::FUSE_PASSTHROUGH | abi::FUSE_PASSTHROUGH_V2;
                        wr.dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(caps)))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let ino = match name {
                            "f.bin" => Some(10u64),
                            "missing_fd.bin" => Some(11u64),
                            "closed_bid.bin" => Some(12u64),
                            _ => None,
                        };
                        match ino {
                            Some(ino) => {
                                let out = abi::FuseEntryOut {
                                    nodeid: ino,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr: file_attr(ino, 28),
                                };
                                wr.dev_write(sid, &build_reply(hdr.unique, 0, &out.to_bytes()))
                                    .unwrap();
                            }
                            None => {
                                wr.dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOENT, &[]))
                                    .unwrap();
                            }
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        if hdr.nodeid == 11 {
                            // FOPEN_PASSTHROUGH + valid backing_id but NO SCM_RIGHTS FD attached -> ENOENT!
                            let out = abi::FuseOpenOut {
                                fh: 11,
                                open_flags: abi::FOPEN_PASSTHROUGH,
                                backing_id: daemon_bids[0],
                            };
                            wr.dev_write(sid, &build_reply(hdr.unique, 0, &out.to_bytes()))
                                .unwrap();
                        } else if hdr.nodeid == 12 {
                            // Closed backing_id even with FD attached -> ENOENT (and FD dropped)!
                            let out = abi::FuseOpenOut {
                                fh: 12,
                                open_flags: abi::FOPEN_PASSTHROUGH,
                                backing_id: daemon_bids[0],
                            };
                            wr.dev_write_with_fd(
                                sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(backing_file.as_raw_fd()),
                            )
                            .unwrap();
                        } else {
                            let bid = daemon_bids[open_idx % daemon_bids.len()];
                            open_idx += 1;
                            let out = abi::FuseOpenOut {
                                fh: open_idx as u64,
                                open_flags: abi::FOPEN_PASSTHROUGH,
                                backing_id: bid,
                            };
                            wr.dev_write_with_fd(
                                sid,
                                &build_reply(hdr.unique, 0, &out.to_bytes()),
                                Some(backing_file.as_raw_fd()),
                            )
                            .unwrap();
                        }
                    }
                    Some(abi::FuseOpcode::Release) => {
                        wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]))
                            .unwrap();
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        let _ = wr.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = wr.dev_write(
                            sid,
                            &build_reply(hdr.unique, -linux_errno::ENOSYS, &[]),
                        );
                    }
                }
            }
        });

        daemon_ctl.sync_init(sid, 3000).unwrap();

        let mut client = FuseBrokerClient::connect(&sock).unwrap();

        // Missing ephemeral FD on FOPEN_PASSTHROUGH + valid backing_id returns -ENOENT.
        assert_eq!(
            client
                .vfs_open_with_fd("/mnt/a1/missing_fd.bin", 0, 0, 0)
                .unwrap_err(),
            -linux_errno::ENOENT
        );

        // Execute 3,000 full passthrough open + direct pread + close cycles across all 3,000 backing IDs!
        let mut buf = [0u8; 28];
        for i in 0..3000 {
            let (rep, fd_opt) = client.vfs_open_with_fd("/mnt/a1/f.bin", 0, 0, 0).unwrap();
            assert!(rep.is_passthrough);
            let f = File::from(fd_opt.expect("ephemeral backing fd must be forwarded to client"));
            if i == 0 || i == 1499 || i == 2999 {
                assert_eq!(f.read_at(&mut buf, 0).unwrap(), 28);
                assert_eq!(&buf, b"DECENTRALIZED_PASSTHROUGH_OK");
            }
            drop(f);
            client.vfs_close(rep.handle_id).unwrap();
        }

        // After 3,000 opens, FuseBrokerServer holds ZERO backing FDs (delta == 0)!
        #[cfg(target_os = "linux")]
        assert_eq!(
            count_fds_pointing_to(&backing_path),
            baseline_target_fds,
            "FuseBrokerServer open backing FD delta must be 0 after 3,000 passthrough opens"
        );

        // Keep an open client passthrough handle while daemon invokes BACKING_CLOSE(backing_ids[0]):
        // 1. Existing client FD remains readable.
        // 2. New open referencing closed backing_ids[0] fails with -ENOENT and drops its FD!
        let (kept_rep, kept_fd) = client.vfs_open_with_fd("/mnt/a1/f.bin", 0, 0, 0).unwrap();
        let kept_file = File::from(kept_fd.unwrap());
        daemon_ctl.backing_close(sid, backing_ids[0]).unwrap();
        assert_eq!(kept_file.read_at(&mut buf, 0).unwrap(), 28);
        assert_eq!(&buf, b"DECENTRALIZED_PASSTHROUGH_OK");
        assert_eq!(
            client
                .vfs_open_with_fd("/mnt/a1/closed_bid.bin", 0, 0, 0)
                .unwrap_err(),
            -linux_errno::ENOENT
        );
        drop(kept_file);
        client.vfs_close(kept_rep.handle_id).unwrap();

        #[cfg(target_os = "linux")]
        assert_eq!(
            count_fds_pointing_to(&backing_path),
            baseline_target_fds,
            "closed_bid rejection must drop ephemeral FD immediately (delta == 0)"
        );

        // Non-regular FD attached to FUSE_RPC_DEV_WRITE (e.g., directory FD) must be rejected with -EINVAL.
        let dir_fd = File::open(&dir).unwrap();
        assert_eq!(
            daemon_ctl
                .dev_write_with_fd(sid, &build_reply(999_999, 0, &[]), Some(dir_fd.as_raw_fd()))
                .unwrap_err(),
            -linux_errno::EINVAL
        );
        drop(dir_fd);

        daemon_ctl.umount("/mnt/a1", 0).unwrap();
        daemon.join().unwrap();
        daemon_ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn wave_a1_fuse_over_io_uring_inline_open_and_payload_create_open_atomic_passthrough() {
        use std::os::unix::fs::FileExt;

        let (dir, sock) = temp_sock("a1-uring-pt");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let open_backing_path = dir.join("uring_open.bin");
        fs::write(&open_backing_path, b"URING_INLINE_OPEN_OK").unwrap();
        let open_backing = File::open(&open_backing_path).unwrap();

        let atomic_backing_path = dir.join("uring_atomic.bin");
        fs::write(&atomic_backing_path, b"URING_PAYLOAD_ATOMIC").unwrap();
        let atomic_backing = File::open(&atomic_backing_path).unwrap();

        let create_backing_path = dir.join("uring_create.bin");
        fs::write(&create_backing_path, b"URING_PAYLOAD_CREATE").unwrap();
        let create_backing = File::open(&create_backing_path).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, _) = daemon_ctl.session_open(false).unwrap();
        let bid_open = daemon_ctl.backing_open_meta(sid, 0).unwrap();
        let bid_atomic = daemon_ctl.backing_open_meta(sid, 0).unwrap();
        let bid_create = daemon_ctl.backing_open_meta(sid, 0).unwrap();

        daemon_ctl.mount(sid, "/mnt/upt", "fuse.upt", 0, false).unwrap();

        // Complete FUSE_INIT over classic channel with FUSE_OVER_IO_URING + FUSE_PASSTHROUGH.
        let init_pkt = daemon_ctl.dev_read(sid, 65536).unwrap();
        let init_hdr = abi::FuseInHeader::decode(&init_pkt[..abi::FuseInHeader::SIZE]).unwrap();
        let caps = abi::FUSE_INIT_EXT
            | abi::FUSE_OVER_IO_URING
            | abi::FUSE_PASSTHROUGH
            | abi::FUSE_PASSTHROUGH_V2;
        daemon_ctl
            .dev_write(sid, &build_reply(init_hdr.unique, 0, &init_out_748(caps)))
            .unwrap();
        let neg = daemon_ctl.sync_init(sid, 3000).unwrap();
        assert!(neg.over_io_uring && neg.passthrough && neg.open_atomic);

        let add = daemon_ctl
            .uring_cmd(
                sid,
                abi::FuseIoUringCmd::AddQueue,
                0,
                0,
                0,
                &abi::FuseUringReqHeader::default(),
                &[],
            )
            .unwrap();
        assert_eq!(add.qid, 0);

        let sock_w = sock.clone();
        let worker = thread::spawn(move || {
            let mut c = FuseBrokerClient::connect(&sock_w).unwrap();
            let mut cur = c
                .uring_cmd(
                    sid,
                    abi::FuseIoUringCmd::Register,
                    0,
                    0,
                    0,
                    &abi::FuseUringReqHeader::default(),
                    &[],
                )
                .unwrap();

            loop {
                let mut hdr = abi::FuseUringReqHeader::default();
                let mut reply_payload: Vec<u8> = Vec::new();
                let mut send_fd: Option<i32> = None;
                let mut is_destroy = false;

                match abi::FuseOpcode::from_u32(cur.opcode) {
                    Some(abi::FuseOpcode::Getattr) => {
                        let attr = dir_attr(abi::FUSE_ROOT_ID);
                        let out = abi::FuseAttrOut {
                            attr_valid: 60,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr,
                        };
                        let bytes = out.to_bytes();
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + bytes.len()) as u32,
                            error: 0,
                            unique: cur.unique,
                        });
                        hdr.set_op_in(&bytes);
                        hdr.ring_ent_in_out.payload_sz = 0;
                    }
                    Some(abi::FuseOpcode::Lookup) => {
                        let name = std::str::from_utf8(&cur.payload)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if name == "existing.bin" {
                            let entry = abi::FuseEntryOut {
                                nodeid: 10,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: file_attr(10, 20),
                            };
                            reply_payload = entry.to_bytes();
                            hdr.set_out_header(&abi::FuseOutHeader {
                                len: (abi::FuseOutHeader::SIZE + reply_payload.len()) as u32,
                                error: 0,
                                unique: cur.unique,
                            });
                            hdr.ring_ent_in_out.payload_sz = reply_payload.len() as u32;
                        } else {
                            hdr.set_out_header(&abi::FuseOutHeader {
                                len: abi::FuseOutHeader::SIZE as u32,
                                error: -linux_errno::ENOENT,
                                unique: cur.unique,
                            });
                            hdr.ring_ent_in_out.payload_sz = 0;
                        }
                    }
                    Some(abi::FuseOpcode::Open) => {
                        // Inline reply in header.op_in (payload_sz == 0)!
                        let open_out = abi::FuseOpenOut {
                            fh: 100,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: bid_open,
                        };
                        let bytes = open_out.to_bytes();
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + bytes.len()) as u32,
                            error: 0,
                            unique: cur.unique,
                        });
                        hdr.set_op_in(&bytes);
                        hdr.ring_ent_in_out.payload_sz = 0;
                        send_fd = Some(open_backing.as_raw_fd());
                    }
                    Some(abi::FuseOpcode::OpenAtomic) => {
                        let name = std::str::from_utf8(&cur.payload[abi::FuseOpenAtomicIn::SIZE..])
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if name == "atomic_new.bin" {
                            // Payload reply (144 bytes = FuseEntryOut 128 + FuseOpenOut 16)!
                            let out = abi::FuseOpenAtomicOut {
                                entry: abi::FuseEntryOut {
                                    nodeid: 20,
                                    generation: 1,
                                    entry_valid: 60,
                                    attr_valid: 60,
                                    entry_valid_nsec: 0,
                                    attr_valid_nsec: 0,
                                    attr: file_attr(20, 20),
                                },
                                open: abi::FuseOpenOut {
                                    fh: 200,
                                    open_flags: abi::FOPEN_PASSTHROUGH,
                                    backing_id: bid_atomic,
                                },
                            };
                            reply_payload = out.to_bytes();
                            hdr.set_out_header(&abi::FuseOutHeader {
                                len: (abi::FuseOutHeader::SIZE + reply_payload.len()) as u32,
                                error: 0,
                                unique: cur.unique,
                            });
                            hdr.ring_ent_in_out.payload_sz = reply_payload.len() as u32;
                            send_fd = Some(atomic_backing.as_raw_fd());
                        } else {
                            // Return ENOSYS so FuseVfs falls back to FUSE_CREATE!
                            hdr.set_out_header(&abi::FuseOutHeader {
                                len: abi::FuseOutHeader::SIZE as u32,
                                error: -linux_errno::ENOSYS,
                                unique: cur.unique,
                            });
                            hdr.ring_ent_in_out.payload_sz = 0;
                        }
                    }
                    Some(abi::FuseOpcode::Create) => {
                        // Payload reply (144 bytes = FuseEntryOut 128 + FuseOpenOut 16)!
                        let entry = abi::FuseEntryOut {
                            nodeid: 30,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            entry_valid_nsec: 0,
                            attr_valid_nsec: 0,
                            attr: file_attr(30, 20),
                        };
                        let open_out = abi::FuseOpenOut {
                            fh: 300,
                            open_flags: abi::FOPEN_PASSTHROUGH,
                            backing_id: bid_create,
                        };
                        reply_payload = entry.to_bytes();
                        open_out.encode_into(&mut reply_payload);
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: (abi::FuseOutHeader::SIZE + reply_payload.len()) as u32,
                            error: 0,
                            unique: cur.unique,
                        });
                        hdr.ring_ent_in_out.payload_sz = reply_payload.len() as u32;
                        send_fd = Some(create_backing.as_raw_fd());
                    }
                    Some(abi::FuseOpcode::Release) => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: 0,
                            unique: cur.unique,
                        });
                    }
                    Some(abi::FuseOpcode::Destroy) => {
                        is_destroy = true;
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: 0,
                            unique: cur.unique,
                        });
                    }
                    _ => {
                        hdr.set_out_header(&abi::FuseOutHeader {
                            len: abi::FuseOutHeader::SIZE as u32,
                            error: -linux_errno::ENOSYS,
                            unique: cur.unique,
                        });
                    }
                }

                if is_destroy {
                    let _ = c.uring_commit_only_with_fd(
                        sid,
                        cur.qid,
                        cur.commit_id,
                        &hdr,
                        &reply_payload,
                        send_fd,
                    );
                    break;
                }
                match c.uring_cmd_with_fd(
                    sid,
                    abi::FuseIoUringCmd::CommitAndFetch,
                    cur.qid,
                    cur.commit_id,
                    0,
                    &hdr,
                    &reply_payload,
                    send_fd,
                ) {
                    Ok(next) => cur = next,
                    Err(_) => break,
                }
            }
        });

        // Wait until the worker's REGISTER reaches the transport so the first VFS
        // request is deterministically routed through the FUSE_OVER_IO_URING queue.
        let reg_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while daemon_ctl.metrics(sid).unwrap().uring_register_calls == 0
            && std::time::Instant::now() < reg_deadline
        {
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_millis(10));

        let mut client = FuseBrokerClient::connect(&sock).unwrap();

        // 1. Inline FUSE_OPEN via FUSE_OVER_IO_URING COMMIT_AND_FETCH.
        let (r1, fd1) = client.vfs_open_with_fd("/mnt/upt/existing.bin", 0, 0, 0).unwrap();
        assert!(r1.is_passthrough);
        let f1 = File::from(fd1.expect("inline uring OPEN must forward backing fd"));
        let mut b1 = [0u8; 20];
        assert_eq!(f1.read_at(&mut b1, 0).unwrap(), 20);
        assert_eq!(&b1, b"URING_INLINE_OPEN_OK");
        drop(f1);
        client.vfs_close(r1.handle_id).unwrap();

        // 2. Payload FUSE_OPEN_ATOMIC via FUSE_OVER_IO_URING COMMIT_AND_FETCH.
        let (r2, fd2) = client
            .vfs_open_with_fd("/mnt/upt/atomic_new.bin", LINUX_O_CREAT | LINUX_O_RDWR, 0o644, 0)
            .unwrap();
        assert!(r2.is_passthrough);
        let f2 = File::from(fd2.expect("payload uring OPEN_ATOMIC must forward backing fd"));
        let mut b2 = [0u8; 20];
        assert_eq!(f2.read_at(&mut b2, 0).unwrap(), 20);
        assert_eq!(&b2, b"URING_PAYLOAD_ATOMIC");
        drop(f2);
        client.vfs_close(r2.handle_id).unwrap();

        // 3. Payload FUSE_CREATE fallback (after OPEN_ATOMIC -> ENOSYS) via COMMIT_AND_FETCH.
        let (r3, fd3) = client
            .vfs_open_with_fd("/mnt/upt/create_new.bin", LINUX_O_CREAT | LINUX_O_RDWR, 0o644, 0)
            .unwrap();
        assert!(r3.is_passthrough);
        let f3 = File::from(fd3.expect("payload uring CREATE must forward backing fd"));
        let mut b3 = [0u8; 20];
        assert_eq!(f3.read_at(&mut b3, 0).unwrap(), 20);
        assert_eq!(&b3, b"URING_PAYLOAD_CREATE");
        drop(f3);
        client.vfs_close(r3.handle_id).unwrap();

        // Verify 0 backing FDs retained in FuseBrokerServer across all three paths!
        #[cfg(target_os = "linux")]
        {
            assert_eq!(count_fds_pointing_to(&open_backing_path), 1);
            assert_eq!(count_fds_pointing_to(&atomic_backing_path), 1);
            assert_eq!(count_fds_pointing_to(&create_backing_path), 1);
        }

        daemon_ctl.umount("/mnt/upt", 0).unwrap();
        worker.join().unwrap();
        daemon_ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round13_defect2_per_mount_vfs_cap_prevents_cross_mount_starvation() {
        let (dir, sock) = temp_sock("r13-d2-isolation");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Mount 1: `/mnt/slow` — responds to INIT/LOOKUP/OPEN, stalls all FUSE_READ forever until aborted.
        let mut slow_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (slow_sid, slow_rx) = slow_ctl.session_open(true).unwrap();
        let mut slow_rx = UnixStream::from(slow_rx.unwrap());
        let slow_sock = sock.clone();
        let slow_reads_seen = Arc::new(AtomicUsize::new(0));
        let slow_reads_seen_bg = Arc::clone(&slow_reads_seen);
        let slow_daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&slow_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut slow_rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(slow_sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let ent = abi::FuseEntryOut {
                            nodeid: 2,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: file_attr(2, 16),
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(slow_sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Open as u32 => {
                        let open = abi::FuseOpenOut {
                            fh: 11,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        let _ = reply_ctl
                            .dev_write(slow_sid, &build_reply(hdr.unique, 0, &open.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Read as u32 => {
                        // Intentionally never reply so worker threads stay stalled!
                        slow_reads_seen_bg.fetch_add(1, Ordering::AcqRel);
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(slow_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(slow_sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        slow_ctl
            .mount(slow_sid, "/mnt/slow", "slowfs", 0, true)
            .unwrap();

        // Mount 2: `/mnt/fast` — healthy mount serving `/mnt/fast/f` immediately.
        let mut fast_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (fast_sid, fast_rx) = fast_ctl.session_open(true).unwrap();
        let mut fast_rx = UnixStream::from(fast_rx.unwrap());
        let fast_sock = sock.clone();
        let fast_daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&fast_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut fast_rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(fast_sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let ent = abi::FuseEntryOut {
                            nodeid: 3,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: file_attr(3, 7),
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(fast_sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Open as u32 => {
                        let open = abi::FuseOpenOut {
                            fh: 22,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        let _ = reply_ctl
                            .dev_write(fast_sid, &build_reply(hdr.unique, 0, &open.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Read as u32 => {
                        let _ =
                            reply_ctl.dev_write(fast_sid, &build_reply(hdr.unique, 0, b"FAST_OK"));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(fast_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(fast_sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        fast_ctl
            .mount(fast_sid, "/mnt/fast", "fastfs", 0, true)
            .unwrap();

        // Open `/mnt/slow/f` and launch 10 concurrent stalled reads (> old pool size 8 AND > cap 4).
        let mut slow_owner = FuseBrokerClient::connect(&sock).unwrap();
        let slow_handle = slow_owner.vfs_open("/mnt/slow/f", 0, 0, 0).unwrap().handle_id;
        let mut slow_threads = Vec::new();
        for _ in 0..10 {
            let s = sock.clone();
            slow_threads.push(thread::spawn(move || {
                let mut c = FuseBrokerClient::connect(&s).unwrap();
                c.vfs_read(slow_handle, 0, 16, false)
            }));
        }

        // Wait until all 4 per-mount active slots on `/mnt/slow` are occupied and 6 are queued.
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while slow_reads_seen.load(Ordering::Acquire) < MAX_FUSE_VFS_WORKERS_PER_MOUNT
            && Instant::now() < wait_dl
        {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(40));
        assert_eq!(
            slow_reads_seen.load(Ordering::Acquire),
            MAX_FUSE_VFS_WORKERS_PER_MOUNT,
            "stalled mount must be capped at MAX_FUSE_VFS_WORKERS_PER_MOUNT active workers"
        );

        // Also send 2 queued requests over raw sockets and disconnect them immediately while queued.
        for _ in 0..2 {
            let raw = UnixStream::connect(&sock).unwrap();
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_READ);
            enc.u64(slow_handle);
            enc.u64(0);
            enc.u32(16);
            enc.u8(0);
            protocol::send_frame(raw.as_raw_fd(), &enc.finish(), &[]).unwrap();
            thread::sleep(Duration::from_millis(10));
            drop(raw);
        }

        // Healthy `/mnt/fast/f` must complete immediately while `/mnt/slow` remains stalled!
        let mut fast_client = FuseBrokerClient::connect(&sock).unwrap();
        let t0 = Instant::now();
        let fast_open = fast_client.vfs_open("/mnt/fast/f", 0, 0, 0).unwrap();
        let data = fast_client
            .vfs_read(fast_open.handle_id, 0, 16, false)
            .unwrap();
        let fast_elapsed = t0.elapsed();
        assert_eq!(data, b"FAST_OK");
        assert!(
            fast_elapsed < Duration::from_millis(100),
            "healthy /mnt/fast read took {fast_elapsed:?} while /mnt/slow was stalled"
        );
        fast_client.vfs_close(fast_open.handle_id).unwrap();

        // Clean `umount("/mnt/slow", 0)` must NOT deadlock behind the 4 stalled reads and must
        // unblock all active + queued `/mnt/slow` clients promptly!
        let umount_t0 = Instant::now();
        slow_ctl.umount("/mnt/slow", 0).unwrap();
        assert!(
            umount_t0.elapsed() < Duration::from_secs(2),
            "clean umount on stalled mount took too long: {:?}",
            umount_t0.elapsed()
        );
        for h in slow_threads {
            let res = h.join().unwrap();
            assert!(
                res.is_err(),
                "stalled /mnt/slow read must fail cleanly after umount"
            );
        }

        drop(slow_owner);
        fast_ctl.umount("/mnt/fast", 0).unwrap();
        slow_daemon.join().unwrap();
        fast_daemon.join().unwrap();
        slow_ctl.session_close(slow_sid).unwrap();
        fast_ctl.session_close(fast_sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round13_defect3_and_4_worker_pool_concurrent_idle_exit_and_boundary_churn() {
        let state = Arc::new(BrokerState::new(Arc::new(FuseBroker::new()), None));
        let wake = Arc::new(wc_unix_ipc::WakePipe::new().unwrap());
        let (done_tx, done_rx) = mpsc::channel::<FuseWorkerResult>();

        // Part 1 (Defect 4): 8 idle workers must exit concurrently around 500ms (< 1.0s),
        // NOT sequentially over 8 * 500ms = 4.0s!
        let mut pool = FuseWorkerPool::with_idle_timeout(
            Arc::clone(&state),
            Arc::clone(&wake),
            done_tx.clone(),
            wc_unix_ipc::current_euid(),
            8,
            64,
            Duration::from_millis(500),
            "wc-test-idle",
        );

        // Create a stalled session whose sync_init blocks workers until we abort it, so all 8
        // workers are guaranteed to be alive simultaneously.
        let (sid, _) = state.create_session(false, None).unwrap();
        let mut init_req = Encoder::new();
        init_req.u16(FUSE_RPC_SYNC_INIT);
        init_req.u64(sid);
        init_req.u32(5_000);
        let req_payload = init_req.finish();
        for cid in 1..=8u64 {
            pool.submit(FuseWorkerJob::Request {
                conn_id: cid,
                mount_key: None,
                unmounted_session: None,
                payload: req_payload.clone(),
                in_fds: Vec::new(),
                conn_sessions: vec![sid],
                conn_handles: Vec::new(),
                peer_pid: None,
                redirect_ctx: MountRedirectCtx::default(),
            })
            .unwrap();
        }
        assert_eq!(pool.alive_workers(), 8);
        // Release all 8 workers simultaneously by aborting the session.
        let _ = state.release_session(sid, true);
        for _ in 0..8 {
            done_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        }
        let idle_start = Instant::now();
        let exit_dl = Instant::now() + Duration::from_secs(2);
        while pool.alive_workers() > 0 && Instant::now() < exit_dl {
            thread::sleep(Duration::from_millis(10));
        }
        let exit_elapsed = idle_start.elapsed();
        assert_eq!(pool.alive_workers(), 0, "all 8 workers must exit when idle");
        assert!(
            exit_elapsed < Duration::from_millis(1000),
            "concurrent idle exit of 8 workers took {exit_elapsed:?} (expected < 1.0s)"
        );
        pool.shutdown();

        // Part 2 (Defect 3): Tight idle-timeout boundary churn must NEVER strand a job.
        let (churn_tx, churn_rx) = mpsc::channel::<FuseWorkerResult>();
        let mut churn_pool = FuseWorkerPool::with_idle_timeout(
            Arc::clone(&state),
            Arc::clone(&wake),
            churn_tx,
            wc_unix_ipc::current_euid(),
            2,
            64,
            Duration::from_millis(15),
            "wc-test-churn",
        );
        let mut fast_req = Encoder::new();
        fast_req.u16(FUSE_RPC_LIST_MOUNTS);
        let fast_payload = fast_req.finish();

        let mut total_submitted = 0usize;
        for round in 0..60u64 {
            // Sleep right across the 15ms worker idle exit boundary to hammer exit-vs-submit.
            let sleep_ms = 13 + (round % 5);
            thread::sleep(Duration::from_millis(sleep_ms));
            let batch = 1 + (round as usize % 3);
            for j in 0..batch {
                total_submitted += 1;
                churn_pool
                    .submit(FuseWorkerJob::Request {
                        conn_id: round * 10 + j as u64 + 1,
                        mount_key: None,
                        unmounted_session: None,
                        payload: fast_payload.clone(),
                        in_fds: Vec::new(),
                        conn_sessions: Vec::new(),
                        conn_handles: Vec::new(),
                        peer_pid: None,
                        redirect_ctx: MountRedirectCtx::default(),
                    })
                    .unwrap();
            }
            for _ in 0..batch {
                let res = churn_rx
                    .recv_timeout(Duration::from_secs(1))
                    .expect("submitted job was stranded at idle-exit boundary");
                assert!(res.reply.is_ok());
            }
        }
        assert!(total_submitted >= 60);
        churn_pool.shutdown();
    }

    #[test]
    fn round13_defect5_fuse_reactor_half_close_delivers_vfs_stat_reply() {
        use std::net::Shutdown;

        let (dir, sock) = temp_sock("r13-d5-half-close");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut daemon_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = daemon_ctl.session_open(true).unwrap();
        let mut rx = UnixStream::from(rx_fd.unwrap());
        let reply_sock = sock.clone();
        let daemon_thread = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&reply_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        // Delay slightly so the client socket is guaranteed to sit in
                        // FuseInFlight::VfsWork when POLLRDHUP arrives from shutdown(SHUT_WR).
                        thread::sleep(Duration::from_millis(30));
                        let ent = abi::FuseEntryOut {
                            nodeid: 9,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: file_attr(9, 4321),
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        daemon_ctl
            .mount(sid, "/mnt/hc", "hcfs", 0, true)
            .unwrap();

        // Send FUSE_RPC_VFS_STAT and immediately half-close write side (`shutdown(SHUT_WR)`).
        let stream = UnixStream::connect(&sock).unwrap();
        let mut enc = Encoder::new();
        enc.u16(FUSE_RPC_VFS_STAT);
        enc.str("/mnt/hc/hello");
        enc.u8(1);
        protocol::send_frame(stream.as_raw_fd(), &enc.finish(), &[]).unwrap();
        stream.shutdown(Shutdown::Write).unwrap();

        let (reply_bytes, _fds) = protocol::recv_frame(stream.as_raw_fd())
            .expect("half-closed FUSE VFS_STAT client must still receive reply");
        let mut dec = Decoder::new(&reply_bytes);
        let st = dec.i32().unwrap();
        assert_eq!(st, 0, "expected VFS_STAT status 0 after shutdown(SHUT_WR)");
        let body = dec.bytes().unwrap();
        let mut body_dec = Decoder::new(body);
        let attr = decode_attr(&mut body_dec).unwrap();
        assert_eq!(attr.ino, 9);
        assert_eq!(attr.size, 4321);

        drop(stream);
        daemon_ctl.umount("/mnt/hc", 0).unwrap();
        daemon_thread.join().unwrap();
        daemon_ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round14_defect2_six_stalled_mounts_never_starve_healthy_mount_or_clean_umount() {
        let (dir, sock) = temp_sock("r14-d2-multi-mount");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut slow_ctls = Vec::new();
        let mut slow_sids = Vec::new();
        let mut slow_daemons = Vec::new();
        let mut slow_owners = Vec::new();
        let mut slow_threads = Vec::new();
        let total_slow_reads = Arc::new(AtomicUsize::new(0));

        // Mount 6 stalled FUSE mounts (/mnt/s0..s5), 4 concurrent stalled VFS_READs each.
        for idx in 0..6usize {
            let mp = format!("/mnt/s{idx}");
            let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
            let (sid, rx_fd) = ctl.session_open(true).unwrap();
            let mut rx = UnixStream::from(rx_fd.unwrap());
            let r_sock = sock.clone();
            let reads_cnt = Arc::clone(&total_slow_reads);
            let daemon = thread::spawn(move || {
                let mut reply_ctl = FuseBrokerClient::connect(&r_sock).unwrap();
                while let Ok(pkt) = read_stream_packet(&mut rx) {
                    let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                    match hdr.opcode {
                        x if x == abi::FuseOpcode::Init as u32 => {
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                        }
                        x if x == abi::FuseOpcode::Lookup as u32 => {
                            let ent = abi::FuseEntryOut {
                                nodeid: 2,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                attr: file_attr(2, 16),
                                ..Default::default()
                            };
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                        }
                        x if x == abi::FuseOpcode::Open as u32 => {
                            let open = abi::FuseOpenOut {
                                fh: 10 + idx as u64,
                                open_flags: 0,
                                backing_id: 0,
                            };
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, &open.to_bytes()));
                        }
                        x if x == abi::FuseOpcode::Read as u32 => {
                            reads_cnt.fetch_add(1, Ordering::AcqRel);
                            // Intentionally stall forever until unmount/abort.
                        }
                        x if x == abi::FuseOpcode::Destroy as u32 => {
                            let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                            break;
                        }
                        _ => {
                            let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        }
                    }
                }
            });
            ctl.mount(sid, &mp, "slowfs", 0, true).unwrap();
            let mut owner = FuseBrokerClient::connect(&sock).unwrap();
            let handle = owner.vfs_open(&format!("{mp}/f"), 0, 0, 0).unwrap().handle_id;
            for _ in 0..4 {
                let s = sock.clone();
                slow_threads.push(thread::spawn(move || {
                    let mut c = FuseBrokerClient::connect(&s).unwrap();
                    c.vfs_read(handle, 0, 16, false)
                }));
            }
            slow_ctls.push(ctl);
            slow_sids.push(sid);
            slow_daemons.push(daemon);
            slow_owners.push(owner);
        }

        // Wait until all 6 stalled mounts occupy their capped worker slots (4+4+2+2+2+2 = 16).
        let wait_dl = Instant::now() + Duration::from_secs(2);
        while total_slow_reads.load(Ordering::Acquire) < 16 && Instant::now() < wait_dl {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(30));

        // Mount healthy `/mnt/healthy` and verify VFS_STAT completes immediately (< 50 ms).
        let mut healthy_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (h_sid, h_rx_fd) = healthy_ctl.session_open(true).unwrap();
        let mut h_rx = UnixStream::from(h_rx_fd.unwrap());
        let h_sock = sock.clone();
        let healthy_daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&h_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut h_rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(h_sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let ent = abi::FuseEntryOut {
                            nodeid: 42,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: file_attr(42, 777),
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(h_sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(h_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(h_sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        healthy_ctl
            .mount(h_sid, "/mnt/healthy", "healthyfs", 0, true)
            .unwrap();

        let mut hc = FuseBrokerClient::connect(&sock).unwrap();
        let stat_t0 = Instant::now();
        let attr = hc.vfs_stat("/mnt/healthy/ok", true).unwrap();
        let stat_elapsed = stat_t0.elapsed();
        assert_eq!(attr.ino, 42);
        assert_eq!(attr.size, 777);
        assert!(
            stat_elapsed < Duration::from_millis(100),
            "healthy mount VFS_STAT took {stat_elapsed:?} while 6 mounts were stalled"
        );

        // Clean `FUSE_RPC_UMOUNT("/mnt/s0", 0)` must execute via dedicated `umount_pool`
        // immediately without blocking behind saturated VFS workers.
        let um_t0 = Instant::now();
        slow_ctls[0].umount("/mnt/s0", 0).unwrap();
        let um_elapsed = um_t0.elapsed();
        assert!(
            um_elapsed < Duration::from_millis(200),
            "clean umount on /mnt/s0 took {um_elapsed:?} while 6 mounts were stalled"
        );

        // Clean up remaining mounts.
        for idx in 1..6usize {
            slow_ctls[idx].umount(&format!("/mnt/s{idx}"), 0).unwrap();
        }
        healthy_ctl.umount("/mnt/healthy", 0).unwrap();
        for h in slow_threads {
            let _ = h.join().unwrap();
        }
        drop(slow_owners);
        for d in slow_daemons {
            d.join().unwrap();
        }
        healthy_daemon.join().unwrap();
        for (mut ctl, sid) in slow_ctls.into_iter().zip(slow_sids) {
            ctl.session_close(sid).unwrap();
        }
        healthy_ctl.session_close(h_sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round14_defect4_coalesced_cleanup_handles_never_blocks_vfs_or_drops_handles() {
        // Part 1: Direct scheduler backpressure test — verify failed `vfs_pool.submit`
        // preserves every handle ID in `pending_cleanup_handles` with ZERO drops.
        let broker_state = Arc::new(BrokerState::new(Arc::new(FuseBroker::new()), None));
        let wake = Arc::new(wc_unix_ipc::WakePipe::new().unwrap());
        let (done_tx, _done_rx) = mpsc::channel::<FuseWorkerResult>();
        let mut zero_queue_pool = FuseWorkerPool::new(
            Arc::clone(&broker_state),
            Arc::clone(&wake),
            done_tx,
            wc_unix_ipc::current_euid(),
            1,
            0, // Always returns backpressure (-EAGAIN) on submit
            "wc-test-bp",
        );
        let mut sched = MountVfsScheduler::new();
        sched.submit_cleanup(&broker_state, (1..=260u64).collect(), &mut zero_queue_pool);
        assert_eq!(
            sched
                .mounts
                .get(&0)
                .map_or(0, |q| q.pending_cleanup_handles.len()),
            260,
            "all 260 cleanup handle IDs must be retained on worker-pool backpressure"
        );
        assert_eq!(
            sched.mounts.get(&0).map_or(0, |q| q.waiting.len()),
            0,
            "cleanup handles must stay strictly outside client waiting queue"
        );
        zero_queue_pool.shutdown();

        // Part 2: End-to-end 260 disconnecting handle-owning clients on `/mnt/slow2`.
        let (dir, sock) = temp_sock("r14-d4-cleanup");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let mut rx = UnixStream::from(rx_fd.unwrap());
        let r_sock = sock.clone();
        let allow_release = Arc::new(AtomicBool::new(false));
        let allow_release_bg = Arc::clone(&allow_release);
        let deferred_releases = Arc::new(Mutex::new(Vec::<u64>::new()));
        let deferred_releases_bg = Arc::clone(&deferred_releases);
        let releases_seen = Arc::new(AtomicUsize::new(0));
        let releases_seen_bg = Arc::clone(&releases_seen);
        let daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&r_sock).unwrap();
            let mut next_fh = 1u64;
            while let Ok(pkt) = read_stream_packet(&mut rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let ent = abi::FuseEntryOut {
                            nodeid: 7,
                            generation: 1,
                            entry_valid: 60,
                            attr_valid: 60,
                            attr: file_attr(7, 123),
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Open as u32 => {
                        let open = abi::FuseOpenOut {
                            fh: next_fh,
                            open_flags: 0,
                            backing_id: 0,
                        };
                        next_fh += 1;
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &open.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Release as u32 => {
                        let mut deferred = deferred_releases_bg.lock().unwrap();
                        if allow_release_bg.load(Ordering::Acquire) {
                            let pending: Vec<u64> = deferred.drain(..).collect();
                            drop(deferred);
                            for u in pending {
                                let _ = reply_ctl.dev_write(sid, &build_reply(u, 0, &[]));
                                releases_seen_bg.fetch_add(1, Ordering::AcqRel);
                            }
                            let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                            releases_seen_bg.fetch_add(1, Ordering::AcqRel);
                        } else {
                            deferred.push(hdr.unique);
                        }
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let pending: Vec<u64> = deferred_releases_bg.lock().unwrap().drain(..).collect();
                        for u in pending {
                            let _ = reply_ctl.dev_write(sid, &build_reply(u, 0, &[]));
                            releases_seen_bg.fetch_add(1, Ordering::AcqRel);
                        }
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        ctl.mount(sid, "/mnt/slow2", "slow2fs", 0, true).unwrap();

        // Open 260 handle-owning connections and disconnect all of them while RELEASE stalls.
        let mut clients = Vec::with_capacity(260);
        for _ in 0..260 {
            let mut c = FuseBrokerClient::connect(&sock).unwrap();
            let _ = c.vfs_open("/mnt/slow2/f", 0, 0, 0).unwrap();
            clients.push(c);
        }
        drop(clients);
        // Wait until at least 1 stalled RELEASE arrives in the daemon.
        let r_dl = Instant::now() + Duration::from_secs(2);
        while deferred_releases.lock().unwrap().is_empty() && Instant::now() < r_dl {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(30));

        // Client VFS_STAT must NOT get -EAGAIN despite 260 pending disconnect handle cleanups!
        let stat_sock = sock.clone();
        let stat_handle = thread::spawn(move || {
            let mut sc = FuseBrokerClient::connect(&stat_sock).unwrap();
            sc.vfs_stat("/mnt/slow2/f", true)
        });
        thread::sleep(Duration::from_millis(20));

        // Unblock RELEASE and flush all deferred RELEASE replies immediately.
        let flushed: Vec<u64> = {
            let mut deferred = deferred_releases.lock().unwrap();
            allow_release.store(true, Ordering::Release);
            deferred.drain(..).collect()
        };
        for u in flushed {
            ctl.dev_write(sid, &build_reply(u, 0, &[])).unwrap();
            releases_seen.fetch_add(1, Ordering::AcqRel);
        }
        let stat_attr = stat_handle
            .join()
            .unwrap()
            .expect("VFS_STAT must never fail with -EAGAIN due to CleanupHandles");
        assert_eq!(stat_attr.ino, 7);

        let dl = Instant::now() + Duration::from_secs(5);
        while releases_seen.load(Ordering::Acquire) < 260 && Instant::now() < dl {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            releases_seen.load(Ordering::Acquire),
            260,
            "all 260 coalesced handles must be released without dropping any"
        );

        ctl.umount("/mnt/slow2", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round14_defect5_cross_mount_symlink_hop_charges_target_mount_not_source() {
        let (dir, sock) = temp_sock("r14-d5-cross-symlink");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();

        // Healthy mount `/mnt/fast`: serves `/mnt/fast/regular` immediately and
        // `/mnt/fast/sym` as a symlink pointing to `/mnt/slow/hang`.
        let mut fast_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (fast_sid, fast_rx_fd) = fast_ctl.session_open(true).unwrap();
        let mut fast_rx = UnixStream::from(fast_rx_fd.unwrap());
        let fast_sock = sock.clone();
        let fast_daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&fast_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut fast_rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                let body = &pkt[abi::FuseInHeader::SIZE..];
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(fast_sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let name = std::str::from_utf8(body)
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        let ent = if name == "sym" {
                            abi::FuseEntryOut {
                                nodeid: 10,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                attr: abi::FuseAttr {
                                    ino: 10,
                                    size: 14,
                                    mode: S_IFLNK | 0o777,
                                    nlink: 1,
                                    ..Default::default()
                                },
                                ..Default::default()
                            }
                        } else {
                            abi::FuseEntryOut {
                                nodeid: 11,
                                generation: 1,
                                entry_valid: 60,
                                attr_valid: 60,
                                attr: file_attr(11, 555),
                                ..Default::default()
                            }
                        };
                        let _ = reply_ctl
                            .dev_write(fast_sid, &build_reply(hdr.unique, 0, &ent.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Readlink as u32 => {
                        let _ = reply_ctl.dev_write(
                            fast_sid,
                            &build_reply(hdr.unique, 0, b"/mnt/slow/hang"),
                        );
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(fast_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(fast_sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        fast_ctl
            .mount(fast_sid, "/mnt/fast", "fastfs", 0, true)
            .unwrap();

        // Stalled mount `/mnt/slow`: stalls all LOOKUP("hang") requests forever until unmounted.
        let mut slow_ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (slow_sid, slow_rx_fd) = slow_ctl.session_open(true).unwrap();
        let mut slow_rx = UnixStream::from(slow_rx_fd.unwrap());
        let slow_sock = sock.clone();
        let slow_lookups = Arc::new(AtomicUsize::new(0));
        let slow_lookups_bg = Arc::clone(&slow_lookups);
        let slow_daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&slow_sock).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut slow_rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(slow_sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        slow_lookups_bg.fetch_add(1, Ordering::AcqRel);
                        // Stall forever until unmount.
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(slow_sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(slow_sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        slow_ctl
            .mount(slow_sid, "/mnt/slow", "slowfs", 0, true)
            .unwrap();

        // Launch 6 concurrent VFS_STAT("/mnt/fast/sym") requests (> per-mount cap 4).
        let mut sym_threads = Vec::new();
        for _ in 0..6 {
            let s = sock.clone();
            sym_threads.push(thread::spawn(move || {
                let mut c = FuseBrokerClient::connect(&s).unwrap();
                c.vfs_stat("/mnt/fast/sym", true)
            }));
        }

        // Wait until `/mnt/slow` receives its capped 4 concurrent lookups.
        let dl = Instant::now() + Duration::from_secs(2);
        while slow_lookups.load(Ordering::Acquire) < MAX_FUSE_VFS_WORKERS_PER_MOUNT
            && Instant::now() < dl
        {
            thread::sleep(Duration::from_millis(5));
        }
        thread::sleep(Duration::from_millis(40));
        assert_eq!(
            slow_lookups.load(Ordering::Acquire),
            MAX_FUSE_VFS_WORKERS_PER_MOUNT,
            "cross-mount symlink redirects must enforce /mnt/slow's per-mount worker cap"
        );

        // `/mnt/fast/regular` MUST complete immediately (< 50 ms), proving `/mnt/fast`'s
        // worker quota was released on the cross-mount hop to `/mnt/slow`!
        let mut fc = FuseBrokerClient::connect(&sock).unwrap();
        let t0 = Instant::now();
        let attr = fc.vfs_stat("/mnt/fast/regular", true).unwrap();
        let elapsed = t0.elapsed();
        assert_eq!(attr.ino, 11);
        assert_eq!(attr.size, 555);
        assert!(
            elapsed < Duration::from_millis(50),
            "/mnt/fast/regular took {elapsed:?} while 6 cross-mount symlinks stalled on /mnt/slow"
        );

        // Clean unmount `/mnt/slow` unblocks all 6 redirected symlink callers.
        slow_ctl.umount("/mnt/slow", 0).unwrap();
        for h in sym_threads {
            assert!(h.join().unwrap().is_err());
        }

        fast_ctl.umount("/mnt/fast", 0).unwrap();
        slow_daemon.join().unwrap();
        fast_daemon.join().unwrap();
        slow_ctl.session_close(slow_sid).unwrap();
        fast_ctl.session_close(fast_sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round15_defect4_vfs_statfs_propagates_eloop_and_enforces_path_max() {
        // Direct path-validation checks for PATH_MAX (4096) and NAME_MAX (255).
        let exact_comp = format!("/mnt/{}", "a".repeat(LINUX_NAME_MAX));
        assert!(canonicalize_fuse_path(&exact_comp, false).is_ok());
        let over_comp = format!("/mnt/{}", "a".repeat(LINUX_NAME_MAX + 1));
        assert_eq!(
            canonicalize_fuse_path(&over_comp, false),
            Err(-linux_errno::ENAMETOOLONG)
        );
        let mut exact_4096 = String::from("/mnt");
        while exact_4096.len() + 200 <= LINUX_PATH_MAX {
            exact_4096.push('/');
            exact_4096.push_str(&"b".repeat(199));
        }
        let rem = LINUX_PATH_MAX - exact_4096.len();
        if rem > 1 {
            exact_4096.push('/');
            exact_4096.push_str(&"c".repeat(rem - 1));
        }
        assert_eq!(exact_4096.len(), LINUX_PATH_MAX);
        assert!(canonicalize_fuse_path(&exact_4096, false).is_ok());
        let over_4096 = format!("{exact_4096}x");
        assert_eq!(over_4096.len(), LINUX_PATH_MAX + 1);
        assert_eq!(
            validate_wire_path(&over_4096),
            Err(-linux_errno::ENAMETOOLONG)
        );
        assert_eq!(
            canonicalize_fuse_path(&over_4096, false),
            Err(-linux_errno::ENAMETOOLONG)
        );

        let (dir, sock) = temp_sock("r15-d4-statfs-eloop");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();
        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();
        let (sid, rx_fd) = ctl.session_open(true).unwrap();
        let mut rx = UnixStream::from(rx_fd.unwrap());

        let sock_bg = sock.clone();
        let daemon = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&sock_bg).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Getattr as u32 => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 1,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: abi::FuseAttr {
                                ino: hdr.nodeid,
                                mode: libc::S_IFDIR as u32 | 0o755,
                                nlink: 2,
                                blksize: 4096,
                                ..Default::default()
                            },
                        };
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &out.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let name = std::str::from_utf8(&pkt[abi::FuseInHeader::SIZE..])
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if name == "loop" {
                            let entry = abi::FuseEntryOut {
                                nodeid: 42,
                                generation: 1,
                                entry_valid: 1,
                                attr_valid: 1,
                                attr: abi::FuseAttr {
                                    ino: 42,
                                    mode: libc::S_IFLNK as u32 | 0o777,
                                    nlink: 1,
                                    size: 14,
                                    blksize: 4096,
                                    ..Default::default()
                                },
                                ..Default::default()
                            };
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, &entry.to_bytes()));
                        } else if name == "expand" {
                            let entry = abi::FuseEntryOut {
                                nodeid: 43,
                                generation: 1,
                                entry_valid: 1,
                                attr_valid: 1,
                                attr: abi::FuseAttr {
                                    ino: 43,
                                    mode: libc::S_IFLNK as u32 | 0o777,
                                    nlink: 1,
                                    size: 4096,
                                    blksize: 4096,
                                    ..Default::default()
                                },
                                ..Default::default()
                            };
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, &entry.to_bytes()));
                        } else {
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOENT, &[]));
                        }
                    }
                    x if x == abi::FuseOpcode::Readlink as u32 => {
                        if hdr.nodeid == 42 {
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, b"/mnt/test/loop"));
                        } else if hdr.nodeid == 43 {
                            // Absolute symlink target that expands past PATH_MAX when composed with `/tail`.
                            let mut huge = String::from("/mnt/test");
                            for _ in 0..21 {
                                huge.push('/');
                                huge.push_str(&"z".repeat(199));
                            }
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, 0, huge.as_bytes()));
                        } else {
                            let _ = reply_ctl
                                .dev_write(sid, &build_reply(hdr.unique, -linux_errno::ENOENT, &[]));
                        }
                    }
                    x if x == abi::FuseOpcode::Statfs as u32 => {
                        let out = abi::FuseStatfsOut {
                            st: abi::FuseKstatfs {
                                blocks: 1000,
                                bfree: 500,
                                bavail: 500,
                                files: 100,
                                ffree: 50,
                                bsize: 4096,
                                namelen: 255,
                                frsize: 4096,
                                padding: 0,
                                spare: [0; 6],
                            },
                        };
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &out.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });
        ctl.mount(sid, "/mnt/test", "loopfs", 0, true).unwrap();

        let call_statfs = |c: &mut FuseBrokerClient, path: &str| -> Result<u64, i32> {
            let mut enc = Encoder::new();
            enc.u16(FUSE_RPC_VFS_STATFS);
            enc.str(path);
            let (body, _) = c.call(&enc.finish(), &[])?;
            let mut dec = Decoder::new(&body);
            dec.u64()
        };

        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        // 1. Mount root statfs succeeds.
        assert_eq!(call_statfs(&mut client, "/mnt/test"), Ok(1000));
        // 2. Unlinked/missing file inside mount retains legitimate ENOENT -> FUSE_ROOT_ID fallback.
        assert_eq!(call_statfs(&mut client, "/mnt/test/unlinked"), Ok(1000));
        // 3. Symlink loop MUST return -ELOOP (-40), never fall back to FUSE_ROOT_ID.
        assert_eq!(
            call_statfs(&mut client, "/mnt/test/loop"),
            Err(-linux_errno::ELOOP)
        );
        // 4. Path exceeding PATH_MAX (4096) MUST return -ENAMETOOLONG (-36) on STATFS and STAT.
        let long_path = format!("/mnt/test/{}", "a/".repeat(2050));
        assert!(long_path.len() > LINUX_PATH_MAX);
        assert_eq!(
            call_statfs(&mut client, &long_path),
            Err(-linux_errno::ENAMETOOLONG)
        );
        assert_eq!(
            client.vfs_stat(&long_path, true),
            Err(-linux_errno::ENAMETOOLONG)
        );
        // 5. Symlink target expansion exceeding PATH_MAX MUST return -ENAMETOOLONG (-36).
        assert_eq!(
            call_statfs(&mut client, "/mnt/test/expand/tail"),
            Err(-linux_errno::ENAMETOOLONG)
        );
        assert_eq!(
            client.vfs_stat("/mnt/test/expand/tail", true),
            Err(-linux_errno::ENAMETOOLONG)
        );

        ctl.umount("/mnt/test", 0).unwrap();
        daemon.join().unwrap();
        ctl.session_close(sid).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round16_cross_mount_vfs_rename_returns_exdev_without_starving_healthy_mount() {
        let (dir, sock) = temp_sock("r16-d2-rename-exdev");
        let server = FuseBrokerServer::start_at(sock.clone(), Arc::new(FuseBroker::new())).unwrap();
        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();

        let (sid_b, rx_b_fd) = ctl.session_open(true).unwrap();
        let mut rx_b = UnixStream::from(rx_b_fd.unwrap());
        let (sid_c, rx_c_fd) = ctl.session_open(true).unwrap();
        let mut rx_c = UnixStream::from(rx_c_fd.unwrap());
        let (sid_a, rx_a_fd) = ctl.session_open(true).unwrap();
        let mut rx_a = UnixStream::from(rx_a_fd.unwrap());

        let (unblock_tx, unblock_rx) = mpsc::channel::<()>();
        let b_lookup_hits = Arc::new(AtomicUsize::new(0));
        let b_lookup_hits_bg = Arc::clone(&b_lookup_hits);

        // Mount B: completes FUSE_INIT, then stalls forever on any FUSE_LOOKUP.
        let sock_b = sock.clone();
        let daemon_b = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&sock_b).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_b) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid_b, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Getattr as u32 => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 1,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: abi::FuseAttr {
                                ino: hdr.nodeid,
                                mode: libc::S_IFDIR as u32 | 0o755,
                                nlink: 2,
                                blksize: 4096,
                                ..Default::default()
                            },
                        };
                        let _ = reply_ctl
                            .dev_write(sid_b, &build_reply(hdr.unique, 0, &out.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        b_lookup_hits_bg.fetch_add(1, Ordering::AcqRel);
                        let _ = unblock_rx.recv();
                        let _ = reply_ctl
                            .dev_write(sid_b, &build_reply(hdr.unique, -linux_errno::ENOENT, &[]));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(sid_b, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid_b, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });

        // Mount C: healthy mount answering Lookup/Getattr/Rename immediately.
        let sock_c = sock.clone();
        let c_renames = Arc::new(AtomicUsize::new(0));
        let c_renames_bg = Arc::clone(&c_renames);
        let daemon_c = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&sock_c).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_c) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid_c, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Getattr as u32 => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 1,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: abi::FuseAttr {
                                ino: hdr.nodeid,
                                mode: if hdr.nodeid == 1 {
                                    libc::S_IFDIR as u32 | 0o755
                                } else {
                                    libc::S_IFREG as u32 | 0o644
                                },
                                nlink: 1,
                                blksize: 4096,
                                ..Default::default()
                            },
                        };
                        let _ = reply_ctl
                            .dev_write(sid_c, &build_reply(hdr.unique, 0, &out.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let entry = abi::FuseEntryOut {
                            nodeid: 10,
                            generation: 1,
                            entry_valid: 1,
                            attr_valid: 1,
                            attr: abi::FuseAttr {
                                ino: 10,
                                mode: libc::S_IFREG as u32 | 0o644,
                                nlink: 1,
                                size: 4,
                                blksize: 4096,
                                ..Default::default()
                            },
                            ..Default::default()
                        };
                        let _ = reply_ctl
                            .dev_write(sid_c, &build_reply(hdr.unique, 0, &entry.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Rename as u32
                        || x == abi::FuseOpcode::Rename2 as u32 =>
                    {
                        c_renames_bg.fetch_add(1, Ordering::AcqRel);
                        let _ = reply_ctl.dev_write(sid_c, &build_reply(hdr.unique, 0, &[]));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(sid_c, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid_c, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });

        // Mount A: contains symlink `/mnt/a/to_c -> /mnt/c` for legitimate same-target rename.
        let sock_a = sock.clone();
        let daemon_a = thread::spawn(move || {
            let mut reply_ctl = FuseBrokerClient::connect(&sock_a).unwrap();
            while let Ok(pkt) = read_stream_packet(&mut rx_a) {
                let hdr = abi::FuseInHeader::decode(&pkt[..abi::FuseInHeader::SIZE]).unwrap();
                match hdr.opcode {
                    x if x == abi::FuseOpcode::Init as u32 => {
                        let _ = reply_ctl
                            .dev_write(sid_a, &build_reply(hdr.unique, 0, &init_out_748(0)));
                    }
                    x if x == abi::FuseOpcode::Getattr as u32 => {
                        let out = abi::FuseAttrOut {
                            attr_valid: 1,
                            attr_valid_nsec: 0,
                            dummy: 0,
                            attr: abi::FuseAttr {
                                ino: hdr.nodeid,
                                mode: libc::S_IFDIR as u32 | 0o755,
                                nlink: 2,
                                blksize: 4096,
                                ..Default::default()
                            },
                        };
                        let _ = reply_ctl
                            .dev_write(sid_a, &build_reply(hdr.unique, 0, &out.to_bytes()));
                    }
                    x if x == abi::FuseOpcode::Lookup as u32 => {
                        let name = std::str::from_utf8(&pkt[abi::FuseInHeader::SIZE..])
                            .unwrap_or("")
                            .trim_end_matches('\0');
                        if name == "to_c" {
                            let entry = abi::FuseEntryOut {
                                nodeid: 20,
                                generation: 1,
                                entry_valid: 1,
                                attr_valid: 1,
                                attr: abi::FuseAttr {
                                    ino: 20,
                                    mode: libc::S_IFLNK as u32 | 0o777,
                                    nlink: 1,
                                    size: 6,
                                    blksize: 4096,
                                    ..Default::default()
                                },
                                ..Default::default()
                            };
                            let _ = reply_ctl
                                .dev_write(sid_a, &build_reply(hdr.unique, 0, &entry.to_bytes()));
                        } else {
                            let _ = reply_ctl
                                .dev_write(sid_a, &build_reply(hdr.unique, -linux_errno::ENOENT, &[]));
                        }
                    }
                    x if x == abi::FuseOpcode::Readlink as u32 && hdr.nodeid == 20 => {
                        let _ = reply_ctl
                            .dev_write(sid_a, &build_reply(hdr.unique, 0, b"/mnt/c"));
                    }
                    x if x == abi::FuseOpcode::Destroy as u32 => {
                        let _ = reply_ctl.dev_write(sid_a, &build_reply(hdr.unique, 0, &[]));
                        break;
                    }
                    _ => {
                        let _ = reply_ctl.dev_write(sid_a, &build_reply(hdr.unique, 0, &[]));
                    }
                }
            }
        });

        ctl.mount(sid_b, "/mnt/b", "stalledfs", 0, true).unwrap();
        ctl.mount(sid_c, "/mnt/c", "healthyfs", 0, true).unwrap();
        ctl.mount(sid_a, "/mnt/a", "linkfs", 0, true).unwrap();

        // 1. Burst of cross-mount renames `/mnt/b/file -> /mnt/c/file` must all return
        //    `-EXDEV` immediately without blocking on mount B or starving mount C.
        let started = Instant::now();
        let handles: Vec<_> = (0..12)
            .map(|i| {
                let s = sock.clone();
                thread::spawn(move || {
                    let mut c = FuseBrokerClient::connect(&s).unwrap();
                    c.vfs_rename("/mnt/b/file", &format!("/mnt/c/dst_{i}"), 0)
                })
            })
            .collect();
        for h in handles {
            assert_eq!(h.join().unwrap(), Err(-linux_errno::EXDEV));
        }
        assert!(
            started.elapsed() < Duration::from_millis(500),
            "cross-mount VFS_RENAME burst stalled: {:?}",
            started.elapsed()
        );
        assert_eq!(
            b_lookup_hits.load(Ordering::Acquire),
            0,
            "pass-2 cross-mount rename must never touch stalled mount B under C's quota"
        );

        // 2. Healthy mount C remains immediately responsive.
        let mut client = FuseBrokerClient::connect(&sock).unwrap();
        let stat_start = Instant::now();
        client.vfs_stat("/mnt/c/healthy", true).unwrap();
        assert!(stat_start.elapsed() < Duration::from_millis(200));

        // 3. Legitimate rename whose destination crosses a symlink back onto mount C still succeeds.
        client
            .vfs_rename("/mnt/c/src", "/mnt/a/to_c/dst", 0)
            .unwrap();
        assert_eq!(c_renames.load(Ordering::Acquire), 1);

        let _ = unblock_tx.send(());
        ctl.umount("/mnt/a", 0).unwrap();
        ctl.umount("/mnt/c", 0).unwrap();
        ctl.umount("/mnt/b", 0).unwrap();
        daemon_a.join().unwrap();
        daemon_c.join().unwrap();
        daemon_b.join().unwrap();
        ctl.session_close(sid_a).unwrap();
        ctl.session_close(sid_c).unwrap();
        ctl.session_close(sid_b).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_rejects_root_mount_and_isolates_child_mnt_ns_mounts() {
        let (dir, sock) = temp_sock("fuse-mntns-sec");
        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        {
            let mut auth = proc_auth.write().unwrap();
            auth.initial_user_ns = 1;
            auth.initial_mnt_ns = 10;
            auth.initial_net_ns = 100;
            auth.user_ns_parents.insert(2, 1);
            auth.user_ns_parents.insert(3, 1);
        }
        let server = FuseBrokerServer::start_at_with_auth(
            sock.clone(),
            Arc::new(FuseBroker::new()),
            Some(Arc::clone(&proc_auth)),
        )
        .unwrap();

        let self_pid = std::process::id() as i32;

        // Helper daemon replying to INIT + LOOKUP with a recognizable inode size.
        let spawn_stub_daemon = |sock_path: PathBuf, sid: u64, file_size: u64| {
            thread::spawn(move || {
                let mut c = FuseBrokerClient::connect(&sock_path).unwrap();
                loop {
                    let pkt = match c.dev_read(sid, 0) {
                        Ok(p) if !p.is_empty() => p,
                        _ => break,
                    };
                    let Ok(hdr) = abi::FuseInHeader::decode(&pkt) else {
                        break;
                    };
                    let mut reply = Vec::new();
                    match abi::FuseOpcode::from_u32(hdr.opcode) {
                        Some(abi::FuseOpcode::Init) => {
                            let init_out = abi::FuseInitOut {
                                major: abi::FUSE_KERNEL_VERSION,
                                minor: abi::FUSE_KERNEL_MINOR_VERSION,
                                max_readahead: 65536,
                                flags: 0,
                                max_background: 16,
                                congestion_threshold: 12,
                                max_write: 65536,
                                time_gran: 1,
                                max_pages: 32,
                                map_alignment: 0,
                                flags2: 0,
                                max_stack_depth: 2,
                                request_timeout: 0,
                                unused: [0; 11],
                            };
                            let mut body = Vec::new();
                            init_out.encode_into(&mut body);
                            abi::FuseOutHeader {
                                len: (abi::FuseOutHeader::SIZE + body.len()) as u32,
                                error: 0,
                                unique: hdr.unique,
                            }
                            .encode_into(&mut reply);
                            reply.extend_from_slice(&body);
                        }
                        Some(abi::FuseOpcode::Lookup) => {
                            let out = abi::FuseEntryOut {
                                nodeid: 2,
                                generation: 1,
                                entry_valid: 0,
                                attr_valid: 0,
                                entry_valid_nsec: 0,
                                attr_valid_nsec: 0,
                                attr: FuseAttr {
                                    ino: 2,
                                    size: file_size,
                                    mode: 0o100644,
                                    nlink: 1,
                                    ..Default::default()
                                },
                            };
                            let mut body = Vec::new();
                            out.encode_into(&mut body);
                            abi::FuseOutHeader {
                                len: (abi::FuseOutHeader::SIZE + body.len()) as u32,
                                error: 0,
                                unique: hdr.unique,
                            }
                            .encode_into(&mut reply);
                            reply.extend_from_slice(&body);
                        }
                        Some(abi::FuseOpcode::Destroy) => {
                            abi::FuseOutHeader {
                                len: abi::FuseOutHeader::SIZE as u32,
                                error: 0,
                                unique: hdr.unique,
                            }
                            .encode_into(&mut reply);
                            let _ = c.dev_write(sid, &reply);
                            break;
                        }
                        _ => {
                            abi::FuseOutHeader {
                                len: abi::FuseOutHeader::SIZE as u32,
                                error: -linux_errno::ENOSYS,
                                unique: hdr.unique,
                            }
                            .encode_into(&mut reply);
                        }
                    }
                    if c.dev_write(sid, &reply).is_err() {
                        break;
                    }
                }
            })
        };

        let set_self_identity = |info: Option<ContainerProcInfo>| {
            let mut auth = proc_auth.write().unwrap();
            if let Some(i) = info {
                auth.by_host_pid.insert(self_pid, i);
            } else {
                auth.by_host_pid.remove(&self_pid);
            }
        };

        let mk_info = |user_ns: u64,
                       mnt_ns: u64,
                       mnt_owner_user_ns: u64,
                       kuid: u32,
                       euid: u32,
                       is_init_root: bool,
                       has_cap_sys_admin: bool,
                       has_sys_admin_in_mnt_ns: bool| ContainerProcInfo {
            vpid: 20,
            tgid: 20,
            host_pid: self_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns,
            net_ns: 100,
            mnt_owner_user_ns,
            kuid,
            euid,
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: is_init_root,
            has_sys_admin_in_mnt_ns,
            has_cap_sys_admin,
            has_cap_net_admin: has_cap_sys_admin,
            is_running: true,
        };

        let mut ctl = FuseBrokerClient::connect(&sock).unwrap();

        // 1. HostTrusted / initial-userns root in init_mnt_ns CAN mount "/" (Wave 96.5
        //    Test 10 Phase 2 root FUSE precedence check) and unmount it cleanly.
        let (sid_slash, _) = ctl.session_open(false).unwrap();
        let d_slash = spawn_stub_daemon(sock.clone(), sid_slash, 1010);
        ctl.mount(sid_slash, "/", "fuse.root", 0, true).unwrap();
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/"]);
        ctl.umount("/", MNT_FORCE).unwrap();
        d_slash.join().unwrap();
        ctl.session_close(sid_slash).unwrap();

        set_self_identity(Some(mk_info(1, 10, 1, 0, 0, true, true, true)));
        let (sid_init_slash, _) = ctl.session_open(false).unwrap();
        let d_init_slash = spawn_stub_daemon(sock.clone(), sid_init_slash, 1011);
        ctl.mount(sid_init_slash, "/", "fuse.initroot", 0, true).unwrap();
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/"]);
        ctl.umount("/", MNT_FORCE).unwrap();
        d_init_slash.join().unwrap();
        ctl.session_close(sid_init_slash).unwrap();
        set_self_identity(None);

        // External host mount (e.g. carbonsnow-fuse) at /mnt/host succeeds and is globally visible.
        let (sid_root, _) = ctl.session_open(false).unwrap();
        let d_host = spawn_stub_daemon(sock.clone(), sid_root, 1111);
        ctl.mount(sid_root, "/mnt/host", "fuse.host", 0, true).unwrap();

        // 2. Unprivileged uid=1000 in init_user_ns + init_mnt_ns MUST get -EPERM (including on "/").
        set_self_identity(Some(mk_info(1, 10, 1, 1000, 1000, false, false, false)));
        let (sid_u1000, _) = ctl.session_open(false).unwrap();
        assert_eq!(
            ctl.mount(sid_u1000, "/", "fuse.u1000", 0, false),
            Err(-linux_errno::EPERM)
        );
        assert_eq!(
            ctl.mount(sid_u1000, "/mnt/u1000", "fuse.u1000", 0, false),
            Err(-linux_errno::EPERM)
        );
        ctl.session_close(sid_u1000).unwrap();

        // 3. Unprivileged CLONE_NEWUSER WITHOUT CLONE_NEWNS (still in init_mnt_ns) MUST get -EPERM.
        set_self_identity(Some(mk_info(2, 10, 1, 1000, 0, false, true, false)));
        let (sid_user_only, _) = ctl.session_open(false).unwrap();
        assert_eq!(
            ctl.mount(sid_user_only, "/", "fuse.hijack", 0, false),
            Err(-linux_errno::EPERM)
        );
        assert_eq!(
            ctl.mount(sid_user_only, "/etc", "fuse.hijack", 0, false),
            Err(-linux_errno::EPERM)
        );
        ctl.session_close(sid_user_only).unwrap();

        // 4. Unprivileged CLONE_NEWUSER | CLONE_NEWNS (user_ns=2, mnt_ns=20):
        //    - "/" (and canonical equivalents) MUST return -EBUSY.
        //    - "/etc" and "/mnt/priv" succeed ONLY inside mnt_ns=20.
        set_self_identity(Some(mk_info(2, 20, 2, 1000, 0, false, true, true)));
        let (sid_priv, _) = ctl.session_open(false).unwrap();
        for bad_mp in ["/", "///", "/.", "/a/.."] {
            assert_eq!(
                ctl.mount(sid_priv, bad_mp, "fuse.priv", 0, false),
                Err(-linux_errno::EBUSY),
                "expected -EBUSY for child mnt_ns mountpoint {bad_mp}"
            );
        }
        let d_priv = spawn_stub_daemon(sock.clone(), sid_priv, 2222);
        ctl.mount(sid_priv, "/etc", "fuse.priv", 0, true).unwrap();

        // Caller inside mnt_ns=20 sees BOTH inherited /mnt/host AND its private /etc mount!
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/etc", "/mnt/host"]);
        assert!(ctl.vfs_resolve("/etc/passwd").unwrap());
        assert_eq!(ctl.vfs_stat("/etc/passwd", true).unwrap().size, 2222);
        assert_eq!(ctl.vfs_stat("/mnt/host/ok", true).unwrap().size, 1111);

        // 5. Initial-mnt_ns root MUST NOT see mnt_ns=20's private /etc mount (zero interception!).
        set_self_identity(Some(mk_info(1, 10, 1, 0, 0, true, true, true)));
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/mnt/host"]);
        assert!(!ctl.vfs_resolve("/etc/passwd").unwrap());
        assert_eq!(
            ctl.vfs_stat("/etc/passwd", true),
            Err(-linux_errno::ENOENT)
        );
        assert_eq!(ctl.vfs_stat("/mnt/host/ok", true).unwrap().size, 1111);

        // 6. Sibling child mnt_ns=30 (user_ns=3) MUST NOT see mnt_ns=20's /etc mount either,
        //    and CAN mount its own independent /etc without colliding with mnt_ns=20.
        set_self_identity(Some(mk_info(3, 30, 3, 1001, 0, false, true, true)));
        assert_eq!(ctl.list_mounts().unwrap(), vec!["/mnt/host"]);
        assert!(!ctl.vfs_resolve("/etc/passwd").unwrap());
        assert_eq!(
            ctl.vfs_stat("/etc/passwd", true),
            Err(-linux_errno::ENOENT)
        );

        // Clean up.
        set_self_identity(Some(mk_info(2, 20, 2, 1000, 0, false, true, true)));
        ctl.umount("/etc", MNT_FORCE).unwrap();
        d_priv.join().unwrap();
        ctl.session_close(sid_priv).unwrap();

        set_self_identity(None);
        ctl.umount("/mnt/host", MNT_FORCE).unwrap();
        d_host.join().unwrap();
        ctl.session_close(sid_root).unwrap();
        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round18_defects2_3_4_fuse_umount_isolation_and_resource_quotas() {
        let (dir, sock) = temp_sock("r18-fuse-sec");
        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        {
            let mut auth = proc_auth.write().unwrap();
            auth.initial_user_ns = 1;
            auth.initial_mnt_ns = 10;
            auth.initial_net_ns = 100;
            auth.user_ns_parents.insert(2, 1);
            auth.user_ns_parents.insert(3, 2); // grandchild user_ns under 2
        }
        let server = FuseBrokerServer::start_at_with_auth(
            sock.clone(),
            Arc::new(FuseBroker::new()),
            Some(Arc::clone(&proc_auth)),
        )
        .unwrap();

        let self_pid = std::process::id() as i32;
        let foreign_pid_a = 91_001;
        let foreign_pid_b = 91_002;
        let mk_info = |vpid: i32,
                       host_pid: i32,
                       user_ns: u64,
                       mnt_ns: u64,
                       mnt_owner_user_ns: u64,
                       kuid: u32,
                       euid: u32,
                       is_init_root: bool,
                       has_cap_sys_admin: bool,
                       has_sys_admin_in_mnt_ns: bool| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns: 0,
            pid_ns: 1,
            mnt_ns,
            net_ns: 100,
            mnt_owner_user_ns,
            kuid,
            euid,
            can_set_context_mgr: is_init_root,
            is_initial_userns_root: is_init_root,
            has_sys_admin_in_init: is_init_root,
            has_net_admin_in_init: is_init_root,
            has_sys_admin_in_mnt_ns,
            has_cap_sys_admin,
            has_cap_net_admin: has_cap_sys_admin,
            is_running: true,
        };

        // --- Defect 2: CLONE_NEWUSER-only child (init_mnt_ns, kuid=0, user_ns=2)
        //     MUST get -EPERM when trying to unmount root's Global FUSE mount! ---
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(1, self_pid, 1, 10, 1, 0, 0, true, true, true),
            );
        }
        let mut root_owner = FuseBrokerClient::connect(&sock).unwrap();
        let (sid_global, _) = root_owner.session_open(false).unwrap();
        root_owner
            .mount(sid_global, "/mnt/global-host", "fuse.host", 0, false)
            .unwrap();
        // Simulate a separate root mount daemon PID so self_pid is NOT direct session owner.
        {
            let sessions = server.state.sessions.lock().unwrap();
            let entry = sessions.get(&sid_global).unwrap();
            let mut pids = entry.authorized_pids.lock().unwrap();
            pids.clear();
            pids.insert(foreign_pid_a);
        }

        // Switch self_pid to CLONE_NEWUSER-only child (user_ns=2, mnt_ns=10, kuid=0).
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(2, self_pid, 2, 10, 1, 0, 0, false, true, false),
            );
        }
        let mut attacker = FuseBrokerClient::connect(&sock).unwrap();
        assert_eq!(
            attacker.umount("/mnt/global-host", MNT_FORCE),
            Err(-linux_errno::EPERM),
            "CLONE_NEWUSER-only child must never unmount root's Global mount"
        );
        // Global mount is still present.
        assert!(
            server
                .state
                .broker
                .mount_table()
                .get("/mnt/global-host")
                .is_some()
        );

        // --- Defect 3: Sibling & parent/grandchild cross-mnt_ns unmount returns -ENOENT ---
        // Container A in (user_ns=2, mnt_ns=20) mounts /mnt/priv.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(3, self_pid, 2, 20, 2, 1000, 0, false, true, true),
            );
        }
        let mut ctr_a = FuseBrokerClient::connect(&sock).unwrap();
        let (sid_priv_a, _) = ctr_a.session_open(false).unwrap();
        ctr_a
            .mount(sid_priv_a, "/mnt/priv", "fuse.a", 0, false)
            .unwrap();
        {
            let sessions = server.state.sessions.lock().unwrap();
            let entry = sessions.get(&sid_priv_a).unwrap();
            let mut pids = entry.authorized_pids.lock().unwrap();
            pids.clear();
            pids.insert(foreign_pid_b);
        }

        // Sibling Container B shares user_ns=2, CAP_SYS_ADMIN, same kuid=1000,
        // but lives in different mnt_ns=21 -> MUST get -ENOENT!
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(4, self_pid, 2, 21, 2, 1000, 0, false, true, true),
            );
        }
        assert_eq!(
            attacker.umount("/mnt/priv", MNT_FORCE),
            Err(-linux_errno::ENOENT),
            "sibling mnt_ns sharing user_ns must get -ENOENT, not unmount A's mount"
        );

        // Grandchild Container C in (user_ns=3, mnt_ns=30) mounts /mnt/grand.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(5, self_pid, 3, 30, 3, 1000, 0, false, true, true),
            );
        }
        let mut ctr_c = FuseBrokerClient::connect(&sock).unwrap();
        let (sid_priv_c, _) = ctr_c.session_open(false).unwrap();
        ctr_c
            .mount(sid_priv_c, "/mnt/grand", "fuse.c", 0, false)
            .unwrap();
        {
            let sessions = server.state.sessions.lock().unwrap();
            let entry = sessions.get(&sid_priv_c).unwrap();
            let mut pids = entry.authorized_pids.lock().unwrap();
            pids.clear();
            pids.insert(foreign_pid_b);
        }
        // Parent Container A in (user_ns=2, mnt_ns=20) is an ancestor user_ns of 3,
        // but in a DIFFERENT mnt_ns=20 -> MUST get -ENOENT for /mnt/grand!
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(3, self_pid, 2, 20, 2, 1000, 0, false, true, true),
            );
        }
        assert_eq!(
            attacker.umount("/mnt/grand", MNT_FORCE),
            Err(-linux_errno::ENOENT),
            "parent user_ns in different mnt_ns must get -ENOENT for grandchild private mount"
        );
        // Same mnt_ns=20 with CAP_SYS_ADMIN in user_ns=2 CAN unmount /mnt/priv!
        attacker.umount("/mnt/priv", MNT_FORCE).unwrap();
        // Initial-userns root CAN still unmount grandchild /mnt/grand across mnt_ns.
        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(
                self_pid,
                mk_info(1, self_pid, 1, 10, 1, 0, 0, true, true, true),
            );
        }
        attacker.umount("/mnt/grand", MNT_FORCE).unwrap();
        attacker.umount("/mnt/global-host", MNT_FORCE).unwrap();
        ctr_a.session_close(sid_priv_a).unwrap();
        ctr_c.session_close(sid_priv_c).unwrap();
        root_owner.session_close(sid_global).unwrap();
        drop(ctr_a);
        drop(ctr_c);
        drop(root_owner);
        drop(attacker);

        // --- Defect 4: Session, Handle, and Async-Init quotas & root reservation ---
        // Test directly on BrokerState so we can vary peer PIDs across multiple user_nses cleanly.
        let q_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        {
            let mut auth = q_auth.write().unwrap();
            auth.initial_user_ns = 1;
            auth.initial_mnt_ns = 10;
            auth.initial_net_ns = 100;
            auth.by_host_pid.insert(
                92_000,
                mk_info(1, 92_000, 1, 10, 1, 0, 0, true, true, true),
            );
            for i in 0..10u64 {
                let uns = 100 + i;
                let mns = 200 + i;
                let pid = 92_100 + i as i32;
                auth.user_ns_parents.insert(uns, 1);
                auth.by_host_pid.insert(
                    pid,
                    mk_info(10 + i as i32, pid, uns, mns, uns, 1000, 0, false, true, true),
                );
            }
        }
        let q_state = BrokerState::new(Arc::new(FuseBroker::new()), Some(Arc::clone(&q_auth)));

        // 4a. Per-user_ns session cap (32) + global unpriv session cap (224),
        //     leaving 32 sessions reserved for initial-userns root!
        let mut opened_sids = Vec::new();
        for _ in 0..MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER {
            let (sid, _) = q_state.create_session(false, Some(92_100)).unwrap();
            opened_sids.push(sid);
        }
        assert_eq!(
            q_state.create_session(false, Some(92_100)).err(),
            Some(-linux_errno::EMFILE),
            "33rd session from same unprivileged user_ns must return -EMFILE"
        );
        // Fill remaining unprivileged slots across 6 more user_nses up to 224 total.
        let unpriv_total_cap = MAX_FUSE_SESSIONS - ROOT_RESERVED_FUSE_SESSIONS;
        for u in 1..7 {
            let pid = 92_100 + u as i32;
            for _ in 0..MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER {
                let (sid, _) = q_state.create_session(false, Some(pid)).unwrap();
                opened_sids.push(sid);
            }
        }
        assert_eq!(opened_sids.len(), unpriv_total_cap);
        // 8th distinct unprivileged user_ns is blocked by global unpriv cap (-EMFILE)!
        assert_eq!(
            q_state.create_session(false, Some(92_107)).err(),
            Some(-linux_errno::EMFILE)
        );
        // Initial-userns root STILL opens all 32 reserved sessions cleanly!
        let mut root_sids = Vec::new();
        for _ in 0..ROOT_RESERVED_FUSE_SESSIONS {
            let (sid, _) = q_state.create_session(false, Some(92_000)).unwrap();
            root_sids.push(sid);
        }
        assert_eq!(
            q_state.create_session(false, Some(92_000)).err(),
            Some(-linux_errno::EMFILE)
        );

        // 4b. Bounded async-init thread cap: unprivileged caps at 24 (-EAGAIN),
        //     root retains 8 reserved slots!
        let unpriv_init_cap = MAX_CONCURRENT_ASYNC_INITS - ROOT_RESERVED_ASYNC_INITS;
        for (idx, &sid) in opened_sids.iter().take(unpriv_init_cap).enumerate() {
            q_state
                .mount_session(sid, &format!("/mnt/a{idx}"), false, &[sid], Some(92_100))
                .unwrap();
        }
        let overflow_sid = opened_sids[unpriv_init_cap];
        assert_eq!(
            q_state.mount_session(overflow_sid, "/mnt/overflow", false, &[overflow_sid], Some(92_100)),
            Err(-linux_errno::EAGAIN),
            "25th concurrent unprivileged async mount must return -EAGAIN"
        );
        // Root still mounts with reserved async-init slots!
        let rsid = root_sids[0];
        q_state
            .mount_session(rsid, "/mnt/root-ok", false, &[rsid], Some(92_000))
            .unwrap();

        // Clean up all sessions so async-init threads exit promptly.
        for sid in opened_sids.into_iter().chain(root_sids.into_iter()) {
            q_state.release_session(sid, true);
        }

        // 4c. Handle quota check reserves ROOT_RESERVED_FUSE_HANDLES (512) for root.
        let mut owner_counts = BTreeMap::new();
        owner_counts.insert(FuseQuotaOwner::UserNs(100), MAX_UNPRIV_FUSE_HANDLES_PER_OWNER);
        assert_eq!(
            BrokerState::check_handle_quota_locked(
                MAX_UNPRIV_FUSE_HANDLES_PER_OWNER,
                &owner_counts,
                FuseQuotaOwner::UserNs(100),
            ),
            Err(-linux_errno::EMFILE)
        );
        assert_eq!(
            BrokerState::check_handle_quota_locked(
                MAX_FUSE_HANDLES - ROOT_RESERVED_FUSE_HANDLES,
                &owner_counts,
                FuseQuotaOwner::UserNs(101),
            ),
            Err(-linux_errno::EMFILE)
        );
        BrokerState::check_handle_quota_locked(
            MAX_FUSE_HANDLES - ROOT_RESERVED_FUSE_HANDLES,
            &owner_counts,
            FuseQuotaOwner::Privileged,
        )
        .unwrap();

        server.stop();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn round19_defects6_and_7_nested_userns_fuse_quota_and_exited_list_mounts_auth() {
        use crate::daemon::ExitedHostPidInfo;

        let proc_auth = Arc::new(RwLock::new(ContainerProcAuth::default()));
        let top_uns = 10u64;
        let child_uns = 11u64;
        let grand_uns = 12u64;
        let sibling_uns = 20u64;
        {
            let mut auth = proc_auth.write().unwrap();
            auth.initial_user_ns = 1;
            auth.initial_mnt_ns = 100;
            auth.initial_net_ns = 100;
            auth.user_ns_parents.insert(top_uns, 1);
            auth.user_ns_parents.insert(child_uns, top_uns);
            auth.user_ns_parents.insert(grand_uns, child_uns);
            auth.user_ns_parents.insert(sibling_uns, 1);
        }

        let mk_info = |vpid: i32, host_pid: i32, user_ns: u64, top_non_init_user_ns: u64, mnt_ns: u64| ContainerProcInfo {
            vpid,
            tgid: vpid,
            host_pid,
            user_ns,
            top_non_init_user_ns,
            pid_ns: 1,
            mnt_ns,
            net_ns: 100,
            mnt_owner_user_ns: user_ns,
            kuid: 1000,
            euid: 0,
            can_set_context_mgr: false,
            is_initial_userns_root: false,
            has_sys_admin_in_init: false,
            has_net_admin_in_init: false,
            has_sys_admin_in_mnt_ns: true,
            has_cap_sys_admin: true,
            has_cap_net_admin: true,
            is_running: true,
        };

        let p_top = 93_001;
        let p_child = 93_002;
        let p_grand = 93_003;
        let p_sib = 93_004;
        let p_live_child_mnt = 93_005;

        // Live OS child used as a tombstoned ExitedContainer peer.
        let mut exited_proc = std::process::Command::new("sleep")
            .arg("30")
            .spawn()
            .unwrap();
        let exited_pid = exited_proc.id() as i32;

        {
            let mut auth = proc_auth.write().unwrap();
            auth.by_host_pid.insert(p_top, mk_info(10, p_top, top_uns, top_uns, 200));
            auth.by_host_pid
                .insert(p_child, mk_info(11, p_child, child_uns, top_uns, 201));
            auth.by_host_pid
                .insert(p_grand, mk_info(12, p_grand, grand_uns, top_uns, 202));
            auth.by_host_pid
                .insert(p_sib, mk_info(13, p_sib, sibling_uns, sibling_uns, 203));
            auth.by_host_pid.insert(
                p_live_child_mnt,
                mk_info(14, p_live_child_mnt, top_uns, top_uns, 204),
            );
            auth.exited_host_pids.insert(
                exited_pid,
                ExitedHostPidInfo {
                    is_initial_userns_root: false,
                    start_time: None,
                    seq: 1,
                },
            );
        }

        let state = BrokerState::new(Arc::new(FuseBroker::new()), Some(Arc::clone(&proc_auth)));

        // R19-6: top_uns, child_uns, and grand_uns ALL classify to FuseQuotaOwner::UserNs(top_uns)!
        assert_eq!(
            state.classify_quota_owner(Some(p_top)),
            Ok(FuseQuotaOwner::UserNs(top_uns))
        );
        assert_eq!(
            state.classify_quota_owner(Some(p_child)),
            Ok(FuseQuotaOwner::UserNs(top_uns))
        );
        assert_eq!(
            state.classify_quota_owner(Some(p_grand)),
            Ok(FuseQuotaOwner::UserNs(top_uns))
        );
        assert_eq!(
            state.classify_quota_owner(Some(p_sib)),
            Ok(FuseQuotaOwner::UserNs(sibling_uns))
        );

        // Filling MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER across p_top + p_child blocks p_grand (-EMFILE)!
        let mut sids = Vec::new();
        for i in 0..MAX_UNPRIV_FUSE_SESSIONS_PER_OWNER {
            let pid = if i % 2 == 0 { p_top } else { p_child };
            let (sid, _) = state.create_session(false, Some(pid)).unwrap();
            sids.push(sid);
        }
        assert_eq!(
            state.create_session(false, Some(p_grand)).err(),
            Some(-linux_errno::EMFILE)
        );
        // Sibling container still succeeds.
        let (sib_sid, _) = state.create_session(false, Some(p_sib)).unwrap();
        sids.push(sib_sid);

        // R19-7: ExitedContainer MUST get -EPERM on list_mounts_for_peer (FUSE_RPC_LIST_MOUNTS),
        // while live CLONE_NEWNS container still sees inherited Global + own mnt_ns mounts!
        assert_eq!(
            state.list_mounts_for_peer(Some(exited_pid)),
            Err(-linux_errno::EPERM)
        );
        assert!(state.list_mounts_for_peer(Some(p_live_child_mnt)).is_ok());
        assert!(state.list_mounts_for_peer(Some(std::process::id() as i32)).is_ok());

        for sid in sids {
            state.release_session(sid, true);
        }
        let _ = exited_proc.kill();
        let _ = exited_proc.wait();
    }
}
