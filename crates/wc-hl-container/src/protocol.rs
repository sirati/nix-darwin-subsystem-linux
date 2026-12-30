//! Framed binary RPC protocol between Hyper Linux (`hl` / `wc-hyperlinux`) and
//! the native Rust container manager daemon (`wc-hl-manager`).
//!
//! Uses a simple length-prefixed frame over a `0600` AF_UNIX stream socket with
//! peer-UID authentication (`getpeereid` / `SO_PEERCRED`), plus `SCM_RIGHTS`
//! when transferring cross-box `eventfd` descriptors or `cgroup.events` wake
//! pipes. No cryptography.

use std::collections::VecDeque;
use std::io;
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

use crate::cgroup::{VfsDirEntry, VfsEntryKind, VfsStat};
use crate::host_exec::HostExecRlimits;

pub const MAX_FRAME_LEN: usize = 4 * 1024 * 1024;
pub const MAX_FDS_PER_MSG: usize = 64;

// Request opcodes
pub const OP_REGISTER: u16 = 1;
pub const OP_EXIT: u16 = 2;
pub const OP_EXEC: u16 = 3;
pub const OP_UNSHARE: u16 = 4;
pub const OP_SET_SUBREAPER: u16 = 5;
pub const OP_GET_SUBREAPER: u16 = 6;
pub const OP_WAIT_CHILD: u16 = 7;
pub const OP_RESOLVE_PID: u16 = 8;
pub const OP_SETHOSTNAME: u16 = 9;
pub const OP_MOUNT: u16 = 10;
pub const OP_UMOUNT: u16 = 11;
pub const OP_LIST_BINDS: u16 = 12;
pub const OP_SET_CRED: u16 = 13;
pub const OP_GET_PEER_CRED: u16 = 14;
pub const OP_PID_EXISTS: u16 = 15;
pub const OP_CGROUP_MKDIR: u16 = 20;
pub const OP_CGROUP_RMDIR: u16 = 21;
pub const OP_CGROUP_STAT: u16 = 22;
pub const OP_CGROUP_READDIR: u16 = 23;
pub const OP_CGROUP_READ: u16 = 24;
pub const OP_CGROUP_WRITE: u16 = 25;
pub const OP_CGROUP_WATCH: u16 = 26;
pub const OP_PROC_READ: u16 = 30;
pub const OP_PROC_WRITE: u16 = 31;
pub const OP_PROC_READLINK: u16 = 32;
pub const OP_PROC_READDIR: u16 = 33;
pub const OP_SECCOMP_META: u16 = 34;
// Retired opcodes (local peer-to-peer CrossEventFd replaced central eventfd
// storage in wc-hl-manager; stale clients receive -ENOSYS).
pub const OP_EVENTFD_CREATE: u16 = 40;
pub const OP_EVENTFD_LOOKUP: u16 = 41;
pub const OP_BINDER_OPEN: u16 = 50;
pub const OP_BINDER_CLOSE: u16 = 51;
pub const OP_BINDER_SET_MAX_THREADS: u16 = 52;
pub const OP_BINDER_SET_CONTEXT_MGR: u16 = 53;
pub const OP_BINDER_TRANSACT: u16 = 54;
pub const OP_BINDER_REPLY: u16 = 55;
pub const OP_BINDER_RECV: u16 = 56;
pub const OP_BINDER_LOOPER: u16 = 57;
pub const OP_BINDER_REQUEST_DEATH: u16 = 58;
pub const OP_BINDER_CLEAR_DEATH: u16 = 59;
pub const OP_HOST_EXEC_SET_CONFIG: u16 = 60;
pub const OP_HOST_EXEC_DROP_CAP: u16 = 61;
pub const OP_HOST_EXEC_EVAL: u16 = 62;
pub const OP_HOST_EXEC_REGISTER_CHILD: u16 = 63;
pub const OP_MACOS_LAUNCH_APP: u16 = 64;
pub const OP_MACOS_LIST_LAUNCHED: u16 = 65;
pub const OP_BINDER_OPEN_V2: u16 = 70;
pub const OP_BINDER_CLOSE_V2: u16 = 71;
pub const OP_BINDER_SET_MAX_THREADS_V2: u16 = 72;
pub const OP_BINDER_SET_CONTEXT_MGR_V2: u16 = 73;
pub const OP_BINDER_TRANSACT_V2: u16 = 74;
pub const OP_BINDER_REPLY_V2: u16 = 75;
pub const OP_BINDER_RECV_V2: u16 = 76;
pub const OP_BINDER_ASYNC_DONE: u16 = 77;
pub const OP_BINDER_HANDLE_REF: u16 = 78;
pub const OP_BINDER_ABORT_TXN: u16 = 79;
pub const OP_DRM_OPEN: u16 = 80;
pub const OP_DRM_ATTACH: u16 = 81;
pub const OP_DRM_CLOSE: u16 = 82;
pub const OP_DRM_IOCTL: u16 = 83;
pub const OP_DRM_READ_EVENTS: u16 = 84;
pub const OP_DRM_POLL_FD: u16 = 85;
pub const OP_DRM_DUMB_MMAP: u16 = 86;
pub const OP_EVDEV_OPEN: u16 = 87;
pub const OP_EVDEV_ATTACH: u16 = 88;
pub const OP_EVDEV_CLOSE: u16 = 89;
pub const OP_EVDEV_IOCTL: u16 = 90;
pub const OP_EVDEV_READ: u16 = 91;
pub const OP_EVDEV_POLL: u16 = 92;
pub const OP_UEVENT_SUBSCRIBE: u16 = 93;
pub const OP_DRM_TRANSFER_REF: u16 = 94;
pub const OP_EVDEV_TRANSFER_REF: u16 = 95;
pub const OP_ROUTE_SUBSCRIBE: u16 = 96;
pub const OP_ROUTE_BROADCAST: u16 = 97;
pub const OP_EVDEV_INJECT: u16 = 98;
pub const OP_PING: u16 = 99;

pub const EVDEV_INJECT_KEY: u8 = 1;
pub const EVDEV_INJECT_ABS_MOTION: u8 = 2;
pub const EVDEV_INJECT_BUTTON: u8 = 3;

pub struct Encoder {
    buf: Vec<u8>,
}

impl Default for Encoder {
    fn default() -> Self {
        Self::new()
    }
}

impl Encoder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    pub fn opt_u64(&mut self, v: Option<u64>) {
        match v {
            Some(val) => {
                self.u8(1);
                self.u64(val);
            }
            None => self.u8(0),
        }
    }

    pub fn host_exec_rlimits(&mut self, limits: &HostExecRlimits) {
        self.opt_u64(limits.max_open_files);
        self.opt_u64(limits.max_address_space);
        self.opt_u64(limits.max_processes);
        self.opt_u64(limits.max_cpu_seconds);
        self.opt_u64(limits.max_file_size);
        self.opt_u64(limits.max_core_size);
    }

    pub fn bytes(&mut self, b: &[u8]) {
        self.u32(b.len() as u32);
        self.buf.extend_from_slice(b);
    }

    pub fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }

    pub fn str_list(&mut self, list: &[String]) {
        self.u32(list.len() as u32);
        for item in list {
            self.str(item);
        }
    }

    pub fn stat(&mut self, st: &VfsStat) {
        self.u64(st.ino);
        self.u8(match st.kind {
            VfsEntryKind::Dir => 1,
            VfsEntryKind::File => 2,
        });
        self.u32(st.mode);
        self.u64(st.size);
        self.u64(st.nlink);
    }

    pub fn dir_entries(&mut self, entries: &[VfsDirEntry]) {
        self.u32(entries.len() as u32);
        for e in entries {
            self.str(&e.name);
            self.u64(e.ino);
            self.u8(match e.kind {
                VfsEntryKind::Dir => 1,
                VfsEntryKind::File => 2,
            });
        }
    }

    pub fn finish(self) -> Vec<u8> {
        self.buf
    }
}

pub struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn has_remaining(&self) -> bool {
        self.pos < self.buf.len()
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if self.buf.len().saturating_sub(self.pos) < n {
            return Err(-libc::EINVAL);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    pub fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    pub fn u16(&mut self) -> Result<u16, i32> {
        Ok(u16::from_le_bytes(
            self.take(2)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn i32(&mut self) -> Result<i32, i32> {
        Ok(i32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn u32(&mut self) -> Result<u32, i32> {
        Ok(u32::from_le_bytes(
            self.take(4)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn u64(&mut self) -> Result<u64, i32> {
        Ok(u64::from_le_bytes(
            self.take(8)?.try_into().map_err(|_| -libc::EINVAL)?,
        ))
    }

    pub fn opt_u64(&mut self) -> Result<Option<u64>, i32> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(self.u64()?)),
            _ => Err(-libc::EINVAL),
        }
    }

    pub fn host_exec_rlimits(&mut self) -> Result<HostExecRlimits, i32> {
        Ok(HostExecRlimits {
            max_open_files: self.opt_u64()?,
            max_address_space: self.opt_u64()?,
            max_processes: self.opt_u64()?,
            max_cpu_seconds: self.opt_u64()?,
            max_file_size: self.opt_u64()?,
            max_core_size: self.opt_u64()?,
        })
    }

    pub fn bytes(&mut self) -> Result<&'a [u8], i32> {
        let len = self.u32()? as usize;
        self.take(len)
    }

    pub fn str(&mut self) -> Result<String, i32> {
        let b = self.bytes()?;
        std::str::from_utf8(b)
            .map(str::to_string)
            .map_err(|_| -libc::EINVAL)
    }

    pub fn str_list(&mut self) -> Result<Vec<String>, i32> {
        let n = self.u32()? as usize;
        if n > 4096 || n > self.remaining() / 4 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            out.push(self.str()?);
        }
        Ok(out)
    }

    pub fn stat(&mut self) -> Result<VfsStat, i32> {
        let ino = self.u64()?;
        let kind = match self.u8()? {
            1 => VfsEntryKind::Dir,
            2 => VfsEntryKind::File,
            _ => return Err(-libc::EINVAL),
        };
        let mode = self.u32()?;
        let size = self.u64()?;
        let nlink = self.u64()?;
        Ok(VfsStat {
            ino,
            kind,
            mode,
            size,
            nlink,
        })
    }

    pub fn dir_entries(&mut self) -> Result<Vec<VfsDirEntry>, i32> {
        let n = self.u32()? as usize;
        // Minimum encoded entry size: 4-byte name len + 8-byte ino + 1-byte kind = 13 bytes.
        if n > 65536 || n > self.remaining() / 13 {
            return Err(-libc::EINVAL);
        }
        let mut out = Vec::with_capacity(n);
        for _ in 0..n {
            let name = self.str()?;
            let ino = self.u64()?;
            let kind = match self.u8()? {
                1 => VfsEntryKind::Dir,
                2 => VfsEntryKind::File,
                _ => return Err(-libc::EINVAL),
            };
            out.push(VfsDirEntry { name, ino, kind });
        }
        Ok(out)
    }
}

/// Best-effort tuning for the netlink emulation socketpairs. Darwin needs
/// larger buffers for bursts of hotplugs and suppresses SIGPIPE per socket.
pub(crate) fn tune_datagram(socket: &impl AsRawFd, writer: bool) {
    let set = |option, value: libc::c_int| {
        // SAFETY: all options below take a c_int, borrowed only during setsockopt.
        unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                option,
                (&raw const value).cast(),
                size_of_val(&value) as libc::socklen_t,
            );
        }
    };
    if writer {
        set(libc::SO_SNDBUF, 65536);
        #[cfg(target_os = "macos")]
        set(libc::SO_NOSIGPIPE, 1);
    } else {
        set(libc::SO_RCVBUF, 65536);
    }
}

/// Best-effort tuning for `AF_UNIX` stream IPC connections (`wc-hl-manager`
/// and `FuseBrokerServer`). Darwin defaults `net.local.stream.{send,recv}space`
/// to 8 KiB (vs 212 KiB on Linux), stalling large Android Binder parcels.
pub fn tune_stream_socket(socket: &impl AsRawFd) {
    let sz: libc::c_int = 262_144;
    // SAFETY: setsockopt borrows the local c_int values only during the call.
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_SNDBUF,
            (&raw const sz).cast(),
            size_of_val(&sz) as libc::socklen_t,
        );
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVBUF,
            (&raw const sz).cast(),
            size_of_val(&sz) as libc::socklen_t,
        );
        #[cfg(target_os = "macos")]
        {
            let one: libc::c_int = 1;
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&raw const one).cast(),
                size_of_val(&one) as libc::socklen_t,
            );
        }
    }
}

// Keep raw descriptor borrows local to a synchronous syscall. The public
// wire API accepts descriptor numbers owned by the caller.
fn with_fd<T>(fd: i32, call: impl FnOnce(BorrowedFd<'_>) -> io::Result<T>) -> io::Result<T> {
    if fd < 0 {
        return Err(io::Error::from_raw_os_error(libc::EBADF));
    }
    // SAFETY: the caller keeps the socket open through this call. The
    // higher-ranked callback cannot return a borrow of the descriptor.
    call(unsafe { BorrowedFd::borrow_raw(fd) })
}

/// Send one length-prefixed frame with optional SCM_RIGHTS descriptors.
pub fn send_frame(sock: i32, payload: &[u8], fds: &[i32]) -> io::Result<()> {
    if payload.len() > MAX_FRAME_LEN || fds.len() > MAX_FDS_PER_MSG {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    with_fd(sock, |socket| {
        if fds.iter().any(|&fd| fd < 0) {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        // SAFETY: the sender holds the rights through sendmsg. No borrow escapes.
        let rights: Vec<_> = fds
            .iter()
            .map(|&fd| unsafe { BorrowedFd::borrow_raw(fd) })
            .collect();
        let header = (payload.len() as u32).to_le_bytes();
        let mut off = 0;
        while off < header.len() {
            let chunk_rights = if off == 0 { rights.as_slice() } else { &[] };
            let n = wc_unix_ipc::send_with_fds(socket, &header[off..], chunk_rights)?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            off += n;
        }
        let mut rest = payload;
        while !rest.is_empty() {
            let n = wc_unix_ipc::send_with_fds(socket, rest, &[])?;
            if n == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            rest = &rest[n..];
        }
        Ok(())
    })
}

/// Receive one length-prefixed frame and the rights attached to its header.
pub fn recv_frame(sock: i32) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    recv_frame_inner(sock, None)
}

/// Receive one length-prefixed frame, waiting indefinitely for the first byte
/// of a new request (so idle long-lived client connections stay open), and
/// enforcing a strict wall-clock `partial_timeout` once the first byte of a
/// frame header has arrived so slow-loris partial-header/body peers are
/// evicted cleanly.
pub fn recv_frame_with_partial_timeout(
    sock: i32,
    partial_timeout: std::time::Duration,
) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    recv_frame_inner(sock, Some(partial_timeout))
}

fn wait_readable_until(
    socket: BorrowedFd<'_>,
    deadline: std::time::Instant,
) -> io::Result<()> {
    let Some(rem) = deadline.checked_duration_since(std::time::Instant::now()) else {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "partial frame read deadline exceeded",
        ));
    };
    if rem.is_zero() {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "partial frame read deadline exceeded",
        ));
    }
    let timeout_ms = rem.as_millis().min(libc::c_int::MAX as u128).max(1) as libc::c_int;
    let mut pfd = [wc_unix_ipc::PollEntry::new(socket, libc::POLLIN)];
    let ready = wc_unix_ipc::poll_fds(&mut pfd, timeout_ms)?;
    if ready == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "partial frame read deadline exceeded",
        ));
    }
    Ok(())
}

fn recv_frame_inner(
    sock: i32,
    partial_timeout: Option<std::time::Duration>,
) -> io::Result<(Vec<u8>, Vec<OwnedFd>)> {
    with_fd(sock, |socket| {
        let mut hdr = [0; 4];
        let mut fds = Vec::new();
        let mut off = 0;
        let mut deadline: Option<std::time::Instant> = None;
        while off < hdr.len() {
            if let Some(dl) = deadline {
                wait_readable_until(socket, dl)?;
            }
            let (n, rights) =
                wc_unix_ipc::recv_with_fds(socket, &mut hdr[off..], MAX_FDS_PER_MSG - fds.len())?;
            if n == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            fds.extend(rights);
            off += n;
            if deadline.is_none()
                && let Some(timeout) = partial_timeout
            {
                deadline = Some(std::time::Instant::now() + timeout);
            }
        }
        let len = u32::from_le_bytes(hdr) as usize;
        if len > MAX_FRAME_LEN {
            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
        }
        // Grow payload incrementally in chunks so an untrusted header claiming
        // up to MAX_FRAME_LEN cannot trigger an immediate 4 MiB allocation.
        const CHUNK_BYTES: usize = 16 * 1024;
        let mut payload = Vec::with_capacity(len.min(CHUNK_BYTES));
        let mut chunk = [0u8; CHUNK_BYTES];
        let mut remaining = len;
        while remaining > 0 {
            if let Some(dl) = deadline {
                wait_readable_until(socket, dl)?;
            }
            let want = remaining.min(chunk.len());
            let (n, _) = wc_unix_ipc::recv_with_fds(socket, &mut chunk[..want], 0)?;
            if n == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "truncated frame",
                ));
            }
            payload.extend_from_slice(&chunk[..n]);
            remaining -= n;
        }
        Ok((payload, fds))
    })
}

pub fn peer_cred(sock: i32) -> io::Result<wc_unix_ipc::PeerCred> {
    with_fd(sock, wc_unix_ipc::get_peer_cred)
}

pub fn peer_uid(sock: i32) -> io::Result<u32> {
    Ok(peer_cred(sock)?.uid)
}

pub fn dup_raw_fd(fd: &OwnedFd) -> io::Result<OwnedFd> {
    fd.try_clone()
}

pub fn raw_fds(fds: &[OwnedFd]) -> Vec<i32> {
    fds.iter().map(AsRawFd::as_raw_fd).collect()
}

/// Reusable `libc::poll` array with `EINTR` retry and zero per-tick allocation.
pub(crate) struct PollSet {
    fds: Vec<libc::pollfd>,
}

impl PollSet {
    pub(crate) fn new() -> Self {
        Self { fds: Vec::new() }
    }

    pub(crate) fn clear(&mut self) {
        self.fds.clear();
    }

    pub(crate) fn push(&mut self, fd: RawFd, events: libc::c_short) {
        self.fds.push(libc::pollfd {
            fd,
            events,
            revents: 0,
        });
    }

    pub(crate) fn revents(&self, idx: usize) -> libc::c_short {
        self.fds.get(idx).map_or(0, |p| p.revents)
    }

    pub(crate) fn poll(&mut self, timeout_ms: i32) -> io::Result<usize> {
        let len: libc::nfds_t = self
            .fds
            .len()
            .try_into()
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let start = Instant::now();
        loop {
            let remaining = if timeout_ms < 0 {
                -1
            } else {
                let elapsed = start.elapsed().as_millis();
                (timeout_ms as u128).saturating_sub(elapsed).min(i32::MAX as u128) as i32
            };
            // SAFETY: `self.fds` holds `len` initialized `pollfd` entries exclusively borrowed here.
            let n = unsafe { libc::poll(self.fds.as_mut_ptr(), len, remaining) };
            if n >= 0 {
                return Ok(n as usize);
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }
}

/// Compute a `poll(2)` timeout in milliseconds from the earliest pending deadline.
pub(crate) fn compute_poll_timeout_ms(min_deadline: Option<Instant>, now: Instant) -> i32 {
    match min_deadline {
        None => -1,
        Some(dl) => dl
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32,
    }
}

/// Result of one non-blocking frame read step on [`NonBlockingFramedConn`].
pub(crate) enum FrameRead {
    /// Complete frame payload and any `SCM_RIGHTS` descriptors attached to its header.
    Frame(Vec<u8>, Vec<OwnedFd>),
    /// Socket would block before completing the frame.
    WouldBlock,
    /// Peer closed the write side cleanly.
    Eof,
}

struct OutboundFrame {
    /// Complete framed wire bytes: `[u32 payload_len LE][payload]`.
    wire: Vec<u8>,
    /// `SCM_RIGHTS` descriptors attached strictly on the first byte written (`sent == 0 && !fds_sent`).
    fds: Vec<OwnedFd>,
    /// Number of bytes already accepted by the kernel.
    sent: usize,
    /// True once the kernel accepted the first byte (and thus `fds`). Never re-attach `fds`.
    fds_sent: bool,
}

const MAX_OUT_QUEUE_FRAMES: usize = 32;
const MAX_OUT_QUEUE_BYTES: usize = 4 * 1024 * 1024;
const NONBLOCK_READ_CHUNK: usize = 16 * 1024;

/// Non-blocking `AF_UNIX` `SOCK_STREAM` framed connection state machine shared
/// by `ContainerDaemon` and `FuseBrokerServer`.
///
/// Guarantees:
/// - Reads exact header/payload boundaries so adjacent frames and `SCM_RIGHTS`
///   control messages never bleed across frame boundaries.
/// - Attaches outbound `SCM_RIGHTS` descriptors ONLY on the first `sendmsg`
///   call (`sent == 0 && !fds_sent`). If `sendmsg` returns `EAGAIN`/`WouldBlock`
///   (0 bytes sent), descriptors stay queued for retry on `POLLOUT`; once any
///   `n > 0` bytes are sent, `fds_sent = true` and `fds` are dropped immediately
///   so partial writes never duplicate descriptors.
/// - Enforces both a frame-count cap (`MAX_OUT_QUEUE_FRAMES`) and a byte budget
///   (`MAX_OUT_QUEUE_BYTES`) before accepting further request reads.
/// - Tracks `partial_read_since` (only when partial frame bytes are buffered,
///   never when idle at a frame boundary) and a monotonic `write_stall_since`
///   (cleared only when `out_queue` drains completely to empty) for slowloris
///   eviction.
pub(crate) struct NonBlockingFramedConn {
    stream: UnixStream,
    hdr: [u8; 4],
    hdr_len: usize,
    expected_len: Option<usize>,
    payload: Vec<u8>,
    in_fds: VecDeque<OwnedFd>,
    partial_read_since: Option<Instant>,
    out_queue: VecDeque<OutboundFrame>,
    out_queue_bytes: usize,
    write_stall_since: Option<Instant>,
}

impl NonBlockingFramedConn {
    pub(crate) fn new(stream: UnixStream) -> io::Result<Self> {
        tune_stream_socket(&stream);
        stream.set_nonblocking(true)?;
        Ok(Self {
            stream,
            hdr: [0u8; 4],
            hdr_len: 0,
            expected_len: None,
            payload: Vec::new(),
            in_fds: VecDeque::new(),
            partial_read_since: None,
            out_queue: VecDeque::new(),
            out_queue_bytes: 0,
            write_stall_since: None,
        })
    }

    pub(crate) fn raw_fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    pub(crate) fn has_pending_writes(&self) -> bool {
        !self.out_queue.is_empty()
    }

    pub(crate) fn can_accept_read(&self) -> bool {
        self.out_queue.len() < MAX_OUT_QUEUE_FRAMES
            && self.out_queue_bytes < MAX_OUT_QUEUE_BYTES
    }

    /// Attempt to read up to one complete framed message without blocking.
    pub(crate) fn read_frame(&mut self) -> io::Result<FrameRead> {
        let sock = self.stream.as_fd();
        loop {
            if self.expected_len.is_none() {
                let want = 4 - self.hdr_len;
                let max_fds = MAX_FDS_PER_MSG.saturating_sub(self.in_fds.len());
                match wc_unix_ipc::recv_with_fds(
                    sock,
                    &mut self.hdr[self.hdr_len..self.hdr_len + want],
                    max_fds,
                ) {
                    Ok((0, _)) => return Ok(FrameRead::Eof),
                    Ok((n, rights)) => {
                        self.in_fds.extend(rights);
                        self.hdr_len += n;
                        if self.partial_read_since.is_none() {
                            self.partial_read_since = Some(Instant::now());
                        }
                        if self.hdr_len == 4 {
                            let len = u32::from_le_bytes(self.hdr) as usize;
                            if len > MAX_FRAME_LEN {
                                return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
                            }
                            if len == 0 {
                                self.hdr_len = 0;
                                self.partial_read_since = None;
                                let fds: Vec<OwnedFd> = self.in_fds.drain(..).collect();
                                return Ok(FrameRead::Frame(Vec::new(), fds));
                            }
                            self.expected_len = Some(len);
                            self.payload.clear();
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(FrameRead::WouldBlock);
                    }
                    Err(e) => return Err(e),
                }
            }

            if let Some(target_len) = self.expected_len {
                let remaining = target_len.saturating_sub(self.payload.len());
                if remaining == 0 {
                    let payload = std::mem::take(&mut self.payload);
                    let fds: Vec<OwnedFd> = self.in_fds.drain(..).collect();
                    self.hdr_len = 0;
                    self.expected_len = None;
                    self.partial_read_since = None;
                    return Ok(FrameRead::Frame(payload, fds));
                }
                let want = remaining.min(NONBLOCK_READ_CHUNK);
                let mut chunk = [0u8; NONBLOCK_READ_CHUNK];
                match wc_unix_ipc::recv_with_fds(sock, &mut chunk[..want], 0) {
                    Ok((0, _)) => return Ok(FrameRead::Eof),
                    Ok((n, _)) => {
                        self.payload.extend_from_slice(&chunk[..n]);
                        if self.payload.len() == target_len {
                            let payload = std::mem::take(&mut self.payload);
                            let fds: Vec<OwnedFd> = self.in_fds.drain(..).collect();
                            self.hdr_len = 0;
                            self.expected_len = None;
                            self.partial_read_since = None;
                            return Ok(FrameRead::Frame(payload, fds));
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        return Ok(FrameRead::WouldBlock);
                    }
                    Err(e) => return Err(e),
                }
            }
        }
    }

    /// Queue an outbound framed message for non-blocking transmission.
    pub(crate) fn enqueue_frame(&mut self, payload: &[u8], fds: Vec<OwnedFd>) -> io::Result<()> {
        if payload.len() > MAX_FRAME_LEN || fds.len() > MAX_FDS_PER_MSG {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let mut wire = Vec::with_capacity(4 + payload.len());
        wire.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        wire.extend_from_slice(payload);
        let wire_len = wire.len();
        self.out_queue.push_back(OutboundFrame {
            wire,
            fds,
            sent: 0,
            fds_sent: false,
        });
        self.out_queue_bytes = self.out_queue_bytes.saturating_add(wire_len);
        Ok(())
    }

    /// Flush queued outbound frames without blocking.
    ///
    /// Returns `Ok(true)` if the outbound queue is now completely empty, or
    /// `Ok(false)` if the socket returned `WouldBlock` and needs `POLLOUT`.
    pub(crate) fn flush_writes(&mut self) -> io::Result<bool> {
        let sock = self.stream.as_fd();
        while let Some(front) = self.out_queue.front_mut() {
            let data = &front.wire[front.sent..];
            let attach_fds = front.sent == 0 && !front.fds_sent && !front.fds.is_empty();
            let rights: Vec<BorrowedFd<'_>> = if attach_fds {
                front.fds.iter().map(AsFd::as_fd).collect()
            } else {
                Vec::new()
            };
            match wc_unix_ipc::send_with_fds(sock, data, &rights) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    front.sent += n;
                    if !front.fds_sent {
                        front.fds_sent = true;
                        front.fds.clear();
                    }
                    if front.sent >= front.wire.len() {
                        if let Some(done) = self.out_queue.pop_front() {
                            self.out_queue_bytes =
                                self.out_queue_bytes.saturating_sub(done.wire.len());
                        }
                        if self.out_queue.is_empty() {
                            self.out_queue_bytes = 0;
                            self.write_stall_since = None;
                        }
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    if self.write_stall_since.is_none() {
                        self.write_stall_since = Some(Instant::now());
                    }
                    return Ok(false);
                }
                Err(e) => return Err(e),
            }
        }
        self.out_queue_bytes = 0;
        self.write_stall_since = None;
        Ok(true)
    }

    /// Earliest slowloris timeout deadline for this connection, or `None` if
    /// idle cleanly at a frame boundary with no stalled outbound writes.
    pub(crate) fn next_deadline(&self, timeout: Duration) -> Option<Instant> {
        let earliest = match (self.partial_read_since, self.write_stall_since) {
            (Some(r), Some(w)) => Some(r.min(w)),
            (Some(r), None) => Some(r),
            (None, Some(w)) => Some(w),
            (None, None) => None,
        };
        earliest.map(|t| t + timeout)
    }

    pub(crate) fn is_timed_out(&self, now: Instant, timeout: Duration) -> bool {
        self.next_deadline(timeout).is_some_and(|dl| now >= dl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::fd::AsFd;
    use std::os::unix::net::UnixStream;

    #[test]
    fn split_header_preserves_rights_and_frame_boundary() -> io::Result<()> {
        let (mut tx, rx) = UnixStream::pair()?;
        let (first, mut left) = UnixStream::pair()?;
        let (second, mut right) = UnixStream::pair()?;
        let header = 3u32.to_le_bytes();
        wc_unix_ipc::send_with_fds(tx.as_fd(), &header[..2], &[first.as_fd()])?;
        wc_unix_ipc::send_with_fds(tx.as_fd(), &header[2..], &[second.as_fd()])?;
        tx.write_all(b"abc")?;
        send_frame(tx.as_raw_fd(), b"", &[])?;
        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        assert_eq!(payload, b"abc");
        assert_eq!(rights.len(), 2);
        for (index, fd) in rights.into_iter().enumerate() {
            UnixStream::from(fd).write_all(&[index as u8])?;
        }
        let mut bytes = [0; 2];
        left.read_exact(&mut bytes[..1])?;
        right.read_exact(&mut bytes[1..])?;
        assert_eq!(bytes, [0, 1]);
        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        assert!(payload.is_empty() && rights.is_empty());
        Ok(())
    }

    #[test]
    fn send_frame_handles_backpressure_and_large_payload_with_rights() -> io::Result<()> {
        let (tx, rx) = UnixStream::pair()?;
        let (sent_fd, mut peer) = UnixStream::pair()?;
        let large = vec![0xA5u8; 256 * 1024];
        let expected = large.clone();

        let tx_fd = tx.as_raw_fd();
        let sent_raw = sent_fd.as_raw_fd();
        let sender = std::thread::spawn(move || -> io::Result<()> {
            let res = send_frame(tx_fd, &large, &[sent_raw]);
            drop(sent_fd);
            drop(tx);
            res
        });

        let (payload, rights) = recv_frame(rx.as_raw_fd())?;
        sender.join().unwrap()?;
        assert_eq!(payload, expected);
        assert_eq!(rights.len(), 1);
        UnixStream::from(rights.into_iter().next().unwrap()).write_all(b"Z")?;
        let mut b = [0u8; 1];
        peer.read_exact(&mut b)?;
        assert_eq!(&b, b"Z");
        Ok(())
    }

    #[test]
    fn decoder_rejects_inflated_collection_counts_before_allocating() {
        let mut enc = Encoder::new();
        enc.u32(4096);
        let raw = enc.finish();
        assert_eq!(Decoder::new(&raw).str_list(), Err(-libc::EINVAL));

        let mut enc = Encoder::new();
        enc.u32(65536);
        let raw = enc.finish();
        assert_eq!(Decoder::new(&raw).dir_entries(), Err(-libc::EINVAL));
    }

    #[test]
    fn recv_frame_with_partial_timeout_evicts_stalled_partial_header() -> io::Result<()> {
        let (mut tx, rx) = UnixStream::pair()?;
        tx.write_all(&[0x10, 0x00])?; // 2 of 4 header bytes, then stall
        let started = std::time::Instant::now();
        let err = recv_frame_with_partial_timeout(
            rx.as_raw_fd(),
            std::time::Duration::from_millis(120),
        )
        .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert!(started.elapsed() < std::time::Duration::from_millis(400));
        drop(tx);
        Ok(())
    }

    #[test]
    fn nonblocking_send_scm_rights_eagain_never_duplicates_fds() -> io::Result<()> {
        let (tx, rx) = UnixStream::pair()?;
        // Shrink send/recv buffers so a large frame with SCM_RIGHTS reliably hits EAGAIN
        // both before byte 0 and after byte 0 (partial write).
        let small: libc::c_int = 16 * 1024;
        // SAFETY: setsockopt takes a c_int borrowed for this call.
        unsafe {
            libc::setsockopt(
                tx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
            libc::setsockopt(
                rx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
        }
        let mut conn = NonBlockingFramedConn::new(tx)?;
        // Override tune_stream_socket's 256 KiB buffer back down so EAGAIN is guaranteed.
        // SAFETY: setsockopt takes a c_int borrowed for this call.
        unsafe {
            libc::setsockopt(
                conn.raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
        }

        // First fill the kernel socket buffer with a filler frame until flush_writes hits EAGAIN.
        let filler = vec![0x11u8; 512 * 1024];
        conn.enqueue_frame(&filler, Vec::new())?;
        assert!(
            !conn.flush_writes()?,
            "expected filler frame to hit WouldBlock on small socket buffer"
        );

        // Now enqueue a second large frame carrying 2 SCM_RIGHTS FDs while the buffer is full.
        // Attempting to flush now must keep fds queued (fds_sent == false).
        let (fd1, mut peer1) = UnixStream::pair()?;
        let (fd2, mut peer2) = UnixStream::pair()?;
        let payload: Vec<u8> = (0..(256 * 1024)).map(|i| (i % 251) as u8).collect();
        conn.enqueue_frame(&payload, vec![OwnedFd::from(fd1), OwnedFd::from(fd2)])?;
        assert!(!conn.flush_writes()?);
        assert!(
            !conn.out_queue.back().unwrap().fds_sent,
            "fds must remain unsent while blocked behind filler"
        );
        assert_eq!(conn.out_queue.back().unwrap().fds.len(), 2);

        // Drain the filler and second frame on a reader thread while pumping flush_writes
        // on POLLOUT (forcing multiple partial writes of the 256 KiB second frame).
        let rx_fd = rx.as_raw_fd();
        let reader = std::thread::spawn(move || -> io::Result<(Vec<u8>, Vec<u8>, Vec<OwnedFd>)> {
            let (f1, r1) = recv_frame(rx_fd)?;
            assert!(r1.is_empty());
            let (f2, r2) = recv_frame(rx_fd)?;
            drop(rx);
            Ok((f1, f2, r2))
        });

        let mut saw_partial_after_fds_sent = false;
        let mut pset = PollSet::new();
        while conn.has_pending_writes() {
            pset.clear();
            pset.push(conn.raw_fd(), libc::POLLOUT);
            pset.poll(5000)?;
            let done = conn.flush_writes()?;
            if !done
                && let Some(front) = conn.out_queue.front()
                && front.fds_sent
                && front.sent < front.wire.len()
            {
                assert!(
                    front.fds.is_empty(),
                    "fds must be dropped immediately once first byte is accepted"
                );
                saw_partial_after_fds_sent = true;
            }
        }
        assert!(
            saw_partial_after_fds_sent,
            "expected at least one partial write after fds_sent became true"
        );

        let (got_filler, got_payload, got_fds) = reader.join().unwrap()?;
        assert_eq!(got_filler, filler);
        assert_eq!(got_payload, payload);
        assert_eq!(
            got_fds.len(),
            2,
            "FDs must be delivered once and never duplicated across EAGAIN retries"
        );
        let mut fds_iter = got_fds.into_iter();
        UnixStream::from(fds_iter.next().unwrap()).write_all(b"A")?;
        UnixStream::from(fds_iter.next().unwrap()).write_all(b"B")?;
        let mut b1 = [0u8; 1];
        let mut b2 = [0u8; 1];
        peer1.read_exact(&mut b1)?;
        peer2.read_exact(&mut b2)?;
        assert_eq!(&b1, b"A");
        assert_eq!(&b2, b"B");
        Ok(())
    }

    #[test]
    fn nonblocking_idle_conn_has_no_deadline_while_partial_frame_times_out() -> io::Result<()> {
        let (mut tx, rx) = UnixStream::pair()?;
        let mut conn = NonBlockingFramedConn::new(rx)?;
        let timeout = Duration::from_millis(80);
        // Idle at frame boundary: no deadline.
        assert!(matches!(conn.read_frame()?, FrameRead::WouldBlock));
        assert!(conn.next_deadline(timeout).is_none());
        assert!(!conn.is_timed_out(Instant::now(), timeout));

        // Complete frame resets deadline back to None.
        send_frame(tx.as_raw_fd(), b"hello", &[])?;
        let FrameRead::Frame(data, fds) = conn.read_frame()? else {
            panic!("expected complete frame");
        };
        assert_eq!(data, b"hello");
        assert!(fds.is_empty());
        assert!(conn.next_deadline(timeout).is_none());

        // Partial header arms deadline and triggers eviction after timeout.
        tx.write_all(&[0x08, 0x00])?;
        assert!(matches!(conn.read_frame()?, FrameRead::WouldBlock));
        assert!(conn.next_deadline(timeout).is_some());
        std::thread::sleep(Duration::from_millis(100));
        assert!(conn.is_timed_out(Instant::now(), timeout));
        drop(tx);
        Ok(())
    }

    #[test]
    fn round13_defect6_outbound_byte_budget_and_monotonic_write_stall() -> io::Result<()> {
        let (tx, rx) = UnixStream::pair()?;
        let small: libc::c_int = 16 * 1024;
        // SAFETY: setsockopt takes a c_int borrowed for this call.
        unsafe {
            libc::setsockopt(
                rx.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
        }
        let mut conn = NonBlockingFramedConn::new(tx)?;
        // SAFETY: setsockopt takes a c_int borrowed for this call.
        unsafe {
            libc::setsockopt(
                conn.raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_SNDBUF,
                (&raw const small).cast(),
                size_of_val(&small) as libc::socklen_t,
            );
        }

        // Enqueue 512 KiB frames until the 4 MiB outbound byte budget stops accepting reads.
        // Note: 32 frames would have allowed 16 MiB before the byte budget existed.
        let chunk = vec![0x42u8; 512 * 1024];
        let mut queued = 0usize;
        while conn.can_accept_read() && queued < 30 {
            conn.enqueue_frame(&chunk, Vec::new())?;
            let _ = conn.flush_writes()?;
            queued += 1;
        }
        assert!(
            !conn.can_accept_read(),
            "byte budget must pause reads well before 30x 512 KiB frames"
        );
        assert!(
            queued <= 12,
            "expected <= 12 frames (~4 MiB queued + kernel buffer), got {queued}"
        );
        assert!(conn.out_queue_bytes >= MAX_OUT_QUEUE_BYTES);
        assert!(conn.out_queue_bytes < MAX_OUT_QUEUE_BYTES + 2 * chunk.len());

        let initial_stall = conn
            .write_stall_since
            .expect("write_stall_since must be armed on WouldBlock");
        let timeout = Duration::from_millis(120);

        // Drip-reader reads ONLY frame 1 after 70 ms (on a background thread so we can pump
        // POLLOUT writes for frame 1 across the small 16 KiB socket buffer) while leaving
        // remaining frames queued: write_stall_since MUST remain monotonic!
        let (phase1_done_tx, phase1_done_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let (phase2_go_tx, phase2_go_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let rx_fd = rx.as_raw_fd();
        let remaining_frames = queued - 1;
        let reader = std::thread::spawn(move || -> io::Result<()> {
            std::thread::sleep(Duration::from_millis(70));
            let (f1, _) = recv_frame(rx_fd)?;
            assert_eq!(f1.len(), 512 * 1024);
            let _ = phase1_done_tx.send(());
            let _ = phase2_go_rx.recv();
            for _ in 0..remaining_frames {
                let (frame, _) = recv_frame(rx_fd)?;
                assert_eq!(frame.len(), 512 * 1024);
            }
            drop(rx);
            Ok(())
        });

        // Pump writes while the drip-reader consumes frame 1, stopping as soon as frame 1 finishes.
        let mut pset = PollSet::new();
        while phase1_done_rx.try_recv().is_err() {
            pset.clear();
            pset.push(conn.raw_fd(), libc::POLLOUT);
            pset.poll(20)?;
            if conn.has_pending_writes() {
                let _ = conn.flush_writes()?;
            }
        }
        assert!(
            conn.has_pending_writes(),
            "remaining frames must still be queued after drip-reading frame 1"
        );
        assert_eq!(
            conn.write_stall_since,
            Some(initial_stall),
            "drip-reading one frame must not reset monotonic write_stall_since"
        );

        // After another 70 ms (140 ms > 120 ms timeout), the drip-reader must be timed out!
        std::thread::sleep(Duration::from_millis(70));
        assert!(
            conn.is_timed_out(Instant::now(), timeout),
            "drip-reader must be evicted once monotonic write stall exceeds timeout"
        );

        // Draining the entire outbound queue cleanly resets write_stall_since and out_queue_bytes.
        let _ = phase2_go_tx.send(());
        while conn.has_pending_writes() {
            pset.clear();
            pset.push(conn.raw_fd(), libc::POLLOUT);
            pset.poll(5000)?;
            let _ = conn.flush_writes()?;
        }
        reader.join().unwrap()?;
        assert_eq!(conn.out_queue_bytes, 0);
        assert!(conn.write_stall_since.is_none());
        assert!(conn.can_accept_read());
        Ok(())
    }
}
