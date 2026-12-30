#![forbid(unsafe_code)]

//! Pluggable `UringBackend` trait connecting `IoUringEngine` to either
//! `hypercage-kernel` (`JailedFs` + `FuseTransport` + `VirtNetContext`) or
//! standalone host `std` file/socket descriptors.

use std::sync::Arc;

use crate::errno::{EBADF, ENOSYS};
use crate::memory::RingMemory;
use crate::uapi::{IoUringCqe, IoUringSqe};

/// How an FD can be polled for `IORING_OP_POLL_ADD`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PollSource {
    /// Already ready immediately with the returned `POLL*` bitmask.
    Immediate(u32),
    /// Real host OS file descriptor suitable for `OsReactor` (`epoll` / `kqueue`).
    OsFd(i32),
    /// Virtual descriptor (e.g. userspace `VirtSocketRouter` socket) whose readiness
    /// is checked via `UringBackend::check_virtual_poll`.
    Virtual,
}

/// Optional callback invoked when `IORING_REGISTER_BUFFERS` / `UNREGISTER_BUFFERS`
/// succeeds, allowing backends like `FUSE_OVER_IO_URING` to mirror buffer pools.
#[derive(Debug, Clone, Copy)]
pub struct RegisteredBufferDesc {
    pub addr: u64,
    pub len: usize,
}

/// Execution backend for `IoUringEngine`.
///
/// Every method must be safe to call concurrently from the `SQPOLL` thread,
/// `UringWorkerPool` threads, and the main `io_uring_enter` thread.
pub trait UringBackend: Send + Sync {
    /// Read from `fd` into `buf`. If `offset` is `Some(off)`, perform positional `pread`
    /// without advancing the file offset; if `None`, read from and advance current offset.
    fn read(&self, fd: i32, offset: Option<u64>, buf: &mut [u8]) -> Result<usize, i32> {
        let _ = (fd, offset, buf);
        Err(ENOSYS)
    }

    /// Write `data` to `fd`. If `offset` is `Some(off)`, perform positional `pwrite`
    /// without advancing the file offset; if `None`, write at and advance current offset.
    fn write(&self, fd: i32, offset: Option<u64>, data: &[u8]) -> Result<usize, i32> {
        let _ = (fd, offset, data);
        Err(ENOSYS)
    }

    /// Flush file data (and metadata when `!datasync`) for `fd`.
    fn fsync(&self, fd: i32, datasync: bool) -> Result<(), i32> {
        let _ = (fd, datasync);
        Err(ENOSYS)
    }

    /// Open `path` relative to `dirfd` with Linux `flags` and `mode`. Returns new FD.
    fn openat(&self, dirfd: i32, path: &str, flags: i32, mode: u32) -> Result<i32, i32> {
        let _ = (dirfd, path, flags, mode);
        Err(ENOSYS)
    }

    /// Close `fd`.
    fn close(&self, fd: i32) -> Result<(), i32> {
        let _ = fd;
        Err(ENOSYS)
    }

    /// Query Linux 256-byte `struct statx` for `(dirfd, path, flags, mask)`.
    fn statx(&self, dirfd: i32, path: &str, flags: i32, mask: u32) -> Result<[u8; 256], i32> {
        let _ = (dirfd, path, flags, mask);
        Err(ENOSYS)
    }

    /// Create a socket (`domain`, `sock_type`, `protocol`, `flags`). Returns new FD.
    fn socket(&self, domain: i32, sock_type: i32, protocol: i32, flags: u32) -> Result<i32, i32> {
        let _ = (domain, sock_type, protocol, flags);
        Err(ENOSYS)
    }

    /// Connect socket `fd` to raw Linux `sockaddr` bytes.
    fn connect(&self, fd: i32, sockaddr: &[u8]) -> Result<(), i32> {
        let _ = (fd, sockaddr);
        Err(ENOSYS)
    }

    /// Accept a connection on listening socket `fd` with `flags`.
    /// Returns `(new_fd, peer_sockaddr_bytes)`.
    fn accept(&self, fd: i32, flags: u32) -> Result<(i32, Vec<u8>), i32> {
        let _ = (fd, flags);
        Err(ENOSYS)
    }

    /// Send `data` on connected socket `fd` with `msg_flags`.
    fn send(&self, fd: i32, data: &[u8], msg_flags: u32) -> Result<usize, i32> {
        let _ = (fd, data, msg_flags);
        Err(ENOSYS)
    }

    /// Send a message on socket `fd` with optional destination `sockaddr` bytes (`IORING_OP_SENDMSG`).
    fn sendmsg(
        &self,
        fd: i32,
        data: &[u8],
        dest_sockaddr: Option<&[u8]>,
        msg_flags: u32,
    ) -> Result<usize, i32> {
        if dest_sockaddr.is_none() {
            self.send(fd, data, msg_flags)
        } else {
            let _ = (fd, data, dest_sockaddr, msg_flags);
            Err(ENOSYS)
        }
    }

    /// Receive up to `max_len` bytes on socket `fd` with `msg_flags`.
    fn recv(&self, fd: i32, max_len: usize, msg_flags: u32) -> Result<Vec<u8>, i32> {
        let _ = (fd, max_len, msg_flags);
        Err(ENOSYS)
    }

    /// Transfer up to `len` bytes directly between `fd_in` and `fd_out` (`IORING_OP_SPLICE`).
    fn splice(
        &self,
        fd_in: i32,
        off_in: Option<u64>,
        fd_out: i32,
        off_out: Option<u64>,
        len: usize,
        flags: u32,
    ) -> Result<usize, i32> {
        let _ = (fd_in, off_in, fd_out, off_out, len, flags);
        Err(ENOSYS)
    }

    /// Determine how `IORING_OP_POLL_ADD` should monitor `fd` for `poll_mask`.
    fn poll_source(&self, fd: i32, poll_mask: u32) -> Result<PollSource, i32> {
        let _ = (fd, poll_mask);
        Err(EBADF)
    }

    /// Check current readiness bitmask for a `PollSource::Virtual` FD (returns 0 if not ready).
    fn check_virtual_poll(&self, fd: i32, poll_mask: u32) -> Result<u32, i32> {
        let _ = (fd, poll_mask);
        Err(EBADF)
    }

    /// Execute `IORING_OP_URING_CMD` (e.g. `FUSE_OVER_IO_URING` `ADD_QUEUE` / `REGISTER` / `COMMIT_AND_FETCH`).
    /// Returns the CQE `res` value (negative `-errno` on error).
    fn uring_cmd(&self, fd: i32, sqe: &IoUringSqe, mem: &Arc<dyn RingMemory>) -> i32 {
        let _ = (fd, sqe, mem);
        -ENOSYS
    }

    /// Post a `MSG_RING` CQE directly to another `io_uring` ring identified by `target_fd`.
    fn post_msg_ring(&self, target_fd: i32, cqe: IoUringCqe) -> Result<(), i32> {
        let _ = (target_fd, cqe);
        Err(EBADF)
    }

    /// Notification hook when `IORING_REGISTER_BUFFERS` or `UNREGISTER_BUFFERS` changes.
    fn on_buffers_registered(&self, _bufs: &[RegisteredBufferDesc]) {}

    /// Notification hook when `IORING_UNREGISTER_BUFFERS` is called.
    fn on_buffers_unregistered(&self) {}
}

/// Minimal no-op backend supporting `NOP`, `TIMEOUT`, and `MSG_RING` (self) in tests.
pub struct NoopUringBackend;

impl UringBackend for NoopUringBackend {}
