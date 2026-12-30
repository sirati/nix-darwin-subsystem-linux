#![forbid(unsafe_code)]

//! Unified 100% pure Rust FUSE 7.45-7.48 VFS kernel/broker for HyperLinux and HyperCage.
//!
//! This crate implements the VFS/kernel side of the Linux FUSE protocol (exact Linux 7.0
//! `linux/fuse.h` ABI 7.45 wire layout plus negotiated 7.46-7.48 low/zero-roundtrip extensions):
//!
//! - [`abi`]: Exact `#[repr(C)]` FUSE 7.45-7.48 wire structures, opcodes, flags, ioctls, and
//!   zero-`unsafe` little-endian serialization.
//! - [`transport`]: Dual `/dev/fuse` and `FUSE_OVER_IO_URING` (`REGISTER`, `COMMIT_AND_FETCH`,
//!   `ADD_QUEUE`, and `FUSE_URING_ZERO_COPY` buffer pools) transport with daemon notifications
//!   and clean crash/abort wake-up.
//! - [`passthrough`]: `FUSE_PASSTHROUGH` (7.40) and `FUSE_PASSTHROUGH_V2` (7.47) reference-counted
//!   backing file table for zero-roundtrip direct I/O.
//! - [`cache`]: Positive/negative dentry cache, inode attribute cache, symlink cache,
//!   `READDIRPLUS` auto-population, and `FUSE_WRITEBACK_CACHE` dirty extent coalescing.
//! - [`vfs`]: High-level [`FuseVfs`] session and multi-process [`FuseBroker`] / [`FuseMountTable`].

pub mod abi;
pub mod cache;
pub mod passthrough;
pub mod transport;
pub mod vfs;

use std::fmt;

/// Standard Linux POSIX errno constants (positive magnitudes; wire errors are negated).
pub mod errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const ESRCH: i32 = 3;
    pub const EINTR: i32 = 4;
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const EBADF: i32 = 9;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const EXDEV: i32 = 18;
    pub const ENODEV: i32 = 19;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    pub const ENOSPC: i32 = 28;
    pub const ESPIPE: i32 = 29;
    pub const EROFS: i32 = 30;
    pub const ERANGE: i32 = 34;
    pub const ENAMETOOLONG: i32 = 36;
    pub const ENOSYS: i32 = 38;
    pub const ENOTEMPTY: i32 = 39;
    pub const ELOOP: i32 = 40;
    pub const ENODATA: i32 = 61;
    pub const EPROTO: i32 = 71;
    pub const EOVERFLOW: i32 = 75;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ECONNABORTED: i32 = 103;
    pub const ENOTCONN: i32 = 107;
    pub const ETIMEDOUT: i32 = 110;
    pub const ESTALE: i32 = 116;
}

/// Unified error type for `hypercage-fuse`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseError {
    /// Positive Linux POSIX errno returned by the FUSE daemon or VFS layer.
    Errno(i32),
    /// Wire packet was truncated or structurally malformed.
    InvalidWire(&'static str),
    /// Connection was aborted or the FUSE daemon exited/crashed.
    Aborted,
    /// Request exceeded the negotiated timeout.
    TimedOut,
    /// Protocol version mismatch or unsupported handshake response.
    ProtocolMismatch(String),
    /// Backing I/O error with associated message and errno.
    Io { errno: i32, message: String },
}

impl FuseError {
    /// Construct from a raw FUSE wire error value (negative errno on the wire, e.g. `-ENOENT`).
    pub fn from_wire_error(wire_err: i32) -> Self {
        let pos = wire_err.saturating_neg().abs();
        if pos == 0 {
            Self::Errno(errno::EIO)
        } else if pos == errno::ECONNABORTED || pos == errno::ENOTCONN {
            Self::Aborted
        } else {
            Self::Errno(pos)
        }
    }

    /// Convert into a positive Linux POSIX errno value.
    pub fn to_errno(&self) -> i32 {
        match self {
            Self::Errno(e) => *e,
            Self::InvalidWire(_) => errno::EPROTO,
            Self::Aborted => errno::ENOTCONN,
            Self::TimedOut => errno::ETIMEDOUT,
            Self::ProtocolMismatch(_) => errno::EPROTO,
            Self::Io { errno, .. } => *errno,
        }
    }

    /// Convert into a negative FUSE wire error value (e.g. `-2` for `ENOENT`).
    pub fn to_wire_error(&self) -> i32 {
        -self.to_errno()
    }
}

impl fmt::Display for FuseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Errno(e) => write!(f, "FUSE errno {e}"),
            Self::InvalidWire(msg) => write!(f, "invalid FUSE wire format: {msg}"),
            Self::Aborted => write!(f, "FUSE connection aborted (ENOTCONN)"),
            Self::TimedOut => write!(f, "FUSE request timed out (ETIMEDOUT)"),
            Self::ProtocolMismatch(msg) => write!(f, "FUSE protocol mismatch: {msg}"),
            Self::Io { errno, message } => write!(f, "FUSE I/O error ({errno}): {message}"),
        }
    }
}

impl std::error::Error for FuseError {}

impl From<std::io::Error> for FuseError {
    fn from(err: std::io::Error) -> Self {
        let code = err.raw_os_error().unwrap_or_else(|| match err.kind() {
            std::io::ErrorKind::NotFound => errno::ENOENT,
            std::io::ErrorKind::PermissionDenied => errno::EACCES,
            std::io::ErrorKind::AlreadyExists => errno::EEXIST,
            std::io::ErrorKind::InvalidInput => errno::EINVAL,
            std::io::ErrorKind::TimedOut => errno::ETIMEDOUT,
            std::io::ErrorKind::WouldBlock => errno::EAGAIN,
            std::io::ErrorKind::Interrupted => errno::EINTR,
            std::io::ErrorKind::NotConnected => errno::ENOTCONN,
            std::io::ErrorKind::ConnectionAborted => errno::ECONNABORTED,
            _ => errno::EIO,
        });
        Self::Io {
            errno: code,
            message: err.to_string(),
        }
    }
}

/// Crate result alias.
pub type FuseResult<T> = Result<T, FuseError>;

pub use abi::{FuseAttr, FuseCapabilities, FuseEntryOut, FuseOpcode};
pub use cache::FuseCache;
pub use passthrough::{
    BackingFile, BackingLookup, MemoryBackingFile, PassthroughTable, StdBackingFile,
    MAX_BACKING_IDS, MAX_META_BACKING_IDS, MAX_PROCESS_SCALED_BACKING_IDS,
    MIN_PROCESS_SCALED_BACKING_IDS,
};
pub use transport::{
    FuseBufPool, FuseNotification, FuseTransport, FuseUringCqe, FuseUringQueue, RemoteFuseClient,
    RemoteFuseServer, ReplyData, RoundTripMetrics, RoundTripSnapshot, UnixAncillaryConnector,
    UnixAncillaryTransport, REMOTE_FUSE_REQ_FLAG_NO_REPLY, REMOTE_FUSE_REQ_MAGIC,
    REMOTE_FUSE_RESP_FLAG_HAS_BACKING_FD, REMOTE_FUSE_RESP_MAGIC,
};
pub use vfs::{
    compose_symlink_path, DirEntry, FuseBroker, FuseDaemonMountMeta, FuseMountEndpoint,
    FuseMountTable, FuseVfs, FuseVfsConfig, LookupOutcome, NegotiatedSession, OpenDirHandle,
    OpenFileHandle, MAXSYMLINKS,
};
