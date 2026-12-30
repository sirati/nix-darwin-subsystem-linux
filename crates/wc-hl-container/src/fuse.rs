//! Unified FUSE 7.45–7.48 engine shared directly with `hypercage-fuse` (zero duplication)
//! plus binary RPC protocol definitions for `wc-hl-manager` and HyperLinux (`hl`).

/// Single-source-of-truth re-export of `hypercage/crates/hypercage-fuse`.
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::all
)]
#[path = "../../../hypercage/crates/hypercage-fuse/src/lib.rs"]
pub mod engine;

use std::path::{Path, PathBuf};

pub use engine::{
    BackingFile, DirEntry, FuseAttr, FuseBroker, FuseBufPool, FuseCapabilities, FuseEntryOut,
    FuseError, FuseMountTable, FuseNotification, FuseOpcode, FuseResult, FuseTransport,
    FuseUringCqe, FuseUringQueue, FuseVfs, FuseVfsConfig, LookupOutcome, MAX_BACKING_IDS,
    MAX_META_BACKING_IDS, MAXSYMLINKS, MemoryBackingFile, NegotiatedSession, OpenDirHandle,
    OpenFileHandle, PassthroughTable, ReplyData, RoundTripMetrics, RoundTripSnapshot,
    StdBackingFile, abi, cache, compose_symlink_path, errno, passthrough, transport, vfs,
};

// ---------------------------------------------------------------------------
// Companion AF_UNIX socket path for the FUSE broker (`<manager_socket>.fuse`)
// ---------------------------------------------------------------------------

/// Derive the companion FUSE broker Unix socket path from the container manager
/// socket path (or `HL_FUSE_SOCKET` if explicitly overridden).
pub fn fuse_socket_path(manager_socket: &Path) -> PathBuf {
    if let Some(override_path) = std::env::var_os("HL_FUSE_SOCKET").filter(|v| !v.is_empty()) {
        return PathBuf::from(override_path);
    }
    let mut os = manager_socket.as_os_str().to_owned();
    os.push(".fuse");
    PathBuf::from(os)
}

// ---------------------------------------------------------------------------
// FUSE broker binary RPC opcodes (u16) shared with `hl` (`hl_fuse_uring.c`)
// ---------------------------------------------------------------------------

// Daemon / `/dev/fuse` session control
pub const FUSE_RPC_SESSION_OPEN: u16 = 1;
pub const FUSE_RPC_SESSION_CLOSE: u16 = 2;
pub const FUSE_RPC_SESSION_CLONE: u16 = 3;
pub const FUSE_RPC_MOUNT: u16 = 4;
pub const FUSE_RPC_UMOUNT: u16 = 5;
pub const FUSE_RPC_LIST_MOUNTS: u16 = 6;
pub const FUSE_RPC_SYNC_INIT: u16 = 7;
pub const FUSE_RPC_DEV_READ: u16 = 8;
pub const FUSE_RPC_DEV_WRITE: u16 = 9;
pub const FUSE_RPC_BACKING_OPEN: u16 = 10;
pub const FUSE_RPC_BACKING_CLOSE: u16 = 11;
pub const FUSE_RPC_BACKING_CREATE: u16 = 12;
pub const FUSE_RPC_URING_CMD: u16 = 13;
pub const FUSE_RPC_URING_COMMIT_ONLY: u16 = 14;
pub const FUSE_RPC_METRICS: u16 = 15;
pub const FUSE_RPC_SESSION_ALLOW_PID: u16 = 16;

// Multi-process VFS client operations
pub const FUSE_RPC_VFS_RESOLVE: u16 = 20;
pub const FUSE_RPC_VFS_STAT: u16 = 21;
pub const FUSE_RPC_VFS_OPEN: u16 = 22;
pub const FUSE_RPC_VFS_READ: u16 = 23;
pub const FUSE_RPC_VFS_WRITE: u16 = 24;
pub const FUSE_RPC_VFS_LSEEK: u16 = 25;
pub const FUSE_RPC_VFS_FSTAT: u16 = 26;
pub const FUSE_RPC_VFS_FSYNC: u16 = 27;
pub const FUSE_RPC_VFS_CLOSE: u16 = 28;
pub const FUSE_RPC_VFS_READDIR: u16 = 29;
pub const FUSE_RPC_VFS_MKDIR: u16 = 30;
pub const FUSE_RPC_VFS_UNLINK: u16 = 31;
pub const FUSE_RPC_VFS_RENAME: u16 = 32;
pub const FUSE_RPC_VFS_SYMLINK: u16 = 33;
pub const FUSE_RPC_VFS_READLINK: u16 = 34;
pub const FUSE_RPC_VFS_TRUNCATE: u16 = 35;
pub const FUSE_RPC_VFS_STATFS: u16 = 36;
pub const FUSE_RPC_VFS_SETATTR: u16 = 37;
pub const FUSE_RPC_VFS_GETXATTR: u16 = 38;
pub const FUSE_RPC_VFS_LISTXATTR: u16 = 39;

/// Linux `FUSE_SUPER_MAGIC` reported by `statfs` / `fstatfs`.
pub const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
