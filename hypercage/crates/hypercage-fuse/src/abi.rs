//! Exact Linux FUSE UAPI wire protocol definitions (`linux/fuse.h` ABI 7.45 + negotiated
//! 7.46-7.48 low/zero-roundtrip extensions).
//!
//! All structures are `#[repr(C)]` with exact field layouts matching Linux 7.0 `linux/fuse.h`
//! and provide 100% safe little-endian serialization/deserialization without `unsafe`.

use crate::{FuseError, FuseResult};

/// FUSE protocol major version.
pub const FUSE_KERNEL_VERSION: u32 = 7;

/// Authoritative Linux 7.0 `linux/fuse.h` baseline minor version.
pub const FUSE_KERNEL_MINOR_VERSION_745: u32 = 45;

/// Highest supported FUSE minor version (negotiates down cleanly to daemon minor version).
pub const FUSE_KERNEL_MINOR_VERSION: u32 = 48;

/// Root inode ID.
pub const FUSE_ROOT_ID: u64 = 1;

/// Minimum `/dev/fuse` read buffer size required by the kernel ABI.
pub const FUSE_MIN_READ_BUFFER: usize = 8192;

/// Compatibility struct sizes from `linux/fuse.h`.
pub const FUSE_COMPAT_ENTRY_OUT_SIZE: usize = 120;
pub const FUSE_COMPAT_ATTR_OUT_SIZE: usize = 96;
pub const FUSE_COMPAT_MKNOD_IN_SIZE: usize = 8;
pub const FUSE_COMPAT_WRITE_IN_SIZE: usize = 24;
pub const FUSE_COMPAT_STATFS_SIZE: usize = 48;
pub const FUSE_COMPAT_SETXATTR_IN_SIZE: usize = 8;
pub const FUSE_COMPAT_INIT_OUT_SIZE: usize = 8;
pub const FUSE_COMPAT_22_INIT_OUT_SIZE: usize = 24;

/// High bit on `fuse_in_header.unique` indicating a resent request (`FUSE_HAS_RESEND`).
pub const FUSE_UNIQUE_RESEND: u64 = 1u64 << 63;

/// Sentinel for unmapped uid/gid under `FUSE_ALLOW_IDMAP`.
pub const FUSE_INVALID_UIDGID: u32 = u32::MAX;

/// `fuse_uring_req_header` fixed region sizes.
pub const FUSE_URING_IN_OUT_HEADER_SZ: usize = 128;
pub const FUSE_URING_OP_IN_OUT_SZ: usize = 128;

// ---------------------------------------------------------------------------
// FATTR_* bitmasks for fuse_setattr_in.valid
// ---------------------------------------------------------------------------
pub const FATTR_MODE: u32 = 1 << 0;
pub const FATTR_UID: u32 = 1 << 1;
pub const FATTR_GID: u32 = 1 << 2;
pub const FATTR_SIZE: u32 = 1 << 3;
pub const FATTR_ATIME: u32 = 1 << 4;
pub const FATTR_MTIME: u32 = 1 << 5;
pub const FATTR_FH: u32 = 1 << 6;
pub const FATTR_ATIME_NOW: u32 = 1 << 7;
pub const FATTR_MTIME_NOW: u32 = 1 << 8;
pub const FATTR_LOCKOWNER: u32 = 1 << 9;
pub const FATTR_CTIME: u32 = 1 << 10;
pub const FATTR_KILL_SUIDGID: u32 = 1 << 11;

// ---------------------------------------------------------------------------
// FOPEN_* flags returned in fuse_open_out.open_flags
// ---------------------------------------------------------------------------
pub const FOPEN_DIRECT_IO: u32 = 1 << 0;
pub const FOPEN_KEEP_CACHE: u32 = 1 << 1;
pub const FOPEN_NONSEEKABLE: u32 = 1 << 2;
pub const FOPEN_CACHE_DIR: u32 = 1 << 3;
pub const FOPEN_STREAM: u32 = 1 << 4;
pub const FOPEN_NOFLUSH: u32 = 1 << 5;
pub const FOPEN_PARALLEL_DIRECT_WRITES: u32 = 1 << 6;
pub const FOPEN_PASSTHROUGH: u32 = 1 << 7;
/// 7.46+ extension: perform read/write payload transfer via registered io_uring buffer pool.
pub const FOPEN_IO_URING_ZERO_COPY: u32 = 1 << 8;

// ---------------------------------------------------------------------------
// FUSE_INIT 64-bit capability flags (bits 0..31 in `flags`, bits 32..63 in `flags2`)
// ---------------------------------------------------------------------------
pub const FUSE_ASYNC_READ: u64 = 1u64 << 0;
pub const FUSE_POSIX_LOCKS: u64 = 1u64 << 1;
pub const FUSE_FILE_OPS: u64 = 1u64 << 2;
pub const FUSE_ATOMIC_O_TRUNC: u64 = 1u64 << 3;
pub const FUSE_EXPORT_SUPPORT: u64 = 1u64 << 4;
pub const FUSE_BIG_WRITES: u64 = 1u64 << 5;
pub const FUSE_DONT_MASK: u64 = 1u64 << 6;
pub const FUSE_SPLICE_WRITE: u64 = 1u64 << 7;
pub const FUSE_SPLICE_MOVE: u64 = 1u64 << 8;
pub const FUSE_SPLICE_READ: u64 = 1u64 << 9;
pub const FUSE_FLOCK_LOCKS: u64 = 1u64 << 10;
pub const FUSE_HAS_IOCTL_DIR: u64 = 1u64 << 11;
pub const FUSE_AUTO_INVAL_DATA: u64 = 1u64 << 12;
pub const FUSE_DO_READDIRPLUS: u64 = 1u64 << 13;
pub const FUSE_READDIRPLUS_AUTO: u64 = 1u64 << 14;
pub const FUSE_ASYNC_DIO: u64 = 1u64 << 15;
pub const FUSE_WRITEBACK_CACHE: u64 = 1u64 << 16;
pub const FUSE_NO_OPEN_SUPPORT: u64 = 1u64 << 17;
pub const FUSE_PARALLEL_DIROPS: u64 = 1u64 << 18;
pub const FUSE_HANDLE_KILLPRIV: u64 = 1u64 << 19;
pub const FUSE_POSIX_ACL: u64 = 1u64 << 20;
pub const FUSE_ABORT_ERROR: u64 = 1u64 << 21;
pub const FUSE_MAX_PAGES: u64 = 1u64 << 22;
pub const FUSE_CACHE_SYMLINKS: u64 = 1u64 << 23;
pub const FUSE_NO_OPENDIR_SUPPORT: u64 = 1u64 << 24;
pub const FUSE_EXPLICIT_INVAL_DATA: u64 = 1u64 << 25;
pub const FUSE_MAP_ALIGNMENT: u64 = 1u64 << 26;
pub const FUSE_SUBMOUNTS: u64 = 1u64 << 27;
pub const FUSE_HANDLE_KILLPRIV_V2: u64 = 1u64 << 28;
pub const FUSE_SETXATTR_EXT: u64 = 1u64 << 29;
pub const FUSE_INIT_EXT: u64 = 1u64 << 30;
pub const FUSE_INIT_RESERVED: u64 = 1u64 << 31;
// bits 32..63 live in flags2 (shifted down 32 bits on the wire)
pub const FUSE_SECURITY_CTX: u64 = 1u64 << 32;
pub const FUSE_HAS_INODE_DAX: u64 = 1u64 << 33;
pub const FUSE_CREATE_SUPP_GROUP: u64 = 1u64 << 34;
pub const FUSE_HAS_EXPIRE_ONLY: u64 = 1u64 << 35;
pub const FUSE_DIRECT_IO_ALLOW_MMAP: u64 = 1u64 << 36;
pub const FUSE_PASSTHROUGH: u64 = 1u64 << 37;
pub const FUSE_NO_EXPORT_SUPPORT: u64 = 1u64 << 38;
pub const FUSE_HAS_RESEND: u64 = 1u64 << 39;
pub const FUSE_ALLOW_IDMAP: u64 = 1u64 << 40;
pub const FUSE_OVER_IO_URING: u64 = 1u64 << 41;
pub const FUSE_REQUEST_TIMEOUT: u64 = 1u64 << 42;
// 7.46-7.48 negotiated low/zero-roundtrip extensions
/// 7.46: registered io_uring buffer pool support (`FUSE_IO_URING_CMD_ADD_QUEUE` + bufpool).
pub const FUSE_HAS_IO_URING_BUFPOOL: u64 = 1u64 << 43;
/// 7.46: zero-copy read/write payload transfer via registered io_uring buffer pool slots.
pub const FUSE_URING_ZERO_COPY: u64 = 1u64 << 44;
/// 7.46: negotiated `FUSE_SYNCFS` capability advertisement.
pub const FUSE_HAS_SYNCFS: u64 = 1u64 << 45;
/// 7.47: passthrough v2 (`FUSE_DEV_IOC_BACKING_CREATE` + direct lseek/fsync passthrough).
pub const FUSE_PASSTHROUGH_V2: u64 = 1u64 << 46;
/// 7.48: per-inode zero-roundtrip open (`FUSE_ATTR_NO_OPEN`) and `FUSE_OPEN_ATOMIC`.
pub const FUSE_PER_INODE_NO_OPEN: u64 = 1u64 << 47;

/// Helper wrapper for 64-bit FUSE `INIT` capabilities (`flags` + `flags2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseCapabilities(pub u64);

impl FuseCapabilities {
    /// Combine wire `flags` (low 32 bits) and `flags2` (high 32 bits) into 64-bit capabilities.
    pub const fn from_wire(flags: u32, flags2: u32) -> Self {
        let low = flags as u64;
        if (low & FUSE_INIT_EXT) != 0 {
            Self(low | ((flags2 as u64) << 32))
        } else {
            Self(low)
        }
    }

    /// Split into `(flags, flags2)` for wire encoding; automatically sets `FUSE_INIT_EXT` if
    /// any bit in `32..64` is set.
    pub const fn to_wire(self) -> (u32, u32) {
        let flags2 = (self.0 >> 32) as u32;
        let low = if flags2 != 0 {
            (self.0 as u32) | (FUSE_INIT_EXT as u32)
        } else {
            self.0 as u32
        };
        (low, flags2)
    }

    /// Check whether all bits in `mask` are set.
    pub const fn contains(self, mask: u64) -> bool {
        (self.0 & mask) == mask
    }

    /// Intersect two capability sets (negotiation result).
    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Union of two capability sets.
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Raw 64-bit bitmask.
    pub const fn bits(self) -> u64 {
        self.0
    }

    /// Default full capability set advertised by `hypercage-fuse` 7.48.
    pub const fn full_748() -> Self {
        Self(
            FUSE_ASYNC_READ
                | FUSE_POSIX_LOCKS
                | FUSE_ATOMIC_O_TRUNC
                | FUSE_EXPORT_SUPPORT
                | FUSE_BIG_WRITES
                | FUSE_DONT_MASK
                | FUSE_FLOCK_LOCKS
                | FUSE_HAS_IOCTL_DIR
                | FUSE_AUTO_INVAL_DATA
                | FUSE_DO_READDIRPLUS
                | FUSE_READDIRPLUS_AUTO
                | FUSE_ASYNC_DIO
                | FUSE_WRITEBACK_CACHE
                | FUSE_NO_OPEN_SUPPORT
                | FUSE_PARALLEL_DIROPS
                | FUSE_HANDLE_KILLPRIV
                | FUSE_POSIX_ACL
                | FUSE_ABORT_ERROR
                | FUSE_MAX_PAGES
                | FUSE_CACHE_SYMLINKS
                | FUSE_NO_OPENDIR_SUPPORT
                | FUSE_EXPLICIT_INVAL_DATA
                | FUSE_MAP_ALIGNMENT
                | FUSE_SUBMOUNTS
                | FUSE_HANDLE_KILLPRIV_V2
                | FUSE_SETXATTR_EXT
                | FUSE_INIT_EXT
                | FUSE_SECURITY_CTX
                | FUSE_CREATE_SUPP_GROUP
                | FUSE_HAS_EXPIRE_ONLY
                | FUSE_DIRECT_IO_ALLOW_MMAP
                | FUSE_PASSTHROUGH
                | FUSE_HAS_RESEND
                | FUSE_ALLOW_IDMAP
                | FUSE_OVER_IO_URING
                | FUSE_REQUEST_TIMEOUT
                | FUSE_HAS_IO_URING_BUFPOOL
                | FUSE_URING_ZERO_COPY
                | FUSE_HAS_SYNCFS
                | FUSE_PASSTHROUGH_V2
                | FUSE_PER_INODE_NO_OPEN,
        )
    }
}

// ---------------------------------------------------------------------------
// Per-request flags
// ---------------------------------------------------------------------------
pub const FUSE_RELEASE_FLUSH: u32 = 1 << 0;
pub const FUSE_RELEASE_FLOCK_UNLOCK: u32 = 1 << 1;

pub const FUSE_GETATTR_FH: u32 = 1 << 0;
pub const FUSE_LK_FLOCK: u32 = 1 << 0;

pub const FUSE_WRITE_CACHE: u32 = 1 << 0;
pub const FUSE_WRITE_LOCKOWNER: u32 = 1 << 1;
pub const FUSE_WRITE_KILL_SUIDGID: u32 = 1 << 2;

pub const FUSE_READ_LOCKOWNER: u32 = 1 << 1;

pub const FUSE_IOCTL_COMPAT: u32 = 1 << 0;
pub const FUSE_IOCTL_UNRESTRICTED: u32 = 1 << 1;
pub const FUSE_IOCTL_RETRY: u32 = 1 << 2;
pub const FUSE_IOCTL_32BIT: u32 = 1 << 3;
pub const FUSE_IOCTL_DIR: u32 = 1 << 4;
pub const FUSE_IOCTL_COMPAT_X32: u32 = 1 << 5;
pub const FUSE_IOCTL_MAX_IOV: u32 = 256;

pub const FUSE_POLL_SCHEDULE_NOTIFY: u32 = 1 << 0;
pub const FUSE_FSYNC_FDATASYNC: u32 = 1 << 0;

pub const FUSE_ATTR_SUBMOUNT: u32 = 1 << 0;
pub const FUSE_ATTR_DAX: u32 = 1 << 1;
/// 7.48 `FUSE_PER_INODE_NO_OPEN`: daemon marks this inode safe for zero-roundtrip open.
pub const FUSE_ATTR_NO_OPEN: u32 = 1 << 2;

pub const FUSE_OPEN_KILL_SUIDGID: u32 = 1 << 0;
pub const FUSE_SETXATTR_ACL_KILL_SGID: u32 = 1 << 0;
pub const FUSE_EXPIRE_ONLY: u32 = 1 << 0;

pub const FUSE_SETUPMAPPING_FLAG_WRITE: u64 = 1u64 << 0;
pub const FUSE_SETUPMAPPING_FLAG_READ: u64 = 1u64 << 1;

/// `fuse_uring_ent_in_out.flags` bits for 7.46+ `FUSE_URING_ZERO_COPY`.
pub const FUSE_URING_ENT_FLAG_ZERO_COPY: u64 = 1u64 << 0;
pub const FUSE_URING_ENT_FLAG_BUFPOOL_SLOT: u64 = 1u64 << 1;

// ---------------------------------------------------------------------------
// Linux ioctl number encoding for `/dev/fuse`
// ---------------------------------------------------------------------------
const IOC_NONE: u32 = 0;
const IOC_WRITE: u32 = 1;
const IOC_READ: u32 = 2;

/// Compute a Linux `_IOC(dir, type, nr, size)` ioctl request code.
pub const fn linux_ioc(dir: u32, ty: u32, nr: u32, size: u32) -> u32 {
    (dir << 30) | (size << 16) | (ty << 8) | nr
}

pub const FUSE_DEV_IOC_MAGIC: u32 = 229;
pub const FUSE_DEV_IOC_CLONE: u32 = linux_ioc(IOC_READ, FUSE_DEV_IOC_MAGIC, 0, 4);
pub const FUSE_DEV_IOC_BACKING_OPEN: u32 =
    linux_ioc(IOC_WRITE, FUSE_DEV_IOC_MAGIC, 1, FuseBackingMap::SIZE as u32);
pub const FUSE_DEV_IOC_BACKING_CLOSE: u32 = linux_ioc(IOC_WRITE, FUSE_DEV_IOC_MAGIC, 2, 4);
pub const FUSE_DEV_IOC_SYNC_INIT: u32 = linux_ioc(IOC_NONE, FUSE_DEV_IOC_MAGIC, 3, 0);
/// 7.47 `FUSE_PASSTHROUGH_V2`: create/register backing file mapping with extended validation.
pub const FUSE_DEV_IOC_BACKING_CREATE: u32 =
    linux_ioc(IOC_WRITE, FUSE_DEV_IOC_MAGIC, 4, FuseBackingMap::SIZE as u32);

// ---------------------------------------------------------------------------
// Opcodes & Notification Codes
// ---------------------------------------------------------------------------

/// Linux FUSE request opcodes (ABI 7.45 + 7.48 `OPEN_ATOMIC`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FuseOpcode {
    Lookup = 1,
    Forget = 2,
    Getattr = 3,
    Setattr = 4,
    Readlink = 5,
    Symlink = 6,
    Mknod = 8,
    Mkdir = 9,
    Unlink = 10,
    Rmdir = 11,
    Rename = 12,
    Link = 13,
    Open = 14,
    Read = 15,
    Write = 16,
    Statfs = 17,
    Release = 18,
    Fsync = 20,
    Setxattr = 21,
    Getxattr = 22,
    Listxattr = 23,
    Removexattr = 24,
    Flush = 25,
    Init = 26,
    Opendir = 27,
    Readdir = 28,
    Releasedir = 29,
    Fsyncdir = 30,
    Getlk = 31,
    Setlk = 32,
    Setlkw = 33,
    Access = 34,
    Create = 35,
    Interrupt = 36,
    Bmap = 37,
    Destroy = 38,
    Ioctl = 39,
    Poll = 40,
    NotifyReply = 41,
    BatchForget = 42,
    Fallocate = 43,
    Readdirplus = 44,
    Rename2 = 45,
    Lseek = 46,
    CopyFileRange = 47,
    Setupmapping = 48,
    Removemapping = 49,
    Syncfs = 50,
    Tmpfile = 51,
    Statx = 52,
    CopyFileRange64 = 53,
    /// 7.48 extension: combined atomic lookup + open/create in a single round-trip.
    OpenAtomic = 54,
    CuseInit = 4096,
}

impl FuseOpcode {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            1 => Some(Self::Lookup),
            2 => Some(Self::Forget),
            3 => Some(Self::Getattr),
            4 => Some(Self::Setattr),
            5 => Some(Self::Readlink),
            6 => Some(Self::Symlink),
            8 => Some(Self::Mknod),
            9 => Some(Self::Mkdir),
            10 => Some(Self::Unlink),
            11 => Some(Self::Rmdir),
            12 => Some(Self::Rename),
            13 => Some(Self::Link),
            14 => Some(Self::Open),
            15 => Some(Self::Read),
            16 => Some(Self::Write),
            17 => Some(Self::Statfs),
            18 => Some(Self::Release),
            20 => Some(Self::Fsync),
            21 => Some(Self::Setxattr),
            22 => Some(Self::Getxattr),
            23 => Some(Self::Listxattr),
            24 => Some(Self::Removexattr),
            25 => Some(Self::Flush),
            26 => Some(Self::Init),
            27 => Some(Self::Opendir),
            28 => Some(Self::Readdir),
            29 => Some(Self::Releasedir),
            30 => Some(Self::Fsyncdir),
            31 => Some(Self::Getlk),
            32 => Some(Self::Setlk),
            33 => Some(Self::Setlkw),
            34 => Some(Self::Access),
            35 => Some(Self::Create),
            36 => Some(Self::Interrupt),
            37 => Some(Self::Bmap),
            38 => Some(Self::Destroy),
            39 => Some(Self::Ioctl),
            40 => Some(Self::Poll),
            41 => Some(Self::NotifyReply),
            42 => Some(Self::BatchForget),
            43 => Some(Self::Fallocate),
            44 => Some(Self::Readdirplus),
            45 => Some(Self::Rename2),
            46 => Some(Self::Lseek),
            47 => Some(Self::CopyFileRange),
            48 => Some(Self::Setupmapping),
            49 => Some(Self::Removemapping),
            50 => Some(Self::Syncfs),
            51 => Some(Self::Tmpfile),
            52 => Some(Self::Statx),
            53 => Some(Self::CopyFileRange64),
            54 => Some(Self::OpenAtomic),
            4096 => Some(Self::CuseInit),
            _ => None,
        }
    }

    pub const fn as_u32(self) -> u32 {
        self as u32
    }
}

/// Daemon-to-kernel unsolicited notification codes (`fuse_out_header.unique == 0`,
/// `fuse_out_header.error == code as i32`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FuseNotifyCode {
    Poll = 1,
    InvalInode = 2,
    InvalEntry = 3,
    Store = 4,
    Retrieve = 5,
    Delete = 6,
    Resend = 7,
    IncEpoch = 8,
    Prune = 9,
}

impl FuseNotifyCode {
    pub fn from_i32(val: i32) -> Option<Self> {
        match val {
            1 => Some(Self::Poll),
            2 => Some(Self::InvalInode),
            3 => Some(Self::InvalEntry),
            4 => Some(Self::Store),
            5 => Some(Self::Retrieve),
            6 => Some(Self::Delete),
            7 => Some(Self::Resend),
            8 => Some(Self::IncEpoch),
            9 => Some(Self::Prune),
            _ => None,
        }
    }
}

/// `enum fuse_uring_cmd` SQE command opcodes (ABI 7.42 + 7.46 `ADD_QUEUE`).
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FuseIoUringCmd {
    Invalid = 0,
    Register = 1,
    CommitAndFetch = 2,
    /// 7.46+: dynamically add a per-core io_uring queue to an active FUSE session.
    AddQueue = 3,
}

impl FuseIoUringCmd {
    pub fn from_u32(val: u32) -> Option<Self> {
        match val {
            0 => Some(Self::Invalid),
            1 => Some(Self::Register),
            2 => Some(Self::CommitAndFetch),
            3 => Some(Self::AddQueue),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Safe little-endian byte reader/writer helpers (zero unsafe)
// ---------------------------------------------------------------------------

struct ByteReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ByteReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> FuseResult<&'a [u8]> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(FuseError::InvalidWire("length overflow"))?;
        if end > self.buf.len() {
            return Err(FuseError::InvalidWire("truncated FUSE wire message"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    fn read_u16(&mut self) -> FuseResult<u16> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> FuseResult<u32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_i32(&mut self) -> FuseResult<i32> {
        let b = self.take(4)?;
        Ok(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> FuseResult<u64> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn read_i64(&mut self) -> FuseResult<i64> {
        let b = self.take(8)?;
        Ok(i64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}

fn push_u16(dst: &mut Vec<u8>, v: u16) {
    dst.extend_from_slice(&v.to_le_bytes());
}
fn push_u32(dst: &mut Vec<u8>, v: u32) {
    dst.extend_from_slice(&v.to_le_bytes());
}
fn push_i32(dst: &mut Vec<u8>, v: i32) {
    dst.extend_from_slice(&v.to_le_bytes());
}
fn push_u64(dst: &mut Vec<u8>, v: u64) {
    dst.extend_from_slice(&v.to_le_bytes());
}
fn push_i64(dst: &mut Vec<u8>, v: i64) {
    dst.extend_from_slice(&v.to_le_bytes());
}

// ---------------------------------------------------------------------------
// Core FUSE wire structs (exact #[repr(C)] layouts matching linux/fuse.h)
// ---------------------------------------------------------------------------

/// `struct fuse_in_header` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseInHeader {
    pub len: u32,
    pub opcode: u32,
    pub unique: u64,
    pub nodeid: u64,
    pub uid: u32,
    pub gid: u32,
    pub pid: u32,
    pub total_extlen: u16,
    pub padding: u16,
}

impl FuseInHeader {
    pub const SIZE: usize = 40;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.len);
        push_u32(dst, self.opcode);
        push_u64(dst, self.unique);
        push_u64(dst, self.nodeid);
        push_u32(dst, self.uid);
        push_u32(dst, self.gid);
        push_u32(dst, self.pid);
        push_u16(dst, self.total_extlen);
        push_u16(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            len: r.read_u32()?,
            opcode: r.read_u32()?,
            unique: r.read_u64()?,
            nodeid: r.read_u64()?,
            uid: r.read_u32()?,
            gid: r.read_u32()?,
            pid: r.read_u32()?,
            total_extlen: r.read_u16()?,
            padding: r.read_u16()?,
        })
    }
}

/// `struct fuse_out_header` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseOutHeader {
    pub len: u32,
    pub error: i32,
    pub unique: u64,
}

impl FuseOutHeader {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.len);
        push_i32(dst, self.error);
        push_u64(dst, self.unique);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            len: r.read_u32()?,
            error: r.read_i32()?,
            unique: r.read_u64()?,
        })
    }
}

/// `struct fuse_attr` (88 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseAttr {
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u32,
    pub blksize: u32,
    pub flags: u32,
}

impl FuseAttr {
    pub const SIZE: usize = 88;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.ino);
        push_u64(dst, self.size);
        push_u64(dst, self.blocks);
        push_u64(dst, self.atime);
        push_u64(dst, self.mtime);
        push_u64(dst, self.ctime);
        push_u32(dst, self.atimensec);
        push_u32(dst, self.mtimensec);
        push_u32(dst, self.ctimensec);
        push_u32(dst, self.mode);
        push_u32(dst, self.nlink);
        push_u32(dst, self.uid);
        push_u32(dst, self.gid);
        push_u32(dst, self.rdev);
        push_u32(dst, self.blksize);
        push_u32(dst, self.flags);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            ino: r.read_u64()?,
            size: r.read_u64()?,
            blocks: r.read_u64()?,
            atime: r.read_u64()?,
            mtime: r.read_u64()?,
            ctime: r.read_u64()?,
            atimensec: r.read_u32()?,
            mtimensec: r.read_u32()?,
            ctimensec: r.read_u32()?,
            mode: r.read_u32()?,
            nlink: r.read_u32()?,
            uid: r.read_u32()?,
            gid: r.read_u32()?,
            rdev: r.read_u32()?,
            blksize: r.read_u32()?,
            flags: r.read_u32()?,
        })
    }
}

/// `struct fuse_sx_time` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseSxTime {
    pub tv_sec: i64,
    pub tv_nsec: u32,
    pub reserved: i32,
}

impl FuseSxTime {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_i64(dst, self.tv_sec);
        push_u32(dst, self.tv_nsec);
        push_i32(dst, self.reserved);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            tv_sec: r.read_i64()?,
            tv_nsec: r.read_u32()?,
            reserved: r.read_i32()?,
        })
    }
}

/// `struct fuse_statx` (256 bytes, bit-for-bit compatible with Linux `struct statx`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseStatx {
    pub mask: u32,
    pub blksize: u32,
    pub attributes: u64,
    pub nlink: u32,
    pub uid: u32,
    pub gid: u32,
    pub mode: u16,
    pub spare0: [u16; 1],
    pub ino: u64,
    pub size: u64,
    pub blocks: u64,
    pub attributes_mask: u64,
    pub atime: FuseSxTime,
    pub btime: FuseSxTime,
    pub ctime: FuseSxTime,
    pub mtime: FuseSxTime,
    pub rdev_major: u32,
    pub rdev_minor: u32,
    pub dev_major: u32,
    pub dev_minor: u32,
    pub spare2: [u64; 14],
}

impl FuseStatx {
    pub const SIZE: usize = 256;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.mask);
        push_u32(dst, self.blksize);
        push_u64(dst, self.attributes);
        push_u32(dst, self.nlink);
        push_u32(dst, self.uid);
        push_u32(dst, self.gid);
        push_u16(dst, self.mode);
        push_u16(dst, self.spare0[0]);
        push_u64(dst, self.ino);
        push_u64(dst, self.size);
        push_u64(dst, self.blocks);
        push_u64(dst, self.attributes_mask);
        self.atime.encode_into(dst);
        self.btime.encode_into(dst);
        self.ctime.encode_into(dst);
        self.mtime.encode_into(dst);
        push_u32(dst, self.rdev_major);
        push_u32(dst, self.rdev_minor);
        push_u32(dst, self.dev_major);
        push_u32(dst, self.dev_minor);
        for s in self.spare2 {
            push_u64(dst, s);
        }
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let mask = r.read_u32()?;
        let blksize = r.read_u32()?;
        let attributes = r.read_u64()?;
        let nlink = r.read_u32()?;
        let uid = r.read_u32()?;
        let gid = r.read_u32()?;
        let mode = r.read_u16()?;
        let spare0 = [r.read_u16()?];
        let ino = r.read_u64()?;
        let size = r.read_u64()?;
        let blocks = r.read_u64()?;
        let attributes_mask = r.read_u64()?;
        let atime = FuseSxTime::decode(r.take(FuseSxTime::SIZE)?)?;
        let btime = FuseSxTime::decode(r.take(FuseSxTime::SIZE)?)?;
        let ctime = FuseSxTime::decode(r.take(FuseSxTime::SIZE)?)?;
        let mtime = FuseSxTime::decode(r.take(FuseSxTime::SIZE)?)?;
        let rdev_major = r.read_u32()?;
        let rdev_minor = r.read_u32()?;
        let dev_major = r.read_u32()?;
        let dev_minor = r.read_u32()?;
        let mut spare2 = [0u64; 14];
        for slot in &mut spare2 {
            *slot = r.read_u64()?;
        }
        Ok(Self {
            mask,
            blksize,
            attributes,
            nlink,
            uid,
            gid,
            mode,
            spare0,
            ino,
            size,
            blocks,
            attributes_mask,
            atime,
            btime,
            ctime,
            mtime,
            rdev_major,
            rdev_minor,
            dev_major,
            dev_minor,
            spare2,
        })
    }
}

/// `struct fuse_kstatfs` (80 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseKstatfs {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
    pub bsize: u32,
    pub namelen: u32,
    pub frsize: u32,
    pub padding: u32,
    pub spare: [u32; 6],
}

impl FuseKstatfs {
    pub const SIZE: usize = 80;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.blocks);
        push_u64(dst, self.bfree);
        push_u64(dst, self.bavail);
        push_u64(dst, self.files);
        push_u64(dst, self.ffree);
        push_u32(dst, self.bsize);
        push_u32(dst, self.namelen);
        push_u32(dst, self.frsize);
        push_u32(dst, self.padding);
        for s in self.spare {
            push_u32(dst, s);
        }
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let blocks = r.read_u64()?;
        let bfree = r.read_u64()?;
        let bavail = r.read_u64()?;
        let files = r.read_u64()?;
        let ffree = r.read_u64()?;
        let bsize = r.read_u32()?;
        let namelen = r.read_u32()?;
        if src.len() < Self::SIZE {
            // Accept Linux FUSE_COMPAT_STATFS_SIZE (48 bytes) replies from older daemons.
            let frsize = if src.len() >= FUSE_COMPAT_STATFS_SIZE + 4 {
                r.read_u32()?
            } else {
                bsize
            };
            return Ok(Self {
                blocks,
                bfree,
                bavail,
                files,
                ffree,
                bsize,
                namelen,
                frsize,
                padding: 0,
                spare: [0; 6],
            });
        }
        let frsize = r.read_u32()?;
        let padding = r.read_u32()?;
        let mut spare = [0u32; 6];
        for slot in &mut spare {
            *slot = r.read_u32()?;
        }
        Ok(Self {
            blocks,
            bfree,
            bavail,
            files,
            ffree,
            bsize,
            namelen,
            frsize,
            padding,
            spare,
        })
    }
}

/// `struct fuse_statfs_out` (80 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseStatfsOut {
    pub st: FuseKstatfs,
}

impl FuseStatfsOut {
    pub const SIZE: usize = FuseKstatfs::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        self.st.encode_into(dst);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        Ok(Self {
            st: FuseKstatfs::decode(src)?,
        })
    }
}

/// `struct fuse_file_lock` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseFileLock {
    pub start: u64,
    pub end: u64,
    pub lock_type: u32,
    pub pid: u32,
}

impl FuseFileLock {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.start);
        push_u64(dst, self.end);
        push_u32(dst, self.lock_type);
        push_u32(dst, self.pid);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            start: r.read_u64()?,
            end: r.read_u64()?,
            lock_type: r.read_u32()?,
            pid: r.read_u32()?,
        })
    }
}

/// `struct fuse_init_in` (64 bytes; total `FUSE_INIT` wire request with `FuseInHeader` is 104 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseInitIn {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub flags2: u32,
    pub unused: [u32; 11],
}

impl FuseInitIn {
    pub const SIZE: usize = 64;
    /// Full wire message size: `FuseInHeader::SIZE + FuseInitIn::SIZE == 104`.
    pub const WIRE_MESSAGE_SIZE: usize = FuseInHeader::SIZE + Self::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.major);
        push_u32(dst, self.minor);
        push_u32(dst, self.max_readahead);
        push_u32(dst, self.flags);
        push_u32(dst, self.flags2);
        for u in self.unused {
            push_u32(dst, u);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let major = r.read_u32()?;
        let minor = r.read_u32()?;
        let max_readahead = r.read_u32()?;
        let flags = r.read_u32()?;
        let (flags2, unused) = if src.len() >= Self::SIZE {
            let f2 = r.read_u32()?;
            let mut u = [0u32; 11];
            for slot in &mut u {
                *slot = r.read_u32()?;
            }
            (f2, u)
        } else {
            (0, [0u32; 11])
        };
        Ok(Self {
            major,
            minor,
            max_readahead,
            flags,
            flags2,
            unused,
        })
    }
}

/// `struct fuse_init_out` (64 bytes; total `FUSE_INIT` wire reply with `FuseOutHeader` is 80 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseInitOut {
    pub major: u32,
    pub minor: u32,
    pub max_readahead: u32,
    pub flags: u32,
    pub max_background: u16,
    pub congestion_threshold: u16,
    pub max_write: u32,
    pub time_gran: u32,
    pub max_pages: u16,
    pub map_alignment: u16,
    pub flags2: u32,
    pub max_stack_depth: u32,
    pub request_timeout: u16,
    pub unused: [u16; 11],
}

impl FuseInitOut {
    pub const SIZE: usize = 64;
    /// Full wire reply size: `FuseOutHeader::SIZE + FuseInitOut::SIZE == 80`.
    pub const WIRE_MESSAGE_SIZE: usize = FuseOutHeader::SIZE + Self::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.major);
        push_u32(dst, self.minor);
        push_u32(dst, self.max_readahead);
        push_u32(dst, self.flags);
        push_u16(dst, self.max_background);
        push_u16(dst, self.congestion_threshold);
        push_u32(dst, self.max_write);
        push_u32(dst, self.time_gran);
        push_u16(dst, self.max_pages);
        push_u16(dst, self.map_alignment);
        push_u32(dst, self.flags2);
        push_u32(dst, self.max_stack_depth);
        push_u16(dst, self.request_timeout);
        for u in self.unused {
            push_u16(dst, u);
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    /// Decode `fuse_init_out`, supporting older compact replies (`>= 8` or `>= 24` bytes)
    /// as well as full 7.36-7.48 64-byte replies.
    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        if src.len() < FUSE_COMPAT_INIT_OUT_SIZE {
            return Err(FuseError::InvalidWire("fuse_init_out shorter than 8 bytes"));
        }
        let mut out = Self::default();
        let mut r = ByteReader::new(src);
        out.major = r.read_u32()?;
        out.minor = r.read_u32()?;
        if src.len() >= FUSE_COMPAT_22_INIT_OUT_SIZE {
            out.max_readahead = r.read_u32()?;
            out.flags = r.read_u32()?;
            out.max_background = r.read_u16()?;
            out.congestion_threshold = r.read_u16()?;
            out.max_write = r.read_u32()?;
        }
        if src.len() >= 28 {
            out.time_gran = r.read_u32()?;
        }
        if src.len() >= 32 {
            out.max_pages = r.read_u16()?;
            out.map_alignment = r.read_u16()?;
        }
        if src.len() >= 36 {
            out.flags2 = r.read_u32()?;
        }
        if src.len() >= 40 {
            out.max_stack_depth = r.read_u32()?;
        }
        if src.len() >= 42 {
            out.request_timeout = r.read_u16()?;
        }
        if src.len() >= Self::SIZE {
            for slot in &mut out.unused {
                *slot = r.read_u16()?;
            }
        }
        Ok(out)
    }
}

/// `struct fuse_entry_out` (128 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseEntryOut {
    pub nodeid: u64,
    pub generation: u64,
    pub entry_valid: u64,
    pub attr_valid: u64,
    pub entry_valid_nsec: u32,
    pub attr_valid_nsec: u32,
    pub attr: FuseAttr,
}

impl FuseEntryOut {
    pub const SIZE: usize = 128;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.nodeid);
        push_u64(dst, self.generation);
        push_u64(dst, self.entry_valid);
        push_u64(dst, self.attr_valid);
        push_u32(dst, self.entry_valid_nsec);
        push_u32(dst, self.attr_valid_nsec);
        self.attr.encode_into(dst);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let nodeid = r.read_u64()?;
        let generation = r.read_u64()?;
        let entry_valid = r.read_u64()?;
        let attr_valid = r.read_u64()?;
        let entry_valid_nsec = r.read_u32()?;
        let attr_valid_nsec = r.read_u32()?;
        let attr = FuseAttr::decode(r.take(FuseAttr::SIZE)?)?;
        Ok(Self {
            nodeid,
            generation,
            entry_valid,
            attr_valid,
            entry_valid_nsec,
            attr_valid_nsec,
            attr,
        })
    }
}

/// `struct fuse_forget_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseForgetIn {
    pub nlookup: u64,
}

impl FuseForgetIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.nlookup);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            nlookup: r.read_u64()?,
        })
    }
}

/// `struct fuse_forget_one` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseForgetOne {
    pub nodeid: u64,
    pub nlookup: u64,
}

impl FuseForgetOne {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.nodeid);
        push_u64(dst, self.nlookup);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            nodeid: r.read_u64()?,
            nlookup: r.read_u64()?,
        })
    }
}

/// `struct fuse_batch_forget_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseBatchForgetIn {
    pub count: u32,
    pub dummy: u32,
}

impl FuseBatchForgetIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.count);
        push_u32(dst, self.dummy);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            count: r.read_u32()?,
            dummy: r.read_u32()?,
        })
    }
}

/// `struct fuse_getattr_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseGetattrIn {
    pub getattr_flags: u32,
    pub dummy: u32,
    pub fh: u64,
}

impl FuseGetattrIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.getattr_flags);
        push_u32(dst, self.dummy);
        push_u64(dst, self.fh);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            getattr_flags: r.read_u32()?,
            dummy: r.read_u32()?,
            fh: r.read_u64()?,
        })
    }
}

/// `struct fuse_attr_out` (104 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseAttrOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub dummy: u32,
    pub attr: FuseAttr,
}

impl FuseAttrOut {
    pub const SIZE: usize = 104;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.attr_valid);
        push_u32(dst, self.attr_valid_nsec);
        push_u32(dst, self.dummy);
        self.attr.encode_into(dst);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let attr_valid = r.read_u64()?;
        let attr_valid_nsec = r.read_u32()?;
        let dummy = r.read_u32()?;
        let attr = FuseAttr::decode(r.take(FuseAttr::SIZE)?)?;
        Ok(Self {
            attr_valid,
            attr_valid_nsec,
            dummy,
            attr,
        })
    }
}

/// `struct fuse_statx_in` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseStatxIn {
    pub getattr_flags: u32,
    pub reserved: u32,
    pub fh: u64,
    pub sx_flags: u32,
    pub sx_mask: u32,
}

impl FuseStatxIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.getattr_flags);
        push_u32(dst, self.reserved);
        push_u64(dst, self.fh);
        push_u32(dst, self.sx_flags);
        push_u32(dst, self.sx_mask);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            getattr_flags: r.read_u32()?,
            reserved: r.read_u32()?,
            fh: r.read_u64()?,
            sx_flags: r.read_u32()?,
            sx_mask: r.read_u32()?,
        })
    }
}

/// `struct fuse_statx_out` (288 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseStatxOut {
    pub attr_valid: u64,
    pub attr_valid_nsec: u32,
    pub flags: u32,
    pub spare: [u64; 2],
    pub stat: FuseStatx,
}

impl FuseStatxOut {
    pub const SIZE: usize = 288;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.attr_valid);
        push_u32(dst, self.attr_valid_nsec);
        push_u32(dst, self.flags);
        push_u64(dst, self.spare[0]);
        push_u64(dst, self.spare[1]);
        self.stat.encode_into(dst);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let attr_valid = r.read_u64()?;
        let attr_valid_nsec = r.read_u32()?;
        let flags = r.read_u32()?;
        let spare = [r.read_u64()?, r.read_u64()?];
        let stat = FuseStatx::decode(r.take(FuseStatx::SIZE)?)?;
        Ok(Self {
            attr_valid,
            attr_valid_nsec,
            flags,
            spare,
            stat,
        })
    }
}

/// `struct fuse_mknod_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseMknodIn {
    pub mode: u32,
    pub rdev: u32,
    pub umask: u32,
    pub padding: u32,
}

impl FuseMknodIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.mode);
        push_u32(dst, self.rdev);
        push_u32(dst, self.umask);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            mode: r.read_u32()?,
            rdev: r.read_u32()?,
            umask: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_mkdir_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseMkdirIn {
    pub mode: u32,
    pub umask: u32,
}

impl FuseMkdirIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.mode);
        push_u32(dst, self.umask);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            mode: r.read_u32()?,
            umask: r.read_u32()?,
        })
    }
}

/// `struct fuse_rename_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseRenameIn {
    pub newdir: u64,
}

impl FuseRenameIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.newdir);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            newdir: r.read_u64()?,
        })
    }
}

/// `struct fuse_rename2_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseRename2In {
    pub newdir: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseRename2In {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.newdir);
        push_u32(dst, self.flags);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            newdir: r.read_u64()?,
            flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_link_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseLinkIn {
    pub oldnodeid: u64,
}

impl FuseLinkIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.oldnodeid);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            oldnodeid: r.read_u64()?,
        })
    }
}

/// `struct fuse_setattr_in` (88 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseSetattrIn {
    pub valid: u32,
    pub padding: u32,
    pub fh: u64,
    pub size: u64,
    pub lock_owner: u64,
    pub atime: u64,
    pub mtime: u64,
    pub ctime: u64,
    pub atimensec: u32,
    pub mtimensec: u32,
    pub ctimensec: u32,
    pub mode: u32,
    pub unused4: u32,
    pub uid: u32,
    pub gid: u32,
    pub unused5: u32,
}

impl FuseSetattrIn {
    pub const SIZE: usize = 88;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.valid);
        push_u32(dst, self.padding);
        push_u64(dst, self.fh);
        push_u64(dst, self.size);
        push_u64(dst, self.lock_owner);
        push_u64(dst, self.atime);
        push_u64(dst, self.mtime);
        push_u64(dst, self.ctime);
        push_u32(dst, self.atimensec);
        push_u32(dst, self.mtimensec);
        push_u32(dst, self.ctimensec);
        push_u32(dst, self.mode);
        push_u32(dst, self.unused4);
        push_u32(dst, self.uid);
        push_u32(dst, self.gid);
        push_u32(dst, self.unused5);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            valid: r.read_u32()?,
            padding: r.read_u32()?,
            fh: r.read_u64()?,
            size: r.read_u64()?,
            lock_owner: r.read_u64()?,
            atime: r.read_u64()?,
            mtime: r.read_u64()?,
            ctime: r.read_u64()?,
            atimensec: r.read_u32()?,
            mtimensec: r.read_u32()?,
            ctimensec: r.read_u32()?,
            mode: r.read_u32()?,
            unused4: r.read_u32()?,
            uid: r.read_u32()?,
            gid: r.read_u32()?,
            unused5: r.read_u32()?,
        })
    }
}

/// `struct fuse_open_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseOpenIn {
    pub flags: u32,
    pub open_flags: u32,
}

impl FuseOpenIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.flags);
        push_u32(dst, self.open_flags);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            flags: r.read_u32()?,
            open_flags: r.read_u32()?,
        })
    }
}

/// `struct fuse_create_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseCreateIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
}

impl FuseCreateIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.flags);
        push_u32(dst, self.mode);
        push_u32(dst, self.umask);
        push_u32(dst, self.open_flags);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            flags: r.read_u32()?,
            mode: r.read_u32()?,
            umask: r.read_u32()?,
            open_flags: r.read_u32()?,
        })
    }
}

/// `struct fuse_open_out` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseOpenOut {
    pub fh: u64,
    pub open_flags: u32,
    pub backing_id: i32,
}

impl FuseOpenOut {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u32(dst, self.open_flags);
        push_i32(dst, self.backing_id);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            open_flags: r.read_u32()?,
            backing_id: r.read_i32()?,
        })
    }
}

/// 7.48 extension: `struct fuse_open_atomic_in` (24 bytes, followed by NUL-terminated name).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseOpenAtomicIn {
    pub flags: u32,
    pub mode: u32,
    pub umask: u32,
    pub open_flags: u32,
    pub backing_flags: u32,
    pub padding: u32,
}

impl FuseOpenAtomicIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.flags);
        push_u32(dst, self.mode);
        push_u32(dst, self.umask);
        push_u32(dst, self.open_flags);
        push_u32(dst, self.backing_flags);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            flags: r.read_u32()?,
            mode: r.read_u32()?,
            umask: r.read_u32()?,
            open_flags: r.read_u32()?,
            backing_flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// 7.48 extension: `struct fuse_open_atomic_out` (144 bytes = `FuseEntryOut` + `FuseOpenOut`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseOpenAtomicOut {
    pub entry: FuseEntryOut,
    pub open: FuseOpenOut,
}

impl FuseOpenAtomicOut {
    pub const SIZE: usize = FuseEntryOut::SIZE + FuseOpenOut::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        self.entry.encode_into(dst);
        self.open.encode_into(dst);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        if src.len() < Self::SIZE {
            return Err(FuseError::InvalidWire("truncated FuseOpenAtomicOut"));
        }
        let entry = FuseEntryOut::decode(&src[..FuseEntryOut::SIZE])?;
        let open = FuseOpenOut::decode(&src[FuseEntryOut::SIZE..Self::SIZE])?;
        Ok(Self { entry, open })
    }
}

/// `struct fuse_release_in` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseReleaseIn {
    pub fh: u64,
    pub flags: u32,
    pub release_flags: u32,
    pub lock_owner: u64,
}

impl FuseReleaseIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u32(dst, self.flags);
        push_u32(dst, self.release_flags);
        push_u64(dst, self.lock_owner);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            flags: r.read_u32()?,
            release_flags: r.read_u32()?,
            lock_owner: r.read_u64()?,
        })
    }
}

/// `struct fuse_flush_in` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseFlushIn {
    pub fh: u64,
    pub unused: u32,
    pub padding: u32,
    pub lock_owner: u64,
}

impl FuseFlushIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u32(dst, self.unused);
        push_u32(dst, self.padding);
        push_u64(dst, self.lock_owner);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            unused: r.read_u32()?,
            padding: r.read_u32()?,
            lock_owner: r.read_u64()?,
        })
    }
}

/// `struct fuse_read_in` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseReadIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub read_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseReadIn {
    pub const SIZE: usize = 40;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.offset);
        push_u32(dst, self.size);
        push_u32(dst, self.read_flags);
        push_u64(dst, self.lock_owner);
        push_u32(dst, self.flags);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            offset: r.read_u64()?,
            size: r.read_u32()?,
            read_flags: r.read_u32()?,
            lock_owner: r.read_u64()?,
            flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_write_in` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseWriteIn {
    pub fh: u64,
    pub offset: u64,
    pub size: u32,
    pub write_flags: u32,
    pub lock_owner: u64,
    pub flags: u32,
    pub padding: u32,
}

impl FuseWriteIn {
    pub const SIZE: usize = 40;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.offset);
        push_u32(dst, self.size);
        push_u32(dst, self.write_flags);
        push_u64(dst, self.lock_owner);
        push_u32(dst, self.flags);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            offset: r.read_u64()?,
            size: r.read_u32()?,
            write_flags: r.read_u32()?,
            lock_owner: r.read_u64()?,
            flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_write_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseWriteOut {
    pub size: u32,
    pub padding: u32,
}

impl FuseWriteOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.size);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            size: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_fsync_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseFsyncIn {
    pub fh: u64,
    pub fsync_flags: u32,
    pub padding: u32,
}

impl FuseFsyncIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u32(dst, self.fsync_flags);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            fsync_flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_setxattr_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseSetxattrIn {
    pub size: u32,
    pub flags: u32,
    pub setxattr_flags: u32,
    pub padding: u32,
}

impl FuseSetxattrIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.size);
        push_u32(dst, self.flags);
        push_u32(dst, self.setxattr_flags);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            size: r.read_u32()?,
            flags: r.read_u32()?,
            setxattr_flags: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_getxattr_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseGetxattrIn {
    pub size: u32,
    pub padding: u32,
}

impl FuseGetxattrIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.size);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            size: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_getxattr_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseGetxattrOut {
    pub size: u32,
    pub padding: u32,
}

impl FuseGetxattrOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.size);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            size: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_lk_in` (48 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseLkIn {
    pub fh: u64,
    pub owner: u64,
    pub lk: FuseFileLock,
    pub lk_flags: u32,
    pub padding: u32,
}

impl FuseLkIn {
    pub const SIZE: usize = 48;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.owner);
        self.lk.encode_into(dst);
        push_u32(dst, self.lk_flags);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let fh = r.read_u64()?;
        let owner = r.read_u64()?;
        let lk = FuseFileLock::decode(r.take(FuseFileLock::SIZE)?)?;
        let lk_flags = r.read_u32()?;
        let padding = r.read_u32()?;
        Ok(Self {
            fh,
            owner,
            lk,
            lk_flags,
            padding,
        })
    }
}

/// `struct fuse_lk_out` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseLkOut {
    pub lk: FuseFileLock,
}

impl FuseLkOut {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        self.lk.encode_into(dst);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        Ok(Self {
            lk: FuseFileLock::decode(src)?,
        })
    }
}

/// `struct fuse_access_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseAccessIn {
    pub mask: u32,
    pub padding: u32,
}

impl FuseAccessIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.mask);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            mask: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_interrupt_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseInterruptIn {
    pub unique: u64,
}

impl FuseInterruptIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.unique);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            unique: r.read_u64()?,
        })
    }
}

/// `struct fuse_bmap_in` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseBmapIn {
    pub block: u64,
    pub blocksize: u32,
    pub padding: u32,
}

impl FuseBmapIn {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.block);
        push_u32(dst, self.blocksize);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            block: r.read_u64()?,
            blocksize: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_bmap_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseBmapOut {
    pub block: u64,
}

impl FuseBmapOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.block);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            block: r.read_u64()?,
        })
    }
}

/// `struct fuse_ioctl_in` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseIoctlIn {
    pub fh: u64,
    pub flags: u32,
    pub cmd: u32,
    pub arg: u64,
    pub in_size: u32,
    pub out_size: u32,
}

impl FuseIoctlIn {
    pub const SIZE: usize = 32;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u32(dst, self.flags);
        push_u32(dst, self.cmd);
        push_u64(dst, self.arg);
        push_u32(dst, self.in_size);
        push_u32(dst, self.out_size);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            flags: r.read_u32()?,
            cmd: r.read_u32()?,
            arg: r.read_u64()?,
            in_size: r.read_u32()?,
            out_size: r.read_u32()?,
        })
    }
}

/// `struct fuse_ioctl_iovec` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseIoctlIovec {
    pub base: u64,
    pub len: u64,
}

impl FuseIoctlIovec {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.base);
        push_u64(dst, self.len);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            base: r.read_u64()?,
            len: r.read_u64()?,
        })
    }
}

/// `struct fuse_ioctl_out` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseIoctlOut {
    pub result: i32,
    pub flags: u32,
    pub in_iovs: u32,
    pub out_iovs: u32,
}

impl FuseIoctlOut {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_i32(dst, self.result);
        push_u32(dst, self.flags);
        push_u32(dst, self.in_iovs);
        push_u32(dst, self.out_iovs);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            result: r.read_i32()?,
            flags: r.read_u32()?,
            in_iovs: r.read_u32()?,
            out_iovs: r.read_u32()?,
        })
    }
}

/// `struct fuse_poll_in` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FusePollIn {
    pub fh: u64,
    pub kh: u64,
    pub flags: u32,
    pub events: u32,
}

impl FusePollIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.kh);
        push_u32(dst, self.flags);
        push_u32(dst, self.events);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            kh: r.read_u64()?,
            flags: r.read_u32()?,
            events: r.read_u32()?,
        })
    }
}

/// `struct fuse_poll_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FusePollOut {
    pub revents: u32,
    pub padding: u32,
}

impl FusePollOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.revents);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            revents: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_fallocate_in` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseFallocateIn {
    pub fh: u64,
    pub offset: u64,
    pub length: u64,
    pub mode: u32,
    pub padding: u32,
}

impl FuseFallocateIn {
    pub const SIZE: usize = 32;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.offset);
        push_u64(dst, self.length);
        push_u32(dst, self.mode);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            offset: r.read_u64()?,
            length: r.read_u64()?,
            mode: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_lseek_in` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseLseekIn {
    pub fh: u64,
    pub offset: u64,
    pub whence: u32,
    pub padding: u32,
}

impl FuseLseekIn {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.offset);
        push_u32(dst, self.whence);
        push_u32(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            offset: r.read_u64()?,
            whence: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_lseek_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseLseekOut {
    pub offset: u64,
}

impl FuseLseekOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.offset);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            offset: r.read_u64()?,
        })
    }
}

/// `struct fuse_copy_file_range_in` (56 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseCopyFileRangeIn {
    pub fh_in: u64,
    pub off_in: u64,
    pub nodeid_out: u64,
    pub fh_out: u64,
    pub off_out: u64,
    pub len: u64,
    pub flags: u64,
}

impl FuseCopyFileRangeIn {
    pub const SIZE: usize = 56;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh_in);
        push_u64(dst, self.off_in);
        push_u64(dst, self.nodeid_out);
        push_u64(dst, self.fh_out);
        push_u64(dst, self.off_out);
        push_u64(dst, self.len);
        push_u64(dst, self.flags);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh_in: r.read_u64()?,
            off_in: r.read_u64()?,
            nodeid_out: r.read_u64()?,
            fh_out: r.read_u64()?,
            off_out: r.read_u64()?,
            len: r.read_u64()?,
            flags: r.read_u64()?,
        })
    }
}

/// `struct fuse_copy_file_range_out` (8 bytes, ABI 7.45 `FUSE_COPY_FILE_RANGE_64`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseCopyFileRangeOut {
    pub bytes_copied: u64,
}

impl FuseCopyFileRangeOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.bytes_copied);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            bytes_copied: r.read_u64()?,
        })
    }
}

/// `struct fuse_setupmapping_in` (40 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseSetupmappingIn {
    pub fh: u64,
    pub foffset: u64,
    pub len: u64,
    pub flags: u64,
    pub moffset: u64,
}

impl FuseSetupmappingIn {
    pub const SIZE: usize = 40;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.fh);
        push_u64(dst, self.foffset);
        push_u64(dst, self.len);
        push_u64(dst, self.flags);
        push_u64(dst, self.moffset);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fh: r.read_u64()?,
            foffset: r.read_u64()?,
            len: r.read_u64()?,
            flags: r.read_u64()?,
            moffset: r.read_u64()?,
        })
    }
}

/// `struct fuse_removemapping_in` (4 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseRemovemappingIn {
    pub count: u32,
}

impl FuseRemovemappingIn {
    pub const SIZE: usize = 4;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.count);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            count: r.read_u32()?,
        })
    }
}

/// `struct fuse_removemapping_one` (16 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseRemovemappingOne {
    pub moffset: u64,
    pub len: u64,
}

impl FuseRemovemappingOne {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.moffset);
        push_u64(dst, self.len);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            moffset: r.read_u64()?,
            len: r.read_u64()?,
        })
    }
}

/// `struct fuse_syncfs_in` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseSyncfsIn {
    pub padding: u64,
}

impl FuseSyncfsIn {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            padding: r.read_u64()?,
        })
    }
}

/// `struct fuse_backing_map` (16 bytes, `FUSE_DEV_IOC_BACKING_OPEN` / `BACKING_CREATE`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseBackingMap {
    pub fd: i32,
    pub flags: u32,
    pub padding: u64,
}

impl FuseBackingMap {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_i32(dst, self.fd);
        push_u32(dst, self.flags);
        push_u64(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            fd: r.read_i32()?,
            flags: r.read_u32()?,
            padding: r.read_u64()?,
        })
    }
}

// ---------------------------------------------------------------------------
// Directory entries (`fuse_dirent` & `fuse_direntplus`)
// ---------------------------------------------------------------------------

/// Align variable-length FUSE directory records to an 8-byte boundary (`FUSE_REC_ALIGN`).
pub const fn fuse_rec_align(x: usize) -> usize {
    (x + 7) & !7
}

/// Fixed header of `struct fuse_dirent` (24 bytes, followed by `namelen` bytes of name and
/// 0..7 bytes of zero padding to 8-byte alignment).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseDirent {
    pub ino: u64,
    pub off: u64,
    pub namelen: u32,
    pub entry_type: u32,
}

impl FuseDirent {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.ino);
        push_u64(dst, self.off);
        push_u32(dst, self.namelen);
        push_u32(dst, self.entry_type);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            ino: r.read_u64()?,
            off: r.read_u64()?,
            namelen: r.read_u32()?,
            entry_type: r.read_u32()?,
        })
    }

    /// Aligned record size for an entry with `namelen` bytes of name.
    pub const fn record_size(namelen: usize) -> usize {
        fuse_rec_align(Self::SIZE + namelen)
    }
}

/// Fixed header of `struct fuse_direntplus` (152 bytes = `FuseEntryOut` + `FuseDirent`,
/// followed by `dirent.namelen` bytes of name and 8-byte alignment padding).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseDirentplus {
    pub entry_out: FuseEntryOut,
    pub dirent: FuseDirent,
}

impl FuseDirentplus {
    pub const SIZE: usize = FuseEntryOut::SIZE + FuseDirent::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        self.entry_out.encode_into(dst);
        self.dirent.encode_into(dst);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        if src.len() < Self::SIZE {
            return Err(FuseError::InvalidWire("truncated FuseDirentplus"));
        }
        let entry_out = FuseEntryOut::decode(&src[..FuseEntryOut::SIZE])?;
        let dirent = FuseDirent::decode(&src[FuseEntryOut::SIZE..Self::SIZE])?;
        Ok(Self { entry_out, dirent })
    }

    /// Aligned record size for a direntplus record with `namelen` bytes of name.
    pub const fn record_size(namelen: usize) -> usize {
        fuse_rec_align(Self::SIZE + namelen)
    }
}

/// Encode a `FuseDirent` + name with 8-byte alignment padding into `dst`.
pub fn encode_dirent_record(dst: &mut Vec<u8>, ino: u64, off: u64, entry_type: u32, name: &str) {
    let name_bytes = name.as_bytes();
    let header = FuseDirent {
        ino,
        off,
        namelen: name_bytes.len() as u32,
        entry_type,
    };
    let start = dst.len();
    header.encode_into(dst);
    dst.extend_from_slice(name_bytes);
    let target = start + FuseDirent::record_size(name_bytes.len());
    dst.resize(target, 0);
}

/// Encode a `FuseDirentplus` + name with 8-byte alignment padding into `dst`.
pub fn encode_direntplus_record(
    dst: &mut Vec<u8>,
    entry_out: FuseEntryOut,
    off: u64,
    entry_type: u32,
    name: &str,
) {
    let name_bytes = name.as_bytes();
    let header = FuseDirentplus {
        entry_out,
        dirent: FuseDirent {
            ino: entry_out.attr.ino,
            off,
            namelen: name_bytes.len() as u32,
            entry_type,
        },
    };
    let start = dst.len();
    header.encode_into(dst);
    dst.extend_from_slice(name_bytes);
    let target = start + FuseDirentplus::record_size(name_bytes.len());
    dst.resize(target, 0);
}

/// Decode a packed buffer of `FuseDirent` records into `(FuseDirent, String)` tuples.
pub fn decode_dirent_records(mut buf: &[u8]) -> FuseResult<Vec<(FuseDirent, String)>> {
    const MAX_DIRENT_NAMELEN: usize = 4096;
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < FuseDirent::SIZE {
            return Err(FuseError::InvalidWire("truncated fuse_dirent header"));
        }
        let d = FuseDirent::decode(&buf[..FuseDirent::SIZE])?;
        let namelen = d.namelen as usize;
        if namelen == 0 || namelen > MAX_DIRENT_NAMELEN {
            return Err(FuseError::InvalidWire("invalid fuse_dirent namelen"));
        }
        let name_end = FuseDirent::SIZE
            .checked_add(namelen)
            .ok_or(FuseError::InvalidWire("fuse_dirent namelen overflow"))?;
        if buf.len() < name_end {
            return Err(FuseError::InvalidWire("truncated fuse_dirent name"));
        }
        let rec_size = FuseDirent::record_size(namelen);
        let name = String::from_utf8_lossy(&buf[FuseDirent::SIZE..name_end]).into_owned();
        out.push((d, name));
        if rec_size >= buf.len() {
            break;
        }
        buf = &buf[rec_size..];
    }
    Ok(out)
}

/// Decode a packed buffer of `FuseDirentplus` records into `(FuseDirentplus, String)` tuples.
pub fn decode_direntplus_records(mut buf: &[u8]) -> FuseResult<Vec<(FuseDirentplus, String)>> {
    const MAX_DIRENT_NAMELEN: usize = 4096;
    let mut out = Vec::new();
    while !buf.is_empty() {
        if buf.len() < FuseDirentplus::SIZE {
            return Err(FuseError::InvalidWire("truncated fuse_direntplus header"));
        }
        let dp = FuseDirentplus::decode(&buf[..FuseDirentplus::SIZE])?;
        let namelen = dp.dirent.namelen as usize;
        if namelen == 0 || namelen > MAX_DIRENT_NAMELEN {
            return Err(FuseError::InvalidWire("invalid fuse_direntplus namelen"));
        }
        let name_end = FuseDirentplus::SIZE
            .checked_add(namelen)
            .ok_or(FuseError::InvalidWire("fuse_direntplus namelen overflow"))?;
        if buf.len() < name_end {
            return Err(FuseError::InvalidWire("truncated fuse_direntplus name"));
        }
        let rec_size = FuseDirentplus::record_size(namelen);
        let name = String::from_utf8_lossy(&buf[FuseDirentplus::SIZE..name_end]).into_owned();
        out.push((dp, name));
        if rec_size >= buf.len() {
            break;
        }
        buf = &buf[rec_size..];
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Daemon-initiated notification structs
// ---------------------------------------------------------------------------

/// `struct fuse_notify_poll_wakeup_out` (8 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyPollWakeupOut {
    pub kh: u64,
}

impl FuseNotifyPollWakeupOut {
    pub const SIZE: usize = 8;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.kh);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self { kh: r.read_u64()? })
    }
}

/// `struct fuse_notify_inval_inode_out` (24 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyInvalInodeOut {
    pub ino: u64,
    pub off: i64,
    pub len: i64,
}

impl FuseNotifyInvalInodeOut {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.ino);
        push_i64(dst, self.off);
        push_i64(dst, self.len);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            ino: r.read_u64()?,
            off: r.read_i64()?,
            len: r.read_i64()?,
        })
    }
}

/// `struct fuse_notify_inval_entry_out` (16 bytes, followed by `namelen` bytes of name).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyInvalEntryOut {
    pub parent: u64,
    pub namelen: u32,
    pub flags: u32,
}

impl FuseNotifyInvalEntryOut {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.parent);
        push_u32(dst, self.namelen);
        push_u32(dst, self.flags);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            parent: r.read_u64()?,
            namelen: r.read_u32()?,
            flags: r.read_u32()?,
        })
    }
}

/// `struct fuse_notify_delete_out` (24 bytes, followed by `namelen` bytes of name).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyDeleteOut {
    pub parent: u64,
    pub child: u64,
    pub namelen: u32,
    pub padding: u32,
}

impl FuseNotifyDeleteOut {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.parent);
        push_u64(dst, self.child);
        push_u32(dst, self.namelen);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            parent: r.read_u64()?,
            child: r.read_u64()?,
            namelen: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_notify_store_out` (24 bytes, followed by `size` data bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyStoreOut {
    pub nodeid: u64,
    pub offset: u64,
    pub size: u32,
    pub padding: u32,
}

impl FuseNotifyStoreOut {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.nodeid);
        push_u64(dst, self.offset);
        push_u32(dst, self.size);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            nodeid: r.read_u64()?,
            offset: r.read_u64()?,
            size: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_notify_retrieve_out` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyRetrieveOut {
    pub notify_unique: u64,
    pub nodeid: u64,
    pub offset: u64,
    pub size: u32,
    pub padding: u32,
}

impl FuseNotifyRetrieveOut {
    pub const SIZE: usize = 32;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.notify_unique);
        push_u64(dst, self.nodeid);
        push_u64(dst, self.offset);
        push_u32(dst, self.size);
        push_u32(dst, self.padding);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            notify_unique: r.read_u64()?,
            nodeid: r.read_u64()?,
            offset: r.read_u64()?,
            size: r.read_u32()?,
            padding: r.read_u32()?,
        })
    }
}

/// `struct fuse_notify_retrieve_in` (40 bytes, matches `fuse_write_in` size).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyRetrieveIn {
    pub dummy1: u64,
    pub offset: u64,
    pub size: u32,
    pub dummy2: u32,
    pub dummy3: u64,
    pub dummy4: u64,
}

impl FuseNotifyRetrieveIn {
    pub const SIZE: usize = 40;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.dummy1);
        push_u64(dst, self.offset);
        push_u32(dst, self.size);
        push_u32(dst, self.dummy2);
        push_u64(dst, self.dummy3);
        push_u64(dst, self.dummy4);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            dummy1: r.read_u64()?,
            offset: r.read_u64()?,
            size: r.read_u32()?,
            dummy2: r.read_u32()?,
            dummy3: r.read_u64()?,
            dummy4: r.read_u64()?,
        })
    }
}

/// `struct fuse_notify_prune_out` (16 bytes, ABI 7.45, followed by `count` `u64` node IDs).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseNotifyPruneOut {
    pub count: u32,
    pub padding: u32,
    pub spare: u64,
}

impl FuseNotifyPruneOut {
    pub const SIZE: usize = 16;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u32(dst, self.count);
        push_u32(dst, self.padding);
        push_u64(dst, self.spare);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            count: r.read_u32()?,
            padding: r.read_u32()?,
            spare: r.read_u64()?,
        })
    }
}

// ---------------------------------------------------------------------------
// FUSE_OVER_IO_URING structures (ABI 7.42-7.48)
// ---------------------------------------------------------------------------

/// `struct fuse_uring_ent_in_out` (32 bytes).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseUringEntInOut {
    pub flags: u64,
    pub commit_id: u64,
    pub payload_sz: u32,
    pub padding: u32,
    /// Used in 7.46+ `FUSE_URING_ZERO_COPY` to encode `(bufpool_slot_id: u32, bufpool_offset: u32)`.
    pub reserved: u64,
}

impl FuseUringEntInOut {
    pub const SIZE: usize = 32;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.flags);
        push_u64(dst, self.commit_id);
        push_u32(dst, self.payload_sz);
        push_u32(dst, self.padding);
        push_u64(dst, self.reserved);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        Ok(Self {
            flags: r.read_u64()?,
            commit_id: r.read_u64()?,
            payload_sz: r.read_u32()?,
            padding: r.read_u32()?,
            reserved: r.read_u64()?,
        })
    }

    /// Pack `(slot_id, offset)` into `reserved` for `FUSE_URING_ZERO_COPY`.
    pub const fn pack_bufpool_slot(slot_id: u32, offset: u32) -> u64 {
        (slot_id as u64) | ((offset as u64) << 32)
    }

    /// Unpack `(slot_id, offset)` from `reserved`.
    pub const fn unpack_bufpool_slot(&self) -> (u32, u32) {
        (self.reserved as u32, (self.reserved >> 32) as u32)
    }
}

/// `struct fuse_uring_req_header` (288 bytes = 128 + 128 + 32).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FuseUringReqHeader {
    /// Holds `FuseInHeader` on request fetch, and `FuseOutHeader` on reply commit.
    pub in_out: [u8; FUSE_URING_IN_OUT_HEADER_SZ],
    /// Holds the opcode-specific fixed struct (e.g., `FuseReadIn`, `FuseEntryOut`, etc.).
    pub op_in: [u8; FUSE_URING_OP_IN_OUT_SZ],
    pub ring_ent_in_out: FuseUringEntInOut,
}

impl Default for FuseUringReqHeader {
    fn default() -> Self {
        Self {
            in_out: [0u8; FUSE_URING_IN_OUT_HEADER_SZ],
            op_in: [0u8; FUSE_URING_OP_IN_OUT_SZ],
            ring_ent_in_out: FuseUringEntInOut::default(),
        }
    }
}

impl FuseUringReqHeader {
    pub const SIZE: usize =
        FUSE_URING_IN_OUT_HEADER_SZ + FUSE_URING_OP_IN_OUT_SZ + FuseUringEntInOut::SIZE;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        dst.extend_from_slice(&self.in_out);
        dst.extend_from_slice(&self.op_in);
        self.ring_ent_in_out.encode_into(dst);
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        if src.len() < Self::SIZE {
            return Err(FuseError::InvalidWire("truncated FuseUringReqHeader"));
        }
        let mut in_out = [0u8; FUSE_URING_IN_OUT_HEADER_SZ];
        in_out.copy_from_slice(&src[..FUSE_URING_IN_OUT_HEADER_SZ]);
        let mut op_in = [0u8; FUSE_URING_OP_IN_OUT_SZ];
        op_in.copy_from_slice(
            &src[FUSE_URING_IN_OUT_HEADER_SZ
                ..FUSE_URING_IN_OUT_HEADER_SZ + FUSE_URING_OP_IN_OUT_SZ],
        );
        let ring_ent_in_out = FuseUringEntInOut::decode(
            &src[FUSE_URING_IN_OUT_HEADER_SZ + FUSE_URING_OP_IN_OUT_SZ..Self::SIZE],
        )?;
        Ok(Self {
            in_out,
            op_in,
            ring_ent_in_out,
        })
    }

    /// Write a `FuseInHeader` into the `in_out` area.
    pub fn set_in_header(&mut self, hdr: &FuseInHeader) {
        self.in_out.fill(0);
        let bytes = hdr.to_bytes();
        self.in_out[..FuseInHeader::SIZE].copy_from_slice(&bytes);
    }

    /// Read `FuseInHeader` from the `in_out` area.
    pub fn in_header(&self) -> FuseResult<FuseInHeader> {
        FuseInHeader::decode(&self.in_out[..FuseInHeader::SIZE])
    }

    /// Write a `FuseOutHeader` into the `in_out` area.
    pub fn set_out_header(&mut self, hdr: &FuseOutHeader) {
        self.in_out.fill(0);
        let bytes = hdr.to_bytes();
        self.in_out[..FuseOutHeader::SIZE].copy_from_slice(&bytes);
    }

    /// Read `FuseOutHeader` from the `in_out` area.
    pub fn out_header(&self) -> FuseResult<FuseOutHeader> {
        FuseOutHeader::decode(&self.in_out[..FuseOutHeader::SIZE])
    }

    /// Write up to 128 bytes into `op_in`.
    pub fn set_op_in(&mut self, data: &[u8]) {
        self.op_in.fill(0);
        let n = data.len().min(FUSE_URING_OP_IN_OUT_SZ);
        self.op_in[..n].copy_from_slice(&data[..n]);
    }
}

/// `struct fuse_uring_cmd_req` (24 bytes, lives in the 80-byte io_uring SQE command area).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FuseUringCmdReq {
    pub flags: u64,
    pub commit_id: u64,
    pub qid: u16,
    pub padding: [u8; 6],
}

impl FuseUringCmdReq {
    pub const SIZE: usize = 24;

    pub fn encode_into(&self, dst: &mut Vec<u8>) {
        push_u64(dst, self.flags);
        push_u64(dst, self.commit_id);
        push_u16(dst, self.qid);
        dst.extend_from_slice(&self.padding);
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::SIZE);
        self.encode_into(&mut out);
        out
    }

    pub fn decode(src: &[u8]) -> FuseResult<Self> {
        let mut r = ByteReader::new(src);
        let flags = r.read_u64()?;
        let commit_id = r.read_u64()?;
        let qid = r.read_u16()?;
        let pad = r.take(6)?;
        let mut padding = [0u8; 6];
        padding.copy_from_slice(pad);
        Ok(Self {
            flags,
            commit_id,
            qid,
            padding,
        })
    }
}
