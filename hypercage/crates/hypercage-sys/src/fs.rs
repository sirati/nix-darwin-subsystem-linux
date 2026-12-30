#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Tier 1 confined-`unsafe` dirfd-anchored host filesystem primitives.
//!
//! Eliminates check-then-use path-string TOCTOU races in `JailedFs` and
//! `OverlayFs` by anchoring every mount root on a host directory descriptor
//! (`O_PATH | O_DIRECTORY | O_CLOEXEC` on Linux so `0o111` execute-only
//! directories work without `EACCES`; `O_RDONLY | O_DIRECTORY | O_CLOEXEC` on
//! macOS) and confining every open, metadata query, and mutation beneath that
//! anchor:
//! - On Linux, [`open_beneath_root`] invokes `SYS_openat2` (`437`) with
//!   `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` (adding `RESOLVE_NO_SYMLINKS`
//!   only when `no_symlinks == true` so `O_CREAT | O_EXCL` on a dangling
//!   symlink returns `EEXIST`, not `ELOOP`).
//! - When `SYS_openat2` returns `ENOSYS` (for example under `DenyFsWrites`
//!   seccomp-bpf or on kernels < 5.6) or on macOS, [`open_beneath_root`] falls
//!   back transparently to [`open_beneath_root_fallback`]: a stack-tracked,
//!   component-by-component `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)`
//!   walk with a 40-hop `MAXSYMLINKS` guard that clamps `..` and absolute
//!   symlinks strictly inside `root_fd` and never traverses `..` in the host
//!   kernel.
//!
//! All open/at/rename flag constants and returned error codes follow Linux
//! canonical ABI values on both Linux (`x86_64` / `aarch64`) and macOS
//! (`aarch64` / `x86_64`), translating to/from native host OS values at the
//! syscall boundary.

use std::collections::VecDeque;
use std::ffi::{CStr, CString};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, FromRawFd, IntoRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Portable Linux canonical ABI constants accepted by this module
// ---------------------------------------------------------------------------

pub const O_RDONLY: i32 = 0;
pub const O_WRONLY: i32 = 1;
pub const O_RDWR: i32 = 2;
pub const O_ACCMODE: i32 = 3;
pub const O_CREAT: i32 = 0o100;
pub const O_EXCL: i32 = 0o200;
pub const O_NOCTTY: i32 = 0o400;
pub const O_TRUNC: i32 = 0o1000;
pub const O_APPEND: i32 = 0o2000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_DSYNC: i32 = 0o10000;
pub const O_DIRECTORY: i32 = 0o200000;
pub const O_NOFOLLOW: i32 = 0o400000;
pub const O_NOATIME: i32 = 0o1000000;
pub const O_CLOEXEC: i32 = 0o2000000;
pub const O_SYNC: i32 = 0o4010000;
pub const O_PATH: i32 = 0o10000000;

pub const AT_SYMLINK_NOFOLLOW: i32 = 0x100;
pub const AT_REMOVEDIR: i32 = 0x200;
pub const AT_SYMLINK_FOLLOW: i32 = 0x400;

pub const RENAME_NOREPLACE: u32 = 1;
pub const RENAME_EXCHANGE: u32 = 2;
pub const RENAME_WHITEOUT: u32 = 4;

// Linux canonical errno values returned by all functions in this module.
const EPERM: i32 = 1;
const ENOENT: i32 = 2;
const EINTR: i32 = 4;
const EBADF: i32 = 9;
const EACCES: i32 = 13;
const EEXIST: i32 = 17;
const ENOTDIR: i32 = 20;
const EINVAL: i32 = 22;
const ENOSYS: i32 = 38;
const ELOOP: i32 = 40;
const EOPNOTSUPP: i32 = 95;

const MAX_SYMLINKS: usize = 40;
const MAX_RACE_RETRIES: usize = 16;

// ---------------------------------------------------------------------------
// Native OS constants & FFI declarations
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
const NATIVE_AT_FDCWD: i32 = -100;
#[cfg(target_os = "linux")]
const NATIVE_AT_SYMLINK_NOFOLLOW: i32 = 0x100;
#[cfg(target_os = "linux")]
const NATIVE_AT_REMOVEDIR: i32 = 0x200;
#[cfg(target_os = "linux")]
const NATIVE_AT_EMPTY_PATH: i32 = 0x1000;

#[cfg(target_os = "linux")]
const NATIVE_O_CREAT: i32 = 0o100;
#[cfg(target_os = "linux")]
const NATIVE_O_EXCL: i32 = 0o200;
#[cfg(target_os = "linux")]
const NATIVE_O_NOCTTY: i32 = 0o400;
#[cfg(target_os = "linux")]
const NATIVE_O_TRUNC: i32 = 0o1000;
#[cfg(target_os = "linux")]
const NATIVE_O_APPEND: i32 = 0o2000;
#[cfg(target_os = "linux")]
const NATIVE_O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "linux")]
const NATIVE_O_DSYNC: i32 = 0o10000;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NATIVE_O_DIRECTORY: i32 = 0o200000;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const NATIVE_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NATIVE_O_DIRECTORY: i32 = 0o40000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const NATIVE_O_NOFOLLOW: i32 = 0o100000;
#[cfg(target_os = "linux")]
const NATIVE_O_NOATIME: i32 = 0o1000000;
#[cfg(target_os = "linux")]
const NATIVE_O_CLOEXEC: i32 = 0o2000000;
#[cfg(target_os = "linux")]
const NATIVE_O_SYNC: i32 = 0o4010000;
#[cfg(target_os = "linux")]
const NATIVE_O_PATH: i32 = 0o10000000;

#[cfg(target_os = "linux")]
const SYS_OPENAT2: i64 = 437;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_NEWFSTATAT: i64 = 262;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_NEWFSTATAT: i64 = 79;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_RENAMEAT2: i64 = 316;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_RENAMEAT2: i64 = 276;

#[cfg(target_os = "linux")]
const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
#[cfg(target_os = "linux")]
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
#[cfg(target_os = "linux")]
const RESOLVE_IN_ROOT: u64 = 0x10;

#[cfg(target_os = "linux")]
const NATIVE_UTIME_NOW: i64 = 0x3fff_ffff;
#[cfg(target_os = "linux")]
const NATIVE_UTIME_OMIT: i64 = 0x3fff_fffe;

#[cfg(target_os = "macos")]
const NATIVE_AT_FDCWD: i32 = -2;
#[cfg(target_os = "macos")]
const NATIVE_AT_SYMLINK_NOFOLLOW: i32 = 0x0020;
#[cfg(target_os = "macos")]
const NATIVE_AT_REMOVEDIR: i32 = 0x0080;

#[cfg(target_os = "macos")]
const NATIVE_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "macos")]
const NATIVE_O_APPEND: i32 = 0x0008;
#[cfg(target_os = "macos")]
const NATIVE_O_SYNC: i32 = 0x0080;
#[cfg(target_os = "macos")]
const NATIVE_O_NOFOLLOW: i32 = 0x0100;
#[cfg(target_os = "macos")]
const NATIVE_O_CREAT: i32 = 0x0200;
#[cfg(target_os = "macos")]
const NATIVE_O_TRUNC: i32 = 0x0400;
#[cfg(target_os = "macos")]
const NATIVE_O_EXCL: i32 = 0x0800;
#[cfg(target_os = "macos")]
const NATIVE_O_NOCTTY: i32 = 0x20000;
#[cfg(target_os = "macos")]
const NATIVE_O_DIRECTORY: i32 = 0x100000;
#[cfg(target_os = "macos")]
const NATIVE_O_SYMLINK: i32 = 0x200000;
#[cfg(target_os = "macos")]
const NATIVE_O_DSYNC: i32 = 0x400000;
#[cfg(target_os = "macos")]
const NATIVE_O_CLOEXEC: i32 = 0x1000000;

#[cfg(target_os = "macos")]
const DARWIN_RENAME_SWAP: u32 = 0x0000_0002;
#[cfg(target_os = "macos")]
const DARWIN_RENAME_EXCL: u32 = 0x0000_0004;

#[cfg(target_os = "macos")]
const NATIVE_UTIME_NOW: i64 = -1;
#[cfg(target_os = "macos")]
const NATIVE_UTIME_OMIT: i64 = -2;

#[cfg(target_os = "linux")]
#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct RawTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[repr(C)]
#[derive(Default)]
struct RawStat {
    st_dev: u64,
    st_ino: u64,
    st_nlink: u64,
    st_mode: u32,
    st_uid: u32,
    st_gid: u32,
    __pad0: i32,
    st_rdev: u64,
    st_size: i64,
    st_blksize: i64,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [i64; 3],
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const _: () = assert!(std::mem::size_of::<RawStat>() == 144);

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
#[repr(C)]
#[derive(Default)]
struct RawStat {
    st_dev: u64,
    st_ino: u64,
    st_mode: u32,
    st_nlink: u32,
    st_uid: u32,
    st_gid: u32,
    st_rdev: u64,
    __pad1: u64,
    st_size: i64,
    st_blksize: i32,
    __pad2: i32,
    st_blocks: i64,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    __unused: [i32; 2],
}

#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const _: () = assert!(std::mem::size_of::<RawStat>() == 128);

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Default)]
struct RawStat {
    st_dev: i32,
    st_mode: u16,
    st_nlink: u16,
    st_ino: u64,
    st_uid: u32,
    st_gid: u32,
    st_rdev: i32,
    _pad0: i32,
    st_atime: i64,
    st_atime_nsec: i64,
    st_mtime: i64,
    st_mtime_nsec: i64,
    st_ctime: i64,
    st_ctime_nsec: i64,
    st_birthtime: i64,
    st_birthtime_nsec: i64,
    st_size: i64,
    st_blocks: i64,
    st_blksize: i32,
    st_flags: u32,
    st_gen: u32,
    st_lspare: i32,
    st_qspare: [i64; 2],
}

#[cfg(target_os = "macos")]
const _: () = assert!(std::mem::size_of::<RawStat>() == 144);

#[cfg(target_os = "linux")]
#[repr(C)]
struct RawDirent {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [std::ffi::c_char; 256],
}

#[cfg(target_os = "macos")]
#[repr(C)]
struct RawDirent {
    d_ino: u64,
    d_seekoff: u64,
    d_reclen: u16,
    d_namlen: u16,
    d_type: u8,
    d_name: [std::ffi::c_char; 1024],
}

#[repr(C)]
struct RawDir {
    _opaque: [u8; 0],
}

#[cfg(target_os = "linux")]
type ModeT = u32;
#[cfg(target_os = "macos")]
type ModeT = u16;

extern "C" {
    #[cfg(target_os = "linux")]
    fn __errno_location() -> *mut i32;
    #[cfg(target_os = "macos")]
    fn __error() -> *mut i32;

    #[cfg(target_os = "linux")]
    fn syscall(number: i64, ...) -> i64;

    fn openat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32, ...) -> i32;
    fn unlinkat(dirfd: i32, pathname: *const std::ffi::c_char, flags: i32) -> i32;
    fn mkdirat(dirfd: i32, pathname: *const std::ffi::c_char, mode: ModeT) -> i32;
    fn renameat(
        olddirfd: i32,
        oldpath: *const std::ffi::c_char,
        newdirfd: i32,
        newpath: *const std::ffi::c_char,
    ) -> i32;
    #[cfg(target_os = "macos")]
    fn renameatx_np(
        olddirfd: i32,
        oldpath: *const std::ffi::c_char,
        newdirfd: i32,
        newpath: *const std::ffi::c_char,
        flags: u32,
    ) -> i32;
    fn symlinkat(
        target: *const std::ffi::c_char,
        newdirfd: i32,
        linkpath: *const std::ffi::c_char,
    ) -> i32;
    fn linkat(
        olddirfd: i32,
        oldpath: *const std::ffi::c_char,
        newdirfd: i32,
        newpath: *const std::ffi::c_char,
        flags: i32,
    ) -> i32;
    fn readlinkat(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        buf: *mut u8,
        bufsiz: usize,
    ) -> isize;
    fn fchmodat(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        mode: ModeT,
        flags: i32,
    ) -> i32;
    fn fchmod(fd: i32, mode: ModeT) -> i32;
    fn utimensat(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        times: *const RawTimespec,
        flags: i32,
    ) -> i32;
    fn futimens(fd: i32, times: *const RawTimespec) -> i32;
    fn ftruncate(fd: i32, length: i64) -> i32;
    fn close(fd: i32) -> i32;

    #[cfg(target_os = "macos")]
    #[cfg_attr(target_arch = "x86_64", link_name = "fstatat$INODE64")]
    fn fstatat(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        statbuf: *mut RawStat,
        flags: i32,
    ) -> i32;

    #[cfg(target_os = "macos")]
    #[cfg_attr(target_arch = "x86_64", link_name = "fstat$INODE64")]
    fn fstat(fd: i32, statbuf: *mut RawStat) -> i32;

    fn fdopendir(fd: i32) -> *mut RawDir;
    #[cfg_attr(
        all(target_os = "macos", target_arch = "x86_64"),
        link_name = "readdir$INODE64"
    )]
    fn readdir(dirp: *mut RawDir) -> *mut RawDirent;
    fn closedir(dirp: *mut RawDir) -> i32;
}

#[cfg(target_os = "macos")]
fn darwin_errno_to_linux(code: i32) -> i32 {
    match code {
        11 => 35,       // EDEADLK
        35 => 11,       // EAGAIN
        36 => 115,      // EINPROGRESS
        37 => 114,      // EALREADY
        38 => 88,       // ENOTSOCK
        39 => 89,       // EDESTADDRREQ
        40 => 90,       // EMSGSIZE
        41 => 91,       // EPROTOTYPE
        42 => 92,       // ENOPROTOOPT
        43 => 93,       // EPROTONOSUPPORT
        44 => 94,       // ESOCKTNOSUPPORT
        45 | 102 => 95, // EOPNOTSUPP
        46 => 96,       // EPFNOSUPPORT
        47 => 97,       // EAFNOSUPPORT
        48 => 98,       // EADDRINUSE
        49 => 99,       // EADDRNOTAVAIL
        50 => 100,      // ENETDOWN
        51 => 101,      // ENETUNREACH
        52 => 102,      // ENETRESET
        53 => 103,      // ECONNABORTED
        54 => 104,      // ECONNRESET
        55 => 105,      // ENOBUFS
        56 => 106,      // EISCONN
        57 => 107,      // ENOTCONN
        58 => 108,      // ESHUTDOWN
        60 => 110,      // ETIMEDOUT
        61 => 111,      // ECONNREFUSED
        62 => 40,       // ELOOP
        63 => 36,       // ENAMETOOLONG
        66 => 39,       // ENOTEMPTY
        70 => 116,      // ESTALE
        78 => 38,       // ENOSYS
        84 => 75,       // EOVERFLOW
        89 => 125,      // ECANCELED
        other => other,
    }
}

fn last_errno() -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`.
        unsafe { *__errno_location() }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `__error` returns a valid thread-local pointer to `errno` on macOS.
        let raw = unsafe { *__error() };
        darwin_errno_to_linux(raw)
    }
}

fn clear_errno() {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`.
        unsafe {
            *__errno_location() = 0;
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `__error` returns a valid thread-local pointer to `errno` on macOS.
        unsafe {
            *__error() = 0;
        }
    }
}

// ---------------------------------------------------------------------------
// Public portable data types
// ---------------------------------------------------------------------------

/// Portable host stat record returned by [`stat_beneath_root`] and [`fstat_fd`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostStat {
    pub dev: u64,
    pub ino: u64,
    pub nlink: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub rdev: u64,
    pub size: u64,
    pub blksize: i64,
    pub blocks: i64,
    pub atime_sec: i64,
    pub atime_nsec: i64,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
    pub ctime_sec: i64,
    pub ctime_nsec: i64,
}

impl HostStat {
    #[inline]
    pub fn file_type(&self) -> u32 {
        self.mode & 0o170000
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        self.file_type() == 0o040000
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.file_type() == 0o100000
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.file_type() == 0o120000
    }

    #[inline]
    pub fn is_char_device(&self) -> bool {
        self.file_type() == 0o020000
    }

    #[inline]
    pub fn is_block_device(&self) -> bool {
        self.file_type() == 0o060000
    }

    #[inline]
    pub fn is_fifo(&self) -> bool {
        self.file_type() == 0o010000
    }

    #[inline]
    pub fn is_socket(&self) -> bool {
        self.file_type() == 0o140000
    }

    #[inline]
    pub fn permissions_mode(&self) -> u32 {
        self.mode & 0o7777
    }
}

/// Portable directory entry returned by [`readdir_beneath_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDirEntry {
    pub ino: u64,
    pub dtype: u8,
    pub name: String,
}

/// Portable timestamp specification for [`utimens_beneath_root`] / [`futimens_fd`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostTimeSpec {
    Omit,
    Now,
    Exact { sec: i64, nsec: i64 },
}

/// Anchored single-file bind target (parent dirfd + verified single leaf component).
#[derive(Debug, Clone)]
pub struct HostFileAnchor {
    pub parent_fd: Arc<OwnedFd>,
    pub leaf: String,
}

/// Anchored host mount root (directory dirfd or single-file parent dirfd + leaf).
#[derive(Debug, Clone)]
pub enum HostMountAnchor {
    Dir(Arc<OwnedFd>),
    SingleFile(HostFileAnchor),
}

// ---------------------------------------------------------------------------
// Internal helpers
// ---------------------------------------------------------------------------

fn path_to_cstr(p: &Path) -> Result<CString, i32> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| EINVAL)
}

fn str_to_cstr(s: &str) -> Result<CString, i32> {
    CString::new(s.as_bytes()).map_err(|_| EINVAL)
}

fn raw_stat_to_host(st: &RawStat) -> HostStat {
    #[cfg(target_os = "linux")]
    {
        HostStat {
            dev: st.st_dev,
            ino: st.st_ino,
            nlink: u64::from(st.st_nlink),
            mode: st.st_mode,
            uid: st.st_uid,
            gid: st.st_gid,
            rdev: st.st_rdev,
            size: st.st_size.max(0) as u64,
            blksize: i64::from(st.st_blksize),
            blocks: st.st_blocks,
            atime_sec: st.st_atime,
            atime_nsec: st.st_atime_nsec,
            mtime_sec: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec,
            ctime_sec: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec,
        }
    }
    #[cfg(target_os = "macos")]
    {
        HostStat {
            dev: st.st_dev as u64,
            ino: st.st_ino,
            nlink: u64::from(st.st_nlink),
            mode: u32::from(st.st_mode),
            uid: st.st_uid,
            gid: st.st_gid,
            rdev: st.st_rdev as u64,
            size: st.st_size.max(0) as u64,
            blksize: i64::from(st.st_blksize),
            blocks: st.st_blocks,
            atime_sec: st.st_atime,
            atime_nsec: st.st_atime_nsec,
            mtime_sec: st.st_mtime,
            mtime_nsec: st.st_mtime_nsec,
            ctime_sec: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec,
        }
    }
}

fn translate_open_flags_to_native(flags: i32) -> i32 {
    let mut out = (flags & O_ACCMODE) | NATIVE_O_CLOEXEC;
    if (flags & O_CREAT) != 0 {
        out |= NATIVE_O_CREAT;
    }
    if (flags & O_EXCL) != 0 {
        out |= NATIVE_O_EXCL;
    }
    if (flags & O_NOCTTY) != 0 {
        out |= NATIVE_O_NOCTTY;
    }
    if (flags & O_TRUNC) != 0 {
        out |= NATIVE_O_TRUNC;
    }
    if (flags & O_APPEND) != 0 {
        out |= NATIVE_O_APPEND;
    }
    if (flags & O_NONBLOCK) != 0 {
        out |= NATIVE_O_NONBLOCK;
    }
    if (flags & O_DSYNC) != 0 {
        out |= NATIVE_O_DSYNC;
    }
    if (flags & O_DIRECTORY) != 0 {
        out |= NATIVE_O_DIRECTORY;
    }
    if (flags & O_NOFOLLOW) != 0 {
        out |= NATIVE_O_NOFOLLOW;
    }
    if (flags & O_SYNC) == O_SYNC {
        out |= NATIVE_O_SYNC;
    }
    #[cfg(target_os = "linux")]
    {
        if (flags & O_NOATIME) != 0 {
            out |= NATIVE_O_NOATIME;
        }
        if (flags & O_PATH) != 0 {
            out |= NATIVE_O_PATH;
        }
    }
    #[cfg(target_os = "macos")]
    {
        // macOS has no `O_PATH`; when `O_PATH | O_NOFOLLOW` is requested,
        // `O_SYMLINK` allows opening the symlink itself without dereferencing.
        if (flags & O_PATH) != 0 && (flags & O_NOFOLLOW) != 0 && (flags & O_DIRECTORY) == 0 {
            out = (out & !NATIVE_O_NOFOLLOW) | NATIVE_O_SYMLINK;
        }
    }
    out
}

fn dir_traverse_flags() -> i32 {
    #[cfg(target_os = "linux")]
    {
        NATIVE_O_PATH | NATIVE_O_DIRECTORY | NATIVE_O_NOFOLLOW | NATIVE_O_CLOEXEC
    }
    #[cfg(target_os = "macos")]
    {
        O_RDONLY | NATIVE_O_DIRECTORY | NATIVE_O_NOFOLLOW | NATIVE_O_CLOEXEC
    }
}

fn to_raw_timespec(ts: HostTimeSpec) -> RawTimespec {
    match ts {
        HostTimeSpec::Omit => RawTimespec {
            tv_sec: 0,
            tv_nsec: NATIVE_UTIME_OMIT,
        },
        HostTimeSpec::Now => RawTimespec {
            tv_sec: 0,
            tv_nsec: NATIVE_UTIME_NOW,
        },
        HostTimeSpec::Exact { sec, nsec } => RawTimespec {
            tv_sec: sec,
            tv_nsec: nsec,
        },
    }
}

fn openat_raw(dirfd: BorrowedFd<'_>, name: &str, native_flags: i32, mode: u32) -> Result<OwnedFd, i32> {
    let c_name = str_to_cstr(name)?;
    loop {
        // SAFETY: `c_name` is a valid NUL-terminated C string and `dirfd` is a valid
        // borrowed open directory descriptor for the duration of the syscall.
        let fd = unsafe {
            openat(
                dirfd.as_raw_fd(),
                c_name.as_ptr(),
                native_flags,
                mode & 0o7777,
            )
        };
        if fd >= 0 {
            // SAFETY: `openat` returned a newly allocated owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

fn readlinkat_raw(dirfd: BorrowedFd<'_>, name: &str) -> Result<String, i32> {
    let c_name = str_to_cstr(name)?;
    let mut cap = 256usize;
    loop {
        let mut buf = vec![0u8; cap];
        // SAFETY: `c_name` is NUL-terminated and `buf` provides `cap` writable bytes.
        let n = unsafe { readlinkat(dirfd.as_raw_fd(), c_name.as_ptr(), buf.as_mut_ptr(), cap) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        let n = n as usize;
        if n < cap {
            buf.truncate(n);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        if cap >= 65_536 {
            buf.truncate(n);
            return Ok(String::from_utf8_lossy(&buf).into_owned());
        }
        cap *= 2;
    }
}

fn fstatat_raw(dirfd: BorrowedFd<'_>, name: &str, native_flags: i32) -> Result<HostStat, i32> {
    let c_name = str_to_cstr(name)?;
    let mut raw = RawStat::default();
    loop {
        #[cfg(target_os = "linux")]
        // SAFETY: `c_name` is NUL-terminated, `raw` matches Linux `struct stat` for the
        // target arch, and `SYS_NEWFSTATAT` writes into `&mut raw`.
        let rc = unsafe {
            syscall(
                SYS_NEWFSTATAT,
                dirfd.as_raw_fd() as i64,
                c_name.as_ptr(),
                &mut raw as *mut RawStat,
                native_flags as i64,
            )
        };
        #[cfg(target_os = "macos")]
        // SAFETY: `c_name` is NUL-terminated and `raw` matches macOS 64-bit `struct stat`.
        let rc = unsafe {
            i64::from(fstatat(
                dirfd.as_raw_fd(),
                c_name.as_ptr(),
                &mut raw as *mut RawStat,
                native_flags,
            ))
        };
        if rc == 0 {
            return Ok(raw_stat_to_host(&raw));
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Stat an already-open host file descriptor (works on `O_PATH` FDs on Linux too).
pub fn fstat_fd(fd: BorrowedFd<'_>) -> Result<HostStat, i32> {
    #[cfg(target_os = "linux")]
    {
        fstatat_raw(fd, "", NATIVE_AT_EMPTY_PATH)
    }
    #[cfg(target_os = "macos")]
    {
        let mut raw = RawStat::default();
        loop {
            // SAFETY: `fd` is a valid borrowed descriptor and `raw` matches macOS `struct stat`.
            let rc = unsafe { fstat(fd.as_raw_fd(), &mut raw as *mut RawStat) };
            if rc == 0 {
                return Ok(raw_stat_to_host(&raw));
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }
}

/// Change permissions on an already-open host file descriptor (`fchmod`).
pub fn fchmod_fd(fd: BorrowedFd<'_>, mode: u32) -> Result<(), i32> {
    loop {
        // SAFETY: `fd` is a valid borrowed descriptor and `mode` is masked to 12 permission bits.
        let rc = unsafe { fchmod(fd.as_raw_fd(), (mode & 0o7777) as ModeT) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Update timestamps on an already-open host file descriptor (`futimens`).
pub fn futimens_fd(fd: BorrowedFd<'_>, times: [HostTimeSpec; 2]) -> Result<(), i32> {
    let raw = [to_raw_timespec(times[0]), to_raw_timespec(times[1])];
    loop {
        // SAFETY: `fd` is a valid borrowed descriptor and `raw` points to 2 initialized `RawTimespec`s.
        let rc = unsafe { futimens(fd.as_raw_fd(), raw.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

// ---------------------------------------------------------------------------
// Dirfd anchor helpers
// ---------------------------------------------------------------------------

/// Open a directory anchor suitable for passing as `root_fd` to `*_beneath_root`.
///
/// - Linux: `O_PATH | O_DIRECTORY | O_CLOEXEC` (so `0o111` execute-only
///   directories anchor cleanly without `EACCES`).
/// - macOS: `O_RDONLY | O_DIRECTORY | O_CLOEXEC`.
pub fn open_dir_anchor(path: &Path) -> Result<OwnedFd, i32> {
    let c_path = path_to_cstr(path)?;
    #[cfg(target_os = "linux")]
    let flags = NATIVE_O_PATH | NATIVE_O_DIRECTORY | NATIVE_O_CLOEXEC;
    #[cfg(target_os = "macos")]
    let flags = O_RDONLY | NATIVE_O_DIRECTORY | NATIVE_O_CLOEXEC;

    loop {
        // SAFETY: `c_path` is a valid NUL-terminated C string; `NATIVE_AT_FDCWD` is valid.
        let fd = unsafe { openat(NATIVE_AT_FDCWD, c_path.as_ptr(), flags, 0u32) };
        if fd >= 0 {
            // SAFETY: `openat` returned a newly allocated owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Anchor a single non-directory host file (e.g. `/etc/resolv.conf`) as
/// `(parent_dir_fd, verified_leaf_name)`.
pub fn open_file_anchor(path: &Path) -> Result<HostFileAnchor, i32> {
    let leaf = path
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or(EINVAL)?;
    if leaf.is_empty() || leaf == "." || leaf == ".." || leaf.contains('/') || leaf.contains('\0') {
        return Err(EINVAL);
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("/"),
    };
    let parent_fd = open_dir_anchor(parent)?;
    Ok(HostFileAnchor {
        parent_fd: Arc::new(parent_fd),
        leaf: leaf.to_string(),
    })
}

/// Anchor a host mount point as either a directory anchor or a single-file
/// `(parent_dir_fd, verified_leaf_name)` anchor.
pub fn open_mount_anchor(path: &Path) -> Result<HostMountAnchor, i32> {
    match open_dir_anchor(path) {
        Ok(fd) => Ok(HostMountAnchor::Dir(Arc::new(fd))),
        Err(ENOTDIR) => Ok(HostMountAnchor::SingleFile(open_file_anchor(path)?)),
        Err(e) => Err(e),
    }
}

// ---------------------------------------------------------------------------
// Confined path resolution & open primitives
// ---------------------------------------------------------------------------

fn push_path_components(queue: &mut VecDeque<String>, path: &str, prepend: bool) {
    if prepend {
        let parts: Vec<&str> = path
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        for p in parts.into_iter().rev() {
            queue.push_front(p.to_string());
        }
    } else {
        for p in path.split('/').filter(|s| !s.is_empty()) {
            queue.push_back(p.to_string());
        }
    }
}

/// Step-by-step `openat(..., O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC)` confined
/// walk strictly inside `root_fd`.
///
/// Used automatically on macOS and whenever Linux `SYS_openat2` returns
/// `ENOSYS` (such as under `DenyFsWrites` seccomp-bpf or kernels < 5.6). Also
/// exposed publicly so tests can stress-test the fallback directly on Linux.
pub fn open_beneath_root_fallback(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    flags: i32,
    mode: u32,
    no_symlinks: bool,
) -> Result<OwnedFd, i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let mut native_flags = translate_open_flags_to_native(flags);
    let mut trailing_slash = rel.ends_with('/') && !rel.is_empty() && !rel.chars().all(|c| c == '/');
    let mut queue: VecDeque<String> = VecDeque::new();
    push_path_components(&mut queue, rel, false);

    let mut stack: Vec<OwnedFd> = Vec::new();
    let mut symlink_depth = 0usize;
    let mut race_retries = 0usize;

    let wants_creat = (flags & O_CREAT) != 0;
    let wants_excl = (flags & O_EXCL) != 0;
    let wants_nofollow = (flags & O_NOFOLLOW) != 0;
    let wants_opath = (flags & O_PATH) != 0;

    while let Some(comp) = queue.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            // Clamp `..` strictly inside `root_fd`; NEVER call `openat(cur, "..")`.
            stack.pop();
            continue;
        }

        let cur_fd = stack.last().map(|f| f.as_fd()).unwrap_or(root_fd);
        let is_last = queue.is_empty();

        if !is_last {
            match openat_raw(cur_fd, &comp, dir_traverse_flags(), 0) {
                Ok(dir_fd) => {
                    stack.push(dir_fd);
                    continue;
                }
                Err(ELOOP) | Err(ENOTDIR) => match readlinkat_raw(cur_fd, &comp) {
                    Ok(target) => {
                        if no_symlinks {
                            return Err(ELOOP);
                        }
                        symlink_depth += 1;
                        if symlink_depth > MAX_SYMLINKS {
                            return Err(ELOOP);
                        }
                        if target.starts_with('/') {
                            stack.clear();
                        }
                        push_path_components(&mut queue, &target, true);
                        continue;
                    }
                    Err(EINVAL) => return Err(ENOTDIR),
                    Err(ENOENT) if race_retries < MAX_RACE_RETRIES => {
                        race_retries += 1;
                        queue.push_front(comp);
                        continue;
                    }
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            }
        }

        // Final path component (`is_last == true`).
        if trailing_slash {
            native_flags |= NATIVE_O_DIRECTORY;
        }

        // `O_CREAT | O_EXCL` must never follow a final symlink; both Linux 6.x
        // `openat2` and `openat(..., O_NOFOLLOW)` return `EEXIST` (even on dangling symlinks).
        if wants_creat && wants_excl {
            return openat_raw(cur_fd, &comp, native_flags | NATIVE_O_NOFOLLOW, mode);
        }

        // Explicit `O_NOFOLLOW` or `RESOLVE_NO_SYMLINKS` at the final component.
        if no_symlinks || (wants_nofollow && !trailing_slash) {
            #[cfg(target_os = "macos")]
            if wants_opath && wants_nofollow && !no_symlinks {
                return openat_raw(cur_fd, &comp, native_flags, mode);
            }
            let _ = wants_opath;
            return openat_raw(cur_fd, &comp, native_flags | NATIVE_O_NOFOLLOW, mode);
        }

        // Normal follow-symlink open: attempt `openat(..., O_NOFOLLOW)` first so a
        // non-symlink is opened atomically without race; only if it hits a symlink
        // (`ELOOP`, or `ENOTDIR` when `O_DIRECTORY` is set) expand the symlink inside `root_fd`.
        let attempt_flags = native_flags | NATIVE_O_NOFOLLOW;
        match openat_raw(cur_fd, &comp, attempt_flags, mode) {
            Ok(fd) => return Ok(fd),
            Err(ELOOP) => match readlinkat_raw(cur_fd, &comp) {
                Ok(target) => {
                    symlink_depth += 1;
                    if symlink_depth > MAX_SYMLINKS {
                        return Err(ELOOP);
                    }
                    if target.ends_with('/') {
                        trailing_slash = true;
                    }
                    if target.starts_with('/') {
                        stack.clear();
                    }
                    push_path_components(&mut queue, &target, true);
                    continue;
                }
                Err(EINVAL) | Err(ENOENT) if race_retries < MAX_RACE_RETRIES => {
                    // Concurrent swap raced between `openat` and `readlinkat`; retry safely.
                    race_retries += 1;
                    queue.push_front(comp);
                    continue;
                }
                Err(_) => return Err(ELOOP),
            },
            Err(ENOTDIR) if (attempt_flags & NATIVE_O_DIRECTORY) != 0 => {
                match readlinkat_raw(cur_fd, &comp) {
                    Ok(target) => {
                        symlink_depth += 1;
                        if symlink_depth > MAX_SYMLINKS {
                            return Err(ELOOP);
                        }
                        if target.starts_with('/') {
                            stack.clear();
                        }
                        push_path_components(&mut queue, &target, true);
                        continue;
                    }
                    Err(EINVAL) => return Err(ENOTDIR),
                    Err(ENOENT) if race_retries < MAX_RACE_RETRIES => {
                        race_retries += 1;
                        queue.push_front(comp);
                        continue;
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }

    // Reached `cur_fd` itself (e.g., `rel` was `""`, `"."`, `"/"`, or a symlink resolving to `"/"`).
    let cur_fd = stack.last().map(|f| f.as_fd()).unwrap_or(root_fd);
    if trailing_slash {
        native_flags |= NATIVE_O_DIRECTORY;
    }
    openat_raw(cur_fd, ".", native_flags, mode)
}

/// Open `rel` strictly confined inside `root_fd`.
///
/// - On Linux: uses `SYS_openat2` with `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS`
///   (and `RESOLVE_NO_SYMLINKS` only when `no_symlinks == true`). Falls back to
///   [`open_beneath_root_fallback`] on `ENOSYS`.
/// - On macOS: uses [`open_beneath_root_fallback`].
pub fn open_beneath_root(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    flags: i32,
    mode: u32,
    no_symlinks: bool,
) -> Result<OwnedFd, i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }

    #[cfg(target_os = "linux")]
    {
        let rel_arg = if rel.is_empty() || rel.chars().all(|c| c == '/') {
            "."
        } else {
            rel.trim_start_matches('/')
        };
        let c_rel = str_to_cstr(rel_arg)?;
        let native_flags = translate_open_flags_to_native(flags);
        // Linux `openat2(2)` requires `how.mode == 0` unless `O_CREAT` or `O_TMPFILE` is set.
        let how_mode = if (native_flags & NATIVE_O_CREAT) != 0 {
            u64::from(mode & 0o7777)
        } else {
            0
        };
        let mut resolve = RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS;
        if no_symlinks {
            resolve |= RESOLVE_NO_SYMLINKS;
        }
        let how = OpenHow {
            flags: native_flags as u32 as u64,
            mode: how_mode,
            resolve,
        };
        loop {
            // SAFETY: `c_rel` is NUL-terminated, `how` matches Linux `struct open_how`
            // (24 bytes), and `root_fd` is a valid borrowed descriptor.
            let rc = unsafe {
                syscall(
                    SYS_OPENAT2,
                    root_fd.as_raw_fd() as i64,
                    c_rel.as_ptr(),
                    &how as *const OpenHow,
                    std::mem::size_of::<OpenHow>(),
                )
            };
            if rc >= 0 {
                // SAFETY: `SYS_openat2` returned a newly allocated owned file descriptor.
                return Ok(unsafe { OwnedFd::from_raw_fd(rc as i32) });
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == ENOSYS {
                return open_beneath_root_fallback(root_fd, rel, flags, mode, no_symlinks);
            }
            return Err(err);
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        open_beneath_root_fallback(root_fd, rel, flags, mode, no_symlinks)
    }
}

/// Resolve `rel` strictly inside `root_fd` into `(optional_parent_fd, leaf_name)`
/// WITHOUT dereferencing the final component.
///
/// If `parent_fd` is `None`, the leaf lives directly inside `root_fd`.
/// Rejects empty / root / `.` / `..` leaf names with `EINVAL`.
fn resolve_parent_and_leaf(
    root_fd: BorrowedFd<'_>,
    rel: &str,
) -> Result<(Option<OwnedFd>, String), i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let trimmed = rel.trim_start_matches('/').trim_end_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return Err(EINVAL);
    }
    let (parent_rel, leaf) = match trimmed.rfind('/') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx + 1..]),
        None => ("", trimmed),
    };
    if leaf.is_empty() || leaf == "." || leaf == ".." {
        return Err(EINVAL);
    }
    if parent_rel.is_empty() {
        Ok((None, leaf.to_string()))
    } else {
        let pfd = open_beneath_root(root_fd, parent_rel, O_PATH | O_DIRECTORY | O_CLOEXEC, 0, false)?;
        Ok((Some(pfd), leaf.to_string()))
    }
}

/// Resolve `rel` strictly inside `root_fd` following all symlinks (including the
/// final component) with a `MAX_SYMLINKS` guard, returning:
/// - `Ok(None)` when `rel` resolves to `root_fd` itself (or a directory returned as
///   `Some((Some(dir_fd), None))` when resolving to a subdirectory via `"."` / `".."`),
/// - `Ok(Some((parent_fd, Some(leaf))))` where `leaf` is guaranteed not to be a
///   symlink at resolution time (for `fstatat`/`fchmodat`/`utimensat`/`linkat`
///   without dereferencing outside `root_fd`).
fn resolve_follow_to_parent_and_leaf(
    root_fd: BorrowedFd<'_>,
    rel: &str,
) -> Result<(Option<OwnedFd>, Option<String>), i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let mut queue: VecDeque<String> = VecDeque::new();
    push_path_components(&mut queue, rel, false);

    let mut stack: Vec<OwnedFd> = Vec::new();
    let mut symlink_depth = 0usize;

    while let Some(comp) = queue.pop_front() {
        if comp.is_empty() || comp == "." {
            continue;
        }
        if comp == ".." {
            stack.pop();
            continue;
        }
        let cur_fd = stack.last().map(|f| f.as_fd()).unwrap_or(root_fd);
        let is_last = queue.is_empty();

        if !is_last {
            match openat_raw(cur_fd, &comp, dir_traverse_flags(), 0) {
                Ok(dir_fd) => {
                    stack.push(dir_fd);
                    continue;
                }
                Err(ELOOP) | Err(ENOTDIR) => match readlinkat_raw(cur_fd, &comp) {
                    Ok(target) => {
                        symlink_depth += 1;
                        if symlink_depth > MAX_SYMLINKS {
                            return Err(ELOOP);
                        }
                        if target.starts_with('/') {
                            stack.clear();
                        }
                        push_path_components(&mut queue, &target, true);
                        continue;
                    }
                    Err(EINVAL) => return Err(ENOTDIR),
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            }
        }

        // Final component: check whether it is a symlink via `readlinkat`.
        match readlinkat_raw(cur_fd, &comp) {
            Ok(target) => {
                symlink_depth += 1;
                if symlink_depth > MAX_SYMLINKS {
                    return Err(ELOOP);
                }
                if target.starts_with('/') {
                    stack.clear();
                }
                push_path_components(&mut queue, &target, true);
                continue;
            }
            Err(EINVAL) => {
                // Not a symlink; return `(parent_fd, Some(comp))`.
                return Ok((stack.pop(), Some(comp)));
            }
            Err(e) => return Err(e),
        }
    }

    Ok((stack.pop(), None))
}

// ---------------------------------------------------------------------------
// Metadata & mutation primitives confined beneath `root_fd`
// ---------------------------------------------------------------------------

/// `stat` / `lstat` strictly confined beneath `root_fd`.
pub fn stat_beneath_root(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    follow_final: bool,
) -> Result<HostStat, i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        return fstat_fd(root_fd);
    }

    if follow_final {
        #[cfg(target_os = "linux")]
        {
            // On Linux, `open_beneath_root(..., O_PATH)` resolves symlinks atomically
            // inside `root_fd` via `openat2(RESOLVE_IN_ROOT)` (or fallback) and works on
            // `0o000` files, `0o111` dirs, FIFOs, sockets, and devices without blocking.
            let fd = open_beneath_root(root_fd, rel, O_PATH | O_CLOEXEC, 0, false)?;
            return fstat_fd(fd.as_fd());
        }
        #[cfg(not(target_os = "linux"))]
        {
            let (parent_opt, leaf_opt) = resolve_follow_to_parent_and_leaf(root_fd, rel)?;
            let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
            return match leaf_opt {
                Some(leaf) => fstatat_raw(dir_fd, &leaf, NATIVE_AT_SYMLINK_NOFOLLOW),
                None => fstat_fd(dir_fd),
            };
        }
    }

    let (parent_opt, leaf) = resolve_parent_and_leaf(root_fd, rel)?;
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    fstatat_raw(dir_fd, &leaf, NATIVE_AT_SYMLINK_NOFOLLOW)
}

/// `unlinkat` (`flags` accepts `0` or [`AT_REMOVEDIR`]) confined beneath `root_fd`.
pub fn unlink_beneath_root(root_fd: BorrowedFd<'_>, rel: &str, flags: i32) -> Result<(), i32> {
    if (flags & !AT_REMOVEDIR) != 0 {
        return Err(EINVAL);
    }
    if rel.ends_with('/') && (flags & AT_REMOVEDIR) == 0 {
        // POSIX/Linux: `unlink("file/")` must return ENOTDIR, `unlink("dir/")` EISDIR.
        let st = stat_beneath_root(root_fd, rel.trim_end_matches('/'), false)?;
        return Err(if st.is_dir() { 21 /* EISDIR */ } else { ENOTDIR });
    }
    let (parent_opt, leaf) = resolve_parent_and_leaf(root_fd, rel)?;
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    let c_leaf = str_to_cstr(&leaf)?;
    let native_flags = if (flags & AT_REMOVEDIR) != 0 {
        NATIVE_AT_REMOVEDIR
    } else {
        0
    };
    loop {
        // SAFETY: `c_leaf` is NUL-terminated and `dir_fd` is a valid open directory FD.
        let rc = unsafe { unlinkat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), native_flags) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// `mkdirat` confined beneath `root_fd`.
pub fn mkdir_beneath_root(root_fd: BorrowedFd<'_>, rel: &str, mode: u32) -> Result<(), i32> {
    let (parent_opt, leaf) = resolve_parent_and_leaf(root_fd, rel)?;
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    let c_leaf = str_to_cstr(&leaf)?;
    loop {
        // SAFETY: `c_leaf` is NUL-terminated and `dir_fd` is a valid open directory FD.
        let rc = unsafe { mkdirat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), (mode & 0o7777) as ModeT) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Recursively create directory components strictly beneath `root_fd`, refusing
/// to traverse symlinks (`O_NOFOLLOW`) so intermediate symlinks can never escape.
pub fn mkdir_all_beneath_root(root_fd: BorrowedFd<'_>, rel: &str, mode: u32) -> Result<(), i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let mut cur_owned: Option<OwnedFd> = None;
    for comp in rel.split('/').filter(|c| !c.is_empty() && *c != ".") {
        if comp == ".." {
            return Err(EACCES);
        }
        let cur_fd = cur_owned.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
        let c_comp = str_to_cstr(comp)?;
        loop {
            // SAFETY: `c_comp` is NUL-terminated and `cur_fd` is a valid open directory FD.
            let rc = unsafe { mkdirat(cur_fd.as_raw_fd(), c_comp.as_ptr(), (mode & 0o7777) as ModeT) };
            if rc == 0 {
                break;
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EEXIST {
                break;
            }
            return Err(err);
        }
        let next = openat_raw(cur_fd, comp, dir_traverse_flags(), 0)?;
        cur_owned = Some(next);
    }
    Ok(())
}

/// `renameat` / `renameat2` confined beneath `old_root_fd` and `new_root_fd`.
pub fn rename_beneath_root(
    old_root_fd: BorrowedFd<'_>,
    old_rel: &str,
    new_root_fd: BorrowedFd<'_>,
    new_rel: &str,
    flags: u32,
) -> Result<(), i32> {
    let known = RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT;
    if (flags & !known) != 0 {
        return Err(EINVAL);
    }
    if (flags & (RENAME_NOREPLACE | RENAME_WHITEOUT)) != 0 && (flags & RENAME_EXCHANGE) != 0 {
        return Err(EINVAL);
    }
    if (flags & RENAME_WHITEOUT) != 0 {
        return Err(EPERM);
    }

    let (old_parent_opt, old_leaf) = resolve_parent_and_leaf(old_root_fd, old_rel)?;
    let (new_parent_opt, new_leaf) = resolve_parent_and_leaf(new_root_fd, new_rel)?;
    let old_dir = old_parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(old_root_fd);
    let new_dir = new_parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(new_root_fd);
    let c_old = str_to_cstr(&old_leaf)?;
    let c_new = str_to_cstr(&new_leaf)?;

    if flags == 0 {
        loop {
            // SAFETY: Both C strings are NUL-terminated and both dirfds are valid open descriptors.
            let rc = unsafe {
                renameat(
                    old_dir.as_raw_fd(),
                    c_old.as_ptr(),
                    new_dir.as_raw_fd(),
                    c_new.as_ptr(),
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(target_os = "linux")]
    {
        loop {
            // SAFETY: Both C strings are NUL-terminated and `SYS_RENAMEAT2` takes 5 arguments.
            let rc = unsafe {
                syscall(
                    SYS_RENAMEAT2,
                    old_dir.as_raw_fd() as i64,
                    c_old.as_ptr(),
                    new_dir.as_raw_fd() as i64,
                    c_new.as_ptr(),
                    u64::from(flags),
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }

    #[cfg(target_os = "macos")]
    {
        let mut darwin_flags = 0u32;
        if (flags & RENAME_NOREPLACE) != 0 {
            darwin_flags |= DARWIN_RENAME_EXCL;
        }
        if (flags & RENAME_EXCHANGE) != 0 {
            darwin_flags |= DARWIN_RENAME_SWAP;
        }
        loop {
            // SAFETY: Both C strings are NUL-terminated and both dirfds are valid open descriptors.
            let rc = unsafe {
                renameatx_np(
                    old_dir.as_raw_fd(),
                    c_old.as_ptr(),
                    new_dir.as_raw_fd(),
                    c_new.as_ptr(),
                    darwin_flags,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }
}

/// `symlinkat` confined beneath `root_fd`.
pub fn symlink_beneath_root(
    root_fd: BorrowedFd<'_>,
    target: &str,
    link_rel: &str,
) -> Result<(), i32> {
    let (parent_opt, leaf) = resolve_parent_and_leaf(root_fd, link_rel)?;
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    let c_target = str_to_cstr(target)?;
    let c_leaf = str_to_cstr(&leaf)?;
    loop {
        // SAFETY: Both C strings are NUL-terminated and `dir_fd` is a valid open directory FD.
        let rc = unsafe { symlinkat(c_target.as_ptr(), dir_fd.as_raw_fd(), c_leaf.as_ptr()) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// `linkat` confined beneath `old_root_fd` and `new_root_fd`.
///
/// When `follow == true`, symlinks in `old_rel` are resolved strictly inside
/// `old_root_fd` before calling `linkat(..., 0)` so symlinks can never escape
/// `old_root_fd` and unprivileged callers never require `CAP_DAC_READ_SEARCH`.
pub fn link_beneath_root(
    old_root_fd: BorrowedFd<'_>,
    old_rel: &str,
    new_root_fd: BorrowedFd<'_>,
    new_rel: &str,
    follow: bool,
) -> Result<(), i32> {
    let (new_parent_opt, new_leaf) = resolve_parent_and_leaf(new_root_fd, new_rel)?;
    let new_dir = new_parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(new_root_fd);
    let c_new = str_to_cstr(&new_leaf)?;

    let (old_parent_opt, old_leaf) = if follow {
        let (p, l) = resolve_follow_to_parent_and_leaf(old_root_fd, old_rel)?;
        let leaf = l.ok_or(EPERM)?; // Hard-linking root directory itself -> EPERM.
        (p, leaf)
    } else {
        resolve_parent_and_leaf(old_root_fd, old_rel)?
    };
    let old_dir = old_parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(old_root_fd);
    let c_old = str_to_cstr(&old_leaf)?;

    loop {
        // SAFETY: Both C strings are NUL-terminated and both dirfds are valid open descriptors.
        let rc = unsafe {
            linkat(
                old_dir.as_raw_fd(),
                c_old.as_ptr(),
                new_dir.as_raw_fd(),
                c_new.as_ptr(),
                0,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// `readlinkat` confined beneath `root_fd`.
pub fn readlink_beneath_root(root_fd: BorrowedFd<'_>, rel: &str) -> Result<String, i32> {
    let (parent_opt, leaf) = resolve_parent_and_leaf(root_fd, rel)?;
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    readlinkat_raw(dir_fd, &leaf)
}

/// `fchmodat` confined beneath `root_fd`.
pub fn chmod_beneath_root(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    mode: u32,
    follow_final: bool,
) -> Result<(), i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let trimmed = rel.trim_start_matches('/');
    let perm = mode & 0o7777;
    if trimmed.is_empty() || trimmed == "." {
        let c_dot = str_to_cstr(".")?;
        loop {
            // SAFETY: `c_dot` is NUL-terminated and `root_fd` is a valid open directory FD.
            let rc = unsafe { fchmodat(root_fd.as_raw_fd(), c_dot.as_ptr(), perm as ModeT, 0) };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }

    let (parent_opt, leaf) = if follow_final {
        let (p, l) = resolve_follow_to_parent_and_leaf(root_fd, rel)?;
        match l {
            Some(leaf) => (p, leaf),
            None => {
                let target_dir = p.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
                let c_dot = str_to_cstr(".")?;
                loop {
                    // SAFETY: `c_dot` is NUL-terminated and `target_dir` is a valid open directory FD.
                    let rc = unsafe { fchmodat(target_dir.as_raw_fd(), c_dot.as_ptr(), perm as ModeT, 0) };
                    if rc == 0 {
                        return Ok(());
                    }
                    let err = last_errno();
                    if err == EINTR {
                        continue;
                    }
                    return Err(err);
                }
            }
        }
    } else {
        let (p, l) = resolve_parent_and_leaf(root_fd, rel)?;
        let dir_fd = p.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
        let st = fstatat_raw(dir_fd, &l, NATIVE_AT_SYMLINK_NOFOLLOW)?;
        if st.is_symlink() {
            return Err(EOPNOTSUPP);
        }
        (p, l)
    };

    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    let c_leaf = str_to_cstr(&leaf)?;
    loop {
        // SAFETY: `c_leaf` is NUL-terminated and `dir_fd` is a valid open directory FD.
        let rc = unsafe { fchmodat(dir_fd.as_raw_fd(), c_leaf.as_ptr(), perm as ModeT, 0) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// `utimensat` confined beneath `root_fd`.
pub fn utimens_beneath_root(
    root_fd: BorrowedFd<'_>,
    rel: &str,
    times: [HostTimeSpec; 2],
    follow_final: bool,
) -> Result<(), i32> {
    if rel.contains('\0') {
        return Err(EINVAL);
    }
    let raw = [to_raw_timespec(times[0]), to_raw_timespec(times[1])];
    let trimmed = rel.trim_start_matches('/');
    if trimmed.is_empty() || trimmed == "." {
        let c_dot = str_to_cstr(".")?;
        loop {
            // SAFETY: `c_dot` is NUL-terminated, `raw` has 2 valid `RawTimespec`s, `root_fd` is valid.
            let rc = unsafe { utimensat(root_fd.as_raw_fd(), c_dot.as_ptr(), raw.as_ptr(), 0) };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
    }

    let (parent_opt, leaf_opt) = if follow_final {
        resolve_follow_to_parent_and_leaf(root_fd, rel)?
    } else {
        let (p, l) = resolve_parent_and_leaf(root_fd, rel)?;
        (p, Some(l))
    };
    let dir_fd = parent_opt.as_ref().map(|f| f.as_fd()).unwrap_or(root_fd);
    let (leaf, native_flags) = match leaf_opt {
        Some(l) => (l, NATIVE_AT_SYMLINK_NOFOLLOW),
        None => (".".to_string(), 0),
    };
    let c_leaf = str_to_cstr(&leaf)?;
    loop {
        // SAFETY: `c_leaf` is NUL-terminated, `raw` has 2 valid `RawTimespec`s, `dir_fd` is valid.
        let rc = unsafe {
            utimensat(
                dir_fd.as_raw_fd(),
                c_leaf.as_ptr(),
                raw.as_ptr(),
                native_flags,
            )
        };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Truncate a file strictly confined beneath `root_fd` by opening it `O_WRONLY`
/// via [`open_beneath_root`] and calling `ftruncate` on the opened FD.
pub fn truncate_beneath_root(root_fd: BorrowedFd<'_>, rel: &str, len: u64) -> Result<(), i32> {
    let fd = open_beneath_root(root_fd, rel, O_WRONLY | O_CLOEXEC, 0, false)?;
    let len_i64 = i64::try_from(len).map_err(|_| EINVAL)?;
    loop {
        // SAFETY: `fd` is an owned writable file descriptor.
        let rc = unsafe { ftruncate(fd.as_raw_fd(), len_i64) };
        if rc == 0 {
            return Ok(());
        }
        let err = last_errno();
        if err == EINTR {
            continue;
        }
        return Err(err);
    }
}

/// Read directory entries strictly confined beneath `root_fd` via
/// [`open_beneath_root`] (`O_RDONLY | O_DIRECTORY | O_CLOEXEC`) + `fdopendir`/`readdir`.
///
/// Omits `.` and `..` entries (matching `std::fs::read_dir`).
pub fn readdir_beneath_root(
    root_fd: BorrowedFd<'_>,
    rel: &str,
) -> Result<Vec<HostDirEntry>, i32> {
    let dir_fd = open_beneath_root(root_fd, rel, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0, false)?;
    // Linux `IS_DEADDIR` semantics: an unlinked open directory FD (`st_nlink == 0`)
    // must fail with `ENOENT` rather than returning an empty listing.
    if fstat_fd(dir_fd.as_fd())?.nlink == 0 {
        return Err(ENOENT);
    }
    let raw_fd = dir_fd.into_raw_fd();
    // SAFETY: `raw_fd` is an owned open directory descriptor transferred to `fdopendir`.
    let dirp = unsafe { fdopendir(raw_fd) };
    if dirp.is_null() {
        let err = last_errno();
        // SAFETY: `fdopendir` failed, so we still own `raw_fd` and must close it.
        unsafe {
            close(raw_fd);
        }
        return Err(if err == 0 { EBADF } else { err });
    }

    let mut out = Vec::new();
    let mut read_err: Option<i32> = None;
    loop {
        clear_errno();
        // SAFETY: `dirp` is a valid non-null `DIR *` returned by `fdopendir`.
        let ent = unsafe { readdir(dirp) };
        if ent.is_null() {
            let err = last_errno();
            if err != 0 {
                read_err = Some(err);
            }
            break;
        }
        // SAFETY: `ent` is a valid pointer to a `RawDirent` owned by `dirp` until the next `readdir`/`closedir`.
        let (ino, dtype, name) = unsafe {
            let e = &*ent;
            let c_name = CStr::from_ptr(e.d_name.as_ptr());
            (e.d_ino, e.d_type, c_name.to_string_lossy().into_owned())
        };
        if name == "." || name == ".." {
            continue;
        }
        out.push(HostDirEntry { ino, dtype, name });
    }

    // SAFETY: `dirp` is a valid `DIR *` returned by `fdopendir`; `closedir` also closes `raw_fd`.
    unsafe {
        closedir(dirp);
    }

    if let Some(err) = read_err {
        return Err(err);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::{self, File};
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TempDir(PathBuf);
    impl TempDir {
        fn new(tag: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let p = std::env::temp_dir().join(format!(
                "hc_sys_fs_{tag}_{}_{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn open_beneath_root_confines_symlinks_and_handles_dangling_excl() {
        let tmp = TempDir::new("confine");
        let root = tmp.0.join("root");
        let secret = tmp.0.join("secret.txt");
        fs::create_dir_all(root.join("sub")).unwrap();
        fs::write(&secret, b"OUTSIDE").unwrap();
        fs::write(root.join("inside.txt"), b"INSIDE").unwrap();
        std::os::unix::fs::symlink("/inside.txt", root.join("abs_in")).unwrap();
        std::os::unix::fs::symlink("../secret.txt", root.join("esc_rel")).unwrap();
        std::os::unix::fs::symlink(&secret, root.join("esc_abs")).unwrap();
        std::os::unix::fs::symlink("does_not_exist", root.join("dangling")).unwrap();

        let anchor = open_dir_anchor(&root).unwrap();

        // Both primary and fallback paths must confine identically!
        for use_fallback in [false, true] {
            let open_fn = |rel: &str, flags: i32, mode: u32, no_sym: bool| {
                if use_fallback {
                    open_beneath_root_fallback(anchor.as_fd(), rel, flags, mode, no_sym)
                } else {
                    open_beneath_root(anchor.as_fd(), rel, flags, mode, no_sym)
                }
            };

            // Absolute symlink inside root resolves inside root!
            let fd = open_fn("abs_in", O_RDONLY, 0, false).unwrap();
            let mut s = String::new();
            File::from(fd).read_to_string(&mut s).unwrap();
            assert_eq!(s, "INSIDE");

            // Relative `..` and absolute escape symlinks stay confined inside root (ENOENT)!
            assert_eq!(open_fn("esc_rel", O_RDONLY, 0, false).unwrap_err(), ENOENT);
            assert_eq!(open_fn("esc_abs", O_RDONLY, 0, false).unwrap_err(), ENOENT);
            assert_eq!(
                open_fn("../../../../etc/passwd", O_RDONLY, 0, false).unwrap_err(),
                ENOENT
            );

            // CRITICAL sign-off invariant: O_CREAT | O_EXCL on a dangling symlink returns EEXIST
            // (not ELOOP!), while `no_symlinks == true` (`RESOLVE_NO_SYMLINKS`) rejects following
            // symlinks with ELOOP on `O_RDONLY` and `O_RDWR | O_CREAT`.
            assert_eq!(
                open_fn("dangling", O_RDWR | O_CREAT | O_EXCL, 0o644, false).unwrap_err(),
                EEXIST
            );
            assert_eq!(
                open_fn("abs_in", O_RDONLY, 0, true).unwrap_err(),
                ELOOP
            );
            assert_eq!(
                open_fn("dangling", O_RDWR | O_CREAT, 0o644, true).unwrap_err(),
                ELOOP
            );
        }
    }

    #[test]
    fn dirfd_metadata_and_mutations_work_end_to_end() {
        let tmp = TempDir::new("ops");
        let root = tmp.0.join("root");
        fs::create_dir_all(&root).unwrap();
        let anchor = open_dir_anchor(&root).unwrap();

        mkdir_beneath_root(anchor.as_fd(), "d", 0o755).unwrap();
        let fd = open_beneath_root(anchor.as_fd(), "d/f.txt", O_RDWR | O_CREAT | O_EXCL, 0o640, false).unwrap();
        {
            use std::io::Write;
            let mut f = File::from(fd);
            f.write_all(b"hello world").unwrap();
        }
        let st = stat_beneath_root(anchor.as_fd(), "d/f.txt", true).unwrap();
        assert!(st.is_file());
        assert_eq!(st.size, 11);

        truncate_beneath_root(anchor.as_fd(), "d/f.txt", 5).unwrap();
        assert_eq!(stat_beneath_root(anchor.as_fd(), "d/f.txt", true).unwrap().size, 5);

        chmod_beneath_root(anchor.as_fd(), "d/f.txt", 0o600, true).unwrap();
        assert_eq!(
            stat_beneath_root(anchor.as_fd(), "d/f.txt", true)
                .unwrap()
                .permissions_mode(),
            0o600
        );

        symlink_beneath_root(anchor.as_fd(), "f.txt", "d/sym").unwrap();
        assert_eq!(readlink_beneath_root(anchor.as_fd(), "d/sym").unwrap(), "f.txt");
        assert!(stat_beneath_root(anchor.as_fd(), "d/sym", false).unwrap().is_symlink());
        assert!(stat_beneath_root(anchor.as_fd(), "d/sym", true).unwrap().is_file());

        link_beneath_root(anchor.as_fd(), "d/f.txt", anchor.as_fd(), "d/hard", false).unwrap();
        rename_beneath_root(anchor.as_fd(), "d/hard", anchor.as_fd(), "d/moved", RENAME_NOREPLACE).unwrap();

        utimens_beneath_root(
            anchor.as_fd(),
            "d/moved",
            [
                HostTimeSpec::Exact { sec: 1_700_000_000, nsec: 0 },
                HostTimeSpec::Exact { sec: 1_700_000_123, nsec: 0 },
            ],
            true,
        )
        .unwrap();
        assert_eq!(
            stat_beneath_root(anchor.as_fd(), "d/moved", true).unwrap().mtime_sec,
            1_700_000_123
        );

        let ents = readdir_beneath_root(anchor.as_fd(), "d").unwrap();
        let mut names: Vec<String> = ents.into_iter().map(|e| e.name).collect();
        names.sort();
        assert_eq!(names, vec!["f.txt", "moved", "sym"]);

        unlink_beneath_root(anchor.as_fd(), "d/sym", 0).unwrap();
        unlink_beneath_root(anchor.as_fd(), "d/moved", 0).unwrap();
        unlink_beneath_root(anchor.as_fd(), "d/f.txt", 0).unwrap();
        unlink_beneath_root(anchor.as_fd(), "d", AT_REMOVEDIR).unwrap();
        assert_eq!(stat_beneath_root(anchor.as_fd(), "d", false).unwrap_err(), ENOENT);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_dir_anchor_supports_execute_only_0111_dir() {
        let tmp = TempDir::new("xonly");
        let xdir = tmp.0.join("xonly");
        fs::create_dir_all(&xdir).unwrap();
        fs::write(xdir.join("probe.txt"), b"ok").unwrap();
        fs::set_permissions(&xdir, fs::Permissions::from_mode(0o111)).unwrap();

        let anchor = open_dir_anchor(&xdir).expect("O_PATH anchor must succeed on 0o111 dir");
        let fd = open_beneath_root(anchor.as_fd(), "probe.txt", O_RDONLY, 0, false).unwrap();
        let mut s = String::new();
        File::from(fd).read_to_string(&mut s).unwrap();
        assert_eq!(s, "ok");

        fs::set_permissions(&xdir, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn readdir_beneath_root_returns_enoent_on_unlinked_directory() {
        let tmp = TempDir::new("dead_dir");
        let sub = tmp.0.join("victim");
        fs::create_dir(&sub).unwrap();
        let sub_anchor = open_dir_anchor(&sub).unwrap();
        assert!(readdir_beneath_root(sub_anchor.as_fd(), "").unwrap().is_empty());

        fs::remove_dir(&sub).unwrap();
        assert_eq!(
            readdir_beneath_root(sub_anchor.as_fd(), "").unwrap_err(),
            ENOENT
        );
    }
}
