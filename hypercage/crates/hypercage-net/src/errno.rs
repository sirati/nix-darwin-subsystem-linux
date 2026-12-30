//! Linux ABI errno constants (positive values; negated on syscall return).
//!
//! Matches `hypercage-abi::errno` and Linux `asm-generic/errno*.h` so both
//! Linux (`/dev/kvm` HyperCage) and macOS (`Hypervisor.framework` HyperLinux)
//! observe identical Linux guest error codes.

use std::io;

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const EBADF: i32 = 9;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const ENODEV: i32 = 19;
pub const EINVAL: i32 = 22;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const EPIPE: i32 = 32;
pub const ENOSYS: i32 = 38;
pub const ENOTSOCK: i32 = 88;
pub const EDESTADDRREQ: i32 = 89;
pub const EMSGSIZE: i32 = 90;
pub const ENOPROTOOPT: i32 = 92;
pub const EPROTONOSUPPORT: i32 = 93;
pub const EOPNOTSUPP: i32 = 95;
pub const EAFNOSUPPORT: i32 = 97;
pub const EADDRINUSE: i32 = 98;
pub const EADDRNOTAVAIL: i32 = 99;
pub const ENETDOWN: i32 = 100;
pub const ENETUNREACH: i32 = 101;
pub const ECONNABORTED: i32 = 103;
pub const ECONNRESET: i32 = 104;
pub const EISCONN: i32 = 106;
pub const ENOTCONN: i32 = 107;
pub const ESHUTDOWN: i32 = 108;
pub const ETIMEDOUT: i32 = 110;
pub const ECONNREFUSED: i32 = 111;
pub const EHOSTUNREACH: i32 = 113;

/// Convert a positive Linux errno into a negative Linux syscall return value.
#[inline]
pub const fn neg(err: i32) -> i64 {
    -(err as i64)
}

/// Map a `std::io::Error` into a positive Linux ABI errno.
///
/// Uses `io::ErrorKind` first on non-Linux hosts (such as macOS/Darwin) so BSD
/// errno numbers are translated to Linux ABI values rather than leaked raw.
pub fn from_io_error(err: &io::Error) -> i32 {
    #[cfg(target_os = "linux")]
    if let Some(code) = err.raw_os_error() {
        return code;
    }

    match err.kind() {
        io::ErrorKind::NotFound => ENOENT,
        io::ErrorKind::PermissionDenied => EACCES,
        io::ErrorKind::ConnectionRefused => ECONNREFUSED,
        io::ErrorKind::ConnectionReset => ECONNRESET,
        io::ErrorKind::ConnectionAborted => ECONNABORTED,
        io::ErrorKind::NotConnected => ENOTCONN,
        io::ErrorKind::AddrInUse => EADDRINUSE,
        io::ErrorKind::AddrNotAvailable => EADDRNOTAVAIL,
        io::ErrorKind::BrokenPipe => EPIPE,
        io::ErrorKind::AlreadyExists => EEXIST,
        io::ErrorKind::WouldBlock => EAGAIN,
        io::ErrorKind::InvalidInput => EINVAL,
        io::ErrorKind::TimedOut => ETIMEDOUT,
        io::ErrorKind::Interrupted => EINTR,
        io::ErrorKind::Unsupported => ENOSYS,
        _ => EIO,
    }
}
