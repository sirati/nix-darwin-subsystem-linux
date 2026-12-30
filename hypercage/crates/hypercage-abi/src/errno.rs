//! Linux x86_64 errno constants (positive values; negated on syscall return).

pub const EPERM: i32 = 1;
pub const ENOENT: i32 = 2;
pub const ESRCH: i32 = 3;
pub const EINTR: i32 = 4;
pub const EIO: i32 = 5;
pub const ENXIO: i32 = 6;
pub const E2BIG: i32 = 7;
pub const ENOEXEC: i32 = 8;
pub const EBADF: i32 = 9;
pub const ECHILD: i32 = 10;
pub const EAGAIN: i32 = 11;
pub const ENOMEM: i32 = 12;
pub const EACCES: i32 = 13;
pub const EFAULT: i32 = 14;
pub const EBUSY: i32 = 16;
pub const EEXIST: i32 = 17;
pub const EXDEV: i32 = 18;
pub const ENODEV: i32 = 19;
pub const ENOTDIR: i32 = 20;
pub const EISDIR: i32 = 21;
pub const EINVAL: i32 = 22;
pub const ENFILE: i32 = 23;
pub const EMFILE: i32 = 24;
pub const ENOTTY: i32 = 25;
pub const ETXTBSY: i32 = 26;
pub const EFBIG: i32 = 27;
pub const ENOSPC: i32 = 28;
pub const ESPIPE: i32 = 29;
pub const EROFS: i32 = 30;
pub const EPIPE: i32 = 32;
pub const ERANGE: i32 = 34;
pub const EDEADLK: i32 = 35;
pub const ENAMETOOLONG: i32 = 36;
pub const ENOSYS: i32 = 38;
pub const ENOTEMPTY: i32 = 39;
pub const ELOOP: i32 = 40;
pub const ENOMSG: i32 = 42;
pub const EIDRM: i32 = 43;
pub const ENODATA: i32 = 61;
pub const ETIME: i32 = 62;
pub const EPROTO: i32 = 71;
pub const EOVERFLOW: i32 = 75;
pub const EBADFD: i32 = 77;
pub const ENOTSOCK: i32 = 88;
pub const EDESTADDRREQ: i32 = 89;
pub const EMSGSIZE: i32 = 90;
pub const ENOPROTOOPT: i32 = 92;
pub const EPROTONOSUPPORT: i32 = 93;
pub const ESOCKTNOSUPPORT: i32 = 94;
pub const EOPNOTSUPP: i32 = 95;
pub const EAFNOSUPPORT: i32 = 97;
pub const EADDRINUSE: i32 = 98;
pub const EADDRNOTAVAIL: i32 = 99;
pub const ENETDOWN: i32 = 100;
pub const ENETUNREACH: i32 = 101;
pub const ECONNABORTED: i32 = 103;
pub const ECONNRESET: i32 = 104;
pub const ENOBUFS: i32 = 105;
pub const EISCONN: i32 = 106;
pub const ENOTCONN: i32 = 107;
pub const ESHUTDOWN: i32 = 108;
pub const ETIMEDOUT: i32 = 110;
pub const ECONNREFUSED: i32 = 111;
pub const ESTALE: i32 = 116;
pub const ECANCELED: i32 = 125;
pub const ENOKEY: i32 = 126;
pub const EKEYEXPIRED: i32 = 127;
pub const EKEYREVOKED: i32 = 128;

/// Convert a positive Linux errno into a negative 64-bit syscall return value.
#[inline]
pub const fn neg(err: i32) -> i64 {
    -(err as i64)
}

/// Translate a host OS errno number to the corresponding Linux errno number.
#[inline]
pub const fn host_errno_to_linux(code: i32) -> i32 {
    #[cfg(target_os = "macos")]
    {
        match code {
            11 => EDEADLK,
            35 => EAGAIN,
            36 => 115, // EINPROGRESS
            37 => 114, // EALREADY
            38 => ENOTSOCK,
            39 => EDESTADDRREQ,
            40 => EMSGSIZE,
            41 => 91,  // EPROTOTYPE
            42 => ENOPROTOOPT,
            43 => EPROTONOSUPPORT,
            44 => ESOCKTNOSUPPORT,
            45 | 102 => EOPNOTSUPP,
            46 => 96,  // EPFNOSUPPORT
            47 => EAFNOSUPPORT,
            48 => EADDRINUSE,
            49 => EADDRNOTAVAIL,
            50 => ENETDOWN,
            51 => ENETUNREACH,
            52 => 102, // ENETRESET
            53 => ECONNABORTED,
            54 => ECONNRESET,
            55 => ENOBUFS,
            56 => EISCONN,
            57 => ENOTCONN,
            58 => ESHUTDOWN,
            60 => ETIMEDOUT,
            61 => ECONNREFUSED,
            62 => ELOOP,
            63 => ENAMETOOLONG,
            64 => 112, // EHOSTDOWN
            65 => 113, // EHOSTUNREACH
            66 => ENOTEMPTY,
            70 => ESTALE,
            78 => ENOSYS,
            84 => EOVERFLOW,
            89 => ECANCELED,
            90 => EIDRM,
            91 => ENOMSG,
            93 => ENODATA,
            100 => EPROTO,
            other => other,
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        code
    }
}

/// Map a `std::io::Error` into a positive Linux errno.
pub fn from_io_error(err: &std::io::Error) -> i32 {
    if let Some(code) = err.raw_os_error() {
        return host_errno_to_linux(code);
    }
    match err.kind() {
        std::io::ErrorKind::NotFound => ENOENT,
        std::io::ErrorKind::PermissionDenied => EACCES,
        std::io::ErrorKind::AlreadyExists => EEXIST,
        std::io::ErrorKind::InvalidInput => EINVAL,
        std::io::ErrorKind::BrokenPipe => EPIPE,
        std::io::ErrorKind::WouldBlock => EAGAIN,
        std::io::ErrorKind::Interrupted => EINTR,
        std::io::ErrorKind::Unsupported => ENOSYS,
        _ => EIO,
    }
}
