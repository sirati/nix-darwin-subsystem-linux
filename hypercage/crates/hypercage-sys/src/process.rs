#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Audited POSIX process, pipe, poll, clock, file-lock, `memfd`, FIFO, and
//! `AF_UNIX` ancillary-data (`SCM_RIGHTS` / `SCM_CREDENTIALS` / `SO_PEERCRED`)
//! OS wrappers shared across `hypercage-kvm`, `hypercage-hvf`,
//! `hypercage-host-security`, and `hypercage`.

use std::ffi::CString;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const EINTR: i32 = 4;
const EBADF: i32 = 9;
const ECHILD: i32 = 10;
const EAGAIN: i32 = 11;
const EINVAL: i32 = 22;
const EPIPE: i32 = 32;
const ESRCH: i32 = 3;
/// Linux `SCM_MAX_FD` cap on `SCM_RIGHTS` file descriptors per message.
const SCM_MAX_FD: usize = 253;

const POLLIN: i16 = 0x0001;
const POLLERR: i16 = 0x0008;
const POLLHUP: i16 = 0x0010;
const WNOHANG: i32 = 1;
const CLOCK_REALTIME: i32 = 0;
#[cfg(target_os = "linux")]
const CLOCK_MONOTONIC: i32 = 1;
#[cfg(target_os = "linux")]
const CLOCK_PROCESS_CPUTIME_ID: i32 = 2;
#[cfg(target_os = "linux")]
const CLOCK_THREAD_CPUTIME_ID: i32 = 3;
#[cfg(target_os = "macos")]
const CLOCK_MONOTONIC: i32 = 6;

#[cfg(target_os = "linux")]
const O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "linux")]
const O_CLOEXEC: i32 = 0o2000000;

#[cfg(target_os = "macos")]
const O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "macos")]
const F_GETFL: i32 = 3;
#[cfg(target_os = "macos")]
const F_SETFL: i32 = 4;
#[cfg(target_os = "macos")]
const F_SETFD: i32 = 2;
#[cfg(target_os = "macos")]
const FD_CLOEXEC: i32 = 1;

#[cfg(target_os = "linux")]
const SOL_SOCKET: i32 = 1;
#[cfg(target_os = "linux")]
const SO_PASSCRED: i32 = 16;
#[cfg(target_os = "linux")]
const SO_PEERCRED: i32 = 17;
#[cfg(target_os = "linux")]
const SCM_RIGHTS: i32 = 1;
#[cfg(target_os = "linux")]
const SCM_CREDENTIALS: i32 = 2;
#[cfg(target_os = "linux")]
const MSG_PEEK: i32 = 0x02;
#[cfg(target_os = "linux")]
const MSG_CTRUNC: i32 = 0x08;
#[cfg(target_os = "linux")]
const MSG_TRUNC: i32 = 0x20;
#[cfg(target_os = "linux")]
const MSG_DONTWAIT: i32 = 0x40;
#[cfg(target_os = "linux")]
const MSG_NOSIGNAL: i32 = 0x4000;
#[cfg(target_os = "linux")]
const MSG_CMSG_CLOEXEC: i32 = 0x4000_0000;

#[cfg(target_os = "macos")]
const SOL_SOCKET: i32 = 0xFFFF;
#[cfg(target_os = "macos")]
const SOL_LOCAL: i32 = 0;
#[cfg(target_os = "macos")]
const LOCAL_PEERPID: i32 = 0x002;
#[cfg(target_os = "macos")]
const SCM_RIGHTS: i32 = 1;
#[cfg(target_os = "macos")]
const MSG_PEEK: i32 = 0x02;
#[cfg(target_os = "macos")]
const MSG_TRUNC: i32 = 0x10;
#[cfg(target_os = "macos")]
const MSG_CTRUNC: i32 = 0x20;
#[cfg(target_os = "macos")]
const MSG_DONTWAIT: i32 = 0x80;

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_GETTID: i64 = 186;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_GETTID: i64 = 178;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_MEMFD_CREATE: i64 = 319;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_MEMFD_CREATE: i64 = 279;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const SYS_MKNODAT: i64 = 259;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const SYS_MKNODAT: i64 = 33;
#[cfg(target_os = "linux")]
const MFD_CLOEXEC: u32 = 0x0001;
#[cfg(target_os = "linux")]
const AT_FDCWD: i32 = -100;
#[cfg(target_os = "linux")]
const S_IFIFO: u32 = 0o010000;

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct RawTimespec {
    tv_sec: i64,
    tv_nsec: i64,
}

#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct IoVec {
    iov_base: *mut u8,
    iov_len: usize,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: usize,
    msg_control: *mut u8,
    msg_controllen: usize,
    msg_flags: i32,
    _pad1: i32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct MsgHdr {
    msg_name: *mut u8,
    msg_namelen: u32,
    _pad0: u32,
    msg_iov: *mut IoVec,
    msg_iovlen: i32,
    _pad1: u32,
    msg_control: *mut u8,
    msg_controllen: u32,
    msg_flags: i32,
}

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct NativeFlock {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: i32,
}

#[cfg(target_os = "macos")]
#[repr(C)]
#[derive(Debug, Default, Clone, Copy)]
struct NativeFlock {
    l_start: i64,
    l_len: i64,
    l_pid: i32,
    l_type: i16,
    l_whence: i16,
}

/// Platform-neutral POSIX byte-range lock descriptor.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RawPosixFlock {
    pub l_type: i16,
    pub l_whence: i16,
    pub l_start: i64,
    pub l_len: i64,
    pub l_pid: i32,
}

extern "C" {
    fn geteuid() -> u32;
    fn getegid() -> u32;
    fn fcntl(fd: i32, cmd: i32, ...) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
    fn lseek(fd: i32, offset: i64, whence: i32) -> i64;
    fn clock_gettime(clk_id: i32, tp: *mut RawTimespec) -> i32;
    fn fork() -> i32;
    fn kill(pid: i32, sig: i32) -> i32;
    fn read(fd: i32, buf: *mut core::ffi::c_void, count: usize) -> isize;
    fn write(fd: i32, buf: *const core::ffi::c_void, count: usize) -> isize;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn waitpid(pid: i32, wstatus: *mut i32, options: i32) -> i32;
    fn sendmsg(sockfd: i32, msg: *const MsgHdr, flags: i32) -> isize;
    fn recvmsg(sockfd: i32, msg: *mut MsgHdr, flags: i32) -> isize;
    fn setsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *const u8,
        optlen: u32,
    ) -> i32;
    fn getsockopt(
        sockfd: i32,
        level: i32,
        optname: i32,
        optval: *mut u8,
        optlen: *mut u32,
    ) -> i32;
    fn _exit(status: i32) -> !;
    #[cfg(target_os = "linux")]
    fn ioctl(fd: i32, request: u64, ...) -> i32;
    #[cfg(target_os = "linux")]
    fn pipe2(fds: *mut i32, flags: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn socketpair(domain: i32, ty: i32, protocol: i32, sv: *mut i32) -> i32;
    #[cfg(target_os = "linux")]
    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
    #[cfg(target_os = "linux")]
    fn syscall(number: i64, ...) -> i64;
    #[cfg(target_os = "linux")]
    fn __errno_location() -> *mut i32;
    #[cfg(target_os = "macos")]
    fn pipe(fds: *mut i32) -> i32;
    #[cfg(target_os = "macos")]
    fn mkfifo(path: *const i8, mode: u16) -> i32;
    #[cfg(target_os = "macos")]
    fn getpeereid(sockfd: i32, euid: *mut u32, egid: *mut u32) -> i32;
    #[cfg(target_os = "macos")]
    fn __error() -> *mut i32;
}

#[cfg(target_os = "macos")]
pub(crate) fn darwin_errno_to_linux(e: i32) -> i32 {
    match e {
        11 => 35,  // Darwin EDEADLK -> Linux EDEADLK
        35 => 11,  // Darwin EAGAIN/EWOULDBLOCK -> Linux EAGAIN
        36 => 115, // EINPROGRESS
        37 => 114, // EALREADY
        38 => 88,  // ENOTSOCK
        39 => 89,  // EDESTADDRREQ
        40 => 90,  // EMSGSIZE
        41 => 91,  // EPROTOTYPE
        42 => 92,  // ENOPROTOOPT
        43 => 93,  // EPROTONOSUPPORT
        44 => 94,  // ESOCKTNOSUPPORT
        45 | 102 => 95, // ENOTSUP / EOPNOTSUPP
        46 => 96,  // EPFNOSUPPORT
        47 => 97,  // EAFNOSUPPORT
        48 => 98,  // EADDRINUSE
        49 => 99,  // EADDRNOTAVAIL
        50 => 100, // ENETDOWN
        51 => 101, // ENETUNREACH
        52 => 102, // ENETRESET
        53 => 103, // ECONNABORTED
        54 => 104, // ECONNRESET
        55 => 105, // ENOBUFS
        56 => 106, // EISCONN
        57 => 107, // ENOTCONN
        58 => 108, // ESHUTDOWN
        60 => 110, // ETIMEDOUT
        61 => 111, // ECONNREFUSED
        62 => 40,  // ELOOP
        63 => 36,  // ENAMETOOLONG
        64 => 112, // EHOSTDOWN
        65 => 113, // EHOSTUNREACH
        66 => 39,  // ENOTEMPTY
        78 => 38,  // ENOSYS
        84 => 75,  // EOVERFLOW
        89 => 125, // ECANCELED
        93 => 61,  // ENOATTR -> ENODATA
        other => other,
    }
}

fn last_errno() -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `__errno_location` returns a valid thread-local errno pointer on Linux.
        unsafe { *__errno_location() }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `__error` returns a valid thread-local errno pointer on macOS.
        let raw = unsafe { *__error() };
        darwin_errno_to_linux(raw)
    }
}

#[cfg(target_os = "macos")]
fn linux_sig_to_native(sig: i32) -> i32 {
    match sig {
        7 => 10,  // SIGBUS
        10 => 30, // SIGUSR1
        12 => 31, // SIGUSR2
        17 => 20, // SIGCHLD
        18 => 19, // SIGCONT
        19 => 17, // SIGSTOP
        20 => 18, // SIGTSTP
        23 => 16, // SIGURG
        29 => 23, // SIGIO
        31 => 12, // SIGSYS
        other => other,
    }
}

#[cfg(target_os = "macos")]
fn native_sig_to_linux(sig: i32) -> i32 {
    match sig {
        10 => 7,  // SIGBUS
        12 => 31, // SIGSYS
        16 => 23, // SIGURG
        17 => 19, // SIGSTOP
        18 => 20, // SIGTSTP
        19 => 18, // SIGCONT
        20 => 17, // SIGCHLD
        23 => 29, // SIGIO
        30 => 10, // SIGUSR1
        31 => 12, // SIGUSR2
        other => other,
    }
}

/// Deliver a Linux signal number to a host child process (`kill(2)`), translating
/// Linux signal numbers to native macOS signal numbers on Darwin.
pub fn kill_host_process(host_pid: i32, linux_sig: i32) -> Result<(), i32> {
    if host_pid <= 0 || linux_sig < 0 || linux_sig > 64 {
        return Err(EINVAL);
    }
    #[cfg(target_os = "linux")]
    let native_sig = linux_sig;
    #[cfg(target_os = "macos")]
    let native_sig = linux_sig_to_native(linux_sig);
    // SAFETY: `host_pid > 0` and `native_sig` is a valid POSIX signal number (or 0 probe).
    let rc = unsafe { kill(host_pid, native_sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(last_errno())
    }
}

/// Non-blocking `waitpid(host_pid, &status, WNOHANG)` returning a Linux-normalized
/// `wstatus` if the child exited or was terminated by a signal.
pub fn waitpid_status_nonblocking(host_pid: i32) -> Option<i32> {
    if host_pid <= 0 {
        return None;
    }
    let mut wstatus = 0i32;
    // SAFETY: `wstatus` is a valid writable `i32` passed to `waitpid` with `WNOHANG`.
    let rc = unsafe { waitpid(host_pid, &mut wstatus as *mut i32, WNOHANG) };
    if rc <= 0 {
        return None;
    }
    #[cfg(target_os = "macos")]
    {
        let sig = wstatus & 0x7F;
        if sig != 0 && sig != 0x7F {
            let lsig = native_sig_to_linux(sig);
            return Some((wstatus & !0x7F) | (lsig & 0x7F));
        }
    }
    Some(wstatus)
}

fn create_pipe_owned(nonblocking: bool) -> Result<(OwnedFd, OwnedFd), i32> {
    let mut fds = [-1i32; 2];
    #[cfg(target_os = "linux")]
    {
        let flags = O_CLOEXEC | if nonblocking { O_NONBLOCK } else { 0 };
        // SAFETY: `fds` is a valid 2-element `i32` array passed to `pipe2`.
        let rc = unsafe { pipe2(fds.as_mut_ptr(), flags) };
        if rc < 0 {
            return Err(last_errno());
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `fds` is a valid 2-element `i32` array passed to `pipe`.
        let rc = unsafe { pipe(fds.as_mut_ptr()) };
        if rc < 0 {
            return Err(last_errno());
        }
    }
    // SAFETY: `fds[0]` and `fds[1]` are freshly allocated distinct pipe descriptors.
    let r = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    // SAFETY: `fds[1]` is freshly allocated and distinct from `fds[0]`.
    let w = unsafe { OwnedFd::from_raw_fd(fds[1]) };

    #[cfg(target_os = "macos")]
    {
        for fd in [&r, &w] {
            // SAFETY: `fd` is a valid open descriptor owned by this function.
            let rc1 = unsafe { fcntl(fd.as_raw_fd(), F_SETFD, FD_CLOEXEC) };
            if rc1 < 0 {
                return Err(last_errno());
            }
            if nonblocking {
                // SAFETY: `fd` is a valid open descriptor; `F_GETFL` takes no extra args.
                let cur = unsafe { fcntl(fd.as_raw_fd(), F_GETFL) };
                if cur < 0 {
                    return Err(last_errno());
                }
                // SAFETY: `fd` is valid and `cur | O_NONBLOCK` is a valid status flag mask.
                let rc2 = unsafe { fcntl(fd.as_raw_fd(), F_SETFL, cur | O_NONBLOCK) };
                if rc2 < 0 {
                    return Err(last_errno());
                }
            }
        }
    }
    Ok((r, w))
}

/// Read end of a parent-child exit-notification pipe, paired with bidirectional
/// nonblocking parent<->child signal pipes.
pub struct ChildStatusReader {
    fd: OwnedFd,
    sig_write_fd: OwnedFd,
    parent_sig_read_fd: OwnedFd,
    pub guest_pid: i32,
    pub host_pid: i32,
}

impl ChildStatusReader {
    pub fn raw_fd(&self) -> i32 {
        self.fd.as_raw_fd()
    }

    pub fn parent_sig_raw_fd(&self) -> i32 {
        self.parent_sig_read_fd.as_raw_fd()
    }

    /// Non-blocking drain of one signal sent by this child toward its parent
    /// (`(signum, si_code, si_pid, Option<si_value>)`).
    pub fn try_read_parent_signal(&self) -> Option<(u32, i32, i32, Option<u64>)> {
        let mut pkt = [0u8; 24];
        let n = loop {
            // SAFETY: `self.parent_sig_read_fd` is a valid nonblocking pipe read end and `pkt` is 24 bytes.
            let r = unsafe {
                read(
                    self.parent_sig_read_fd.as_raw_fd(),
                    pkt.as_mut_ptr().cast(),
                    pkt.len(),
                )
            };
            if r < 0 && last_errno() == EINTR {
                continue;
            }
            break r;
        };
        if n != 24 {
            return None;
        }
        let signum = u32::from_le_bytes(pkt[0..4].try_into().unwrap());
        let si_code = i32::from_le_bytes(pkt[4..8].try_into().unwrap());
        let si_pid = i32::from_le_bytes(pkt[8..12].try_into().unwrap());
        let has_val = u32::from_le_bytes(pkt[12..16].try_into().unwrap());
        let si_val = u64::from_le_bytes(pkt[16..24].try_into().unwrap());
        Some((
            signum,
            si_code,
            si_pid,
            if has_val != 0 { Some(si_val) } else { None },
        ))
    }

    /// Deliver POSIX signal `signum` to this forked child process over the
    /// nonblocking parent->child signal pipe (works under `--seccomp-vmm`).
    pub fn send_signal(&self, signum: u32) -> Result<(), i32> {
        let pkt = signum.to_le_bytes();
        loop {
            // SAFETY: `self.sig_write_fd` is a valid nonblocking pipe write end and `pkt` is 4 bytes.
            let n = unsafe {
                write(
                    self.sig_write_fd.as_raw_fd(),
                    pkt.as_ptr().cast(),
                    pkt.len(),
                )
            };
            if n == 4 {
                return Ok(());
            } else if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EPIPE {
                    return Err(ESRCH);
                } else if err == EAGAIN {
                    return Ok(());
                } else {
                    return Err(err);
                }
            } else {
                return Ok(());
            }
        }
    }

    /// Blocking wait for `(guest_pid, wstatus)` from this child.
    pub fn wait_status(&mut self) -> Result<(i32, i32), i32> {
        let mut pfd = PollFd {
            fd: self.fd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        loop {
            // SAFETY: `pfd` points to a single valid `PollFd` struct.
            let r = unsafe { poll(&mut pfd as *mut PollFd, 1, -1) };
            if r < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                return Err(err);
            }
            if r > 0 {
                break;
            }
        }
        read_status_packet(self.fd.as_raw_fd())
    }

    /// Non-blocking poll for `(guest_pid, wstatus)` (`WNOHANG`), using a single
    /// non-blocking `read()` without an extra `poll()` syscall.
    pub fn try_read_status(&mut self) -> Result<Option<(i32, i32)>, i32> {
        let mut pkt = [0u8; 8];
        let mut got = 0usize;
        while got < pkt.len() {
            // SAFETY: `self.fd` is a valid non-blocking pipe read end and `pkt[got..]` is writable.
            let n = unsafe {
                read(
                    self.fd.as_raw_fd(),
                    pkt.as_mut_ptr().add(got).cast(),
                    pkt.len() - got,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    if got == 0 {
                        return Ok(None);
                    }
                    let mut pfd = PollFd {
                        fd: self.fd.as_raw_fd(),
                        events: POLLIN,
                        revents: 0,
                    };
                    // SAFETY: `pfd` is a valid single `PollFd` waiting for the remaining bytes of an 8-byte atomic write.
                    let _ = unsafe { poll(&mut pfd as *mut PollFd, 1, 5) };
                    continue;
                }
                return Err(err);
            }
            if n == 0 {
                return Ok(Some((0, 9)));
            }
            got += n as usize;
        }
        let gpid = i32::from_le_bytes(pkt[0..4].try_into().unwrap());
        let wstatus = i32::from_le_bytes(pkt[4..8].try_into().unwrap());
        Ok(Some((gpid, wstatus)))
    }
}

/// Child-side write end of the child->parent signal delivery pipe.
pub struct ParentSignalSender {
    fd: OwnedFd,
}

impl ParentSignalSender {
    /// Deliver POSIX signal `signum` (with optional `siginfo` code/value) to the parent VM.
    pub fn send_signal(
        &self,
        signum: u32,
        si_code: i32,
        si_pid: i32,
        si_value: Option<u64>,
    ) -> Result<(), i32> {
        if signum == 0 {
            let mut pfd = PollFd {
                fd: self.fd.as_raw_fd(),
                events: 0,
                revents: 0,
            };
            let rc = loop {
                // SAFETY: `pfd` is a valid single `PollFd`.
                let r = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
                if r < 0 && last_errno() == EINTR {
                    continue;
                }
                break r;
            };
            if rc > 0 && (pfd.revents & (POLLERR | POLLHUP)) != 0 {
                return Err(ESRCH);
            }
            return Ok(());
        }
        let mut pkt = [0u8; 24];
        pkt[0..4].copy_from_slice(&signum.to_le_bytes());
        pkt[4..8].copy_from_slice(&si_code.to_le_bytes());
        pkt[8..12].copy_from_slice(&si_pid.to_le_bytes());
        pkt[12..16].copy_from_slice(&(u32::from(si_value.is_some())).to_le_bytes());
        pkt[16..24].copy_from_slice(&si_value.unwrap_or(0).to_le_bytes());
        loop {
            // SAFETY: `self.fd` is a valid nonblocking pipe write end and `pkt` is 24 bytes.
            let n = unsafe { write(self.fd.as_raw_fd(), pkt.as_ptr().cast(), pkt.len()) };
            if n == 24 {
                return Ok(());
            } else if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EPIPE {
                    return Err(ESRCH);
                } else if err == EAGAIN {
                    return Ok(());
                } else {
                    return Err(err);
                }
            } else {
                return Ok(());
            }
        }
    }
}

/// Error indicating the parent->child signal pipe closed or errored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignalPipeClosed;

/// Child-side read end of the parent->child signal delivery pipe.
pub struct ChildSignalReceiver {
    fd: OwnedFd,
}

impl ChildSignalReceiver {
    /// Arm kernel `O_ASYNC` + `F_SETSIG(SIGUSR2)` + `F_SETOWN(getpid())` on Linux so any
    /// parent signal write immediately delivers `SIGUSR2` to interrupt `KVM_RUN` without
    /// spawning a background polling thread for short-lived forked children.
    pub fn arm_async_sigusr2(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            const F_GETFL_L: i32 = 3;
            const F_SETFL_L: i32 = 4;
            const F_SETOWN_L: i32 = 8;
            const F_SETSIG_L: i32 = 10;
            const O_ASYNC_L: i32 = 0o20000;
            const SIGUSR2_L: i32 = 12;
            let raw = self.fd.as_raw_fd();
            let pid = std::process::id() as i32;
            // SAFETY: `raw` is our owned pipe read fd; scalar `fcntl` calls configure `SIGUSR2` delivery.
            unsafe {
                if fcntl(raw, F_SETOWN_L, pid) < 0 {
                    return false;
                }
                if fcntl(raw, F_SETSIG_L, SIGUSR2_L) < 0 {
                    return false;
                }
                let fl = fcntl(raw, F_GETFL_L);
                if fl < 0 {
                    return false;
                }
                fcntl(raw, F_SETFL_L, fl | O_ASYNC_L) == 0
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            false
        }
    }

    /// Clear `O_ASYNC` before handing this receiver off to a dedicated background thread.
    pub fn disarm_async_sigusr2(&self) {
        #[cfg(target_os = "linux")]
        {
            const F_GETFL_L: i32 = 3;
            const F_SETFL_L: i32 = 4;
            const O_ASYNC_L: i32 = 0o20000;
            let raw = self.fd.as_raw_fd();
            // SAFETY: `raw` is our owned pipe read fd.
            unsafe {
                let fl = fcntl(raw, F_GETFL_L);
                if fl >= 0 && (fl & O_ASYNC_L) != 0 {
                    let _ = fcntl(raw, F_SETFL_L, fl & !O_ASYNC_L);
                }
            }
        }
    }

    /// Non-blocking drain of one pending 4-byte signal word (zero `poll()` syscall).
    pub fn try_read_signal(&self) -> Result<Option<u32>, SignalPipeClosed> {
        let mut pkt = [0u8; 4];
        let mut got = 0usize;
        while got < pkt.len() {
            // SAFETY: `self.fd` is a valid nonblocking pipe read end and `pkt[got..]` is writable.
            let n = unsafe {
                read(
                    self.fd.as_raw_fd(),
                    pkt.as_mut_ptr().add(got).cast(),
                    pkt.len() - got,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == EINTR {
                    continue;
                }
                if err == EAGAIN {
                    return if got == 0 {
                        Ok(None)
                    } else {
                        Err(SignalPipeClosed)
                    };
                }
                return Err(SignalPipeClosed);
            }
            if n == 0 {
                return Err(SignalPipeClosed);
            }
            got += n as usize;
        }
        Ok(Some(u32::from_le_bytes(pkt)))
    }

    /// Block up to `timeout_ms` waiting for a parent-delivered signal.
    pub fn poll_signal(&self, timeout_ms: i32) -> Result<Option<u32>, SignalPipeClosed> {
        let mut pfd = PollFd {
            fd: self.fd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` is a valid `PollFd` entry.
        let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms) };
        if rc < 0 {
            if last_errno() == EINTR {
                return Ok(None);
            }
            return Err(SignalPipeClosed);
        }
        if rc == 0 {
            return Ok(None);
        }
        if (pfd.revents & POLLIN) != 0 {
            let mut pkt = [0u8; 4];
            let mut got = 0usize;
            while got < pkt.len() {
                // SAFETY: `self.fd` is valid and `pkt[got..]` is writable.
                let n = unsafe {
                    read(
                        self.fd.as_raw_fd(),
                        pkt.as_mut_ptr().add(got).cast(),
                        pkt.len() - got,
                    )
                };
                if n < 0 {
                    let err = last_errno();
                    if err == EINTR {
                        continue;
                    }
                    if err == EAGAIN {
                        return Ok(None);
                    }
                    return Err(SignalPipeClosed);
                }
                if n == 0 {
                    return Err(SignalPipeClosed);
                }
                got += n as usize;
            }
            return Ok(Some(u32::from_le_bytes(pkt)));
        }
        if (pfd.revents & (POLLHUP | POLLERR)) != 0 {
            return Err(SignalPipeClosed);
        }
        Ok(None)
    }
}

/// Write end of a parent-child exit-notification pipe (held by forked child).
pub struct ChildStatusWriter {
    fd: OwnedFd,
}

impl ChildStatusWriter {
    /// Notify parent immediately with `(guest_pid, wstatus)` and close the pipe
    /// before tearing down the child's VM.
    pub fn notify_exit_and_close(self, guest_pid: i32, wstatus: i32) {
        let mut pkt = [0u8; 8];
        pkt[0..4].copy_from_slice(&guest_pid.to_le_bytes());
        pkt[4..8].copy_from_slice(&wstatus.to_le_bytes());
        let mut written = 0usize;
        while written < pkt.len() {
            // SAFETY: `self.fd` is an open pipe write end and `pkt[written..]` is valid.
            let n = unsafe {
                write(
                    self.fd.as_raw_fd(),
                    pkt.as_ptr().add(written).cast(),
                    pkt.len() - written,
                )
            };
            if n < 0 {
                if last_errno() == EINTR {
                    continue;
                }
                break;
            }
            if n == 0 {
                break;
            }
            written += n as usize;
        }
        drop(self.fd);
    }
}

fn read_status_packet(fd: i32) -> Result<(i32, i32), i32> {
    let mut pkt = [0u8; 8];
    let mut got = 0usize;
    while got < pkt.len() {
        // SAFETY: `fd` is a valid pipe read end and `pkt[got..]` is writable.
        let n = unsafe { read(fd, pkt.as_mut_ptr().add(got).cast(), pkt.len() - got) };
        if n < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            if err == EAGAIN {
                let mut pfd = PollFd {
                    fd,
                    events: POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` is a valid single `PollFd` waiting for status bytes.
                let _ = unsafe { poll(&mut pfd as *mut PollFd, 1, 10) };
                continue;
            }
            return Err(err);
        }
        if n == 0 {
            return Ok((0, 9));
        }
        got += n as usize;
    }
    let gpid = i32::from_le_bytes(pkt[0..4].try_into().unwrap());
    let wstatus = i32::from_le_bytes(pkt[4..8].try_into().unwrap());
    Ok((gpid, wstatus))
}

/// Result of [`fork_child_process`].
pub enum ForkOutcome {
    Parent(ChildStatusReader),
    Child(ChildStatusWriter, ChildSignalReceiver, ParentSignalSender),
}

/// Fork a new isolated host process for a HyperCage child VM, returning a
/// zero-wait exit-notification pipe and bidirectional parent<->child signal pipes.
pub fn fork_child_process(guest_child_pid: i32) -> Result<ForkOutcome, i32> {
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();

    let (status_r, status_w) = create_pipe_owned(true)?;
    let (sig_r, sig_w) = create_pipe_owned(true)?;
    let (psig_r, psig_w) = create_pipe_owned(true)?;

    // SAFETY: `fork()` creates a new host process; the caller immediately discards
    // the parent's VM handle in the child, creates a fresh VM, and exits via
    // `exit_child_process_now(_exit)` without unwinding into parent frames.
    let pid = unsafe { fork() };
    if pid < 0 {
        return Err(last_errno());
    }

    if pid == 0 {
        drop(status_r);
        drop(sig_w);
        drop(psig_r);
        Ok(ForkOutcome::Child(
            ChildStatusWriter { fd: status_w },
            ChildSignalReceiver { fd: sig_r },
            ParentSignalSender { fd: psig_w },
        ))
    } else {
        drop(status_w);
        drop(sig_r);
        drop(psig_w);
        Ok(ForkOutcome::Parent(ChildStatusReader {
            fd: status_r,
            sig_write_fd: sig_w,
            parent_sig_read_fd: psig_r,
            guest_pid: guest_child_pid,
            host_pid: pid,
        }))
    }
}

/// Wait for any child in `children` to report its exit status.
pub fn wait_any_child(
    children: &mut [ChildStatusReader],
    nonblocking: bool,
) -> Result<Option<(usize, i32, i32)>, i32> {
    if children.is_empty() {
        return Err(ECHILD);
    }
    let mut pfds: Vec<PollFd> = children
        .iter()
        .map(|c| PollFd {
            fd: c.fd.as_raw_fd(),
            events: POLLIN,
            revents: 0,
        })
        .collect();
    let timeout = if nonblocking { 0 } else { -1 };
    loop {
        // SAFETY: `pfds` is a valid contiguous slice of `PollFd` entries.
        let rc = unsafe { poll(pfds.as_mut_ptr(), pfds.len() as u64, timeout) };
        if rc < 0 {
            let err = last_errno();
            if err == EINTR {
                continue;
            }
            return Err(err);
        }
        if rc == 0 {
            return Ok(None);
        }
        for (idx, pfd) in pfds.iter().enumerate() {
            if (pfd.revents & (POLLIN | POLLHUP | POLLERR)) != 0 {
                let (gpid, wstatus) = read_status_packet(children[idx].fd.as_raw_fd())?;
                let actual_gpid = if gpid == 0 {
                    children[idx].guest_pid
                } else {
                    gpid
                };
                return Ok(Some((idx, actual_gpid, wstatus)));
            }
        }
    }
}

/// Opportunistically reap ONLY the specific host child PIDs spawned by this VM (`WNOHANG`).
pub fn reap_host_pids_nonblocking(host_pids: &mut Vec<i32>) {
    host_pids.retain(|&pid| {
        if pid <= 0 {
            return false;
        }
        let mut status = 0i32;
        // SAFETY: `waitpid(pid, &mut status, WNOHANG)` is non-blocking and targets only `pid`.
        let rc = unsafe { waitpid(pid, &mut status as *mut i32, WNOHANG) };
        if rc > 0 {
            false
        } else if rc < 0 {
            last_errno() != ECHILD
        } else {
            true
        }
    });
}

/// Terminate a forked child host process immediately without running parent destructors.
pub fn exit_child_process_now(status: i32) -> ! {
    // SAFETY: `_exit` terminates only the current forked child process cleanly.
    unsafe { _exit(status) }
}

/// Host `lseek(2)` for Linux `SEEK_DATA` (3) and `SEEK_HOLE` (4) on a regular host file.
/// Translates Linux `whence` to native Darwin values on macOS (`SEEK_HOLE=3`, `SEEK_DATA=4`).
pub fn lseek_data_hole(file: &std::fs::File, offset: i64, linux_whence: i32) -> Result<u64, i32> {
    #[cfg(target_os = "macos")]
    let native_whence = match linux_whence {
        3 => 4, // Linux SEEK_DATA -> macOS SEEK_DATA
        4 => 3, // Linux SEEK_HOLE -> macOS SEEK_HOLE
        _ => return Err(EINVAL),
    };
    #[cfg(not(target_os = "macos"))]
    let native_whence = match linux_whence {
        3 | 4 => linux_whence,
        _ => return Err(EINVAL),
    };
    // SAFETY: `file` is a valid open file descriptor and `lseek` takes only scalar arguments.
    let rc = unsafe { lseek(file.as_raw_fd(), offset, native_whence) };
    if rc < 0 {
        Err(last_errno())
    } else {
        Ok(rc as u64)
    }
}

/// Read host `CLOCK_MONOTONIC` as `(tv_sec, tv_nsec)`.
pub fn host_clock_monotonic() -> (i64, i64) {
    let mut ts = RawTimespec::default();
    // SAFETY: `ts` is a valid `struct timespec` output buffer.
    unsafe {
        clock_gettime(CLOCK_MONOTONIC, &mut ts as *mut RawTimespec);
    }
    (ts.tv_sec, ts.tv_nsec)
}

/// Return the current host process's effective `(uid, gid)` via `geteuid()`/`getegid()`.
pub fn host_euid_egid() -> (u32, u32) {
    // SAFETY: `geteuid` and `getegid` are always-safe POSIX getters with no preconditions.
    unsafe { (geteuid(), getegid()) }
}

/// Read host `CLOCK_REALTIME` as `(tv_sec, tv_nsec)`.
pub fn host_clock_realtime() -> (i64, i64) {
    let mut ts = RawTimespec::default();
    // SAFETY: `ts` is a valid `struct timespec` output buffer.
    unsafe {
        clock_gettime(CLOCK_REALTIME, &mut ts as *mut RawTimespec);
    }
    (ts.tv_sec, ts.tv_nsec)
}

/// Return the calling host OS thread's kernel TID (`gettid(2)`) on Linux, or `0` on non-Linux.
pub fn host_gettid() -> i32 {
    #[cfg(target_os = "linux")]
    {
        // SAFETY: `SYS_GETTID` takes no arguments and is always safe on Linux.
        let tid = unsafe { syscall(SYS_GETTID) };
        if tid > 0 { tid as i32 } else { 0 }
    }
    #[cfg(not(target_os = "linux"))]
    {
        0
    }
}

/// Read the calling host thread's real CPU time (`CLOCK_THREAD_CPUTIME_ID`) on Linux.
pub fn host_clock_thread_cputime() -> Option<(i64, i64)> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = RawTimespec::default();
        // SAFETY: `ts` is a valid writable `struct timespec` buffer.
        if unsafe { clock_gettime(CLOCK_THREAD_CPUTIME_ID, &mut ts as *mut RawTimespec) } == 0 {
            Some((ts.tv_sec, ts.tv_nsec))
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Read the host process's real CPU time (`CLOCK_PROCESS_CPUTIME_ID`) on Linux.
pub fn host_clock_process_cputime() -> Option<(i64, i64)> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = RawTimespec::default();
        // SAFETY: `ts` is a valid writable `struct timespec` buffer.
        if unsafe { clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &mut ts as *mut RawTimespec) } == 0 {
            Some((ts.tv_sec, ts.tv_nsec))
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        None
    }
}

/// Read a specific host thread's real CPU time (`pthread_getcpuclockid` / `CPUCLOCK_SCHED`) on Linux.
pub fn host_clock_tid_cputime(host_tid: i32) -> Option<(i64, i64)> {
    #[cfg(target_os = "linux")]
    {
        if host_tid <= 0 {
            return None;
        }
        // Linux MAKE_THREAD_CPUCLOCK(tid, CPUCLOCK_SCHED=2): ((~tid) << 3) | (2 | 4).
        let clk_id = ((!host_tid).wrapping_shl(3)) | 6;
        let mut ts = RawTimespec::default();
        // SAFETY: `ts` is a valid writable `struct timespec` buffer.
        if unsafe { clock_gettime(clk_id, &mut ts as *mut RawTimespec) } == 0 {
            Some((ts.tv_sec, ts.tv_nsec))
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = host_tid;
        None
    }
}

/// Best-effort propagation of a guest thread's nice value (`-20..=19`) to the calling host thread.
/// Never escalates privileges: unprivileged hosts cleanly return `Err(EACCES)` when lowering nice.
pub fn host_set_thread_nice(nice: i32) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        const PRIO_PROCESS: i32 = 0;
        let clamped = nice.clamp(-20, 19);
        // SAFETY: `setpriority` takes scalar arguments and affects only the calling thread on Linux.
        let rc = unsafe { setpriority(PRIO_PROCESS, 0, clamped) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = nice;
        Ok(())
    }
}

/// Create an anonymous host kernel `memfd` (`MFD_CLOEXEC`) on Linux; returns `None` on non-Linux.
pub fn create_memfd(name: &str) -> Option<std::fs::File> {
    #[cfg(target_os = "linux")]
    {
        let mut cname = Vec::with_capacity(name.len().min(200) + 1);
        for &b in name.as_bytes().iter().take(200) {
            if b != 0 {
                cname.push(b);
            }
        }
        if cname.is_empty() {
            cname.extend_from_slice(b"hypercage_memfd");
        }
        cname.push(0);
        // SAFETY: `cname` is NUL-terminated and `MFD_CLOEXEC` is a valid scalar flag.
        let fd = unsafe {
            syscall(
                SYS_MEMFD_CREATE,
                cname.as_ptr() as usize,
                MFD_CLOEXEC as usize,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a freshly created owned kernel memfd descriptor.
            Some(unsafe { std::fs::File::from_raw_fd(fd as i32) })
        } else {
            None
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let pid = std::process::id();
        let clean: String = name
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(32)
            .collect();
        let tag = if clean.is_empty() { "memfd" } else { &clean };
        let dir = std::env::temp_dir();
        for _ in 0..32 {
            let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = dir.join(format!(".hc_{tag}_{pid}_{seq}"));
            if let Ok(file) = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&path)
            {
                let _ = std::fs::remove_file(&path);
                return Some(file);
            }
        }
        None
    }
}

/// Create a named FIFO (`S_IFIFO`) at `path` with permission bits `mode & 0o7777`.
/// Never creates device nodes (`S_IFCHR` / `S_IFBLK`).
pub fn create_fifo(path: &Path, mode: u32) -> Result<(), i32> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| EINVAL)?;
    #[cfg(target_os = "linux")]
    {
        const S_IFMT_LOCAL: u32 = 0o170000;
        const S_IFREG_LOCAL: u32 = 0o100000;
        let ftype = mode & S_IFMT_LOCAL;
        let node_mode = if ftype == S_IFREG_LOCAL {
            S_IFREG_LOCAL | (mode & 0o7777)
        } else {
            S_IFIFO | (mode & 0o7777)
        };
        // SAFETY: `c_path` is a valid NUL-terminated C string; `mknodat(AT_FDCWD, path, node_mode, 0)`
        // creates only a FIFO (`S_IFIFO`) or zero-byte regular file (`S_IFREG`) with dev=0.
        let rc = unsafe {
            syscall(
                SYS_MKNODAT,
                i64::from(AT_FDCWD),
                c_path.as_ptr(),
                u64::from(node_mode),
                0u64,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(target_os = "macos")]
    {
        // SAFETY: `c_path` is a valid NUL-terminated C string and `mode & 0o7777` is a valid permission mask.
        let rc = unsafe { mkfifo(c_path.as_ptr(), (mode & 0o7777) as u16) };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
}

/// Execute POSIX `fcntl` byte-range locking (`F_GETLK`/`F_SETLK`/`F_SETLKW`/Linux OFD).
pub fn fcntl_lock_raw(
    file: &std::fs::File,
    cmd: u64,
    is_get: bool,
    is_wait: bool,
    req: RawPosixFlock,
) -> Result<Option<RawPosixFlock>, i32> {
    let fd = file.as_raw_fd();
    #[cfg(target_os = "linux")]
    let (native_cmd, native_ltype) = (cmd as i32, req.l_type);
    #[cfg(target_os = "macos")]
    let (native_cmd, native_ltype) = {
        let nc = match cmd {
            5 | 36 => 7, // Linux F_GETLK (5) / F_OFD_GETLK (36) -> macOS F_GETLK (7)
            6 | 37 => 8, // Linux F_SETLK (6) / F_OFD_SETLK (37) -> macOS F_SETLK (8)
            7 | 38 => 9, // Linux F_SETLKW (7) / F_OFD_SETLKW (38) -> macOS F_SETLKW (9)
            _ => return Err(EINVAL),
        };
        let nl = match req.l_type {
            0 => 1, // Linux F_RDLCK (0) -> macOS F_RDLCK (1)
            1 => 3, // Linux F_WRLCK (1) -> macOS F_WRLCK (3)
            2 => 2, // Linux F_UNLCK (2) -> macOS F_UNLCK (2)
            _ => return Err(EINVAL),
        };
        (nc, nl)
    };
    let mut raw = NativeFlock {
        l_type: native_ltype,
        l_whence: req.l_whence,
        l_start: req.l_start,
        l_len: req.l_len,
        l_pid: req.l_pid,
    };
    loop {
        // SAFETY: `fd` is a valid open host file descriptor owned by `file` and `raw` matches native `struct flock`.
        let rc = unsafe { fcntl(fd, native_cmd, &mut raw as *mut NativeFlock) };
        if rc == 0 {
            return if is_get {
                #[cfg(target_os = "linux")]
                let out_ltype = raw.l_type;
                #[cfg(target_os = "macos")]
                let out_ltype = match raw.l_type {
                    1 => 0, // macOS F_RDLCK (1) -> Linux F_RDLCK (0)
                    3 => 1, // macOS F_WRLCK (3) -> Linux F_WRLCK (1)
                    2 => 2, // macOS F_UNLCK (2) -> Linux F_UNLCK (2)
                    other => other,
                };
                if out_ltype == 2 {
                    // POSIX/Linux F_GETLK: when unlocked, leave all fields unchanged except l_type = F_UNLCK.
                    return Ok(Some(RawPosixFlock {
                        l_type: 2,
                        ..req
                    }));
                }
                Ok(Some(RawPosixFlock {
                    l_type: out_ltype,
                    l_whence: raw.l_whence,
                    l_start: raw.l_start,
                    l_len: raw.l_len,
                    l_pid: raw.l_pid,
                }))
            } else {
                Ok(None)
            };
        }
        let err = last_errno();
        let _ = is_wait;
        return Err(err);
    }
}

/// Execute BSD `flock(2)` on an open host file.
pub fn flock_file(file: &std::fs::File, operation: u32) -> Result<(), i32> {
    let fd = file.as_raw_fd();
    loop {
        // SAFETY: `fd` is a valid open host file descriptor owned by `file`.
        let rc = unsafe { flock(fd, operation as i32) };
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

/// Non-blocking single-FD `poll(2)` readiness query.
pub fn poll_raw_fd(raw_fd: i32, default_events: u32) -> u32 {
    if raw_fd < 0 {
        return 0;
    }
    let mut pfd = PollFd {
        fd: raw_fd,
        events: (default_events & 0xFFFF) as i16,
        revents: 0,
    };
    // SAFETY: `pfd` points to a single valid `PollFd` with an open `raw_fd`.
    let rc = unsafe { poll(&mut pfd as *mut PollFd, 1, 0) };
    if rc > 0 {
        u32::from(pfd.revents as u16)
    } else {
        0
    }
}

/// Timed single-FD `poll(2)` wait returning `> 0` if ready, `0` on timeout, `< 0` on `EINTR`/error.
pub fn poll_raw_fd_timeout(raw_fd: i32, events: u32, timeout_ms: i32) -> i32 {
    if raw_fd < 0 {
        return -1;
    }
    let mut pfd = PollFd {
        fd: raw_fd,
        events: (events & 0xFFFF) as i16,
        revents: 0,
    };
    // SAFETY: `pfd` points to a single valid `PollFd` with an open `raw_fd`.
    unsafe { poll(&mut pfd as *mut PollFd, 1, timeout_ms.clamp(0, 100)) }
}

/// Send payload bytes and optional `SCM_RIGHTS` file descriptors over an `AF_UNIX` socket.
pub fn unix_sendmsg_fds(
    sock_fd: i32,
    data: &[u8],
    raw_fds: &[i32],
    flags: u32,
) -> Result<usize, i32> {
    if sock_fd < 0 {
        return Err(EBADF);
    }
    if raw_fds.len() > SCM_MAX_FD {
        return Err(EINVAL);
    }
    if raw_fds.iter().any(|&fd| fd < 0) {
        return Err(EBADF);
    }
    let mut dummy = [0u8; 1];
    let mut iov = if data.is_empty() {
        IoVec {
            iov_base: dummy.as_mut_ptr(),
            iov_len: 0,
        }
    } else {
        IoVec {
            iov_base: data.as_ptr() as *mut u8,
            iov_len: data.len(),
        }
    };
    let mut cbuf = Vec::new();
    #[cfg(target_os = "linux")]
    let (ctl_ptr, ctl_len) = if raw_fds.is_empty() {
        (std::ptr::null_mut(), 0usize)
    } else {
        let data_bytes = raw_fds.len() * 4;
        let cmsg_len = 16 + data_bytes;
        let cmsg_space = (cmsg_len + 7) & !7;
        cbuf.resize(cmsg_space, 0u8);
        cbuf[0..8].copy_from_slice(&(cmsg_len as u64).to_le_bytes());
        cbuf[8..12].copy_from_slice(&SOL_SOCKET.to_le_bytes());
        cbuf[12..16].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        for (i, &fd) in raw_fds.iter().enumerate() {
            cbuf[16 + i * 4..20 + i * 4].copy_from_slice(&fd.to_le_bytes());
        }
        (cbuf.as_mut_ptr(), cmsg_space)
    };
    #[cfg(target_os = "macos")]
    let (ctl_ptr, ctl_len) = if raw_fds.is_empty() {
        (std::ptr::null_mut(), 0u32)
    } else {
        let data_bytes = raw_fds.len() * 4;
        let cmsg_len = 12 + data_bytes;
        let cmsg_space = (cmsg_len + 3) & !3;
        cbuf.resize(cmsg_space, 0u8);
        cbuf[0..4].copy_from_slice(&(cmsg_len as u32).to_le_bytes());
        cbuf[4..8].copy_from_slice(&SOL_SOCKET.to_le_bytes());
        cbuf[8..12].copy_from_slice(&SCM_RIGHTS.to_le_bytes());
        for (i, &fd) in raw_fds.iter().enumerate() {
            cbuf[12 + i * 4..16 + i * 4].copy_from_slice(&fd.to_le_bytes());
        }
        (cbuf.as_mut_ptr(), cmsg_space as u32)
    };
    #[cfg(target_os = "linux")]
    let msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut IoVec,
        msg_iovlen: 1,
        msg_control: ctl_ptr,
        msg_controllen: ctl_len,
        msg_flags: 0,
        _pad1: 0,
    };
    #[cfg(target_os = "macos")]
    let msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut IoVec,
        msg_iovlen: 1,
        _pad1: 0,
        msg_control: ctl_ptr,
        msg_controllen: ctl_len,
        msg_flags: 0,
    };
    #[cfg(target_os = "linux")]
    let mut host_flags = MSG_NOSIGNAL;
    #[cfg(target_os = "macos")]
    let mut host_flags = 0i32;
    if (flags & 0x40) != 0 {
        host_flags |= MSG_DONTWAIT;
    }
    // SAFETY: `msg`, `iov`, and `cbuf` remain valid for the duration of `sendmsg`.
    loop {
        let rc = unsafe { sendmsg(sock_fd, &msg as *const MsgHdr, host_flags) };
        if rc >= 0 {
            return Ok(rc as usize);
        }
        let err = last_errno();
        if err == 4 /* EINTR */ {
            continue;
        }
        return Err(err);
    }
}

/// Create a native non-blocking `AF_UNIX` `SOCK_SEQPACKET` socketpair on Linux.
/// Returns `Err(ENOSYS)` on non-Linux hosts (which fall back to framed `UnixStream::pair`).
pub fn unix_socketpair_seqpacket() -> Result<(std::fs::File, std::fs::File), i32> {
    #[cfg(target_os = "linux")]
    {
        const AF_UNIX: i32 = 1;
        const SOCK_SEQPACKET: i32 = 5;
        const SOCK_NONBLOCK: i32 = 0o4000;
        const SOCK_CLOEXEC: i32 = 0o2000000;
        let mut sv = [-1i32; 2];
        // SAFETY: `sv` is a valid writable 2-element `i32` array.
        let rc = unsafe {
            socketpair(
                AF_UNIX,
                SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC,
                0,
                sv.as_mut_ptr(),
            )
        };
        if rc != 0 {
            return Err(last_errno());
        }
        // SAFETY: Both descriptors were newly allocated by `socketpair` and are owned here.
        let f0 = unsafe { std::fs::File::from_raw_fd(sv[0]) };
        // SAFETY: Both descriptors were newly allocated by `socketpair` and are owned here.
        let f1 = unsafe { std::fs::File::from_raw_fd(sv[1]) };
        Ok((f0, f1))
    }
    #[cfg(not(target_os = "linux"))]
    {
        Err(38 /* ENOSYS */)
    }
}

/// Inspect a received host FD (e.g. from `SCM_RIGHTS`), returning `(so_type, f_getfl_flags)`.
/// `so_type` is `Some(SO_TYPE)` if `raw_fd` is a socket (`SOCK_STREAM=1`, `SOCK_DGRAM=2`,
/// `SOCK_SEQPACKET=5`), or `None` if it is not a socket.
pub fn inspect_fd_kind(raw_fd: i32) -> (Option<i32>, i32) {
    #[cfg(target_os = "linux")]
    const SO_TYPE: i32 = 3;
    #[cfg(target_os = "macos")]
    const SO_TYPE: i32 = 0x1008;
    const F_GETFL: i32 = 3;

    let mut so_type: i32 = 0;
    let mut optlen: u32 = std::mem::size_of::<i32>() as u32;
    // SAFETY: `so_type` and `optlen` point to valid stack variables for `getsockopt`.
    let sock_rc = unsafe {
        getsockopt(
            raw_fd,
            SOL_SOCKET,
            SO_TYPE,
            &mut so_type as *mut i32 as *mut u8,
            &mut optlen as *mut u32,
        )
    };
    let sock_ty = if sock_rc == 0 { Some(so_type) } else { None };
    // SAFETY: `fcntl(F_GETFL)` takes no pointer argument and is safe on any FD.
    let raw_fl = unsafe { fcntl(raw_fd, F_GETFL) };
    let fl = if raw_fl < 0 {
        0
    } else {
        #[cfg(target_os = "macos")]
        {
            let acc = raw_fl & 3;
            let nb = if (raw_fl & O_NONBLOCK) != 0 { 0o4000 } else { 0 };
            acc | nb
        }
        #[cfg(not(target_os = "macos"))]
        {
            raw_fl
        }
    };
    (sock_ty, fl)
}

/// Enable or disable `SO_PASSCRED` on a Linux `AF_UNIX` socket (no-op on macOS).
pub fn unix_set_passcred(sock_fd: i32, enabled: bool) -> Result<(), i32> {
    #[cfg(target_os = "linux")]
    {
        let val: i32 = if enabled { 1 } else { 0 };
        // SAFETY: `val` is a valid 4-byte `int` option value for `SO_PASSCRED`.
        let rc = unsafe {
            setsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_PASSCRED,
                &val as *const i32 as *const u8,
                std::mem::size_of::<i32>() as u32,
            )
        };
        if rc == 0 {
            Ok(())
        } else {
            Err(last_errno())
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (sock_fd, enabled);
        Ok(())
    }
}

/// Receive payload bytes plus optional `SCM_RIGHTS` files and `SCM_CREDENTIALS`.
#[allow(clippy::type_complexity)]
pub fn unix_recvmsg_ancillary(
    sock_fd: i32,
    buf: &mut [u8],
    flags: u32,
) -> Result<(usize, bool, Vec<std::fs::File>, Option<(i32, u32, u32)>), i32> {
    if sock_fd < 0 {
        return Err(EBADF);
    }
    let mut dummy = [0u8; 1];
    let mut iov = if buf.is_empty() {
        IoVec {
            iov_base: dummy.as_mut_ptr(),
            iov_len: 0,
        }
    } else {
        IoVec {
            iov_base: buf.as_mut_ptr(),
            iov_len: buf.len(),
        }
    };
    // 2048 bytes accommodates Linux's full `SCM_MAX_FD` (253 * 4 + 16 = 1028 B) plus
    // `SCM_CREDENTIALS` without spurious `MSG_CTRUNC`.
    let mut cbuf = [0u8; 2048];
    #[cfg(target_os = "linux")]
    let mut msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut IoVec,
        msg_iovlen: 1,
        msg_control: cbuf.as_mut_ptr(),
        msg_controllen: cbuf.len(),
        msg_flags: 0,
        _pad1: 0,
    };
    #[cfg(target_os = "macos")]
    let mut msg = MsgHdr {
        msg_name: std::ptr::null_mut(),
        msg_namelen: 0,
        _pad0: 0,
        msg_iov: &mut iov as *mut IoVec,
        msg_iovlen: 1,
        _pad1: 0,
        msg_control: cbuf.as_mut_ptr(),
        msg_controllen: cbuf.len() as u32,
        msg_flags: 0,
    };
    #[cfg(target_os = "linux")]
    let mut host_flags = MSG_CMSG_CLOEXEC;
    #[cfg(target_os = "macos")]
    let mut host_flags = 0i32;
    if (flags & 0x40) != 0 {
        host_flags |= MSG_DONTWAIT;
    }
    if (flags & 0x02) != 0 {
        host_flags |= MSG_PEEK;
    }
    if (flags & 0x20) != 0 {
        host_flags |= MSG_TRUNC;
    }
    // SAFETY: `msg`, `iov`, and `cbuf` are valid writable buffers for `recvmsg`.
    let rc = loop {
        let r = unsafe { recvmsg(sock_fd, &mut msg as *mut MsgHdr, host_flags) };
        if r >= 0 {
            break r;
        }
        let err = last_errno();
        if err == 4 /* EINTR */ {
            continue;
        }
        return Err(err);
    };
    let mut files = Vec::new();
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut cred: Option<(i32, u32, u32)> = None;
    let ctl_len = (msg.msg_controllen as usize).min(cbuf.len());
    let mut pos = 0usize;
    #[cfg(target_os = "linux")]
    while pos + 16 <= ctl_len {
        let cmsg_len_u64 = u64::from_le_bytes(cbuf[pos..pos + 8].try_into().unwrap());
        let Ok(cmsg_len) = usize::try_from(cmsg_len_u64) else {
            break;
        };
        let cmsg_level = i32::from_le_bytes(cbuf[pos + 8..pos + 12].try_into().unwrap());
        let cmsg_type = i32::from_le_bytes(cbuf[pos + 12..pos + 16].try_into().unwrap());
        let Some(end) = pos.checked_add(cmsg_len) else {
            break;
        };
        if cmsg_len < 16 || end > ctl_len {
            break;
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            for chunk in cbuf[pos + 16..end].chunks_exact(4) {
                let fd = i32::from_le_bytes(chunk.try_into().unwrap());
                if fd >= 0 {
                    // SAFETY: `fd` was newly allocated in this process by kernel `SCM_RIGHTS`.
                    files.push(unsafe { std::fs::File::from_raw_fd(fd) });
                }
            }
        } else if cmsg_level == SOL_SOCKET && cmsg_type == SCM_CREDENTIALS && cmsg_len >= 28 {
            let pid = i32::from_le_bytes(cbuf[pos + 16..pos + 20].try_into().unwrap());
            let uid = u32::from_le_bytes(cbuf[pos + 20..pos + 24].try_into().unwrap());
            let gid = u32::from_le_bytes(cbuf[pos + 24..pos + 28].try_into().unwrap());
            cred = Some((pid, uid, gid));
        }
        let Some(step) = cmsg_len.checked_add(7).map(|v| v & !7) else {
            break;
        };
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }
    #[cfg(target_os = "macos")]
    while pos + 12 <= ctl_len {
        let cmsg_len = u32::from_le_bytes(cbuf[pos..pos + 4].try_into().unwrap()) as usize;
        let cmsg_level = i32::from_le_bytes(cbuf[pos + 4..pos + 8].try_into().unwrap());
        let cmsg_type = i32::from_le_bytes(cbuf[pos + 8..pos + 12].try_into().unwrap());
        let Some(end) = pos.checked_add(cmsg_len) else {
            break;
        };
        if cmsg_len < 12 || end > ctl_len {
            break;
        }
        if cmsg_level == SOL_SOCKET && cmsg_type == SCM_RIGHTS {
            for chunk in cbuf[pos + 12..end].chunks_exact(4) {
                let fd = i32::from_le_bytes(chunk.try_into().unwrap());
                if fd >= 0 {
                    // SAFETY: `fd` was newly allocated in this process by kernel `SCM_RIGHTS`;
                    // set `FD_CLOEXEC` so received FDs never leak across `posix_spawn`.
                    unsafe {
                        let _ = fcntl(fd, F_SETFD, FD_CLOEXEC);
                    }
                    // SAFETY: `fd` was newly allocated in this process by kernel `SCM_RIGHTS`.
                    files.push(unsafe { std::fs::File::from_raw_fd(fd) });
                }
            }
        }
        let Some(step) = cmsg_len.checked_add(3).map(|v| v & !3) else {
            break;
        };
        if step == 0 {
            break;
        }
        pos = pos.saturating_add(step);
    }
    let truncated = (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC)) != 0;
    Ok((rc as usize, truncated, files, cred))
}

/// Query raw host peer credentials `(host_pid, uid, gid)` on a connected `AF_UNIX` socket.
pub fn unix_get_peercred(sock_fd: i32) -> Option<(i32, u32, u32)> {
    #[cfg(target_os = "linux")]
    {
        let mut raw = [0u8; 12];
        let mut len = raw.len() as u32;
        // SAFETY: `raw` is a 12-byte writable buffer for `struct ucred` and `len` is valid.
        let rc = unsafe {
            getsockopt(
                sock_fd,
                SOL_SOCKET,
                SO_PEERCRED,
                raw.as_mut_ptr(),
                &mut len as *mut u32,
            )
        };
        if rc != 0 || len < 12 {
            return None;
        }
        let host_pid = i32::from_le_bytes(raw[0..4].try_into().unwrap());
        let uid = u32::from_le_bytes(raw[4..8].try_into().unwrap());
        let gid = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        if host_pid <= 0 {
            return None;
        }
        Some((host_pid, uid, gid))
    }
    #[cfg(target_os = "macos")]
    {
        let mut pid = 0i32;
        let mut len = std::mem::size_of::<i32>() as u32;
        // SAFETY: `pid` is a valid 4-byte writable buffer for `LOCAL_PEERPID`.
        let rc = unsafe {
            getsockopt(
                sock_fd,
                SOL_LOCAL,
                LOCAL_PEERPID,
                &mut pid as *mut i32 as *mut u8,
                &mut len as *mut u32,
            )
        };
        if rc != 0 || pid <= 0 {
            return None;
        }
        let mut uid = 0u32;
        let mut gid = 0u32;
        // SAFETY: `uid` and `gid` are valid writable output pointers for `getpeereid`.
        if unsafe { getpeereid(sock_fd, &mut uid as *mut u32, &mut gid as *mut u32) } != 0 {
            return None;
        }
        Some((pid, uid, gid))
    }
}

#[repr(C)]
struct HostRlimit {
    rlim_cur: u64,
    rlim_max: u64,
}

#[cfg(target_os = "macos")]
const RLIMIT_NOFILE_HOST: i32 = 8;
#[cfg(not(target_os = "macos"))]
const RLIMIT_NOFILE_HOST: i32 = 7;

#[cfg(target_os = "macos")]
fn macos_maxfilesperproc() -> u64 {
    extern "C" {
        fn sysctlbyname(
            name: *const core::ffi::c_char,
            oldp: *mut u8,
            oldlenp: *mut usize,
            newp: *const u8,
            newlen: usize,
        ) -> i32;
    }
    let mut val: i32 = 0;
    let mut len = core::mem::size_of::<i32>();
    // SAFETY: `"kern.maxfilesperproc\0"` is a static NUL-terminated string,
    // `val` is a valid aligned output `i32`, and `len` matches its byte size.
    let rc = unsafe {
        sysctlbyname(
            b"kern.maxfilesperproc\0"
                .as_ptr()
                .cast::<core::ffi::c_char>(),
            (&mut val as *mut i32).cast::<u8>(),
            &mut len,
            core::ptr::null(),
            0,
        )
    };
    if rc == 0 && val > 0 {
        val as u64
    } else {
        10_240
    }
}

/// Query the host process's current `(rlim_cur, rlim_max)` for `RLIMIT_NOFILE`.
///
/// On macOS, when the kernel reports `RLIM_INFINITY`, `rlim_max` is clamped to
/// `kern.maxfilesperproc` (fallback `10_240`) so callers receive the real
/// achievable per-process FD ceiling.
pub fn host_nofile_limits() -> (u64, u64) {
    extern "C" {
        fn getrlimit(resource: i32, rlp: *mut HostRlimit) -> i32;
    }
    let mut rl = HostRlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a valid aligned `HostRlimit` struct matching the host C ABI.
    if unsafe { getrlimit(RLIMIT_NOFILE_HOST, &mut rl) } != 0 {
        return (1024, 1024);
    }
    #[cfg(target_os = "macos")]
    {
        const DARWIN_RLIM_INFINITY: u64 = 0x7fff_ffff_ffff_ffff;
        let kernel_cap = macos_maxfilesperproc();
        let eff_max = if rl.rlim_max >= DARWIN_RLIM_INFINITY {
            kernel_cap.max(rl.rlim_cur)
        } else {
            rl.rlim_max.min(kernel_cap.max(rl.rlim_cur))
        };
        (rl.rlim_cur, eff_max)
    }
    #[cfg(not(target_os = "macos"))]
    {
        (rl.rlim_cur, rl.rlim_max)
    }
}

/// Monotonically raise the host process's soft `RLIMIT_NOFILE` up to `target`
/// (clamped to host `rlim_max` and, on macOS, `kern.maxfilesperproc`) using a
/// stepped fallback `[cap, 65_536, 10_240, 8_192, 4_096]`.
///
/// Never lowers an already-higher `rlim_cur`. Returns the resulting host `rlim_cur`.
pub fn raise_nofile_limit(target: u64) -> u64 {
    extern "C" {
        fn getrlimit(resource: i32, rlp: *mut HostRlimit) -> i32;
        fn setrlimit(resource: i32, rlp: *const HostRlimit) -> i32;
    }
    let mut rl = HostRlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a valid aligned `HostRlimit` struct matching the host C ABI.
    if unsafe { getrlimit(RLIMIT_NOFILE_HOST, &mut rl) } != 0 {
        return 1024;
    }
    #[cfg(target_os = "macos")]
    let hard_cap = {
        const DARWIN_RLIM_INFINITY: u64 = 0x7fff_ffff_ffff_ffff;
        let kernel_cap = macos_maxfilesperproc();
        if rl.rlim_max >= DARWIN_RLIM_INFINITY {
            kernel_cap
        } else {
            rl.rlim_max.min(kernel_cap)
        }
    };
    #[cfg(not(target_os = "macos"))]
    let hard_cap = rl.rlim_max;

    let cap = if hard_cap == u64::MAX {
        target
    } else {
        target.min(hard_cap)
    };
    if cap <= rl.rlim_cur {
        return rl.rlim_cur;
    }

    let mut last_tried = 0u64;
    for cand in [cap, 65_536, 10_240, 8_192, 4_096] {
        let try_val = cand.min(cap);
        if try_val <= rl.rlim_cur || try_val == last_tried {
            continue;
        }
        last_tried = try_val;
        let next = HostRlimit {
            rlim_cur: try_val,
            rlim_max: rl.rlim_max,
        };
        // SAFETY: `next` holds a valid `rlim_cur <= rlim_max` soft limit.
        if unsafe { setrlimit(RLIMIT_NOFILE_HOST, &next) } == 0 {
            return try_val;
        }
    }
    rl.rlim_cur
}

/// Query unread queued bytes on the write end of a Linux `AF_UNIX` `SOCK_STREAM`
/// socket (`ioctl(TIOCOUTQ)`), used to enforce cross-process guest pipe capacity
/// (`PIPE_BUF`/`F_SETPIPE_SZ`) without consuming host `pipe-user-pages-soft` quota.
/// Returns `None` on non-Linux targets.
pub fn unix_socket_outq_bytes(raw_fd: i32) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        const TIOCOUTQ_HOST: u64 = 0x5411;
        let mut val: i32 = 0;
        // SAFETY: `TIOCOUTQ` writes a single `c_int` into `&mut val` for a valid socket fd.
        if unsafe { ioctl(raw_fd, TIOCOUTQ_HOST, &mut val as *mut i32) } == 0 && val >= 0 {
            return Some(val as usize);
        }
        None
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = raw_fd;
        None
    }
}

/// Tune `SO_SNDBUF` and `SO_RCVBUF` on a host Unix stream socket backing a guest pipe
/// so macOS `UnixStream::pair()` matches Linux's 64 KiB+ pipe capacity.
pub fn set_unix_socket_buf_size(raw_fd: i32, size: usize) {
    #[cfg(target_os = "macos")]
    const SOL_SOCKET_HOST: i32 = 0xffff;
    #[cfg(target_os = "macos")]
    const SO_SNDBUF_HOST: i32 = 0x1001;
    #[cfg(target_os = "macos")]
    const SO_RCVBUF_HOST: i32 = 0x1002;
    #[cfg(not(target_os = "macos"))]
    const SOL_SOCKET_HOST: i32 = 1;
    #[cfg(not(target_os = "macos"))]
    const SO_SNDBUF_HOST: i32 = 7;
    #[cfg(not(target_os = "macos"))]
    const SO_RCVBUF_HOST: i32 = 8;
    let val = size.min(i32::MAX as usize) as i32;
    for opt in [SO_SNDBUF_HOST, SO_RCVBUF_HOST] {
        // SAFETY: `val` is a valid stack `i32` with size 4 matching `setsockopt`.
        unsafe {
            let _ = setsockopt(
                raw_fd,
                SOL_SOCKET_HOST,
                opt,
                (&val as *const i32).cast::<u8>(),
                core::mem::size_of::<i32>() as u32,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::UnixStream;

    use super::*;

    #[test]
    fn clock_and_peercred_and_scm_rights_work() {
        let (s1, n1) = host_clock_monotonic();
        assert!(s1 >= 0 && (0..1_000_000_000).contains(&n1));
        let (rs, _) = host_clock_realtime();
        assert!(rs > 1_600_000_000);

        let (a, b) = UnixStream::pair().expect("UnixStream::pair");
        let (pid, _uid, _gid) = unix_get_peercred(a.as_raw_fd()).expect("unix_get_peercred");
        assert_eq!(pid, std::process::id() as i32);

        let n = unix_sendmsg_fds(a.as_raw_fd(), b"OK", &[a.as_raw_fd()], 0).expect("sendmsg");
        assert_eq!(n, 2);
        let mut buf = [0u8; 8];
        let (got, trunc, files, _cred) =
            unix_recvmsg_ancillary(b.as_raw_fd(), &mut buf, 0).expect("recvmsg");
        assert_eq!(got, 2);
        assert!(!trunc);
        assert_eq!(&buf[..2], b"OK");
        assert_eq!(files.len(), 1);
    }

    #[test]
    fn host_nofile_limits_and_monotonic_raise_work() {
        let (cur0, max0) = host_nofile_limits();
        assert!(cur0 >= 256, "cur0={cur0} unexpectedly low");
        assert!(max0 >= cur0, "max0={max0} < cur0={cur0}");

        let raised = raise_nofile_limit(65_536);
        let (cur1, max1) = host_nofile_limits();
        assert_eq!(raised, cur1);
        assert!(cur1 >= cur0, "raise_nofile_limit lowered cur: {cur0} -> {cur1}");
        assert!(
            cur1 >= 4_096u64.min(max1),
            "raise_nofile_limit(65_536) yielded cur1={cur1} < min(4096, max1={max1})"
        );

        // Requesting a lower target MUST NEVER lower an already-higher soft limit.
        let lowered_attempt = raise_nofile_limit(128);
        let (cur2, _) = host_nofile_limits();
        assert_eq!(lowered_attempt, cur1);
        assert_eq!(cur2, cur1, "raise_nofile_limit(128) must never lower rlim_cur");
    }
}
