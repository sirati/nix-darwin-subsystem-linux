//! Pure-safe (`#![forbid(unsafe_code)]`) zero-CPU quiet wait-pipes for
//! `/proc/mounts`, `/proc/self/mountinfo`, `/proc/swaps`, `/etc/mtab`,
//! `cgroup.events`, and `BPF_MAP_TYPE_RINGBUF`.
//!
//! Backed by an anonymous nonblocking `UnixStream::pair()` so registering the
//! read end in Linux `epoll` or Darwin `kqueue` (`EVFILT_READ`) blocks cleanly
//! at 0% idle CPU until [`QuietWaitPipe::notify`] advances the generation and
//! writes a single wake byte (never registering `EVFILT_READ` on a regular file).

use std::io::{self, Read, Write};
use std::os::unix::io::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// True if `path` is one of the Linux mount/swap status pseudo-files whose
/// poll/epoll readiness (`EPOLLERR | EPOLLPRI`) only triggers on mount table
/// generation changes (`proc_mounts_poll`).
pub fn is_proc_mounts_poll_path(path: &str) -> bool {
    matches!(
        path,
        "/proc/mounts"
            | "/proc/self/mounts"
            | "/proc/self/mountinfo"
            | "/proc/swaps"
            | "/etc/mtab"
    ) || (path.starts_with("/proc/")
        && (path.ends_with("/mounts") || path.ends_with("/mountinfo")))
}

/// Zero-CPU event pipe backed by a nonblocking `UnixStream::pair()` plus a
/// monotonic generation counter.
#[derive(Debug, Clone)]
pub struct QuietWaitPipe {
    inner: Arc<QuietWaitPipeInner>,
}

#[derive(Debug)]
struct QuietWaitPipeInner {
    read_end: Mutex<UnixStream>,
    write_end: Mutex<UnixStream>,
    raw_read_fd: i32,
    generation: AtomicU64,
    pending_wake: AtomicBool,
}

impl QuietWaitPipe {
    /// Allocate a fresh nonblocking quiet wait-pipe.
    pub fn new() -> io::Result<Self> {
        let (read_end, write_end) = UnixStream::pair()?;
        read_end.set_nonblocking(true)?;
        write_end.set_nonblocking(true)?;
        let raw_read_fd = read_end.as_raw_fd();
        Ok(Self {
            inner: Arc::new(QuietWaitPipeInner {
                read_end: Mutex::new(read_end),
                write_end: Mutex::new(write_end),
                raw_read_fd,
                generation: AtomicU64::new(0),
                pending_wake: AtomicBool::new(false),
            }),
        })
    }

    /// Raw pollable descriptor safe for Linux `epoll_ctl(ADD)` and Darwin `kqueue`
    /// `EVFILT_READ` (stays completely quiet at 0% CPU until [`Self::notify`]).
    #[inline]
    pub fn poll_fd(&self) -> i32 {
        self.inner.raw_read_fd
    }

    /// Current monotonic generation count.
    #[inline]
    pub fn generation(&self) -> u64 {
        self.inner.generation.load(Ordering::Acquire)
    }

    /// True if an unread wake notification is currently pending on the pipe.
    #[inline]
    pub fn is_readable(&self) -> bool {
        self.inner.pending_wake.load(Ordering::Acquire)
    }

    /// Advance the generation counter and coalesce a single wake byte onto the pipe.
    pub fn notify(&self) -> u64 {
        let next = self.inner.generation.fetch_add(1, Ordering::AcqRel) + 1;
        if !self.inner.pending_wake.swap(true, Ordering::AcqRel) {
            if let Ok(mut w) = self.inner.write_end.lock() {
                let _ = w.write(&[1u8]);
            }
        }
        next
    }

    /// Drain pending wake bytes after a consumer observes the new generation.
    pub fn acknowledge(&self) -> u64 {
        if let Ok(mut r) = self.inner.read_end.lock() {
            let mut sink = [0u8; 64];
            loop {
                match r.read(&mut sink) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
        self.inner.pending_wake.store(false, Ordering::Release);
        self.generation()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hypercage_sys::{OsReactor, POLLIN};

    #[test]
    fn quiet_wait_pipe_stays_silent_at_zero_cpu_until_generation_bumps() {
        assert!(is_proc_mounts_poll_path("/proc/mounts"));
        assert!(is_proc_mounts_poll_path("/proc/self/mountinfo"));
        assert!(is_proc_mounts_poll_path("/proc/1234/mountinfo"));
        assert!(is_proc_mounts_poll_path("/proc/swaps"));
        assert!(is_proc_mounts_poll_path("/etc/mtab"));
        assert!(!is_proc_mounts_poll_path("/etc/passwd"));

        let pipe = QuietWaitPipe::new().expect("quiet wait-pipe");
        let reactor = OsReactor::new().expect("os reactor");
        reactor
            .register_fd(pipe.poll_fd(), POLLIN, 0xCAFE, false)
            .unwrap();

        // Must NOT fire spuriously while quiet!
        let mut events = Vec::new();
        let n0 = reactor.wait(&mut events, 15).unwrap();
        assert_eq!(n0, 0, "quiet wait-pipe must block silently with 0 events");
        assert!(!pipe.is_readable());

        // Bumping generation wakes epoll/kqueue immediately!
        assert_eq!(pipe.notify(), 1);
        assert!(pipe.is_readable());
        let n1 = reactor.wait(&mut events, 100).unwrap();
        assert_eq!(n1, 1);
        assert_eq!(events[0].token, 0xCAFE);

        // Draining returns pipe to quiet state cleanly.
        assert_eq!(pipe.acknowledge(), 1);
        assert!(!pipe.is_readable());
        let n2 = reactor.wait(&mut events, 15).unwrap();
        assert_eq!(n2, 0);
    }
}
