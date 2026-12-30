use crate::retry;
use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::time::Instant;

pub fn set_nonblocking(fd: BorrowedFd<'_>, enabled: bool) -> io::Result<()> {
    // SAFETY: F_GETFL takes only a live descriptor and command.
    let flags = retry(|| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) })?;
    let flags = if enabled {
        flags | libc::O_NONBLOCK
    } else {
        flags & !libc::O_NONBLOCK
    };
    // SAFETY: F_SETFL takes integer flags and does not transfer ownership.
    retry(|| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags) })?;
    Ok(())
}

#[cfg(target_os = "macos")]
pub(crate) fn set_cloexec(raw: i32) -> io::Result<()> {
    // SAFETY: F_GETFD and F_SETFD operate only on this live descriptor's flags.
    let flags = retry(|| unsafe { libc::fcntl(raw, libc::F_GETFD) })?;
    retry(|| unsafe { libc::fcntl(raw, libc::F_SETFD, flags | libc::FD_CLOEXEC) })?;
    Ok(())
}

pub fn dup_cloexec(fd: BorrowedFd<'_>) -> io::Result<OwnedFd> {
    // SAFETY: F_DUPFD_CLOEXEC takes a minimum fd number as its last argument.
    let raw = retry(|| unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) })?;
    // SAFETY: successful duplication returned a fresh descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[derive(Debug, Clone, Copy)]
pub struct PollEntry<'a> {
    pub fd: BorrowedFd<'a>,
    pub events: i16,
    pub revents: i16,
}

impl<'a> PollEntry<'a> {
    pub fn new(fd: BorrowedFd<'a>, events: i16) -> Self {
        Self {
            fd,
            events,
            revents: 0,
        }
    }
}

fn wait(timeout_ms: i32, mut call: impl FnMut(i32) -> i32) -> io::Result<usize> {
    let start = Instant::now();
    retry(|| {
        let remaining = if timeout_ms < 0 {
            -1
        } else {
            (timeout_ms as u128).saturating_sub(start.elapsed().as_millis()) as i32
        };
        call(remaining)
    })
    .map(|n| n as usize)
}

/// Negative timeout waits indefinitely, zero polls once.
pub fn poll_fds(fds: &mut [PollEntry<'_>], timeout_ms: i32) -> io::Result<usize> {
    let mut raw: Vec<_> = fds
        .iter()
        .map(|p| libc::pollfd {
            fd: p.fd.as_raw_fd(),
            events: p.events,
            revents: 0,
        })
        .collect();
    let len = raw
        .len()
        .try_into()
        .map_err(|_| io::ErrorKind::InvalidInput)?;
    // SAFETY: raw has len initialized entries and is exclusively borrowed.
    let n = wait(timeout_ms, |ms| unsafe {
        libc::poll(raw.as_mut_ptr(), len, ms)
    })?;
    for (p, r) in fds.iter_mut().zip(raw) {
        p.revents = r.revents;
    }
    Ok(n)
}

/// Level-triggered read readiness. Tokens also fire on EOF or error.
/// Keep registered descriptors open while their tokens are in use.
pub struct EventQueue(OwnedFd);

impl EventQueue {
    pub fn new() -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        // SAFETY: epoll_create1 takes only flags.
        let raw = retry(|| unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) })?;
        #[cfg(target_os = "macos")]
        // SAFETY: kqueue takes no arguments.
        let raw = retry(|| unsafe { libc::kqueue() })?;
        // SAFETY: successful queue creation returned a fresh fd.
        let queue = Self(unsafe { OwnedFd::from_raw_fd(raw) });
        #[cfg(target_os = "macos")]
        set_cloexec(raw)?;
        Ok(queue)
    }

    pub fn add_readable(&self, fd: BorrowedFd<'_>, token: u64) -> io::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: token,
            };
            // SAFETY: the kernel copies one live event, including its opaque token.
            retry(|| unsafe {
                libc::epoll_ctl(
                    self.0.as_raw_fd(),
                    libc::EPOLL_CTL_ADD,
                    fd.as_raw_fd(),
                    &mut event,
                )
            })?;
        }
        #[cfg(target_os = "macos")]
        {
            let event = libc::kevent64_s {
                ident: fd.as_raw_fd() as u64,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD,
                fflags: 0,
                data: 0,
                udata: token,
                ext: [0; 2],
            };
            // SAFETY: one initialized change, no output entries or timeout.
            retry(|| unsafe {
                libc::kevent64(
                    self.0.as_raw_fd(),
                    &event,
                    1,
                    std::ptr::null_mut(),
                    0,
                    0,
                    std::ptr::null(),
                )
            })?;
        }
        Ok(())
    }

    /// Fill the first returned-count slots with ready tokens.
    pub fn wait(&self, tokens: &mut [u64], timeout_ms: i32) -> io::Result<usize> {
        if tokens.is_empty() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let count = tokens
            .len()
            .try_into()
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        #[cfg(target_os = "linux")]
        type Event = libc::epoll_event;
        #[cfg(target_os = "macos")]
        type Event = libc::kevent64_s;
        // SAFETY: both event structures consist entirely of integers.
        let mut events = vec![unsafe { std::mem::zeroed::<Event>() }; tokens.len()];
        #[cfg(target_os = "linux")]
        // SAFETY: events has count writable entries for the duration of the wait.
        let n = wait(timeout_ms, |ms| unsafe {
            libc::epoll_wait(self.0.as_raw_fd(), events.as_mut_ptr(), count, ms)
        })?;
        #[cfg(target_os = "macos")]
        let n = wait(timeout_ms, |ms| {
            let ts = libc::timespec {
                tv_sec: (ms / 1000).into(),
                tv_nsec: ((ms % 1000) * 1_000_000).into(),
            };
            let timeout = if ms < 0 { std::ptr::null() } else { &ts };
            // SAFETY: no changes, count writable outputs, and a live or null timeout.
            unsafe {
                libc::kevent64(
                    self.0.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    events.as_mut_ptr(),
                    count,
                    0,
                    timeout,
                )
            }
        })?;
        for (slot, event) in tokens.iter_mut().zip(events.iter().take(n)) {
            #[cfg(target_os = "linux")]
            {
                *slot = event.u64;
            }
            #[cfg(target_os = "macos")]
            {
                *slot = event.udata;
            }
        }
        Ok(n)
    }
}
