#![deny(unsafe_op_in_unsafe_fn)]
#![deny(clippy::undocumented_unsafe_blocks)]

//! Cross-platform non-blocking OS readiness reactor (`epoll` + `eventfd` on
//! Linux, `kqueue` + `EVFILT_USER` on macOS).

pub const POLLIN: u32 = 0x0001;
pub const POLLPRI: u32 = 0x0002;
pub const POLLOUT: u32 = 0x0004;
pub const POLLERR: u32 = 0x0008;
pub const POLLHUP: u32 = 0x0010;

/// A single OS readiness event reported by [`OsReactor::wait`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReactorEvent {
    pub token: u64,
    pub events: u32,
}

#[cfg(target_os = "linux")]
mod imp {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{ReactorEvent, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI};

    const EINTR: i32 = 4;
    const EEXIST: i32 = 17;

    const EPOLL_CLOEXEC: i32 = 0o2000000;
    const EPOLL_CTL_ADD: i32 = 1;
    const EPOLL_CTL_DEL: i32 = 2;
    const EPOLL_CTL_MOD: i32 = 3;

    const EPOLLIN: u32 = 0x0001;
    const EPOLLPRI: u32 = 0x0002;
    const EPOLLOUT: u32 = 0x0004;
    const EPOLLERR: u32 = 0x0008;
    const EPOLLHUP: u32 = 0x0010;
    const EPOLLET: u32 = 1 << 31;

    const EFD_NONBLOCK: i32 = 0o4000;
    const EFD_CLOEXEC: i32 = 0o2000000;
    const WAKE_TOKEN: u64 = u64::MAX;

    /// Linux `struct epoll_event`: packed (12 bytes) on x86_64, aligned (16 bytes) elsewhere.
    #[cfg_attr(target_arch = "x86_64", repr(C, packed))]
    #[cfg_attr(not(target_arch = "x86_64"), repr(C))]
    #[derive(Clone, Copy)]
    struct EpollEvent {
        events: u32,
        data: u64,
    }

    extern "C" {
        fn epoll_create1(flags: i32) -> i32;
        fn epoll_ctl(epfd: i32, op: i32, fd: i32, event: *mut EpollEvent) -> i32;
        fn epoll_wait(epfd: i32, events: *mut EpollEvent, maxevents: i32, timeout: i32) -> i32;
        fn eventfd(initval: u32, flags: i32) -> i32;
        fn read(fd: i32, buf: *mut u8, count: usize) -> isize;
        fn write(fd: i32, buf: *const u8, count: usize) -> isize;
        fn __errno_location() -> *mut i32;
    }

    fn last_errno() -> i32 {
        // SAFETY: `__errno_location` returns a valid thread-local pointer to `errno`.
        unsafe { *__errno_location() }
    }

    fn poll_to_epoll(mask: u32) -> u32 {
        let mut ev = 0u32;
        if (mask & POLLIN) != 0 {
            ev |= EPOLLIN;
        }
        if (mask & POLLPRI) != 0 {
            ev |= EPOLLPRI;
        }
        if (mask & POLLOUT) != 0 {
            ev |= EPOLLOUT;
        }
        ev
    }

    fn epoll_to_poll(ev: u32) -> u32 {
        let mut mask = 0u32;
        if (ev & EPOLLIN) != 0 {
            mask |= POLLIN;
        }
        if (ev & EPOLLPRI) != 0 {
            mask |= POLLPRI;
        }
        if (ev & EPOLLOUT) != 0 {
            mask |= POLLOUT;
        }
        if (ev & EPOLLERR) != 0 {
            mask |= POLLERR;
        }
        if (ev & EPOLLHUP) != 0 {
            mask |= POLLHUP;
        }
        mask
    }

    /// Real Linux `epoll` + `eventfd` non-blocking readiness reactor.
    pub struct OsReactor {
        epfd: OwnedFd,
        wake_fd: OwnedFd,
    }

    impl OsReactor {
        pub fn new() -> Result<Self, i32> {
            // SAFETY: `epoll_create1` takes only scalar flags and returns a new owned fd or -1.
            let raw_epfd = unsafe { epoll_create1(EPOLL_CLOEXEC) };
            if raw_epfd < 0 {
                return Err(last_errno());
            }
            // SAFETY: `raw_epfd` is a valid newly opened epoll descriptor.
            let epfd = unsafe { OwnedFd::from_raw_fd(raw_epfd) };

            // SAFETY: `eventfd` takes only scalar arguments and returns a new owned fd or -1.
            let raw_wake = unsafe { eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC) };
            if raw_wake < 0 {
                return Err(last_errno());
            }
            // SAFETY: `raw_wake` is a valid newly opened eventfd descriptor.
            let wake_fd = unsafe { OwnedFd::from_raw_fd(raw_wake) };

            let mut ev = EpollEvent {
                events: EPOLLIN,
                data: WAKE_TOKEN,
            };
            // SAFETY: `epfd` and `wake_fd` are valid open descriptors and `ev` is valid stack memory.
            let rc = unsafe { epoll_ctl(epfd.as_raw_fd(), EPOLL_CTL_ADD, wake_fd.as_raw_fd(), &mut ev) };
            if rc < 0 {
                return Err(last_errno());
            }
            Ok(Self { epfd, wake_fd })
        }

        pub fn register_fd(
            &self,
            fd: i32,
            poll_events: u32,
            token: u64,
            edge_triggered: bool,
        ) -> Result<(), i32> {
            let mut events = poll_to_epoll(poll_events);
            if edge_triggered {
                events |= EPOLLET;
            }
            let mut ev = EpollEvent {
                events,
                data: token,
            };
            // SAFETY: `self.epfd` is valid and `ev` points to an initialized `EpollEvent`.
            let rc = unsafe { epoll_ctl(self.epfd.as_raw_fd(), EPOLL_CTL_ADD, fd, &mut ev) };
            if rc == 0 {
                return Ok(());
            }
            let err = last_errno();
            if err == EEXIST {
                return self.modify_fd(fd, poll_events, token, edge_triggered);
            }
            Err(err)
        }

        pub fn modify_fd(
            &self,
            fd: i32,
            poll_events: u32,
            token: u64,
            edge_triggered: bool,
        ) -> Result<(), i32> {
            let mut events = poll_to_epoll(poll_events);
            if edge_triggered {
                events |= EPOLLET;
            }
            let mut ev = EpollEvent {
                events,
                data: token,
            };
            // SAFETY: `self.epfd` is valid and `ev` points to an initialized `EpollEvent`.
            let rc = unsafe { epoll_ctl(self.epfd.as_raw_fd(), EPOLL_CTL_MOD, fd, &mut ev) };
            if rc == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        }

        pub fn deregister_fd(&self, fd: i32) -> Result<(), i32> {
            // SAFETY: `EPOLL_CTL_DEL` ignores the event pointer on Linux >= 2.6.9.
            let rc = unsafe {
                epoll_ctl(
                    self.epfd.as_raw_fd(),
                    EPOLL_CTL_DEL,
                    fd,
                    std::ptr::null_mut(),
                )
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(last_errno())
            }
        }

        pub fn wait(&self, out: &mut Vec<ReactorEvent>, timeout_ms: i32) -> Result<usize, i32> {
            let mut raw = [EpollEvent { events: 0, data: 0 }; 64];
            let n = loop {
                // SAFETY: `self.epfd` is valid and `raw` has space for 64 `EpollEvent`s.
                let rc = unsafe {
                    epoll_wait(
                        self.epfd.as_raw_fd(),
                        raw.as_mut_ptr(),
                        raw.len() as i32,
                        timeout_ms,
                    )
                };
                if rc < 0 {
                    let err = last_errno();
                    if err == EINTR {
                        continue;
                    }
                    return Err(err);
                }
                break rc as usize;
            };
            let mut count = 0usize;
            for item in &raw[..n] {
                let token = { item.data };
                let events = { item.events };
                if token == WAKE_TOKEN {
                    let mut drain = [0u8; 8];
                    // SAFETY: `self.wake_fd` is a valid non-blocking eventfd; `drain` is 8 bytes.
                    unsafe {
                        let _ = read(self.wake_fd.as_raw_fd(), drain.as_mut_ptr(), drain.len());
                    }
                    continue;
                }
                out.push(ReactorEvent {
                    token,
                    events: epoll_to_poll(events),
                });
                count += 1;
            }
            Ok(count)
        }

        pub fn wake(&self) {
            let one = 1u64.to_le_bytes();
            // SAFETY: `self.wake_fd` is a valid non-blocking eventfd; `one` is 8 bytes.
            unsafe {
                let _ = write(self.wake_fd.as_raw_fd(), one.as_ptr(), one.len());
            }
        }
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use std::ffi::c_void;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{ReactorEvent, POLLERR, POLLHUP, POLLIN, POLLOUT, POLLPRI};

    const EINTR: i32 = 4;

    const EVFILT_READ: i16 = -1;
    const EVFILT_WRITE: i16 = -2;
    const EVFILT_TIMER: i16 = -7;
    const EVFILT_USER: i16 = -10;

    const EV_ADD: u16 = 0x0001;
    const EV_DELETE: u16 = 0x0002;
    const EV_ENABLE: u16 = 0x0004;
    const EV_ONESHOT: u16 = 0x0010;
    const EV_CLEAR: u16 = 0x0020;
    const EV_ERROR: u16 = 0x4000;
    const EV_EOF: u16 = 0x8000;

    const NOTE_TRIGGER: u32 = 0x0100_0000;
    const NOTE_FFNOP: u32 = 0x0000_0000;
    const WAKE_IDENT: usize = 0x5741_4B45; // "WAKE"

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Kevent {
        ident: usize,
        filter: i16,
        flags: u16,
        fflags: u32,
        data: isize,
        udata: *mut c_void,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Timespec {
        tv_sec: isize,
        tv_nsec: isize,
    }

    extern "C" {
        fn kqueue() -> i32;
        fn kevent(
            kq: i32,
            changelist: *const Kevent,
            nchanges: i32,
            eventlist: *mut Kevent,
            nevents: i32,
            timeout: *const Timespec,
        ) -> i32;
        fn __error() -> *mut i32;
    }

    fn last_errno() -> i32 {
        // SAFETY: `__error` returns a valid thread-local pointer to `errno` on macOS.
        unsafe { *__error() }
    }

    /// Real macOS `kqueue` non-blocking readiness and timer reactor.
    pub struct OsReactor {
        kq: OwnedFd,
    }

    impl OsReactor {
        pub fn new() -> Result<Self, i32> {
            // SAFETY: `kqueue()` takes no arguments and returns a new owned descriptor or -1.
            let raw_kq = unsafe { kqueue() };
            if raw_kq < 0 {
                return Err(last_errno());
            }
            // SAFETY: `raw_kq` is a valid newly opened kqueue descriptor.
            let kq = unsafe { OwnedFd::from_raw_fd(raw_kq) };
            let wake_reg = Kevent {
                ident: WAKE_IDENT,
                filter: EVFILT_USER,
                flags: EV_ADD | EV_CLEAR,
                fflags: NOTE_FFNOP,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: `kq` is valid and `wake_reg` points to 1 valid `Kevent`.
            let rc = unsafe {
                kevent(
                    kq.as_raw_fd(),
                    &wake_reg,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                return Err(last_errno());
            }
            Ok(Self { kq })
        }

        pub fn register_fd(
            &self,
            fd: i32,
            poll_events: u32,
            token: u64,
            edge_triggered: bool,
        ) -> Result<(), i32> {
            let mut changes = [Kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            }; 2];
            let base_flags = if edge_triggered {
                EV_ADD | EV_ENABLE | EV_CLEAR
            } else {
                EV_ADD | EV_ENABLE
            };
            let mut n = 0usize;
            if (poll_events & (POLLIN | POLLPRI)) != 0 {
                changes[n] = Kevent {
                    ident: fd as usize,
                    filter: EVFILT_READ,
                    flags: base_flags,
                    fflags: 0,
                    data: 0,
                    udata: token as usize as *mut c_void,
                };
                n += 1;
            }
            if (poll_events & POLLOUT) != 0 {
                changes[n] = Kevent {
                    ident: fd as usize,
                    filter: EVFILT_WRITE,
                    flags: base_flags,
                    fflags: 0,
                    data: 0,
                    udata: token as usize as *mut c_void,
                };
                n += 1;
            }
            if n == 0 {
                return Ok(());
            }
            // SAFETY: `self.kq` is valid and `changes[..n]` contains `n` initialized `Kevent`s.
            let rc = unsafe {
                kevent(
                    self.kq.as_raw_fd(),
                    changes.as_ptr(),
                    n as i32,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                Err(last_errno())
            } else {
                Ok(())
            }
        }

        pub fn modify_fd(
            &self,
            fd: i32,
            poll_events: u32,
            token: u64,
            edge_triggered: bool,
        ) -> Result<(), i32> {
            let _ = self.deregister_fd(fd);
            self.register_fd(fd, poll_events, token, edge_triggered)
        }

        pub fn deregister_fd(&self, fd: i32) -> Result<(), i32> {
            let dels = [
                Kevent {
                    ident: fd as usize,
                    filter: EVFILT_READ,
                    flags: EV_DELETE,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
                Kevent {
                    ident: fd as usize,
                    filter: EVFILT_WRITE,
                    flags: EV_DELETE,
                    fflags: 0,
                    data: 0,
                    udata: std::ptr::null_mut(),
                },
            ];
            for del in &dels {
                // SAFETY: `self.kq` is valid and `del` is a single initialized `Kevent`.
                unsafe {
                    let _ = kevent(
                        self.kq.as_raw_fd(),
                        del,
                        1,
                        std::ptr::null_mut(),
                        0,
                        std::ptr::null(),
                    );
                }
            }
            Ok(())
        }

        #[allow(dead_code)]
        pub fn register_timer(&self, ident: usize, timeout_ms: isize, token: u64) -> Result<(), i32> {
            let kev = Kevent {
                ident,
                filter: EVFILT_TIMER,
                flags: EV_ADD | EV_ENABLE | EV_ONESHOT,
                fflags: 0,
                data: timeout_ms.max(0),
                udata: token as usize as *mut c_void,
            };
            // SAFETY: `self.kq` is valid and `kev` is a single initialized `Kevent`.
            let rc = unsafe {
                kevent(
                    self.kq.as_raw_fd(),
                    &kev,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                )
            };
            if rc < 0 {
                Err(last_errno())
            } else {
                Ok(())
            }
        }

        pub fn wait(&self, out: &mut Vec<ReactorEvent>, timeout_ms: i32) -> Result<usize, i32> {
            let ts = if timeout_ms >= 0 {
                Some(Timespec {
                    tv_sec: (timeout_ms / 1000) as isize,
                    tv_nsec: ((timeout_ms % 1000) as isize) * 1_000_000,
                })
            } else {
                None
            };
            let ts_ptr = match ts {
                Some(ref t) => t as *const Timespec,
                None => std::ptr::null(),
            };
            let mut raw = [Kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            }; 64];
            let n = loop {
                // SAFETY: `self.kq` is valid, `raw` holds 64 `Kevent`s, and `ts_ptr` is null or valid.
                let rc = unsafe {
                    kevent(
                        self.kq.as_raw_fd(),
                        std::ptr::null(),
                        0,
                        raw.as_mut_ptr(),
                        raw.len() as i32,
                        ts_ptr,
                    )
                };
                if rc < 0 {
                    let err = last_errno();
                    if err == EINTR {
                        continue;
                    }
                    return Err(err);
                }
                break rc as usize;
            };
            let mut count = 0usize;
            for ev in &raw[..n] {
                if ev.filter == EVFILT_USER && ev.ident == WAKE_IDENT {
                    continue;
                }
                let mut mask = 0u32;
                if ev.filter == EVFILT_READ {
                    mask |= POLLIN;
                }
                if ev.filter == EVFILT_WRITE {
                    mask |= POLLOUT;
                }
                if (ev.flags & EV_EOF) != 0 {
                    mask |= POLLHUP;
                }
                if (ev.flags & EV_ERROR) != 0 {
                    mask |= POLLERR;
                }
                out.push(ReactorEvent {
                    token: ev.udata as usize as u64,
                    events: mask,
                });
                count += 1;
            }
            Ok(count)
        }

        pub fn wake(&self) {
            let trig = Kevent {
                ident: WAKE_IDENT,
                filter: EVFILT_USER,
                flags: 0,
                fflags: NOTE_TRIGGER,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            // SAFETY: `self.kq` is valid and `trig` is a single initialized `Kevent`.
            unsafe {
                let _ = kevent(
                    self.kq.as_raw_fd(),
                    &trig,
                    1,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null(),
                );
            }
        }
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    use super::ReactorEvent;
    const ENOSYS: i32 = 38;

    pub struct OsReactor;

    impl OsReactor {
        pub fn new() -> Result<Self, i32> {
            Ok(Self)
        }
        pub fn register_fd(
            &self,
            _fd: i32,
            _poll_events: u32,
            _token: u64,
            _edge_triggered: bool,
        ) -> Result<(), i32> {
            Err(ENOSYS)
        }
        pub fn modify_fd(
            &self,
            _fd: i32,
            _poll_events: u32,
            _token: u64,
            _edge_triggered: bool,
        ) -> Result<(), i32> {
            Err(ENOSYS)
        }
        pub fn deregister_fd(&self, _fd: i32) -> Result<(), i32> {
            Ok(())
        }
        pub fn wait(&self, _out: &mut Vec<ReactorEvent>, timeout_ms: i32) -> Result<usize, i32> {
            if timeout_ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(timeout_ms as u64));
            }
            Ok(0)
        }
        pub fn wake(&self) {}
    }
}

pub use imp::OsReactor;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_reactor_wake_roundtrip() {
        let reactor = OsReactor::new().expect("OsReactor::new");
        reactor.wake();
        let mut events = Vec::new();
        let n = reactor.wait(&mut events, 10).expect("OsReactor::wait");
        assert_eq!(n, 0);
    }
}
