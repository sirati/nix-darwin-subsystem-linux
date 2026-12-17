//! Cross-box host-backed Linux `eventfd` for PipeWire and D-Bus IPC between
//! separate Hyper Linux (`hl`) hypervisor processes.
//!
//! Each `CrossEventFd` consists of:
//! - One unlinked regular file (4096 bytes) mapped `MAP_SHARED` holding an
//!   `AtomicU64` counter + `AtomicU32` flags (`EFD_SEMAPHORE`).
//! - One non-blocking host pipe `(read_fd, write_fd)` carrying a single wake
//!   byte whenever `counter > 0`.
//!
//! Because `read_fd` is a real OS pipe, `poll`/`epoll`/`kqueue` inside `hl`
//! waits directly in the host kernel with zero daemon hops on the hot path.
//! Passing the shared backing fd + pipe fds via `SCM_RIGHTS` (brokered by
//! `wc-hl-manager` or inherited across `fork`) gives true cross-process
//! `eventfd` semantics across separate HVF boxes.

use std::io;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

pub const EFD_SEMAPHORE: u32 = 1;
pub const EFD_CLOEXEC: u32 = 0o200_0000;
pub const EFD_NONBLOCK: u32 = 0o4000;

/// Header magic stored in the 4 KiB backing file so `hl` can transparently
/// identify a `CrossEventFd` arriving over `AF_UNIX` `SCM_RIGHTS` (PipeWire,
/// D-Bus, systemd) without altering the Unix socket wire protocol.
pub const EVENTFD_MAGIC: u64 = 0x5743_4546_4430_3031; // "WCEFD001"

#[repr(C)]
struct EventFdShared {
    magic: u64,
    id: u64,
    counter: AtomicU64,
    flags: AtomicU32,
    _pad: u32,
}

const PAGE_LEN: usize = 4096;

pub struct CrossEventFd {
    backing_fd: OwnedFd,
    read_fd: OwnedFd,
    write_fd: OwnedFd,
    shared: NonNull<EventFdShared>,
}

// SAFETY: `EventFdShared` uses only atomic operations and the fds are owned.
unsafe impl Send for CrossEventFd {}
unsafe impl Sync for CrossEventFd {}

fn set_nonblock_cloexec(fd: i32) -> io::Result<()> {
    // SAFETY: fcntl on a valid newly created fd.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd_flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    if fd_flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn create_unlinked_backing() -> io::Result<OwnedFd> {
    let mut tmpl = b"/tmp/wc-hl-efd-XXXXXX\0".to_vec();
    // SAFETY: writable NUL-terminated template for mkstemp.
    let raw = unsafe { libc::mkstemp(tmpl.as_mut_ptr().cast()) };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // Unlink immediately so no leftover file survives a crash.
    unsafe {
        libc::unlink(tmpl.as_ptr().cast());
    }
    // SAFETY: mkstemp returned an owned valid fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };
    let fd_flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFD) };
    if fd_flags >= 0 {
        unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, fd_flags | libc::FD_CLOEXEC) };
    }
    if unsafe { libc::ftruncate(fd.as_raw_fd(), PAGE_LEN as libc::off_t) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

fn map_shared(fd: BorrowedFd<'_>) -> io::Result<NonNull<EventFdShared>> {
    // SAFETY: regular 4096-byte file mapped MAP_SHARED read/write.
    let ptr = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            PAGE_LEN,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            fd.as_raw_fd(),
            0,
        )
    };
    if ptr == libc::MAP_FAILED {
        return Err(io::Error::last_os_error());
    }
    Ok(NonNull::new(ptr.cast()).expect("mmap returned null"))
}

impl CrossEventFd {
    pub fn new(initval: u64, flags: u32) -> io::Result<Self> {
        Self::new_with_id(0, initval, flags)
    }

    pub fn new_with_id(id: u64, initval: u64, flags: u32) -> io::Result<Self> {
        let backing_fd = create_unlinked_backing()?;
        let mut fds = [0i32; 2];
        // SAFETY: valid 2-element array for pipe(2).
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: pipe returned two owned fds.
        let read_fd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let write_fd = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        set_nonblock_cloexec(read_fd.as_raw_fd())?;
        set_nonblock_cloexec(write_fd.as_raw_fd())?;

        let shared = map_shared(unsafe { BorrowedFd::borrow_raw(backing_fd.as_raw_fd()) })?;
        // SAFETY: page was freshly zeroed by ftruncate; initialize header and atomics.
        let s = unsafe { shared.as_ptr().as_mut().unwrap() };
        s.magic = EVENTFD_MAGIC;
        s.id = id;
        s.counter.store(initval, Ordering::Release);
        s.flags.store(flags & EFD_SEMAPHORE, Ordering::Release);

        let efd = Self {
            backing_fd,
            read_fd,
            write_fd,
            shared,
        };
        if initval > 0 {
            efd.signal_pipe();
        }
        Ok(efd)
    }

    /// Inspect an arbitrary host fd received over `SCM_RIGHTS`. Returns
    /// `Some(id)` if it is a registered `CrossEventFd` backing file.
    pub fn probe_backing_fd(raw_fd: i32) -> Option<u64> {
        if raw_fd < 0 {
            return None;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
            return None;
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size != PAGE_LEN as libc::off_t {
            return None;
        }
        let mut hdr = [0u8; 16];
        let n = unsafe { libc::pread(raw_fd, hdr.as_mut_ptr().cast(), hdr.len(), 0) };
        if n != hdr.len() as isize {
            return None;
        }
        let magic = u64::from_le_bytes(hdr[0..8].try_into().ok()?);
        let id = u64::from_le_bytes(hdr[8..16].try_into().ok()?);
        if magic == EVENTFD_MAGIC && id != 0 {
            Some(id)
        } else {
            None
        }
    }

    pub fn id(&self) -> u64 {
        // SAFETY: mapping lives for the lifetime of `self`.
        unsafe { self.shared.as_ref().id }
    }

    pub fn clone_backing_fd(&self) -> io::Result<OwnedFd> {
        self.backing_fd.try_clone()
    }

    /// Adopt an existing `CrossEventFd` from three duplicated host descriptors
    /// (transferred via `SCM_RIGHTS` or `fork`).
    pub fn from_fds(backing_fd: OwnedFd, read_fd: OwnedFd, write_fd: OwnedFd) -> io::Result<Self> {
        set_nonblock_cloexec(read_fd.as_raw_fd())?;
        set_nonblock_cloexec(write_fd.as_raw_fd())?;
        let shared = map_shared(unsafe { BorrowedFd::borrow_raw(backing_fd.as_raw_fd()) })?;
        Ok(Self {
            backing_fd,
            read_fd,
            write_fd,
            shared,
        })
    }

    pub fn try_clone_fds(&self) -> io::Result<(OwnedFd, OwnedFd, OwnedFd)> {
        Ok((
            self.backing_fd.try_clone()?,
            self.read_fd.try_clone()?,
            self.write_fd.try_clone()?,
        ))
    }

    /// Host fd that becomes readable whenever the eventfd counter is non-zero.
    pub fn poll_fd(&self) -> i32 {
        self.read_fd.as_raw_fd()
    }

    pub fn backing_raw_fd(&self) -> i32 {
        self.backing_fd.as_raw_fd()
    }

    fn signal_pipe(&self) {
        let byte = [1u8];
        // Unconditionally write a wake byte so edge-triggered monitors
        // (XNU kqueue EVFILT_READ | EV_CLEAR and Linux epoll EPOLLET) fire on
        // every eventfd write, matching Linux eventfd_write() -> wake_up_locked_poll().
        // If the host pipe buffer fills up after many unread writes (e.g.
        // mio::Waker::wake()), drain a partial 4096-byte chunk without emptying
        // the pipe (preserving level-triggered readiness) and retry so the
        // edge-triggered wakeup still fires reliably.
        for attempt in 0..4 {
            let mut err;
            loop {
                let n = unsafe { libc::write(self.write_fd.as_raw_fd(), byte.as_ptr().cast(), 1) };
                if n > 0 {
                    return;
                }
                err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
                if err != libc::EINTR {
                    break;
                }
            }
            if attempt < 3 && (err == libc::EAGAIN || err == libc::EWOULDBLOCK) {
                let mut scratch = [0u8; 4096];
                loop {
                    let r = unsafe {
                        libc::read(
                            self.read_fd.as_raw_fd(),
                            scratch.as_mut_ptr().cast(),
                            scratch.len(),
                        )
                    };
                    if r < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                        continue;
                    }
                    break;
                }
                continue;
            }
            return;
        }
    }

    fn drain_pipe(&self) {
        let mut buf = [0u8; 64];
        loop {
            let n = unsafe { libc::read(self.read_fd.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
        }
    }

    /// Linux `eventfd` write semantics. Returns `Err(-EAGAIN)` if adding `val`
    /// would overflow `u64::MAX - 1`, or `Err(-EINVAL)` for `u64::MAX`.
    pub fn write(&self, val: u64) -> Result<(), i32> {
        if val == u64::MAX {
            return Err(-libc::EINVAL);
        }
        if val == 0 {
            return Ok(());
        }
        // SAFETY: mapping lives for the lifetime of `self`.
        let s = unsafe { self.shared.as_ref() };
        loop {
            let cur = s.counter.load(Ordering::Acquire);
            if u64::MAX - 1 - cur < val {
                return Err(-libc::EAGAIN);
            }
            let next = cur + val;
            if s.counter
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                self.signal_pipe();
                return Ok(());
            }
        }
    }

    /// Linux `eventfd` non-blocking read semantics. Returns `Err(-EAGAIN)` when
    /// the counter is 0. Respects `EFD_SEMAPHORE`.
    pub fn try_read(&self) -> Result<u64, i32> {
        let s = unsafe { self.shared.as_ref() };
        let semaphore = (s.flags.load(Ordering::Acquire) & EFD_SEMAPHORE) != 0;
        loop {
            let cur = s.counter.load(Ordering::Acquire);
            if cur == 0 {
                self.drain_pipe();
                // Recheck after drain to prevent missed wakeup race.
                if s.counter.load(Ordering::Acquire) == 0 {
                    return Err(-libc::EAGAIN);
                }
                self.signal_pipe();
                continue;
            }
            let (take, next) = if semaphore { (1, cur - 1) } else { (cur, 0) };
            if s.counter
                .compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                if next == 0 {
                    self.drain_pipe();
                    if s.counter.load(Ordering::Acquire) > 0 {
                        self.signal_pipe();
                    }
                }
                return Ok(take);
            }
        }
    }

    /// Blocking read using `poll(2)` on the host wake pipe.
    pub fn read_blocking(&self) -> Result<u64, i32> {
        loop {
            match self.try_read() {
                Ok(v) => return Ok(v),
                Err(e) if e == -libc::EAGAIN => {
                    let mut pfd = libc::pollfd {
                        fd: self.read_fd.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    };
                    let rc = unsafe { libc::poll(&mut pfd, 1, -1) };
                    if rc < 0 {
                        let err = io::Error::last_os_error()
                            .raw_os_error()
                            .unwrap_or(libc::EINTR);
                        if err == libc::EINTR {
                            return Err(-libc::EINTR);
                        }
                        return Err(-err);
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }
}

impl Drop for CrossEventFd {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.shared.as_ptr().cast(), PAGE_LEN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_box_eventfd_accumulates_and_wakes_peer() {
        let a = CrossEventFd::new(0, 0).unwrap();
        let (b_fd, r_fd, w_fd) = a.try_clone_fds().unwrap();
        let b = CrossEventFd::from_fds(b_fd, r_fd, w_fd).unwrap();

        assert_eq!(b.try_read(), Err(-libc::EAGAIN));

        // Writer in box A signals twice; reader in box B sees sum and pollable fd.
        a.write(3).unwrap();
        a.write(4).unwrap();
        let mut pfd = libc::pollfd {
            fd: b.poll_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 100) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);
        assert_eq!(b.try_read().unwrap(), 7);
        assert_eq!(b.try_read(), Err(-libc::EAGAIN));
    }

    #[test]
    fn semaphore_mode_decrements_by_one() {
        let e = CrossEventFd::new(2, EFD_SEMAPHORE).unwrap();
        assert_eq!(e.try_read().unwrap(), 1);
        assert_eq!(e.try_read().unwrap(), 1);
        assert_eq!(e.try_read(), Err(-libc::EAGAIN));
    }

    #[test]
    fn probe_identifies_registered_backing_fd() {
        let e = CrossEventFd::new_with_id(42, 1, 0).unwrap();
        assert_eq!(e.id(), 42);
        assert_eq!(CrossEventFd::probe_backing_fd(e.backing_raw_fd()), Some(42));
        // Pipe end is not a regular backing file.
        assert_eq!(CrossEventFd::probe_backing_fd(e.poll_fd()), None);
        // Unregistered local eventfd (id=0) returns None.
        let local = CrossEventFd::new(0, 0).unwrap();
        assert_eq!(CrossEventFd::probe_backing_fd(local.backing_raw_fd()), None);
    }

    struct EdgeWatcher {
        fd: OwnedFd,
    }

    impl EdgeWatcher {
        #[cfg(target_os = "linux")]
        fn new(target_fd: i32) -> Self {
            let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            assert!(ep >= 0, "epoll_create1 failed: {}", io::Error::last_os_error());
            let mut ev = libc::epoll_event {
                events: (libc::EPOLLIN | libc::EPOLLET) as u32,
                u64: target_fd as u64,
            };
            let rc = unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, target_fd, &mut ev) };
            assert_eq!(rc, 0, "epoll_ctl ADD failed: {}", io::Error::last_os_error());
            Self {
                fd: unsafe { OwnedFd::from_raw_fd(ep) },
            }
        }

        #[cfg(target_os = "linux")]
        fn wait_ready(&self, timeout_ms: i32) -> bool {
            let mut ev = libc::epoll_event { events: 0, u64: 0 };
            let n = unsafe { libc::epoll_wait(self.fd.as_raw_fd(), &mut ev, 1, timeout_ms) };
            assert!(n >= 0, "epoll_wait failed: {}", io::Error::last_os_error());
            n == 1 && (ev.events & (libc::EPOLLIN as u32)) != 0
        }

        #[cfg(target_os = "macos")]
        fn new(target_fd: i32) -> Self {
            let kq = unsafe { libc::kqueue() };
            assert!(kq >= 0, "kqueue failed: {}", io::Error::last_os_error());
            let kev = libc::kevent {
                ident: target_fd as libc::uintptr_t,
                filter: libc::EVFILT_READ,
                flags: libc::EV_ADD | libc::EV_ENABLE | libc::EV_CLEAR,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let rc = unsafe { libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
            assert_eq!(rc, 0, "kevent ADD failed: {}", io::Error::last_os_error());
            Self {
                fd: unsafe { OwnedFd::from_raw_fd(kq) },
            }
        }

        #[cfg(target_os = "macos")]
        fn wait_ready(&self, timeout_ms: i32) -> bool {
            let mut ev = libc::kevent {
                ident: 0,
                filter: 0,
                flags: 0,
                fflags: 0,
                data: 0,
                udata: std::ptr::null_mut(),
            };
            let ts = libc::timespec {
                tv_sec: (timeout_ms / 1000) as libc::time_t,
                tv_nsec: ((timeout_ms % 1000) * 1_000_000) as libc::c_long,
            };
            let n = unsafe {
                libc::kevent(
                    self.fd.as_raw_fd(),
                    std::ptr::null(),
                    0,
                    &mut ev,
                    1,
                    &ts,
                )
            };
            assert!(n >= 0, "kevent wait failed: {}", io::Error::last_os_error());
            n == 1 && ev.filter == libc::EVFILT_READ
        }
    }

    #[test]
    fn epollet_delivers_distinct_wakeups_without_read() {
        let e = CrossEventFd::new(0, 0).unwrap();
        let watcher = EdgeWatcher::new(e.poll_fd());

        assert!(!watcher.wait_ready(0), "empty eventfd must not be ready");

        // First write wakes edge-triggered monitor.
        e.write(1).unwrap();
        assert!(
            watcher.wait_ready(100),
            "first write(1) must deliver edge-triggered wakeup"
        );
        assert!(
            !watcher.wait_ready(0),
            "edge must clear after first wakeup is observed"
        );

        // Second write WITHOUT calling try_read() must still deliver a second
        // distinct edge-triggered wakeup (required by mio::Waker / EPOLLET).
        e.write(1).unwrap();
        assert!(
            watcher.wait_ready(100),
            "second write(1) without read must deliver distinct edge-triggered wakeup"
        );
        assert!(!watcher.wait_ready(0));

        assert_eq!(e.try_read().unwrap(), 2);
        assert_eq!(e.try_read(), Err(-libc::EAGAIN));
    }

    #[test]
    fn seventy_thousand_unread_writes_preserve_wakeup_and_counter() {
        let e = CrossEventFd::new(0, 0).unwrap();
        let watcher = EdgeWatcher::new(e.poll_fd());

        // Fill the 64 KiB host pipe buffer completely without reading the eventfd.
        for _ in 0..65_536 {
            e.write(1).unwrap();
        }
        assert!(
            watcher.wait_ready(100),
            "edge wakeup expected after filling pipe"
        );
        assert!(!watcher.wait_ready(0));

        // 65,537th write exercises EAGAIN -> partial 4096-byte drain -> retry.
        e.write(1).unwrap();
        assert!(
            watcher.wait_ready(100),
            "write past full pipe must still deliver edge-triggered wakeup"
        );

        // Partial drain must keep the pipe non-empty for level-triggered waiters.
        let mut pfd = libc::pollfd {
            fd: e.poll_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 1);
        assert_ne!(pfd.revents & libc::POLLIN, 0);

        // Continue up to 69,999 unread writes, clear the edge, then issue the
        // 70,000th write and confirm the final wakeup is never lost.
        for _ in 0..(70_000 - 65_537 - 1) {
            e.write(1).unwrap();
        }
        assert!(watcher.wait_ready(100));
        assert!(!watcher.wait_ready(0));

        e.write(1).unwrap();
        assert!(
            watcher.wait_ready(100),
            "70,000th unread write must still deliver final edge-triggered wakeup"
        );

        assert_eq!(e.try_read().unwrap(), 70_000);
        assert_eq!(e.try_read(), Err(-libc::EAGAIN));

        pfd.revents = 0;
        assert_eq!(unsafe { libc::poll(&mut pfd, 1, 0) }, 0);
    }
}
