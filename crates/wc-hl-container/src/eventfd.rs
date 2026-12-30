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

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd};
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

static NEXT_LOCAL_EFD_ID: AtomicU64 = AtomicU64::new(1);

fn next_local_eventfd_id() -> u64 {
    let seq = NEXT_LOCAL_EFD_ID.fetch_add(1, Ordering::Relaxed);
    let pid = u64::from(std::process::id());
    let id = (pid << 32) | (seq & 0xffff_ffff);
    if id == 0 { 1 } else { id }
}

fn validate_backing_fd(fd: BorrowedFd<'_>) -> io::Result<()> {
    // SAFETY: libc::stat contains only fields with valid all-zero representations.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size != PAGE_LEN as libc::off_t {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(())
}

fn validate_pipe_fd(fd: BorrowedFd<'_>, expected_accmode: libc::c_int) -> io::Result<()> {
    // SAFETY: libc::stat contains only fields with valid all-zero representations.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFIFO {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: F_GETFL takes no extra arguments and only inspects the live fd.
    let fl = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    if fl < 0 {
        return Err(io::Error::last_os_error());
    }
    if (fl & libc::O_ACCMODE) != expected_accmode {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    Ok(())
}

pub struct CrossEventFd {
    backing_fd: OwnedFd,
    read_fd: std::fs::File,
    write_fd: std::fs::File,
    shared: NonNull<EventFdShared>,
}

// SAFETY: `EventFdShared` uses only atomic operations and the fds are owned.
unsafe impl Send for CrossEventFd {}
// SAFETY: Concurrent accesses use atomic fields and the mapping lives until Drop.
unsafe impl Sync for CrossEventFd {}

fn map_shared(fd: BorrowedFd<'_>) -> io::Result<NonNull<EventFdShared>> {
    // Validate regular file + minimum length before mmap so a truncated or
    // non-regular fd received over SCM_RIGHTS can never trigger SIGBUS.
    // SAFETY: libc::stat contains only fields with valid all-zero representations.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size < PAGE_LEN as libc::off_t {
        return Err(io::Error::from_raw_os_error(libc::EINVAL));
    }
    // SAFETY: regular file of at least PAGE_LEN bytes mapped MAP_SHARED read/write.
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
    let Some(mapping) = NonNull::new(ptr) else {
        // SAFETY: mmap succeeded at address zero. Release the entire unused mapping.
        unsafe {
            libc::munmap(ptr, PAGE_LEN);
        }
        return Err(io::ErrorKind::InvalidData.into());
    };
    Ok(mapping.cast())
}

impl CrossEventFd {
    pub fn new(initval: u64, flags: u32) -> io::Result<Self> {
        Self::new_with_id(0, initval, flags)
    }

    /// Create a process-local `CrossEventFd` with a unique non-zero ID stamped
    /// into its shared backing page so `probe_backing_fd()` recognizes it on
    /// peer-to-peer `SCM_RIGHTS` and Binder transfers with zero manager RPCs.
    pub fn new_local(initval: u64, flags: u32) -> io::Result<Self> {
        Self::new_with_id(next_local_eventfd_id(), initval, flags)
    }

    pub fn new_with_id(id: u64, initval: u64, flags: u32) -> io::Result<Self> {
        if initval == u64::MAX {
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        let backing_fd = wc_unix_ipc::create_private_shm("wc-hl-efd", PAGE_LEN)?;
        // Both ends must travel over SCM_RIGHTS. A coalescing WakePipe cannot
        // export its writer or report EAGAIN for the EPOLLET retry below.
        let (read_fd, write_fd) = crate::drm::create_nonblock_pipe()?;
        let mut shared = map_shared(backing_fd.as_fd())?;
        // SAFETY: page was freshly zeroed by ftruncate; initialize header and atomics.
        let s = unsafe { shared.as_mut() };
        s.magic = EVENTFD_MAGIC;
        s.id = id;
        s.counter.store(initval, Ordering::Release);
        s.flags.store(flags & EFD_SEMAPHORE, Ordering::Release);

        let efd = Self {
            backing_fd,
            read_fd: read_fd.into(),
            write_fd: write_fd.into(),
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
        // SAFETY: libc::stat contains only fields with valid all-zero representations.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: fstat receives writable stat storage and only borrows the descriptor.
        if unsafe { libc::fstat(raw_fd, &mut st) } != 0 {
            return None;
        }
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_size != PAGE_LEN as libc::off_t {
            return None;
        }
        let mut hdr = [0u8; 16];
        let mut read_so_far = 0usize;
        while read_so_far < hdr.len() {
            // SAFETY: The output buffer covers the requested byte count at this offset.
            let n = unsafe {
                libc::pread(
                    raw_fd,
                    hdr[read_so_far..].as_mut_ptr().cast(),
                    hdr.len() - read_so_far,
                    read_so_far as libc::off_t,
                )
            };
            if n < 0 {
                if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return None;
            }
            if n == 0 {
                return None;
            }
            read_so_far += n as usize;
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

    /// Verify that `candidate_fd` refers to the exact same unlinked regular
    /// backing inode (`(st_dev, st_ino)`) as this `CrossEventFd`.
    pub fn matches_backing_fd(&self, candidate_fd: i32) -> bool {
        if candidate_fd < 0 {
            return false;
        }
        // SAFETY: libc::stat is all-integer POD.
        let mut st_cand: libc::stat = unsafe { std::mem::zeroed() };
        let mut st_self: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: both fds are checked non-negative and live for the syscall.
        if unsafe { libc::fstat(candidate_fd, &mut st_cand) } != 0
            || unsafe { libc::fstat(self.backing_fd.as_raw_fd(), &mut st_self) } != 0
        {
            return false;
        }
        (st_cand.st_mode & libc::S_IFMT) == libc::S_IFREG
            && st_cand.st_dev == st_self.st_dev
            && st_cand.st_ino == st_self.st_ino
    }

    /// Adopt an existing `CrossEventFd` from three duplicated host descriptors
    /// (transferred via `SCM_RIGHTS`, Binder, or `fork`).
    ///
    /// Strictly validates that `backing_fd` is an exact `PAGE_LEN`-byte regular
    /// file stamped with `EVENTFD_MAGIC`, `read_fd` is an `O_RDONLY` FIFO, and
    /// `write_fd` is an `O_WRONLY` FIFO before mapping or mutating fd flags.
    pub fn from_fds(backing_fd: OwnedFd, read_fd: OwnedFd, write_fd: OwnedFd) -> io::Result<Self> {
        validate_backing_fd(backing_fd.as_fd())?;
        validate_pipe_fd(read_fd.as_fd(), libc::O_RDONLY)?;
        validate_pipe_fd(write_fd.as_fd(), libc::O_WRONLY)?;
        let shared = map_shared(backing_fd.as_fd())?;
        // SAFETY: `shared` is freshly mapped for `PAGE_LEN` bytes.
        let magic = unsafe { shared.as_ref().magic };
        if magic != EVENTFD_MAGIC {
            // SAFETY: unmap the exact mapping created by `map_shared` above.
            unsafe {
                libc::munmap(shared.as_ptr().cast(), PAGE_LEN);
            }
            return Err(io::Error::from_raw_os_error(libc::EINVAL));
        }
        if let Err(err) = crate::drm::set_nonblock_cloexec(&read_fd)
            .and_then(|()| crate::drm::set_nonblock_cloexec(&write_fd))
        {
            // SAFETY: unmap the exact mapping created by `map_shared` above.
            unsafe {
                libc::munmap(shared.as_ptr().cast(), PAGE_LEN);
            }
            return Err(err);
        }
        Ok(Self {
            backing_fd,
            read_fd: read_fd.into(),
            write_fd: write_fd.into(),
            shared,
        })
    }

    pub fn try_clone_fds(&self) -> io::Result<(OwnedFd, OwnedFd, OwnedFd)> {
        Ok((
            self.backing_fd.try_clone()?,
            self.read_fd.try_clone()?.into(),
            self.write_fd.try_clone()?.into(),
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
            match (&self.write_fd).write_all(&byte) {
                Err(err) if attempt < 3 && err.kind() == io::ErrorKind::WouldBlock => {
                    let mut scratch = [0; 4096];
                    while matches!((&self.read_fd).read(&mut scratch), Err(e) if e.kind() == io::ErrorKind::Interrupted)
                    {
                    }
                }
                _ => return,
            }
        }
    }

    fn drain_pipe(&self) {
        let mut buf = [0; 64];
        while matches!((&self.read_fd).read(&mut buf), Ok(n) if n > 0) {}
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
            if (u64::MAX - 1).saturating_sub(cur) < val {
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
        // SAFETY: The page stays mapped while self is borrowed and the counter is atomic.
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
                    // Keep EINTR observable to the guest. poll_fds retries it.
                    // SAFETY: pfd is one writable entry borrowing the live pipe.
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
        // SAFETY: Drop has exclusive access to the original page mapping and length.
        unsafe {
            libc::munmap(self.shared.as_ptr().cast(), PAGE_LEN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::fd::FromRawFd;

    #[test]
    fn cross_box_eventfd_accumulates_and_wakes_peer() {
        let a = CrossEventFd::new(0, 0).unwrap();
        let (b_fd, r_fd, w_fd) = a.try_clone_fds().unwrap();
        let b = CrossEventFd::from_fds(b_fd, r_fd, w_fd).unwrap();

        assert_eq!(b.try_read(), Err(-libc::EAGAIN));

        // Writer in box A signals twice; reader in box B sees sum and pollable fd.
        a.write(3).unwrap();
        a.write(4).unwrap();
        let mut pfd = [wc_unix_ipc::PollEntry::new(b.read_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 100).unwrap(), 1);
        assert_ne!(pfd[0].revents & libc::POLLIN, 0);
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
            // SAFETY: EPOLL_CLOEXEC is a valid flag and no pointers are passed.
            let ep = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
            assert!(
                ep >= 0,
                "epoll_create1 failed: {}",
                io::Error::last_os_error()
            );
            let mut ev = libc::epoll_event {
                events: (libc::EPOLLIN | libc::EPOLLET) as u32,
                u64: target_fd as u64,
            };
            // SAFETY: The target is open and ev is initialized for EPOLL_CTL_ADD.
            let rc = unsafe { libc::epoll_ctl(ep, libc::EPOLL_CTL_ADD, target_fd, &mut ev) };
            assert_eq!(
                rc,
                0,
                "epoll_ctl ADD failed: {}",
                io::Error::last_os_error()
            );
            Self {
                // SAFETY: The successful syscall transferred a fresh descriptor, adopted exactly once.
                fd: unsafe { OwnedFd::from_raw_fd(ep) },
            }
        }

        #[cfg(target_os = "linux")]
        fn wait_ready(&self, timeout_ms: i32) -> bool {
            let mut ev = libc::epoll_event { events: 0, u64: 0 };
            // SAFETY: The output slot can hold the single requested epoll event.
            let n = unsafe { libc::epoll_wait(self.fd.as_raw_fd(), &mut ev, 1, timeout_ms) };
            assert!(n >= 0, "epoll_wait failed: {}", io::Error::last_os_error());
            n == 1 && (ev.events & (libc::EPOLLIN as u32)) != 0
        }

        #[cfg(target_os = "macos")]
        fn new(target_fd: i32) -> Self {
            // SAFETY: kqueue takes no arguments and returns a fresh descriptor on success.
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
            // SAFETY: The change and event counts match the supplied kevent storage.
            let rc =
                unsafe { libc::kevent(kq, &kev, 1, std::ptr::null_mut(), 0, std::ptr::null()) };
            assert_eq!(rc, 0, "kevent ADD failed: {}", io::Error::last_os_error());
            Self {
                // SAFETY: The successful syscall transferred a fresh descriptor, adopted exactly once.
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
            // SAFETY: The change and event counts match the supplied kevent storage.
            let n =
                unsafe { libc::kevent(self.fd.as_raw_fd(), std::ptr::null(), 0, &mut ev, 1, &ts) };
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
        let mut pfd = [wc_unix_ipc::PollEntry::new(e.read_fd.as_fd(), libc::POLLIN)];
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 1);
        assert_ne!(pfd[0].revents & libc::POLLIN, 0);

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

        pfd[0].revents = 0;
        assert_eq!(wc_unix_ipc::poll_fds(&mut pfd, 0).unwrap(), 0);
    }

    #[test]
    fn from_fds_rejects_truncated_and_non_regular_backing_fds_without_sigbus() {
        // 0-byte regular file must be rejected before mmap (prevents SIGBUS).
        let empty = wc_unix_ipc::create_private_shm("wc-efd-empty", 0).unwrap();
        let (r1, w1) = crate::drm::create_nonblock_pipe().unwrap();
        assert!(CrossEventFd::from_fds(empty, r1, w1).is_err());

        // Under-sized regular file (< PAGE_LEN) must be rejected before mmap.
        let short = wc_unix_ipc::create_private_shm("wc-efd-short", 64).unwrap();
        let (r2, w2) = crate::drm::create_nonblock_pipe().unwrap();
        assert!(CrossEventFd::from_fds(short, r2, w2).is_err());

        // Non-regular fd (pipe) must be rejected cleanly.
        let (pipe_bad, _pipe_peer) = crate::drm::create_nonblock_pipe().unwrap();
        let (r3, w3) = crate::drm::create_nonblock_pipe().unwrap();
        assert!(CrossEventFd::from_fds(pipe_bad, r3, w3).is_err());
    }

    #[test]
    fn rejects_u64_max_initval_and_write_never_underflows_on_corrupted_counter() {
        let err = CrossEventFd::new(u64::MAX, 0).err().expect("u64::MAX must fail");
        assert_eq!(err.raw_os_error(), Some(libc::EINVAL));
        let err2 = CrossEventFd::new_with_id(7, u64::MAX, 0)
            .err()
            .expect("u64::MAX with id must fail");
        assert_eq!(err2.raw_os_error(), Some(libc::EINVAL));

        // Even if shared memory is corrupted to u64::MAX externally, write()
        // must return -EAGAIN instead of panicking on subtraction underflow.
        let e = CrossEventFd::new(0, 0).unwrap();
        // SAFETY: `e` owns the live shared page mapping in this test.
        unsafe {
            e.shared.as_ref().counter.store(u64::MAX, Ordering::Release);
        }
        assert_eq!(e.write(1), Err(-libc::EAGAIN));
        assert_eq!(e.write(u64::MAX), Err(-libc::EINVAL));
        assert_eq!(e.write(0), Ok(()));
    }

    #[test]
    fn new_local_stamps_nonzero_id_transfers_over_scm_rights_and_from_fds_validates_strictly() {
        use std::os::unix::net::UnixStream;

        let e1 = CrossEventFd::new_local(5, 0).unwrap();
        let e2 = CrossEventFd::new_local(0, 0).unwrap();
        assert_ne!(e1.id(), 0);
        assert_ne!(e2.id(), 0);
        assert_ne!(e1.id(), e2.id());
        assert_eq!(
            CrossEventFd::probe_backing_fd(e1.backing_raw_fd()),
            Some(e1.id())
        );

        // Peer-to-peer 3-FD SCM_RIGHTS transfer over UnixStream::pair with zero manager RPCs.
        let (tx, rx) = UnixStream::pair().unwrap();
        let (b, r, w) = e1.try_clone_fds().unwrap();
        let raw = [b.as_raw_fd(), r.as_raw_fd(), w.as_raw_fd()];
        crate::protocol::send_frame(tx.as_raw_fd(), b"efd", &raw).unwrap();
        drop((b, r, w));
        let (payload, mut recv_fds) = crate::protocol::recv_frame(rx.as_raw_fd()).unwrap();
        assert_eq!(payload, b"efd");
        assert_eq!(recv_fds.len(), 3);
        let rw = recv_fds.pop().unwrap();
        let rr = recv_fds.pop().unwrap();
        let rb = recv_fds.pop().unwrap();
        assert_eq!(CrossEventFd::probe_backing_fd(rb.as_raw_fd()), Some(e1.id()));
        let adopted = CrossEventFd::from_fds(rb, rr, rw).unwrap();
        assert_eq!(adopted.try_read().unwrap(), 5);
        adopted.write(9).unwrap();
        assert_eq!(e1.try_read().unwrap(), 9);

        // Strict validation: wrong magic in 4096-byte regular file must be rejected.
        let bad_magic = wc_unix_ipc::create_private_shm("wc-efd-badmagic", PAGE_LEN).unwrap();
        let (r_ok, w_ok) = crate::drm::create_nonblock_pipe().unwrap();
        assert!(CrossEventFd::from_fds(bad_magic, r_ok, w_ok).is_err());

        // Oversized regular file (!= PAGE_LEN) must be rejected.
        let big = wc_unix_ipc::create_private_shm("wc-efd-big", PAGE_LEN * 2).unwrap();
        let (r_ok2, w_ok2) = crate::drm::create_nonblock_pipe().unwrap();
        assert!(CrossEventFd::from_fds(big, r_ok2, w_ok2).is_err());

        // Swapped pipe ends (O_WRONLY passed as read_fd, O_RDONLY passed as write_fd) rejected.
        let (b_sw, r_sw, w_sw) = e1.try_clone_fds().unwrap();
        assert!(CrossEventFd::from_fds(b_sw, w_sw, r_sw).is_err());

        // Non-FIFO (regular file) passed as read_fd or write_fd rejected.
        let (b_nf, _r_nf, w_nf) = e1.try_clone_fds().unwrap();
        let reg_not_pipe = wc_unix_ipc::create_private_shm("wc-efd-regpipe", 16).unwrap();
        assert!(CrossEventFd::from_fds(b_nf, reg_not_pipe, w_nf).is_err());
    }
}
