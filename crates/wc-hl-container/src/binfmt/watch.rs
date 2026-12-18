//! Blocking event pump. Call wait_and_sync from the session owner's event loop.
use super::mirror::Mirror;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::time::Duration;

pub struct BinfmtDirWatcher {
    mirror: Mirror,
    queue: OwnedFd,
    watches: Vec<(i64, String)>,
    #[cfg(not(target_os = "linux"))]
    _files: Vec<std::fs::File>,
}
impl BinfmtDirWatcher {
    pub fn new(mirror: Mirror) -> io::Result<Self> {
        #[cfg(target_os = "linux")]
        // SAFETY: inotify_init1 has no pointer arguments.
        let fd = unsafe { libc::inotify_init1(libc::IN_CLOEXEC | libc::IN_NONBLOCK) };
        #[cfg(not(target_os = "linux"))]
        // SAFETY: kqueue takes no arguments.
        let fd = unsafe { libc::kqueue() };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: successful creation returned a fresh descriptor.
        let queue = unsafe { OwnedFd::from_raw_fd(fd) };
        let mut watches = Vec::new();
        #[cfg(not(target_os = "linux"))]
        let mut files = Vec::new();
        for (id, slot) in &mirror.registry.slots {
            if slot.host.starts_with("/nix/store") {
                continue;
            }
            #[cfg(target_os = "linux")]
            let key = {
                use std::{ffi::CString, os::unix::ffi::OsStrExt};
                let path = CString::new(slot.host.as_os_str().as_bytes())?;
                let mask = libc::IN_CREATE
                    | libc::IN_DELETE
                    | libc::IN_MOVED_FROM
                    | libc::IN_MOVED_TO
                    | libc::IN_CLOSE_WRITE
                    | libc::IN_ATTRIB
                    | libc::IN_DELETE_SELF
                    | libc::IN_MOVE_SELF;
                // SAFETY: queue is live and path is NUL terminated.
                let wd = unsafe { libc::inotify_add_watch(fd, path.as_ptr(), mask) };
                if wd < 0 {
                    return Err(io::Error::last_os_error());
                }
                i64::from(wd)
            };
            #[cfg(not(target_os = "linux"))]
            let key = {
                let file = std::fs::File::open(&slot.host)?;
                // SAFETY: zero is a valid initial value for all kevent fields.
                let mut ev: libc::kevent = unsafe { std::mem::zeroed() };
                ev.ident = file.as_raw_fd() as _;
                ev.filter = libc::EVFILT_VNODE;
                ev.flags = libc::EV_ADD | libc::EV_CLEAR;
                ev.fflags =
                    libc::NOTE_WRITE | libc::NOTE_DELETE | libc::NOTE_RENAME | libc::NOTE_EXTEND;
                // SAFETY: one initialized change, no output entries, live descriptors.
                if unsafe { libc::kevent(fd, &ev, 1, std::ptr::null_mut(), 0, std::ptr::null()) }
                    < 0
                {
                    return Err(io::Error::last_os_error());
                }
                files.push(file);
                ev.ident as i64
            };
            watches.push((key, id.clone()));
            mirror.sync_slot(id, false)?;
        }
        Ok(Self {
            mirror,
            queue,
            watches,
            #[cfg(not(target_os = "linux"))]
            _files: files,
        })
    }
    pub fn watched_slots(&self) -> usize {
        self.watches.len()
    }
    /// None sleeps indefinitely. A timeout returns zero without scanning.
    pub fn wait_and_sync(&mut self, timeout: Option<Duration>) -> io::Result<usize> {
        let mut poll = libc::pollfd {
            fd: self.queue.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ms = timeout.map_or(-1, |t| t.as_millis().min(i32::MAX as u128) as i32);
        // SAFETY: poll references one writable pollfd for the duration of the call.
        match unsafe { libc::poll(&mut poll, 1, ms) } {
            -1 => return Err(io::Error::last_os_error()),
            0 => return Ok(0),
            _ => {}
        }
        #[cfg(target_os = "linux")]
        let keys = {
            let mut buf = [0u8; 16384];
            // SAFETY: buf is writable for exactly buf.len() bytes.
            let n = unsafe { libc::read(poll.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            let mut keys = std::collections::HashSet::new();
            let mut offset = 0;
            let size = size_of::<libc::inotify_event>();
            while offset + size <= n as usize {
                // SAFETY: a full kernel event header is available, without alignment assumptions.
                let event = unsafe {
                    buf.as_ptr()
                        .add(offset)
                        .cast::<libc::inotify_event>()
                        .read_unaligned()
                };
                keys.insert(i64::from(event.wd));
                offset += size + event.len as usize;
            }
            keys
        };
        #[cfg(not(target_os = "linux"))]
        let keys = {
            let mut event = std::mem::MaybeUninit::<libc::kevent>::uninit();
            let zero = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: no changes and one writable output record.
            let n =
                unsafe { libc::kevent(poll.fd, std::ptr::null(), 0, event.as_mut_ptr(), 1, &zero) };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                return Ok(0);
            }
            // SAFETY: kevent returned one initialized event.
            [unsafe { event.assume_init() }.ident as i64]
        };
        let mut count = 0;
        for (key, id) in &self.watches {
            if keys.contains(key) || keys.contains(&-1) {
                self.mirror.sync_slot(id, true)?;
                count += 1;
            }
        }
        Ok(count)
    }
}
