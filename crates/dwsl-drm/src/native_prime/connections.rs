//! Bounded owner connections serviced by a single nonblocking `poll(2)` reactor.
//! Idle owners retain their registrations without an idle timer, and closing a
//! client socket revokes its registrations promptly without waiting for another
//! compositor accept turn.
#[cfg(target_os = "macos")]
use super::no_sigpipe;
use super::{Owner, REQUEST_LEN, Registry, dispatch_frame, invalid, peer_uid};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

/// One native owner connection can multiplex many tokens (and revoke individual
/// nonces via `n == 0` unregister frames). Keeping `MAX_CONNECTIONS = 2048`
/// also preserves compatibility with runtimes that open one connection per
/// backing; because registrations retain zero token FDs, each connection uses
/// only 1 socket FD.
pub const MAX_CONNECTIONS: usize = 2048;
/// Accept at most 32 connections per compositor turn, including rejected excess
/// connections. A permanently full listen queue cannot starve rendering.
pub const ACCEPT_BUDGET: usize = 32;
/// Bound per-connection frames processed in one poll turn so one busy client
/// cannot starve other owners.
const MAX_FRAMES_PER_TURN: usize = 8;

#[derive(Default, Debug, PartialEq, Eq)]
pub struct AcceptReport {
    pub accepted: usize,
    pub rejected: usize,
}

struct Shared {
    inbox: Mutex<Vec<(UnixStream, Owner)>>,
    active: AtomicUsize,
    shutdown: AtomicBool,
}

struct Reactor {
    wake_tx: Option<UnixStream>,
    worker: Option<JoinHandle<()>>,
}

struct Conn {
    stream: UnixStream,
    owner: Owner,
    buf: [u8; REQUEST_LEN],
    read: usize,
    pending_fd: Option<OwnedFd>,
    pending_ack: Option<u8>,
}

enum Step {
    Wait,
    Closed,
}

impl Conn {
    fn new(stream: UnixStream, owner: Owner) -> Self {
        Self {
            stream,
            owner,
            buf: [0u8; REQUEST_LEN],
            read: 0,
            pending_fd: None,
            pending_ack: None,
        }
    }

    fn poll_events(&self) -> libc::c_short {
        if self.pending_ack.is_some() {
            libc::POLLOUT
        } else {
            libc::POLLIN
        }
    }

    fn flush_ack(&mut self) -> Step {
        let Some(ack) = self.pending_ack else {
            return Step::Wait;
        };
        match try_send_ack(&self.stream, ack) {
            Ok(true) => {
                self.pending_ack = None;
                Step::Wait
            }
            Ok(false) => Step::Wait,
            Err(_) => Step::Closed,
        }
    }

    fn handle(&mut self, revents: libc::c_short) -> Step {
        if revents & libc::POLLNVAL != 0 {
            return Step::Closed;
        }
        if self.pending_ack.is_some() {
            if revents & libc::POLLOUT != 0 {
                if matches!(self.flush_ack(), Step::Closed) {
                    return Step::Closed;
                }
            } else if revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                return Step::Closed;
            }
            if self.pending_ack.is_some() {
                return Step::Wait;
            }
        }
        if revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            return Step::Wait;
        }
        let mut progressed = false;
        for _ in 0..MAX_FRAMES_PER_TURN {
            if self.read == 0 {
                match try_recv_first(&self.stream, &mut self.buf) {
                    Ok(RecvFirst::WouldBlock) => {
                        if !progressed && revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                            return Step::Closed;
                        }
                        return Step::Wait;
                    }
                    Ok(RecvFirst::Eof) => return Step::Closed,
                    Ok(RecvFirst::Got(fd, n)) => {
                        progressed = true;
                        self.pending_fd = fd;
                        self.read = n;
                    }
                    Err(_) => return Step::Closed,
                }
            }
            while self.read < REQUEST_LEN {
                match (&self.stream).read(&mut self.buf[self.read..]) {
                    Ok(0) => return Step::Closed,
                    Ok(n) => {
                        progressed = true;
                        self.read += n;
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        if !progressed && revents & (libc::POLLERR | libc::POLLHUP) != 0 {
                            return Step::Closed;
                        }
                        return Step::Wait;
                    }
                    Err(_) => return Step::Closed,
                }
            }
            let fd = self.pending_fd.take();
            self.read = 0;
            let result = dispatch_frame(&self.owner, fd, &self.buf);
            let ack = u8::from(result.is_err());
            match try_send_ack(&self.stream, ack) {
                Ok(true) => {
                    // The bounded frame was consumed completely. A rejected
                    // registration does not revoke this owner's live entries.
                }
                Ok(false) => {
                    self.pending_ack = Some(ack);
                    return Step::Wait;
                }
                Err(_) => return Step::Closed,
            }
        }
        Step::Wait
    }
}

enum RecvFirst {
    WouldBlock,
    Eof,
    Got(Option<OwnedFd>, usize),
}

fn try_recv_first(stream: &UnixStream, bytes: &mut [u8; REQUEST_LEN]) -> io::Result<RecvFirst> {
    // Aligned, bounded control buffer. Adopt every received FD before checking
    // count/truncation, so malformed requests cannot leak descriptor rights.
    let mut control = [0usize; 64];
    let mut iov = libc::iovec {
        iov_base: bytes.as_mut_ptr().cast(),
        iov_len: REQUEST_LEN,
    };
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control.as_mut_ptr().cast();
    msg.msg_controllen = std::mem::size_of_val(&control) as _;
    #[cfg(target_os = "linux")]
    let recv_flags = libc::MSG_CMSG_CLOEXEC | libc::MSG_DONTWAIT;
    #[cfg(not(target_os = "linux"))]
    let recv_flags = libc::MSG_DONTWAIT;
    let n = loop {
        let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, recv_flags) };
        if n < 0 && io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
            continue;
        }
        break n;
    };
    if n < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(RecvFirst::WouldBlock);
        }
        return Err(err);
    }
    let mut fds = Vec::new();
    let mut bad = false;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let base = libc::CMSG_LEN(0) as usize;
                let len = (*c).cmsg_len as usize;
                if len < base || !(len - base).is_multiple_of(std::mem::size_of::<libc::c_int>()) {
                    bad = true;
                    break;
                }
                for i in 0..(len - base) / std::mem::size_of::<libc::c_int>() {
                    fds.push(OwnedFd::from_raw_fd(std::ptr::read_unaligned(
                        libc::CMSG_DATA(c).cast::<libc::c_int>().add(i),
                    )));
                }
            } else {
                bad = true;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    if n == 0 && fds.is_empty() {
        return Ok(RecvFirst::Eof);
    }
    if bad
        || n == 0
        || (n as usize) > REQUEST_LEN
        || msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) != 0
        || fds.len() > 1
    {
        return Err(invalid("expected at most one token FD"));
    }
    let fd = fds.pop();
    if let Some(ref fd) = fd
        && unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(RecvFirst::Got(fd, n as usize))
}

fn try_send_ack(stream: &UnixStream, ack: u8) -> io::Result<bool> {
    #[cfg(target_os = "linux")]
    let flags = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
    #[cfg(not(target_os = "linux"))]
    let flags = libc::MSG_DONTWAIT;
    loop {
        let n = unsafe { libc::send(stream.as_raw_fd(), (&ack as *const u8).cast(), 1, flags) };
        if n == 1 {
            return Ok(true);
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(false);
            }
            return Err(err);
        }
        return Ok(false);
    }
}

fn drain_wake(wake_rx: &mut UnixStream) {
    let mut scratch = [0u8; 64];
    loop {
        match wake_rx.read(&mut scratch) {
            Ok(0) => break,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn run_reactor(mut wake_rx: UnixStream, shared: Arc<Shared>) {
    let mut conns: Vec<Conn> = Vec::new();
    let mut pollfds: Vec<libc::pollfd> = Vec::new();
    loop {
        if let Ok(mut inbox) = shared.inbox.lock() {
            for (stream, owner) in inbox.drain(..) {
                conns.push(Conn::new(stream, owner));
            }
        }
        if shared.shutdown.load(Ordering::Acquire) {
            break;
        }
        pollfds.clear();
        pollfds.push(libc::pollfd {
            fd: wake_rx.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for conn in &conns {
            pollfds.push(libc::pollfd {
                fd: conn.stream.as_raw_fd(),
                events: conn.poll_events(),
                revents: 0,
            });
        }
        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as libc::nfds_t, -1) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            std::thread::sleep(std::time::Duration::from_millis(1));
            continue;
        }
        if pollfds[0].revents != 0 {
            drain_wake(&mut wake_rx);
            if shared.shutdown.load(Ordering::Acquire) {
                break;
            }
        }
        let mut index = 0;
        while index < conns.len() {
            let revents = pollfds[index + 1].revents;
            if revents != 0 && matches!(conns[index].handle(revents), Step::Closed) {
                // Swap-remove drops the Conn (closing the socket FD and
                // dropping its Owner so Registry entries are revoked at once).
                pollfds.swap_remove(index + 1);
                let closed = conns.swap_remove(index);
                drop(closed);
                shared.active.fetch_sub(1, Ordering::AcqRel);
            } else {
                index += 1;
            }
        }
    }
    let dropped = conns.len();
    conns.clear();
    if let Ok(mut inbox) = shared.inbox.lock() {
        let extra = inbox.len();
        inbox.clear();
        shared.active.fetch_sub(dropped + extra, Ordering::AcqRel);
    } else {
        shared.active.fetch_sub(dropped, Ordering::AcqRel);
    }
}

pub struct Connections {
    shared: Arc<Shared>,
    reactor: Option<Reactor>,
    limit: usize,
    budget: usize,
}

impl Default for Connections {
    fn default() -> Self {
        Self::with_limits(MAX_CONNECTIONS, ACCEPT_BUDGET)
    }
}

impl Connections {
    fn with_limits(limit: usize, budget: usize) -> Self {
        Self {
            shared: Arc::new(Shared {
                inbox: Mutex::new(Vec::new()),
                active: AtomicUsize::new(0),
                shutdown: AtomicBool::new(false),
            }),
            reactor: None,
            limit,
            budget,
        }
    }

    pub fn active_count(&self) -> usize {
        self.shared.active.load(Ordering::Acquire)
    }

    fn ensure_reactor(&mut self) -> io::Result<()> {
        if self.reactor.is_some() {
            return Ok(());
        }
        let (wake_rx, wake_tx) = UnixStream::pair()?;
        wake_rx.set_nonblocking(true)?;
        wake_tx.set_nonblocking(true)?;
        #[cfg(target_os = "macos")]
        no_sigpipe(&wake_tx)?;
        let shared = self.shared.clone();
        let worker = std::thread::Builder::new()
            .name("prime-owners".into())
            .spawn(move || run_reactor(wake_rx, shared))?;
        self.reactor = Some(Reactor {
            wake_tx: Some(wake_tx),
            worker: Some(worker),
        });
        Ok(())
    }

    fn wake(&self) {
        if let Some(wake_tx) = self.reactor.as_ref().and_then(|r| r.wake_tx.as_ref()) {
            let mut w = wake_tx;
            let _ = w.write(&[1]);
        }
    }

    /// `listener` must be nonblocking. Reject excess/new failed connections by
    /// closing only that new socket. Existing owners never get evicted.
    pub fn accept_pending(
        &mut self,
        listener: &UnixListener,
        registry: &Registry,
    ) -> io::Result<AcceptReport> {
        let mut report = AcceptReport::default();
        let expected_uid = unsafe { libc::geteuid() };
        let mut queued = false;
        // EINTR consumes a turn slot too. Signals cannot turn the bounded
        // accept phase into an unbounded loop.
        for _ in 0..self.budget {
            let stream = match listener.accept() {
                Ok((stream, _)) => stream,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                // Descriptor/socket pressure leaves requests queued. Do not
                // terminate the compositor or revoke existing transport owners.
                Err(error)
                    if matches!(
                        error.raw_os_error(),
                        Some(libc::EMFILE | libc::ENFILE | libc::ENOMEM | libc::ENOBUFS)
                    ) =>
                {
                    break;
                }
                Err(error) => return Err(error),
            };
            if self.shared.active.load(Ordering::Acquire) >= self.limit {
                report.rejected += 1;
                continue;
            }
            if stream.set_nonblocking(true).is_err() {
                report.rejected += 1;
                continue;
            }
            #[cfg(target_os = "macos")]
            if no_sigpipe(&stream).is_err() {
                report.rejected += 1;
                continue;
            }
            if peer_uid(&stream).ok() != Some(expected_uid) {
                report.rejected += 1;
                continue;
            }
            if self.ensure_reactor().is_err() {
                report.rejected += 1;
                continue;
            }
            let Ok(owner) = registry.owner() else {
                report.rejected += 1;
                continue;
            };
            let Ok(mut inbox) = self.shared.inbox.lock() else {
                report.rejected += 1;
                continue;
            };
            self.shared.active.fetch_add(1, Ordering::AcqRel);
            inbox.push((stream, owner));
            queued = true;
            report.accepted += 1;
        }
        if queued {
            self.wake();
        }
        Ok(report)
    }
}

impl Drop for Connections {
    fn drop(&mut self) {
        self.shared.shutdown.store(true, Ordering::Release);
        if let Some(mut reactor) = self.reactor.take() {
            if let Some(mut wake_tx) = reactor.wake_tx.take() {
                let _ = wake_tx.write(&[1]);
                drop(wake_tx);
            }
            if let Some(worker) = reactor.worker.take() {
                let _ = worker.join();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct Socket {
        listener: UnixListener,
        path: std::path::PathBuf,
    }
    impl Socket {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let path = std::env::temp_dir().join(format!(
                "prime-accept-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            let listener = UnixListener::bind(&path).unwrap();
            listener.set_nonblocking(true).unwrap();
            Self { listener, path }
        }
    }
    impl Drop for Socket {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    #[cfg(target_os = "linux")]
    fn wait_for_active(owners: &Connections, expected: usize) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while owners.active_count() != expected {
            assert!(
                std::time::Instant::now() < deadline,
                "timed out waiting for active_count == {expected} (got {})",
                owners.active_count()
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        }
    }

    #[test]
    fn idle_at_cap_leaves_existing_owners_and_other_event_loop_work_running() {
        let socket = Socket::new();
        let registry = Registry::default();
        let mut owners = Connections::with_limits(2, 1);
        let first = UnixStream::connect(&socket.path).unwrap();
        let second = UnixStream::connect(&socket.path).unwrap();
        let mut rejected = UnixStream::connect(&socket.path).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        let driver = std::thread::spawn(move || {
            let mut render_turns = 0;
            for expected in [
                AcceptReport {
                    accepted: 1,
                    rejected: 0,
                },
                AcceptReport {
                    accepted: 1,
                    rejected: 0,
                },
                AcceptReport {
                    accepted: 0,
                    rejected: 1,
                },
            ] {
                assert_eq!(
                    owners.accept_pending(&socket.listener, &registry).unwrap(),
                    expected
                );
                // This is the compositor work scheduled after each accept
                // phase. No GPU or actual rendered-frame claim is made here.
                render_turns += 1;
                tx.send(render_turns).unwrap();
            }
            assert_eq!(owners.active_count(), 2);
            // Keep idle owners alive through another empty accept/render turn.
            assert_eq!(
                owners.accept_pending(&socket.listener, &registry).unwrap(),
                AcceptReport::default()
            );
            tx.send(render_turns + 1).unwrap();
            drop(owners);
        });
        for turn in 1..=4 {
            assert_eq!(
                rx.recv_timeout(std::time::Duration::from_secs(5)).unwrap(),
                turn
            );
        }
        rejected
            .set_read_timeout(Some(std::time::Duration::from_secs(1)))
            .unwrap();
        assert_eq!(rejected.read(&mut [0]).unwrap(), 0);
        drop(first);
        drop(second);
        driver.join().unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn exceeds_old_128_cap_and_reclaims_closed_owners_promptly() {
        use crate::token_wire::Token;
        use std::os::fd::AsFd;

        let make_token = |idx: usize| -> (OwnedFd, Vec<u8>) {
            let token = Token {
                size: 16384,
                nonce: [idx as u8; 16],
                name: format!("/tmp/sv-prime-cap-{idx}"),
                record: String::new(),
            };
            let bytes = token.encode();
            let fd =
                unsafe { libc::memfd_create(c"prime-cap-test".as_ptr(), libc::MFD_CLOEXEC) };
            assert!(fd >= 0);
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            assert_eq!(
                unsafe { libc::ftruncate(fd.as_raw_fd(), token.size as _) },
                0
            );
            assert_eq!(
                unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
                bytes.len() as _
            );
            (fd, bytes)
        };

        const { assert!(MAX_CONNECTIONS >= 1024) };
        let socket = Socket::new();
        let registry = Registry::default();
        let mut owners = Connections::default();

        // Register 192 concurrent live backings (well past the old 128 cap)
        // serviced by the single reactor thread.
        const COUNT: usize = 192;
        let mut live: Vec<(UnixStream, OwnedFd)> = Vec::with_capacity(COUNT);
        for i in 0..COUNT {
            let mut client = UnixStream::connect(&socket.path).unwrap();
            client
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            let report = owners.accept_pending(&socket.listener, &registry).unwrap();
            assert_eq!(report.accepted, 1);
            assert_eq!(report.rejected, 0);
            let (fd, bytes) = make_token(i);
            super::super::register(&mut client, fd.as_fd(), &bytes).unwrap();
            assert!(registry.import(fd.as_fd()).is_ok());
            live.push((client, fd));
        }
        assert_eq!(owners.active_count(), COUNT);

        // Drop half of the client sockets and verify the reactor reclaims their
        // connection slots and revokes their registry entries promptly without
        // needing another accept_pending call.
        let half = COUNT / 2;
        let dropped_fds: Vec<OwnedFd> = live.drain(..half).map(|(client, fd)| {
            drop(client);
            fd
        }).collect();
        wait_for_active(&owners, COUNT - half);
        for fd in &dropped_fds {
            assert!(
                registry.import(fd.as_fd()).is_err(),
                "revoked backing must not remain discoverable after owner close"
            );
        }
        // Remaining live owners stay intact.
        for (_, fd) in &live {
            assert!(registry.import(fd.as_fd()).is_ok());
        }

        // Dropping the rest returns active_count to zero.
        live.clear();
        wait_for_active(&owners, 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn stalled_partial_sender_does_not_block_other_owners() {
        use crate::token_wire::Token;
        use std::os::fd::AsFd;

        let socket = Socket::new();
        let registry = Registry::default();
        let mut owners = Connections::default();

        // Client 1 sends only byte 0 + FD and stalls mid-frame.
        let stalled = UnixStream::connect(&socket.path).unwrap();
        let mut healthy = UnixStream::connect(&socket.path).unwrap();
        healthy
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        let report = owners.accept_pending(&socket.listener, &registry).unwrap();
        assert_eq!(report.accepted, 2);

        let token = Token {
            size: 16384,
            nonce: [0x42; 16],
            name: "/tmp/sv-prime-healthy".into(),
            record: String::new(),
        };
        let bytes = token.encode();
        let fd = unsafe { libc::memfd_create(c"prime-stall-test".as_ptr(), libc::MFD_CLOEXEC) };
        assert!(fd >= 0);
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        assert_eq!(
            unsafe { libc::ftruncate(fd.as_raw_fd(), token.size as _) },
            0
        );
        assert_eq!(
            unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
            bytes.len() as _
        );

        // Send only 1 byte + fd on `stalled`, withholding the other 451 bytes.
        let mut one = [bytes.len() as u8];
        let mut control = [0usize; 8];
        let mut iov = libc::iovec {
            iov_base: one.as_mut_ptr().cast(),
            iov_len: 1,
        };
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.as_mut_ptr().cast();
        msg.msg_controllen =
            unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as _) } as _;
        unsafe {
            let c = libc::CMSG_FIRSTHDR(&msg);
            (*c).cmsg_level = libc::SOL_SOCKET;
            (*c).cmsg_type = libc::SCM_RIGHTS;
            (*c).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as _) as _;
            std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<libc::c_int>(), fd.as_raw_fd());
            assert_eq!(libc::sendmsg(stalled.as_raw_fd(), &msg, libc::MSG_NOSIGNAL), 1);
        }

        // Healthy client must still complete registration immediately.
        super::super::register(&mut healthy, fd.as_fd(), &bytes).unwrap();
        assert!(registry.import(fd.as_fd()).is_ok());

        drop(stalled);
        wait_for_active(&owners, 1);
        assert!(registry.import(fd.as_fd()).is_ok());
        drop(healthy);
        wait_for_active(&owners, 0);
        assert!(registry.import(fd.as_fd()).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn reactor_handles_fdless_unregister_and_rejects_malformed_frames() {
        use crate::token_wire::Token;
        use std::os::fd::AsFd;

        let make_token = |nonce: [u8; 16]| -> (OwnedFd, Vec<u8>) {
            let token = Token {
                size: 16384,
                nonce,
                name: "/tmp/sv-prime-unreg".into(),
                record: String::new(),
            };
            let bytes = token.encode();
            let fd =
                unsafe { libc::memfd_create(c"prime-unreg-test".as_ptr(), libc::MFD_CLOEXEC) };
            assert!(fd >= 0);
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            assert_eq!(
                unsafe { libc::ftruncate(fd.as_raw_fd(), token.size as _) },
                0
            );
            assert_eq!(
                unsafe { libc::pwrite(fd.as_raw_fd(), bytes.as_ptr().cast(), bytes.len(), 0) },
                bytes.len() as _
            );
            (fd, bytes)
        };

        let socket = Socket::new();
        let registry = Registry::default();
        let mut owners = Connections::default();
        let mut client = UnixStream::connect(&socket.path).unwrap();
        client
            .set_read_timeout(Some(std::time::Duration::from_secs(5)))
            .unwrap();
        assert_eq!(
            owners.accept_pending(&socket.listener, &registry).unwrap().accepted,
            1
        );

        let nonce_a = [0xaa; 16];
        let nonce_b = [0xbb; 16];
        let (fd_a, hdr_a) = make_token(nonce_a);
        let (fd_b, hdr_b) = make_token(nonce_b);
        super::super::register(&mut client, fd_a.as_fd(), &hdr_a).unwrap();
        super::super::register(&mut client, fd_b.as_fd(), &hdr_b).unwrap();
        assert!(registry.import(fd_a.as_fd()).is_ok());
        assert!(registry.import(fd_b.as_fd()).is_ok());

        // Malformed: n == 0 with non-zero padding gets ACK 1 and leaves connection alive.
        let mut bad = [0u8; REQUEST_LEN];
        bad[4..20].copy_from_slice(&nonce_b);
        bad[451] = 0xff;
        client.write_all(&bad).unwrap();
        let mut ack = [255u8; 1];
        client.read_exact(&mut ack).unwrap();
        assert_eq!(ack[0], 1);
        assert!(registry.import(fd_b.as_fd()).is_ok());

        // Malformed: n > 0 with no FD gets ACK 1 and leaves connection alive.
        let mut no_fd = [0u8; REQUEST_LEN];
        no_fd[..4].copy_from_slice(&(hdr_a.len() as u32).to_le_bytes());
        no_fd[4..4 + hdr_a.len()].copy_from_slice(&hdr_a);
        client.write_all(&no_fd).unwrap();
        client.read_exact(&mut ack).unwrap();
        assert_eq!(ack[0], 1);

        // Valid FD-less unregister revokes nonce_a while leaving nonce_b alive.
        super::super::unregister(&mut client, &nonce_a).unwrap();
        assert!(registry.import(fd_a.as_fd()).is_err());
        assert!(registry.import(fd_b.as_fd()).is_ok());

        drop(client);
        wait_for_active(&owners, 0);
        assert!(registry.import(fd_b.as_fd()).is_err());
    }
}
