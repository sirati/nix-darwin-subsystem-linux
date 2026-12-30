use crate::ipc::*;
use std::{
    collections::BTreeSet,
    io, mem,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use wc_net_core::{
    protocol::*,
    sandbox_policy,
    vswitch::{ipv4_subnet_special_addrs, is_blocked_isolated_egress},
};

/// Maximum concurrent pinned datagram relays per host interface worker.
const MAX_DGRAM_RELAYS: usize = 512;
/// Idle expiry for pinned datagram relays so abandoned sockets cannot leak FDs.
const DGRAM_RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Maximum single UDP/ICMP datagram payload forwarded by the relay.
const DGRAM_MAX_PACKET: usize = 65536;

#[cfg(target_os = "linux")]
const DGRAM_SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL;
#[cfg(not(target_os = "linux"))]
const DGRAM_SEND_FLAGS: libc::c_int = libc::MSG_DONTWAIT;

fn check(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

struct RawSockAddr {
    storage: libc::sockaddr_storage,
    len: libc::socklen_t,
}

impl RawSockAddr {
    fn from_std(target: SocketAddr) -> Self {
        // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
        let mut storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let len = match target {
            SocketAddr::V4(x) => {
                // SAFETY: `sockaddr_in` fits inside `sockaddr_storage` with compatible alignment.
                let s4 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
                s4.sin_family = libc::AF_INET as _;
                s4.sin_port = x.port().to_be();
                s4.sin_addr.s_addr = u32::from_ne_bytes(x.ip().octets());
                #[cfg(target_os = "macos")]
                {
                    s4.sin_len = size_of::<libc::sockaddr_in>() as _;
                }
                size_of::<libc::sockaddr_in>() as libc::socklen_t
            }
            SocketAddr::V6(x) => {
                // SAFETY: `sockaddr_in6` fits inside `sockaddr_storage` with compatible alignment.
                let s6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
                s6.sin6_family = libc::AF_INET6 as _;
                s6.sin6_port = x.port().to_be();
                s6.sin6_addr.s6_addr = x.ip().octets();
                s6.sin6_scope_id = x.scope_id();
                #[cfg(target_os = "macos")]
                {
                    s6.sin6_len = size_of::<libc::sockaddr_in6>() as _;
                }
                size_of::<libc::sockaddr_in6>() as libc::socklen_t
            }
        };
        Self { storage, len }
    }

    fn as_ptr(&self) -> *const libc::sockaddr {
        (&self.storage as *const libc::sockaddr_storage).cast()
    }
}

fn std_from_sockaddr(storage: &libc::sockaddr_storage, len: libc::socklen_t) -> Option<SocketAddr> {
    match storage.ss_family as libc::c_int {
        libc::AF_INET if (len as usize) >= size_of::<libc::sockaddr_in>() => {
            // SAFETY: `len` covers a full `sockaddr_in` written by the kernel.
            let s4 = unsafe { ptr::read_unaligned(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(s4.sin_addr.s_addr.to_ne_bytes());
            let port = u16::from_be(s4.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 if (len as usize) >= size_of::<libc::sockaddr_in6>() => {
            // SAFETY: `len` covers a full `sockaddr_in6` written by the kernel.
            let s6 = unsafe { ptr::read_unaligned(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(s6.sin6_addr.s6_addr);
            let port = u16::from_be(s6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(ip, port, 0, s6.sin6_scope_id)))
        }
        _ => None,
    }
}

fn make_nonblocking_pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [-1 as RawFd; 2];
    // SAFETY: `fds` is a valid 2-element output array for `pipe`.
    check(unsafe { libc::pipe(fds.as_mut_ptr()) })?;
    // SAFETY: both descriptors were freshly created by `pipe`.
    let rd = unsafe { OwnedFd::from_raw_fd(fds[0]) };
    let wr = unsafe { OwnedFd::from_raw_fd(fds[1]) };
    for fd in [rd.as_raw_fd(), wr.as_raw_fd()] {
        // SAFETY: `fd` is live and newly created above.
        unsafe {
            check(libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC))?;
            let fl = libc::fcntl(fd, libc::F_GETFL);
            if fl < 0 {
                return Err(io::Error::last_os_error());
            }
            check(libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK))?;
        }
    }
    Ok((rd, wr))
}

fn tune_unix_dgram(fd: RawFd) {
    // Raise AF_UNIX SOCK_DGRAM buffers (especially important on Darwin where
    // default `unpdg_sendspace` is 2048 bytes).
    for opt in [libc::SO_SNDBUF, libc::SO_RCVBUF] {
        for &size in &[262_144i32, 65_536i32, 16_384i32] {
            // SAFETY: live socket fd and valid `c_int` buffer.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&size as *const libc::c_int).cast(),
                    size_of_val(&size) as libc::socklen_t,
                )
            };
            if rc == 0 {
                break;
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let one: libc::c_int = 1;
        // SAFETY: live socket fd and valid `c_int` buffer.
        unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_NOSIGPIPE,
                (&one as *const libc::c_int).cast(),
                size_of_val(&one) as libc::socklen_t,
            );
        }
    }
}

fn clear_socket_error(fd: RawFd) {
    let mut err: libc::c_int = 0;
    let mut len = size_of_val(&err) as libc::socklen_t;
    // SAFETY: live socket fd and initialized output buffer for `SO_ERROR`.
    unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut err as *mut libc::c_int).cast(),
            &mut len,
        );
    }
}

struct DgramRelay {
    unix: OwnedFd,
    host: OwnedFd,
    target: SocketAddr,
    target_raw: RawSockAddr,
    is_icmp: bool,
    last_active: Instant,
}

fn make_pinned_unix_pair() -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(target_os = "linux")]
    {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-element output array for `socketpair`.
        // Linux `AF_UNIX` `SOCK_SEQPACKET` preserves exact datagram boundaries
        // while delivering immediate `POLLHUP` on peer close (which Linux
        // `AF_UNIX` `SOCK_DGRAM` omits), preventing FD leaks on guest close.
        check(unsafe {
            libc::socketpair(
                libc::AF_UNIX,
                libc::SOCK_SEQPACKET | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
                fds.as_mut_ptr(),
            )
        })?;
        // SAFETY: both descriptors were freshly created by `socketpair`.
        let broker_end = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let guest_end = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        tune_unix_dgram(broker_end.as_raw_fd());
        tune_unix_dgram(guest_end.as_raw_fd());
        Ok((broker_end, guest_end))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let (broker_end, guest_end) = UnixDatagram::pair()?;
        broker_end.set_nonblocking(true)?;
        guest_end.set_nonblocking(true)?;
        tune_unix_dgram(broker_end.as_raw_fd());
        tune_unix_dgram(guest_end.as_raw_fd());
        Ok((broker_end.into(), guest_end.into()))
    }
}

#[cfg(not(target_os = "linux"))]
fn is_unix_peer_closed(fd: RawFd) -> bool {
    // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
    let mut peer: libc::sockaddr_storage = unsafe { mem::zeroed() };
    let mut len = size_of_val(&peer) as libc::socklen_t;
    // SAFETY: live socket fd and initialized output buffer.
    let rc = unsafe {
        libc::getpeername(
            fd,
            (&mut peer as *mut libc::sockaddr_storage).cast(),
            &mut len,
        )
    };
    rc < 0
        && matches!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOTCONN | libc::EBADF)
        )
}

struct DgramRelayShared {
    pending: Mutex<Vec<DgramRelay>>,
    wake_wr: OwnedFd,
    active_count: AtomicUsize,
    stop: AtomicBool,
    idle_timeout: Duration,
}

/// Bounded O(1)-thread `poll`-multiplexed datagram relay for isolated
/// namespaces (`ns != 0`). Hands the guest an `AF_UNIX` `SOCK_DGRAM`
/// `socketpair` end while keeping the real host `AF_INET`/`AF_INET6` socket
/// inside `wc-net-iface`, pinned strictly to its validated `target` via
/// `sendto` + `recvfrom` source verification.
struct DgramRelayPool {
    max_relays: usize,
    idle_timeout: Duration,
    shared: Option<Arc<DgramRelayShared>>,
    thread: Option<JoinHandle<()>>,
}

impl DgramRelayPool {
    fn new() -> Self {
        Self::with_limits(MAX_DGRAM_RELAYS, DGRAM_RELAY_IDLE_TIMEOUT)
    }

    fn with_limits(max_relays: usize, idle_timeout: Duration) -> Self {
        Self {
            max_relays: max_relays.max(1),
            idle_timeout,
            shared: None,
            thread: None,
        }
    }

    #[cfg(test)]
    fn active_count(&self) -> usize {
        self.shared
            .as_ref()
            .map(|s| s.active_count.load(Ordering::Acquire))
            .unwrap_or(0)
    }

    fn ensure_started(&mut self) -> io::Result<Arc<DgramRelayShared>> {
        if let Some(shared) = &self.shared {
            return Ok(Arc::clone(shared));
        }
        let (wake_rd, wake_wr) = make_nonblocking_pipe()?;
        let shared = Arc::new(DgramRelayShared {
            pending: Mutex::new(Vec::new()),
            wake_wr,
            active_count: AtomicUsize::new(0),
            stop: AtomicBool::new(false),
            idle_timeout: self.idle_timeout,
        });
        let worker_shared = Arc::clone(&shared);
        let handle = thread::Builder::new()
            .name("wc-net-dgram-relay".into())
            .spawn(move || dgram_relay_loop(wake_rd, worker_shared))?;
        self.shared = Some(Arc::clone(&shared));
        self.thread = Some(handle);
        Ok(shared)
    }

    fn wake(shared: &DgramRelayShared) {
        let byte = 1u8;
        // SAFETY: `wake_wr` is a live non-blocking pipe write end.
        unsafe {
            libc::write(shared.wake_wr.as_raw_fd(), (&byte as *const u8).cast(), 1);
        }
    }

    fn open_pinned(
        &mut self,
        host: OwnedFd,
        target: SocketAddr,
        is_icmp: bool,
    ) -> io::Result<OwnedFd> {
        let shared = self.ensure_started()?;
        let max = self.max_relays;
        if shared
            .active_count
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                (n < max).then_some(n + 1)
            })
            .is_err()
        {
            return Err(io::Error::from_raw_os_error(libc::EMFILE));
        }
        let (broker_end, guest_end) = match make_pinned_unix_pair() {
            Ok(p) => p,
            Err(e) => {
                shared.active_count.fetch_sub(1, Ordering::AcqRel);
                return Err(e);
            }
        };
        let relay = DgramRelay {
            unix: broker_end,
            host,
            target,
            target_raw: RawSockAddr::from_std(target),
            is_icmp,
            last_active: Instant::now(),
        };
        {
            let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
            pending.push(relay);
        }
        Self::wake(&shared);
        Ok(guest_end)
    }
}

impl Drop for DgramRelayPool {
    fn drop(&mut self) {
        if let Some(shared) = self.shared.take() {
            shared.stop.store(true, Ordering::Release);
            Self::wake(&shared);
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn dgram_relay_loop(wake_rd: OwnedFd, shared: Arc<DgramRelayShared>) {
    let mut relays: Vec<DgramRelay> = Vec::new();
    let mut pfds: Vec<libc::pollfd> = Vec::new();
    let mut buf = vec![0u8; DGRAM_MAX_PACKET];
    let wake_fd = wake_rd.as_raw_fd();
    let idle_slice_ms = shared.idle_timeout.as_millis().clamp(50, 1000) as libc::c_int;

    loop {
        {
            let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
            relays.append(&mut *pending);
        }
        if shared.stop.load(Ordering::Acquire) {
            break;
        }

        pfds.clear();
        pfds.push(libc::pollfd {
            fd: wake_fd,
            events: libc::POLLIN,
            revents: 0,
        });
        for relay in &relays {
            pfds.push(libc::pollfd {
                fd: relay.unix.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
            pfds.push(libc::pollfd {
                fd: relay.host.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        let timeout_ms = if relays.is_empty() { -1 } else { idle_slice_ms };
        // SAFETY: `pfds` contains `pfds.len()` initialized `pollfd` entries on live FDs.
        let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            break;
        }
        if (pfds[0].revents & libc::POLLIN) != 0 {
            let mut drain = [0u8; 64];
            loop {
                // SAFETY: `wake_fd` is a live non-blocking pipe read end.
                let n = unsafe { libc::read(wake_fd, drain.as_mut_ptr().cast(), drain.len()) };
                if n <= 0 {
                    break;
                }
            }
        }
        if shared.stop.load(Ordering::Acquire) {
            break;
        }

        let now = Instant::now();
        let mut idx = 0usize;
        while idx < relays.len() {
            let unix_rev = pfds[1 + 2 * idx].revents;
            let host_rev = pfds[1 + 2 * idx + 1].revents;
            let relay = &mut relays[idx];
            let unix_fd = relay.unix.as_raw_fd();
            let host_fd = relay.host.as_raw_fd();
            let mut dead = false;

            if (unix_rev & libc::POLLIN) != 0 {
                for _ in 0..64 {
                    // SAFETY: `unix_fd` is live and `buf` is writable for `buf.len()` bytes.
                    let n = unsafe {
                        libc::recv(
                            unix_fd,
                            buf.as_mut_ptr().cast(),
                            buf.len(),
                            libc::MSG_DONTWAIT,
                        )
                    };
                    if n >= 0 {
                        if cfg!(target_os = "linux")
                            && n == 0
                            && (unix_rev & libc::POLLHUP) != 0
                        {
                            dead = true;
                            break;
                        }
                        relay.last_active = now;
                        // SAFETY: `host_fd` is live, `buf[..n]` is valid, and `target_raw`
                        // holds the immutable validated sockaddr.
                        let _ = unsafe {
                            libc::sendto(
                                host_fd,
                                buf.as_ptr().cast(),
                                n as usize,
                                DGRAM_SEND_FLAGS,
                                relay.target_raw.as_ptr(),
                                relay.target_raw.len,
                            )
                        };
                    } else {
                        let err = io::Error::last_os_error();
                        match err.kind() {
                            io::ErrorKind::WouldBlock => break,
                            io::ErrorKind::Interrupted => continue,
                            _ => {
                                dead = true;
                                break;
                            }
                        }
                    }
                }
            }

            if (unix_rev & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL)) != 0 {
                dead = true;
            }
            #[cfg(not(target_os = "linux"))]
            if !dead && is_unix_peer_closed(unix_fd) {
                dead = true;
            }

            if !dead && (host_rev & libc::POLLIN) != 0 {
                for _ in 0..64 {
                    // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
                    let mut src_storage: libc::sockaddr_storage = unsafe { mem::zeroed() };
                    let mut src_len = size_of_val(&src_storage) as libc::socklen_t;
                    // SAFETY: `host_fd` is live and both output buffers are writable.
                    let n = unsafe {
                        libc::recvfrom(
                            host_fd,
                            buf.as_mut_ptr().cast(),
                            buf.len(),
                            libc::MSG_DONTWAIT,
                            (&mut src_storage as *mut libc::sockaddr_storage).cast(),
                            &mut src_len,
                        )
                    };
                    if n >= 0 {
                        let allowed = std_from_sockaddr(&src_storage, src_len).is_some_and(|src| {
                            src.ip().to_canonical() == relay.target.ip().to_canonical()
                                && (relay.is_icmp || src.port() == relay.target.port())
                        });
                        if !allowed {
                            continue;
                        }
                        relay.last_active = now;
                        // SAFETY: `unix_fd` is live and `buf[..n]` is valid.
                        let sent = unsafe {
                            libc::send(
                                unix_fd,
                                buf.as_ptr().cast(),
                                n as usize,
                                DGRAM_SEND_FLAGS,
                            )
                        };
                        if sent < 0 {
                            let err = io::Error::last_os_error();
                            if matches!(
                                err.raw_os_error(),
                                Some(
                                    libc::ECONNREFUSED
                                        | libc::EPIPE
                                        | libc::ENOTCONN
                                        | libc::EBADF
                                )
                            ) {
                                dead = true;
                                break;
                            }
                        }
                    } else {
                        let err = io::Error::last_os_error();
                        match err.kind() {
                            io::ErrorKind::WouldBlock => break,
                            io::ErrorKind::Interrupted => continue,
                            _ => {
                                clear_socket_error(host_fd);
                                break;
                            }
                        }
                    }
                }
            }

            if !dead && (host_rev & libc::POLLNVAL) != 0 {
                dead = true;
            } else if !dead && (host_rev & libc::POLLERR) != 0 {
                clear_socket_error(host_fd);
            }

            if !dead && now.saturating_duration_since(relay.last_active) >= shared.idle_timeout {
                dead = true;
            }

            if dead {
                relays.swap_remove(idx);
                // Keep `pfds` aligned with `swap_remove`: mirror the swapped tail's revents.
                let last_pair = relays.len();
                if idx < last_pair {
                    pfds[1 + 2 * idx] = pfds[1 + 2 * last_pair];
                    pfds[1 + 2 * idx + 1] = pfds[1 + 2 * last_pair + 1];
                }
                shared.active_count.fetch_sub(1, Ordering::AcqRel);
            } else {
                idx += 1;
            }
        }
    }

    let remaining = relays.len();
    relays.clear();
    if remaining > 0 {
        shared.active_count.fetch_sub(remaining, Ordering::AcqRel);
    }
    let mut pending = shared.pending.lock().unwrap_or_else(|e| e.into_inner());
    let pending_len = pending.len();
    pending.clear();
    if pending_len > 0 {
        shared.active_count.fetch_sub(pending_len, Ordering::AcqRel);
    }
}

fn open_host_socket(index: u32, a: SocketAddr, op: u16) -> io::Result<OwnedFd> {
    if index == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let v4 = a.is_ipv4();
    let family = if v4 { libc::AF_INET } else { libc::AF_INET6 };
    let (kind, proto) = match op {
        OP_NET_TCP_CONNECT | OP_NET_TCP_LISTEN => (libc::SOCK_STREAM, 0),
        OP_NET_ICMP_OPEN => (
            libc::SOCK_DGRAM,
            if v4 {
                libc::IPPROTO_ICMP
            } else {
                libc::IPPROTO_ICMPV6
            },
        ),
        _ => (libc::SOCK_DGRAM, 0),
    };
    let out = socket(family, kind, proto)?;
    let fd = out.as_raw_fd();
    // SAFETY: `fd` is a freshly created socket owned by `out`.
    unsafe {
        #[cfg(target_os = "macos")]
        {
            let (level, opt) = if v4 {
                (libc::IPPROTO_IP, libc::IP_BOUND_IF)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
            };
            check(libc::setsockopt(
                fd,
                level,
                opt,
                (&index as *const u32).cast(),
                4,
            ))?;
        }
        check(libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK))?;
    }
    Ok(out)
}

fn internet(index: u32, a: SocketAddr, op: u16, ns: u64, status: &mut i16) -> io::Result<OwnedFd> {
    if op == OP_NET_UDP_SOCKET && ns != 0 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    let out = open_host_socket(index, a, op)?;
    let fd = out.as_raw_fd();
    // Raw unconnected host UDP/ICMP sockets are strictly limited to root ns 0.
    // Isolated namespaces (`ns != 0`) refuse `OP_NET_UDP_SOCKET` with `-EPERM`
    // and proxy `OP_NET_UDP_CONNECT`, `OP_NET_UDP_SEND`, and `OP_NET_ICMP_OPEN`
    // through `DgramRelayPool` in `host_request`.
    if (op == OP_NET_UDP_SOCKET || op == OP_NET_ICMP_OPEN) && ns == 0 {
        return Ok(out);
    }
    let target = if op == OP_NET_ICMP_OPEN {
        SocketAddr::new(a.ip(), 0)
    } else {
        a
    };
    let raw = RawSockAddr::from_std(target);
    // SAFETY: `fd` is a valid socket owned by `out` and `raw` holds a valid sockaddr.
    unsafe {
        if op == OP_NET_TCP_LISTEN || op == OP_NET_UDP_OPEN {
            if op == OP_NET_TCP_LISTEN {
                let one: libc::c_int = 1;
                check(libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_REUSEADDR,
                    (&one as *const libc::c_int).cast(),
                    size_of_val(&one) as _,
                ))?;
            }
            check(libc::bind(fd, raw.as_ptr(), raw.len))?;
            if op == OP_NET_TCP_LISTEN {
                check(libc::listen(fd, 128))?
            }
        } else if let Err(e) = check(libc::connect(fd, raw.as_ptr(), raw.len)) {
            if !matches!(e.raw_os_error(), Some(libc::EINPROGRESS | libc::EINTR)) {
                return Err(e);
            }
            *status = CONNECTING;
        }
    }
    Ok(out)
}

pub fn run() -> io::Result<()> {
    let _ = raise_nofile_limit();
    let args: Vec<_> = std::env::args().collect();
    let arg = |k: &str| args.windows(2).find(|p| p[0] == k).map(|p| p[1].as_str());
    let host = match arg("--kind") {
        Some("host") => true,
        Some("lo" | "bridge" | "veth") => false,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let index = arg("--index").and_then(|s| s.parse().ok()).unwrap_or(0);
    let s = control()?;
    let mut events = Events::new()?;
    sandbox(&if host {
        sandbox_policy::host_iface(arg("--ifname") == Some("lo0"))
    } else {
        sandbox_policy::virtual_iface()
    })?;
    let mut host_ips = BTreeSet::new();
    let mut relays = DgramRelayPool::new();
    send(&s, &Frame::default(), None)?;
    loop {
        events.wait(&[s.as_raw_fd()])?;
        let (mut f, passed) = recv(&s)?;
        let result = if host {
            host_request(index, &mut host_ips, &mut relays, &mut f)
        } else {
            virtual_request(&mut f, passed)
        };
        let file = match result {
            Ok(fd) => fd,
            Err(e) => {
                f.status = -linux_error(&e);
                f.data.clear();
                None
            }
        };
        send(&s, &f, file.as_ref().map(AsRawFd::as_raw_fd))?;
    }
}

pub fn linux_error(e: &io::Error) -> i16 {
    if e.raw_os_error() == Some(libc::EPERM) {
        return 1;
    }
    match e.kind() {
        io::ErrorKind::WouldBlock => 11,
        io::ErrorKind::ConnectionRefused => 111,
        io::ErrorKind::AddrInUse => 98,
        io::ErrorKind::AddrNotAvailable => 99,
        io::ErrorKind::NetworkUnreachable => 101,
        io::ErrorKind::PermissionDenied => 13,
        _ => e
            .raw_os_error()
            .and_then(|c| i16::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(5),
    }
}

fn host_request(
    index: u32,
    host_ips: &mut BTreeSet<IpAddr>,
    relays: &mut DgramRelayPool,
    f: &mut Frame,
) -> io::Result<Option<OwnedFd>> {
    if f.op == OP_NET_HOST_REFRESH {
        if f.ns != 0 || !f.data.len().is_multiple_of(24) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut updated = BTreeSet::new();
        for chunk in f.data.chunks_exact(24) {
            let addr = parse_address(chunk).map_err(io::Error::from_raw_os_error)?;
            let ip = addr.ip().to_canonical();
            updated.insert(ip);
            // Optional CIDR prefix encoded in the port field (`1..=30`) for IPv4
            // entries also populates subnet network and directed broadcast blocks.
            if let IpAddr::V4(v4) = ip
                && (1..31).contains(&addr.port())
                && let Some((net, bcast)) = ipv4_subnet_special_addrs(v4, addr.port() as u8)
            {
                updated.insert(IpAddr::V4(net));
                updated.insert(IpAddr::V4(bcast));
            }
        }
        *host_ips = updated;
        f.data.clear();
        return Ok(None);
    }
    let a = parse_address(&f.data).map_err(io::Error::from_raw_os_error)?;
    match f.op {
        OP_NET_TCP_LISTEN => {
            if f.ns != 0 {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Transfer ownership of the newly bound TcpListener FD immediately
            // back to the caller/coordinator so `wc-net-iface` holds zero
            // long-lived listener descriptors.
            let l = TcpListener::from(internet(index, a, f.op, f.ns, &mut f.status)?);
            let bound = l.local_addr()?;
            let canonical = SocketAddr::new(bound.ip().to_canonical(), bound.port());
            f.data = address(canonical).to_vec();
            Ok(Some(l.into()))
        }
        OP_NET_TCP_CONNECT | OP_NET_UDP_CONNECT | OP_NET_UDP_SOCKET | OP_NET_UDP_OPEN
        | OP_NET_UDP_SEND | OP_NET_ICMP_OPEN => {
            if f.ns != 0 && f.op == OP_NET_UDP_SOCKET {
                return Err(io::Error::from_raw_os_error(libc::EPERM));
            }
            if f.ns != 0 && f.op == OP_NET_UDP_OPEN {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            // Defense-in-depth: an isolated container namespace (f.ns != 0) must never
            // reach host loopback, unspecified/0.0.0.0/8, link-local (169.254.0.0/16,
            // fe80::/10), multicast (224.0.0.0/4, ff00::/8), broadcast (255.255.255.255),
            // or host-owned NIC IPs through a host egress worker.
            if f.ns != 0
                && (is_blocked_isolated_egress(a.ip())
                    || host_ips.contains(&a.ip().to_canonical()))
            {
                return Err(io::ErrorKind::NetworkUnreachable.into());
            }
            // Isolated namespaces (`ns != 0`) must never receive a raw host
            // `AF_INET`/`AF_INET6` `SOCK_DGRAM` FD on connected UDP/ICMP ops,
            // because the recipient could re-`connect()` or `sendto()` loopback
            // / link-local / host LAN IPs directly. Proxy through a pinned
            // `AF_UNIX` `SOCK_DGRAM` socketpair held by `DgramRelayPool`.
            if f.ns != 0
                && matches!(
                    f.op,
                    OP_NET_UDP_CONNECT | OP_NET_UDP_SEND | OP_NET_ICMP_OPEN
                )
            {
                let host_fd = open_host_socket(index, a, f.op)?;
                let is_icmp = f.op == OP_NET_ICMP_OPEN;
                let target = if is_icmp {
                    SocketAddr::new(a.ip(), 0)
                } else {
                    a
                };
                let guest_fd = relays.open_pinned(host_fd, target, is_icmp)?;
                return Ok(Some(guest_fd));
            }
            let fd = internet(index, a, f.op, f.ns, &mut f.status)?;
            if f.op == OP_NET_UDP_OPEN {
                let sock = std::net::UdpSocket::from(fd);
                let bound = sock.local_addr()?;
                let canonical = SocketAddr::new(bound.ip().to_canonical(), bound.port());
                f.data = address(canonical).to_vec();
                return Ok(Some(sock.into()));
            }
            Ok(Some(fd))
        }
        OP_NET_CLOSE | OP_NET_TCP_ACCEPT => Err(io::ErrorKind::Unsupported.into()),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}

fn virtual_request(f: &mut Frame, file: Option<OwnedFd>) -> io::Result<Option<OwnedFd>> {
    match f.op {
        OP_NET_UDP_SEND => {
            let d = UnixDatagram::from(file.ok_or(io::ErrorKind::InvalidInput)?);
            d.send(&f.data)?;
            f.data.clear();
            Ok(None)
        }
        OP_NET_TCP_CONNECT | OP_NET_TCP_ACCEPT => {
            let s = UnixStream::from(file.ok_or(io::ErrorKind::InvalidInput)?);
            s.peer_addr()?;
            Ok(Some(s.into()))
        }
        OP_NET_ICMP_OPEN => {
            let dst = parse_address(&f.data).map_err(io::Error::from_raw_os_error)?;
            let src = parse_address(&f.data[24..]).map_err(io::Error::from_raw_os_error)?;
            let pair = match (dst.ip(), src.ip()) {
                (IpAddr::V6(a), IpAddr::V6(b)) => Some((a, b)),
                (IpAddr::V4(_), IpAddr::V4(_)) => None,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            f.data = wc_net_core::icmp::echo_reply(&f.data[48..], pair)
                .ok_or(io::ErrorKind::InvalidInput)?;
            Ok(None)
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn assert_unix_dgram_blocks_inet_redirect(fd: RawFd, forbidden: SocketAddr) {
        let mut sock_type: libc::c_int = 0;
        let mut len = size_of_val(&sock_type) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&mut sock_type as *mut libc::c_int).cast(),
                    &mut len,
                )
            },
            0
        );
        #[cfg(target_os = "linux")]
        assert_eq!(sock_type, libc::SOCK_SEQPACKET);
        #[cfg(not(target_os = "linux"))]
        assert_eq!(sock_type, libc::SOCK_DGRAM);

        // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
        let mut local: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut local_len = size_of_val(&local) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockname(
                    fd,
                    (&mut local as *mut libc::sockaddr_storage).cast(),
                    &mut local_len,
                )
            },
            0
        );
        assert_eq!(
            local.ss_family as libc::c_int,
            libc::AF_UNIX,
            "isolated ns dgram proxy must be AF_UNIX, never raw AF_INET/AF_INET6"
        );

        let raw = RawSockAddr::from_std(forbidden);
        // SAFETY: valid sockaddr pointer; kernel must reject AF_INET connect on AF_UNIX fd.
        let connect_rc = unsafe { libc::connect(fd, raw.as_ptr(), raw.len) };
        assert_eq!(
            connect_rc, -1,
            "AF_INET connect() on pinned AF_UNIX proxy FD must fail"
        );

        // On non-Linux (AF_UNIX SOCK_DGRAM), sendto(AF_INET) fails with an error;
        // on Linux (AF_UNIX SOCK_SEQPACKET), the kernel ignores msg_name on a
        // connected socket so traffic can ONLY go to the pinned relay target,
        // never to `forbidden`. Callers also assert `forbidden` receives 0 bytes.
        let payload = b"redirect-attempt";
        // SAFETY: valid payload and sockaddr.
        let sendto_rc = unsafe {
            libc::sendto(
                fd,
                payload.as_ptr().cast(),
                payload.len(),
                DGRAM_SEND_FLAGS,
                raw.as_ptr(),
                raw.len,
            )
        };
        #[cfg(not(target_os = "linux"))]
        assert_eq!(
            sendto_rc, -1,
            "AF_INET sendto() on pinned AF_UNIX proxy FD must fail"
        );
        #[cfg(target_os = "linux")]
        let _ = sendto_rc;
    }

    #[test]
    fn isolated_ns_host_egress_refuses_loopback_unspecified_link_local_and_host_ips() {
        let mut host_ips = BTreeSet::new();
        let mut relays = DgramRelayPool::new();
        let mut sync_data = Vec::new();
        for host_ip in ["192.168.1.50:24", "100.64.0.10:32", "[fd7a:115c:a1e0::1]:0"] {
            sync_data.extend(address(host_ip.parse().unwrap()));
        }
        let mut sync_frame = Frame {
            op: OP_NET_HOST_REFRESH,
            ns: 0,
            data: sync_data,
            ..Default::default()
        };
        assert!(
            host_request(1, &mut host_ips, &mut relays, &mut sync_frame)
                .unwrap()
                .is_none()
        );
        assert!(host_ips.contains(&"192.168.1.50".parse::<IpAddr>().unwrap()));
        assert!(host_ips.contains(&"192.168.1.0".parse::<IpAddr>().unwrap()));
        assert!(host_ips.contains(&"192.168.1.255".parse::<IpAddr>().unwrap()));

        for addr_str in [
            "0.0.0.0:80",
            "0.0.0.1:80",
            "[::]:80",
            "[::ffff:0.0.0.0]:80",
            "[::ffff:0.0.0.1]:80",
            "127.0.0.1:80",
            "127.42.0.1:80",
            "[::1]:80",
            "[::ffff:127.0.0.1]:80",
            "[::ffff:127.99.1.2]:80",
            "169.254.169.254:80",
            "[::ffff:169.254.169.254]:80",
            "[fe80::1]:80",
            "224.0.0.251:5353",
            "239.255.255.250:1900",
            "[::ffff:224.0.0.251]:5353",
            "[::ffff:239.255.255.250]:1900",
            "[ff01::1]:5353",
            "[ff02::1]:80",
            "[ff05::1]:5353",
            "240.0.0.1:80",
            "[::ffff:240.0.0.1]:80",
            "255.255.255.255:67",
            "[::ffff:255.255.255.255]:67",
            "[fec0::1]:80",
            "[100::1]:80",
            "[::192.168.1.50]:80",
            "[64:ff9b::127.0.0.1]:80",
            "[64:ff9b:1::10.0.0.1]:80",
            "192.168.1.50:80",
            "192.168.1.0:80",
            "192.168.1.255:80",
            "[::ffff:192.168.1.50]:80",
            "[::ffff:192.168.1.0]:80",
            "[::ffff:192.168.1.255]:80",
            "100.64.0.10:443",
            "[fd7a:115c:a1e0::1]:443",
        ] {
            let addr: SocketAddr = addr_str.parse().unwrap();
            for op in [
                OP_NET_TCP_CONNECT,
                OP_NET_UDP_CONNECT,
                OP_NET_UDP_SEND,
                OP_NET_ICMP_OPEN,
            ] {
                let mut f = Frame {
                    op,
                    ns: 301,
                    data: address(addr).to_vec(),
                    ..Default::default()
                };
                let err = host_request(1, &mut host_ips, &mut relays, &mut f).unwrap_err();
                assert_eq!(
                    err.kind(),
                    io::ErrorKind::NetworkUnreachable,
                    "op {op} addr {addr_str} must be refused for isolated ns=301"
                );
            }
            let mut udp_sock = Frame {
                op: OP_NET_UDP_SOCKET,
                ns: 301,
                data: address(addr).to_vec(),
                ..Default::default()
            };
            let err = host_request(1, &mut host_ips, &mut relays, &mut udp_sock).unwrap_err();
            assert_eq!(
                err.raw_os_error(),
                Some(libc::EPERM),
                "OP_NET_UDP_SOCKET addr {addr_str} must return EPERM for isolated ns=301"
            );
            assert_eq!(linux_error(&err), 1);
        }
    }

    #[test]
    fn isolated_ns_udp_socket_rejected_with_eperm_while_root_ns_succeeds() {
        let mut host_ips = BTreeSet::new();
        let mut relays = DgramRelayPool::new();

        for addr_str in [
            "1.1.1.1:53",
            "[2606:4700:4700::1111]:53",
            "127.0.0.1:53",
            "169.254.169.254:53",
        ] {
            let mut f = Frame {
                op: OP_NET_UDP_SOCKET,
                ns: 42,
                data: address(addr_str.parse().unwrap()).to_vec(),
                ..Default::default()
            };
            let err = host_request(1, &mut host_ips, &mut relays, &mut f).unwrap_err();
            assert_eq!(err.raw_os_error(), Some(libc::EPERM));
            assert_eq!(linux_error(&err), 1);
        }
        assert_eq!(relays.active_count(), 0);

        // Root namespace (ns == 0) keeps raw unconnected UDP socket behavior unchanged.
        let mut root_req = Frame {
            op: OP_NET_UDP_SOCKET,
            ns: 0,
            data: address("1.1.1.1:53".parse().unwrap()).to_vec(),
            ..Default::default()
        };
        let fd = host_request(1, &mut host_ips, &mut relays, &mut root_req)
            .unwrap()
            .expect("ns == 0 OP_NET_UDP_SOCKET must return raw UDP fd");
        let mut sock_type: libc::c_int = 0;
        let mut len = size_of_val(&sock_type) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_TYPE,
                    (&mut sock_type as *mut libc::c_int).cast(),
                    &mut len,
                )
            },
            0
        );
        assert_eq!(sock_type, libc::SOCK_DGRAM);
        // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
        let mut local: libc::sockaddr_storage = unsafe { mem::zeroed() };
        let mut local_len = size_of_val(&local) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockname(
                    fd.as_raw_fd(),
                    (&mut local as *mut libc::sockaddr_storage).cast(),
                    &mut local_len,
                )
            },
            0
        );
        assert_eq!(local.ss_family as libc::c_int, libc::AF_INET);
    }

    #[test]
    fn host_tcp_listen_returns_owned_listener_fd_with_no_retention() {
        let mut host_ips = BTreeSet::new();
        let mut relays = DgramRelayPool::new();
        let mut f = Frame {
            op: OP_NET_TCP_LISTEN,
            ns: 0,
            data: address("127.0.0.1:0".parse().unwrap()).to_vec(),
            ..Default::default()
        };
        let fd = host_request(1, &mut host_ips, &mut relays, &mut f)
            .unwrap()
            .expect("host OP_NET_TCP_LISTEN must return the TcpListener fd");
        let bound = parse_address(&f.data).unwrap();
        assert_ne!(bound.port(), 0);
        let listener = TcpListener::from(fd);
        assert_eq!(listener.local_addr().unwrap(), bound);

        // Isolated namespaces remain forbidden from host TCP listen.
        let mut bad = Frame {
            op: OP_NET_TCP_LISTEN,
            ns: 301,
            data: address("127.0.0.1:0".parse().unwrap()).to_vec(),
            ..Default::default()
        };
        assert_eq!(
            host_request(1, &mut host_ips, &mut relays, &mut bad)
                .unwrap_err()
                .kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    #[test]
    fn isolated_ns_icmp_open_returns_pinned_unix_proxy_when_kernel_permits_ping_dgram() {
        let mut host_ips = BTreeSet::new();
        let mut relays = DgramRelayPool::new();
        let target: SocketAddr = "1.1.1.1:0".parse().unwrap();
        let mut f = Frame {
            op: OP_NET_ICMP_OPEN,
            ns: 301,
            data: address(target).to_vec(),
            ..Default::default()
        };
        match host_request(1, &mut host_ips, &mut relays, &mut f) {
            Ok(Some(fd)) => {
                assert_unix_dgram_blocks_inet_redirect(
                    fd.as_raw_fd(),
                    "127.0.0.1:9".parse().unwrap(),
                );
                assert_eq!(relays.active_count(), 1);
                drop(fd);
                let deadline = Instant::now() + Duration::from_secs(2);
                while relays.active_count() != 0 && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(10));
                }
                assert_eq!(relays.active_count(), 0, "relay FDs must be reclaimed on close");
            }
            Ok(None) => panic!("expected an owned fd from OP_NET_ICMP_OPEN"),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::NetworkUnreachable
                ) || matches!(
                    e.raw_os_error(),
                    Some(libc::EACCES | libc::EPERM | libc::ENETUNREACH)
                ) =>
            {
                // Unprivileged Linux build sandboxes without ping_group_range or
                // default route cannot open IPPROTO_ICMP dgram sockets.
            }
            Err(e) => panic!("unexpected OP_NET_ICMP_OPEN error: {e:?}"),
        }
    }

    #[test]
    fn isolated_ns_udp_connect_and_send_return_pinned_unix_proxy_immune_to_loopback_redirect() {
        let mut host_ips = BTreeSet::new();
        let mut relays = DgramRelayPool::new();
        let sink = UdpSocket::bind("127.0.0.1:0").unwrap();
        sink.set_nonblocking(true).unwrap();
        let sink_addr = sink.local_addr().unwrap();

        for op in [OP_NET_UDP_CONNECT, OP_NET_UDP_SEND] {
            let mut f = Frame {
                op,
                ns: 301,
                data: address("1.1.1.1:53".parse().unwrap()).to_vec(),
                ..Default::default()
            };
            let fd = host_request(1, &mut host_ips, &mut relays, &mut f)
                .unwrap()
                .expect("isolated UDP connect/send must return pinned proxy FD");
            assert_unix_dgram_blocks_inet_redirect(fd.as_raw_fd(), sink_addr);
            assert_eq!(relays.active_count(), 1);
            drop(fd);
            let deadline = Instant::now() + Duration::from_secs(2);
            while relays.active_count() != 0 && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(
                relays.active_count(),
                0,
                "relay must reclaim FDs after guest closes op={op}"
            );
        }

        let mut buf = [0u8; 64];
        assert_eq!(
            sink.recv(&mut buf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock,
            "loopback sink must receive zero packets from redirect attempts"
        );
    }

    #[test]
    fn dgram_relay_forwards_only_to_validated_target_filters_spoofed_sources_and_reclaims() {
        let target_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        target_sock
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let target_addr = target_sock.local_addr().unwrap();

        let decoy_sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        decoy_sock.set_nonblocking(true).unwrap();
        let decoy_addr = decoy_sock.local_addr().unwrap();

        let mut relays = DgramRelayPool::with_limits(4, Duration::from_secs(30));
        let host_fd = open_host_socket(1, target_addr, OP_NET_UDP_CONNECT).unwrap();
        let guest_fd = relays.open_pinned(host_fd, target_addr, false).unwrap();

        // Guest cannot redirect the proxy FD to `decoy_addr`.
        assert_unix_dgram_blocks_inet_redirect(guest_fd.as_raw_fd(), decoy_addr);

        let guest = UnixDatagram::from(guest_fd);
        guest.set_nonblocking(false).unwrap();
        guest.set_read_timeout(Some(Duration::from_secs(2))).unwrap();

        // On Linux SOCK_SEQPACKET, the kernel ignored the forbidden dest_addr in
        // `assert_unix_dgram_blocks_inet_redirect` and sent `"redirect-attempt"`
        // to the pinned target instead (never to decoy). Drain it if present.
        let mut rbuf = [0u8; 64];
        guest.send(b"hello-validated").unwrap();
        let (n, relay_host_addr) = loop {
            let (n, from) = target_sock.recv_from(&mut rbuf).unwrap();
            if &rbuf[..n] == b"redirect-attempt" {
                continue;
            }
            break (n, from);
        };
        assert_eq!(&rbuf[..n], b"hello-validated");

        // Verify datagram message boundary preservation (two sends arrive as two datagrams).
        guest.send(b"pkt-1").unwrap();
        guest.send(b"pkt-2").unwrap();
        let (n1, _) = target_sock.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n1], b"pkt-1");
        let (n2, _) = target_sock.recv_from(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n2], b"pkt-2");

        // Decoy sends a spoofed packet to the relay's host port; relay MUST drop it.
        decoy_sock.send_to(b"spoofed-packet", relay_host_addr).unwrap();
        // Validated target sends the real reply; guest MUST receive only the real reply.
        target_sock.send_to(b"pong-validated", relay_host_addr).unwrap();

        let n = guest.recv(&mut rbuf).unwrap();
        assert_eq!(&rbuf[..n], b"pong-validated");

        // Decoy never received any redirected packet.
        assert_eq!(
            decoy_sock.recv(&mut rbuf).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );

        // Dropping guest FD reclaims relay slot and both descriptors cleanly.
        drop(guest);
        let deadline = Instant::now() + Duration::from_secs(2);
        while relays.active_count() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(relays.active_count(), 0);

        // Cap enforcement: 4 relays succeed, 5th returns EMFILE, recovers on close.
        let mut held = Vec::new();
        for _ in 0..4 {
            let h = open_host_socket(1, target_addr, OP_NET_UDP_CONNECT).unwrap();
            held.push(relays.open_pinned(h, target_addr, false).unwrap());
        }
        let h_extra = open_host_socket(1, target_addr, OP_NET_UDP_CONNECT).unwrap();
        let err = relays.open_pinned(h_extra, target_addr, false).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EMFILE));
        held.pop();
        let deadline = Instant::now() + Duration::from_secs(2);
        while relays.active_count() >= 4 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        let h_ok = open_host_socket(1, target_addr, OP_NET_UDP_CONNECT).unwrap();
        held.push(relays.open_pinned(h_ok, target_addr, false).unwrap());
        drop(held);
        let deadline = Instant::now() + Duration::from_secs(2);
        while relays.active_count() != 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(relays.active_count(), 0);
    }
}
