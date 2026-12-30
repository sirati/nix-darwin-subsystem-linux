use crate::{
    host_darwin,
    ipc::*,
    spawner::{OP_KILL_WORKER, OP_SPAWN_HOST_IFACE, SPAWNER_FD},
    worker::linux_error,
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr, TcpListener},
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    sync::atomic::{AtomicBool, AtomicI32, Ordering},
    time::Duration,
};
use wc_net_core::{netlink::*, protocol::*, vswitch::*, *};

type Key = (u64, u32);

/// Maximum virtual sockets per namespace (raised from 1024).
pub const MAX_NS_SOCKETS: usize = 4096;

/// Hard bound on queued unaccepted connections per virtual TCP listener.
pub const MAX_PENDING_PER_LISTENER: usize = 128;

static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
static WAKE_WR_FD: AtomicI32 = AtomicI32::new(-1);

extern "C" fn on_term_signal(_sig: libc::c_int) {
    STOP_REQUESTED.store(true, Ordering::Release);
    let fd = WAKE_WR_FD.load(Ordering::Acquire);
    if fd >= 0 {
        let b = 1u8;
        // SAFETY: `write` is async-signal-safe; `fd` is a valid non-blocking pipe write end.
        unsafe {
            libc::write(fd, (&b as *const u8).cast(), 1);
        }
    }
}

struct TermWake {
    fds: [RawFd; 2],
}

impl TermWake {
    fn install() -> io::Result<Self> {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-element output array for `pipe`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: `fd` is a live pipe descriptor just created above.
            let clo = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            // SAFETY: `fd` is a live pipe descriptor just created above.
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            let nb = if fl >= 0 {
                // SAFETY: `fd` is a live pipe descriptor; setting `O_NONBLOCK` is safe.
                unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) }
            } else {
                -1
            };
            if clo < 0 || fl < 0 || nb < 0 {
                let err = io::Error::last_os_error();
                for cfd in fds {
                    // SAFETY: closing newly created pipe descriptors on error cleanup.
                    unsafe { libc::close(cfd) };
                }
                return Err(err);
            }
        }
        STOP_REQUESTED.store(false, Ordering::Release);
        WAKE_WR_FD.store(fds[1], Ordering::Release);
        // SAFETY: handler only sets an `AtomicBool` and writes 1 byte to a non-blocking pipe.
        unsafe {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = on_term_signal as *const () as libc::sighandler_t;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(libc::SIGTERM, &sa, std::ptr::null_mut());
            libc::sigaction(libc::SIGINT, &sa, std::ptr::null_mut());
            libc::signal(libc::SIGPIPE, libc::SIG_IGN);
        }
        Ok(Self { fds })
    }

    fn read_fd(&self) -> RawFd {
        self.fds[0]
    }
}

impl Drop for TermWake {
    fn drop(&mut self) {
        WAKE_WR_FD.store(-1, Ordering::Release);
        for fd in self.fds {
            if fd >= 0 {
                // SAFETY: each descriptor is uniquely owned by `TermWake` and closed once.
                unsafe { libc::close(fd) };
            }
        }
    }
}

fn os<T>(x: io::Result<T>) -> Result<T> {
    x.map_err(|e| linux_error(&e) as i32)
}

struct WorkerHandle {
    id: u64,
    s: UnixStream,
    index: Option<u32>,
}

impl WorkerHandle {
    fn call(&self, f: &mut Frame, fd: Option<RawFd>) -> Result<Option<OwnedFd>> {
        let (r, file) = os(send(&self.s, f, fd)
            .and_then(|()| recv(&self.s))
            .inspect_err(|_| {
                let _ = self.s.shutdown(std::net::Shutdown::Both);
            }))?;
        if (f.op, f.id) != (r.op, r.id) || r.status == i16::MIN {
            let _ = self.s.shutdown(std::net::Shutdown::Both);
            return Err(71);
        }
        if r.status < 0 {
            return Err(-(r.status as i32));
        }
        f.data = r.data;
        f.status = r.status;
        Ok(file)
    }
}

struct SpawnerClient {
    s: UnixStream,
}

impl SpawnerClient {
    fn spawn_host(&self, i: &NetIface) -> io::Result<WorkerHandle> {
        let host_ifindex = i.host.ok_or(io::ErrorKind::InvalidInput)?;
        let name = if i.index == 1 { "lo0" } else { i.name.as_str() };
        let mut data = Vec::with_capacity(4 + name.len());
        data.extend(host_ifindex.to_le_bytes());
        data.extend(name.as_bytes());
        let req = Frame {
            op: OP_SPAWN_HOST_IFACE,
            data,
            ..Default::default()
        };
        send(&self.s, &req, None)?;
        let (reply, fd) = recv(&self.s)?;
        if reply.op != OP_SPAWN_HOST_IFACE {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if reply.status < 0 {
            return Err(io::Error::from_raw_os_error(-(reply.status as i32)));
        }
        if reply.data.len() != 8 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let id = u64::from_le_bytes(
            reply.data[..8]
                .try_into()
                .map_err(|_| io::ErrorKind::InvalidData)?,
        );
        let stream = UnixStream::from(fd.ok_or(io::ErrorKind::InvalidData)?);
        let limit = Some(Duration::from_millis(500));
        stream.set_read_timeout(limit)?;
        stream.set_write_timeout(limit)?;
        Ok(WorkerHandle {
            id,
            s: stream,
            index: Some(host_ifindex),
        })
    }

    fn kill_worker(&self, id: u64) {
        let req = Frame {
            op: OP_KILL_WORKER,
            data: id.to_le_bytes().to_vec(),
            ..Default::default()
        };
        if send(&self.s, &req, None).is_ok() {
            let _ = recv(&self.s);
        }
    }
}

struct Broker {
    spawner: SpawnerClient,
    ctl_fd: RawFd,
    sw: Switch,
    /// Host interface workers (one per root host NIC/loopback). Virtual traffic
    /// runs directly in the coordinator with zero `virtual_worker` SCM_RIGHTS bounce.
    workers: BTreeMap<Key, WorkerHandle>,
    /// Bounded pending accept queues for virtual / port-forwarded TCP listeners.
    pending: BTreeMap<Endpoint, VecDeque<(OwnedFd, SocketAddr)>>,
    /// Readiness pipe pairs for virtual / port-forwarded TCP listeners.
    tcp_notify: BTreeMap<Endpoint, (UnixStream, UnixStream)>,
    /// Single write-end `tx` descriptor per virtual UDP socket (1 FD instead of 2).
    udp: BTreeMap<Endpoint, UnixDatagram>,
    /// Nonblocking host `TcpListener` FDs owned directly by the coordinator for
    /// `OP_NET_PORT_FWD_ADD` and dual-listener `ns == 0` wildcards when virtual
    /// bridges exist. Pure host `ns == 0` binds use `DIRECT_LISTENER` and are not
    /// retained here.
    host_listeners: BTreeMap<SocketAddr, TcpListener>,
    /// Cached encoded host-owned IP payload last pushed to host workers.
    synced_host_ips: Vec<u8>,
}

impl Broker {
    fn encode_host_ips(&self) -> Vec<u8> {
        let Ok(root) = self.sw.snapshot(0) else {
            return Vec::new();
        };
        let block_host_ips = !self.sw.allow_isolated_host_nic_egress();
        let mut unique = BTreeSet::new();
        for iface in root.interfaces.iter().filter(|i| i.host.is_some()) {
            if block_host_ips {
                for (ip, _, _) in iface.addresses() {
                    unique.insert(ip.to_canonical());
                }
            }
            for entry in &iface.v4 {
                if let Some((net, bcast)) = ipv4_subnet_special_addrs(entry.addr, entry.prefix) {
                    unique.insert(IpAddr::V4(net));
                    unique.insert(IpAddr::V4(bcast));
                }
            }
        }
        let max_entries = (MAX_FRAME - 24) / 24;
        let mut out = Vec::with_capacity(unique.len().min(max_entries) * 24);
        for ip in unique.into_iter().take(max_entries) {
            out.extend(address(SocketAddr::new(ip, 0)));
        }
        out
    }

    fn push_host_ips(worker: &WorkerHandle, payload: &[u8]) {
        let mut f = Frame {
            op: OP_NET_HOST_REFRESH,
            ns: 0,
            data: payload.to_vec(),
            ..Default::default()
        };
        let _ = worker.call(&mut f, None);
    }

    fn sync(&mut self) -> Result<()> {
        let mut new = BTreeMap::new();
        for (&n, s) in self.sw.spaces() {
            for i in s.interfaces.iter().filter(|i| i.host.is_some()) {
                let key = (n, i.index);
                if self.workers.get(&key).is_some_and(|w| w.index == i.host) {
                    continue;
                }
                new.insert(key, os(self.spawner.spawn_host(i))?);
            }
        }
        let mut removed_ids = Vec::new();
        self.workers.retain(|&(n, index), w| {
            let keep = self
                .sw
                .snapshot(n)
                .is_ok_and(|s| s.iface(index).is_some_and(|i| i.host.is_some()));
            if !keep {
                removed_ids.push(w.id);
            }
            keep
        });
        for (key, handle) in new {
            if let Some(old) = self.workers.insert(key, handle) {
                removed_ids.push(old.id);
            }
            if let Some(w) = self.workers.get(&key) {
                let payload = self.encode_host_ips();
                Self::push_host_ips(w, &payload);
            }
        }
        for id in removed_ids {
            self.spawner.kill_worker(id);
        }

        let host_ips_payload = self.encode_host_ips();
        if host_ips_payload != self.synced_host_ips {
            for w in self.workers.values() {
                Self::push_host_ips(w, &host_ips_payload);
            }
            self.synced_host_ips = host_ips_payload;
        }

        // Drop stale coordinator-held host listeners whose forward or dual-listener
        // endpoint was removed by netlink/namespace teardown.
        self.host_listeners.retain(|&addr, _| {
            self.sw.forwards.iter().any(|r| r.host == addr)
                || (self.sw.endpoints.contains(&(0, Transport::Tcp, addr))
                    && self.pending.contains_key(&(0, Transport::Tcp, addr)))
        });
        self.pending.retain(|e, _| self.sw.endpoints.contains(e));
        self.tcp_notify.retain(|e, _| self.sw.endpoints.contains(e));
        self.udp.retain(|e, _| self.sw.endpoints.contains(e));
        Ok(())
    }

    fn call_host(&self, key: Key, f: &mut Frame, fd: Option<RawFd>) -> Result<Option<OwnedFd>> {
        self.workers.get(&key).ok_or(19)?.call(f, fd)
    }

    fn host(&self, a: SocketAddr) -> Result<Key> {
        let root = self.sw.snapshot(0)?;
        let i = root
            .interfaces
            .iter()
            .find(|i| i.host.is_some() && i.owns(a.ip()))
            .or_else(|| root.route(a.ip()).and_then(|r| root.iface(r.index)))
            .filter(|i| i.host.is_some())
            .or_else(|| {
                if !a.ip().is_unspecified() {
                    return None;
                }
                let alt_unspecified = if a.is_ipv6() {
                    IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
                } else {
                    IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
                };
                root.route(alt_unspecified)
                    .and_then(|r| root.iface(r.index))
                    .filter(|i| i.host.is_some())
                    .or_else(|| {
                        root.interfaces
                            .iter()
                            .find(|i| i.host.is_some() && i.kind != IfaceKind::Loopback)
                    })
                    .or_else(|| root.interfaces.iter().find(|i| i.host.is_some()))
            })
            .ok_or(101)?;
        Ok((0, i.index))
    }

    fn bind_host_listener(&self, a: SocketAddr) -> Result<(TcpListener, SocketAddr)> {
        // Verify coordinator has at least one free FD slot before asking the
        // host worker to bind, so EMFILE never wedges a host port or disrupts
        // the worker control stream via MSG_CTRUNC.
        os(has_free_fd_slot(self.ctl_fd))?;
        let key = self.host(a)?;
        let mut req = Frame {
            op: OP_NET_TCP_LISTEN,
            ns: 0,
            data: address(a).to_vec(),
            ..Default::default()
        };
        let fd = self.call_host(key, &mut req, None)?.ok_or(71)?;
        let raw_bound = parse_address(&req.data)?;
        let bound = SocketAddr::new(raw_bound.ip().to_canonical(), raw_bound.port());
        Ok((TcpListener::from(fd), bound))
    }

    fn netlink(&mut self, f: &mut Frame) -> Result<()> {
        let count = num(&f.data)? as usize;
        let mut data = &f.data[4..];
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let pair = data.get(..12).ok_or(22)?;
            map.insert(
                num(pair)?,
                u64::from_le_bytes(pair[4..].try_into().map_err(|_| 22)?),
            );
            data = &data[12..]
        }
        let messages = decode(data)?;
        let mut out = vec![];
        for m in &messages {
            if matches!(m.op, 18 | 22 | 26 | 34) {
                out.extend(query(self.sw.snapshot(f.ns)?, m).unwrap_or_else(|e| ack(m, e)))
            } else if f.op != OP_NET_MUTATE {
                out.extend(ack(m, 1))
            } else {
                match self.sw.mutate(f.ns, m, &map) {
                    Err(e) => out.extend(ack(m, e)),
                    Ok(Some(plan)) => {
                        if messages.len() != 1 {
                            return Err(95);
                        }
                        f.status = HOST_PLAN;
                        out.extend(plan.encode())
                    }
                    Ok(None) => {
                        if m.flags & 4 != 0 {
                            out.extend(ack(m, 0))
                        }
                    }
                }
            }
        }
        f.data = out;
        Ok(())
    }

    fn handle(&mut self, f: &mut Frame) -> Result<Option<OwnedFd>> {
        let n = f.ns;
        match f.op {
            OP_NET_NS_CREATE => self.sw.create(n)?,
            OP_NET_NS_DESTROY => {
                let hosts: Vec<SocketAddr> = self
                    .sw
                    .forwards
                    .iter()
                    .filter(|r| r.netns_id == n)
                    .map(|r| r.host)
                    .collect();
                self.sw.destroy(n)?;
                for host in hosts {
                    self.host_listeners.remove(&host);
                }
                self.pending.retain(|e, _| self.sw.endpoints.contains(e));
                self.tcp_notify.retain(|e, _| self.sw.endpoints.contains(e));
                self.udp.retain(|e, _| self.sw.endpoints.contains(e));
            }
            OP_NET_HOST_REFRESH => self.sw.refresh(os(host_darwin::scan())?)?,
            OP_NET_BRIDGE_POLICY if n == 0 => {
                let (&flag, name) = f.data.split_first().ok_or(22)?;
                let name = std::str::from_utf8(name).map_err(|_| 22)?;
                if flag > 1
                    || name.is_empty()
                    || name.len() >= 16
                    || name.contains(['/', '\0', '\n'])
                {
                    return Err(22);
                }
                self.sw.set_bridge_policy(name.into(), flag == 1);
                f.data.clear();
            }
            OP_NET_INTERNAL => {
                let idx = num(&f.data)?;
                let value = *f.data.get(4).ok_or(22)?;
                self.sw.set_internal(n, idx, value != 0)?
            }
            OP_NET_QUERY | OP_NET_MUTATE => self.netlink(f)?,
            OP_NET_IOCTL => {
                let op = num(&f.data)?;
                if matches!(op, 0x8914 | 0x8922 | 0x8916 | 0x891c) {
                    if let Some(plan) = self.sw.set_ioctl(n, op, &f.data[4..])? {
                        f.status = HOST_PLAN;
                        f.data = plan.encode().to_vec()
                    } else {
                        f.data.clear()
                    }
                } else {
                    f.data = self.sw.snapshot(n)?.ioctl(op, &f.data[4..])?
                }
            }
            OP_NET_VFS_READ => {
                f.data = self
                    .sw
                    .snapshot(n)?
                    .read(std::str::from_utf8(&f.data).map_err(|_| 22)?)?
                    .into_bytes()
            }
            _ => return self.socket(f),
        }
        Ok(None)
    }

    fn ephemeral_port(&self, n: u64, transport: Transport) -> Result<u16> {
        let mut used = [0u64; 1024];
        for &(ns, t, x) in &self.sw.endpoints {
            if ns == n && t == transport {
                let p = x.port() as usize;
                used[p >> 6] |= 1u64 << (p & 63);
            }
        }
        (32768u16..=60999)
            .find(|&port| {
                let p = port as usize;
                (used[p >> 6] & (1u64 << (p & 63))) == 0
            })
            .ok_or(98)
    }

    fn is_virtual_root_ip(&self, ip: IpAddr) -> bool {
        !ip.is_unspecified()
            && self
                .sw
                .snapshot(0)
                .is_ok_and(|s| s.interfaces.iter().any(|i| i.host.is_none() && i.owns(ip)))
    }

    fn ns_socket_count(&self, n: u64) -> usize {
        self.sw.endpoints.iter().filter(|e| e.0 == n).count()
    }

    fn resolve_src_ip(&self, n: u64, dst: SocketAddr) -> Result<IpAddr> {
        let s = self.sw.snapshot(n)?;
        let canonical = dst.ip().to_canonical();
        let i = if canonical.is_unspecified() {
            s.interfaces.iter().find(|i| i.kind == IfaceKind::Loopback)
        } else {
            s.interfaces
                .iter()
                .find(|i| i.owns(canonical))
                .or_else(|| s.route(canonical).and_then(|r| s.iface(r.index)))
        }
        .ok_or(101)?;
        Ok(i.addresses()
            .find(|x| x.0.is_ipv4() == canonical.is_ipv4())
            .ok_or(99)?
            .0)
    }

    fn watched_host_listeners(&self) -> Vec<(RawFd, SocketAddr, Endpoint)> {
        let mut out = Vec::new();
        for rule in &self.sw.forwards {
            let Some(listener) = self.host_listeners.get(&rule.host) else {
                continue;
            };
            let Ok(ep) = self.sw.endpoint(rule.netns_id, Transport::Tcp, rule.target) else {
                continue;
            };
            if self
                .pending
                .get(&ep)
                .is_some_and(|q| q.len() < MAX_PENDING_PER_LISTENER)
            {
                out.push((listener.as_raw_fd(), rule.host, ep));
            }
        }
        for (&addr, listener) in &self.host_listeners {
            let ep = (0, Transport::Tcp, addr);
            if self
                .pending
                .get(&ep)
                .is_some_and(|q| q.len() < MAX_PENDING_PER_LISTENER)
            {
                out.push((listener.as_raw_fd(), addr, ep));
            }
        }
        out
    }

    fn pump_ready_host_listeners(
        &mut self,
        watched: &[(RawFd, SocketAddr, Endpoint)],
        ready: &[RawFd],
    ) {
        for &(lfd, host_addr, ep) in watched {
            if !ready.contains(&lfd) {
                continue;
            }
            while let Some(q) = self.pending.get(&ep) {
                if q.len() >= MAX_PENDING_PER_LISTENER {
                    break;
                }
                let Some(listener) = self.host_listeners.get(&host_addr) else {
                    break;
                };
                match listener.accept() {
                    Ok((stream, peer)) => {
                        let _ = stream.set_nonblocking(true);
                        if let Some(q) = self.pending.get_mut(&ep) {
                            q.push_back((stream.into(), peer));
                            if let Some((_, tx)) = self.tcp_notify.get_mut(&ep) {
                                let _ = tx.write(&[1]);
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(_) => break,
                }
            }
        }
    }

    fn socket(&mut self, f: &mut Frame) -> Result<Option<OwnedFd>> {
        let n = f.ns;
        let raw_a = parse_address(&f.data)?;
        let a = SocketAddr::new(raw_a.ip().to_canonical(), raw_a.port());
        self.sw.snapshot(n)?;
        let tcp = (n, Transport::Tcp, a);
        let udp = (n, Transport::Udp, a);
        match f.op {
            OP_NET_CHECK_BIND => {
                if !a.ip().is_unspecified()
                    && !self
                        .sw
                        .snapshot(n)?
                        .interfaces
                        .iter()
                        .any(|i| i.owns(a.ip()))
                {
                    return Err(99);
                }
                match f.data.get(24..) {
                    Some([]) => f.data.clear(),
                    Some([proto @ (6 | 17)]) if n != 0 || self.is_virtual_root_ip(a.ip()) => {
                        let transport = if *proto == 6 {
                            Transport::Tcp
                        } else {
                            Transport::Udp
                        };
                        if self.ns_socket_count(n) >= MAX_NS_SOCKETS {
                            return Err(24);
                        }
                        let mut local = a;
                        if local.port() == 0 {
                            local.set_port(self.ephemeral_port(n, transport)?);
                        }
                        self.sw.bind((n, transport, local))?;
                        f.data = address(local).to_vec();
                    }
                    _ => return Err(22),
                }
            }
            OP_NET_PATH => {
                let (ns, index) = match self.sw.path(n, a.ip())? {
                    Path::Host(i) => (0, i),
                    Path::Local(ns, i) => (ns, i),
                };
                f.data = self
                    .sw
                    .snapshot(ns)?
                    .iface(index)
                    .ok_or(19)?
                    .host
                    .unwrap_or(0)
                    .to_le_bytes()
                    .to_vec();
            }
            OP_NET_TCP_LISTEN => {
                // Pure host `ns == 0` binds (host NIC/loopback IPs, or wildcard
                // when no virtual bridges exist on root ns 0) return the real
                // nonblocking `TcpListener` FD directly with `DIRECT_LISTENER`
                // and zero central broker retention. Virtual root IPs (e.g.
                // `10.89.0.1:53`) and isolated `ns != 0` binds always stay on
                // the virtual notify/pending path.
                let root_has_virtual = n == 0
                    && self
                        .sw
                        .snapshot(0)?
                        .interfaces
                        .iter()
                        .any(|i| i.host.is_none());
                let host_owns_ip = n == 0
                    && !a.ip().is_unspecified()
                    && self
                        .sw
                        .snapshot(0)?
                        .interfaces
                        .iter()
                        .any(|i| i.host.is_some() && i.owns(a.ip()));
                let is_pure_host_listen =
                    n == 0 && (host_owns_ip || (a.ip().is_unspecified() && !root_has_virtual));

                if is_pure_host_listen {
                    if a.port() != 0 && self.sw.endpoints.contains(&(0, Transport::Tcp, a)) {
                        return Err(98);
                    }
                    if self.ns_socket_count(0) >= MAX_NS_SOCKETS {
                        return Err(24);
                    }
                    let (listener, bound) = self.bind_host_listener(a)?;
                    let ep = (0, Transport::Tcp, bound);
                    if !self.sw.endpoints.contains(&ep) {
                        self.sw.bind(ep)?;
                    }
                    f.status = DIRECT_LISTENER;
                    f.data = address(bound).to_vec();
                    return Ok(Some(listener.into()));
                }

                let mut local = a;
                if local.port() == 0 {
                    local.set_port(self.ephemeral_port(n, Transport::Tcp)?);
                }
                let tcp = (n, Transport::Tcp, local);
                if self.pending.contains_key(&tcp) {
                    return Err(98);
                }
                if !self.sw.endpoints.contains(&tcp) {
                    if self.ns_socket_count(n) >= MAX_NS_SOCKETS {
                        return Err(24);
                    }
                    self.sw.bind(tcp)?;
                }
                let needs_host_listen = n == 0 && local.ip().is_unspecified();
                // Allocate local notification descriptors before asking the host
                // worker to bind/listen so EMFILE never leaks a host TcpListener.
                let (rx, tx) = os(UnixStream::pair())?;
                os(rx.set_nonblocking(true))?;
                os(tx.set_nonblocking(true))?;
                let file = os(rx.try_clone())?;
                if needs_host_listen {
                    if self.host_listeners.contains_key(&local) {
                        return Err(98);
                    }
                    let (listener, _) = self.bind_host_listener(local)?;
                    self.host_listeners.insert(local, listener);
                }
                self.pending.insert(tcp, VecDeque::new());
                self.tcp_notify.insert(tcp, (rx, tx));
                f.data = address(local).to_vec();
                return Ok(Some(file.into()));
            }
            OP_NET_TCP_CONNECT | OP_NET_ICMP_OPEN => {
                let bound = if f.op == OP_NET_TCP_CONNECT && f.data.len() == 28 {
                    num(&f.data[24..])?
                } else {
                    0
                };
                let path = self.sw.bound_path(n, a.ip(), bound)?;
                let (ns, idx) = match path {
                    Path::Host(idx) => return self.call_host((0, idx), f, None),
                    Path::Local(ns, idx) => (ns, idx),
                };
                let is_host_iface = self
                    .sw
                    .snapshot(ns)?
                    .iface(idx)
                    .is_some_and(|i| i.host.is_some());
                if is_host_iface {
                    return self.call_host((ns, idx), f, None);
                }
                if f.op == OP_NET_ICMP_OPEN {
                    // Virtual ICMP echo handled directly in-process (no virtual_worker bounce).
                    let dst = parse_address(&f.data)?;
                    let src = parse_address(f.data.get(24..).ok_or(22)?)?;
                    let pair = match (dst.ip(), src.ip()) {
                        (IpAddr::V6(x), IpAddr::V6(y)) => Some((x, y)),
                        (IpAddr::V4(_), IpAddr::V4(_)) => None,
                        _ => return Err(22),
                    };
                    f.data = wc_net_core::icmp::echo_reply(f.data.get(48..).ok_or(22)?, pair)
                        .ok_or(22)?;
                    return Ok(None);
                }
                let e = self.sw.endpoint(ns, Transport::Tcp, a)?;
                if self
                    .pending
                    .get(&e)
                    .is_none_or(|q| q.len() >= MAX_PENDING_PER_LISTENER)
                {
                    return Err(111);
                }
                let src = if f.data.len() >= 48 {
                    parse_address(&f.data[24..])?
                } else {
                    SocketAddr::new(self.resolve_src_ip(n, a)?, 0)
                };
                if !self
                    .sw
                    .snapshot(n)?
                    .interfaces
                    .iter()
                    .any(|i| i.owns(src.ip()))
                {
                    return Err(99);
                }
                // Direct virtual TCP pair creation with zero `virtual_worker` SCM_RIGHTS bounce.
                let (client, server) = os(UnixStream::pair())?;
                let q = self.pending.get_mut(&e).ok_or(111)?;
                if q.len() >= MAX_PENDING_PER_LISTENER {
                    return Err(111);
                }
                q.push_back((server.into(), src));
                if let Some((_, tx)) = self.tcp_notify.get_mut(&e) {
                    let _ = tx.write(&[1]);
                }
                return Ok(Some(client.into()));
            }
            OP_NET_TCP_ACCEPT => {
                let e = self.sw.endpoint(n, Transport::Tcp, a)?;
                if let Some((file, peer)) = self.pending.get_mut(&e).ok_or(22)?.pop_front() {
                    if let Some((rx, _)) = self.tcp_notify.get_mut(&e) {
                        let _ = rx.read(&mut [0u8; 1]);
                    }
                    f.data = address(peer).to_vec();
                    return Ok(Some(file));
                }
                let mut hosts: Vec<_> = self
                    .sw
                    .forwards
                    .iter()
                    .filter(|r| {
                        r.netns_id == n && self.sw.endpoint(n, Transport::Tcp, r.target) == Ok(e)
                    })
                    .map(|r| r.host)
                    .collect();
                if n == 0 && self.host_listeners.contains_key(&a) {
                    hosts.push(a);
                }
                for h in hosts {
                    let Some(listener) = self.host_listeners.get(&h) else {
                        continue;
                    };
                    match listener.accept() {
                        Ok((stream, peer)) => {
                            let _ = stream.set_nonblocking(true);
                            f.data = address(peer).to_vec();
                            return Ok(Some(stream.into()));
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                        Err(err) => return Err(linux_error(&err) as i32),
                    }
                }
                return Err(11);
            }
            OP_NET_UDP_CONNECT | OP_NET_UDP_SOCKET => {
                if f.op == OP_NET_UDP_SOCKET && n != 0 {
                    return Err(1);
                }
                let Path::Host(idx) = self.sw.path(n, a.ip())? else {
                    return Err(95);
                };
                return self.call_host((0, idx), f, None);
            }
            OP_NET_UDP_OPEN => {
                if n == 0
                    && (a.ip().is_unspecified()
                        || self
                            .sw
                            .snapshot(0)?
                            .interfaces
                            .iter()
                            .any(|i| i.host.is_some() && i.owns(a.ip())))
                {
                    if self.ns_socket_count(n) >= MAX_NS_SOCKETS {
                        return Err(24);
                    }
                    os(has_free_fd_slot(self.ctl_fd))?;
                    let file = self.call_host(self.host(a)?, f, None)?.ok_or(71)?;
                    let raw_bound = parse_address(&f.data)?;
                    let bound = if raw_bound.port() == 0 {
                        let sock = std::net::UdpSocket::from(file);
                        let local = os(sock.local_addr())?;
                        let fd: OwnedFd = sock.into();
                        let canonical = SocketAddr::new(local.ip().to_canonical(), local.port());
                        let ep = (n, Transport::Udp, canonical);
                        if !self.sw.endpoints.contains(&ep) {
                            self.sw.bind(ep)?;
                        }
                        f.data = address(canonical).to_vec();
                        return Ok(Some(fd));
                    } else {
                        SocketAddr::new(raw_bound.ip().to_canonical(), raw_bound.port())
                    };
                    let ep = (n, Transport::Udp, bound);
                    if !self.sw.endpoints.contains(&ep) {
                        self.sw.bind(ep)?;
                    }
                    f.data = address(bound).to_vec();
                    return Ok(Some(file));
                }
                let mut local = a;
                if local.port() == 0 {
                    local.set_port(self.ephemeral_port(n, Transport::Udp)?);
                }
                let udp = (n, Transport::Udp, local);
                if self.udp.contains_key(&udp) {
                    return Err(98);
                }
                if !self.sw.endpoints.contains(&udp) {
                    if self.ns_socket_count(n) >= MAX_NS_SOCKETS {
                        return Err(24);
                    }
                    self.sw.bind(udp)?;
                }
                // Retain only the `tx` write end (1 FD instead of 2). The caller
                // owns `rx` directly via SCM_RIGHTS and reads datagrams without
                // coordinator involvement.
                let (rx, tx) = os(UnixDatagram::pair())?;
                os(rx.set_nonblocking(true))?;
                os(tx.set_nonblocking(true))?;
                self.udp.insert(udp, tx);
                f.data = address(local).to_vec();
                return Ok(Some(rx.into()));
            }
            OP_NET_UDP_SEND => {
                self.sw.endpoint(n, Transport::Udp, a)?;
                let dst = parse_address(&f.data[24..])?;
                match self.sw.path(n, dst.ip())? {
                    Path::Host(idx) => {
                        f.data = address(dst).to_vec();
                        return self.call_host((0, idx), f, None);
                    }
                    Path::Local(ns, _idx) => {
                        let e = self.sw.endpoint(ns, Transport::Udp, dst)?;
                        let d = self.udp.get(&e).ok_or(111)?;
                        if a.ip().is_unspecified() {
                            let src_ip = self.resolve_src_ip(n, dst)?;
                            let concrete = address(SocketAddr::new(src_ip, a.port()));
                            f.data[..24].copy_from_slice(&concrete);
                        }
                        f.data.drain(24..48);
                        os(d.send(&f.data))?;
                        f.data.clear();
                        return Ok(None);
                    }
                }
            }
            OP_NET_UDP_RECV => return Err(95),
            OP_NET_PORT_FWD_ADD | OP_NET_PORT_FWD_DEL => {
                // Defense-in-depth: host port forwarding binds a host (ns=0)
                // listener and therefore requires root-namespace authority
                // (`f.ns == 0`). Target container namespace is carried as an
                // optional trailing `u64 LE` after the two 24-byte socket
                // addresses (defaulting to `0` for 48-byte payloads).
                if n != 0 {
                    return Err(1);
                }
                if f.data.len() != 48 && f.data.len() != 56 {
                    return Err(22);
                }
                let raw_target = parse_address(&f.data[24..48])?;
                let target = SocketAddr::new(raw_target.ip().to_canonical(), raw_target.port());
                let target_ns = if f.data.len() == 56 {
                    u64::from_le_bytes(f.data[48..56].try_into().map_err(|_| 22)?)
                } else {
                    0
                };
                let rule = PortForwardRule {
                    host: a,
                    target,
                    netns_id: target_ns,
                    transport: Transport::Tcp,
                };
                let add = f.op == OP_NET_PORT_FWD_ADD;
                self.sw.forward(rule, add)?;
                if add {
                    if self.host_listeners.keys().any(|&h| {
                        h.port() == a.port() && bind_addrs_conflict(h.ip(), a.ip())
                    }) {
                        return Err(98);
                    }
                    let (listener, _) = self.bind_host_listener(a)?;
                    self.host_listeners.insert(a, listener);
                } else {
                    self.host_listeners.remove(&a);
                }
            }
            OP_NET_CLOSE => {
                let e = if f.data.get(24) == Some(&17) {
                    udp
                } else {
                    tcp
                };
                if !self.sw.endpoints.remove(&e) {
                    return Err(9);
                }
                if e == tcp && n == 0 {
                    self.host_listeners.remove(&a);
                }
                self.pending.remove(&e);
                self.tcp_notify.remove(&e);
                self.udp.remove(&e);
            }
            _ => return Err(95),
        }
        Ok(None)
    }
}

/// Entry point preserving backwards compatibility for library callers: runs the
/// unsandboxed parent spawner supervising the sandboxed coordinator child.
pub fn run() -> io::Result<()> {
    crate::spawner::run()
}

/// Runs the Seatbelt-sandboxed coordinator child (`wc-net-broker --coordinator`).
pub fn run_sandboxed() -> io::Result<()> {
    let _ = raise_nofile_limit();
    let term = TermWake::install()?;
    let ctl = control()?;
    let spawner_stream = inherited_stream(SPAWNER_FD)?;
    let mut events = Events::new()?;
    let mode = if std::env::var("HL_SYSTEM_VIEW").as_deref() == Ok("1") {
        if std::env::var("HL_VIRTUAL_ROOT").as_deref() == Ok("1") {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        NetPolicyMode::SystemView
    } else if std::env::var("HL_ANDROID").as_deref() == Ok("1") {
        NetPolicyMode::AndroidVirtual
    } else {
        NetPolicyMode::ContainedVirtual
    };
    let path = std::env::current_exe()?.with_file_name("wc-net-iface");
    let profile = sandbox_policy::coordinator(path.to_str().ok_or(io::ErrorKind::InvalidInput)?)
        .ok_or(io::ErrorKind::InvalidInput)?;

    // Enter Seatbelt BEFORE spawning host workers: every worker spawn (startup,
    // dynamic NIC hotplug, and worker crash recovery) executes through the
    // unsandboxed parent spawner over `SPAWNER_FD`, never via `fork`/`exec`
    // inside this sandboxed process.
    sandbox(&profile)?;

    let spawner_fd = spawner_stream.as_raw_fd();
    let mut b = Broker {
        spawner: SpawnerClient { s: spawner_stream },
        ctl_fd: ctl.as_raw_fd(),
        sw: Switch::new(mode),
        workers: BTreeMap::new(),
        pending: BTreeMap::new(),
        tcp_notify: BTreeMap::new(),
        udp: BTreeMap::new(),
        host_listeners: BTreeMap::new(),
        synced_host_ips: Vec::new(),
    };
    b.sw.refresh(host_darwin::scan()?)
        .map_err(io::Error::from_raw_os_error)?;
    b.sync().map_err(io::Error::from_raw_os_error)?;

    let mut scanned = std::time::Instant::now();
    let term_fd = term.read_fd();
    loop {
        if STOP_REQUESTED.load(Ordering::Acquire) {
            return Ok(());
        }
        let watched_listeners = b.watched_host_listeners();
        let mut fds = Vec::with_capacity(3 + b.workers.len() + watched_listeners.len());
        fds.push(term_fd);
        fds.push(ctl.as_raw_fd());
        fds.push(spawner_fd);
        fds.extend(b.workers.values().map(|w| w.s.as_raw_fd()));
        fds.extend(watched_listeners.iter().map(|&(lfd, _, _)| lfd));
        let ready = events.wait(&fds)?;
        if STOP_REQUESTED.load(Ordering::Acquire)
            || ready.contains(&term_fd)
            || ready.contains(&spawner_fd)
        {
            return Ok(());
        }
        let mut dead_worker_ids = Vec::new();
        b.workers.retain(|_, w| {
            let dead = ready.contains(&w.s.as_raw_fd());
            if dead {
                dead_worker_ids.push(w.id);
            }
            !dead
        });
        if !dead_worker_ids.is_empty() {
            for id in dead_worker_ids {
                b.spawner.kill_worker(id);
            }
            b.sync().map_err(io::Error::from_raw_os_error)?;
        }
        b.pump_ready_host_listeners(&watched_listeners, &ready);
        if !ready.contains(&ctl.as_raw_fd()) {
            continue;
        }
        let (mut f, extra) = match recv_interruptible(&ctl, term_fd, &STOP_REQUESTED) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Err(e)
                if e.kind() == io::ErrorKind::Interrupted
                    && STOP_REQUESTED.load(Ordering::Acquire) =>
            {
                return Ok(());
            }
            x => x?,
        };
        if extra.is_some() || f.status != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // Private namespaces also depend on the host route snapshot. A
        // guest may be the first caller after a host network change.
        if (matches!(
            f.op,
            OP_NET_PATH
                | OP_NET_TCP_CONNECT
                | OP_NET_UDP_CONNECT
                | OP_NET_UDP_SOCKET
                | OP_NET_UDP_SEND
        ) || (f.ns == 0
            && matches!(
                f.op,
                OP_NET_QUERY | OP_NET_MUTATE | OP_NET_VFS_READ | OP_NET_IOCTL
            )))
            && scanned.elapsed().as_secs() >= 2
        {
            let old = b.sw.clone();
            if os(host_darwin::scan())
                .and_then(|host| b.sw.refresh(host))
                .and_then(|()| b.sync())
                .is_err()
            {
                b.sw = old;
            }
            scanned = std::time::Instant::now();
        }
        let topology = matches!(
            f.op,
            OP_NET_NS_CREATE | OP_NET_NS_DESTROY | OP_NET_MUTATE | OP_NET_HOST_REFRESH
        );
        let old = matches!(
            f.op,
            OP_NET_TCP_LISTEN
                | OP_NET_UDP_OPEN
                | OP_NET_PORT_FWD_ADD
                | OP_NET_PORT_FWD_DEL
                | OP_NET_CLOSE
        )
        .then(|| b.sw.clone())
        .or_else(|| topology.then(|| b.sw.clone()));
        let result = b.handle(&mut f).and_then(|x| {
            if topology {
                b.sync()?
            }
            Ok(x)
        });
        let file = match result {
            Ok(fd) => fd,
            Err(e) => {
                if let Some(old) = old {
                    b.sw = old
                }
                let code = i16::try_from(e).ok().filter(|&c| c > 0).unwrap_or(5);
                f.status = -code;
                f.data.clear();
                None
            }
        };
        if f.data.len() > MAX_FRAME - 24 {
            f.status = -90;
            f.data.clear()
        }
        send(&ctl, &f, file.as_ref().map(AsRawFd::as_raw_fd))?;
    }
}

/// Unsandboxed parent spawner for `wc-net-broker`.
///
/// On macOS, Seatbelt profiles propagate permanently across `fork` and `exec`
/// and a second `sandbox_init_with_parameters` call fails with `EPERM`.
/// Splitting `wc-net-broker` into this minimal unsandboxed parent spawner and
/// the Seatbelt-sandboxed `--coordinator` child lets dynamic NIC additions and
/// crashed `wc-net-iface` worker restarts spawn cleanly outside Seatbelt while
/// keeping the coordinator completely stripped of `process-fork`/`process-exec`
/// and preserving the `stdin = ctl` wire contract.
pub mod spawner {
    use crate::{ipc::*, worker::linux_error};
    use std::{
        collections::BTreeMap,
        io,
        os::{
            fd::{AsRawFd, OwnedFd, RawFd},
            unix::{net::UnixStream, process::CommandExt},
        },
        path::Path,
        process::{Child, Command, Stdio},
        sync::atomic::{AtomicBool, AtomicI32, Ordering},
        time::{Duration, Instant},
    };
    use wc_net_core::protocol::*;

    /// Inherited descriptor number passed from the parent spawner to `--coordinator`.
    pub const SPAWNER_FD: RawFd = 3;

    /// Internal RPC opcode: spawn a host `wc-net-iface` worker outside Seatbelt.
    /// Request body: `[host_ifindex: u32 LE][ifname: UTF-8 1..=15 bytes]`.
    /// Reply body: `[worker_id: u64 LE]` + `SCM_RIGHTS(worker_control_stream)`.
    pub const OP_SPAWN_HOST_IFACE: u16 = 0x8001;

    /// Internal RPC opcode: terminate and reap a previously spawned worker.
    /// Request body: `[worker_id: u64 LE]`.
    pub const OP_KILL_WORKER: u16 = 0x8002;

    static STOP_REQUESTED: AtomicBool = AtomicBool::new(false);
    static CHLD_PENDING: AtomicBool = AtomicBool::new(false);
    static TERM_WR_FD: AtomicI32 = AtomicI32::new(-1);
    static CHLD_WR_FD: AtomicI32 = AtomicI32::new(-1);

    extern "C" fn on_term_signal(_sig: libc::c_int) {
        STOP_REQUESTED.store(true, Ordering::Release);
        let fd = TERM_WR_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b = 1u8;
            // SAFETY: `write` is async-signal-safe; `fd` is a valid non-blocking pipe write end.
            unsafe {
                libc::write(fd, (&b as *const u8).cast(), 1);
            }
        }
    }

    extern "C" fn on_chld_signal(_sig: libc::c_int) {
        CHLD_PENDING.store(true, Ordering::Release);
        let fd = CHLD_WR_FD.load(Ordering::Acquire);
        if fd >= 0 {
            let b = 2u8;
            // SAFETY: `write` is async-signal-safe; `fd` is a valid non-blocking pipe write end.
            unsafe {
                libc::write(fd, (&b as *const u8).cast(), 1);
            }
        }
    }

    fn make_nonblocking_pipe() -> io::Result<[RawFd; 2]> {
        let mut fds = [-1 as RawFd; 2];
        // SAFETY: `fds` is a valid 2-element output array for `pipe`.
        if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        for fd in fds {
            // SAFETY: `fd` is a live pipe descriptor just created above.
            let clo = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
            // SAFETY: `fd` is a live pipe descriptor just created above.
            let fl = unsafe { libc::fcntl(fd, libc::F_GETFL) };
            let nb = if fl >= 0 {
                // SAFETY: `fd` is a live pipe descriptor; setting `O_NONBLOCK` is safe.
                unsafe { libc::fcntl(fd, libc::F_SETFL, fl | libc::O_NONBLOCK) }
            } else {
                -1
            };
            if clo < 0 || fl < 0 || nb < 0 {
                let err = io::Error::last_os_error();
                for cfd in fds {
                    // SAFETY: closing newly created pipe descriptors on error cleanup.
                    unsafe { libc::close(cfd) };
                }
                return Err(err);
            }
        }
        Ok(fds)
    }

    struct SpawnerSignals {
        term_fds: [RawFd; 2],
        chld_fds: [RawFd; 2],
    }

    impl SpawnerSignals {
        fn install() -> io::Result<Self> {
            let term_fds = make_nonblocking_pipe()?;
            let chld_fds = match make_nonblocking_pipe() {
                Ok(fds) => fds,
                Err(e) => {
                    for fd in term_fds {
                        // SAFETY: closing newly created pipe descriptors on error cleanup.
                        unsafe { libc::close(fd) };
                    }
                    return Err(e);
                }
            };
            STOP_REQUESTED.store(false, Ordering::Release);
            CHLD_PENDING.store(false, Ordering::Release);
            TERM_WR_FD.store(term_fds[1], Ordering::Release);
            CHLD_WR_FD.store(chld_fds[1], Ordering::Release);
            // SAFETY: handlers only update atomics and write 1 byte to non-blocking pipes.
            unsafe {
                let mut sa_term: libc::sigaction = std::mem::zeroed();
                sa_term.sa_sigaction = on_term_signal as *const () as libc::sighandler_t;
                sa_term.sa_flags = 0;
                libc::sigemptyset(&mut sa_term.sa_mask);
                libc::sigaction(libc::SIGTERM, &sa_term, std::ptr::null_mut());
                libc::sigaction(libc::SIGINT, &sa_term, std::ptr::null_mut());

                let mut sa_chld: libc::sigaction = std::mem::zeroed();
                sa_chld.sa_sigaction = on_chld_signal as *const () as libc::sighandler_t;
                sa_chld.sa_flags = libc::SA_NOCLDSTOP;
                libc::sigemptyset(&mut sa_chld.sa_mask);
                libc::sigaction(libc::SIGCHLD, &sa_chld, std::ptr::null_mut());

                libc::signal(libc::SIGPIPE, libc::SIG_IGN);
            }
            Ok(Self { term_fds, chld_fds })
        }

        fn term_read_fd(&self) -> RawFd {
            self.term_fds[0]
        }

        fn chld_read_fd(&self) -> RawFd {
            self.chld_fds[0]
        }

        fn drain_chld(&self) {
            let mut buf = [0u8; 64];
            loop {
                // SAFETY: `self.chld_fds[0]` is a valid non-blocking pipe read end.
                let n = unsafe { libc::read(self.chld_fds[0], buf.as_mut_ptr().cast(), buf.len()) };
                if n <= 0 {
                    break;
                }
            }
        }
    }

    impl Drop for SpawnerSignals {
        fn drop(&mut self) {
            TERM_WR_FD.store(-1, Ordering::Release);
            CHLD_WR_FD.store(-1, Ordering::Release);
            for fd in self.term_fds.into_iter().chain(self.chld_fds) {
                if fd >= 0 {
                    // SAFETY: each descriptor is uniquely owned by `SpawnerSignals` and closed once.
                    unsafe { libc::close(fd) };
                }
            }
        }
    }

    struct Children {
        coordinator: Child,
        workers: BTreeMap<u64, Child>,
    }

    impl Children {
        fn reap_workers(&mut self) {
            self.workers
                .retain(|_, child| matches!(child.try_wait(), Ok(None)));
        }

        fn shutdown_all(&mut self, graceful_coordinator: bool) {
            if graceful_coordinator {
                let pid = self.coordinator.id() as libc::pid_t;
                if pid > 0 {
                    // SAFETY: `pid` is our direct coordinator child process.
                    unsafe {
                        libc::kill(pid, libc::SIGTERM);
                    }
                }
                let deadline = Instant::now() + Duration::from_millis(500);
                while Instant::now() < deadline {
                    if !matches!(self.coordinator.try_wait(), Ok(None)) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            if matches!(self.coordinator.try_wait(), Ok(None)) {
                let _ = self.coordinator.kill();
                let _ = self.coordinator.wait();
            }
            for (_, mut child) in std::mem::take(&mut self.workers) {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }

    impl Drop for Children {
        fn drop(&mut self) {
            self.shutdown_all(false);
        }
    }

    fn validate_ifname(bytes: &[u8]) -> io::Result<&str> {
        let name = std::str::from_utf8(bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
        if name.is_empty()
            || name.len() >= 16
            || name.starts_with('-')
            || name.contains(['/', '\0', '\n', '\r', ' '])
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(name)
    }

    fn spawn_host_worker(
        iface_exe: &Path,
        host_ifindex: u32,
        ifname: &str,
    ) -> io::Result<(Child, UnixStream)> {
        if host_ifindex == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (coord_end, worker_end) = UnixStream::pair()?;
        let limit = Some(Duration::from_millis(500));
        coord_end.set_read_timeout(limit)?;
        coord_end.set_write_timeout(limit)?;
        let mut child = Command::new(iface_exe)
            .env_clear()
            .args([
                "--kind",
                "host",
                "--ifname",
                ifname,
                "--netns",
                "0",
                "--index",
                &host_ifindex.to_string(),
            ])
            .stdin(Stdio::from(OwnedFd::from(worker_end)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        if let Err(e) = recv(&coord_end) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(e);
        }
        Ok((child, coord_end))
    }

    fn handle_request(
        iface_exe: &Path,
        children: &mut Children,
        next_id: &mut u64,
        f: &mut Frame,
    ) -> io::Result<Option<OwnedFd>> {
        match f.op {
            OP_SPAWN_HOST_IFACE => {
                if f.data.len() < 5 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let host_ifindex = u32::from_le_bytes(
                    f.data[..4]
                        .try_into()
                        .map_err(|_| io::ErrorKind::InvalidInput)?,
                );
                let name = validate_ifname(&f.data[4..])?;
                children.reap_workers();
                let (child, stream) = spawn_host_worker(iface_exe, host_ifindex, name)?;
                let id = *next_id;
                *next_id = next_id.wrapping_add(1).max(1);
                children.workers.insert(id, child);
                f.data = id.to_le_bytes().to_vec();
                Ok(Some(stream.into()))
            }
            OP_KILL_WORKER => {
                if f.data.len() != 8 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                let id = u64::from_le_bytes(
                    f.data[..8]
                        .try_into()
                        .map_err(|_| io::ErrorKind::InvalidInput)?,
                );
                if let Some(mut child) = children.workers.remove(&id) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                f.data.clear();
                Ok(None)
            }
            _ => Err(io::ErrorKind::Unsupported.into()),
        }
    }

    pub fn run() -> io::Result<()> {
        let _ = raise_nofile_limit();
        if std::env::var("HL_SYSTEM_VIEW").as_deref() == Ok("1")
            && std::env::var("HL_VIRTUAL_ROOT").as_deref() == Ok("1")
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let signals = SpawnerSignals::install()?;
        let ctl = control()?;
        let self_exe = std::env::current_exe()?;
        let iface_exe = self_exe.with_file_name("wc-net-iface");

        let (spawner_sock, coord_sock) = UnixStream::pair()?;
        let coord_raw = coord_sock.as_raw_fd();

        let mut cmd = Command::new(&self_exe);
        cmd.env_clear();
        for key in ["HL_SYSTEM_VIEW", "HL_VIRTUAL_ROOT", "HL_ANDROID"] {
            if let Ok(val) = std::env::var(key) {
                cmd.env(key, val);
            }
        }
        cmd.arg("--coordinator")
            .stdin(Stdio::from(OwnedFd::from(ctl)))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        // SAFETY: `pre_exec` runs only async-signal-safe `dup2` and `fcntl` to place
        // `coord_sock` onto `SPAWNER_FD` with `FD_CLOEXEC` cleared.
        unsafe {
            cmd.pre_exec(move || {
                if coord_raw != SPAWNER_FD && libc::dup2(coord_raw, SPAWNER_FD) < 0 {
                    return Err(io::Error::last_os_error());
                }
                if libc::fcntl(SPAWNER_FD, libc::F_SETFD, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let coordinator = cmd.spawn()?;
        drop(coord_sock);

        let mut children = Children {
            coordinator,
            workers: BTreeMap::new(),
        };
        let mut next_id: u64 = 1;
        let term_fd = signals.term_read_fd();
        let chld_fd = signals.chld_read_fd();
        let sock_fd = spawner_sock.as_raw_fd();

        loop {
            if STOP_REQUESTED.load(Ordering::Acquire) {
                let _ = spawner_sock.shutdown(std::net::Shutdown::Both);
                children.shutdown_all(true);
                return Ok(());
            }
            if CHLD_PENDING.swap(false, Ordering::AcqRel) {
                children.reap_workers();
                if let Some(status) = children.coordinator.try_wait()? {
                    children.shutdown_all(false);
                    if status.success() {
                        return Ok(());
                    }
                    return Err(io::Error::other("coordinator exited unexpectedly"));
                }
            }
            let mut pfds = [
                libc::pollfd {
                    fd: sock_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: term_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: chld_fd,
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` contains three valid initialized `pollfd` entries.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 3, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            if (pfds[2].revents & libc::POLLIN) != 0 {
                signals.drain_chld();
            }
            if STOP_REQUESTED.load(Ordering::Acquire) || (pfds[1].revents & libc::POLLIN) != 0 {
                let _ = spawner_sock.shutdown(std::net::Shutdown::Both);
                children.shutdown_all(true);
                return Ok(());
            }
            if CHLD_PENDING.swap(false, Ordering::AcqRel) {
                children.reap_workers();
                if let Some(status) = children.coordinator.try_wait()? {
                    children.shutdown_all(false);
                    if status.success() {
                        return Ok(());
                    }
                    return Err(io::Error::other("coordinator exited unexpectedly"));
                }
            }
            if pfds[0].revents == 0 {
                continue;
            }
            let (mut f, extra) = match recv_interruptible(&spawner_sock, term_fd, &STOP_REQUESTED) {
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                    let deadline = Instant::now() + Duration::from_millis(500);
                    while Instant::now() < deadline {
                        if let Some(status) = children.coordinator.try_wait()? {
                            children.shutdown_all(false);
                            if status.success() {
                                return Ok(());
                            }
                            return Err(io::Error::other("coordinator exited with error"));
                        }
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    children.shutdown_all(false);
                    return Ok(());
                }
                Err(e)
                    if e.kind() == io::ErrorKind::Interrupted
                        && STOP_REQUESTED.load(Ordering::Acquire) =>
                {
                    let _ = spawner_sock.shutdown(std::net::Shutdown::Both);
                    children.shutdown_all(true);
                    return Ok(());
                }
                other => other?,
            };
            if extra.is_some() || f.status != 0 {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let file = match handle_request(&iface_exe, &mut children, &mut next_id, &mut f) {
                Ok(fd) => fd,
                Err(e) => {
                    f.status = -linux_error(&e);
                    f.data.clear();
                    None
                }
            };
            send(&spawner_sock, &f, file.as_ref().map(AsRawFd::as_raw_fd))?;
        }
    }
}
