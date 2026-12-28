use crate::{host_darwin, ipc::*, worker::linux_error};
use std::{
    collections::{BTreeMap, VecDeque},
    io,
    net::SocketAddr,
    os::{
        fd::{AsRawFd, OwnedFd, RawFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    path::{Path as FsPath, PathBuf},
    process::{Child, Command, Stdio},
};
use wc_net_core::{netlink::*, protocol::*, vswitch::*, *};
type Key = (u64, u32);
struct Worker {
    child: Child,
    s: UnixStream,
    index: Option<u32>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.s.shutdown(std::net::Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn os<T>(x: io::Result<T>) -> Result<T> {
    x.map_err(|e| linux_error(&e) as i32)
}
impl Worker {
    fn spawn(path: &FsPath, n: u64, i: &NetIface) -> io::Result<Self> {
        let (a, b) = UnixStream::pair()?;
        // A worker inheriting Seatbelt can stall before its ready frame.
        // Leave time for the manager to receive the error on its own stream.
        let limit = Some(std::time::Duration::from_millis(500));
        a.set_read_timeout(limit)?;
        a.set_write_timeout(limit)?;
        let kind = match i.kind {
            IfaceKind::Loopback if i.host.is_none() => "lo",
            IfaceKind::Loopback | IfaceKind::HostNic => "host",
            IfaceKind::Bridge => "bridge",
            IfaceKind::Veth => "veth",
        };
        let name = if i.host.is_some() && i.index == 1 {
            "lo0"
        } else {
            &i.name
        };
        let child = Command::new(path)
            .env_clear()
            .args([
                "--kind",
                kind,
                "--ifname",
                name,
                "--netns",
                &n.to_string(),
                "--index",
                &i.host.unwrap_or(0).to_string(),
            ])
            .stdin(Stdio::from(OwnedFd::from(b)))
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let w = Self {
            child,
            s: a,
            index: i.host,
        };
        recv(&w.s)?;
        Ok(w)
    }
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
struct Broker {
    path: PathBuf,
    sw: Switch,
    // Only host workers have interface-specific state (bound ifindex and
    // listeners). Virtual requests carry their own socket or ICMP packet.
    virtual_worker: Worker,
    workers: BTreeMap<Key, Worker>,
    pending: BTreeMap<Endpoint, VecDeque<(OwnedFd, SocketAddr)>>,
    udp: BTreeMap<Endpoint, (UnixDatagram, UnixDatagram)>,
    listeners: BTreeMap<SocketAddr, Key>,
}
impl Broker {
    fn sync(&mut self) -> Result<()> {
        let mut new = BTreeMap::new();
        for (&n, s) in self.sw.spaces() {
            for i in s.interfaces.iter().filter(|i| i.host.is_some()) {
                let key = (n, i.index);
                if self
                    .workers
                    .get_mut(&key)
                    .is_some_and(|w| w.index == i.host && matches!(w.child.try_wait(), Ok(None)))
                {
                    continue;
                }
                new.insert(key, os(Worker::spawn(&self.path, n, i))?);
            }
        }
        let respawned: Vec<Key> = new.keys().copied().collect();
        self.workers.retain(|&(n, index), _| {
            self.sw
                .snapshot(n)
                .is_ok_and(|s| s.iface(index).is_some_and(|i| i.host.is_some()))
        });
        self.workers.extend(new);
        let to_rebind: Vec<(SocketAddr, Key)> = self
            .listeners
            .iter()
            .filter(|&(_, key)| respawned.contains(key))
            .map(|(&addr, &key)| (addr, key))
            .collect();
        for (addr, key) in to_rebind {
            if self
                .call(
                    key,
                    &mut Frame {
                        op: OP_NET_TCP_LISTEN,
                        data: address(addr).to_vec(),
                        ..Default::default()
                    },
                    None,
                )
                .is_err()
            {
                self.listeners.remove(&addr);
            }
        }
        self.listeners
            .retain(|_, key| self.workers.contains_key(key));
        self.pending.retain(|e, _| self.sw.endpoints.contains(e));
        self.udp.retain(|e, _| self.sw.endpoints.contains(e));
        Ok(())
    }
    fn call(&self, key: Key, f: &mut Frame, fd: Option<RawFd>) -> Result<Option<OwnedFd>> {
        let iface = self.sw.snapshot(key.0)?.iface(key.1).ok_or(19)?;
        if iface.host.is_none() {
            return self.virtual_worker.call(f, fd);
        }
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
            .ok_or(101)?;
        Ok((0, i.index))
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
                    let _ = self.close_listener(host);
                    self.listeners.remove(&host);
                }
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
    fn close_listener(&mut self, a: SocketAddr) -> Result<()> {
        let key = *self.listeners.get(&a).ok_or(2)?;
        self.call(
            key,
            &mut Frame {
                op: OP_NET_CLOSE,
                data: address(a).to_vec(),
                ..Default::default()
            },
            None,
        )?;
        self.listeners.remove(&a);
        Ok(())
    }
    fn listen(&mut self, a: SocketAddr) -> Result<()> {
        if self.listeners.contains_key(&a) {
            return Err(98);
        }
        let key = self.host(a)?;
        self.call(
            key,
            &mut Frame {
                op: OP_NET_TCP_LISTEN,
                data: address(a).to_vec(),
                ..Default::default()
            },
            None,
        )?;
        self.listeners.insert(a, key);
        Ok(())
    }
    fn socket(&mut self, f: &mut Frame) -> Result<Option<OwnedFd>> {
        let n = f.ns;
        let a = parse_address(&f.data)?;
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
                    Some([proto @ (6 | 17)]) if n != 0 => {
                        let transport = if *proto == 6 {
                            Transport::Tcp
                        } else {
                            Transport::Udp
                        };
                        let mut local = a;
                        if local.port() == 0 {
                            let port = (32768..=60999)
                                .find(|port| {
                                    !self.sw.endpoints.iter().any(|(ns, t, x)| {
                                        *ns == n && *t == transport && x.port() == *port
                                    })
                                })
                                .ok_or(98)?;
                            local.set_port(port);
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
                self.sw.bind(tcp)?;
                if n == 0
                    && (a.ip().is_unspecified()
                        || self
                            .sw
                            .snapshot(0)?
                            .interfaces
                            .iter()
                            .any(|i| i.host.is_some() && i.owns(a.ip())))
                {
                    self.listen(a)?
                }
                self.pending.insert(tcp, VecDeque::new());
            }
            OP_NET_TCP_CONNECT | OP_NET_ICMP_OPEN => {
                let bound = if f.op == OP_NET_TCP_CONNECT && f.data.len() == 28 {
                    num(&f.data[24..])?
                } else {
                    0
                };
                let path = self.sw.bound_path(n, a.ip(), bound)?;
                let (ns, idx) = match path {
                    Path::Host(idx) => return self.call((0, idx), f, None),
                    Path::Local(ns, idx) => (ns, idx),
                };
                if f.op == OP_NET_ICMP_OPEN {
                    return self.call((ns, idx), f, None);
                }
                if self
                    .sw
                    .snapshot(ns)?
                    .iface(idx)
                    .is_some_and(|i| i.host.is_some())
                {
                    return self.call((ns, idx), f, None);
                }
                let e = self.sw.endpoint(ns, Transport::Tcp, a)?;
                let src = if f.data.len() >= 48 {
                    parse_address(&f.data[24..])?
                } else {
                    let s = self.sw.snapshot(n)?;
                    let i = s
                        .interfaces
                        .iter()
                        .find(|i| i.owns(a.ip()))
                        .or_else(|| s.route(a.ip()).and_then(|r| s.iface(r.index)))
                        .ok_or(101)?;
                    SocketAddr::new(
                        i.addresses()
                            .find(|x| x.0.is_ipv4() == a.is_ipv4())
                            .ok_or(99)?
                            .0,
                        0,
                    )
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
                let (client, server) = os(UnixStream::pair())?;
                let file = self
                    .call((ns, idx), f, Some(client.as_raw_fd()))?
                    .ok_or(71)?;
                let q = self.pending.get_mut(&e).ok_or(111)?;
                if q.len() >= 128 {
                    return Err(111);
                }
                q.push_back((server.into(), src));
                return Ok(Some(file));
            }
            OP_NET_TCP_ACCEPT => {
                let e = self.sw.endpoint(n, Transport::Tcp, a)?;
                if let Some((file, peer)) = self.pending.get_mut(&e).ok_or(22)?.pop_front() {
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
                if n == 0 && self.listeners.contains_key(&a) {
                    hosts.push(a)
                }
                for h in hosts {
                    let k = *self.listeners.get(&h).ok_or(19)?;
                    f.data = address(h).to_vec();
                    match self.call(k, f, None) {
                        Err(11) => continue,
                        result => return result,
                    }
                }
                return Err(11);
            }
            OP_NET_UDP_CONNECT | OP_NET_UDP_SOCKET => {
                let Path::Host(idx) = self.sw.path(n, a.ip())? else {
                    return Err(95);
                };
                return self.call((0, idx), f, None);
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
                    return self.call(self.host(a)?, f, None);
                }
                self.sw.bind(udp)?;
                let (rx, tx) = os(UnixDatagram::pair())?;
                os(rx.set_nonblocking(true))?;
                os(tx.set_nonblocking(true))?;
                let file = os(rx.try_clone())?;
                self.udp.insert(udp, (rx, tx));
                return Ok(Some(file.into()));
            }
            OP_NET_UDP_SEND => {
                self.sw.endpoint(n, Transport::Udp, a)?;
                let dst = parse_address(&f.data[24..])?;
                match self.sw.path(n, dst.ip())? {
                    Path::Host(idx) => {
                        f.data = address(dst).to_vec();
                        return self.call((0, idx), f, None);
                    }
                    Path::Local(ns, idx) => {
                        let e = self.sw.endpoint(ns, Transport::Udp, dst)?;
                        let d = &self.udp.get(&e).ok_or(111)?.1;
                        f.data.drain(24..48);
                        return self.call(self.sw.udp_worker(ns, idx)?, f, Some(d.as_raw_fd()));
                    }
                }
            }
            OP_NET_UDP_RECV => {
                let d = &self.udp.get(&udp).ok_or(9)?.0;
                f.data.resize(MAX_FRAME - 24, 0);
                let len = os(d.recv(&mut f.data))?;
                f.data.truncate(len)
            }
            OP_NET_PORT_FWD_ADD | OP_NET_PORT_FWD_DEL => {
                let target = parse_address(&f.data[24..])?;
                let rule = PortForwardRule {
                    host: a,
                    target,
                    netns_id: n,
                    transport: Transport::Tcp,
                };
                let add = f.op == OP_NET_PORT_FWD_ADD;
                self.sw.forward(rule, add)?;
                if add {
                    self.listen(a)?
                } else {
                    self.close_listener(a)?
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
                if e == tcp && n == 0 && self.listeners.contains_key(&a) {
                    self.close_listener(a)?
                }
                self.pending.remove(&e);
                self.udp.remove(&e);
            }
            _ => return Err(95),
        }
        Ok(None)
    }
}
pub fn run() -> io::Result<()> {
    let ctl = control()?;
    let events = Events::new()?;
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
    // A child launched after sandbox() inherits the coordinator's Darwin
    // restrictions and can exit before sending its own sandbox-ready frame.
    // Start the stateless, network-denied worker before entering Seatbelt.
    // Namespace creation and veth/bridge changes then need no child launch.
    let virtual_worker = Worker::spawn(
        &path,
        0,
        &NetIface::new(1, "lo".into(), IfaceKind::Loopback),
    )?;
    let mut b = Broker {
        virtual_worker,
        path,
        sw: Switch::new(mode),
        workers: BTreeMap::new(),
        pending: BTreeMap::new(),
        udp: BTreeMap::new(),
        listeners: BTreeMap::new(),
    };
    b.sw.refresh(host_darwin::scan()?)
        .map_err(io::Error::from_raw_os_error)?;
    b.sync().map_err(io::Error::from_raw_os_error)?;
    sandbox(&profile)?;
    let mut scanned = std::time::Instant::now();
    loop {
        let mut fds = vec![ctl.as_raw_fd(), b.virtual_worker.s.as_raw_fd()];
        fds.extend(b.workers.values().map(|w| w.s.as_raw_fd()));
        let ready = events.wait(&fds)?;
        if ready.contains(&b.virtual_worker.s.as_raw_fd()) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "virtual network worker exited",
            ));
        }
        if ready.iter().any(|&fd| fd != ctl.as_raw_fd()) {
            b.workers.retain(|_, w| !ready.contains(&w.s.as_raw_fd()));
            b.sync().map_err(io::Error::from_raw_os_error)?;
        }
        if !ready.contains(&ctl.as_raw_fd()) {
            continue;
        }
        let (mut f, extra) = match recv(&ctl) {
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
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
