use crate::{netlink::*, *};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, SocketAddr},
};
mod views;
pub type Endpoint = (u64, Transport, SocketAddr);
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Local(u64, u32),
    Host(u32),
}
#[derive(Clone)]
pub struct Switch {
    mode: NetPolicyMode,
    next: u32,
    host_ids: BTreeMap<u32, u32>,
    bridge_policies: BTreeMap<String, bool>,
    spaces: BTreeMap<u64, NetSnapshot>,
    pub endpoints: BTreeSet<Endpoint>,
    pub forwards: Vec<PortForwardRule>,
}
fn empty() -> NetSnapshot {
    NetSnapshot {
        interfaces: vec![NetIface::new(1, "lo".into(), IfaceKind::Loopback)],
        routes: vec![],
    }
}
pub(crate) fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix.min(32))
    }
}
pub(crate) fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix.min(128))
    }
}
fn network(ip: IpAddr, p: u8) -> IpAddr {
    match ip {
        IpAddr::V4(a) => IpAddr::V4((u32::from(a) & v4_mask(p)).into()),
        IpAddr::V6(a) => IpAddr::V6((u128::from(a) & v6_mask(p)).into()),
    }
}
impl Switch {
    pub fn new(mode: NetPolicyMode) -> Self {
        Self {
            mode,
            next: 1024,
            host_ids: BTreeMap::new(),
            bridge_policies: BTreeMap::new(),
            spaces: BTreeMap::from([(0, empty())]),
            endpoints: BTreeSet::new(),
            forwards: vec![],
        }
    }
    pub fn spaces(&self) -> impl Iterator<Item = (&u64, &NetSnapshot)> {
        self.spaces.iter()
    }
    pub fn snapshot(&self, id: u64) -> Result<&NetSnapshot> {
        self.spaces.get(&id).ok_or(2)
    }
    pub fn create(&mut self, id: u64) -> Result<()> {
        if self.spaces.contains_key(&id) {
            return Err(17);
        }
        self.spaces.insert(id, empty());
        Ok(())
    }
    pub fn destroy(&mut self, id: u64) -> Result<()> {
        if id == 0 {
            return Err(1);
        }
        let s = self.spaces.remove(&id).ok_or(2)?;
        for i in s.interfaces {
            if let Some(p) = i.peer {
                self.remove(p)
            }
        }
        self.endpoints.retain(|e| e.0 != id);
        self.forwards.retain(|r| r.netns_id != id);
        Ok(())
    }
    fn remove(&mut self, index: u32) {
        for s in self.spaces.values_mut() {
            s.interfaces.retain(|i| i.index != index);
            s.routes.retain(|r| r.index != index);
            for i in &mut s.interfaces {
                if i.master == Some(index) {
                    i.master = None
                }
            }
        }
    }
    /// Input routes and interfaces are indexed by Darwin ifindex.
    pub fn refresh(&mut self, mut host: NetSnapshot) -> Result<()> {
        let primary = host
            .routes
            .iter()
            .filter(|r| r.prefix == 0)
            .min_by_key(|r| r.metric)
            .map(|r| r.index)
            .or_else(|| {
                host.interfaces
                    .iter()
                    .find(|i| i.kind == IfaceKind::HostNic)
                    .map(|i| i.index)
            });
        let mut host_ids = self.host_ids.clone();
        let mut map = BTreeMap::new();
        for i in &mut host.interfaces {
            let raw = i.index;
            i.host = Some(raw);
            i.index = if i.kind == IfaceKind::Loopback {
                i.name = "lo".into();
                1
            } else {
                if self.mode == NetPolicyMode::AndroidVirtual && Some(raw) == primary {
                    i.name = "eth0".into()
                }
                let next = host_ids.len() as u32 + 2;
                let idx = *host_ids.entry(raw).or_insert(next);
                if idx >= 1024 {
                    return Err(28);
                }
                idx
            };
            map.insert(raw, i.index);
        }
        host.routes.retain_mut(|r| {
            if let Some(idx) = map.get(&r.index) {
                r.index = *idx;
                true
            } else {
                false
            }
        });
        let root = self.spaces.get_mut(&0).ok_or(2)?;
        self.host_ids = host_ids;
        root.interfaces.retain(|i| i.index >= 1024);
        root.routes.retain(|r| r.index >= 1024);
        if host.iface(1).is_none() {
            host.interfaces.extend(empty().interfaces)
        }
        root.interfaces.extend(host.interfaces);
        root.interfaces.sort_by_key(|i| i.index);
        root.routes.extend(host.routes);
        Ok(())
    }
    /// Podman publishes policies by bridge name before Netavark installs links.
    /// Keep them across namespace creation and consult them on every dial.
    pub fn set_bridge_policy(&mut self, name: String, internal: bool) {
        self.bridge_policies.insert(name, internal);
    }
    pub fn set_internal(&mut self, id: u64, index: u32, value: bool) -> Result<()> {
        let i = self
            .spaces
            .get_mut(&id)
            .ok_or(2)?
            .interfaces
            .iter_mut()
            .find(|i| i.index == index && i.kind == IfaceKind::Bridge)
            .ok_or(19)?;
        i.internal = value;
        Ok(())
    }
    fn find(&self, index: u32) -> Option<(u64, &NetIface)> {
        self.spaces
            .iter()
            .find_map(|(&n, s)| s.iface(index).map(|i| (n, i)))
    }
    fn bridge(&self, i: &NetIface) -> Option<(u64, &NetIface)> {
        let b = match i.kind {
            IfaceKind::Bridge => i.index,
            IfaceKind::Veth => self.find(i.peer?)?.1.master?,
            _ => return None,
        };
        self.find(b)
    }
    /// A binding is always interpreted inside the caller's namespace.
    pub fn bound_path(&self, id: u64, ip: IpAddr, index: u32) -> Result<Path> {
        let ip = ip.to_canonical();
        if index == 0 {
            return self.path(id, ip);
        }
        let s = self.snapshot(id)?;
        let i = s.iface(index).ok_or(19)?;
        if i.host.is_some() {
            if i.kind == IfaceKind::Loopback && !ip.is_loopback() {
                return Err(101);
            }
            return Ok(Path::Host(index));
        }
        if !i.owns(ip) && s.route(ip).is_none_or(|r| r.index != index) {
            return Err(101);
        }
        self.path(id, ip)
    }
    pub fn udp_worker(&self, ns: u64, idx: u32) -> Result<(u64, u32)> {
        let i = self.snapshot(ns)?.iface(idx).ok_or(19)?;
        Ok(self.bridge(i).map_or((ns, idx), |(n, b)| (n, b.index)))
    }
    pub fn path(&self, id: u64, ip: IpAddr) -> Result<Path> {
        // Dual-stack sockets use the IPv4 routing table for mapped peers.
        // Canonicalize before local delivery and bridge policy checks too.
        let ip = ip.to_canonical();
        let s = self.snapshot(id)?;
        if let Some(i) = s.interfaces.iter().find(|i| i.owns(ip)) {
            return Ok(Path::Local(id, i.index));
        }
        let route = s.route(ip).ok_or(101)?;
        let src = s.iface(route.index).ok_or(19)?;
        if src.host.is_some() {
            return Ok(Path::Host(src.index));
        }
        let (bn, b) = self.bridge(src).ok_or(101)?;
        if b.owns(ip) {
            return Ok(Path::Local(bn, b.index));
        }
        for (&n, space) in &self.spaces {
            for i in &space.interfaces {
                if i.owns(ip) && self.bridge(i).is_some_and(|(_, x)| x.index == b.index) {
                    return Ok(Path::Local(n, i.index));
                }
            }
        }
        // Netavark can install both ends and the bridge in the container
        // namespace. Only an explicitly external bridge may exit that space.
        let internal = self
            .bridge_policies
            .get(&b.name)
            .copied()
            .unwrap_or(bn != 0);
        if b.internal
            || internal
            || (bn != 0 && bn != id)
            || route.gateway.is_none_or(|g| !b.owns(g))
        {
            return Err(101);
        }
        let root = self.snapshot(0)?;
        let out = root
            .iface(root.route(ip).ok_or(101)?.index)
            .filter(|i| i.kind == IfaceKind::HostNic)
            .ok_or(101)?;
        Ok(Path::Host(out.index))
    }
    pub fn bind(&mut self, e: Endpoint) -> Result<()> {
        let (n, t, a) = e;
        if !a.ip().is_unspecified() && !self.snapshot(n)?.interfaces.iter().any(|i| i.owns(a.ip()))
        {
            return Err(99);
        }
        self.snapshot(n)?;
        if self.endpoints.iter().any(|&(ns, tr, x)| {
            ns == n
                && tr == t
                && x.port() == a.port()
                && x.is_ipv4() == a.is_ipv4()
                && (x.ip() == a.ip() || a.ip().is_unspecified() || x.ip().is_unspecified())
        }) {
            return Err(98);
        }
        self.endpoints.insert(e);
        Ok(())
    }
    pub fn endpoint(&self, n: u64, t: Transport, a: SocketAddr) -> Result<Endpoint> {
        self.endpoints
            .iter()
            .find(|&&(id, tr, x)| {
                id == n
                    && t == tr
                    && x.port() == a.port()
                    && x.is_ipv4() == a.is_ipv4()
                    && (x.ip().is_unspecified() || x == a)
            })
            .copied()
            .ok_or(111)
    }
    pub fn forward(&mut self, r: PortForwardRule, add: bool) -> Result<()> {
        if add {
            if !self
                .snapshot(r.netns_id)?
                .interfaces
                .iter()
                .any(|i| i.owns(r.target.ip()))
            {
                return Err(99);
            }
            if self
                .forwards
                .iter()
                .any(|x| x.host == r.host && x.transport == r.transport)
            {
                return Err(98);
            }
            self.forwards.push(r)
        } else {
            self.forwards
                .remove(self.forwards.iter().position(|x| *x == r).ok_or(2)?);
        }
        Ok(())
    }
    /// Stage both veth ends together so failed namespace resolution never leaves half a link.
    pub fn mutate(
        &mut self,
        id: u64,
        m: &Message,
        fds: &BTreeMap<u32, u64>,
    ) -> Result<Option<DarwinHostNetOp>> {
        let mut stage = self.clone();
        // Netavark supplies a gateway without RTA_OIF. Resolve it through
        // a directly connected route in the requesting namespace only.
        let resolved;
        let m = if let Body::Route(mut route) = m.body
            && route.index == 0
            && let Some(gateway) = route.gateway
        {
            route.index = self
                .snapshot(id)?
                .routes
                .iter()
                .filter(|r| r.gateway.is_none() && r.matches(gateway))
                .min_by_key(|r| (std::cmp::Reverse(r.prefix), r.metric))
                .ok_or(101)?
                .index;
            resolved = Message {
                body: Body::Route(route),
                ..m.clone()
            };
            &resolved
        } else {
            m
        };
        let plan = stage.apply(id, m, fds)?;
        if plan.is_none() {
            *self = stage
        }
        Ok(plan)
    }
    fn apply(
        &mut self,
        id: u64,
        m: &Message,
        fds: &BTreeMap<u32, u64>,
    ) -> Result<Option<DarwinHostNetOp>> {
        let s = self.snapshot(id)?;
        let index = match &m.body {
            Body::Link(l) => {
                if l.index != 0 {
                    l.index
                } else {
                    s.interfaces
                        .iter()
                        .find(|i| Some(&i.name) == l.name.as_ref())
                        .map_or(0, |i| i.index)
                }
            }
            Body::Address(idx, ..) => *idx,
            Body::Route(r) => r.index,
            _ => return Err(95),
        };
        if index == 0 && m.op == 16 {
            let Body::Link(l) = &m.body else {
                return Err(22);
            };
            let kind = l.kind.ok_or(22)?;
            if !matches!(kind, IfaceKind::Bridge | IfaceKind::Veth) {
                return Err(95);
            }
            let first = self.next;
            self.next = first
                .checked_add(if kind == IfaceKind::Veth { 2 } else { 1 })
                .ok_or(28)?;
            for (offset, x) in [(0, Some(l)), (1, l.peer.as_deref())] {
                if offset == 1 && kind != IfaceKind::Veth {
                    break;
                }
                let x = x.ok_or(22)?;
                let mut i = NetIface::new(first + offset, String::new(), kind);
                if kind == IfaceKind::Veth {
                    i.peer = Some(first + 1 - offset)
                }
                self.install(id, i, x, fds)?
            }
            return Ok(None);
        }
        let i = s.iface(index).ok_or(19)?.clone();
        if i.host.is_some() {
            if self.mode != NetPolicyMode::SystemView {
                return Err(1);
            }
            return host_plan(&i, m).map(Some);
        }
        match &m.body {
            Body::Link(_) if m.op == 17 => {
                if index == 1 {
                    return Err(1);
                }
                self.remove(index);
                if let Some(p) = i.peer {
                    self.remove(p)
                }
            }
            Body::Link(l) if matches!(m.op, 16 | 19) => {
                if m.op == 16 && m.flags & 0x200 != 0 {
                    return Err(17);
                }
                let space = self.spaces.get_mut(&id).ok_or(2)?;
                space.interfaces.retain(|i| i.index != index);
                if l.ns_fd.is_some() {
                    if index == 1 || i.kind == IfaceKind::Bridge {
                        return Err(1);
                    }
                    space.routes.retain(|r| r.index != index)
                }
                self.install(id, i, l, fds)?
            }
            Body::Address(_, a, p, flags) if matches!(m.op, 20 | 21) => {
                let space = self.spaces.get_mut(&id).ok_or(2)?;
                let i = space
                    .interfaces
                    .iter_mut()
                    .find(|i| i.index == index)
                    .ok_or(19)?;
                let removed_prefixes: Vec<u8> = i
                    .addresses()
                    .filter(|x| x.0 == *a)
                    .map(|x| x.1)
                    .collect();
                let exists = !removed_prefixes.is_empty();
                if m.op == 21 && !exists {
                    return Err(99);
                }
                if m.op == 20 && exists && m.flags & 0x200 != 0 {
                    return Err(17);
                }
                i.v4.retain(|x| IpAddr::V4(x.addr) != *a);
                i.v6.retain(|x| IpAddr::V6(x.addr) != *a);
                let r = RouteEntry {
                    dst: network(*a, *p),
                    prefix: *p,
                    index,
                    gateway: None,
                    metric: 0,
                };
                if m.op == 20 {
                    match a {
                        IpAddr::V4(addr) => i.v4.push(Ipv4AddrEntry {
                            addr: *addr,
                            prefix: *p,
                            flags: *flags,
                        }),
                        IpAddr::V6(addr) => i.v6.push(Ipv6AddrEntry {
                            addr: *addr,
                            prefix: *p,
                            flags: *flags,
                        }),
                    }
                    if flags & 0x200 == 0 && !space.routes.contains(&r) {
                        space.routes.push(r)
                    }
                }
                for old_p in removed_prefixes {
                    let old_r = RouteEntry {
                        dst: network(*a, old_p),
                        prefix: old_p,
                        index,
                        gateway: None,
                        metric: 0,
                    };
                    if !i.addresses().any(|(addr, pref, _)| pref == old_r.prefix && old_r.matches(addr)) {
                        space.routes.retain(|x| x != &old_r);
                    }
                }
            }
            Body::Route(r) if matches!(m.op, 24 | 25) => {
                let routes = &mut self.spaces.get_mut(&id).ok_or(2)?.routes;
                if m.op == 24 {
                    if routes.contains(r) {
                        return Err(17);
                    }
                    routes.push(*r)
                } else {
                    routes.remove(routes.iter().position(|x| x == r).ok_or(3)?);
                }
            }
            _ => return Err(95),
        }
        Ok(None)
    }
    fn install(
        &mut self,
        id: u64,
        mut i: NetIface,
        l: &Link,
        fds: &BTreeMap<u32, u64>,
    ) -> Result<()> {
        let target = if let Some(fd) = l.ns_fd {
            i.master = None;
            *fds.get(&fd).ok_or(9)?
        } else {
            id
        };
        let space = self.spaces.get_mut(&target).ok_or(2)?;
        if let Some(n) = &l.name {
            // Renaming an internal bridge (explicit or implicit by namespace)
            // must not drop its isolation by adopting an external policy name.
            if i.kind == IfaceKind::Bridge
                && !i.name.is_empty()
                && i.name != *n
                && self
                    .bridge_policies
                    .get(&i.name)
                    .copied()
                    .unwrap_or(target != 0)
            {
                i.internal = true;
            }
            i.name = n.clone()
        } else if i.name.is_empty() {
            // Netavark omits IFLA_IFNAME for the host end. Allocate Linux's
            // veth%d in the destination namespace, leaving existing links alone.
            if i.kind != IfaceKind::Veth {
                return Err(22);
            }
            let used: BTreeSet<_> = space.interfaces.iter().map(|x| x.name.as_str()).collect();
            i.name = (0..=used.len())
                .map(|n| format!("veth{n}"))
                .find(|name| !used.contains(name.as_str()))
                .ok_or(28)?;
        }
        if space.interfaces.iter().any(|x| x.name == i.name) {
            return Err(17);
        }
        if let Some(m) = l.master {
            if m != 0
                && (i.kind != IfaceKind::Veth
                    || space.iface(m).is_none_or(|x| x.kind != IfaceKind::Bridge))
            {
                return Err(22);
            }
            i.master = (m != 0).then_some(m)
        }
        if let Some(mtu) = l.mtu {
            if mtu < 68 {
                return Err(22);
            }
            i.mtu = mtu
        }
        if let Some(mac) = l.mac {
            i.mac = mac
        }
        i.flags = (i.flags & !l.change) | (l.flags & l.change);
        space.interfaces.push(i);
        Ok(())
    }
}
fn host_plan(i: &NetIface, m: &Message) -> Result<DarwinHostNetOp> {
    use DarwinHostNetOp::*;
    let mut name = [0; 16];
    let n = if i.kind == IfaceKind::Loopback {
        "lo0"
    } else {
        &i.name
    };
    if n.len() > 15 {
        return Err(22);
    }
    name[..n.len()].copy_from_slice(n.as_bytes());
    Ok(match &m.body {
        Body::Link(l)
            if matches!(m.op, 16 | 19)
                && l.master.is_none()
                && l.ns_fd.is_none()
                && l.mac.is_none()
                && l.kind.is_none()
                && l.name.as_ref().is_none_or(|x| x == &i.name) =>
        {
            match (l.mtu, l.change) {
                (Some(v), 0) if v >= 68 => SetMtu(name, v),
                (None, c) if c != 0 => SetFlags(name, l.flags, c),
                _ => return Err(22),
            }
        }
        Body::Address(_, a, p, f) if matches!(m.op, 20 | 21) => match a {
            IpAddr::V4(addr) => {
                let x = Ipv4AddrEntry {
                    addr: *addr,
                    prefix: *p,
                    flags: *f,
                };
                if m.op == 20 {
                    AddAddrV4(name, x)
                } else {
                    DelAddrV4(name, x)
                }
            }
            IpAddr::V6(addr) => {
                let x = Ipv6AddrEntry {
                    addr: *addr,
                    prefix: *p,
                    flags: *f,
                };
                if m.op == 20 {
                    AddAddrV6(name, x)
                } else {
                    DelAddrV6(name, x)
                }
            }
        },
        Body::Route(r) if matches!(m.op, 24 | 25) => {
            let mut x = *r;
            x.index = i.host.ok_or(19)?;
            if m.op == 24 { AddRoute(x) } else { DelRoute(x) }
        }
        _ => return Err(95),
    })
}

#[cfg(all(test, target_endian = "little"))]
mod tests {
    use super::*;

    #[test]
    fn netavark_unnamed_host_veth() {
        // Netavark create_veth_pair, serialized by netlink-packet-route
        // 0.25.1 and 0.31.0 with a static MAC, MTU 1400 and netns fd 7.
        let mut wire = Vec::new();
        for line in include_str!("../tests/netavark-veth.hex").lines() {
            for i in (0..line.len()).step_by(2) {
                wire.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap());
            }
        }
        let [msg] = <[_; 1]>::try_from(decode(&wire).unwrap()).unwrap();
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        let bridge = encode_link(&Link {
            name: Some("podman1".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        });
        let create = decode(&frame(RTM_NEWLINK, 0x605, 5, &bridge)).unwrap();
        sw.mutate(0, &create[0], &BTreeMap::new()).unwrap();
        sw.create(123).unwrap();
        sw.create(124).unwrap();
        assert_eq!(sw.mutate(0, &msg, &BTreeMap::new()), Err(9));
        // Also accept NLA_F_NESTED on LINKINFO, DATA, PEER and peer LINKINFO.
        for offset in [32, 48, 52, 72] {
            wire[offset + 3] |= 0x80;
        }
        let flagged = decode(&wire).unwrap();
        for (ns, name, msg) in [(123, "veth0", &msg), (124, "veth1", &flagged[0])] {
            assert_eq!(sw.mutate(0, msg, &BTreeMap::from([(7, ns)])), Ok(None));
            let peer = &sw.snapshot(ns).unwrap().interfaces[1];
            let host = sw.snapshot(0).unwrap().iface(peer.peer.unwrap()).unwrap();
            assert_eq!(host.name, name);
            assert_eq!(host.master, Some(1024));
            assert_eq!(host.peer, Some(peer.index));
            assert_eq!(peer.name, "eth0");
            assert_eq!(peer.mac, [2, 3, 4, 5, 6, 7]);
            assert_eq!((host.mtu, peer.mtu), (1400, 1400));
        }
    }
}
