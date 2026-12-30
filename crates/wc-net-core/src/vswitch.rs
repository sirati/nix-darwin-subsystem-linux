use crate::{netlink::*, *};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
mod views;
pub type Endpoint = (u64, Transport, SocketAddr);

pub const MAX_NAMESPACES: usize = 1024;
pub const MAX_LINKS_PER_NS: usize = 64;
pub const MAX_ADDRS_PER_NS: usize = 256;
pub const MAX_ROUTES_PER_NS: usize = 256;
pub const MAX_PORT_FORWARDS: usize = 512;
pub const MAX_BRIDGE_POLICIES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwitchLimits {
    pub max_namespaces: usize,
    pub max_links_per_ns: usize,
    pub max_addrs_per_ns: usize,
    pub max_routes_per_ns: usize,
    pub max_port_forwards: usize,
    pub max_bridge_policies: usize,
}

impl Default for SwitchLimits {
    fn default() -> Self {
        Self {
            max_namespaces: MAX_NAMESPACES,
            max_links_per_ns: MAX_LINKS_PER_NS,
            max_addrs_per_ns: MAX_ADDRS_PER_NS,
            max_routes_per_ns: MAX_ROUTES_PER_NS,
            max_port_forwards: MAX_PORT_FORWARDS,
            max_bridge_policies: MAX_BRIDGE_POLICIES,
        }
    }
}

/// Returns true for IPv4 link-local (`169.254.0.0/16`, including IPv4-mapped IPv6),
/// IPv6 unicast link-local (`fe80::/10`), and IPv6 link-local multicast (`ff02::/16`).
pub fn is_link_local(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            (seg0 & 0xffc0) == 0xfe80 || seg0 == 0xff02
        }
    }
}

/// Returns true for non-routable / host-scoped IP destinations that an isolated
/// container namespace (`ns != 0`) must never egress to via a host interface:
/// - Unspecified / IPv4 "this network" (`0.0.0.0/8`, `::`)
/// - Loopback (`127.0.0.0/8`, `::1`)
/// - Link-local (`169.254.0.0/16`, `fe80::/10`)
/// - Multicast (`224.0.0.0/4`, `ff00::/8`)
/// - IPv4 Class E reserved (`240.0.0.0/4`, which subsumes `255.255.255.255`)
/// - IPv6 deprecated site-local (`fec0::/10`)
/// - IPv6 RFC 6666 discard-only (`100::/64`)
/// - IPv6 deprecated IPv4-compatible (`::/96`, which subsumes `::` and `::1`)
/// - IPv6 RFC 6052 / RFC 8215 NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`)
///
/// IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are canonicalized first so
/// mapped forms of every IPv4 category above are blocked identically.
pub fn is_blocked_isolated_egress(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let first = v4.octets()[0];
            first == 0
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_multicast()
                || first >= 240
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_v4_compat = seg[..6] == [0; 6];
            let is_site_local = (seg[0] & 0xffc0) == 0xfec0;
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            let is_nat64_well_known =
                seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0; 4];
            let is_nat64_local = seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001;
            v6.is_unspecified()
                || v6.is_loopback()
                || is_link_local(IpAddr::V6(v6))
                || v6.is_multicast()
                || is_v4_compat
                || is_site_local
                || is_discard
                || is_nat64_well_known
                || is_nat64_local
        }
    }
}

/// Returns `(network_addr, directed_broadcast_addr)` for an IPv4 CIDR with
/// `prefix < 31` (RFC 3021 `/31` point-to-point and `/32` host routes have no
/// separate subnet network/broadcast addresses).
pub fn ipv4_subnet_special_addrs(addr: Ipv4Addr, prefix: u8) -> Option<(Ipv4Addr, Ipv4Addr)> {
    if prefix >= 31 {
        return None;
    }
    let mask = v4_mask(prefix);
    let raw = u32::from(addr);
    Some((Ipv4Addr::from(raw & mask), Ipv4Addr::from(raw | !mask)))
}

/// Returns true if `ip` (after canonicalization of IPv4-mapped IPv6) matches
/// the subnet network (`addr & mask`) or directed broadcast (`addr | !mask`)
/// of any IPv4 CIDR with `prefix < 31` assigned to `iface`.
pub fn is_iface_v4_subnet_special(iface: &NetIface, ip: IpAddr) -> bool {
    let IpAddr::V4(v4) = ip.to_canonical() else {
        return false;
    };
    iface.v4.iter().any(|entry| {
        ipv4_subnet_special_addrs(entry.addr, entry.prefix)
            .is_some_and(|(net, bcast)| v4 == net || v4 == bcast)
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Path {
    Local(u64, u32),
    Host(u32),
}
#[derive(Clone)]
pub struct Switch {
    mode: NetPolicyMode,
    limits: SwitchLimits,
    allow_isolated_host_nic_egress: bool,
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
        Self::with_limits(mode, SwitchLimits::default())
    }
    pub fn with_limits(mode: NetPolicyMode, limits: SwitchLimits) -> Self {
        Self {
            mode,
            limits,
            allow_isolated_host_nic_egress: false,
            next: 1024,
            host_ids: BTreeMap::new(),
            bridge_policies: BTreeMap::new(),
            spaces: BTreeMap::from([(0, empty())]),
            endpoints: BTreeSet::new(),
            forwards: vec![],
        }
    }
    pub fn limits(&self) -> SwitchLimits {
        self.limits
    }
    /// Explicit opt-in policy switch (default `false`) for profiles that need
    /// isolated namespaces (`ns != 0`) to reach host NIC IPs directly.
    pub fn set_allow_isolated_host_nic_egress(&mut self, allow: bool) {
        self.allow_isolated_host_nic_egress = allow;
    }
    pub fn allow_isolated_host_nic_egress(&self) -> bool {
        self.allow_isolated_host_nic_egress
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
        if self.spaces.len() >= self.limits.max_namespaces {
            return Err(28);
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
    fn prune_removed_ips(&mut self, ns: u64, ips: &[IpAddr]) {
        if ips.is_empty() {
            return;
        }
        let still_owned = |ip: IpAddr| {
            self.spaces
                .get(&ns)
                .is_some_and(|s| s.interfaces.iter().any(|i| i.owns(ip)))
        };
        self.endpoints.retain(|&(ens, _, addr)| {
            if ens != ns {
                return true;
            }
            let ip = addr.ip().to_canonical();
            if ip.is_unspecified() || !ips.contains(&ip) {
                return true;
            }
            still_owned(ip)
        });
        self.forwards.retain(|r| {
            let target_ip = r.target.ip().to_canonical();
            let target_removed =
                r.netns_id == ns && ips.contains(&target_ip) && !still_owned(target_ip);
            let host_ip = r.host.ip().to_canonical();
            let host_removed = ns == 0
                && !host_ip.is_unspecified()
                && ips.contains(&host_ip)
                && !still_owned(host_ip);
            !(target_removed || host_removed)
        });
    }
    fn remove(&mut self, index: u32) {
        let mut removed: Vec<(u64, Vec<IpAddr>)> = Vec::new();
        for (&ns, s) in &mut self.spaces {
            let mut ips = Vec::new();
            for i in &s.interfaces {
                if i.index == index {
                    ips.extend(i.addresses().map(|(ip, _, _)| ip.to_canonical()));
                }
            }
            if !ips.is_empty() {
                removed.push((ns, ips));
            }
            s.interfaces.retain(|i| i.index != index);
            s.routes.retain(|r| r.index != index);
            for i in &mut s.interfaces {
                if i.master == Some(index) {
                    i.master = None
                }
            }
        }
        for (ns, ips) in removed {
            self.prune_removed_ips(ns, &ips);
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
        if !self.bridge_policies.contains_key(&name)
            && self.bridge_policies.len() >= self.limits.max_bridge_policies
        {
            return;
        }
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
    fn is_isolated_host_egress_blocked(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        if is_blocked_isolated_egress(ip) {
            return true;
        }
        let Ok(root) = self.snapshot(0) else {
            return false;
        };
        if root
            .interfaces
            .iter()
            .any(|i| i.host.is_some() && is_iface_v4_subnet_special(i, ip))
        {
            return true;
        }
        !self.allow_isolated_host_nic_egress
            && root
                .interfaces
                .iter()
                .any(|i| i.host.is_some() && i.owns(ip))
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
            if i.kind == IfaceKind::Loopback && !ip.is_loopback() && !ip.is_unspecified() {
                return Err(101);
            }
            if id != 0 && self.is_isolated_host_egress_blocked(ip) {
                return Err(101);
            }
            return Ok(Path::Host(index));
        }
        if !i.owns(ip)
            && !(i.kind == IfaceKind::Loopback && ip.is_unspecified())
            && s.route(ip).is_none_or(|r| r.index != index)
        {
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
        // Unspecified destinations (0.0.0.0, ::, ::ffff:0.0.0.0) target the
        // calling namespace's own loopback and must never egress to the host.
        if ip.is_unspecified() {
            let lo = s
                .interfaces
                .iter()
                .find(|i| i.kind == IfaceKind::Loopback)
                .ok_or(101)?;
            return Ok(Path::Local(id, lo.index));
        }
        if let Some(i) = s.interfaces.iter().find(|i| i.owns(ip)) {
            return Ok(Path::Local(id, i.index));
        }
        let route = s.route(ip).ok_or(101)?;
        let src = s.iface(route.index).ok_or(19)?;
        if src.host.is_some() {
            if id != 0 && self.is_isolated_host_egress_blocked(ip) {
                return Err(101);
            }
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
        if id != 0 && self.is_isolated_host_egress_blocked(ip) {
            return Err(101);
        }
        let out = root
            .iface(root.route(ip).ok_or(101)?.index)
            .filter(|i| i.kind == IfaceKind::HostNic)
            .ok_or(101)?;
        Ok(Path::Host(out.index))
    }
    pub fn bind(&mut self, e: Endpoint) -> Result<()> {
        let (n, t, raw_a) = e;
        let a = SocketAddr::new(raw_a.ip().to_canonical(), raw_a.port());
        if !a.ip().is_unspecified() && !self.snapshot(n)?.interfaces.iter().any(|i| i.owns(a.ip()))
        {
            return Err(99);
        }
        self.snapshot(n)?;
        if self.endpoints.iter().any(|&(ns, tr, raw_x)| {
            let x = SocketAddr::new(raw_x.ip().to_canonical(), raw_x.port());
            ns == n && tr == t && x.port() == a.port() && bind_addrs_conflict(x.ip(), a.ip())
        }) {
            return Err(98);
        }
        self.endpoints.insert((n, t, a));
        Ok(())
    }
    pub fn endpoint(&self, n: u64, t: Transport, a: SocketAddr) -> Result<Endpoint> {
        let target_ip = match a.ip().to_canonical() {
            IpAddr::V4(v4) if v4.is_unspecified() => IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(v6) if v6.is_unspecified() => IpAddr::V6(Ipv6Addr::LOCALHOST),
            other => other,
        };
        let target = SocketAddr::new(target_ip, a.port());
        // Prefer an exact IP match, then fall back to same-family or dual-stack `[::]` wildcard.
        let mut wildcard_match: Option<Endpoint> = None;
        for &ep @ (id, tr, raw_x) in &self.endpoints {
            if id != n || t != tr || raw_x.port() != target.port() {
                continue;
            }
            let x_ip = raw_x.ip().to_canonical();
            if x_ip == target.ip() {
                return Ok(ep);
            }
            if wildcard_matches(x_ip, target.ip()) && wildcard_match.is_none() {
                wildcard_match = Some(ep);
            }
        }
        wildcard_match.ok_or(111)
    }
    pub fn forward(&mut self, mut r: PortForwardRule, add: bool) -> Result<()> {
        r.host = SocketAddr::new(r.host.ip().to_canonical(), r.host.port());
        r.target = SocketAddr::new(r.target.ip().to_canonical(), r.target.port());
        if add {
            if r.host.port() == 0 {
                return Err(22);
            }
            if !self
                .snapshot(r.netns_id)?
                .interfaces
                .iter()
                .any(|i| i.owns(r.target.ip()))
            {
                return Err(99);
            }
            if self.forwards.iter().any(|x| {
                x.transport == r.transport
                    && x.host.port() == r.host.port()
                    && bind_addrs_conflict(x.host.ip(), r.host.ip())
            }) {
                return Err(98);
            }
            if self.forwards.len() >= self.limits.max_port_forwards {
                return Err(28);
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
                let total_addrs: usize = space
                    .interfaces
                    .iter()
                    .map(|iface| iface.v4.len() + iface.v6.len())
                    .sum();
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
                if m.op == 20 && !exists && total_addrs >= self.limits.max_addrs_per_ns {
                    return Err(28);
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
                        if space.routes.len() >= self.limits.max_routes_per_ns {
                            return Err(28);
                        }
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
                if m.op == 21 {
                    let removed_ip = a.to_canonical();
                    self.prune_removed_ips(id, &[removed_ip]);
                }
            }
            Body::Route(r) if matches!(m.op, 24 | 25) => {
                let routes = &mut self.spaces.get_mut(&id).ok_or(2)?.routes;
                if m.op == 24 {
                    if routes.contains(r) {
                        return Err(17);
                    }
                    if routes.len() >= self.limits.max_routes_per_ns {
                        return Err(28);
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
        if space.interfaces.len() >= self.limits.max_links_per_ns {
            return Err(28);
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
/// Linux dual-stack wildcard bind conflict check on canonicalized IPs:
/// `[::]` covers both IPv6 and IPv4, `0.0.0.0` covers only IPv4.
pub fn bind_addrs_conflict(a: IpAddr, b: IpAddr) -> bool {
    let a = a.to_canonical();
    let b = b.to_canonical();
    if a == b {
        return true;
    }
    match (a, b) {
        (IpAddr::V6(v6), _) | (_, IpAddr::V6(v6)) if v6.is_unspecified() => true,
        (IpAddr::V4(v4), IpAddr::V4(_)) if v4.is_unspecified() => true,
        (IpAddr::V4(_), IpAddr::V4(v4)) if v4.is_unspecified() => true,
        _ => false,
    }
}

/// Linux dual-stack wildcard routing check: `[::]` matches both IPv6 and IPv4
/// targets, whereas `0.0.0.0` matches only IPv4 targets.
fn wildcard_matches(bound: IpAddr, target: IpAddr) -> bool {
    match bound {
        IpAddr::V6(v6) if v6.is_unspecified() => true,
        IpAddr::V4(v4) if v4.is_unspecified() => target.is_ipv4(),
        _ => false,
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

    #[test]
    fn vswitch_enforces_state_caps_and_rejects_port_zero_forward() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        let no_fds = BTreeMap::new();

        // 1. Namespace cap (MAX_NAMESPACES = 128 including root ns 0).
        for ns in 1..MAX_NAMESPACES as u64 {
            sw.create(ns).unwrap();
        }
        assert_eq!(sw.create(MAX_NAMESPACES as u64), Err(28));

        // 2. Link cap per namespace (MAX_LINKS_PER_NS = 64 including lo).
        for i in 0..(MAX_LINKS_PER_NS - 1) {
            let link_msg = decode(&frame(
                RTM_NEWLINK,
                0x605,
                i as u32 + 1,
                &encode_link(&Link {
                    name: Some(format!("br{i}")),
                    kind: Some(IfaceKind::Bridge),
                    ..Default::default()
                }),
            ))
            .unwrap();
            sw.mutate(0, &link_msg[0], &no_fds).unwrap();
        }
        let extra_link = decode(&frame(
            RTM_NEWLINK,
            0x605,
            999,
            &encode_link(&Link {
                name: Some("br_over".into()),
                kind: Some(IfaceKind::Bridge),
                ..Default::default()
            }),
        ))
        .unwrap();
        assert_eq!(sw.mutate(0, &extra_link[0], &no_fds), Err(28));

        // 3. Address & route caps per namespace (256 each) and dump fits MAX_FRAME.
        let br0_idx = sw.snapshot(0).unwrap().interfaces[1].index;
        let existing_addrs: usize = sw
            .snapshot(0)
            .unwrap()
            .interfaces
            .iter()
            .map(|i| i.v4.len() + i.v6.len())
            .sum();
        for n in 0..(MAX_ADDRS_PER_NS - existing_addrs) {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 200, (n / 250) as u8, (n % 250 + 1) as u8));
            let m = decode(&frame(
                RTM_NEWADDR,
                0x605,
                n as u32 + 1,
                &encode_address(br0_idx, ip, 16, 0),
            ))
            .unwrap();
            sw.mutate(0, &m[0], &no_fds).unwrap();
        }
        let over_addr = decode(&frame(
            RTM_NEWADDR,
            0x605,
            999,
            &encode_address(br0_idx, IpAddr::V4(Ipv4Addr::new(10, 201, 0, 1)), 16, 0),
        ))
        .unwrap();
        assert_eq!(sw.mutate(0, &over_addr[0], &no_fds), Err(28));

        // RTM_GETADDR dump at max capacity fits comfortably within MAX_FRAME - 24.
        let get_addr = decode(&frame(RTM_GETADDR, 0x301, 1, &[0; 8])).unwrap();
        let dump = query(sw.snapshot(0).unwrap(), &get_addr[0]).unwrap();
        assert!(dump.len() <= crate::protocol::MAX_FRAME - 24);

        // Route cap (MAX_ROUTES_PER_NS = 256).
        let existing_routes = sw.snapshot(0).unwrap().routes.len();
        for n in 0..(MAX_ROUTES_PER_NS - existing_routes) {
            let r = RouteEntry {
                dst: IpAddr::V4(Ipv4Addr::new(172, 16, (n / 250) as u8, (n % 250) as u8)),
                prefix: 32,
                index: br0_idx,
                gateway: None,
                metric: 10,
            };
            let m = decode(&frame(RTM_NEWROUTE, 0x605, n as u32 + 1, &encode_route(&r))).unwrap();
            sw.mutate(0, &m[0], &no_fds).unwrap();
        }
        let over_route = decode(&frame(
            RTM_NEWROUTE,
            0x605,
            999,
            &encode_route(&RouteEntry {
                dst: IpAddr::V4(Ipv4Addr::new(172, 31, 0, 1)),
                prefix: 32,
                index: br0_idx,
                gateway: None,
                metric: 10,
            }),
        ))
        .unwrap();
        assert_eq!(sw.mutate(0, &over_route[0], &no_fds), Err(28));

        // 4. Port-0 host forward is rejected with EINVAL (22), and MAX_PORT_FORWARDS (128) with ENOSPC (28).
        assert_eq!(
            sw.forward(
                PortForwardRule {
                    host: "127.0.0.1:0".parse().unwrap(),
                    target: "127.0.0.1:80".parse().unwrap(),
                    netns_id: 1,
                    transport: Transport::Tcp,
                },
                true,
            ),
            Err(22)
        );
        for p in 0..MAX_PORT_FORWARDS {
            sw.forward(
                PortForwardRule {
                    host: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 20000 + p as u16),
                    target: "127.0.0.1:80".parse().unwrap(),
                    netns_id: 1,
                    transport: Transport::Tcp,
                },
                true,
            )
            .unwrap();
        }
        assert_eq!(
            sw.forward(
                PortForwardRule {
                    host: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 30000),
                    target: "127.0.0.1:80".parse().unwrap(),
                    netns_id: 1,
                    transport: Transport::Tcp,
                },
                true,
            ),
            Err(28)
        );
    }

    #[test]
    fn round9_dual_stack_wildcard_bind_conflicts_and_endpoint_routing() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        sw.create(1).unwrap();

        // 1. Dual-stack [::]:8080 conflicts with 0.0.0.0, 127.0.0.1, [::ffff:127.0.0.1], [::1], [::].
        let v6_any: SocketAddr = "[::]:8080".parse().unwrap();
        sw.bind((1, Transport::Tcp, v6_any)).unwrap();
        for addr in [
            "0.0.0.0:8080",
            "127.0.0.1:8080",
            "[::ffff:127.0.0.1]:8080",
            "[::1]:8080",
            "[::]:8080",
        ] {
            assert_eq!(
                sw.bind((1, Transport::Tcp, addr.parse().unwrap())),
                Err(98),
                "{addr} must conflict with [::]:8080"
            );
        }
        // Dual-stack [::]:8080 routes both IPv4 and IPv6 targets (including mapped IPv4 and unspecified).
        for dst in [
            "127.0.0.1:8080",
            "[::ffff:127.0.0.1]:8080",
            "0.0.0.0:8080",
            "[::1]:8080",
            "[::]:8080",
        ] {
            assert_eq!(
                sw.endpoint(1, Transport::Tcp, dst.parse().unwrap()),
                Ok((1, Transport::Tcp, v6_any)),
                "dual-stack [::]:8080 must match {dst}"
            );
        }

        // 2. 0.0.0.0:8081 conflicts with [::], 127.0.0.1, [::ffff:127.0.0.1], 0.0.0.0,
        //    but does NOT conflict with specific IPv6 [::1]:8081!
        let v4_any: SocketAddr = "0.0.0.0:8081".parse().unwrap();
        let v6_lo: SocketAddr = "[::1]:8081".parse().unwrap();
        sw.bind((1, Transport::Tcp, v4_any)).unwrap();
        for addr in [
            "[::]:8081",
            "127.0.0.1:8081",
            "[::ffff:127.0.0.1]:8081",
            "0.0.0.0:8081",
        ] {
            assert_eq!(
                sw.bind((1, Transport::Tcp, addr.parse().unwrap())),
                Err(98),
                "{addr} must conflict with 0.0.0.0:8081"
            );
        }
        // Before [::1]:8081 is bound, IPv6 connect to [::1]:8081 must NOT match 0.0.0.0:8081.
        assert_eq!(sw.endpoint(1, Transport::Tcp, v6_lo), Err(111));
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, "[::]:8081".parse().unwrap()),
            Err(111)
        );
        // Specific [::1]:8081 coexists cleanly alongside 0.0.0.0:8081.
        sw.bind((1, Transport::Tcp, v6_lo)).unwrap();
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, "127.0.0.1:8081".parse().unwrap()),
            Ok((1, Transport::Tcp, v4_any))
        );
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, "[::ffff:127.0.0.1]:8081".parse().unwrap()),
            Ok((1, Transport::Tcp, v4_any))
        );
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, v6_lo),
            Ok((1, Transport::Tcp, v6_lo))
        );
        assert_eq!(
            sw.endpoint(1, Transport::Tcp, "[::]:8081".parse().unwrap()),
            Ok((1, Transport::Tcp, v6_lo))
        );

        // 3. Specific 127.0.0.1:8082 conflicts with [::]:8082 and 0.0.0.0:8082,
        //    but coexists with [::1]:8082.
        let v4_lo: SocketAddr = "127.0.0.1:8082".parse().unwrap();
        let v6_lo_82: SocketAddr = "[::1]:8082".parse().unwrap();
        sw.bind((1, Transport::Tcp, v4_lo)).unwrap();
        assert_eq!(
            sw.bind((1, Transport::Tcp, "[::]:8082".parse().unwrap())),
            Err(98)
        );
        assert_eq!(
            sw.bind((1, Transport::Tcp, "0.0.0.0:8082".parse().unwrap())),
            Err(98)
        );
        assert_eq!(
            sw.bind((1, Transport::Tcp, "[::ffff:127.0.0.1]:8082".parse().unwrap())),
            Err(98)
        );
        sw.bind((1, Transport::Tcp, v6_lo_82)).unwrap();

        // 4. Specific [::1]:8083 conflicts with [::]:8083, but coexists with 0.0.0.0:8083.
        sw.bind((1, Transport::Tcp, "[::1]:8083".parse().unwrap()))
            .unwrap();
        assert_eq!(
            sw.bind((1, Transport::Tcp, "[::]:8083".parse().unwrap())),
            Err(98)
        );
        sw.bind((1, Transport::Tcp, "0.0.0.0:8083".parse().unwrap()))
            .unwrap();
    }

    #[test]
    fn round10_deladdr_prunes_endpoints_and_forwards_unless_ip_still_owned() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        let no_fds = BTreeMap::new();
        sw.create(100).unwrap();

        // Create two bridges in ns=100 and one bridge in root ns=0.
        let mk_bridge = |name: &str, seq: u32| {
            decode(&frame(
                RTM_NEWLINK,
                0x605,
                seq,
                &encode_link(&Link {
                    name: Some(name.into()),
                    kind: Some(IfaceKind::Bridge),
                    ..Default::default()
                }),
            ))
            .unwrap()
        };
        let add_addr = |idx: u32, ip: IpAddr, prefix: u8, seq: u32| {
            decode(&frame(
                RTM_NEWADDR,
                0x605,
                seq,
                &encode_address(idx, ip, prefix, 0),
            ))
            .unwrap()
        };
        let del_addr = |idx: u32, ip: IpAddr, prefix: u8, seq: u32| {
            decode(&frame(
                RTM_DELADDR,
                0x005,
                seq,
                &encode_address(idx, ip, prefix, 0),
            ))
            .unwrap()
        };

        sw.mutate(100, &mk_bridge("br0", 1)[0], &no_fds).unwrap();
        sw.mutate(100, &mk_bridge("br1", 2)[0], &no_fds).unwrap();
        sw.mutate(0, &mk_bridge("brx", 3)[0], &no_fds).unwrap();

        let br0 = sw.snapshot(100).unwrap().interfaces[1].index;
        let br1 = sw.snapshot(100).unwrap().interfaces[2].index;
        let brx = sw.snapshot(0).unwrap().interfaces[1].index;

        let ip_ns: IpAddr = "10.88.1.2".parse().unwrap();
        let ip_shared: IpAddr = "10.88.1.3".parse().unwrap();
        let ip_root: IpAddr = "10.99.0.1".parse().unwrap();

        sw.mutate(100, &add_addr(br0, ip_ns, 24, 4)[0], &no_fds)
            .unwrap();
        sw.mutate(100, &add_addr(br0, ip_shared, 24, 5)[0], &no_fds)
            .unwrap();
        sw.mutate(100, &add_addr(br1, ip_shared, 24, 6)[0], &no_fds)
            .unwrap();
        sw.mutate(0, &add_addr(brx, ip_root, 24, 7)[0], &no_fds)
            .unwrap();

        // Bind endpoints & forwards in ns=100 and ns=0.
        let ep_ns = (100, Transport::Tcp, SocketAddr::new(ip_ns, 8080));
        let ep_ns_udp = (100, Transport::Udp, SocketAddr::new(ip_ns, 8080));
        let ep_wild = (100, Transport::Tcp, "0.0.0.0:9000".parse().unwrap());
        let ep_shared = (100, Transport::Tcp, SocketAddr::new(ip_shared, 8081));
        let ep_root = (0, Transport::Tcp, SocketAddr::new(ip_root, 8082));
        sw.bind(ep_ns).unwrap();
        sw.bind(ep_ns_udp).unwrap();
        sw.bind(ep_wild).unwrap();
        sw.bind(ep_shared).unwrap();
        sw.bind(ep_root).unwrap();

        let fwd_ns = PortForwardRule {
            host: "127.0.0.1:18080".parse().unwrap(),
            target: SocketAddr::new(ip_ns, 8080),
            netns_id: 100,
            transport: Transport::Tcp,
        };
        let fwd_host_ip = PortForwardRule {
            host: SocketAddr::new(ip_root, 18081),
            target: SocketAddr::new(ip_shared, 8081),
            netns_id: 100,
            transport: Transport::Tcp,
        };
        let fwd_root_target = PortForwardRule {
            host: "127.0.0.1:18082".parse().unwrap(),
            target: SocketAddr::new(ip_root, 8082),
            netns_id: 0,
            transport: Transport::Tcp,
        };
        sw.forward(fwd_ns, true).unwrap();
        sw.forward(fwd_host_ip, true).unwrap();
        sw.forward(fwd_root_target, true).unwrap();

        // Deleting ip_shared from br0 only must KEEP ep_shared & fwd_host_ip because br1 still owns ip_shared.
        sw.mutate(100, &del_addr(br0, ip_shared, 24, 8)[0], &no_fds)
            .unwrap();
        assert!(sw.endpoints.contains(&ep_shared));
        assert!(sw.forwards.contains(&fwd_host_ip));

        // Deleting ip_ns from br0 must immediately prune ep_ns, ep_ns_udp, and fwd_ns (while keeping wildcard ep_wild).
        sw.mutate(100, &del_addr(br0, ip_ns, 24, 9)[0], &no_fds)
            .unwrap();
        assert!(!sw.endpoints.contains(&ep_ns));
        assert!(!sw.endpoints.contains(&ep_ns_udp));
        assert!(sw.endpoints.contains(&ep_wild));
        assert!(!sw.forwards.contains(&fwd_ns));

        // Re-adding ip_ns allows immediate re-bind and re-forward with zero EADDRINUSE.
        sw.mutate(100, &add_addr(br0, ip_ns, 24, 10)[0], &no_fds)
            .unwrap();
        sw.bind(ep_ns).unwrap();
        sw.forward(fwd_ns, true).unwrap();

        // Deleting ip_root from root brx must prune ep_root, fwd_root_target, AND fwd_host_ip (listen IP on ns=0).
        sw.mutate(0, &del_addr(brx, ip_root, 24, 11)[0], &no_fds)
            .unwrap();
        assert!(!sw.endpoints.contains(&ep_root));
        assert!(!sw.forwards.contains(&fwd_root_target));
        assert!(!sw.forwards.contains(&fwd_host_ip));
        assert!(sw.endpoints.contains(&ep_shared));

        // Re-adding ip_root allows immediate re-bind and re-forward on root ns=0.
        sw.mutate(0, &add_addr(brx, ip_root, 24, 12)[0], &no_fds)
            .unwrap();
        sw.bind(ep_root).unwrap();
        sw.forward(fwd_root_target, true).unwrap();
        sw.forward(fwd_host_ip, true).unwrap();
    }

    #[test]
    fn round15_isolated_ns_blocks_multicast_broadcast_and_this_network_egress() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        let no_fds = BTreeMap::new();
        sw.refresh(NetSnapshot {
            interfaces: vec![
                NetIface::new(1, "lo".into(), IfaceKind::Loopback),
                NetIface {
                    index: 2,
                    name: "en0".into(),
                    kind: IfaceKind::HostNic,
                    host: Some(2),
                    v4: vec![Ipv4AddrEntry {
                        addr: Ipv4Addr::new(192, 168, 1, 50),
                        prefix: 24,
                        flags: 0,
                    }],
                    v6: vec![Ipv6AddrEntry {
                        addr: "2001:db8::50".parse().unwrap(),
                        prefix: 64,
                        flags: 0,
                    }],
                    ..NetIface::new(2, "en0".into(), IfaceKind::HostNic)
                },
            ],
            routes: vec![
                RouteEntry {
                    dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    prefix: 0,
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
                    index: 2,
                    metric: 100,
                },
                RouteEntry {
                    dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix: 0,
                    gateway: Some(IpAddr::V6("2001:db8::1".parse().unwrap())),
                    index: 2,
                    metric: 100,
                },
            ],
        })
        .unwrap();

        // Create external bridge on root ns 0 and attach isolated ns 42 via veth.
        let br_create = decode(&frame(
            RTM_NEWLINK,
            0x605,
            1,
            &encode_link(&Link {
                name: Some("podman0".into()),
                kind: Some(IfaceKind::Bridge),
                ..Default::default()
            }),
        ))
        .unwrap();
        sw.mutate(0, &br_create[0], &no_fds).unwrap();
        let br_idx = sw.snapshot(0).unwrap().interfaces.last().unwrap().index;
        let br_v4 = IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1));
        let br_v6: IpAddr = "fd00:89::1".parse().unwrap();
        for (seq, addr, pfx) in [(2, br_v4, 24u8), (3, br_v6, 64u8)] {
            let m = decode(&frame(
                RTM_NEWADDR,
                0x605,
                seq,
                &encode_address(br_idx, addr, pfx, 0),
            ))
            .unwrap();
            sw.mutate(0, &m[0], &no_fds).unwrap();
        }
        sw.create(42).unwrap();
        let mut wire = Vec::new();
        for line in include_str!("../tests/netavark-veth.hex").lines() {
            for i in (0..line.len()).step_by(2) {
                wire.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap());
            }
        }
        // Attach host end to podman0 (`br_idx` == 1024).
        let [veth_msg] = <[_; 1]>::try_from(decode(&wire).unwrap()).unwrap();
        sw.mutate(0, &veth_msg, &BTreeMap::from([(7, 42)])).unwrap();
        let eth0_idx = sw.snapshot(42).unwrap().interfaces[1].index;
        for (seq, addr, pfx) in [
            (4, IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)), 24u8),
            (5, "fd00:89::2".parse().unwrap(), 64u8),
        ] {
            let m = decode(&frame(
                RTM_NEWADDR,
                0x605,
                seq,
                &encode_address(eth0_idx, addr, pfx, 0),
            ))
            .unwrap();
            sw.mutate(42, &m[0], &no_fds).unwrap();
        }
        for (seq, dst, gw) in [
            (6, IpAddr::V4(Ipv4Addr::UNSPECIFIED), br_v4),
            (7, IpAddr::V6(Ipv6Addr::UNSPECIFIED), br_v6),
        ] {
            let m = decode(&frame(
                RTM_NEWROUTE,
                0x605,
                seq,
                &encode_route(&RouteEntry {
                    dst,
                    prefix: 0,
                    gateway: Some(gw),
                    index: eth0_idx,
                    metric: 100,
                }),
            ))
            .unwrap();
            sw.mutate(42, &m[0], &no_fds).unwrap();
        }

        // All multicast, broadcast, this-network (0.0.0.0/8), link-local, and
        // IPv4-mapped IPv6 forms must be rejected with ENETUNREACH (101) for ns=42.
        for blocked in [
            "224.0.0.251",
            "239.255.255.250",
            "ff01::1",
            "ff02::1",
            "ff05::1",
            "255.255.255.255",
            "0.0.0.1",
            "0.255.255.254",
            "::ffff:224.0.0.251",
            "::ffff:239.255.255.250",
            "::ffff:255.255.255.255",
            "::ffff:0.0.0.1",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fe80::1",
            "192.168.1.50",
            "::ffff:192.168.1.50",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                sw.path(42, ip),
                Err(101),
                "isolated ns=42 must reject egress to {blocked} with ENETUNREACH"
            );
        }

        // Legitimate public unicast and non-host RFC1918 LAN targets still egress cleanly.
        for allowed in ["1.1.1.1", "2606:4700:4700::1111", "10.20.30.40", "192.168.50.10"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                matches!(sw.path(42, ip), Ok(Path::Host(_))),
                "isolated ns=42 must still allow legitimate egress to {allowed}"
            );
        }
    }

    #[test]
    fn round16_isolated_ns_blocks_class_e_special_ipv6_and_host_subnet_broadcast_network() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        let no_fds = BTreeMap::new();
        sw.refresh(NetSnapshot {
            interfaces: vec![
                NetIface::new(1, "lo".into(), IfaceKind::Loopback),
                NetIface {
                    index: 2,
                    name: "en0".into(),
                    kind: IfaceKind::HostNic,
                    host: Some(2),
                    v4: vec![
                        Ipv4AddrEntry {
                            addr: Ipv4Addr::new(192, 168, 176, 21),
                            prefix: 24,
                            flags: 0,
                        },
                        // /31 point-to-point & /32 Tailscale: peer IP must NOT be treated as broadcast.
                        Ipv4AddrEntry {
                            addr: Ipv4Addr::new(100, 88, 80, 24),
                            prefix: 32,
                            flags: 0,
                        },
                        Ipv4AddrEntry {
                            addr: Ipv4Addr::new(10, 250, 0, 2),
                            prefix: 31,
                            flags: 0,
                        },
                    ],
                    v6: vec![Ipv6AddrEntry {
                        addr: "fd7a:115c:a1e0::5501:50be".parse().unwrap(),
                        prefix: 128,
                        flags: 0,
                    }],
                    ..NetIface::new(2, "en0".into(), IfaceKind::HostNic)
                },
            ],
            routes: vec![
                RouteEntry {
                    dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    prefix: 0,
                    gateway: Some(IpAddr::V4(Ipv4Addr::new(192, 168, 176, 1))),
                    index: 2,
                    metric: 100,
                },
                RouteEntry {
                    dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    prefix: 0,
                    gateway: Some(IpAddr::V6("2001:db8::1".parse().unwrap())),
                    index: 2,
                    metric: 100,
                },
            ],
        })
        .unwrap();

        let br_create = decode(&frame(
            RTM_NEWLINK,
            0x605,
            1,
            &encode_link(&Link {
                name: Some("podman0".into()),
                kind: Some(IfaceKind::Bridge),
                ..Default::default()
            }),
        ))
        .unwrap();
        sw.mutate(0, &br_create[0], &no_fds).unwrap();
        let br_idx = sw.snapshot(0).unwrap().interfaces.last().unwrap().index;
        let br_v4 = IpAddr::V4(Ipv4Addr::new(10, 89, 0, 1));
        let br_v6: IpAddr = "fd00:89::1".parse().unwrap();
        for (seq, addr, pfx) in [(2, br_v4, 24u8), (3, br_v6, 64u8)] {
            let m = decode(&frame(
                RTM_NEWADDR,
                0x605,
                seq,
                &encode_address(br_idx, addr, pfx, 0),
            ))
            .unwrap();
            sw.mutate(0, &m[0], &no_fds).unwrap();
        }
        sw.create(42).unwrap();
        let mut wire = Vec::new();
        for line in include_str!("../tests/netavark-veth.hex").lines() {
            for i in (0..line.len()).step_by(2) {
                wire.push(u8::from_str_radix(&line[i..i + 2], 16).unwrap());
            }
        }
        let [veth_msg] = <[_; 1]>::try_from(decode(&wire).unwrap()).unwrap();
        sw.mutate(0, &veth_msg, &BTreeMap::from([(7, 42)])).unwrap();
        let eth0_idx = sw.snapshot(42).unwrap().interfaces[1].index;
        for (seq, addr, pfx) in [
            (4, IpAddr::V4(Ipv4Addr::new(10, 89, 0, 2)), 24u8),
            (5, "fd00:89::2".parse().unwrap(), 64u8),
        ] {
            let m = decode(&frame(
                RTM_NEWADDR,
                0x605,
                seq,
                &encode_address(eth0_idx, addr, pfx, 0),
            ))
            .unwrap();
            sw.mutate(42, &m[0], &no_fds).unwrap();
        }
        for (seq, dst, gw) in [
            (6, IpAddr::V4(Ipv4Addr::UNSPECIFIED), br_v4),
            (7, IpAddr::V6(Ipv6Addr::UNSPECIFIED), br_v6),
        ] {
            let m = decode(&frame(
                RTM_NEWROUTE,
                0x605,
                seq,
                &encode_route(&RouteEntry {
                    dst,
                    prefix: 0,
                    gateway: Some(gw),
                    index: eth0_idx,
                    metric: 100,
                }),
            ))
            .unwrap();
            sw.mutate(42, &m[0], &no_fds).unwrap();
        }

        for blocked in [
            // Class E reserved (240.0.0.0/4) + IPv4-mapped
            "240.0.0.1",
            "250.1.2.3",
            "255.255.255.255",
            "::ffff:240.0.0.1",
            // Special IPv6 ranges: site-local, discard, IPv4-compatible, NAT64
            "fec0::1",
            "feff::1",
            "100::1",
            "::192.168.176.21",
            "::1.1.1.1",
            "64:ff9b::127.0.0.1",
            "64:ff9b::1.1.1.1",
            "64:ff9b:1::10.0.0.1",
            // Host NIC IPs + IPv4 subnet directed broadcast & network
            "192.168.176.21",
            "192.168.176.0",
            "192.168.176.255",
            "::ffff:192.168.176.0",
            "::ffff:192.168.176.255",
            "100.88.80.24",
            "fd7a:115c:a1e0::5501:50be",
            "10.250.0.2",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert_eq!(
                sw.path(42, ip),
                Err(101),
                "isolated ns=42 must reject {blocked} with ENETUNREACH"
            );
        }

        // /31 peer IP and other hosts on the LAN subnet remain reachable.
        for allowed in ["10.250.0.3", "192.168.176.1", "1.1.1.1", "2606:4700:4700::1111"] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(
                matches!(sw.path(42, ip), Ok(Path::Host(_))),
                "isolated ns=42 must still allow {allowed}"
            );
        }
    }

    #[test]
    fn round16_forward_checks_dual_stack_wildcard_conflicts() {
        let mut sw = Switch::new(NetPolicyMode::ContainedVirtual);
        sw.create(1).unwrap();
        let target: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        let rule = |host: &str| PortForwardRule {
            host: host.parse().unwrap(),
            target,
            netns_id: 1,
            transport: Transport::Tcp,
        };

        // [::]:18080 conflicts with 0.0.0.0:18080, 127.0.0.1:18080, [::ffff:127.0.0.1]:18080, [::1]:18080.
        sw.forward(rule("[::]:18080"), true).unwrap();
        for conflicting in [
            "0.0.0.0:18080",
            "127.0.0.1:18080",
            "[::ffff:127.0.0.1]:18080",
            "[::1]:18080",
            "[::]:18080",
        ] {
            assert_eq!(
                sw.forward(rule(conflicting), true),
                Err(98),
                "{conflicting} must conflict with [::]:18080"
            );
        }
        sw.forward(rule("[::]:18080"), false).unwrap();

        // 0.0.0.0:18081 conflicts with [::]:18081 and 127.0.0.1:18081, but coexists with [::1]:18081.
        sw.forward(rule("0.0.0.0:18081"), true).unwrap();
        assert_eq!(sw.forward(rule("[::]:18081"), true), Err(98));
        assert_eq!(sw.forward(rule("127.0.0.1:18081"), true), Err(98));
        assert_eq!(sw.forward(rule("[::ffff:127.0.0.1]:18081"), true), Err(98));
        sw.forward(rule("[::1]:18081"), true).unwrap();
    }
}
