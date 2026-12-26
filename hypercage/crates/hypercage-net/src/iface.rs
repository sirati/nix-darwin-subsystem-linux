//! Virtual network namespaces, interfaces (`lo`, `eth0`, `veth`, `VirtBridge`),
//! CIDR addressing/routing, and Linux `/proc/net/*` + `/sys/class/net/*` views.
//!
//! Aligned with `wc-hl-container::ns` (`INITIAL_NET_NS_ID = 0xF000_0006`) and
//! `wc-net-core` interface/route semantics so HyperCage and HyperLinux share one
//! virtual networking model across Linux and macOS.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::errno::{EEXIST, EINVAL, EIO, ENODEV, ENOENT};
use crate::firewall::FirewallPolicy;

/// Identifier of a virtual network namespace.
pub type NetNsId = u64;

/// Initial network namespace ID matching `wc-hl-container/src/ns.rs`.
pub const INITIAL_NET_NS_ID: NetNsId = 0xF000_0006;

/// Linux `IFF_UP` interface flag.
pub const IFF_UP: u32 = 0x0001;
/// Linux `IFF_BROADCAST` interface flag.
pub const IFF_BROADCAST: u32 = 0x0002;
/// Linux `IFF_LOOPBACK` interface flag.
pub const IFF_LOOPBACK: u32 = 0x0008;
/// Linux `IFF_RUNNING` interface flag.
pub const IFF_RUNNING: u32 = 0x0040;
/// Linux `IFF_MULTICAST` interface flag.
pub const IFF_MULTICAST: u32 = 0x1000;
/// Linux `IFF_LOWER_UP` interface flag.
pub const IFF_LOWER_UP: u32 = 0x1_0000;

/// Linux `ARPHRD_ETHER` hardware type.
pub const ARPHRD_ETHER: u16 = 1;
/// Linux `ARPHRD_LOOPBACK` hardware type.
pub const ARPHRD_LOOPBACK: u16 = 772;

/// 6-byte Ethernet MAC address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    pub const ZERO: Self = Self([0, 0, 0, 0, 0, 0]);
    pub const BROADCAST: Self = Self([0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);

    /// Construct a deterministic locally administered unicast MAC address.
    pub fn locally_administered(ns_id: NetNsId, ifindex: u32) -> Self {
        let ns_mix = ((ns_id ^ (ns_id >> 32)) as u16).to_be_bytes();
        let idx = ifindex.to_be_bytes();
        Self([0x02, ns_mix[0], ns_mix[1], idx[1], idx[2], idx[3]])
    }

    pub const fn octets(self) -> [u8; 6] {
        self.0
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// IPv4 or IPv6 CIDR network prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct IpCidr {
    pub addr: IpAddr,
    pub prefix: u8,
}

impl IpCidr {
    /// Construct a validated CIDR prefix.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Self, i32> {
        let max = match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max {
            return Err(EINVAL);
        }
        Ok(Self { addr, prefix })
    }

    /// Construct an IPv4 CIDR prefix, clamping invalid prefixes above 32.
    pub const fn v4(addr: Ipv4Addr, prefix: u8) -> Self {
        Self {
            addr: IpAddr::V4(addr),
            prefix: if prefix > 32 { 32 } else { prefix },
        }
    }

    /// Construct an IPv6 CIDR prefix, clamping invalid prefixes above 128.
    pub const fn v6(addr: Ipv6Addr, prefix: u8) -> Self {
        Self {
            addr: IpAddr::V6(addr),
            prefix: if prefix > 128 { 128 } else { prefix },
        }
    }

    /// Match all IPv4 addresses (`0.0.0.0/0`).
    pub const fn any_v4() -> Self {
        Self::v4(Ipv4Addr::UNSPECIFIED, 0)
    }

    /// Match all IPv6 addresses (`::/0`).
    pub const fn any_v6() -> Self {
        Self::v6(Ipv6Addr::UNSPECIFIED, 0)
    }

    /// Network address with host bits zeroed.
    pub fn network(&self) -> IpAddr {
        match self.addr {
            IpAddr::V4(v4) => {
                let mask = ipv4_prefix_mask(self.prefix);
                IpAddr::V4(Ipv4Addr::from(u32::from(v4) & mask))
            }
            IpAddr::V6(v6) => {
                let mask = ipv6_prefix_mask(self.prefix);
                IpAddr::V6(Ipv6Addr::from(u128::from(v6) & mask))
            }
        }
    }

    /// Check whether `ip` falls inside this CIDR prefix.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            _ => false,
        }
    }
}

/// Compute a host-order IPv4 netmask from a prefix length (`0..=32`).
pub const fn ipv4_prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

/// Compute a host-order IPv6 netmask from a prefix length (`0..=128`).
pub const fn ipv6_prefix_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else if prefix >= 128 {
        u128::MAX
    } else {
        u128::MAX << (128 - prefix)
    }
}

/// Virtual network interface kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceKind {
    Loopback,
    Ethernet,
    Veth,
    Bridge,
    HostNic,
    Dummy,
}

/// Administrative and operational link state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    Up,
    Down,
}

impl LinkState {
    pub const fn as_operstate(self) -> &'static str {
        match self {
            Self::Up => "up",
            Self::Down => "down",
        }
    }
}

/// Interface IPv4 address assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4AddrEntry {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub flags: u32,
}

/// Interface IPv6 address assignment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6AddrEntry {
    pub addr: Ipv6Addr,
    pub prefix: u8,
    pub flags: u32,
}

/// Interface RX/TX traffic counters exposed in `/proc/net/dev` and `/sys/class/net/*/statistics/*`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct IfaceStats {
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub rx_errors: u64,
    pub rx_dropped: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub tx_errors: u64,
    pub tx_dropped: u64,
}

impl IfaceStats {
    pub fn record_rx(&mut self, bytes: usize) {
        self.rx_bytes = self.rx_bytes.saturating_add(bytes as u64);
        self.rx_packets = self.rx_packets.saturating_add(1);
    }

    pub fn record_tx(&mut self, bytes: usize) {
        self.tx_bytes = self.tx_bytes.saturating_add(bytes as u64);
        self.tx_packets = self.tx_packets.saturating_add(1);
    }
}

/// L3 routing table entry inside a `VirtNetNs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    pub dst: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub ifindex: u32,
    pub metric: u32,
    pub mtu: u32,
}

impl RouteEntry {
    /// Connected subnet route (`gateway = None`).
    pub fn connected(cidr: IpCidr, ifindex: u32, metric: u32) -> Self {
        Self {
            dst: cidr.network(),
            prefix: cidr.prefix,
            gateway: None,
            ifindex,
            metric,
            mtu: 0,
        }
    }

    /// Default IPv4 route (`0.0.0.0/0`) via `gateway`.
    pub const fn default_v4(gateway: Ipv4Addr, ifindex: u32, metric: u32) -> Self {
        Self {
            dst: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some(IpAddr::V4(gateway)),
            ifindex,
            metric,
            mtu: 0,
        }
    }

    /// Default IPv6 route (`::/0`) via `gateway`.
    pub const fn default_v6(gateway: Ipv6Addr, ifindex: u32, metric: u32) -> Self {
        Self {
            dst: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            prefix: 0,
            gateway: Some(IpAddr::V6(gateway)),
            ifindex,
            metric,
            mtu: 0,
        }
    }

    /// Test whether `ip` matches this route's destination CIDR.
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.dst, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= u32::from(self.prefix)
            }
            _ => false,
        }
    }
}

/// Virtual network interface living purely in userspace memory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtIface {
    pub index: u32,
    pub name: String,
    pub kind: IfaceKind,
    pub mac: MacAddr,
    pub mtu: u32,
    pub flags: u32,
    pub state: LinkState,
    pub v4: Vec<Ipv4AddrEntry>,
    pub v6: Vec<Ipv6AddrEntry>,
    /// Peer `(netns_id, ifindex)` when this interface is one end of a `veth` pair.
    pub peer: Option<(NetNsId, u32)>,
    /// Name of the `VirtBridge` this interface is enslaved to, if any.
    pub master_bridge: Option<String>,
    /// Optional host OS interface index when projecting a host NIC.
    pub host_ifindex: Option<u32>,
    pub stats: IfaceStats,
}

impl VirtIface {
    /// Create a default loopback interface (`lo`, `127.0.0.1/8`, `::1/128`, UP).
    pub fn new_loopback(index: u32) -> Self {
        Self {
            index,
            name: "lo".to_string(),
            kind: IfaceKind::Loopback,
            mac: MacAddr::ZERO,
            mtu: 65536,
            flags: IFF_UP | IFF_LOOPBACK | IFF_RUNNING | IFF_LOWER_UP,
            state: LinkState::Up,
            v4: vec![Ipv4AddrEntry {
                addr: Ipv4Addr::LOCALHOST,
                prefix: 8,
                flags: 128,
            }],
            v6: vec![Ipv6AddrEntry {
                addr: Ipv6Addr::LOCALHOST,
                prefix: 128,
                flags: 128,
            }],
            peer: None,
            master_bridge: None,
            host_ifindex: None,
            stats: IfaceStats::default(),
        }
    }

    /// Create a new virtual interface (initially DOWN with MTU 1500).
    pub fn new(index: u32, name: impl Into<String>, kind: IfaceKind, mac: MacAddr) -> Self {
        if kind == IfaceKind::Loopback {
            return Self::new_loopback(index);
        }
        Self {
            index,
            name: name.into(),
            kind,
            mac,
            mtu: 1500,
            flags: IFF_BROADCAST | IFF_MULTICAST,
            state: LinkState::Down,
            v4: Vec::new(),
            v6: Vec::new(),
            peer: None,
            master_bridge: None,
            host_ifindex: None,
            stats: IfaceStats::default(),
        }
    }

    /// Bring interface administratively and operationally UP.
    pub fn set_up(&mut self) {
        self.state = LinkState::Up;
        self.flags |= IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    }

    /// Bring interface administratively DOWN.
    pub fn set_down(&mut self) {
        self.state = LinkState::Down;
        self.flags &= !(IFF_UP | IFF_RUNNING | IFF_LOWER_UP);
    }

    pub const fn is_up(&self) -> bool {
        matches!(self.state, LinkState::Up) && (self.flags & IFF_UP) != 0
    }

    /// Assign an IPv4 CIDR address to this interface.
    pub fn add_ipv4(&mut self, addr: Ipv4Addr, prefix: u8) -> Result<(), i32> {
        if prefix > 32 {
            return Err(EINVAL);
        }
        if !self.v4.iter().any(|e| e.addr == addr && e.prefix == prefix) {
            self.v4.push(Ipv4AddrEntry {
                addr,
                prefix,
                flags: 128,
            });
        }
        Ok(())
    }

    /// Assign an IPv6 CIDR address to this interface.
    pub fn add_ipv6(&mut self, addr: Ipv6Addr, prefix: u8) -> Result<(), i32> {
        if prefix > 128 {
            return Err(EINVAL);
        }
        if !self.v6.iter().any(|e| e.addr == addr && e.prefix == prefix) {
            self.v6.push(Ipv6AddrEntry {
                addr,
                prefix,
                flags: 128,
            });
        }
        Ok(())
    }

    /// Assign either an IPv4 or IPv6 CIDR address.
    pub fn add_cidr(&mut self, cidr: IpCidr) -> Result<(), i32> {
        match cidr.addr {
            IpAddr::V4(v4) => self.add_ipv4(v4, cidr.prefix),
            IpAddr::V6(v6) => self.add_ipv6(v6, cidr.prefix),
        }
    }

    /// True if this interface owns `ip` (including any `127.0.0.0/8` or `::1` for `lo`).
    pub fn owns_ip(&self, ip: IpAddr) -> bool {
        if self.kind == IfaceKind::Loopback && ip.is_loopback() {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => self.v4.iter().any(|e| e.addr == v4),
            IpAddr::V6(v6) => self.v6.iter().any(|e| e.addr == v6),
        }
    }

    /// Primary IPv4 address assigned to this interface, if any.
    pub fn primary_ipv4(&self) -> Option<Ipv4Addr> {
        self.v4.first().map(|e| e.addr)
    }

    /// Primary IPv6 address assigned to this interface, if any.
    pub fn primary_ipv6(&self) -> Option<Ipv6Addr> {
        self.v6.first().map(|e| e.addr)
    }

    /// Linux ARP hardware type (`ARPHRD_LOOPBACK` or `ARPHRD_ETHER`).
    pub const fn arp_type(&self) -> u16 {
        match self.kind {
            IfaceKind::Loopback => ARPHRD_LOOPBACK,
            _ => ARPHRD_ETHER,
        }
    }
}

/// Port attached to a `VirtBridge`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BridgePort {
    /// Namespace containing the bridge-side `veth` interface.
    pub host_ns_id: NetNsId,
    /// Ifindex of the bridge-side `veth` interface.
    pub host_ifindex: u32,
    /// Peer container namespace connected to the other end of this `veth`.
    pub peer_ns_id: NetNsId,
    /// Peer container ifindex.
    pub peer_ifindex: u32,
    /// MAC address of the peer container interface.
    pub peer_mac: MacAddr,
}

/// Userspace L2 virtual bridge (analogous to `cni-podman0` / `docker0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VirtBridge {
    pub name: String,
    pub ns_id: NetNsId,
    pub ifindex: u32,
    pub mac: MacAddr,
    pub mtu: u32,
    pub state: LinkState,
    pub gateway_cidr: Option<IpCidr>,
    /// When `true`, matches Podman `--internal` networks that must not forward to the host.
    pub internal: bool,
    pub ports: Vec<BridgePort>,
    /// Learned L2 forwarding database mapping MAC -> `(peer_ns_id, peer_ifindex)`.
    pub fdb: BTreeMap<MacAddr, (NetNsId, u32)>,
}

impl VirtBridge {
    pub fn new(
        name: impl Into<String>,
        ns_id: NetNsId,
        ifindex: u32,
        mac: MacAddr,
        gateway_cidr: Option<IpCidr>,
        internal: bool,
    ) -> Self {
        Self {
            name: name.into(),
            ns_id,
            ifindex,
            mac,
            mtu: 1500,
            state: LinkState::Up,
            gateway_cidr,
            internal,
            ports: Vec::new(),
            fdb: BTreeMap::new(),
        }
    }

    pub fn learn_mac(&mut self, mac: MacAddr, target: (NetNsId, u32)) {
        if mac != MacAddr::ZERO && mac != MacAddr::BROADCAST {
            self.fdb.insert(mac, target);
        }
    }
}

/// Linux TCP/UDP socket state code for `/proc/net/{tcp,udp}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ProcSocketState {
    Established = 0x01,
    SynSent = 0x02,
    SynRecv = 0x03,
    FinWait1 = 0x04,
    FinWait2 = 0x05,
    TimeWait = 0x06,
    Close = 0x07,
    CloseWait = 0x08,
    LastAck = 0x09,
    Listen = 0x0A,
    Closing = 0x0B,
}

/// Socket row rendered into `/proc/net/tcp` or `/proc/net/udp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcSocketEntry {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: ProcSocketState,
    pub tx_queue: u32,
    pub rx_queue: u32,
    pub uid: u32,
    pub inode: u64,
}

/// Virtual network namespace holding interfaces, routes, and a `FirewallPolicy`.
#[derive(Debug, Clone)]
pub struct VirtNetNs {
    pub id: NetNsId,
    pub name: String,
    pub interfaces: Vec<VirtIface>,
    pub routes: Vec<RouteEntry>,
    pub policy: FirewallPolicy,
    next_ifindex: u32,
}

impl VirtNetNs {
    /// Create a virtual network namespace containing an UP loopback interface `lo`.
    pub fn new(id: NetNsId, name: impl Into<String>, policy: FirewallPolicy) -> Self {
        let mut ns = Self {
            id,
            name: name.into(),
            interfaces: vec![VirtIface::new_loopback(1)],
            routes: Vec::new(),
            policy,
            next_ifindex: 2,
        };
        ns.routes.push(RouteEntry::connected(
            IpCidr::v4(Ipv4Addr::new(127, 0, 0, 0), 8),
            1,
            0,
        ));
        ns
    }

    /// Create a transparent host-mode namespace (default-allow host forwarding).
    pub fn transparent(id: NetNsId, name: impl Into<String>) -> Self {
        Self::new(id, name, FirewallPolicy::transparent_host())
    }

    /// Create an isolated container namespace (default-deny host egress).
    pub fn isolated(id: NetNsId, name: impl Into<String>) -> Self {
        Self::new(id, name, FirewallPolicy::isolated_container())
    }

    /// Allocate the next interface index in this namespace.
    pub fn alloc_ifindex(&mut self) -> u32 {
        let idx = self.next_ifindex;
        self.next_ifindex = self.next_ifindex.saturating_add(1);
        idx
    }

    /// Add a new virtual interface by name and kind.
    pub fn add_interface(
        &mut self,
        name: impl Into<String>,
        kind: IfaceKind,
    ) -> Result<&mut VirtIface, i32> {
        let name = name.into();
        if name.is_empty() || name.len() > 15 {
            return Err(EINVAL);
        }
        if self.interfaces.iter().any(|i| i.name == name) {
            return Err(EEXIST);
        }
        let index = self.alloc_ifindex();
        let mac = MacAddr::locally_administered(self.id, index);
        self.interfaces.push(VirtIface::new(index, name, kind, mac));
        Ok(self.interfaces.last_mut().expect("just pushed"))
    }

    /// Ensure Android/container `dummy0` interface exists (`10.0.2.15/24`, UP, MTU 1500).
    pub fn ensure_dummy0(&mut self) -> Result<u32, i32> {
        if let Some(existing) = self.iface_by_name("dummy0") {
            return Ok(existing.index);
        }
        let idx = {
            let iface = self.add_interface("dummy0", IfaceKind::Dummy)?;
            iface.add_ipv4(Ipv4Addr::new(10, 0, 2, 15), 24)?;
            iface.set_up();
            iface.index
        };
        let _ = self.add_route(RouteEntry::connected(
            IpCidr::v4(Ipv4Addr::new(10, 0, 2, 0), 24),
            idx,
            0,
        ));
        Ok(idx)
    }

    /// Look up an interface by index.
    pub fn iface_by_index(&self, index: u32) -> Option<&VirtIface> {
        self.interfaces.iter().find(|i| i.index == index)
    }

    /// Look up an interface mutably by index.
    pub fn iface_by_index_mut(&mut self, index: u32) -> Option<&mut VirtIface> {
        self.interfaces.iter_mut().find(|i| i.index == index)
    }

    /// Look up an interface by name.
    pub fn iface_by_name(&self, name: &str) -> Option<&VirtIface> {
        self.interfaces.iter().find(|i| i.name == name)
    }

    /// Look up an interface mutably by name.
    pub fn iface_by_name_mut(&mut self, name: &str) -> Option<&mut VirtIface> {
        self.interfaces.iter_mut().find(|i| i.name == name)
    }

    /// Remove an interface and any routes pointing to it.
    pub fn remove_interface(&mut self, index: u32) -> Option<VirtIface> {
        let pos = self.interfaces.iter().position(|i| i.index == index)?;
        let removed = self.interfaces.remove(pos);
        self.routes.retain(|r| r.ifindex != index);
        Some(removed)
    }

    /// Add a route to this namespace's routing table.
    pub fn add_route(&mut self, route: RouteEntry) -> Result<(), i32> {
        if self.iface_by_index(route.ifindex).is_none() {
            return Err(ENODEV);
        }
        if !self.routes.contains(&route) {
            self.routes.push(route);
        }
        Ok(())
    }

    /// Longest-prefix-match route lookup (breaking ties by lowest metric).
    /// Only considers routes whose egress interface is currently UP.
    pub fn lookup_route(&self, dst: IpAddr) -> Option<&RouteEntry> {
        self.routes
            .iter()
            .filter(|r| {
                r.matches(dst)
                    && self
                        .iface_by_index(r.ifindex)
                        .is_some_and(VirtIface::is_up)
            })
            .min_by_key(|r| (std::cmp::Reverse(r.prefix), r.metric))
    }

    /// Find an UP interface in this namespace owning `ip`.
    pub fn iface_owning_ip(&self, ip: IpAddr) -> Option<&VirtIface> {
        self.interfaces
            .iter()
            .find(|i| i.is_up() && i.owns_ip(ip))
    }

    /// True if any interface in this namespace owns `ip` (regardless of link state).
    pub fn owns_ip(&self, ip: IpAddr) -> bool {
        self.interfaces.iter().any(|i| i.owns_ip(ip))
    }

    /// Choose a source IP address for an outgoing packet/socket to `dst`.
    pub fn select_source_ip(&self, dst: IpAddr) -> Option<IpAddr> {
        if dst.is_loopback() {
            return Some(match dst {
                IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::LOCALHOST),
                IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::LOCALHOST),
            });
        }
        if let Some(route) = self.lookup_route(dst) {
            if let Some(iface) = self.iface_by_index(route.ifindex) {
                match dst {
                    IpAddr::V4(_) => {
                        if let Some(ip) = iface.primary_ipv4() {
                            return Some(IpAddr::V4(ip));
                        }
                    }
                    IpAddr::V6(_) => {
                        if let Some(ip) = iface.primary_ipv6() {
                            return Some(IpAddr::V6(ip));
                        }
                    }
                }
            }
        }
        // Fallback: first non-loopback UP interface with matching address family.
        for iface in &self.interfaces {
            if !iface.is_up() || iface.kind == IfaceKind::Loopback {
                continue;
            }
            match dst {
                IpAddr::V4(_) => {
                    if let Some(ip) = iface.primary_ipv4() {
                        return Some(IpAddr::V4(ip));
                    }
                }
                IpAddr::V6(_) => {
                    if let Some(ip) = iface.primary_ipv6() {
                        return Some(IpAddr::V6(ip));
                    }
                }
            }
        }
        None
    }

    /// List interface names visible under `/sys/class/net`.
    pub fn list_sys_class_net(&self) -> Vec<String> {
        self.interfaces.iter().map(|i| i.name.clone()).collect()
    }

    /// Synthesize `/proc/net/dev`.
    pub fn render_proc_net_dev(&self) -> String {
        let mut out = String::from(
            "Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n",
        );
        for i in &self.interfaces {
            let s = i.stats;
            let _ = writeln!(
                out,
                "{:>6}: {} {} {} {} 0 0 0 0 {} {} {} {} 0 0 0 0",
                i.name,
                s.rx_bytes,
                s.rx_packets,
                s.rx_errors,
                s.rx_dropped,
                s.tx_bytes,
                s.tx_packets,
                s.tx_errors,
                s.tx_dropped
            );
        }
        out
    }

    /// Synthesize `/proc/net/route` (IPv4 routing table in Linux hex format).
    pub fn render_proc_net_route(&self) -> String {
        let mut out = String::from(
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n",
        );
        for r in &self.routes {
            let IpAddr::V4(dst) = r.dst else {
                continue;
            };
            let Some(iface) = self.iface_by_index(r.ifindex) else {
                continue;
            };
            let gw = match r.gateway {
                Some(IpAddr::V4(g)) => g,
                _ => Ipv4Addr::UNSPECIFIED,
            };
            let flags: u32 = if r.gateway.is_some() { 0x0003 } else { 0x0001 };
            let mask_le = ipv4_prefix_mask(r.prefix).swap_bytes();
            let _ = writeln!(
                out,
                "{}\t{:08X}\t{:08X}\t{:04X}\t0\t0\t{}\t{:08X}\t{}\t0\t0",
                iface.name,
                ipv4_to_proc_hex(dst),
                ipv4_to_proc_hex(gw),
                flags,
                r.metric,
                mask_le,
                r.mtu
            );
        }
        out
    }

    /// Synthesize `/proc/net/ipv6_route`.
    pub fn render_proc_net_ipv6_route(&self) -> String {
        let mut out = String::new();
        for r in &self.routes {
            let IpAddr::V6(dst) = r.dst else {
                continue;
            };
            let Some(iface) = self.iface_by_index(r.ifindex) else {
                continue;
            };
            let gw = match r.gateway {
                Some(IpAddr::V6(g)) => g,
                _ => Ipv6Addr::UNSPECIFIED,
            };
            let flags: u32 = if r.gateway.is_some() { 0x0003 } else { 0x0001 };
            let _ = writeln!(
                out,
                "{:032x} {:02x} {:032x} 00 {:032x} {:08x} 00000000 00000000 {:08x} {}",
                u128::from(dst),
                r.prefix,
                0u128,
                u128::from(gw),
                r.metric,
                flags,
                iface.name
            );
        }
        out
    }

    /// Synthesize `/proc/net/if_inet6`.
    pub fn render_proc_net_if_inet6(&self) -> String {
        let mut out = String::new();
        for iface in &self.interfaces {
            for a in &iface.v6 {
                let scope: u8 = if a.addr.is_loopback() {
                    0x10
                } else if a.addr.is_unicast_link_local() {
                    0x20
                } else {
                    0x00
                };
                let _ = writeln!(
                    out,
                    "{:032x} {:02x} {:02x} {:02x} {:02x} {:>8}",
                    u128::from(a.addr),
                    iface.index,
                    a.prefix,
                    scope,
                    a.flags,
                    iface.name
                );
            }
        }
        out
    }

    /// Synthesize `/proc/net/tcp` from the active IPv4 TCP socket rows in this namespace.
    pub fn render_proc_net_tcp(entries: &[ProcSocketEntry]) -> String {
        render_proc_inet4_sockets(entries)
    }

    /// Synthesize `/proc/net/udp` from the active IPv4 UDP socket rows in this namespace.
    pub fn render_proc_net_udp(entries: &[ProcSocketEntry]) -> String {
        render_proc_inet4_sockets(entries)
    }

    /// Synthesize `/proc/net/tcp6` from the active IPv6 TCP socket rows in this namespace.
    pub fn render_proc_net_tcp6(entries: &[ProcSocketEntry]) -> String {
        render_proc_inet6_sockets(entries)
    }

    /// Synthesize `/proc/net/udp6` from the active IPv6 UDP socket rows in this namespace.
    pub fn render_proc_net_udp6(entries: &[ProcSocketEntry]) -> String {
        render_proc_inet6_sockets(entries)
    }

    /// Read a synthesized `/proc/net/*` or `/sys/class/net/<iface>/*` file.
    pub fn read_proc_or_sys(
        &self,
        path: &str,
        tcp_sockets: &[ProcSocketEntry],
        udp_sockets: &[ProcSocketEntry],
    ) -> Result<String, i32> {
        if path == "/sys/class/net" {
            let mut out = String::new();
            for i in &self.interfaces {
                out.push_str(&i.name);
                out.push('\n');
            }
            return Ok(out);
        }
        if let Some(rest) = path.strip_prefix("/sys/class/net/") {
            let (ifname, attr) = rest.split_once('/').ok_or(ENOENT)?;
            let iface = self.iface_by_name(ifname).ok_or(ENOENT)?;
            let val = match attr {
                "ifindex" => iface.index.to_string(),
                "iflink" => iface
                    .peer
                    .map_or(iface.index, |(_, peer_idx)| peer_idx)
                    .to_string(),
                "address" => iface.mac.to_string(),
                "mtu" => iface.mtu.to_string(),
                "flags" => format!("0x{:x}", iface.flags),
                "type" => iface.arp_type().to_string(),
                "operstate" => iface.state.as_operstate().to_string(),
                "carrier" => if iface.is_up() { "1" } else { "0" }.to_string(),
                "addr_len" => "6".to_string(),
                "broadcast" => {
                    if iface.arp_type() == ARPHRD_ETHER {
                        MacAddr::BROADCAST.to_string()
                    } else {
                        MacAddr::ZERO.to_string()
                    }
                }
                _ => {
                    let stat = attr.strip_prefix("statistics/").ok_or(ENOENT)?;
                    let v = match stat {
                        "rx_bytes" => iface.stats.rx_bytes,
                        "rx_packets" => iface.stats.rx_packets,
                        "rx_errors" => iface.stats.rx_errors,
                        "rx_dropped" => iface.stats.rx_dropped,
                        "tx_bytes" => iface.stats.tx_bytes,
                        "tx_packets" => iface.stats.tx_packets,
                        "tx_errors" => iface.stats.tx_errors,
                        "tx_dropped" => iface.stats.tx_dropped,
                        _ => return Err(ENOENT),
                    };
                    v.to_string()
                }
            };
            return Ok(format!("{val}\n"));
        }

        match path {
            "/proc/net/dev" => Ok(self.render_proc_net_dev()),
            "/proc/net/route" => Ok(self.render_proc_net_route()),
            "/proc/net/ipv6_route" => Ok(self.render_proc_net_ipv6_route()),
            "/proc/net/if_inet6" => Ok(self.render_proc_net_if_inet6()),
            "/proc/net/tcp" => Ok(Self::render_proc_net_tcp(tcp_sockets)),
            "/proc/net/udp" => Ok(Self::render_proc_net_udp(udp_sockets)),
            "/proc/net/tcp6" => Ok(Self::render_proc_net_tcp6(tcp_sockets)),
            "/proc/net/udp6" => Ok(Self::render_proc_net_udp6(udp_sockets)),
            _ => Err(ENOENT),
        }
    }
}

fn ipv4_to_proc_hex(addr: Ipv4Addr) -> u32 {
    u32::from_le_bytes(addr.octets())
}

fn ipv6_to_proc_hex(addr: Ipv6Addr) -> String {
    let o = addr.octets();
    let w0 = u32::from_le_bytes([o[0], o[1], o[2], o[3]]);
    let w1 = u32::from_le_bytes([o[4], o[5], o[6], o[7]]);
    let w2 = u32::from_le_bytes([o[8], o[9], o[10], o[11]]);
    let w3 = u32::from_le_bytes([o[12], o[13], o[14], o[15]]);
    format!("{w0:08X}{w1:08X}{w2:08X}{w3:08X}")
}

fn render_proc_inet6_sockets(entries: &[ProcSocketEntry]) -> String {
    let mut out = String::from(
        "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    let mut slot = 0usize;
    for e in entries {
        let (SocketAddr::V6(local), SocketAddr::V6(remote)) = (e.local, e.remote) else {
            continue;
        };
        let _ = writeln!(
            out,
            "{slot:4}: {}:{:04X} {}:{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5}        0 {} 1 0000000000000000 100 0 0 10 0",
            ipv6_to_proc_hex(*local.ip()),
            local.port(),
            ipv6_to_proc_hex(*remote.ip()),
            remote.port(),
            e.state as u8,
            e.tx_queue,
            e.rx_queue,
            e.uid,
            e.inode
        );
        slot += 1;
    }
    out
}

fn render_proc_inet4_sockets(entries: &[ProcSocketEntry]) -> String {
    let mut out = String::from(
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n",
    );
    let mut slot = 0usize;
    for e in entries {
        let (SocketAddr::V4(local), SocketAddr::V4(remote)) = (e.local, e.remote) else {
            continue;
        };
        let _ = writeln!(
            out,
            "{slot:4}: {:08X}:{:04X} {:08X}:{:04X} {:02X} {:08X}:{:08X} 00:00000000 00000000 {:5}        0 {} 1 0000000000000000 100 0 0 10 0",
            ipv4_to_proc_hex(*local.ip()),
            local.port(),
            ipv4_to_proc_hex(*remote.ip()),
            remote.port(),
            e.state as u8,
            e.tx_queue,
            e.rx_queue,
            e.uid,
            e.inode
        );
        slot += 1;
    }
    out
}

/// Helper to format any internal formatting failure into `EIO`.
#[allow(dead_code)]
fn fmt_err(_: fmt::Error) -> i32 {
    EIO
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cidr_prefix_edges_and_route_selection() {
        let any4 = IpCidr::any_v4();
        assert!(any4.contains(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9))));
        let host4 = IpCidr::v4(Ipv4Addr::new(10, 88, 0, 2), 32);
        assert!(host4.contains(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 2))));
        assert!(!host4.contains(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 3))));

        let net6 = IpCidr::v6("fd00:88::1".parse().unwrap(), 64);
        assert_eq!(net6.network(), IpAddr::V6("fd00:88::".parse().unwrap()));
        assert!(net6.contains(IpAddr::V6("fd00:88::42".parse().unwrap())));
        assert!(!net6.contains(IpAddr::V6("fd00:89::42".parse().unwrap())));
        assert_eq!(IpCidr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 33), Err(EINVAL));
        assert_eq!(IpCidr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 129), Err(EINVAL));

        let mut ns = VirtNetNs::isolated(INITIAL_NET_NS_ID, "test");
        let eth0 = ns.add_interface("eth0", IfaceKind::Ethernet).unwrap();
        let idx0 = eth0.index;
        eth0.add_ipv4(Ipv4Addr::new(10, 88, 0, 2), 24).unwrap();
        eth0.add_ipv6("fd00:88::2".parse().unwrap(), 64).unwrap();
        eth0.set_up();

        ns.add_route(RouteEntry::default_v4(Ipv4Addr::new(10, 88, 0, 1), idx0, 200))
            .unwrap();
        ns.add_route(RouteEntry::connected(
            IpCidr::v4(Ipv4Addr::new(10, 88, 0, 0), 24),
            idx0,
            10,
        ))
        .unwrap();
        ns.add_route(RouteEntry::default_v6("fd00:88::1".parse().unwrap(), idx0, 100))
            .unwrap();

        // Longest prefix (/24) beats /0 default route.
        let r = ns
            .lookup_route(IpAddr::V4(Ipv4Addr::new(10, 88, 0, 99)))
            .unwrap();
        assert_eq!(r.prefix, 24);
        assert!(r.gateway.is_none());

        // IPv6 views synthesize valid entries.
        let if_inet6 = ns.read_proc_or_sys("/proc/net/if_inet6", &[], &[]).unwrap();
        assert!(if_inet6.contains("fd000088000000000000000000000002"));
        assert!(if_inet6.contains("00000000000000000000000000000001"));
        let v6_route = ns
            .read_proc_or_sys("/proc/net/ipv6_route", &[], &[])
            .unwrap();
        assert!(v6_route.contains("eth0"));

        let tcp6_row = ProcSocketEntry {
            local: SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8443),
            remote: SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
            state: ProcSocketState::Listen,
            tx_queue: 0,
            rx_queue: 0,
            uid: 1000,
            inode: 42,
        };
        let tcp6 = ns
            .read_proc_or_sys("/proc/net/tcp6", &[tcp6_row], &[])
            .unwrap();
        assert!(tcp6.contains("00000000000000000000000001000000:20FB"));
        let udp6 = ns
            .read_proc_or_sys("/proc/net/udp6", &[], &[tcp6_row])
            .unwrap();
        assert!(udp6.contains("00000000000000000000000001000000:20FB"));
    }
}
