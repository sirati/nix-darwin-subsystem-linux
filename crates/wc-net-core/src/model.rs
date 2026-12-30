use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetPolicyMode {
    ContainedVirtual,
    AndroidVirtual,
    SystemView,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IfaceKind {
    Loopback,
    HostNic,
    Bridge,
    Veth,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4AddrEntry {
    pub addr: Ipv4Addr,
    pub prefix: u8,
    pub flags: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv6AddrEntry {
    pub addr: Ipv6Addr,
    pub prefix: u8,
    pub flags: u32,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEntry {
    pub dst: IpAddr,
    pub prefix: u8,
    pub gateway: Option<IpAddr>,
    pub index: u32,
    pub metric: u32,
}
impl RouteEntry {
    pub fn matches(&self, ip: IpAddr) -> bool {
        match (self.dst, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => {
                (u32::from(a) ^ u32::from(b)).leading_zeros() >= self.prefix.into()
            }
            (IpAddr::V6(a), IpAddr::V6(b)) => {
                (u128::from(a) ^ u128::from(b)).leading_zeros() >= self.prefix.into()
            }
            _ => false,
        }
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetIface {
    pub index: u32,
    pub name: String,
    pub kind: IfaceKind,
    /// Darwin index is separate from the projected Linux index.
    pub host: Option<u32>,
    pub flags: u32,
    pub mtu: u32,
    pub mac: [u8; 6],
    pub v4: Vec<Ipv4AddrEntry>,
    pub v6: Vec<Ipv6AddrEntry>,
    pub master: Option<u32>,
    pub peer: Option<u32>,
    pub internal: bool,
    /// RX bytes, packets, errors, drops followed by TX.
    pub stats: [u64; 8],
}
impl NetIface {
    pub fn new(index: u32, name: String, kind: IfaceKind) -> Self {
        let mut i = Self {
            index,
            name,
            kind,
            host: None,
            flags: 0x1002,
            mtu: 1500,
            mac: [
                2,
                0,
                (index >> 24) as u8,
                (index >> 16) as u8,
                (index >> 8) as u8,
                index as u8,
            ],
            v4: vec![],
            v6: vec![],
            master: None,
            peer: None,
            internal: false,
            stats: [0; 8],
        };
        if kind == IfaceKind::Loopback {
            i.flags = 0x10049;
            i.mtu = 65536;
            i.mac = [0; 6];
            i.v4.push(Ipv4AddrEntry {
                addr: Ipv4Addr::LOCALHOST,
                prefix: 8,
                flags: 128,
            });
            i.v6.push(Ipv6AddrEntry {
                addr: Ipv6Addr::LOCALHOST,
                prefix: 128,
                flags: 128,
            });
        }
        i
    }
    pub fn addresses(&self) -> impl Iterator<Item = (IpAddr, u8, u32)> + '_ {
        self.v4
            .iter()
            .map(|a| (a.addr.into(), a.prefix, a.flags))
            .chain(self.v6.iter().map(|a| (a.addr.into(), a.prefix, a.flags)))
    }
    pub fn owns(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.addresses().any(|a| a.0.to_canonical() == ip)
            || (self.kind == IfaceKind::Loopback && ip.is_loopback())
    }
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NetSnapshot {
    pub interfaces: Vec<NetIface>,
    pub routes: Vec<RouteEntry>,
}
impl NetSnapshot {
    pub fn iface(&self, index: u32) -> Option<&NetIface> {
        self.interfaces.iter().find(|i| i.index == index)
    }
    pub fn route(&self, ip: IpAddr) -> Option<&RouteEntry> {
        self.routes
            .iter()
            .filter(|r| r.matches(ip))
            .min_by_key(|r| (std::cmp::Reverse(r.prefix), r.metric))
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortForwardRule {
    pub host: SocketAddr,
    pub netns_id: u64,
    pub target: SocketAddr,
    pub transport: Transport,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DarwinHostNetOp {
    SetFlags([u8; 16], u32, u32),
    SetMtu([u8; 16], u32),
    AddAddrV4([u8; 16], Ipv4AddrEntry),
    DelAddrV4([u8; 16], Ipv4AddrEntry),
    AddAddrV6([u8; 16], Ipv6AddrEntry),
    DelAddrV6([u8; 16], Ipv6AddrEntry),
    AddRoute(RouteEntry),
    DelRoute(RouteEntry),
}
