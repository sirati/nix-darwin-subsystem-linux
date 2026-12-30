//! Little-endian frames on an inherited connected Unix stream. The first 24 bytes
//! carry magic/version, opcode, status, request ID, body length and namespace.
//! Netlink bodies start with a u32 count of (u32 guest fd, u64 namespace)
//! pairs. Ioctl bodies start with u32 request. Socket bodies use one address,
//! or source then destination for UDP_SEND. TCP forwards require `frame.ns == 0`
//! and carry host, target, and an optional trailing u64 LE target container
//! namespace (defaulting to 0 for 48-byte bodies).
//! Negative status is Linux errno. HOST_PLAN requires execution by hl under
//! the calling identity, followed by HOST_REFRESH on success. A descriptor
//! accompanies successful TCP_CONNECT, TCP_ACCEPT, UDP_OPEN and host ICMP_OPEN.
//! TCP_CONNECT accepts an optional 24-byte source, or a u32 bound ifindex
//! directly after the destination for SO_BINDTODEVICE / SO_BINDTOIFINDEX.
//! Virtual ICMP_OPEN takes destination, source and request and returns a reply.
//! UDP_SEND on external routes returns a connected fd for the caller to send
//! the payload. Local UDP_SEND delivers source + payload to the receive fd.
//! INTERNAL takes bridge ifindex (u32) and a boolean byte. CLOSE takes a
//! bound address and optional transport byte (17 for UDP, otherwise TCP).
use crate::*;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
pub const OP_NET_QUERY: u16 = 1;
pub const OP_NET_MUTATE: u16 = 2;
pub const OP_NET_IOCTL: u16 = 3;
pub const OP_NET_VFS_READ: u16 = 4;
pub const OP_NET_NS_CREATE: u16 = 5;
pub const OP_NET_NS_DESTROY: u16 = 6;
pub const OP_NET_TCP_LISTEN: u16 = 7;
pub const OP_NET_TCP_CONNECT: u16 = 8;
pub const OP_NET_TCP_ACCEPT: u16 = 9;
pub const OP_NET_UDP_OPEN: u16 = 10;
pub const OP_NET_UDP_SEND: u16 = 11;
pub const OP_NET_UDP_RECV: u16 = 12;
pub const OP_NET_ICMP_OPEN: u16 = 13;
pub const OP_NET_PORT_FWD_ADD: u16 = 14;
pub const OP_NET_PORT_FWD_DEL: u16 = 15;
pub const OP_NET_HOST_REFRESH: u16 = 16;
pub const OP_NET_INTERNAL: u16 = 17;
pub const OP_NET_CLOSE: u16 = 18;
/// Check a local bind address. An appended protocol (6 or 17) reserves a
/// virtual port and returns the assigned address, released with OP_NET_CLOSE.
pub const OP_NET_CHECK_BIND: u16 = 19;
/// Destination lookup returns Darwin ifindex, zero for virtual paths.
pub const OP_NET_PATH: u16 = 20;
/// Boolean followed by Podman bridge name. Applies before and after NEWLINK.
pub const OP_NET_BRIDGE_POLICY: u16 = 21;
/// Destination only. Return a connected datagram socket from the selected
/// host worker. Never expose a host socket for a virtual destination.
pub const OP_NET_UDP_CONNECT: u16 = 22;
/// As UDP_CONNECT, but keep the interface-pinned socket unconnected for
/// sendto. The guest hook checks each destination before sending.
pub const OP_NET_UDP_SOCKET: u16 = 23;
pub const MAX_FRAME: usize = 65535;
/// Host fd is nonblocking. Complete Linux EINPROGRESS via writability and SO_ERROR.
pub const CONNECTING: i16 = 2;
/// Pure host `ns == 0` TCP listen fast-path: the returned fd is the real
/// nonblocking `TcpListener` transferred directly via SCM_RIGHTS with zero
/// central broker retention. Never used for virtual root IPs or port forwards.
pub const DIRECT_LISTENER: i16 = 3;
pub const HOST_PLAN: i16 = 1;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Frame {
    pub op: u16,
    pub status: i16,
    pub id: u32,
    pub ns: u64,
    pub data: Vec<u8>,
}
impl Frame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.data.len() > MAX_FRAME - 24 {
            return Err(90);
        }
        let mut b = b"WCN1".to_vec();
        b.extend(self.op.to_le_bytes());
        b.extend(self.status.to_le_bytes());
        b.extend(self.id.to_le_bytes());
        b.extend((self.data.len() as u32).to_le_bytes());
        b.extend(self.ns.to_le_bytes());
        b.extend(&self.data);
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        if !(24..=MAX_FRAME).contains(&b.len())
            || &b[..4] != b"WCN1"
            || num(&b[12..])? as usize != b.len() - 24
        {
            return Err(22);
        }
        Ok(Self {
            op: u16::from_le_bytes([b[4], b[5]]),
            status: i16::from_le_bytes([b[6], b[7]]),
            id: num(&b[8..])?,
            ns: u64::from_le_bytes(b[16..24].try_into().map_err(|_| 22)?),
            data: b[24..].into(),
        })
    }
}
pub fn num(b: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(*b.first_chunk().ok_or(22)?))
}
pub fn address(a: SocketAddr) -> [u8; 24] {
    let mut b = [0; 24];
    b[2..4].copy_from_slice(&a.port().to_be_bytes());
    match a {
        SocketAddr::V4(x) => {
            b[0] = 2;
            b[4..8].copy_from_slice(&x.ip().octets())
        }
        SocketAddr::V6(x) => {
            b[0] = 10;
            b[4..20].copy_from_slice(&x.ip().octets());
            b[20..].copy_from_slice(&x.scope_id().to_le_bytes())
        }
    }
    b
}
pub fn parse_address(b: &[u8]) -> Result<SocketAddr> {
    if b.len() < 24 {
        return Err(22);
    }
    let port = u16::from_be_bytes([b[2], b[3]]);
    match b[0] {
        2 => Ok(SocketAddr::new(
            Ipv4Addr::new(b[4], b[5], b[6], b[7]).into(),
            port,
        )),
        10 => Ok(std::net::SocketAddrV6::new(
            Ipv6Addr::from(<[u8; 16]>::try_from(&b[4..20]).map_err(|_| 22)?),
            port,
            0,
            num(&b[20..])?,
        )
        .into()),
        _ => Err(97),
    }
}
/// Fixed 64-byte plans use explicit fields, never Rust enum layout or padding.
impl DarwinHostNetOp {
    pub fn encode(&self) -> [u8; 64] {
        use DarwinHostNetOp::*;
        let mut b = [0; 64];
        let (tag, name, a, f) = match *self {
            SetFlags(n, x, y) => (1, n, x, y),
            SetMtu(n, x) => (2, n, x, 0),
            AddAddrV4(n, x) | DelAddrV4(n, x) => {
                b[28..32].copy_from_slice(&x.addr.octets());
                (
                    if matches!(self, AddAddrV4(..)) { 3 } else { 4 },
                    n,
                    x.prefix as u32,
                    x.flags,
                )
            }
            AddAddrV6(n, x) | DelAddrV6(n, x) => {
                b[28..44].copy_from_slice(&x.addr.octets());
                (
                    if matches!(self, AddAddrV6(..)) { 5 } else { 6 },
                    n,
                    x.prefix as u32,
                    x.flags,
                )
            }
            AddRoute(r) | DelRoute(r) => {
                b[1] = r.prefix;
                b[2] = if r.dst.is_ipv4() { 2 } else { 10 };
                b[3] = r.gateway.is_some() as u8;
                b[28..44].copy_from_slice(&address(SocketAddr::new(r.dst, 0))[4..20]);
                if let Some(g) = r.gateway {
                    b[44..60].copy_from_slice(&address(SocketAddr::new(g, 0))[4..20])
                }
                (
                    if matches!(self, AddRoute(_)) { 7 } else { 8 },
                    [0; 16],
                    r.index,
                    r.metric,
                )
            }
        };
        b[0] = tag;
        b[4..20].copy_from_slice(&name);
        b[20..24].copy_from_slice(&a.to_le_bytes());
        b[24..28].copy_from_slice(&f.to_le_bytes());
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        use DarwinHostNetOp::*;
        if b.len() != 64 {
            return Err(22);
        }
        let n = b[4..20].try_into().map_err(|_| 22)?;
        let x = num(&b[20..])?;
        let flags = num(&b[24..])?;
        let ip = |i: usize, v4: bool| -> Result<std::net::IpAddr> {
            let bytes = b.get(i..).ok_or(22)?;
            Ok(if v4 {
                std::net::IpAddr::V4(Ipv4Addr::from(*bytes.first_chunk::<4>().ok_or(22)?))
            } else {
                Ipv6Addr::from(*bytes.first_chunk::<16>().ok_or(22)?).into()
            })
        };
        Ok(match b[0] {
            1 => SetFlags(n, x, flags),
            2 => SetMtu(n, x),
            3 | 4 if x <= 32 => {
                let a = Ipv4AddrEntry {
                    addr: Ipv4Addr::from(<[u8; 4]>::try_from(&b[28..32]).map_err(|_| 22)?),
                    prefix: x as u8,
                    flags,
                };
                if b[0] == 3 {
                    AddAddrV4(n, a)
                } else {
                    DelAddrV4(n, a)
                }
            }
            5 | 6 if x <= 128 => {
                let a = Ipv6AddrEntry {
                    addr: Ipv6Addr::from(<[u8; 16]>::try_from(&b[28..44]).map_err(|_| 22)?),
                    prefix: x as u8,
                    flags,
                };
                if b[0] == 5 {
                    AddAddrV6(n, a)
                } else {
                    DelAddrV6(n, a)
                }
            }
            7 | 8 if matches!(b[2], 2 | 10) && b[1] <= if b[2] == 2 { 32 } else { 128 } => {
                let r = RouteEntry {
                    dst: ip(28, b[2] == 2)?,
                    prefix: b[1],
                    gateway: (b[3] != 0).then(|| ip(44, b[2] == 2)).transpose()?,
                    index: x,
                    metric: flags,
                };
                if b[0] == 7 { AddRoute(r) } else { DelRoute(r) }
            }
            _ => return Err(22),
        })
    }
}
