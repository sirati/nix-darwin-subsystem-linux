//! Native-endian rtnetlink headers and network-endian IP addresses.
use crate::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
pub const RTM_NEWLINK: u16 = 16;
pub const RTM_DELLINK: u16 = 17;
pub const RTM_GETLINK: u16 = 18;
pub const RTM_SETLINK: u16 = 19;
pub const RTM_NEWADDR: u16 = 20;
pub const RTM_DELADDR: u16 = 21;
pub const RTM_GETADDR: u16 = 22;
pub const RTM_NEWROUTE: u16 = 24;
pub const RTM_DELROUTE: u16 = 25;
pub const RTM_GETROUTE: u16 = 26;
pub const RTM_GETRULE: u16 = 34;
pub const IFLA_LINKINFO: u16 = 18;
pub const IFLA_INFO_KIND: u16 = 1;
pub const VETH_INFO_PEER: u16 = 1;
pub const IFLA_NET_NS_FD: u16 = 28;
pub const IFLA_MASTER: u16 = 10;
pub const IFA_FLAGS: u16 = 8;
pub const IFA_CACHEINFO: u16 = 6;
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub index: u32,
    pub flags: u32,
    pub change: u32,
    pub name: Option<String>,
    pub kind: Option<IfaceKind>,
    pub peer: Option<Box<Link>>,
    pub master: Option<u32>,
    pub ns_fd: Option<u32>,
    pub mtu: Option<u32>,
    pub mac: Option<[u8; 6]>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Body {
    Link(Link),
    Address(u32, IpAddr, u8, u32),
    Route(RouteEntry),
    Query(u8),
    Rule {
        family: u8,
        table: u8,
        priority: u32,
    },
    Error(i32, [u8; 16]),
    Done,
}
#[derive(Clone, Debug)]
pub struct Message {
    pub op: u16,
    pub flags: u16,
    pub seq: u32,
    pub body: Body,
    pub header: [u8; 16],
}
fn short(b: &[u8]) -> Result<u16> {
    Ok(u16::from_ne_bytes(*b.first_chunk().ok_or(22)?))
}
fn word(b: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(*b.first_chunk().ok_or(22)?))
}
fn number(b: &[u8]) -> Result<u32> {
    Ok(u32::from_ne_bytes(b.try_into().map_err(|_| 22)?))
}
fn align(n: usize) -> usize {
    n.saturating_add(3) & !3
}
fn attrs(mut b: &[u8]) -> Result<Vec<(u16, &[u8])>> {
    let mut out = vec![];
    while !b.is_empty() {
        if b.len() < 4 {
            return Err(22);
        }
        let n = short(b)? as usize;
        if n < 4 || n > b.len() {
            return Err(22);
        }
        out.push((short(&b[2..])? & 0x3fff, &b[4..n]));
        b = &b[align(n).min(b.len())..];
    }
    Ok(out)
}
fn string(b: &[u8]) -> Result<String> {
    let s = std::str::from_utf8(b.strip_suffix(&[0]).unwrap_or(b)).map_err(|_| 22)?;
    if s.is_empty() || s.len() > 15 || s.contains(['\0', '/']) || matches!(s, "." | "..") {
        return Err(22);
    }
    Ok(s.into())
}
fn link(b: &[u8], peer: bool) -> Result<Link> {
    let mut l = Link::default();
    for (k, v) in attrs(b.get(16..).ok_or(22)?)? {
        match k {
            1 => l.mac = Some(v.try_into().map_err(|_| 22)?),
            3 => l.name = Some(string(v)?),
            4 => l.mtu = Some(number(v)?),
            10 => l.master = Some(number(v)?),
            28 => l.ns_fd = Some(number(v)?),
            18 if !peer => {
                let info = attrs(v)?;
                for &(k, x) in &info {
                    if k == 1 {
                        l.kind = Some(match string(x)?.as_str() {
                            "bridge" => IfaceKind::Bridge,
                            "veth" => IfaceKind::Veth,
                            _ => return Err(95),
                        })
                    }
                }
                if l.kind == Some(IfaceKind::Veth) {
                    for (k, x) in info {
                        if k == 2 {
                            for (k, y) in attrs(x)? {
                                if k == 1 {
                                    l.peer = Some(Box::new(link(y, true)?));
                                }
                            }
                        }
                    }
                }
            }
            _ => (),
        }
    }
    l.index = word(&b[4..])?;
    l.flags = word(&b[8..])?;
    l.change = word(&b[12..])?;
    Ok(l)
}
fn ip(f: u8, b: &[u8]) -> Result<IpAddr> {
    match f {
        2 => Ok(Ipv4Addr::from(<[u8; 4]>::try_from(b).map_err(|_| 22)?).into()),
        10 => Ok(Ipv6Addr::from(<[u8; 16]>::try_from(b).map_err(|_| 22)?).into()),
        _ => Err(97),
    }
}
pub fn decode(mut bytes: &[u8]) -> Result<Vec<Message>> {
    let mut out = vec![];
    while !bytes.is_empty() {
        let header: [u8; 16] = *bytes.first_chunk().ok_or(22)?;
        let n = word(bytes)? as usize;
        let b = bytes.get(16..n).ok_or(22)?;
        let op = short(&header[4..])?;
        let flags = short(&header[6..])?;
        let f = b.first().copied().unwrap_or(0);
        let body = match op {
            2 if b.len() >= 20 => {
                Body::Error(word(b)? as i32, b[4..20].try_into().map_err(|_| 22)?)
            }
            3 => Body::Done,
            18 if flags & 0x300 == 0 && b.len() >= 16 => Body::Link(link(b, false)?),
            26 if flags & 0x300 == 0 && b.len() >= 12 && matches!(f, 2 | 10) => {
                Body::Route(parse_route(b)?)
            }
            32 => {
                let mut priority = 0;
                for (k, x) in attrs(b.get(12..).ok_or(22)?)? {
                    if k == 6 {
                        priority = number(x)?
                    }
                }
                Body::Rule {
                    family: f,
                    table: b[4],
                    priority,
                }
            }
            18 | 22 | 26 | 34 => Body::Query(f),
            16 | 17 | 19 => Body::Link(link(b, false)?),
            20 | 21 => {
                let a = attrs(b.get(8..).ok_or(22)?)?;
                let mut addr = None;
                let mut fl = b[2] as u32;
                for (k, v) in a {
                    match k {
                        1 if addr.is_none() => addr = Some(ip(f, v)?),
                        2 => addr = Some(ip(f, v)?),
                        8 => fl = number(v)?,
                        6 if v.len() != 16 => return Err(22),
                        _ => (),
                    }
                }
                let addr = addr.ok_or(22)?;
                if b[1] > if addr.is_ipv4() { 32 } else { 128 } {
                    return Err(22);
                }
                Body::Address(word(&b[4..])?, addr, b[1], fl)
            }
            24 | 25 => Body::Route(parse_route(b)?),
            _ => return Err(95),
        };
        out.push(Message {
            op,
            flags,
            seq: word(&header[8..])?,
            body,
            header,
        });
        bytes = &bytes[align(n).min(bytes.len())..];
    }
    Ok(out)
}
fn parse_route(b: &[u8]) -> Result<RouteEntry> {
    let a = attrs(b.get(12..).ok_or(22)?)?;
    let f = b[0];
    if b[1] > if f == 2 { 32 } else { 128 } {
        return Err(22);
    }
    let mut r = RouteEntry {
        dst: ip(f, &[0; 16][..if f == 2 { 4 } else { 16 }])?,
        prefix: b[1],
        gateway: None,
        index: 0,
        metric: 0,
    };
    for (k, v) in a {
        match k {
            1 => r.dst = ip(f, v)?,
            4 => r.index = number(v)?,
            5 => r.gateway = Some(ip(f, v)?),
            6 => r.metric = number(v)?,
            _ => (),
        }
    }
    Ok(r)
}
pub fn attr(b: &mut Vec<u8>, k: u16, v: &[u8]) {
    b.extend(((4 + v.len()) as u16).to_ne_bytes());
    b.extend(k.to_ne_bytes());
    b.extend(v);
    b.resize(align(b.len()), 0)
}
pub fn frame(op: u16, flags: u16, seq: u32, b: &[u8]) -> Vec<u8> {
    let mut v = vec![];
    v.extend(((16 + b.len()) as u32).to_ne_bytes());
    v.extend(op.to_ne_bytes());
    v.extend(flags.to_ne_bytes());
    v.extend(seq.to_ne_bytes());
    v.extend([0; 4]);
    v.extend(b);
    v.resize(align(v.len()), 0);
    v
}
pub fn ack(m: &Message, errno: i32) -> Vec<u8> {
    let mut b = errno.saturating_neg().to_ne_bytes().to_vec();
    b.extend(m.header);
    frame(2, 0, m.seq, &b)
}
pub fn done(seq: u32) -> Vec<u8> {
    frame(3, 2, seq, &[0; 4])
}
fn family(a: IpAddr) -> u8 {
    if a.is_ipv4() { 2 } else { 10 }
}
fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(x) => x.octets().to_vec(),
        IpAddr::V6(x) => x.octets().to_vec(),
    }
}
pub fn encode_link(l: &Link) -> Vec<u8> {
    let mut b = vec![0; 4];
    b.extend(l.index.to_ne_bytes());
    b.extend(l.flags.to_ne_bytes());
    b.extend(l.change.to_ne_bytes());
    if let Some(n) = &l.name {
        attr(&mut b, 3, format!("{n}\0").as_bytes())
    }
    if let Some(mac) = l.mac {
        attr(&mut b, 1, &mac)
    }
    for (k, x) in [(4, l.mtu), (10, l.master), (28, l.ns_fd)] {
        if let Some(x) = x {
            attr(&mut b, k, &x.to_ne_bytes())
        }
    }
    if let Some(kind) = l
        .kind
        .filter(|k| matches!(k, IfaceKind::Bridge | IfaceKind::Veth))
    {
        let mut info = vec![];
        attr(
            &mut info,
            1,
            if kind == IfaceKind::Bridge {
                b"bridge\0"
            } else {
                b"veth\0"
            },
        );
        if let Some(p) = &l.peer {
            let mut d = vec![];
            attr(&mut d, 1, &encode_link(p));
            attr(&mut info, 0x8002, &d)
        }
        attr(&mut b, 0x8012, &info)
    }
    b
}
pub fn encode_address(index: u32, a: IpAddr, prefix: u8, flags: u32) -> Vec<u8> {
    let scope = if a.is_loopback() {
        254
    } else if matches!(a,IpAddr::V6(v) if v.is_unicast_link_local()) {
        253
    } else {
        0
    };
    let mut b = vec![family(a), prefix, flags as u8, scope];
    b.extend(index.to_ne_bytes());
    attr(&mut b, 1, &octets(a));
    if a.is_ipv4() {
        attr(&mut b, 2, &octets(a))
    }
    attr(&mut b, 8, &flags.to_ne_bytes());
    let mut c = [0; 16];
    c[..8].fill(255);
    attr(&mut b, 6, &c);
    b
}
pub fn encode_route(r: &RouteEntry) -> Vec<u8> {
    let mut b = vec![
        family(r.dst),
        r.prefix,
        0,
        0,
        254,
        3,
        if r.gateway.is_some() { 0 } else { 253 },
        1,
        0,
        0,
        0,
        0,
    ];
    attr(&mut b, 1, &octets(r.dst));
    attr(&mut b, 4, &r.index.to_ne_bytes());
    if let Some(g) = r.gateway {
        attr(&mut b, 5, &octets(g))
    }
    attr(&mut b, 6, &r.metric.to_ne_bytes());
    b
}
pub fn query(s: &NetSnapshot, m: &Message) -> Result<Vec<u8>> {
    let mut out = vec![];
    let dump = m.flags & 0x300 != 0;
    let mut emit = |op, b: &[u8]| out.extend(frame(op, if dump { 2 } else { 0 }, m.seq, b));
    let f = if let Body::Query(f) = m.body { f } else { 0 };
    match m.op {
        18 => {
            for i in &s.interfaces {
                if let Body::Link(l) = &m.body
                    && (l.index != 0 && l.index != i.index
                        || l.name.as_ref().is_some_and(|n| n != &i.name))
                {
                    continue;
                }
                let mut b = encode_link(&Link {
                    index: i.index,
                    name: Some(i.name.clone()),
                    mac: Some(i.mac),
                    flags: i.flags,
                    mtu: Some(i.mtu),
                    kind: Some(i.kind),
                    master: i.master,
                    ..Default::default()
                });
                b[2..4].copy_from_slice(
                    &(if i.kind == IfaceKind::Loopback {
                        772u16
                    } else {
                        1
                    })
                    .to_ne_bytes(),
                );
                if let Some(p) = i.peer {
                    attr(&mut b, 5, &p.to_ne_bytes())
                }
                attr(&mut b, 16, &[if i.flags & 1 != 0 { 6 } else { 2 }]);
                emit(16, &b)
            }
        }
        22 => {
            for i in &s.interfaces {
                for (a, p, flags) in i.addresses() {
                    if f == 0 || family(a) == f {
                        emit(20, &encode_address(i.index, a, p, flags))
                    }
                }
            }
        }
        26 => {
            if let Body::Route(r) = m.body {
                emit(24, &encode_route(s.route(r.dst).ok_or(101)?))
            } else {
                for r in &s.routes {
                    if f == 0 || family(r.dst) == f {
                        emit(24, &encode_route(r))
                    }
                }
            }
        }
        34 => {
            for af in [2, 10] {
                if f == 0 || f == af {
                    for (table, priority) in [(255, 0u32), (254, 32766), (253, 32767)] {
                        let mut b = vec![af, 0, 0, 0, table, 0, 0, 1, 0, 0, 0, 0];
                        attr(&mut b, 6, &priority.to_ne_bytes());
                        emit(32, &b)
                    }
                }
            }
        }
        _ => return Err(95),
    }
    if dump {
        out.extend(done(m.seq))
    } else if out.is_empty() {
        return Err(19);
    }
    Ok(out)
}
