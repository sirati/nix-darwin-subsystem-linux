use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
use wc_net_core::*;
pub fn strip_scope(mut a: [u8; 16]) -> Ipv6Addr {
    if (a[0] == 0xfe && a[1] & 0xc0 == 0x80) || a[..2] == [0xff, 2] {
        a[2..4].fill(0)
    }
    a.into()
}
fn ip(sa: &[u8]) -> Option<IpAddr> {
    match sa.get(1)? {
        2 => Some(Ipv4Addr::from(<[u8; 4]>::try_from(sa.get(4..8)?).ok()?).into()),
        30 => Some(strip_scope(sa.get(8..24)?.try_into().ok()?).into()),
        _ => None,
    }
}
fn prefix(mask: &[u8], v4: bool) -> u8 {
    let (start, len) = if v4 { (4, 4) } else { (8, 16) };
    mask.iter()
        .skip(start)
        .take(len)
        .map(|v| v.count_ones() as u8)
        .sum()
}
/// Darwin LP64 rt_msghdr is 92 bytes, followed by 4-byte aligned sockaddrs.
/// Zero-length radix masks still occupy one 32-bit word.
pub fn parse_routes(mut b: &[u8]) -> io::Result<Vec<RouteEntry>> {
    let mut routes = vec![];
    let bad = || io::Error::from(io::ErrorKind::InvalidData);
    while !b.is_empty() {
        if b.len() < 92 {
            return Err(bad());
        }
        let n = u16::from_ne_bytes([b[0], b[1]]) as usize;
        if n < 92 || n > b.len() {
            return Err(bad());
        }
        let (msg, rest) = b.split_at(n);
        b = rest;
        if msg[2] != 5 {
            continue;
        }
        let index = u16::from_ne_bytes([msg[4], msg[5]]) as u32;
        let flags = u32::from_ne_bytes(msg[8..12].try_into().map_err(|_| bad())?);
        let bits = msg[12];
        if flags & 1 == 0 || flags & (8 | 0x1000 | 0x400) != 0 {
            continue;
        }
        let mut tail = &msg[92..];
        let mut slots = [&[][..]; 8];
        for (k, slot) in slots.iter_mut().enumerate() {
            if bits & (1 << k) != 0 {
                let len = *tail.first().ok_or_else(bad)? as usize;
                *slot = tail.get(..len).ok_or_else(bad)?;
                tail = tail.get(((len + 3) & !3).max(4)..).ok_or_else(bad)?;
            }
        }
        let Some(dst) = ip(slots[0]) else { continue };
        let gateway = ip(slots[1]).filter(|a| flags & 2 != 0 && a.is_ipv4() == dst.is_ipv4());
        routes.push(RouteEntry {
            dst,
            index,
            gateway,
            prefix: if flags & 4 != 0 {
                if dst.is_ipv4() { 32 } else { 128 }
            } else {
                prefix(slots[2], dst.is_ipv4())
            },
            metric: if flags & 0x1000000 != 0 {
                200 + index
            } else {
                100
            },
        })
    }
    Ok(routes)
}
#[cfg(not(target_os = "macos"))]
pub fn scan() -> io::Result<NetSnapshot> {
    let mut en = NetIface::new(2, "en0".into(), IfaceKind::HostNic);
    en.v4.push(Ipv4AddrEntry {
        addr: Ipv4Addr::LOCALHOST,
        prefix: 8,
        flags: 128,
    });
    Ok(NetSnapshot {
        interfaces: vec![NetIface::new(1, "lo0".into(), IfaceKind::Loopback), en],
        routes: vec![RouteEntry {
            dst: Ipv4Addr::UNSPECIFIED.into(),
            gateway: None,
            index: 2,
            prefix: 0,
            metric: 100,
        }],
    })
}
#[cfg(target_os = "macos")]
pub fn scan() -> io::Result<NetSnapshot> {
    use std::{collections::BTreeMap, ffi::CStr, ptr, slice};
    const _: () = assert!(size_of::<libc::rt_msghdr>() == 92);
    let mut head = ptr::null_mut();
    let mut map = BTreeMap::new();
    // SAFETY: head receives the OS-owned list, freed once below. Each non-null
    // sockaddr has sa_len bytes. AF_LINK ifa_data points to an if_data record.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(io::Error::last_os_error());
        }
        let mut cur = head;
        while !cur.is_null() {
            let item = &*cur;
            cur = item.ifa_next;
            if item.ifa_addr.is_null() || item.ifa_name.is_null() {
                continue;
            }
            let idx = libc::if_nametoindex(item.ifa_name);
            if idx == 0 {
                continue;
            }
            let i = map.entry(idx).or_insert_with(|| {
                let mut i = NetIface::new(
                    idx,
                    CStr::from_ptr(item.ifa_name).to_string_lossy().into_owned(),
                    if item.ifa_flags & 8 != 0 {
                        IfaceKind::Loopback
                    } else {
                        IfaceKind::HostNic
                    },
                );
                i.v4.clear();
                i.v6.clear();
                i.mac = [0; 6];
                i.flags = (item.ifa_flags & 0x3ff) | ((item.ifa_flags & 0x8000) >> 3);
                i
            });
            let sa =
                slice::from_raw_parts(item.ifa_addr.cast::<u8>(), (*item.ifa_addr).sa_len as usize);
            if sa.get(1) == Some(&(libc::AF_LINK as u8)) {
                if sa.len() >= 8 && sa[6] == 6 {
                    let start = 8 + sa[5] as usize;
                    if let Some(mac) = sa.get(start..start + 6) {
                        i.mac.copy_from_slice(mac)
                    }
                }
                if !item.ifa_data.is_null() {
                    let d = ptr::read_unaligned(item.ifa_data.cast::<libc::if_data>());
                    i.mtu = d.ifi_mtu;
                    i.stats = [
                        d.ifi_ibytes,
                        d.ifi_ipackets,
                        d.ifi_ierrors,
                        d.ifi_iqdrops,
                        d.ifi_obytes,
                        d.ifi_opackets,
                        d.ifi_oerrors,
                        0,
                    ]
                    .map(u64::from)
                }
            } else if let Some(a) = ip(sa) {
                let mask = if item.ifa_netmask.is_null() {
                    &[][..]
                } else {
                    slice::from_raw_parts(
                        item.ifa_netmask.cast::<u8>(),
                        (*item.ifa_netmask).sa_len as usize,
                    )
                };
                let prefix = prefix(mask, a.is_ipv4());
                match a {
                    IpAddr::V4(addr) => i.v4.push(Ipv4AddrEntry {
                        addr,
                        prefix,
                        flags: 128,
                    }),
                    IpAddr::V6(addr) => i.v6.push(Ipv6AddrEntry {
                        addr,
                        prefix,
                        flags: 128,
                    }),
                }
            }
        }
        libc::freeifaddrs(head);
    }
    let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP, 0];
    for _ in 0..3 {
        let mut n = 0;
        // SAFETY: sysctl first reports the required capacity, then writes at most n bytes.
        unsafe {
            if libc::sysctl(
                mib.as_mut_ptr(),
                6,
                ptr::null_mut(),
                &mut n,
                ptr::null_mut(),
                0,
            ) != 0
            {
                return Err(io::Error::last_os_error());
            }
            if n == 0 {
                return Ok(NetSnapshot {
                    interfaces: map.into_values().collect(),
                    routes: vec![],
                });
            }
            let mut buf = vec![0u8; n];
            if libc::sysctl(
                mib.as_mut_ptr(),
                6,
                buf.as_mut_ptr().cast(),
                &mut n,
                ptr::null_mut(),
                0,
            ) == 0
            {
                let used = n.min(buf.len());
                return Ok(NetSnapshot {
                    interfaces: map.into_values().collect(),
                    routes: parse_routes(&buf[..used])?,
                });
            }
            let e = io::Error::last_os_error();
            if e.raw_os_error() != Some(libc::ENOMEM) {
                return Err(e);
            }
        }
    }
    Err(io::ErrorKind::WouldBlock.into())
}

#[test]
fn darwin_ipv6_sockaddrs_strip_only_embedded_zones() {
    for (first, second, expected) in [
        (0xfe80, 5, 0),
        (0xff02, 7, 0),
        (0x2001, 0xdb8, 0xdb8),
        (0xfd00, 5, 5),
        (0, 0, 0),
    ] {
        let mut sa = [0; 28];
        sa[..2].copy_from_slice(&[28, 30]);
        sa[8..24].copy_from_slice(&Ipv6Addr::new(first, second, 0, 0, 0, 0, 0, 1).octets());
        assert_eq!(
            ip(&sa),
            Some(Ipv6Addr::new(first, expected, 0, 0, 0, 0, 0, 1).into())
        );
        assert_eq!(ip(&sa[..23]), None);
    }
}
