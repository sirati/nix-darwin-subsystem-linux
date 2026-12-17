use super::*;
use std::fmt::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
fn mac(i: &NetIface) -> String {
    i.mac.map(|x| format!("{x:02x}")).join(":")
}
fn kind(i: &NetIface) -> u16 {
    if i.kind == IfaceKind::Loopback {
        772
    } else {
        1
    }
}
fn v4(a: Ipv4Addr) -> u32 {
    u32::from_le_bytes(a.octets())
}
impl NetSnapshot {
    pub fn read(&self, path: &str) -> Result<String> {
        let mut out = String::new();
        if path == "/sys/class/net" {
            for i in &self.interfaces {
                out.push_str(&i.name);
                out.push('\0');
            }
            return Ok(out);
        }
        if let Some(rest) = path.strip_prefix("/sys/class/net/") {
            let (n, file) = rest.split_once('/').ok_or(2)?;
            let i = self.interfaces.iter().find(|i| i.name == n).ok_or(2)?;
            let s = match file {
                "ifindex" => i.index.to_string(),
                "iflink" => i.peer.unwrap_or(i.index).to_string(),
                "address" => mac(i),
                "mtu" => i.mtu.to_string(),
                "flags" => format!("0x{:x}", i.flags),
                "type" => kind(i).to_string(),
                "operstate" => if i.flags & 1 != 0 { "up" } else { "down" }.into(),
                "carrier" => (i.flags & 1).to_string(),
                "addr_len" => "6".into(),
                "broadcast" => if kind(i) == 1 {
                    "ff:ff:ff:ff:ff:ff"
                } else {
                    "00:00:00:00:00:00"
                }
                .into(),
                _ => {
                    let key = file.strip_prefix("statistics/").ok_or(2)?;
                    i.stats[[
                        "rx_bytes",
                        "rx_packets",
                        "rx_errors",
                        "rx_dropped",
                        "tx_bytes",
                        "tx_packets",
                        "tx_errors",
                        "tx_dropped",
                    ]
                    .iter()
                    .position(|&x| x == key)
                    .ok_or(2)?]
                    .to_string()
                }
            };
            return Ok(format!("{s}\n"));
        }
        match path {
            "/proc/net/dev" => {
                out.push_str("Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n");
                for i in &self.interfaces {
                    let [a, b, c, d, e, f, g, h] = i.stats;
                    writeln!(
                        out,
                        "{:>6}: {a} {b} {c} {d} 0 0 0 0 {e} {f} {g} {h} 0 0 0 0",
                        i.name
                    )
                    .map_err(|_| 5)?
                }
            }
            "/proc/net/if_inet6" => {
                for i in &self.interfaces {
                    for a in &i.v6 {
                        let scope = if a.addr.is_loopback() {
                            16
                        } else if a.addr.is_unicast_link_local() {
                            32
                        } else {
                            0
                        };
                        writeln!(
                            out,
                            "{:032x} {:02x} {:02x} {scope:02x} {:02x} {:>8}",
                            u128::from(a.addr),
                            i.index,
                            a.prefix,
                            a.flags,
                            i.name
                        )
                        .map_err(|_| 5)?
                    }
                }
            }
            "/proc/net/route" | "/proc/net/ipv6_route" => {
                let ipv4 = path.ends_with("/route");
                if ipv4 {
                    out.push_str("Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n")
                }
                for r in &self.routes {
                    let i = self.iface(r.index).ok_or(19)?;
                    let flags = if r.gateway.is_some() { 3 } else { 1 };
                    match r.dst {
                        IpAddr::V4(a) if ipv4 => {
                            let g = if let Some(IpAddr::V4(g)) = r.gateway {
                                g
                            } else {
                                Ipv4Addr::UNSPECIFIED
                            };
                            let mask = u32::MAX
                                .checked_shl(32 - r.prefix as u32)
                                .unwrap_or(0)
                                .swap_bytes();
                            writeln!(
                                out,
                                "{}\t{:08X}\t{:08X}\t{flags:04X}\t0\t0\t{}\t{mask:08X}\t0\t0\t0",
                                i.name,
                                v4(a),
                                v4(g),
                                r.metric
                            )
                            .map_err(|_| 5)?
                        }
                        IpAddr::V6(a) if !ipv4 => {
                            let g = if let Some(IpAddr::V6(g)) = r.gateway {
                                g
                            } else {
                                Ipv6Addr::UNSPECIFIED
                            };
                            writeln!(out,"{:032x} {:02x} {:032x} 00 {:032x} {:08x} 00000000 00000000 {flags:08x} {}",u128::from(a),r.prefix,0,u128::from(g),r.metric,i.name).map_err(|_| 5)?
                        }
                        _ => (),
                    }
                }
            }
            _ => return Err(2),
        }
        Ok(out)
    }
    /// Linux LP64 ifreq. SIOCGIFCONF returns a packed array of ifreq records.
    pub fn ioctl(&self, op: u32, req: &[u8]) -> Result<Vec<u8>> {
        if op == 0x8912 {
            let mut all = vec![];
            for i in &self.interfaces {
                for a in &i.v4 {
                    let mut b = [0; 40];
                    b[..16]
                        .get_mut(..i.name.len())
                        .ok_or(22)?
                        .copy_from_slice(i.name.as_bytes());
                    b[16] = 2;
                    b[20..24].copy_from_slice(&a.addr.octets());
                    all.extend(b)
                }
            }
            return Ok(all);
        }
        let mut b: [u8; 40] = req.try_into().map_err(|_| 22)?;
        let i = if op == 0x8910 {
            self.iface(u32::from_ne_bytes(b[16..20].try_into().map_err(|_| 22)?))
        } else {
            self.interfaces.iter().find(|i| {
                i.name.as_bytes() == b[..16].split(|x| *x == 0).next().unwrap_or_default()
            })
        }
        .ok_or(19)?;
        b.fill(0);
        b[..16]
            .get_mut(..i.name.len())
            .ok_or(22)?
            .copy_from_slice(i.name.as_bytes());
        match op {
            0x8910 => (),
            0x8913 => b[16..18].copy_from_slice(&(i.flags as u16).to_ne_bytes()),
            0x8921 | 0x8933 => {
                b[16..20].copy_from_slice(&if op == 0x8921 { i.mtu } else { i.index }.to_ne_bytes())
            }
            0x8927 => {
                b[16..18].copy_from_slice(&kind(i).to_ne_bytes());
                b[18..24].copy_from_slice(&i.mac)
            }
            0x8915 | 0x8919 | 0x891b => {
                let a = i.v4.first().ok_or(99)?;
                let mask = u32::MAX.checked_shl(32 - a.prefix as u32).unwrap_or(0);
                b[16] = 2;
                b[20..24].copy_from_slice(
                    &match op {
                        0x8915 => u32::from(a.addr),
                        0x8919 => u32::from(a.addr) | !mask,
                        _ => mask,
                    }
                    .to_be_bytes(),
                )
            }
            _ => return Err(25),
        }
        Ok(b.to_vec())
    }
}

impl Switch {
    /// Linux SIOCSIFFLAGS, SIOCSIFMTU, SIOCSIFADDR and SIOCSIFNETMASK share
    /// the same validation, host policy and transactional updates as rtnetlink.
    pub fn set_ioctl(&mut self, n: u64, op: u32, req: &[u8]) -> Result<Option<DarwinHostNetOp>> {
        if req.len() != 40 {
            return Err(22);
        }
        let name = req[..16].split(|x| *x == 0).next().unwrap_or_default();
        let i = self
            .snapshot(n)?
            .interfaces
            .iter()
            .find(|i| i.name.as_bytes() == name)
            .ok_or(19)?;
        let index = i.index;
        let mut previous = None;
        let (kind, data) = match op {
            0x8914 => (
                RTM_SETLINK,
                encode_link(&Link {
                    index,
                    flags: u16::from_ne_bytes(req[16..18].try_into().map_err(|_| 22)?) as u32,
                    change: 0xffff,
                    ..Default::default()
                }),
            ),
            0x8922 => (
                RTM_SETLINK,
                encode_link(&Link {
                    index,
                    mtu: Some(u32::from_ne_bytes(req[16..20].try_into().map_err(|_| 22)?)),
                    ..Default::default()
                }),
            ),
            0x8916 | 0x891c => {
                if u16::from_ne_bytes(req[16..18].try_into().map_err(|_| 22)?) != 2 {
                    return Err(97);
                }
                let v = u32::from_be_bytes(req[20..24].try_into().map_err(|_| 22)?);
                let old = i.v4.first().copied();
                let (a, p) = if op == 0x8916 {
                    (Ipv4Addr::from(v), old.map_or(32, |a| a.prefix))
                } else {
                    if v.leading_ones() != v.count_ones() {
                        return Err(22);
                    }
                    (old.ok_or(99)?.addr, v.leading_ones() as u8)
                };
                if i.host.is_none() {
                    previous = old
                }
                (RTM_NEWADDR, encode_address(index, a.into(), p, 128))
            }
            _ => return Err(25),
        };
        let mut stage = self.clone();
        let fds = BTreeMap::new();
        if let Some(a) = previous {
            let del = encode_address(index, a.addr.into(), a.prefix, a.flags);
            stage.apply(
                n,
                decode(&frame(RTM_DELADDR, 1, 0, &del))?.first().ok_or(22)?,
                &fds,
            )?;
        }
        let plan = stage.apply(
            n,
            decode(&frame(kind, 1, 0, &data))?.first().ok_or(22)?,
            &fds,
        )?;
        if plan.is_none() {
            *self = stage
        }
        Ok(plan)
    }
}
