//! Pure-safe (`#![forbid(unsafe_code)]`) Android/Linux netdev ioctl (`SIOCGIF*`,
//! `lo` + `dummy0`) and Netfilter (`IPT_SO_*` / `IP6T_SO_*`) table state for
//! `iptables-restore`, `ip6tables-restore`, and Nix `sandbox=true` loopback bring-up.

use std::collections::BTreeMap;
use std::net::Ipv4Addr;

use crate::errno::{EINVAL, ENODEV, ENOENT, ENOPROTOOPT, ENOTTY};
use crate::iface::{IfaceKind, LinkState, MacAddr, VirtIface, VirtNetNs, ARPHRD_ETHER, ARPHRD_LOOPBACK, IFF_BROADCAST, IFF_LOOPBACK, IFF_LOWER_UP, IFF_MULTICAST, IFF_RUNNING, IFF_UP};

/// Linux `IFF_NOARP` flag (set on `dummy0`).
pub const IFF_NOARP: u32 = 0x0080;

// Linux socket netdev ioctl commands (`<linux/sockios.h>`).
pub const SIOCGIFCONF: u64 = 0x8912;
pub const SIOCGIFFLAGS: u64 = 0x8913;
pub const SIOCSIFFLAGS: u64 = 0x8914;
pub const SIOCGIFADDR: u64 = 0x8915;
pub const SIOCGIFNETMASK: u64 = 0x891b;
pub const SIOCGIFMTU: u64 = 0x8921;
pub const SIOCGIFHWADDR: u64 = 0x8927;
pub const SIOCGIFINDEX: u64 = 0x8933;

/// Linux `IFNAMSIZ` (16 bytes including NUL terminator).
pub const IFNAMSIZ: usize = 16;
/// Linux `struct ifreq` size on 64-bit x86_64 and AArch64 (40 bytes).
pub const IFREQ_SIZE: usize = 40;
/// Linux `AF_INET`.
const AF_INET: u16 = 2;

// Linux Netfilter `SOL_IP` / `SOL_IPV6` sockopt constants.
pub const SOL_IP: i32 = 0;
pub const SOL_IPV6: i32 = 41;

pub const IPT_SO_SET_REPLACE: i32 = 64;
pub const IPT_SO_SET_ADD_COUNTERS: i32 = 65;
pub const IPT_SO_GET_INFO: i32 = 64;
pub const IPT_SO_GET_ENTRIES: i32 = 65;
pub const IPT_SO_GET_REVISION_MATCH: i32 = 66;
pub const IPT_SO_GET_REVISION_TARGET: i32 = 67;

pub const IP6T_SO_SET_REPLACE: i32 = 64;
pub const IP6T_SO_SET_ADD_COUNTERS: i32 = 65;
pub const IP6T_SO_GET_INFO: i32 = 64;
pub const IP6T_SO_GET_ENTRIES: i32 = 65;
pub const IP6T_SO_GET_REVISION_MATCH: i32 = 68;
pub const IP6T_SO_GET_REVISION_TARGET: i32 = 69;

/// `XT_TABLE_MAXNAMELEN` (32 bytes).
pub const XT_TABLE_MAXNAMELEN: usize = 32;
/// `struct ipt_getinfo` / `struct ip6t_getinfo` size on 64-bit Linux (84 bytes).
pub const XT_GETINFO_SIZE: usize = 84;
/// Standard hook bitmask for `filter` (`INPUT | FORWARD | OUTPUT`).
const FILTER_VALID_HOOKS: u32 = (1 << 1) | (1 << 2) | (1 << 3);
/// Standard hook bitmask for `nat` (`PREROUTING | INPUT | OUTPUT | POSTROUTING`).
const NAT_VALID_HOOKS: u32 = (1 << 0) | (1 << 1) | (1 << 3) | (1 << 4);
/// Standard hook bitmask for `mangle` (all 5 hooks).
const MANGLE_VALID_HOOKS: u32 = 0x1F;
/// Standard hook bitmask for `raw` (`PREROUTING | OUTPUT`).
const RAW_VALID_HOOKS: u32 = (1 << 0) | (1 << 3);

/// Decode the interface name (up to 15 bytes before NUL) from a 40-byte `struct ifreq`.
pub fn ifreq_name(ifreq: &[u8]) -> Result<String, i32> {
    if ifreq.len() < IFREQ_SIZE {
        return Err(EINVAL);
    }
    let nul = ifreq[..IFNAMSIZ].iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
    std::str::from_utf8(&ifreq[..nul])
        .map(|s| s.to_string())
        .map_err(|_| EINVAL)
}

fn encode_sockaddr_in(dst: &mut [u8], ip: Ipv4Addr) {
    dst[0..16].fill(0);
    dst[0..2].copy_from_slice(&AF_INET.to_le_bytes());
    dst[4..8].copy_from_slice(&ip.octets());
}

fn encode_ifreq_header(dst: &mut [u8], name: &str) {
    dst[..IFREQ_SIZE].fill(0);
    let b = name.as_bytes();
    let n = b.len().min(IFNAMSIZ - 1);
    dst[..n].copy_from_slice(&b[..n]);
}

fn iface_flags(iface: &VirtIface) -> u32 {
    let mut f = 0u32;
    if iface.state == LinkState::Up {
        f |= IFF_UP | IFF_RUNNING | IFF_LOWER_UP;
    }
    match iface.kind {
        IfaceKind::Loopback => f |= IFF_LOOPBACK,
        IfaceKind::Dummy => f |= IFF_BROADCAST | IFF_NOARP,
        _ => f |= IFF_BROADCAST | IFF_MULTICAST,
    }
    f
}

fn primary_ipv4_and_mask(iface: &VirtIface) -> (Ipv4Addr, Ipv4Addr) {
    if let Some(entry) = iface.v4.first() {
        let mask_u32 = if entry.prefix == 0 {
            0
        } else if entry.prefix >= 32 {
            u32::MAX
        } else {
            u32::MAX << (32 - entry.prefix)
        };
        (entry.addr, Ipv4Addr::from(mask_u32))
    } else if iface.kind == IfaceKind::Loopback {
        (Ipv4Addr::LOCALHOST, Ipv4Addr::new(255, 0, 0, 0))
    } else {
        (Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED)
    }
}

/// Handle Linux `SIOCGIF*` / `SIOCSIFFLAGS` ioctls on a [`VirtNetNs`] `struct ifreq`.
pub fn handle_netdev_ifreq_ioctl(
    ns: &mut VirtNetNs,
    cmd: u64,
    ifreq: &mut [u8; IFREQ_SIZE],
) -> Result<(), i32> {
    let name = ifreq_name(ifreq)?;
    match cmd {
        SIOCGIFFLAGS => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            let flags = iface_flags(iface) as i16;
            ifreq[16..18].copy_from_slice(&flags.to_le_bytes());
            Ok(())
        }
        SIOCSIFFLAGS => {
            let flags = u16::from_le_bytes(ifreq[16..18].try_into().unwrap()) as u32;
            let iface = ns.iface_by_name_mut(&name).ok_or(ENODEV)?;
            if (flags & IFF_UP) != 0 {
                iface.set_up();
            } else {
                iface.set_down();
            }
            Ok(())
        }
        SIOCGIFADDR => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            let (ip, _) = primary_ipv4_and_mask(iface);
            encode_sockaddr_in(&mut ifreq[16..32], ip);
            Ok(())
        }
        SIOCGIFNETMASK => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            let (_, mask) = primary_ipv4_and_mask(iface);
            encode_sockaddr_in(&mut ifreq[16..32], mask);
            Ok(())
        }
        SIOCGIFMTU => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            ifreq[16..20].copy_from_slice(&(iface.mtu as i32).to_le_bytes());
            Ok(())
        }
        SIOCGIFHWADDR => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            let arphrd = if iface.kind == IfaceKind::Loopback {
                ARPHRD_LOOPBACK
            } else {
                ARPHRD_ETHER
            };
            ifreq[16..32].fill(0);
            ifreq[16..18].copy_from_slice(&arphrd.to_le_bytes());
            let mac: MacAddr = iface.mac;
            ifreq[18..24].copy_from_slice(&mac.octets());
            Ok(())
        }
        SIOCGIFINDEX => {
            let iface = ns.iface_by_name(&name).ok_or(ENODEV)?;
            ifreq[16..20].copy_from_slice(&(iface.index as i32).to_le_bytes());
            Ok(())
        }
        _ => Err(ENOTTY),
    }
}

/// Build the `SIOCGIFCONF` packed `struct ifreq[]` list for all IPv4-configured
/// interfaces in `ns` (bounded by `max_bytes`).
pub fn handle_siocgifconf(ns: &VirtNetNs, max_bytes: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for iface in &ns.interfaces {
        let Some(entry) = iface.v4.first() else {
            continue;
        };
        if out.len() + IFREQ_SIZE > max_bytes {
            break;
        }
        let mut rec = [0u8; IFREQ_SIZE];
        encode_ifreq_header(&mut rec, &iface.name);
        encode_sockaddr_in(&mut rec[16..32], entry.addr);
        out.extend_from_slice(&rec);
    }
    out
}

/// Address family for a Netfilter table (`iptables` vs `ip6tables`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum NetfilterFamily {
    Ipv4,
    Ipv6,
}

/// Stored Netfilter table blob (`IPT_SO_SET_REPLACE` / `IP6T_SO_SET_REPLACE`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetfilterTable {
    pub name: String,
    pub valid_hooks: u32,
    pub hook_entry: [u32; 5],
    pub underflow: [u32; 5],
    pub num_entries: u32,
    pub entries_blob: Vec<u8>,
    pub counters: Vec<(u64, u64)>,
    pub generation: u64,
}

impl NetfilterTable {
    fn empty(name: &str, valid_hooks: u32) -> Self {
        Self {
            name: name.to_string(),
            valid_hooks,
            hook_entry: [0; 5],
            underflow: [0; 5],
            num_entries: 0,
            entries_blob: Vec::new(),
            counters: Vec::new(),
            generation: 0,
        }
    }

    /// Encode Linux `struct ipt_getinfo` / `struct ip6t_getinfo` (84 bytes).
    pub fn encode_getinfo(&self) -> [u8; XT_GETINFO_SIZE] {
        let mut out = [0u8; XT_GETINFO_SIZE];
        let nb = self.name.as_bytes();
        let n = nb.len().min(XT_TABLE_MAXNAMELEN - 1);
        out[..n].copy_from_slice(&nb[..n]);
        out[32..36].copy_from_slice(&self.valid_hooks.to_le_bytes());
        for i in 0..5 {
            out[36 + i * 4..40 + i * 4].copy_from_slice(&self.hook_entry[i].to_le_bytes());
        }
        for i in 0..5 {
            out[56 + i * 4..60 + i * 4].copy_from_slice(&self.underflow[i].to_le_bytes());
        }
        out[76..80].copy_from_slice(&self.num_entries.to_le_bytes());
        out[80..84].copy_from_slice(&(self.entries_blob.len() as u32).to_le_bytes());
        out
    }

    /// Encode `struct ipt_get_entries` / `struct ip6t_get_entries`:
    /// `[name: 32B][size: u32][pad: u32][entries_blob...]`.
    pub fn encode_get_entries(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(40 + self.entries_blob.len());
        let mut hdr = [0u8; 40];
        let nb = self.name.as_bytes();
        let n = nb.len().min(XT_TABLE_MAXNAMELEN - 1);
        hdr[..n].copy_from_slice(&nb[..n]);
        hdr[32..36].copy_from_slice(&(self.entries_blob.len() as u32).to_le_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(&self.entries_blob);
        out
    }
}

/// Pure-safe per-namespace Netfilter (`iptables` / `ip6tables`) table store.
#[derive(Debug, Clone)]
pub struct NetfilterState {
    tables: BTreeMap<(NetfilterFamily, String), NetfilterTable>,
}

impl Default for NetfilterState {
    fn default() -> Self {
        Self::new()
    }
}

impl NetfilterState {
    pub fn new() -> Self {
        let mut tables = BTreeMap::new();
        for fam in [NetfilterFamily::Ipv4, NetfilterFamily::Ipv6] {
            for (name, hooks) in [
                ("filter", FILTER_VALID_HOOKS),
                ("nat", NAT_VALID_HOOKS),
                ("mangle", MANGLE_VALID_HOOKS),
                ("raw", RAW_VALID_HOOKS),
                ("security", FILTER_VALID_HOOKS),
            ] {
                tables.insert((fam, name.to_string()), NetfilterTable::empty(name, hooks));
            }
        }
        Self { tables }
    }

    fn parse_table_name(buf: &[u8]) -> Result<String, i32> {
        if buf.len() < XT_TABLE_MAXNAMELEN {
            return Err(EINVAL);
        }
        let nul = buf[..XT_TABLE_MAXNAMELEN]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(XT_TABLE_MAXNAMELEN);
        std::str::from_utf8(&buf[..nul])
            .map(|s| s.to_string())
            .map_err(|_| EINVAL)
    }

    pub fn table(&self, family: NetfilterFamily, name: &str) -> Option<&NetfilterTable> {
        self.tables.get(&(family, name.to_string()))
    }

    /// Handle `getsockopt(SOL_IP/SOL_IPV6, IPT_SO_GET_* / IP6T_SO_GET_*, optval)`.
    pub fn getsockopt(&self, level: i32, optname: i32, req_buf: &[u8]) -> Result<Vec<u8>, i32> {
        let fam = match level {
            SOL_IP => NetfilterFamily::Ipv4,
            SOL_IPV6 => NetfilterFamily::Ipv6,
            _ => return Err(ENOPROTOOPT),
        };
        match (fam, optname) {
            (NetfilterFamily::Ipv4, IPT_SO_GET_INFO)
            | (NetfilterFamily::Ipv6, IP6T_SO_GET_INFO) => {
                let name = Self::parse_table_name(req_buf)?;
                let tbl = self.tables.get(&(fam, name)).ok_or(ENOENT)?;
                Ok(tbl.encode_getinfo().to_vec())
            }
            (NetfilterFamily::Ipv4, IPT_SO_GET_ENTRIES)
            | (NetfilterFamily::Ipv6, IP6T_SO_GET_ENTRIES) => {
                let name = Self::parse_table_name(req_buf)?;
                let tbl = self.tables.get(&(fam, name)).ok_or(ENOENT)?;
                Ok(tbl.encode_get_entries())
            }
            (NetfilterFamily::Ipv4, IPT_SO_GET_REVISION_MATCH | IPT_SO_GET_REVISION_TARGET)
            | (NetfilterFamily::Ipv6, IP6T_SO_GET_REVISION_MATCH | IP6T_SO_GET_REVISION_TARGET) => {
                // Report revision supported (returns requested revision verbatim).
                Ok(req_buf.to_vec())
            }
            _ => Err(ENOPROTOOPT),
        }
    }

    /// Handle `setsockopt(SOL_IP/SOL_IPV6, IPT_SO_SET_* / IP6T_SO_SET_*, optval)`.
    ///
    /// `IPT_SO_SET_REPLACE` / `IP6T_SO_SET_REPLACE` header layout (`struct ipt_replace` / `ip6t_replace`, 96 bytes):
    /// `[name: 32B][valid_hooks: u32][num_entries: u32][size: u32][hook_entry: 5*u32][underflow: 5*u32][num_counters: u32][pad: 4B][counters_ptr: u64][entries...]`
    pub fn setsockopt(&mut self, level: i32, optname: i32, optval: &[u8]) -> Result<(), i32> {
        let fam = match level {
            SOL_IP => NetfilterFamily::Ipv4,
            SOL_IPV6 => NetfilterFamily::Ipv6,
            _ => return Err(ENOPROTOOPT),
        };
        match (fam, optname) {
            (NetfilterFamily::Ipv4, IPT_SO_SET_REPLACE)
            | (NetfilterFamily::Ipv6, IP6T_SO_SET_REPLACE) => {
                const REPLACE_HDR_LEN: usize = 96;
                if optval.len() < REPLACE_HDR_LEN {
                    return Err(EINVAL);
                }
                let name = Self::parse_table_name(optval)?;
                let valid_hooks = u32::from_le_bytes(optval[32..36].try_into().unwrap());
                let num_entries = u32::from_le_bytes(optval[36..40].try_into().unwrap());
                let size = u32::from_le_bytes(optval[40..44].try_into().unwrap()) as usize;
                if size > 16 * 1024 * 1024 || REPLACE_HDR_LEN + size > optval.len() {
                    return Err(EINVAL);
                }
                let mut hook_entry = [0u32; 5];
                let mut underflow = [0u32; 5];
                for i in 0..5 {
                    hook_entry[i] =
                        u32::from_le_bytes(optval[44 + i * 4..48 + i * 4].try_into().unwrap());
                    underflow[i] =
                        u32::from_le_bytes(optval[64 + i * 4..68 + i * 4].try_into().unwrap());
                }
                let tbl = self.tables.get_mut(&(fam, name)).ok_or(ENOENT)?;
                if valid_hooks != 0 {
                    tbl.valid_hooks = valid_hooks;
                }
                tbl.num_entries = num_entries;
                tbl.hook_entry = hook_entry;
                tbl.underflow = underflow;
                tbl.entries_blob = optval[REPLACE_HDR_LEN..REPLACE_HDR_LEN + size].to_vec();
                tbl.generation = tbl.generation.saturating_add(1);
                Ok(())
            }
            (NetfilterFamily::Ipv4, IPT_SO_SET_ADD_COUNTERS)
            | (NetfilterFamily::Ipv6, IP6T_SO_SET_ADD_COUNTERS) => {
                // `struct xt_counters_info`: `[name: 32B][num_counters: u32][pad: 4B][counters: (u64, u64)...]`
                if optval.len() < 40 {
                    return Err(EINVAL);
                }
                let name = Self::parse_table_name(optval)?;
                let num = u32::from_le_bytes(optval[32..36].try_into().unwrap()) as usize;
                let need = 40usize.checked_add(num.checked_mul(16).ok_or(EINVAL)?).ok_or(EINVAL)?;
                if optval.len() < need {
                    return Err(EINVAL);
                }
                let tbl = self.tables.get_mut(&(fam, name)).ok_or(ENOENT)?;
                if tbl.counters.len() < num {
                    tbl.counters.resize(num, (0, 0));
                }
                for i in 0..num {
                    let off = 40 + i * 16;
                    let pcnt = u64::from_le_bytes(optval[off..off + 8].try_into().unwrap());
                    let bcnt = u64::from_le_bytes(optval[off + 8..off + 16].try_into().unwrap());
                    tbl.counters[i].0 = tbl.counters[i].0.saturating_add(pcnt);
                    tbl.counters[i].1 = tbl.counters[i].1.saturating_add(bcnt);
                }
                Ok(())
            }
            _ => Err(ENOPROTOOPT),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dummy0_and_lo_siocgif_ioctls_work() {
        let mut ns = VirtNetNs::isolated(1, "android");
        ns.ensure_dummy0().unwrap();

        let mut req = [0u8; IFREQ_SIZE];
        encode_ifreq_header(&mut req, "dummy0");
        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFFLAGS, &mut req).unwrap();
        let flags = u16::from_le_bytes(req[16..18].try_into().unwrap()) as u32;
        assert_ne!(flags & IFF_UP, 0);
        assert_ne!(flags & IFF_NOARP, 0);

        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFADDR, &mut req).unwrap();
        assert_eq!(&req[20..24], &[10, 0, 2, 15]);

        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFNETMASK, &mut req).unwrap();
        assert_eq!(&req[20..24], &[255, 255, 255, 0]);

        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFMTU, &mut req).unwrap();
        assert_eq!(i32::from_le_bytes(req[16..20].try_into().unwrap()), 1500);

        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFINDEX, &mut req).unwrap();
        assert!(i32::from_le_bytes(req[16..20].try_into().unwrap()) >= 2);

        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFHWADDR, &mut req).unwrap();
        assert_eq!(u16::from_le_bytes(req[16..18].try_into().unwrap()), ARPHRD_ETHER);

        // Toggle link down via SIOCSIFFLAGS.
        req[16..18].copy_from_slice(&0u16.to_le_bytes());
        handle_netdev_ifreq_ioctl(&mut ns, SIOCSIFFLAGS, &mut req).unwrap();
        handle_netdev_ifreq_ioctl(&mut ns, SIOCGIFFLAGS, &mut req).unwrap();
        assert_eq!(u16::from_le_bytes(req[16..18].try_into().unwrap()) as u32 & IFF_UP, 0);

        // SIOCGIFCONF returns both lo and dummy0.
        let conf = handle_siocgifconf(&ns, 1024);
        assert_eq!(conf.len(), 2 * IFREQ_SIZE);
    }

    #[test]
    fn netfilter_ipt_and_ip6t_replace_get_entries_and_counters() {
        let mut nf = NetfilterState::new();
        let mut req_name = [0u8; XT_TABLE_MAXNAMELEN];
        req_name[..6].copy_from_slice(b"filter");

        // Initial IPT_SO_GET_INFO reports empty filter table.
        let info = nf.getsockopt(SOL_IP, IPT_SO_GET_INFO, &req_name).unwrap();
        assert_eq!(info.len(), XT_GETINFO_SIZE);
        assert_eq!(u32::from_le_bytes(info[76..80].try_into().unwrap()), 0);

        // IPT_SO_SET_REPLACE installs a 24-byte rule blob.
        let mut replace = vec![0u8; 96 + 24];
        replace[..6].copy_from_slice(b"filter");
        replace[36..40].copy_from_slice(&3u32.to_le_bytes()); // num_entries
        replace[40..44].copy_from_slice(&24u32.to_le_bytes()); // size
        replace[96..120].copy_from_slice(&[0xAB; 24]);
        nf.setsockopt(SOL_IP, IPT_SO_SET_REPLACE, &replace).unwrap();

        let entries = nf.getsockopt(SOL_IP, IPT_SO_GET_ENTRIES, &req_name).unwrap();
        assert_eq!(entries.len(), 40 + 24);
        assert_eq!(&entries[40..], &[0xAB; 24]);

        // IP6T_SO_SET_ADD_COUNTERS updates packet/byte counters on IPv6 filter table.
        let mut ctr = vec![0u8; 40 + 16];
        ctr[..6].copy_from_slice(b"filter");
        ctr[32..36].copy_from_slice(&1u32.to_le_bytes());
        ctr[40..48].copy_from_slice(&42u64.to_le_bytes());
        ctr[48..56].copy_from_slice(&1024u64.to_le_bytes());
        nf.setsockopt(SOL_IPV6, IP6T_SO_SET_ADD_COUNTERS, &ctr)
            .unwrap();
        assert_eq!(
            nf.table(NetfilterFamily::Ipv6, "filter").unwrap().counters,
            vec![(42, 1024)]
        );
    }
}
