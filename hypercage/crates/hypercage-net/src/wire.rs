//! Pure-safe (`#![forbid(unsafe_code)]`) raw L2/L3/L4 wire-frame parser
//! (Ethernet II / 802.1Q VLAN / ARP / IPv4 / IPv6 / TCP / UDP / ICMPv4 / ICMPv6)
//! and bounded out-of-order/overlapping TCP segment reassembler.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use crate::firewall::Protocol;
use crate::iface::MacAddr;
use crate::switch::{Packet, PacketPayload};

pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;
pub const ETHERTYPE_VLAN: u16 = 0x8100;
pub const ETHERTYPE_QINQ: u16 = 0x88A8;
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

const MAX_VLAN_TAGS: usize = 4;
const MAX_IPV6_EXT_HEADERS: usize = 8;

/// Parse errors returned on malformed or truncated wire frames (never panics).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireError {
    Truncated,
    InvalidVersion,
    InvalidHeaderLength,
    InvalidTotalLength,
    TooManyHeaders,
    UnsupportedEtherType(u16),
    UnsupportedProtocol(u8),
}

/// Decoded ARP packet (Ethernet + IPv4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArpPacket {
    pub htype: u16,
    pub ptype: u16,
    pub oper: u16,
    pub sha: MacAddr,
    pub spa: Ipv4Addr,
    pub tha: MacAddr,
    pub tpa: Ipv4Addr,
}

/// Decoded TCP segment metadata + payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpSegment {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub data_offset: u8,
    pub flags: u8,
    pub window: u16,
    pub payload: Vec<u8>,
}

/// Decoded Ethernet II frame payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EthernetPayload {
    Arp(ArpPacket),
    L3(Packet),
}

/// Decoded Ethernet II frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetFrame {
    pub dst_mac: MacAddr,
    pub src_mac: MacAddr,
    pub vlan_ids: Vec<u16>,
    pub ethertype: u16,
    pub payload: EthernetPayload,
}

fn read_u16_be(buf: &[u8], off: usize) -> Result<u16, WireError> {
    let end = off.checked_add(2).ok_or(WireError::Truncated)?;
    let s = buf.get(off..end).ok_or(WireError::Truncated)?;
    Ok(u16::from_be_bytes([s[0], s[1]]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Result<u32, WireError> {
    let end = off.checked_add(4).ok_or(WireError::Truncated)?;
    let s = buf.get(off..end).ok_or(WireError::Truncated)?;
    Ok(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

/// Parse an Ethernet II frame (supporting up to 4 stacked 802.1Q / QinQ VLAN tags)
/// into either an `ArpPacket` or a routable L3/L4 `Packet`.
pub fn parse_ethernet_frame(frame: &[u8]) -> Result<EthernetFrame, WireError> {
    if frame.len() < 14 {
        return Err(WireError::Truncated);
    }
    let dst_mac = MacAddr(frame[0..6].try_into().unwrap());
    let src_mac = MacAddr(frame[6..12].try_into().unwrap());
    let mut ethertype = read_u16_be(frame, 12)?;
    let mut off = 14usize;
    let mut vlan_ids = Vec::new();

    while ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
        if vlan_ids.len() >= MAX_VLAN_TAGS {
            return Err(WireError::TooManyHeaders);
        }
        let tci = read_u16_be(frame, off)?;
        let next_et = read_u16_be(frame, off + 2)?;
        vlan_ids.push(tci & 0x0FFF);
        ethertype = next_et;
        off += 4;
    }

    let body = frame.get(off..).ok_or(WireError::Truncated)?;
    let payload = match ethertype {
        ETHERTYPE_ARP => EthernetPayload::Arp(parse_arp(body)?),
        ETHERTYPE_IPV4 => EthernetPayload::L3(parse_ipv4_packet(body)?),
        ETHERTYPE_IPV6 => EthernetPayload::L3(parse_ipv6_packet(body)?),
        other => return Err(WireError::UnsupportedEtherType(other)),
    };

    Ok(EthernetFrame {
        dst_mac,
        src_mac,
        vlan_ids,
        ethertype,
        payload,
    })
}

/// Parse a standard 28-byte Ethernet/IPv4 ARP payload.
pub fn parse_arp(buf: &[u8]) -> Result<ArpPacket, WireError> {
    if buf.len() < 28 {
        return Err(WireError::Truncated);
    }
    let htype = read_u16_be(buf, 0)?;
    let ptype = read_u16_be(buf, 2)?;
    let hlen = buf[4];
    let plen = buf[5];
    if hlen != 6 || plen != 4 {
        return Err(WireError::InvalidHeaderLength);
    }
    let oper = read_u16_be(buf, 6)?;
    let sha = MacAddr(buf[8..14].try_into().unwrap());
    let spa = Ipv4Addr::new(buf[14], buf[15], buf[16], buf[17]);
    let tha = MacAddr(buf[18..24].try_into().unwrap());
    let tpa = Ipv4Addr::new(buf[24], buf[25], buf[26], buf[27]);
    Ok(ArpPacket {
        htype,
        ptype,
        oper,
        sha,
        spa,
        tha,
        tpa,
    })
}

/// Parse an IPv4 packet (header + TCP/UDP/ICMP payload) safely with strict bounds checks.
pub fn parse_ipv4_packet(buf: &[u8]) -> Result<Packet, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated);
    }
    let version = buf[0] >> 4;
    if version != 4 {
        return Err(WireError::InvalidVersion);
    }
    let ihl = (buf[0] & 0x0F) as usize;
    if ihl < 5 {
        return Err(WireError::InvalidHeaderLength);
    }
    let hdr_len = ihl * 4;
    let total_len = read_u16_be(buf, 2)? as usize;
    if total_len < hdr_len || total_len > buf.len() {
        return Err(WireError::InvalidTotalLength);
    }
    let proto = buf[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]));
    let l4 = &buf[hdr_len..total_len];
    let payload = parse_l4_payload(proto, l4, false)?;
    Ok(Packet {
        src_ip,
        dst_ip,
        payload,
    })
}

/// Parse an IPv6 packet (fixed 40B header + bounded extension header walk + L4 payload).
pub fn parse_ipv6_packet(buf: &[u8]) -> Result<Packet, WireError> {
    if buf.len() < 40 {
        return Err(WireError::Truncated);
    }
    let version = buf[0] >> 4;
    if version != 6 {
        return Err(WireError::InvalidVersion);
    }
    let payload_len = read_u16_be(buf, 4)? as usize;
    let total_end = 40usize
        .checked_add(payload_len)
        .ok_or(WireError::InvalidTotalLength)?;
    if total_end > buf.len() {
        return Err(WireError::InvalidTotalLength);
    }
    let mut next_hdr = buf[6];
    let src_octets: [u8; 16] = buf[8..24].try_into().unwrap();
    let dst_octets: [u8; 16] = buf[24..40].try_into().unwrap();
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_octets));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_octets));

    let mut cur = &buf[40..total_end];
    for _ in 0..MAX_IPV6_EXT_HEADERS {
        match next_hdr {
            // Hop-by-Hop (0), Routing (43), Destination Options (60)
            0 | 43 | 60 => {
                if cur.len() < 8 {
                    return Err(WireError::Truncated);
                }
                let ext_len = (usize::from(cur[1]) + 1) * 8;
                if ext_len > cur.len() {
                    return Err(WireError::InvalidHeaderLength);
                }
                next_hdr = cur[0];
                cur = &cur[ext_len..];
            }
            // Fragment header (44): fixed 8 bytes
            44 => {
                if cur.len() < 8 {
                    return Err(WireError::Truncated);
                }
                next_hdr = cur[0];
                cur = &cur[8..];
            }
            _ => {
                let payload = parse_l4_payload(next_hdr, cur, true)?;
                return Ok(Packet {
                    src_ip,
                    dst_ip,
                    payload,
                });
            }
        }
    }
    Err(WireError::TooManyHeaders)
}

/// Parse a raw TCP header and payload.
pub fn parse_tcp_segment(buf: &[u8]) -> Result<TcpSegment, WireError> {
    if buf.len() < 20 {
        return Err(WireError::Truncated);
    }
    let src_port = read_u16_be(buf, 0)?;
    let dst_port = read_u16_be(buf, 2)?;
    let seq = read_u32_be(buf, 4)?;
    let ack = read_u32_be(buf, 8)?;
    let data_offset = buf[12] >> 4;
    if data_offset < 5 {
        return Err(WireError::InvalidHeaderLength);
    }
    let hdr_len = usize::from(data_offset) * 4;
    if hdr_len > buf.len() {
        return Err(WireError::InvalidHeaderLength);
    }
    let flags = buf[13];
    let window = read_u16_be(buf, 14)?;
    Ok(TcpSegment {
        src_port,
        dst_port,
        seq,
        ack,
        data_offset,
        flags,
        window,
        payload: buf[hdr_len..].to_vec(),
    })
}

fn parse_l4_payload(proto: u8, buf: &[u8], is_v6: bool) -> Result<PacketPayload, WireError> {
    match proto {
        6 => {
            let seg = parse_tcp_segment(buf)?;
            Ok(PacketPayload::Tcp {
                src_port: seg.src_port,
                dst_port: seg.dst_port,
                flags: seg.flags,
                payload: seg.payload,
            })
        }
        17 => {
            if buf.len() < 8 {
                return Err(WireError::Truncated);
            }
            let src_port = read_u16_be(buf, 0)?;
            let dst_port = read_u16_be(buf, 2)?;
            let udp_len = read_u16_be(buf, 4)? as usize;
            if udp_len < 8 || udp_len > buf.len() {
                return Err(WireError::InvalidTotalLength);
            }
            Ok(PacketPayload::Udp {
                src_port,
                dst_port,
                payload: buf[8..udp_len].to_vec(),
            })
        }
        1 if !is_v6 => {
            if buf.len() < 8 {
                return Err(WireError::Truncated);
            }
            let icmp_type = buf[0];
            let id = read_u16_be(buf, 4)?;
            let seq = read_u16_be(buf, 6)?;
            let data = buf[8..].to_vec();
            match icmp_type {
                8 => Ok(PacketPayload::IcmpEchoRequest { id, seq, data }),
                0 => Ok(PacketPayload::IcmpEchoReply { id, seq, data }),
                _ => Ok(PacketPayload::Raw {
                    protocol: Protocol::Icmp,
                    payload: buf.to_vec(),
                }),
            }
        }
        58 if is_v6 => {
            if buf.len() < 8 {
                return Err(WireError::Truncated);
            }
            Ok(PacketPayload::Raw {
                protocol: Protocol::IcmpV6,
                payload: buf.to_vec(),
            })
        }
        other => Err(WireError::UnsupportedProtocol(other)),
    }
}

/// Bounded pure-safe TCP stream reassembler handling out-of-order, duplicate,
/// and overlapping TCP segments (including `u32` sequence-number wrap-around)
/// with strict memory caps so adversarial segments never panic or OOM.
#[derive(Debug, Clone)]
pub struct TcpReassembler {
    next_seq: u32,
    max_buffered_bytes: usize,
    buffered_bytes: usize,
    /// Out-of-order segments keyed by relative offset from `next_seq` (`seq.wrapping_sub(next_seq)`).
    ooo: BTreeMap<u32, Vec<u8>>,
    ready: Vec<u8>,
}

impl TcpReassembler {
    pub fn new(initial_seq: u32, max_buffered_bytes: usize) -> Self {
        Self {
            next_seq: initial_seq,
            max_buffered_bytes: max_buffered_bytes.max(1024),
            buffered_bytes: 0,
            ooo: BTreeMap::new(),
            ready: Vec::new(),
        }
    }

    pub fn next_seq(&self) -> u32 {
        self.next_seq
    }

    pub fn buffered_bytes(&self) -> usize {
        self.buffered_bytes
    }

    /// Push a TCP segment `(seq, data)` into the reassembler.
    ///
    /// - Old duplicate bytes before `next_seq` are trimmed cleanly.
    /// - Overlapping bytes preserve already-accepted earlier bytes (RFC 793/815).
    /// - Segments beyond the bounded receive window (`max_buffered_bytes`) are dropped safely.
    pub fn push_segment(&mut self, seq: u32, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        // Signed 32-bit relative position from `next_seq`.
        let rel = seq.wrapping_sub(self.next_seq) as i32;
        let (start_off, slice): (u32, &[u8]) = if rel < 0 {
            let skip = rel.unsigned_abs() as usize;
            if skip >= data.len() {
                return;
            }
            (0, &data[skip..])
        } else {
            (rel as u32, data)
        };

        let window_limit = self.max_buffered_bytes as u32;
        if start_off >= window_limit {
            return;
        }
        let max_take = (window_limit - start_off) as usize;
        let slice = &slice[..slice.len().min(max_take)];
        if slice.is_empty() {
            return;
        }

        if start_off == 0 {
            self.ready.extend_from_slice(slice);
            let advance = slice.len() as u32;
            self.advance_ooo(advance);
            return;
        }

        // Insert out-of-order segment while clipping overlaps against existing segments.
        let mut cur_start = start_off;
        let seg_end = start_off.saturating_add(slice.len() as u32);
        let mut to_insert: Vec<(u32, Vec<u8>)> = Vec::new();

        for (&exist_start, exist_data) in &self.ooo {
            let exist_end = exist_start.saturating_add(exist_data.len() as u32);
            if exist_end <= cur_start {
                continue;
            }
            if exist_start >= seg_end {
                break;
            }
            if exist_start > cur_start {
                let s_off = (cur_start - start_off) as usize;
                let e_off = (exist_start - start_off) as usize;
                to_insert.push((cur_start, slice[s_off..e_off].to_vec()));
            }
            cur_start = cur_start.max(exist_end);
            if cur_start >= seg_end {
                break;
            }
        }
        if cur_start < seg_end {
            let s_off = (cur_start - start_off) as usize;
            let e_off = (seg_end - start_off) as usize;
            to_insert.push((cur_start, slice[s_off..e_off].to_vec()));
        }

        for (off, bytes) in to_insert {
            if self.buffered_bytes.saturating_add(bytes.len()) > self.max_buffered_bytes {
                continue;
            }
            self.buffered_bytes += bytes.len();
            self.ooo.insert(off, bytes);
        }
    }

    fn advance_ooo(&mut self, initial_advance: u32) {
        let mut total_advance = initial_advance;
        let old_ooo = std::mem::take(&mut self.ooo);
        self.buffered_bytes = 0;

        for (off, data) in old_ooo {
            let end = off.saturating_add(data.len() as u32);
            if end <= total_advance {
                continue;
            }
            if off <= total_advance {
                let skip = (total_advance - off) as usize;
                let tail = &data[skip..];
                self.ready.extend_from_slice(tail);
                total_advance = total_advance.saturating_add(tail.len() as u32);
            } else {
                let new_off = off - total_advance;
                self.buffered_bytes += data.len();
                self.ooo.insert(new_off, data);
            }
        }
        self.next_seq = self.next_seq.wrapping_add(total_advance);
    }

    /// Drain all contiguous reassembled bytes in order.
    pub fn drain_ready(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.ready)
    }
}
