use std::net::Ipv6Addr;
pub fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|p| u16::from_be_bytes([p[0], p.get(1).copied().unwrap_or(0)]) as u64)
        .sum::<u64>();
    while sum > 65535 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}
fn fix(packet: &mut [u8], v6: Option<(Ipv6Addr, Ipv6Addr)>) {
    packet[2..4].fill(0);
    let sum = if let Some((src, dst)) = v6 {
        checksum(
            &[
                &src.octets()[..],
                &dst.octets(),
                &(packet.len() as u32).to_be_bytes(),
                &[0, 0, 0, 58],
                packet,
            ]
            .concat(),
        )
    } else {
        checksum(packet)
    };
    packet[2..4].copy_from_slice(&sum.to_be_bytes());
}
/// IPv6 pair gives source and destination of the reply.
pub fn echo_reply(request: &[u8], v6: Option<(Ipv6Addr, Ipv6Addr)>) -> Option<Vec<u8>> {
    if request.len() < 8
        || (v6.is_some() && u32::try_from(request.len()).is_err())
        || request[1] != 0
        || request[0] != if v6.is_some() { 128 } else { 8 }
    {
        return None;
    }
    let mut p = request.to_vec();
    p[0] = if v6.is_some() { 129 } else { 0 };
    fix(&mut p, v6);
    Some(p)
}
pub fn normalize_darwin(packet: &[u8], id: u16, raw: bool) -> Option<Vec<u8>> {
    let h = usize::from(*packet.first()? & 15) * 4;
    if packet[0] >> 4 != 4
        || h < 20
        || packet.len() < h + 8
        || packet[9] != 1
        || packet[h] != 0
        || packet[h + 1] != 0
    {
        return None;
    }
    let mut p = packet.to_vec();
    p[h + 4..h + 6].copy_from_slice(&id.to_be_bytes());
    fix(&mut p[h..], None);
    Some(if raw { p } else { p.split_off(h) })
}
