//! Called by the credential-owning hl process only. No credential changes.
use std::io;
use wc_net_core::DarwinHostNetOp;
#[cfg(not(target_os = "macos"))]
pub fn execute_darwin_host_net_op(_: &DarwinHostNetOp) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}
#[cfg(target_os = "macos")]
pub fn execute_darwin_host_net_op(op: &DarwinHostNetOp) -> io::Result<()> {
    use DarwinHostNetOp::*;
    use std::net::IpAddr;
    use std::os::fd::AsRawFd;
    fn sa(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(a) => {
                let mut b = vec![0; 16];
                b[..2].copy_from_slice(&[16, 2]);
                b[4..8].copy_from_slice(&a.octets());
                b
            }
            IpAddr::V6(a) => {
                let mut b = vec![0; 28];
                b[..2].copy_from_slice(&[28, 30]);
                b[8..24].copy_from_slice(&a.octets());
                b
            }
        }
    }
    fn mask(v4: bool, p: u8) -> io::Result<IpAddr> {
        if p > if v4 { 32 } else { 128 } {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(if v4 {
            IpAddr::V4(u32::MAX.checked_shl(32 - p as u32).unwrap_or(0).into())
        } else {
            IpAddr::V6(u128::MAX.checked_shl(128 - p as u32).unwrap_or(0).into())
        })
    }
    if let AddRoute(r) | DelRoute(r) = op {
        let index = u16::try_from(r.index).map_err(|_| io::ErrorKind::InvalidInput)?;
        let fd = crate::ipc::socket(libc::PF_ROUTE, libc::SOCK_RAW, 0)?;
        let mut b = vec![0; 92];
        b[2] = 5;
        b[3] = if matches!(op, AddRoute(_)) { 1 } else { 2 };
        b[4..6].copy_from_slice(&index.to_ne_bytes());
        let flags = libc::RTF_UP
            | libc::RTF_IFSCOPE
            | if r.gateway.is_some() {
                libc::RTF_GATEWAY
            } else {
                0
            };
        b[8..12].copy_from_slice(&flags.to_ne_bytes());
        b[12] = 7;
        b[20] = 1;
        b.extend(sa(r.dst));
        if let Some(g) = r.gateway {
            b.extend(sa(g))
        } else {
            b.extend([8, 18]);
            b.extend(index.to_ne_bytes());
            b.extend([0; 4])
        }
        b.extend(sa(mask(r.dst.is_ipv4(), r.prefix)?));
        let n = b.len();
        b[..2].copy_from_slice(&(n as u16).to_ne_bytes());
        // SAFETY: the live route descriptor consumes the initialized message synchronously.
        loop {
            let written = unsafe { libc::write(fd.as_raw_fd(), b.as_ptr().cast(), n) };
            if written == n as isize {
                return Ok(());
            }
            if written < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            return Err(io::ErrorKind::WriteZero.into());
        }
    }
    let v6 = matches!(op, AddAddrV6(..) | DelAddrV6(..));
    let fd = crate::ipc::socket(
        if v6 { libc::AF_INET6 } else { libc::AF_INET },
        libc::SOCK_DGRAM,
        0,
    )?;
    let ioctl = |cmd: u64, b: &mut [u8; 288]| -> io::Result<()> {
        loop {
            // SAFETY: all commands below encode a request size <= 288, b is writable.
            if unsafe { libc::ioctl(fd.as_raw_fd(), cmd, b.as_mut_ptr()) } >= 0 {
                return Ok(());
            }
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::Interrupted {
                return Err(err);
            }
        }
    };
    let check_name = |n: [u8; 16]| -> io::Result<[u8; 16]> {
        if !n.contains(&0) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(n)
    };
    let mut b = [0; 288];
    // XNU sockio.h and in6_var.h LP64 _IOW('i', number, request).
    let (n, len, num) = match *op {
        SetFlags(n, f, change) => {
            let n = check_name(n)?;
            b[..16].copy_from_slice(&n);
            ioctl(0xc0206911, &mut b)?;
            let old = u16::from_ne_bytes([b[16], b[17]]);
            let bits = change as u16 & 0x385;
            b[16..18].copy_from_slice(&((old & !bits) | (f as u16 & bits)).to_ne_bytes());
            (n, 32, 16)
        }
        SetMtu(n, v) => {
            let n = check_name(n)?;
            b[16..20].copy_from_slice(&v.to_ne_bytes());
            (n, 32, 52)
        }
        AddAddrV4(n, a) | DelAddrV4(n, a) => {
            let n = check_name(n)?;
            b[16..32].copy_from_slice(&sa(a.addr.into()));
            if matches!(op, AddAddrV4(..)) {
                b[48..64].copy_from_slice(&sa(mask(true, a.prefix)?));
                (n, 64, 26)
            } else {
                (n, 32, 25)
            }
        }
        AddAddrV6(n, a) | DelAddrV6(n, a) => {
            let n = check_name(n)?;
            b[16..44].copy_from_slice(&sa(a.addr.into()));
            if matches!(op, AddAddrV6(..)) {
                b[72..100].copy_from_slice(&sa(mask(false, a.prefix)?));
                b[120..128].fill(255);
                (n, 128, 26)
            } else {
                (n, 288, 25)
            }
        }
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    b[..16].copy_from_slice(&n);
    ioctl(0x80006900 | (len << 16) | num, &mut b)
}
