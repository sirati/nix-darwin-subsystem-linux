use crate::ipc::*;
use std::{
    collections::BTreeMap,
    io, mem,
    net::{SocketAddr, TcpListener},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::{UnixDatagram, UnixStream},
    },
};
use wc_net_core::{protocol::*, sandbox_policy};
fn check(rc: i32) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn internet(index: u32, a: SocketAddr, op: u16, status: &mut i16) -> io::Result<OwnedFd> {
    if index == 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let v4 = a.is_ipv4();
    let family = if v4 { libc::AF_INET } else { libc::AF_INET6 };
    let (kind, proto) = match op {
        OP_NET_TCP_CONNECT | OP_NET_TCP_LISTEN => (libc::SOCK_STREAM, 0),
        OP_NET_ICMP_OPEN => (
            libc::SOCK_DGRAM,
            if v4 {
                libc::IPPROTO_ICMP
            } else {
                libc::IPPROTO_ICMPV6
            },
        ),
        _ => (libc::SOCK_DGRAM, 0),
    };
    let out = socket(family, kind, proto)?;
    let fd = out.as_raw_fd();
    // SAFETY: fd is a new socket, sockaddrs are zero initialized and the
    // family-specific size is passed with the corresponding pointer.
    unsafe {
        #[cfg(target_os = "macos")]
        {
            let (level, opt) = if v4 {
                (libc::IPPROTO_IP, libc::IP_BOUND_IF)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
            };
            check(libc::setsockopt(
                fd,
                level,
                opt,
                (&index as *const u32).cast(),
                4,
            ))?;
        }
        check(libc::fcntl(fd, libc::F_SETFL, libc::O_NONBLOCK))?;
        if matches!(op, OP_NET_ICMP_OPEN | OP_NET_UDP_SOCKET) {
            return Ok(out);
        }
        let mut s4: libc::sockaddr_in = mem::zeroed();
        let mut s6: libc::sockaddr_in6 = mem::zeroed();
        let (ptr, len): (*const libc::sockaddr, libc::socklen_t) = match a {
            SocketAddr::V4(x) => {
                s4.sin_family = family as _;
                s4.sin_port = x.port().to_be();
                s4.sin_addr.s_addr = u32::from_ne_bytes(x.ip().octets());
                #[cfg(target_os = "macos")]
                {
                    s4.sin_len = size_of_val(&s4) as _
                }
                (
                    (&s4 as *const libc::sockaddr_in).cast(),
                    size_of_val(&s4) as _,
                )
            }
            SocketAddr::V6(x) => {
                s6.sin6_family = family as _;
                s6.sin6_port = x.port().to_be();
                s6.sin6_addr.s6_addr = x.ip().octets();
                s6.sin6_scope_id = x.scope_id();
                #[cfg(target_os = "macos")]
                {
                    s6.sin6_len = size_of_val(&s6) as _
                }
                (
                    (&s6 as *const libc::sockaddr_in6).cast(),
                    size_of_val(&s6) as _,
                )
            }
        };
        if op == OP_NET_TCP_LISTEN || op == OP_NET_UDP_OPEN {
            check(libc::bind(fd, ptr, len))?;
            if op == OP_NET_TCP_LISTEN {
                check(libc::listen(fd, 128))?
            }
        } else if let Err(e) = check(libc::connect(fd, ptr, len)) {
            if !matches!(e.raw_os_error(), Some(libc::EINPROGRESS | libc::EINTR)) {
                return Err(e);
            }
            *status = CONNECTING;
        }
    }
    Ok(out)
}
pub fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    let arg = |k: &str| args.windows(2).find(|p| p[0] == k).map(|p| p[1].as_str());
    let host = match arg("--kind") {
        Some("host") => true,
        Some("lo" | "bridge" | "veth") => false,
        _ => return Err(io::ErrorKind::InvalidInput.into()),
    };
    let index = arg("--index").and_then(|s| s.parse().ok()).unwrap_or(0);
    let s = control()?;
    let events = Events::new()?;
    sandbox(&if host {
        sandbox_policy::host_iface(arg("--ifname") == Some("lo0"))
    } else {
        sandbox_policy::virtual_iface()
    })?;
    let mut listeners = BTreeMap::new();
    send(&s, &Frame::default(), None)?;
    loop {
        events.wait(&[s.as_raw_fd()])?;
        let (mut f, passed) = recv(&s)?;
        let result = if host {
            host_request(index, &mut listeners, &mut f)
        } else {
            virtual_request(&mut f, passed)
        };
        let file = match result {
            Ok(fd) => fd,
            Err(e) => {
                f.status = -linux_error(&e);
                f.data.clear();
                None
            }
        };
        send(&s, &f, file.as_ref().map(AsRawFd::as_raw_fd))?;
    }
}
pub fn linux_error(e: &io::Error) -> i16 {
    match e.kind() {
        io::ErrorKind::WouldBlock => 11,
        io::ErrorKind::ConnectionRefused => 111,
        io::ErrorKind::AddrInUse => 98,
        io::ErrorKind::AddrNotAvailable => 99,
        io::ErrorKind::NetworkUnreachable => 101,
        io::ErrorKind::PermissionDenied => 13,
        _ => e
            .raw_os_error()
            .and_then(|c| i16::try_from(c).ok())
            .filter(|&c| c > 0)
            .unwrap_or(5),
    }
}
fn host_request(
    index: u32,
    listeners: &mut BTreeMap<SocketAddr, TcpListener>,
    f: &mut Frame,
) -> io::Result<Option<OwnedFd>> {
    let a = parse_address(&f.data).map_err(io::Error::from_raw_os_error)?;
    match f.op {
        OP_NET_TCP_LISTEN => {
            let l = TcpListener::from(internet(index, a, f.op, &mut f.status)?);
            f.data = address(l.local_addr()?).to_vec();
            listeners.insert(a, l);
            Ok(None)
        }
        OP_NET_CLOSE => {
            listeners.remove(&a);
            Ok(None)
        }
        OP_NET_TCP_ACCEPT => {
            let (s, peer) = listeners.get(&a).ok_or(io::ErrorKind::NotFound)?.accept()?;
            f.data = address(peer).to_vec();
            Ok(Some(s.into()))
        }
        OP_NET_TCP_CONNECT | OP_NET_UDP_CONNECT | OP_NET_UDP_SOCKET | OP_NET_UDP_OPEN
        | OP_NET_UDP_SEND | OP_NET_ICMP_OPEN => internet(index, a, f.op, &mut f.status).map(Some),
        _ => Err(io::ErrorKind::InvalidInput.into()),
    }
}
fn virtual_request(f: &mut Frame, file: Option<OwnedFd>) -> io::Result<Option<OwnedFd>> {
    match f.op {
        OP_NET_UDP_SEND => {
            let d = UnixDatagram::from(file.ok_or(io::ErrorKind::InvalidInput)?);
            d.send(&f.data)?;
            f.data.clear();
            Ok(None)
        }
        OP_NET_TCP_CONNECT | OP_NET_TCP_ACCEPT => {
            let s = UnixStream::from(file.ok_or(io::ErrorKind::InvalidInput)?);
            s.peer_addr()?;
            Ok(Some(s.into()))
        }
        OP_NET_ICMP_OPEN => {
            let dst = parse_address(&f.data).map_err(io::Error::from_raw_os_error)?;
            let src = parse_address(&f.data[24..]).map_err(io::Error::from_raw_os_error)?;
            let pair = match (dst.ip(), src.ip()) {
                (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => Some((a, b)),
                (std::net::IpAddr::V4(_), std::net::IpAddr::V4(_)) => None,
                _ => return Err(io::ErrorKind::InvalidInput.into()),
            };
            f.data = wc_net_core::icmp::echo_reply(&f.data[48..], pair)
                .ok_or(io::ErrorKind::InvalidInput)?;
            Ok(None)
        }
        _ => Err(io::ErrorKind::Unsupported.into()),
    }
}
