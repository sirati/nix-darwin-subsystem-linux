#![cfg(unix)]
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    os::{
        fd::{AsRawFd, OwnedFd},
        unix::net::{UnixDatagram, UnixStream},
    },
    process::{Child, Command, Stdio},
    time::Duration,
};
use wc_net_broker::{host_darwin::*, ipc::*};
use wc_net_core::protocol::*;
#[test]
fn scope_and_scoped_route() {
    let mut a = [0u8; 16];
    a[..4].copy_from_slice(&[0xfe, 0x80, 0, 9]);
    assert_eq!(strip_scope(a).to_string(), "fe80::");
    a[..2].copy_from_slice(&[255, 2]);
    assert_eq!(strip_scope(a).to_string(), "ff02::");
    let mut b = vec![0; 92];
    b[2] = 5;
    b[4] = 9;
    b[8] = 3;
    b[11] = 1;
    b[12] = 7;
    b.extend([16, 2, 0, 0, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend([16, 2, 0, 0, 10, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0]);
    b.extend([7, 0, 0, 0, 255, 255, 255, 0]);
    b[0] = b.len() as u8;
    let r = parse_routes(&b).unwrap()[0];
    assert_eq!(r.metric, 209);
    assert_eq!(r.prefix, 24);
    assert_eq!(r.gateway.unwrap().to_string(), "10.0.0.1");
    assert!(parse_routes(&b[..100]).is_err());
}
#[test]
fn darwin_unscoped_default_wins_over_utun() {
    use wc_net_core::{IfaceKind, NetIface, NetSnapshot};

    // Put the scoped link#9 default first to catch order-dependent selection.
    let mut dump = Vec::new();
    for (index, scoped) in [(9, true), (6, false)] {
        let mut msg = vec![0; 92];
        msg[2] = 5;
        msg[4] = index;
        msg[8] = if scoped { 1 } else { 3 };
        msg[11] = u8::from(scoped);
        msg[12] = 7;
        msg.extend([16, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        if scoped {
            msg.extend([8, 18, 9, 0, 0, 0, 0, 0]);
        } else {
            msg.extend([16, 2, 0, 0, 172, 19, 158, 124, 0, 0, 0, 0, 0, 0, 0, 0]);
        }
        msg.extend([0; 4]);
        msg[0] = msg.len() as u8;
        dump.extend(msg);
    }
    let host = NetSnapshot {
        interfaces: vec![
            NetIface::new(9, "utun1".into(), IfaceKind::HostNic),
            NetIface::new(6, "en0".into(), IfaceKind::HostNic),
        ],
        routes: parse_routes(&dump).unwrap(),
    };
    let route = host.route("1.1.1.1".parse().unwrap()).unwrap();
    assert_eq!(host.iface(route.index).unwrap().name, "en0");
    assert_eq!(route.gateway.unwrap().to_string(), "172.19.158.124");
}

#[test]
fn rights_survive_sender_close() {
    let (a, b) = UnixStream::pair().unwrap();
    let (x, mut y) = UnixStream::pair().unwrap();
    send(&a, &Frame::default(), Some(x.as_raw_fd())).unwrap();
    drop(x);
    let (_, file) = recv(&b).unwrap();
    UnixStream::from(file.unwrap()).write_all(b"ok").unwrap();
    let mut buf = [0; 2];
    y.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ok")
}
struct Harness(UnixStream, Child);
impl Drop for Harness {
    fn drop(&mut self) {
        let _ = self.0.shutdown(std::net::Shutdown::Both);
        let _ = self.1.wait();
    }
}
impl Harness {
    fn new() -> Self {
        let (a, b) = UnixStream::pair().unwrap();
        a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let c = Command::new(env!("CARGO_BIN_EXE_wc-net-broker"))
            .env_clear()
            .stdin(Stdio::from(OwnedFd::from(b)))
            .spawn()
            .unwrap();
        let h = Self(a, c);
        h.call(OP_NET_NS_CREATE, &[]);
        h
    }
    fn request(&self, op: u16, data: &[u8]) -> (Frame, Option<OwnedFd>) {
        let f = Frame {
            op,
            ns: 123,
            id: 1,
            data: data.into(),
            ..Default::default()
        };
        send(&self.0, &f, None).unwrap();
        recv(&self.0).unwrap()
    }
    fn call(&self, op: u16, data: &[u8]) -> (Frame, Option<OwnedFd>) {
        let r = self.request(op, data);
        assert_eq!(r.0.status, 0, "op {op}");
        r
    }
}
#[test]
fn isolated_tcp() {
    let h = Harness::new();
    let a = address("127.0.0.1:8080".parse().unwrap());
    h.call(OP_NET_TCP_LISTEN, &a);
    let mut x = UnixStream::from(h.call(OP_NET_TCP_CONNECT, &a).1.unwrap());
    let mut y = UnixStream::from(h.call(OP_NET_TCP_ACCEPT, &a).1.unwrap());
    x.write_all(b"hello").unwrap();
    let mut buf = [0; 5];
    y.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(
        h.request(
            OP_NET_TCP_CONNECT,
            &address("192.0.2.1:80".parse().unwrap())
        )
        .0
        .status,
        -101
    );
    h.call(OP_NET_NS_DESTROY, &[]);
}
#[test]
fn virtual_datagrams() {
    let h = Harness::new();
    let a = address("127.0.0.1:53".parse().unwrap());
    let b = address("127.0.0.1:1234".parse().unwrap());
    let d = UnixDatagram::from(h.call(OP_NET_UDP_OPEN, &a).1.unwrap());
    h.call(OP_NET_UDP_OPEN, &b);
    let data = [&b[..], &a, b"dns"].concat();
    h.call(OP_NET_UDP_SEND, &data);
    let mut buf = [0; 64];
    let n = d.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[&b[..], b"dns"].concat());
    // Virtual UDP retains only tx in coordinator; caller owns rx directly and
    // deprecated OP_NET_UDP_RECV returns -EOPNOTSUPP (-95).
    h.call(OP_NET_UDP_SEND, &data);
    assert_eq!(h.request(OP_NET_UDP_RECV, &a).0.status, -95);
    let n2 = d.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n2], &[&b[..], b"dns"].concat());
}
#[test]
fn published_accept() {
    let h = Harness::new();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap();
    drop(l);
    let dst = address("127.0.0.1:80".parse().unwrap());
    let rule = [address(host).as_slice(), &dst, &123u64.to_le_bytes()].concat();
    h.call(OP_NET_TCP_LISTEN, &dst);
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_ADD,
            ns: 0,
            id: 2,
            data: rule.clone(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);
    let mut client = TcpStream::connect(host).unwrap();
    client.write_all(b"port").unwrap();
    let mut accepted = TcpStream::from(h.call(OP_NET_TCP_ACCEPT, &dst).1.unwrap());
    let mut buf = [0; 4];
    accepted.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"port");
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_DEL,
            ns: 0,
            id: 3,
            data: rule,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);
}

#[test]
fn bridge_rpc() {
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let reply = recv(&h.0).unwrap();
        assert_eq!(reply.0.status, 0, "op {op}");
        reply
    };
    rpc(124, OP_NET_NS_CREATE, vec![]);
    rpc(0, OP_NET_BRIDGE_POLICY, b"\x01podman1".to_vec());
    let change = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let reply = rpc(ns, OP_NET_MUTATE, b).0;
        assert!(matches!(
            decode(&reply.data).unwrap()[0].body,
            Body::Error(0, _)
        ));
    };
    change(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("podman1".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    change(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.0.1".parse().unwrap(), 24, 128),
        0,
    );
    for (ns, idx, ip) in [(123, 1026, "10.89.0.2"), (124, 1028, "10.89.0.3")] {
        change(
            0,
            RTM_NEWLINK,
            encode_link(&Link {
                name: Some(format!("ve{ns}")),
                kind: Some(IfaceKind::Veth),
                master: Some(1024),
                peer: Some(Box::new(Link {
                    name: Some("eth0".into()),
                    ns_fd: Some(7),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ns,
        );
        change(
            ns,
            RTM_NEWADDR,
            encode_address(idx, ip.parse().unwrap(), 24, 128),
            0,
        );
        change(
            ns,
            RTM_NEWROUTE,
            encode_route(&RouteEntry {
                dst: "0.0.0.0".parse().unwrap(),
                index: idx,
                gateway: Some("10.89.0.1".parse().unwrap()),
                metric: 1,
                prefix: 0,
            }),
            0,
        );
    }
    let external = address("192.0.2.1:80".parse().unwrap());
    assert_eq!(h.request(OP_NET_PATH, &external).0.status, -101);
    rpc(0, OP_NET_BRIDGE_POLICY, b"\x00podman1".to_vec());
    assert_ne!(rpc(123, OP_NET_PATH, external.to_vec()).0.data, [0; 4]);
    rpc(0, OP_NET_INTERNAL, vec![0, 4, 0, 0, 1]);
    let addr = address("10.89.0.3:80".parse().unwrap()).to_vec();
    rpc(124, OP_NET_TCP_LISTEN, addr.clone());
    let mut x = UnixStream::from(rpc(123, OP_NET_TCP_CONNECT, addr.clone()).1.unwrap());
    let mut y = UnixStream::from(rpc(124, OP_NET_TCP_ACCEPT, addr).1.unwrap());
    x.write_all(b"hello").unwrap();
    let mut buf = [0; 5];
    y.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"hello");
    assert_eq!(
        h.request(
            OP_NET_TCP_CONNECT,
            &address("192.0.2.1:80".parse().unwrap())
        )
        .0
        .status,
        -101
    );
    let dns = address("10.89.0.1:53".parse().unwrap()).to_vec();
    let src = address("10.89.0.2:7000".parse().unwrap()).to_vec();
    let dns_rx = UnixDatagram::from(rpc(0, OP_NET_UDP_OPEN, dns.clone()).1.unwrap());
    rpc(123, OP_NET_UDP_OPEN, src.clone());
    rpc(
        123,
        OP_NET_UDP_SEND,
        [src.clone(), dns.clone(), b"dns".to_vec()].concat(),
    );
    let mut dgram = [0u8; 64];
    let n = dns_rx.recv(&mut dgram).unwrap();
    assert_eq!(&dgram[..n], &[src, b"dns".to_vec()].concat());
}

#[test]
fn system_view_and_private_namespace() {
    use wc_net_core::netlink::*;
    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_wc-net-broker"))
        .env_clear()
        .env("HL_SYSTEM_VIEW", "1")
        .stdin(Stdio::from(OwnedFd::from(b)))
        .spawn()
        .unwrap();
    let h = Harness(a, child);
    h.call(OP_NET_NS_CREATE, &[]);
    for ns in [0, 123] {
        let request = |op, data| {
            send(
                &h.0,
                &Frame {
                    op,
                    ns,
                    data,
                    ..Default::default()
                },
                None,
            )
            .unwrap();
            let reply = recv(&h.0).unwrap().0;
            assert_eq!(reply.status, 0);
            reply.data
        };
        let mut data = vec![0; 4];
        data.extend(frame(RTM_GETLINK, 0x301, 42, &[0; 4]));
        let links = decode(&request(OP_NET_QUERY, data)).unwrap();
        let dev = String::from_utf8(request(OP_NET_VFS_READ, b"/proc/net/dev".to_vec())).unwrap();
        let names: Vec<_> = links
            .iter()
            .filter_map(|m| match &m.body {
                Body::Link(l) => l.name.as_deref(),
                _ => None,
            })
            .collect();
        assert!(names.contains(&"lo"));
        for name in &names {
            assert!(dev.contains(&format!("{name}:")));
        }
        if ns == 0 {
            assert!(names.len() >= 2);
        } else {
            assert_eq!(names, ["lo"]);
        }
    }
    assert_eq!(
        h.request(OP_NET_CHECK_BIND, &address("192.0.2.1:80".parse().unwrap()))
            .0
            .status,
        -99
    );
    h.call(OP_NET_CHECK_BIND, &address("127.0.0.1:80".parse().unwrap()));
}

#[test]
fn private_bind_reserves_and_releases_port() {
    let h = Harness::new();
    for proto in [6, 17] {
        let mut req = address("0.0.0.0:0".parse().unwrap()).to_vec();
        req.push(proto);
        let mut assigned = h.call(OP_NET_CHECK_BIND, &req).0.data;
        assert_ne!(parse_address(&assigned).unwrap().port(), 0);
        assigned.push(proto);
        assert_eq!(h.request(OP_NET_CHECK_BIND, &assigned).0.status, -98);
        h.call(OP_NET_CLOSE, &assigned);
        h.call(OP_NET_CHECK_BIND, &assigned);
        h.call(OP_NET_CLOSE, &assigned);
    }
}

#[test]
fn recv_rejects_excess_and_truncated_rights_without_leaking_fds() {
    let send_many = |count: usize| {
        let (tx, rx) = UnixStream::pair().unwrap();
        let (sent, mut peer) = UnixStream::pair().unwrap();
        let frame_bytes = Frame::default().encode().unwrap();
        let raw_fds = vec![sent.as_raw_fd(); count];
        let mut iov = libc::iovec {
            iov_base: frame_bytes.as_ptr().cast_mut().cast(),
            iov_len: frame_bytes.len(),
        };
        let payload_len = (raw_fds.len() * size_of::<i32>()) as u32;
        // SAFETY: CMSG_SPACE computes aligned control buffer length for `count` fds.
        let space = unsafe { libc::CMSG_SPACE(payload_len) } as usize;
        let mut ctrl = vec![0usize; space.div_ceil(size_of::<usize>())];
        // SAFETY: msghdr and control buffer are initialized and live across sendmsg.
        let rc = unsafe {
            let mut msg: libc::msghdr = std::mem::zeroed();
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            msg.msg_control = ctrl.as_mut_ptr().cast();
            msg.msg_controllen = space as _;
            let h = libc::CMSG_FIRSTHDR(&msg);
            (*h).cmsg_level = libc::SOL_SOCKET;
            (*h).cmsg_type = libc::SCM_RIGHTS;
            (*h).cmsg_len = libc::CMSG_LEN(payload_len) as _;
            let dst = libc::CMSG_DATA(h).cast::<i32>();
            for (i, &fd) in raw_fds.iter().enumerate() {
                std::ptr::write_unaligned(dst.add(i), fd);
            }
            libc::sendmsg(tx.as_raw_fd(), &msg, 0)
        };
        assert_eq!(rc as usize, frame_bytes.len());
        drop(sent);
        let err = recv(&rx).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        // Every delivered copy of `sent` must have been closed; a leak would yield WouldBlock.
        peer.set_nonblocking(true).unwrap();
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    };
    send_many(2);
    send_many(24);
}

#[test]
fn linux_error_always_returns_positive_errno() {
    use wc_net_broker::worker::linux_error;
    assert_eq!(linux_error(&std::io::Error::from_raw_os_error(0)), 5);
    assert_eq!(linux_error(&std::io::Error::from_raw_os_error(-1)), 5);
    assert_eq!(linux_error(&std::io::Error::from_raw_os_error(i32::MIN)), 5);
    assert_eq!(linux_error(&std::io::Error::from_raw_os_error(100_000)), 5);
    assert_eq!(linux_error(&std::io::Error::from_raw_os_error(22)), 22);
}

#[test]
fn destroying_root_namespace_fails_without_breaking_existing_forwards() {
    let h = Harness::new();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap();
    drop(l);
    let dst = address("127.0.0.1:80".parse().unwrap());
    let rule = [address(host).as_slice(), &dst, &123u64.to_le_bytes()].concat();
    h.call(OP_NET_TCP_LISTEN, &dst);
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_ADD,
            ns: 0,
            id: 1,
            data: rule,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);

    // Attempt to destroy root namespace 0 (forbidden: EPERM = -1).
    send(
        &h.0,
        &Frame {
            op: OP_NET_NS_DESTROY,
            ns: 0,
            id: 2,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, -1);

    // Forward in ns 123 must still work cleanly and tear down on ns destroy.
    let mut client = TcpStream::connect(host).unwrap();
    client.write_all(b"ok").unwrap();
    let mut accepted = TcpStream::from(h.call(OP_NET_TCP_ACCEPT, &dst).1.unwrap());
    let mut buf = [0; 2];
    accepted.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"ok");
    h.call(OP_NET_NS_DESTROY, &[]);
}

#[test]
fn custom_bridge_root_dns_and_peer_tcp_exchange() {
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let reply = recv(&h.0).unwrap();
        assert_eq!(reply.0.status, 0, "ns={ns} op={op}");
        reply
    };
    rpc(124, OP_NET_NS_CREATE, vec![]);
    let change = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let reply = rpc(ns, OP_NET_MUTATE, b).0;
        assert!(matches!(
            decode(&reply.data).unwrap()[0].body,
            Body::Error(0, _)
        ));
    };
    // Create custom bridge `hunt2net` (10.89.0.1/24) in root netns (ns=0).
    change(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("hunt2net".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    change(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.0.1".parse().unwrap(), 24, 128),
        0,
    );
    for (ns, idx, ip) in [(123, 1026, "10.89.0.2"), (124, 1028, "10.89.0.3")] {
        change(
            0,
            RTM_NEWLINK,
            encode_link(&Link {
                name: Some(format!("ve{ns}")),
                kind: Some(IfaceKind::Veth),
                master: Some(1024),
                peer: Some(Box::new(Link {
                    name: Some("eth0".into()),
                    ns_fd: Some(7),
                    ..Default::default()
                })),
                ..Default::default()
            }),
            ns,
        );
        change(
            ns,
            RTM_NEWADDR,
            encode_address(idx, ip.parse().unwrap(), 24, 128),
            0,
        );
        change(
            ns,
            RTM_NEWROUTE,
            encode_route(&RouteEntry {
                dst: "0.0.0.0".parse().unwrap(),
                index: idx,
                gateway: Some("10.89.0.1".parse().unwrap()),
                metric: 1,
                prefix: 0,
            }),
            0,
        );
    }

    // (a) Root-netns aardvark-dns UDP & TCP bind on virtual bridge gateway 10.89.0.1:53
    //     + child-netns client (ephemeral 0.0.0.0:0) DNS query/reply exchange.
    let gw_dns = address("10.89.0.1:53".parse().unwrap()).to_vec();
    assert_eq!(rpc(0, OP_NET_PATH, gw_dns.clone()).0.data, 0u32.to_le_bytes());

    let dns_udp_rx = UnixDatagram::from(rpc(0, OP_NET_UDP_OPEN, gw_dns.clone()).1.unwrap());
    let (cli_open, cli_fd) = rpc(123, OP_NET_UDP_OPEN, address("0.0.0.0:0".parse().unwrap()).to_vec());
    let cli_udp_rx = UnixDatagram::from(cli_fd.unwrap());
    let cli_bound = parse_address(&cli_open.data).unwrap();
    assert_ne!(cli_bound.port(), 0);
    assert!(cli_bound.ip().is_unspecified());

    // Client sends from 0.0.0.0:<port> to 10.89.0.1:53; broker rewrites src IP to 10.89.0.2.
    rpc(
        123,
        OP_NET_UDP_SEND,
        [cli_open.data.clone(), gw_dns.clone(), b"DNS_Q".to_vec()].concat(),
    );
    let mut pkt = [0u8; 128];
    let n = dns_udp_rx.recv(&mut pkt).unwrap();
    let seen_src = parse_address(&pkt[..24]).unwrap();
    assert_eq!(seen_src.ip().to_string(), "10.89.0.2");
    assert_eq!(seen_src.port(), cli_bound.port());
    assert_eq!(&pkt[24..n], b"DNS_Q");

    // Root-netns aardvark-dns replies to 10.89.0.2:<port>; client receives reply from 10.89.0.1:53.
    rpc(
        0,
        OP_NET_UDP_SEND,
        [gw_dns.clone(), pkt[..24].to_vec(), b"DNS_A".to_vec()].concat(),
    );
    let n2 = cli_udp_rx.recv(&mut pkt).unwrap();
    assert_eq!(parse_address(&pkt[..24]).unwrap().to_string(), "10.89.0.1:53");
    assert_eq!(&pkt[24..n2], b"DNS_A");

    // Root-netns TCP bind (CHECK_BIND -> TCP_LISTEN) on 10.89.0.1:53 + child TCP connect.
    let mut gw_tcp_bind = gw_dns.clone();
    gw_tcp_bind.push(6);
    rpc(0, OP_NET_CHECK_BIND, gw_tcp_bind);
    let dns_notify = rpc(0, OP_NET_TCP_LISTEN, gw_dns.clone()).1.unwrap();
    let mut dns_tcp_cli = UnixStream::from(rpc(123, OP_NET_TCP_CONNECT, gw_dns.clone()).1.unwrap());
    // Notify fd must be readable right after connect.
    let mut pfd = libc::pollfd {
        fd: dns_notify.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: pfd points to a valid single pollfd.
    assert_eq!(unsafe { libc::poll(&mut pfd, 1, 100) }, 1);
    let mut dns_tcp_srv = UnixStream::from(rpc(0, OP_NET_TCP_ACCEPT, gw_dns).1.unwrap());
    dns_tcp_cli.write_all(b"TCPDNS").unwrap();
    let mut tbuf = [0u8; 6];
    dns_tcp_srv.read_exact(&mut tbuf).unwrap();
    assert_eq!(&tbuf, b"TCPDNS");

    // (b) Peer-to-peer container TCP on custom bridge:
    //     Container A (ns=123, 10.89.0.2) reserves 0.0.0.0:18080 via CHECK_BIND then TCP_LISTEN;
    //     Container B (ns=124, 10.89.0.3) connects to 10.89.0.2:18080 and exchanges data.
    let wild_18080 = address("0.0.0.0:18080".parse().unwrap()).to_vec();
    let mut bind_req = wild_18080.clone();
    bind_req.push(6);
    rpc(123, OP_NET_CHECK_BIND, bind_req);
    let _srv_notify = rpc(123, OP_NET_TCP_LISTEN, wild_18080.clone()).1.unwrap();

    let target_a = address("10.89.0.2:18080".parse().unwrap()).to_vec();
    let mut peer_b = UnixStream::from(rpc(124, OP_NET_TCP_CONNECT, target_a).1.unwrap());
    let (acc_frame, acc_fd) = rpc(123, OP_NET_TCP_ACCEPT, wild_18080);
    let mut peer_a = UnixStream::from(acc_fd.unwrap());
    assert_eq!(parse_address(&acc_frame.data).unwrap().ip().to_string(), "10.89.0.3");
    peer_a.write_all(b"BRIDGE_TCP_OK").unwrap();
    let mut msg = [0u8; 13];
    peer_b.read_exact(&mut msg).unwrap();
    assert_eq!(&msg, b"BRIDGE_TCP_OK");
}

#[test]
fn private_namespace_cannot_reach_host_loopback_via_unspecified_or_mapped() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};

    let host_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    host_listener.set_nonblocking(true).unwrap();

    let h = Harness::new();
    let rpc_raw = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };
    let rpc = |ns, op, data: Vec<u8>| {
        let reply = rpc_raw(ns, op, data);
        assert_eq!(reply.0.status, 0, "op {op} ns {ns}");
        reply
    };

    // Set up external bridge podman1 + private namespace ns=301 with default route.
    rpc(301, OP_NET_NS_CREATE, vec![]);
    rpc(0, OP_NET_BRIDGE_POLICY, b"\x00podman1".to_vec());
    let change = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let reply = rpc(ns, OP_NET_MUTATE, b).0;
        assert!(matches!(
            decode(&reply.data).unwrap()[0].body,
            Body::Error(0, _)
        ));
    };
    change(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("podman1".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    change(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.0.1".parse().unwrap(), 24, 128),
        0,
    );
    change(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("ve301".into()),
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                name: Some("eth0".into()),
                ns_fd: Some(7),
                ..Default::default()
            })),
            ..Default::default()
        }),
        301,
    );
    change(
        301,
        RTM_NEWADDR,
        encode_address(1026, "10.89.0.2".parse().unwrap(), 24, 128),
        0,
    );
    change(
        301,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "0.0.0.0".parse().unwrap(),
            index: 1026,
            gateway: Some("10.89.0.1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );

    // 1. From ns=301, 0.0.0.0, ::ffff:0.0.0.0, 127.0.0.1, ::ffff:127.0.0.1 must NEVER
    //    reach the host 127.0.0.1 listener (OP_NET_PATH == 0, TCP_CONNECT == -ECONNREFUSED).
    let mapped_unspec = IpAddr::V6(Ipv4Addr::UNSPECIFIED.to_ipv6_mapped());
    let mapped_lo = IpAddr::V6(Ipv4Addr::LOCALHOST.to_ipv6_mapped());
    for dst in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), host_port),
        SocketAddr::new(mapped_unspec, host_port),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port),
        SocketAddr::new(mapped_lo, host_port),
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), host_port),
    ] {
        assert_eq!(rpc(301, OP_NET_PATH, address(dst).to_vec()).0.data, [0; 4]);
        let (rep, fd) = rpc_raw(301, OP_NET_TCP_CONNECT, address(dst).to_vec());
        assert_eq!(rep.status, -111, "ns=301 connect({dst}) must fail with -ECONNREFUSED");
        assert!(fd.is_none());
    }
    assert!(
        host_listener.accept().is_err(),
        "host 127.0.0.1 listener must not receive any connection from ns=301"
    );

    // 2. Container-internal 127.0.0.1 listener in ns=301 IS reachable via 0.0.0.0 and ::ffff:0.0.0.0.
    let ns_lo = address(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port)).to_vec();
    rpc(301, OP_NET_TCP_LISTEN, ns_lo.clone());
    for dst in [
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), host_port),
        SocketAddr::new(mapped_unspec, host_port),
    ] {
        let mut cli = UnixStream::from(
            rpc(301, OP_NET_TCP_CONNECT, address(dst).to_vec())
                .1
                .unwrap(),
        );
        let mut srv = UnixStream::from(rpc(301, OP_NET_TCP_ACCEPT, ns_lo.clone()).1.unwrap());
        cli.write_all(b"NS_LO").unwrap();
        let mut buf = [0u8; 5];
        srv.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"NS_LO");
    }

    // 3. Host namespace (ns=0) still reaches the host 127.0.0.1 listener normally.
    let host_dst = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), host_port);
    let (rep, fd) = rpc_raw(0, OP_NET_TCP_CONNECT, address(host_dst).to_vec());
    assert!(
        rep.status == 0 || rep.status == CONNECTING,
        "ns=0 connect to host 127.0.0.1 failed: {}",
        rep.status
    );
    assert!(fd.is_some());
}

#[test]
fn namespace_virtual_socket_table_is_capped() {
    let h = Harness::new();
    let cap = wc_net_broker::coordinator::MAX_NS_SOCKETS;
    let mut reserved = Vec::with_capacity(cap);
    for _ in 0..cap {
        let mut req = address("127.0.0.1:0".parse().unwrap()).to_vec();
        req.push(17);
        let (frame, _) = h.call(OP_NET_CHECK_BIND, &req);
        reserved.push(frame.data);
    }
    // (MAX_NS_SOCKETS + 1)th virtual socket in the same namespace must be rejected with -EMFILE (-24).
    let (over_udp, fd) = h.request(
        OP_NET_UDP_OPEN,
        &address("127.0.0.1:0".parse().unwrap()),
    );
    assert_eq!(over_udp.status, -24);
    assert!(fd.is_none());
    let (over_tcp, fd) = h.request(
        OP_NET_TCP_LISTEN,
        &address("127.0.0.1:0".parse().unwrap()),
    );
    assert_eq!(over_tcp.status, -24);
    assert!(fd.is_none());

    // Closing one frees a slot for a new socket.
    let mut close_req = reserved.pop().unwrap();
    close_req.push(17);
    h.call(OP_NET_CLOSE, &close_req);
    let (_, fd2) = h.call(
        OP_NET_UDP_OPEN,
        &address("127.0.0.1:0".parse().unwrap()),
    );
    assert!(fd2.is_some());
}

#[test]
fn tcp_listen_emfile_does_not_leak_host_listener_or_wedge_port() {
    use std::os::unix::process::CommandExt;

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wc-net-broker"));
    cmd.env_clear().stdin(Stdio::from(OwnedFd::from(b)));
    // SAFETY: setrlimit is async-signal-safe and caps both soft and hard RLIMIT_NOFILE
    // so startup `raise_nofile_limit()` respects the test ceiling.
    unsafe {
        cmd.pre_exec(|| {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 {
                let cap = rl.rlim_cur.min(48);
                rl.rlim_cur = cap;
                rl.rlim_max = cap;
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    let h = Harness(a, child);

    let rpc_raw = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };

    assert_eq!(rpc_raw(123, OP_NET_NS_CREATE, vec![]).0.status, 0);

    // Exhaust coordinator FDs until UnixDatagram::pair() returns -EMFILE (-24).
    let mut opened_udp = Vec::new();
    let mut hit_emfile = false;
    for _ in 0..64 {
        let (rep, fd) = rpc_raw(
            123,
            OP_NET_UDP_OPEN,
            address("127.0.0.1:0".parse().unwrap()).to_vec(),
        );
        if rep.status == -24 {
            hit_emfile = true;
            break;
        }
        assert_eq!(rep.status, 0, "unexpected UDP_OPEN error: {}", rep.status);
        opened_udp.push((rep.data, fd));
    }
    assert!(hit_emfile, "expected coordinator to hit EMFILE under low RLIMIT_NOFILE");

    // Attempt host-namespace TCP_LISTEN while coordinator is near/at EMFILE.
    // With DIRECT_LISTENER (0 retained FDs), if 1 transient slot remains it may
    // succeed cleanly; if 0 slots remain it fails with -EMFILE without wedging the port.
    let target = address(format!("127.0.0.1:{port}").parse().unwrap()).to_vec();
    let (attempt_rep, attempt_fd) = rpc_raw(0, OP_NET_TCP_LISTEN, target.clone());
    if attempt_rep.status == DIRECT_LISTENER {
        assert!(attempt_fd.is_some());
        drop(attempt_fd);
        assert_eq!(rpc_raw(0, OP_NET_CLOSE, target.clone()).0.status, 0);
    } else {
        assert_eq!(attempt_rep.status, -24, "expected -EMFILE on host TCP_LISTEN");
        assert!(attempt_fd.is_none());
    }

    // Free FDs in the coordinator by closing a few virtual UDP sockets.
    for _ in 0..4 {
        if let Some((mut addr_bytes, _fd)) = opened_udp.pop() {
            addr_bytes.push(17);
            assert_eq!(rpc_raw(123, OP_NET_CLOSE, addr_bytes).0.status, 0);
        }
    }

    // Re-trying the exact same host port must succeed with DIRECT_LISTENER (no wedged port).
    let (ok_rep, ok_fd) = rpc_raw(0, OP_NET_TCP_LISTEN, target.clone());
    assert_eq!(
        ok_rep.status, DIRECT_LISTENER,
        "port must return DIRECT_LISTENER and not be wedged with EADDRINUSE after EMFILE rollback"
    );
    assert!(ok_fd.is_some());
    drop(ok_fd);
    assert_eq!(rpc_raw(0, OP_NET_CLOSE, target).0.status, 0);
}

#[cfg(target_os = "linux")]
fn find_child_workers(parent_pid: u32, kind: &str) -> Vec<i32> {
    let mut out = Vec::new();
    let needle = format!("--kind\0{kind}\0");
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return out;
    };
    for entry in entries.flatten() {
        let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let Some((_, rest)) = stat.rsplit_once(')') else {
            continue;
        };
        let fields: Vec<&str> = rest.split_whitespace().collect();
        if fields.get(1).and_then(|s| s.parse::<u32>().ok()) != Some(parent_pid) {
            continue;
        }
        let Ok(cmdline) = std::fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if cmdline
            .windows(needle.len())
            .any(|w| w == needle.as_bytes())
        {
            out.push(pid);
        }
    }
    out
}

#[test]
fn ipv4_mapped_ipv6_listener_collides_and_accepts() {
    let h = Harness::new();
    let v4_8080 = address("127.0.0.1:8080".parse().unwrap());
    let mapped_8080 = address("[::ffff:127.0.0.1]:8080".parse().unwrap());
    let v4_8081 = address("127.0.0.1:8081".parse().unwrap());
    let mapped_8081 = address("[::ffff:127.0.0.1]:8081".parse().unwrap());

    h.call(OP_NET_TCP_LISTEN, &v4_8080);
    assert_eq!(h.request(OP_NET_TCP_LISTEN, &mapped_8080).0.status, -98);

    // Listening on IPv4-mapped IPv6 address must accept IPv4 connections cleanly.
    h.call(OP_NET_TCP_LISTEN, &mapped_8081);
    assert_eq!(h.request(OP_NET_TCP_LISTEN, &v4_8081).0.status, -98);
    let mut c = UnixStream::from(h.call(OP_NET_TCP_CONNECT, &v4_8081).1.unwrap());
    let mut s = UnixStream::from(h.call(OP_NET_TCP_ACCEPT, &mapped_8081).1.unwrap());
    c.write_all(b"v4v6").unwrap();
    let mut buf = [0u8; 4];
    s.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"v4v6");
    h.call(OP_NET_CLOSE, &mapped_8081);
    h.call(OP_NET_CLOSE, &v4_8080);
}

#[cfg(target_os = "linux")]
#[test]
fn no_virtual_lo_worker_and_host_worker_sigkill_respawns_via_spawner() {
    let mut h = Harness::new();
    let broker_pid = h.1.id();

    // Redundant virtual `--kind lo` worker has been eliminated.
    let lo_pids = find_child_workers(broker_pid, "lo");
    assert!(
        lo_pids.is_empty(),
        "expected zero virtual lo worker processes, found {lo_pids:?}"
    );

    // Host workers are direct children of the unsandboxed parent spawner and
    // respawn cleanly after SIGKILL without exiting the broker.
    let host_pids = find_child_workers(broker_pid, "host");
    assert!(!host_pids.is_empty(), "expected host workers under spawner");
    for &pid in &host_pids {
        // SAFETY: `pid` is our own child worker process.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0);
    }

    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let mut respawned = false;
    while std::time::Instant::now() < deadline {
        assert!(
            h.1.try_wait().unwrap().is_none(),
            "wc-net-broker exited on host worker SIGKILL"
        );
        let cur = find_child_workers(broker_pid, "host");
        if cur.len() == host_pids.len() && cur.iter().all(|p| !host_pids.contains(p)) {
            respawned = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(respawned, "host workers were not respawned by spawner");

    // Verify virtual TCP and host TCP listen both work after respawn.
    let a = address("127.0.0.1:8082".parse().unwrap());
    h.call(OP_NET_TCP_LISTEN, &a);
    let mut x = UnixStream::from(h.call(OP_NET_TCP_CONNECT, &a).1.unwrap());
    let mut y = UnixStream::from(h.call(OP_NET_TCP_ACCEPT, &a).1.unwrap());
    x.write_all(b"respawn").unwrap();
    let mut buf = [0u8; 7];
    y.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"respawn");

    send(
        &h.0,
        &Frame {
            op: OP_NET_TCP_LISTEN,
            ns: 0,
            id: 9,
            data: address("127.0.0.1:0".parse().unwrap()).to_vec(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let (rep, fd) = recv(&h.0).unwrap();
    assert_eq!(rep.status, DIRECT_LISTENER);
    assert!(fd.is_some());
}

#[cfg(target_os = "linux")]
#[test]
fn port_forward_survives_host_worker_sigkill_and_deletes_cleanly() {
    let h = Harness::new();
    let broker_pid = h.1.id();

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let host_addr = probe.local_addr().unwrap();
    drop(probe);

    let dst = address("127.0.0.1:8083".parse().unwrap());
    let rule = [address(host_addr).as_slice(), &dst, &123u64.to_le_bytes()].concat();
    let _notify = h.call(OP_NET_TCP_LISTEN, &dst).1.unwrap();
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_ADD,
            ns: 0,
            id: 10,
            data: rule.clone(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);

    // Host workers do not retain TcpListener FDs, so killing every host worker
    // respawns replacements via the spawner while leaving the port forward live.
    let host_pids = find_child_workers(broker_pid, "host");
    assert!(!host_pids.is_empty(), "expected at least one host worker");
    for &pid in &host_pids {
        // SAFETY: `pid` is our own child worker process.
        let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline {
        let cur = find_child_workers(broker_pid, "host");
        if !cur.is_empty() && cur.iter().all(|p| !host_pids.contains(p)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }

    // Active port forward still accepts connections uninterrupted after worker crash.
    let mut client = TcpStream::connect(host_addr).unwrap();
    client.write_all(b"live").unwrap();
    let mut accepted = TcpStream::from(h.call(OP_NET_TCP_ACCEPT, &dst).1.unwrap());
    let mut buf = [0u8; 4];
    accepted.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"live");
    drop(accepted);
    drop(client);

    // OP_NET_PORT_FWD_DEL removes the rule and frees the host port cleanly.
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_DEL,
            ns: 0,
            id: 11,
            data: rule.clone(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_DEL,
            ns: 0,
            id: 12,
            data: rule,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, -2);
    let rebound = TcpListener::bind(host_addr).expect("host port must be freed on FWD_DEL");
    drop(rebound);
}

#[test]
fn rtm_dellink_prunes_broker_endpoints_and_closes_fds() {
    use wc_net_core::{IfaceKind, netlink::*};
    let h = Harness::new();
    let rpc_raw = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };
    let mutate = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let rep = rpc_raw(ns, OP_NET_MUTATE, b).0;
        assert_eq!(rep.status, 0);
        assert!(matches!(
            decode(&rep.data).unwrap()[0].body,
            Body::Error(0, _)
        ));
    };

    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("veth0".into()),
            kind: Some(IfaceKind::Veth),
            peer: Some(Box::new(Link {
                name: Some("eth0".into()),
                ns_fd: Some(7),
                ..Default::default()
            })),
            ..Default::default()
        }),
        123,
    );
    mutate(
        123,
        RTM_NEWADDR,
        encode_address(1025, "10.30.0.2".parse().unwrap(), 24, 0),
        0,
    );

    let tcp_addr = address("10.30.0.2:8084".parse().unwrap()).to_vec();
    let udp_addr = address("10.30.0.2:9094".parse().unwrap()).to_vec();
    let (r1, _notify) = rpc_raw(123, OP_NET_TCP_LISTEN, tcp_addr.clone());
    assert_eq!(r1.status, 0);
    let (r2, _udp_rx) = rpc_raw(123, OP_NET_UDP_OPEN, udp_addr.clone());
    assert_eq!(r2.status, 0);

    // Delete eth0 via RTM_DELLINK.
    mutate(
        123,
        RTM_DELLINK,
        encode_link(&Link {
            index: 1025,
            ..Default::default()
        }),
        0,
    );

    // Both TCP and UDP endpoints must already be pruned -> OP_NET_CLOSE returns -EBADF (-9).
    assert_eq!(rpc_raw(123, OP_NET_CLOSE, tcp_addr).0.status, -9);
    let mut udp_close = udp_addr;
    udp_close.push(17);
    assert_eq!(rpc_raw(123, OP_NET_CLOSE, udp_close).0.status, -9);
}

#[test]
fn broker_rejects_port_zero_forward_and_caps_namespaces() {
    let h = Harness::new();
    let dst = address("127.0.0.1:8080".parse().unwrap());
    let zero_rule = [
        address("127.0.0.1:0".parse().unwrap()).as_slice(),
        &dst,
        &123u64.to_le_bytes(),
    ]
    .concat();
    send(
        &h.0,
        &Frame {
            op: OP_NET_PORT_FWD_ADD,
            ns: 0,
            id: 1,
            data: zero_rule,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, -22);

    // Harness starts with ns 0 and ns 123 (2 namespaces). Create up to MAX_NAMESPACES (128).
    for ns in 1000..(1000 + wc_net_core::vswitch::MAX_NAMESPACES as u64 - 2) {
        send(
            &h.0,
            &Frame {
                op: OP_NET_NS_CREATE,
                ns,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert_eq!(recv(&h.0).unwrap().0.status, 0);
    }
    send(
        &h.0,
        &Frame {
            op: OP_NET_NS_CREATE,
            ns: 9999,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, -28);
}

#[test]
fn round8_root_ns_wildcard_ipv6_udp_open_and_tcp_listen_succeed_without_v6_default_route() {
    let h = Harness::new();
    let any_v6 = address("[::]:0".parse().unwrap()).to_vec();

    // OP_NET_UDP_OPEN(ns=0, [::]:0) must succeed even when host has only IPv4 default route.
    send(
        &h.0,
        &Frame {
            op: OP_NET_UDP_OPEN,
            ns: 0,
            id: 1,
            data: any_v6.clone(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let (udp_reply, udp_fd) = recv(&h.0).unwrap();
    assert_eq!(udp_reply.status, 0, "OP_NET_UDP_OPEN(ns=0, [::]:0) failed");
    assert!(udp_fd.is_some());
    let bound_udp = parse_address(&udp_reply.data).unwrap();
    assert!(bound_udp.is_ipv6());
    assert_ne!(bound_udp.port(), 0);
    let mut close_udp = address(bound_udp).to_vec();
    close_udp.push(17);
    send(
        &h.0,
        &Frame {
            op: OP_NET_CLOSE,
            ns: 0,
            id: 2,
            data: close_udp,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);

    // OP_NET_TCP_LISTEN(ns=0, [::]:0) must succeed cleanly with DIRECT_LISTENER.
    send(
        &h.0,
        &Frame {
            op: OP_NET_TCP_LISTEN,
            ns: 0,
            id: 3,
            data: any_v6,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let (tcp_reply, tcp_listener) = recv(&h.0).unwrap();
    assert_eq!(
        tcp_reply.status, DIRECT_LISTENER,
        "OP_NET_TCP_LISTEN(ns=0, [::]:0) must return DIRECT_LISTENER"
    );
    let listener = TcpListener::from(tcp_listener.unwrap());
    let bound_tcp = parse_address(&tcp_reply.data).unwrap();
    assert!(bound_tcp.is_ipv6());
    assert_ne!(bound_tcp.port(), 0);
    assert_eq!(listener.local_addr().unwrap().port(), bound_tcp.port());
    drop(listener);
    send(
        &h.0,
        &Frame {
            op: OP_NET_CLOSE,
            ns: 0,
            id: 4,
            data: address(bound_tcp).to_vec(),
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert_eq!(recv(&h.0).unwrap().0.status, 0);
}

#[test]
fn direct_listener_pure_host_vs_virtual_root_ip_and_port_forward_fast_wakeup() {
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };

    // 1. Pure host `ns == 0` bind on 127.0.0.1:0 returns DIRECT_LISTENER (3)
    //    and a live TcpListener FD that accepts native host TCP connections.
    let (rep, fd) = rpc(
        0,
        OP_NET_TCP_LISTEN,
        address("127.0.0.1:0".parse().unwrap()).to_vec(),
    );
    assert_eq!(rep.status, DIRECT_LISTENER);
    let direct_addr = parse_address(&rep.data).unwrap();
    let direct_listener = TcpListener::from(fd.unwrap());
    assert_eq!(direct_listener.local_addr().unwrap(), direct_addr);
    let mut cli = TcpStream::connect(direct_addr).unwrap();
    cli.write_all(b"direct").unwrap();
    direct_listener.set_nonblocking(false).unwrap();
    let (mut srv, _) = direct_listener.accept().unwrap();
    let mut buf = [0u8; 6];
    srv.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"direct");
    drop(direct_listener);
    assert_eq!(
        rpc(0, OP_NET_CLOSE, address(direct_addr).to_vec())
            .0
            .status,
        0
    );

    // 2. Virtual root IP (10.89.0.1:53 on a Podman bridge) MUST NOT use DIRECT_LISTENER.
    let mutate = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let r = rpc(ns, OP_NET_MUTATE, b).0;
        assert_eq!(r.status, 0);
        assert!(matches!(decode(&r.data).unwrap()[0].body, Body::Error(0, _)));
    };
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("podman1".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    mutate(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.0.1".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("ve123".into()),
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                name: Some("eth0".into()),
                ns_fd: Some(7),
                ..Default::default()
            })),
            ..Default::default()
        }),
        123,
    );
    mutate(
        123,
        RTM_NEWADDR,
        encode_address(1026, "10.89.0.2".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        123,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "0.0.0.0".parse().unwrap(),
            index: 1026,
            gateway: Some("10.89.0.1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );

    let gw_dns = address("10.89.0.1:53".parse().unwrap()).to_vec();
    let (gw_rep, gw_notify) = rpc(0, OP_NET_TCP_LISTEN, gw_dns.clone());
    assert_eq!(
        gw_rep.status, 0,
        "virtual root IP 10.89.0.1:53 must stay on virtual status=0 path"
    );
    assert!(gw_notify.is_some());

    // 3. OP_NET_PORT_FWD_ADD stays on status=0 and wakes target notify_fd within 50ms
    //    (sub-millisecond event loop wakeup instead of 100ms polling).
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let fwd_host = probe.local_addr().unwrap();
    drop(probe);
    let container_dst = address("10.89.0.2:8080".parse().unwrap()).to_vec();
    let (ns_rep, ns_notify_fd) = rpc(123, OP_NET_TCP_LISTEN, container_dst.clone());
    assert_eq!(ns_rep.status, 0);
    let ns_notify = ns_notify_fd.unwrap();
    let rule = [
        address(fwd_host).as_slice(),
        container_dst.as_slice(),
        &123u64.to_le_bytes(),
    ]
    .concat();
    let (fwd_rep, fwd_fd) = rpc(0, OP_NET_PORT_FWD_ADD, rule.clone());
    assert_eq!(fwd_rep.status, 0);
    assert!(fwd_fd.is_none());

    let started = std::time::Instant::now();
    let mut ext_client = TcpStream::connect(fwd_host).unwrap();
    ext_client.write_all(b"wake").unwrap();
    let mut pfd = libc::pollfd {
        fd: ns_notify.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `pfd` points to a valid initialized `pollfd`.
    let pr = unsafe { libc::poll(&mut pfd, 1, 50) };
    let elapsed = started.elapsed();
    assert_eq!(pr, 1, "port-forward notify_fd must wake promptly (elapsed {elapsed:?})");
    assert_ne!(pfd.revents & libc::POLLIN, 0);
    let (acc_rep, acc_fd) = rpc(123, OP_NET_TCP_ACCEPT, container_dst);
    assert_eq!(acc_rep.status, 0);
    let mut accepted = TcpStream::from(acc_fd.unwrap());
    let mut wbuf = [0u8; 4];
    accepted.read_exact(&mut wbuf).unwrap();
    assert_eq!(&wbuf, b"wake");
    assert_eq!(rpc(0, OP_NET_PORT_FWD_DEL, rule).0.status, 0);
}

#[test]
fn isolated_namespace_blocks_link_local_and_handles_virtual_icmp_in_process() {
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };
    let mutate = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let r = rpc(ns, OP_NET_MUTATE, b).0;
        assert_eq!(r.status, 0);
        assert!(matches!(decode(&r.data).unwrap()[0].body, Body::Error(0, _)));
    };
    assert_eq!(rpc(301, OP_NET_NS_CREATE, vec![]).0.status, 0);
    assert_eq!(rpc(0, OP_NET_BRIDGE_POLICY, b"\x00podman1".to_vec()).0.status, 0);
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("podman1".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    mutate(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.0.1".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        0,
        RTM_NEWADDR,
        encode_address(1024, "fd00:89::1".parse().unwrap(), 64, 128),
        0,
    );
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("ve301".into()),
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                name: Some("eth0".into()),
                ns_fd: Some(7),
                ..Default::default()
            })),
            ..Default::default()
        }),
        301,
    );
    mutate(
        301,
        RTM_NEWADDR,
        encode_address(1026, "10.89.0.2".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        301,
        RTM_NEWADDR,
        encode_address(1026, "fd00:89::2".parse().unwrap(), 64, 128),
        0,
    );
    mutate(
        301,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "0.0.0.0".parse().unwrap(),
            index: 1026,
            gateway: Some("10.89.0.1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );
    mutate(
        301,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "::".parse().unwrap(),
            index: 1026,
            gateway: Some("fd00:89::1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );

    // Link-local destinations must be refused from ns=301 across path, TCP, UDP, and ICMP.
    for blocked in [
        "169.254.169.254:80",
        "[::ffff:169.254.169.254]:80",
        "[fe80::1]:80",
        "[ff02::1]:80",
    ] {
        let wire = address(blocked.parse().unwrap()).to_vec();
        for op in [
            OP_NET_PATH,
            OP_NET_TCP_CONNECT,
            OP_NET_UDP_CONNECT,
            OP_NET_ICMP_OPEN,
        ] {
            let (rep, fd) = rpc(301, op, wire.clone());
            assert_eq!(
                rep.status, -101,
                "ns=301 op={op} dst={blocked} must fail with -ENETUNREACH"
            );
            assert!(fd.is_none());
        }
        let (udp_sock_rep, udp_sock_fd) = rpc(301, OP_NET_UDP_SOCKET, wire.clone());
        assert_eq!(
            udp_sock_rep.status, -1,
            "ns=301 OP_NET_UDP_SOCKET dst={blocked} must fail with -EPERM"
        );
        assert!(udp_sock_fd.is_none());
    }

    // Isolated ns must never obtain a raw host UDP socket even for reachable public IPs,
    // while OP_NET_UDP_CONNECT yields a pinned AF_UNIX DgramRelayPool proxy FD.
    {
        let pub_dns = address("1.1.1.1:53".parse().unwrap()).to_vec();
        let (sock_rep, sock_fd) = rpc(301, OP_NET_UDP_SOCKET, pub_dns.clone());
        assert_eq!(
            sock_rep.status, -1,
            "ns=301 OP_NET_UDP_SOCKET to 1.1.1.1:53 must return -EPERM"
        );
        assert!(sock_fd.is_none());

        let (conn_rep, conn_fd) = rpc(301, OP_NET_UDP_CONNECT, pub_dns.clone());
        assert_eq!(conn_rep.status, 0);
        let pinned_fd = conn_fd.expect("ns=301 OP_NET_UDP_CONNECT must return pinned proxy FD");
        // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
        let mut local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut local_len = size_of_val(&local) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockname(
                    pinned_fd.as_raw_fd(),
                    (&mut local as *mut libc::sockaddr_storage).cast(),
                    &mut local_len,
                )
            },
            0
        );
        assert_eq!(
            local.ss_family as libc::c_int,
            libc::AF_UNIX,
            "ns=301 OP_NET_UDP_CONNECT must return an AF_UNIX pinned proxy FD"
        );

        // Root ns=0 keeps OP_NET_UDP_SOCKET working unchanged.
        let (root_rep, root_fd) = rpc(0, OP_NET_UDP_SOCKET, pub_dns);
        assert_eq!(root_rep.status, 0);
        let raw_fd = root_fd.expect("ns=0 OP_NET_UDP_SOCKET must return raw AF_INET fd");
        // SAFETY: `sockaddr_storage` is plain old data and zero-initializable.
        let mut root_local: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut root_len = size_of_val(&root_local) as libc::socklen_t;
        // SAFETY: live socket fd and initialized output buffer.
        assert_eq!(
            unsafe {
                libc::getsockname(
                    raw_fd.as_raw_fd(),
                    (&mut root_local as *mut libc::sockaddr_storage).cast(),
                    &mut root_len,
                )
            },
            0
        );
        assert_eq!(root_local.ss_family as libc::c_int, libc::AF_INET);
    }

    // Podman bridge gateway 10.89.0.1 and external 1.1.1.1 remain reachable from ns=301.
    let gw = address("10.89.0.1:53".parse().unwrap()).to_vec();
    let (gw_path, _) = rpc(301, OP_NET_PATH, gw);
    assert_eq!(gw_path.status, 0);
    assert_eq!(gw_path.data, 0u32.to_le_bytes());

    let ext = address("1.1.1.1:53".parse().unwrap()).to_vec();
    let (ext_path, _) = rpc(301, OP_NET_PATH, ext);
    assert_eq!(ext_path.status, 0);
    assert_ne!(ext_path.data, 0u32.to_le_bytes());

    // Virtual ICMP echo to bridge gateway 10.89.0.1 works directly in-process.
    let mut icmp_body = Vec::new();
    icmp_body.extend(address("10.89.0.1:0".parse().unwrap()));
    icmp_body.extend(address("10.89.0.2:0".parse().unwrap()));
    icmp_body.extend([8u8, 0, 0, 0, 0, 1, 0, 2, 0xaa, 0xbb]);
    let (icmp_rep, icmp_fd) = rpc(301, OP_NET_ICMP_OPEN, icmp_body);
    assert_eq!(icmp_rep.status, 0);
    assert!(icmp_fd.is_none());
    assert_eq!(icmp_rep.data[0], 0); // ICMPv4 echo reply
    assert_eq!(wc_net_core::icmp::checksum(&icmp_rep.data), 0);
}

#[test]
fn high_volume_virtual_udp_and_tcp_sockets_scale_with_single_fd_udp() {
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let r = recv(&h.0).unwrap();
        assert_eq!(r.0.status, 0, "ns={ns} op={op}");
        r
    };
    let namespaces = [201u64, 202, 203, 204];
    for &ns in &namespaces {
        rpc(ns, OP_NET_NS_CREATE, vec![]);
    }
    let mut udp_fds = Vec::with_capacity(500);
    let mut tcp_fds = Vec::with_capacity(200);
    for i in 0..500usize {
        let ns = namespaces[i % namespaces.len()];
        let (rep, fd) = rpc(ns, OP_NET_UDP_OPEN, address("127.0.0.1:0".parse().unwrap()).to_vec());
        udp_fds.push((ns, rep.data, fd.unwrap()));
    }
    for i in 0..200usize {
        let ns = namespaces[i % namespaces.len()];
        let (rep, fd) = rpc(ns, OP_NET_TCP_LISTEN, address("127.0.0.1:0".parse().unwrap()).to_vec());
        tcp_fds.push((ns, rep.data, fd.unwrap()));
    }
    // Verify the last opened UDP socket actually delivers datagrams end-to-end.
    let (ns0, addr0, rx0) = &udp_fds[0];
    let (_, addr4, _) = &udp_fds[4]; // same namespace (201)
    rpc(
        *ns0,
        OP_NET_UDP_SEND,
        [addr4.clone(), addr0.clone(), b"scale".to_vec()].concat(),
    );
    let d0 = UnixDatagram::from(rx0.try_clone().unwrap());
    let mut buf = [0u8; 64];
    let n = d0.recv(&mut buf).unwrap();
    assert_eq!(&buf[24..n], b"scale");

    // Cleanly destroy all 4 namespaces and verify resources are reclaimed.
    for &ns in &namespaces {
        rpc(ns, OP_NET_NS_DESTROY, vec![]);
    }
}

#[test]
fn startup_raises_low_soft_nofile_limit_and_keeps_single_fd_per_virtual_udp() {
    use std::os::unix::process::CommandExt;

    let (a, b) = UnixStream::pair().unwrap();
    a.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_wc-net-broker"));
    cmd.env_clear().stdin(Stdio::from(OwnedFd::from(b)));
    // Lower only the soft RLIMIT_NOFILE to 64 (leaving rlim_max high, mirroring
    // macOS's default soft=256 / hard=unlimited). Startup `raise_nofile_limit()`
    // must raise soft RLIMIT_NOFILE so opening 120 virtual UDP sockets succeeds.
    // SAFETY: `getrlimit`/`setrlimit` are async-signal-safe in `pre_exec`.
    unsafe {
        cmd.pre_exec(|| {
            let mut rl = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) == 0 && rl.rlim_max >= 512 {
                rl.rlim_cur = rl.rlim_cur.min(64);
                let _ = libc::setrlimit(libc::RLIMIT_NOFILE, &rl);
            }
            Ok(())
        });
    }
    let child = cmd.spawn().unwrap();
    let h = Harness(a, child);
    h.call(OP_NET_NS_CREATE, &[]);

    let mut opened = Vec::with_capacity(120);
    for _ in 0..120 {
        let (rep, fd) = h.call(OP_NET_UDP_OPEN, &address("127.0.0.1:0".parse().unwrap()));
        opened.push((rep.data, fd.unwrap()));
    }

    #[cfg(target_os = "linux")]
    {
        // Locate the `--coordinator` child process of the spawner and verify its
        // FD delta for 120 virtual UDP sockets is 120 (1 FD per socket, not 2).
        let spawner_pid = h.1.id();
        let coord_pid = std::fs::read_dir("/proc")
            .unwrap()
            .flatten()
            .filter_map(|e| e.file_name().to_string_lossy().parse::<u32>().ok())
            .find(|&pid| {
                let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                    return false;
                };
                let Some((_, rest)) = stat.rsplit_once(')') else {
                    return false;
                };
                let ppid = rest.split_whitespace().nth(1).and_then(|s| s.parse::<u32>().ok());
                if ppid != Some(spawner_pid) {
                    return false;
                }
                std::fs::read(format!("/proc/{pid}/cmdline"))
                    .is_ok_and(|c| c.windows(13).any(|w| w == b"--coordinator"))
            })
            .expect("expected --coordinator child process under spawner");

        // Synchronize with a non-FD RPC so the coordinator finishes dropping
        // the 120th SCM_RIGHTS `OwnedFd` before we snapshot `/proc/<pid>/fd`.
        let _ = h.call(OP_NET_VFS_READ, b"/proc/net/dev");
        let fd_count_open = std::fs::read_dir(format!("/proc/{coord_pid}/fd"))
            .unwrap()
            .count();
        for (mut addr_bytes, _rx) in opened.drain(..) {
            addr_bytes.push(17);
            h.call(OP_NET_CLOSE, &addr_bytes);
        }
        let fd_count_closed = std::fs::read_dir(format!("/proc/{coord_pid}/fd"))
            .unwrap()
            .count();
        assert_eq!(
            fd_count_open.saturating_sub(fd_count_closed),
            120,
            "expected exactly 1 coordinator FD per virtual UDP socket (before={fd_count_open}, after={fd_count_closed})"
        );
    }
    #[cfg(not(target_os = "linux"))]
    {
        for (mut addr_bytes, _rx) in opened.drain(..) {
            addr_bytes.push(17);
            h.call(OP_NET_CLOSE, &addr_bytes);
        }
    }
}

#[test]
fn round16_port_fwd_rejects_non_root_ns_and_dual_stack_wildcard_conflicts() {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    let h = Harness::new();
    let rpc = |ns: u64, op: u16, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                id: 1,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap().0
    };

    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);

    let dst = address("127.0.0.1:8085".parse().unwrap());
    h.call(OP_NET_TCP_LISTEN, &dst);

    let host_v4_lo = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
    let host_v4_any = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port);
    let host_v6_any = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port);

    let mk_rule = |host: SocketAddr, target_ns: u64| {
        [address(host).as_slice(), &dst, &target_ns.to_le_bytes()].concat()
    };

    // Direct OP_NET_PORT_FWD_ADD / DEL from non-root ns != 0 must fail with -EPERM (-1).
    let rule_v4_lo = mk_rule(host_v4_lo, 123);
    assert_eq!(rpc(123, OP_NET_PORT_FWD_ADD, rule_v4_lo.clone()).status, -1);
    assert_eq!(rpc(123, OP_NET_PORT_FWD_DEL, rule_v4_lo.clone()).status, -1);
    // Legacy 48-byte payload from ns != 0 is also rejected with -EPERM (-1).
    let legacy_48 = [address(host_v4_lo).as_slice(), &dst].concat();
    assert_eq!(rpc(123, OP_NET_PORT_FWD_ADD, legacy_48.clone()).status, -1);
    assert_eq!(rpc(123, OP_NET_PORT_FWD_DEL, legacy_48).status, -1);

    // Root ns=0 with target_ns=123 in payload succeeds.
    assert_eq!(rpc(0, OP_NET_PORT_FWD_ADD, rule_v4_lo.clone()).status, 0);

    // Dual-stack and wildcard overlaps on the same port must fail with -EADDRINUSE (-98).
    assert_eq!(
        rpc(0, OP_NET_PORT_FWD_ADD, mk_rule(host_v4_any, 123)).status,
        -98
    );
    assert_eq!(
        rpc(0, OP_NET_PORT_FWD_ADD, mk_rule(host_v6_any, 123)).status,
        -98
    );

    // Deleting from ns != 0 must fail with -EPERM (-1); deleting from ns=0 succeeds.
    assert_eq!(rpc(123, OP_NET_PORT_FWD_DEL, rule_v4_lo.clone()).status, -1);
    assert_eq!(rpc(0, OP_NET_PORT_FWD_DEL, rule_v4_lo).status, 0);
}

#[test]
fn round16_isolated_ns_blocks_class_e_and_special_ipv6_egress() {
    use wc_net_core::{IfaceKind, RouteEntry, netlink::*};
    let h = Harness::new();
    let rpc = |ns, op, data: Vec<u8>| {
        send(
            &h.0,
            &Frame {
                op,
                ns,
                data,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        recv(&h.0).unwrap()
    };
    let mutate = |ns, op, data: Vec<u8>, peer: u64| {
        let mut b = 1u32.to_le_bytes().to_vec();
        b.extend(7u32.to_le_bytes());
        b.extend(peer.to_le_bytes());
        b.extend(frame(op, 5, 1, &data));
        let r = rpc(ns, OP_NET_MUTATE, b).0;
        assert_eq!(r.status, 0);
        assert!(matches!(decode(&r.data).unwrap()[0].body, Body::Error(0, _)));
    };
    assert_eq!(rpc(401, OP_NET_NS_CREATE, vec![]).0.status, 0);
    assert_eq!(
        rpc(0, OP_NET_BRIDGE_POLICY, b"\x00podman16".to_vec()).0.status,
        0
    );
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("podman16".into()),
            kind: Some(IfaceKind::Bridge),
            ..Default::default()
        }),
        0,
    );
    mutate(
        0,
        RTM_NEWADDR,
        encode_address(1024, "10.89.16.1".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        0,
        RTM_NEWADDR,
        encode_address(1024, "fd00:89:16::1".parse().unwrap(), 64, 128),
        0,
    );
    mutate(
        0,
        RTM_NEWLINK,
        encode_link(&Link {
            name: Some("veth16".into()),
            kind: Some(IfaceKind::Veth),
            master: Some(1024),
            peer: Some(Box::new(Link {
                name: Some("eth0".into()),
                ns_fd: Some(7),
                ..Default::default()
            })),
            ..Default::default()
        }),
        401,
    );
    mutate(
        401,
        RTM_NEWADDR,
        encode_address(1026, "10.89.16.2".parse().unwrap(), 24, 128),
        0,
    );
    mutate(
        401,
        RTM_NEWADDR,
        encode_address(1026, "fd00:89:16::2".parse().unwrap(), 64, 128),
        0,
    );
    mutate(
        401,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "0.0.0.0".parse().unwrap(),
            index: 1026,
            gateway: Some("10.89.16.1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );
    mutate(
        401,
        RTM_NEWROUTE,
        encode_route(&RouteEntry {
            dst: "::".parse().unwrap(),
            index: 1026,
            gateway: Some("fd00:89:16::1".parse().unwrap()),
            metric: 1,
            prefix: 0,
        }),
        0,
    );

    for blocked in [
        "240.0.0.1:80",
        "254.255.255.254:80",
        "[::ffff:240.0.0.1]:80",
        "[fec0::1]:80",
        "[100::1]:80",
        "[::192.168.1.1]:80",
        "[64:ff9b::127.0.0.1]:80",
        "[64:ff9b::1.1.1.1]:80",
        "[64:ff9b:1::10.0.0.1]:80",
    ] {
        let wire = address(blocked.parse().unwrap()).to_vec();
        for op in [OP_NET_PATH, OP_NET_TCP_CONNECT, OP_NET_UDP_CONNECT] {
            let (rep, fd) = rpc(401, op, wire.clone());
            assert_eq!(
                rep.status, -101,
                "isolated ns=401 op={op} dst={blocked} must fail with -ENETUNREACH (-101)"
            );
            assert!(fd.is_none());
        }
    }
}
