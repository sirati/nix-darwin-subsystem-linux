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
    h.call(OP_NET_UDP_SEND, &data);
    assert_eq!(h.call(OP_NET_UDP_RECV, &a).0.data, &buf[..n])
}
#[test]
fn published_accept() {
    let h = Harness::new();
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let host = l.local_addr().unwrap();
    drop(l);
    let dst = address("127.0.0.1:80".parse().unwrap());
    let rule = [address(host), dst].concat();
    h.call(OP_NET_TCP_LISTEN, &dst);
    h.call(OP_NET_PORT_FWD_ADD, &rule);
    let mut client = TcpStream::connect(host).unwrap();
    client.write_all(b"port").unwrap();
    let mut accepted = TcpStream::from(h.call(OP_NET_TCP_ACCEPT, &dst).1.unwrap());
    let mut buf = [0; 4];
    accepted.read_exact(&mut buf).unwrap();
    assert_eq!(&buf, b"port");
    h.call(OP_NET_PORT_FWD_DEL, &rule);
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
    rpc(0, OP_NET_UDP_OPEN, dns.clone());
    rpc(123, OP_NET_UDP_OPEN, src.clone());
    rpc(
        123,
        OP_NET_UDP_SEND,
        [src.clone(), dns.clone(), b"dns".to_vec()].concat(),
    );
    assert_eq!(
        rpc(0, OP_NET_UDP_RECV, dns).0.data,
        [src, b"dns".to_vec()].concat()
    );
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
    let rule = [address(host), dst].concat();
    h.call(OP_NET_TCP_LISTEN, &dst);
    h.call(OP_NET_PORT_FWD_ADD, &rule);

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
